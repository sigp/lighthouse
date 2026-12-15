use super::Error;
use account_utils::pq_validator_definitions::XmssLeaves;
use parking_lot::Mutex;
use signing_method::{PqSeeds, PqSigner, PqValidatorIdentity};
use std::collections::HashMap;
use std::fs::File;
use std::io::{self, Read, Seek, SeekFrom};
use std::ops::RangeInclusive;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tracing::warn;
use types::{VrfRoot, XmssPublicKey};
use url::Url;

/// Keystore parameters and optional indexed cache files produced by eth2-val-tools pq-keys.
pub struct PqKeyPackage {
    pub chain_id: u64,
    pub xmss_leaves: XmssLeaves,
    pub vrf_slots: XmssLeaves,
    pub xmss_cache: Option<PqKeyCacheSource>,
    pub vrf_cache: Option<PqKeyCacheSource>,
    /// Both cache formats require a trusted registry identity. A keystore's public key is
    /// not covered by its password checksum, and the VRF cache's root is untrusted.
    pub registered_roots: HashMap<XmssPublicKey, VrfRoot>,
}

pub(super) struct PqKeyMaterial {
    pub(super) chain_id: u64,
    vrf_slots: XmssLeaves,
    xmss_cache: Option<PqKeyCacheSource>,
    vrf_cache: Option<PqKeyCacheSource>,
    registered_root: VrfRoot,
}

impl PqKeyPackage {
    pub(super) fn for_validator(&self, pubkey: XmssPublicKey) -> Result<PqKeyMaterial, Error> {
        let registered_root = *self
            .registered_roots
            .get(&pubkey)
            .ok_or(Error::UnregisteredPqKey(pubkey))?;
        Ok(PqKeyMaterial {
            chain_id: self.chain_id,
            vrf_slots: self.vrf_slots,
            xmss_cache: self.xmss_cache.clone(),
            vrf_cache: self.vrf_cache.clone(),
            registered_root,
        })
    }
}

impl PqKeyMaterial {
    pub(super) fn signer(
        self,
        identity: PqValidatorIdentity,
        seeds: PqSeeds,
        xmss_leaves: RangeInclusive<u32>,
    ) -> Result<PqSigner, Error> {
        let mut signer = PqSigner::for_registered_key(
            identity,
            seeds,
            xmss_leaves.clone(),
            self.vrf_slots.range(),
            self.registered_root,
        )
        .map_err(|error| Error::PqKeyMaterial(identity.xmss_public_key(), error))?;
        let account = identity.account_index();
        // leanVM 0.24 XMSS caches contain the two endpoints and the level-10 nodes.
        let xmss_nodes = nodes_in_range(*xmss_leaves.start(), *xmss_leaves.end(), 10);
        try_load_cache(
            self.xmss_cache.as_ref(),
            account,
            8 + 20 * xmss_nodes,
            "XMSS",
            |bytes| signer.load_registered_xmss_cache(bytes),
        );
        // The height of the cached VRF layer is half the range's depth, rounded up.
        let slots =
            u64::from(self.vrf_slots.last).saturating_sub(u64::from(self.vrf_slots.first)) + 1;
        let height = slots.next_power_of_two().ilog2().div_ceil(2);
        let vrf_nodes = nodes_in_range(self.vrf_slots.first, self.vrf_slots.last, height);
        try_load_cache(
            self.vrf_cache.as_ref(),
            account,
            48 + 40 * vrf_nodes,
            "VRF",
            |bytes| signer.load_registered_vrf_cache(bytes),
        );
        Ok(signer)
    }
}

fn try_load_cache(
    source: Option<&PqKeyCacheSource>,
    account: Option<u32>,
    size: u64,
    kind: &'static str,
    load: impl FnOnce(&[u8]) -> Result<(), signing_method::Error>,
) {
    let Some(source) = source else {
        return;
    };
    let Some(account) = account else {
        warn!(
            kind,
            "PQ cache requires an ERC-8517 account path, deriving locally"
        );
        return;
    };
    match source.read_record(account, size) {
        Ok(bytes) => {
            if let Err(error) = load(&bytes) {
                warn!(
                    kind,
                    account,
                    ?error,
                    "Refused invalid PQ cache record, deriving locally"
                );
            }
        }
        Err(error) if error.kind() == io::ErrorKind::WouldBlock => {}
        Err(error) => {
            warn!(kind, account, %error, "Unable to read PQ cache record, deriving locally")
        }
    }
}

fn nodes_in_range(first: u32, last: u32, height: u32) -> u64 {
    u64::from(last >> height).saturating_sub(u64::from(first >> height)) + 1
}

#[derive(Clone)]
pub enum PqKeyCacheSource {
    File(PathBuf),
    Http {
        url: Url,
        client: reqwest::Client,
        retry_after: Arc<Mutex<Option<Instant>>>,
    },
}

impl PqKeyCacheSource {
    pub fn http(url: Url) -> Result<Self, String> {
        if !matches!(url.scheme(), "http" | "https") {
            return Err("PQ cache URL must use HTTP or HTTPS".to_string());
        }
        let client = reqwest::Client::builder()
            .timeout(Duration::from_secs(30))
            .build()
            .map_err(|error| error.to_string())?;
        Ok(Self::Http {
            url,
            client,
            retry_after: Arc::default(),
        })
    }

    /// Called on the same blocking worker as keystore decryption.
    fn read_record(&self, account: u32, size: u64) -> io::Result<Vec<u8>> {
        let offset = u64::from(account)
            .checked_mul(size)
            .ok_or(io::ErrorKind::InvalidInput)?;
        let size = usize::try_from(size).map_err(|_| io::ErrorKind::InvalidInput)?;
        match self {
            Self::File(path) => {
                let mut file = File::open(path)?;
                file.seek(SeekFrom::Start(offset))?;
                let mut bytes = vec![0; size];
                file.read_exact(&mut bytes)?;
                Ok(bytes)
            }
            Self::Http {
                url,
                client,
                retry_after,
            } => {
                if retry_after
                    .lock()
                    .is_some_and(|until| Instant::now() < until)
                {
                    return Err(io::ErrorKind::WouldBlock.into());
                }
                let result = tokio::runtime::Handle::current()
                    .block_on(read_http_record(client, url, offset, size));
                if result
                    .as_ref()
                    .is_err_and(|error| error.kind() == io::ErrorKind::NotConnected)
                {
                    // An unavailable archive should not delay startup by one timeout per account.
                    *retry_after.lock() = Instant::now().checked_add(Duration::from_secs(30));
                }
                result
            }
        }
    }
}

async fn read_http_record(
    client: &reqwest::Client,
    url: &Url,
    offset: u64,
    size: usize,
) -> io::Result<Vec<u8>> {
    use reqwest::header::{CONTENT_RANGE, RANGE};

    let last = offset
        .checked_add(size.saturating_sub(1) as u64)
        .ok_or(io::ErrorKind::InvalidInput)?;
    let mut response = client
        .get(url.clone())
        .header(RANGE, format!("bytes={offset}-{last}"))
        .send()
        .await
        .map_err(|error| io::Error::new(io::ErrorKind::NotConnected, error.without_url()))?;
    if response.status().is_server_error() || response.status() == reqwest::StatusCode::NOT_FOUND {
        return Err(io::Error::new(
            io::ErrorKind::NotConnected,
            format!("cache server returned {}", response.status()),
        ));
    }
    let expected_range = format!("bytes {offset}-{last}/");
    if response.status() != reqwest::StatusCode::PARTIAL_CONTENT
        || !response
            .headers()
            .get(CONTENT_RANGE)
            .is_some_and(|header| header.as_bytes().starts_with(expected_range.as_bytes()))
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "server did not return the requested cache record",
        ));
    }
    let mut bytes = Vec::with_capacity(size);
    while let Some(chunk) = response
        .chunk()
        .await
        .map_err(|error| io::Error::other(error.without_url()))?
    {
        if chunk.len() > size.saturating_sub(bytes.len()) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "cache response exceeds record size",
            ));
        }
        bytes.extend_from_slice(&chunk);
    }
    if bytes.len() != size {
        return Err(io::ErrorKind::UnexpectedEof.into());
    }
    Ok(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
    use tokio::net::TcpListener;

    #[test]
    fn pq_caches_load_independent_unaligned_ranges_by_account_index() {
        use bls::FixedBytesExtended;
        use eth2_keystore::PqKeystore;
        use std::io::Write;
        use types::{Hash256, Slot, is_valid_vrf_proof, xmss_verify};

        const ACCOUNT: u64 = 7;
        const PUBLIC_MATERIAL: &[u8] = include_bytes!("pq_fixtures/partial/public-material.bin");
        let keystore =
            PqKeystore::from_json_str(include_str!("pq_fixtures/partial/keystore.json")).unwrap();
        let account_seed = keystore
            .decrypt(include_bytes!("pq_fixtures/partial/password.txt"))
            .unwrap();
        let seeds = PqSeeds::from_validator_account_seed(&account_seed).unwrap();
        let identity = PqValidatorIdentity::from_keystore(&keystore);
        let key = XmssPublicKey::from_bytes(&PUBLIC_MATERIAL[..40]).unwrap();
        let vrf_root = VrfRoot::from_slice(&PUBLIC_MATERIAL[40..]);
        assert_eq!(identity.xmss_public_key(), key);
        assert_eq!(identity.account_index(), Some(ACCOUNT as u32));

        let dir = tempfile::tempdir().unwrap();
        let source = |name: &str, record: &[u8]| {
            let path = dir.path().join(name);
            let mut file = File::create(&path).unwrap();
            file.seek(SeekFrom::Start(ACCOUNT * record.len() as u64))
                .unwrap();
            file.write_all(record).unwrap();
            Some(PqKeyCacheSource::File(path))
        };
        let package = PqKeyPackage {
            chain_id: 3151908,
            xmss_leaves: "1023:1039".parse().unwrap(),
            vrf_slots: "31:50".parse().unwrap(),
            xmss_cache: source(
                "test.xmss",
                include_bytes!("pq_fixtures/partial/account-7.xmss"),
            ),
            vrf_cache: source(
                "test.vrf",
                include_bytes!("pq_fixtures/partial/account-7.vrf"),
            ),
            registered_roots: HashMap::from([(key, vrf_root)]),
        };
        let signer = package
            .for_validator(key)
            .unwrap()
            .signer(identity, seeds, package.xmss_leaves.range())
            .unwrap();
        assert!(signer.expanded_xmss_key().is_some());
        assert!(signer.is_vrf_tree_expanded());
        for leaf in [1023, 1039] {
            let message = Hash256::from_low_u64_be(leaf.into());
            let sig = signer.sign(message, leaf).unwrap();
            assert!(xmss_verify(&key, message, &sig));
        }
        for slot in [31, 50] {
            let slot = Slot::new(slot);
            assert!(is_valid_vrf_proof(
                &signer.vrf_proof(slot).unwrap(),
                slot,
                vrf_root
            ));
        }
        assert!(signer.vrf_proof(Slot::new(30)).is_err());
        assert!(signer.vrf_proof(Slot::new(51)).is_err());
    }

    #[tokio::test]
    async fn pq_cache_requires_the_requested_http_range() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = Url::parse(&format!(
            "http://{}/keys.xmss",
            listener.local_addr().unwrap()
        ))
        .unwrap();
        let serve = tokio::spawn(async move {
            for headers in [
                "HTTP/1.1 206 Partial Content\r\nContent-Range: bytes 6-8/12",
                "HTTP/1.1 200 OK",
            ] {
                let (socket, _) = listener.accept().await.unwrap();
                let mut socket = BufReader::new(socket);
                let mut request = String::new();
                loop {
                    let bytes = socket.read_line(&mut request).await.unwrap();
                    if bytes == 0 || request.ends_with("\r\n\r\n") {
                        break;
                    }
                }
                assert!(
                    request
                        .to_ascii_lowercase()
                        .contains("range: bytes=6-8\r\n")
                );
                socket
                    .get_mut()
                    .write_all(
                        format!("{headers}\r\nContent-Length: 3\r\nConnection: close\r\n\r\nabc")
                            .as_bytes(),
                    )
                    .await
                    .unwrap();
            }
        });
        let client = reqwest::Client::new();
        assert_eq!(read_http_record(&client, &url, 6, 3).await.unwrap(), b"abc");
        assert_eq!(
            read_http_record(&client, &url, 6, 3)
                .await
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidData
        );
        serve.await.unwrap();
    }
}
