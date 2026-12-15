use super::Error;
use account_utils::pq_validator_definitions::XmssLeaves;
use signing_method::{PqSeeds, PqSigner, PqValidatorIdentity};
use std::collections::HashMap;
use std::fs::File;
use std::io::{self, Read, Seek, SeekFrom};
use std::ops::RangeInclusive;
use std::path::{Path, PathBuf};
use std::time::Duration;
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
        keystore_path: &Path,
        identity: PqValidatorIdentity,
        seeds: PqSeeds,
        xmss_leaves: RangeInclusive<u32>,
    ) -> Result<PqSigner, Error> {
        let read = |source: &PqKeyCacheSource, record_size: u64, label: &'static str| {
            let account = identity
                .path()
                .ok_or_else(|| Error::MissingPqAccountPath(keystore_path.to_owned()))?
                .account();
            source
                .read_record(account, record_size)
                .map_err(|error| Error::PqCacheRead(label, account, error))
        };
        let xmss_cache = self
            .xmss_cache
            .as_ref()
            .map(|source| {
                // leanVM 0.24 XMSS caches contain the two endpoints and the level-10 nodes.
                let nodes = nodes_in_range(*xmss_leaves.start(), *xmss_leaves.end(), 10);
                read(source, 8 + 20 * nodes, "XMSS")
            })
            .transpose()?;
        let vrf_cache = self
            .vrf_cache
            .as_ref()
            .map(|source| {
                // The height of the cached VRF layer is half the range's depth, rounded up.
                let slots = u64::from(self.vrf_slots.last)
                    .saturating_sub(u64::from(self.vrf_slots.first))
                    + 1;
                let height = slots.next_power_of_two().ilog2().div_ceil(2);
                let nodes = nodes_in_range(self.vrf_slots.first, self.vrf_slots.last, height);
                read(source, 40 + 8 + 40 * nodes, "VRF")
            })
            .transpose()?;

        PqSigner::for_registered_key(
            identity,
            seeds,
            xmss_leaves,
            self.vrf_slots.range(),
            self.registered_root,
            xmss_cache.as_deref(),
            vrf_cache.as_deref(),
        )
        .map_err(|error| Error::PqKeyMaterial(identity.xmss_public_key(), error))
    }
}

fn nodes_in_range(first: u32, last: u32, height: u32) -> u64 {
    u64::from(last >> height).saturating_sub(u64::from(first >> height)) + 1
}

#[derive(Clone)]
pub enum PqKeyCacheSource {
    File(PathBuf),
    Http { url: Url, client: reqwest::Client },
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
        Ok(Self::Http { url, client })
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
            Self::Http { url, client } => tokio::runtime::Handle::current()
                .block_on(read_http_record(client, url, offset, size)),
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
        .map_err(|error| io::Error::other(error.without_url()))?;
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
