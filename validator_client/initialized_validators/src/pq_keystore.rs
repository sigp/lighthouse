//! Blocking loader for an ERC-8519 validator keystore and its optional public caches.

use super::{Error, get_lockfile_path};
use account_utils::validator_definitions::SigningDefinition;
use eth2_keystore::{PqKeystore, PqRole};
use lean_vrf::{VRF_VALUE_LEN, VrfKey};
use lockfile::Lockfile;
use std::fs::File;
use std::io::{self, Read};
use std::path::Path;
use types::ValidatorPubkey;
use xmss::{XmssPublicKey, XmssSecretKey};

/// Read a full-range cache into the leanVM representation (inclusive leaf range, then nodes).
/// Check the two header bytes and the file size before allocating the node buffer.
fn read_cache(
    path: &Path,
    levels: &'static [u8],
    node_size: usize,
) -> Result<Option<Vec<u8>>, Error> {
    let io_error = |e| Error::UnableToReadTreeCache(path.to_owned(), e);
    let invalid = || Error::InvalidTreeCache(path.to_owned());
    let mut file = match File::open(path) {
        Ok(file) => file,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(io_error(e)),
    };
    let mut header = [0; 2];
    file.read_exact(&mut header).map_err(|e| {
        if e.kind() == io::ErrorKind::UnexpectedEof {
            invalid()
        } else {
            io_error(e)
        }
    })?;
    let [version, level] = header;
    if version != 1 {
        return Err(Error::UnsupportedTreeCacheVersion {
            path: path.into(),
            version,
            supported: 1,
        });
    }
    if !levels.contains(&level) {
        return Err(Error::UnsupportedTreeCacheLevel {
            path: path.into(),
            level,
            supported: levels,
        });
    }
    let node_bytes = node_size << (32 - level);
    if file.metadata().map_err(io_error)?.len() != (2 + node_bytes) as u64 {
        return Err(invalid());
    }
    let mut bytes = vec![0; 8 + node_bytes];
    bytes[4..8].copy_from_slice(&u32::MAX.to_le_bytes());
    file.read_exact(&mut bytes[8..]).map_err(io_error)?;
    if file.read(&mut [0]).map_err(io_error)? != 0 {
        return Err(invalid());
    }
    Ok(Some(bytes))
}

pub(super) fn open(
    public_key: XmssPublicKey,
    path: &Path,
    definition: &SigningDefinition,
    deposit_chain_id: u64,
) -> Result<(XmssSecretKey, VrfKey, Lockfile), Error> {
    let lock_path =
        get_lockfile_path(path).ok_or_else(|| Error::BadVotingKeystorePath(path.into()))?;
    let lockfile = Lockfile::new(lock_path)?;
    let keystore = PqKeystore::from_json_file(path).map_err(Error::UnableToParseVotingKeystore)?;
    let password = definition
        .voting_keystore_password()
        .map_err(|e| Error::UnableToReadValidatorPassword(format!("{e:?}")))?
        .ok_or_else(|| {
            Error::UnableToReadValidatorPassword("the XMSS keystore has no password".into())
        })?;
    let account = keystore
        .decrypt(password.as_bytes(), deposit_chain_id, PqRole::Validator)
        .map_err(Error::UnableToDecryptKeystore)?;
    if keystore.pubkey() != public_key.as_bytes() {
        return Err(Error::VotingPublicKeyMismatch {
            definition: Box::new(ValidatorPubkey::Xmss(public_key)),
            keystore: Box::new(ValidatorPubkey::Xmss((*keystore.pubkey()).into())),
        });
    }
    let seed = account.xmss_seed();
    if !XmssSecretKey::matches_full_key_parameter(&seed, public_key) {
        return Err(Error::XmssPublicParameterMismatch);
    }
    let vrf_root = keystore.vrf_root().ok_or(Error::VrfRootMismatch)?;
    let xmss_path = path.with_extension("xmsscache");
    let vrf_path = path.with_extension("vrfcache");
    let key = match read_cache(&xmss_path, &[10, 13, 16], 20)? {
        Some(bytes) => XmssSecretKey::from_cache_bytes(&seed, public_key, &bytes)
            .ok_or_else(|| Error::InvalidTreeCache(xmss_path.clone()))?,
        None => {
            tracing::info!(path = ?xmss_path, "Generating full XMSS tree from seed");
            let key =
                XmssSecretKey::from_seed_pruned(&seed, 32).map_err(Error::XmssKeyGeneration)?;
            if key.public_key() != public_key {
                return Err(Error::XmssRootMismatch);
            }
            key
        }
    };
    let vrf_seed = account.vrf_seed();
    let vrf_key = match read_cache(&vrf_path, &[16], VRF_VALUE_LEN)? {
        Some(bytes) => VrfKey::from_cache_bytes(*vrf_seed, vrf_root, &bytes)
            .ok_or(Error::InvalidTreeCache(vrf_path))?,
        None => {
            tracing::info!(path = ?vrf_path, "Generating full VRF tree from seed");
            let key = VrfKey::new(*vrf_seed);
            if key.root() != *vrf_root {
                return Err(Error::VrfRootMismatch);
            }
            key
        }
    };
    Ok((key, vrf_key, lockfile))
}
