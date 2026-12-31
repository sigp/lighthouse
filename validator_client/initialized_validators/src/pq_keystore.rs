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

/// Read a cache into the leanVM representation (inclusive leaf range, then nodes).
/// Check the header and the file size before allocating the node buffer.
fn read_cache(
    path: &Path,
    lifetime: u8,
    levels: &[u8],
    node_size: usize,
) -> Result<Option<(u8, Vec<u8>)>, Error> {
    let io_error = |e| Error::UnableToReadTreeCache(path.to_owned(), e);
    let invalid = || Error::InvalidTreeCache(path.to_owned());
    let mut file = match File::open(path) {
        Ok(file) => file,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(io_error(e)),
    };
    let header_error = |e: io::Error| {
        if e.kind() == io::ErrorKind::UnexpectedEof {
            invalid()
        } else {
            io_error(e)
        }
    };
    let mut header = [0; 2];
    file.read_exact(&mut header).map_err(header_error)?;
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
            supported: levels.to_vec(),
        });
    }
    let mut endpoints = [0; 8];
    file.read_exact(&mut endpoints).map_err(header_error)?;
    let last = last_index(lifetime);
    if endpoints[..4] != [0; 4] || endpoints[4..] != last.to_le_bytes() {
        return Err(invalid());
    }
    let node_bytes = node_size << lifetime.saturating_sub(level);
    if file.metadata().map_err(io_error)?.len() != (10 + node_bytes) as u64 {
        return Err(invalid());
    }
    let mut bytes = vec![0; 8 + node_bytes];
    bytes[..8].copy_from_slice(&endpoints);
    file.read_exact(&mut bytes[8..]).map_err(io_error)?;
    if file.read(&mut [0]).map_err(io_error)? != 0 {
        return Err(invalid());
    }
    Ok(Some((level, bytes)))
}

// The decoder admits lifetimes 0 through 32, including the singleton and full range.
fn last_index(lifetime: u8) -> u32 {
    ((1u64 << lifetime) - 1) as u32
}

pub(super) fn open(
    public_key: XmssPublicKey,
    path: &Path,
    definition: &SigningDefinition,
    deposit_chain_id: u64,
    allow_devnet_pruning: bool,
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
        .decrypt_with_pruning(
            password.as_bytes(),
            deposit_chain_id,
            PqRole::Validator,
            allow_devnet_pruning,
        )
        .map_err(Error::UnableToDecryptKeystore)?;
    if keystore.pubkey() != public_key.as_bytes() {
        return Err(Error::VotingPublicKeyMismatch {
            definition: Box::new(ValidatorPubkey::Xmss(public_key)),
            keystore: Box::new(ValidatorPubkey::Xmss((*keystore.pubkey()).into())),
        });
    }
    let xmss_lifetime = keystore.xmss_log_lifetime();
    let vrf_lifetime = keystore.vrf_log_lifetime().ok_or(Error::VrfRootMismatch)?;
    let seed = account.xmss_seed();
    if !XmssSecretKey::matches_key_parameter(&seed, public_key, last_index(xmss_lifetime)) {
        return Err(Error::XmssPublicParameterMismatch);
    }
    let vrf_root = keystore.vrf_root().ok_or(Error::VrfRootMismatch)?;
    let xmss_path = path.with_extension("xmsscache");
    let vrf_path = path.with_extension("vrfcache");
    let key = match read_cache(&xmss_path, xmss_lifetime, &[10, 13, 16], 20)? {
        Some((level, bytes)) => {
            XmssSecretKey::from_cache_bytes_at_level(&seed, public_key, level, &bytes)
                .ok_or_else(|| Error::InvalidTreeCache(xmss_path.clone()))?
        }
        None => {
            tracing::info!(path = ?xmss_path, "Generating XMSS tree from seed");
            let key = XmssSecretKey::from_seed_pruned(&seed, xmss_lifetime.into())
                .map_err(Error::XmssKeyGeneration)?;
            if key.public_key() != public_key {
                return Err(Error::XmssRootMismatch);
            }
            key
        }
    };
    let vrf_seed = account.vrf_seed();
    let vrf_key = match read_cache(
        &vrf_path,
        vrf_lifetime,
        &[vrf_lifetime.div_ceil(2)],
        VRF_VALUE_LEN,
    )? {
        // leanVRF verifies the root and opens both range endpoints with the derived seed.
        Some((_, bytes)) => VrfKey::from_cache_bytes(*vrf_seed, vrf_root, &bytes)
            .ok_or(Error::InvalidTreeCache(vrf_path))?,
        None => {
            tracing::info!(path = ?vrf_path, "Generating VRF tree from seed");
            let key = VrfKey::pruned(*vrf_seed, 0..=last_index(vrf_lifetime))
                .ok_or(Error::VrfRootMismatch)?;
            if key.root() != *vrf_root {
                return Err(Error::VrfRootMismatch);
            }
            key
        }
    };
    Ok((key, vrf_key, lockfile))
}

/// Load a validator's assigned keystore and public caches through the VC's normal checks
/// and return the authenticated VRF root for comparison with genesis.
pub fn verified_izar_vrf_root(
    pubkey: XmssPublicKey,
    path: &Path,
    definition: &SigningDefinition,
    deposit_chain_id: u64,
    allow_devnet_pruning: bool,
) -> Result<types::Bytes40, Error> {
    let (_, vrf, _lock) = open(
        pubkey,
        path,
        definition,
        deposit_chain_id,
        allow_devnet_pruning,
    )?;
    Ok(types::Bytes40::from(vrf.root()))
}
