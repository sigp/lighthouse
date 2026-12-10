//! The post-quantum key material of interop validators: an XMSS key and a VRF tree for each,
//! derived from the BLS secret key of the validator.
//!
//! A validator on a real network takes both seeds from its ERC-8517 account seed, see
//! `eth2_keystore::pq`. This derivation is for interop genesis states and test harnesses, which
//! start from BLS keypairs.

use bls::{Keypair, PublicKeyBytes, SecretKey};
use ethereum_hashing::hash32_concat;
use rayon::prelude::*;
use std::collections::HashMap;
use std::sync::{Arc, LazyLock, Mutex};
use types::{Hash256, ValidatorPqData, VrfTree, XmssPublicKey};
use xmss::XmssSecretKey;
use zeroize::Zeroizing;

/// The depth of the populated part of the VRF tree of an interop validator: it can propose in
/// the first `2^14` slots.
pub const INTEROP_VRF_TREE_DEPTH: usize = 14;

/// The XMSS seed of an interop validator, `sha256("leanxmss-seed" || bls_secret_key)`.
pub fn interop_xmss_seed(key: &SecretKey) -> Zeroizing<[u8; 32]> {
    Zeroizing::new(hash32_concat(b"leanxmss-seed", key.serialize().as_bytes()))
}

/// The VRF seed of an interop validator, `sha256("vrf-seed" || bls_secret_key)`.
pub fn interop_vrf_seed(key: &SecretKey) -> Zeroizing<[u8; 32]> {
    Zeroizing::new(hash32_concat(b"vrf-seed", key.serialize().as_bytes()))
}

/// The post-quantum keys of a validator: its XMSS key, which signs, and its VRF tree, which
/// gives its RANDAO reveals.
pub struct PqKeys {
    pub xmss: XmssSecretKey,
    pub vrf: VrfTree,
}

impl PqKeys {
    /// Expands the seeds. This is expensive: see `XmssSecretKey::from_seed` and `VrfTree::new`.
    pub fn from_seeds(xmss_seed: &[u8; 32], vrf_seed: &[u8; 32], vrf_tree_depth: usize) -> Self {
        Self {
            xmss: XmssSecretKey::from_seed(xmss_seed),
            vrf: VrfTree::new(vrf_seed, vrf_tree_depth),
        }
    }

    /// The keys of the interop validator with the BLS secret key `key`.
    pub fn interop(key: &SecretKey, vrf_tree_depth: usize) -> Self {
        Self::from_seeds(
            &interop_xmss_seed(key),
            &interop_vrf_seed(key),
            vrf_tree_depth,
        )
    }

    pub fn xmss_pubkey(&self) -> XmssPublicKey {
        self.xmss.public_key()
    }

    pub fn vrf_root(&self) -> Hash256 {
        self.vrf.root()
    }

    /// The material that the validator registers: its XMSS public key followed by its VRF
    /// root.
    pub fn pq_data(&self) -> Result<ValidatorPqData, String> {
        let mut bytes = self.xmss_pubkey().as_bytes().to_vec();
        bytes.extend_from_slice(self.vrf_root().as_slice());
        ValidatorPqData::new(bytes).map_err(|e| format!("Invalid PQ data length: {e:?}"))
    }
}

type InteropKeyCache = Mutex<HashMap<(PublicKeyBytes, usize), Arc<PqKeys>>>;

/// The interop keys expanded so far in this process, by BLS public key and VRF tree depth.
/// Expanding an XMSS key takes around a second, and a genesis state and the signers of its
/// validators need the same keys.
static INTEROP_KEYS: LazyLock<InteropKeyCache> = LazyLock::new(|| Mutex::new(HashMap::new()));

/// The post-quantum keys of the interop validators with `keypairs`, in the same order.
///
/// Keys that this process has not expanded yet are expanded in parallel.
pub fn interop_pq_keys(keypairs: &[Keypair], vrf_tree_depth: usize) -> Vec<Arc<PqKeys>> {
    let cache_key = |keypair: &Keypair| (PublicKeyBytes::from(&keypair.pk), vrf_tree_depth);
    let cached = |keypair: &Keypair| {
        INTEROP_KEYS
            .lock()
            .ok()
            .and_then(|keys| keys.get(&cache_key(keypair)).cloned())
    };

    keypairs
        .par_iter()
        .map(|keypair| {
            if let Some(keys) = cached(keypair) {
                return keys;
            }
            let keys = Arc::new(PqKeys::interop(&keypair.sk, vrf_tree_depth));
            if let Ok(mut cache) = INTEROP_KEYS.lock() {
                cache
                    .entry(cache_key(keypair))
                    .or_insert_with(|| keys.clone())
                    .clone()
            } else {
                keys
            }
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use types::{Slot, is_valid_vrf_proof, test_utils::generate_deterministic_keypairs};

    #[test]
    fn interop_keys_are_deterministic_and_cached() {
        let keypairs = generate_deterministic_keypairs(2);
        let depth = 4;
        let keys = interop_pq_keys(&keypairs, depth);
        assert_eq!(keys.len(), 2);
        assert_ne!(keys[0].xmss_pubkey(), keys[1].xmss_pubkey());
        assert_ne!(keys[0].vrf_root(), keys[1].vrf_root());

        // The same keys again, without expanding them.
        let again = interop_pq_keys(&keypairs, depth);
        assert!(Arc::ptr_eq(&keys[0], &again[0]));
        assert!(Arc::ptr_eq(&keys[1], &again[1]));

        let expanded = PqKeys::interop(&keypairs[0].sk, depth);
        assert_eq!(expanded.xmss_pubkey(), keys[0].xmss_pubkey());
        assert_eq!(expanded.vrf_root(), keys[0].vrf_root());

        let pq_data = keys[0].pq_data().unwrap();
        assert_eq!(&pq_data[..32], keys[0].xmss_pubkey().as_bytes());
        assert_eq!(&pq_data[32..], keys[0].vrf_root().as_slice());

        let slot = Slot::new(5);
        let proof = keys[0].vrf.proof(slot).unwrap();
        assert!(is_valid_vrf_proof(&proof, slot, keys[0].vrf_root()));
        assert!(keys[0].vrf.proof(Slot::new(1 << depth)).is_none());
    }
}
