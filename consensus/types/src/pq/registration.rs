use bls::PublicKeyBytes;
use context_deserialize::context_deserialize;
use serde::{Deserialize, Serialize};
use ssz_derive::{Decode, Encode};
use ssz_types::FixedVector;
use tree_hash_derive::TreeHash;
use typenum::U64;
use xmss::XmssPublicKey;

use crate::{
    core::{
        Address, Hash256,
        consts::pq::{PQ_CONSOLIDATION_PREFIX, XMSS_DEPOSIT_PREFIX},
    },
    fork::ForkName,
};

/// The 64 bytes of post-quantum material that a validator registers (the spec's `Bytes64`).
///
/// For a key registration this is the XMSS public key followed by the VRF root. For a
/// consolidation entry it is `PQ_CONSOLIDATION_PREFIX` followed by the BLS public key of the
/// validator to consolidate into.
pub type ValidatorPqData = FixedVector<u8, U64>;

/// A request, emitted by the validator predeploy contract, to register post-quantum material
/// for a validator (EIP-8483).
#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
#[derive(Debug, PartialEq, Eq, Hash, Clone, Serialize, Deserialize, Encode, Decode, TreeHash)]
#[context_deserialize(ForkName)]
pub struct ValidatorPqRegistrationRequest {
    #[serde(with = "serde_utils::address_hex")]
    pub source_address: Address,
    pub validator_pubkey: PublicKeyBytes,
    #[serde(with = "ssz_types::serde_utils::hex_fixed_vec")]
    pub pq_data: ValidatorPqData,
}

/// The post-quantum material registered for a validator, stored in the beacon state.
#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
#[derive(Debug, PartialEq, Eq, Hash, Clone, Serialize, Deserialize, Encode, Decode, TreeHash)]
#[context_deserialize(ForkName)]
pub struct ValidatorPqRegistration {
    #[serde(with = "serde_utils::quoted_u64")]
    pub validator_index: u64,
    #[serde(with = "ssz_types::serde_utils::hex_fixed_vec")]
    pub pq_data: ValidatorPqData,
}

/// The first 32 bytes of validator PQ material: the XMSS public key of a key registration.
pub fn pq_data_xmss_pubkey(pq_data: &ValidatorPqData) -> Option<XmssPublicKey> {
    let (pubkey, _) = pq_data.split_first_chunk::<32>()?;
    Some(XmssPublicKey::from(*pubkey))
}

/// The last 32 bytes of validator PQ material: the VRF root of a key registration.
pub fn pq_data_vrf_root(pq_data: &ValidatorPqData) -> Option<Hash256> {
    let (_, vrf_root) = pq_data.split_last_chunk::<32>()?;
    Some(Hash256::from(*vrf_root))
}

/// Whether validator PQ material names a validator to consolidate into instead of a key.
pub fn is_pq_consolidation_entry(pq_data: &ValidatorPqData) -> bool {
    pq_data.starts_with(&PQ_CONSOLIDATION_PREFIX)
}

/// The BLS public key that a consolidation entry names, its last 48 bytes.
pub fn pq_data_consolidation_target(pq_data: &ValidatorPqData) -> Option<PublicKeyBytes> {
    let (_, target) = pq_data.split_last_chunk::<48>()?;
    PublicKeyBytes::deserialize(target).ok()
}

/// The public key field of a deposit for a new validator with `xmss_pubkey`:
/// `XMSS_DEPOSIT_PREFIX` followed by the key. It is the name of that validator in the registry.
pub fn xmss_deposit_pubkey(xmss_pubkey: &XmssPublicKey) -> PublicKeyBytes {
    let mut bytes = [0; bls::PUBLIC_KEY_BYTES_LEN];
    let (prefix, key) = bytes.split_at_mut(XMSS_DEPOSIT_PREFIX.len());
    prefix.copy_from_slice(&XMSS_DEPOSIT_PREFIX);
    key.copy_from_slice(xmss_pubkey.as_bytes());
    PublicKeyBytes::deserialize(&bytes).unwrap_or_else(|_| PublicKeyBytes::empty())
}

/// The XMSS public key that the public key field of a deposit names, if the field starts with
/// `XMSS_DEPOSIT_PREFIX`. No compressed BLS public key does.
pub fn deposit_xmss_pubkey(pubkey: &PublicKeyBytes) -> Option<XmssPublicKey> {
    let bytes = pubkey.serialize();
    let key = bytes.strip_prefix(&XMSS_DEPOSIT_PREFIX)?;
    XmssPublicKey::from_bytes(key).ok()
}

impl ValidatorPqRegistration {
    /// The XMSS public key that the validator registered.
    pub fn xmss_pubkey(&self) -> Option<XmssPublicKey> {
        pq_data_xmss_pubkey(&self.pq_data)
    }

    /// The VRF root that the validator registered.
    pub fn vrf_root(&self) -> Option<Hash256> {
        pq_data_vrf_root(&self.pq_data)
    }

    /// Whether this registration is a consolidation entry rather than a key.
    pub fn is_consolidation_entry(&self) -> bool {
        is_pq_consolidation_entry(&self.pq_data)
    }
}

/// A request, emitted by the builder predeploy contract, to register post-quantum material for
/// a builder (EIP-8483). A builder registers only a public key, since it has no RANDAO duty.
#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
#[derive(Debug, PartialEq, Eq, Hash, Clone, Serialize, Deserialize, Encode, Decode, TreeHash)]
#[context_deserialize(ForkName)]
pub struct BuilderPqRegistrationRequest {
    #[serde(with = "serde_utils::address_hex")]
    pub source_address: Address,
    pub builder_pubkey: PublicKeyBytes,
    pub pq_data: Hash256,
}

/// The post-quantum material registered for a builder, stored in the beacon state.
///
/// Keyed by public key rather than index, because a builder index is reused once its builder
/// has withdrawn.
#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
#[derive(Debug, PartialEq, Eq, Hash, Clone, Serialize, Deserialize, Encode, Decode, TreeHash)]
#[context_deserialize(ForkName)]
pub struct BuilderPqRegistration {
    pub builder_pubkey: PublicKeyBytes,
    pub pq_data: Hash256,
}

impl BuilderPqRegistration {
    /// The XMSS public key that the builder registered.
    pub fn xmss_pubkey(&self) -> XmssPublicKey {
        XmssPublicKey::from(self.pq_data.0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    mod validator_pq_registration_request {
        use super::*;
        ssz_and_tree_hash_tests!(ValidatorPqRegistrationRequest);
    }
    mod validator_pq_registration {
        use super::*;
        ssz_and_tree_hash_tests!(ValidatorPqRegistration);
    }
    mod builder_pq_registration_request {
        use super::*;
        ssz_and_tree_hash_tests!(BuilderPqRegistrationRequest);
    }
    mod builder_pq_registration {
        use super::*;
        ssz_and_tree_hash_tests!(BuilderPqRegistration);
    }

    #[test]
    fn request_sizes_match_the_predeploy_records() {
        use ssz::Encode;
        assert_eq!(
            <ValidatorPqRegistrationRequest as Encode>::ssz_fixed_len(),
            132
        );
        assert_eq!(
            <BuilderPqRegistrationRequest as Encode>::ssz_fixed_len(),
            100
        );
    }

    #[test]
    fn deposit_pubkey_round_trip() {
        let xmss_pubkey = XmssPublicKey::from([0x44; 32]);
        let deposit_pubkey = xmss_deposit_pubkey(&xmss_pubkey);
        assert_eq!(&deposit_pubkey.serialize()[..16], &[0; 16]);
        assert_eq!(deposit_xmss_pubkey(&deposit_pubkey), Some(xmss_pubkey));
        // A compressed BLS public key has the top bit of its first byte set.
        let bls_pubkey = PublicKeyBytes::deserialize(&[0x80; 48]).unwrap();
        assert_eq!(deposit_xmss_pubkey(&bls_pubkey), None);
    }

    #[test]
    fn pq_data_halves() {
        let mut bytes = vec![0x11; 32];
        bytes.extend_from_slice(&[0x22; 32]);
        let registration = ValidatorPqRegistration {
            validator_index: 7,
            pq_data: ValidatorPqData::new(bytes).unwrap(),
        };
        assert_eq!(
            registration.xmss_pubkey(),
            Some(XmssPublicKey::from([0x11; 32]))
        );
        assert_eq!(registration.vrf_root(), Some(Hash256::repeat_byte(0x22)));
        assert!(!registration.is_consolidation_entry());

        let mut bytes = vec![0; 16];
        bytes.extend_from_slice(&[0x33; 48]);
        let pq_data = ValidatorPqData::new(bytes).unwrap();
        assert!(is_pq_consolidation_entry(&pq_data));
        assert_eq!(
            pq_data_consolidation_target(&pq_data),
            Some(PublicKeyBytes::deserialize(&[0x33; 48]).unwrap())
        );
    }
}
