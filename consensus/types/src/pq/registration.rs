use bls::{PublicKeyBytes, SignatureBytes};
use context_deserialize::context_deserialize;
use serde::{Deserialize, Serialize};
use ssz_derive::{Decode, Encode};
use ssz_types::FixedVector;
use tree_hash_derive::TreeHash;
use typenum::U72;
use xmss::{XMSS_PUBLIC_KEY_BYTES_LEN, XmssPublicKey};

use crate::{
    core::{
        Address, Bytes36, Hash256,
        consts::pq::{
            LEGACY_DEPOSIT_PUBKEY_DOMAIN, LEGACY_VRF_ROOT_DOMAIN, LEGACY_XMSS_PUBKEY_DOMAIN,
            PQ_CONSOLIDATION_PREFIX, XMSS_DEPOSIT_PREFIX,
        },
    },
    fork::ForkName,
    pq::{VrfRoot, shake256},
};

const _: () =
    assert!(XMSS_DEPOSIT_PREFIX.len() + XMSS_PUBLIC_KEY_BYTES_LEN == bls::PUBLIC_KEY_BYTES_LEN);

/// The 72 bytes of post-quantum material that a validator registers (the spec's `Bytes72`).
///
/// For a key registration this is the XMSS public key followed by the VRF root. For a
/// consolidation entry it is `PQ_CONSOLIDATION_PREFIX` followed by the BLS public key of the
/// validator to consolidate into.
pub type ValidatorPqData = FixedVector<u8, U72>;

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

/// The post-quantum material registered for a validator (EIP-8483).
#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
#[derive(Debug, PartialEq, Eq, Hash, Clone, Serialize, Deserialize, Encode, Decode, TreeHash)]
#[context_deserialize(ForkName)]
pub struct ValidatorPqRegistration {
    #[serde(with = "serde_utils::quoted_u64")]
    pub validator_index: u64,
    #[serde(with = "ssz_types::serde_utils::hex_fixed_vec")]
    pub pq_data: ValidatorPqData,
}

/// The first 36 bytes of validator PQ material: the XMSS public key of a key registration.
pub fn pq_data_xmss_pubkey(pq_data: &ValidatorPqData) -> Option<XmssPublicKey> {
    let (pubkey, _) = pq_data.split_first_chunk::<XMSS_PUBLIC_KEY_BYTES_LEN>()?;
    Some(XmssPublicKey::from(*pubkey))
}

/// The last 36 bytes of validator PQ material: the VRF root of a key registration.
pub fn pq_data_vrf_root(pq_data: &ValidatorPqData) -> Option<VrfRoot> {
    let (_, vrf_root) = pq_data.split_last_chunk::<36>()?;
    Some(VrfRoot::from(*vrf_root))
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

/// The 48-byte name of the validator or builder with `xmss_pubkey`: `XMSS_DEPOSIT_PREFIX`
/// followed by the key. It is the public key field of its deposits and of the requests that
/// name it, and what `Validator::pubkey` and `Builder::pubkey` hold from Pq on.
pub fn xmss_deposit_pubkey(xmss_pubkey: &XmssPublicKey) -> PublicKeyBytes {
    let mut bytes = [0; bls::PUBLIC_KEY_BYTES_LEN];
    let (prefix, key) = bytes.split_at_mut(XMSS_DEPOSIT_PREFIX.len());
    prefix.copy_from_slice(&XMSS_DEPOSIT_PREFIX);
    key.copy_from_slice(xmss_pubkey.as_bytes());
    PublicKeyBytes::deserialize(&bytes).unwrap_or_else(|_| PublicKeyBytes::empty())
}

/// The last 36 bytes of `pubkey`: the XMSS public key that it names if it starts with
/// `XMSS_DEPOSIT_PREFIX`.
pub fn pubkey_xmss_bytes(pubkey: &PublicKeyBytes) -> XmssPublicKey {
    let bytes = pubkey.serialize();
    bytes
        .split_last_chunk::<XMSS_PUBLIC_KEY_BYTES_LEN>()
        .map(|(_, key)| XmssPublicKey::from(*key))
        .unwrap_or_else(XmssPublicKey::empty)
}

/// Whether `pubkey` is a BLS public key rather than the name of an XMSS public key (the spec's
/// `is_legacy_pubkey`). No compressed BLS public key starts with `XMSS_DEPOSIT_PREFIX`.
pub fn is_legacy_pubkey(pubkey: &PublicKeyBytes) -> bool {
    !pubkey.serialize().starts_with(&XMSS_DEPOSIT_PREFIX)
}

/// The XMSS public key that `pubkey` names, if `pubkey` is `XMSS_DEPOSIT_PREFIX` followed by
/// a key rather than a BLS public key.
pub fn deposit_xmss_pubkey(pubkey: &PublicKeyBytes) -> Option<XmssPublicKey> {
    (!is_legacy_pubkey(pubkey)).then(|| pubkey_xmss_bytes(pubkey))
}

/// The XMSS public key derived from the BLS public key `pubkey` (the spec's
/// `compute_legacy_xmss_pubkey`). No signature verifies against it.
pub fn compute_legacy_xmss_pubkey(pubkey: &PublicKeyBytes) -> XmssPublicKey {
    let derived = shake256(&[&pubkey.serialize(), &[LEGACY_XMSS_PUBKEY_DOMAIN]]);
    XmssPublicKey::from(derived.0)
}

/// The VRF root derived from the BLS public key `pubkey` (the spec's
/// `compute_legacy_vrf_root`). No VRF proof verifies against it.
pub fn compute_legacy_vrf_root(pubkey: &PublicKeyBytes) -> VrfRoot {
    shake256(&[&pubkey.serialize(), &[LEGACY_VRF_ROOT_DOMAIN]])
}

/// The XMSS public key that a builder deposit naming `pubkey` is for (the spec's
/// `compute_deposit_pubkey`): the key that `pubkey` names, or the legacy key of a BLS public
/// key.
pub fn compute_deposit_pubkey(pubkey: &PublicKeyBytes) -> XmssPublicKey {
    deposit_xmss_pubkey(pubkey).unwrap_or_else(|| compute_legacy_xmss_pubkey(pubkey))
}

/// The XMSS public key that a validator deposit naming `pubkey` with `withdrawal_credentials`
/// is for (the spec's `compute_validator_deposit_pubkey`): the key that `pubkey` names, or a
/// key derived from a BLS public key and the withdrawal credentials.
///
/// A key derived from the BLS public key alone could be taken by an earlier deposit with
/// other withdrawal credentials, which the deposit would then top up.
pub fn compute_validator_deposit_pubkey(
    pubkey: &PublicKeyBytes,
    withdrawal_credentials: &Hash256,
) -> XmssPublicKey {
    deposit_xmss_pubkey(pubkey).unwrap_or_else(|| {
        let derived = shake256(&[
            &pubkey.serialize(),
            withdrawal_credentials.as_slice(),
            &[LEGACY_DEPOSIT_PUBKEY_DOMAIN],
        ]);
        XmssPublicKey::from(derived.0)
    })
}

/// The VRF root of the validator that a deposit with `pubkey` and `signature` creates (the
/// spec's `compute_deposit_vrf_root`): the first 36 bytes of the signature field, or the
/// legacy VRF root of a BLS public key.
pub fn compute_deposit_vrf_root(pubkey: &PublicKeyBytes, signature: &SignatureBytes) -> VrfRoot {
    if is_legacy_pubkey(pubkey) {
        return compute_legacy_vrf_root(pubkey);
    }
    signature
        .serialize()
        .split_first_chunk::<36>()
        .map(|(vrf_root, _)| VrfRoot::from(*vrf_root))
        .unwrap_or_default()
}

/// The signature field of a deposit that creates a validator with `vrf_root`: the root
/// followed by zero bytes.
pub fn vrf_root_deposit_signature(vrf_root: &VrfRoot) -> SignatureBytes {
    let mut bytes = [0; bls::SIGNATURE_BYTES_LEN];
    if let Some((root, _)) = bytes.split_first_chunk_mut::<36>() {
        *root = vrf_root.0;
    }
    SignatureBytes::deserialize(&bytes).unwrap_or_else(|_| SignatureBytes::empty())
}

impl ValidatorPqRegistration {
    /// The XMSS public key that the validator registered.
    pub fn xmss_pubkey(&self) -> Option<XmssPublicKey> {
        pq_data_xmss_pubkey(&self.pq_data)
    }

    /// The VRF root that the validator registered.
    pub fn vrf_root(&self) -> Option<VrfRoot> {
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
    pub pq_data: Bytes36,
}

/// The post-quantum material registered for a builder (EIP-8483).
///
/// Keyed by public key rather than index, because a builder index is reused once its builder
/// has withdrawn.
#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
#[derive(Debug, PartialEq, Eq, Hash, Clone, Serialize, Deserialize, Encode, Decode, TreeHash)]
#[context_deserialize(ForkName)]
pub struct BuilderPqRegistration {
    pub builder_pubkey: PublicKeyBytes,
    pub pq_data: Bytes36,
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
            140
        );
        assert_eq!(
            <BuilderPqRegistrationRequest as Encode>::ssz_fixed_len(),
            104
        );
    }

    #[test]
    fn deposit_pubkey_round_trip() {
        let xmss_pubkey = XmssPublicKey::from([0x44; 36]);
        let deposit_pubkey = xmss_deposit_pubkey(&xmss_pubkey);
        assert_eq!(&deposit_pubkey.serialize()[..12], &[0; 12]);
        assert_eq!(&deposit_pubkey.serialize()[12..], &[0x44; 36]);
        assert!(!is_legacy_pubkey(&deposit_pubkey));
        assert_eq!(deposit_xmss_pubkey(&deposit_pubkey), Some(xmss_pubkey));
        assert_eq!(compute_deposit_pubkey(&deposit_pubkey), xmss_pubkey);
        assert_eq!(
            compute_validator_deposit_pubkey(&deposit_pubkey, &Hash256::repeat_byte(0x01)),
            xmss_pubkey
        );
        assert_eq!(pubkey_xmss_bytes(&deposit_pubkey), xmss_pubkey);

        // A compressed BLS public key has the top bit of its first byte set.
        let bls_pubkey = PublicKeyBytes::deserialize(&[0x80; 48]).unwrap();
        assert!(is_legacy_pubkey(&bls_pubkey));
        assert_eq!(deposit_xmss_pubkey(&bls_pubkey), None);
        assert_eq!(
            compute_deposit_pubkey(&bls_pubkey),
            compute_legacy_xmss_pubkey(&bls_pubkey)
        );
    }

    #[test]
    fn legacy_keys_are_shake256_of_the_bls_key_and_a_domain_byte() {
        let bls_pubkey = PublicKeyBytes::deserialize(&[0x80; 48]).unwrap();
        let mut preimage = vec![0x80; 48];
        preimage.push(0x00);
        assert_eq!(
            compute_legacy_xmss_pubkey(&bls_pubkey).as_bytes(),
            &shake256(&[&preimage]).0
        );
        preimage[48] = 0x01;
        assert_eq!(compute_legacy_vrf_root(&bls_pubkey), shake256(&[&preimage]));
        assert_ne!(
            compute_legacy_xmss_pubkey(&bls_pubkey).as_bytes(),
            &compute_legacy_vrf_root(&bls_pubkey).0
        );
    }

    #[test]
    fn legacy_validator_deposit_key_is_bound_to_the_withdrawal_credentials() {
        let bls_pubkey = PublicKeyBytes::deserialize(&[0x80; 48]).unwrap();
        let withdrawal_credentials = Hash256::repeat_byte(0x01);
        let mut preimage = vec![0x80; 48];
        preimage.extend_from_slice(&[0x01; 32]);
        preimage.push(0x02);
        let deposit_pubkey = compute_validator_deposit_pubkey(&bls_pubkey, &withdrawal_credentials);
        assert_eq!(deposit_pubkey.as_bytes(), &shake256(&[&preimage]).0);
        assert_ne!(deposit_pubkey, compute_legacy_xmss_pubkey(&bls_pubkey));
        assert_ne!(
            deposit_pubkey,
            compute_validator_deposit_pubkey(&bls_pubkey, &Hash256::repeat_byte(0x02))
        );
    }

    #[test]
    fn deposit_vrf_root_is_the_start_of_the_signature_field() {
        let vrf_root = VrfRoot::repeat_byte(0x55);
        let signature = vrf_root_deposit_signature(&vrf_root);
        assert_eq!(&signature.serialize()[..36], &[0x55; 36]);
        assert_eq!(&signature.serialize()[36..], &[0; 60]);

        let xmss_named = xmss_deposit_pubkey(&XmssPublicKey::from([0x44; 36]));
        assert_eq!(compute_deposit_vrf_root(&xmss_named, &signature), vrf_root);

        // A deposit that names a BLS public key gets the legacy VRF root.
        let bls_pubkey = PublicKeyBytes::deserialize(&[0x80; 48]).unwrap();
        assert_eq!(
            compute_deposit_vrf_root(&bls_pubkey, &signature),
            compute_legacy_vrf_root(&bls_pubkey)
        );
    }

    #[test]
    fn pq_data_halves() {
        let mut bytes = vec![0x11; 36];
        bytes.extend_from_slice(&[0x22; 36]);
        let registration = ValidatorPqRegistration {
            validator_index: 7,
            pq_data: ValidatorPqData::new(bytes).unwrap(),
        };
        assert_eq!(
            registration.xmss_pubkey(),
            Some(XmssPublicKey::from([0x11; 36]))
        );
        assert_eq!(registration.vrf_root(), Some(VrfRoot::repeat_byte(0x22)));
        assert!(!registration.is_consolidation_entry());

        let mut bytes = vec![0; 24];
        bytes.extend_from_slice(&[0x33; 48]);
        let pq_data = ValidatorPqData::new(bytes).unwrap();
        assert!(is_pq_consolidation_entry(&pq_data));
        assert_eq!(
            pq_data_consolidation_target(&pq_data),
            Some(PublicKeyBytes::deserialize(&[0x33; 48]).unwrap())
        );
    }
}
