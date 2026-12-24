use crate::core::consts::pq::XMSS_DEPOSIT_PREFIX;
use bls::PublicKeyBytes;
use xmss::{XMSS_PUBLIC_KEY_BYTES_LEN, XmssPublicKey};

const _: () =
    assert!(XMSS_DEPOSIT_PREFIX.len() + XMSS_PUBLIC_KEY_BYTES_LEN == bls::PUBLIC_KEY_BYTES_LEN);

/// The 48-byte name of the validator or builder with `xmss_pubkey`: `XMSS_DEPOSIT_PREFIX`
/// followed by the key. It is the public key field of its deposits and of the requests that
/// name it, and what `Validator::pubkey` and `Builder::pubkey` hold from Izar on.
pub fn xmss_deposit_pubkey(xmss_pubkey: &XmssPublicKey) -> PublicKeyBytes {
    let mut bytes = [0; bls::PUBLIC_KEY_BYTES_LEN];
    let (prefix, key) = bytes.split_at_mut(XMSS_DEPOSIT_PREFIX.len());
    prefix.copy_from_slice(&XMSS_DEPOSIT_PREFIX);
    key.copy_from_slice(xmss_pubkey.as_bytes());
    PublicKeyBytes::deserialize(&bytes).unwrap_or_else(|_| PublicKeyBytes::empty())
}

/// The last 40 bytes of `pubkey`: the XMSS public key that it names if it starts with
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

/// Deposit keys of legacy BLS records commit to both the public key and credentials.
/// An XMSS deposit already contains the key, following its eight-byte prefix.
pub fn compute_deposit_pubkey(
    pubkey: &PublicKeyBytes,
    credentials: &crate::Hash256,
) -> XmssPublicKey {
    if let Some(key) = deposit_xmss_pubkey(pubkey) {
        return key;
    }
    let mut preimage = [0; 81];
    preimage[..48].copy_from_slice(&pubkey.serialize());
    preimage[48..80].copy_from_slice(credentials.as_slice());
    preimage[80] = LEGACY_DEPOSIT_PUBKEY_DOMAIN;
    XmssPublicKey::from(padded_digest(&preimage))
}

/// A pending legacy deposit uses a derived VRF root. A new deposit supplies
/// the root in the first 40 bytes of its signature field.
pub fn compute_deposit_vrf_root(
    pubkey: &PublicKeyBytes,
    signature: &bls::SignatureBytes,
) -> super::VrfRoot {
    if is_legacy_pubkey(pubkey) {
        let mut preimage = [0; 49];
        preimage[..48].copy_from_slice(&pubkey.serialize());
        preimage[48] = LEGACY_VRF_ROOT_DOMAIN;
        super::VrfRoot::from(padded_digest(&preimage))
    } else {
        super::VrfRoot::from_slice(&signature.serialize()[..40])
    }
}

const LEGACY_VRF_ROOT_DOMAIN: u8 = 1;
const LEGACY_DEPOSIT_PUBKEY_DOMAIN: u8 = 2;

fn padded_digest(preimage: &[u8]) -> [u8; 40] {
    let mut bytes = [0; 40];
    bytes[..32].copy_from_slice(alloy_primitives::keccak256(preimage).as_slice());
    bytes
}
