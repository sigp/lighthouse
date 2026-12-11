//! An insecure stand-in for leanXMSS, for tests and debug builds: anyone can "sign" for any
//! public key, but a signature is only accepted for the key, leaf index and message it was
//! made for, so logic errors (wrong key, wrong leaf, wrong message) are still caught.
//!
//! As with the real scheme, the public key depends on the leaves of the key.
//!
//! - public key: `digest || sha256(digest)[..4]`, with
//!   `digest = sha256("lighthouse-fake-xmss-pk" || seed || first leaf (u32 LE) || last leaf (u32 LE))`
//! - signature: `leaf_index (u32 LE) || sha256(public key || leaf_index (u32 LE) || message)`,
//!   zero-padded to the real signature length
//! - cache: `first leaf (u32 LE) || last leaf (u32 LE)`, there being no tree to store

use crate::{
    Error, LEAF_INDEX_BYTES_LEN, LeafIndex, XMSS_MESSAGE_BYTES_LEN, XMSS_PUBLIC_KEY_BYTES_LEN,
    XMSS_SECRET_KEY_BYTES_LEN, XMSS_SIGNATURE_BYTES_LEN,
};
use ethereum_hashing::{HASH_LEN, hash_fixed};
use std::ops::RangeInclusive;

const PUBLIC_KEY_DOMAIN: &[u8] = b"lighthouse-fake-xmss-pk";

pub(crate) struct ExpandedKey;

/// The two ends of `leaf_indices`, as the cache and the public key preimage hold them.
fn range_bytes(leaf_indices: &RangeInclusive<LeafIndex>) -> Vec<u8> {
    [
        leaf_indices.start().to_le_bytes(),
        leaf_indices.end().to_le_bytes(),
    ]
    .concat()
}

pub(crate) fn key_gen(
    seed: &[u8; XMSS_SECRET_KEY_BYTES_LEN],
    leaf_indices: RangeInclusive<LeafIndex>,
) -> Option<(ExpandedKey, [u8; XMSS_PUBLIC_KEY_BYTES_LEN])> {
    if leaf_indices.is_empty() {
        return None;
    }
    let mut preimage = PUBLIC_KEY_DOMAIN.to_vec();
    preimage.extend_from_slice(seed);
    preimage.extend_from_slice(&range_bytes(&leaf_indices));
    let digest: [u8; HASH_LEN] = hash_fixed(&preimage);
    let tail: [u8; HASH_LEN] = hash_fixed(&digest);

    let mut public_key = [0; XMSS_PUBLIC_KEY_BYTES_LEN];
    for (byte, source) in public_key.iter_mut().zip(digest.iter().chain(&tail)) {
        *byte = *source;
    }
    Some((ExpandedKey, public_key))
}

pub(crate) fn from_cache_bytes(
    seed: &[u8; XMSS_SECRET_KEY_BYTES_LEN],
    public_key: &[u8; XMSS_PUBLIC_KEY_BYTES_LEN],
    bytes: &[u8],
) -> Option<(ExpandedKey, RangeInclusive<LeafIndex>)> {
    let (first, rest) = bytes.split_first_chunk()?;
    let (last, []) = rest.split_first_chunk()? else {
        return None;
    };
    let leaf_indices = LeafIndex::from_le_bytes(*first)..=LeafIndex::from_le_bytes(*last);
    let (key, derived_public_key) = key_gen(seed, leaf_indices.clone())?;
    (derived_public_key == *public_key).then_some((key, leaf_indices))
}

pub(crate) fn cache_to_bytes(
    _key: &ExpandedKey,
    leaf_indices: &RangeInclusive<LeafIndex>,
) -> Vec<u8> {
    range_bytes(leaf_indices)
}

fn fake_signature(
    public_key: &[u8; XMSS_PUBLIC_KEY_BYTES_LEN],
    message: &[u8; XMSS_MESSAGE_BYTES_LEN],
    leaf_index: LeafIndex,
) -> [u8; XMSS_SIGNATURE_BYTES_LEN] {
    let leaf_bytes = leaf_index.to_le_bytes();
    let mut preimage = Vec::with_capacity(
        XMSS_PUBLIC_KEY_BYTES_LEN + LEAF_INDEX_BYTES_LEN + XMSS_MESSAGE_BYTES_LEN,
    );
    preimage.extend_from_slice(public_key);
    preimage.extend_from_slice(&leaf_bytes);
    preimage.extend_from_slice(message);
    let digest: [u8; HASH_LEN] = hash_fixed(&preimage);

    let mut signature = [0; XMSS_SIGNATURE_BYTES_LEN];
    let (leaf, rest) = signature.split_at_mut(LEAF_INDEX_BYTES_LEN);
    leaf.copy_from_slice(&leaf_bytes);
    if let Some(slot) = rest.get_mut(..HASH_LEN) {
        slot.copy_from_slice(&digest);
    }
    signature
}

pub(crate) fn sign(
    _key: &ExpandedKey,
    public_key: &[u8; XMSS_PUBLIC_KEY_BYTES_LEN],
    message: &[u8; XMSS_MESSAGE_BYTES_LEN],
    leaf_index: LeafIndex,
) -> Result<[u8; XMSS_SIGNATURE_BYTES_LEN], Error> {
    Ok(fake_signature(public_key, message, leaf_index))
}

/// Whether `signature` is the fake signature of `message` at the leaf index it embeds.
pub(crate) fn verify(
    public_key: &[u8; XMSS_PUBLIC_KEY_BYTES_LEN],
    message: &[u8; XMSS_MESSAGE_BYTES_LEN],
    signature: &[u8; XMSS_SIGNATURE_BYTES_LEN],
) -> bool {
    let Some(leaf_bytes) = signature.first_chunk::<LEAF_INDEX_BYTES_LEN>() else {
        return false;
    };
    let leaf_index = LeafIndex::from_le_bytes(*leaf_bytes);
    fake_signature(public_key, message, leaf_index) == *signature
}
