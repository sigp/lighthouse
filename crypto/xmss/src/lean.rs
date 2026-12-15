//! The leanXMSS signer and verifier from the pinned leanVM revision.

use crate::{
    Error, LeafIndex, XMSS_MESSAGE_BYTES_LEN, XMSS_PUBLIC_KEY_BYTES_LEN, XMSS_SECRET_KEY_BYTES_LEN,
    XMSS_SIGNATURE_BYTES_LEN,
};
use lean_xmss::{LeanXmssExpandedSecretKey, LeanXmssPublicKey, LeanXmssSignature};
use std::ops::RangeInclusive;
use std::panic::{AssertUnwindSafe, catch_unwind};

const _: () = assert!(lean_xmss::PUB_KEY_SIZE == XMSS_PUBLIC_KEY_BYTES_LEN);
const _: () = assert!(lean_xmss::SIG_SIZE == XMSS_SIGNATURE_BYTES_LEN);
const _: () = assert!(lean_xmss::SECRET_KEY_LEN == XMSS_SECRET_KEY_BYTES_LEN);
const _: () = assert!(lean_xmss::MESSAGE_LEN == XMSS_MESSAGE_BYTES_LEN);
const _: () = assert!(size_of::<lean_xmss::LeafIndex>() == size_of::<LeafIndex>());

/// The upper levels of the Merkle tree over the key's leaves. The lower levels are recomputed
/// for every signature.
pub(crate) struct ExpandedKey(LeanXmssExpandedSecretKey);

/// Builds the tree over the one-time keys of `leaf_indices`. `None` for an empty range.
pub(crate) fn key_gen(
    seed: &[u8; XMSS_SECRET_KEY_BYTES_LEN],
    leaf_indices: RangeInclusive<LeafIndex>,
) -> Option<(ExpandedKey, [u8; XMSS_PUBLIC_KEY_BYTES_LEN])> {
    let secret_key = LeanXmssExpandedSecretKey::pruned(seed, leaf_indices)?;
    let public_key = secret_key.public_key().to_bytes();
    Some((ExpandedKey(secret_key), public_key))
}

pub(crate) fn from_cache_bytes(
    seed: &[u8; XMSS_SECRET_KEY_BYTES_LEN],
    public_key: &[u8; XMSS_PUBLIC_KEY_BYTES_LEN],
    bytes: &[u8],
) -> Option<(ExpandedKey, RangeInclusive<LeafIndex>)> {
    let secret_key = LeanXmssExpandedSecretKey::from_cache_bytes(
        seed,
        &LeanXmssPublicKey::from_bytes(public_key),
        bytes,
    )?;
    let leaf_indices = secret_key.leaf_indices();
    Some((ExpandedKey(secret_key), leaf_indices))
}

pub(crate) fn cache_to_bytes(
    key: &ExpandedKey,
    _leaf_indices: &RangeInclusive<LeafIndex>,
) -> Vec<u8> {
    key.0.cache_to_bytes()
}

/// Signs at `leaf_index`, which the caller has checked to be one of the key's leaves.
pub(crate) fn sign(
    key: &ExpandedKey,
    _public_key: &[u8; XMSS_PUBLIC_KEY_BYTES_LEN],
    message: &[u8; XMSS_MESSAGE_BYTES_LEN],
    leaf_index: LeafIndex,
) -> Result<[u8; XMSS_SIGNATURE_BYTES_LEN], Error> {
    // Upstream panics rather than returning an error: for a leaf outside the key's range, which
    // the caller has excluded, and when no randomizer gives an admissible encoding, which has
    // negligible probability. Contain it.
    catch_unwind(AssertUnwindSafe(|| {
        lean_xmss::sign(&key.0, message, leaf_index).to_bytes()
    }))
    .map_err(|_| Error::SigningFailed)
}

/// Whether `signature` is valid for `message` at the leaf index it embeds.
pub(crate) fn verify(
    public_key: &[u8; XMSS_PUBLIC_KEY_BYTES_LEN],
    message: &[u8; XMSS_MESSAGE_BYTES_LEN],
    signature: &[u8; XMSS_SIGNATURE_BYTES_LEN],
) -> bool {
    lean_xmss::verify(
        &LeanXmssPublicKey::from_bytes(public_key),
        message,
        &LeanXmssSignature::from_bytes(signature),
    )
}
