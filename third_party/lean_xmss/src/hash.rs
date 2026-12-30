//! The tweakable hash [`th`], `Th(P, A, x) = Truncate_n(H(P | A | x))`, `H` Keccak-256 ([`keccak256::hash`]), `A`
//! FIPS 205's 22-byte compressed address at layer 0 and tree 0 ([`adrs`]) and `x` the values concatenated, no padding:
//! value `k` of `x` starts at byte `42 + n k`.
//!
//! The secrets are SHAKE256, a function other than Keccak-256, of `P | A | S`, `S` the key's seed: one call per
//! one-time key (type `WOTS_PRF`) and per surrogate node (type `SURROGATE`); the key derivation's call has type `KEYS`.
//! Distinct Keccak-256 calls of one key have distinct addresses, and with `P` first, distinct inputs; the first
//! randomizer's input (`SK.prf | P | FRAME | M | BE32(e)`, 116 bytes) and the message digest's (124 bytes) have lengths
//! no `Th` input has (62, 82 or 1642 bytes).

use core::ops::RangeInclusive;

pub use keccak256::{ADRS_CHAIN, ADRS_LEN, ADRS_TREE, ADRS_WOTS_PK, ADRS_WOTS_PRF, Adrs, th, th_digests, wipe};

use crate::*;

/// `n`: hash value and Merkle node length, in bytes.
pub const N: usize = 20;
pub type Digest = [u8; N];

pub const PUBLIC_PARAM_LEN: usize = N;
pub type PublicParam = [u8; PUBLIC_PARAM_LEN];

/// Bytes of `P | A`, where the values start.
pub const PREFIX_LEN: usize = PUBLIC_PARAM_LEN + ADRS_LEN;

/// Surrogate nodes, which only a pruned key has.
pub const ADRS_SURROGATE: u8 = 8;
/// The public parameter and `SK.prf`.
pub use keccak256::ADRS_KEYS;

/// [`keccak256::adrs`] at layer 0 and tree 0.
pub fn adrs(typ: u8, keypair: u32, word2: u32, word3: u32) -> Adrs {
    keccak256::adrs(0, 0, typ, keypair, word2, word3)
}

/// Permutations Keccak-256 spends on `Th` of a `payload`-byte `x`.
pub const fn blocks(payload: usize) -> usize {
    keccak256::permutations(PREFIX_LEN + payload)
}

/// [`th`] of many inputs at once, through the batched hash, each payload `K` fields of `L` bytes: in order. For inputs
/// that hold secrets, the inputs and the full digests are wiped, and the digests are collected into a buffer of exactly
/// their length, which the caller wipes.
#[cfg(feature = "std")]
pub(crate) fn th_many<const L: usize, const K: usize>(
    pp: &PublicParam,
    inputs: impl ExactSizeIterator<Item = (Adrs, [[u8; L]; K])>,
) -> Vec<Digest> {
    let len = PREFIX_LEN + K * L;
    let mut data = Vec::with_capacity(inputs.len() * len);
    for (a, values) in inputs {
        data.extend_from_slice(pp);
        data.extend_from_slice(&a);
        data.extend_from_slice(values.as_flattened());
    }
    let mut wide = vec![[0; keccak256::OUT_LEN]; data.len() / len];
    keccak256::hash_many(&data, len, wide.as_flattened_mut());
    let out = wide.iter().map(|&digest| keccak256::truncate(digest)).collect();
    wipe(&mut data);
    wipe(wide.as_flattened_mut());
    out
}

/// The randomizer's secret.
pub type SkPrf = [u8; 32];

/// The public parameter and `SK.prf` of the key of `seed` over `leaves`: `P | SK.prf = SHAKE256("leanXMSS" | 0^4 |
/// BE32(first) | BE32(last) | ADRSc(KEYS) | S)`, read to `n + 32` bytes, the address otherwise zero. The first `n`
/// bytes sit where `P` sits in [`th`]. Keys of one seed with different leaf indices share no input of `Th` or of the
/// secrets' SHAKE256, unless their public parameters collide.
pub fn key_values(seed: &SecretKey, leaves: &RangeInclusive<LeafIndex>) -> (PublicParam, SkPrf) {
    let mut prefix = [0; PUBLIC_PARAM_LEN];
    prefix[..SEED_TAG.len()].copy_from_slice(SEED_TAG);
    prefix[12..16].copy_from_slice(&leaves.start().to_be_bytes());
    prefix[16..].copy_from_slice(&leaves.end().to_be_bytes());
    let mut out = [0; PUBLIC_PARAM_LEN + 32];
    keccak256::shake256(&[&prefix, &adrs(ADRS_KEYS, 0, 0, 0), seed], &mut out);
    let (pp, sk_prf) = out.split_first_chunk().unwrap();
    let values = (*pp, sk_prf.try_into().unwrap());
    wipe(&mut out);
    values
}
const _: () = assert!(SEED_TAG.len() + 4 == 12 && PUBLIC_PARAM_LEN == 20);

/// One SHAKE256 call on `P | A | S`, read to `out`.
pub(crate) fn secrets(pp: &PublicParam, seed: &SecretKey, a: &Adrs, out: &mut [Digest]) {
    keccak256::shake256(&[pp, a, seed], out.as_flattened_mut());
}

/// `PRF_msg`: the first randomizer of a signature of `message` at leaf index `e`,
/// `Trunc_n(Keccak-256(SK.prf | P | FRAME | M | BE32(e)))`. The leaf index makes it unpredictable from a signature of
/// the same message at another leaf index.
pub(crate) fn first_randomizer(sk_prf: &SkPrf, pp: &PublicParam, e: LeafIndex, message: &Message) -> Randomizer {
    keccak256::truncate(keccak256::hash_secret(&[sk_prf, pp, &FRAME, message, &e.to_be_bytes()]))
}
const _: () = assert!(32 + PUBLIC_PARAM_LEN + FRAME.len() + MESSAGE_LEN + LEAF_INDEX_SIZE == 116);

#[cfg(all(test, feature = "std"))]
mod tests {
    use super::*;

    /// `th_many` gives `th` of each input, in a buffer of exactly their length, with no spare capacity to leave a copy
    /// of what the buffer held before.
    #[test]
    fn th_many_is_th() {
        let pp = [3; PUBLIC_PARAM_LEN];
        let inputs = (0..70u8).map(|i| (adrs(ADRS_CHAIN, i.into(), 0, 0), [[i; N], [!i; N]]));
        let digests = th_many(&pp, inputs.clone());
        assert_eq!(
            digests,
            Vec::from_iter(inputs.map(|(a, values)| th_digests(&pp, &a, &values)))
        );
        assert_eq!(digests.capacity(), digests.len());
    }
}
