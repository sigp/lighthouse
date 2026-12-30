//! leanXMSS over Keccak-256: one XMSS tree of height 32 over WOTS+C keys, as specified in the [leanXMSS specification],
//! so a key signs at up to `2^32` leaf indices. A public key is the specification's 40 bytes, `P | root`. A signature
//! is the specification's 2264 bytes: its 4-byte big-endian leaf index, the randomizer, the chain values and the path.
//! A verification is 114 Keccak-256 calls, 126 permutations.
//!
//! [`LeanXmssExpandedSecretKey::pruned`] is the specification's `keygen S b`: a key with the leaf indices `0..2^b`.
//! [`key_gen`] is the full key, `b = 32`. Never use one seed with two values of `b`.
//!
//! `Th(P, A, x) = H(P | A | x)` truncated to 20 bytes, `H` Keccak-256, with a 20-byte public parameter `P`, FIPS
//! 205's 22-byte compressed address `A` and `x` the 20-byte values concatenated (the `hash` module). The message
//! digest is `H(R | P | root | FRAME | M | BE32(leaf index))`, FIPS 205's pure framing of a fixed context, then the
//! leaf index (the `wots` module).
//!
//! The default `std` feature provides the signing API. Verification works without std.
//!
//! [leanXMSS specification]: https://github.com/ethereum/lean-xmss

#![cfg_attr(not(any(feature = "std", test)), no_std)]
#![cfg_attr(not(feature = "std"), allow(dead_code))]
#![cfg_attr(not(test), warn(unused_crate_dependencies))]

mod hash;
#[cfg(test)]
mod reference;
mod scheme;
mod tree;
mod wots;

use hash::*;
use internals::*;
use tree::*;
use wots::*;

#[cfg(feature = "std")]
pub use scheme::{LeanXmssExpandedSecretKey, key_gen, sign};
pub use scheme::{LeanXmssPublicKey, LeanXmssSignature, verify};

/// The byte count of a [`SecretKey`].
pub const SECRET_KEY_LEN: usize = 32;
/// A key's seed `S`, from which every secret of the key derives.
pub type SecretKey = [u8; SECRET_KEY_LEN];

/// The start of the key derivation's input ([`key_values`]), so no other scheme derives from the same bytes.
pub(crate) const SEED_TAG: &[u8] = b"leanXMSS";

/// The randomizer of a signature's message digest.
pub type Randomizer = [u8; RANDOMIZER_LEN];

/// The byte count of a [`Message`].
pub const MESSAGE_LEN: usize = 40;
/// A signed message.
pub type Message = [u8; MESSAGE_LEN];

/// The index of a leaf of the tree, and of its one-time key.
pub type LeafIndex = u32;

/// Chain steps one verification walks.
pub(crate) const CHAIN_HASHES: usize = V * (CHAIN_LEN - 1) - TARGET_SUM;
/// Randomizers tried per signature.
pub(crate) const MAX_RANDOMIZER_TRIALS: u64 = 1 << 32;

/// log2 of the number of leaf indices: the tree's height.
pub const LOG_LIFETIME: usize = 32;

/// The byte count of a [`LeanXmssPublicKey`]: the public parameter, then the root.
pub const PUB_KEY_SIZE: usize = N + PUBLIC_PARAM_LEN;
pub(crate) const LEAF_INDEX_SIZE: usize = size_of::<LeafIndex>();
/// The byte count of a [`LeanXmssSignature`]: its 4-byte big-endian leaf index, the randomizer, the chain values,
/// then the path.
pub const SIG_SIZE: usize = LEAF_INDEX_SIZE + RANDOMIZER_LEN + V * N + LOG_LIFETIME * N;

/// The scheme's parameters and building blocks, for the aggregation guest and the tests. Not the API: that is the
/// crate root.
pub mod internals {
    pub use crate::hash::*;
    pub use crate::tree::{node, node_adrs};
    pub use crate::wots::*;
    use crate::{LOG_LIFETIME, LeanXmssPublicKey, LeanXmssSignature, Randomizer};

    /// The randomizer the message digest is computed under.
    pub const RANDOMIZER_LEN: usize = N;

    // WOTS+C
    /// The bits of a digit.
    pub const W: usize = 2;
    /// `w`: the positions of a hash chain, one more than its steps.
    pub const CHAIN_LEN: usize = 1 << W;
    /// `v`: the chains of a one-time key, one per base-`w` digit of the digest's first `n` bytes.
    pub const V: usize = 8 * N / W;
    /// `T`: the sum of every codeword's `v` digits. Above the mean, so verification walks fewer chain steps.
    pub const TARGET_SUM: usize = 160;

    /// The public key's public parameter.
    pub fn pk_public_param(pk: &LeanXmssPublicKey) -> &PublicParam {
        &pk.public_param
    }

    /// The public key's Merkle root.
    pub fn pk_root(pk: &LeanXmssPublicKey) -> &Digest {
        &pk.merkle_root
    }

    /// The signature's randomizer.
    pub fn sig_randomizer(sig: &LeanXmssSignature) -> &Randomizer {
        &sig.randomizer
    }

    /// The signature's chain values.
    pub fn sig_chain_values(sig: &LeanXmssSignature) -> &[Digest; V] {
        &sig.chain_values
    }

    /// The sibling of each node on the signature's path, from the leaf up.
    pub fn sig_path(sig: &LeanXmssSignature) -> &[Digest; LOG_LIFETIME] {
        &sig.path
    }
}

/// Keccak-256 calls of one verification: the message digest, the chains, the one-time leaf and the path.
pub(crate) const VERIFY_CALLS: usize = 1 + CHAIN_HASHES + 1 + LOG_LIFETIME;

/// Permutations of one verification, the same calls.
pub(crate) const VERIFY_PERMUTATIONS: usize =
    keccak256::permutations(DIGEST_INPUT_LEN) + CHAIN_HASHES * blocks(N) + blocks(V * N) + LOG_LIFETIME * blocks(2 * N);

const _: () = assert!(V == 80 && TARGET_SUM < V * (CHAIN_LEN - 1));
const _: () = assert!(PUB_KEY_SIZE == 40 && SIG_SIZE == 2264);
const _: () = assert!(VERIFY_CALLS == 114 && VERIFY_PERMUTATIONS == 126);
// A leaf index is a leaf of the tree.
const _: () = assert!(LOG_LIFETIME == 8 * LEAF_INDEX_SIZE);
