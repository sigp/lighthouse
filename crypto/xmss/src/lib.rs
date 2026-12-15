//! Lighthouse's wrapper around leanXMSS, the stateful hash-based signature scheme of the PQ
//! consensus-specs feature (`specs/_features/pq`).
//!
//! A key signs at one-time leaves, of which the scheme has `2^32`. Signing the same leaf twice
//! with different messages breaks the key, and nothing here tracks which leaves were used: the
//! caller chooses the leaf for every signature and is responsible for never reusing one.
//!
//! Generating the key over every leaf hashes all `2^32` one-time keys, which takes hours. A
//! [`XmssSecretKey`] is therefore generated over a range of leaves
//! ([`XmssSecretKey::from_seed_pruned`]) and signs only inside it. The range is part of the key:
//! keys of one seed over different ranges have different public keys.
//!
//! A signature carries the leaf it was made at, and [`verify`] accepts it at whichever leaf
//! that is.
//!
//! The byte types are spec-exact: [`XmssPublicKey`] is `XMSSPubkey = Bytes40` and
//! [`XmssSignature`] is `XMSSSignature = ByteVector[2264]`, for SSZ and for tree hashing. A
//! signed message is 40 bytes.
//!
//! Signing and verification use the pinned leanVM revision. With the `fake_crypto` feature
//! both are replaced by a cheap, insecure
//! stand-in whose signatures still bind the key, the leaf and the message.

#[cfg(feature = "fake_crypto")]
mod fake;
#[cfg(not(feature = "fake_crypto"))]
mod lean;

#[cfg(feature = "fake_crypto")]
use fake as backend;
#[cfg(not(feature = "fake_crypto"))]
use lean as backend;

use serde::de::{Deserialize, Deserializer};
use serde::ser::{Serialize, Serializer};
use ssz::{Decode, DecodeError, Encode};
use std::fmt;
use std::ops::RangeInclusive;
use std::str::FromStr;
use tree_hash::{Hash256, PackedEncoding, TreeHash, TreeHashType};
use zeroize::Zeroizing;

/// Length of a serialized public key: the Merkle root followed by the public parameter.
pub const XMSS_PUBLIC_KEY_BYTES_LEN: usize = 40;
/// Length of a serialized signature: the leaf index, the randomizer, the chain values and the
/// Merkle path.
pub const XMSS_SIGNATURE_BYTES_LEN: usize = 2264;
/// Length of a secret key seed.
pub const XMSS_SECRET_KEY_BYTES_LEN: usize = 32;
/// Length of a signed message.
pub const XMSS_MESSAGE_BYTES_LEN: usize = 40;

/// Whether this build signs and verifies with the insecure `fake_crypto` stand-in.
pub const FAKE_CRYPTO: bool = cfg!(feature = "fake_crypto");

/// Whether this build accepts every signature (the `no_verify` feature), as the pyspec does with
/// XMSS inactive.
pub const NO_VERIFY: bool = cfg!(feature = "no_verify");

/// The index of a one-time leaf. The spec's `Uint64` leaf indices must fit in this.
pub type LeafIndex = u32;

/// Length of the little-endian leaf index at the start of a signature.
const LEAF_INDEX_BYTES_LEN: usize = size_of::<LeafIndex>();

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    #[error("invalid byte length: got {len}, expected {expected}")]
    InvalidByteLength { len: usize, expected: usize },
    #[error("invalid hex string: {0}")]
    InvalidHex(String),
    #[error("signing failed")]
    SigningFailed,
    #[error("a key needs at least one leaf")]
    EmptyLeafRange,
    #[error("leaf {leaf_index} is outside the leaves {first}..={last} of the key")]
    LeafOutOfRange {
        leaf_index: LeafIndex,
        first: LeafIndex,
        last: LeafIndex,
    },
}

fn decode_hex<const N: usize>(string: &str) -> Result<[u8; N], Error> {
    let stripped = string
        .strip_prefix("0x")
        .ok_or_else(|| Error::InvalidHex("must start with 0x".to_string()))?;
    let bytes = hex::decode(stripped).map_err(|e| Error::InvalidHex(e.to_string()))?;
    fixed_bytes(&bytes)
}

fn fixed_bytes<const N: usize>(bytes: &[u8]) -> Result<[u8; N], Error> {
    bytes.try_into().map_err(|_| Error::InvalidByteLength {
        len: bytes.len(),
        expected: N,
    })
}

/// Implements the byte-oriented traits shared by the public key and the signature: hex
/// `Display`/`Debug`/`FromStr`, serde as a 0x-prefixed hex string, and SSZ as a fixed-length
/// byte vector. Modelled on `crypto/bls/src/macros.rs`.
macro_rules! impl_bytes_traits {
    ($type: ident, $byte_size: expr) => {
        impl $type {
            pub fn from_bytes(bytes: &[u8]) -> Result<Self, Error> {
                fixed_bytes(bytes).map(Self)
            }

            pub fn as_bytes(&self) -> &[u8; $byte_size] {
                &self.0
            }

            pub fn to_bytes(&self) -> [u8; $byte_size] {
                self.0
            }

            /// The all-zero value, used as a placeholder before signing and as the SSZ default.
            pub fn empty() -> Self {
                Self([0; $byte_size])
            }
        }

        #[cfg(feature = "arbitrary")]
        impl arbitrary::Arbitrary<'_> for $type {
            fn arbitrary(u: &mut arbitrary::Unstructured<'_>) -> arbitrary::Result<Self> {
                let mut bytes = [0u8; $byte_size];
                u.fill_buffer(&mut bytes)?;
                Ok(Self(bytes))
            }
        }

        impl From<[u8; $byte_size]> for $type {
            fn from(bytes: [u8; $byte_size]) -> Self {
                Self(bytes)
            }
        }

        impl AsRef<[u8]> for $type {
            fn as_ref(&self) -> &[u8] {
                &self.0
            }
        }

        impl fmt::Display for $type {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(f, "0x{}", hex::encode(self.0))
            }
        }

        impl fmt::Debug for $type {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(f, "0x{}", hex::encode(self.0))
            }
        }

        impl FromStr for $type {
            type Err = Error;

            fn from_str(string: &str) -> Result<Self, Self::Err> {
                decode_hex(string).map(Self)
            }
        }

        impl Serialize for $type {
            fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
                serializer.serialize_str(&self.to_string())
            }
        }

        impl<'de> Deserialize<'de> for $type {
            fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
                let string = String::deserialize(deserializer)?;
                Self::from_str(&string).map_err(serde::de::Error::custom)
            }
        }

        impl Encode for $type {
            fn is_ssz_fixed_len() -> bool {
                true
            }

            fn ssz_fixed_len() -> usize {
                $byte_size
            }

            fn ssz_bytes_len(&self) -> usize {
                $byte_size
            }

            fn ssz_append(&self, buf: &mut Vec<u8>) {
                buf.extend_from_slice(&self.0)
            }
        }

        impl Decode for $type {
            fn is_ssz_fixed_len() -> bool {
                true
            }

            fn ssz_fixed_len() -> usize {
                $byte_size
            }

            fn from_ssz_bytes(bytes: &[u8]) -> Result<Self, DecodeError> {
                let array = bytes
                    .try_into()
                    .map_err(|_| DecodeError::InvalidByteLength {
                        len: bytes.len(),
                        expected: $byte_size,
                    })?;
                Ok(Self(array))
            }
        }

        impl TreeHash for $type {
            fn tree_hash_type() -> TreeHashType {
                TreeHashType::Vector
            }

            fn tree_hash_packed_encoding(&self) -> PackedEncoding {
                unreachable!("Vector should never be packed.")
            }

            fn tree_hash_packing_factor() -> usize {
                unreachable!("Vector should never be packed.")
            }

            fn tree_hash_root(&self) -> Hash256 {
                let minimum_chunk_count = $byte_size.div_ceil(tree_hash::BYTES_PER_CHUNK);
                tree_hash::merkle_root(&self.0, minimum_chunk_count)
            }
        }
    };
}

/// A leanXMSS public key (the spec's `XMSSPubkey`).
///
/// Every 40-byte string decodes as a public key, so there is no separate "bytes" type and
/// no validation on deserialization.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct XmssPublicKey([u8; XMSS_PUBLIC_KEY_BYTES_LEN]);

impl_bytes_traits!(XmssPublicKey, XMSS_PUBLIC_KEY_BYTES_LEN);

/// A leanXMSS signature (the spec's `XMSSSignature`).
///
/// Every 2264-byte string decodes as a signature; whether it verifies is another matter.
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct XmssSignature([u8; XMSS_SIGNATURE_BYTES_LEN]);

impl_bytes_traits!(XmssSignature, XMSS_SIGNATURE_BYTES_LEN);

impl XmssSignature {
    /// The leaf index the signature carries (the spec's `xmss.LeafIndex`).
    ///
    /// This is what the signer claims, and what a verifier walks the Merkle path with.
    pub fn leaf_index(&self) -> LeafIndex {
        let (leaf_bytes, _) = self.0.split_at(LEAF_INDEX_BYTES_LEN);
        let mut leaf_index = [0; LEAF_INDEX_BYTES_LEN];
        leaf_index.copy_from_slice(leaf_bytes);
        LeafIndex::from_le_bytes(leaf_index)
    }
}

/// A leanXMSS secret key over a range of leaves, expanded from its 32-byte seed for signing.
///
/// Deliberately neither `Clone` nor serializable, and `Debug` shows only the public key and
/// the leaves. Two live copies of a stateful key are how leaves get reused.
pub struct XmssSecretKey {
    public_key: XmssPublicKey,
    leaf_indices: RangeInclusive<LeafIndex>,
    expanded: backend::ExpandedKey,
}

impl XmssSecretKey {
    /// Expands `seed` into the key that signs at `leaf_indices`, and derives its public key.
    ///
    /// The public key depends on the seed and on both ends of the range: whoever names the key
    /// (a deposit, a genesis state) and whoever signs with it must use the same range. Only the
    /// key over every leaf (`0..=LeafIndex::MAX`) is the one of the leanXMSS specification.
    ///
    /// With the real scheme this hashes every one-time key of the range once, on one thread: on
    /// the order of 10 ms for `2^10` leaves, proportionally more for larger ranges, and hours
    /// for every leaf. Do not call it on an async executor thread. With `fake_crypto` it is a
    /// single hash.
    pub fn from_seed_pruned(
        seed: &[u8; XMSS_SECRET_KEY_BYTES_LEN],
        leaf_indices: RangeInclusive<LeafIndex>,
    ) -> Result<Self, Error> {
        let (expanded, public_key) =
            backend::key_gen(seed, leaf_indices.clone()).ok_or(Error::EmptyLeafRange)?;
        Ok(Self {
            public_key: XmssPublicKey(public_key),
            leaf_indices,
            expanded,
        })
    }

    /// As [`Self::from_seed_pruned`], from a slice.
    pub fn from_seed_bytes_pruned(
        seed: &[u8],
        leaf_indices: RangeInclusive<LeafIndex>,
    ) -> Result<Self, Error> {
        let seed = Zeroizing::new(fixed_bytes::<XMSS_SECRET_KEY_BYTES_LEN>(seed)?);
        Self::from_seed_pruned(&seed, leaf_indices)
    }

    /// Loads the key of `seed` from the bytes of [`Self::cache_to_bytes`] instead of hashing
    /// the one-time keys of its range again.
    ///
    /// `None` unless the bytes are the cache of the key of `seed` whose public key is
    /// `public_key`, which the caller must know from elsewhere: the cache is not secret and
    /// not authenticated.
    pub fn from_cache_bytes(
        seed: &[u8; XMSS_SECRET_KEY_BYTES_LEN],
        public_key: XmssPublicKey,
        bytes: &[u8],
    ) -> Option<Self> {
        let (expanded, leaf_indices) =
            backend::from_cache_bytes(seed, public_key.as_bytes(), bytes)?;
        Some(Self {
            public_key,
            leaf_indices,
            expanded,
        })
    }

    /// The leaves of the key followed by the public part of its tree that is expensive to
    /// compute: the two ends of the range as little-endian `u32`, then one level of the Merkle
    /// tree. It holds no secret.
    pub fn cache_to_bytes(&self) -> Vec<u8> {
        backend::cache_to_bytes(&self.expanded, &self.leaf_indices)
    }

    pub fn public_key(&self) -> XmssPublicKey {
        self.public_key
    }

    /// The leaves that the key signs at.
    pub fn leaf_indices(&self) -> RangeInclusive<LeafIndex> {
        self.leaf_indices.clone()
    }

    /// Signs `message` at `leaf_index` (the spec's `Sign`). Deterministic.
    ///
    /// Fails with [`Error::LeafOutOfRange`] if the key has no such leaf.
    ///
    /// The caller owns the leaf schedule: signing two different messages at one leaf reveals
    /// enough to forge. Nothing here remembers which leaves were used.
    pub fn sign(
        &self,
        message: &[u8; XMSS_MESSAGE_BYTES_LEN],
        leaf_index: LeafIndex,
    ) -> Result<XmssSignature, Error> {
        if !self.leaf_indices.contains(&leaf_index) {
            return Err(Error::LeafOutOfRange {
                leaf_index,
                first: *self.leaf_indices.start(),
                last: *self.leaf_indices.end(),
            });
        }
        backend::sign(&self.expanded, &self.public_key.0, message, leaf_index).map(XmssSignature)
    }
}

impl fmt::Debug for XmssSecretKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("XmssSecretKey")
            .field("public_key", &self.public_key)
            .field("leaf_indices", &self.leaf_indices)
            .finish_non_exhaustive()
    }
}

/// Whether `signature` is `public_key`'s signature of `message` at the leaf that `signature`
/// carries (the spec's `xmss.Verify`).
///
/// With the `no_verify` feature every signature is accepted.
pub fn verify(
    public_key: &XmssPublicKey,
    message: &[u8; XMSS_MESSAGE_BYTES_LEN],
    signature: &XmssSignature,
) -> bool {
    NO_VERIFY || backend::verify(&public_key.0, message, &signature.0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use ethereum_hashing::hash32_concat;

    /// The leaves of the pyspec's test keys (`TEST_KEY_FIRST_LEAF`, `TEST_KEY_LEAVES`).
    const FIRST_LEAF: LeafIndex = (1 << 15) - (1 << 9);
    const LAST_LEAF: LeafIndex = FIRST_LEAF + (1 << 10) - 1;
    const LEAVES: RangeInclusive<LeafIndex> = FIRST_LEAF..=LAST_LEAF;
    const LEAF: LeafIndex = FIRST_LEAF + 7;

    fn seed(byte: u8) -> [u8; XMSS_SECRET_KEY_BYTES_LEN] {
        [byte; XMSS_SECRET_KEY_BYTES_LEN]
    }

    fn message(byte: u8) -> [u8; XMSS_MESSAGE_BYTES_LEN] {
        [byte; XMSS_MESSAGE_BYTES_LEN]
    }

    fn secret_key(seed_byte: u8) -> XmssSecretKey {
        XmssSecretKey::from_seed_pruned(&seed(seed_byte), LEAVES).unwrap()
    }

    /// Merkleizes `bytes` as an SSZ byte vector without using `tree_hash`: split into 32-byte
    /// chunks (the last zero-padded), pad the chunk list with zero chunks to a power of two,
    /// then hash pairwise up to the root.
    fn independent_merkle_root(bytes: &[u8]) -> [u8; 32] {
        let mut layer: Vec<[u8; 32]> = bytes
            .chunks(32)
            .map(|chunk| {
                let mut padded = [0; 32];
                padded[..chunk.len()].copy_from_slice(chunk);
                padded
            })
            .collect();
        layer.resize(layer.len().next_power_of_two(), [0; 32]);
        while layer.len() > 1 {
            layer = layer
                .chunks(2)
                .map(|pair| hash32_concat(&pair[0], &pair[1]))
                .collect();
        }
        layer[0]
    }

    #[test]
    fn sizes_match_the_spec() {
        assert_eq!(<XmssPublicKey as Encode>::ssz_fixed_len(), 40);
        assert_eq!(<XmssSignature as Encode>::ssz_fixed_len(), 2264);
        assert!(<XmssPublicKey as Encode>::is_ssz_fixed_len());
        assert!(<XmssSignature as Decode>::is_ssz_fixed_len());
        // 40 bytes are one full chunk and one of 8 bytes.
        assert_eq!(XMSS_PUBLIC_KEY_BYTES_LEN.div_ceil(32), 2);
        // 2264 bytes are 70 full chunks and one of 24 bytes.
        assert_eq!(XMSS_SIGNATURE_BYTES_LEN.div_ceil(32), 71);
    }

    #[test]
    fn sign_and_verify() {
        let secret_key = secret_key(1);
        let public_key = secret_key.public_key();
        assert_eq!(secret_key.leaf_indices(), LEAVES);

        for leaf in [FIRST_LEAF, LEAF, LAST_LEAF] {
            let signature = secret_key.sign(&message(2), leaf).unwrap();
            assert_eq!(signature.leaf_index(), leaf);
            assert!(verify(&public_key, &message(2), &signature));
            // Deterministic.
            assert_eq!(secret_key.sign(&message(2), leaf).unwrap(), signature);
        }
    }

    #[test]
    fn signing_outside_the_leaves_of_the_key_is_an_error() {
        let secret_key = secret_key(1);
        for leaf_index in [0, FIRST_LEAF - 1, LAST_LEAF + 1, LeafIndex::MAX] {
            assert_eq!(
                secret_key.sign(&message(2), leaf_index).unwrap_err(),
                Error::LeafOutOfRange {
                    leaf_index,
                    first: FIRST_LEAF,
                    last: LAST_LEAF
                }
            );
        }
    }

    #[test]
    fn a_key_needs_a_leaf() {
        #[allow(clippy::reversed_empty_ranges)]
        let empty = 5..=4;
        assert_eq!(
            XmssSecretKey::from_seed_pruned(&seed(1), empty).unwrap_err(),
            Error::EmptyLeafRange
        );
        let single = XmssSecretKey::from_seed_pruned(&seed(1), 5..=5).unwrap();
        let signature = single.sign(&message(2), 5).unwrap();
        assert!(verify(&single.public_key(), &message(2), &signature));
        assert!(single.sign(&message(2), 4).is_err());
        assert!(single.sign(&message(2), 6).is_err());
    }

    #[test]
    fn the_public_key_depends_on_the_leaves() {
        let public_key = secret_key(1).public_key();
        for leaf_indices in [
            FIRST_LEAF..=LAST_LEAF - 1,
            FIRST_LEAF + 1..=LAST_LEAF,
            0..=LAST_LEAF - FIRST_LEAF,
        ] {
            let other = XmssSecretKey::from_seed_pruned(&seed(1), leaf_indices).unwrap();
            assert_ne!(other.public_key(), public_key);
        }
        assert_eq!(secret_key(1).public_key(), public_key);
    }

    /// The known answer of the leanXMSS library that the pyspec verifies with
    /// (`eth_consensus_specs/utils/xmss_kat.json`). Its Merkle root is not that of a key that
    /// can be generated, so it is verified and not reproduced.
    #[cfg(not(feature = "fake_crypto"))]
    #[test]
    fn verifies_the_pyspec_known_answer() {
        #[derive(serde::Deserialize)]
        struct KnownAnswer {
            leaf_index: LeafIndex,
            message: String,
            pubkey: String,
            signature: String,
        }
        let known_answer: KnownAnswer =
            serde_json::from_str(include_str!("../test_vectors/xmss_kat.json")).unwrap();
        let public_key = XmssPublicKey::from_str(&format!("0x{}", known_answer.pubkey)).unwrap();
        let signature = XmssSignature::from_str(&format!("0x{}", known_answer.signature)).unwrap();
        let message: [u8; XMSS_MESSAGE_BYTES_LEN] = hex::decode(&known_answer.message)
            .unwrap()
            .try_into()
            .unwrap();

        assert_eq!(signature.leaf_index(), known_answer.leaf_index);
        assert_eq!(known_answer.leaf_index, 0xA5C3_7E19);
        assert!(verify(&public_key, &message, &signature));
        if NO_VERIFY {
            return;
        }

        // The pyspec's own reject cases: another message, another key.
        assert!(!verify(
            &public_key,
            &[0; XMSS_MESSAGE_BYTES_LEN],
            &signature
        ));
        let mut other_key = public_key.to_bytes();
        other_key[0] ^= 1;
        assert!(!verify(
            &XmssPublicKey::from(other_key),
            &message,
            &signature
        ));
        // A signature one byte short is not a signature.
        let truncated = &signature.as_bytes()[..XMSS_SIGNATURE_BYTES_LEN - 1];
        assert!(XmssSignature::from_bytes(truncated).is_err());
    }

    /// Keys and signatures are byte-identical to those of `py-lean-pq` 0.24.0b1, the leanXMSS
    /// library that the pyspec of `specs/_features/pq` signs and verifies with. The values are
    /// `XmssSecretKey.from_seed_pruned(seed, first, last).public_key` and the SHA-256 digests of
    /// `.sign(message, leaf_index)` and `.cache_to_bytes()` from that library. The first two
    /// keys have the leaves of the pyspec's test keys.
    #[cfg(not(feature = "fake_crypto"))]
    #[test]
    fn matches_the_pyspec_library() {
        let vectors = [
            (
                0x01,
                0x02,
                LEAVES,
                LEAF,
                "0xb1980b7268e2fdd18d339125486cd62e4492a8b1ebca437c4df3c3e6cf2d7f5f56f72d62021a6ce5",
                "7a37abecb4f0ed2775fc7899caddd60630978d176518a4e0a871cdbaa485bc79",
                "87b08de2be12d830f627151edf29a1d9e73e5f1b26714e7b798e97a0cb1a2101",
            ),
            (
                0x34,
                0xf2,
                LEAVES,
                LAST_LEAF,
                "0x7df7718833ffcec2be394ef2ed9d446231a561934cd49bb45e83d27fcda0fd3dcfd4a227435b16d4",
                "de19e14d6de26c48fd4ab780bbc410c2213279dc38274a35e7b5e5935315c034",
                "05fddbddf95ec6823dcc2d2749315e5fae1da6362a5f70b86b5937c115735f26",
            ),
            (
                0x34,
                0xf2,
                0..=15,
                3,
                "0x6852db0526b7f3fe67601bc02cf56bb642ccd43e13bb80d0acbf1419e2bc24cc8770229036f262b0",
                "ba4c074d78642eb5beb6b95af144ac81fb7db6c0e69e4af3142d534c0279895b",
                "68a3779a9e4117f550d06fe3fa4dc8a819291da7afe90916ae8156b774904a36",
            ),
            // A range that spans two of the subtrees that a signature recomputes.
            (
                0x34,
                0xf2,
                1020..=1030,
                1024,
                "0x40d4a35eb16c3ea0b3b4e8931db558d536b269b26d0f963fd81d1d83efbca902dc75845340e7c892",
                "395ae0c8d4edf1d63c5cbff267041b558c546da3750547a8b1f945f8cf66c1f5",
                "0245d1c3009f55a68eb67841538090b27e583bbb2ec6844765035f5ff2244682",
            ),
        ];
        for (
            seed_byte,
            message_byte,
            leaf_indices,
            leaf,
            public_key,
            signature_digest,
            cache_digest,
        ) in vectors
        {
            let secret_key =
                XmssSecretKey::from_seed_pruned(&seed(seed_byte), leaf_indices).unwrap();
            assert_eq!(secret_key.public_key().to_string(), public_key);

            let signature = secret_key.sign(&message(message_byte), leaf).unwrap();
            assert_eq!(signature.leaf_index(), leaf);
            assert_eq!(
                hex::encode(ethereum_hashing::hash_fixed(signature.as_bytes())),
                signature_digest
            );
            assert!(verify(
                &secret_key.public_key(),
                &message(message_byte),
                &signature
            ));
            assert_eq!(
                hex::encode(ethereum_hashing::hash_fixed(&secret_key.cache_to_bytes())),
                cache_digest
            );
        }
    }

    #[test]
    fn cache_reloads_the_key() {
        let seed = seed(0x34);
        let message = message(0xf2);
        let leaf_indices = 1020..=1030;
        let key = XmssSecretKey::from_seed_pruned(&seed, leaf_indices.clone()).unwrap();
        let bytes = key.cache_to_bytes();
        assert_eq!(bytes[..4], 1020_u32.to_le_bytes());
        assert_eq!(bytes[4..8], 1030_u32.to_le_bytes());

        let restored = XmssSecretKey::from_cache_bytes(&seed, key.public_key(), &bytes).unwrap();
        assert_eq!(restored.public_key(), key.public_key());
        assert_eq!(restored.leaf_indices(), leaf_indices);
        assert_eq!(restored.cache_to_bytes(), bytes);
        for leaf in [1020, 1023, 1024, 1030] {
            assert_eq!(
                restored.sign(&message, leaf).unwrap(),
                key.sign(&message, leaf).unwrap(),
                "leaf {leaf}"
            );
        }
        assert!(restored.sign(&message, 1031).is_err());

        let reload = |data: &[u8]| XmssSecretKey::from_cache_bytes(&seed, key.public_key(), data);
        // Truncated, extended, another range, an empty range.
        assert!(reload(&bytes[..bytes.len() - 1]).is_none());
        assert!(reload(&bytes[..7]).is_none());
        let mut extended = bytes.clone();
        extended.push(0);
        assert!(reload(&extended).is_none());
        let mut other_range = bytes.clone();
        other_range[0] ^= 1;
        assert!(reload(&other_range).is_none());
        let mut empty_range = bytes.clone();
        empty_range[..4].copy_from_slice(&1031_u32.to_le_bytes());
        assert!(reload(&empty_range).is_none());
        // Another seed, another public key.
        assert!(XmssSecretKey::from_cache_bytes(&[0x35; 32], key.public_key(), &bytes).is_none());
        assert!(XmssSecretKey::from_cache_bytes(&seed, XmssPublicKey::empty(), &bytes).is_none());
    }

    #[cfg(not(feature = "fake_crypto"))]
    #[test]
    fn cache_with_a_tampered_tree_level_is_refused() {
        let seed = seed(0x34);
        let key = XmssSecretKey::from_seed_pruned(&seed, 1020..=1030).unwrap();
        let mut bytes = key.cache_to_bytes();
        // The two ends of the range, then one 20-byte node for each of the two subtrees.
        assert_eq!(bytes.len(), 8 + 2 * 20);
        bytes[8] ^= 1;
        assert!(XmssSecretKey::from_cache_bytes(&seed, key.public_key(), &bytes).is_none());
    }

    #[test]
    fn verify_binds_key_leaf_and_message() {
        if NO_VERIFY {
            return;
        }
        let secret_key = secret_key(1);
        let public_key = secret_key.public_key();
        let signature = secret_key.sign(&message(2), LEAF).unwrap();

        // Another message.
        assert!(!verify(&public_key, &message(3), &signature));
        // Another key.
        let other_key = XmssSecretKey::from_seed_pruned(&seed(9), LEAVES)
            .unwrap()
            .public_key();
        assert_ne!(other_key, public_key);
        assert!(!verify(&other_key, &message(2), &signature));
        // The same seed over other leaves.
        let other_leaves = XmssSecretKey::from_seed_pruned(&seed(1), FIRST_LEAF..=LAST_LEAF - 1)
            .unwrap()
            .public_key();
        assert!(!verify(&other_leaves, &message(2), &signature));
        // The leaf rewritten to another one: the signature no longer verifies.
        let mut bytes = signature.to_bytes();
        bytes[..4].copy_from_slice(&(LEAF + 1).to_le_bytes());
        let relabelled = XmssSignature::from(bytes);
        assert_eq!(relabelled.leaf_index(), LEAF + 1);
        assert!(!verify(&public_key, &message(2), &relabelled));
        // The signature of another leaf.
        let other_leaf = secret_key.sign(&message(2), LEAF + 1).unwrap();
        assert_ne!(other_leaf, signature);
        // A flipped bit at the end of the signature.
        let mut bytes = signature.to_bytes();
        bytes[XMSS_SIGNATURE_BYTES_LEN - 1] ^= 1;
        assert_ne!(XmssSignature::from(bytes), signature);
        if !FAKE_CRYPTO {
            assert!(!verify(
                &public_key,
                &message(2),
                &XmssSignature::from(bytes)
            ));
        }
    }

    #[test]
    fn secret_key_from_seed_bytes() {
        assert_eq!(
            XmssSecretKey::from_seed_bytes_pruned(&[0; 31], LEAVES).unwrap_err(),
            Error::InvalidByteLength {
                len: 31,
                expected: 32
            }
        );
        let from_slice = XmssSecretKey::from_seed_bytes_pruned(&seed(6), LEAVES).unwrap();
        assert_eq!(from_slice.public_key(), secret_key(6).public_key());
        // `Debug` shows the public key and nothing of the seed.
        let debug = format!("{from_slice:?}");
        assert!(debug.contains(&from_slice.public_key().to_string()));
        assert!(!debug.contains(&hex::encode(seed(6))));
    }

    #[test]
    fn ssz_round_trip() {
        let raw_key = [7; XMSS_PUBLIC_KEY_BYTES_LEN];
        let public_key = XmssPublicKey::from(raw_key);
        let bytes = public_key.as_ssz_bytes();
        assert_eq!(bytes, raw_key);
        assert_eq!(XmssPublicKey::from_ssz_bytes(&bytes).unwrap(), public_key);
        assert!(XmssPublicKey::from_ssz_bytes(&bytes[1..]).is_err());

        let raw: Vec<u8> = (0..XMSS_SIGNATURE_BYTES_LEN).map(|i| i as u8).collect();
        let signature = XmssSignature::from_bytes(&raw).unwrap();
        let bytes = signature.as_ssz_bytes();
        assert_eq!(bytes, raw);
        assert_eq!(XmssSignature::from_ssz_bytes(&bytes).unwrap(), signature);
        assert_eq!(
            XmssSignature::from_ssz_bytes(&bytes[1..]),
            Err(DecodeError::InvalidByteLength {
                len: 2263,
                expected: 2264
            })
        );
        assert_eq!(signature.leaf_index(), u32::from_le_bytes([0, 1, 2, 3]));
    }

    #[test]
    fn serde_round_trip() {
        let public_key = XmssPublicKey::from([0xab; XMSS_PUBLIC_KEY_BYTES_LEN]);
        let json = serde_json::to_string(&public_key).unwrap();
        assert_eq!(json, format!("\"0x{}\"", "ab".repeat(40)));
        assert_eq!(
            serde_json::from_str::<XmssPublicKey>(&json).unwrap(),
            public_key
        );

        let signature = XmssSignature::from([0xcd; XMSS_SIGNATURE_BYTES_LEN]);
        let json = serde_json::to_string(&signature).unwrap();
        assert_eq!(json, format!("\"0x{}\"", "cd".repeat(2264)));
        assert_eq!(
            serde_json::from_str::<XmssSignature>(&json).unwrap(),
            signature
        );

        // No prefix, bad hex, wrong length.
        assert!(
            serde_json::from_str::<XmssPublicKey>(&format!("\"{}\"", "ab".repeat(40))).is_err()
        );
        assert!(
            serde_json::from_str::<XmssPublicKey>(&format!("\"0x{}\"", "zz".repeat(40))).is_err()
        );
        assert!(
            serde_json::from_str::<XmssPublicKey>(&format!("\"0x{}\"", "ab".repeat(32))).is_err()
        );
        assert!(
            serde_json::from_str::<XmssSignature>(&format!("\"0x{}\"", "ab".repeat(40))).is_err()
        );
    }

    #[test]
    fn public_key_tree_hash_root_is_that_of_two_chunks() {
        // `Bytes40` is one full chunk and one of 8 bytes.
        let raw_key: [u8; XMSS_PUBLIC_KEY_BYTES_LEN] = std::array::from_fn(|i| i as u8 + 1);
        let public_key = XmssPublicKey::from(raw_key);
        let mut first_chunk = [0; 32];
        first_chunk.copy_from_slice(&raw_key[..32]);
        let mut second_chunk = [0; 32];
        second_chunk[..8].copy_from_slice(&raw_key[32..]);
        assert_eq!(
            public_key.tree_hash_root().0,
            hash32_concat(&first_chunk, &second_chunk)
        );
        assert_eq!(
            public_key.tree_hash_root().0,
            independent_merkle_root(&raw_key)
        );
    }

    #[test]
    fn signature_tree_hash_root_matches_independent_merkleization() {
        let patterns: [Box<dyn Fn(usize) -> u8>; 3] = [
            Box::new(|_| 0),
            Box::new(|i| i as u8),
            Box::new(|i| (i * 31 + 7) as u8),
        ];
        for pattern in patterns {
            let raw: Vec<u8> = (0..XMSS_SIGNATURE_BYTES_LEN).map(pattern).collect();
            let signature = XmssSignature::from_bytes(&raw).unwrap();
            assert_eq!(signature.tree_hash_root().0, independent_merkle_root(&raw),);
        }
        // 71 chunks pad to 128 leaves: the root is not that of the 2264 bytes packed any
        // other way, e.g. as a list would be (with a length mix-in).
        let signature = XmssSignature::from([0xff; XMSS_SIGNATURE_BYTES_LEN]);
        let vector_root = independent_merkle_root(&[0xff; XMSS_SIGNATURE_BYTES_LEN]);
        let mut length = [0; 32];
        length[..8].copy_from_slice(&(XMSS_SIGNATURE_BYTES_LEN as u64).to_le_bytes());
        assert_eq!(signature.tree_hash_root().0, vector_root);
        assert_ne!(
            signature.tree_hash_root().0,
            hash32_concat(&vector_root, &length)
        );
    }

    #[cfg(feature = "fake_crypto")]
    #[test]
    fn fake_signature_layout() {
        let secret_key = secret_key(1);
        let signature = secret_key.sign(&message(2), LEAF).unwrap();
        let bytes = signature.as_bytes();

        let mut preimage = secret_key.public_key().to_bytes().to_vec();
        preimage.extend_from_slice(&LEAF.to_le_bytes());
        preimage.extend_from_slice(&message(2));
        assert_eq!(bytes[..4], LEAF.to_le_bytes());
        assert_eq!(bytes[4..36], ethereum_hashing::hash_fixed(&preimage));
        assert!(bytes[36..].iter().all(|byte| *byte == 0));
    }
}
