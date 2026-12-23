use super::*;
use ethereum_hashing::hash32_concat;
use ssz::{Decode, DecodeError, Encode};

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
    assert_eq!(XMSS_SECRET_KEY_BYTES_LEN, 32);
    assert_eq!(XMSS_MESSAGE_BYTES_LEN, 40);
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

/// Fixture from leanVM bindings-v0.25.0, crates/lean_xmss/tests/lean_xmss/known_answer.hex.
/// The message follows known_seed_and_message in crates/lean_xmss/src/scheme.rs.
#[test]
fn verifies_the_lean_xmss_known_answer() {
    let mut lines = include_str!("../test_vectors/known_answer.hex").lines();
    let public_key =
        XmssPublicKey::from_bytes(&hex::decode(lines.next().unwrap()).unwrap()).unwrap();
    let signature =
        XmssSignature::from_bytes(&hex::decode(lines.next().unwrap()).unwrap()).unwrap();
    let message = std::array::from_fn(|i| (7 * i + 3) as u8);
    assert_eq!(signature.leaf_index(), 0xA5C3_7E19);
    assert!(verify(&public_key, &message, &signature));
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

/// Cross-check public keys and SHA-256 digests of signatures and caches against
/// py-lean-pq 0.25.0 for the same seed, leaf range, message and leaf index.
#[test]
fn matches_python_bindings() {
    let vectors = [
        (
            0x01,
            0x02,
            LEAVES,
            LEAF,
            "0xebca437c4df3c3e6cf2d7f5f56f72d62021a6ce5b1980b7268e2fdd18d339125486cd62e4492a8b1",
            "8a46e2104db01e5c358f9db51d32f5a077876ffdd07c1f58bb7005b0eb2bcecd",
            "87b08de2be12d830f627151edf29a1d9e73e5f1b26714e7b798e97a0cb1a2101",
        ),
        (
            0x34,
            0xf2,
            LEAVES,
            LAST_LEAF,
            "0x4cd49bb45e83d27fcda0fd3dcfd4a227435b16d47df7718833ffcec2be394ef2ed9d446231a56193",
            "41cdfe1000f85846d99b0683c4a37544aecedba0f4b8727a1bdf2a6ec825820d",
            "05fddbddf95ec6823dcc2d2749315e5fae1da6362a5f70b86b5937c115735f26",
        ),
        (
            0x34,
            0xf2,
            0..=15,
            3,
            "0x13bb80d0acbf1419e2bc24cc8770229036f262b06852db0526b7f3fe67601bc02cf56bb642ccd43e",
            "9c47332a8b83a735bcfc4820752430841dd68eeef5d59a040ff13d6977add341",
            "68a3779a9e4117f550d06fe3fa4dc8a819291da7afe90916ae8156b774904a36",
        ),
        // A range that spans two of the subtrees that a signature recomputes.
        (
            0x34,
            0xf2,
            1020..=1030,
            1024,
            "0x6d0f963fd81d1d83efbca902dc75845340e7c89240d4a35eb16c3ea0b3b4e8931db558d536b269b2",
            "2e67006e9c3425aace150f6628f02fe5e3df2e990feb5a6ab37d42813ab499e5",
            "0245d1c3009f55a68eb67841538090b27e583bbb2ec6844765035f5ff2244682",
        ),
    ];
    for (seed_byte, message_byte, leaf_indices, leaf, public_key, signature_digest, cache_digest) in
        vectors
    {
        let secret_key = XmssSecretKey::from_seed_pruned(&seed(seed_byte), leaf_indices).unwrap();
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
    bytes[..4].copy_from_slice(&(LEAF + 1).to_be_bytes());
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
    assert!(!verify(
        &public_key,
        &message(2),
        &XmssSignature::from(bytes)
    ));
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
    assert_eq!(signature.leaf_index(), u32::from_be_bytes([0, 1, 2, 3]));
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
    assert!(serde_json::from_str::<XmssPublicKey>(&format!("\"{}\"", "ab".repeat(40))).is_err());
    assert!(serde_json::from_str::<XmssPublicKey>(&format!("\"0x{}\"", "zz".repeat(40))).is_err());
    assert!(serde_json::from_str::<XmssPublicKey>(&format!("\"0x{}\"", "ab".repeat(32))).is_err());
    assert!(serde_json::from_str::<XmssSignature>(&format!("\"0x{}\"", "ab".repeat(40))).is_err());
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
        assert_eq!(signature.tree_hash_root().0, independent_merkle_root(&raw));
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
