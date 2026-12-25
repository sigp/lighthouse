use super::*;
use ethereum_hashing::hash32_concat;
use ssz::{Decode, DecodeError, Encode};

const LOG2_LEAVES: u32 = 10;
const LAST_LEAF: LeafIndex = (1 << LOG2_LEAVES) - 1;
const LEAF: LeafIndex = 7;

fn seed(byte: u8) -> [u8; XMSS_SECRET_KEY_BYTES_LEN] {
    [byte; XMSS_SECRET_KEY_BYTES_LEN]
}

fn message(byte: u8) -> [u8; XMSS_MESSAGE_BYTES_LEN] {
    [byte; XMSS_MESSAGE_BYTES_LEN]
}

fn secret_key(seed_byte: u8) -> XmssSecretKey {
    XmssSecretKey::from_seed_pruned(&seed(seed_byte), LOG2_LEAVES).unwrap()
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
    assert_eq!(secret_key.leaf_indices(), 0..=LAST_LEAF);

    for leaf in [0, LEAF, LAST_LEAF] {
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
    for leaf_index in [LAST_LEAF + 1, LeafIndex::MAX] {
        assert_eq!(
            secret_key.sign(&message(2), leaf_index).unwrap_err(),
            Error::LeafOutOfRange {
                leaf_index,
                first: 0,
                last: LAST_LEAF
            }
        );
    }
}

#[test]
fn a_key_has_between_one_and_2_pow_32_leaves() {
    assert_eq!(
        XmssSecretKey::from_seed_pruned(&seed(1), 33).unwrap_err(),
        Error::TooManyLeaves(33)
    );
    let single = XmssSecretKey::from_seed_pruned(&seed(1), 0).unwrap();
    let signature = single.sign(&message(2), 0).unwrap();
    assert!(verify(&single.public_key(), &message(2), &signature));
    assert!(single.sign(&message(2), 1).is_err());
}

#[test]
fn the_public_key_depends_on_the_leaves() {
    let public_key = secret_key(1).public_key();
    for log2_leaves in [LOG2_LEAVES - 1, LOG2_LEAVES + 1] {
        let other = XmssSecretKey::from_seed_pruned(&seed(1), log2_leaves).unwrap();
        assert_ne!(other.public_key(), public_key);
    }
    assert_eq!(secret_key(1).public_key(), public_key);
}

/// Fixture from leanVM bindings-v0.26.0, crates/lean_xmss/tests/lean_xmss/known_answer.hex.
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
/// py-lean-pq 0.26.0 for the same seed, number of leaves, message and leaf index.
#[test]
fn matches_python_bindings() {
    let vectors = [
        (
            0x01,
            0x02,
            LOG2_LEAVES,
            LEAF,
            "0xe73873869fc0818b71de07e0e09890162e6d4ca1ac0a937f67692b8273d8aa2c3d619fa2bf296e89",
            "10fb3a4c7f7ac0e1855844288b37072af6339a26bd63715d896529285f7bbee2",
            "4af1d0609a4d656e21012f0a020d75e142187bdca5d2d8523169888e2fd44b7f",
        ),
        (
            0x34,
            0xf2,
            LOG2_LEAVES,
            LAST_LEAF,
            "0x5e4634d257c5b55fcf39cdf11c4272dac4beeffdea65839a2b8ef7c4281c4ed884164e7fd4876ad1",
            "12d7e26b2d3e074c13a14c076a3d2fe7b244a9f31f19fa8a189ab5bb13025520",
            "9c8eb3e05a7ea92def065d22d16fa070874fedcdc476b63896fd93868541d37a",
        ),
        (
            0x34,
            0xf2,
            4,
            3,
            "0x13bb80d0acbf1419e2bc24cc8770229036f262b06852db0526b7f3fe67601bc02cf56bb642ccd43e",
            "9c47332a8b83a735bcfc4820752430841dd68eeef5d59a040ff13d6977add341",
            "68a3779a9e4117f550d06fe3fa4dc8a819291da7afe90916ae8156b774904a36",
        ),
        // A key that spans two of the subtrees that a signature recomputes.
        (
            0x34,
            0xf2,
            11,
            1024,
            "0xb301c72c6ef85f2fd13b6311971de296d7c46854b8175023797697dbc1353a11b4d06170f59c0379",
            "30090b3c1265d95db8e0877dafacdeeb67fa900a41b48e68fb9c669bc82d20a8",
            "68a546bfa62877382298c4f2e356f8f73eafaeeb25f03c4b8ef67eebc6269afc",
        ),
    ];
    for (seed_byte, message_byte, log2_leaves, leaf, public_key, signature_digest, cache_digest) in
        vectors
    {
        let secret_key = XmssSecretKey::from_seed_pruned(&seed(seed_byte), log2_leaves).unwrap();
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
    let key = XmssSecretKey::from_seed_pruned(&seed, 11).unwrap();
    let bytes = key.cache_to_bytes();
    assert_eq!(bytes[..4], 0_u32.to_le_bytes());
    assert_eq!(bytes[4..8], 2047_u32.to_le_bytes());

    let restored = XmssSecretKey::from_cache_bytes(&seed, key.public_key(), &bytes).unwrap();
    assert_eq!(restored.public_key(), key.public_key());
    assert_eq!(restored.leaf_indices(), 0..=2047);
    assert_eq!(restored.cache_to_bytes(), bytes);
    for leaf in [0, 1023, 1024, 2047] {
        assert_eq!(
            restored.sign(&message, leaf).unwrap(),
            key.sign(&message, leaf).unwrap(),
            "leaf {leaf}"
        );
    }
    assert!(restored.sign(&message, 2048).is_err());

    let reload = |data: &[u8]| XmssSecretKey::from_cache_bytes(&seed, key.public_key(), data);
    // Truncated, extended, a range that does not start at leaf 0, another number of leaves.
    assert!(reload(&bytes[..bytes.len() - 1]).is_none());
    assert!(reload(&bytes[..7]).is_none());
    let mut extended = bytes.clone();
    extended.push(0);
    assert!(reload(&extended).is_none());
    let mut other_range = bytes.clone();
    other_range[0] ^= 1;
    assert!(reload(&other_range).is_none());
    let mut fewer_leaves = bytes[..8 + 20].to_vec();
    fewer_leaves[4..8].copy_from_slice(&1023_u32.to_le_bytes());
    assert!(reload(&fewer_leaves).is_none());
    // Another seed, another public key.
    assert!(XmssSecretKey::from_cache_bytes(&[0x35; 32], key.public_key(), &bytes).is_none());
    assert!(XmssSecretKey::from_cache_bytes(&seed, XmssPublicKey::empty(), &bytes).is_none());
}

#[test]
fn cache_with_a_tampered_tree_level_is_refused() {
    let seed = seed(0x34);
    let key = XmssSecretKey::from_seed_pruned(&seed, 11).unwrap();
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
    let other_key = XmssSecretKey::from_seed_pruned(&seed(9), LOG2_LEAVES)
        .unwrap()
        .public_key();
    assert_ne!(other_key, public_key);
    assert!(!verify(&other_key, &message(2), &signature));
    // The same seed with another number of leaves.
    let other_leaves = XmssSecretKey::from_seed_pruned(&seed(1), LOG2_LEAVES - 1)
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
        XmssSecretKey::from_seed_bytes_pruned(&[0; 31], LOG2_LEAVES).unwrap_err(),
        Error::InvalidByteLength {
            len: 31,
            expected: 32
        }
    );
    let from_slice = XmssSecretKey::from_seed_bytes_pruned(&seed(6), LOG2_LEAVES).unwrap();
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
