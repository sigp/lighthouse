use super::*;
use ethereum_hashing::hash32_concat;
use ssz::{Decode, DecodeError, Encode};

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
