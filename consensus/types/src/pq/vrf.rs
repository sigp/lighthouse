use alloy_primitives::keccak256;
use ssz_types::FixedVector;

use crate::core::{
    Hash256, Slot,
    consts::pq::{VRF_LEAF_DOMAIN, VRF_SECRET_DOMAIN},
};

/// `VRF_TREE_DEPTH + 1`: a secret followed by the Merkle branch of the leaf that commits to it.
///
/// `VRF_TREE_DEPTH` is a constant (not a preset value) in the spec, so this is not part of
/// `EthSpec`.
pub type VrfProofLength = typenum::U32;

/// A secret committed to by a leaf of the tree under a validator's VRF root, followed by the
/// leaf's Merkle branch (the spec's `VRFProof`). It is the RANDAO reveal of a PQ block.
pub type VrfProof = FixedVector<Hash256, VrfProofLength>;

/// The secret for `index` of the VRF tree derived from `vrf_seed` (the spec's
/// `compute_vrf_secret`).
pub fn compute_vrf_secret(vrf_seed: &[u8; 32], index: u64) -> Hash256 {
    keccak256([VRF_SECRET_DOMAIN, vrf_seed, &index.to_le_bytes()].concat())
}

/// The leaf at `index` of a VRF tree, which commits to `secret` (the spec's
/// `compute_vrf_leaf`).
///
/// A leaf commits to its index as well as its secret, so no two leaves of a tree are the same.
pub fn compute_vrf_leaf(secret: &Hash256, index: u64) -> Hash256 {
    keccak256([VRF_LEAF_DOMAIN, secret.as_slice(), &index.to_le_bytes()].concat())
}

/// The parent of two nodes of a VRF tree.
pub fn hash_vrf_nodes(left: &Hash256, right: &Hash256) -> Hash256 {
    let mut preimage = [0; 64];
    let (left_bytes, right_bytes) = preimage.split_at_mut(32);
    left_bytes.copy_from_slice(left.as_slice());
    right_bytes.copy_from_slice(right.as_slice());
    keccak256(preimage)
}

/// The root that `proof` gives for the leaf at index `slot`.
///
/// Returns `None` if `proof` holds no secret, which its fixed length rules out.
pub fn compute_vrf_proof_root(proof: &VrfProof, slot: Slot) -> Option<Hash256> {
    let (secret, branch) = proof.split_first()?;
    let slot = slot.as_u64();
    Some(branch.iter().enumerate().fold(
        compute_vrf_leaf(secret, slot),
        |value, (height, sibling)| {
            // The branch has `VRF_TREE_DEPTH` siblings, so `height` is below 64.
            if (slot >> height) & 1 == 1 {
                hash_vrf_nodes(sibling, &value)
            } else {
                hash_vrf_nodes(&value, sibling)
            }
        },
    ))
}

/// Whether `proof` reveals the secret that the leaf at index `slot` of the tree under
/// `vrf_root` commits to (the spec's `is_valid_vrf_proof`, given the validator's VRF root).
pub fn is_valid_vrf_proof(proof: &VrfProof, slot: Slot, vrf_root: Hash256) -> bool {
    compute_vrf_proof_root(proof, slot) == Some(vrf_root)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::consts::pq::VRF_TREE_DEPTH;

    /// The node at `index` among the nodes `height` levels above the leaves of the tree whose
    /// leaves below `populated` are derived from `seed` and whose other leaves are zero.
    ///
    /// Only the nodes that a proof for a low slot needs are ever computed: a subtree without
    /// populated leaves is a chain of hashes of the zero leaf.
    fn node(
        seed: &[u8; 32],
        height: usize,
        index: u64,
        populated: u64,
        zeros: &[Hash256],
    ) -> Hash256 {
        if index << height >= populated {
            return zeros[height];
        }
        if height == 0 {
            return compute_vrf_leaf(&compute_vrf_secret(seed, index), index);
        }
        hash_vrf_nodes(
            &node(seed, height - 1, 2 * index, populated, zeros),
            &node(seed, height - 1, 2 * index + 1, populated, zeros),
        )
    }

    fn zero_subtree_roots() -> Vec<Hash256> {
        let mut zeros = vec![Hash256::ZERO];
        for height in 0..VRF_TREE_DEPTH {
            zeros.push(hash_vrf_nodes(&zeros[height], &zeros[height]));
        }
        zeros
    }

    fn proof(seed: &[u8; 32], slot: u64, populated: u64, zeros: &[Hash256]) -> VrfProof {
        let mut items = vec![compute_vrf_secret(seed, slot)];
        for height in 0..VRF_TREE_DEPTH {
            items.push(node(seed, height, (slot >> height) ^ 1, populated, zeros));
        }
        VrfProof::new(items).unwrap()
    }

    #[test]
    fn proof_length_is_the_tree_depth_plus_the_secret() {
        use typenum::Unsigned;
        assert_eq!(VrfProofLength::to_usize(), VRF_TREE_DEPTH + 1);
    }

    #[test]
    fn leaf_and_secret_preimages() {
        // keccak256("VRF_SECRET" || seed || uint64(5)) and keccak256("VRF_LEAF" || secret ||
        // uint64(5)), with the index little-endian.
        let seed = [7; 32];
        let mut preimage = b"VRF_SECRET".to_vec();
        preimage.extend_from_slice(&seed);
        preimage.extend_from_slice(&[5, 0, 0, 0, 0, 0, 0, 0]);
        let secret = compute_vrf_secret(&seed, 5);
        assert_eq!(secret, keccak256(&preimage));

        let mut preimage = b"VRF_LEAF".to_vec();
        preimage.extend_from_slice(secret.as_slice());
        preimage.extend_from_slice(&[5, 0, 0, 0, 0, 0, 0, 0]);
        assert_eq!(compute_vrf_leaf(&secret, 5), keccak256(&preimage));
    }

    #[test]
    fn proofs_verify_against_the_root_only_at_their_slot() {
        let seed = [3; 32];
        let populated = 8;
        let zeros = zero_subtree_roots();
        let root = node(&seed, VRF_TREE_DEPTH, 0, populated, &zeros);

        for slot in 0..populated {
            let proof = proof(&seed, slot, populated, &zeros);
            assert!(is_valid_vrf_proof(&proof, Slot::new(slot), root));
            // The leaf commits to its index, and the path follows the slot's bits.
            assert!(!is_valid_vrf_proof(&proof, Slot::new(slot ^ 1), root));
            assert!(!is_valid_vrf_proof(&proof, Slot::new(slot), Hash256::ZERO));

            // Another secret.
            let mut items = proof.to_vec();
            items[0] = compute_vrf_secret(&seed, slot + 1);
            let forged = VrfProof::new(items).unwrap();
            assert!(!is_valid_vrf_proof(&forged, Slot::new(slot), root));

            // A changed sibling.
            let mut items = proof.to_vec();
            items[VRF_TREE_DEPTH] = Hash256::repeat_byte(1);
            let forged = VrfProof::new(items).unwrap();
            assert!(!is_valid_vrf_proof(&forged, Slot::new(slot), root));
        }
    }
}
