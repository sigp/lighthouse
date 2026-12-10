use alloy_primitives::keccak256;
use rayon::prelude::*;
use ssz_types::FixedVector;
use zeroize::Zeroizing;

use crate::core::{
    Hash256, Slot,
    consts::pq::{VRF_LEAF_DOMAIN, VRF_SECRET_DOMAIN, VRF_TREE_DEPTH},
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

/// The depth of the subtrees whose roots a `VrfTree` keeps: `2^10` leaves each.
///
/// Keeping the roots of small subtrees, and deriving one subtree again for each proof, takes
/// a thousandth of the memory of the whole tree.
const VRF_SUBTREE_DEPTH: usize = 10;

/// The VRF tree of a validator, derived from its VRF seed (the spec's `compute_vrf_node`,
/// `compute_vrf_root` and `compute_vrf_proof`), with only the leaves of the first
/// `2^populated_depth` slots populated.
///
/// The spec's tree has a leaf for each of `2^VRF_TREE_DEPTH` slots, which takes billions of
/// hashes to derive. Here the leaves from `2^populated_depth` on are zero, so the root differs
/// from the spec's `compute_vrf_root(vrf_seed)` unless `populated_depth` is `VRF_TREE_DEPTH`.
/// That is a valid tree: a proof verifies against the root for every populated slot, and the
/// validator cannot propose at a later one. A validator registers the root of the tree it
/// keeps, and must keep using a tree of the same depth.
pub struct VrfTree {
    seed: Zeroizing<[u8; 32]>,
    populated_depth: usize,
    /// The roots of the subtrees of `subtree_depth()` that hold the populated leaves.
    subtree_roots: Vec<Hash256>,
}

impl VrfTree {
    /// Derives the tree of `vrf_seed` with its first `2^populated_depth` leaves populated.
    ///
    /// This takes about `3 * 2^populated_depth` hashes, spread over the rayon pool that the
    /// caller runs in. `populated_depth` is capped at `VRF_TREE_DEPTH`.
    pub fn new(vrf_seed: &[u8; 32], populated_depth: usize) -> Self {
        let populated_depth = populated_depth.min(VRF_TREE_DEPTH);
        let mut tree = Self {
            seed: Zeroizing::new(*vrf_seed),
            populated_depth,
            subtree_roots: Vec::new(),
        };
        let subtree_count = 1u64 << populated_depth.saturating_sub(tree.subtree_depth());
        tree.subtree_roots = (0..subtree_count)
            .into_par_iter()
            .map(|subtree_index| {
                merkle_root(tree.subtree_leaves(subtree_index), 0, &mut Vec::new())
            })
            .collect();
        tree
    }

    fn subtree_depth(&self) -> usize {
        self.populated_depth.min(VRF_SUBTREE_DEPTH)
    }

    /// The leaves of the subtree at `subtree_index`.
    fn subtree_leaves(&self, subtree_index: u64) -> Vec<Hash256> {
        let subtree_leaves = 1u64 << self.subtree_depth();
        let start = subtree_index.saturating_mul(subtree_leaves);
        (0..subtree_leaves)
            .map(|offset| {
                let index = start.saturating_add(offset);
                compute_vrf_leaf(&compute_vrf_secret(&self.seed, index), index)
            })
            .collect()
    }

    /// The number of slots that the tree has a proof for.
    pub fn populated_slots(&self) -> u64 {
        1u64 << self.populated_depth
    }

    /// The root of the tree, which the validator registers as its VRF root.
    pub fn root(&self) -> Hash256 {
        let populated_root = merkle_root(self.subtree_roots.clone(), 0, &mut Vec::new());
        zero_subtree_roots()
            .iter()
            .skip(self.populated_depth)
            .fold(populated_root, |node, zero| hash_vrf_nodes(&node, zero))
    }

    /// The VRF proof for `slot`: its secret followed by the Merkle branch of its leaf.
    ///
    /// Returns `None` for a slot whose leaf is not populated.
    pub fn proof(&self, slot: Slot) -> Option<VrfProof> {
        let index = slot.as_u64();
        if index >= self.populated_slots() {
            return None;
        }
        let subtree_index = index >> self.subtree_depth();
        let index_in_subtree = index.checked_sub(subtree_index << self.subtree_depth())?;

        let mut proof = Vec::with_capacity(VRF_TREE_DEPTH.saturating_add(1));
        proof.push(compute_vrf_secret(&self.seed, index));
        merkle_root(
            self.subtree_leaves(subtree_index),
            index_in_subtree as usize,
            &mut proof,
        );
        merkle_root(
            self.subtree_roots.clone(),
            subtree_index as usize,
            &mut proof,
        );
        proof.extend(zero_subtree_roots().iter().skip(self.populated_depth));
        VrfProof::new(proof).ok()
    }
}

/// The root of the Merkle tree with the leaves `nodes`, whose number is a power of two. The
/// siblings on the path from the leaf at `index` to the root are appended to `branch`, bottom
/// up.
fn merkle_root(mut nodes: Vec<Hash256>, mut index: usize, branch: &mut Vec<Hash256>) -> Hash256 {
    while nodes.len() > 1 {
        if let Some(sibling) = nodes.get(index ^ 1) {
            branch.push(*sibling);
        }
        nodes = nodes
            .chunks_exact(2)
            .filter_map(|pair| match pair {
                [left, right] => Some(hash_vrf_nodes(left, right)),
                _ => None,
            })
            .collect();
        index /= 2;
    }
    nodes.first().copied().unwrap_or_default()
}

/// The roots of the subtrees whose leaves are all zero, by height, up to the height below
/// that of the whole tree.
fn zero_subtree_roots() -> [Hash256; VRF_TREE_DEPTH] {
    let mut node = Hash256::ZERO;
    std::array::from_fn(|_| {
        let zero = node;
        node = hash_vrf_nodes(&zero, &zero);
        zero
    })
}

#[cfg(test)]
mod tests {
    use super::*;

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

    /// As `super::zero_subtree_roots`, with the root of the whole tree of zero leaves too.
    fn zero_subtree_roots() -> Vec<Hash256> {
        let mut zeros = vec![Hash256::ZERO];
        for height in 0..VRF_TREE_DEPTH {
            zeros.push(hash_vrf_nodes(&zeros[height], &zeros[height]));
        }
        assert_eq!(zeros[..VRF_TREE_DEPTH], super::zero_subtree_roots());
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
    fn tree_matches_the_reference_nodes() {
        let seed = [9; 32];
        let zeros = zero_subtree_roots();
        // Shallower than, as deep as, and deeper than the subtrees that the tree keeps.
        for populated_depth in [0, 3, VRF_SUBTREE_DEPTH, VRF_SUBTREE_DEPTH + 2] {
            let populated = 1u64 << populated_depth;
            let tree = VrfTree::new(&seed, populated_depth);
            assert_eq!(tree.populated_slots(), populated);
            let root = node(&seed, VRF_TREE_DEPTH, 0, populated, &zeros);
            assert_eq!(tree.root(), root);

            for slot in [0, 1, populated / 2, populated - 1]
                .into_iter()
                .filter(|slot| *slot < populated)
            {
                let tree_proof = tree.proof(Slot::new(slot)).unwrap();
                assert_eq!(tree_proof, proof(&seed, slot, populated, &zeros));
                assert!(is_valid_vrf_proof(&tree_proof, Slot::new(slot), root));
            }
            assert!(tree.proof(Slot::new(populated)).is_none());
        }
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
