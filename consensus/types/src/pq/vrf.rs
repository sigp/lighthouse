use rayon::prelude::*;
use sha3::{
    Shake256,
    digest::{ExtendableOutput, Update, XofReader},
};
use ssz_types::FixedVector;
use zeroize::Zeroizing;

use crate::core::{
    Bytes40, Slot,
    consts::pq::{VRF_LEAF_DOMAIN, VRF_SECRET_BATCH_SIZE, VRF_SECRET_DOMAIN, VRF_TREE_DEPTH},
};

/// The root of a validator's VRF tree (the spec's `VRFRoot`).
pub type VrfRoot = Bytes40;

/// `VRF_TREE_DEPTH + 1`: a secret followed by the Merkle branch of the leaf that commits to it.
///
/// `VRF_TREE_DEPTH` is a constant (not a preset value) in the spec, so this is not part of
/// `EthSpec`.
pub type VrfProofLength = typenum::U33;

/// A secret committed to by a leaf of the tree under a validator's VRF root, followed by the
/// leaf's Merkle branch (the spec's `VRFProof`). It is the RANDAO reveal of a PQ block.
pub type VrfProof = FixedVector<Bytes40, VrfProofLength>;

/// The first 40 bytes of the SHAKE256 output of the concatenation of `parts` (the spec's
/// `shake256`).
pub fn shake256(parts: &[&[u8]]) -> Bytes40 {
    let mut hasher = Shake256::default();
    for part in parts {
        hasher.update(part);
    }
    let mut output = Bytes40::ZERO;
    hasher.finalize_xof().read(output.as_mut_slice());
    output
}

/// The SHAKE256 output stream that holds the secrets of `batch`, one after the other: those of
/// the indices `batch * VRF_SECRET_BATCH_SIZE..(batch + 1) * VRF_SECRET_BATCH_SIZE`.
fn vrf_secret_batch_stream(vrf_seed: &[u8; 32], batch: u64) -> impl XofReader {
    let mut hasher = Shake256::default();
    hasher.update(VRF_SECRET_DOMAIN);
    hasher.update(vrf_seed);
    hasher.update(&batch.to_le_bytes());
    hasher.finalize_xof()
}

/// The first `count` secrets of `batch`, read from its output stream in one piece.
fn read_vrf_secrets(vrf_seed: &[u8; 32], batch: u64, count: usize) -> Vec<Bytes40> {
    let mut output = vec![0; count.saturating_mul(Bytes40::len_bytes())];
    vrf_secret_batch_stream(vrf_seed, batch).read(&mut output);
    output
        .as_chunks::<{ Bytes40::len_bytes() }>()
        .0
        .iter()
        .copied()
        .map(Bytes40::from)
        .collect()
}

/// The secret for `index` of the VRF tree derived from `vrf_seed` (the spec's
/// `compute_vrf_secret`).
pub fn compute_vrf_secret(vrf_seed: &[u8; 32], index: u64) -> Bytes40 {
    let batch = index.checked_div(VRF_SECRET_BATCH_SIZE).unwrap_or_default();
    let index_in_batch = index.checked_rem(VRF_SECRET_BATCH_SIZE).unwrap_or_default() as usize;
    // The secret is the one after those of the lower indices of the batch.
    read_vrf_secrets(vrf_seed, batch, index_in_batch.saturating_add(1))
        .last()
        .copied()
        .unwrap_or_default()
}

/// The secrets of the `VRF_SECRET_BATCH_SIZE` indices of `batch`, in order: as
/// `compute_vrf_secret` for each of them, from a single SHAKE256 output stream.
pub fn compute_vrf_secret_batch(vrf_seed: &[u8; 32], batch: u64) -> Vec<Bytes40> {
    read_vrf_secrets(vrf_seed, batch, VRF_SECRET_BATCH_SIZE as usize)
}

/// The leaf at `index` of a VRF tree, which commits to `secret` (the spec's
/// `compute_vrf_leaf`).
///
/// A leaf commits to its index as well as its secret, so no two leaves of a tree are the same.
pub fn compute_vrf_leaf(secret: &Bytes40, index: u64) -> Bytes40 {
    shake256(&[VRF_LEAF_DOMAIN, secret.as_slice(), &index.to_le_bytes()])
}

/// The parent of two nodes of a VRF tree.
pub fn hash_vrf_nodes(left: &Bytes40, right: &Bytes40) -> Bytes40 {
    shake256(&[left.as_slice(), right.as_slice()])
}

/// The root that `proof` gives for the leaf at index `slot`.
///
/// Returns `None` if `proof` holds no secret, which its fixed length rules out.
pub fn compute_vrf_proof_root(proof: &VrfProof, slot: Slot) -> Option<VrfRoot> {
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
pub fn is_valid_vrf_proof(proof: &VrfProof, slot: Slot, vrf_root: VrfRoot) -> bool {
    compute_vrf_proof_root(proof, slot) == Some(vrf_root)
}

/// The depth of the subtrees whose roots a `VrfTree` keeps: `VRF_SECRET_BATCH_SIZE` leaves
/// each, so that the secrets of a subtree are those of one batch.
///
/// Keeping the roots of small subtrees, and deriving one subtree again for each proof, takes
/// a thousandth of the memory of the whole tree.
const VRF_SUBTREE_DEPTH: usize = VRF_SECRET_BATCH_SIZE.ilog2() as usize;

/// The VRF tree of a validator, derived from its VRF seed (the spec's `compute_vrf_node`,
/// `compute_vrf_root` and `compute_vrf_proof`), with only the leaves of the first
/// `2^populated_depth` slots populated.
///
/// The spec's tree has a leaf for each of `2^VRF_TREE_DEPTH` slots, which takes billions of
/// hashes to derive. As in leanVM, subtrees outside the populated slots are represented by
/// surrogate nodes derived from the seed, height and node index. This pruned root differs
/// from the full tree's root. A validator registers its pruned root and must use the same depth
/// to prove at any populated slot.
pub struct VrfTree {
    seed: Zeroizing<[u8; 32]>,
    populated_depth: usize,
    /// The roots of the subtrees of `subtree_depth()` that hold the populated leaves.
    subtree_roots: Vec<Bytes40>,
}

impl VrfTree {
    /// Derives the tree of `vrf_seed` with its first `2^populated_depth` leaves populated.
    ///
    /// This takes about `2 * 2^populated_depth` hashes, spread over the rayon pool that the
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
    ///
    /// A subtree is at most as large as a batch of secrets, and starts where a batch does.
    fn subtree_leaves(&self, subtree_index: u64) -> Vec<Bytes40> {
        let subtree_leaves = 1u64 << self.subtree_depth();
        let start = subtree_index.saturating_mul(subtree_leaves);
        let batch = start.checked_div(VRF_SECRET_BATCH_SIZE).unwrap_or_default();
        compute_vrf_secret_batch(&self.seed, batch)
            .iter()
            .zip(start..start.saturating_add(subtree_leaves))
            .map(|(secret, index)| compute_vrf_leaf(secret, index))
            .collect()
    }

    /// The number of slots that the tree has a proof for.
    pub fn populated_slots(&self) -> u64 {
        1u64 << self.populated_depth
    }

    /// The root of the tree, which the validator registers as its VRF root.
    pub fn root(&self) -> VrfRoot {
        let populated_root = merkle_root(self.subtree_roots.clone(), 0, &mut Vec::new());
        self.pruned_siblings()
            .fold(populated_root, |node, sibling| {
                hash_vrf_nodes(&node, &sibling)
            })
    }

    /// Every subtree above a populated leaf at or above `populated_depth` is the left child
    /// at index 0. Its right sibling at index 1 lies wholly outside the populated slots.
    fn pruned_siblings(&self) -> impl Iterator<Item = Bytes40> + '_ {
        (self.populated_depth..VRF_TREE_DEPTH).map(|height| {
            shake256(&[
                b"VRF_SURROGATE",
                self.seed.as_slice(),
                &1u64.to_le_bytes(),
                &[height as u8],
            ])
        })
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
        proof.extend(self.pruned_siblings());
        VrfProof::new(proof).ok()
    }
}

/// The root of the Merkle tree with the leaves `nodes`, whose number is a power of two. The
/// siblings on the path from the leaf at `index` to the root are appended to `branch`, bottom
/// up.
fn merkle_root(mut nodes: Vec<Bytes40>, mut index: usize, branch: &mut Vec<Bytes40>) -> Bytes40 {
    while nodes.len() > 1 {
        if let Some(sibling) = nodes.get(index ^ 1) {
            branch.push(*sibling);
        }
        nodes = nodes
            .as_chunks::<2>()
            .0
            .iter()
            .map(|[left, right]| hash_vrf_nodes(left, right))
            .collect();
        index /= 2;
    }
    nodes.first().copied().unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The secrets for the indices below `populated` of the tree derived from `seed`: for each
    /// batch, consecutive 40-byte pieces of the SHAKE256 output of
    /// `"VRF_SECRET" || seed || uint64(batch)`.
    fn reference_secrets(seed: &[u8; 32], populated: u64) -> Vec<Bytes40> {
        let batch_size = VRF_SECRET_BATCH_SIZE as usize;
        (0..populated.div_ceil(VRF_SECRET_BATCH_SIZE))
            .flat_map(|batch| {
                let mut preimage = b"VRF_SECRET".to_vec();
                preimage.extend_from_slice(seed);
                preimage.extend_from_slice(&batch.to_le_bytes());
                shake256_output(&preimage, 40 * batch_size)
                    .chunks(40)
                    .map(Bytes40::from_slice)
                    .collect::<Vec<_>>()
            })
            .take(populated as usize)
            .collect()
    }

    /// A reference node of the tree with the given populated secrets.
    fn node(seed: &[u8; 32], secrets: &[Bytes40], height: usize, index: u64) -> Bytes40 {
        if index << height >= secrets.len() as u64 {
            let mut preimage = b"VRF_SURROGATE".to_vec();
            preimage.extend_from_slice(seed);
            preimage.extend_from_slice(&index.to_le_bytes());
            preimage.push(height as u8);
            return Bytes40::from_slice(&shake256_output(&preimage, 40));
        }
        if height == 0 {
            return compute_vrf_leaf(&secrets[index as usize], index);
        }
        hash_vrf_nodes(
            &node(seed, secrets, height - 1, 2 * index),
            &node(seed, secrets, height - 1, 2 * index + 1),
        )
    }

    fn proof(seed: &[u8; 32], secrets: &[Bytes40], slot: u64) -> VrfProof {
        let mut items = vec![secrets[slot as usize]];
        for height in 0..VRF_TREE_DEPTH {
            items.push(node(seed, secrets, height, (slot >> height) ^ 1));
        }
        VrfProof::new(items).unwrap()
    }

    #[test]
    fn proof_length_is_the_tree_depth_plus_the_secret() {
        use typenum::Unsigned;
        assert_eq!(VrfProofLength::to_usize(), VRF_TREE_DEPTH + 1);
    }

    /// SHAKE256 of `data`, with `length` bytes of output.
    fn shake256_output(data: &[u8], length: usize) -> Vec<u8> {
        let mut hasher = Shake256::default();
        hasher.update(data);
        let mut output = vec![0; length];
        hasher.finalize_xof().read(&mut output);
        output
    }

    #[test]
    fn shake256_is_the_fips_202_function_truncated() {
        // SHAKE256 of the empty message (FIPS 202), first 40 bytes.
        assert_eq!(
            hex::encode(shake256(&[])),
            "46b9dd2b0ba88d13233b3feb743eeb243fcd52ea62b81b82b50c27646ed5762fd75dc4ddd8c0f200"
        );
        // The parts are concatenated.
        assert_eq!(shake256(&[b"ab", b"c"]), shake256(&[b"abc"]));
        assert_eq!(
            shake256(&[b"abc"]).as_slice(),
            shake256_output(b"abc", 40).as_slice()
        );
    }

    #[test]
    fn leaf_and_secret_preimages() {
        // The secrets of a batch are consecutive 40-byte pieces of the SHAKE256 output of
        // "VRF_SECRET" || seed || uint64(batch), and a leaf is shake256("VRF_LEAF" || secret ||
        // uint64(index)), with the integers little-endian.
        let seed = [7; 32];
        for (index, batch, index_in_batch) in [
            (5_u64, 0_u64, 5_usize),
            (1023, 0, 1023),
            (1024, 1, 0),
            (3000, 2, 952),
        ] {
            let mut preimage = b"VRF_SECRET".to_vec();
            preimage.extend_from_slice(&seed);
            preimage.extend_from_slice(&batch.to_le_bytes());
            let stream = shake256_output(&preimage, 40 * (index_in_batch + 1));
            let secret = compute_vrf_secret(&seed, index);
            assert_eq!(secret.as_slice(), &stream[40 * index_in_batch..]);
            assert_eq!(
                compute_vrf_secret_batch(&seed, batch)[index_in_batch],
                secret
            );

            let mut preimage = b"VRF_LEAF".to_vec();
            preimage.extend_from_slice(secret.as_slice());
            preimage.extend_from_slice(&index.to_le_bytes());
            assert_eq!(
                compute_vrf_leaf(&secret, index).as_slice(),
                shake256_output(&preimage, 40).as_slice()
            );
        }
        assert_eq!(compute_vrf_secret_batch(&seed, 3).len(), 1024);
    }

    #[test]
    fn tree_matches_the_reference_nodes() {
        let seed = [9; 32];
        // Shallower than, as deep as, and deeper than the subtrees that the tree keeps.
        for populated_depth in [0, 3, VRF_SUBTREE_DEPTH, VRF_SUBTREE_DEPTH + 2] {
            let populated = 1u64 << populated_depth;
            let tree = VrfTree::new(&seed, populated_depth);
            assert_eq!(tree.populated_slots(), populated);
            let secrets = reference_secrets(&seed, populated);
            let root = node(&seed, &secrets, VRF_TREE_DEPTH, 0);
            assert_eq!(tree.root(), root);

            for slot in [0, 1, populated / 2, populated - 1]
                .into_iter()
                .filter(|slot| *slot < populated)
            {
                let tree_proof = tree.proof(Slot::new(slot)).unwrap();
                assert_eq!(tree_proof, proof(&seed, &secrets, slot));
                assert!(is_valid_vrf_proof(&tree_proof, Slot::new(slot), root));
            }
            assert!(tree.proof(Slot::new(populated)).is_none());
        }
    }

    #[test]
    fn pruned_tree_matches_lean_vrf_bindings() {
        use ssz::Encode;

        // leanVM bindings-v0.24.0-beta.1, seed [9; 32], inclusive slot range 0..=1023.
        let tree = VrfTree::new(&[9; 32], 10);
        assert_eq!(
            hex::encode(tree.root()),
            "0f698fdb8356588072fd0dbb0b78dbb07a48ed3e1d338a4fd70aa01a7c30f2452663a997808be731"
        );
        let proof = tree.proof(Slot::new(513)).unwrap().as_ssz_bytes();
        assert_eq!(
            hex::encode(shake256(&[proof.as_slice()])),
            "df6d4e8859ac463b7391c027bc0c95968119817acdfe6b6cd6d4be5ed14b0f2d79fcb7626b9aa1a2"
        );
    }

    #[test]
    fn proofs_verify_against_the_root_only_at_their_slot() {
        let seed = [3; 32];
        let populated = 8;
        let secrets = reference_secrets(&seed, populated);
        let root = node(&seed, &secrets, VRF_TREE_DEPTH, 0);

        for slot in 0..populated {
            assert_eq!(secrets[slot as usize], compute_vrf_secret(&seed, slot));
            let proof = proof(&seed, &secrets, slot);
            assert!(is_valid_vrf_proof(&proof, Slot::new(slot), root));
            // The leaf commits to its index, and the path follows the slot's bits.
            assert!(!is_valid_vrf_proof(&proof, Slot::new(slot ^ 1), root));
            assert!(!is_valid_vrf_proof(&proof, Slot::new(slot), Bytes40::ZERO));

            // Another secret.
            let mut items = proof.to_vec();
            items[0] = compute_vrf_secret(&seed, slot + 1);
            let forged = VrfProof::new(items).unwrap();
            assert!(!is_valid_vrf_proof(&forged, Slot::new(slot), root));

            // A changed sibling.
            let mut items = proof.to_vec();
            items[VRF_TREE_DEPTH] = Bytes40::repeat_byte(1);
            let forged = VrfProof::new(items).unwrap();
            assert!(!is_valid_vrf_proof(&forged, Slot::new(slot), root));
        }
    }
}
