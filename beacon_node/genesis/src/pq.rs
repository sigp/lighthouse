//! PQ key material: the VRF tree of a validator, and the legacy pq-devnet-1 derivation of both
//! seeds from a BLS secret key.
//!
//! pq-devnet-2 validators take their seeds from an ERC-8517 account seed instead. The `legacy_*`
//! functions remain only for interop genesis and the test harnesses that still start from BLS
//! keypairs.

use bls::SecretKey;
use ethereum_hashing::hash32_concat;
use state_processing::pq::{VRF_TREE_DEPTH, compute_vrf_leaf, compute_vrf_secret, hash_vrf_node};
use types::{Hash256, Slot, VrfProof};
use xmss::XmssSecretKey;
use zeroize::Zeroizing;

const POPULATED_DEPTH: usize = 20;
pub const POPULATED_LEAVES: u64 = 1 << POPULATED_DEPTH;
// Keep roots of small subtrees instead of the full 64 MiB tree of each key.
const SUBTREE_DEPTH: usize = 10;
const SUBTREE_LEAVES: u64 = 1 << SUBTREE_DEPTH;

/// The pq-devnet-1 leanXMSS seed, `sha256("leanxmss-seed" || bls_sk)`.
pub fn legacy_xmss_seed_from_bls(key: &SecretKey) -> Zeroizing<[u8; 32]> {
    Zeroizing::new(hash32_concat(b"leanxmss-seed", key.serialize().as_bytes()))
}

/// The pq-devnet-1 VRF seed, `sha256("vrf-seed" || bls_sk)`.
pub fn legacy_vrf_seed_from_bls(key: &SecretKey) -> Zeroizing<[u8; 32]> {
    Zeroizing::new(hash32_concat(b"vrf-seed", key.serialize().as_bytes()))
}

/// Stores the derived first 2^20 leaves as subtree roots and optionally anchors them in the full tree.
pub struct VrfTree {
    seed: Zeroizing<[u8; 32]>,
    subtree_roots: Vec<Hash256>,
    upper_branch: Option<[Hash256; VRF_TREE_DEPTH - POPULATED_DEPTH]>,
}

impl VrfTree {
    /// Build the populated part of the tree from a VRF seed.
    pub fn from_seed(seed: &[u8; 32]) -> Self {
        let seed = Zeroizing::new(*seed);
        let subtree_roots = (0..POPULATED_LEAVES)
            .step_by(SUBTREE_LEAVES as usize)
            .map(|start| {
                let mut nodes = populated_subtree(&seed, start);
                reduce_merkle_nodes(&mut nodes, 0, &mut Vec::new());
                nodes.first().copied().unwrap_or_default()
            })
            .collect();
        Self {
            seed,
            subtree_roots,
            upper_branch: None,
        }
    }

    /// Join the derived first subtree to the published full tree using the slot-zero branch.
    pub fn from_slot_zero_state(
        seed: &[u8; 32],
        root: Hash256,
        branch: &[Hash256; VRF_TREE_DEPTH],
    ) -> Result<Self, &'static str> {
        let upper_branch: [Hash256; VRF_TREE_DEPTH - POPULATED_DEPTH] = *branch
            .last_chunk()
            .ok_or("invalid upper VRF branch length")?;
        if upper_branch
            .iter()
            .zip(zero_hashes().iter().skip(POPULATED_DEPTH))
            .any(|(sibling, zero)| sibling == zero)
        {
            return Err("full PQ VRF state cannot use zero-padded upper siblings");
        }
        let mut tree = Self::from_seed(seed);
        tree.upper_branch = Some(upper_branch);
        let proof = tree
            .proof(Slot::new(0))
            .map_err(|_| "invalid VRF branch length")?;
        if !proof.iter().skip(1).eq(branch.iter()) || tree.root() != root {
            return Err("VRF state does not match the derived key and root");
        }
        Ok(tree)
    }

    pub fn root(&self) -> Hash256 {
        let mut branch = Vec::new();
        let populated = self.populated_root(0, &mut branch).unwrap_or_default();
        if let Some(upper_branch) = self.upper_branch {
            return upper_branch.into_iter().fold(populated, hash_vrf_node);
        }
        Some(populated)
            .into_iter()
            .chain(
                zero_hashes()
                    .into_iter()
                    .skip(POPULATED_DEPTH)
                    .take(VRF_TREE_DEPTH - POPULATED_DEPTH),
            )
            .reduce(hash_vrf_node)
            .unwrap_or_default()
    }

    /// A proof opens the absolute slot, with the sibling of each node ordered bottom-up.
    pub fn proof(&self, slot: Slot) -> Result<VrfProof, types::BeaconStateError> {
        if slot.as_u64() >= POPULATED_LEAVES {
            return Err(types::BeaconStateError::SlotOutOfBounds);
        }
        let index = slot.as_u64();
        let mut proof = Vec::with_capacity(VRF_TREE_DEPTH + 1);
        let zeros = zero_hashes();
        let start = index & !(SUBTREE_LEAVES - 1);
        let mut nodes = populated_subtree(&self.seed, start);
        proof.push(compute_vrf_secret(&self.seed, index));
        reduce_merkle_nodes(&mut nodes, (index % SUBTREE_LEAVES) as usize, &mut proof);
        self.populated_root((index / SUBTREE_LEAVES) as usize, &mut proof);
        if let Some(upper_branch) = &self.upper_branch {
            proof.extend_from_slice(upper_branch);
        } else {
            proof.extend_from_slice(&zeros[POPULATED_DEPTH..VRF_TREE_DEPTH]);
        }
        Ok(VrfProof::new(proof)?)
    }

    fn populated_root(&self, subtree_index: usize, branch: &mut Vec<Hash256>) -> Option<Hash256> {
        let mut nodes = self.subtree_roots.clone();
        reduce_merkle_nodes(&mut nodes, subtree_index, branch);
        nodes.first().copied()
    }
}

fn populated_subtree(seed: &[u8; 32], start: u64) -> Vec<Hash256> {
    (0..SUBTREE_LEAVES)
        .map(|offset| {
            let index = start.saturating_add(offset);
            compute_vrf_leaf(&compute_vrf_secret(seed, index).0, index)
        })
        .collect()
}

fn zero_hashes() -> [Hash256; VRF_TREE_DEPTH] {
    let mut previous = Hash256::ZERO;
    std::array::from_fn(|_| {
        let zero = previous;
        previous = hash_vrf_node(zero, zero);
        zero
    })
}

fn reduce_merkle_nodes(nodes: &mut Vec<Hash256>, mut index: usize, branch: &mut Vec<Hash256>) {
    while nodes.len() > 1 {
        if let Some(sibling) = nodes.get(index ^ 1) {
            branch.push(*sibling);
        }
        let next_len = nodes.len() / 2;
        for position in 0..next_len {
            if let Some([left, right]) = nodes.get(position * 2..).and_then(<[_]>::first_chunk) {
                let parent = hash_vrf_node(*left, *right);
                if let Some(node) = nodes.get_mut(position) {
                    *node = parent;
                }
            }
        }
        nodes.truncate(next_len);
        index /= 2;
    }
}

pub struct PqGenesisKeys {
    pub xmss: XmssSecretKey,
    pub vrf: VrfTree,
}

impl PqGenesisKeys {
    pub fn from_seeds(xmss_seed: &[u8; 32], vrf_seed: &[u8; 32]) -> Self {
        Self {
            xmss: XmssSecretKey::from_seed(xmss_seed),
            vrf: VrfTree::from_seed(vrf_seed),
        }
    }

    /// The pq-devnet-1 derivation, for interop genesis and test harnesses only.
    pub fn legacy_from_bls(key: &SecretKey) -> Self {
        Self::from_seeds(
            &legacy_xmss_seed_from_bls(key),
            &legacy_vrf_seed_from_bls(key),
        )
    }
}

#[cfg(all(test, not(debug_assertions)))]
mod tests {
    use super::*;

    #[test]
    fn pq_ethpandaops_keys_and_vrf_tree_boundaries() {
        let secret = "0x2892f3ba475c3640a67fe730798ad9c4eed3a6d934db85f91c41cfc837ce8834"
            .parse::<Hash256>()
            .unwrap();
        let key = SecretKey::deserialize(secret.as_slice()).unwrap();
        let keys = PqGenesisKeys::legacy_from_bls(&key);
        assert_eq!(
            keys.xmss.public_key(),
            "0x155a29b971da2b771fdf52c768af63fa03f78f25487e3e0ed03d012b7039d88b"
                .parse()
                .unwrap(),
        );
        let root = keys.vrf.root();
        assert_eq!(
            root,
            "0x93a7fc225902ec5204cdbe1c5fb81b774e047bf1258e554e2c1314387265358c"
                .parse::<Hash256>()
                .unwrap(),
        );
        // Independently generated with Python/PyCryptodome using the b5d422b2
        // domain-separated secret and leaf rules. SHA-256 fingerprints the proof bytes.
        for (index, digest) in [
            (
                0,
                "0xe5aa3a6b728c37af0622cba01d51c2bce48557e88382ef35619bd22709a5c7d9",
            ),
            (
                5,
                "0xcc48396f54af076274463c5d6893d2bdd3b709dd095036ca874b76815b5e360d",
            ),
            (
                POPULATED_LEAVES - 1,
                "0xbf6b6a5caeecee1ad73336f0a656ced5b80afad8a774c7fc0dc0b24269e4828e",
            ),
        ] {
            let slot = Slot::new(index);
            let proof = keys.vrf.proof(slot).unwrap();
            let proof_bytes: Vec<_> = proof.iter().flat_map(|node| node.0).collect();
            assert_eq!(
                Hash256::from(ethereum_hashing::hash_fixed(&proof_bytes)),
                digest.parse::<Hash256>().unwrap()
            );
            assert_ne!(proof[0], Hash256::ZERO);
            assert!(state_processing::pq::is_valid_vrf_proof(&proof, slot, root));
            assert!(!state_processing::pq::is_valid_vrf_proof(
                &proof,
                slot,
                Hash256::ZERO
            ));
        }
    }
    #[test]
    fn devnet_zero_vrf_state_is_rejected_by_secret_commitments() {
        // Public ethPandaOps devnet mnemonic, EIP-2334 index 5, derived independently in Go.
        let secret = "0x41f692b9306a699ce01ba5b13fd04776ef5898e0ab09f06e37ba22abe43e403e"
            .parse::<Hash256>()
            .unwrap();
        let key = SecretKey::deserialize(secret.as_slice()).unwrap();
        let bytes =
            include_bytes!("../../../consensus/types/tests/fixtures/pq/full-vrf-state.index-5.bin");
        let root = Hash256::from_slice(&bytes[..32]);
        assert_eq!(
            root,
            "0xb81a580c74d39457d22233bd82cc0ac2d651a64e0f0cceb964ac83e2a172e0a2"
                .parse::<Hash256>()
                .unwrap()
        );
        let branch = std::array::from_fn(|height| {
            let start = 36 + 32 * height;
            Hash256::from_slice(&bytes[start..start + 32])
        });
        assert!(
            VrfTree::from_slot_zero_state(&legacy_vrf_seed_from_bls(&key), root, &branch).is_err()
        );
    }

    #[test]
    fn full_tree_vrf_state_opens_secrets_and_checks_branches() {
        let key = SecretKey::deserialize(&[1; 32]).unwrap();
        let mut original = VrfTree::from_seed(&legacy_vrf_seed_from_bls(&key));
        // A synthetic upper branch isolates import validation from expensive 2^31-leaf
        // generation. These are commitments, never neighboring slot secrets.
        original.upper_branch = Some(std::array::from_fn(|height| {
            Hash256::repeat_byte((height + 1) as u8)
        }));
        let root = original.root();
        let initial = original.proof(Slot::new(0)).unwrap();
        let branch = std::array::from_fn(|height| initial[height + 1]);
        let tree =
            VrfTree::from_slot_zero_state(&legacy_vrf_seed_from_bls(&key), root, &branch).unwrap();
        for slot in [0, 5, POPULATED_LEAVES - 1] {
            let slot = Slot::new(slot);
            let proof = tree.proof(slot).unwrap();
            assert!(state_processing::pq::is_valid_vrf_proof(&proof, slot, root));
            assert!(!state_processing::pq::is_valid_vrf_proof(
                &proof,
                Slot::new(slot.as_u64() ^ 1),
                root
            ));
        }
        assert!(tree.proof(Slot::new(POPULATED_LEAVES)).is_err());
        assert!(tree.proof(Slot::new(1 << VRF_TREE_DEPTH)).is_err());
        for height in [0, POPULATED_DEPTH, VRF_TREE_DEPTH - 1] {
            let mut corrupt = branch;
            corrupt[height] = Hash256::ZERO;
            assert!(
                VrfTree::from_slot_zero_state(&legacy_vrf_seed_from_bls(&key), root, &corrupt)
                    .is_err()
            );
        }
        assert!(
            VrfTree::from_slot_zero_state(&legacy_vrf_seed_from_bls(&key), Hash256::ZERO, &branch)
                .is_err()
        );
    }
}
