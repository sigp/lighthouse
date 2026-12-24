use sha3::{
    Shake256,
    digest::{ExtendableOutput, Update, XofReader},
};
use ssz_types::FixedVector;

use crate::core::{Bytes40, Slot, consts::pq::VRF_LEAF_DOMAIN};

/// The root of a validator's VRF tree (the spec's `VRFRoot`).
pub type VrfRoot = Bytes40;

/// `VRF_TREE_DEPTH + 1`: a secret followed by the Merkle branch of the leaf that commits to it.
///
/// `VRF_TREE_DEPTH` is a constant (not a preset value) in the spec, so this is not part of
/// `EthSpec`.
pub type VrfProofLength = typenum::U33;

/// A secret committed to by a leaf of the tree under a validator's VRF root, followed by the
/// leaf's Merkle branch (the spec's `VRFProof`). It is the RANDAO reveal of a Izar block.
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::consts::pq::VRF_TREE_DEPTH;
    use ssz::{Decode, Encode};

    #[test]
    fn verifies_lean_vrf_proofs_only_for_the_registered_root_and_slot() {
        assert_eq!(VRF_TREE_DEPTH, lean_vrf::VRF_TREE_DEPTH);
        let key = lean_vrf::VrfKey::pruned([9; 32], 0..=1023).unwrap();
        let expected = VrfRoot::from(key.root());
        for index in [0, 1, 513, 1023] {
            let values = key.proof(index).unwrap();
            let proof = VrfProof::from_ssz_bytes(values.as_flattened()).unwrap();
            assert_eq!(proof.as_ssz_bytes(), values.as_flattened());
            let slot = Slot::new(u64::from(index));
            assert_eq!(compute_vrf_proof_root(&proof, slot), Some(expected));
            assert!(is_valid_vrf_proof(&proof, slot, expected));
            assert!(!is_valid_vrf_proof(&proof, slot + 1, expected));
            assert!(!is_valid_vrf_proof(&proof, slot, VrfRoot::ZERO));
            let mut invalid = values;
            invalid[VRF_TREE_DEPTH][0] ^= 1;
            let invalid = VrfProof::from_ssz_bytes(invalid.as_flattened()).unwrap();
            assert!(!is_valid_vrf_proof(&invalid, slot, expected));
        }
    }
}
