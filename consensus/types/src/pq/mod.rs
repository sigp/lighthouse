//! Signature and VRF types for Izar.

mod signatures;
mod vrf;

pub use signatures::{RandaoReveal, XmssSignatures, xmss_sign, xmss_verify};
pub use vrf::{
    VrfProof, VrfProofLength, VrfRoot, compute_vrf_leaf, compute_vrf_proof_root, hash_vrf_nodes,
    is_valid_vrf_proof, shake256,
};
pub use xmss::{XmssPublicKey, XmssSignature};
