//! Signature and VRF types for Izar.

mod keys;
mod signatures;
pub use keys::{deposit_xmss_pubkey, is_legacy_pubkey, pubkey_xmss_bytes, xmss_deposit_pubkey};
mod vrf;

pub use signatures::{RandaoReveal, XmssSignatures, xmss_sign, xmss_verify};
pub use vrf::{
    VrfProof, VrfProofLength, VrfRoot, compute_vrf_leaf, compute_vrf_proof_root, hash_vrf_nodes,
    is_valid_vrf_proof, shake256,
};
pub use xmss::{XmssPublicKey, XmssSignature};
