//! Signature and VRF types for Izar.

mod attesting_set;
mod keys;
mod requests;
pub use attesting_set::{AttestingSet, AttestingSetIndices, AttestingValidators};
pub use requests::{BuilderPqRegistrationRequest, ValidatorPqRegistrationRequest};
mod signatures;
pub use keys::{
    compute_deposit_pubkey, compute_deposit_vrf_root, deposit_xmss_pubkey, is_legacy_pubkey,
    pubkey_xmss_bytes, xmss_deposit_pubkey,
};
mod vrf;

pub use signatures::{RandaoReveal, XmssSignatures, xmss_sign, xmss_verify};
pub use vrf::{
    VrfProof, VrfProofLength, VrfRoot, compute_vrf_leaf, compute_vrf_proof_root, hash_vrf_nodes,
    is_valid_vrf_proof, shake256,
};
pub use xmss::{XmssPublicKey, XmssSignature};
