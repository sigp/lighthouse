//! Leaf types and new containers of the PQ fork (consensus-specs `specs/_features/pq`), and
//! those of the EIP-8483 registrations of Heze that it builds on.
//!
//! The fork-versioned containers that the PQ spec modifies live next to their pre-PQ variants
//! (e.g. `AttestationPq` in `attestation`). This module holds the types that are new.

mod attesting_set;
mod leaf_schedule;
mod preregistration;
mod registration;
mod signatures;
mod voluntary_exit_request;
mod vrf;

pub use attesting_set::{AttestingSet, AttestingSetIndices, AttestingValidators};
pub use leaf_schedule::{
    XMSS_LEAVES_PER_SLOT, XMSS_SCHEDULE_LEAVES_START, XmssLeafIndexError, XmssSlotLeaf,
    xmss_attestation_leaf_index, xmss_schedule_leaves, xmss_slot_leaf_index,
};
pub use preregistration::{
    BuilderPreregistration, BuilderPreregistrationRequest, ValidatorPreregistration,
    ValidatorPreregistrationRequest,
};
pub use registration::{
    BuilderPqRegistration, BuilderPqRegistrationRequest, ValidatorPqData, ValidatorPqRegistration,
    ValidatorPqRegistrationRequest, compute_deposit_pubkey, compute_deposit_vrf_root,
    compute_legacy_vrf_root, compute_legacy_xmss_pubkey, deposit_xmss_pubkey, is_legacy_pubkey,
    is_pq_consolidation_entry, pq_data_consolidation_target, pq_data_vrf_root, pq_data_xmss_pubkey,
    pubkey_xmss_bytes, vrf_root_deposit_signature, xmss_deposit_pubkey,
};
pub use signatures::{RandaoReveal, XmssSignatures, split_xmss_signatures, xmss_sign, xmss_verify};
pub use voluntary_exit_request::VoluntaryExitRequest;
pub use vrf::{
    VrfProof, VrfProofLength, VrfRoot, VrfTree, compute_vrf_leaf, compute_vrf_proof_root,
    compute_vrf_secret, compute_vrf_secret_batch, hash_vrf_nodes, is_valid_vrf_proof, shake256,
};
pub use xmss::{XmssPublicKey, XmssSignature};
