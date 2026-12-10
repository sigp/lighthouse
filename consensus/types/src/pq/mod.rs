//! Leaf types and new containers of the PQ fork (consensus-specs `specs/_features/pq`), and
//! those of the EIP-8483 registrations of Heze that it builds on.
//!
//! The fork-versioned containers that the PQ spec modifies live next to their pre-PQ variants
//! (e.g. `AttestationPq` in `attestation`). This module holds the types that are new.

mod attester_record;
mod leaf_schedule;
mod preregistration;
mod registration;
mod signatures;
mod voluntary_exit_request;
mod vrf;

pub use attester_record::{AttesterRecord, AttesterRecordMap, AttestingSet};
pub use leaf_schedule::{
    XMSS_ATTESTATION_LEAVES, XMSS_LEAVES_PER_SLOT, XMSS_SLOT_LEAVES_START, XmssLeafIndexError,
    XmssSlotLeaf, xmss_attestation_leaf_index, xmss_slot_leaf_index,
};
pub use preregistration::{ValidatorPreregistration, ValidatorPreregistrationRequest};
pub use registration::{
    BuilderPqRegistration, BuilderPqRegistrationRequest, ValidatorPqData, ValidatorPqRegistration,
    ValidatorPqRegistrationRequest, deposit_xmss_pubkey, is_pq_consolidation_entry,
    pq_data_consolidation_target, pq_data_vrf_root, pq_data_xmss_pubkey, xmss_deposit_pubkey,
};
pub use signatures::{RandaoReveal, XmssSignatures, split_xmss_signatures, xmss_verify};
pub use voluntary_exit_request::VoluntaryExitRequest;
pub use vrf::{
    VrfProof, VrfProofLength, VrfTree, compute_vrf_leaf, compute_vrf_proof_root,
    compute_vrf_secret, hash_vrf_nodes, is_valid_vrf_proof,
};
pub use xmss::{XmssPublicKey, XmssSignature};
