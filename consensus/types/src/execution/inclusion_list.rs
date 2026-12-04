use crate::{EthSpec, ForkName, Hash256, ProgressiveTransactions, SignedRoot, Slot};
use context_deserialize::context_deserialize;
use educe::Educe;
use serde::{Deserialize, Serialize};
use ssz_derive::{Decode, Encode};
use ssz_types::{BitVector, FixedVector, VariableList};
use tree_hash_derive::TreeHash;

/// The inclusion list committee, ordered by committee position.
pub type InclusionListCommittee<E> = FixedVector<u64, <E as EthSpec>::InclusionListCommitteeSize>;

/// The transactions of each inclusion list committee member's inclusion list, in committee
/// position order. A missing, equivocating or (when only timely lists are requested) untimely
/// inclusion list is an empty element.
pub type InclusionLists = Vec<ProgressiveTransactions>;

/// One bit per inclusion list committee member, in committee position order.
pub type InclusionListBits<E> = BitVector<<E as EthSpec>::InclusionListCommitteeSize>;

#[derive(Default, Debug, Clone, Serialize, Encode, Decode, Deserialize, TreeHash, Educe)]
#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
#[educe(PartialEq, Hash)]
#[context_deserialize(ForkName)]
pub struct InclusionList {
    pub slot: Slot,
    #[serde(with = "serde_utils::quoted_u64")]
    pub validator_index: u64,
    pub dependent_root: Hash256,
    #[serde(with = "ssz_types::serde_utils::prog_list_of_hex_prog_var_list")]
    pub transactions: ProgressiveTransactions,
}

impl SignedRoot for InclusionList {}

/// A claim that an inclusion list transaction was omitted from an execution payload, evaluated at
/// `evaluation_index` in the payload's transactions.
#[derive(
    Default,
    Debug,
    Clone,
    Copy,
    PartialEq,
    Eq,
    Hash,
    Serialize,
    Encode,
    Decode,
    Deserialize,
    TreeHash,
)]
#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
#[context_deserialize(ForkName)]
pub struct OmissionClaim {
    pub transaction_hash: Hash256,
    #[serde(with = "serde_utils::quoted_u64")]
    pub evaluation_index: u64,
}

/// Ordered omission claims for inclusion list transactions not included in an execution payload.
pub type OmissionClaims<E> = VariableList<OmissionClaim, <E as EthSpec>::MaxOmissionClaims>;

#[cfg(test)]
mod tests {
    use super::*;

    ssz_and_tree_hash_tests!(InclusionList);

    mod omission_claim {
        use super::*;
        ssz_and_tree_hash_tests!(OmissionClaim);
    }
}
