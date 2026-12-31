use context_deserialize::context_deserialize;
use educe::Educe;
use serde::{Deserialize, Serialize};
use ssz_derive::{Decode, Encode};
use ssz_types::{FixedVector, ProgressiveVariableList};
use tree_hash_derive::TreeHash;

use crate::{Epoch, EthSpec, ForkName};

pub type AttestingSetIndices<E> = ProgressiveVariableList<u64, <E as EthSpec>::AttestingSetLimit>;
pub type AttestingSets<E> = FixedVector<AttestingSet<E>, <E as EthSpec>::AttestingSetEpochs>;

#[derive(Debug, Clone, Default, Educe, Encode, Decode, TreeHash, Serialize, Deserialize)]
#[educe(PartialEq, Eq)]
#[serde(bound = "E: EthSpec")]
#[context_deserialize(ForkName)]
#[cfg_attr(
    feature = "arbitrary",
    derive(arbitrary::Arbitrary),
    arbitrary(bound = "E: EthSpec")
)]
pub struct AttestingSet<E: EthSpec> {
    pub epoch: Epoch,
    pub core: AttestingSetIndices<E>,
    pub orbit: AttestingSetIndices<E>,
    #[serde(with = "serde_utils::quoted_u64")]
    pub orbit_candidate_count: u64,
}
