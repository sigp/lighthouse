use context_deserialize::context_deserialize;
use serde::{Deserialize, Serialize};
use ssz_derive::{Decode, Encode};
use tree_hash_derive::TreeHash;

use crate::{
    core::{Bytes80, Slot},
    fork::ForkName,
};

#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
#[derive(Debug, PartialEq, Eq, Hash, Clone, Serialize, Deserialize, Encode, Decode, TreeHash)]
#[context_deserialize(ForkName)]
pub struct ValidatorPqRegistration {
    #[serde(with = "serde_utils::quoted_u64")]
    pub validator_index: u64,
    pub pq_data: Bytes80,
    #[serde(with = "serde_utils::quoted_u64")]
    pub target_index: u64,
    #[serde(with = "serde_utils::quoted_u16")]
    pub sweep_threshold: u16,
    pub slot: Slot,
}

#[cfg(test)]
mod tests {
    use super::*;

    ssz_and_tree_hash_tests!(ValidatorPqRegistration);

    #[test]
    fn quoted_sweep_threshold() {
        let registration = ValidatorPqRegistration {
            validator_index: 1,
            pq_data: Bytes80::ZERO,
            target_index: 2,
            sweep_threshold: 2048,
            slot: Slot::new(3),
        };

        let value = serde_json::to_value(&registration).unwrap();
        assert_eq!(value["sweep_threshold"], "2048");
        let decoded: ValidatorPqRegistration = serde_json::from_value(value).unwrap();
        assert_eq!(decoded, registration);
    }
}
