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
    use ssz::Encode as _;
    use tree_hash::TreeHash as _;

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

        let mut expected_ssz = vec![0; 106];
        expected_ssz[0] = 1;
        expected_ssz[88] = 2;
        expected_ssz[97] = 8;
        expected_ssz[98] = 3;
        assert_eq!(decoded.as_ssz_bytes(), expected_ssz);
        assert_eq!(
            hex::encode(decoded.tree_hash_root()),
            "9dd8c3b41f5a882688b2fdf89767875e751c95a317b348393446e2b2df3e0789"
        );
    }
}
