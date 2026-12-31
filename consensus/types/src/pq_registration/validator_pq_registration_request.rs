use bls::PublicKeyBytes;
use context_deserialize::context_deserialize;
use serde::{Deserialize, Serialize};
use ssz::Encode;
use ssz_derive::{Decode, Encode};
use tree_hash_derive::TreeHash;

use crate::{
    core::{Address, Bytes80},
    fork::ForkName,
};

#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
#[derive(Debug, PartialEq, Eq, Hash, Clone, Serialize, Deserialize, Encode, Decode, TreeHash)]
#[context_deserialize(ForkName)]
pub struct ValidatorPqRegistrationRequest {
    #[serde(with = "serde_utils::address_hex")]
    pub source_address: Address,
    pub validator_pubkey: PublicKeyBytes,
    pub pq_data: Bytes80,
    #[serde(with = "serde_utils::quoted_u16")]
    pub sweep_threshold: u16,
}

impl ValidatorPqRegistrationRequest {
    pub fn max_size() -> usize {
        Self {
            source_address: Address::repeat_byte(0),
            validator_pubkey: PublicKeyBytes::empty(),
            pq_data: Bytes80::ZERO,
            sweep_threshold: 0,
        }
        .as_ssz_bytes()
        .len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tree_hash::TreeHash as _;

    ssz_and_tree_hash_tests!(ValidatorPqRegistrationRequest);

    #[test]
    fn quoted_sweep_threshold() {
        let request = ValidatorPqRegistrationRequest {
            source_address: Address::ZERO,
            validator_pubkey: PublicKeyBytes::empty(),
            pq_data: Bytes80::ZERO,
            sweep_threshold: 2048,
        };

        let value = serde_json::to_value(&request).unwrap();
        assert_eq!(value["sweep_threshold"], "2048");
        let decoded: ValidatorPqRegistrationRequest = serde_json::from_value(value).unwrap();
        assert_eq!(decoded, request);

        let mut expected_ssz = vec![0; 150];
        expected_ssz[149] = 8;
        assert_eq!(decoded.as_ssz_bytes(), expected_ssz);
        assert_eq!(
            hex::encode(decoded.tree_hash_root()),
            "190ae514e0e704cc5455f76861bdceeee2664838112146139df7ed7856d25882"
        );
    }

    #[test]
    fn ssz_size() {
        assert_eq!(ValidatorPqRegistrationRequest::max_size(), 150);
    }
}
