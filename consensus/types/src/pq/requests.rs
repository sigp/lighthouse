use crate::{Address, Bytes40, ForkName};
use bls::PublicKeyBytes;
use context_deserialize::context_deserialize;
use serde::{Deserialize, Serialize};
use ssz_derive::{Decode, Encode};
use ssz_types::FixedVector;
use tree_hash_derive::TreeHash;
use typenum::U80;

/// Registration requests are carried in the Izar commitment even though their
/// handlers only run before the fork.
#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
#[derive(Debug, PartialEq, Eq, Hash, Clone, Serialize, Deserialize, Encode, Decode, TreeHash)]
#[context_deserialize(ForkName)]
pub struct ValidatorPqRegistrationRequest {
    #[serde(with = "serde_utils::address_hex")]
    pub source_address: Address,
    pub validator_pubkey: PublicKeyBytes,
    #[serde(with = "ssz_types::serde_utils::hex_fixed_vec")]
    pub pq_data: FixedVector<u8, U80>,
    #[serde(with = "quoted_u16")]
    pub sweep_threshold: u16,
}

#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
#[derive(Debug, PartialEq, Eq, Hash, Clone, Serialize, Deserialize, Encode, Decode, TreeHash)]
#[context_deserialize(ForkName)]
pub struct BuilderPqRegistrationRequest {
    #[serde(with = "serde_utils::address_hex")]
    pub source_address: Address,
    pub builder_pubkey: PublicKeyBytes,
    pub pq_data: Bytes40,
}

mod quoted_u16 {
    use serde::{Deserializer, Serializer};

    pub fn serialize<S: Serializer>(value: &u16, serializer: S) -> Result<S::Ok, S::Error> {
        serde_utils::quoted_u32::serialize(&u32::from(*value), serializer)
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<u16, D::Error> {
        let value: u32 = serde_utils::quoted_u32::deserialize(deserializer)?;
        u16::try_from(value).map_err(serde::de::Error::custom)
    }
}
