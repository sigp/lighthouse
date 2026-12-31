use context_deserialize::context_deserialize;
use serde::{Deserialize, Serialize};
use ssz_derive::{Decode, Encode};
use tree_hash_derive::TreeHash;
use xmss::XmssPublicKey;

use crate::{
    core::{Address, Bytes40},
    fork::ForkName,
};

#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
#[derive(Debug, PartialEq, Hash, Clone, Serialize, Deserialize, Encode, Decode, TreeHash)]
#[context_deserialize(ForkName)]
pub struct ValidatorDepositRequest {
    pub pubkey: XmssPublicKey,
    pub vrf_root: Bytes40,
    #[serde(with = "serde_utils::address_hex")]
    pub execution_address: Address,
    #[serde(with = "serde_utils::quoted_u64")]
    pub max_effective_balance: u64,
    #[serde(with = "serde_utils::quoted_u64")]
    pub amount: u64,
}
