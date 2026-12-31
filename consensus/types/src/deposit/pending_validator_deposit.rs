use context_deserialize::context_deserialize;
use serde::{Deserialize, Serialize};
use ssz_derive::{Decode, Encode};
use tree_hash_derive::TreeHash;
use xmss::XmssPublicKey;

use crate::{Address, Bytes40, ForkName, Slot, ValidatorDepositRequest};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Encode, Decode, TreeHash)]
#[context_deserialize(ForkName)]
#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
pub struct PendingValidatorDeposit {
    pub pubkey: XmssPublicKey,
    pub vrf_root: Bytes40,
    #[serde(with = "serde_utils::address_hex")]
    pub execution_address: Address,
    #[serde(with = "serde_utils::quoted_u64")]
    pub max_effective_balance: u64,
    #[serde(with = "serde_utils::quoted_u64")]
    pub amount: u64,
    pub slot: Slot,
}

impl PendingValidatorDeposit {
    pub fn from_request(request: &ValidatorDepositRequest, slot: Slot) -> Self {
        Self {
            pubkey: request.pubkey,
            vrf_root: request.vrf_root,
            execution_address: request.execution_address,
            max_effective_balance: request.max_effective_balance,
            amount: request.amount,
            slot,
        }
    }
}
