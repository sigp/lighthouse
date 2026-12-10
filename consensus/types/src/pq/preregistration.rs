use context_deserialize::context_deserialize;
use serde::{Deserialize, Serialize};
use ssz_derive::{Decode, Encode};
use tree_hash_derive::TreeHash;
use xmss::XmssPublicKey;

use crate::{
    core::{Epoch, Hash256},
    fork::ForkName,
};

/// A request, emitted by the system contract, to bind an XMSS public key to withdrawal
/// credentials and a VRF root ahead of the validator's first deposit (EIP-8205).
///
/// The system contract verifies the binding's signature, so the request carries none.
#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
#[derive(Debug, PartialEq, Eq, Hash, Clone, Serialize, Deserialize, Encode, Decode, TreeHash)]
#[context_deserialize(ForkName)]
pub struct ValidatorPreregistrationRequest {
    pub pubkey: XmssPublicKey,
    pub withdrawal_credentials: Hash256,
    pub vrf_root: Hash256,
}

/// A validator preregistration stored in the beacon state.
///
/// `expiry_epoch` is the absolute deadline computed when the preregistration is stored.
#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
#[derive(Debug, PartialEq, Eq, Hash, Clone, Serialize, Deserialize, Encode, Decode, TreeHash)]
#[context_deserialize(ForkName)]
pub struct ValidatorPreregistration {
    pub pubkey: XmssPublicKey,
    pub withdrawal_credentials: Hash256,
    pub vrf_root: Hash256,
    pub expiry_epoch: Epoch,
}

#[cfg(test)]
mod tests {
    use super::*;

    mod validator_preregistration_request {
        use super::*;
        ssz_and_tree_hash_tests!(ValidatorPreregistrationRequest);
    }
    mod validator_preregistration {
        use super::*;
        ssz_and_tree_hash_tests!(ValidatorPreregistration);
    }
}
