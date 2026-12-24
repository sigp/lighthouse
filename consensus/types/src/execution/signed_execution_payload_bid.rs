use crate::execution::ExecutionPayloadBid;
use crate::pq::XmssSignature;
use crate::{EthSpec, ForkName, ForkVersionDecode};
use bls::Signature;
use context_deserialize::context_deserialize;
use educe::Educe;
use serde::{Deserialize, Serialize};
use ssz::Decode;
use ssz_derive::{Decode, Encode};
use tree_hash_derive::TreeHash;

#[derive(TreeHash, Debug, Clone, Encode, Decode, Serialize, Deserialize, Educe)]
#[cfg_attr(
    feature = "arbitrary",
    derive(arbitrary::Arbitrary),
    arbitrary(bound = "E: EthSpec")
)]
#[educe(PartialEq, Hash)]
#[serde(bound = "E: EthSpec")]
#[context_deserialize(ForkName)]
// https://github.com/ethereum/consensus-specs/blob/master/specs/gloas/beacon-chain.md#signedexecutionpayloadbid
pub struct SignedExecutionPayloadBid<E: EthSpec> {
    pub message: ExecutionPayloadBid<E>,
    pub signature: Signature,
}

impl<E: EthSpec> SignedExecutionPayloadBid<E> {
    pub fn epoch(&self) -> crate::Epoch {
        self.message.slot.epoch(E::slots_per_epoch())
    }

    pub fn slot(&self) -> crate::Slot {
        self.message.slot
    }

    pub fn empty() -> Self {
        Self {
            message: ExecutionPayloadBid::default(),
            signature: Signature::empty(),
        }
    }

    pub fn num_blobs_expected(&self) -> usize {
        self.message.blob_kzg_commitments.len()
    }
}

impl<E: EthSpec> ForkVersionDecode for SignedExecutionPayloadBid<E> {
    fn from_ssz_bytes_by_fork(bytes: &[u8], fork_name: ForkName) -> Result<Self, ssz::DecodeError> {
        if !fork_name.gloas_enabled() || fork_name.izar_enabled() {
            return Err(ssz::DecodeError::BytesInvalid(format!(
                "unsupported fork for SignedExecutionPayloadBid: {fork_name}"
            )));
        }
        Self::from_ssz_bytes(bytes)
    }
}

/// An execution payload bid with the builder's XMSS signature, as signed from Izar on.
///
/// A self-built bid carries the empty signature.
#[derive(TreeHash, Debug, Clone, Encode, Decode, Serialize, Deserialize, Educe)]
#[cfg_attr(
    feature = "arbitrary",
    derive(arbitrary::Arbitrary),
    arbitrary(bound = "E: EthSpec")
)]
#[educe(PartialEq, Hash)]
#[serde(bound = "E: EthSpec")]
#[context_deserialize(ForkName)]
pub struct SignedExecutionPayloadBidIzar<E: EthSpec> {
    pub message: ExecutionPayloadBid<E>,
    pub signature: XmssSignature,
}

impl<E: EthSpec> SignedExecutionPayloadBidIzar<E> {
    pub fn epoch(&self) -> crate::Epoch {
        self.message.slot.epoch(E::slots_per_epoch())
    }

    pub fn slot(&self) -> crate::Slot {
        self.message.slot
    }

    pub fn empty() -> Self {
        Self {
            message: ExecutionPayloadBid::default(),
            signature: XmssSignature::empty(),
        }
    }

    pub fn num_blobs_expected(&self) -> usize {
        self.message.blob_kzg_commitments.len()
    }
}

impl<E: EthSpec> ForkVersionDecode for SignedExecutionPayloadBidIzar<E> {
    fn from_ssz_bytes_by_fork(bytes: &[u8], fork_name: ForkName) -> Result<Self, ssz::DecodeError> {
        if !fork_name.izar_enabled() {
            return Err(ssz::DecodeError::BytesInvalid(format!(
                "unsupported fork for SignedExecutionPayloadBidIzar: {fork_name}"
            )));
        }
        Self::from_ssz_bytes(bytes)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Spec;

    ssz_and_tree_hash_tests!(SignedExecutionPayloadBid<Spec>);

    mod izar {
        use super::*;
        ssz_and_tree_hash_tests!(SignedExecutionPayloadBidIzar<Spec>);
    }
}
