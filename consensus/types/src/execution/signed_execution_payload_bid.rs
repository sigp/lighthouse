use crate::block::BlockSignatureRef;
use crate::execution::ExecutionPayloadBid;
use crate::{BeaconStateError, EthSpec, ForkName, ForkVersionDecode};
use bls::Signature;
use context_deserialize::{ContextDeserialize, context_deserialize};
use educe::Educe;
use serde::{Deserialize, Deserializer, Serialize};
use ssz::Decode;
use ssz_derive::{Decode, Encode};
use std::sync::Arc;
use superstruct::superstruct;
use tree_hash_derive::TreeHash;
use xmss::XmssSignature;

#[superstruct(
    variants(Base, Izar),
    variant_attributes(
        derive(TreeHash, Debug, Clone, Encode, Decode, Serialize, Deserialize, Educe),
        cfg_attr(
            feature = "arbitrary",
            derive(arbitrary::Arbitrary),
            arbitrary(bound = "E: EthSpec")
        ),
        educe(PartialEq, Hash),
        serde(bound = "E: EthSpec"),
        context_deserialize(ForkName),
    ),
    ref_attributes(derive(Debug, PartialEq)),
    cast_error(
        ty = "BeaconStateError",
        expr = "BeaconStateError::IncorrectStateVariant"
    ),
    partial_getter_error(
        ty = "BeaconStateError",
        expr = "BeaconStateError::IncorrectStateVariant"
    )
)]
#[derive(TreeHash, Debug, Clone, Encode, Serialize, Educe)]
#[cfg_attr(
    feature = "arbitrary",
    derive(arbitrary::Arbitrary),
    arbitrary(bound = "E: EthSpec")
)]
#[educe(PartialEq, Hash)]
#[serde(bound = "E: EthSpec", untagged)]
#[tree_hash(enum_behaviour = "transparent")]
#[ssz(enum_behaviour = "transparent")]
// https://github.com/ethereum/consensus-specs/blob/master/specs/gloas/beacon-chain.md#signedexecutionpayloadbid
pub struct SignedExecutionPayloadBid<E: EthSpec> {
    pub message: ExecutionPayloadBid<E>,
    #[superstruct(only(Base), partial_getter(rename = "signature_bls"))]
    pub signature: Signature,
    /// [Modified in Izar:EIP8530]
    ///
    /// In an `Arc`, so that the bids of older forks do not grow.
    #[superstruct(only(Izar), partial_getter(rename = "signature_izar"))]
    pub signature: Arc<XmssSignature>,
}

impl<E: EthSpec> SignedExecutionPayloadBid<E> {
    pub fn self_build_izar(message: ExecutionPayloadBid<E>) -> Self {
        Self::Izar(SignedExecutionPayloadBidIzar {
            message,
            signature: Arc::new(XmssSignature::empty()),
        })
    }

    pub fn epoch(&self) -> crate::Epoch {
        self.message().epoch()
    }

    pub fn slot(&self) -> crate::Slot {
        self.message().slot
    }
}

impl<'a, E: EthSpec> SignedExecutionPayloadBidRef<'a, E> {
    pub fn signature(self) -> BlockSignatureRef<'a> {
        match self {
            Self::Base(bid) => BlockSignatureRef::Bls(&bid.signature),
            Self::Izar(bid) => BlockSignatureRef::Xmss(&bid.signature),
        }
    }

    pub fn epoch(&self) -> crate::Epoch {
        self.message().epoch()
    }

    pub fn slot(&self) -> crate::Slot {
        self.message().slot
    }

    /// Returns `true` if the signature is the one that a self-build bid must have.
    pub fn has_self_build_signature(self) -> bool {
        match self {
            Self::Base(bid) => bid.signature.is_infinity(),
            Self::Izar(bid) => *bid.signature == XmssSignature::empty(),
        }
    }
}

impl<E: EthSpec> From<SignedExecutionPayloadBidBase<E>> for Arc<SignedExecutionPayloadBid<E>> {
    fn from(bid: SignedExecutionPayloadBidBase<E>) -> Self {
        Arc::new(bid.into())
    }
}

impl<E: EthSpec> SignedExecutionPayloadBidBase<E> {
    pub fn empty() -> Self {
        Self {
            message: ExecutionPayloadBid::default(),
            signature: Signature::empty(),
        }
    }
}

impl<E: EthSpec> SignedExecutionPayloadBidIzar<E> {
    /// An empty bid with the zero signature. A self-build bid also has this signature.
    pub fn empty() -> Self {
        Self {
            message: ExecutionPayloadBid::default(),
            signature: Arc::new(XmssSignature::empty()),
        }
    }
}

impl<E: EthSpec> ForkVersionDecode for SignedExecutionPayloadBid<E> {
    fn from_ssz_bytes_by_fork(bytes: &[u8], fork_name: ForkName) -> Result<Self, ssz::DecodeError> {
        if !fork_name.gloas_enabled() {
            return Err(ssz::DecodeError::BytesInvalid(format!(
                "unsupported fork for SignedExecutionPayloadBid: {fork_name}"
            )));
        }
        if fork_name.izar_enabled() {
            SignedExecutionPayloadBidIzar::from_ssz_bytes(bytes).map(Self::Izar)
        } else {
            SignedExecutionPayloadBidBase::from_ssz_bytes(bytes).map(Self::Base)
        }
    }
}

impl<'de, E: EthSpec> ContextDeserialize<'de, ForkName> for SignedExecutionPayloadBid<E> {
    fn context_deserialize<D>(deserializer: D, context: ForkName) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        if context.izar_enabled() {
            SignedExecutionPayloadBidIzar::deserialize(deserializer).map(Self::Izar)
        } else {
            SignedExecutionPayloadBidBase::deserialize(deserializer).map(Self::Base)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Spec;

    ssz_and_tree_hash_tests!(SignedExecutionPayloadBidBase<Spec>);

    mod izar {
        use super::*;
        ssz_and_tree_hash_tests!(SignedExecutionPayloadBidIzar<Spec>);
    }
}
