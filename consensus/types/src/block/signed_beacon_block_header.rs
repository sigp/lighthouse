use std::sync::Arc;

use bls::Signature;
use context_deserialize::context_deserialize;
use serde::{Deserialize, Serialize};
use ssz_derive::{Decode, Encode};
use superstruct::superstruct;
use tree_hash_derive::TreeHash;
use xmss::XmssSignature;

use crate::{
    block::{BeaconBlockHeader, BlockPublicKey, signed_beacon_block::xmss_message},
    core::{ChainSpec, Domain, EthSpec, Hash256, SignedRoot},
    fork::{Fork, ForkName},
    state::BeaconStateError,
};

/// A signed header of a `BeaconBlock`.
///
/// Spec v0.12.1
#[superstruct(
    variants(Base, Izar),
    variant_attributes(
        derive(
            Debug,
            Clone,
            PartialEq,
            Eq,
            Hash,
            Serialize,
            Deserialize,
            Encode,
            Decode,
            TreeHash,
        ),
        context_deserialize(ForkName),
        cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary)),
    ),
    cast_error(
        ty = "BeaconStateError",
        expr = "BeaconStateError::IncorrectStateVariant"
    ),
    partial_getter_error(
        ty = "BeaconStateError",
        expr = "BeaconStateError::IncorrectStateVariant"
    )
)]
#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize, TreeHash)]
#[serde(untagged)]
#[tree_hash(enum_behaviour = "transparent")]
pub struct SignedBeaconBlockHeader {
    pub message: BeaconBlockHeader,
    #[superstruct(only(Base), partial_getter(rename = "signature_bls"))]
    pub signature: Signature,
    /// [Modified in Izar:EIP8530]
    ///
    /// In an `Arc`, as in `SignedBeaconBlockIzar`.
    #[superstruct(only(Izar), partial_getter(rename = "signature_izar"))]
    pub signature: Arc<XmssSignature>,
}

impl SignedBeaconBlockHeaderRef<'_> {
    /// Verify that this block header was signed by `pubkey`.
    ///
    /// Returns an error if the key does not have the type of the signature.
    pub fn verify_signature<'k, E: EthSpec>(
        self,
        pubkey: impl Into<BlockPublicKey<'k>>,
        fork: &Fork,
        genesis_validators_root: Hash256,
        spec: &ChainSpec,
    ) -> Result<bool, BeaconStateError> {
        let domain = spec.get_domain(
            self.message().slot.epoch(E::slots_per_epoch()),
            Domain::BeaconProposer,
            fork,
            genesis_validators_root,
        );

        let message = self.message().signing_root(domain);

        match (self, pubkey.into()) {
            (Self::Base(header), BlockPublicKey::Bls(pubkey)) => {
                Ok(header.signature.verify(pubkey, message))
            }
            (Self::Izar(header), BlockPublicKey::Xmss(pubkey)) => Ok(xmss::verify(
                pubkey,
                &xmss_message(message),
                &header.signature,
            )),
            (Self::Base(_), BlockPublicKey::Xmss(_)) | (Self::Izar(_), BlockPublicKey::Bls(_)) => {
                Err(BeaconStateError::IncorrectStateVariant)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    ssz_and_tree_hash_tests!(SignedBeaconBlockHeaderBase);

    mod izar {
        use super::*;
        ssz_and_tree_hash_tests!(SignedBeaconBlockHeaderIzar);
    }
}
