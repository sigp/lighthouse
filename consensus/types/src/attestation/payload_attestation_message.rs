use crate::attestation::payload_attestation_data::PayloadAttestationData;
use crate::{BeaconState, BeaconStateError, ChainSpec, Domain, EthSpec, ForkName, SignedRoot};
use bls::Signature;
use context_deserialize::context_deserialize;
use serde::{Deserialize, Serialize};
use ssz::{Decode, Encode};
use ssz_derive::{Decode, Encode};
use tree_hash_derive::TreeHash;
use xmss::XmssSignature;

#[derive(TreeHash, Debug, Clone, PartialEq, Encode, Decode, Serialize, Deserialize)]
#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
#[context_deserialize(ForkName)]
pub struct PayloadAttestationMessage {
    #[serde(with = "serde_utils::quoted_u64")]
    pub validator_index: u64,
    pub data: PayloadAttestationData,
    pub signature: Signature,
}

/// [Modified in Izar:EIP8530]
#[derive(TreeHash, Debug, Clone, PartialEq, Encode, Decode, Serialize, Deserialize)]
#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
#[context_deserialize(ForkName)]
pub struct PayloadAttestationMessageIzar {
    #[serde(with = "serde_utils::quoted_u64")]
    pub validator_index: u64,
    pub data: PayloadAttestationData,
    pub signature: XmssSignature,
}

impl PayloadAttestationMessageIzar {
    pub fn verify_signature<E: EthSpec>(
        &self,
        state: &BeaconState<E>,
        spec: &ChainSpec,
    ) -> Result<bool, BeaconStateError> {
        let validator = state.get_validator_record(self.validator_index as usize)?;
        let domain = spec.get_domain(
            self.data.slot.epoch(E::slots_per_epoch()),
            Domain::PTCAttester,
            &state.fork(),
            state.genesis_validators_root(),
        );
        let message = crate::xmss_ext::xmss_message(self.data.signing_root(domain));
        Ok(xmss::verify(
            validator.pubkey_xmss()?,
            &message,
            &self.signature,
        ))
    }
}

#[derive(Clone, Debug, PartialEq)]
pub enum PayloadAttestationMessageByFork {
    Gloas(Box<PayloadAttestationMessage>),
    Izar(Box<PayloadAttestationMessageIzar>),
}

impl PayloadAttestationMessageByFork {
    pub fn from_ssz_bytes_by_fork(bytes: &[u8], fork: ForkName) -> Result<Self, ssz::DecodeError> {
        if fork.izar_enabled() {
            PayloadAttestationMessageIzar::from_ssz_bytes(bytes)
                .map(Box::new)
                .map(Self::Izar)
        } else {
            PayloadAttestationMessage::from_ssz_bytes(bytes)
                .map(Box::new)
                .map(Self::Gloas)
        }
    }

    pub fn as_ssz_bytes(&self) -> Vec<u8> {
        match self {
            Self::Gloas(message) => message.as_ssz_bytes(),
            Self::Izar(message) => message.as_ssz_bytes(),
        }
    }

    pub fn data(&self) -> &PayloadAttestationData {
        match self {
            Self::Gloas(message) => &message.data,
            Self::Izar(message) => &message.data,
        }
    }

    pub fn validator_index(&self) -> u64 {
        match self {
            Self::Gloas(message) => message.validator_index,
            Self::Izar(message) => message.validator_index,
        }
    }
}

impl From<Box<PayloadAttestationMessage>> for PayloadAttestationMessageByFork {
    fn from(message: Box<PayloadAttestationMessage>) -> Self {
        Self::Gloas(message)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    ssz_and_tree_hash_tests!(PayloadAttestationMessage);

    mod izar {
        use super::*;
        ssz_and_tree_hash_tests!(PayloadAttestationMessageIzar);
    }
}
