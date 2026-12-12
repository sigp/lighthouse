use crate::execution::{
    ExecutionPayloadGloas, ExecutionRequests, ExecutionRequestsGloas, ExecutionRequestsHeze,
    ExecutionRequestsRef,
};
use crate::fork::ForkVersionDecode;
use crate::{BeaconStateError, EthSpec, ForkName, Hash256, SignedRoot, Slot};
use context_deserialize::{ContextDeserialize, context_deserialize};
use educe::Educe;
use fixed_bytes::FixedBytesExtended;
use serde::{Deserialize, Deserializer, Serialize};
use ssz::{BYTES_PER_LENGTH_OFFSET, Decode, Encode as SszEncode};
use ssz_derive::{Decode, Encode};
use superstruct::superstruct;
use tree_hash_derive::TreeHash;

/// The execution payload envelope.
///
/// [Modified in Heze:EIP8483] the `execution_requests` field has the Heze `ExecutionRequests` type,
/// which changes the SSZ type of the envelope.
#[superstruct(
    variants(Gloas, Heze),
    variant_attributes(
        derive(Debug, Clone, Serialize, Deserialize, Encode, Decode, TreeHash, Educe),
        context_deserialize(ForkName),
        educe(PartialEq, Hash(bound(E: EthSpec))),
        serde(bound = "E: EthSpec"),
        tree_hash(
            struct_behaviour = "progressive_container",
            active_fields(1, 1, 1, 1, 1)
        ),
        cfg_attr(
            feature = "arbitrary",
            derive(arbitrary::Arbitrary),
            arbitrary(bound = "E: EthSpec"),
        ),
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
#[cfg_attr(
    feature = "arbitrary",
    derive(arbitrary::Arbitrary),
    arbitrary(bound = "E: EthSpec")
)]
#[derive(Debug, Clone, Serialize, Encode, TreeHash, Educe)]
#[educe(PartialEq, Hash(bound(E: EthSpec)))]
#[serde(bound = "E: EthSpec", untagged)]
#[ssz(enum_behaviour = "transparent")]
#[tree_hash(enum_behaviour = "transparent")]
pub struct ExecutionPayloadEnvelope<E: EthSpec> {
    pub payload: ExecutionPayloadGloas<E>,
    // [Modified in Gloas:EIP7688]
    #[superstruct(only(Gloas), partial_getter(rename = "execution_requests_gloas"))]
    pub execution_requests: ExecutionRequestsGloas<E>,
    // [Modified in Heze:EIP8483]
    #[superstruct(only(Heze), partial_getter(rename = "execution_requests_heze"))]
    pub execution_requests: ExecutionRequestsHeze<E>,
    #[superstruct(getter(copy))]
    #[serde(with = "serde_utils::quoted_u64")]
    pub builder_index: u64,
    #[superstruct(getter(copy))]
    pub beacon_block_root: Hash256,
    #[superstruct(getter(copy))]
    pub parent_beacon_block_root: Hash256,
}

impl<E: EthSpec> ExecutionPayloadEnvelope<E> {
    /// Returns an empty envelope of the given fork, with all fields zeroed.
    ///
    /// Returns `None` for forks before Gloas, which have no envelope.
    /// Builds the envelope variant of the fork the `execution_requests` belong to.
    ///
    /// Returns `None` for pre-Gloas requests.
    pub fn from_parts(
        payload: ExecutionPayloadGloas<E>,
        execution_requests: ExecutionRequests<E>,
        builder_index: u64,
        beacon_block_root: Hash256,
        parent_beacon_block_root: Hash256,
    ) -> Option<Self> {
        match execution_requests {
            ExecutionRequests::Gloas(execution_requests) => {
                Some(Self::Gloas(ExecutionPayloadEnvelopeGloas {
                    payload,
                    execution_requests,
                    builder_index,
                    beacon_block_root,
                    parent_beacon_block_root,
                }))
            }
            ExecutionRequests::Heze(execution_requests) => {
                Some(Self::Heze(ExecutionPayloadEnvelopeHeze {
                    payload,
                    execution_requests,
                    builder_index,
                    beacon_block_root,
                    parent_beacon_block_root,
                }))
            }
            ExecutionRequests::Electra(_) => None,
        }
    }

    pub fn empty(fork_name: ForkName) -> Option<Self> {
        if fork_name.heze_enabled() {
            Some(Self::Heze(ExecutionPayloadEnvelopeHeze {
                payload: ExecutionPayloadGloas::default(),
                execution_requests: ExecutionRequestsHeze::default(),
                builder_index: 0,
                beacon_block_root: Hash256::zero(),
                parent_beacon_block_root: Hash256::zero(),
            }))
        } else if fork_name.gloas_enabled() {
            Some(Self::Gloas(ExecutionPayloadEnvelopeGloas {
                payload: ExecutionPayloadGloas::default(),
                execution_requests: ExecutionRequestsGloas::default(),
                builder_index: 0,
                beacon_block_root: Hash256::zero(),
                parent_beacon_block_root: Hash256::zero(),
            }))
        } else {
            None
        }
    }

    /// Returns the minimum SSZ-encoded size over all forks (all variable-length fields empty).
    ///
    /// The Gloas envelope is the smallest, as Heze only adds request lists.
    pub fn min_size() -> usize {
        ExecutionPayloadEnvelopeGloas::<E> {
            payload: ExecutionPayloadGloas::default(),
            execution_requests: ExecutionRequestsGloas::default(),
            builder_index: 0,
            beacon_block_root: Hash256::zero(),
            parent_beacon_block_root: Hash256::zero(),
        }
        .as_ssz_bytes()
        .len()
    }

    /// Returns the maximum SSZ-encoded size over all forks.
    ///
    /// The Heze envelope is the largest, as it adds the PQ registration request lists.
    #[allow(clippy::arithmetic_side_effects)]
    pub fn max_size() -> usize {
        let heze_min_size = ExecutionPayloadEnvelopeHeze::<E> {
            payload: ExecutionPayloadGloas::default(),
            execution_requests: ExecutionRequestsHeze::default(),
            builder_index: 0,
            beacon_block_root: Hash256::zero(),
            parent_beacon_block_root: Hash256::zero(),
        }
        .as_ssz_bytes()
        .len();
        heze_min_size
            // ExecutionPayloadGloas variable-length fields:
            + (E::max_extra_data_bytes() * <u8 as SszEncode>::ssz_fixed_len())
            + (E::max_transactions_per_payload()
                * (BYTES_PER_LENGTH_OFFSET + E::max_bytes_per_transaction()))
            + (E::max_withdrawals_per_payload()
                * <crate::Withdrawal as SszEncode>::ssz_fixed_len())
            // ExecutionRequests variable-length fields:
            + (E::max_deposit_requests_per_payload()
                * <crate::DepositRequest as SszEncode>::ssz_fixed_len())
            + (E::max_withdrawal_requests_per_payload()
                * <crate::WithdrawalRequest as SszEncode>::ssz_fixed_len())
            + (E::max_consolidation_requests_per_payload()
                * <crate::ConsolidationRequest as SszEncode>::ssz_fixed_len())
            + (E::max_builder_deposit_requests_per_payload()
                * <crate::BuilderDepositRequest as SszEncode>::ssz_fixed_len())
            + (E::max_builder_exit_requests_per_payload()
                * <crate::BuilderExitRequest as SszEncode>::ssz_fixed_len())
            + (E::max_validator_pq_registration_requests_per_payload()
                * <crate::ValidatorPqRegistrationRequest as SszEncode>::ssz_fixed_len())
            + (E::max_builder_pq_registration_requests_per_payload()
                * <crate::BuilderPqRegistrationRequest as SszEncode>::ssz_fixed_len())
    }

    pub fn slot(&self) -> Slot {
        self.payload().slot_number
    }

    pub fn fork_name_unchecked(&self) -> ForkName {
        match self {
            Self::Gloas(_) => ForkName::Gloas,
            Self::Heze(_) => ForkName::Heze,
        }
    }

    pub fn execution_requests(&self) -> ExecutionRequestsRef<'_, E> {
        match self {
            Self::Gloas(envelope) => ExecutionRequestsRef::Gloas(&envelope.execution_requests),
            Self::Heze(envelope) => ExecutionRequestsRef::Heze(&envelope.execution_requests),
        }
    }
}

impl<'a, E: EthSpec> ExecutionPayloadEnvelopeRef<'a, E> {
    pub fn slot(&self) -> Slot {
        self.payload().slot_number
    }

    pub fn execution_requests(&self) -> ExecutionRequestsRef<'a, E> {
        match self {
            Self::Gloas(envelope) => ExecutionRequestsRef::Gloas(&envelope.execution_requests),
            Self::Heze(envelope) => ExecutionRequestsRef::Heze(&envelope.execution_requests),
        }
    }
}

impl<E: EthSpec> SignedRoot for ExecutionPayloadEnvelope<E> {}

impl<E: EthSpec> ForkVersionDecode for ExecutionPayloadEnvelope<E> {
    fn from_ssz_bytes_by_fork(bytes: &[u8], fork_name: ForkName) -> Result<Self, ssz::DecodeError> {
        if fork_name.heze_enabled() {
            ExecutionPayloadEnvelopeHeze::from_ssz_bytes(bytes).map(Self::Heze)
        } else if fork_name.gloas_enabled() {
            ExecutionPayloadEnvelopeGloas::from_ssz_bytes(bytes).map(Self::Gloas)
        } else {
            Err(ssz::DecodeError::BytesInvalid(format!(
                "unsupported fork for ExecutionPayloadEnvelope: {fork_name}"
            )))
        }
    }
}

impl<E: EthSpec> ExecutionPayloadEnvelope<E> {
    /// SSZ decode without knowing the fork, checking the decoded type against the fork of its slot.
    ///
    /// See `SignedExecutionPayloadEnvelope::from_ssz_bytes`.
    pub fn from_ssz_bytes(bytes: &[u8], spec: &crate::ChainSpec) -> Result<Self, ssz::DecodeError> {
        let envelope = Self::from_ssz_bytes_by_fork(bytes, ForkName::Gloas)
            .or_else(|_| Self::from_ssz_bytes_by_fork(bytes, ForkName::Heze))?;
        let expected_fork = spec.fork_name_at_slot::<E>(envelope.slot());
        if envelope.fork_name_unchecked() != expected_fork {
            return Err(ssz::DecodeError::BytesInvalid(format!(
                "{} envelope at slot {} of fork {expected_fork}",
                envelope.fork_name_unchecked(),
                envelope.slot()
            )));
        }
        Ok(envelope)
    }
}

impl<'de, E: EthSpec> ContextDeserialize<'de, ForkName> for ExecutionPayloadEnvelope<E> {
    fn context_deserialize<D>(deserializer: D, context: ForkName) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        if context.heze_enabled() {
            ExecutionPayloadEnvelopeHeze::<E>::deserialize(deserializer).map(Self::Heze)
        } else if context.gloas_enabled() {
            ExecutionPayloadEnvelopeGloas::<E>::deserialize(deserializer).map(Self::Gloas)
        } else {
            Err(serde::de::Error::custom(format!(
                "ExecutionPayloadEnvelope does not support fork {context:?}"
            )))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Spec;

    mod gloas {
        use super::*;
        ssz_and_tree_hash_tests!(ExecutionPayloadEnvelopeGloas<Spec>);
    }

    mod heze {
        use super::*;
        ssz_and_tree_hash_tests!(ExecutionPayloadEnvelopeHeze<Spec>);
    }
}
