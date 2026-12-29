use crate::execution::{
    ExecutionPayloadGloas, ExecutionRequests, ExecutionRequestsGloas, ExecutionRequestsHeze,
    ExecutionRequestsIzar, ExecutionRequestsRef,
};
use crate::{EthSpec, ForkName, ForkVersionDecode, Hash256, InconsistentFork, SignedRoot, Slot};
use context_deserialize::{ContextDeserialize, context_deserialize};
use educe::Educe;
use fixed_bytes::FixedBytesExtended;
use serde::{Deserialize, Deserializer, Serialize};
use ssz::{BYTES_PER_LENGTH_OFFSET, Decode, Encode as SszEncode};
use ssz_derive::{Decode, Encode};
use superstruct::superstruct;
use tree_hash_derive::TreeHash;

#[superstruct(
    variants(Gloas, Heze, Izar),
    variant_attributes(
        derive(Debug, Clone, Serialize, Deserialize, Encode, Decode, TreeHash, Educe),
        educe(PartialEq, Hash(bound(E: EthSpec))),
        serde(bound = "E: EthSpec"),
        cfg_attr(
            feature = "arbitrary",
            derive(arbitrary::Arbitrary),
            arbitrary(bound = "E: EthSpec"),
        ),
        context_deserialize(ForkName),
        tree_hash(
            struct_behaviour = "progressive_container",
            active_fields(1, 1, 1, 1, 1)
        ),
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
    #[superstruct(only(Izar), partial_getter(rename = "execution_requests_izar"))]
    pub execution_requests: ExecutionRequestsIzar<E>,
    #[serde(with = "serde_utils::quoted_u64")]
    #[superstruct(getter(copy))]
    pub builder_index: u64,
    #[superstruct(getter(copy))]
    pub beacon_block_root: Hash256,
    #[superstruct(getter(copy))]
    pub parent_beacon_block_root: Hash256,
}

impl<E: EthSpec> ExecutionPayloadEnvelope<E> {
    /// An envelope for a block of `fork`. The variant follows the type of `execution_requests`,
    /// which must be the type that `fork` uses.
    pub fn new(
        fork: ForkName,
        payload: ExecutionPayloadGloas<E>,
        execution_requests: ExecutionRequests<E>,
        builder_index: u64,
        beacon_block_root: Hash256,
        parent_beacon_block_root: Hash256,
    ) -> Result<Self, InconsistentFork> {
        let error = InconsistentFork {
            fork_at_slot: fork,
            object_fork: execution_requests.to_ref().fork_name(),
        };
        if !execution_requests.to_ref().matches_fork(fork) {
            return Err(error);
        }
        Ok(match execution_requests {
            ExecutionRequests::Electra(_) => return Err(error),
            ExecutionRequests::Gloas(execution_requests) => {
                Self::Gloas(ExecutionPayloadEnvelopeGloas {
                    payload,
                    execution_requests,
                    builder_index,
                    beacon_block_root,
                    parent_beacon_block_root,
                })
            }
            ExecutionRequests::Heze(execution_requests) => {
                Self::Heze(ExecutionPayloadEnvelopeHeze {
                    payload,
                    execution_requests,
                    builder_index,
                    beacon_block_root,
                    parent_beacon_block_root,
                })
            }
            ExecutionRequests::Izar(execution_requests) => {
                Self::Izar(ExecutionPayloadEnvelopeIzar {
                    payload,
                    execution_requests,
                    builder_index,
                    beacon_block_root,
                    parent_beacon_block_root,
                })
            }
        })
    }

    pub fn slot(&self) -> Slot {
        self.to_ref().slot()
    }

    pub fn execution_requests(&self) -> ExecutionRequestsRef<'_, E> {
        self.to_ref().execution_requests()
    }

    /// Returns the name of the fork pertaining to `self`.
    ///
    /// Does not check that the fork is consistent with the slot.
    pub fn fork_name_unchecked(&self) -> ForkName {
        self.to_ref().fork_name_unchecked()
    }
}

impl<'a, E: EthSpec> ExecutionPayloadEnvelopeRef<'a, E> {
    pub fn slot(&self) -> Slot {
        self.payload().slot_number
    }

    /// The execution requests as a fork-agnostic reference.
    pub fn execution_requests(&self) -> ExecutionRequestsRef<'a, E> {
        match self {
            Self::Gloas(inner) => ExecutionRequestsRef::Gloas(&inner.execution_requests),
            Self::Heze(inner) => ExecutionRequestsRef::Heze(&inner.execution_requests),
            Self::Izar(inner) => ExecutionRequestsRef::Izar(&inner.execution_requests),
        }
    }

    /// Returns the name of the fork pertaining to `self`.
    ///
    /// Does not check that the fork is consistent with the slot.
    pub fn fork_name_unchecked(&self) -> ForkName {
        match self {
            ExecutionPayloadEnvelopeRef::Gloas(_) => ForkName::Gloas,
            ExecutionPayloadEnvelopeRef::Heze(_) => ForkName::Heze,
            ExecutionPayloadEnvelopeRef::Izar(_) => ForkName::Izar,
        }
    }
}

impl<E: EthSpec> ExecutionPayloadEnvelopeGloas<E> {
    /// Returns an empty envelope with all fields zeroed. Used for SSZ size calculations.
    pub fn empty() -> Self {
        Self {
            payload: ExecutionPayloadGloas::default(),
            execution_requests: ExecutionRequestsGloas::default(),
            builder_index: 0,
            beacon_block_root: Hash256::zero(),
            parent_beacon_block_root: Hash256::zero(),
        }
    }

    /// Returns the minimum SSZ-encoded size (all variable-length fields empty).
    pub fn min_size() -> usize {
        Self::empty().as_ssz_bytes().len()
    }

    /// Returns the maximum SSZ-encoded size.
    #[allow(clippy::arithmetic_side_effects)]
    pub fn max_size() -> usize {
        Self::min_size()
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
    }
}

impl<E: EthSpec> ExecutionPayloadEnvelopeHeze<E> {
    /// Returns an empty envelope with all fields zeroed. Used for SSZ size calculations.
    pub fn empty() -> Self {
        Self {
            payload: ExecutionPayloadGloas::default(),
            execution_requests: ExecutionRequestsHeze::default(),
            builder_index: 0,
            beacon_block_root: Hash256::zero(),
            parent_beacon_block_root: Hash256::zero(),
        }
    }

    /// Returns the minimum SSZ-encoded size (all variable-length fields empty).
    pub fn min_size() -> usize {
        Self::empty().as_ssz_bytes().len()
    }

    /// Returns the maximum SSZ-encoded size.
    #[allow(clippy::arithmetic_side_effects)]
    pub fn max_size() -> usize {
        Self::min_size() + ExecutionPayloadEnvelopeGloas::<E>::max_size()
            - ExecutionPayloadEnvelopeGloas::<E>::min_size()
            // [New in Heze:EIP8483]
            + (E::max_validator_pq_registration_requests_per_payload()
                * <crate::ValidatorPqRegistrationRequest as SszEncode>::ssz_fixed_len())
            + (E::max_builder_pq_registration_requests_per_payload()
                * <crate::BuilderPqRegistrationRequest as SszEncode>::ssz_fixed_len())
    }
}

impl<E: EthSpec> ExecutionPayloadEnvelopeIzar<E> {
    /// Returns an empty envelope with all fields zeroed.
    pub fn empty() -> Self {
        Self {
            payload: ExecutionPayloadGloas::default(),
            execution_requests: ExecutionRequestsIzar::default(),
            builder_index: 0,
            beacon_block_root: Hash256::zero(),
            parent_beacon_block_root: Hash256::zero(),
        }
    }
}

impl<E: EthSpec> SignedRoot for ExecutionPayloadEnvelope<E> {}
impl<E: EthSpec> SignedRoot for ExecutionPayloadEnvelopeGloas<E> {}
impl<E: EthSpec> SignedRoot for ExecutionPayloadEnvelopeHeze<E> {}
impl<E: EthSpec> SignedRoot for ExecutionPayloadEnvelopeIzar<E> {}

impl<E: EthSpec> ForkVersionDecode for ExecutionPayloadEnvelope<E> {
    fn from_ssz_bytes_by_fork(bytes: &[u8], fork_name: ForkName) -> Result<Self, ssz::DecodeError> {
        match fork_name {
            ForkName::Base
            | ForkName::Altair
            | ForkName::Bellatrix
            | ForkName::Capella
            | ForkName::Deneb
            | ForkName::Electra
            | ForkName::Fulu => Err(ssz::DecodeError::BytesInvalid(format!(
                "unsupported fork for ExecutionPayloadEnvelope: {fork_name}"
            ))),
            ForkName::Gloas => {
                ExecutionPayloadEnvelopeGloas::from_ssz_bytes(bytes).map(Self::Gloas)
            }
            ForkName::Heze => ExecutionPayloadEnvelopeHeze::from_ssz_bytes(bytes).map(Self::Heze),
            ForkName::Izar => ExecutionPayloadEnvelopeIzar::from_ssz_bytes(bytes).map(Self::Izar),
        }
    }
}

impl<'de, E: EthSpec> ContextDeserialize<'de, ForkName> for ExecutionPayloadEnvelope<E> {
    fn context_deserialize<D>(deserializer: D, context: ForkName) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let convert_err = |e| {
            serde::de::Error::custom(format!(
                "ExecutionPayloadEnvelope failed to deserialize: {:?}",
                e
            ))
        };
        Ok(match context {
            ForkName::Base
            | ForkName::Altair
            | ForkName::Bellatrix
            | ForkName::Capella
            | ForkName::Deneb
            | ForkName::Electra
            | ForkName::Fulu => {
                return Err(serde::de::Error::custom(format!(
                    "ExecutionPayloadEnvelope failed to deserialize: unsupported fork '{}'",
                    context
                )));
            }
            ForkName::Gloas => {
                Self::Gloas(Deserialize::deserialize(deserializer).map_err(convert_err)?)
            }
            ForkName::Heze => {
                Self::Heze(Deserialize::deserialize(deserializer).map_err(convert_err)?)
            }
            ForkName::Izar => {
                Self::Izar(Deserialize::deserialize(deserializer).map_err(convert_err)?)
            }
        })
    }
}

#[cfg(test)]
mod gloas_tests {
    use super::*;
    use crate::Spec;

    ssz_and_tree_hash_tests!(ExecutionPayloadEnvelopeGloas<Spec>);
}

#[cfg(test)]
mod heze_tests {
    use super::*;
    use crate::Spec;

    ssz_and_tree_hash_tests!(ExecutionPayloadEnvelopeHeze<Spec>);
}

#[cfg(test)]
mod izar_tests {
    use super::*;
    use crate::Spec;

    ssz_and_tree_hash_tests!(ExecutionPayloadEnvelopeIzar<Spec>);
}

#[cfg(test)]
mod new_tests {
    use super::*;
    use crate::MainnetEthSpec;

    type E = MainnetEthSpec;

    fn new_envelope(
        fork: ForkName,
        requests: ExecutionRequests<E>,
    ) -> Result<ExecutionPayloadEnvelope<E>, InconsistentFork> {
        ExecutionPayloadEnvelope::new(
            fork,
            ExecutionPayloadGloas::default(),
            requests,
            0,
            Hash256::ZERO,
            Hash256::ZERO,
        )
    }

    #[test]
    fn new_picks_the_variant_of_the_requests() {
        for fork in [ForkName::Gloas, ForkName::Heze, ForkName::Izar] {
            let requests = ExecutionRequests::empty(fork).unwrap();
            assert_eq!(
                new_envelope(fork, requests).unwrap().fork_name_unchecked(),
                fork
            );
        }
    }

    #[test]
    fn new_rejects_requests_of_another_fork() {
        let requests = ExecutionRequests::empty(ForkName::Gloas).unwrap();
        assert_eq!(
            new_envelope(ForkName::Heze, requests),
            Err(InconsistentFork {
                fork_at_slot: ForkName::Heze,
                object_fork: ForkName::Gloas,
            })
        );
    }
}
