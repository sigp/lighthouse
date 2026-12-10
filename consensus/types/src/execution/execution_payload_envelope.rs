use crate::execution::{
    ExecutionPayloadGloas, ExecutionRequestsGloas, ExecutionRequestsPq, ExecutionRequestsRef,
};
use crate::{
    BeaconStateError, EthSpec, ExecutionBlockHash, ForkName, ForkVersionDecode, Hash256,
    SignedRoot, Slot,
};
use context_deserialize::{ContextDeserialize, context_deserialize};
use educe::Educe;
use fixed_bytes::FixedBytesExtended;
use serde::{Deserialize, Deserializer, Serialize};
use ssz::{BYTES_PER_LENGTH_OFFSET, Decode, Encode as SszEncode};
use ssz_derive::{Decode, Encode};
use superstruct::superstruct;
use tree_hash::TreeHash;
use tree_hash_derive::TreeHash;

/// An execution payload with the execution requests it produced, revealed by the builder of
/// the beacon block `beacon_block_root`.
///
/// The `Gloas` variant is used from Gloas through Heze. The `Pq` variant differs only in the
/// type of its `execution_requests`.
///
/// The enum deserializes only with a fork (`ContextDeserialize`): the JSON of a `Pq` envelope
/// also reads as a `Gloas` envelope without its Pq-only request lists, so no untagged
/// deserialization can tell the variants apart.
#[superstruct(
    variants(Gloas, Pq),
    variant_attributes(
        derive(
            Debug,
            Clone,
            Serialize,
            Deserialize,
            Encode,
            Decode,
            TreeHash,
            Educe,
        ),
        cfg_attr(
            feature = "arbitrary",
            derive(arbitrary::Arbitrary),
            arbitrary(bound = "E: EthSpec"),
        ),
        educe(PartialEq, Hash(bound(E: EthSpec))),
        context_deserialize(ForkName),
        serde(bound = "E: EthSpec"),
        tree_hash(
            struct_behaviour = "progressive_container",
            active_fields(1, 1, 1, 1, 1)
        ),
    ),
    ref_attributes(derive(TreeHash), tree_hash(enum_behaviour = "transparent")),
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
    // [Modified in Pq]
    #[superstruct(only(Pq), partial_getter(rename = "execution_requests_pq"))]
    pub execution_requests: ExecutionRequestsPq<E>,
    #[superstruct(getter(copy))]
    #[serde(with = "serde_utils::quoted_u64")]
    pub builder_index: u64,
    #[superstruct(getter(copy))]
    pub beacon_block_root: Hash256,
    #[superstruct(getter(copy))]
    pub parent_beacon_block_root: Hash256,
}

impl<'de, E: EthSpec> ContextDeserialize<'de, ForkName> for ExecutionPayloadEnvelope<E> {
    fn context_deserialize<D>(deserializer: D, context: ForkName) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        if context.pq_enabled() {
            ExecutionPayloadEnvelopePq::<E>::deserialize(deserializer)
                .map_err(serde::de::Error::custom)
                .map(Self::Pq)
        } else {
            ExecutionPayloadEnvelopeGloas::<E>::deserialize(deserializer)
                .map_err(serde::de::Error::custom)
                .map(Self::Gloas)
        }
    }
}

impl<E: EthSpec> ForkVersionDecode for ExecutionPayloadEnvelope<E> {
    /// SSZ decode with explicit fork variant.
    fn from_ssz_bytes_by_fork(bytes: &[u8], fork_name: ForkName) -> Result<Self, ssz::DecodeError> {
        match fork_name {
            ForkName::Base
            | ForkName::Altair
            | ForkName::Bellatrix
            | ForkName::Capella
            | ForkName::Deneb
            | ForkName::Electra
            | ForkName::Fulu => Err(ssz::DecodeError::BytesInvalid(format!(
                "unsupported fork for ExecutionPayloadEnvelope: {fork_name}",
            ))),
            ForkName::Gloas | ForkName::Heze => {
                ExecutionPayloadEnvelopeGloas::from_ssz_bytes(bytes).map(Self::Gloas)
            }
            ForkName::Pq => ExecutionPayloadEnvelopePq::from_ssz_bytes(bytes).map(Self::Pq),
        }
    }
}

/// The SSZ-encoded size of the variable-length fields that the maximum size of both variants
/// accounts for: those of the payload, and the deposit, withdrawal and consolidation requests.
#[allow(clippy::arithmetic_side_effects)]
fn max_variable_size_gloas<E: EthSpec>() -> usize {
    // ExecutionPayloadGloas variable-length fields:
    (E::max_extra_data_bytes() * <u8 as SszEncode>::ssz_fixed_len())
        + (E::max_transactions_per_payload()
            * (BYTES_PER_LENGTH_OFFSET + E::max_bytes_per_transaction()))
        + (E::max_withdrawals_per_payload() * <crate::Withdrawal as SszEncode>::ssz_fixed_len())
        // ExecutionRequests variable-length fields:
        + (E::max_deposit_requests_per_payload()
            * <crate::DepositRequest as SszEncode>::ssz_fixed_len())
        + (E::max_withdrawal_requests_per_payload()
            * <crate::WithdrawalRequest as SszEncode>::ssz_fixed_len())
        + (E::max_consolidation_requests_per_payload()
            * <crate::ConsolidationRequest as SszEncode>::ssz_fixed_len())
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
        Self::min_size() + max_variable_size_gloas::<E>()
    }

    pub fn slot(&self) -> Slot {
        self.payload.slot_number
    }
}

impl<E: EthSpec> ExecutionPayloadEnvelopePq<E> {
    /// Returns an empty envelope with all fields zeroed. Used for SSZ size calculations.
    pub fn empty() -> Self {
        Self {
            payload: ExecutionPayloadGloas::default(),
            execution_requests: ExecutionRequestsPq::default(),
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
            + max_variable_size_gloas::<E>()
            // The builder requests and the request lists that are new in `ExecutionRequestsPq`:
            + (E::max_builder_deposit_requests_per_payload()
                * <crate::BuilderDepositRequest as SszEncode>::ssz_fixed_len())
            + (E::max_builder_exit_requests_per_payload()
                * <crate::BuilderExitRequest as SszEncode>::ssz_fixed_len())
            + (E::max_validator_pq_registration_requests_per_payload()
                * <crate::ValidatorPqRegistrationRequest as SszEncode>::ssz_fixed_len())
            + (E::max_builder_pq_registration_requests_per_payload()
                * <crate::BuilderPqRegistrationRequest as SszEncode>::ssz_fixed_len())
            + (E::max_voluntary_exit_requests_per_payload()
                * <crate::VoluntaryExitRequest as SszEncode>::ssz_fixed_len())
            + (E::max_validator_preregistration_requests_per_payload()
                * <crate::ValidatorPreregistrationRequest as SszEncode>::ssz_fixed_len())
    }

    pub fn slot(&self) -> Slot {
        self.payload.slot_number
    }
}

impl<E: EthSpec> ExecutionPayloadEnvelope<E> {
    pub fn slot(&self) -> Slot {
        self.to_ref().slot()
    }

    pub fn block_hash(&self) -> ExecutionBlockHash {
        self.to_ref().block_hash()
    }

    /// The hash tree root of the envelope's execution requests, which the bid commits to.
    pub fn execution_requests_root(&self) -> Hash256 {
        self.to_ref().execution_requests_root()
    }
}

impl<'a, E: EthSpec> ExecutionPayloadEnvelopeRef<'a, E> {
    pub fn slot(&self) -> Slot {
        self.payload().slot_number
    }

    pub fn block_hash(&self) -> ExecutionBlockHash {
        self.payload().block_hash
    }

    pub fn execution_requests(&self) -> ExecutionRequestsRef<'a, E> {
        match self {
            Self::Gloas(envelope) => ExecutionRequestsRef::Gloas(&envelope.execution_requests),
            Self::Pq(envelope) => ExecutionRequestsRef::Pq(&envelope.execution_requests),
        }
    }

    /// The hash tree root of the envelope's execution requests, which the bid commits to.
    pub fn execution_requests_root(&self) -> Hash256 {
        match self {
            Self::Gloas(envelope) => envelope.execution_requests.tree_hash_root(),
            Self::Pq(envelope) => envelope.execution_requests.tree_hash_root(),
        }
    }
}

impl<E: EthSpec> SignedRoot for ExecutionPayloadEnvelope<E> {}
impl<E: EthSpec> SignedRoot for ExecutionPayloadEnvelopeGloas<E> {}
impl<E: EthSpec> SignedRoot for ExecutionPayloadEnvelopePq<E> {}
impl<'a, E: EthSpec> SignedRoot for ExecutionPayloadEnvelopeRef<'a, E> {}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Spec, test_utils::test_arbitrary_instance};

    mod gloas {
        use super::*;
        ssz_and_tree_hash_tests!(ExecutionPayloadEnvelopeGloas<Spec>);
    }

    mod pq {
        use super::*;
        ssz_and_tree_hash_tests!(ExecutionPayloadEnvelopePq<Spec>);
    }

    #[test]
    fn decodes_by_fork() {
        let gloas: ExecutionPayloadEnvelopeGloas<Spec> = test_arbitrary_instance();
        let pq: ExecutionPayloadEnvelopePq<Spec> = test_arbitrary_instance();

        for fork_name in [ForkName::Gloas, ForkName::Heze] {
            assert_eq!(
                ExecutionPayloadEnvelope::from_ssz_bytes_by_fork(&gloas.as_ssz_bytes(), fork_name),
                Ok(ExecutionPayloadEnvelope::Gloas(gloas.clone()))
            );
        }
        assert_eq!(
            ExecutionPayloadEnvelope::from_ssz_bytes_by_fork(&pq.as_ssz_bytes(), ForkName::Pq),
            Ok(ExecutionPayloadEnvelope::Pq(pq.clone()))
        );
        assert!(
            ExecutionPayloadEnvelope::<Spec>::from_ssz_bytes_by_fork(
                &gloas.as_ssz_bytes(),
                ForkName::Fulu
            )
            .is_err()
        );
    }

    #[test]
    fn context_deserializes_by_fork() {
        let gloas: ExecutionPayloadEnvelopeGloas<Spec> = test_arbitrary_instance();
        let pq: ExecutionPayloadEnvelopePq<Spec> = test_arbitrary_instance();

        for fork_name in [ForkName::Gloas, ForkName::Heze] {
            assert_eq!(
                ExecutionPayloadEnvelope::<Spec>::context_deserialize(
                    serde_json::to_value(&gloas).unwrap(),
                    fork_name
                )
                .unwrap(),
                ExecutionPayloadEnvelope::Gloas(gloas.clone())
            );
        }
        assert_eq!(
            ExecutionPayloadEnvelope::<Spec>::context_deserialize(
                serde_json::to_value(&pq).unwrap(),
                ForkName::Pq
            )
            .unwrap(),
            ExecutionPayloadEnvelope::Pq(pq.clone())
        );
        // The Gloas envelope lacks the request lists of the Pq one.
        assert!(
            ExecutionPayloadEnvelope::<Spec>::context_deserialize(
                serde_json::to_value(&gloas).unwrap(),
                ForkName::Pq
            )
            .is_err()
        );
    }

    #[test]
    fn enum_encodes_as_its_variant() {
        let gloas: ExecutionPayloadEnvelopeGloas<Spec> = test_arbitrary_instance();
        let pq: ExecutionPayloadEnvelopePq<Spec> = test_arbitrary_instance();

        let envelope = ExecutionPayloadEnvelope::Gloas(gloas.clone());
        assert_eq!(envelope.as_ssz_bytes(), gloas.as_ssz_bytes());
        assert_eq!(envelope.tree_hash_root(), gloas.tree_hash_root());
        assert_eq!(envelope.to_ref().tree_hash_root(), gloas.tree_hash_root());
        assert_eq!(
            envelope.execution_requests_root(),
            gloas.execution_requests.tree_hash_root()
        );

        let envelope = ExecutionPayloadEnvelope::Pq(pq.clone());
        assert_eq!(envelope.as_ssz_bytes(), pq.as_ssz_bytes());
        assert_eq!(envelope.tree_hash_root(), pq.tree_hash_root());
        assert_eq!(envelope.to_ref().tree_hash_root(), pq.tree_hash_root());
        assert_eq!(
            envelope.execution_requests_root(),
            pq.execution_requests.tree_hash_root()
        );
    }

    #[test]
    fn pq_max_size_counts_the_pq_request_lists() {
        assert_eq!(
            ExecutionPayloadEnvelopePq::<Spec>::min_size(),
            // One offset for each of the four request lists that Pq adds.
            ExecutionPayloadEnvelopeGloas::<Spec>::min_size() + 4 * BYTES_PER_LENGTH_OFFSET
        );
        assert!(
            ExecutionPayloadEnvelopePq::<Spec>::max_size()
                > ExecutionPayloadEnvelopeGloas::<Spec>::max_size()
        );
    }
}
