use alloy_primitives::Bytes;
use context_deserialize::{ContextDeserialize, context_deserialize};
use educe::Educe;
use ethereum_hashing::{DynamicContext, Sha256Context};
use serde::{Deserialize, Deserializer, Serialize};
use ssz::{Decode, Encode};
use ssz_derive::{Decode, Encode};
use ssz_types::{ProgressiveVariableList, VariableList};
use superstruct::superstruct;
use tree_hash_derive::TreeHash;

use crate::{
    builder::{
        BuilderDepositRequest, BuilderDepositRequestIzar, BuilderExitRequest,
        LegacyBuilderDepositRequest,
    },
    consolidation::ConsolidationRequest,
    core::{EthSpec, Hash256},
    deposit::{DepositRequest, ValidatorDepositRequest},
    fork::{ForkName, ForkVersionDecode, InconsistentFork},
    pq_registration::{BuilderPqRegistrationRequest, ValidatorPqRegistrationRequest},
    state::BeaconStateError,
    withdrawal::WithdrawalRequest,
};

pub type DepositRequests<E> =
    VariableList<DepositRequest, <E as EthSpec>::MaxDepositRequestsPerPayload>;
pub type WithdrawalRequests<E> =
    VariableList<WithdrawalRequest, <E as EthSpec>::MaxWithdrawalRequestsPerPayload>;
pub type ConsolidationRequests<E> =
    VariableList<ConsolidationRequest, <E as EthSpec>::MaxConsolidationRequestsPerPayload>;
pub type BuilderDepositRequests<E> =
    VariableList<BuilderDepositRequest, <E as EthSpec>::MaxBuilderDepositRequestsPerPayload>;
pub type BuilderExitRequests<E> =
    VariableList<BuilderExitRequest, <E as EthSpec>::MaxBuilderExitRequestsPerPayload>;

/// EIP-7685 execution requests.
///
/// The `Electra` variant is used from Electra through Fulu. The `Gloas`, `Heze` and `Izar` variants
/// use progressive lists (EIP-7688) with decoder limits, except for deposit requests which are
/// unbounded. The builder request lists are new in Gloas (EIP-8282). The PQ registration request
/// lists are new in Heze (EIP-8483).
#[superstruct(
    variants(Electra, Gloas, Heze, Izar),
    variant_attributes(
        derive(
            Default,
            Debug,
            Clone,
            Serialize,
            Deserialize,
            Encode,
            Decode,
            TreeHash,
            Educe,
        ),
        context_deserialize(ForkName),
        educe(PartialEq, Eq, Hash(bound(E: EthSpec))),
        serde(bound = "E: EthSpec"),
        cfg_attr(
            feature = "arbitrary",
            derive(arbitrary::Arbitrary),
            arbitrary(bound = "E: EthSpec"),
        ),
    ),
    specific_variant_attributes(
        Gloas(tree_hash(
            struct_behaviour = "progressive_container",
            active_fields(1, 1, 1, 1, 1)
        )),
        Heze(tree_hash(
            struct_behaviour = "progressive_container",
            active_fields(1, 1, 1, 1, 1, 1, 1)
        )),
        Izar(tree_hash(
            struct_behaviour = "progressive_container",
            active_fields(1, 1, 1, 1, 1, 1, 1, 1, 1)
        ))
    ),
    ref_attributes(
        derive(Debug, PartialEq, TreeHash),
        tree_hash(enum_behaviour = "transparent")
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
#[educe(PartialEq, Eq, Hash(bound(E: EthSpec)))]
#[serde(bound = "E: EthSpec", untagged)]
#[ssz(enum_behaviour = "transparent")]
#[tree_hash(enum_behaviour = "transparent")]
pub struct ExecutionRequests<E: EthSpec> {
    #[superstruct(only(Electra), partial_getter(rename = "deposits_electra"))]
    pub deposits: DepositRequests<E>,
    #[superstruct(only(Gloas, Heze, Izar), partial_getter(rename = "deposits_gloas"))]
    pub deposits: ProgressiveVariableList<DepositRequest>,
    #[superstruct(only(Electra), partial_getter(rename = "withdrawals_electra"))]
    pub withdrawals: WithdrawalRequests<E>,
    #[superstruct(only(Gloas, Heze, Izar), partial_getter(rename = "withdrawals_gloas"))]
    pub withdrawals: ProgressiveVariableList<WithdrawalRequest, E::MaxWithdrawalRequestsPerPayload>,
    #[superstruct(only(Electra), partial_getter(rename = "consolidations_electra"))]
    pub consolidations: ConsolidationRequests<E>,
    #[superstruct(
        only(Gloas, Heze, Izar),
        partial_getter(rename = "consolidations_gloas")
    )]
    pub consolidations:
        ProgressiveVariableList<ConsolidationRequest, E::MaxConsolidationRequestsPerPayload>,
    // [New in Gloas:EIP8282] The builder request lists are not present on the Electra variant.
    #[superstruct(
        only(Gloas, Heze),
        partial_getter(rename = "legacy_builder_deposits_pre_izar")
    )]
    pub builder_deposits:
        ProgressiveVariableList<BuilderDepositRequest, E::MaxBuilderDepositRequestsPerPayload>,
    #[superstruct(only(Izar))]
    pub legacy_builder_deposits: ProgressiveVariableList<
        LegacyBuilderDepositRequest,
        E::MaxLegacyBuilderDepositRequestsPerPayload,
    >,
    #[superstruct(only(Gloas, Heze, Izar))]
    pub builder_exits:
        ProgressiveVariableList<BuilderExitRequest, E::MaxBuilderExitRequestsPerPayload>,
    // [New in Heze:EIP8483]
    #[superstruct(only(Heze, Izar))]
    pub validator_pq_registrations: ProgressiveVariableList<
        ValidatorPqRegistrationRequest,
        E::MaxValidatorPqRegistrationRequestsPerPayload,
    >,
    // [New in Heze:EIP8483]
    #[superstruct(only(Heze, Izar))]
    pub builder_pq_registrations: ProgressiveVariableList<
        BuilderPqRegistrationRequest,
        E::MaxBuilderPqRegistrationRequestsPerPayload,
    >,
    #[superstruct(only(Izar))]
    pub validator_deposits:
        ProgressiveVariableList<ValidatorDepositRequest, E::MaxValidatorDepositRequestsPerPayload>,
    #[superstruct(only(Izar), partial_getter(rename = "builder_deposits_izar"))]
    pub builder_deposits:
        ProgressiveVariableList<BuilderDepositRequestIzar, E::MaxBuilderDepositRequestsPerPayload>,
}

impl<'de, E: EthSpec> ContextDeserialize<'de, ForkName> for ExecutionRequests<E> {
    fn context_deserialize<D>(deserializer: D, context: ForkName) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        if context.izar_enabled() {
            ExecutionRequestsIzar::<E>::deserialize(deserializer)
                .map_err(serde::de::Error::custom)
                .map(ExecutionRequests::Izar)
        } else if context.heze_enabled() {
            ExecutionRequestsHeze::<E>::deserialize(deserializer)
                .map_err(serde::de::Error::custom)
                .map(ExecutionRequests::Heze)
        } else if context.gloas_enabled() {
            ExecutionRequestsGloas::<E>::deserialize(deserializer)
                .map_err(serde::de::Error::custom)
                .map(ExecutionRequests::Gloas)
        } else {
            ExecutionRequestsElectra::<E>::deserialize(deserializer)
                .map_err(serde::de::Error::custom)
                .map(ExecutionRequests::Electra)
        }
    }
}

impl<E: EthSpec> ForkVersionDecode for ExecutionRequests<E> {
    /// SSZ decode with explicit fork variant.
    fn from_ssz_bytes_by_fork(bytes: &[u8], fork_name: ForkName) -> Result<Self, ssz::DecodeError> {
        match fork_name {
            ForkName::Base
            | ForkName::Altair
            | ForkName::Bellatrix
            | ForkName::Capella
            | ForkName::Deneb => Err(ssz::DecodeError::BytesInvalid(format!(
                "unsupported fork for ExecutionRequests: {fork_name}",
            ))),
            ForkName::Electra | ForkName::Fulu => {
                ExecutionRequestsElectra::from_ssz_bytes(bytes).map(Self::Electra)
            }
            ForkName::Gloas => ExecutionRequestsGloas::from_ssz_bytes(bytes).map(Self::Gloas),
            ForkName::Heze => ExecutionRequestsHeze::from_ssz_bytes(bytes).map(Self::Heze),
            ForkName::Izar => ExecutionRequestsIzar::from_ssz_bytes(bytes).map(Self::Izar),
        }
    }
}

/// Build the EIP-7685 requests list from each request kind's `(request_type, is_empty, ssz_bytes)`.
fn build_execution_requests_list(encoded: Vec<(RequestType, bool, Vec<u8>)>) -> Vec<Bytes> {
    encoded
        .into_iter()
        .filter(|(_, is_empty, _)| !is_empty)
        .map(|(request_type, _, ssz_bytes)| {
            Bytes::from_iter([request_type.to_u8()].into_iter().chain(ssz_bytes))
        })
        .collect()
}

/// Generate the execution layer `requests_hash` based on EIP-7685:
/// `sha256(sha256(requests_0) ++ sha256(requests_1) ++ ...)`.
fn execution_requests_hash(requests_list: &[Bytes]) -> Hash256 {
    let mut hasher = DynamicContext::new();
    for request in requests_list {
        let mut request_hasher = DynamicContext::new();
        request_hasher.update(request);
        hasher.update(&request_hasher.finalize());
    }
    hasher.finalize().into()
}

impl<E: EthSpec> ExecutionRequests<E> {
    /// Returns the encoding according to EIP-7685 to send to the execution layer over the engine
    /// api.
    pub fn get_execution_requests_list(&self) -> Vec<Bytes> {
        match self {
            Self::Electra(r) => r.get_execution_requests_list(),
            Self::Gloas(r) => r.get_execution_requests_list(),
            Self::Heze(r) => r.get_execution_requests_list(),
            Self::Izar(r) => r.get_execution_requests_list(),
        }
    }

    /// Generate the execution layer `requests_hash` based on EIP-7685.
    pub fn requests_hash(&self) -> Hash256 {
        execution_requests_hash(&self.get_execution_requests_list())
    }

    /// The empty requests of the type that `fork` uses.
    pub fn empty(fork: ForkName) -> Result<Self, InconsistentFork> {
        if fork.izar_enabled() {
            Ok(Self::Izar(ExecutionRequestsIzar::default()))
        } else if fork.heze_enabled() {
            Ok(Self::Heze(ExecutionRequestsHeze::default()))
        } else if fork.gloas_enabled() {
            Ok(Self::Gloas(ExecutionRequestsGloas::default()))
        } else if fork.electra_enabled() {
            Ok(Self::Electra(ExecutionRequestsElectra::default()))
        } else {
            Err(InconsistentFork {
                fork_at_slot: fork,
                object_fork: ForkName::Electra,
            })
        }
    }
}

impl<'a, E: EthSpec> ExecutionRequestsRef<'a, E> {
    /// An owned copy of the requests.
    pub fn cloned(&self) -> ExecutionRequests<E> {
        match self {
            Self::Electra(r) => ExecutionRequests::Electra((*r).clone()),
            Self::Gloas(r) => ExecutionRequests::Gloas((*r).clone()),
            Self::Heze(r) => ExecutionRequests::Heze((*r).clone()),
            Self::Izar(r) => ExecutionRequests::Izar((*r).clone()),
        }
    }

    /// Returns the name of the first fork that uses this type.
    pub fn fork_name_unchecked(&self) -> ForkName {
        match self {
            Self::Electra(_) => ForkName::Electra,
            Self::Gloas(_) => ForkName::Gloas,
            Self::Heze(_) => ForkName::Heze,
            Self::Izar(_) => ForkName::Izar,
        }
    }

    /// True if `fork` uses this type.
    pub fn matches_fork(&self, fork: ForkName) -> bool {
        match self {
            Self::Electra(_) => fork.electra_enabled() && !fork.gloas_enabled(),
            Self::Gloas(_) => fork.gloas_enabled() && !fork.heze_enabled(),
            Self::Heze(_) => fork.heze_enabled() && !fork.izar_enabled(),
            Self::Izar(_) => fork.izar_enabled(),
        }
    }

    /// Returns the encoding according to EIP-7685 to send to the execution layer over the engine
    /// api.
    pub fn get_execution_requests_list(&self) -> Vec<Bytes> {
        match self {
            Self::Electra(r) => r.get_execution_requests_list(),
            Self::Gloas(r) => r.get_execution_requests_list(),
            Self::Heze(r) => r.get_execution_requests_list(),
            Self::Izar(r) => r.get_execution_requests_list(),
        }
    }

    /// Generate the execution layer `requests_hash` based on EIP-7685.
    pub fn requests_hash(&self) -> Hash256 {
        execution_requests_hash(&self.get_execution_requests_list())
    }
}

impl<E: EthSpec> ExecutionRequestsElectra<E> {
    /// EIP-7685 requests list to send to the EL over the engine API.
    pub fn get_execution_requests_list(&self) -> Vec<Bytes> {
        build_execution_requests_list(vec![
            (
                RequestType::Deposit,
                self.deposits.is_empty(),
                self.deposits.as_ssz_bytes(),
            ),
            (
                RequestType::Withdrawal,
                self.withdrawals.is_empty(),
                self.withdrawals.as_ssz_bytes(),
            ),
            (
                RequestType::Consolidation,
                self.consolidations.is_empty(),
                self.consolidations.as_ssz_bytes(),
            ),
        ])
    }
}

impl<E: EthSpec> ExecutionRequestsGloas<E> {
    /// EIP-7685 requests list to send to the EL over the engine API.
    pub fn get_execution_requests_list(&self) -> Vec<Bytes> {
        build_execution_requests_list(vec![
            (
                RequestType::Deposit,
                self.deposits.is_empty(),
                self.deposits.as_ssz_bytes(),
            ),
            (
                RequestType::Withdrawal,
                self.withdrawals.is_empty(),
                self.withdrawals.as_ssz_bytes(),
            ),
            (
                RequestType::Consolidation,
                self.consolidations.is_empty(),
                self.consolidations.as_ssz_bytes(),
            ),
            // [New in Gloas:EIP8282]
            (
                RequestType::LegacyBuilderDeposit,
                self.builder_deposits.is_empty(),
                self.builder_deposits.as_ssz_bytes(),
            ),
            // [New in Gloas:EIP8282]
            (
                RequestType::BuilderExit,
                self.builder_exits.is_empty(),
                self.builder_exits.as_ssz_bytes(),
            ),
        ])
    }
}

impl<E: EthSpec> ExecutionRequestsHeze<E> {
    /// EIP-7685 requests list to send to the EL over the engine API.
    pub fn get_execution_requests_list(&self) -> Vec<Bytes> {
        build_execution_requests_list(vec![
            (
                RequestType::Deposit,
                self.deposits.is_empty(),
                self.deposits.as_ssz_bytes(),
            ),
            (
                RequestType::Withdrawal,
                self.withdrawals.is_empty(),
                self.withdrawals.as_ssz_bytes(),
            ),
            (
                RequestType::Consolidation,
                self.consolidations.is_empty(),
                self.consolidations.as_ssz_bytes(),
            ),
            (
                RequestType::LegacyBuilderDeposit,
                self.builder_deposits.is_empty(),
                self.builder_deposits.as_ssz_bytes(),
            ),
            (
                RequestType::BuilderExit,
                self.builder_exits.is_empty(),
                self.builder_exits.as_ssz_bytes(),
            ),
            // [New in Heze:EIP8483]
            (
                RequestType::ValidatorPqRegistration,
                self.validator_pq_registrations.is_empty(),
                self.validator_pq_registrations.as_ssz_bytes(),
            ),
            // [New in Heze:EIP8483]
            (
                RequestType::BuilderPqRegistration,
                self.builder_pq_registrations.is_empty(),
                self.builder_pq_registrations.as_ssz_bytes(),
            ),
        ])
    }
}

impl<E: EthSpec> ExecutionRequestsIzar<E> {
    /// EIP-7685 requests list to send to the EL over the engine API.
    pub fn get_execution_requests_list(&self) -> Vec<Bytes> {
        build_execution_requests_list(vec![
            (
                RequestType::Deposit,
                self.deposits.is_empty(),
                self.deposits.as_ssz_bytes(),
            ),
            (
                RequestType::Withdrawal,
                self.withdrawals.is_empty(),
                self.withdrawals.as_ssz_bytes(),
            ),
            (
                RequestType::Consolidation,
                self.consolidations.is_empty(),
                self.consolidations.as_ssz_bytes(),
            ),
            (
                RequestType::LegacyBuilderDeposit,
                self.legacy_builder_deposits.is_empty(),
                self.legacy_builder_deposits.as_ssz_bytes(),
            ),
            (
                RequestType::BuilderExit,
                self.builder_exits.is_empty(),
                self.builder_exits.as_ssz_bytes(),
            ),
            (
                RequestType::ValidatorPqRegistration,
                self.validator_pq_registrations.is_empty(),
                self.validator_pq_registrations.as_ssz_bytes(),
            ),
            (
                RequestType::BuilderPqRegistration,
                self.builder_pq_registrations.is_empty(),
                self.builder_pq_registrations.as_ssz_bytes(),
            ),
            (
                RequestType::ValidatorDeposit,
                self.validator_deposits.is_empty(),
                self.validator_deposits.as_ssz_bytes(),
            ),
            (
                RequestType::BuilderDeposit,
                self.builder_deposits.is_empty(),
                self.builder_deposits.as_ssz_bytes(),
            ),
        ])
    }
}

impl<E: EthSpec> TryFrom<&ExecutionRequestsElectra<E>> for ExecutionRequestsGloas<E> {
    type Error = ssz_types::Error;

    /// Re-type the bounded (Electra) requests as the progressive Gloas variant.
    /// The Gloas-only builder request lists start empty.
    fn try_from(requests: &ExecutionRequestsElectra<E>) -> Result<Self, Self::Error> {
        Ok(Self {
            deposits: ProgressiveVariableList::new(requests.deposits.to_vec())?,
            withdrawals: ProgressiveVariableList::new(requests.withdrawals.to_vec())?,
            consolidations: ProgressiveVariableList::new(requests.consolidations.to_vec())?,
            builder_deposits: ProgressiveVariableList::default(),
            builder_exits: ProgressiveVariableList::default(),
        })
    }
}

impl<E: EthSpec> From<ExecutionRequestsGloas<E>> for ExecutionRequestsHeze<E> {
    /// Re-type the Gloas requests as the Heze variant.
    /// The Heze-only PQ registration request lists start empty.
    fn from(requests: ExecutionRequestsGloas<E>) -> Self {
        Self {
            deposits: requests.deposits,
            withdrawals: requests.withdrawals,
            consolidations: requests.consolidations,
            builder_deposits: requests.builder_deposits,
            builder_exits: requests.builder_exits,
            validator_pq_registrations: ProgressiveVariableList::default(),
            builder_pq_registrations: ProgressiveVariableList::default(),
        }
    }
}

impl<E: EthSpec> TryFrom<ExecutionRequestsHeze<E>> for ExecutionRequestsIzar<E> {
    type Error = ssz_types::Error;

    /// Re-type the Heze requests as the Izar variant.
    fn try_from(requests: ExecutionRequestsHeze<E>) -> Result<Self, Self::Error> {
        Ok(Self {
            deposits: requests.deposits,
            withdrawals: requests.withdrawals,
            consolidations: requests.consolidations,
            legacy_builder_deposits: ProgressiveVariableList::new(
                requests.builder_deposits.to_vec(),
            )?,
            builder_exits: requests.builder_exits,
            validator_pq_registrations: requests.validator_pq_registrations,
            builder_pq_registrations: requests.builder_pq_registrations,
            validator_deposits: ProgressiveVariableList::default(),
            builder_deposits: ProgressiveVariableList::default(),
        })
    }
}

/// The prefix types for `ExecutionRequest` objects.
#[derive(Debug, Copy, Clone)]
pub enum RequestType {
    Deposit,
    Withdrawal,
    Consolidation,
    LegacyBuilderDeposit,
    BuilderExit,
    ValidatorPqRegistration,
    BuilderPqRegistration,
    ValidatorDeposit,
    BuilderDeposit,
}

impl RequestType {
    pub fn from_u8(prefix: u8) -> Option<Self> {
        match prefix {
            0 => Some(Self::Deposit),
            1 => Some(Self::Withdrawal),
            2 => Some(Self::Consolidation),
            3 => Some(Self::LegacyBuilderDeposit),
            4 => Some(Self::BuilderExit),
            5 => Some(Self::ValidatorPqRegistration),
            6 => Some(Self::BuilderPqRegistration),
            7 => Some(Self::ValidatorDeposit),
            8 => Some(Self::BuilderDeposit),
            _ => None,
        }
    }
    pub fn to_u8(&self) -> u8 {
        match self {
            Self::Deposit => 0,
            Self::Withdrawal => 1,
            Self::Consolidation => 2,
            Self::LegacyBuilderDeposit => 3,
            Self::BuilderExit => 4,
            Self::ValidatorPqRegistration => 5,
            Self::BuilderPqRegistration => 6,
            Self::ValidatorDeposit => 7,
            Self::BuilderDeposit => 8,
        }
    }
}

#[cfg(test)]
mod electra_tests {
    use super::*;
    use crate::Spec;

    ssz_and_tree_hash_tests!(ExecutionRequestsElectra<Spec>);
}

#[cfg(test)]
mod gloas_tests {
    use super::*;
    use crate::Spec;

    ssz_and_tree_hash_tests!(ExecutionRequestsGloas<Spec>);
}

#[cfg(test)]
mod heze_tests {
    use super::*;
    use crate::Spec;

    ssz_and_tree_hash_tests!(ExecutionRequestsHeze<Spec>);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::MainnetEthSpec;

    type E = MainnetEthSpec;

    #[test]
    fn empty_before_electra_fails() {
        assert!(ExecutionRequests::<E>::empty(ForkName::Deneb).is_err());
    }
}
