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
    builder::{BuilderDepositRequest, BuilderExitRequest},
    consolidation::ConsolidationRequest,
    core::{EthSpec, Hash256},
    deposit::DepositRequest,
    fork::{ForkName, ForkVersionDecode},
    pq::{BuilderPqRegistrationRequest, ValidatorPqRegistrationRequest},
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
/// The `Electra` variant is used from Electra through Fulu. The `Gloas` variant uses progressive
/// lists (EIP-7688) with decoder limits, except for deposit requests which are unbounded. The
/// builder request lists are new in Gloas (EIP-8282). The `Izar` variant adds the EIP-8483
/// registration lists. They are committed to but not processed in Izar.
#[superstruct(
    variants(Electra, Gloas, Izar),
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
        serde(bound = "E: EthSpec", deny_unknown_fields),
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
        Izar(tree_hash(
            struct_behaviour = "progressive_container",
            active_fields(1, 1, 1, 1, 1, 1, 1)
        ))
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
    #[superstruct(only(Gloas, Izar), partial_getter(rename = "deposits_gloas"))]
    pub deposits: ProgressiveVariableList<DepositRequest>,
    #[superstruct(only(Electra), partial_getter(rename = "withdrawals_electra"))]
    pub withdrawals: WithdrawalRequests<E>,
    #[superstruct(only(Gloas, Izar), partial_getter(rename = "withdrawals_gloas"))]
    pub withdrawals: ProgressiveVariableList<WithdrawalRequest, E::MaxWithdrawalRequestsPerPayload>,
    #[superstruct(only(Electra), partial_getter(rename = "consolidations_electra"))]
    pub consolidations: ConsolidationRequests<E>,
    #[superstruct(only(Gloas, Izar), partial_getter(rename = "consolidations_gloas"))]
    pub consolidations:
        ProgressiveVariableList<ConsolidationRequest, E::MaxConsolidationRequestsPerPayload>,
    // [New in Gloas:EIP8282] The builder request lists are present from the Gloas variant on.
    #[superstruct(only(Gloas, Izar))]
    pub builder_deposits:
        ProgressiveVariableList<BuilderDepositRequest, E::MaxBuilderDepositRequestsPerPayload>,
    #[superstruct(only(Gloas, Izar))]
    pub builder_exits:
        ProgressiveVariableList<BuilderExitRequest, E::MaxBuilderExitRequestsPerPayload>,
    // [New in Heze:EIP8483] The registration lists are only present on the Izar variant.
    #[superstruct(only(Izar))]
    pub validator_pq_registrations: ProgressiveVariableList<
        ValidatorPqRegistrationRequest,
        E::MaxValidatorPqRegistrationRequestsPerPayload,
    >,
    #[superstruct(only(Izar))]
    pub builder_pq_registrations: ProgressiveVariableList<
        BuilderPqRegistrationRequest,
        E::MaxBuilderPqRegistrationRequestsPerPayload,
    >,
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
            ForkName::Gloas | ForkName::Heze => {
                ExecutionRequestsGloas::from_ssz_bytes(bytes).map(Self::Gloas)
            }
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
            Self::Izar(r) => r.get_execution_requests_list(),
        }
    }

    /// Generate the execution layer `requests_hash` based on EIP-7685.
    pub fn requests_hash(&self) -> Hash256 {
        execution_requests_hash(&self.get_execution_requests_list())
    }
}

impl<'a, E: EthSpec> ExecutionRequestsRef<'a, E> {
    /// Returns the encoding according to EIP-7685 to send to the execution layer over the engine
    /// api.
    pub fn get_execution_requests_list(&self) -> Vec<Bytes> {
        match self {
            Self::Electra(r) => r.get_execution_requests_list(),
            Self::Gloas(r) => r.get_execution_requests_list(),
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
                RequestType::BuilderDeposit,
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

impl<E: EthSpec> ExecutionRequestsIzar<E> {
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
                RequestType::BuilderDeposit,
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

impl<E: EthSpec> From<ExecutionRequestsGloas<E>> for ExecutionRequestsIzar<E> {
    /// Re-type the Gloas requests as the Izar variant. The Izar-only request lists start empty.
    fn from(requests: ExecutionRequestsGloas<E>) -> Self {
        let ExecutionRequestsGloas {
            deposits,
            withdrawals,
            consolidations,
            builder_deposits,
            builder_exits,
        } = requests;
        Self {
            deposits,
            withdrawals,
            consolidations,
            builder_deposits,
            builder_exits,
            validator_pq_registrations: ProgressiveVariableList::default(),
            builder_pq_registrations: ProgressiveVariableList::default(),
        }
    }
}

/// The prefix types for `ExecutionRequest` objects.
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
#[repr(u8)]
pub enum RequestType {
    Deposit = 0,
    Withdrawal = 1,
    Consolidation = 2,
    BuilderDeposit = 3,
    BuilderExit = 4,
    // [New in Heze:EIP8483]
    ValidatorPqRegistration = 5,
    // [New in Heze:EIP8483]
    BuilderPqRegistration = 6,
}

impl RequestType {
    pub fn from_u8(prefix: u8) -> Option<Self> {
        match prefix {
            0 => Some(Self::Deposit),
            1 => Some(Self::Withdrawal),
            2 => Some(Self::Consolidation),
            3 => Some(Self::BuilderDeposit),
            4 => Some(Self::BuilderExit),
            5 => Some(Self::ValidatorPqRegistration),
            6 => Some(Self::BuilderPqRegistration),
            _ => None,
        }
    }
    pub fn to_u8(&self) -> u8 {
        *self as u8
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
mod izar_tests {
    use super::*;
    use crate::{Spec, test_utils::test_arbitrary_instance};
    use tree_hash::TreeHash;

    ssz_and_tree_hash_tests!(ExecutionRequestsIzar<Spec>);

    /// Requests with one request in each of the seven lists.
    fn full_requests() -> ExecutionRequestsIzar<Spec> {
        fn one<T: for<'a> arbitrary::Arbitrary<'a>, N: typenum::Unsigned>()
        -> ProgressiveVariableList<T, N> {
            ProgressiveVariableList::new(vec![test_arbitrary_instance()]).unwrap()
        }
        ExecutionRequestsIzar {
            deposits: one(),
            withdrawals: one(),
            consolidations: one(),
            builder_deposits: one(),
            builder_exits: one(),
            validator_pq_registrations: one(),
            builder_pq_registrations: one(),
        }
    }

    #[test]
    fn request_types_round_trip() {
        let requests = full_requests();
        let wire = requests.get_execution_requests_list();
        assert_eq!(wire.len(), 7);
        for (i, len) in [192, 76, 116, 184, 68, 150, 108].into_iter().enumerate() {
            assert_eq!(wire[i][0], i as u8);
            assert_eq!(wire[i].len(), len + 1);
            assert_eq!(RequestType::from_u8(i as u8).unwrap().to_u8(), i as u8);
        }
        assert_eq!(RequestType::from_u8(7), None);
        assert_eq!(RequestType::from_u8(8), None);
    }

    #[test]
    fn empty_lists_commit_to_all_seven_fields() {
        let requests = ExecutionRequestsIzar::<Spec>::default();
        assert!(requests.get_execution_requests_list().is_empty());
        assert_eq!(requests.as_ssz_bytes(), 28u32.to_le_bytes().repeat(7));
        assert_eq!(
            requests.tree_hash_root(),
            "0x0b80410cfa53bcf5287d3c0fe0a5aed81982300c242b365a7bb2ee5af2a5c661"
                .parse::<Hash256>()
                .unwrap()
        );
        let legacy = 36u32.to_le_bytes().repeat(9);
        assert!(ExecutionRequestsIzar::<Spec>::from_ssz_bytes(&legacy).is_err());
    }

    #[test]
    fn izar_v173_one_request_per_list() {
        let requests: ExecutionRequestsIzar<crate::MinimalEthSpec> =
            yaml_serde::from_str(include_str!("fixtures/izar_execution_requests.yaml")).unwrap();
        assert_eq!(
            requests.tree_hash_root(),
            "0xc9f49e4f42a61c0b7a041fa2acc83eb1662cba27eba46df6d5ae30fe0fdea58c"
                .parse::<Hash256>()
                .unwrap()
        );
        let encoded = requests.as_ssz_bytes();
        assert_eq!(
            ExecutionRequestsIzar::from_ssz_bytes(&encoded).unwrap(),
            requests
        );
    }

    #[test]
    fn decodes_by_fork() {
        let izar: ExecutionRequestsIzar<Spec> = full_requests();
        let gloas = ExecutionRequestsGloas::<Spec> {
            deposits: izar.deposits.clone(),
            ..Default::default()
        };

        for fork_name in [ForkName::Gloas, ForkName::Heze] {
            assert_eq!(
                ExecutionRequests::from_ssz_bytes_by_fork(&gloas.as_ssz_bytes(), fork_name),
                Ok(ExecutionRequests::Gloas(gloas.clone()))
            );
            assert!(
                ExecutionRequests::<Spec>::from_ssz_bytes_by_fork(&izar.as_ssz_bytes(), fork_name)
                    .is_err()
            );
        }
        assert_eq!(
            ExecutionRequests::from_ssz_bytes_by_fork(&izar.as_ssz_bytes(), ForkName::Izar),
            Ok(ExecutionRequests::Izar(izar.clone()))
        );
        assert!(
            ExecutionRequests::<Spec>::from_ssz_bytes_by_fork(
                &gloas.as_ssz_bytes(),
                ForkName::Izar
            )
            .is_err()
        );

        let json = serde_json::to_value(&izar).unwrap();
        assert_eq!(
            ExecutionRequests::<Spec>::context_deserialize(json, ForkName::Izar).unwrap(),
            ExecutionRequests::Izar(izar)
        );
    }
}
