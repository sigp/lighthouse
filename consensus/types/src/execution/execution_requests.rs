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
    core::{
        EthSpec, Hash256,
        consts::pq::{
            BUILDER_PQ_REGISTRATION_REQUEST_TYPE, BUILDER_PREREGISTRATION_REQUEST_TYPE,
            VALIDATOR_PQ_REGISTRATION_REQUEST_TYPE, VALIDATOR_PREREGISTRATION_REQUEST_TYPE,
            VOLUNTARY_EXIT_REQUEST_TYPE,
        },
    },
    deposit::DepositRequest,
    fork::{ForkName, ForkVersionDecode},
    pq::{
        BuilderPqRegistrationRequest, BuilderPreregistrationRequest,
        ValidatorPqRegistrationRequest, ValidatorPreregistrationRequest, VoluntaryExitRequest,
    },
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
/// builder request lists are new in Gloas (EIP-8282). The `Pq` variant adds the EIP-8483
/// registrations of Heze, and the validator and builder preregistrations (EIP-8205) and the
/// voluntary exits (EIP-8531) of Pq.
#[superstruct(
    variants(Electra, Gloas, Pq),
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
        Pq(tree_hash(
            struct_behaviour = "progressive_container",
            active_fields(1, 1, 1, 1, 1, 1, 1, 1, 1, 1)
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
    #[superstruct(only(Gloas, Pq), partial_getter(rename = "deposits_gloas"))]
    pub deposits: ProgressiveVariableList<DepositRequest>,
    #[superstruct(only(Electra), partial_getter(rename = "withdrawals_electra"))]
    pub withdrawals: WithdrawalRequests<E>,
    #[superstruct(only(Gloas, Pq), partial_getter(rename = "withdrawals_gloas"))]
    pub withdrawals: ProgressiveVariableList<WithdrawalRequest, E::MaxWithdrawalRequestsPerPayload>,
    #[superstruct(only(Electra), partial_getter(rename = "consolidations_electra"))]
    pub consolidations: ConsolidationRequests<E>,
    #[superstruct(only(Gloas, Pq), partial_getter(rename = "consolidations_gloas"))]
    pub consolidations:
        ProgressiveVariableList<ConsolidationRequest, E::MaxConsolidationRequestsPerPayload>,
    // [New in Gloas:EIP8282] The builder request lists are present from the Gloas variant on.
    #[superstruct(only(Gloas, Pq))]
    pub builder_deposits:
        ProgressiveVariableList<BuilderDepositRequest, E::MaxBuilderDepositRequestsPerPayload>,
    #[superstruct(only(Gloas, Pq))]
    pub builder_exits:
        ProgressiveVariableList<BuilderExitRequest, E::MaxBuilderExitRequestsPerPayload>,
    // [New in Heze:EIP8483] The registration lists are only present on the Pq variant.
    #[superstruct(only(Pq))]
    pub validator_pq_registrations: ProgressiveVariableList<
        ValidatorPqRegistrationRequest,
        E::MaxValidatorPqRegistrationRequestsPerPayload,
    >,
    #[superstruct(only(Pq))]
    pub builder_pq_registrations: ProgressiveVariableList<
        BuilderPqRegistrationRequest,
        E::MaxBuilderPqRegistrationRequestsPerPayload,
    >,
    // [New in Pq:EIP8205]
    #[superstruct(only(Pq))]
    pub validator_preregistrations: ProgressiveVariableList<
        ValidatorPreregistrationRequest,
        E::MaxValidatorPreregistrationRequestsPerPayload,
    >,
    // [New in Pq:EIP8205]
    #[superstruct(only(Pq))]
    pub builder_preregistrations: ProgressiveVariableList<
        BuilderPreregistrationRequest,
        E::MaxBuilderPreregistrationRequestsPerPayload,
    >,
    // [New in Pq:EIP8531]
    #[superstruct(only(Pq))]
    pub voluntary_exits:
        ProgressiveVariableList<VoluntaryExitRequest, E::MaxVoluntaryExitRequestsPerPayload>,
}

impl<'de, E: EthSpec> ContextDeserialize<'de, ForkName> for ExecutionRequests<E> {
    fn context_deserialize<D>(deserializer: D, context: ForkName) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        if context.pq_enabled() {
            ExecutionRequestsPq::<E>::deserialize(deserializer)
                .map_err(serde::de::Error::custom)
                .map(ExecutionRequests::Pq)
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
            ForkName::Pq => ExecutionRequestsPq::from_ssz_bytes(bytes).map(Self::Pq),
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
            Self::Pq(r) => r.get_execution_requests_list(),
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
            Self::Pq(r) => r.get_execution_requests_list(),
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

/// The Heze `ExecutionRequests`: those of Pq without the preregistrations and the voluntary
/// exits. Heze has no variant of its own here, since it never activates. This type only gives
/// the root that the bid of a parent from before the Pq fork commits to.
#[derive(TreeHash)]
#[tree_hash(
    struct_behaviour = "progressive_container",
    active_fields(1, 1, 1, 1, 1, 1, 1)
)]
struct ExecutionRequestsHeze<E: EthSpec> {
    deposits: ProgressiveVariableList<DepositRequest>,
    withdrawals: ProgressiveVariableList<WithdrawalRequest, E::MaxWithdrawalRequestsPerPayload>,
    consolidations:
        ProgressiveVariableList<ConsolidationRequest, E::MaxConsolidationRequestsPerPayload>,
    builder_deposits:
        ProgressiveVariableList<BuilderDepositRequest, E::MaxBuilderDepositRequestsPerPayload>,
    builder_exits: ProgressiveVariableList<BuilderExitRequest, E::MaxBuilderExitRequestsPerPayload>,
    validator_pq_registrations: ProgressiveVariableList<
        ValidatorPqRegistrationRequest,
        E::MaxValidatorPqRegistrationRequestsPerPayload,
    >,
    builder_pq_registrations: ProgressiveVariableList<
        BuilderPqRegistrationRequest,
        E::MaxBuilderPqRegistrationRequestsPerPayload,
    >,
}

impl<E: EthSpec> ExecutionRequestsPq<E> {
    /// The root of these requests as the Heze `ExecutionRequests`, which the bid of a full
    /// parent from before the Pq fork commits to (the spec's
    /// `compute_pre_fork_execution_requests_root`). The preregistrations and the voluntary
    /// exits, which the Heze type does not hold, are left out.
    pub fn tree_hash_root_as_heze(&self) -> Hash256 {
        tree_hash::TreeHash::tree_hash_root(&ExecutionRequestsHeze::<E> {
            deposits: self.deposits.clone(),
            withdrawals: self.withdrawals.clone(),
            consolidations: self.consolidations.clone(),
            builder_deposits: self.builder_deposits.clone(),
            builder_exits: self.builder_exits.clone(),
            validator_pq_registrations: self.validator_pq_registrations.clone(),
            builder_pq_registrations: self.builder_pq_registrations.clone(),
        })
    }

    /// EIP-7685 requests list to send to the EL over the engine API.
    ///
    /// The requests are in ascending order of their type, which is not the order of the fields:
    /// the validator preregistrations come before the voluntary exits.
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
            // [New in Pq:EIP8205]
            (
                RequestType::ValidatorPreregistration,
                self.validator_preregistrations.is_empty(),
                self.validator_preregistrations.as_ssz_bytes(),
            ),
            // [New in Pq:EIP8205]
            (
                RequestType::BuilderPreregistration,
                self.builder_preregistrations.is_empty(),
                self.builder_preregistrations.as_ssz_bytes(),
            ),
            // [New in Pq:EIP8531]
            (
                RequestType::VoluntaryExit,
                self.voluntary_exits.is_empty(),
                self.voluntary_exits.as_ssz_bytes(),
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

impl<E: EthSpec> From<ExecutionRequestsGloas<E>> for ExecutionRequestsPq<E> {
    /// Re-type the Gloas requests as the Pq variant. The Pq-only request lists start empty.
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
            validator_preregistrations: ProgressiveVariableList::default(),
            builder_preregistrations: ProgressiveVariableList::default(),
            voluntary_exits: ProgressiveVariableList::default(),
        }
    }
}

/// The type of the requests, of a kind that only the Pq variant carries, that kept
/// `ExecutionRequestsPq` from being re-typed as `ExecutionRequestsGloas`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NonEmptyPqRequests(pub RequestType);

impl<E: EthSpec> TryFrom<ExecutionRequestsPq<E>> for ExecutionRequestsGloas<E> {
    type Error = NonEmptyPqRequests;

    /// Re-type the Pq requests as the Gloas variant, which cannot carry the Pq-only requests.
    ///
    /// Returns an error naming the first of the Pq-only request lists that is not empty.
    fn try_from(requests: ExecutionRequestsPq<E>) -> Result<Self, Self::Error> {
        let ExecutionRequestsPq {
            deposits,
            withdrawals,
            consolidations,
            builder_deposits,
            builder_exits,
            validator_pq_registrations,
            builder_pq_registrations,
            validator_preregistrations,
            builder_preregistrations,
            voluntary_exits,
        } = requests;
        let pq_only_requests = [
            (
                RequestType::ValidatorPqRegistration,
                validator_pq_registrations.is_empty(),
            ),
            (
                RequestType::BuilderPqRegistration,
                builder_pq_registrations.is_empty(),
            ),
            (
                RequestType::ValidatorPreregistration,
                validator_preregistrations.is_empty(),
            ),
            (
                RequestType::BuilderPreregistration,
                builder_preregistrations.is_empty(),
            ),
            (RequestType::VoluntaryExit, voluntary_exits.is_empty()),
        ];
        for (request_type, is_empty) in pq_only_requests {
            if !is_empty {
                return Err(NonEmptyPqRequests(request_type));
            }
        }
        Ok(Self {
            deposits,
            withdrawals,
            consolidations,
            builder_deposits,
            builder_exits,
        })
    }
}

/// The prefix types for `ExecutionRequest` objects.
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub enum RequestType {
    Deposit,
    Withdrawal,
    Consolidation,
    BuilderDeposit,
    BuilderExit,
    // [New in Heze:EIP8483]
    ValidatorPqRegistration,
    // [New in Heze:EIP8483]
    BuilderPqRegistration,
    // [New in Pq:EIP8205]
    ValidatorPreregistration,
    // [New in Pq:EIP8205]
    BuilderPreregistration,
    // [New in Pq:EIP8531]
    VoluntaryExit,
}

impl RequestType {
    pub fn from_u8(prefix: u8) -> Option<Self> {
        match prefix {
            0 => Some(Self::Deposit),
            1 => Some(Self::Withdrawal),
            2 => Some(Self::Consolidation),
            3 => Some(Self::BuilderDeposit),
            4 => Some(Self::BuilderExit),
            VALIDATOR_PQ_REGISTRATION_REQUEST_TYPE => Some(Self::ValidatorPqRegistration),
            BUILDER_PQ_REGISTRATION_REQUEST_TYPE => Some(Self::BuilderPqRegistration),
            VALIDATOR_PREREGISTRATION_REQUEST_TYPE => Some(Self::ValidatorPreregistration),
            BUILDER_PREREGISTRATION_REQUEST_TYPE => Some(Self::BuilderPreregistration),
            VOLUNTARY_EXIT_REQUEST_TYPE => Some(Self::VoluntaryExit),
            _ => None,
        }
    }
    pub fn to_u8(&self) -> u8 {
        match self {
            Self::Deposit => 0,
            Self::Withdrawal => 1,
            Self::Consolidation => 2,
            Self::BuilderDeposit => 3,
            Self::BuilderExit => 4,
            Self::ValidatorPqRegistration => VALIDATOR_PQ_REGISTRATION_REQUEST_TYPE,
            Self::BuilderPqRegistration => BUILDER_PQ_REGISTRATION_REQUEST_TYPE,
            Self::ValidatorPreregistration => VALIDATOR_PREREGISTRATION_REQUEST_TYPE,
            Self::BuilderPreregistration => BUILDER_PREREGISTRATION_REQUEST_TYPE,
            Self::VoluntaryExit => VOLUNTARY_EXIT_REQUEST_TYPE,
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
mod pq_tests {
    use super::*;
    use crate::{Spec, test_utils::test_arbitrary_instance};
    use tree_hash::TreeHash;

    ssz_and_tree_hash_tests!(ExecutionRequestsPq<Spec>);

    /// Requests with one request in each of the nine lists.
    fn full_requests() -> ExecutionRequestsPq<Spec> {
        fn one<T: for<'a> arbitrary::Arbitrary<'a>, N: typenum::Unsigned>()
        -> ProgressiveVariableList<T, N> {
            ProgressiveVariableList::new(vec![test_arbitrary_instance()]).unwrap()
        }
        ExecutionRequestsPq {
            deposits: one(),
            withdrawals: one(),
            consolidations: one(),
            builder_deposits: one(),
            builder_exits: one(),
            validator_pq_registrations: one(),
            builder_pq_registrations: one(),
            validator_preregistrations: one(),
            builder_preregistrations: one(),
            voluntary_exits: one(),
        }
    }

    #[test]
    fn request_types_round_trip() {
        for prefix in [0, 1, 2, 3, 4, 5, 6, 7, 8, 9] {
            assert_eq!(RequestType::from_u8(prefix).unwrap().to_u8(), prefix);
        }
        for prefix in [10, u8::MAX] {
            assert_eq!(RequestType::from_u8(prefix), None);
        }
    }

    #[test]
    fn requests_list_is_in_ascending_type_order() {
        let requests = full_requests();
        let requests_list = requests.get_execution_requests_list();

        let prefixes: Vec<u8> = requests_list.iter().map(|request| request[0]).collect();
        assert_eq!(prefixes, [0, 1, 2, 3, 4, 5, 6, 7, 8, 9]);

        // The order of the types is that of the fields.
        assert_eq!(
            requests_list[7][1..],
            requests.validator_preregistrations.as_ssz_bytes()
        );
        assert_eq!(
            requests_list[8][1..],
            requests.builder_preregistrations.as_ssz_bytes()
        );
        assert_eq!(
            requests_list[9][1..],
            requests.voluntary_exits.as_ssz_bytes()
        );
        assert_eq!(
            ExecutionRequests::Pq(requests.clone()).get_execution_requests_list(),
            requests_list
        );
        assert_eq!(
            ExecutionRequestsRef::Pq(&requests).requests_hash(),
            execution_requests_hash(&requests_list)
        );
    }

    #[test]
    fn requests_list_skips_empty_lists() {
        assert!(
            ExecutionRequestsPq::<Spec>::default()
                .get_execution_requests_list()
                .is_empty()
        );

        let requests = ExecutionRequestsPq::<Spec> {
            withdrawals: full_requests().withdrawals,
            voluntary_exits: full_requests().voluntary_exits,
            ..Default::default()
        };
        let prefixes: Vec<u8> = requests
            .get_execution_requests_list()
            .iter()
            .map(|request| request[0])
            .collect();
        assert_eq!(prefixes, [1, 9]);
    }

    #[test]
    fn gloas_requests_convert_to_pq_and_back() {
        let gloas: ExecutionRequestsGloas<Spec> = test_arbitrary_instance();

        let pq = ExecutionRequestsPq::from(gloas.clone());
        assert_eq!(pq.deposits, gloas.deposits);
        assert_eq!(pq.withdrawals, gloas.withdrawals);
        assert_eq!(pq.consolidations, gloas.consolidations);
        assert_eq!(pq.builder_deposits, gloas.builder_deposits);
        assert_eq!(pq.builder_exits, gloas.builder_exits);
        assert!(pq.validator_pq_registrations.is_empty());
        assert!(pq.builder_pq_registrations.is_empty());
        assert!(pq.validator_preregistrations.is_empty());
        assert!(pq.builder_preregistrations.is_empty());
        assert!(pq.voluntary_exits.is_empty());
        // The same requests are sent to the execution layer, but the containers differ.
        assert_eq!(
            pq.get_execution_requests_list(),
            gloas.get_execution_requests_list()
        );
        assert_ne!(pq.tree_hash_root(), gloas.tree_hash_root());

        assert_eq!(ExecutionRequestsGloas::try_from(pq), Ok(gloas));
    }

    #[test]
    fn pq_only_requests_do_not_convert_to_gloas() {
        let full = full_requests();
        let gloas_requests = ExecutionRequestsPq::<Spec> {
            validator_pq_registrations: ProgressiveVariableList::default(),
            builder_pq_registrations: ProgressiveVariableList::default(),
            validator_preregistrations: ProgressiveVariableList::default(),
            builder_preregistrations: ProgressiveVariableList::default(),
            voluntary_exits: ProgressiveVariableList::default(),
            ..full.clone()
        };
        assert!(ExecutionRequestsGloas::try_from(gloas_requests.clone()).is_ok());

        let cases = [
            (
                RequestType::ValidatorPqRegistration,
                ExecutionRequestsPq {
                    validator_pq_registrations: full.validator_pq_registrations.clone(),
                    ..gloas_requests.clone()
                },
            ),
            (
                RequestType::BuilderPqRegistration,
                ExecutionRequestsPq {
                    builder_pq_registrations: full.builder_pq_registrations.clone(),
                    ..gloas_requests.clone()
                },
            ),
            (
                RequestType::ValidatorPreregistration,
                ExecutionRequestsPq {
                    validator_preregistrations: full.validator_preregistrations.clone(),
                    ..gloas_requests.clone()
                },
            ),
            (
                RequestType::BuilderPreregistration,
                ExecutionRequestsPq {
                    builder_preregistrations: full.builder_preregistrations.clone(),
                    ..gloas_requests.clone()
                },
            ),
            (
                RequestType::VoluntaryExit,
                ExecutionRequestsPq {
                    voluntary_exits: full.voluntary_exits.clone(),
                    ..gloas_requests.clone()
                },
            ),
        ];
        for (request_type, requests) in cases {
            assert_eq!(
                ExecutionRequestsGloas::try_from(requests),
                Err(NonEmptyPqRequests(request_type))
            );
        }
    }

    #[test]
    fn decodes_by_fork() {
        let pq: ExecutionRequestsPq<Spec> = full_requests();
        let gloas = ExecutionRequestsGloas::<Spec> {
            deposits: pq.deposits.clone(),
            ..Default::default()
        };

        for fork_name in [ForkName::Gloas, ForkName::Heze] {
            assert_eq!(
                ExecutionRequests::from_ssz_bytes_by_fork(&gloas.as_ssz_bytes(), fork_name),
                Ok(ExecutionRequests::Gloas(gloas.clone()))
            );
            assert!(
                ExecutionRequests::<Spec>::from_ssz_bytes_by_fork(&pq.as_ssz_bytes(), fork_name)
                    .is_err()
            );
        }
        assert_eq!(
            ExecutionRequests::from_ssz_bytes_by_fork(&pq.as_ssz_bytes(), ForkName::Pq),
            Ok(ExecutionRequests::Pq(pq.clone()))
        );
        assert!(
            ExecutionRequests::<Spec>::from_ssz_bytes_by_fork(&gloas.as_ssz_bytes(), ForkName::Pq)
                .is_err()
        );

        let json = serde_json::to_value(&pq).unwrap();
        assert_eq!(
            ExecutionRequests::<Spec>::context_deserialize(json, ForkName::Pq).unwrap(),
            ExecutionRequests::Pq(pq)
        );
    }
}
