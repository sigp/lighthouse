//! This module exposes a superset of the `types` crate. It adds additional types that are only
//! required for the HTTP API.

pub use builder_types::*;
pub use types::*;

use crate::{
    BUILDER_URL_HEADER, CONSENSUS_BLOCK_VALUE_HEADER, CONSENSUS_VERSION_HEADER,
    EXECUTION_PAYLOAD_BLINDED_HEADER, EXECUTION_PAYLOAD_INCLUDED_HEADER,
    EXECUTION_PAYLOAD_VALUE_HEADER, Error as ServerError,
};
use bls::{PublicKeyBytes, SecretKey, Signature, SignatureBytes};
use context_deserialize::{ContextDeserialize, context_deserialize};
#[cfg(feature = "network")]
use enr::{CombinedKey, Enr};
use fork_choice::{ExecutionVerdict, PayloadStatus};
#[cfg(feature = "network")]
use libp2p::multiaddr::Multiaddr;
use lighthouse_version::{COMMIT_PREFIX, client_name};
use mediatype::{MediaType, MediaTypeList, names};
use reqwest::header::HeaderMap;
use serde::{Deserialize, Deserializer, Serialize};
use serde_utils::quoted_u64::Quoted;
use ssz::Encode;
use ssz::{Decode, DecodeError};
use ssz_derive::{Decode, Encode};
use std::fmt::{self, Display};
use std::str::FromStr;
use std::sync::Arc;
use superstruct::superstruct;

// TODO(mac): Temporary module and re-export hack to expose old `consensus/types` via `eth2/types`.
pub use crate::beacon_response::*;
pub mod beacon_response {
    pub use crate::beacon_response::*;
}

// Re-export error types from the unified error module
pub use crate::error::{ErrorMessage, Failure, IndexedErrorMessage, ResponseError as Error};

/// The version of a single API endpoint, e.g. the `v1` in `/eth/v1/beacon/blocks`.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct EndpointVersion(pub u64);

impl FromStr for EndpointVersion {
    type Err = ();

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        if let Some(version_str) = s.strip_prefix('v') {
            u64::from_str(version_str)
                .map(EndpointVersion)
                .map_err(|_| ())
        } else {
            Err(())
        }
    }
}

impl std::fmt::Display for EndpointVersion {
    fn fmt(&self, fmt: &mut std::fmt::Formatter<'_>) -> Result<(), std::fmt::Error> {
        write!(fmt, "v{}", self.0)
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct GenesisData {
    #[serde(with = "serde_utils::quoted_u64")]
    pub genesis_time: u64,
    pub genesis_validators_root: Hash256,
    #[serde(with = "serde_utils::bytes_4_hex")]
    pub genesis_fork_version: [u8; 4],
}

#[derive(Debug, Copy, Clone, PartialEq)]
pub enum BlockId {
    Head,
    Genesis,
    Finalized,
    Justified,
    Slot(Slot),
    Root(Hash256),
}

impl FromStr for BlockId {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "head" => Ok(BlockId::Head),
            "genesis" => Ok(BlockId::Genesis),
            "finalized" => Ok(BlockId::Finalized),
            "justified" => Ok(BlockId::Justified),
            other => {
                if other.starts_with("0x") {
                    Hash256::from_str(&s[2..])
                        .map(BlockId::Root)
                        .map_err(|e| format!("{} cannot be parsed as a root", e))
                } else {
                    u64::from_str(s)
                        .map(Slot::new)
                        .map(BlockId::Slot)
                        .map_err(|_| format!("{} cannot be parsed as a parameter", s))
                }
            }
        }
    }
}

impl fmt::Display for BlockId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            BlockId::Head => write!(f, "head"),
            BlockId::Genesis => write!(f, "genesis"),
            BlockId::Finalized => write!(f, "finalized"),
            BlockId::Justified => write!(f, "justified"),
            BlockId::Slot(slot) => write!(f, "{}", slot),
            BlockId::Root(root) => write!(f, "{:?}", root),
        }
    }
}

#[derive(Debug, Copy, Clone, PartialEq)]
pub enum StateId {
    Head,
    Genesis,
    Finalized,
    Justified,
    Slot(Slot),
    Root(Hash256),
}

impl FromStr for StateId {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "head" => Ok(StateId::Head),
            "genesis" => Ok(StateId::Genesis),
            "finalized" => Ok(StateId::Finalized),
            "justified" => Ok(StateId::Justified),
            other => {
                if other.starts_with("0x") {
                    Hash256::from_str(&s[2..])
                        .map(StateId::Root)
                        .map_err(|e| format!("{} cannot be parsed as a root", e))
                } else {
                    u64::from_str(s)
                        .map(Slot::new)
                        .map(StateId::Slot)
                        .map_err(|_| format!("{} cannot be parsed as a slot", s))
                }
            }
        }
    }
}

impl fmt::Display for StateId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            StateId::Head => write!(f, "head"),
            StateId::Genesis => write!(f, "genesis"),
            StateId::Finalized => write!(f, "finalized"),
            StateId::Justified => write!(f, "justified"),
            StateId::Slot(slot) => write!(f, "{}", slot),
            StateId::Root(root) => write!(f, "{:?}", root),
        }
    }
}

#[derive(Debug, PartialEq, Clone, Serialize, Deserialize)]
#[serde(bound = "T: Serialize + serde::de::DeserializeOwned")]
pub struct DutiesResponse<T: Serialize + serde::de::DeserializeOwned> {
    pub dependent_root: Hash256,
    pub execution_optimistic: Option<bool>,
    pub data: T,
}

#[derive(Debug, PartialEq, Clone, Serialize, Deserialize)]
#[serde(bound = "T: Serialize + serde::de::DeserializeOwned")]
pub struct ExecutionOptimisticResponse<T: Serialize + serde::de::DeserializeOwned> {
    pub execution_optimistic: Option<bool>,
    pub data: T,
}

#[derive(Debug, PartialEq, Clone, Serialize, Deserialize)]
#[serde(bound = "T: Serialize + serde::de::DeserializeOwned")]
pub struct ExecutionOptimisticFinalizedResponse<T: Serialize + serde::de::DeserializeOwned> {
    pub execution_optimistic: Option<bool>,
    pub finalized: Option<bool>,
    pub data: T,
}

#[derive(Debug, PartialEq, Clone, Serialize, Deserialize)]
#[serde(bound = "T: Serialize + serde::de::DeserializeOwned")]
pub struct GenericResponse<T: Serialize + serde::de::DeserializeOwned> {
    pub data: T,
}

impl<T: Serialize + serde::de::DeserializeOwned> From<T> for GenericResponse<T> {
    fn from(data: T) -> Self {
        Self { data }
    }
}

impl<T: Serialize + serde::de::DeserializeOwned> GenericResponse<T> {
    pub fn add_execution_optimistic(
        self,
        execution_optimistic: bool,
    ) -> ExecutionOptimisticResponse<T> {
        ExecutionOptimisticResponse {
            execution_optimistic: Some(execution_optimistic),
            data: self.data,
        }
    }

    pub fn add_execution_optimistic_finalized(
        self,
        execution_optimistic: bool,
        finalized: bool,
    ) -> ExecutionOptimisticFinalizedResponse<T> {
        ExecutionOptimisticFinalizedResponse {
            execution_optimistic: Some(execution_optimistic),
            finalized: Some(finalized),
            data: self.data,
        }
    }
}

#[derive(Debug, PartialEq, Clone, Serialize)]
#[serde(bound = "T: Serialize")]
pub struct GenericResponseRef<'a, T: Serialize> {
    pub data: &'a T,
}

impl<'a, T: Serialize> From<&'a T> for GenericResponseRef<'a, T> {
    fn from(data: &'a T) -> Self {
        Self { data }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct RootData {
    pub root: Hash256,
}

impl From<Hash256> for RootData {
    fn from(root: Hash256) -> Self {
        Self { root }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct FinalityCheckpointsData {
    pub previous_justified: Checkpoint,
    pub current_justified: Checkpoint,
    pub finalized: Checkpoint,
}

#[derive(Debug, Clone, Eq, PartialEq, Hash, Serialize, Deserialize)]
#[serde(into = "String")]
#[serde(try_from = "std::borrow::Cow<str>")]
pub enum ValidatorId {
    PublicKey(PublicKeyBytes),
    Index(u64),
}

impl TryFrom<std::borrow::Cow<'_, str>> for ValidatorId {
    type Error = String;

    fn try_from(s: std::borrow::Cow<str>) -> Result<Self, Self::Error> {
        Self::from_str(&s)
    }
}

impl FromStr for ValidatorId {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        if s.starts_with("0x") {
            PublicKeyBytes::from_str(s)
                .map(ValidatorId::PublicKey)
                .map_err(|e| format!("{} cannot be parsed as a public key: {}", s, e))
        } else {
            u64::from_str(s)
                .map(ValidatorId::Index)
                .map_err(|e| format!("{} cannot be parsed as a slot: {}", s, e))
        }
    }
}

impl fmt::Display for ValidatorId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ValidatorId::PublicKey(pubkey) => write!(f, "{:?}", pubkey),
            ValidatorId::Index(index) => write!(f, "{}", index),
        }
    }
}

impl From<ValidatorId> for String {
    fn from(id: ValidatorId) -> String {
        id.to_string()
    }
}

#[derive(Debug, Clone, Eq, PartialEq, Hash, Serialize, Deserialize)]
#[serde(into = "String")]
#[serde(try_from = "std::borrow::Cow<str>")]
pub enum BuilderId {
    PublicKey(PublicKeyBytes),
    Index(u64),
}

impl TryFrom<std::borrow::Cow<'_, str>> for BuilderId {
    type Error = String;

    fn try_from(s: std::borrow::Cow<str>) -> Result<Self, Self::Error> {
        Self::from_str(&s)
    }
}

impl FromStr for BuilderId {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        if s.starts_with("0x") {
            PublicKeyBytes::from_str(s)
                .map(BuilderId::PublicKey)
                .map_err(|e| format!("{} cannot be parsed as a public key: {}", s, e))
        } else {
            u64::from_str(s)
                .map(BuilderId::Index)
                .map_err(|e| format!("{} cannot be parsed as a builder index: {}", s, e))
        }
    }
}

impl fmt::Display for BuilderId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            BuilderId::PublicKey(pubkey) => write!(f, "{:?}", pubkey),
            BuilderId::Index(index) => write!(f, "{}", index),
        }
    }
}

impl From<BuilderId> for String {
    fn from(id: BuilderId) -> String {
        id.to_string()
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ValidatorData {
    #[serde(with = "serde_utils::quoted_u64")]
    pub index: u64,
    #[serde(with = "serde_utils::quoted_u64")]
    pub balance: u64,
    pub status: ValidatorStatus,
    pub validator: Validator,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Encode, Decode)]
pub struct ValidatorBalanceData {
    #[serde(with = "serde_utils::quoted_u64")]
    pub index: u64,
    #[serde(with = "serde_utils::quoted_u64")]
    pub balance: u64,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Encode, Decode)]
pub struct ValidatorIdentityData {
    #[serde(with = "serde_utils::quoted_u64")]
    pub index: u64,
    pub pubkey: PublicKeyBytes,
    pub activation_epoch: Epoch,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct BuilderData {
    #[serde(with = "serde_utils::quoted_u64")]
    pub index: u64,
    pub status: BuilderStatus,
    pub builder: Builder,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BuilderStatus {
    Pending,
    Active,
    Exited,
}

impl BuilderStatus {
    pub fn from_builder(
        builder: &Builder,
        finalized_epoch: Epoch,
        far_future_epoch: Epoch,
    ) -> Self {
        if builder.withdrawable_epoch != far_future_epoch {
            Self::Exited
        } else if builder.deposit_epoch < finalized_epoch {
            Self::Active
        } else {
            Self::Pending
        }
    }
}

// Implemented according to what is described here:
//
// https://hackmd.io/ofFJ5gOmQpu1jjHilHbdQQ
//
// We expect this to be updated in v2 of the standard api to
// this proposal:
//
// https://hackmd.io/bQxMDRt1RbS1TLno8K4NPg?view
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ValidatorStatus {
    PendingInitialized,
    PendingQueued,
    ActiveOngoing,
    ActiveExiting,
    ActiveSlashed,
    ExitedUnslashed,
    ExitedSlashed,
    WithdrawalPossible,
    WithdrawalDone,
    Active,
    Pending,
    Exited,
    Withdrawal,
}

impl ValidatorStatus {
    pub fn from_validator(validator: &Validator, epoch: Epoch, far_future_epoch: Epoch) -> Self {
        if validator.is_withdrawable_at(epoch) {
            if validator.effective_balance == 0 {
                ValidatorStatus::WithdrawalDone
            } else {
                ValidatorStatus::WithdrawalPossible
            }
        } else if validator.is_exited_at(epoch) && epoch < validator.withdrawable_epoch {
            if validator.slashed {
                ValidatorStatus::ExitedSlashed
            } else {
                ValidatorStatus::ExitedUnslashed
            }
        } else if validator.is_active_at(epoch) {
            if validator.exit_epoch < far_future_epoch {
                if validator.slashed {
                    ValidatorStatus::ActiveSlashed
                } else {
                    ValidatorStatus::ActiveExiting
                }
            } else {
                ValidatorStatus::ActiveOngoing
            }
        // `pending` statuses are specified as validators where `validator.activation_epoch > current_epoch`.
        // If this code is reached, this criteria must have been met because `validator.is_active_at(epoch)`,
        // `validator.is_exited_at(epoch)`, and `validator.is_withdrawable_at(epoch)` all returned false.
        } else if validator.activation_eligibility_epoch == far_future_epoch {
            ValidatorStatus::PendingInitialized
        } else {
            ValidatorStatus::PendingQueued
        }
    }

    pub fn superstatus(&self) -> Self {
        match self {
            ValidatorStatus::PendingInitialized | ValidatorStatus::PendingQueued => {
                ValidatorStatus::Pending
            }
            ValidatorStatus::ActiveOngoing
            | ValidatorStatus::ActiveExiting
            | ValidatorStatus::ActiveSlashed => ValidatorStatus::Active,
            ValidatorStatus::ExitedUnslashed | ValidatorStatus::ExitedSlashed => {
                ValidatorStatus::Exited
            }
            ValidatorStatus::WithdrawalPossible | ValidatorStatus::WithdrawalDone => {
                ValidatorStatus::Withdrawal
            }
            ValidatorStatus::Active
            | ValidatorStatus::Pending
            | ValidatorStatus::Exited
            | ValidatorStatus::Withdrawal => *self,
        }
    }
}

impl FromStr for ValidatorStatus {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "pending_initialized" => Ok(ValidatorStatus::PendingInitialized),
            "pending_queued" => Ok(ValidatorStatus::PendingQueued),
            "active_ongoing" => Ok(ValidatorStatus::ActiveOngoing),
            "active_exiting" => Ok(ValidatorStatus::ActiveExiting),
            "active_slashed" => Ok(ValidatorStatus::ActiveSlashed),
            "exited_unslashed" => Ok(ValidatorStatus::ExitedUnslashed),
            "exited_slashed" => Ok(ValidatorStatus::ExitedSlashed),
            "withdrawal_possible" => Ok(ValidatorStatus::WithdrawalPossible),
            "withdrawal_done" => Ok(ValidatorStatus::WithdrawalDone),
            "active" => Ok(ValidatorStatus::Active),
            "pending" => Ok(ValidatorStatus::Pending),
            "exited" => Ok(ValidatorStatus::Exited),
            "withdrawal" => Ok(ValidatorStatus::Withdrawal),
            _ => Err(format!("{} cannot be parsed as a validator status.", s)),
        }
    }
}

impl fmt::Display for ValidatorStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ValidatorStatus::PendingInitialized => write!(f, "pending_initialized"),
            ValidatorStatus::PendingQueued => write!(f, "pending_queued"),
            ValidatorStatus::ActiveOngoing => write!(f, "active_ongoing"),
            ValidatorStatus::ActiveExiting => write!(f, "active_exiting"),
            ValidatorStatus::ActiveSlashed => write!(f, "active_slashed"),
            ValidatorStatus::ExitedUnslashed => write!(f, "exited_unslashed"),
            ValidatorStatus::ExitedSlashed => write!(f, "exited_slashed"),
            ValidatorStatus::WithdrawalPossible => write!(f, "withdrawal_possible"),
            ValidatorStatus::WithdrawalDone => write!(f, "withdrawal_done"),
            ValidatorStatus::Active => write!(f, "active"),
            ValidatorStatus::Pending => write!(f, "pending"),
            ValidatorStatus::Exited => write!(f, "exited"),
            ValidatorStatus::Withdrawal => write!(f, "withdrawal"),
        }
    }
}

#[derive(Serialize, Deserialize)]
pub struct CommitteesQuery {
    pub slot: Option<Slot>,
    pub index: Option<u64>,
    pub epoch: Option<Epoch>,
}

#[derive(Serialize, Deserialize)]
pub struct SyncCommitteesQuery {
    pub epoch: Option<Epoch>,
}

#[derive(Serialize, Deserialize)]
pub struct PtcQuery {
    pub slot: Option<Slot>,
}

#[derive(Serialize, Deserialize)]
pub struct RandaoQuery {
    pub epoch: Option<Epoch>,
}

#[derive(Serialize, Deserialize)]
pub struct AttestationPoolQuery {
    pub slot: Option<Slot>,
    pub committee_index: Option<u64>,
}

#[derive(Serialize, Deserialize)]
pub struct ProposerPreferencesQuery {
    pub slot: Option<Slot>,
    pub dependent_root: Option<Hash256>,
}

#[derive(Serialize, Deserialize)]
pub struct PayloadAttestationPoolQuery {
    pub slot: Option<Slot>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ValidatorsQuery {
    #[serde(default, deserialize_with = "option_query_vec")]
    pub id: Option<Vec<ValidatorId>>,
    #[serde(default, deserialize_with = "option_query_vec")]
    pub status: Option<Vec<ValidatorStatus>>,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ValidatorsRequestBody {
    #[serde(default)]
    pub ids: Option<Vec<ValidatorId>>,
    #[serde(default)]
    pub statuses: Option<Vec<ValidatorStatus>>,
}

#[derive(Debug, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BuildersRequestBody {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ids: Option<Vec<BuilderId>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub statuses: Option<Vec<BuilderStatus>>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CommitteeData {
    #[serde(with = "serde_utils::quoted_u64")]
    pub index: u64,
    pub slot: Slot,
    #[serde(with = "serde_utils::quoted_u64_vec")]
    pub validators: Vec<u64>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SyncCommitteeByValidatorIndices {
    #[serde(with = "serde_utils::quoted_u64_vec")]
    pub validators: Vec<u64>,
    pub validator_aggregates: Vec<SyncSubcommittee>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Encode, Decode)]
#[serde(bound = "E: EthSpec")]
pub struct PtcData<E: EthSpec> {
    pub slot: Slot,
    #[serde(with = "ssz_types::serde_utils::quoted_u64_fixed_vec")]
    pub validators: ssz_types::FixedVector<u64, E::PTCSize>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RandaoMix {
    pub randao: Hash256,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct SyncSubcommittee {
    #[serde(with = "serde_utils::quoted_u64_vec")]
    pub indices: Vec<u64>,
}

#[derive(Serialize, Deserialize)]
pub struct HeadersQuery {
    pub slot: Option<Slot>,
    pub parent_root: Option<Hash256>,
}

/// The signature of a block as the API serves it with the block's header: a BLS signature
/// before Izar, an XMSS signature from Izar on. Both are 0x-prefixed hex, of different lengths.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum BlockSignatureBytes {
    Bls(SignatureBytes),
    Xmss(Box<XmssSignature>),
}

impl From<SignatureBytes> for BlockSignatureBytes {
    fn from(signature: SignatureBytes) -> Self {
        Self::Bls(signature)
    }
}

impl From<Signature> for BlockSignatureBytes {
    fn from(signature: Signature) -> Self {
        Self::Bls(signature.into())
    }
}

impl From<XmssSignature> for BlockSignatureBytes {
    fn from(signature: XmssSignature) -> Self {
        Self::Xmss(Box::new(signature))
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct BlockHeaderAndSignature {
    pub message: BeaconBlockHeader,
    pub signature: BlockSignatureBytes,
}

/// The body of `POST beacon/pool/attestations`: single attestations with BLS signatures before
/// Izar, with XMSS signatures from Izar on. The two are told apart by the length of the signatures.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum SingleAttestations {
    Bls(Vec<SingleAttestation>),
    Izar(Vec<SingleAttestationIzar>),
}

/// The body of `POST beacon/pool/payload_attestations`: payload attestation messages with BLS
/// signatures before Izar, with XMSS signatures from Izar on.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum PayloadAttestationMessages {
    Bls(Vec<PayloadAttestationMessage>),
    Izar(Vec<PayloadAttestationMessageIzar>),
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct BlockHeaderData {
    pub root: Hash256,
    pub canonical: bool,
    pub header: BlockHeaderAndSignature,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DepositContractData {
    #[serde(with = "serde_utils::quoted_u64")]
    pub chain_id: u64,
    #[serde(with = "serde_utils::address_hex")]
    pub address: Address,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ChainHeadData {
    pub slot: Slot,
    pub root: Hash256,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub execution_optimistic: Option<bool>,
}

#[cfg(feature = "network")]
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct IdentityData {
    pub peer_id: String,
    pub enr: Enr<CombinedKey>,
    pub p2p_addresses: Vec<Multiaddr>,
    pub discovery_addresses: Vec<Multiaddr>,
    pub metadata: MetaData,
}

#[superstruct(
    variants(V2, V3),
    variant_attributes(derive(Clone, Debug, PartialEq, Serialize, Deserialize))
)]
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(untagged)]
pub struct MetaData {
    #[serde(with = "serde_utils::quoted_u64")]
    pub seq_number: u64,
    pub attnets: String,
    pub syncnets: String,
    #[superstruct(only(V3))]
    #[serde(with = "serde_utils::quoted_u64")]
    pub custody_group_count: u64,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct VersionData {
    pub version: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct VersionDataV2 {
    pub beacon_node: JsonClientVersion,
    // The execution_client field will not be shown if it is offline, to conform to the spec
    #[serde(skip_serializing_if = "Option::is_none")]
    pub execution_client: Option<JsonClientVersion>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct JsonClientVersion {
    pub code: String,
    #[serde(default)]
    pub name: String,
    pub version: String,
    pub commit: String,
}

/// Returns Lighthouse client version information
pub fn version_with_commit() -> JsonClientVersion {
    JsonClientVersion {
        code: "LH".to_string(),
        name: client_name().to_string(),
        version: format!("v{}", lighthouse_version::version()),
        commit: format!("0x{}", COMMIT_PREFIX),
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SyncingData {
    pub is_syncing: bool,
    pub is_optimistic: bool,
    pub el_offline: bool,
    pub head_slot: Slot,
    pub sync_distance: Slot,
}

#[derive(Serialize, Deserialize)]
pub struct ExpectedWithdrawalsQuery {
    pub proposal_slot: Option<Slot>,
}

#[derive(Clone, PartialEq, Debug, Deserialize)]
#[serde(try_from = "String", bound = "T: FromStr")]
pub struct QueryVec<T: FromStr> {
    values: Vec<T>,
}

fn query_vec<'de, D, T>(deserializer: D) -> Result<Vec<T>, D::Error>
where
    D: serde::Deserializer<'de>,
    T: FromStr,
{
    let vec: Vec<QueryVec<T>> = Deserialize::deserialize(deserializer)?;
    Ok(Vec::from(QueryVec::from(vec)))
}

fn option_query_vec<'de, D, T>(deserializer: D) -> Result<Option<Vec<T>>, D::Error>
where
    D: serde::Deserializer<'de>,
    T: FromStr,
{
    let vec: Vec<QueryVec<T>> = Deserialize::deserialize(deserializer)?;
    if vec.is_empty() {
        return Ok(None);
    }

    Ok(Some(Vec::from(QueryVec::from(vec))))
}

impl<T: FromStr> From<Vec<QueryVec<T>>> for QueryVec<T> {
    fn from(vecs: Vec<QueryVec<T>>) -> Self {
        Self {
            values: vecs.into_iter().flat_map(|qv| qv.values).collect(),
        }
    }
}

impl<T: FromStr> TryFrom<String> for QueryVec<T> {
    type Error = String;

    fn try_from(string: String) -> Result<Self, Self::Error> {
        if string.is_empty() {
            return Ok(Self { values: vec![] });
        }

        Ok(Self {
            values: string
                .split(',')
                .map(|s| s.parse().map_err(|_| "unable to parse query".to_string()))
                .collect::<Result<Vec<T>, String>>()?,
        })
    }
}

impl<T: FromStr> From<QueryVec<T>> for Vec<T> {
    fn from(vec: QueryVec<T>) -> Vec<T> {
        vec.values
    }
}

#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ValidatorBalancesQuery {
    #[serde(default, deserialize_with = "option_query_vec")]
    pub id: Option<Vec<ValidatorId>>,
}

#[derive(Clone, Default, Serialize, Deserialize)]
#[serde(transparent)]
pub struct ValidatorBalancesRequestBody {
    pub ids: Vec<ValidatorId>,
}

#[derive(Clone, Default, Serialize, Deserialize)]
#[serde(transparent)]
pub struct ValidatorIdentitiesRequestBody {
    pub ids: Vec<ValidatorId>,
}

#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BlobIndicesQuery {
    #[serde(default, deserialize_with = "option_query_vec")]
    pub indices: Option<Vec<u64>>,
}

#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BlobsVersionedHashesQuery {
    #[serde(default, deserialize_with = "option_query_vec")]
    pub versioned_hashes: Option<Vec<Hash256>>,
}

#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DataColumnIndicesQuery {
    #[serde(default, deserialize_with = "option_query_vec")]
    pub indices: Option<Vec<u64>>,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(transparent)]
pub struct ValidatorIndexData(#[serde(with = "serde_utils::quoted_u64_vec")] pub Vec<u64>);

impl<'de, T> ContextDeserialize<'de, T> for ValidatorIndexData {
    fn context_deserialize<D>(deserializer: D, _context: T) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        Self::deserialize(deserializer)
    }
}

/// Borrowed variant of `ValidatorIndexData`, for serializing/sending.
#[derive(Clone, Copy, Serialize)]
#[serde(transparent)]
pub struct ValidatorIndexDataRef<'a>(
    #[serde(serialize_with = "serde_utils::quoted_u64_vec::serialize")] pub &'a [u64],
);

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AttesterData {
    pub pubkey: PublicKeyBytes,
    #[serde(with = "serde_utils::quoted_u64")]
    pub validator_index: u64,
    #[serde(with = "serde_utils::quoted_u64")]
    pub committees_at_slot: u64,
    #[serde(with = "serde_utils::quoted_u64")]
    pub committee_index: CommitteeIndex,
    #[serde(with = "serde_utils::quoted_u64")]
    pub committee_length: u64,
    #[serde(with = "serde_utils::quoted_u64")]
    pub validator_committee_index: u64,
    pub slot: Slot,
}

impl AttesterData {
    pub fn match_attestation_data<E: EthSpec>(
        &self,
        attestation_data: &AttestationData,
        spec: &ChainSpec,
    ) -> bool {
        if spec.fork_name_at_slot::<E>(attestation_data.slot) < ForkName::Electra {
            self.slot == attestation_data.slot && self.committee_index == attestation_data.index
        } else {
            // After electra `attestation_data.index` is set to 0 and does not match the duties
            self.slot == attestation_data.slot
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ProposerData {
    pub pubkey: PublicKeyBytes,
    #[serde(with = "serde_utils::quoted_u64")]
    pub validator_index: u64,
    pub slot: Slot,
}

#[derive(Clone, Copy, Serialize, Deserialize, Default, Debug, PartialEq)]
pub enum GraffitiPolicy {
    PreserveUserGraffiti,
    #[default]
    AppendClientVersions,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PtcDuty {
    pub pubkey: PublicKeyBytes,
    #[serde(with = "serde_utils::quoted_u64")]
    pub validator_index: u64,
    pub slot: Slot,
}

/// The `randao_reveal` query parameter of a block production request, as 0x-prefixed hex: the
/// BLS signature of the proposer before Izar, the SSZ encoding of the proposer's `VrfProof` for
/// the slot from Izar on.
///
/// The two have different lengths, 96 and 1,320 bytes, which is how the parameter is told
/// apart when it is parsed.
#[derive(Debug, Clone, PartialEq)]
pub enum RandaoRevealQuery {
    Signature(SignatureBytes),
    VrfProof(VrfProof),
}

impl fmt::Display for RandaoRevealQuery {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Signature(signature) => write!(f, "{signature}"),
            Self::VrfProof(proof) => {
                write!(f, "{}", serde_utils::hex::encode(proof.as_ssz_bytes()))
            }
        }
    }
}

impl FromStr for RandaoRevealQuery {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, String> {
        let bytes = serde_utils::hex::decode(s)
            .map_err(|e| format!("randao_reveal is not 0x-prefixed hex: {e:?}"))?;
        if bytes.len() == <VrfProof as Decode>::ssz_fixed_len() {
            VrfProof::from_ssz_bytes(&bytes)
                .map(Self::VrfProof)
                .map_err(|e| format!("randao_reveal is not a VRF proof: {e:?}"))
        } else {
            SignatureBytes::deserialize(&bytes)
                .map(Self::Signature)
                .map_err(|e| format!("randao_reveal is not a BLS signature: {e:?}"))
        }
    }
}

impl<'de> Deserialize<'de> for RandaoRevealQuery {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        String::deserialize(deserializer)?
            .parse()
            .map_err(serde::de::Error::custom)
    }
}

impl From<SignatureBytes> for RandaoRevealQuery {
    fn from(signature: SignatureBytes) -> Self {
        Self::Signature(signature)
    }
}

impl From<&SignatureBytes> for RandaoRevealQuery {
    fn from(signature: &SignatureBytes) -> Self {
        Self::Signature(signature.clone())
    }
}

impl From<VrfProof> for RandaoRevealQuery {
    fn from(proof: VrfProof) -> Self {
        Self::VrfProof(proof)
    }
}

impl From<&VrfProof> for RandaoRevealQuery {
    fn from(proof: &VrfProof) -> Self {
        Self::VrfProof(proof.clone())
    }
}

#[derive(Clone, Deserialize)]
pub struct ValidatorBlocksQuery {
    pub randao_reveal: RandaoRevealQuery,
    pub graffiti: Option<Graffiti>,
    pub skip_randao_verification: SkipRandaoVerification,
    pub include_payload: Option<bool>,
    pub builder_boost_factor: Option<u64>,
    pub graffiti_policy: Option<GraffitiPolicy>,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
#[serde(try_from = "Option<String>")]
pub enum SkipRandaoVerification {
    Yes,
    #[default]
    No,
}

/// Parse a `skip_randao_verification` query parameter.
impl TryFrom<Option<String>> for SkipRandaoVerification {
    type Error = String;

    fn try_from(opt: Option<String>) -> Result<Self, String> {
        match opt.as_deref() {
            None => Ok(SkipRandaoVerification::No),
            Some("") => Ok(SkipRandaoVerification::Yes),
            Some(s) => Err(format!(
                "skip_randao_verification does not take a value, got: {s}"
            )),
        }
    }
}

#[derive(Clone, Serialize, Deserialize)]
pub struct ValidatorAttestationDataQuery {
    pub slot: Slot,
    pub committee_index: CommitteeIndex,
}

#[derive(Serialize, Deserialize)]
pub struct ValidatorPayloadAttestationDataQuery {
    pub slot: Slot,
}

#[derive(Clone, Serialize, Deserialize)]
pub struct ValidatorAggregateAttestationQuery {
    pub attestation_data_root: Hash256,
    pub slot: Slot,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub committee_index: Option<CommitteeIndex>,
}

#[derive(Clone, Deserialize)]
pub struct LightClientUpdatesQuery {
    pub start_period: u64,
    pub count: u64,
}

/// A chunk of the SSZ response to `GET /eth/v1/beacon/light_client/updates`:
/// `response_chunk_len (u64 LE) ++ context ++ payload`, where `response_chunk_len` covers
/// `context ++ payload`.
///
/// `Encode` is manual.
/// A derived container would add offsets, and it panics on
/// `LightClientUpdate` because some variants are fixed-size.
pub struct LightClientUpdateResponseChunk<E: EthSpec> {
    pub context: [u8; 4],
    pub payload: LightClientUpdate<E>,
}

impl<E: EthSpec> LightClientUpdateResponseChunk<E> {
    /// The byte length of `context ++ payload`.
    fn response_chunk_len(&self) -> usize {
        self.context.len() + self.payload.ssz_bytes_len()
    }
}

impl<E: EthSpec> Encode for LightClientUpdateResponseChunk<E> {
    fn is_ssz_fixed_len() -> bool {
        false
    }

    fn ssz_bytes_len(&self) -> usize {
        size_of::<u64>() + self.response_chunk_len()
    }

    fn ssz_append(&self, buf: &mut Vec<u8>) {
        buf.extend_from_slice(&(self.response_chunk_len() as u64).to_le_bytes());
        buf.extend_from_slice(&self.context);
        self.payload.ssz_append(buf);
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Hash)]
pub struct BeaconCommitteeSubscription {
    #[serde(with = "serde_utils::quoted_u64")]
    pub validator_index: u64,
    #[serde(with = "serde_utils::quoted_u64")]
    pub committee_index: u64,
    #[serde(with = "serde_utils::quoted_u64")]
    pub committees_at_slot: u64,
    pub slot: Slot,
    pub is_aggregator: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PeersQuery {
    #[serde(default, deserialize_with = "option_query_vec")]
    pub state: Option<Vec<PeerState>>,
    #[serde(default, deserialize_with = "option_query_vec")]
    pub direction: Option<Vec<PeerDirection>>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PeerData {
    pub peer_id: String,
    pub enr: Option<String>,
    pub last_seen_p2p_address: String,
    pub state: PeerState,
    pub direction: PeerDirection,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PeersData {
    pub data: Vec<PeerData>,
    pub meta: PeersMetaData,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PeersMetaData {
    pub count: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum PeerState {
    Connected,
    Connecting,
    Disconnected,
    Disconnecting,
}

impl FromStr for PeerState {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "connected" => Ok(PeerState::Connected),
            "connecting" => Ok(PeerState::Connecting),
            "disconnected" => Ok(PeerState::Disconnected),
            "disconnecting" => Ok(PeerState::Disconnecting),
            _ => Err("peer state cannot be parsed.".to_string()),
        }
    }
}

impl fmt::Display for PeerState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            PeerState::Connected => write!(f, "connected"),
            PeerState::Connecting => write!(f, "connecting"),
            PeerState::Disconnected => write!(f, "disconnected"),
            PeerState::Disconnecting => write!(f, "disconnecting"),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum PeerDirection {
    Inbound,
    Outbound,
}

impl FromStr for PeerDirection {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "inbound" => Ok(PeerDirection::Inbound),
            "outbound" => Ok(PeerDirection::Outbound),
            _ => Err("peer direction cannot be parsed.".to_string()),
        }
    }
}

impl fmt::Display for PeerDirection {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            PeerDirection::Inbound => write!(f, "inbound"),
            PeerDirection::Outbound => write!(f, "outbound"),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PeerCount {
    #[serde(with = "serde_utils::quoted_u64")]
    pub connected: u64,
    #[serde(with = "serde_utils::quoted_u64")]
    pub connecting: u64,
    #[serde(with = "serde_utils::quoted_u64")]
    pub disconnected: u64,
    #[serde(with = "serde_utils::quoted_u64")]
    pub disconnecting: u64,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct BeaconCommitteeSelection {
    #[serde(with = "serde_utils::quoted_u64")]
    pub validator_index: u64,
    pub slot: Slot,
    pub selection_proof: Signature,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SyncCommitteeSelection {
    #[serde(with = "serde_utils::quoted_u64")]
    pub validator_index: u64,
    pub slot: Slot,
    #[serde(with = "serde_utils::quoted_u64")]
    pub subcommittee_index: u64,
    pub selection_proof: Signature,
}
// --------- Server Sent Event Types -----------

#[derive(PartialEq, Debug, Serialize, Deserialize, Clone)]
pub struct SseBlock {
    pub slot: Slot,
    pub block: Hash256,
    pub execution_optimistic: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub builder_index: Option<Quoted<u64>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub block_hash: Option<ExecutionBlockHash>,
}

#[derive(PartialEq, Debug, Serialize, Deserialize, Clone)]
pub struct SseBlobSidecar {
    pub block_root: Hash256,
    #[serde(with = "serde_utils::quoted_u64")]
    pub index: u64,
    pub slot: Slot,
    pub kzg_commitment: KzgCommitment,
    pub versioned_hash: VersionedHash,
}

impl SseBlobSidecar {
    pub fn from_blob_sidecar<E: EthSpec>(blob_sidecar: &BlobSidecar<E>) -> SseBlobSidecar {
        SseBlobSidecar {
            block_root: blob_sidecar.block_root(),
            index: blob_sidecar.index,
            slot: blob_sidecar.slot(),
            kzg_commitment: blob_sidecar.kzg_commitment,
            versioned_hash: blob_sidecar.kzg_commitment.calculate_versioned_hash(),
        }
    }
}

#[derive(PartialEq, Debug, Serialize, Deserialize, Clone)]
pub struct SseDataColumnSidecar {
    pub block_root: Hash256,
    #[serde(with = "serde_utils::quoted_u64")]
    pub index: u64,
    pub slot: Slot,
}

impl SseDataColumnSidecar {
    pub fn from_data_column_sidecar<E: EthSpec>(
        data_column_sidecar: &DataColumnSidecar<E>,
    ) -> SseDataColumnSidecar {
        SseDataColumnSidecar {
            block_root: data_column_sidecar.block_root(),
            index: *data_column_sidecar.index(),
            slot: data_column_sidecar.slot(),
        }
    }
}

#[derive(PartialEq, Debug, Serialize, Deserialize, Clone)]
pub struct SseFinalizedCheckpoint {
    pub block: Hash256,
    pub state: Hash256,
    pub epoch: Epoch,
    pub execution_optimistic: bool,
}

#[derive(PartialEq, Debug, Serialize, Deserialize, Clone)]
pub struct SseHead {
    pub slot: Slot,
    pub block: Hash256,
    pub state: Hash256,
    pub current_duty_dependent_root: Hash256,
    pub previous_duty_dependent_root: Hash256,
    pub epoch_transition: bool,
    pub execution_optimistic: bool,
}

#[derive(PartialEq, Debug, Serialize, Deserialize, Clone)]
#[context_deserialize(ForkName)]
pub struct SseHeadV2 {
    pub slot: Slot,
    pub block: Hash256,
    pub state: Hash256,
    pub payload_status: PayloadStatus,
    pub epoch_transition: bool,
    pub current_epoch_dependent_root: Hash256,
    pub next_epoch_dependent_root: Hash256,
    pub execution_optimistic: bool,
}

#[derive(Debug, PartialEq, Clone, Serialize, Deserialize)]
pub struct BlockGossip {
    pub slot: Slot,
    pub block: Hash256,
}

#[derive(PartialEq, Debug, Serialize, Deserialize, Clone)]
pub struct SseFastConfirmation {
    pub block: Hash256,
    pub slot: Slot,
    pub current_slot: Slot,
}
#[derive(PartialEq, Debug, Serialize, Deserialize, Clone)]
pub struct SseExecutionPayload {
    pub slot: Slot,
    #[serde(with = "serde_utils::quoted_u64")]
    pub builder_index: u64,
    pub block_hash: ExecutionBlockHash,
    pub block_root: Hash256,
    pub execution_optimistic: bool,
}

#[derive(PartialEq, Debug, Serialize, Deserialize, Clone)]
pub struct SseExecutionPayloadGossip {
    pub slot: Slot,
    #[serde(with = "serde_utils::quoted_u64")]
    pub builder_index: u64,
    pub block_hash: ExecutionBlockHash,
    pub block_root: Hash256,
}

#[derive(PartialEq, Debug, Serialize, Deserialize, Clone)]
pub struct SseExecutionPayloadAvailable {
    pub slot: Slot,
    pub block_root: Hash256,
}

#[derive(PartialEq, Debug, Serialize, Deserialize, Clone)]
pub struct SseChainReorg {
    pub slot: Slot,
    #[serde(with = "serde_utils::quoted_u64")]
    pub depth: u64,
    pub old_head_block: Hash256,
    pub old_head_state: Hash256,
    pub new_head_block: Hash256,
    pub new_head_state: Hash256,
    pub epoch: Epoch,
    pub execution_optimistic: bool,
}

#[superstruct(
    variants(V1, V2, V3),
    variant_attributes(derive(Clone, Debug, Eq, Hash, PartialEq, Serialize, Deserialize))
)]
#[derive(Clone, Debug, Eq, Hash, PartialEq, Deserialize, Serialize)]
#[serde(untagged)]
pub struct SsePayloadAttributes {
    #[superstruct(getter(copy))]
    #[serde(with = "serde_utils::quoted_u64")]
    pub timestamp: u64,
    #[superstruct(getter(copy))]
    pub prev_randao: Hash256,
    #[superstruct(getter(copy))]
    #[serde(with = "serde_utils::address_hex")]
    pub suggested_fee_recipient: Address,
    #[superstruct(only(V2, V3))]
    pub withdrawals: Vec<Withdrawal>,
    #[superstruct(only(V3), partial_getter(copy))]
    pub parent_beacon_block_root: Hash256,
}

#[derive(PartialEq, Debug, Deserialize, Serialize, Clone)]
pub struct SseExtendedPayloadAttributesGeneric<T> {
    pub proposal_slot: Slot,
    #[serde(with = "serde_utils::quoted_u64")]
    pub proposer_index: u64,
    pub parent_block_root: Hash256,
    // TODO(gloas) can remove this field once we fork to gloas
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent_block_number: Option<Quoted<u64>>,
    pub parent_block_hash: ExecutionBlockHash,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub safe_block_hash: Option<ExecutionBlockHash>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub finalized_block_hash: Option<ExecutionBlockHash>,
    pub payload_attributes: T,
}

pub type SseExtendedPayloadAttributes = SseExtendedPayloadAttributesGeneric<SsePayloadAttributes>;
pub type VersionedSsePayloadAttributes = ForkVersionedResponse<SseExtendedPayloadAttributes>;
pub type VersionedSseExecutionPayloadBid<E> = ForkVersionedResponse<SignedExecutionPayloadBid<E>>;
pub type VersionedSseProposerPreferences = ForkVersionedResponse<SignedProposerPreferences>;
pub type VersionedSsePayloadAttestationMessage = ForkVersionedResponse<PayloadAttestationMessage>;
pub type VersionedSseHeadV2 = ForkVersionedResponse<SseHeadV2>;

impl<'de> ContextDeserialize<'de, ForkName> for SsePayloadAttributes {
    fn context_deserialize<D>(deserializer: D, context: ForkName) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let convert_err = |e| {
            serde::de::Error::custom(format!(
                "SsePayloadAttributes failed to deserialize: {:?}",
                e
            ))
        };
        Ok(match context {
            ForkName::Base | ForkName::Altair => {
                return Err(serde::de::Error::custom(format!(
                    "SsePayloadAttributes failed to deserialize: unsupported fork '{}'",
                    context
                )));
            }
            ForkName::Bellatrix => {
                Self::V1(Deserialize::deserialize(deserializer).map_err(convert_err)?)
            }
            ForkName::Capella => {
                Self::V2(Deserialize::deserialize(deserializer).map_err(convert_err)?)
            }
            ForkName::Deneb
            | ForkName::Electra
            | ForkName::Fulu
            | ForkName::Gloas
            | ForkName::Heze
            | ForkName::Izar => {
                Self::V3(Deserialize::deserialize(deserializer).map_err(convert_err)?)
            }
        })
    }
}

impl<'de> ContextDeserialize<'de, ForkName> for SseExtendedPayloadAttributes {
    fn context_deserialize<D>(deserializer: D, context: ForkName) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let helper =
            SseExtendedPayloadAttributesGeneric::<serde_json::Value>::deserialize(deserializer)?;

        Ok(Self {
            proposal_slot: helper.proposal_slot,
            proposer_index: helper.proposer_index,
            parent_block_root: helper.parent_block_root,
            parent_block_number: helper.parent_block_number,
            parent_block_hash: helper.parent_block_hash,
            safe_block_hash: helper.safe_block_hash,
            finalized_block_hash: helper.finalized_block_hash,
            payload_attributes: SsePayloadAttributes::context_deserialize(
                helper.payload_attributes,
                context,
            )
            .map_err(serde::de::Error::custom)?,
        })
    }
}

#[derive(PartialEq, Debug, Serialize, Clone)]
#[serde(bound = "E: EthSpec", untagged)]
pub enum EventKind<E: EthSpec> {
    Attestation(Box<Attestation<E>>),
    SingleAttestation(Box<SingleAttestation>),
    Block(SseBlock),
    BlobSidecar(SseBlobSidecar),
    DataColumnSidecar(SseDataColumnSidecar),
    FinalizedCheckpoint(SseFinalizedCheckpoint),
    Head(SseHead),
    HeadV2(Box<VersionedSseHeadV2>),
    VoluntaryExit(SignedVoluntaryExit),
    ChainReorg(SseChainReorg),
    ContributionAndProof(Box<SignedContributionAndProof<E>>),
    LightClientFinalityUpdate(Box<BeaconResponse<LightClientFinalityUpdate<E>>>),
    LightClientOptimisticUpdate(Box<BeaconResponse<LightClientOptimisticUpdate<E>>>),
    PayloadAttributes(VersionedSsePayloadAttributes),
    ProposerSlashing(Box<ProposerSlashing>),
    AttesterSlashing(Box<AttesterSlashing<E>>),
    BlsToExecutionChange(Box<SignedBlsToExecutionChange>),
    BlockGossip(Box<BlockGossip>),
    ExecutionPayload(SseExecutionPayload),
    ExecutionPayloadGossip(SseExecutionPayloadGossip),
    ExecutionPayloadAvailable(SseExecutionPayloadAvailable),
    ExecutionPayloadBid(Box<VersionedSseExecutionPayloadBid<E>>),
    ProposerPreferences(Box<VersionedSseProposerPreferences>),
    PayloadAttestationMessage(Box<VersionedSsePayloadAttestationMessage>),
    FastConfirmation(SseFastConfirmation),
}

impl<E: EthSpec> EventKind<E> {
    pub fn topic_name(&self) -> &str {
        match self {
            EventKind::Head(_) => "head",
            EventKind::HeadV2(_) => "head_v2",
            EventKind::Block(_) => "block",
            EventKind::BlobSidecar(_) => "blob_sidecar",
            EventKind::DataColumnSidecar(_) => "data_column_sidecar",
            EventKind::Attestation(_) => "attestation",
            EventKind::SingleAttestation(_) => "single_attestation",
            EventKind::VoluntaryExit(_) => "voluntary_exit",
            EventKind::FinalizedCheckpoint(_) => "finalized_checkpoint",
            EventKind::ChainReorg(_) => "chain_reorg",
            EventKind::ContributionAndProof(_) => "contribution_and_proof",
            EventKind::PayloadAttributes(_) => "payload_attributes",
            EventKind::LightClientFinalityUpdate(_) => "light_client_finality_update",
            EventKind::LightClientOptimisticUpdate(_) => "light_client_optimistic_update",
            EventKind::ProposerSlashing(_) => "proposer_slashing",
            EventKind::AttesterSlashing(_) => "attester_slashing",
            EventKind::BlsToExecutionChange(_) => "bls_to_execution_change",
            EventKind::BlockGossip(_) => "block_gossip",
            EventKind::ExecutionPayload(_) => "execution_payload",
            EventKind::ExecutionPayloadGossip(_) => "execution_payload_gossip",
            EventKind::ExecutionPayloadAvailable(_) => "execution_payload_available",
            EventKind::ExecutionPayloadBid(_) => "execution_payload_bid",
            EventKind::ProposerPreferences(_) => "proposer_preferences",
            EventKind::PayloadAttestationMessage(_) => "payload_attestation_message",
            EventKind::FastConfirmation(_) => "fast_confirmation",
        }
    }

    pub fn from_sse_bytes(event: &str, data: &str) -> Result<Self, ServerError> {
        match event {
            "attestation" => Ok(EventKind::Attestation(serde_json::from_str(data).map_err(
                |e| ServerError::InvalidServerSentEvent(format!("Attestation: {:?}", e)),
            )?)),
            "single_attestation" => Ok(EventKind::SingleAttestation(
                serde_json::from_str(data).map_err(|e| {
                    ServerError::InvalidServerSentEvent(format!("SingleAttestation: {:?}", e))
                })?,
            )),
            "block" => Ok(EventKind::Block(serde_json::from_str(data).map_err(
                |e| ServerError::InvalidServerSentEvent(format!("Block: {:?}", e)),
            )?)),
            "blob_sidecar" => Ok(EventKind::BlobSidecar(serde_json::from_str(data).map_err(
                |e| ServerError::InvalidServerSentEvent(format!("Blob Sidecar: {:?}", e)),
            )?)),
            "data_column_sidecar" => Ok(EventKind::DataColumnSidecar(
                serde_json::from_str(data).map_err(|e| {
                    ServerError::InvalidServerSentEvent(format!("Data Column Sidecar: {:?}", e))
                })?,
            )),
            "chain_reorg" => Ok(EventKind::ChainReorg(serde_json::from_str(data).map_err(
                |e| ServerError::InvalidServerSentEvent(format!("Chain Reorg: {:?}", e)),
            )?)),
            "finalized_checkpoint" => Ok(EventKind::FinalizedCheckpoint(
                serde_json::from_str(data).map_err(|e| {
                    ServerError::InvalidServerSentEvent(format!("Finalized Checkpoint: {:?}", e))
                })?,
            )),
            "head" => Ok(EventKind::Head(serde_json::from_str(data).map_err(
                |e| ServerError::InvalidServerSentEvent(format!("Head: {:?}", e)),
            )?)),
            "head_v2" => Ok(EventKind::HeadV2(Box::new(
                serde_json::from_str(data)
                    .map_err(|e| ServerError::InvalidServerSentEvent(format!("Head: {:?}", e)))?,
            ))),
            "voluntary_exit" => Ok(EventKind::VoluntaryExit(
                serde_json::from_str(data).map_err(|e| {
                    ServerError::InvalidServerSentEvent(format!("Voluntary Exit: {:?}", e))
                })?,
            )),
            "contribution_and_proof" => Ok(EventKind::ContributionAndProof(Box::new(
                serde_json::from_str(data).map_err(|e| {
                    ServerError::InvalidServerSentEvent(format!("Contribution and Proof: {:?}", e))
                })?,
            ))),
            "payload_attributes" => Ok(EventKind::PayloadAttributes(
                serde_json::from_str(data).map_err(|e| {
                    ServerError::InvalidServerSentEvent(format!("Payload Attributes: {:?}", e))
                })?,
            )),
            "light_client_finality_update" => Ok(EventKind::LightClientFinalityUpdate(Box::new(
                BeaconResponse::ForkVersioned(serde_json::from_str(data).map_err(|e| {
                    ServerError::InvalidServerSentEvent(format!(
                        "Light Client Finality Update: {:?}",
                        e
                    ))
                })?),
            ))),
            "light_client_optimistic_update" => {
                Ok(EventKind::LightClientOptimisticUpdate(Box::new(
                    BeaconResponse::ForkVersioned(serde_json::from_str(data).map_err(|e| {
                        ServerError::InvalidServerSentEvent(format!(
                            "Light Client Optimistic Update: {:?}",
                            e
                        ))
                    })?),
                )))
            }
            "attester_slashing" => Ok(EventKind::AttesterSlashing(
                serde_json::from_str(data).map_err(|e| {
                    ServerError::InvalidServerSentEvent(format!("Attester Slashing: {:?}", e))
                })?,
            )),
            "proposer_slashing" => Ok(EventKind::ProposerSlashing(
                serde_json::from_str(data).map_err(|e| {
                    ServerError::InvalidServerSentEvent(format!("Proposer Slashing: {:?}", e))
                })?,
            )),
            "bls_to_execution_change" => Ok(EventKind::BlsToExecutionChange(
                serde_json::from_str(data).map_err(|e| {
                    ServerError::InvalidServerSentEvent(format!("Bls To Execution Change: {:?}", e))
                })?,
            )),
            "block_gossip" => Ok(EventKind::BlockGossip(serde_json::from_str(data).map_err(
                |e| ServerError::InvalidServerSentEvent(format!("Block Gossip: {:?}", e)),
            )?)),
            "execution_payload" => Ok(EventKind::ExecutionPayload(
                serde_json::from_str(data).map_err(|e| {
                    ServerError::InvalidServerSentEvent(format!("Execution Payload: {:?}", e))
                })?,
            )),
            "execution_payload_gossip" => Ok(EventKind::ExecutionPayloadGossip(
                serde_json::from_str(data).map_err(|e| {
                    ServerError::InvalidServerSentEvent(format!(
                        "Execution Payload Gossip: {:?}",
                        e
                    ))
                })?,
            )),
            "execution_payload_available" => Ok(EventKind::ExecutionPayloadAvailable(
                serde_json::from_str(data).map_err(|e| {
                    ServerError::InvalidServerSentEvent(format!(
                        "Execution Payload Available: {:?}",
                        e
                    ))
                })?,
            )),
            "execution_payload_bid" => Ok(EventKind::ExecutionPayloadBid(Box::new(
                serde_json::from_str(data).map_err(|e| {
                    ServerError::InvalidServerSentEvent(format!("Execution Payload Bid: {:?}", e))
                })?,
            ))),
            "proposer_preferences" => Ok(EventKind::ProposerPreferences(Box::new(
                serde_json::from_str(data).map_err(|e| {
                    ServerError::InvalidServerSentEvent(format!("Proposer Preferences: {:?}", e))
                })?,
            ))),
            "payload_attestation_message" => Ok(EventKind::PayloadAttestationMessage(Box::new(
                serde_json::from_str(data).map_err(|e| {
                    ServerError::InvalidServerSentEvent(format!(
                        "Payload Attestation Message: {:?}",
                        e
                    ))
                })?,
            ))),
            "fast_confirmation" => Ok(EventKind::FastConfirmation(
                serde_json::from_str(data).map_err(|e| {
                    ServerError::InvalidServerSentEvent(format!("Fast Confirmation: {:?}", e))
                })?,
            )),
            _ => Err(ServerError::InvalidServerSentEvent(
                "Could not parse event tag".to_string(),
            )),
        }
    }
}

#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EventQuery {
    #[serde(deserialize_with = "query_vec")]
    pub topics: Vec<EventTopic>,
}

#[derive(Debug, Clone, Copy, PartialEq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EventTopic {
    Head,
    HeadV2,
    Block,
    BlobSidecar,
    DataColumnSidecar,
    Attestation,
    SingleAttestation,
    VoluntaryExit,
    FinalizedCheckpoint,
    ChainReorg,
    ContributionAndProof,
    PayloadAttributes,
    LightClientFinalityUpdate,
    LightClientOptimisticUpdate,
    AttesterSlashing,
    ProposerSlashing,
    BlsToExecutionChange,
    BlockGossip,
    ExecutionPayload,
    ExecutionPayloadGossip,
    ExecutionPayloadAvailable,
    ExecutionPayloadBid,
    ProposerPreferences,
    PayloadAttestationMessage,
    FastConfirmation,
}

impl FromStr for EventTopic {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "head" => Ok(EventTopic::Head),
            "head_v2" => Ok(EventTopic::HeadV2),
            "block" => Ok(EventTopic::Block),
            "blob_sidecar" => Ok(EventTopic::BlobSidecar),
            "data_column_sidecar" => Ok(EventTopic::DataColumnSidecar),
            "attestation" => Ok(EventTopic::Attestation),
            "single_attestation" => Ok(EventTopic::SingleAttestation),
            "voluntary_exit" => Ok(EventTopic::VoluntaryExit),
            "finalized_checkpoint" => Ok(EventTopic::FinalizedCheckpoint),
            "chain_reorg" => Ok(EventTopic::ChainReorg),
            "contribution_and_proof" => Ok(EventTopic::ContributionAndProof),
            "payload_attributes" => Ok(EventTopic::PayloadAttributes),
            "light_client_finality_update" => Ok(EventTopic::LightClientFinalityUpdate),
            "light_client_optimistic_update" => Ok(EventTopic::LightClientOptimisticUpdate),
            "attester_slashing" => Ok(EventTopic::AttesterSlashing),
            "proposer_slashing" => Ok(EventTopic::ProposerSlashing),
            "bls_to_execution_change" => Ok(EventTopic::BlsToExecutionChange),
            "block_gossip" => Ok(EventTopic::BlockGossip),
            "execution_payload" => Ok(EventTopic::ExecutionPayload),
            "execution_payload_gossip" => Ok(EventTopic::ExecutionPayloadGossip),
            "execution_payload_available" => Ok(EventTopic::ExecutionPayloadAvailable),
            "execution_payload_bid" => Ok(EventTopic::ExecutionPayloadBid),
            "proposer_preferences" => Ok(EventTopic::ProposerPreferences),
            "payload_attestation_message" => Ok(EventTopic::PayloadAttestationMessage),
            "fast_confirmation" => Ok(EventTopic::FastConfirmation),
            _ => Err("event topic cannot be parsed.".to_string()),
        }
    }
}

impl fmt::Display for EventTopic {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            EventTopic::Head => write!(f, "head"),
            EventTopic::HeadV2 => write!(f, "head_v2"),
            EventTopic::Block => write!(f, "block"),
            EventTopic::BlobSidecar => write!(f, "blob_sidecar"),
            EventTopic::DataColumnSidecar => write!(f, "data_column_sidecar"),
            EventTopic::Attestation => write!(f, "attestation"),
            EventTopic::SingleAttestation => write!(f, "single_attestation"),
            EventTopic::VoluntaryExit => write!(f, "voluntary_exit"),
            EventTopic::FinalizedCheckpoint => write!(f, "finalized_checkpoint"),
            EventTopic::ChainReorg => write!(f, "chain_reorg"),
            EventTopic::ContributionAndProof => write!(f, "contribution_and_proof"),
            EventTopic::PayloadAttributes => write!(f, "payload_attributes"),
            EventTopic::LightClientFinalityUpdate => write!(f, "light_client_finality_update"),
            EventTopic::LightClientOptimisticUpdate => write!(f, "light_client_optimistic_update"),
            EventTopic::AttesterSlashing => write!(f, "attester_slashing"),
            EventTopic::ProposerSlashing => write!(f, "proposer_slashing"),
            EventTopic::BlsToExecutionChange => write!(f, "bls_to_execution_change"),
            EventTopic::BlockGossip => write!(f, "block_gossip"),
            EventTopic::ExecutionPayload => write!(f, "execution_payload"),
            EventTopic::ExecutionPayloadGossip => write!(f, "execution_payload_gossip"),
            EventTopic::ExecutionPayloadAvailable => {
                write!(f, "execution_payload_available")
            }
            EventTopic::ExecutionPayloadBid => write!(f, "execution_payload_bid"),
            EventTopic::ProposerPreferences => write!(f, "proposer_preferences"),
            EventTopic::PayloadAttestationMessage => {
                write!(f, "payload_attestation_message")
            }
            EventTopic::FastConfirmation => write!(f, "fast_confirmation"),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Accept {
    Json,
    Ssz,
    Any,
}

impl fmt::Display for Accept {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Accept::Ssz => write!(f, "application/octet-stream"),
            Accept::Json => write!(f, "application/json"),
            Accept::Any => write!(f, "*/*"),
        }
    }
}

impl FromStr for Accept {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let media_type_list = MediaTypeList::new(s);

        // [q-factor weighting]: https://datatracker.ietf.org/doc/html/rfc7231#section-5.3.2
        // find the highest q-factor supported accept type
        let mut highest_q = 0_u16;
        let mut accept_type = None;

        const APPLICATION: &str = names::APPLICATION.as_str();
        const OCTET_STREAM: &str = names::OCTET_STREAM.as_str();
        const JSON: &str = names::JSON.as_str();
        const STAR: &str = names::_STAR.as_str();
        const Q: &str = names::Q.as_str();

        media_type_list.into_iter().for_each(|item| {
            if let Ok(MediaType {
                ty,
                subty,
                suffix: _,
                params,
            }) = item
            {
                let q_accept = match (ty.as_str(), subty.as_str()) {
                    (APPLICATION, OCTET_STREAM) => Some(Accept::Ssz),
                    (APPLICATION, JSON) => Some(Accept::Json),
                    (STAR, STAR) => Some(Accept::Any),
                    _ => None,
                }
                .map(|item_accept_type| {
                    let q_val = params
                        .iter()
                        .find_map(|(n, v)| match n.as_str() {
                            Q => {
                                Some((v.as_str().parse::<f32>().unwrap_or(0_f32) * 1000_f32) as u16)
                            }
                            _ => None,
                        })
                        .or(Some(1000_u16));

                    (q_val.unwrap(), item_accept_type)
                });

                match q_accept {
                    Some((q, accept)) if q > highest_q => {
                        highest_q = q;
                        accept_type = Some(accept);
                    }
                    _ => (),
                }
            }
        });
        accept_type.ok_or_else(|| "accept header is not supported".to_string())
    }
}

#[derive(PartialEq, Debug, Serialize, Deserialize)]
pub struct StandardLivenessResponseData {
    #[serde(with = "serde_utils::quoted_u64")]
    pub index: u64,
    pub is_live: bool,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct ManualFinalizationRequestData {
    pub state_root: Hash256,
    pub epoch: Epoch,
    pub block_root: Hash256,
}

#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct AdminPeer {
    pub enr: String,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct LivenessRequestData {
    pub epoch: Epoch,
    #[serde(with = "serde_utils::quoted_u64_vec")]
    pub indices: Vec<u64>,
}

#[derive(PartialEq, Debug, Serialize, Deserialize)]
pub struct LivenessResponseData {
    #[serde(with = "serde_utils::quoted_u64")]
    pub index: u64,
    pub epoch: Epoch,
    pub is_live: bool,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct ForkChoice {
    pub justified_checkpoint: Checkpoint,
    pub finalized_checkpoint: Checkpoint,
    pub fork_choice_nodes: Vec<ForkChoiceNode>,
}

#[derive(Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct ForkChoiceNode {
    pub slot: Slot,
    pub block_root: Hash256,
    pub parent_root: Option<Hash256>,
    pub justified_epoch: Epoch,
    pub finalized_epoch: Epoch,
    #[serde(with = "serde_utils::quoted_u64")]
    pub weight: u64,
    pub validity: Option<String>,
    pub execution_block_hash: Option<Hash256>,
    pub extra_data: ForkChoiceExtraData,
}

#[derive(Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct ForkChoiceExtraData {
    pub target_root: Hash256,
    pub justified_root: Hash256,
    pub finalized_root: Hash256,
    pub unrealized_justified_root: Option<Hash256>,
    pub unrealized_finalized_root: Option<Hash256>,
    pub unrealized_justified_epoch: Option<Epoch>,
    pub unrealized_finalized_epoch: Option<Epoch>,
    pub execution_status: String,
    pub best_child: Option<Hash256>,
    pub best_descendant: Option<Hash256>,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct ForkChoiceV2 {
    pub justified_checkpoint: Checkpoint,
    pub finalized_checkpoint: Checkpoint,
    pub fork_choice_nodes: Vec<ForkChoiceNodeV2>,
    pub extra_data: ForkChoiceExtraDataV2,
}

#[derive(Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct ForkChoiceExtraDataV2 {
    pub head_root: Hash256,
    pub head_payload_status: PayloadStatus,
    pub proposer_boost_root: Hash256,
    pub unrealized_justified_checkpoint: Checkpoint,
    pub unrealized_finalized_checkpoint: Checkpoint,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ForkChoiceNodeV2 {
    pub slot: Slot,
    pub block_root: Hash256,
    pub payload_status: PayloadStatus,
    pub parent_root: Hash256,
    pub parent_payload_status: Option<PayloadStatus>,
    pub justified_checkpoint: Checkpoint,
    pub finalized_checkpoint: Checkpoint,
    #[serde(with = "serde_utils::quoted_u64")]
    pub weight: u64,
    // v1 reports the block's raw `ExecutionStatus` whereas `ExecutionVerdict` is the validity of
    // the node's chain as resolved by fork choice
    pub validity: ExecutionVerdict,
    pub execution_block_hash: ExecutionBlockHash,
    #[serde(with = "serde_utils::quoted_u64")]
    pub payload_attester_count: u64,
    #[serde(with = "serde_utils::quoted_u64")]
    pub payload_availability_yes_count: u64,
    #[serde(with = "serde_utils::quoted_u64")]
    pub payload_data_availability_yes_count: u64,
    pub extra_data: ForkChoiceNodeExtraDataV2,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ForkChoiceNodeExtraDataV2 {
    pub target_root: Hash256,
    pub state_root: Hash256,
    pub unrealized_justified_checkpoint: Option<Checkpoint>,
    pub unrealized_finalized_checkpoint: Option<Checkpoint>,
    pub execution_status: String,
}

#[derive(Copy, Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum BroadcastValidation {
    #[default]
    Gossip,
    Consensus,
    ConsensusAndEquivocation,
}

impl Display for BroadcastValidation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Gossip => write!(f, "gossip"),
            Self::Consensus => write!(f, "consensus"),
            Self::ConsensusAndEquivocation => write!(f, "consensus_and_equivocation"),
        }
    }
}

impl FromStr for BroadcastValidation {
    type Err = &'static str;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "gossip" => Ok(Self::Gossip),
            "consensus" => Ok(Self::Consensus),
            "consensus_and_equivocation" => Ok(Self::ConsensusAndEquivocation),
            _ => Err("Invalid broadcast validation level"),
        }
    }
}

#[derive(Default, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub struct BroadcastValidationQuery {
    #[serde(default)]
    pub broadcast_validation: BroadcastValidation,
}

pub mod serde_status_code {
    use reqwest::StatusCode;
    use serde::{Deserialize, Serialize, de::Error};

    pub fn serialize<S>(status_code: &StatusCode, ser: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        status_code.as_u16().serialize(ser)
    }

    pub fn deserialize<'de, D>(de: D) -> Result<StatusCode, D::Error>
    where
        D: serde::de::Deserializer<'de>,
    {
        let status_code = u16::deserialize(de)?;
        StatusCode::try_from(status_code).map_err(D::Error::custom)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ssz::Encode;

    #[test]
    fn query_vec() {
        assert_eq!(
            QueryVec::try_from("0,1,2".to_string()).unwrap(),
            QueryVec {
                values: vec![0_u64, 1, 2]
            }
        );
    }

    #[test]
    fn parse_accept_header_content() {
        assert_eq!(
            Accept::from_str("application/json; charset=utf-8").unwrap(),
            Accept::Json
        );

        assert_eq!(
            Accept::from_str("text/plain,application/octet-stream;q=0.3,application/json;q=0.9")
                .unwrap(),
            Accept::Json
        );

        assert_eq!(
            Accept::from_str("text/plain"),
            Err("accept header is not supported".to_string())
        );

        assert_eq!(
            Accept::from_str("application/json;message=\"Hello, world!\";q=0.3,*/*;q=0.6").unwrap(),
            Accept::Any
        );
    }

    #[test]
    fn ssz_signed_block_contents_pre_deneb() {
        type E = Spec;
        let spec = ForkName::Capella.make_genesis_spec(E::default_spec());

        let block: PublishBlockRequest<E> = Arc::new(
            SignedBeaconBlock::from_block(
                BeaconBlock::<E>::Capella(BeaconBlockCapella::empty(&spec)),
                Signature::empty(),
            )
            .unwrap(),
        )
        .try_into()
        .expect("should convert into signed block contents");

        let decoded: PublishBlockRequest<E> =
            PublishBlockRequest::from_ssz_bytes(&block.as_ssz_bytes(), ForkName::Capella)
                .expect("should decode Block");
        assert!(matches!(decoded, PublishBlockRequest::Block(_)));
    }

    #[test]
    fn ssz_signed_block_contents_with_blobs() {
        type E = Spec;
        let spec = ForkName::Deneb.make_genesis_spec(E::default_spec());

        let block = SignedBeaconBlock::from_block(
            BeaconBlock::<E>::Deneb(BeaconBlockDeneb::empty(&spec)),
            Signature::empty(),
        )
        .unwrap();
        let blobs = BlobsList::<E>::try_from(vec![Blob::<E>::default()]).unwrap();
        let kzg_proofs = KzgProofs::<E>::try_from(vec![KzgProof::empty()]).unwrap();
        let signed_block_contents =
            PublishBlockRequest::new(Arc::new(block), Some((kzg_proofs, blobs)));

        let decoded: PublishBlockRequest<E> = PublishBlockRequest::from_ssz_bytes(
            &signed_block_contents.as_ssz_bytes(),
            ForkName::Deneb,
        )
        .expect("should decode BlockAndBlobSidecars");
        assert!(matches!(decoded, PublishBlockRequest::BlockContents(_)));
    }
}

#[derive(Debug, Encode, Serialize)]
#[serde(untagged)]
#[serde(bound = "E: EthSpec")]
#[ssz(enum_behaviour = "transparent")]
pub enum ProduceBlockV3Response<E: EthSpec> {
    Full(FullBlockContents<E>),
    Blinded(BlindedBeaconBlock<E>),
}

pub type JsonProduceBlockV3Response<E> =
    ForkVersionedResponse<ProduceBlockV3Response<E>, ProduceBlockV3Metadata>;

/// A wrapper over a [`BeaconBlock`] or a [`BlockContents`].
#[derive(Debug, Encode, Serialize)]
#[serde(untagged)]
#[serde(bound = "E: EthSpec")]
#[ssz(enum_behaviour = "transparent")]
pub enum FullBlockContents<E: EthSpec> {
    /// This is a full deneb variant with block and blobs.
    BlockContents(BlockContents<E>),
    /// This variant is for all pre-deneb full blocks or post-gloas beacon block.
    Block(BeaconBlock<E>),
}

pub type BlockContentsTuple<E> = (BeaconBlock<E>, Option<(KzgProofs<E>, BlobsList<E>)>);

// This value should never be used
fn dummy_consensus_version() -> ForkName {
    ForkName::Base
}

/// Metadata about a `ProduceBlockV3Response` which is returned in the body & headers.
#[derive(Debug, Deserialize, Serialize)]
pub struct ProduceBlockV3Metadata {
    // The consensus version is serialized & deserialized by `ForkVersionedResponse`.
    #[serde(
        skip_serializing,
        skip_deserializing,
        default = "dummy_consensus_version"
    )]
    pub consensus_version: ForkName,
    pub execution_payload_blinded: bool,
    #[serde(with = "serde_utils::u256_dec")]
    pub execution_payload_value: Uint256,
    #[serde(with = "serde_utils::u256_dec")]
    pub consensus_block_value: Uint256,
}

/// Metadata about a `produce_block_v4` response which is returned in the body & headers.
#[derive(Debug, Deserialize, Serialize)]
pub struct ProduceBlockV4Metadata {
    // The consensus version is serialized & deserialized by `ForkVersionedResponse`.
    #[serde(
        skip_serializing,
        skip_deserializing,
        default = "dummy_consensus_version"
    )]
    pub consensus_version: ForkName,
    #[serde(with = "serde_utils::u256_dec")]
    pub consensus_block_value: Uint256,
    #[serde(with = "serde_utils::u256_dec")]
    pub execution_payload_value: Uint256,
    pub execution_payload_included: bool,
    /// The URL of the winning builder when the payload bid came through the builder-API channel
    /// (the `Eth-Builder-Url` response header). `None` for a self-built block or a p2p bid. Carried
    /// only in the header, never the JSON body, so it's skipped by serde.
    #[serde(skip_serializing, skip_deserializing, default)]
    pub builder_url: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Encode)]
#[serde(bound = "E: EthSpec")]
pub struct BlockAndEnvelope<E: EthSpec> {
    pub block: BeaconBlock<E>,
    pub execution_payload_envelope: ExecutionPayloadEnvelope<E>,
    pub kzg_proofs: KzgProofs<E>,
    #[serde(with = "ssz_types::serde_utils::list_of_hex_fixed_vec")]
    pub blobs: BlobsList<E>,
}

impl<'de, E: EthSpec> ContextDeserialize<'de, ForkName> for BlockAndEnvelope<E> {
    fn context_deserialize<D>(deserializer: D, context: ForkName) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        #[derive(Deserialize)]
        #[serde(bound = "E: EthSpec")]
        struct Helper<E: EthSpec> {
            block: serde_json::Value,
            execution_payload_envelope: serde_json::Value,
            kzg_proofs: KzgProofs<E>,
            #[serde(with = "ssz_types::serde_utils::list_of_hex_fixed_vec")]
            blobs: BlobsList<E>,
        }
        let helper = Helper::<E>::deserialize(deserializer).map_err(serde::de::Error::custom)?;

        let block = BeaconBlock::context_deserialize(helper.block, context)
            .map_err(serde::de::Error::custom)?;
        let execution_payload_envelope = ExecutionPayloadEnvelope::context_deserialize(
            helper.execution_payload_envelope,
            context,
        )
        .map_err(serde::de::Error::custom)?;

        Ok(Self {
            block,
            execution_payload_envelope,
            kzg_proofs: helper.kzg_proofs,
            blobs: helper.blobs,
        })
    }
}

impl<E: EthSpec> BlockAndEnvelope<E> {
    /// SSZ decode with fork variant passed in explicitly (the `block` and
    /// `execution_payload_envelope` fields are fork-versioned).
    pub fn from_ssz_bytes_for_fork(bytes: &[u8], fork_name: ForkName) -> Result<Self, DecodeError> {
        let mut builder = ssz::SszDecoderBuilder::new(bytes);

        builder.register_anonymous_variable_length_item()?;
        builder.register_anonymous_variable_length_item()?;
        builder.register_type::<KzgProofs<E>>()?;
        builder.register_type::<BlobsList<E>>()?;

        let mut decoder = builder.build()?;
        let block = decoder
            .decode_next_with(|bytes| BeaconBlock::from_ssz_bytes_for_fork(bytes, fork_name))?;
        let execution_payload_envelope = decoder.decode_next_with(|bytes| {
            ExecutionPayloadEnvelope::from_ssz_bytes_by_fork(bytes, fork_name)
        })?;
        let kzg_proofs = decoder.decode_next()?;
        let blobs = decoder.decode_next()?;

        Ok(Self {
            block,
            execution_payload_envelope,
            kzg_proofs,
            blobs,
        })
    }
}

/// The data returned by `produce_block_v4`: either just the beacon block or the full
/// [`BlockAndEnvelope`]. Callers should branch on the `Eth-Execution-Payload-Included` header to
/// decide which variant to expect.
#[derive(Debug, Clone, PartialEq)]
#[allow(clippy::large_enum_variant)]
pub enum ProduceBlockV4Response<E: EthSpec> {
    BlockOnly(BeaconBlock<E>),
    BlockAndEnvelope(BlockAndEnvelope<E>),
}

impl<E: EthSpec> ProduceBlockV4Response<E> {
    pub fn block(&self) -> &BeaconBlock<E> {
        match self {
            ProduceBlockV4Response::BlockOnly(block) => block,
            ProduceBlockV4Response::BlockAndEnvelope(contents) => &contents.block,
        }
    }

    pub fn into_block(self) -> BeaconBlock<E> {
        match self {
            ProduceBlockV4Response::BlockOnly(block) => block,
            ProduceBlockV4Response::BlockAndEnvelope(contents) => contents.block,
        }
    }
}

/// A signed execution payload envelope bundled with blobs and KZG proofs for stateless
/// publishing via `POST beacon/execution_payload_envelopes`, used when the receiving beacon node
/// does not have the blobs cached.
#[derive(Debug, Clone, PartialEq, Serialize, Encode)]
#[serde(bound = "E: EthSpec")]
pub struct SignedExecutionPayloadEnvelopeContents<E: EthSpec> {
    pub signed_execution_payload_envelope: SignedExecutionPayloadEnvelope<E>,
    pub kzg_proofs: KzgProofs<E>,
    #[serde(with = "ssz_types::serde_utils::list_of_hex_fixed_vec")]
    pub blobs: BlobsList<E>,
}

impl<'de, E: EthSpec> ContextDeserialize<'de, ForkName>
    for SignedExecutionPayloadEnvelopeContents<E>
{
    fn context_deserialize<D>(deserializer: D, context: ForkName) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        #[derive(Deserialize)]
        #[serde(bound = "E: EthSpec")]
        struct Helper<E: EthSpec> {
            signed_execution_payload_envelope: serde_json::Value,
            kzg_proofs: KzgProofs<E>,
            #[serde(with = "ssz_types::serde_utils::list_of_hex_fixed_vec")]
            blobs: BlobsList<E>,
        }
        let helper = Helper::<E>::deserialize(deserializer).map_err(serde::de::Error::custom)?;

        let signed_execution_payload_envelope =
            SignedExecutionPayloadEnvelope::context_deserialize(
                helper.signed_execution_payload_envelope,
                context,
            )
            .map_err(serde::de::Error::custom)?;

        Ok(Self {
            signed_execution_payload_envelope,
            kzg_proofs: helper.kzg_proofs,
            blobs: helper.blobs,
        })
    }
}

impl<E: EthSpec> SignedExecutionPayloadEnvelopeContents<E> {
    /// SSZ decode with fork variant passed in explicitly (the
    /// `signed_execution_payload_envelope` field is fork-versioned).
    pub fn from_ssz_bytes_for_fork(bytes: &[u8], fork_name: ForkName) -> Result<Self, DecodeError> {
        let mut builder = ssz::SszDecoderBuilder::new(bytes);

        builder.register_anonymous_variable_length_item()?;
        builder.register_type::<KzgProofs<E>>()?;
        builder.register_type::<BlobsList<E>>()?;

        let mut decoder = builder.build()?;
        let signed_execution_payload_envelope = decoder.decode_next_with(|bytes| {
            SignedExecutionPayloadEnvelope::from_ssz_bytes_by_fork(bytes, fork_name)
        })?;
        let kzg_proofs = decoder.decode_next()?;
        let blobs = decoder.decode_next()?;

        Ok(Self {
            signed_execution_payload_envelope,
            kzg_proofs,
            blobs,
        })
    }
}

impl<E: EthSpec> FullBlockContents<E> {
    pub fn new(block: BeaconBlock<E>, blob_data: Option<(KzgProofs<E>, BlobsList<E>)>) -> Self {
        match blob_data {
            Some((kzg_proofs, blobs)) => Self::BlockContents(BlockContents {
                block,
                kzg_proofs,
                blobs,
            }),
            None => Self::Block(block),
        }
    }

    /// SSZ decode with fork variant determined by slot.
    pub fn from_ssz_bytes(bytes: &[u8], spec: &ChainSpec) -> Result<Self, DecodeError> {
        let slot_len = <Slot as Decode>::ssz_fixed_len();
        let slot_bytes = bytes
            .get(0..slot_len)
            .ok_or(DecodeError::InvalidByteLength {
                len: bytes.len(),
                expected: slot_len,
            })?;
        let slot = Slot::from_ssz_bytes(slot_bytes)?;
        let fork_at_slot = spec.fork_name_at_slot::<E>(slot);
        Self::from_ssz_bytes_for_fork(bytes, fork_at_slot)
    }

    /// SSZ decode with fork variant passed in explicitly.
    pub fn from_ssz_bytes_for_fork(bytes: &[u8], fork_name: ForkName) -> Result<Self, DecodeError> {
        // TODO(gloas): revisit when produceBlockV4 PR is finalised
        // https://github.com/ethereum/beacon-APIs/pull/580
        if fork_name.deneb_enabled() && !fork_name.gloas_enabled() {
            let mut builder = ssz::SszDecoderBuilder::new(bytes);

            builder.register_anonymous_variable_length_item()?;
            builder.register_type::<KzgProofs<E>>()?;
            builder.register_type::<BlobsList<E>>()?;

            let mut decoder = builder.build()?;
            let block = decoder
                .decode_next_with(|bytes| BeaconBlock::from_ssz_bytes_for_fork(bytes, fork_name))?;
            let kzg_proofs = decoder.decode_next()?;
            let blobs = decoder.decode_next()?;

            Ok(FullBlockContents::new(block, Some((kzg_proofs, blobs))))
        } else {
            BeaconBlock::from_ssz_bytes_for_fork(bytes, fork_name)
                .map(|block| FullBlockContents::Block(block))
        }
    }

    pub fn block(&self) -> &BeaconBlock<E> {
        match self {
            FullBlockContents::BlockContents(block_and_sidecars) => &block_and_sidecars.block,
            FullBlockContents::Block(block) => block,
        }
    }

    pub fn deconstruct(self) -> BlockContentsTuple<E> {
        match self {
            FullBlockContents::BlockContents(block_and_sidecars) => (
                block_and_sidecars.block,
                Some((block_and_sidecars.kzg_proofs, block_and_sidecars.blobs)),
            ),
            FullBlockContents::Block(block) => (block, None),
        }
    }

    /// Signs `self` with a BLS key, producing a `SignedBlockContents`.
    ///
    /// Returns an error for an Izar block, which carries an XMSS signature.
    pub fn sign(
        self,
        secret_key: &SecretKey,
        fork: &Fork,
        genesis_validators_root: Hash256,
        spec: &ChainSpec,
    ) -> Result<PublishBlockRequest<E>, BeaconStateError> {
        let (block, maybe_blobs) = self.deconstruct();
        let signed_block = block.sign(secret_key, fork, genesis_validators_root, spec)?;
        Ok(PublishBlockRequest::new(
            Arc::new(signed_block),
            maybe_blobs,
        ))
    }
}

impl<'de, E: EthSpec> ContextDeserialize<'de, ForkName> for FullBlockContents<E> {
    fn context_deserialize<D>(deserializer: D, context: ForkName) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        if context.deneb_enabled() && !context.gloas_enabled() {
            Ok(FullBlockContents::BlockContents(
                BlockContents::context_deserialize::<D>(deserializer, context)?,
            ))
        } else {
            Ok(FullBlockContents::Block(
                BeaconBlock::context_deserialize::<D>(deserializer, context)?,
            ))
        }
    }
}

impl<E: EthSpec> From<FullBlockContents<E>> for BeaconBlock<E> {
    fn from(from: FullBlockContents<E>) -> BeaconBlock<E> {
        match from {
            FullBlockContents::<E>::BlockContents(block_and_sidecars) => block_and_sidecars.block,
            FullBlockContents::<E>::Block(block) => block,
        }
    }
}

pub type SignedBlockContentsTuple<E> = (
    Arc<SignedBeaconBlock<E>>,
    Option<(KzgProofs<E>, BlobsList<E>)>,
);

fn parse_required_header<T>(
    headers: &HeaderMap,
    header_name: &str,
    parse: impl FnOnce(&str) -> Result<T, String>,
) -> Result<T, String> {
    let str_value = headers
        .get(header_name)
        .ok_or_else(|| format!("missing required header {header_name}"))?
        .to_str()
        .map_err(|e| format!("invalid value in {header_name}: {e}"))?;
    parse(str_value)
}

impl TryFrom<&HeaderMap> for ProduceBlockV3Metadata {
    type Error = String;

    fn try_from(headers: &HeaderMap) -> Result<Self, Self::Error> {
        let consensus_version = parse_required_header(headers, CONSENSUS_VERSION_HEADER, |s| {
            s.parse::<ForkName>()
                .map_err(|e| format!("invalid {CONSENSUS_VERSION_HEADER}: {e:?}"))
        })?;
        let execution_payload_blinded =
            parse_required_header(headers, EXECUTION_PAYLOAD_BLINDED_HEADER, |s| {
                s.parse::<bool>()
                    .map_err(|e| format!("invalid {EXECUTION_PAYLOAD_BLINDED_HEADER}: {e:?}"))
            })?;
        let execution_payload_value =
            parse_required_header(headers, EXECUTION_PAYLOAD_VALUE_HEADER, |s| {
                Uint256::from_str_radix(s, 10)
                    .map_err(|e| format!("invalid {EXECUTION_PAYLOAD_VALUE_HEADER}: {e:?}"))
            })?;
        let consensus_block_value =
            parse_required_header(headers, CONSENSUS_BLOCK_VALUE_HEADER, |s| {
                Uint256::from_str_radix(s, 10)
                    .map_err(|e| format!("invalid {CONSENSUS_BLOCK_VALUE_HEADER}: {e:?}"))
            })?;

        Ok(ProduceBlockV3Metadata {
            consensus_version,
            execution_payload_blinded,
            execution_payload_value,
            consensus_block_value,
        })
    }
}

impl TryFrom<&HeaderMap> for ProduceBlockV4Metadata {
    type Error = String;

    fn try_from(headers: &HeaderMap) -> Result<Self, Self::Error> {
        let consensus_version = parse_required_header(headers, CONSENSUS_VERSION_HEADER, |s| {
            s.parse::<ForkName>()
                .map_err(|e| format!("invalid {CONSENSUS_VERSION_HEADER}: {e:?}"))
        })?;
        let consensus_block_value =
            parse_required_header(headers, CONSENSUS_BLOCK_VALUE_HEADER, |s| {
                Uint256::from_str_radix(s, 10)
                    .map_err(|e| format!("invalid {CONSENSUS_BLOCK_VALUE_HEADER}: {e:?}"))
            })?;
        let execution_payload_value =
            parse_required_header(headers, EXECUTION_PAYLOAD_VALUE_HEADER, |s| {
                Uint256::from_str_radix(s, 10)
                    .map_err(|e| format!("invalid {EXECUTION_PAYLOAD_VALUE_HEADER}: {e:?}"))
            })?;
        let execution_payload_included =
            parse_required_header(headers, EXECUTION_PAYLOAD_INCLUDED_HEADER, |s| {
                s.parse::<bool>()
                    .map_err(|e| format!("invalid {EXECUTION_PAYLOAD_INCLUDED_HEADER}: {e:?}"))
            })?;
        // Optional; an empty or absent value means the block was self-built or a p2p bid won.
        let builder_url = headers
            .get(BUILDER_URL_HEADER)
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned)
            .filter(|s| !s.is_empty());

        Ok(ProduceBlockV4Metadata {
            consensus_version,
            consensus_block_value,
            execution_payload_value,
            execution_payload_included,
            builder_url,
        })
    }
}

/// A wrapper over a [`SignedBeaconBlock`] or a [`SignedBlockContents`].
#[derive(Clone, Debug, PartialEq, Encode, Serialize)]
#[serde(untagged)]
#[serde(bound = "E: EthSpec")]
#[ssz(enum_behaviour = "transparent")]
pub enum PublishBlockRequest<E: EthSpec> {
    BlockContents(SignedBlockContents<E>),
    Block(Arc<SignedBeaconBlock<E>>),
}

impl<'de, E: EthSpec> ContextDeserialize<'de, ForkName> for PublishBlockRequest<E> {
    fn context_deserialize<D>(deserializer: D, context: ForkName) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let value =
            serde_json::Value::deserialize(deserializer).map_err(serde::de::Error::custom)?;

        let res = if context.gloas_enabled() {
            Arc::<SignedBeaconBlock<E>>::context_deserialize(&value, context)
                .map(PublishBlockRequest::Block)
        } else {
            SignedBlockContents::<E>::context_deserialize(&value, context)
                .map(PublishBlockRequest::BlockContents)
                .or_else(|_| {
                    Arc::<SignedBeaconBlock<E>>::context_deserialize(&value, context)
                        .map(PublishBlockRequest::Block)
                })
        };

        res.map_err(|_| serde::de::Error::custom("failed to deserialize into PublishBlockRequest"))
    }
}

impl<E: EthSpec> PublishBlockRequest<E> {
    pub fn new(
        block: Arc<SignedBeaconBlock<E>>,
        blob_items: Option<(KzgProofs<E>, BlobsList<E>)>,
    ) -> Self {
        match blob_items {
            Some((kzg_proofs, blobs)) => Self::BlockContents(SignedBlockContents {
                signed_block: block,
                kzg_proofs,
                blobs,
            }),
            None => Self::Block(block),
        }
    }

    /// SSZ decode with fork variant determined by `fork_name`.
    pub fn from_ssz_bytes(bytes: &[u8], fork_name: ForkName) -> Result<Self, DecodeError> {
        if fork_name.deneb_enabled() && !fork_name.gloas_enabled() {
            let mut builder = ssz::SszDecoderBuilder::new(bytes);
            builder.register_anonymous_variable_length_item()?;
            builder.register_type::<KzgProofs<E>>()?;
            builder.register_type::<BlobsList<E>>()?;

            let mut decoder = builder.build()?;
            let block = decoder.decode_next_with(|bytes| {
                SignedBeaconBlock::from_ssz_bytes_by_fork(bytes, fork_name)
            })?;
            let kzg_proofs = decoder.decode_next()?;
            let blobs = decoder.decode_next()?;
            Ok(PublishBlockRequest::new(
                Arc::new(block),
                Some((kzg_proofs, blobs)),
            ))
        } else {
            SignedBeaconBlock::from_ssz_bytes_by_fork(bytes, fork_name)
                .map(|block| PublishBlockRequest::Block(Arc::new(block)))
        }
    }

    pub fn signed_block(&self) -> &Arc<SignedBeaconBlock<E>> {
        match self {
            PublishBlockRequest::BlockContents(block_and_sidecars) => {
                &block_and_sidecars.signed_block
            }
            PublishBlockRequest::Block(block) => block,
        }
    }

    pub fn deconstruct(self) -> SignedBlockContentsTuple<E> {
        match self {
            PublishBlockRequest::BlockContents(block_and_sidecars) => (
                block_and_sidecars.signed_block,
                Some((block_and_sidecars.kzg_proofs, block_and_sidecars.blobs)),
            ),
            PublishBlockRequest::Block(block) => (block, None),
        }
    }
}

impl<E: EthSpec> TryFrom<Arc<SignedBeaconBlock<E>>> for PublishBlockRequest<E> {
    type Error = &'static str;
    fn try_from(block: Arc<SignedBeaconBlock<E>>) -> Result<Self, Self::Error> {
        let fork = block.message().fork_name_unchecked();
        // Gloas blocks don't carry blobs (execution data comes via envelopes),
        // so they can be published as block-only requests like pre-Deneb blocks.
        if fork.deneb_enabled() && !fork.gloas_enabled() {
            Err("post-Deneb block contents cannot be fully constructed from just the signed block")
        } else {
            Ok(PublishBlockRequest::Block(block))
        }
    }
}

impl<E: EthSpec> From<SignedBlockContentsTuple<E>> for PublishBlockRequest<E> {
    fn from(block_contents_tuple: SignedBlockContentsTuple<E>) -> Self {
        PublishBlockRequest::new(block_contents_tuple.0, block_contents_tuple.1)
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Encode)]
#[serde(bound = "E: EthSpec")]
pub struct SignedBlockContents<E: EthSpec> {
    pub signed_block: Arc<SignedBeaconBlock<E>>,
    pub kzg_proofs: KzgProofs<E>,
    #[serde(with = "ssz_types::serde_utils::list_of_hex_fixed_vec")]
    pub blobs: BlobsList<E>,
}

impl<'de, E: EthSpec> ContextDeserialize<'de, ForkName> for SignedBlockContents<E> {
    fn context_deserialize<D>(deserializer: D, context: ForkName) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        #[derive(Deserialize)]
        #[serde(bound = "E: EthSpec")]
        struct Helper<E: EthSpec> {
            signed_block: serde_json::Value,
            kzg_proofs: KzgProofs<E>,
            #[serde(with = "ssz_types::serde_utils::list_of_hex_fixed_vec")]
            blobs: BlobsList<E>,
        }
        let helper = Helper::<E>::deserialize(deserializer).map_err(serde::de::Error::custom)?;

        let block = SignedBeaconBlock::context_deserialize(helper.signed_block, context)
            .map_err(serde::de::Error::custom)?;

        Ok(Self {
            signed_block: Arc::new(block),
            kzg_proofs: helper.kzg_proofs,
            blobs: helper.blobs,
        })
    }
}

#[derive(Debug, Clone, Serialize, Encode)]
#[serde(bound = "E: EthSpec")]
pub struct BlockContents<E: EthSpec> {
    pub block: BeaconBlock<E>,
    pub kzg_proofs: KzgProofs<E>,
    #[serde(with = "ssz_types::serde_utils::list_of_hex_fixed_vec")]
    pub blobs: BlobsList<E>,
}

impl<'de, E: EthSpec> ContextDeserialize<'de, ForkName> for BlockContents<E> {
    fn context_deserialize<D>(deserializer: D, context: ForkName) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        #[derive(Deserialize)]
        #[serde(bound = "E: EthSpec")]
        struct Helper<E: EthSpec> {
            block: serde_json::Value,
            kzg_proofs: KzgProofs<E>,
            #[serde(with = "ssz_types::serde_utils::list_of_hex_fixed_vec")]
            blobs: BlobsList<E>,
        }
        let helper = Helper::<E>::deserialize(deserializer).map_err(serde::de::Error::custom)?;

        let block = BeaconBlock::context_deserialize(helper.block, context)
            .map_err(serde::de::Error::custom)?;

        Ok(Self {
            block,
            kzg_proofs: helper.kzg_proofs,
            blobs: helper.blobs,
        })
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, Encode)]
#[serde(untagged)]
#[serde(bound = "E: EthSpec")]
#[ssz(enum_behaviour = "transparent")]
pub enum FullPayloadContents<E: EthSpec> {
    Payload(ExecutionPayload<E>),
    PayloadAndBlobs(ExecutionPayloadAndBlobs<E>),
}

impl<E: EthSpec> ForkVersionDecode for FullPayloadContents<E> {
    fn from_ssz_bytes_by_fork(bytes: &[u8], fork_name: ForkName) -> Result<Self, DecodeError> {
        if fork_name.deneb_enabled() {
            Ok(Self::PayloadAndBlobs(
                ExecutionPayloadAndBlobs::from_ssz_bytes_by_fork(bytes, fork_name)?,
            ))
        } else if fork_name.bellatrix_enabled() {
            Ok(Self::Payload(ExecutionPayload::from_ssz_bytes_by_fork(
                bytes, fork_name,
            )?))
        } else {
            Err(ssz::DecodeError::BytesInvalid(format!(
                "FullPayloadContents decoding for {fork_name} not implemented"
            )))
        }
    }
}

impl<E: EthSpec> FullPayloadContents<E> {
    pub fn new(
        execution_payload: ExecutionPayload<E>,
        maybe_blobs: Option<BlobsBundle<E>>,
    ) -> Self {
        match maybe_blobs {
            None => Self::Payload(execution_payload),
            Some(blobs_bundle) => Self::PayloadAndBlobs(ExecutionPayloadAndBlobs {
                execution_payload,
                blobs_bundle,
            }),
        }
    }

    pub fn payload_ref(&self) -> &ExecutionPayload<E> {
        match self {
            FullPayloadContents::Payload(payload) => payload,
            FullPayloadContents::PayloadAndBlobs(payload_and_blobs) => {
                &payload_and_blobs.execution_payload
            }
        }
    }

    pub fn block_hash(&self) -> ExecutionBlockHash {
        self.payload_ref().block_hash()
    }

    pub fn deconstruct(self) -> (ExecutionPayload<E>, Option<BlobsBundle<E>>) {
        match self {
            FullPayloadContents::Payload(payload) => (payload, None),
            FullPayloadContents::PayloadAndBlobs(payload_and_blobs) => (
                payload_and_blobs.execution_payload,
                Some(payload_and_blobs.blobs_bundle),
            ),
        }
    }
}

impl<'de, E: EthSpec> ContextDeserialize<'de, ForkName> for FullPayloadContents<E> {
    fn context_deserialize<D>(deserializer: D, context: ForkName) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        if context.deneb_enabled() {
            ExecutionPayloadAndBlobs::context_deserialize::<D>(deserializer, context)
                .map(Self::PayloadAndBlobs)
                .map_err(serde::de::Error::custom)
        } else if context.bellatrix_enabled() {
            ExecutionPayload::context_deserialize::<D>(deserializer, context)
                .map(Self::Payload)
                .map_err(serde::de::Error::custom)
        } else {
            Err(serde::de::Error::custom(format!(
                "FullPayloadContents deserialization for {context} not implemented"
            )))
        }
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, Encode)]
#[serde(bound = "E: EthSpec")]
pub struct ExecutionPayloadAndBlobs<E: EthSpec> {
    pub execution_payload: ExecutionPayload<E>,
    pub blobs_bundle: BlobsBundle<E>,
}

impl<'de, E: EthSpec> ContextDeserialize<'de, ForkName> for ExecutionPayloadAndBlobs<E> {
    fn context_deserialize<D>(deserializer: D, context: ForkName) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        #[derive(Deserialize)]
        #[serde(bound = "E: EthSpec")]
        struct Helper<E: EthSpec> {
            execution_payload: serde_json::Value,
            blobs_bundle: BlobsBundle<E>,
        }
        let helper = Helper::<E>::deserialize(deserializer).map_err(serde::de::Error::custom)?;

        Ok(Self {
            execution_payload: ExecutionPayload::context_deserialize(
                helper.execution_payload,
                context,
            )
            .map_err(serde::de::Error::custom)?,
            blobs_bundle: helper.blobs_bundle,
        })
    }
}

impl<E: EthSpec> ForkVersionDecode for ExecutionPayloadAndBlobs<E> {
    fn from_ssz_bytes_by_fork(bytes: &[u8], fork_name: ForkName) -> Result<Self, DecodeError> {
        let mut builder = ssz::SszDecoderBuilder::new(bytes);
        builder.register_anonymous_variable_length_item()?;
        builder.register_type::<BlobsBundle<E>>()?;
        let mut decoder = builder.build()?;

        if fork_name.deneb_enabled() {
            let execution_payload = decoder.decode_next_with(|bytes| {
                ExecutionPayload::from_ssz_bytes_by_fork(bytes, fork_name)
            })?;
            let blobs_bundle = decoder.decode_next()?;
            Ok(Self {
                execution_payload,
                blobs_bundle,
            })
        } else {
            Err(DecodeError::BytesInvalid(format!(
                "ExecutionPayloadAndBlobs decoding for {fork_name} not implemented"
            )))
        }
    }
}

#[derive(Debug)]
pub enum ContentType {
    Json,
    Ssz,
}

#[cfg_attr(test, derive(arbitrary::Arbitrary))]
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize, Encode, Decode)]
#[serde(bound = "E: EthSpec")]
pub struct BlobsBundle<E: EthSpec> {
    pub commitments: KzgCommitments<E>,
    pub proofs: KzgProofs<E>,
    #[serde(with = "ssz_types::serde_utils::list_of_hex_fixed_vec")]
    pub blobs: BlobsList<E>,
}

/// Details about the rewards paid to sync committee members for attesting headers
#[derive(Debug, PartialEq, Clone, Serialize, Deserialize)]
pub struct SyncCommitteeReward {
    #[serde(with = "serde_utils::quoted_u64")]
    pub validator_index: u64,
    /// sync committee reward in gwei for the validator
    #[serde(with = "serde_utils::quoted_i64")]
    pub reward: i64,
}

/// Details about the rewards for a single block
#[derive(Debug, PartialEq, Clone, Serialize, Deserialize)]
pub struct StandardBlockReward {
    /// proposer of the block, the proposer index who receives these rewards
    #[serde(with = "serde_utils::quoted_u64")]
    pub proposer_index: u64,
    /// total block reward in gwei,
    /// equal to attestations + sync_aggregate + proposer_slashings + attester_slashings
    #[serde(with = "serde_utils::quoted_u64")]
    pub total: u64,
    /// block reward component due to included attestations in gwei
    #[serde(with = "serde_utils::quoted_u64")]
    pub attestations: u64,
    /// block reward component due to included sync_aggregate in gwei
    #[serde(with = "serde_utils::quoted_u64")]
    pub sync_aggregate: u64,
    /// block reward component due to included proposer_slashings in gwei
    #[serde(with = "serde_utils::quoted_u64")]
    pub proposer_slashings: u64,
    /// block reward component due to included attester_slashings in gwei
    #[serde(with = "serde_utils::quoted_u64")]
    pub attester_slashings: u64,
}

#[derive(Debug, PartialEq, Eq, Clone, Serialize, Deserialize)]
pub struct IdealAttestationRewards {
    /// Validator's effective balance in gwei
    #[serde(with = "serde_utils::quoted_u64")]
    pub effective_balance: u64,
    /// Ideal attester's reward for head vote in gwei
    #[serde(with = "serde_utils::quoted_u64")]
    pub head: u64,
    /// Ideal attester's reward for target vote in gwei
    #[serde(with = "serde_utils::quoted_u64")]
    pub target: u64,
    /// Ideal attester's reward for source vote in gwei
    #[serde(with = "serde_utils::quoted_u64")]
    pub source: u64,
    /// Ideal attester's inclusion_delay reward in gwei (phase0 only)
    #[serde(skip_serializing_if = "Option::is_none")]
    pub inclusion_delay: Option<Quoted<u64>>,
    /// Ideal attester's inactivity penalty in gwei
    #[serde(with = "serde_utils::quoted_i64")]
    pub inactivity: i64,
}

#[derive(Debug, PartialEq, Eq, Clone, Serialize, Deserialize)]
pub struct TotalAttestationRewards {
    /// one entry for every validator based on their attestations in the epoch
    #[serde(with = "serde_utils::quoted_u64")]
    pub validator_index: u64,
    /// attester's reward for head vote in gwei
    #[serde(with = "serde_utils::quoted_i64")]
    pub head: i64,
    /// attester's reward for target vote in gwei
    #[serde(with = "serde_utils::quoted_i64")]
    pub target: i64,
    /// attester's reward for source vote in gwei
    #[serde(with = "serde_utils::quoted_i64")]
    pub source: i64,
    /// attester's inclusion_delay reward in gwei (phase0 only)
    #[serde(skip_serializing_if = "Option::is_none")]
    pub inclusion_delay: Option<Quoted<u64>>,
    /// attester's inactivity penalty in gwei
    #[serde(with = "serde_utils::quoted_i64")]
    pub inactivity: i64,
}

#[derive(Debug, PartialEq, Eq, Clone, Serialize, Deserialize)]
pub struct StandardAttestationRewards {
    pub ideal_rewards: Vec<IdealAttestationRewards>,
    pub total_rewards: Vec<TotalAttestationRewards>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Encode, Decode)]
#[serde(bound = "E: EthSpec")]
#[serde(transparent)]
pub struct BlobWrapper<E: EthSpec> {
    #[serde(with = "ssz_types::serde_utils::hex_fixed_vec")]
    pub blob: Blob<E>,
}

#[cfg(test)]
mod test {
    use std::fmt::Debug;

    use arbitrary::Arbitrary;

    use super::*;

    #[test]
    fn light_client_update_response_chunk_encoding() {
        let mut u = types::test_utils::test_unstructured();
        let updates: [LightClientUpdate<MainnetEthSpec>; 2] = [
            LightClientUpdate::Altair(<_>::arbitrary(&mut u).unwrap()),
            LightClientUpdate::Fulu(<_>::arbitrary(&mut u).unwrap()),
        ];
        for update in updates {
            let context = [1, 2, 3, 4];
            let payload = update.as_ssz_bytes();
            let chunk = LightClientUpdateResponseChunk {
                context,
                payload: update,
            };

            let response_chunk_len = (context.len() + payload.len()) as u64;
            let expected = [&response_chunk_len.to_le_bytes()[..], &context, &payload].concat();
            assert_eq!(chunk.as_ssz_bytes(), expected);
            assert_eq!(chunk.ssz_bytes_len(), expected.len());
        }
    }

    #[test]
    fn envelope_containers_decode_by_fork() {
        let mut u = types::test_utils::test_unstructured();
        let gloas_envelope =
            SignedExecutionPayloadEnvelope::<Spec>::Gloas(<_>::arbitrary(&mut u).unwrap());
        let izar_envelope =
            SignedExecutionPayloadEnvelope::<Spec>::Izar(<_>::arbitrary(&mut u).unwrap());

        for (fork_name, envelope, other_fork_name) in [
            (ForkName::Gloas, gloas_envelope, ForkName::Izar),
            (ForkName::Izar, izar_envelope, ForkName::Gloas),
        ] {
            let signed_contents = SignedExecutionPayloadEnvelopeContents {
                signed_execution_payload_envelope: envelope.clone(),
                kzg_proofs: KzgProofs::<Spec>::default(),
                blobs: BlobsList::<Spec>::default(),
            };
            let ssz_bytes = signed_contents.as_ssz_bytes();
            let json = serde_json::to_value(&signed_contents).unwrap();
            assert_eq!(
                SignedExecutionPayloadEnvelopeContents::from_ssz_bytes_for_fork(
                    &ssz_bytes, fork_name
                ),
                Ok(signed_contents.clone())
            );
            assert_eq!(
                SignedExecutionPayloadEnvelopeContents::<Spec>::context_deserialize(
                    json.clone(),
                    fork_name
                )
                .unwrap(),
                signed_contents
            );
            // The envelope of another fork is another container.
            assert!(
                SignedExecutionPayloadEnvelopeContents::<Spec>::from_ssz_bytes_for_fork(
                    &ssz_bytes,
                    other_fork_name
                )
                .is_err()
            );
            assert!(
                SignedExecutionPayloadEnvelopeContents::<Spec>::context_deserialize(
                    json,
                    other_fork_name
                )
                .is_err()
            );

            let spec = fork_name.make_genesis_spec(Spec::default_spec());
            let block_and_envelope = BlockAndEnvelope {
                block: BeaconBlock::<Spec>::empty(&spec),
                execution_payload_envelope: envelope.into_message(),
                kzg_proofs: KzgProofs::<Spec>::default(),
                blobs: BlobsList::<Spec>::default(),
            };
            assert_eq!(
                BlockAndEnvelope::from_ssz_bytes_for_fork(
                    &block_and_envelope.as_ssz_bytes(),
                    fork_name
                ),
                Ok(block_and_envelope.clone())
            );
            assert_eq!(
                BlockAndEnvelope::<Spec>::context_deserialize(
                    serde_json::to_value(&block_and_envelope).unwrap(),
                    fork_name
                )
                .unwrap(),
                block_and_envelope
            );
        }
    }

    #[test]
    fn sse_block_json_fields() {
        let block_hash = ExecutionBlockHash::repeat_byte(0x22);
        let block_event = SseBlock {
            slot: Slot::new(10),
            block: Hash256::repeat_byte(0x11),
            execution_optimistic: false,
            builder_index: Some(Quoted { value: 42 }),
            block_hash: Some(block_hash),
        };

        let gloas_json = serde_json::to_value(&block_event).unwrap();
        assert_eq!(gloas_json["builder_index"], "42");
        assert_eq!(
            gloas_json["block_hash"],
            serde_json::to_value(block_hash).unwrap()
        );
        assert_eq!(gloas_json.as_object().unwrap().len(), 5);

        let pre_gloas_json = serde_json::to_value(SseBlock {
            builder_index: None,
            block_hash: None,
            ..block_event
        })
        .unwrap();
        assert!(pre_gloas_json.get("builder_index").is_none());
        assert!(pre_gloas_json.get("block_hash").is_none());
        assert_eq!(pre_gloas_json.as_object().unwrap().len(), 3);
    }

    #[test]
    fn validator_id_serde() {
        let id_str = "\"1\"";
        let x: ValidatorId = serde_json::from_str(id_str).unwrap();
        assert_eq!(x, ValidatorId::Index(1));
        assert_eq!(serde_json::to_string(&x).unwrap(), id_str);

        let pubkey_str = "\"0xb824b5ede33a7b05a378a84b183b4bc7e7db894ce48b659f150c97d359edca2f503081d6678d1200f582ec7cafa9caf2\"";
        let y: ValidatorId = serde_json::from_str(pubkey_str).unwrap();
        assert_eq!(serde_json::to_string(&y).unwrap(), pubkey_str);
    }

    #[test]
    fn test_publish_block_request_context_deserialize() {
        let round_trip_test = |request: PublishBlockRequest<Spec>| {
            let fork_name = request.signed_block().fork_name_unchecked();
            let json_str = serde_json::to_string(&request).unwrap();
            let mut de = serde_json::Deserializer::from_str(&json_str);
            let deserialized_request =
                PublishBlockRequest::<Spec>::context_deserialize(&mut de, fork_name).unwrap();
            assert_eq!(request, deserialized_request);
        };

        let mut u = types::test_utils::test_unstructured();
        for fork_name in ForkName::list_all() {
            let signed_beacon_block = map_fork_name!(
                fork_name,
                SignedBeaconBlock,
                <_>::arbitrary(&mut u).unwrap()
            );
            let request = if fork_name.deneb_enabled() && !fork_name.gloas_enabled() {
                let kzg_proofs = KzgProofs::<Spec>::arbitrary(&mut u).unwrap();
                let blobs = BlobsList::<Spec>::arbitrary(&mut u).unwrap();
                let block_contents = SignedBlockContents {
                    signed_block: Arc::new(signed_beacon_block),
                    kzg_proofs,
                    blobs,
                };
                PublishBlockRequest::BlockContents(block_contents)
            } else {
                PublishBlockRequest::Block(Arc::new(signed_beacon_block))
            };
            round_trip_test(request);
            println!("fork_name: {:?} PASSED", fork_name);
        }
    }

    #[test]
    fn test_signed_block_contents_context_deserialize() {
        let round_trip_test = |contents: SignedBlockContents<Spec>| {
            let fork_name = contents.signed_block.fork_name_unchecked();
            let json_str = serde_json::to_string(&contents).unwrap();
            let mut de = serde_json::Deserializer::from_str(&json_str);
            let deserialized_contents =
                SignedBlockContents::<Spec>::context_deserialize(&mut de, fork_name).unwrap();
            assert_eq!(contents, deserialized_contents);
        };

        let mut fork_name = ForkName::Deneb;
        let mut u = types::test_utils::test_unstructured();
        loop {
            let signed_beacon_block = map_fork_name!(
                fork_name,
                SignedBeaconBlock,
                <_>::arbitrary(&mut u).unwrap()
            );
            let kzg_proofs = KzgProofs::<Spec>::arbitrary(&mut u).unwrap();
            let blobs = BlobsList::<Spec>::arbitrary(&mut u).unwrap();
            let block_contents = SignedBlockContents {
                signed_block: Arc::new(signed_beacon_block),
                kzg_proofs,
                blobs,
            };
            round_trip_test(block_contents);
            println!("fork_name: {:?} PASSED", fork_name);
            if let Some(next_fork_name) = fork_name.next_fork() {
                fork_name = next_fork_name;
            } else {
                break;
            }
        }
    }

    #[test]
    fn test_execution_payload_execution_payload_deserialize_by_fork() {
        let mut u = types::test_utils::test_unstructured();

        let payloads = [
            ExecutionPayload::Bellatrix(
                ExecutionPayloadBellatrix::<Spec>::arbitrary(&mut u).unwrap(),
            ),
            ExecutionPayload::Capella(ExecutionPayloadCapella::<Spec>::arbitrary(&mut u).unwrap()),
            ExecutionPayload::Deneb(ExecutionPayloadDeneb::<Spec>::arbitrary(&mut u).unwrap()),
            ExecutionPayload::Electra(ExecutionPayloadElectra::<Spec>::arbitrary(&mut u).unwrap()),
            ExecutionPayload::Fulu(ExecutionPayloadFulu::<Spec>::arbitrary(&mut u).unwrap()),
            ExecutionPayload::Gloas(ExecutionPayloadGloas::<Spec>::arbitrary(&mut u).unwrap()),
            ExecutionPayload::Heze(ExecutionPayloadHeze::<Spec>::arbitrary(&mut u).unwrap()),
            ExecutionPayload::Izar(ExecutionPayloadIzar::<Spec>::arbitrary(&mut u).unwrap()),
        ];
        let merged_forks = &ForkName::list_all()[2..];
        assert_eq!(
            payloads.len(),
            merged_forks.len(),
            "we should test every known fork; add new fork variant to payloads above"
        );

        for (payload, &fork_name) in payloads.into_iter().zip(merged_forks) {
            assert_eq!(payload.fork_name(), fork_name);
            let payload_str = serde_json::to_string(&payload).unwrap();
            let mut de = serde_json::Deserializer::from_str(&payload_str);
            generic_deserialize_by_fork(&mut de, payload, fork_name);
        }
    }

    #[test]
    fn test_execution_payload_and_blobs_deserialize_by_fork() {
        let mut u = types::test_utils::test_unstructured();

        let payloads = [
            {
                let execution_payload = ExecutionPayload::Deneb(
                    ExecutionPayloadDeneb::<Spec>::arbitrary(&mut u).unwrap(),
                );
                let blobs_bundle = BlobsBundle::<Spec>::arbitrary(&mut u).unwrap();
                ExecutionPayloadAndBlobs {
                    execution_payload,
                    blobs_bundle,
                }
            },
            {
                let execution_payload = ExecutionPayload::Electra(
                    ExecutionPayloadElectra::<Spec>::arbitrary(&mut u).unwrap(),
                );
                let blobs_bundle = BlobsBundle::<Spec>::arbitrary(&mut u).unwrap();
                ExecutionPayloadAndBlobs {
                    execution_payload,
                    blobs_bundle,
                }
            },
            {
                let execution_payload = ExecutionPayload::Fulu(
                    ExecutionPayloadFulu::<Spec>::arbitrary(&mut u).unwrap(),
                );
                let blobs_bundle = BlobsBundle::<Spec>::arbitrary(&mut u).unwrap();
                ExecutionPayloadAndBlobs {
                    execution_payload,
                    blobs_bundle,
                }
            },
            {
                let execution_payload = ExecutionPayload::Gloas(
                    ExecutionPayloadGloas::<Spec>::arbitrary(&mut u).unwrap(),
                );
                let blobs_bundle = BlobsBundle::<Spec>::arbitrary(&mut u).unwrap();
                ExecutionPayloadAndBlobs {
                    execution_payload,
                    blobs_bundle,
                }
            },
            {
                let execution_payload = ExecutionPayload::Heze(
                    ExecutionPayloadHeze::<Spec>::arbitrary(&mut u).unwrap(),
                );
                let blobs_bundle = BlobsBundle::<Spec>::arbitrary(&mut u).unwrap();
                ExecutionPayloadAndBlobs {
                    execution_payload,
                    blobs_bundle,
                }
            },
            {
                let execution_payload = ExecutionPayload::Izar(
                    ExecutionPayloadIzar::<Spec>::arbitrary(&mut u).unwrap(),
                );
                let blobs_bundle = BlobsBundle::<Spec>::arbitrary(&mut u).unwrap();
                ExecutionPayloadAndBlobs {
                    execution_payload,
                    blobs_bundle,
                }
            },
        ];
        let blob_forks = &ForkName::list_all()[4..];

        assert_eq!(
            payloads.len(),
            blob_forks.len(),
            "we should test every known fork; add new fork variant to payloads above"
        );

        for (payload, &fork_name) in payloads.into_iter().zip(blob_forks) {
            assert_eq!(payload.execution_payload.fork_name(), fork_name);
            let payload_str = serde_json::to_string(&payload).unwrap();
            let mut de = serde_json::Deserializer::from_str(&payload_str);
            generic_deserialize_by_fork(&mut de, payload, fork_name);
        }
    }

    fn generic_deserialize_by_fork<
        'de,
        D: Deserializer<'de>,
        O: ContextDeserialize<'de, ForkName> + PartialEq + Debug,
    >(
        deserializer: D,
        original: O,
        fork_name: ForkName,
    ) {
        let roundtrip = O::context_deserialize::<D>(deserializer, fork_name).unwrap();
        assert_eq!(original, roundtrip);
    }
}

#[cfg(test)]
mod izar_query_tests {
    use super::*;

    #[test]
    fn randao_query_requires_exact_bls_or_izar_length() {
        let proof = RandaoRevealQuery::from(VrfProof::default());
        let encoded = proof.to_string();
        assert_eq!(encoded.len(), 2 + 2 * 33 * 40);
        assert_eq!(encoded.parse::<RandaoRevealQuery>().unwrap(), proof);
        assert!(
            encoded[..encoded.len() - 2]
                .parse::<RandaoRevealQuery>()
                .is_err()
        );
        assert!(format!("{encoded}00").parse::<RandaoRevealQuery>().is_err());
        let bls = RandaoRevealQuery::from(SignatureBytes::empty());
        assert_eq!(bls.to_string().parse::<RandaoRevealQuery>().unwrap(), bls);
    }
}

#[cfg(test)]
mod izar_pool_tests {
    use super::*;

    #[test]
    fn single_vote_and_ptc_json_use_xmss_and_reject_mixed_signature_schemes() {
        let single = SingleAttestations::Izar(vec![SingleAttestationIzar {
            committee_index: 0,
            attester_index: 1,
            data: AttestationData::default(),
            signature: XmssSignature::empty(),
        }]);
        let mut value = serde_json::to_value(&single).unwrap();
        assert_eq!(
            serde_json::from_value::<SingleAttestations>(value.clone()).unwrap(),
            single
        );
        let mut bls = value[0].clone();
        bls["signature"] = serde_json::to_value(Signature::empty()).unwrap();
        value.as_array_mut().unwrap().push(bls);
        assert!(serde_json::from_value::<SingleAttestations>(value).is_err());

        let votes = PayloadAttestationMessages::Izar(vec![PayloadAttestationMessageIzar {
            validator_index: 2,
            data: PayloadAttestationData {
                slot: Slot::new(2),
                beacon_block_root: Hash256::ZERO,
                payload_present: true,
                blob_data_available: true,
            },
            signature: XmssSignature::empty(),
        }]);
        let json = serde_json::to_string(&votes).unwrap();
        assert_eq!(
            serde_json::from_str::<PayloadAttestationMessages>(&json).unwrap(),
            votes
        );
    }
}
