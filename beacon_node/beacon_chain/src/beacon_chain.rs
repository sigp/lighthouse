use crate::attestation_verification::{
    Error as AttestationError, VerifiedAggregatedAttestation, VerifiedAttestation,
    VerifiedUnaggregatedAttestation, WapVerification,
};
use crate::beacon_block_streamer::{BeaconBlockStreamer, CheckCaches};
use crate::beacon_proposer_cache::{BeaconProposerCache, EpochBlockProposers};
use crate::block_times_cache::BlockTimesCache;
use crate::block_verification::{
    BlockError, BlockErrorWithRoot, ExecutionPendingBlock, GossipVerifiedBlock,
    IntoExecutionPendingBlock, check_block_is_finalized_checkpoint_or_descendant,
    check_block_relevancy, signature_verify_chain_segment, verify_header_signature,
};
use crate::block_verification_types::{
    AsBlock, AvailableExecutedBlock, BlockImportData, ExecutedBlock, RangeSyncBlock,
};
pub use crate::canonical_head::CanonicalHead;
use crate::canonical_head::ForkChoiceWriteGuard;
use crate::chain_config::ChainConfig;
use crate::circuit_breaker::{
    BanOutcome, CircuitBreaker, builder_payment_quorum, should_ban_for_missed_reveal,
};
use crate::custody_context::{CustodyContext, CustodyContextSsz};
use crate::data_availability_checker::{
    Availability as BlockAvailability, AvailabilityCheckError, AvailableBlock, AvailableBlockData,
    DataAvailabilityChecker, DataColumnReconstructionResult as DataColumnReconstructionResultV1,
    verify_columns_against_block,
};
use crate::data_column_verification::{
    GossipDataColumnError, GossipPartialDataColumnError, GossipVerifiedDataColumn,
    GossipVerifiedPartialDataColumn, GossipVerifiedPartialDataColumnHeader,
    KzgVerifiedCustodyDataColumn, KzgVerifiedCustodyPartialDataColumnFulu,
    KzgVerifiedCustodyPartialDataColumnGloas, PartialColumnVerificationResult,
    load_gloas_payload_bid, validate_partial_data_column_sidecar_for_gossip,
};
use crate::early_attester_cache::EarlyAttesterCache;
use crate::envelope_times_cache::EnvelopeTimesCache;
use crate::errors::{BeaconChainError as Error, BlockProductionError};
use crate::events::ServerSentEventHandler;
use crate::execution_payload::{NotifyExecutionLayer, PreparePayloadHandle, get_execution_payload};
use crate::execution_proof_verification::ObservedExecutionProofs;
use crate::fork_choice_signal::{ForkChoiceSignalRx, ForkChoiceSignalTx};
use crate::graffiti_calculator::{GraffitiCalculator, GraffitiSettings};
use crate::inclusion_list_store::{DependentRoot, InclusionListStore};
use crate::light_client_finality_update_verification::{
    Error as LightClientFinalityUpdateError, VerifiedLightClientFinalityUpdate,
};
use crate::light_client_optimistic_update_verification::{
    Error as LightClientOptimisticUpdateError, VerifiedLightClientOptimisticUpdate,
};
use crate::light_client_server_cache::LightClientServerCache;
use crate::migrate::{BackgroundMigrator, ManualFinalizationNotification};
use crate::naive_aggregation_pool::{
    AggregatedAttestationMap, Error as NaiveAggregationError, NaiveAggregationPool,
    SyncContributionAggregateMap,
};
use crate::observed_aggregates::{
    Error as AttestationObservationError, ObservedAggregateAttestations, ObservedSyncContributions,
};
use crate::observed_attesters::{
    ObservedAggregators, ObservedAttesters, ObservedPayloadAttesters, ObservedSyncAggregators,
    ObservedSyncContributors,
};
use crate::observed_block_producers::ObservedBlockProducers;
use crate::observed_data_sidecars::ObservedDataSidecars;
use crate::observed_execution_payloads::ObservedExecutionPayloads;
use crate::observed_operations::{ObservationOutcome, ObservedOperations};
use crate::observed_slashable::ObservedSlashable;
use crate::partial_data_column_assembler::PartialMergeResult;
use crate::payload_attestation_verification::VerifiedPayloadAttestationMessage;
use crate::payload_bid_verification::payload_bid_cache::GossipVerifiedPayloadBidCache;
#[cfg(not(test))]
use crate::payload_envelope_streamer::{EnvelopeRequestSource, launch_payload_envelope_stream};
use crate::payload_envelope_verification::observed_payload_envelopes::ObservedPayloadEnvelopes;
use crate::pending_payload_cache::PendingPayloadCache;
use crate::pending_payload_cache::{
    Availability as PayloadAvailability,
    DataColumnReconstructionResult as DataColumnReconstructionResultGloas,
};
use crate::pending_payload_envelopes::PendingPayloadEnvelopes;
use crate::persisted_beacon_chain::PersistedBeaconChain;
use crate::persisted_custody::persist_custody_context;
use crate::persisted_fork_choice::PersistedForkChoice;
use crate::pre_finalization_cache::PreFinalizationBlockCache;
use crate::proposer_preferences_verification::proposer_preference_cache::GossipVerifiedProposerPreferenceCache;
use crate::shuffling_cache::{
    BlockShufflingIds, CachedPTCs, CachedShuffling, ShufflingCache, with_cached_shuffling,
};
use crate::sync_committee_verification::{
    Error as SyncCommitteeError, VerifiedSyncCommitteeMessage, VerifiedSyncContribution,
};
use crate::validator_monitor::{
    HISTORIC_EPOCHS as VALIDATOR_MONITOR_HISTORIC_EPOCHS, ValidatorMonitor, get_slot_delay_ms,
};
use crate::validator_pubkey_cache::ValidatorPubkeyCache;
use crate::{
    AvailabilityPendingExecutedBlock, BeaconChainError, BeaconForkChoiceStore, BeaconSnapshot,
    CachedHead, ChainDumpSnapshot, metrics,
};
use bls::{PublicKeyBytes, Signature};
use builder_client::{BidRequestContext, BidStreams, Builders};
use eth2::beacon_response::ForkVersionedResponse;
use eth2::types::{
    EventKind, PtcDuty, SseBlobSidecar, SseBlock, SseDataColumnSidecar,
    SseExtendedPayloadAttributes, SseHead, SseHeadV2,
};
use execution_layer::{
    BlockProposalContents, BlockProposalContentsType, BuilderParams, ChainHealth, ExecutionLayer,
    FailedCondition, PayloadAttributes, PayloadStatus,
};
use fixed_bytes::FixedBytesExtended;
use fork_choice::{
    AttestationFromBlock, ExecutionVerdict, ForkChoice, ForkChoiceNode, ForkChoiceStore,
    ForkchoiceUpdateParameters, InvalidationOperation, PayloadVerificationStatus,
    ResetPayloadStatuses,
};
use futures::channel::mpsc::Sender;
use itertools::Itertools;
use itertools::process_results;
use kzg::Kzg;
use logging::crit;
use operation_pool::{
    CompactAttestationRef, OperationPool, PersistedOperationPool, ReceivedPreCapella,
};
use parking_lot::{Mutex, RwLock};
use proof_engine::ProofEngine;
use proto_array::{DoNotReOrg, PayloadBlockHash, ProposerHeadError};
use rand::RngCore;
use safe_arith::SafeArith;
use serde_utils::quoted_u64::Quoted;
use slasher::Slasher;
use slot_clock::SlotClock;
use ssz::Encode;
use ssz_types::{BitVector, FixedVector, ProgressiveVariableList};
use state_processing::per_block_processing::errors::{ExitInvalid, ExitValidationError};
use state_processing::signature_sets;
use state_processing::{
    BlockSignatureStrategy, ConsensusContext, GloasVerificationContext, SigVerifiedOp,
    VerifyBlockRoot, VerifyOperation,
    builder_deposits_cache::OnboardBuildersCache,
    common::get_attesting_indices_from_state,
    epoch_cache::initialize_epoch_cache,
    per_block_processing,
    per_block_processing::{
        VerifySignatures, apply_parent_execution_payload, errors::AttestationValidationError,
        get_expected_withdrawals, verify_attestation_for_block_inclusion,
    },
    per_slot_processing,
    state_advance::{complete_state_advance, partial_state_advance},
};
use std::borrow::Cow;
use std::cmp::Ordering;
use std::collections::HashMap;
use std::collections::HashSet;
use std::io::prelude::*;
use std::marker::PhantomData;
use std::sync::Arc;
use std::time::Duration;
use store::iter::{BlockRootsIterator, ParentRootBlockIterator, StateRootsIterator};
use store::{
    BlobSidecarListFromRoot, DBColumn, DatabaseBlock, Error as DBError, HotColdDB, HotStateSummary,
    KeyValueStore, KeyValueStoreOp, StoreItem, StoreOp,
};
use task_executor::{RayonPoolType, ShutdownReason, TaskExecutor};
use tokio_stream::Stream;
use tracing::{debug, debug_span, error, info, info_span, instrument, trace, warn};
use tree_hash::TreeHash;
use types::XmssPublicKey;
use types::consts::gloas::BUILDER_INDEX_SELF_BUILD;
use types::data::{ColumnIndex, FixedBlobSidecarList};
use types::execution::BlockProductionVersion;
use types::*;

pub type ForkChoiceError = fork_choice::Error<crate::ForkChoiceStoreError>;

fn cl_block_import_reason(error: &BlockError) -> &'static str {
    match error {
        BlockError::NotFinalizedDescendant { .. } | BlockError::WeakSubjectivityConflict => {
            "invalid_object"
        }
        BlockError::BeaconChainError(error) => match error.as_ref() {
            BeaconChainError::DBError(_) => "storage_error",
            BeaconChainError::ForkChoiceError(ForkChoiceError::InvalidBlock(
                fork_choice::InvalidBlock::NotFinalizedDescendant { .. },
            )) => "invalid_object",
            _ => "other",
        },
        _ => "other",
    }
}

/// Alias to appease clippy.
type HashBlockTuple<E> = (Hash256, RangeSyncBlock<E>);

// These keys are all zero because they get stored in different columns, see `DBColumn` type.
pub const BEACON_CHAIN_DB_KEY: Hash256 = Hash256::ZERO;
pub const OP_POOL_DB_KEY: Hash256 = Hash256::ZERO;
pub const FORK_CHOICE_DB_KEY: Hash256 = Hash256::ZERO;
/// The roots sent as the FCU safe block hash. Shares the `ForkChoice` column, so not zero.
pub const FAST_CONFIRMATION_DB_KEY: Hash256 = Hash256::repeat_byte(1);

/// Defines how old a block can be before it's no longer a candidate for the early attester cache.
const EARLY_ATTESTER_CACHE_HISTORIC_SLOTS: u64 = 4;

/// If the head is more than `MAX_PER_SLOT_FORK_CHOICE_DISTANCE` slots behind the wall-clock slot, DO NOT
/// run the per-slot tasks (primarily fork choice).
///
/// This prevents unnecessary work during sync.
///
/// The value is set to 256 since this would be just over one slot (12.8s) when syncing at
/// 20 slots/second. Having a single fork-choice run interrupt syncing would have very little
/// impact whilst having 8 epochs without a block is a comfortable grace period.
const MAX_PER_SLOT_FORK_CHOICE_DISTANCE: u64 = 256;

/// Reported to the user when the justified block has an invalid execution payload.
pub const INVALID_JUSTIFIED_PAYLOAD_SHUTDOWN_REASON: &str =
    "Justified block has an invalid execution payload.";

pub const INVALID_FINALIZED_MERGE_TRANSITION_BLOCK_SHUTDOWN_REASON: &str =
    "Finalized merge transition block is invalid.";

/// Defines the behaviour when a block/block-root for a skipped slot is requested.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WhenSlotSkipped {
    /// If the slot is a skip slot, return `None`.
    ///
    /// This is how the HTTP API behaves.
    None,
    /// If the slot is a skip slot, return the previous non-skipped block.
    ///
    /// This is generally how the specification behaves.
    Prev,
}

#[derive(Copy, Clone, Debug, PartialEq)]
pub enum AvailabilityProcessingStatus {
    MissingComponents(Slot, Hash256),
    Imported(Slot, Hash256),
}

impl TryInto<SignedBeaconBlockHash> for AvailabilityProcessingStatus {
    type Error = ();

    fn try_into(self) -> Result<SignedBeaconBlockHash, Self::Error> {
        match self {
            AvailabilityProcessingStatus::Imported(_, hash) => Ok(hash.into()),
            _ => Err(()),
        }
    }
}

impl TryInto<Hash256> for AvailabilityProcessingStatus {
    type Error = ();

    fn try_into(self) -> Result<Hash256, Self::Error> {
        match self {
            AvailabilityProcessingStatus::Imported(_, hash) => Ok(hash),
            _ => Err(()),
        }
    }
}

/// The result of a chain segment processing.
pub enum ChainSegmentResult {
    /// Processing this chain segment finished successfully.
    Successful {
        imported_blocks: Vec<(Hash256, Slot)>,
    },
    /// There was an error processing this chain segment. Before the error, some blocks could
    /// have been imported.
    Failed {
        imported_blocks: Vec<(Hash256, Slot)>,
        error: BlockError,
    },
}

/// Configure the signature verification of produced blocks.
pub enum ProduceBlockVerification {
    VerifyRandao,
    NoVerification,
}

/// Payload attributes for which the `beacon_chain` crate is responsible.
pub struct PrePayloadAttributes {
    pub proposer_index: u64,
    pub prev_randao: Hash256,
    /// The block number of the block being built upon (same block as fcU `headBlockHash`).
    ///
    /// The parent block number is not part of the payload attributes sent to the EL, but *is*
    /// sent to builders via SSE.
    pub parent_block_number: Option<u64>,
    /// The block root of the block being built upon (same block as fcU `headBlockHash`).
    pub parent_beacon_block_root: Hash256,
}

/// Information about a state/block at a specific slot.
#[derive(Debug, Clone, Copy)]
pub struct FinalizationAndCanonicity {
    /// True if the slot of the state or block is finalized.
    ///
    /// This alone DOES NOT imply that the state/block is finalized, use `self.is_finalized()`.
    pub slot_is_finalized: bool,
    /// True if the state or block is canonical at its slot.
    pub canonical: bool,
}

/// Define whether a forkchoiceUpdate needs to be checked for an override (`Yes`) or has already
/// been checked (`AlreadyApplied`). It is safe to specify `Yes` even if re-orgs are disabled.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub enum OverrideForkchoiceUpdate {
    #[default]
    Yes,
    AlreadyApplied,
}

#[derive(Debug, PartialEq)]
pub enum AttestationProcessingOutcome {
    Processed,
    EmptyAggregationBitfield,
    UnknownHeadBlock {
        beacon_block_root: Hash256,
    },
    /// The attestation is attesting to a state that is later than itself. (Viz., attesting to the
    /// future).
    AttestsToFutureBlock {
        block: Slot,
        attestation: Slot,
    },
    /// The slot is finalized, no need to import.
    FinalizedSlot {
        attestation: Slot,
        finalized: Slot,
    },
    FutureEpoch {
        attestation_epoch: Epoch,
        current_epoch: Epoch,
    },
    PastEpoch {
        attestation_epoch: Epoch,
        current_epoch: Epoch,
    },
    BadTargetEpoch,
    UnknownTargetRoot(Hash256),
    InvalidSignature,
    NoCommitteeForSlotAndIndex {
        slot: Slot,
        index: CommitteeIndex,
    },
    Invalid(AttestationValidationError),
}

/// Defines how a `BeaconState` should be "skipped" through skip-slots.
pub enum StateSkipConfig {
    /// Calculate the state root during each skip slot, producing a fully-valid `BeaconState`.
    WithStateRoots,
    /// Don't calculate the state root at each slot, instead just use the zero hash. This is orders
    /// of magnitude faster, however it produces a partially invalid state.
    ///
    /// This state is useful for operations that don't use the state roots; e.g., for calculating
    /// the shuffling.
    WithoutStateRoots,
}

pub trait BeaconChainTypes: Send + Sync + 'static {
    type HotStore: store::ItemStore;
    type ColdStore: store::ItemStore;
    type SlotClock: slot_clock::SlotClock;
    type EthSpec: types::EthSpec;
}

struct PartialBeaconBlock<E: EthSpec> {
    state: BeaconState<E>,
    slot: Slot,
    proposer_index: u64,
    parent_root: Hash256,
    randao_reveal: Signature,
    eth1_data: Eth1Data,
    graffiti: Graffiti,
    proposer_slashings: Vec<ProposerSlashingBase>,
    attester_slashings: Vec<AttesterSlashing<E>>,
    attestations: Vec<Attestation<E>>,
    deposits: Vec<Deposit>,
    voluntary_exits: Vec<SignedVoluntaryExit>,
    sync_aggregate: Option<SyncAggregate<E>>,
    prepare_payload_handle: Option<PreparePayloadHandle<E>>,
    bls_to_execution_changes: Vec<SignedBlsToExecutionChange>,
}

pub enum BlockProcessStatus<E: EthSpec> {
    /// Block is not in any pre-import cache. Block may be in the data-base or in the fork-choice.
    Unknown,
    /// Block is currently processing but not yet validated.
    NotValidated(Arc<SignedBeaconBlock<E>>, BlockImportSource),
    /// Block is fully valid, but not yet imported. It's cached in the da_checker while awaiting
    /// missing block components.
    ExecutionValidated(Arc<SignedBeaconBlock<E>>),
}

pub type LightClientProducerEvent<T> = (Hash256, Slot, SyncAggregate<T>);

pub type BeaconForkChoice<T> = ForkChoice<
    BeaconForkChoiceStore<
        <T as BeaconChainTypes>::EthSpec,
        <T as BeaconChainTypes>::HotStore,
        <T as BeaconChainTypes>::ColdStore,
    >,
    <T as BeaconChainTypes>::EthSpec,
>;

pub type BeaconStore<T> = Arc<
    HotColdDB<
        <T as BeaconChainTypes>::EthSpec,
        <T as BeaconChainTypes>::HotStore,
        <T as BeaconChainTypes>::ColdStore,
    >,
>;

/// Represents the "Beacon Chain" component of Ethereum 2.0. Allows import of blocks and block
/// operations and chooses a canonical head.
pub struct BeaconChain<T: BeaconChainTypes> {
    pub spec: Arc<ChainSpec>,
    /// Configuration for `BeaconChain` runtime behaviour.
    pub config: ChainConfig,
    pub(crate) pq_provers: Option<crate::pq::Provers<T::EthSpec>>,
    pub(crate) pq_measurement: Arc<crate::pq::measurement::Measurement<T::EthSpec>>,
    pub(crate) pq_observer_merge: Option<Arc<crate::pq::observer_merge::ObserverMerge<T::EthSpec>>>,
    pub(crate) pq_signatures: Mutex<crate::pq::signature_pool::SignaturePool>,
    pub(crate) pq_proposer_preferences:
        Mutex<HashMap<(Slot, Hash256), Arc<SignedProposerPreferencesPq>>>,
    /// Persistent storage for blocks, states, etc. Typically an on-disk store, such as LevelDB.
    pub store: BeaconStore<T>,
    /// Used for spawning async and blocking tasks.
    pub task_executor: TaskExecutor,
    /// Database migrator for running background maintenance on the store.
    pub store_migrator: BackgroundMigrator<T::EthSpec, T::HotStore, T::ColdStore>,
    /// Reports the current slot, typically based upon the system clock.
    pub slot_clock: T::SlotClock,
    /// Stores all operations (e.g., `Attestation`, `Deposit`, etc) that are candidates for
    /// inclusion in a block.
    pub op_pool: OperationPool<T::EthSpec>,
    /// A pool of attestations dedicated to the "naive aggregation strategy" defined in the eth2
    /// specs.
    ///
    /// This pool accepts `Attestation` objects that only have one aggregation bit set and provides
    /// a method to get an aggregated `Attestation` for some `AttestationData`.
    pub naive_aggregation_pool: RwLock<NaiveAggregationPool<AggregatedAttestationMap<T::EthSpec>>>,
    /// A pool of `SyncCommitteeContribution` dedicated to the "naive aggregation strategy" defined in the eth2
    /// specs.
    ///
    /// This pool accepts `SyncCommitteeContribution` objects that only have one aggregation bit set and provides
    /// a method to get an aggregated `SyncCommitteeContribution` for some `SyncCommitteeContributionData`.
    pub naive_sync_aggregation_pool:
        RwLock<NaiveAggregationPool<SyncContributionAggregateMap<T::EthSpec>>>,
    /// Contains a store of attestations which have been observed by the beacon chain.
    pub(crate) observed_attestations: RwLock<ObservedAggregateAttestations<T::EthSpec>>,
    /// Contains a store of sync contributions which have been observed by the beacon chain.
    pub(crate) observed_sync_contributions: RwLock<ObservedSyncContributions<T::EthSpec>>,
    /// Maintains a record of which validators have been seen to publish gossip attestations in
    /// recent epochs.
    pub observed_gossip_attesters: RwLock<ObservedAttesters<T::EthSpec>>,
    /// Maintains a record of which validators have been seen to have attestations included in
    /// blocks in recent epochs.
    pub observed_block_attesters: RwLock<ObservedAttesters<T::EthSpec>>,
    /// Maintains a record of which validators have been seen sending sync messages in recent epochs.
    pub(crate) observed_sync_contributors: RwLock<ObservedSyncContributors<T::EthSpec>>,
    /// Maintains a record of which validators have been seen to create `SignedAggregateAndProofs`
    /// in recent epochs.
    pub observed_aggregators: RwLock<ObservedAggregators<T::EthSpec>>,
    /// Maintains a record of which validators have been seen to create `SignedContributionAndProofs`
    /// in recent epochs.
    pub(crate) observed_sync_aggregators: RwLock<ObservedSyncAggregators<T::EthSpec>>,
    /// Maintains a record of which validators have sent payload attestation messages
    /// in recent slots.
    pub(crate) observed_payload_attesters: RwLock<ObservedPayloadAttesters<T::EthSpec>>,
    /// Maintains a record of which validators have proposed blocks for each slot.
    pub observed_block_producers: RwLock<ObservedBlockProducers<T::EthSpec>>,
    /// Maintains a record of column sidecars seen over the gossip network.
    pub observed_column_sidecars:
        RwLock<ObservedDataSidecars<DataColumnSidecar<T::EthSpec>, T::EthSpec>>,
    /// Maintains a record of slashable message seen over the gossip network or RPC.
    pub observed_slashable: RwLock<ObservedSlashable<T::EthSpec>>,
    /// Maintains a record of execution proofs seen over the gossip network.
    pub observed_execution_proofs: RwLock<ObservedExecutionProofs>,
    /// Maintains the gas limit of execution payloads seen through gossip or trusted imports.
    pub observed_execution_payloads: ObservedExecutionPayloads,
    /// Cache of pending execution payload envelopes for local block building.
    /// Envelopes are stored here during block production and eventually published.
    pub pending_payload_envelopes: RwLock<PendingPayloadEnvelopes<T::EthSpec>>,
    /// Inclusion lists received over gossip for recent slots.
    pub inclusion_list_store: RwLock<InclusionListStore<T::EthSpec>>,
    /// Maintains a record of which validators have submitted voluntary exits.
    pub observed_voluntary_exits: Mutex<ObservedOperations<SignedVoluntaryExit, T::EthSpec>>,
    /// Maintains a record of which validators we've seen proposer slashings for.
    pub observed_proposer_slashings: Mutex<ObservedOperations<ProposerSlashingBase, T::EthSpec>>,
    /// Maintains a record of which validators we've seen attester slashings for.
    pub observed_attester_slashings:
        Mutex<ObservedOperations<AttesterSlashing<T::EthSpec>, T::EthSpec>>,
    /// Maintains a record of which validators we've seen BLS to execution changes for.
    pub observed_bls_to_execution_changes:
        Mutex<ObservedOperations<SignedBlsToExecutionChange, T::EthSpec>>,
    /// Interfaces with the execution client.
    pub execution_layer: Option<ExecutionLayer<T::EthSpec>>,
    /// Client for the EIP-8025 proof engine, if one is configured.
    pub proof_engine: Option<Arc<ProofEngine>>,
    /// Orchestrates direct builder bid requests, preference submissions and, when enabled, bid
    /// streams over the Gloas Builder API. Present only when the Gloas fork is scheduled.
    pub builders: Option<Arc<Builders<T::EthSpec>>>,
    /// Stores information about the canonical head and finalized/justified checkpoints of the
    /// chain. Also contains the fork choice struct, for computing the canonical head.
    pub canonical_head: CanonicalHead<T>,
    /// The root of the genesis block.
    pub genesis_block_root: Hash256,
    /// The root of the genesis state.
    pub genesis_state_root: Hash256,
    /// The root of the list of genesis validators, used during syncing.
    pub genesis_validators_root: Hash256,
    /// Transmitter used to indicate that slot-start fork choice has completed running.
    pub fork_choice_signal_tx: Option<ForkChoiceSignalTx>,
    /// Receiver used by block production to wait on slot-start fork choice.
    pub fork_choice_signal_rx: Option<ForkChoiceSignalRx>,
    /// The genesis time of this `BeaconChain` (seconds since UNIX epoch).
    pub genesis_time: u64,
    /// A handler for events generated by the beacon chain. This is only initialized when the
    /// HTTP server is enabled.
    pub event_handler: Option<ServerSentEventHandler<T::EthSpec>>,
    /// Caches the attester shuffling for a given epoch and shuffling key root.
    pub shuffling_cache: RwLock<ShufflingCache<T::EthSpec>>,
    /// Caches the beacon block proposer shuffling for a given epoch and shuffling key root.
    pub beacon_proposer_cache: Arc<Mutex<BeaconProposerCache>>,
    /// Caches a map of `validator_index -> validator_pubkey`.
    pub(crate) validator_pubkey_cache: RwLock<ValidatorPubkeyCache<T>>,
    /// A cache used when producing attestations whilst the head block is still being imported.
    pub early_attester_cache: EarlyAttesterCache<T::EthSpec>,
    /// A cache used to keep track of various block timings.
    pub block_times_cache: Arc<RwLock<BlockTimesCache>>,
    /// A cache used to keep track of various envelope timings.
    pub envelope_times_cache: Arc<RwLock<EnvelopeTimesCache>>,
    /// A cache used to track pre-finalization block roots for quick rejection.
    pub pre_finalization_block_cache: PreFinalizationBlockCache,
    /// A cache used to store gossip verified payload bids.
    pub gossip_verified_payload_bid_cache: GossipVerifiedPayloadBidCache<T::EthSpec>,
    /// The post-Gloas builder circuit breaker: skip rules over missed payloads plus builder bans.
    pub circuit_breaker: CircuitBreaker,
    /// A cache used to store gossip verified proposer preferences.
    pub gossip_verified_proposer_preferences_cache: GossipVerifiedProposerPreferenceCache,
    /// A cache used to track the already seen verified payload envelopes.
    pub observed_payload_envelopes: ObservedPayloadEnvelopes,
    /// A cache used to produce light_client server messages
    pub light_client_server_cache: LightClientServerCache<T>,
    /// Sender to signal the light_client server to produce new updates
    pub light_client_server_tx: Option<Sender<LightClientProducerEvent<T::EthSpec>>>,
    /// Sender given to tasks, so that if they encounter a state in which execution cannot
    /// continue they can request that everything shuts down.
    pub shutdown_sender: Sender<ShutdownReason>,
    /// Arbitrary bytes included in the blocks.
    pub(crate) graffiti_calculator: GraffitiCalculator<T>,
    /// Optional slasher.
    pub slasher: Option<Arc<Slasher<T::EthSpec>>>,
    /// Provides monitoring of a set of explicitly defined validators.
    pub validator_monitor: RwLock<ValidatorMonitor<T::EthSpec>>,
    /// The slot at which blocks are downloaded back to.
    pub genesis_backfill_slot: Slot,
    /// Contains all the information the node requires to calculate which columns to custody
    pub custody_context: Arc<CustodyContext<T>>,
    /// Provides KZG verification and temporary storage for pre-Gloas blocks and blobs.
    pub data_availability_checker: Arc<DataAvailabilityChecker<T>>,
    /// Provides KZG verification and temporary storage for post-Gloas payload envelopes.
    pub pending_payload_cache: Arc<PendingPayloadCache<T>>,
    /// The KZG trusted setup used by this chain.
    pub kzg: Arc<Kzg>,
    /// Pre-verifies pending deposit signatures ahead of the Gloas fork transition.
    /// Only present when gloas is scheduled and the chain had not yet transitioned to gloas
    /// at startup, so nodes started post-fork skip the cache's allocation entirely.
    pub builder_onboarding_cache: Option<Arc<OnboardBuildersCache>>,
    /// RNG instance used by the chain. Currently used for shuffling column sidecars in block publishing.
    pub rng: Arc<Mutex<Box<dyn RngCore + Send>>>,
}

pub enum BeaconBlockResponseWrapper<E: EthSpec> {
    Full(BeaconBlockResponse<E, FullPayload<E>>),
    Blinded(BeaconBlockResponse<E, BlindedPayload<E>>),
}

impl<E: EthSpec> BeaconBlockResponseWrapper<E> {
    pub fn fork_name(&self, spec: &ChainSpec) -> Result<ForkName, InconsistentFork> {
        Ok(match self {
            BeaconBlockResponseWrapper::Full(resp) => resp.block.to_ref().fork_name(spec)?,
            BeaconBlockResponseWrapper::Blinded(resp) => resp.block.to_ref().fork_name(spec)?,
        })
    }

    pub fn execution_payload_value(&self) -> Uint256 {
        match self {
            BeaconBlockResponseWrapper::Full(resp) => resp.execution_payload_value,
            BeaconBlockResponseWrapper::Blinded(resp) => resp.execution_payload_value,
        }
    }

    pub fn consensus_block_value_gwei(&self) -> u64 {
        match self {
            BeaconBlockResponseWrapper::Full(resp) => resp.consensus_block_value,
            BeaconBlockResponseWrapper::Blinded(resp) => resp.consensus_block_value,
        }
    }

    pub fn consensus_block_value_wei(&self) -> Uint256 {
        Uint256::from(self.consensus_block_value_gwei()) * Uint256::from(1_000_000_000)
    }

    pub fn is_blinded(&self) -> bool {
        matches!(self, BeaconBlockResponseWrapper::Blinded(_))
    }
}

fn gloas_parent_payload_status(
    parent_bid_block_hash: Option<ExecutionBlockHash>,
    head_hash: Option<ExecutionBlockHash>,
) -> Option<fork_choice::PayloadStatus> {
    parent_bid_block_hash.map(|block_hash| {
        if block_hash != ExecutionBlockHash::default() && head_hash == Some(block_hash) {
            fork_choice::PayloadStatus::Full
        } else {
            fork_choice::PayloadStatus::Empty
        }
    })
}

/// The components produced when the local beacon node creates a new block to extend the chain
pub struct BeaconBlockResponse<E: EthSpec, Payload: AbstractExecPayload<E>> {
    /// The newly produced beacon block
    pub block: BeaconBlock<E, Payload>,
    /// The post-state after applying the new block
    pub state: BeaconState<E>,
    /// The Blobs / Proofs associated with the new block
    pub blob_items: Option<(KzgProofs<E>, BlobsList<E>)>,
    /// The execution layer reward for the block
    pub execution_payload_value: Uint256,
    /// The consensus layer reward to the proposer
    pub consensus_block_value: u64,
}

impl FinalizationAndCanonicity {
    pub fn is_finalized(self) -> bool {
        self.slot_is_finalized && self.canonical
    }
}

type ProcessedPartialColumnStatus<E> =
    Option<(AvailabilityProcessingStatus, PartialMergeResult<E>)>;

impl<T: BeaconChainTypes> BeaconChain<T> {
    /// Checks if a block is finalized.
    /// The finalization check is done with the block slot. The block root is used to verify that
    /// the finalized slot is in the canonical chain.
    pub fn is_finalized_block(
        &self,
        block_root: &Hash256,
        block_slot: Slot,
    ) -> Result<bool, Error> {
        let finalized_slot = self
            .canonical_head
            .cached_head()
            .finalized_checkpoint()
            .epoch
            .start_slot(T::EthSpec::slots_per_epoch());
        let is_canonical = self
            .block_root_at_slot(block_slot, WhenSlotSkipped::None)?
            .is_some_and(|canonical_root| block_root == &canonical_root);
        Ok(block_slot <= finalized_slot && is_canonical)
    }

    /// Checks if a state is finalized.
    /// The finalization check is done with the slot. The state root is used to verify that
    /// the finalized state is in the canonical chain.
    pub fn is_finalized_state(
        &self,
        state_root: &Hash256,
        state_slot: Slot,
    ) -> Result<bool, Error> {
        self.state_finalization_and_canonicity(state_root, state_slot)
            .map(FinalizationAndCanonicity::is_finalized)
    }

    /// Fetch the finalization and canonicity status of the state with `state_root`.
    pub fn state_finalization_and_canonicity(
        &self,
        state_root: &Hash256,
        state_slot: Slot,
    ) -> Result<FinalizationAndCanonicity, Error> {
        let finalized_slot = self
            .canonical_head
            .cached_head()
            .finalized_checkpoint()
            .epoch
            .start_slot(T::EthSpec::slots_per_epoch());
        let slot_is_finalized = state_slot <= finalized_slot;
        let canonical = self
            .state_root_at_slot(state_slot)?
            .is_some_and(|canonical_root| state_root == &canonical_root);
        Ok(FinalizationAndCanonicity {
            slot_is_finalized,
            canonical,
        })
    }

    /// Return a database operation for writing the `PersistedBeaconChain` to disk.
    ///
    /// These days the `PersistedBeaconChain` is only used to store the genesis block root, so it
    /// should only ever be written once at startup. It used to be written more frequently, but
    /// this is no longer necessary.
    pub fn persist_head_in_batch_standalone(genesis_block_root: Hash256) -> KeyValueStoreOp {
        PersistedBeaconChain { genesis_block_root }.as_kv_store_op(BEACON_CHAIN_DB_KEY)
    }

    /// Load fork choice from disk, returning `None` if it isn't found.
    pub fn load_fork_choice(
        store: BeaconStore<T>,
        reset_payload_statuses: ResetPayloadStatuses,
        spec: &ChainSpec,
    ) -> Result<Option<BeaconForkChoice<T>>, Error> {
        let Some(persisted_fork_choice_bytes) = store
            .hot_db
            .get_bytes(DBColumn::ForkChoice, FORK_CHOICE_DB_KEY.as_slice())?
        else {
            return Ok(None);
        };

        let persisted_fork_choice =
            PersistedForkChoice::from_bytes(&persisted_fork_choice_bytes, store.get_config())?;
        let fc_store =
            BeaconForkChoiceStore::from_persisted(persisted_fork_choice.fork_choice_store, store)?;

        Ok(Some(ForkChoice::from_persisted(
            persisted_fork_choice.fork_choice,
            reset_payload_statuses,
            fc_store,
            spec,
        )?))
    }

    /// Persists `self.op_pool` to disk.
    ///
    /// ## Notes
    ///
    /// This operation is typically slow and causes a lot of allocations. It should be used
    /// sparingly.
    pub fn persist_op_pool(&self) -> Result<(), Error> {
        let _timer = metrics::start_timer(&metrics::PERSIST_OP_POOL);

        self.store.put_item(
            &OP_POOL_DB_KEY,
            &PersistedOperationPool::from_operation_pool(&self.op_pool),
        )?;

        Ok(())
    }

    /// Persists the custody information to disk.
    pub fn persist_custody_context(&self) -> Result<(), Error> {
        if !self.spec.is_peer_das_scheduled() {
            return Ok(());
        }

        let custody_context: CustodyContextSsz = self.custody_context.as_ref().into();

        // Pattern match to avoid accidentally missing fields and to ignore deprecated fields.
        let CustodyContextSsz {
            validator_custody_at_head,
            epoch_validator_custody_requirements,
            persisted_is_supernode: _,
        } = &custody_context;
        debug!(
            validator_custody_at_head,
            ?epoch_validator_custody_requirements,
            "Persisting custody context to store"
        );

        persist_custody_context::<T::EthSpec, T::HotStore, T::ColdStore>(
            self.store.clone(),
            custody_context,
        )?;

        Ok(())
    }

    /// Returns the slot _right now_ according to `self.slot_clock`. Returns `Err` if the slot is
    /// unavailable.
    ///
    /// The slot might be unavailable due to an error with the system clock, or if the present time
    /// is before genesis (i.e., a negative slot).
    pub fn slot(&self) -> Result<Slot, Error> {
        self.slot_clock.now().ok_or(Error::UnableToReadSlot)
    }

    /// Returns the epoch _right now_ according to `self.slot_clock`. Returns `Err` if the epoch is
    /// unavailable.
    ///
    /// The epoch might be unavailable due to an error with the system clock, or if the present time
    /// is before genesis (i.e., a negative epoch).
    pub fn epoch(&self) -> Result<Epoch, Error> {
        self.slot()
            .map(|slot| slot.epoch(T::EthSpec::slots_per_epoch()))
    }

    /// Iterates across all `(block_root, slot)` pairs from `start_slot`
    /// to the head of the chain (inclusive).
    ///
    /// ## Notes
    ///
    /// - `slot` always increases by `1`.
    /// - Skipped slots contain the root of the closest prior
    ///   non-skipped slot (identical to the way they are stored in `state.block_roots`).
    /// - Iterator returns `(Hash256, Slot)`.
    ///
    /// Will return a `BlockOutOfRange` error if the requested start slot is before the period of
    /// history for which we have blocks stored. See `get_oldest_block_slot`.
    pub fn forwards_iter_block_roots(
        &self,
        start_slot: Slot,
    ) -> Result<impl Iterator<Item = Result<(Hash256, Slot), Error>> + '_, Error> {
        let oldest_block_slot = self.store.get_oldest_block_slot();
        if start_slot < oldest_block_slot {
            return Err(Error::HistoricalBlockOutOfRange {
                slot: start_slot,
                oldest_block_slot,
            });
        }

        let local_head = self.head_snapshot();

        let iter = self.store.forwards_block_roots_iterator(
            start_slot,
            local_head.beacon_state.clone(),
            local_head.beacon_block_root,
        )?;

        Ok(iter.map(|result| result.map_err(Into::into)))
    }

    /// Even more efficient variant of `forwards_iter_block_roots` that will avoid cloning the head
    /// state if it isn't required for the requested range of blocks.
    /// The range [start_slot, end_slot] is inclusive (ie `start_slot <= end_slot`)
    pub fn forwards_iter_block_roots_until(
        &self,
        start_slot: Slot,
        end_slot: Slot,
    ) -> Result<impl Iterator<Item = Result<(Hash256, Slot), Error>> + '_, Error> {
        let oldest_block_slot = self.store.get_oldest_block_slot();
        if start_slot < oldest_block_slot {
            return Err(Error::HistoricalBlockOutOfRange {
                slot: start_slot,
                oldest_block_slot,
            });
        }

        self.with_head(move |head| {
            let iter =
                self.store
                    .forwards_block_roots_iterator_until(start_slot, end_slot, || {
                        Ok((head.beacon_state.clone(), head.beacon_block_root))
                    })?;
            Ok(iter
                .map(|result| result.map_err(Into::into))
                .take_while(move |result| {
                    result.as_ref().map_or(true, |(_, slot)| *slot <= end_slot)
                }))
        })
    }

    /// Traverse backwards from `block_root` to find the block roots of its ancestors.
    ///
    /// ## Notes
    ///
    /// - `slot` always decreases by `1`.
    /// - Skipped slots contain the root of the closest prior
    ///   non-skipped slot (identical to the way they are stored in `state.block_roots`) .
    /// - Iterator returns `(Hash256, Slot)`.
    /// - The provided `block_root` is included as the first item in the iterator.
    pub fn rev_iter_block_roots_from(
        &self,
        block_root: Hash256,
    ) -> Result<impl Iterator<Item = Result<(Hash256, Slot), Error>> + '_, Error> {
        let block = self
            .get_blinded_block(&block_root)?
            .ok_or(Error::MissingBeaconBlock(block_root))?;
        // This method is only used in tests, so we may as well cache states to make CI go brr.
        // TODO(release-v7) move this method out of beacon chain and into `store_tests`` or something equivalent.
        let state = self
            .get_state(&block.state_root(), Some(block.slot()), true)?
            .ok_or_else(|| Error::MissingBeaconState(block.state_root()))?;
        let iter = BlockRootsIterator::owned(&self.store, state);
        Ok(std::iter::once(Ok((block_root, block.slot())))
            .chain(iter)
            .map(|result| result.map_err(|e| e.into())))
    }

    /// Iterates backwards across all `(state_root, slot)` pairs starting from
    /// an arbitrary `BeaconState` to the earliest reachable ancestor (may or may not be genesis).
    ///
    /// ## Notes
    ///
    /// - `slot` always decreases by `1`.
    /// - Iterator returns `(Hash256, Slot)`.
    /// - As this iterator starts at the `head` of the chain (viz., the best block), the first slot
    ///   returned may be earlier than the wall-clock slot.
    pub fn rev_iter_state_roots_from<'a>(
        &'a self,
        state_root: Hash256,
        state: &'a BeaconState<T::EthSpec>,
    ) -> impl Iterator<Item = Result<(Hash256, Slot), Error>> + 'a {
        std::iter::once(Ok((state_root, state.slot())))
            .chain(StateRootsIterator::new(&self.store, state))
            .map(|result| result.map_err(Into::into))
    }

    /// Iterates across all `(state_root, slot)` pairs from `start_slot`
    /// to the head of the chain (inclusive).
    ///
    /// ## Notes
    ///
    /// - `slot` always increases by `1`.
    /// - Iterator returns `(Hash256, Slot)`.
    pub fn forwards_iter_state_roots(
        &self,
        start_slot: Slot,
    ) -> Result<impl Iterator<Item = Result<(Hash256, Slot), Error>> + '_, Error> {
        let local_head = self.head_snapshot();

        let iter = self.store.forwards_state_roots_iterator(
            start_slot,
            local_head.beacon_state_root(),
            local_head.beacon_state.clone(),
        )?;

        Ok(iter.map(|result| result.map_err(Into::into)))
    }

    /// Super-efficient forwards state roots iterator that avoids cloning the head if the state
    /// roots lie entirely within the freezer database.
    ///
    /// The iterator returned will include roots for `start_slot..=end_slot`, i.e.  it
    /// is endpoint inclusive.
    pub fn forwards_iter_state_roots_until(
        &self,
        start_slot: Slot,
        end_slot: Slot,
    ) -> Result<impl Iterator<Item = Result<(Hash256, Slot), Error>> + '_, Error> {
        self.with_head(move |head| {
            let iter =
                self.store
                    .forwards_state_roots_iterator_until(start_slot, end_slot, || {
                        Ok((head.beacon_state.clone(), head.beacon_state_root()))
                    })?;
            Ok(iter
                .map(|result| result.map_err(Into::into))
                .take_while(move |result| {
                    result.as_ref().map_or(true, |(_, slot)| *slot <= end_slot)
                }))
        })
    }

    /// Returns the block at the given slot, if any. Only returns blocks in the canonical chain.
    ///
    /// Use the `skips` parameter to define the behaviour when `request_slot` is a skipped slot.
    ///
    /// ## Errors
    ///
    /// May return a database error.
    pub fn block_at_slot(
        &self,
        request_slot: Slot,
        skips: WhenSlotSkipped,
    ) -> Result<Option<SignedBlindedBeaconBlock<T::EthSpec>>, Error> {
        let root = self.block_root_at_slot(request_slot, skips)?;

        if let Some(block_root) = root {
            Ok(self.store.get_blinded_block(&block_root)?)
        } else {
            Ok(None)
        }
    }

    /// Returns the state root at the given slot, if any. Only returns state roots in the canonical chain.
    ///
    /// ## Errors
    ///
    /// May return a database error.
    pub fn state_root_at_slot(&self, request_slot: Slot) -> Result<Option<Hash256>, Error> {
        if request_slot == self.spec.genesis_slot {
            return Ok(Some(self.genesis_state_root));
        } else if request_slot > self.slot()? {
            return Ok(None);
        }

        // Check limits w.r.t historic state bounds.
        let (historic_lower_limit, historic_upper_limit) = self.store.get_historic_state_limits();
        if request_slot > historic_lower_limit && request_slot < historic_upper_limit {
            return Ok(None);
        }

        // Fast-path for the split slot (which usually corresponds to the finalized slot).
        let split = self.store.get_split_info();
        if request_slot == split.slot {
            return Ok(Some(split.state_root));
        }

        // Try an optimized path of reading the root directly from the head state.
        let fast_lookup: Option<Hash256> = self.with_head(|head| {
            if head.beacon_block.slot() <= request_slot {
                // Return the head state root if all slots between the request and the head are skipped.
                Ok(Some(head.beacon_state_root()))
            } else if let Ok(root) = head.beacon_state.get_state_root(request_slot) {
                // Return the root if it's easily accessible from the head state.
                Ok(Some(*root))
            } else {
                // Fast lookup is not possible.
                Ok::<_, Error>(None)
            }
        })?;

        if let Some(root) = fast_lookup {
            return Ok(Some(root));
        }

        process_results(
            self.forwards_iter_state_roots_until(request_slot, request_slot)?,
            |mut iter| {
                if let Some((root, slot)) = iter.next() {
                    if slot == request_slot {
                        Ok(Some(root))
                    } else {
                        // Sanity check.
                        Err(Error::InconsistentForwardsIter { request_slot, slot })
                    }
                } else {
                    Ok(None)
                }
            },
        )?
    }

    /// Returns the block root at the given slot, if any. Only returns roots in the canonical chain.
    ///
    /// ## Notes
    ///
    /// - Use the `skips` parameter to define the behaviour when `request_slot` is a skipped slot.
    /// - Returns `Ok(None)` for any slot higher than the current wall-clock slot, or less than
    ///   the oldest known block slot.
    pub fn block_root_at_slot(
        &self,
        request_slot: Slot,
        skips: WhenSlotSkipped,
    ) -> Result<Option<Hash256>, Error> {
        match skips {
            WhenSlotSkipped::None => self.block_root_at_slot_skips_none(request_slot),
            WhenSlotSkipped::Prev => self.block_root_at_slot_skips_prev(request_slot),
        }
        .or_else(|e| match e {
            Error::HistoricalBlockOutOfRange { .. } => Ok(None),
            e => Err(e),
        })
    }

    /// Returns the block root at the given slot, if any. Only returns roots in the canonical chain.
    ///
    /// ## Notes
    ///
    /// - Returns `Ok(None)` if the given `Slot` was skipped.
    /// - Returns `Ok(None)` for any slot higher than the current wall-clock slot.
    ///
    /// ## Errors
    ///
    /// May return a database error.
    fn block_root_at_slot_skips_none(&self, request_slot: Slot) -> Result<Option<Hash256>, Error> {
        if request_slot == self.spec.genesis_slot {
            return Ok(Some(self.genesis_block_root));
        } else if request_slot > self.slot()? {
            return Ok(None);
        }

        let prev_slot = request_slot.saturating_sub(1_u64);

        // Try an optimized path of reading the root directly from the head state.
        let fast_lookup: Option<Option<Hash256>> = self.with_head(|head| {
            let state = &head.beacon_state;

            // Try find the root for the `request_slot`.
            let request_root_opt = match state.slot().cmp(&request_slot) {
                // It's always a skip slot if the head is less than the request slot, return early.
                Ordering::Less => return Ok(Some(None)),
                // The request slot is the head slot.
                Ordering::Equal => Some(head.beacon_block_root),
                // Try find the request slot in the state.
                Ordering::Greater => state.get_block_root(request_slot).ok().copied(),
            };

            if let Some(request_root) = request_root_opt
                && let Ok(prev_root) = state.get_block_root(prev_slot)
            {
                return Ok(Some((*prev_root != request_root).then_some(request_root)));
            }

            // Fast lookup is not possible.
            Ok::<_, Error>(None)
        })?;
        if let Some(root_opt) = fast_lookup {
            return Ok(root_opt);
        }

        // Do not try to access the previous slot if it's older than the oldest block root
        // stored in the database. Instead, load just the block root at `oldest_block_slot`,
        // under the assumption that the `oldest_block_slot` *is not* a skipped slot (should be
        // true because it is set by the oldest *block*).
        if request_slot == self.store.get_anchor_info().oldest_block_slot {
            return self.block_root_at_slot_skips_prev(request_slot);
        }

        if let Some(((prev_root, _), (curr_root, curr_slot))) = process_results(
            self.forwards_iter_block_roots_until(prev_slot, request_slot)?,
            |iter| iter.tuple_windows().next(),
        )? {
            // Sanity check.
            if curr_slot != request_slot {
                return Err(Error::InconsistentForwardsIter {
                    request_slot,
                    slot: curr_slot,
                });
            }
            Ok((curr_root != prev_root).then_some(curr_root))
        } else {
            Ok(None)
        }
    }

    /// Returns the block root at the given slot, if any. Only returns roots in the canonical chain.
    ///
    /// ## Notes
    ///
    /// - Returns the root at the previous non-skipped slot if the given `Slot` was skipped.
    /// - Returns `Ok(None)` for any slot higher than the current wall-clock slot.
    ///
    /// ## Errors
    ///
    /// May return a database error.
    fn block_root_at_slot_skips_prev(&self, request_slot: Slot) -> Result<Option<Hash256>, Error> {
        if request_slot == self.spec.genesis_slot {
            return Ok(Some(self.genesis_block_root));
        } else if request_slot > self.slot()? {
            return Ok(None);
        }

        // Try an optimized path of reading the root directly from the head state.
        let fast_lookup: Option<Hash256> = self.with_head(|head| {
            if head.beacon_block.slot() <= request_slot {
                // Return the head root if all slots between the request and the head are skipped.
                Ok(Some(head.beacon_block_root))
            } else if let Ok(root) = head.beacon_state.get_block_root(request_slot) {
                // Return the root if it's easily accessible from the head state.
                Ok(Some(*root))
            } else {
                // Fast lookup is not possible.
                Ok::<_, Error>(None)
            }
        })?;
        if let Some(root) = fast_lookup {
            return Ok(Some(root));
        }

        process_results(
            self.forwards_iter_block_roots_until(request_slot, request_slot)?,
            |mut iter| {
                if let Some((root, slot)) = iter.next() {
                    if slot == request_slot {
                        Ok(Some(root))
                    } else {
                        // Sanity check.
                        Err(Error::InconsistentForwardsIter { request_slot, slot })
                    }
                } else {
                    Ok(None)
                }
            },
        )?
    }

    /// Returns the block at the given root, if any.
    ///
    /// Will also check the early attester cache for the block. Because of this, there's no
    /// guarantee that a block returned from this function has a `BeaconState` available in
    /// `self.store`. The expected use for this function is *only* for returning blocks requested
    /// from P2P peers.
    ///
    /// ## Errors
    ///
    /// May return a database error.
    #[allow(clippy::type_complexity)]
    pub fn get_blocks_checking_caches(
        self: &Arc<Self>,
        block_roots: Vec<Hash256>,
    ) -> Result<
        impl Stream<
            Item = (
                Hash256,
                Arc<Result<Option<Arc<SignedBeaconBlock<T::EthSpec>>>, Error>>,
            ),
        >,
        Error,
    > {
        Ok(BeaconBlockStreamer::<T>::new(self, CheckCaches::Yes)?.launch_stream(block_roots))
    }

    #[allow(clippy::type_complexity)]
    pub fn get_blocks(
        self: &Arc<Self>,
        block_roots: Vec<Hash256>,
    ) -> Result<
        impl Stream<
            Item = (
                Hash256,
                Arc<Result<Option<Arc<SignedBeaconBlock<T::EthSpec>>>, Error>>,
            ),
        >,
        Error,
    > {
        Ok(BeaconBlockStreamer::<T>::new(self, CheckCaches::No)?.launch_stream(block_roots))
    }

    pub fn get_blobs_checking_early_attester_cache(
        &self,
        block_root: &Hash256,
    ) -> Result<BlobSidecarListFromRoot<T::EthSpec>, Error> {
        self.early_attester_cache
            .get_blobs(*block_root)
            .map(Into::into)
            .map_or_else(|| self.get_blobs(block_root), Ok)
    }

    #[cfg(not(test))]
    #[allow(clippy::type_complexity)]
    pub fn get_payload_envelopes(
        self: &Arc<Self>,
        block_roots: Vec<Hash256>,
        request_source: EnvelopeRequestSource,
    ) -> impl Stream<
        Item = (
            Hash256,
            Arc<Result<Option<Arc<types::SignedExecutionPayloadEnvelope<T::EthSpec>>>, Error>>,
        ),
    > {
        launch_payload_envelope_stream(self.clone(), block_roots, request_source)
    }

    pub fn get_data_columns_checking_all_caches(
        &self,
        block_root: Hash256,
        indices: &[ColumnIndex],
    ) -> Result<DataColumnSidecarList<T::EthSpec>, Error> {
        let all_cached_columns_opt = self
            .data_availability_checker
            .get_data_columns(block_root)
            .or_else(|| self.pending_payload_cache.get_data_columns(block_root))
            .or_else(|| self.early_attester_cache.get_data_columns(block_root));

        if let Some(mut all_cached_columns) = all_cached_columns_opt {
            all_cached_columns.retain(|col| indices.contains(col.index()));
            Ok(all_cached_columns)
        } else if let Some(block) = self.get_blinded_block(&block_root)? {
            indices
                .iter()
                .filter_map(|index| {
                    self.get_data_column(&block_root, index, block.fork_name_unchecked())
                        .transpose()
                })
                .collect::<Result<_, _>>()
        } else {
            Ok(vec![])
        }
    }

    pub fn cached_data_column_indexes(
        &self,
        block_root: &Hash256,
        block_epoch: Epoch,
    ) -> Option<Vec<ColumnIndex>> {
        if self.spec.fork_name_at_epoch(block_epoch).gloas_enabled() {
            self.pending_payload_cache
                .cached_data_column_indexes(block_root)
        } else {
            self.data_availability_checker
                .cached_data_column_indexes(block_root)
        }
    }

    /// Returns the block at the given root, if any.
    ///
    /// ## Errors
    ///
    /// May return a database error.
    pub async fn get_block(
        &self,
        block_root: &Hash256,
    ) -> Result<Option<SignedBeaconBlock<T::EthSpec>>, Error> {
        // Load block from database, returning immediately if we have the full block w payload
        // stored.
        let blinded_block = match self.store.try_get_full_block(block_root)? {
            Some(DatabaseBlock::Full(block)) => return Ok(Some(block)),
            Some(DatabaseBlock::Blinded(block)) => block,
            None => return Ok(None),
        };
        let fork = blinded_block.fork_name(&self.spec)?;

        // If we only have a blinded block, load the execution payload from the EL.
        let block_message = blinded_block.message();
        let execution_payload_header = block_message
            .execution_payload()
            .map_err(|_| Error::BlockVariantLacksExecutionPayload(*block_root))?
            .to_execution_payload_header();

        let exec_block_hash = execution_payload_header.block_hash();

        let execution_payload = self
            .execution_layer
            .as_ref()
            .ok_or(Error::ExecutionLayerMissing)?
            .get_payload_for_header(&execution_payload_header, fork)
            .await
            .map_err(|e| {
                Error::ExecutionLayerErrorPayloadReconstruction(exec_block_hash, Box::new(e))
            })?
            .ok_or(Error::BlockHashMissingFromExecutionLayer(exec_block_hash))?;

        // Verify payload integrity.
        let header_from_payload = ExecutionPayloadHeader::from(execution_payload.to_ref());
        if header_from_payload != execution_payload_header {
            for txn in execution_payload.transactions() {
                debug!(
                    bytes = format!("0x{}", hex::encode(txn)),
                    "Reconstructed txn"
                );
            }

            return Err(Error::InconsistentPayloadReconstructed {
                slot: blinded_block.slot(),
                exec_block_hash,
                canonical_transactions_root: execution_payload_header.transactions_root(),
                reconstructed_transactions_root: header_from_payload.transactions_root(),
            });
        }

        // Add the payload to the block to form a full block.
        blinded_block
            .try_into_full_block(Some(execution_payload))
            .ok_or(Error::AddPayloadLogicError)
            .map(Some)
    }

    /// Returns the blobs at the given root, if any.
    ///
    /// ## Errors
    /// May return a database error.
    pub fn get_blobs(
        &self,
        block_root: &Hash256,
    ) -> Result<BlobSidecarListFromRoot<T::EthSpec>, Error> {
        self.store.get_blobs(block_root).map_err(Error::from)
    }

    /// Returns the data columns at the given root, if any.
    ///
    /// ## Errors
    /// May return a database error.
    pub fn get_data_columns(
        &self,
        block_root: &Hash256,
        fork_name: ForkName,
    ) -> Result<Option<DataColumnSidecarList<T::EthSpec>>, Error> {
        self.store
            .get_data_columns(block_root, fork_name)
            .map_err(Error::from)
    }

    /// Returns the data columns at the given root, if any.
    ///
    /// ## Errors
    /// May return a database error.
    pub fn get_data_column(
        &self,
        block_root: &Hash256,
        column_index: &ColumnIndex,
        fork_name: ForkName,
    ) -> Result<Option<Arc<DataColumnSidecar<T::EthSpec>>>, Error> {
        Ok(self
            .store
            .get_data_column(block_root, column_index, fork_name)?)
    }

    pub fn get_blinded_block(
        &self,
        block_root: &Hash256,
    ) -> Result<Option<SignedBlindedBeaconBlock<T::EthSpec>>, Error> {
        Ok(self.store.get_blinded_block(block_root)?)
    }

    pub fn get_payload_envelope(
        &self,
        block_root: &Hash256,
    ) -> Result<Option<SignedExecutionPayloadEnvelopeGloas<T::EthSpec>>, Error> {
        Ok(self.store.get_signed_payload_envelope(block_root)?)
    }

    /// Read a locally retained payload, including its native fork authentication.
    pub fn get_rpc_payload_envelope(
        &self,
        block_root: &Hash256,
    ) -> Result<Option<types::SignedExecutionPayloadEnvelope<T::EthSpec>>, Error> {
        let Some(projected) = self.store.get_signed_payload_envelope(block_root)? else {
            return Ok(None);
        };
        if self.spec.fork_name_at_slot::<T::EthSpec>(projected.slot()) == ForkName::Pq {
            return Ok(self
                .store
                .get_pq_payload_envelope_auth(block_root)?
                .map(|auth| {
                    types::SignedExecutionPayloadEnvelope::Pq(
                        types::SignedExecutionPayloadEnvelopePq::from_projection(projected, auth),
                    )
                }));
        }
        Ok(Some(types::SignedExecutionPayloadEnvelope::Gloas(
            projected,
        )))
    }

    /// Return the status of a block as it progresses through the various caches of the beacon
    /// chain. Used by sync to learn the status of a block and prevent repeated downloads /
    /// processing attempts.
    pub fn get_block_process_status(&self, block_root: &Hash256) -> BlockProcessStatus<T::EthSpec> {
        if let Some(cached_block) = self.data_availability_checker.get_cached_block(block_root) {
            return cached_block;
        }

        if let Some((block, source)) = self.pending_payload_cache.get_block(block_root) {
            return BlockProcessStatus::NotValidated(block, source);
        }

        BlockProcessStatus::Unknown
    }

    /// Returns the state at the given root, if any.
    ///
    /// ## Errors
    ///
    /// May return a database error.
    pub fn get_state(
        &self,
        state_root: &Hash256,
        slot: Option<Slot>,
        update_cache: bool,
    ) -> Result<Option<BeaconState<T::EthSpec>>, Error> {
        Ok(self.store.get_state(state_root, slot, update_cache)?)
    }

    /// Return the sync committee at `slot + 1` from the canonical chain.
    ///
    /// This is useful when dealing with sync committee messages, because messages are signed
    /// and broadcast one slot prior to the slot of the sync committee (which is relevant at
    /// sync committee period boundaries).
    pub fn sync_committee_at_next_slot(
        &self,
        slot: Slot,
    ) -> Result<Arc<SyncCommittee<T::EthSpec>>, Error> {
        let epoch = slot.safe_add(1)?.epoch(T::EthSpec::slots_per_epoch());
        self.sync_committee_at_epoch(epoch)
    }

    /// Return the sync committee at `epoch` from the canonical chain.
    pub fn sync_committee_at_epoch(
        &self,
        epoch: Epoch,
    ) -> Result<Arc<SyncCommittee<T::EthSpec>>, Error> {
        // Try to read a committee from the head. This will work most of the time, but will fail
        // for faraway committees, or if there are skipped slots at the transition to Altair.
        let spec = &self.spec;
        let committee_from_head =
            self.with_head(
                |head| match head.beacon_state.get_built_sync_committee(epoch, spec) {
                    Ok(committee) => Ok(Some(committee.clone())),
                    Err(BeaconStateError::SyncCommitteeNotKnown { .. })
                    | Err(BeaconStateError::IncorrectStateVariant) => Ok(None),
                    Err(e) => Err(Error::from(e)),
                },
            )?;

        if let Some(committee) = committee_from_head {
            Ok(committee)
        } else {
            // Slow path: load a state (or advance the head).
            let sync_committee_period = epoch.sync_committee_period(spec)?;
            let committee = self
                .state_for_sync_committee_period(sync_committee_period)?
                .get_built_sync_committee(epoch, spec)?
                .clone();
            Ok(committee)
        }
    }

    /// Load a state suitable for determining the sync committee for the given period.
    ///
    /// Specifically, the state at the start of the *previous* sync committee period.
    ///
    /// This is sufficient for historical duties, and efficient in the case where the head
    /// is lagging the current period and we need duties for the next period (because we only
    /// have to transition the head to start of the current period).
    ///
    /// We also need to ensure that the load slot is after the Altair fork.
    ///
    /// **WARNING**: the state returned will have dummy state roots. It should only be used
    /// for its sync committees (determining duties, etc).
    pub fn state_for_sync_committee_period(
        &self,
        sync_committee_period: u64,
    ) -> Result<BeaconState<T::EthSpec>, Error> {
        let altair_fork_epoch = self
            .spec
            .altair_fork_epoch
            .ok_or(Error::AltairForkDisabled)?;

        let load_slot = std::cmp::max(
            self.spec.epochs_per_sync_committee_period * sync_committee_period.saturating_sub(1),
            altair_fork_epoch,
        )
        .start_slot(T::EthSpec::slots_per_epoch());

        self.state_at_slot(load_slot, StateSkipConfig::WithoutStateRoots)
    }

    pub fn recompute_and_cache_light_client_updates(
        &self,
        (parent_root, slot, sync_aggregate): LightClientProducerEvent<T::EthSpec>,
    ) -> Result<(), Error> {
        self.light_client_server_cache.recompute_and_cache_updates(
            self.store.clone(),
            slot,
            &parent_root,
            &sync_aggregate,
            &self.spec,
        )
    }

    pub fn get_light_client_updates(
        &self,
        sync_committee_period: u64,
        count: u64,
    ) -> Result<Vec<LightClientUpdate<T::EthSpec>>, Error> {
        Ok(self
            .store
            .get_light_client_updates(sync_committee_period, count)?)
    }

    /// Returns the current heads of the `BeaconChain`. For the canonical head, see `Self::head`.
    ///
    /// Returns `(block_root, block_slot)`.
    pub fn heads(&self) -> Vec<(Hash256, Slot)> {
        let fork_choice = self.canonical_head.fork_choice_read_lock();
        fork_choice
            .proto_array()
            .heads_descended_from_finalization::<T::EthSpec>(fork_choice.finalized_checkpoint())
            .iter()
            .map(|node| (node.root(), node.slot()))
            .collect()
    }

    /// Returns the `BeaconState` at the given slot.
    ///
    /// Returns `None` when the state is not found in the database or there is an error skipping
    /// to a future state.
    #[instrument(level = "debug", skip_all)]
    pub fn state_at_slot(
        &self,
        slot: Slot,
        config: StateSkipConfig,
    ) -> Result<BeaconState<T::EthSpec>, Error> {
        let head_state = self.head_beacon_state_cloned();

        match slot.cmp(&head_state.slot()) {
            Ordering::Equal => Ok(head_state),
            Ordering::Greater => {
                if slot > head_state.slot() + T::EthSpec::slots_per_epoch() {
                    warn!(
                        head_slot = %head_state.slot(),
                        request_slot = %slot,
                        "Skipping more than an epoch"
                    )
                }

                let head_state_slot = head_state.slot();
                let mut state = head_state;

                let skip_state_root = match config {
                    StateSkipConfig::WithStateRoots => None,
                    StateSkipConfig::WithoutStateRoots => Some(Hash256::zero()),
                };

                while state.slot() < slot {
                    // Note: supplying some `state_root` when it is known would be a cheap and easy
                    // optimization.
                    match per_slot_processing(
                        &mut state,
                        skip_state_root,
                        GloasVerificationContext::from_cache(
                            self.builder_onboarding_cache.as_deref(),
                        ),
                        &self.spec,
                    ) {
                        Ok(_) => (),
                        Err(e) => {
                            warn!(
                                error = ?e,
                                head_slot= %head_state_slot,
                                requested_slot = %slot,
                                "Unable to load state at slot"
                            );
                            return Err(Error::NoStateForSlot(slot));
                        }
                    };
                }
                Ok(state)
            }
            Ordering::Less => {
                let state_root =
                    process_results(self.forwards_iter_state_roots_until(slot, slot)?, |iter| {
                        iter.take_while(|(_, current_slot)| *current_slot >= slot)
                            .find(|(_, current_slot)| *current_slot == slot)
                            .map(|(root, _slot)| root)
                    })?
                    .ok_or(Error::NoStateForSlot(slot))?;

                // This branch is mostly reached from the HTTP API when doing analysis, or in niche
                // situations when producing a block. In the HTTP API case we assume the user wants
                // to cache states so that future calls are faster, and that if the cache is
                // struggling due to non-finality that they will dial down inessential calls. In the
                // block proposal case we want to cache the state so that we can process the block
                // quickly after it has been signed.
                Ok(self
                    .get_state(&state_root, Some(slot), true)?
                    .ok_or(Error::NoStateForSlot(slot))?)
            }
        }
    }

    /// Returns the `BeaconState` the current slot (viz., `self.slot()`).
    ///
    ///  - A reference to the head state (note: this keeps a read lock on the head, try to use
    ///    sparingly).
    ///  - The head state, but with skipped slots (for states later than the head).
    ///
    ///  Returns `None` when there is an error skipping to a future state or the slot clock cannot
    ///  be read.
    pub fn wall_clock_state(&self) -> Result<BeaconState<T::EthSpec>, Error> {
        self.state_at_slot(self.slot()?, StateSkipConfig::WithStateRoots)
    }

    /// Returns the validator index (if any) for the given public key.
    ///
    /// ## Notes
    ///
    /// On PQ, this lookup uses the current head state. Earlier forks use the cache of
    /// imported validator keys, so the result may refer to a validator on a different branch.
    ///
    /// ## Errors
    ///
    /// May return an error if acquiring a read-lock on the `validator_pubkey_cache` times out.
    pub fn validator_index(&self, pubkey: &XmssPublicKey) -> Result<Option<usize>, Error> {
        let head = self.canonical_head.cached_head();
        let state = &head.snapshot.beacon_state;
        if state.fork_name_unchecked() == ForkName::Pq {
            return Ok(state.find_validator_index(pubkey)?);
        }
        let pubkey_cache = self.validator_pubkey_cache.read();

        Ok(pubkey_cache.get_index(pubkey))
    }

    /// Return the validator indices of all public keys fetched from an iterator.
    ///
    /// If any public key doesn't belong to a known validator then an error will be returned.
    /// We could consider relaxing this by returning `Vec<Option<usize>>` in future.
    pub fn validator_indices<'a>(
        &self,
        validator_pubkeys: impl Iterator<Item = &'a PublicKeyBytes>,
    ) -> Result<Vec<u64>, Error> {
        if validator_pubkeys.count() == 0 {
            return Ok(vec![]);
        }
        Err(BeaconStateError::BlsRegistryKeysUnavailable.into())
    }

    /// Returns the validator pubkey (if any) for the given validator index.
    ///
    /// ## Notes
    ///
    /// On PQ, this lookup uses the current head state. Earlier forks use the cache of
    /// imported validator keys, so the result may refer to a validator on a different branch.
    ///
    /// ## Errors
    ///
    /// May return an error if acquiring a read-lock on the `validator_pubkey_cache` times out.
    pub fn validator_pubkey(&self, validator_index: usize) -> Result<Option<XmssPublicKey>, Error> {
        let head = self.canonical_head.cached_head();
        let state = &head.snapshot.beacon_state;
        if state.fork_name_unchecked() == ForkName::Pq {
            return Ok(state
                .validators()
                .get(validator_index)
                .map(|validator| validator.pubkey));
        }
        let pubkey_cache = self.validator_pubkey_cache.read();

        Ok(pubkey_cache.get(validator_index).cloned())
    }

    /// Resolve a legacy BLS key by validator index.
    pub fn validator_bls_pubkey_bytes(
        &self,
        validator_index: usize,
    ) -> Result<Option<PublicKeyBytes>, Error> {
        let pubkeys = self.validator_pubkey_cache.read();
        if pubkeys.get(validator_index).is_none() {
            return Ok(None);
        }
        Err(BeaconStateError::BlsRegistryKeysUnavailable.into())
    }

    /// Resolve the legacy BLS keys required by legacy duty responses.
    pub fn validator_bls_pubkey_bytes_many(
        &self,
        validator_indices: &[usize],
    ) -> Result<HashMap<usize, PublicKeyBytes>, Error> {
        if validator_indices.is_empty() {
            return Ok(HashMap::new());
        }
        Err(BeaconStateError::BlsRegistryKeysUnavailable.into())
    }

    pub fn validator_duty_pubkey_bytes_many(
        &self,
        epoch: Epoch,
        validator_indices: &[usize],
    ) -> Result<HashMap<usize, PublicKeyBytes>, Error> {
        if self.spec.fork_name_at_epoch(epoch) != ForkName::Pq {
            return self.validator_bls_pubkey_bytes_many(validator_indices);
        }
        let head = self.head_snapshot();
        validator_indices
            .iter()
            .filter_map(|&index| {
                head.beacon_state.validators().get(index).map(|validator| {
                    eth2::types::pq_duty_pubkey(validator.pubkey)
                        .map(|pubkey| (index, pubkey))
                        .map_err(Error::InvalidValidatorPubkeyBytes)
                })
            })
            .collect()
    }

    /// Returns the block canonical root of the current canonical chain at a given slot, starting from the given state.
    ///
    /// Returns `None` if the given slot doesn't exist in the chain.
    pub fn root_at_slot_from_state(
        &self,
        target_slot: Slot,
        beacon_block_root: Hash256,
        state: &BeaconState<T::EthSpec>,
    ) -> Result<Option<Hash256>, Error> {
        let iter = BlockRootsIterator::new(&self.store, state);
        let iter_with_head = std::iter::once(Ok((beacon_block_root, state.slot())))
            .chain(iter)
            .map(|result| result.map_err(|e| e.into()));

        process_results(iter_with_head, |mut iter| {
            iter.find(|(_, slot)| *slot == target_slot)
                .map(|(root, _)| root)
        })
    }

    /// Returns the attestation duties for the given validator indices using the shuffling cache.
    ///
    /// An error may be returned if `head_block_root` is a finalized block, this function is only
    /// designed for operations at the head of the chain.
    ///
    /// The returned `Vec` will have the same length as `validator_indices`, any
    /// non-existing/inactive validators will have `None` values.
    ///
    /// ## Notes
    ///
    /// This function will try to use the shuffling cache to return the value. If the value is not
    /// in the shuffling cache, it will be added. Care should be taken not to wash out the
    /// shuffling cache with historical/useless values.
    pub fn validator_attestation_duties(
        &self,
        validator_indices: &[u64],
        epoch: Epoch,
        head_node: ForkChoiceNode,
    ) -> Result<(Vec<Option<AttestationDuty>>, Hash256, ExecutionVerdict), Error> {
        let execution_status = self
            .canonical_head
            .fork_choice_read_lock()
            .get_node_execution_status(head_node)?
            .ok_or(Error::AttestationHeadNotInForkChoice(head_node.root()))?;

        let (duties, dependent_root) = self.with_committee_cache(
            head_node.root(),
            epoch,
            |cached_shuffling, dependent_root| {
                let committee_cache = cached_shuffling.committee_cache.as_ref();
                let duties = validator_indices
                    .iter()
                    .map(|validator_index| {
                        let validator_index = *validator_index as usize;
                        committee_cache.get_attestation_duties(validator_index)
                    })
                    .collect::<Result<Vec<_>, _>>()?;

                Ok((duties, dependent_root))
            },
        )?;
        Ok((duties, dependent_root, execution_status))
    }

    /// Get PTC duties for validators at a given epoch.
    ///
    /// TODO(gloas): per-validator `get_ptc_assignment` makes this O(N * slots_per_epoch * PTCSize).
    /// A future ptc cache (or a single-pass `ptc_window` walk) can drop this to
    /// O(slots_per_epoch * PTCSize + N).
    pub fn compute_ptc_duties(
        &self,
        state: &BeaconState<T::EthSpec>,
        epoch: Epoch,
        validator_indices: &[u64],
        dependent_block_root: Hash256,
    ) -> Result<(Vec<Option<PtcDuty>>, Hash256), Error> {
        // The ptc_window only covers previous, current, and next epochs.
        let relative_epoch = RelativeEpoch::from_epoch(state.current_epoch(), epoch)
            .map_err(Error::IncorrectStateForAttestation)?;

        let dependent_root = if self.spec.gloas_fork_epoch == Some(epoch) {
            let decision_slot = epoch
                .start_slot(T::EthSpec::slots_per_epoch())
                .saturating_sub(1_u64);
            if state.slot() == decision_slot {
                dependent_block_root
            } else {
                *state.get_block_root(decision_slot)?
            }
        } else {
            state.attester_shuffling_decision_root(dependent_block_root, relative_epoch)?
        };

        let duties = validator_indices
            .iter()
            .map(|&validator_index| -> Result<Option<PtcDuty>, Error> {
                let pubkey = if self.spec.fork_name_at_epoch(epoch) == ForkName::Pq {
                    state
                        .validators()
                        .get(validator_index as usize)
                        .map(|validator| eth2::types::pq_duty_pubkey(validator.pubkey))
                        .transpose()
                        .map_err(Error::InvalidValidatorPubkeyBytes)?
                } else {
                    self.validator_bls_pubkey_bytes(validator_index as usize)?
                };
                let Some(pubkey) = pubkey else {
                    return Ok(None);
                };
                let slot_opt =
                    state.get_ptc_assignment(validator_index as usize, epoch, &self.spec)?;
                Ok(slot_opt.map(|slot| PtcDuty {
                    validator_index,
                    slot,
                    pubkey,
                }))
            })
            .collect::<Result<Vec<_>, _>>()?;

        Ok((duties, dependent_root))
    }

    pub fn get_aggregated_attestation(
        &self,
        attestation: AttestationRef<T::EthSpec>,
    ) -> Result<Option<Attestation<T::EthSpec>>, Error> {
        match attestation {
            AttestationRef::Base(att) => self.get_aggregated_attestation_base(&att.data),
            AttestationRef::Electra(_) | AttestationRef::Gloas(_) => self
                .get_aggregated_attestation_electra(
                    attestation.data().slot,
                    &attestation.data().tree_hash_root(),
                    attestation
                        .committee_index()
                        .ok_or(Error::AttestationCommitteeIndexNotSet)?,
                ),
            // The naive aggregation pool aggregates BLS signatures. A Pq aggregate needs a
            // proof of its XMSS signatures.
            AttestationRef::Pq(_) => Err(Error::AttestationError(
                types::AttestationError::PqUnsupported("getting an aggregated Pq attestation"),
            )),
        }
    }

    pub fn manually_compact_database(&self) {
        self.store_migrator.process_manual_compaction();
    }

    pub fn manually_finalize_state(
        &self,
        state_root: Hash256,
        checkpoint: Checkpoint,
    ) -> Result<(), Error> {
        let HotStateSummary {
            slot,
            latest_block_root,
            ..
        } = self
            .store
            .load_hot_state_summary(&state_root)
            .map_err(BeaconChainError::DBError)?
            .ok_or(BeaconChainError::MissingHotStateSummary(state_root))?;

        if slot != checkpoint.epoch.start_slot(T::EthSpec::slots_per_epoch())
            || latest_block_root != *checkpoint.root
        {
            return Err(BeaconChainError::InvalidCheckpoint {
                state_root,
                checkpoint,
            });
        }

        let notif = ManualFinalizationNotification {
            state_root: state_root.into(),
            checkpoint,
        };

        self.store_migrator.process_manual_finalization(notif);
        Ok(())
    }

    /// Returns an aggregated `Attestation`, if any, that has a matching `attestation.data`.
    ///
    /// The attestation will be obtained from `self.naive_aggregation_pool`.
    pub fn get_aggregated_attestation_base(
        &self,
        data: &AttestationData,
    ) -> Result<Option<Attestation<T::EthSpec>>, Error> {
        let attestation_key = crate::naive_aggregation_pool::AttestationKey::new_base(data);
        if let Some(attestation) = self.naive_aggregation_pool.read().get(&attestation_key) {
            self.filter_optimistic_attestation(attestation)
                .map(Option::Some)
        } else {
            Ok(None)
        }
    }

    pub fn get_aggregated_attestation_electra(
        &self,
        slot: Slot,
        attestation_data_root: &Hash256,
        committee_index: CommitteeIndex,
    ) -> Result<Option<Attestation<T::EthSpec>>, Error> {
        let attestation_key = crate::naive_aggregation_pool::AttestationKey::new_electra(
            slot,
            *attestation_data_root,
            committee_index,
        );
        if let Some(attestation) = self.naive_aggregation_pool.read().get(&attestation_key) {
            self.filter_optimistic_attestation(attestation)
                .map(Option::Some)
        } else {
            Ok(None)
        }
    }

    /// Returns an aggregated `Attestation`, if any, that has a matching
    /// `attestation.data.tree_hash_root()`.
    ///
    /// The attestation will be obtained from `self.naive_aggregation_pool`.
    ///
    /// NOTE: This function will *only* work with pre-electra attestations and it only
    ///       exists to support the pre-electra validator API method.
    pub fn get_pre_electra_aggregated_attestation_by_slot_and_root(
        &self,
        slot: Slot,
        attestation_data_root: &Hash256,
    ) -> Result<Option<Attestation<T::EthSpec>>, Error> {
        let attestation_key =
            crate::naive_aggregation_pool::AttestationKey::new_base_from_slot_and_root(
                slot,
                *attestation_data_root,
            );

        if let Some(attestation) = self.naive_aggregation_pool.read().get(&attestation_key) {
            self.filter_optimistic_attestation(attestation)
                .map(Option::Some)
        } else {
            Ok(None)
        }
    }

    /// Returns `Ok(attestation)` if the supplied `attestation` references a valid
    /// `beacon_block_root`.
    fn filter_optimistic_attestation(
        &self,
        attestation: Attestation<T::EthSpec>,
    ) -> Result<Attestation<T::EthSpec>, Error> {
        let beacon_block_root = attestation.data().beacon_block_root;
        let fork_choice = self.canonical_head.fork_choice_read_lock();
        let Some(node) = fork_choice.supported_node(attestation.data(), &self.spec) else {
            return Err(Error::CannotAttestToFinalizedBlock { beacon_block_root });
        };
        match fork_choice.get_node_execution_status(node)? {
            // The attestation references a block that is not in fork choice, it must be
            // pre-finalization.
            None => Err(Error::CannotAttestToFinalizedBlock { beacon_block_root }),
            // The attestation references a fully valid `beacon_block_root`.
            Some(execution_status) if execution_status.is_valid() => Ok(attestation),
            // The attestation references a block that has not been verified by an EL (i.e. it
            // is optimistic or invalid). Don't return the block, return an error instead.
            Some(execution_status) => Err(Error::HeadBlockNotFullyVerified {
                beacon_block_root,
                execution_status,
            }),
        }
    }

    /// Return an aggregated `SyncCommitteeContribution` matching the given `root`.
    pub fn get_aggregated_sync_committee_contribution(
        &self,
        sync_contribution_data: &SyncContributionData,
    ) -> Result<Option<SyncCommitteeContribution<T::EthSpec>>, Error> {
        if let Some(contribution) = self
            .naive_sync_aggregation_pool
            .read()
            .get(sync_contribution_data)
        {
            self.filter_optimistic_sync_committee_contribution(contribution)
                .map(Option::Some)
        } else {
            Ok(None)
        }
    }

    fn filter_optimistic_sync_committee_contribution(
        &self,
        contribution: SyncCommitteeContribution<T::EthSpec>,
    ) -> Result<SyncCommitteeContribution<T::EthSpec>, Error> {
        let beacon_block_root = contribution.beacon_block_root;
        // worst case on wrong assumption: rejects a contribution to a healthy block, never accepts one to an optimistic block.
        match self
            .canonical_head
            .fork_choice_read_lock()
            .get_block_execution_status_assuming_full(&beacon_block_root)?
        {
            // The contribution references a block that is not in fork choice, it must be
            // pre-finalization.
            None => Err(Error::SyncContributionDataReferencesFinalizedBlock { beacon_block_root }),
            // The contribution references a fully valid `beacon_block_root`.
            Some(execution_status) if execution_status.is_valid() => Ok(contribution),
            // The contribution references a block that has not been verified by an EL (i.e. it
            // is optimistic or invalid). Don't return the block, return an error instead.
            Some(execution_status) => Err(Error::HeadBlockNotFullyVerified {
                beacon_block_root,
                execution_status,
            }),
        }
    }

    /// Produce an unaggregated `Attestation` that is valid for the given `slot` and `index`.
    ///
    /// The produced `Attestation` will not be valid until it has been signed by exactly one
    /// validator that is in the committee for `slot` and `index` in the canonical chain.
    ///
    /// Always attests to the canonical chain.
    ///
    /// ## Errors
    ///
    /// May return an error if the `request_slot` is too far behind the head state.
    #[instrument(name = "lh_produce_unaggregated_attestation", skip_all, fields(%request_slot, %request_index), level = "debug")]
    pub fn produce_unaggregated_attestation(
        &self,
        request_slot: Slot,
        request_index: CommitteeIndex,
    ) -> Result<Attestation<T::EthSpec>, Error> {
        let _total_timer = metrics::start_timer(&metrics::ATTESTATION_PRODUCTION_SECONDS);

        // The early attester cache will return `Some(attestation)` in the scenario where there is a
        // block being imported that will become the head block, but that block has not yet been
        // inserted into the database and set as `self.canonical_head`.
        //
        // In effect, the early attester cache prevents slow database IO from causing missed
        // head/target votes.
        //
        // The early attester cache should never contain an optimistically imported block.
        match self
            .early_attester_cache
            .try_attest(request_slot, request_index, &self.spec)
        {
            // The cache matched this request, return the value.
            Ok(Some(attestation)) => return Ok(attestation),
            // The cache did not match this request, proceed with the rest of this function.
            Ok(None) => (),
            // The cache returned an error. Log the error and proceed with the rest of this
            // function.
            Err(e) => warn!(
                error = ?e,
                "Early attester cache failed"
            ),
        }

        let slots_per_epoch = T::EthSpec::slots_per_epoch();
        let request_epoch = request_slot.epoch(slots_per_epoch);

        /*
         * Phase 1/2:
         *
         * Take a short-lived read-lock on the head and copy the necessary information from it.
         *
         * It is important that this first phase is as quick as possible; creating contention for
         * the head-lock is not desirable.
         */

        let beacon_block_root;
        let beacon_state_root;
        let target;
        let is_same_slot_attestation;
        let current_epoch_attesting_info: Option<(Checkpoint, usize)>;
        let head_timer = metrics::start_timer(&metrics::ATTESTATION_PRODUCTION_HEAD_SCRAPE_SECONDS);
        let head_span = debug_span!("attestation_production_head_scrape").entered();
        // The following braces are to prevent the `cached_head` Arc from being held for longer than
        // required. It also helps reduce the diff for a very large PR (#3244).
        {
            let head = self.head_snapshot();
            let head_state = &head.beacon_state;

            // There is no value in producing an attestation to a block that is pre-finalization and
            // it is likely to cause expensive and pointless reads to the freezer database. Exit
            // early if this is the case.
            let finalized_slot = head_state
                .finalized_checkpoint()
                .epoch
                .start_slot(slots_per_epoch);
            if request_slot < finalized_slot {
                return Err(Error::AttestingToFinalizedSlot {
                    finalized_slot,
                    request_slot,
                });
            }

            // This function will eventually fail when trying to access a slot which is
            // out-of-bounds of `state.block_roots`. This explicit error is intended to provide a
            // clearer message to the user than an ambiguous `SlotOutOfBounds` error.
            let slots_per_historical_root = T::EthSpec::slots_per_historical_root() as u64;
            let lowest_permissible_slot =
                head_state.slot().saturating_sub(slots_per_historical_root);
            if request_slot < lowest_permissible_slot {
                return Err(Error::AttestingToAncientSlot {
                    lowest_permissible_slot,
                    request_slot,
                });
            }

            if request_slot >= head_state.slot() {
                // When attesting to the head slot or later, always use the head of the chain.
                beacon_block_root = head.beacon_block_root;
                beacon_state_root = head.beacon_state_root();
                is_same_slot_attestation = request_slot == head.beacon_block.slot();
            } else {
                // Permit attesting to slots *prior* to the current head. This is desirable when
                // the VC and BN are out-of-sync due to time issues or overloading.
                beacon_block_root = *head_state.get_block_root(request_slot)?;
                beacon_state_root = *head_state.get_state_root(request_slot)?;

                // Fetch the previous block root. If the previous block root equals
                // the block root being attested to, the `request_slot` is a skipped slot
                // and this is not a same slot attestation.
                let prior_slot_root = head_state
                    .get_block_root(request_slot.saturating_sub(1u64))
                    .ok();
                is_same_slot_attestation = prior_slot_root != Some(&beacon_block_root);
            };

            let target_slot = request_epoch.start_slot(T::EthSpec::slots_per_epoch());
            let target_root = if head_state.slot() <= target_slot {
                // If the state is earlier than the target slot then the target *must* be the head
                // block root.
                beacon_block_root
            } else {
                *head_state.get_block_root(target_slot)?
            };
            target = Checkpoint {
                epoch: request_epoch,
                root: target_root,
            };

            current_epoch_attesting_info = if head_state.current_epoch() == request_epoch {
                // When the head state is in the same epoch as the request, all the information
                // required to attest is available on the head state.
                Some((
                    head_state.current_justified_checkpoint(),
                    head_state
                        .get_beacon_committee(request_slot, request_index)?
                        .committee
                        .len(),
                ))
            } else {
                // If the head state is in a *different* epoch to the request, more work is required
                // to determine the justified checkpoint and committee length.
                None
            };
        }
        drop(head_span);
        drop(head_timer);

        /*
         *  Phase 2/2:
         *
         *  If the justified checkpoint and committee length from the head are suitable for this
         *  attestation, use them. If not, use the database, which will hit the state cache.
         */
        let (justified_checkpoint, committee_len) =
            if let Some((justified_checkpoint, committee_len)) = current_epoch_attesting_info {
                // The head state is in the same epoch as the attestation, so there is no more
                // required information.
                (justified_checkpoint, committee_len)
            } else {
                // We assume that the `Pending` state has the same shufflings as a `Full` state
                // for the same block. Analysis: https://hackmd.io/@dapplion/gloas_dependant_root
                let (advanced_state_root, mut state) = self
                    .store
                    .get_advanced_hot_state(beacon_block_root, request_slot, beacon_state_root)?
                    .ok_or(Error::MissingBeaconState(beacon_state_root))?;
                if state.current_epoch() < request_epoch {
                    partial_state_advance(
                        &mut state,
                        Some(advanced_state_root),
                        request_epoch.start_slot(T::EthSpec::slots_per_epoch()),
                        self.builder_onboarding_cache.as_deref(),
                        &self.spec,
                    )
                    .map_err(Error::StateAdvanceError)?;

                    state.build_committee_cache(RelativeEpoch::Current, &self.spec)?;
                }

                (
                    state.current_justified_checkpoint(),
                    state
                        .get_beacon_committee(request_slot, request_index)?
                        .committee
                        .len(),
                )
            };

        // For gloas the attestation data index indicates payload presence:
        // `payload_present=false` for same-slot attestations or when payload not received.
        // `payload_present=true` when attesting to a prior slot whose payload has been received.
        let payload_present = if self
            .spec
            .fork_name_at_slot::<T::EthSpec>(request_slot)
            .gloas_enabled()
            && !is_same_slot_attestation
        {
            self.canonical_head
                .block_has_canonical_payload(&beacon_block_root, &self.spec)?
        } else {
            false
        };

        // Only attest to a block if it is fully verified (i.e. not optimistic or invalid).
        self.filter_optimistic_attestation(Attestation::<T::EthSpec>::empty_for_signing(
            request_index,
            committee_len,
            request_slot,
            beacon_block_root,
            justified_checkpoint,
            target,
            payload_present,
            &self.spec,
        )?)
    }

    /// Produce a `PayloadAttestationData` for a PTC validator to sign.
    ///
    /// This is used by PTC (Payload Timeliness Committee) validators to attest to the
    /// presence/absence of an execution payload and blobs for a given slot.
    pub fn produce_payload_attestation_data(
        &self,
        request_slot: Slot,
    ) -> Result<PayloadAttestationData, Error> {
        let _timer = metrics::start_timer(&metrics::PAYLOAD_ATTESTATION_PRODUCTION_SECONDS);

        // Payload attestations are only valid for the current slot
        let current_slot = self.slot()?;
        if request_slot != current_slot {
            return Err(Error::InvalidSlot(request_slot));
        }

        // Check if we've seen a block for this slot from the canonical head
        let head = self.head_snapshot();
        if head.beacon_block.slot() != request_slot {
            return Err(Error::NoBlockForSlot(request_slot));
        }

        let beacon_block_root = head.beacon_block_root;

        // TODO(gloas) do we want to use a dedicated envelope cache instead?
        // Maybe the new gloas DA cache? (Or should the gloas DA cache use
        // the envelopes_times_cache internally?
        // The payload is considered present only if it was observed before
        // the payload due deadline (PAYLOAD_DUE_BPS into the slot).
        let payload_due = self.spec.get_payload_due();
        let payload_present = self
            .envelope_times_cache
            .read()
            .cache
            .get(&beacon_block_root)
            .and_then(|entry| entry.timestamps.observed)
            .is_some_and(|observed| {
                let slot_start = self.slot_clock.start_of(request_slot);
                slot_start.is_some_and(|start| observed.saturating_sub(start) < payload_due)
            });

        // `blob_data_available` reflects whether our custody requirement for this block's data
        // columns has been satisfied, independent of whether the payload envelope itself has
        // been received or imported into fork choice.
        let blob_data_available = self
            .pending_payload_cache
            .is_blob_data_available(&beacon_block_root);

        Ok(PayloadAttestationData {
            beacon_block_root,
            slot: head.beacon_block.slot(),
            payload_present,
            blob_data_available,
        })
    }

    /// Performs the same validation as `Self::verify_unaggregated_attestation_for_gossip`, but for
    /// multiple attestations using batch BLS verification. Batch verification can provide
    /// significant CPU-time savings compared to individual verification.
    pub fn batch_verify_unaggregated_attestations_for_gossip<'a, I>(
        &self,
        attestations: I,
    ) -> Result<
        Vec<Result<VerifiedUnaggregatedAttestation<'a, T>, AttestationError>>,
        AttestationError,
    >
    where
        I: Iterator<Item = (&'a SingleAttestation, Option<SubnetId>)> + ExactSizeIterator,
    {
        self.batch_verify_unaggregated_attestations_for_gossip_observed(attestations, |_, _| {})
    }

    pub fn batch_verify_unaggregated_attestations_for_gossip_observed<'a, I>(
        &self,
        attestations: I,
        completed: impl FnMut(usize, &Result<VerifiedUnaggregatedAttestation<'a, T>, AttestationError>),
    ) -> Result<
        Vec<Result<VerifiedUnaggregatedAttestation<'a, T>, AttestationError>>,
        AttestationError,
    >
    where
        I: Iterator<Item = (&'a SingleAttestation, Option<SubnetId>)> + ExactSizeIterator,
    {
        let results =
            crate::attestation_verification::batch_verify_unaggregated_attestations_observed(
                attestations,
                self,
                completed,
            )?;
        for verified_attestation in results.iter().flatten() {
            self.register_unaggregated_attestation_events(verified_attestation);
        }
        Ok(results)
    }

    /// Register SSE events for a successfully verified unaggregated attestation.
    fn register_unaggregated_attestation_events(
        &self,
        verified_attestation: &VerifiedUnaggregatedAttestation<'_, T>,
    ) {
        if let Some(event_handler) = self.event_handler.as_ref()
            && event_handler.has_single_attestation_subscribers()
        {
            event_handler.register(EventKind::SingleAttestation(Box::new(
                verified_attestation.single_attestation(),
            )));
        }
    }

    /// Accepts some `Attestation` from the network and attempts to verify it, returning `Ok(_)` if
    /// it is valid to be (re)broadcast on the gossip network.
    ///
    /// The attestation must be "unaggregated", that is it must have exactly one
    /// aggregation bit set.
    pub fn verify_unaggregated_attestation_for_gossip<'a>(
        &self,
        unaggregated_attestation: &'a SingleAttestation,
        subnet_id: Option<SubnetId>,
    ) -> Result<VerifiedUnaggregatedAttestation<'a, T>, AttestationError> {
        metrics::inc_counter(&metrics::UNAGGREGATED_ATTESTATION_PROCESSING_REQUESTS);
        let _timer =
            metrics::start_timer(&metrics::UNAGGREGATED_ATTESTATION_GOSSIP_VERIFICATION_TIMES);

        VerifiedUnaggregatedAttestation::verify(unaggregated_attestation, subnet_id, self).inspect(
            |v| {
                self.register_unaggregated_attestation_events(v);
                metrics::inc_counter(&metrics::UNAGGREGATED_ATTESTATION_PROCESSING_SUCCESSES);
            },
        )
    }

    /// Performs the same validation as `Self::verify_aggregated_attestation_for_gossip`, but for
    /// multiple attestations using batch BLS verification. Batch verification can provide
    /// significant CPU-time savings compared to individual verification.
    pub fn batch_verify_aggregated_attestations_for_gossip<'a, I>(
        &self,
        aggregates: I,
    ) -> Result<Vec<Result<VerifiedAggregatedAttestation<'a, T>, AttestationError>>, AttestationError>
    where
        I: Iterator<Item = &'a SignedAggregateAndProof<T::EthSpec>> + ExactSizeIterator,
    {
        self.batch_verify_aggregated_attestations_for_gossip_observed(aggregates, |_, _| {})
    }

    pub fn batch_verify_aggregated_attestations_for_gossip_observed<'a, I>(
        &self,
        aggregates: I,
        completed: impl FnMut(usize, bool),
    ) -> Result<Vec<Result<VerifiedAggregatedAttestation<'a, T>, AttestationError>>, AttestationError>
    where
        I: Iterator<Item = &'a SignedAggregateAndProof<T::EthSpec>> + ExactSizeIterator,
    {
        let results =
            crate::attestation_verification::batch_verify_aggregated_attestations_observed(
                aggregates, self, completed,
            )?;
        for verified_aggregate in results.iter().flatten() {
            self.register_aggregated_attestation_event(verified_aggregate);
        }
        Ok(results)
    }

    /// Register an SSE event for a successfully verified aggregated attestation.
    fn register_aggregated_attestation_event(
        &self,
        verified_aggregate: &VerifiedAggregatedAttestation<'_, T>,
    ) {
        if let Some(event_handler) = self.event_handler.as_ref()
            && event_handler.has_attestation_subscribers()
        {
            event_handler.register(EventKind::Attestation(Box::new(
                verified_aggregate.attestation().clone_as_attestation(),
            )));
        }
    }

    /// Accepts some `SignedAggregateAndProof` from the network and attempts to verify it,
    /// returning `Ok(_)` if it is valid to be (re)broadcast on the gossip network.
    pub fn verify_aggregated_attestation_for_gossip<'a>(
        &self,
        signed_aggregate: &'a SignedAggregateAndProof<T::EthSpec>,
    ) -> Result<VerifiedAggregatedAttestation<'a, T>, AttestationError> {
        self.verify_aggregated_attestation_observed(signed_aggregate, None)
    }

    pub fn verify_aggregated_attestation_observed<'a>(
        &self,
        signed_aggregate: &'a SignedAggregateAndProof<T::EthSpec>,
        wap: Option<WapVerification<'_>>,
    ) -> Result<VerifiedAggregatedAttestation<'a, T>, AttestationError> {
        metrics::inc_counter(&metrics::AGGREGATED_ATTESTATION_PROCESSING_REQUESTS);
        let _timer =
            metrics::start_timer(&metrics::AGGREGATED_ATTESTATION_GOSSIP_VERIFICATION_TIMES);

        VerifiedAggregatedAttestation::verify_observed(signed_aggregate, self, wap).inspect(|v| {
            self.register_aggregated_attestation_event(v);
            metrics::inc_counter(&metrics::AGGREGATED_ATTESTATION_PROCESSING_SUCCESSES);
        })
    }

    pub fn apply_payload_attestation_to_fork_choice(
        &self,
        indexed_payload_attestation: &IndexedPayloadAttestation<T::EthSpec>,
        ptc: &PTC<T::EthSpec>,
    ) -> Result<(), Error> {
        self.canonical_head
            .fork_choice_write_lock()
            .on_payload_attestation(
                self.slot()?,
                indexed_payload_attestation,
                AttestationFromBlock::False,
                &ptc.0,
            )
            .map_err(Into::into)
    }

    /// Add a verified payload attestation message to the operation pool for block inclusion.
    pub fn add_payload_attestation_to_pool(
        &self,
        verified: &VerifiedPayloadAttestationMessage<T>,
    ) -> Result<(), Error> {
        self.op_pool
            .insert_payload_attestation(verified.payload_attestation_message(), verified.ptc())
            .map_err(Error::OpPoolError)?;
        Ok(())
    }

    /// Accepts some `SyncCommitteeMessage` from the network and attempts to verify it, returning `Ok(_)` if
    /// it is valid to be (re)broadcast on the gossip network.
    pub fn verify_sync_committee_message_for_gossip(
        &self,
        sync_message: SyncCommitteeMessage,
        subnet_id: SyncSubnetId,
    ) -> Result<VerifiedSyncCommitteeMessage, SyncCommitteeError> {
        metrics::inc_counter(&metrics::SYNC_MESSAGE_PROCESSING_REQUESTS);
        let _timer = metrics::start_timer(&metrics::SYNC_MESSAGE_GOSSIP_VERIFICATION_TIMES);

        VerifiedSyncCommitteeMessage::verify(sync_message, subnet_id, self).inspect(|_| {
            metrics::inc_counter(&metrics::SYNC_MESSAGE_PROCESSING_SUCCESSES);
        })
    }

    /// Accepts some `SignedContributionAndProof` from the network and attempts to verify it,
    /// returning `Ok(_)` if it is valid to be (re)broadcast on the gossip network.
    pub fn verify_sync_contribution_for_gossip(
        &self,
        sync_contribution: SignedContributionAndProof<T::EthSpec>,
    ) -> Result<VerifiedSyncContribution<T>, SyncCommitteeError> {
        metrics::inc_counter(&metrics::SYNC_CONTRIBUTION_PROCESSING_REQUESTS);
        let _timer = metrics::start_timer(&metrics::SYNC_CONTRIBUTION_GOSSIP_VERIFICATION_TIMES);
        VerifiedSyncContribution::verify(sync_contribution, self).inspect(|v| {
            if let Some(event_handler) = self.event_handler.as_ref()
                && event_handler.has_contribution_subscribers()
            {
                event_handler.register(EventKind::ContributionAndProof(Box::new(
                    v.aggregate().clone(),
                )));
            }
            metrics::inc_counter(&metrics::SYNC_CONTRIBUTION_PROCESSING_SUCCESSES);
        })
    }

    /// Accepts some 'LightClientFinalityUpdate' from the network and attempts to verify it
    pub fn verify_finality_update_for_gossip(
        self: &Arc<Self>,
        light_client_finality_update: LightClientFinalityUpdate<T::EthSpec>,
        seen_timestamp: Duration,
    ) -> Result<VerifiedLightClientFinalityUpdate<T>, LightClientFinalityUpdateError> {
        VerifiedLightClientFinalityUpdate::verify(
            light_client_finality_update,
            self,
            seen_timestamp,
        )
        .inspect(|_| {
            metrics::inc_counter(&metrics::FINALITY_UPDATE_PROCESSING_SUCCESSES);
        })
    }

    #[instrument(skip_all, level = "trace")]
    pub async fn verify_data_column_sidecar_for_gossip(
        self: &Arc<Self>,
        data_column_sidecar: Arc<DataColumnSidecar<T::EthSpec>>,
        subnet_id: DataColumnSubnetId,
    ) -> Result<GossipVerifiedDataColumn<T>, GossipDataColumnError> {
        let chain = self.clone();
        self.task_executor
            .clone()
            .spawn_blocking_handle(
                move || {
                    metrics::inc_counter(&metrics::DATA_COLUMN_SIDECAR_PROCESSING_REQUESTS);
                    let _timer = metrics::start_timer(
                        &metrics::DATA_COLUMN_SIDECAR_GOSSIP_VERIFICATION_TIMES,
                    );
                    GossipVerifiedDataColumn::new(data_column_sidecar, subnet_id, &chain).inspect(
                        |_| {
                            metrics::inc_counter(
                                &metrics::DATA_COLUMN_SIDECAR_PROCESSING_SUCCESSES,
                            );
                        },
                    )
                },
                "gossip_data_column_verification_handle",
            )
            .ok_or(BeaconChainError::RuntimeShutdown)?
            .await
            .map_err(BeaconChainError::TokioJoin)?
    }

    pub fn verify_partial_data_column_header_for_gossip(
        &self,
        block_root: Hash256,
        data_column_header: PartialDataColumnHeader<T::EthSpec>,
    ) -> Result<GossipVerifiedPartialDataColumnHeader<T::EthSpec>, GossipPartialDataColumnError>
    {
        metrics::inc_counter(&metrics::PARTIAL_DATA_COLUMN_SIDECAR_HEADER_PROCESSING_REQUESTS);
        let _timer = metrics::start_timer(
            &metrics::PARTIAL_DATA_COLUMN_SIDECAR_HEADER_GOSSIP_VERIFICATION_TIMES,
        );
        let Some(assembler) = self.data_availability_checker.partial_assembler() else {
            return Err(GossipPartialDataColumnError::PartialColumnsDisabled);
        };
        if let Some(cached_header) = assembler.get_header(&block_root) {
            return if *cached_header == data_column_header {
                metrics::inc_counter(&metrics::PARTIAL_DATA_COLUMN_SIDECAR_HEADER_PROCESSING_DUPES);
                Ok(GossipVerifiedPartialDataColumnHeader::new_from_cached(
                    cached_header,
                ))
            } else {
                Err(GossipPartialDataColumnError::HeaderMismatches)
            };
        }

        GossipVerifiedPartialDataColumnHeader::new(block_root, data_column_header, self).inspect(
            |_| {
                metrics::inc_counter(
                    &metrics::PARTIAL_DATA_COLUMN_SIDECAR_HEADER_PROCESSING_SUCCESSES,
                );
            },
        )
    }

    #[instrument(skip_all, level = "trace")]
    pub async fn verify_partial_data_column_sidecar_for_gossip(
        self: &Arc<Self>,
        data_column_sidecar: Box<PartialDataColumn<T::EthSpec>>,
        seen_timestamp: Duration,
    ) -> PartialColumnVerificationResult<T::EthSpec> {
        let chain = self.clone();
        // Verification may hit the disk (Gloas bid lookup) and performs KZG verification, so it
        // must not run directly on the async runtime.
        let handle = self.task_executor.clone().spawn_blocking_handle(
            move || {
                metrics::inc_counter(&metrics::PARTIAL_DATA_COLUMN_SIDECAR_PROCESSING_REQUESTS);
                let _timer = metrics::start_timer(
                    &metrics::PARTIAL_DATA_COLUMN_SIDECAR_GOSSIP_VERIFICATION_TIMES,
                );
                let ret = validate_partial_data_column_sidecar_for_gossip(
                    data_column_sidecar,
                    &chain,
                    seen_timestamp,
                );
                if matches!(ret, PartialColumnVerificationResult::Ok(_)) {
                    metrics::inc_counter(
                        &metrics::PARTIAL_DATA_COLUMN_SIDECAR_PROCESSING_SUCCESSES,
                    );
                }
                ret
            },
            "gossip_partial_data_column_verification_handle",
        );
        let Some(handle) = handle else {
            return PartialColumnVerificationResult::Err(BeaconChainError::RuntimeShutdown.into());
        };
        handle.await.unwrap_or_else(|err| {
            PartialColumnVerificationResult::Err(BeaconChainError::TokioJoin(err).into())
        })
    }

    /// Accepts some 'LightClientOptimisticUpdate' from the network and attempts to verify it
    pub fn verify_optimistic_update_for_gossip(
        self: &Arc<Self>,
        light_client_optimistic_update: LightClientOptimisticUpdate<T::EthSpec>,
        seen_timestamp: Duration,
    ) -> Result<VerifiedLightClientOptimisticUpdate<T>, LightClientOptimisticUpdateError> {
        VerifiedLightClientOptimisticUpdate::verify(
            light_client_optimistic_update,
            self,
            seen_timestamp,
        )
        .inspect(|_| {
            metrics::inc_counter(&metrics::OPTIMISTIC_UPDATE_PROCESSING_SUCCESSES);
        })
    }

    /// Accepts some attestation-type object and attempts to verify it in the context of fork
    /// choice. If it is valid it is applied to `self.fork_choice`.
    ///
    /// Common items that implement `VerifiedAttestation`:
    ///
    /// - `VerifiedUnaggregatedAttestation`
    /// - `VerifiedAggregatedAttestation`
    pub fn apply_attestation_to_fork_choice(
        &self,
        verified: &impl VerifiedAttestation<T>,
    ) -> Result<(), Error> {
        self.canonical_head
            .fork_choice_write_lock()
            .on_attestation(
                self.slot()?,
                verified.indexed_attestation().to_ref(),
                AttestationFromBlock::False,
                &self.spec,
            )
            .map_err(Into::into)
    }

    /// Accepts an `VerifiedUnaggregatedAttestation` and attempts to apply it to the "naive
    /// aggregation pool".
    ///
    /// The naive aggregation pool is used by local validators to produce
    /// `SignedAggregateAndProof`.
    ///
    /// If the attestation is too old (low slot) to be included in the pool it is simply dropped
    /// and no error is returned.
    pub fn add_to_naive_aggregation_pool(
        &self,
        unaggregated_attestation: &impl VerifiedAttestation<T>,
    ) -> Result<(), AttestationError> {
        let _timer = metrics::start_timer(&metrics::ATTESTATION_PROCESSING_APPLY_TO_AGG_POOL);

        let attestation = unaggregated_attestation.attestation();
        if matches!(attestation, AttestationRef::Pq(_)) {
            return Ok(());
        }

        match self.naive_aggregation_pool.write().insert(attestation) {
            Ok(outcome) => trace!(
                ?outcome,
                index = attestation.committee_index(),
                slot = attestation.data().slot.as_u64(),
                "Stored unaggregated attestation"
            ),
            Err(NaiveAggregationError::SlotTooLow {
                slot,
                lowest_permissible_slot,
            }) => {
                trace!(
                    lowest_permissible_slot = lowest_permissible_slot.as_u64(),
                    slot = slot.as_u64(),
                    "Refused to store unaggregated attestation"
                );
            }
            Err(e) => {
                error!(
                    error = ?e,
                    index = attestation.committee_index(),
                    slot = attestation.data().slot.as_u64(),
                    "Failed to store unaggregated attestation"
                );
                return Err(Error::from(e).into());
            }
        };

        Ok(())
    }

    /// Accepts a `VerifiedSyncCommitteeMessage` and attempts to apply it to the "naive
    /// aggregation pool".
    ///
    /// The naive aggregation pool is used by local validators to produce
    /// `SignedContributionAndProof`.
    ///
    /// If the sync message is too old (low slot) to be included in the pool it is simply dropped
    /// and no error is returned.
    pub fn add_to_naive_sync_aggregation_pool(
        &self,
        verified_sync_committee_message: VerifiedSyncCommitteeMessage,
    ) -> Result<VerifiedSyncCommitteeMessage, SyncCommitteeError> {
        let sync_message = verified_sync_committee_message.sync_message();
        let positions_by_subnet_id: &HashMap<SyncSubnetId, Vec<usize>> =
            verified_sync_committee_message.subnet_positions();
        for (subnet_id, positions) in positions_by_subnet_id.iter() {
            for position in positions {
                let _timer =
                    metrics::start_timer(&metrics::SYNC_CONTRIBUTION_PROCESSING_APPLY_TO_AGG_POOL);
                let contribution = SyncCommitteeContribution::from_message(
                    sync_message,
                    subnet_id.into(),
                    *position,
                )?;

                match self
                    .naive_sync_aggregation_pool
                    .write()
                    .insert(&contribution)
                {
                    Ok(outcome) => trace!(
                        ?outcome,
                        index = sync_message.validator_index,
                        slot = sync_message.slot.as_u64(),
                        "Stored unaggregated sync committee message"
                    ),
                    Err(NaiveAggregationError::SlotTooLow {
                        slot,
                        lowest_permissible_slot,
                    }) => {
                        trace!(
                            lowest_permissible_slot = lowest_permissible_slot.as_u64(),
                            slot = slot.as_u64(),
                            "Refused to store unaggregated sync committee message"
                        );
                    }
                    Err(e) => {
                        error!(
                            error = ?e,
                            index = sync_message.validator_index,
                            slot = sync_message.slot.as_u64(),
                            "Failed to store unaggregated sync committee message"
                        );
                        return Err(Error::from(e).into());
                    }
                };
            }
        }
        Ok(verified_sync_committee_message)
    }

    /// Accepts a `VerifiedAttestation` and attempts to apply it to `self.op_pool`.
    ///
    /// The op pool is used by local block producers to pack blocks with operations.
    pub fn add_to_block_inclusion_pool<A>(
        &self,
        verified_attestation: A,
    ) -> Result<(), AttestationError>
    where
        A: VerifiedAttestation<T>,
    {
        self.add_to_block_inclusion_pool_with_origin(verified_attestation, None, None)
    }

    pub fn add_gossip_to_block_inclusion_pool<A>(
        &self,
        verified_attestation: A,
        gossip_id: impl Fn() -> String,
        measurement_id: Option<&str>,
    ) -> Result<(), AttestationError>
    where
        A: VerifiedAttestation<T>,
    {
        self.add_to_block_inclusion_pool_with_origin(
            verified_attestation,
            Some(&gossip_id),
            measurement_id,
        )
    }

    fn add_to_block_inclusion_pool_with_origin<A>(
        &self,
        verified_attestation: A,
        gossip_id: Option<&dyn Fn() -> String>,
        measurement_id: Option<&str>,
    ) -> Result<(), AttestationError>
    where
        A: VerifiedAttestation<T>,
    {
        let _timer = metrics::start_timer(&metrics::ATTESTATION_PROCESSING_APPLY_TO_OP_POOL);

        if let (AttestationRef::Pq(attestation), IndexedAttestation::Pq(indexed)) = (
            verified_attestation.attestation(),
            verified_attestation.indexed_attestation(),
        ) {
            if let Some(statement) = verified_attestation.pq_statement() {
                let epoch = self.epoch()?;
                let entry = Arc::new(operation_pool::CompactIndexedAttestationPq {
                    attestation: attestation.clone(),
                    attesting_indices: indexed.attesting_indices.iter().copied().collect(),
                    proof: indexed.proof.clone(),
                    statement: statement.clone(),
                });
                let insertion = self
                    .op_pool
                    .insert_pq_attestation_with_outcome(epoch, Arc::clone(&entry));
                if gossip_id.is_some()
                    && let Some(observer) = &self.pq_observer_merge
                {
                    observer.offer(&self.slot_clock, &entry);
                }
                let changed = insertion.changed;
                if let Some(id) = measurement_id {
                    pq_measurement::gossip::pool_result(
                        id,
                        match insertion.outcome {
                            operation_pool::PqAttestationInsertOutcome::Inserted => "inserted",
                            operation_pool::PqAttestationInsertOutcome::Covered => "covered",
                            operation_pool::PqAttestationInsertOutcome::Expired => "expired",
                            operation_pool::PqAttestationInsertOutcome::Capacity => "capacity",
                            operation_pool::PqAttestationInsertOutcome::Invalid => "invalid",
                        },
                    );
                    if insertion.outcome == operation_pool::PqAttestationInsertOutcome::Inserted {
                        if let Some(message) = pq_measurement::gossip::message(id) {
                            pq_measurement::duty::remember_message(entry.proof.as_ref(), message);
                        }
                    }
                }
                let from_network = gossip_id.is_some_and(|id| {
                    let inserted =
                        self.pq_measurement
                            .insert_network(epoch, Arc::clone(&entry), || {
                                self.slot_clock.now_duration()
                            });
                    self.record_pq_network_candidate(id, &entry, inserted);
                    inserted
                });
                if let Some(provers) = &self.pq_provers {
                    if changed {
                        provers.scheduler.aggregate_changed();
                    }
                    if from_network {
                        provers.scheduler.measurement_aggregate_changed();
                    }
                }
            }
            return Ok(());
        }

        // If there's no eth1 chain then it's impossible to produce blocks and therefore
        // useless to put things in the op pool.
        let (attestation, attesting_indices) = verified_attestation.into_attestation_and_indices();
        self.op_pool
            .insert_attestation(attestation, attesting_indices)
            .map_err(Error::from)?;

        Ok(())
    }

    /// Accepts a `VerifiedSyncContribution` and attempts to apply it to `self.op_pool`.
    ///
    /// The op pool is used by local block producers to pack blocks with operations.
    pub fn add_contribution_to_block_inclusion_pool(
        &self,
        contribution: VerifiedSyncContribution<T>,
    ) -> Result<(), SyncCommitteeError> {
        let _timer = metrics::start_timer(&metrics::SYNC_CONTRIBUTION_PROCESSING_APPLY_TO_OP_POOL);

        // If there's no eth1 chain then it's impossible to produce blocks and therefore
        // useless to put things in the op pool.
        self.op_pool
            .insert_sync_contribution(contribution.contribution())
            .map_err(Error::from)?;

        Ok(())
    }

    /// Filter an attestation from the op pool for shuffling compatibility.
    ///
    /// Use the provided `filter_cache` map to memoize results.
    pub fn filter_op_pool_attestation(
        &self,
        filter_cache: &mut HashMap<(Hash256, Epoch), bool>,
        att: &CompactAttestationRef<T::EthSpec>,
        state: &BeaconState<T::EthSpec>,
    ) -> bool {
        *filter_cache
            .entry((att.data.beacon_block_root, att.checkpoint.target_epoch))
            .or_insert_with(|| {
                self.shuffling_is_compatible(
                    &att.data.beacon_block_root,
                    att.checkpoint.target_epoch,
                    state,
                )
            })
    }

    /// Check that the shuffling at `block_root` is equal to one of the shufflings of `state`.
    ///
    /// The `target_epoch` argument determines which shuffling to check compatibility with, it
    /// should be equal to the current or previous epoch of `state`, or else `false` will be
    /// returned.
    ///
    /// The compatibility check is designed to be fast: we check that the block that
    /// determined the RANDAO mix for the `target_epoch` matches the ancestor of the block
    /// identified by `block_root` (at that slot).
    pub fn shuffling_is_compatible(
        &self,
        block_root: &Hash256,
        target_epoch: Epoch,
        state: &BeaconState<T::EthSpec>,
    ) -> bool {
        self.shuffling_is_compatible_result(block_root, target_epoch, state)
            .unwrap_or_else(|e| {
                debug!(
                    ?block_root,
                    %target_epoch,
                    reason = ?e,
                    "Skipping attestation with incompatible shuffling"
                );
                false
            })
    }

    fn shuffling_is_compatible_result(
        &self,
        block_root: &Hash256,
        target_epoch: Epoch,
        state: &BeaconState<T::EthSpec>,
    ) -> Result<bool, Error> {
        // Compute the shuffling ID for the head state in the `target_epoch`.
        let relative_epoch = RelativeEpoch::from_epoch(state.current_epoch(), target_epoch)
            .map_err(|e| Error::BeaconStateError(e.into()))?;
        let head_shuffling_id =
            AttestationShufflingId::new(self.genesis_block_root, state, relative_epoch)?;

        // Load the block's shuffling ID from fork choice. We use the variant of `get_block` that
        // checks descent from the finalized block, so there's one case where we'll spuriously
        // return `false`: where an attestation for the previous epoch nominates the pivot block
        // which is the parent block of the finalized block. Such attestations are not useful, so
        // this doesn't matter.
        let fork_choice_lock = self.canonical_head.fork_choice_read_lock();
        let block = fork_choice_lock
            .get_block(block_root)
            .ok_or(Error::AttestationHeadNotInForkChoice(*block_root))?;
        drop(fork_choice_lock);

        let block_shuffling_id = if target_epoch == block.current_epoch_shuffling_id.shuffling_epoch
        {
            block.current_epoch_shuffling_id
        } else if target_epoch == block.next_epoch_shuffling_id.shuffling_epoch {
            block.next_epoch_shuffling_id
        } else if target_epoch > block.next_epoch_shuffling_id.shuffling_epoch {
            AttestationShufflingId {
                shuffling_epoch: target_epoch,
                shuffling_decision_block: *block_root,
            }
        } else {
            debug!(
                ?block_root,
                %target_epoch,
                reason = "target epoch less than block epoch",
                "Skipping attestation with incompatible shuffling"
            );
            return Ok(false);
        };

        if head_shuffling_id == block_shuffling_id {
            Ok(true)
        } else {
            debug!(
                ?block_root,
                %target_epoch,
                ?head_shuffling_id,
                ?block_shuffling_id,
                "Skipping attestation with incompatible shuffling"
            );
            Ok(false)
        }
    }

    /// Verify a voluntary exit before allowing it to propagate on the gossip network.
    pub fn verify_voluntary_exit_for_gossip(
        &self,
        exit: SignedVoluntaryExit,
    ) -> Result<ObservationOutcome<SignedVoluntaryExit, T::EthSpec>, Error> {
        let head_snapshot = self.head().snapshot;
        let head_state = &head_snapshot.beacon_state;
        let wall_clock_epoch = self
            .slot_clock
            .now_with_future_tolerance(self.spec.maximum_gossip_clock_disparity())
            .ok_or(Error::UnableToReadSlot)?
            .epoch(T::EthSpec::slots_per_epoch());

        let validator_index = exit.message.validator_index;
        if exit.message.epoch > wall_clock_epoch {
            return Err(ExitValidationError::invalid(ExitInvalid::FutureEpoch {
                state: wall_clock_epoch,
                exit: exit.message.epoch,
            })
            .into());
        }
        if let Some(validator) = head_state.validators().get(validator_index as usize)
            && validator.exit_epoch != self.spec.far_future_epoch
        {
            return Err(
                ExitValidationError::invalid(ExitInvalid::AlreadyExited(validator_index)).into(),
            );
        }

        Ok(self
            .observed_voluntary_exits
            .lock()
            .verify_and_observe_at(exit, wall_clock_epoch, head_state, &self.spec)
            .inspect(|exit| {
                // this method is called for both API and gossip exits, so this covers all exit events
                if let Some(event_handler) = self.event_handler.as_ref()
                    && event_handler.has_exit_subscribers()
                    && let ObservationOutcome::New(exit) = exit.clone()
                {
                    event_handler.register(EventKind::VoluntaryExit(exit.into_inner()));
                }
            })?)
    }

    /// Accept a pre-verified exit and queue it for inclusion in an appropriate block.
    pub fn import_voluntary_exit(&self, exit: SigVerifiedOp<SignedVoluntaryExit, T::EthSpec>) {
        self.op_pool.insert_voluntary_exit(exit)
    }

    /// Verify a proposer slashing before allowing it to propagate on the gossip network.
    pub fn verify_proposer_slashing_for_gossip(
        &self,
        proposer_slashing: ProposerSlashingBase,
    ) -> Result<ObservationOutcome<ProposerSlashingBase, T::EthSpec>, Error> {
        let wall_clock_state = self.wall_clock_state()?;

        Ok(self.observed_proposer_slashings.lock().verify_and_observe(
            proposer_slashing,
            &wall_clock_state,
            &self.spec,
        )?)
    }

    pub fn verify_and_import_pq_proposer_slashing(
        &self,
        slashing: ProposerSlashingPq,
    ) -> Result<bool, Error> {
        let header = &slashing.signed_header_1.message;
        if self.spec.fork_name_at_slot::<T::EthSpec>(header.slot) != ForkName::Pq {
            return Err(BeaconStateError::IncorrectStateVariant.into());
        }
        if self
            .op_pool
            .contains_pq_proposer_slashing(header.proposer_index)
        {
            return Ok(false);
        }
        let head = self.head_snapshot();
        state_processing::per_block_processing::verify_proposer_slashing_pq(
            &slashing,
            &head.beacon_state,
            &self.spec,
        )?;
        Ok(self.op_pool.insert_pq_proposer_slashing(slashing))
    }

    /// Accept some proposer slashing and queue it for inclusion in an appropriate block.
    pub fn import_proposer_slashing(
        &self,
        proposer_slashing: SigVerifiedOp<ProposerSlashingBase, T::EthSpec>,
    ) {
        if let Some(event_handler) = self.event_handler.as_ref()
            && event_handler.has_proposer_slashing_subscribers()
        {
            event_handler.register(EventKind::ProposerSlashing(Box::new(
                proposer_slashing.clone().into_inner(),
            )));
        }

        self.op_pool.insert_proposer_slashing(proposer_slashing)
    }

    /// Verify an attester slashing before allowing it to propagate on the gossip network.
    pub fn verify_attester_slashing_for_gossip(
        &self,
        attester_slashing: AttesterSlashing<T::EthSpec>,
    ) -> Result<ObservationOutcome<AttesterSlashing<T::EthSpec>, T::EthSpec>, Error> {
        let wall_clock_state = self.wall_clock_state()?;

        Ok(self.observed_attester_slashings.lock().verify_and_observe(
            attester_slashing,
            &wall_clock_state,
            &self.spec,
        )?)
    }

    /// Accept a verified attester slashing and:
    ///
    /// 1. Apply it to fork choice.
    /// 2. Add it to the op pool.
    pub fn import_attester_slashing(
        &self,
        attester_slashing: SigVerifiedOp<AttesterSlashing<T::EthSpec>, T::EthSpec>,
    ) {
        // Add to fork choice.
        self.canonical_head
            .fork_choice_write_lock()
            .on_attester_slashing(attester_slashing.as_inner().to_ref());

        if let Some(event_handler) = self.event_handler.as_ref()
            && event_handler.has_attester_slashing_subscribers()
        {
            event_handler.register(EventKind::AttesterSlashing(Box::new(
                attester_slashing.clone().into_inner(),
            )));
        }

        // Add to the op pool (if we have the ability to propose blocks).
        self.op_pool.insert_attester_slashing(attester_slashing)
    }

    /// Verify a signed BLS to execution change before allowing it to propagate on the gossip network.
    pub fn verify_bls_to_execution_change_for_http_api(
        &self,
        bls_to_execution_change: SignedBlsToExecutionChange,
    ) -> Result<ObservationOutcome<SignedBlsToExecutionChange, T::EthSpec>, Error> {
        // Before checking the gossip duplicate filter, check that no prior change is already
        // in our op pool. Ignore these messages: do not gossip, do not try to override the pool.
        match self
            .op_pool
            .bls_to_execution_change_in_pool_equals(&bls_to_execution_change)
        {
            Some(true) => return Ok(ObservationOutcome::AlreadyKnown),
            Some(false) => return Err(Error::BlsToExecutionConflictsWithPool),
            None => (),
        }

        // Use the head state to save advancing to the wall-clock slot unnecessarily. The message is
        // signed with respect to the genesis fork version, and the slot check for gossip is applied
        // separately. This `Arc` clone of the head is nice and cheap.
        let head_snapshot = self.head().snapshot;
        let head_state = &head_snapshot.beacon_state;

        Ok(self
            .observed_bls_to_execution_changes
            .lock()
            .verify_and_observe(bls_to_execution_change, head_state, &self.spec)?)
    }

    /// Verify a signed BLS to execution change before allowing it to propagate on the gossip network.
    pub fn verify_bls_to_execution_change_for_gossip(
        &self,
        bls_to_execution_change: SignedBlsToExecutionChange,
    ) -> Result<ObservationOutcome<SignedBlsToExecutionChange, T::EthSpec>, Error> {
        // Ignore BLS to execution changes on gossip prior to Capella.
        if !self.current_slot_is_post_capella()? {
            return Err(Error::BlsToExecutionPriorToCapella);
        }
        self.verify_bls_to_execution_change_for_http_api(bls_to_execution_change)
            .or_else(|e| {
                // On gossip treat conflicts the same as duplicates [IGNORE].
                match e {
                    Error::BlsToExecutionConflictsWithPool => Ok(ObservationOutcome::AlreadyKnown),
                    e => Err(e),
                }
            })
    }

    /// Check if the current slot is greater than or equal to the Capella fork epoch.
    pub fn current_slot_is_post_capella(&self) -> Result<bool, Error> {
        let current_fork = self.spec.fork_name_at_slot::<T::EthSpec>(self.slot()?);
        Ok(current_fork.capella_enabled())
    }

    /// Import a BLS to execution change to the op pool.
    ///
    /// Return `true` if the change was added to the pool.
    pub fn import_bls_to_execution_change(
        &self,
        bls_to_execution_change: SigVerifiedOp<SignedBlsToExecutionChange, T::EthSpec>,
        received_pre_capella: ReceivedPreCapella,
    ) -> bool {
        if let Some(event_handler) = self.event_handler.as_ref()
            && event_handler.has_bls_to_execution_change_subscribers()
        {
            event_handler.register(EventKind::BlsToExecutionChange(Box::new(
                bls_to_execution_change.clone().into_inner(),
            )));
        }

        self.op_pool
            .insert_bls_to_execution_change(bls_to_execution_change, received_pre_capella)
    }

    /// Attempt to obtain sync committee duties from the head.
    pub fn sync_committee_duties_from_head(
        &self,
        epoch: Epoch,
        validator_indices: &[u64],
    ) -> Result<Vec<Result<Option<SyncDuty>, BeaconStateError>>, Error> {
        self.with_head(move |head| {
            head.beacon_state
                .get_sync_committee_duties(epoch, validator_indices, &self.spec)
                .map_err(Error::SyncDutiesError)
        })
    }

    /// A convenience method for spawning a blocking task. It maps an `Option` and
    /// `tokio::JoinError` into a single `BeaconChainError`.
    pub(crate) async fn spawn_blocking_handle<F, R>(
        &self,
        task: F,
        name: &'static str,
    ) -> Result<R, Error>
    where
        F: FnOnce() -> R + Send + 'static,
        R: Send + 'static,
    {
        let handle = self
            .task_executor
            .spawn_blocking_handle(task, name)
            .ok_or(Error::RuntimeShutdown)?;

        handle.await.map_err(Error::TokioJoin)
    }

    /// Accepts a `chain_segment` and filters out any uninteresting blocks (e.g., pre-finalization
    /// or already-known).
    ///
    /// This method is potentially long-running and should not run on the core executor.
    #[instrument(skip_all, level = "debug")]
    pub fn filter_chain_segment(
        self: &Arc<Self>,
        chain_segment: Vec<RangeSyncBlock<T::EthSpec>>,
    ) -> Result<Vec<HashBlockTuple<T::EthSpec>>, Box<ChainSegmentResult>> {
        // This function will never import any blocks.
        let imported_blocks = vec![];
        let mut filtered_chain_segment = Vec::with_capacity(chain_segment.len());
        let checkpoint_root = self.store.get_split_info().block_root;

        // Produce a list of the parent root and slot of the child of each block.
        //
        // E.g., `children[0] == (chain_segment[1].parent_root(), chain_segment[1].slot())`
        let children = chain_segment
            .iter()
            .skip(1)
            .map(|block| (block.parent_root(), block.slot()))
            .collect::<Vec<_>>();

        for (i, block) in chain_segment.into_iter().enumerate() {
            // Ensure the block is the correct structure for the fork at `block.slot()`.
            if let Err(e) = block.as_block().fork_name(&self.spec) {
                return Err(Box::new(ChainSegmentResult::Failed {
                    imported_blocks,
                    error: BlockError::InconsistentFork(e),
                }));
            }

            let block_root = block.block_root();

            if let Some((child_parent_root, child_slot)) = children.get(i) {
                // If this block has a child in this chain segment, ensure that its parent root matches
                // the root of this block.
                //
                // Without this check it would be possible to have a block verified using the
                // incorrect shuffling. That would be bad, mmkay.
                if block_root != *child_parent_root {
                    return Err(Box::new(ChainSegmentResult::Failed {
                        imported_blocks,
                        error: BlockError::NonLinearParentRoots,
                    }));
                }

                // Ensure that the slots are strictly increasing throughout the chain segment.
                if *child_slot <= block.slot() {
                    return Err(Box::new(ChainSegmentResult::Failed {
                        imported_blocks,
                        error: BlockError::NonLinearSlots,
                    }));
                }
            }

            // The envelope needs import only if it's a Gloas block with an envelope and
            // the envelope isn't already in fork choice.
            let range_sync_envelope_needs_import = matches!(
                block,
                RangeSyncBlock::Gloas {
                    envelope: Some(_),
                    ..
                }
            ) && !self
                .canonical_head
                .fork_choice_read_lock()
                .is_payload_received(&block_root);

            match check_block_relevancy(block.as_block(), block_root, self) {
                // If the block is relevant, add it to the filtered chain segment.
                Ok(_) => filtered_chain_segment.push((block_root, block)),
                Err(BlockError::DuplicateFullyImported(_)) if range_sync_envelope_needs_import => {
                    filtered_chain_segment.push((block_root, block));
                }
                // If the block is already known, simply ignore this block.
                //
                // Note that `check_block_relevancy` is incapable of returning
                // `DuplicateImportStatusUnknown` so we don't need to handle that case here.
                Err(BlockError::DuplicateFullyImported(_)) => continue,
                // If the block is the genesis block, simply ignore this block.
                Err(BlockError::GenesisBlock) => continue,
                // If the block is is for a finalized slot, simply ignore this block.
                //
                // The block is either:
                //
                // 1. In the canonical finalized chain.
                // 2. In some non-canonical chain at a slot that has been finalized already.
                //
                // In the case of (1), there's no need to re-import and later blocks in this
                // segment might be useful.
                // This changes slightly post-gloas because the checkpoint sync block can be
                // imported without its corresponding envelope. If the block we are processing is
                // the checkpoint block then we still add it to the filtered chain segment so that
                // its envelope can be processed.
                //
                // In the case of (2), skipping the block is valid since we should never import it.
                // However, we will potentially get a `ParentUnknown` on a later block. The sync
                // protocol will need to ensure this is handled gracefully.
                Err(BlockError::WouldRevertFinalizedSlot { .. }) => {
                    if range_sync_envelope_needs_import && checkpoint_root == block_root {
                        filtered_chain_segment.push((block_root, block));
                    }
                }
                // The block has a known parent that does not descend from the finalized block.
                // There is no need to process this block or any children.
                Err(BlockError::NotFinalizedDescendant { block_parent_root }) => {
                    return Err(Box::new(ChainSegmentResult::Failed {
                        imported_blocks,
                        error: BlockError::NotFinalizedDescendant { block_parent_root },
                    }));
                }
                // If there was an error whilst determining if the block was invalid, return that
                // error.
                Err(BlockError::BeaconChainError(e)) => {
                    return Err(Box::new(ChainSegmentResult::Failed {
                        imported_blocks,
                        error: BlockError::BeaconChainError(e),
                    }));
                }
                // If the block was decided to be irrelevant for any other reason, don't include
                // this block or any of it's children in the filtered chain segment.
                _ => break,
            }
        }

        Ok(filtered_chain_segment)
    }

    /// Attempt to verify and import a chain of blocks to `self`.
    ///
    /// The provided blocks _must_ each reference the previous block via `block.parent_root` (i.e.,
    /// be a chain). An error will be returned if this is not the case.
    ///
    /// This operation is not atomic; if one of the blocks in the chain is invalid then some prior
    /// blocks might be imported.
    ///
    /// This method is generally much more efficient than importing each block using
    /// `Self::process_block`.
    pub async fn process_chain_segment(
        self: &Arc<Self>,
        chain_segment: Vec<RangeSyncBlock<T::EthSpec>>,
        notify_execution_layer: NotifyExecutionLayer,
    ) -> ChainSegmentResult {
        for block in chain_segment.iter() {
            if let Err(error) = self.check_invalid_block_roots(block.block_root()) {
                return ChainSegmentResult::Failed {
                    imported_blocks: vec![],
                    error,
                };
            }
        }

        let mut imported_blocks = vec![];

        // Filter uninteresting blocks from the chain segment in a blocking task.
        let chain = self.clone();
        let filtered_chain_segment_future = self.spawn_blocking_handle(
            move || chain.filter_chain_segment(chain_segment),
            "filter_chain_segment",
        );
        let mut filtered_chain_segment = match filtered_chain_segment_future.await {
            Ok(Ok(filtered_segment)) => filtered_segment,
            Ok(Err(segment_result)) => return *segment_result,
            Err(error) => {
                return ChainSegmentResult::Failed {
                    imported_blocks,
                    error: BlockError::BeaconChainError(error.into()),
                };
            }
        };

        while let Some((_root, block)) = filtered_chain_segment.first() {
            // Determine the epoch of the first block in the remaining segment.
            let start_epoch = block.epoch();

            // The `last_index` indicates the position of the first block in an epoch greater
            // than the current epoch: partitioning the blocks into a run of blocks in the same
            // epoch and everything else. These same-epoch blocks can all be signature-verified with
            // the same `BeaconState`.
            let last_index = filtered_chain_segment
                .iter()
                .position(|(_root, block)| block.epoch() > start_epoch)
                .unwrap_or(filtered_chain_segment.len());

            let mut blocks = filtered_chain_segment.split_off(last_index);
            std::mem::swap(&mut blocks, &mut filtered_chain_segment);

            // Here, we are special casing the checkpoint sync block's envelope processing.
            // Post-gloas, if the first filtered block is the checkpoint block, range
            // sync may still need to process its envelope so that the first post-checkpoint
            // child can resolve its parent payload status.
            // The block is an anchor, so there won't be a parent present in fork choice,
            // so we need to avoid processing it.
            let checkpoint_root = self.store.get_split_info().block_root;
            if matches!(blocks.first(), Some((root, _)) if *root == checkpoint_root) {
                let (block_root, block) = blocks.remove(0);
                let block_slot = block.slot();

                if let RangeSyncBlock::Gloas {
                    block,
                    envelope: Some(envelope),
                    ..
                } = block
                {
                    let chain = self.clone();
                    if let Err(error) = async move {
                        verify_columns_against_block(&chain.kzg, &block, &envelope.columns)
                            .map_err(BlockError::AvailabilityCheck)?;

                        self.process_range_sync_envelope(envelope, block_root, block)
                            .await
                            .map_err(BlockError::from)?;

                        Ok::<(), BlockError>(())
                    }
                    .await
                    {
                        return ChainSegmentResult::Failed {
                            imported_blocks,
                            error,
                        };
                    }
                }
                imported_blocks.push((block_root, block_slot));
            }

            // Extract envelopes before passing blocks to signature verification.
            let envelopes: Vec<_> = blocks
                .iter()
                .map(|(_, block)| match block {
                    RangeSyncBlock::Gloas { envelope, .. } => envelope.clone(),
                    RangeSyncBlock::Base(_) => None,
                })
                .collect();

            let chain = self.clone();
            let signature_verification_future = self.spawn_blocking_handle(
                move || signature_verify_chain_segment(blocks, &chain),
                "signature_verify_chain_segment",
            );

            // Verify the signature of the blocks, returning early if the signature is invalid.
            let signature_verified_blocks = match signature_verification_future.await {
                Ok(Ok(blocks)) => blocks,
                Ok(Err(error)) => {
                    return ChainSegmentResult::Failed {
                        imported_blocks,
                        error,
                    };
                }
                Err(error) => {
                    return ChainSegmentResult::Failed {
                        imported_blocks,
                        error: BlockError::BeaconChainError(error.into()),
                    };
                }
            };

            // Import the blocks into the chain.
            for (signature_verified_block, maybe_envelope) in
                signature_verified_blocks.into_iter().zip(envelopes)
            {
                let block_slot = signature_verified_block.slot();
                let block_root = signature_verified_block.block_root();
                let block = signature_verified_block.block_cloned();
                match self
                    .process_block(
                        block_root,
                        signature_verified_block,
                        notify_execution_layer,
                        BlockImportSource::RangeSync,
                        || Ok(()),
                    )
                    .await
                {
                    Ok(status) => {
                        match status {
                            AvailabilityProcessingStatus::Imported(slot, block_root) => {
                                // The block was imported successfully.
                                imported_blocks.push((block_root, slot));
                            }
                            AvailabilityProcessingStatus::MissingComponents(slot, block_root) => {
                                warn!(
                                    ?block_root,
                                    %slot,
                                    "Blobs missing in response to range request"
                                );
                                return ChainSegmentResult::Failed {
                                    imported_blocks,
                                    error: BlockError::AvailabilityCheck(
                                        AvailabilityCheckError::MissingBlobs,
                                    ),
                                };
                            }
                        }
                    }
                    Err(BlockError::DuplicateFullyImported(block_root)) => {
                        // Block was already imported, envelope might need re-import
                        imported_blocks.push((block_root, block_slot));
                    }
                    Err(error) => {
                        return ChainSegmentResult::Failed {
                            imported_blocks,
                            error,
                        };
                    }
                }

                // Process the envelope after the block has been imported.
                if let Some(envelope) = maybe_envelope
                    && let Err(e) = self
                        .process_range_sync_envelope(envelope, block_root, block)
                        .await
                {
                    return ChainSegmentResult::Failed {
                        imported_blocks,
                        error: BlockError::EnvelopeError(Box::new(e)),
                    };
                }
            }
        }

        ChainSegmentResult::Successful { imported_blocks }
    }

    /// Returns `Ok(GossipVerifiedBlock)` if the supplied `block` should be forwarded onto the
    /// gossip network. The block is not imported into the chain, it is just partially verified.
    ///
    /// The returned `GossipVerifiedBlock` should be provided to `Self::process_block` immediately
    /// after it is returned, unless some other circumstance decides it should not be imported at
    /// all.
    ///
    /// ## Errors
    ///
    /// Returns an `Err` if the given block was invalid, or an error was encountered during
    pub async fn verify_block_for_gossip(
        self: &Arc<Self>,
        block: Arc<SignedBeaconBlock<T::EthSpec>>,
    ) -> Result<GossipVerifiedBlock<T>, BlockErrorWithRoot> {
        let chain = self.clone();
        self.task_executor
            .clone()
            .spawn_blocking_handle(
                move || {
                    let slot = block.slot();
                    let graffiti_string = block.message().body().graffiti().as_utf8_lossy();

                    match GossipVerifiedBlock::new(block, &chain) {
                        Ok(verified) => {
                            let commitments_formatted = verified.block.commitments_formatted();
                            debug!(
                                graffiti = graffiti_string,
                                %slot,
                                root = ?verified.block_root(),
                                commitments = commitments_formatted,
                                "Successfully verified gossip block"
                            );

                            Ok(verified)
                        }
                        Err(e) => {
                            debug!(
                                error = e.error.to_string(),
                                graffiti = graffiti_string,
                                %slot,
                                "Rejected gossip block"
                            );

                            Err(e)
                        }
                    }
                },
                "gossip_block_verification_handle",
            )
            .ok_or(BeaconChainError::RuntimeShutdown)?
            .await
            .map_err(BeaconChainError::TokioJoin)?
    }

    /// Cache the data columns in the processing cache, process it, then evict it from the cache if it was
    /// imported or errors.
    /// Only accepts full columns. Partials are handled via PartialDataColumnAssembler.
    #[instrument(skip_all, level = "debug")]
    pub async fn process_gossip_data_columns(
        self: &Arc<Self>,
        data_columns: Vec<GossipVerifiedDataColumn<T>>,
        publish_fn: impl FnOnce() -> Result<(), BlockError>,
    ) -> Result<AvailabilityProcessingStatus, BlockError> {
        let Ok((slot, block_root)) = data_columns
            .iter()
            .map(|c| (c.slot(), c.block_root()))
            .unique()
            .exactly_one()
        else {
            return Err(BlockError::InternalError(
                "Columns should be from the same block".to_string(),
            ));
        };

        if self.is_block_data_imported(block_root) {
            return Err(BlockError::DuplicateFullyImported(block_root));
        }

        self.emit_sse_data_column_sidecar_events(
            &block_root,
            data_columns.iter().map(|column| column.as_data_column()),
        );

        self.check_gossip_data_columns_availability_and_import(
            slot,
            block_root,
            data_columns,
            publish_fn,
        )
        .await
    }

    /// Process a gossip-verified partial data column by attempting to merge it into the appropriate
    /// store for its fork (the Fulu assembler, or the Gloas pending payload cache). Returns the
    /// merge result, which indicates whether any column was completed.
    #[instrument(skip_all, level = "debug")]
    pub async fn process_gossip_partial_data_column(
        self: &Arc<Self>,
        verified_partial: GossipVerifiedPartialDataColumn<T::EthSpec>,
    ) -> Result<ProcessedPartialColumnStatus<T::EthSpec>, BlockError> {
        let slot = verified_partial.slot();
        let column = verified_partial.as_partial_column();
        let block_root = *column.block_root();
        let column_index = *column.index();
        let index_str = column_index.to_string();
        metrics::inc_counter_vec_by(
            &metrics::BEACON_PARTIAL_MESSAGE_CELLS_RECEIVED_TOTAL,
            &[index_str.as_str()],
            column.sidecar().column().len() as u64,
        );

        // Check if we have custody of this column
        let sampling_columns = self
            .custody_context
            .sampling_columns_for_epoch(slot.epoch(T::EthSpec::slots_per_epoch()));
        if !sampling_columns.contains(&column_index) {
            return Ok(None);
        }

        if self.is_block_data_imported(block_root) {
            return Err(BlockError::DuplicateFullyImported(block_root));
        }

        let (merge_result, gloas_availability) = match verified_partial {
            GossipVerifiedPartialDataColumn::PreGloas { column, header } => {
                let verified_partial =
                    KzgVerifiedCustodyPartialDataColumnFulu::from_asserted_custody(column);
                // Fulu: merge via the partial assembler.
                let Some(assembler) = self.data_availability_checker.partial_assembler() else {
                    // Partial messages are apparently not activated
                    return Ok(None);
                };
                let merge_result = assembler
                    .merge_partials(block_root, vec![verified_partial], header.into_header())
                    .ok_or_else(|| {
                        BlockError::InternalError("No assembly found for block".to_string())
                    })?;
                (merge_result, None)
            }
            GossipVerifiedPartialDataColumn::PostGloas { column, bid } => {
                let verified_partial =
                    KzgVerifiedCustodyPartialDataColumnGloas::from_asserted_custody(column);
                // Gloas: merge directly into the pending payload cache.
                let (availability, merge_result) = self
                    .pending_payload_cache
                    .merge_partial_data_columns(block_root, &[verified_partial], &bid)
                    .map_err(BlockError::from)?;
                (merge_result, Some(availability))
            }
        };

        metrics::inc_counter_vec_by(
            &metrics::BEACON_PARTIAL_MESSAGE_USEFUL_CELLS_TOTAL,
            &[index_str.as_str()],
            merge_result.added_cells as u64,
        );

        if !merge_result.full_columns.is_empty() {
            metrics::inc_counter_vec_by(
                &metrics::BEACON_PARTIAL_MESSAGE_COLUMN_COMPLETIONS_TOTAL,
                &[index_str.as_str()],
                merge_result.full_columns.len() as u64,
            );

            self.emit_sse_data_column_sidecar_events(
                &block_root,
                merge_result
                    .full_columns
                    .iter()
                    .map(|column| column.as_data_column()),
            );
        }

        let availability = if let Some(availability) = gloas_availability {
            self.process_payload_envelope_availability(slot, availability, || Ok(()))
                .await?
        } else if !merge_result.full_columns.is_empty() {
            // The above branch already handles gloas availability, so we only care about Fulu here.
            let availability = self
                .data_availability_checker
                .put_kzg_verified_custody_data_columns(
                    block_root,
                    merge_result.full_columns.clone(),
                )
                .map_err(BlockError::from)?;
            self.process_availability(slot, availability, || Ok(()))
                .await?
        } else {
            AvailabilityProcessingStatus::MissingComponents(slot, block_root)
        };

        Ok(Some((availability, merge_result)))
    }

    /// Cache the blobs in the processing cache, process it, then evict it from the cache if it was
    /// imported or errors.
    #[instrument(skip_all, level = "debug")]
    pub async fn process_rpc_blobs(
        self: &Arc<Self>,
        slot: Slot,
        block_root: Hash256,
        blobs: FixedBlobSidecarList<T::EthSpec>,
    ) -> Result<AvailabilityProcessingStatus, BlockError> {
        if self.is_block_data_imported(block_root) {
            return Err(BlockError::DuplicateFullyImported(block_root));
        }

        for blob in &blobs {
            if let Some(blob) = blob.as_ref() {
                // Reject RPC blobs referencing unknown parents. Otherwise we allow potentially invalid data
                // into the da_checker, where invalid = descendant of invalid blocks.
                // Note: blobs should have at least one item and all items have the same parent root.
                if !self
                    .canonical_head
                    .fork_choice_read_lock()
                    .contains_block(&blob.block_parent_root())
                {
                    return Err(BlockError::ParentUnknown {
                        parent_root: blob.block_parent_root(),
                        parent_block_hash: None,
                    });
                }
            }
        }

        self.emit_sse_blob_sidecar_events(&block_root, blobs.iter().flatten().map(Arc::as_ref));

        self.check_rpc_blob_availability_and_import(slot, block_root, blobs)
            .await
    }

    /// Process blobs retrieved from the EL and returns the `AvailabilityProcessingStatus`.
    pub async fn process_engine_blobs_fulu(
        self: &Arc<Self>,
        slot: Slot,
        block_root: Hash256,
        engine_get_blobs_output: Vec<KzgVerifiedCustodyDataColumn<T::EthSpec>>,
    ) -> Result<AvailabilityProcessingStatus, BlockError> {
        // If this block has already been imported to forkchoice it must have been available, so
        // we don't need to process its blobs again.
        if self
            .canonical_head
            .fork_choice_read_lock()
            .contains_block(&block_root)
        {
            return Err(BlockError::DuplicateFullyImported(block_root));
        }

        self.emit_sse_data_column_sidecar_events(
            &block_root,
            engine_get_blobs_output
                .iter()
                .map(|column| column.as_data_column()),
        );

        self.check_engine_blobs_availability_and_import(slot, block_root, engine_get_blobs_output)
            .await
    }

    fn emit_sse_blob_sidecar_events<'a, I>(self: &Arc<Self>, block_root: &Hash256, blobs_iter: I)
    where
        I: Iterator<Item = &'a BlobSidecar<T::EthSpec>>,
    {
        if let Some(event_handler) = self.event_handler.as_ref()
            && event_handler.has_blob_sidecar_subscribers()
        {
            let imported_blobs = self
                .data_availability_checker
                .cached_blob_indexes(block_root)
                .unwrap_or_default();
            let new_blobs = blobs_iter.filter(|b| !imported_blobs.contains(&b.index));

            for blob in new_blobs {
                event_handler.register(EventKind::BlobSidecar(SseBlobSidecar::from_blob_sidecar(
                    blob,
                )));
            }
        }
    }

    fn emit_sse_data_column_sidecar_events<'a, I>(
        self: &Arc<Self>,
        block_root: &Hash256,
        data_columns_iter: I,
    ) where
        I: Iterator<Item = &'a DataColumnSidecar<T::EthSpec>>,
    {
        if let Some(event_handler) = self.event_handler.as_ref()
            && event_handler.has_data_column_sidecar_subscribers()
        {
            let mut data_columns_iter = data_columns_iter.peekable();
            let Some(slot) = data_columns_iter.peek().map(|col| col.slot()) else {
                return;
            };
            let imported_data_columns = self
                .cached_data_column_indexes(block_root, slot.epoch(T::EthSpec::slots_per_epoch()))
                .unwrap_or_default();
            let new_data_columns =
                data_columns_iter.filter(|b| !imported_data_columns.contains(b.index()));

            for data_column in new_data_columns {
                event_handler.register(EventKind::DataColumnSidecar(
                    SseDataColumnSidecar::from_data_column_sidecar(data_column),
                ));
            }
        }
    }

    /// Cache the columns in the processing cache, process it, then evict it from the cache if it was
    /// imported or errors.
    // TODO(gloas) we need a separate code path for gloas. See TODO's below.
    pub async fn process_rpc_custody_columns(
        self: &Arc<Self>,
        custody_columns: DataColumnSidecarList<T::EthSpec>,
    ) -> Result<AvailabilityProcessingStatus, BlockError> {
        let Ok(block_root) = custody_columns
            .iter()
            .map(|c| c.block_root())
            .unique()
            .exactly_one()
        else {
            return Err(BlockError::InternalError(
                "Columns should be from the same block".to_string(),
            ));
        };

        if self.is_block_data_imported(block_root) {
            return Err(BlockError::DuplicateFullyImported(block_root));
        }

        // Gloas data column sidecars carry no signed block header, so their slot is untrusted until
        // checked against the bid. The import below uses the slot to choose between Fulu and Gloas
        // handling, and KZG verification does not cover it.
        //
        // Check every column individually: a batch can combine columns from several custody peers,
        // and a per-column error lets sync penalize only the peer that served the offending column.
        let bid = if custody_columns
            .iter()
            .any(|c| matches!(c.as_ref(), DataColumnSidecar::Gloas(_)))
        {
            let bid = self.get_or_load_gloas_payload_bid(block_root).await?;
            let block_slot = bid.message().slot();
            if let Some(column) = custody_columns.iter().find(|c| c.slot() != block_slot) {
                return Err(BlockError::DataColumnSlotMismatch {
                    column_index: *column.index(),
                    block_slot,
                    data_column_slot: column.slot(),
                });
            }
            Some(bid)
        } else {
            None
        };

        // All columns share a slot at this point: Gloas columns were checked against the bid above,
        // and Fulu columns derive `block_root` from their signed block header.
        let Some(slot) = custody_columns.first().map(|c| c.slot()) else {
            return Err(BlockError::InternalError("No columns provided".to_string()));
        };

        // Reject RPC columns referencing unknown parents. Otherwise we allow potentially invalid data
        // into the da_checker, where invalid = descendant of invalid blocks.
        // Note: custody_columns should have at least one item and all items have the same parent root.
        // TODO(gloas) ensure this check is no longer relevant post gloas
        if let Some(parent_root) = custody_columns
            .iter()
            .filter_map(|c| match c.as_ref() {
                DataColumnSidecar::Fulu(column) => Some(column.block_parent_root()),
                _ => None,
            })
            .next()
            && !self
                .canonical_head
                .fork_choice_read_lock()
                .contains_block(&parent_root)
        {
            return Err(BlockError::ParentUnknown {
                parent_root,
                parent_block_hash: None,
            });
        }

        self.emit_sse_data_column_sidecar_events(
            &block_root,
            custody_columns.iter().map(|column| column.as_ref()),
        );

        self.check_rpc_custody_columns_availability_and_import(
            slot,
            block_root,
            custody_columns,
            bid,
        )
        .await
    }

    pub async fn reconstruct_data_columns(
        self: &Arc<Self>,
        slot: Slot,
        block_root: Hash256,
    ) -> Result<
        Option<(
            AvailabilityProcessingStatus,
            DataColumnSidecarList<T::EthSpec>,
        )>,
        BlockError,
    > {
        // As of now we only reconstruct data columns on supernodes, so if all availability data
        // for the block is already imported, there's nothing left to reconstruct.
        if self.is_block_data_imported(block_root) {
            return Ok(None);
        }

        let is_gloas = self
            .spec
            .fork_name_at_slot::<T::EthSpec>(slot)
            .gloas_enabled();

        if is_gloas {
            let pending_payload_cache = self.pending_payload_cache.clone();
            let result = self
                .task_executor
                .spawn_blocking_with_rayon_async(RayonPoolType::HighPriority, move || {
                    pending_payload_cache.reconstruct_data_columns(&block_root)
                })
                .await
                .map_err(|_| BlockError::from(BeaconChainError::RuntimeShutdown))?
                .map_err(BlockError::from)?;

            match result {
                DataColumnReconstructionResultGloas::Success((
                    availability,
                    data_columns_to_publish,
                )) => {
                    let Some(slot) = data_columns_to_publish.first().map(|d| d.slot()) else {
                        return Ok(None);
                    };

                    Ok(self
                        .process_payload_envelope_availability(slot, availability, || Ok(()))
                        .await
                        .map(|status| Some((status, data_columns_to_publish)))?)
                }
                DataColumnReconstructionResultGloas::NotStarted(reason)
                | DataColumnReconstructionResultGloas::RecoveredColumnsNotImported(reason) => {
                    metrics::inc_counter_vec(
                        &metrics::KZG_DATA_COLUMN_RECONSTRUCTION_INCOMPLETE_TOTAL,
                        &[reason],
                    );
                    Ok(None)
                }
            }
        } else {
            let data_availability_checker = self.data_availability_checker.clone();
            let result = self
                .task_executor
                .spawn_blocking_with_rayon_async(RayonPoolType::HighPriority, move || {
                    data_availability_checker.reconstruct_data_columns(&block_root)
                })
                .await
                .map_err(|_| BlockError::from(BeaconChainError::RuntimeShutdown))?
                .map_err(BlockError::from)?;

            match result {
                DataColumnReconstructionResultV1::Success((
                    availability,
                    data_columns_to_publish,
                )) => {
                    let Some(slot) = data_columns_to_publish.first().map(|d| d.slot()) else {
                        return Ok(None);
                    };

                    Ok(self
                        .process_availability(slot, availability, || Ok(()))
                        .await
                        .map(|status| Some((status, data_columns_to_publish)))?)
                }
                DataColumnReconstructionResultV1::NotStarted(reason)
                | DataColumnReconstructionResultV1::RecoveredColumnsNotImported(reason) => {
                    metrics::inc_counter_vec(
                        &metrics::KZG_DATA_COLUMN_RECONSTRUCTION_INCOMPLETE_TOTAL,
                        &[reason],
                    );
                    Ok(None)
                }
            }
        }
    }

    /// Check for known and configured invalid block roots before processing.
    pub fn check_invalid_block_roots(&self, block_root: Hash256) -> Result<(), BlockError> {
        if self.config.invalid_block_roots.contains(&block_root) {
            Err(BlockError::KnownInvalidExecutionPayload(block_root))
        } else {
            Ok(())
        }
    }

    /// Returns true when no further availability data for `block_root` should be processed.
    ///
    /// Pre-Gloas:
    /// - true once the block is fully imported into fork choice.
    ///
    /// Gloas:
    /// - true only once the payload envelope and required data columns are fully imported.
    ///   The beacon block itself may already be present in fork choice before this is true.
    ///
    /// The fork is determined from the slot of the block in fork choice rather than a
    /// caller-supplied slot, as the latter usually originates from untrusted sidecars.
    pub fn is_block_data_imported(&self, block_root: Hash256) -> bool {
        let Some(block) = self
            .canonical_head
            .fork_choice_read_lock()
            .get_block(&block_root)
        else {
            return false;
        };

        if !self
            .spec
            .fork_name_at_slot::<T::EthSpec>(block.slot)
            .gloas_enabled()
        {
            return true;
        }

        block.payload_received
    }

    /// Returns `Ok(block_root)` if the given `unverified_block` was successfully verified and
    /// imported into the chain.
    ///
    /// Items that implement `IntoExecutionPendingBlock` include:
    ///
    /// - `SignedBeaconBlock`
    /// - `GossipVerifiedBlock`
    /// - `RpcBlock`
    ///
    /// ## Errors
    ///
    /// Returns an `Err` if the given block was invalid, or an error was encountered during
    /// verification.
    #[instrument(skip_all, fields(block_root = ?block_root, block_source = %block_source))]
    pub async fn process_block<B: IntoExecutionPendingBlock<T>>(
        self: &Arc<Self>,
        block_root: Hash256,
        unverified_block: B,
        notify_execution_layer: NotifyExecutionLayer,
        block_source: BlockImportSource,
        publish_fn: impl FnOnce() -> Result<(), BlockError>,
    ) -> Result<AvailabilityProcessingStatus, BlockError> {
        let block_slot = unverified_block.block().slot();

        // Reject future blocks before writing to the block_time_cache
        if let Ok(present_slot) = self.slot()
            && block_slot > present_slot
        {
            return Err(BlockError::FutureSlot {
                present_slot,
                block_slot,
            });
        }

        // Set observed time if not already set. Usually this should be set by gossip or RPC,
        // but just in case we set it again here (useful for tests).
        if let Some(seen_timestamp) = self.slot_clock.now_duration() {
            self.block_times_cache.write().set_time_observed(
                block_root,
                block_slot,
                seen_timestamp,
                None,
                None,
            );
        }

        // Start the Prometheus timer.
        let _full_timer = metrics::start_timer(&metrics::BLOCK_PROCESSING_TIMES);

        // Increment the Prometheus counter for block processing requests.
        metrics::inc_counter(&metrics::BLOCK_PROCESSING_REQUESTS);

        // A small closure to group the verification and import errors.
        let chain = self.clone();
        let import_block = async move {
            let execution_pending = unverified_block
                .into_execution_pending_block(block_root, &chain, notify_execution_layer)
                .inspect_err(|e| {
                    // Gossip and the HTTP API cache Gloas blocks before this verification, so
                    // that peers can fetch them by root. Stop serving a block that failed it.
                    if !matches!(
                        e,
                        BlockError::DuplicateFullyImported(_)
                            | BlockError::DuplicateImportStatusUnknown(_)
                    ) {
                        chain.pending_payload_cache.remove_block(&block_root);
                    }
                })?;

            let block = execution_pending.block.block_cloned();
            if block.fork_name_unchecked().gloas_enabled() {
                chain
                    .pending_payload_cache
                    .insert_block(block_root, block, block_source);
            } else {
                chain.data_availability_checker.put_pre_execution_block(
                    block_root,
                    block,
                    block_source,
                )?;
            };

            publish_fn()?;

            // Record the time it took to complete consensus verification.
            if let Some(timestamp) = self.slot_clock.now_duration() {
                self.block_times_cache
                    .write()
                    .set_time_consensus_verified(block_root, block_slot, timestamp)
            }

            let executed_block = chain
                .into_executed_block(execution_pending)
                .await
                .inspect_err(|_| {
                    // If the block fails execution for whatever reason (e.g. engine offline),
                    // and we keep it in the cache, then the node will NOT perform lookup and
                    // reprocess this block until the block is evicted from DA checker, causing the
                    // chain to get stuck temporarily if the block is canonical. Therefore we remove
                    // it from the cache if execution fails.
                    self.data_availability_checker
                        .remove_block_on_execution_error(&block_root);
                })?;

            // Record the *additional* time it took to wait for execution layer verification.
            if let Some(timestamp) = self.slot_clock.now_duration() {
                self.block_times_cache
                    .write()
                    .set_time_executed(block_root, block_slot, timestamp)
            }

            match executed_block {
                ExecutedBlock::Available(block) => {
                    self.import_available_block(Box::new(block)).await
                }
                ExecutedBlock::AvailabilityPending(block) => {
                    self.check_block_availability_and_import(block).await
                }
            }
        };

        // Verify and import the block.
        match import_block.await {
            // The block was successfully verified and imported. Yay.
            Ok(status @ AvailabilityProcessingStatus::Imported(slot, block_root)) => {
                debug!(
                    ?block_root,
                    %slot,
                    source = %block_source,
                    "Beacon block imported"
                );

                // Increment the Prometheus counter for block processing successes.
                metrics::inc_counter(&metrics::BLOCK_PROCESSING_SUCCESSES);

                Ok(status)
            }
            Ok(status @ AvailabilityProcessingStatus::MissingComponents(slot, block_root)) => {
                debug!(?block_root, %slot, "Beacon block awaiting blobs");

                Ok(status)
            }
            Err(BlockError::BeaconChainError(e)) => {
                match e.as_ref() {
                    BeaconChainError::TokioJoin(e) => {
                        debug!(
                            error = ?e,
                            "Beacon block processing cancelled"
                        );
                    }
                    _ => {
                        // There was an error whilst attempting to verify and import the block. The block might
                        // be partially verified or partially imported.
                        crit!(
                            error = ?e,
                            "Beacon block processing error"
                        );
                    }
                };
                Err(BlockError::BeaconChainError(e))
            }
            // The block failed verification.
            Err(other) => {
                debug!(reason = other.to_string(), "Beacon block rejected");
                Err(other)
            }
        }
    }

    /// Accepts a fully-verified block and awaits on its payload verification handle to
    /// get a fully `ExecutedBlock`.
    ///
    /// An error is returned if the verification handle couldn't be awaited.
    #[instrument(skip_all, level = "debug")]
    pub async fn into_executed_block(
        self: Arc<Self>,
        execution_pending_block: ExecutionPendingBlock<T>,
    ) -> Result<ExecutedBlock<T::EthSpec>, BlockError> {
        let ExecutionPendingBlock {
            block,
            import_data,
            payload_verification_handle,
        } = execution_pending_block;

        let payload_verification_outcome = payload_verification_handle
            .await
            .map_err(BeaconChainError::TokioJoin)?
            .ok_or(BeaconChainError::RuntimeShutdown)??;

        Ok(ExecutedBlock::new(
            block,
            import_data,
            payload_verification_outcome,
        ))
    }

    /* Import methods */

    /// Checks if the block is available, and imports immediately if so, otherwise caches the block
    /// in the data availability checker.
    #[instrument(skip_all)]
    async fn check_block_availability_and_import(
        self: &Arc<Self>,
        block: AvailabilityPendingExecutedBlock<T::EthSpec>,
    ) -> Result<AvailabilityProcessingStatus, BlockError> {
        let slot = block.block.slot();
        let availability = self.data_availability_checker.put_executed_block(block)?;
        self.process_availability(slot, availability, || Ok(()))
            .await
    }

    /// Checks if the provided data column can make any cached blocks available, and imports immediately
    /// if so, otherwise caches the data column in the data availability checker.
    /// Check gossip data columns for availability and import. Only accepts full columns.
    /// Partials are handled separately via PartialDataColumnAssembler.
    async fn check_gossip_data_columns_availability_and_import(
        self: &Arc<Self>,
        slot: Slot,
        block_root: Hash256,
        data_columns: Vec<GossipVerifiedDataColumn<T>>,
        publish_fn: impl FnOnce() -> Result<(), BlockError>,
    ) -> Result<AvailabilityProcessingStatus, BlockError> {
        if let Some(slasher) = self.slasher.as_ref() {
            for data_column in &data_columns {
                // TODO(gloas) different gossip checks in gloas
                // https://github.com/ethereum/consensus-specs/blob/81458afc6aad6985c533785c8d2860d87a993241/specs/gloas/p2p-interface.md?plain=1#L385
                if let DataColumnSidecar::Fulu(c) = data_column.as_data_column() {
                    slasher.accept_block_header(c.signed_block_header.clone());
                }
            }
        }

        if self
            .spec
            .fork_name_at_slot::<T::EthSpec>(slot)
            .gloas_enabled()
        {
            let availability = self
                .pending_payload_cache
                .put_gossip_verified_data_columns(block_root, data_columns)?;
            Ok(self
                .process_payload_envelope_availability(slot, availability, publish_fn)
                .await?)
        } else {
            let availability = self
                .data_availability_checker
                .put_gossip_verified_data_columns(block_root, slot, data_columns)?;
            Ok(self
                .process_availability(slot, availability, publish_fn)
                .await?)
        }
    }

    fn check_blob_header_signature_and_slashability<'a>(
        self: &Arc<Self>,
        block_root: Hash256,
        blobs: impl IntoIterator<Item = &'a BlobSidecar<T::EthSpec>>,
    ) -> Result<(), BlockError> {
        let mut slashable_cache = self.observed_slashable.write();
        for header in blobs
            .into_iter()
            .map(|b| b.signed_block_header.clone())
            .unique()
        {
            // Return an error if *any* header signature is invalid, we do not want to import this
            // list of blobs into the DA checker. However, we will process any valid headers prior
            // to the first invalid header in the slashable cache & slasher.
            verify_header_signature::<T, BlockError>(self, &header)?;

            slashable_cache
                .observe_slashable(
                    header.message.slot,
                    header.message.proposer_index,
                    block_root,
                )
                .map_err(|e| BlockError::BeaconChainError(Box::new(e.into())))?;
            if let Some(slasher) = self.slasher.as_ref() {
                slasher.accept_block_header(header);
            }
        }
        Ok(())
    }

    /// Checks if the provided blobs can make any cached blocks available, and imports immediately
    /// if so, otherwise caches the blob in the data availability checker.
    async fn check_rpc_blob_availability_and_import(
        self: &Arc<Self>,
        slot: Slot,
        block_root: Hash256,
        blobs: FixedBlobSidecarList<T::EthSpec>,
    ) -> Result<AvailabilityProcessingStatus, BlockError> {
        self.check_blob_header_signature_and_slashability(
            block_root,
            blobs.iter().flatten().map(|b| b.as_ref()),
        )?;
        let availability = self
            .data_availability_checker
            .put_rpc_blobs(block_root, blobs, &self.slot_clock)
            .map_err(BlockError::from)?;

        self.process_availability(slot, availability, || Ok(()))
            .await
    }

    async fn check_engine_blobs_availability_and_import(
        self: &Arc<Self>,
        slot: Slot,
        block_root: Hash256,
        engine_get_blobs_output: Vec<KzgVerifiedCustodyDataColumn<T::EthSpec>>,
    ) -> Result<AvailabilityProcessingStatus, BlockError> {
        // TODO(gloas) verify that this check is no longer relevant for gloas
        self.check_data_column_sidecar_header_signature_and_slashability(
            block_root,
            engine_get_blobs_output
                .iter()
                .filter_map(|c| match c.as_data_column() {
                    DataColumnSidecar::Fulu(column) => Some(column),
                    _ => None,
                }),
        )?;
        if self
            .spec
            .fork_name_at_slot::<T::EthSpec>(slot)
            .gloas_enabled()
        {
            let availability = self
                .pending_payload_cache
                .put_kzg_verified_custody_data_columns(block_root, &engine_get_blobs_output)
                .map_err(BlockError::from)?;
            self.process_payload_envelope_availability(slot, availability, || Ok(()))
                .await
        } else {
            let availability = self
                .data_availability_checker
                .put_kzg_verified_custody_data_columns(block_root, engine_get_blobs_output)
                .map_err(BlockError::from)?;
            self.process_availability(slot, availability, || Ok(()))
                .await
        }
    }

    /// Checks if the provided columns can make any cached blocks available, and imports immediately
    /// if so, otherwise caches the columns in the data availability checker.
    ///
    /// `bid` is the Gloas bid for `block_root` if the caller has already loaded it. It is loaded
    /// here if `slot` is a Gloas slot and no bid is provided.
    async fn check_rpc_custody_columns_availability_and_import(
        self: &Arc<Self>,
        slot: Slot,
        block_root: Hash256,
        custody_columns: DataColumnSidecarList<T::EthSpec>,
        bid: Option<Arc<SignedExecutionPayloadBid<T::EthSpec>>>,
    ) -> Result<AvailabilityProcessingStatus, BlockError> {
        // TODO(gloas) ensure that this check is no longer relevant post gloas
        self.check_data_column_sidecar_header_signature_and_slashability(
            block_root,
            custody_columns.iter().filter_map(|c| match c.as_ref() {
                DataColumnSidecar::Fulu(fulu) => Some(fulu),
                _ => None,
            }),
        )?;

        if self
            .spec
            .fork_name_at_slot::<T::EthSpec>(slot)
            .gloas_enabled()
        {
            let bid = match bid {
                Some(bid) => bid,
                None => self.get_or_load_gloas_payload_bid(block_root).await?,
            };
            let availability = self
                .pending_payload_cache
                .put_rpc_custody_columns(block_root, custody_columns, &bid)
                .map_err(BlockError::from)?;
            Ok(self
                .process_payload_envelope_availability(slot, availability, || Ok(()))
                .await?)
        } else {
            let availability = self
                .data_availability_checker
                .put_rpc_custody_columns(block_root, slot, custody_columns)
                .map_err(BlockError::from)?;
            Ok(self
                .process_availability(slot, availability, || Ok(()))
                .await?)
        }
    }

    /// Load a persisted Gloas bid without blocking the async runtime.
    pub(crate) async fn get_or_load_gloas_payload_bid(
        self: &Arc<Self>,
        block_root: Hash256,
    ) -> Result<Arc<SignedExecutionPayloadBid<T::EthSpec>>, BlockError> {
        if let Some(bid) = self.pending_payload_cache.get_bid(&block_root) {
            return Ok(bid);
        }

        let chain = self.clone();
        self.spawn_blocking_handle(
            move || load_gloas_payload_bid(block_root, &chain),
            "load_gloas_payload_bid",
        )
        .await??
        .ok_or_else(|| AvailabilityCheckError::MissingBid(block_root).into())
    }

    fn check_data_column_sidecar_header_signature_and_slashability<'a>(
        self: &Arc<Self>,
        block_root: Hash256,
        custody_columns: impl IntoIterator<Item = &'a DataColumnSidecarFulu<T::EthSpec>>,
    ) -> Result<(), BlockError> {
        let mut slashable_cache = self.observed_slashable.write();
        // Process all unique block headers - previous logic assumed all headers were identical and
        // only processed the first one. However, we should not make assumptions about data received
        // from RPC.
        for header in custody_columns
            .into_iter()
            .map(|c| &c.signed_block_header)
            .unique()
        {
            // Return an error if *any* header signature is invalid, we do not want to import this
            // list of blobs into the DA checker. However, we will process any valid headers prior
            // to the first invalid header in the slashable cache & slasher.
            verify_header_signature::<T, BlockError>(self, header)?;

            slashable_cache
                .observe_slashable(
                    header.message.slot,
                    header.message.proposer_index,
                    block_root,
                )
                .map_err(|e| BlockError::BeaconChainError(Box::new(e.into())))?;
            if let Some(slasher) = self.slasher.as_ref() {
                slasher.accept_block_header(header.clone());
            }
        }
        Ok(())
    }

    /// Imports a fully available block. Otherwise, returns `AvailabilityProcessingStatus::MissingComponents`
    ///
    /// An error is returned if the block was unable to be imported. It may be partially imported
    /// (i.e., this function is not atomic).
    async fn process_availability(
        self: &Arc<Self>,
        slot: Slot,
        availability: BlockAvailability<T::EthSpec>,
        publish_fn: impl FnOnce() -> Result<(), BlockError>,
    ) -> Result<AvailabilityProcessingStatus, BlockError> {
        match availability {
            BlockAvailability::Available(block) => {
                publish_fn()?;
                self.import_available_block(block).await
            }
            BlockAvailability::MissingComponents(block_root) => Ok(
                AvailabilityProcessingStatus::MissingComponents(slot, block_root),
            ),
        }
    }

    pub(crate) async fn process_payload_envelope_availability(
        self: &Arc<Self>,
        slot: Slot,
        availability: PayloadAvailability<T::EthSpec>,
        publish_fn: impl FnOnce() -> Result<(), BlockError>,
    ) -> Result<AvailabilityProcessingStatus, BlockError> {
        match availability {
            PayloadAvailability::Available(available_envelope) => {
                publish_fn()?;
                self.import_available_execution_payload_envelope(available_envelope)
                    .await
                    .map_err(Into::into)
            }
            PayloadAvailability::MissingComponents(block_root) => Ok(
                AvailabilityProcessingStatus::MissingComponents(slot, block_root),
            ),
        }
    }

    #[instrument(skip_all)]
    pub async fn import_available_block(
        self: &Arc<Self>,
        block: Box<AvailableExecutedBlock<T::EthSpec>>,
    ) -> Result<AvailabilityProcessingStatus, BlockError> {
        let AvailableExecutedBlock {
            block,
            import_data,
            payload_verification_outcome,
        } = *block;

        let slot = block.slot();
        let BlockImportData {
            block_root,
            state,
            parent_block,
            consensus_context,
        } = import_data;

        // Record the time at which this block's blobs/data columns became available.
        if let Some(blobs_available) = block.blobs_available_timestamp() {
            self.block_times_cache.write().set_time_blob_observed(
                block_root,
                block.slot(),
                blobs_available,
            );
        }

        let block_root = {
            let chain = self.clone();
            self.spawn_blocking_handle(
                move || {
                    chain.import_block(
                        block,
                        block_root,
                        state,
                        payload_verification_outcome.payload_verification_status,
                        parent_block,
                        consensus_context,
                    )
                },
                "payload_verification_handle",
            )
            .await??
        };

        Ok(AvailabilityProcessingStatus::Imported(slot, block_root))
    }

    /// Accepts a fully-verified and available block and imports it into the chain without performing any
    /// additional verification.
    ///
    /// An error is returned if the block was unable to be imported. It may be partially imported
    /// (i.e., this function is not atomic).
    #[allow(clippy::too_many_arguments)]
    #[instrument(skip_all)]
    fn import_block(
        &self,
        signed_block: AvailableBlock<T::EthSpec>,
        block_root: Hash256,
        state: BeaconState<T::EthSpec>,
        payload_verification_status: PayloadVerificationStatus,
        parent_block: SignedBlindedBeaconBlock<T::EthSpec>,
        consensus_context: ConsensusContext<T::EthSpec>,
    ) -> Result<Hash256, BlockError> {
        let mut stage =
            pq_measurement::cl::Stage::new(pq_measurement::cl::Kind::Block, "import", || {
                let mut object = pq_measurement::cl::block_object(
                    signed_block.slot().as_u64(),
                    signed_block.message().proposer_index(),
                );
                object["beacon_block_root"] = serde_json::json!(format!("{block_root:#x}"));
                object
            });
        let result = self.import_block_observed(
            signed_block,
            block_root,
            state,
            payload_verification_status,
            parent_block,
            consensus_context,
            &mut stage,
        );
        match &result {
            Err(BlockError::DuplicateFullyImported(_)) => stage.disarm(),
            Err(error) => {
                stage.finish("error", cl_block_import_reason(error));
            }
            Ok(_) => {} // success was captured before notifications
        }
        result
    }

    #[allow(clippy::too_many_arguments)]
    fn import_block_observed(
        &self,
        signed_block: AvailableBlock<T::EthSpec>,
        block_root: Hash256,
        mut state: BeaconState<T::EthSpec>,
        payload_verification_status: PayloadVerificationStatus,
        parent_block: SignedBlindedBeaconBlock<T::EthSpec>,
        mut consensus_context: ConsensusContext<T::EthSpec>,
        cl_stage: &mut pq_measurement::cl::Stage,
    ) -> Result<Hash256, BlockError> {
        // ----------------------------- BLOCK NOT YET ATTESTABLE ----------------------------------
        // Everything in this initial section is on the hot path between processing the block and
        // being able to attest to it. DO NOT add any extra processing in this initial section
        // unless it must run before fork choice.
        // -----------------------------------------------------------------------------------------
        let current_slot = self.slot()?;
        let current_epoch = current_slot.epoch(T::EthSpec::slots_per_epoch());
        let block = signed_block.message();
        let post_exec_timer = metrics::start_timer(&metrics::BLOCK_PROCESSING_POST_EXEC_PROCESSING);

        // Check against weak subjectivity checkpoint.
        self.check_block_against_weak_subjectivity_checkpoint(block, block_root, &state)?;

        // If there are new validators in this block, update our pubkey cache.
        //
        // The only keys imported here will be ones for validators deposited in this block, because
        // the cache *must* already have been updated for the parent block when it was imported.
        // Newly deposited validators are not active and their keys are not required by other parts
        // of block processing. The reason we do this here and not after making the block attestable
        // is so we don't have to think about lock ordering with respect to the fork choice lock.
        // There are a bunch of places where we lock both fork choice and the pubkey cache and it
        // would be difficult to check that they all lock fork choice first.
        let mut ops = if state.fork_name_unchecked() == ForkName::Pq {
            // PQ verification and validator queries resolve keys in their own states. A
            // deposit on another branch can assign a different key to the same index.
            vec![]
        } else {
            let _timer = metrics::start_timer(&metrics::BLOCK_PROCESSING_PUBKEY_CACHE_LOCK);
            let pubkey_cache = self.validator_pubkey_cache.upgradable_read();

            // Only take a write lock if there are new keys to import.
            if state.validators().len() > pubkey_cache.len() {
                let _pubkey_span = debug_span!(
                    "pubkey_cache_update",
                    new_validators = tracing::field::Empty,
                    cache_len_before = pubkey_cache.len()
                )
                .entered();

                parking_lot::RwLockUpgradableReadGuard::upgrade(pubkey_cache)
                    .import_new_pubkeys(&state)?
            } else {
                vec![]
            }
        };

        // Read the cached head prior to taking the fork choice lock to avoid potential deadlocks.
        let cached_head = self.canonical_head.cached_head();
        let old_head_slot = cached_head.head_slot();

        // Take an upgradable read lock on fork choice so we can check if this block has already
        // been imported. We don't want to repeat work importing a block that is already imported.
        let fork_choice_reader = self.canonical_head.fork_choice_upgradable_read_lock();
        if fork_choice_reader.contains_block(&block_root) {
            return Err(BlockError::DuplicateFullyImported(block_root));
        }

        // Take an exclusive write-lock on fork choice. It's very important to prevent deadlocks by
        // avoiding taking other locks whilst holding this lock.
        let mut fork_choice = fork_choice_reader.upgrade();

        // Do not import a block that doesn't descend from the finalized root.
        let signed_block =
            check_block_is_finalized_checkpoint_or_descendant(self, &fork_choice, signed_block)?;
        let block = signed_block.message();

        // Register the new block with the fork choice service.
        {
            let block_delay = self
                .slot_clock
                .seconds_from_current_slot_start()
                .ok_or(Error::UnableToComputeTimeAtSlot)?;

            fork_choice
                .on_block(
                    current_slot,
                    block,
                    block_root,
                    block_delay,
                    &state,
                    payload_verification_status,
                    &self.spec,
                )
                .map_err(|e| BlockError::BeaconChainError(Box::new(e.into())))?;
        }

        // If the block is recent enough, check to see if it becomes the head block. If so, apply it
        // to the early attester cache. This will allow attestations to the block without waiting
        // for the block and state to be inserted to the database.
        //
        // Only performing this check on recent blocks avoids slowing down sync with lots of calls
        // to fork choice `get_head`.
        //
        // A head whose payload an EL has not judged is not added to the cache, since the cache
        // answers attestation requests without reaching `filter_optimistic_attestation`.
        if block.slot() + EARLY_ATTESTER_CACHE_HISTORIC_SLOTS >= current_slot {
            let fork_choice_timer = metrics::start_timer(&metrics::BLOCK_PROCESSING_FORK_CHOICE);
            match fork_choice.get_head(current_slot, &self.spec) {
                // This block became the head, add it to the early attester cache.
                Ok(head_node) if head_node.root() == block_root => {
                    if let Some(proto_block) = fork_choice.get_block(&block_root) {
                        // The head is always a finalized descendant, so `None` is unreachable here;
                        // `is_some_and` maps it to `false`.
                        let new_head_is_optimistic = fork_choice
                            .get_node_execution_status(head_node)
                            .map_err(|e| {
                                BlockError::BeaconChainError(Box::new(
                                    BeaconChainError::ForkChoiceError(e),
                                ))
                            })?
                            .is_some_and(|status| status.is_optimistic_or_invalid());

                        if !new_head_is_optimistic {
                            if let Err(e) = self.early_attester_cache.add_head_block(
                                block_root,
                                &signed_block,
                                proto_block,
                                &state,
                            ) {
                                warn!(
                                    error = ?e,
                                    "Early attester cache insert failed"
                                );
                            } else {
                                let attestable_timestamp =
                                    self.slot_clock.now_duration().unwrap_or_default();
                                self.block_times_cache.write().set_time_attestable(
                                    block_root,
                                    signed_block.slot(),
                                    attestable_timestamp,
                                )
                            }
                        }

                        // Register a server-sent-event for a new head.
                        if let Some(event_handler) = self
                            .event_handler
                            .as_ref()
                            .filter(|handler| handler.has_head_subscribers())
                        {
                            let head_slot = state.slot();
                            let state_root = block.state_root();
                            let is_epoch_transition = state.current_epoch()
                                > old_head_slot.epoch(T::EthSpec::slots_per_epoch());

                            let dependent_root = state.attester_shuffling_decision_root(
                                self.genesis_block_root,
                                RelativeEpoch::Next,
                            );
                            let prev_dependent_root = state.attester_shuffling_decision_root(
                                self.genesis_block_root,
                                RelativeEpoch::Current,
                            );

                            match (dependent_root, prev_dependent_root) {
                                (
                                    Ok(current_duty_dependent_root),
                                    Ok(previous_duty_dependent_root),
                                ) => {
                                    event_handler.register(EventKind::Head(SseHead {
                                        slot: head_slot,
                                        block: block_root,
                                        state: state_root,
                                        current_duty_dependent_root,
                                        previous_duty_dependent_root,
                                        epoch_transition: is_epoch_transition,
                                        execution_optimistic: new_head_is_optimistic,
                                    }));
                                }
                                (Err(e), _) | (_, Err(e)) => {
                                    warn!(
                                        error = ?e,
                                        "Unable to find dependent roots, cannot register head event"
                                    );
                                }
                            }
                        }

                        // Register a server-sent-event for a new head_v2
                        if let Some(event_handler) = self
                            .event_handler
                            .as_ref()
                            .filter(|handler| handler.has_head_v2_subscribers())
                        {
                            let head_slot = state.slot();
                            let state_root = block.state_root();
                            let is_epoch_transition = state.current_epoch()
                                > old_head_slot.epoch(T::EthSpec::slots_per_epoch());

                            let current_epoch_dependent_root = state
                                .attester_shuffling_decision_root(
                                    self.genesis_block_root,
                                    RelativeEpoch::Current,
                                );
                            let next_epoch_dependent_root = state.attester_shuffling_decision_root(
                                self.genesis_block_root,
                                RelativeEpoch::Next,
                            );

                            match (current_epoch_dependent_root, next_epoch_dependent_root) {
                                (
                                    Ok(current_epoch_dependent_root),
                                    Ok(next_epoch_dependent_root),
                                ) => {
                                    let fork_name =
                                        self.spec.fork_name_at_slot::<T::EthSpec>(head_slot);
                                    let head_v2 = SseHeadV2 {
                                        slot: head_slot,
                                        block: block_root,
                                        state: state_root,
                                        // Pre-Gloas: Full for the API. Post-Gloas: use head_node.payload_status.
                                        payload_status: if fork_name.gloas_enabled() {
                                            head_node.payload_status()
                                        } else {
                                            fork_choice::PayloadStatus::Full
                                        },
                                        epoch_transition: is_epoch_transition,
                                        current_epoch_dependent_root,
                                        next_epoch_dependent_root,
                                        execution_optimistic: new_head_is_optimistic,
                                    };
                                    event_handler.register(EventKind::HeadV2(Box::new(
                                        ForkVersionedResponse {
                                            version: fork_name,
                                            metadata: Default::default(),
                                            data: head_v2,
                                        },
                                    )))
                                }
                                (Err(e), _) | (_, Err(e)) => {
                                    warn!(
                                        error = ?e,
                                        "Unable to find dependent roots, cannot register head_v2 event"
                                    );
                                }
                            }
                        }
                    } else {
                        warn!(?block_root, "Early attester block missing");
                    }
                }
                // This block did not become the head, nothing to do.
                Ok(_) => (),
                Err(e) => error!(
                    error = ?e,
                    "Failed to compute head during block import"
                ),
            }
            drop(fork_choice_timer);
        }
        drop(post_exec_timer);

        // ---------------------------- BLOCK PROBABLY ATTESTABLE ----------------------------------
        // Most blocks are now capable of being attested to thanks to the `early_attester_cache`
        // cache above. Resume non-essential processing.
        //
        // It is important NOT to return errors here before the database commit, because the block
        // has already been added to fork choice and the database would be left in an inconsistent
        // state if we returned early without committing. In other words, an error here would
        // corrupt the node's database permanently.
        // -----------------------------------------------------------------------------------------
        self.import_block_update_shuffling_cache(block_root, &mut state);
        self.import_block_observe_attestations(
            block,
            &state,
            &mut consensus_context,
            current_epoch,
        );
        self.import_block_update_validator_monitor(
            block,
            &state,
            &mut consensus_context,
            current_slot,
            parent_block.slot(),
        );
        self.import_block_update_slasher(block, &state, &mut consensus_context);

        // Store the block and its state, and execute the confirmation batch for the intermediate
        // states, which will delete their temporary flags.
        // If the write fails, revert fork choice to the version from disk, else we can
        // end up with blocks in fork choice that are missing from disk.
        // See https://github.com/sigp/lighthouse/issues/2028
        let (_, signed_block, block_data) = signed_block.deconstruct();

        if let Some(blobs_or_columns_store_op) =
            self.get_blobs_or_columns_store_op(block_root, signed_block.slot(), block_data)
        {
            ops.push(blobs_or_columns_store_op);
        }

        let block = signed_block.message();
        let db_write_timer = metrics::start_timer(&metrics::BLOCK_PROCESSING_DB_WRITE);
        ops.push(StoreOp::PutBlock(block_root, signed_block.clone()));
        ops.push(StoreOp::PutState(block.state_root(), &state));

        let db_span = info_span!("persist_blocks_and_blobs").entered();

        if let Err(e) = self.store.do_atomically_with_block_and_blobs_cache(ops) {
            error!(
                error = ?e,
                "Database write failed!"
            );
            self.handle_import_db_write_error(fork_choice, block_root);
            return Err(e.into());
        }

        drop(db_span);

        // The fork choice write-lock is dropped *after* the on-disk database has been updated.
        // This prevents inconsistency between the two at the expense of concurrency.
        drop(fork_choice);

        cl_stage.finish("success", "none");

        // Keep pre-Gloas payloads available across a live transition to Gloas.
        if self.spec.is_gloas_scheduled()
            && !block.fork_name_unchecked().gloas_enabled()
            && let Ok(payload) = block.body().execution_payload()
            && payload.block_hash() != ExecutionBlockHash::zero()
        {
            self.observed_execution_payloads
                .insert(payload.block_hash(), payload.gas_limit());
        }

        // We're declaring the block "imported" at this point, since fork choice and the DB know
        // about it.
        let block_time_imported = self.slot_clock.now_duration().unwrap_or(Duration::MAX);

        // compute state proofs for light client updates before inserting the state into the
        // snapshot cache.
        if self.config.enable_light_client_server {
            self.light_client_server_cache
                .cache_state_data(
                    &self.spec, block, block_root,
                    // mutable reference on the state is needed to compute merkle proofs
                    &mut state,
                )
                .unwrap_or_else(|e| {
                    debug!("error caching light_client data {:?}", e);
                });
        }

        metrics::stop_timer(db_write_timer);

        metrics::inc_counter(&metrics::BLOCK_PROCESSING_SUCCESSES);

        // Inform the unknown block cache, in case it was waiting on this block.
        self.pre_finalization_block_cache
            .block_processed(block_root);

        self.import_block_update_metrics_and_events(
            block,
            block_root,
            block_time_imported,
            current_slot,
        );

        // Pre-verify the signatures of any deposits this block added to the `pending_deposits`
        // queue, so that builder onboarding at the gloas fork transition is a cache lookup.
        // Post-gloas the fork transition has already happened and the cache is no longer needed.
        if !state.fork_name_unchecked().gloas_enabled()
            && let Some(builder_onboarding_cache) = &self.builder_onboarding_cache
        {
            let cache = builder_onboarding_cache.clone();
            let spec = self.spec.clone();
            // Using the rayon pool here since `add_new_pending_deposits` uses rayon threads to
            // perform the signature verification in batches. We have until the fork transition
            // for the cache to be populated, so use the low priority pool.
            self.task_executor.clone().spawn_blocking_with_rayon(
                move || cache.add_new_pending_deposits::<T::EthSpec>(&state, &spec),
                RayonPoolType::LowPriority,
                "pre_verify_pending_deposits",
            );
        }

        Ok(block_root)
    }

    /// Handle a database write failure after fork choice changed during import.
    ///
    /// Poison fork choice so the diverged version is never persisted, and shut down the
    /// node. On restart, the normal startup procedure loads the last consistent fork
    /// choice from disk.
    pub(crate) fn handle_import_db_write_error(
        &self,
        // We don't actually need this value, however it's always present when we call this function
        // and it needs to be dropped to prevent a dead-lock. Requiring it to be passed here is
        // defensive programming.
        fork_choice_write_lock: ForkChoiceWriteGuard<T>,
        block_root: Hash256,
    ) {
        drop(fork_choice_write_lock);

        // Clear the early attester cache to prevent attestations which we would later be unable
        // to verify due to the failure.
        self.early_attester_cache.clear();

        self.canonical_head.poison_fork_choice();
        crit!(
            ?block_root,
            advice = "restart the node to recover the last consistent fork choice from disk",
            "Shutting down due to database write failure"
        );
        if let Err(e) = self.shutdown_sender().try_send(ShutdownReason::Failure(
            "Database write failure during block import",
        )) {
            crit!(error = ?e, "Failed to send shutdown signal");
        }
    }

    /// Check block's consistentency with any configured weak subjectivity checkpoint.
    pub(crate) fn check_block_against_weak_subjectivity_checkpoint(
        &self,
        block: BeaconBlockRef<T::EthSpec>,
        block_root: Hash256,
        state: &BeaconState<T::EthSpec>,
    ) -> Result<(), BlockError> {
        // Only perform the weak subjectivity check if it was configured.
        let Some(wss_checkpoint) = self.config.weak_subjectivity_checkpoint else {
            return Ok(());
        };
        // Note: we're using the finalized checkpoint from the head state, rather than fork
        // choice.
        //
        // We are doing this to ensure that we detect changes in finalization. It's possible
        // that fork choice has already been updated to the finalized checkpoint in the block
        // we're importing.
        let current_head_finalized_checkpoint =
            self.canonical_head.cached_head().finalized_checkpoint();
        // Compare the existing finalized checkpoint with the incoming block's finalized checkpoint.
        let new_finalized_checkpoint = state.finalized_checkpoint();

        // This ensures we only perform the check once.
        if current_head_finalized_checkpoint.epoch < wss_checkpoint.epoch
            && wss_checkpoint.epoch <= new_finalized_checkpoint.epoch
            && let Err(e) =
                self.verify_weak_subjectivity_checkpoint(wss_checkpoint, block_root, state)
        {
            let mut shutdown_sender = self.shutdown_sender();
            crit!(
                ?block_root,
                parent_root = ?block.parent_root(),
                old_finalized_epoch = ?current_head_finalized_checkpoint.epoch,
                new_finalized_epoch = ?new_finalized_checkpoint.epoch,
                weak_subjectivity_epoch = ?wss_checkpoint.epoch,
                error = ?e,
                "Weak subjectivity checkpoint verification failed while importing block!"
            );
            crit!(
                "You must use the `--purge-db` flag to clear the database and restart sync. \
                         You may be on a hostile network."
            );
            shutdown_sender
                .try_send(ShutdownReason::Failure(
                    "Weak subjectivity checkpoint verification failed. \
                             Provided block root is not a checkpoint.",
                ))
                .map_err(|err| {
                    BlockError::BeaconChainError(Box::new(
                        BeaconChainError::WeakSubjectivtyShutdownError(err),
                    ))
                })?;
            return Err(BlockError::WeakSubjectivityConflict);
        }

        Ok(())
    }

    /// Process a block for the validator monitor, including all its constituent messages.
    #[instrument(skip_all, level = "debug")]
    fn import_block_update_validator_monitor(
        &self,
        block: BeaconBlockRef<T::EthSpec>,
        state: &BeaconState<T::EthSpec>,
        ctxt: &mut ConsensusContext<T::EthSpec>,
        current_slot: Slot,
        parent_block_slot: Slot,
    ) {
        // Only register blocks with the validator monitor when the block is sufficiently close to
        // the current slot.
        if VALIDATOR_MONITOR_HISTORIC_EPOCHS as u64 * T::EthSpec::slots_per_epoch()
            + block.slot().as_u64()
            < current_slot.as_u64()
        {
            return;
        }

        // Allow the validator monitor to learn about a new valid state.
        self.validator_monitor.write().process_valid_state(
            current_slot.epoch(T::EthSpec::slots_per_epoch()),
            state,
            &self.spec,
        );

        let validator_monitor = self.validator_monitor.read();

        // Sync aggregate.
        if let Ok(sync_aggregate) = block.body().sync_aggregate() {
            // `SyncCommittee` for the sync_aggregate should correspond to the duty slot
            let duty_epoch = block.epoch();

            match self.sync_committee_at_epoch(duty_epoch) {
                Ok(sync_committee) => {
                    let participant_pubkeys = sync_committee
                        .pubkeys
                        .iter()
                        .zip(sync_aggregate.sync_committee_bits.iter())
                        .filter_map(|(pubkey, bit)| bit.then_some(pubkey))
                        .collect::<Vec<_>>();

                    validator_monitor.register_sync_aggregate_in_block(
                        block.slot(),
                        block.parent_root(),
                        participant_pubkeys,
                    );
                }
                Err(e) => {
                    warn!(
                        epoch = %duty_epoch,
                        purpose = "validator monitor",
                        error = ?e,
                        "Unable to fetch sync committee"
                    );
                }
            }
        }

        // Attestations.
        for attestation in block.body().attestations() {
            let indexed_attestation = match ctxt.get_indexed_attestation(state, attestation) {
                Ok(indexed) => indexed,
                Err(e) => {
                    debug!(
                        purpose = "validator monitor",
                        attestation_slot = %attestation.data().slot,
                        error = ?e,
                        "Failed to get indexed attestation"
                    );
                    continue;
                }
            };
            validator_monitor.register_attestation_in_block(
                indexed_attestation,
                parent_block_slot,
                &self.spec,
            );
        }

        // A Pq block body has no voluntary exits.
        for exit in block.body().voluntary_exits().into_iter().flatten() {
            validator_monitor.register_block_voluntary_exit(&exit.message)
        }

        for slashing in block.body().attester_slashings() {
            validator_monitor.register_block_attester_slashing(slashing)
        }

        for slashing in block.body().proposer_slashings().into_iter().flatten() {
            validator_monitor.register_block_proposer_slashing(slashing)
        }
    }

    /// Iterate through the attestations in the block and register them as "observed".
    ///
    /// This will stop us from propagating them on the gossip network.
    #[instrument(skip_all, level = "debug")]
    fn import_block_observe_attestations(
        &self,
        block: BeaconBlockRef<T::EthSpec>,
        state: &BeaconState<T::EthSpec>,
        ctxt: &mut ConsensusContext<T::EthSpec>,
        current_epoch: Epoch,
    ) {
        // To avoid slowing down sync, only observe attestations if the block is from the
        // previous epoch or later.
        if state.current_epoch() + 1 < current_epoch {
            return;
        }

        let _timer = metrics::start_timer(&metrics::BLOCK_PROCESSING_ATTESTATION_OBSERVATION);

        for a in block.body().attestations() {
            match self.observed_attestations.write().observe_item(a, None) {
                // If the observation was successful or if the slot for the attestation was too
                // low, continue.
                //
                // We ignore `SlotTooLow` since this will be very common whilst syncing.
                Ok(_) | Err(AttestationObservationError::SlotTooLow { .. }) => {}
                Err(e) => {
                    debug!(
                        error = ?e,
                        epoch = %a.data().target.epoch,
                        "Failed to register observed attestation"
                    );
                }
            }

            let indexed_attestation = match ctxt.get_indexed_attestation(state, a) {
                Ok(indexed) => indexed,
                Err(e) => {
                    debug!(
                        purpose = "observation",
                        attestation_slot = %a.data().slot,
                        error = ?e,
                        "Failed to get indexed attestation"
                    );
                    continue;
                }
            };

            let mut observed_block_attesters = self.observed_block_attesters.write();

            for &validator_index in indexed_attestation.attesting_indices_iter() {
                if let Err(e) = observed_block_attesters
                    .observe_validator(a.data().target.epoch, validator_index as usize)
                {
                    debug!(
                        error = ?e,
                        epoch = %a.data().target.epoch,
                        validator_index,
                        "Failed to register observed block attester"
                    )
                }
            }
        }
    }

    /// If a slasher is configured, provide the attestations from the block.
    #[instrument(skip_all, level = "debug")]
    fn import_block_update_slasher(
        &self,
        block: BeaconBlockRef<T::EthSpec>,
        state: &BeaconState<T::EthSpec>,
        ctxt: &mut ConsensusContext<T::EthSpec>,
    ) {
        if let Some(slasher) = self.slasher.as_ref() {
            for attestation in block.body().attestations() {
                let indexed_attestation = match ctxt.get_indexed_attestation(state, attestation) {
                    Ok(indexed) => indexed,
                    Err(e) => {
                        debug!(
                            purpose = "slasher",
                            attestation_slot = %attestation.data().slot,
                            error = ?e,
                            "Failed to get indexed attestation"
                        );
                        continue;
                    }
                };
                slasher.accept_attestation(indexed_attestation.clone_as_indexed_attestation());
            }
        }
    }

    fn import_block_update_metrics_and_events(
        &self,
        block: BeaconBlockRef<T::EthSpec>,
        block_root: Hash256,
        block_time_imported: Duration,
        current_slot: Slot,
    ) {
        // Only present some metrics for blocks from the previous epoch or later.
        //
        // This helps avoid noise in the metrics during sync.
        if block.slot() + 2 * T::EthSpec::slots_per_epoch() >= current_slot {
            metrics::observe(
                &metrics::OPERATIONS_PER_BLOCK_ATTESTATION,
                block.body().attestations_len() as f64,
            );

            if let Ok(sync_aggregate) = block.body().sync_aggregate() {
                metrics::set_gauge(
                    &metrics::BLOCK_SYNC_AGGREGATE_SET_BITS,
                    sync_aggregate.num_set_bits() as i64,
                );
            }
        }

        let block_delay_total =
            get_slot_delay_ms(block_time_imported, block.slot(), &self.slot_clock);

        // Do not write to the cache for blocks older than 2 epochs, this helps reduce writes to
        // the cache during sync.
        if block_delay_total < self.slot_clock.slot_duration() * 64 {
            // Store the timestamp of the block being imported into the cache.
            self.block_times_cache.write().set_time_imported(
                block_root,
                current_slot,
                block_time_imported,
            );
        }

        if let Some(event_handler) = self.event_handler.as_ref()
            && event_handler.has_block_subscribers()
        {
            // A Gloas block runs no payload of its own; the verdict is its branch's.
            let execution_optimistic = match self
                .canonical_head
                .fork_choice_read_lock()
                .inherited_execution_status(&block_root)
            {
                Ok(Some(verdict)) => verdict.is_optimistic_or_invalid(),
                // Unreachable: never claim a verification we could not read.
                Ok(None) | Err(_) => true,
            };

            // The bid is present on Gloas and later blocks, but not on earlier forks.
            let bid = block.body().signed_execution_payload_bid().ok();
            event_handler.register(EventKind::Block(SseBlock {
                slot: block.slot(),
                block: block_root,
                execution_optimistic,
                builder_index: bid.as_ref().map(|bid| Quoted {
                    value: bid.message().builder_index(),
                }),
                block_hash: bid.map(|bid| bid.message().block_hash()),
            }));
        }

        // Do not trigger light_client server update producer for old blocks, to extra work
        // during sync.
        if self.config.enable_light_client_server
            && block_delay_total < self.slot_clock.slot_duration() * 32
            && let Some(mut light_client_server_tx) = self.light_client_server_tx.clone()
            && let Ok(sync_aggregate) = block.body().sync_aggregate()
            && let Err(e) = light_client_server_tx.try_send((
                block.parent_root(),
                block.slot(),
                sync_aggregate.clone(),
            ))
        {
            warn!(
                error = ?e,
                "Failed to send light_client server event"
            );
        }
    }

    // For the current and next epoch of this state, ensure we have the shuffling from this
    // block in our cache.
    #[instrument(skip_all, level = "debug")]
    fn import_block_update_shuffling_cache(
        &self,
        block_root: Hash256,
        state: &mut BeaconState<T::EthSpec>,
    ) {
        if let Err(e) = self.import_block_update_shuffling_cache_fallible(block_root, state) {
            warn!(
                error = ?e,
                "Failed to prime shuffling cache"
            );
        }
    }

    fn import_block_update_shuffling_cache_fallible(
        &self,
        block_root: Hash256,
        state: &mut BeaconState<T::EthSpec>,
    ) -> Result<(), BlockError> {
        for relative_epoch in [RelativeEpoch::Current, RelativeEpoch::Next] {
            let shuffling_id = AttestationShufflingId::new(block_root, state, relative_epoch)?;
            let shuffling_epoch = relative_epoch.into_epoch(state.current_epoch());

            if self.shuffling_cache.read().contains(&shuffling_id) {
                continue;
            }

            state.build_committee_cache(relative_epoch, &self.spec)?;
            let committee_cache = state.committee_cache(relative_epoch)?.clone();

            if let Some(ptcs) = CachedPTCs::try_from_state(state, shuffling_epoch, &self.spec)? {
                self.shuffling_cache.write().insert_committee_cache(
                    shuffling_id,
                    CachedShuffling::new(committee_cache, ptcs),
                );
            }
        }
        Ok(())
    }

    pub async fn produce_block_with_verification(
        self: &Arc<Self>,
        randao_reveal: Signature,
        slot: Slot,
        graffiti_settings: GraffitiSettings,
        verification: ProduceBlockVerification,
        builder_boost_factor: Option<u64>,
        block_production_version: BlockProductionVersion,
    ) -> Result<BeaconBlockResponseWrapper<T::EthSpec>, BlockProductionError> {
        metrics::inc_counter(&metrics::BLOCK_PRODUCTION_REQUESTS);
        let _complete_timer = metrics::start_timer(&metrics::BLOCK_PRODUCTION_TIMES);
        // Part 1/2 (blocking)
        //
        // Load the parent state from disk.
        let chain = self.clone();
        let block_production_state = self
            .task_executor
            .spawn_blocking_handle(
                move || chain.load_state_for_block_production(slot),
                "load_state_for_block_production",
            )
            .ok_or(BlockProductionError::ShuttingDown)?
            .await
            .map_err(BlockProductionError::TokioJoin)??;
        let (state, state_root_opt) = (
            block_production_state.state,
            block_production_state.state_root,
        );

        // Part 2/2 (async, with some blocking components)
        //
        // Produce the block upon the state
        self.produce_block_on_state(
            state,
            state_root_opt,
            slot,
            randao_reveal,
            graffiti_settings,
            verification,
            builder_boost_factor,
            block_production_version,
        )
        .await
    }

    /// Get the proposer index and `prev_randao` value for a proposal at slot `proposal_slot`.
    ///
    /// The `proposer_head` may be the head block of `cached_head` or its parent. An error will
    /// be returned for any other value.
    pub fn get_pre_payload_attributes(
        &self,
        proposal_slot: Slot,
        proposer_head: Hash256,
        cached_head: &CachedHead<T::EthSpec>,
    ) -> Result<Option<PrePayloadAttributes>, Error> {
        let proposal_epoch = proposal_slot.epoch(T::EthSpec::slots_per_epoch());

        let head_block_root = cached_head.head_block_root();
        let head_parent_block_root = cached_head.parent_block_root();

        // The proposer head must be equal to the canonical head or its parent.
        if proposer_head != head_block_root && proposer_head != head_parent_block_root {
            warn!(
                block_root = ?proposer_head,
                head_block_root = ?head_block_root,
                "Unable to compute payload attributes"
            );
            return Ok(None);
        }

        // Compute the proposer index.
        let head_epoch = cached_head.head_slot().epoch(T::EthSpec::slots_per_epoch());
        let shuffling_decision_root = cached_head
            .snapshot
            .beacon_state
            .proposer_shuffling_decision_root_at_epoch(proposal_epoch, proposer_head, &self.spec)?;

        let Some(proposer_index) = self.with_proposer_cache(
            shuffling_decision_root,
            proposal_epoch,
            |proposers| proposers.get_slot::<T::EthSpec>(proposal_slot).map(|p| p.index as u64),
            || {
                if head_epoch + self.config.sync_tolerance_epochs < proposal_epoch {
                    warn!(
                        msg = "this is a non-critical issue that can happen on unhealthy nodes or \
                               networks",
                        %proposal_epoch,
                        %head_epoch,
                        "Skipping proposer preparation"
                    );

                    // Don't skip the head forward too many epochs. This avoids burdening an
                    // unhealthy node.
                    //
                    // Although this node might miss out on preparing for a proposal, they should
                    // still be able to propose. This will prioritise beacon chain health over
                    // efficient packing of execution blocks.
                    Err(Error::SkipProposerPreparation)
                } else {
                    debug!(
                        ?shuffling_decision_root,
                        epoch = %proposal_epoch,
                        "Proposer shuffling cache miss for proposer prep"
                    );
                    let head = self.canonical_head.cached_head();
                    Ok((
                        head.head_state_root(),
                        head.snapshot.beacon_state.clone(),
                    ))
                }
            },
        ).map_or_else(|e| {
            match e {
                Error::ProposerCacheIncorrectState { .. } => {
                    warn!("Head changed during proposer preparation");
                    Ok(None)
                }
                Error::SkipProposerPreparation => {
                    // Warning logged for this above.
                    Ok(None)
                }
                e => Err(e)
            }
        }, |value| Ok(Some(value)))? else {
            return Ok(None);
        };

        // TODO(gloas) once we fork to gloas, we can remove `parent_block_number`.
        // In the meantime we are just setting it to `None`.
        let (prev_randao, parent_block_number) = if self
            .spec
            .fork_name_at_slot::<T::EthSpec>(proposal_slot)
            .gloas_enabled()
        {
            if proposer_head == head_parent_block_root {
                (cached_head.parent_random()?, None)
            } else {
                (cached_head.head_random()?, None)
            }
        } else {
            let head_block_number = cached_head.head_block_number()?;
            if proposer_head == head_parent_block_root {
                (
                    cached_head.parent_random()?,
                    Some(head_block_number.saturating_sub(1)),
                )
            } else {
                (cached_head.head_random()?, Some(head_block_number))
            }
        };

        Ok(Some(PrePayloadAttributes {
            proposer_index,
            prev_randao,
            parent_block_number,
            parent_beacon_block_root: proposer_head,
        }))
    }

    pub fn compute_withdrawals_for_payload_attributes(
        &self,
        forkchoice_update_params: &ForkchoiceUpdateParameters,
        proposal_slot: Slot,
    ) -> Result<Withdrawals<T::EthSpec>, Error> {
        let cached_head = self.canonical_head.cached_head();
        let head_block = &cached_head.snapshot.beacon_block;
        let head_block_root = cached_head.head_block_root();
        let head_state = &cached_head.snapshot.beacon_state;

        let parent_block_root = forkchoice_update_params.head_root;

        let (unadvanced_state, unadvanced_state_root, parent_bid_block_hash) =
            if parent_block_root == head_block_root {
                (
                    Cow::Borrowed(head_state),
                    cached_head.head_state_root(),
                    head_block.payload_bid_block_hash().ok(),
                )
            } else {
                let block = self
                    .get_blinded_block(&parent_block_root)?
                    .ok_or(Error::MissingBeaconBlock(parent_block_root))?;
                let (state_root, state) = self
                    .store
                    .get_advanced_hot_state(parent_block_root, proposal_slot, block.state_root())?
                    .ok_or(Error::MissingBeaconState(block.state_root()))?;
                (
                    Cow::Owned(state),
                    state_root,
                    block.payload_bid_block_hash().ok(),
                )
            };

        let parent_payload_status =
            gloas_parent_payload_status(parent_bid_block_hash, forkchoice_update_params.head_hash);

        if parent_payload_status == Some(fork_choice::PayloadStatus::Empty) {
            // The state has already deducted these withdrawals, but they remain pending for the
            // execution layer after an empty parent.
            return unadvanced_state
                .payload_expected_withdrawals()?
                .to_vec()
                .try_into()
                .map_err(Error::SszTypesError);
        }

        // Advance the state using the partial method.
        // TODO(gloas): we might want to optimise this further by using:
        // - `get_advanced_hot_state` instead of the cached head
        // - restoring the pre-Gloas optimisation to avoid advancing further than the epoch
        //   boundary
        debug!(
            %proposal_slot,
            ?parent_block_root,
            "Advancing state for withdrawals calculation"
        );
        let mut advanced_state = unadvanced_state.into_owned();
        partial_state_advance(
            &mut advanced_state,
            Some(unadvanced_state_root),
            proposal_slot,
            self.builder_onboarding_cache.as_deref(),
            &self.spec,
        )?;

        // For Gloas, when the head payload is Full, we need to apply the parent's
        // execution requests to the state to get the correct withdrawals.
        if parent_payload_status == Some(fork_choice::PayloadStatus::Full) {
            let cached_execution_requests = if parent_block_root == head_block_root {
                cached_head
                    .snapshot
                    .execution_envelope
                    .as_ref()
                    .map(|summary| summary.execution_requests.clone())
            } else {
                None
            };
            let execution_requests = match cached_execution_requests {
                Some(requests) => requests,
                None => self
                    .store
                    .get_payload_envelope_summary(&parent_block_root)?
                    .map(|summary| summary.execution_requests)
                    .ok_or(Error::MissingExecutionPayloadEnvelope(parent_block_root))?,
            };

            if advanced_state.fork_name_unchecked() == ForkName::Pq {
                state_processing::per_block_processing::apply_parent_execution_payload_pq(
                    &mut advanced_state,
                    &(&execution_requests).into(),
                    &self.spec,
                )
            } else {
                apply_parent_execution_payload(&mut advanced_state, &execution_requests, &self.spec)
            }
            .map_err(Error::PrepareProposerFailed)?;
        }

        get_expected_withdrawals(&advanced_state, &self.spec)
            .map(Into::into)
            .map_err(Error::PrepareProposerFailed)
    }

    /// Determine whether a fork choice update to the execution layer should be overridden.
    ///
    /// This is *only* necessary when proposer re-orgs are enabled, because we have to prevent the
    /// execution layer from enshrining the block we want to re-org as the head.
    ///
    /// This function uses heuristics that align quite closely but not exactly with the re-org
    /// conditions set out in `get_state_for_re_org` and `get_proposer_head`. The differences are
    /// documented below.
    pub fn overridden_forkchoice_update_params(
        &self,
        canonical_forkchoice_params: ForkchoiceUpdateParameters,
    ) -> Result<ForkchoiceUpdateParameters, Error> {
        self.overridden_forkchoice_update_params_or_failure_reason(&canonical_forkchoice_params)
            .or_else(|e| match *e {
                ProposerHeadError::DoNotReOrg(reason) => {
                    trace!(
                        %reason,
                        "Not suppressing fork choice update"
                    );
                    Ok(canonical_forkchoice_params)
                }
                ProposerHeadError::Error(e) => Err(e),
            })
    }

    pub fn overridden_forkchoice_update_params_or_failure_reason(
        &self,
        canonical_forkchoice_params: &ForkchoiceUpdateParameters,
    ) -> Result<ForkchoiceUpdateParameters, Box<ProposerHeadError<Error>>> {
        let _timer = metrics::start_timer(&metrics::FORK_CHOICE_OVERRIDE_FCU_TIMES);

        // Never override if proposer re-orgs are disabled.
        if self.config.disable_proposer_reorg {
            return Err(Box::new(DoNotReOrg::ReOrgsDisabled.into()));
        };

        let head_block_root = canonical_forkchoice_params.head_root;

        // Perform initial checks and load the relevant info from fork choice.
        let info = self
            .canonical_head
            .fork_choice_read_lock()
            .get_preliminary_proposer_head(head_block_root, &self.spec)
            .map_err(|e| e.map_inner_error(Error::ProposerHeadForkChoiceError))?;

        // We don't need to override fork choice updates for Gloas.
        if info.head_node.is_gloas() {
            return Ok(*canonical_forkchoice_params);
        }

        // The slot of our potential re-org block is always 1 greater than the head block because we
        // only attempt single-slot re-orgs.
        let head_slot = info.head_node.slot();
        let re_org_block_slot = head_slot + 1;
        let fork_choice_slot = info.current_slot;

        // If a re-orging proposal isn't made by the `re_org_cutoff` then we give up
        // and allow the fork choice update for the canonical head through so that we may attest
        // correctly.
        let current_slot_ok = if head_slot == fork_choice_slot {
            true
        } else if re_org_block_slot == fork_choice_slot {
            self.slot_clock
                .start_of(re_org_block_slot)
                .and_then(|slot_start| {
                    let now = self.slot_clock.now_duration()?;
                    let slot_delay = now.saturating_sub(slot_start);
                    let re_org_cutoff_duration = self
                        .spec
                        .compute_slot_component_duration(self.spec.proposer_reorg_cutoff_bps)
                        .ok()?;

                    Some(slot_delay <= re_org_cutoff_duration)
                })
                .unwrap_or(false)
        } else {
            false
        };
        if !current_slot_ok {
            return Err(Box::new(DoNotReOrg::HeadDistance.into()));
        }

        // TODO(gloas): reorg weight logic needs updating for Gloas. For now use
        // total weight which is correct for pre-Gloas and conservative for post-Gloas.
        let head_weight = info.head_node.weight();
        let parent_weight = info.parent_node.weight();

        let (head_weak, parent_strong) = if fork_choice_slot == re_org_block_slot {
            (
                head_weight < info.re_org_head_weight_threshold,
                parent_weight > info.re_org_parent_weight_threshold,
            )
        } else {
            (true, true)
        };
        if !head_weak {
            return Err(Box::new(
                DoNotReOrg::HeadNotWeak {
                    head_weight,
                    re_org_head_weight_threshold: info.re_org_head_weight_threshold,
                }
                .into(),
            ));
        }
        if !parent_strong {
            return Err(Box::new(
                DoNotReOrg::ParentNotStrong {
                    parent_weight,
                    re_org_parent_weight_threshold: info.re_org_parent_weight_threshold,
                }
                .into(),
            ));
        }

        // Check that the head block arrived late and is vulnerable to a re-org. This check is only
        // a heuristic compared to the proper weight check in `get_state_for_re_org`, the reason
        // being that we may have only *just* received the block and not yet processed any
        // attestations for it. We also can't dequeue attestations for the block during the
        // current slot, which would be necessary for determining its weight.
        let head_block_late =
            self.block_observed_after_attestation_deadline(head_block_root, head_slot);
        if !head_block_late {
            return Err(Box::new(DoNotReOrg::HeadNotLate.into()));
        }

        // Only attempt a re-org if we have a proposer registered for the re-org slot. This check
        // runs after the cheaper checks above because it may compute (and cache) the proposer
        // shuffling for the re-org slot's epoch on a cache miss.
        let proposing_at_re_org_slot = {
            // Since Fulu, proposer shuffling is computed one epoch in advance, so the shuffling
            // for the re-org block's epoch is always decided by an ancestor of the head, even
            // when the re-org block lies in the epoch after the head (epoch boundary re-org).
            let proposal_in_head_epoch = re_org_block_slot.epoch(T::EthSpec::slots_per_epoch())
                == head_slot.epoch(T::EthSpec::slots_per_epoch());
            let shuffling_decision_root = if self
                .spec
                .fork_name_at_slot::<T::EthSpec>(re_org_block_slot)
                .fulu_enabled()
                && proposal_in_head_epoch
            {
                info.head_node.current_epoch_shuffling_id()
            } else {
                info.head_node.next_epoch_shuffling_id()
            }
            .shuffling_decision_block;
            let proposer_index = self
                .with_proposer_cache::<u64, Error>(
                    shuffling_decision_root,
                    re_org_block_slot.epoch(T::EthSpec::slots_per_epoch()),
                    |proposers| {
                        proposers
                            .get_slot::<T::EthSpec>(re_org_block_slot)
                            .map(|proposer| proposer.index as u64)
                    },
                    || {
                        debug!(
                            slot = %re_org_block_slot,
                            decision_root = ?shuffling_decision_root,
                            "Fork choice override proposer shuffling miss"
                        );
                        let head = self.canonical_head.cached_head();
                        Ok((head.head_state_root(), head.snapshot.beacon_state.clone()))
                    },
                )
                .map_err(|e| match e {
                    Error::ProposerCacheIncorrectState { .. } => {
                        // The head changed while we were computing the proposer shuffling.
                        // Decline the re-org rather than erroring out.
                        warn!("Head changed during fork choice override check");
                        Box::new(ProposerHeadError::from(DoNotReOrg::NotProposing))
                    }
                    e => Box::new(ProposerHeadError::Error(e)),
                })?;

            self.execution_layer
                .as_ref()
                .ok_or(ProposerHeadError::Error(Error::ExecutionLayerMissing))?
                .has_proposer_preparation_data_blocking(proposer_index)
        };
        if !proposing_at_re_org_slot {
            return Err(Box::new(DoNotReOrg::NotProposing.into()));
        }

        // This only works pre-Gloas, but we don't run this code for Gloas anyway.
        let parent_head_hash = match info.parent_node.block_hash() {
            PayloadBlockHash::Hash(hash) => Some(hash),
            PayloadBlockHash::PreMerge => None,
        };
        let forkchoice_update_params = ForkchoiceUpdateParameters {
            head_root: info.parent_node.root(),
            head_hash: parent_head_hash,
            justified_hash: canonical_forkchoice_params.justified_hash,
            finalized_hash: canonical_forkchoice_params.finalized_hash,
        };

        debug!(
            canonical_head = ?head_block_root,
            parent_root = ?info.parent_node.root(),
            slot = %fork_choice_slot,
            "Fork choice update overridden"
        );

        Ok(forkchoice_update_params)
    }

    /// Check if the block with `block_root` was observed after the attestation deadline of `slot`.
    pub(crate) fn block_observed_after_attestation_deadline(
        &self,
        block_root: Hash256,
        slot: Slot,
    ) -> bool {
        let block_delays = self.block_times_cache.read().get_block_delays(
            block_root,
            self.slot_clock
                .start_of(slot)
                .unwrap_or_else(|| Duration::from_secs(0)),
        );
        block_delays
            .observed
            .is_some_and(|delay| delay >= self.spec.get_attestation_due::<T::EthSpec>(slot))
    }

    /// Produce a block for some `slot` upon the given `state`.
    ///
    /// Typically the `self.produce_block()` function should be used, instead of calling this
    /// function directly. This function is useful for purposefully creating forks or blocks at
    /// non-current slots.
    ///
    /// If required, the given state will be advanced to the given `produce_at_slot`, then a block
    /// will be produced at that slot height.
    ///
    /// The provided `state_root_opt` should only ever be set to `Some` if the contained value is
    /// equal to the root of `state`. Providing this value will serve as an optimization to avoid
    /// performing a tree hash in some scenarios.
    #[allow(clippy::too_many_arguments)]
    #[instrument(level = "debug", skip_all)]
    pub async fn produce_block_on_state(
        self: &Arc<Self>,
        state: BeaconState<T::EthSpec>,
        state_root_opt: Option<Hash256>,
        produce_at_slot: Slot,
        randao_reveal: Signature,
        graffiti_settings: GraffitiSettings,
        verification: ProduceBlockVerification,
        builder_boost_factor: Option<u64>,
        block_production_version: BlockProductionVersion,
    ) -> Result<BeaconBlockResponseWrapper<T::EthSpec>, BlockProductionError> {
        // Part 1/3 (blocking)
        //
        // Perform the state advance and block-packing functions.
        let chain = self.clone();
        let graffiti = self
            .graffiti_calculator
            .get_graffiti(graffiti_settings)
            .await;
        let mut partial_beacon_block = self
            .task_executor
            .spawn_blocking_handle(
                move || {
                    chain.produce_partial_beacon_block(
                        state,
                        state_root_opt,
                        produce_at_slot,
                        randao_reveal,
                        graffiti,
                        builder_boost_factor,
                        block_production_version,
                    )
                },
                "produce_partial_beacon_block",
            )
            .ok_or(BlockProductionError::ShuttingDown)?
            .await
            .map_err(BlockProductionError::TokioJoin)??;
        // Part 2/3 (async)
        //
        // Wait for the execution layer to return an execution payload (if one is required).
        let prepare_payload_handle = partial_beacon_block.prepare_payload_handle.take();
        let block_contents_type_option =
            if let Some(prepare_payload_handle) = prepare_payload_handle {
                Some(
                    prepare_payload_handle
                        .await
                        .map_err(BlockProductionError::TokioJoin)?
                        .ok_or(BlockProductionError::ShuttingDown)??,
                )
            } else {
                None
            };
        // Part 3/3 (blocking)
        if let Some(block_contents_type) = block_contents_type_option {
            match block_contents_type {
                BlockProposalContentsType::Full(block_contents) => {
                    let chain = self.clone();
                    let beacon_block_response = self
                        .task_executor
                        .spawn_blocking_handle(
                            move || {
                                chain.complete_partial_beacon_block(
                                    partial_beacon_block,
                                    Some(block_contents),
                                    verification,
                                )
                            },
                            "complete_partial_beacon_block",
                        )
                        .ok_or(BlockProductionError::ShuttingDown)?
                        .await
                        .map_err(BlockProductionError::TokioJoin)??;

                    Ok(BeaconBlockResponseWrapper::Full(beacon_block_response))
                }
                BlockProposalContentsType::Blinded(block_contents) => {
                    let chain = self.clone();
                    let beacon_block_response = self
                        .task_executor
                        .spawn_blocking_handle(
                            move || {
                                chain.complete_partial_beacon_block(
                                    partial_beacon_block,
                                    Some(block_contents),
                                    verification,
                                )
                            },
                            "complete_partial_beacon_block",
                        )
                        .ok_or(BlockProductionError::ShuttingDown)?
                        .await
                        .map_err(BlockProductionError::TokioJoin)??;

                    Ok(BeaconBlockResponseWrapper::Blinded(beacon_block_response))
                }
            }
        } else {
            let chain = self.clone();
            let beacon_block_response = self
                .task_executor
                .spawn_blocking_handle(
                    move || {
                        chain.complete_partial_beacon_block(
                            partial_beacon_block,
                            None,
                            verification,
                        )
                    },
                    "complete_partial_beacon_block",
                )
                .ok_or(BlockProductionError::ShuttingDown)?
                .await
                .map_err(BlockProductionError::TokioJoin)??;

            Ok(BeaconBlockResponseWrapper::Full(beacon_block_response))
        }
    }

    #[allow(clippy::too_many_arguments)]
    #[instrument(skip_all, level = "debug")]
    fn produce_partial_beacon_block(
        self: &Arc<Self>,
        mut state: BeaconState<T::EthSpec>,
        state_root_opt: Option<Hash256>,
        produce_at_slot: Slot,
        randao_reveal: Signature,
        graffiti: Graffiti,
        builder_boost_factor: Option<u64>,
        block_production_version: BlockProductionVersion,
    ) -> Result<PartialBeaconBlock<T::EthSpec>, BlockProductionError> {
        // It is invalid to try to produce a block using a state from a future slot.
        if state.slot() > produce_at_slot {
            return Err(BlockProductionError::StateSlotTooHigh {
                produce_at_slot,
                state_slot: state.slot(),
            });
        }

        let slot_timer = metrics::start_timer(&metrics::BLOCK_PRODUCTION_SLOT_PROCESS_TIMES);

        // Ensure the state has performed a complete transition into the required slot.
        complete_state_advance(
            &mut state,
            state_root_opt,
            produce_at_slot,
            self.builder_onboarding_cache.as_deref(),
            &self.spec,
        )?;

        drop(slot_timer);

        state.build_committee_cache(RelativeEpoch::Current, &self.spec)?;
        state.apply_pending_mutations()?;

        let parent_root = if state.slot() > 0 {
            *state
                .get_block_root(state.slot() - 1)
                .map_err(|_| BlockProductionError::UnableToGetBlockRootFromState)?
        } else {
            state.latest_block_header().canonical_root()
        };

        let proposer_index = state.get_beacon_proposer_index(state.slot(), &self.spec)? as u64;

        let pubkey = signature_sets::get_bls_pubkey_from_state(&state, proposer_index as usize)
            .map_err(|error| {
                BlockProductionError::BeaconChain(Box::new(BeaconChainError::SignatureSetError(
                    error,
                )))
            })?
            .compress();

        let builder_params = BuilderParams {
            pubkey,
            slot: state.slot(),
            chain_health: self
                .is_healthy_pre_gloas(&parent_root)
                .map_err(|e| BlockProductionError::BeaconChain(Box::new(e)))?,
        };

        // If required, start the process of loading an execution payload from the EL early. This
        // allows it to run concurrently with things like attestation packing.
        let prepare_payload_handle = if state.fork_name_unchecked().bellatrix_enabled() {
            let prepare_payload_handle = get_execution_payload(
                self.clone(),
                &state,
                parent_root,
                proposer_index,
                builder_params,
                builder_boost_factor,
                block_production_version,
            )?;
            Some(prepare_payload_handle)
        } else {
            None
        };

        let slashings_and_exits_span = debug_span!("get_slashings_and_exits").entered();
        let (mut proposer_slashings, mut attester_slashings, mut voluntary_exits) =
            self.op_pool.get_slashings_and_exits(&state, &self.spec);
        drop(slashings_and_exits_span);

        let eth1_data = state.eth1_data().clone();

        let deposits = vec![];

        let bls_changes_span = debug_span!("get_bls_to_execution_changes").entered();
        let bls_to_execution_changes = self
            .op_pool
            .get_bls_to_execution_changes(&state, &self.spec);
        drop(bls_changes_span);

        // Iterate through the naive aggregation pool and ensure all the attestations from there
        // are included in the operation pool.
        {
            let _guard = debug_span!("import_naive_aggregation_pool").entered();
            let _unagg_import_timer =
                metrics::start_timer(&metrics::BLOCK_PRODUCTION_UNAGGREGATED_TIMES);
            for attestation in self.naive_aggregation_pool.read().iter() {
                let import = |attestation: &Attestation<T::EthSpec>| {
                    let attesting_indices =
                        get_attesting_indices_from_state(&state, attestation.to_ref())?;
                    self.op_pool
                        .insert_attestation(attestation.clone(), attesting_indices)
                };
                if let Err(e) = import(attestation) {
                    // Don't stop block production if there's an error, just create a log.
                    error!(
                        reason = ?e,
                        "Attestation did not transfer to op pool"
                    );
                }
            }
        };

        let mut attestations = {
            let _guard = debug_span!("pack_attestations").entered();
            let _attestation_packing_timer =
                metrics::start_timer(&metrics::BLOCK_PRODUCTION_ATTESTATION_TIMES);

            // Epoch cache and total balance cache are required for op pool packing.
            state.build_total_active_balance_cache(&self.spec)?;
            initialize_epoch_cache(&mut state, &self.spec)?;

            let mut prev_filter_cache = HashMap::new();
            let prev_attestation_filter = |att: &CompactAttestationRef<T::EthSpec>| {
                self.filter_op_pool_attestation(&mut prev_filter_cache, att, &state)
            };
            let mut curr_filter_cache = HashMap::new();
            let curr_attestation_filter = |att: &CompactAttestationRef<T::EthSpec>| {
                self.filter_op_pool_attestation(&mut curr_filter_cache, att, &state)
            };

            self.op_pool
                .get_attestations(
                    &state,
                    prev_attestation_filter,
                    curr_attestation_filter,
                    &self.spec,
                )
                .map_err(BlockProductionError::OpPoolError)?
        };

        // If paranoid mode is enabled re-check the signatures of every included message.
        // This will be a lot slower but guards against bugs in block production and can be
        // quickly rolled out without a release.
        if self.config.paranoid_block_proposal {
            let mut tmp_ctxt = ConsensusContext::new(state.slot());
            attestations.retain(|att| {
                verify_attestation_for_block_inclusion(
                    &state,
                    att.to_ref(),
                    &mut tmp_ctxt,
                    VerifySignatures::True,
                    &self.spec,
                )
                .map_err(|e| {
                    warn!(
                        err = ?e,
                        block_slot = %state.slot(),
                        attestation = ?att,
                        "Attempted to include an invalid attestation"
                    );
                })
                .is_ok()
            });

            proposer_slashings.retain(|slashing| {
                slashing
                    .clone()
                    .validate(&state, &self.spec)
                    .map_err(|e| {
                        warn!(
                            err = ?e,
                            block_slot = %state.slot(),
                            ?slashing,
                            "Attempted to include an invalid proposer slashing"
                        );
                    })
                    .is_ok()
            });

            attester_slashings.retain(|slashing| {
                slashing
                    .clone()
                    .validate(&state, &self.spec)
                    .map_err(|e| {
                        warn!(
                            err = ?e,
                            block_slot = %state.slot(),
                            ?slashing,
                            "Attempted to include an invalid attester slashing"
                        );
                    })
                    .is_ok()
            });

            voluntary_exits.retain(|exit| {
                exit.clone()
                    .validate(&state, &self.spec)
                    .map_err(|e| {
                        warn!(
                            err = ?e,
                            block_slot = %state.slot(),
                            ?exit,
                            "Attempted to include an invalid voluntary exit"
                        );
                    })
                    .is_ok()
            });
        }

        let slot = state.slot();

        let sync_aggregate = if matches!(&state, BeaconState::Base(_)) {
            None
        } else {
            let sync_aggregate = self
                .op_pool
                .get_sync_aggregate(&state)
                .map_err(BlockProductionError::OpPoolError)?
                .unwrap_or_else(|| {
                    warn!(
                        slot = %state.slot(),
                        "Producing block with no sync contributions"
                    );
                    SyncAggregate::new()
                });
            Some(sync_aggregate)
        };

        Ok(PartialBeaconBlock {
            state,
            slot,
            proposer_index,
            parent_root,
            randao_reveal,
            eth1_data,
            graffiti,
            proposer_slashings,
            attester_slashings,
            attestations,
            deposits,
            voluntary_exits,
            sync_aggregate,
            prepare_payload_handle,
            bls_to_execution_changes,
        })
    }

    #[instrument(skip_all, level = "debug")]
    fn complete_partial_beacon_block<Payload: AbstractExecPayload<T::EthSpec>>(
        &self,
        partial_beacon_block: PartialBeaconBlock<T::EthSpec>,
        block_contents: Option<BlockProposalContents<T::EthSpec, Payload>>,
        verification: ProduceBlockVerification,
    ) -> Result<BeaconBlockResponse<T::EthSpec, Payload>, BlockProductionError> {
        let PartialBeaconBlock {
            mut state,
            slot,
            proposer_index,
            parent_root,
            randao_reveal,
            eth1_data,
            graffiti,
            proposer_slashings,
            attester_slashings,
            attestations,
            deposits,
            voluntary_exits,
            sync_aggregate,
            // We don't need the prepare payload handle since the `execution_payload` is passed into
            // this function. We can assume that the handle has already been consumed in order to
            // produce said `execution_payload`.
            prepare_payload_handle: _,
            bls_to_execution_changes,
        } = partial_beacon_block;

        let fork_name = state.fork_name_unchecked();
        let mut attester_slashings_base = Vec::new();
        let mut attester_slashings_electra = Vec::new();
        for slashing in attester_slashings {
            if fork_name.electra_enabled() {
                // Convert Base and Gloas slashings into the Electra type. The SSZ bytes are
                // the same, only the hash tree root differs.
                let (attestation_1, attestation_2) = match slashing {
                    AttesterSlashing::Base(slashing) => (
                        IndexedAttestation::Base(slashing.attestation_1),
                        IndexedAttestation::Base(slashing.attestation_2),
                    ),
                    AttesterSlashing::Electra(slashing) => {
                        attester_slashings_electra.push(slashing);
                        continue;
                    }
                    AttesterSlashing::Gloas(slashing) => (
                        IndexedAttestation::Gloas(slashing.attestation_1),
                        IndexedAttestation::Gloas(slashing.attestation_2),
                    ),
                    AttesterSlashing::Pq(_) => {
                        warn!(
                            block_slot = %slot,
                            "Dropping Pq attester slashing in pre-Gloas block production"
                        );
                        continue;
                    }
                };
                match (attestation_1.to_electra(), attestation_2.to_electra()) {
                    (Ok(attestation_1), Ok(attestation_2)) => {
                        attester_slashings_electra.push(AttesterSlashingElectra {
                            attestation_1,
                            attestation_2,
                        })
                    }
                    _ => warn!(
                        block_slot = %slot,
                        "Dropping attester slashing that exceeds the Electra size limits"
                    ),
                }
            } else {
                match slashing {
                    AttesterSlashing::Base(slashing) => attester_slashings_base.push(slashing),
                    // Post-Electra slashings cannot be included in pre-Electra blocks.
                    AttesterSlashing::Electra(_)
                    | AttesterSlashing::Gloas(_)
                    | AttesterSlashing::Pq(_) => warn!(
                        block_slot = %slot,
                        "Dropping post-Electra attester slashing in pre-Electra block production"
                    ),
                }
            }
        }
        let mut attestations_base = Vec::new();
        let mut attestations_electra = Vec::new();
        for attestation in attestations {
            match attestation {
                Attestation::Base(attestation) => attestations_base.push(attestation),
                Attestation::Electra(attestation) => attestations_electra.push(attestation),
                // Gloas-typed attestations cannot be included in pre-Gloas blocks, and Gloas
                // blocks are produced via `complete_partial_beacon_block_gloas`.
                Attestation::Gloas(_) => {
                    return Err(BlockProductionError::InvalidBlockVariant(
                        "Gloas attestation in pre-Gloas block production".to_owned(),
                    ));
                }
                Attestation::Pq(_) => {
                    return Err(BlockProductionError::InvalidBlockVariant(
                        "Pq attestation in pre-Gloas block production".to_owned(),
                    ));
                }
            }
        }

        let (inner_block, maybe_blobs_and_proofs, execution_payload_value) = match &state {
            BeaconState::Base(_) => (
                BeaconBlock::Base(BeaconBlockBase {
                    slot,
                    proposer_index,
                    parent_root,
                    state_root: Hash256::zero(),
                    body: BeaconBlockBodyBase {
                        randao_reveal,
                        eth1_data,
                        graffiti,
                        proposer_slashings: proposer_slashings
                            .try_into()
                            .map_err(BlockProductionError::SszTypesError)?,
                        attester_slashings: attester_slashings_base
                            .try_into()
                            .map_err(BlockProductionError::SszTypesError)?,
                        attestations: attestations_base
                            .try_into()
                            .map_err(BlockProductionError::SszTypesError)?,
                        deposits: deposits
                            .try_into()
                            .map_err(BlockProductionError::SszTypesError)?,
                        voluntary_exits: voluntary_exits
                            .try_into()
                            .map_err(BlockProductionError::SszTypesError)?,
                        _phantom: PhantomData,
                    },
                }),
                None,
                Uint256::ZERO,
            ),
            BeaconState::Altair(_) => (
                BeaconBlock::Altair(BeaconBlockAltair {
                    slot,
                    proposer_index,
                    parent_root,
                    state_root: Hash256::zero(),
                    body: BeaconBlockBodyAltair {
                        randao_reveal,
                        eth1_data,
                        graffiti,
                        proposer_slashings: proposer_slashings
                            .try_into()
                            .map_err(BlockProductionError::SszTypesError)?,
                        attester_slashings: attester_slashings_base
                            .try_into()
                            .map_err(BlockProductionError::SszTypesError)?,
                        attestations: attestations_base
                            .try_into()
                            .map_err(BlockProductionError::SszTypesError)?,
                        deposits: deposits
                            .try_into()
                            .map_err(BlockProductionError::SszTypesError)?,
                        voluntary_exits: voluntary_exits
                            .try_into()
                            .map_err(BlockProductionError::SszTypesError)?,
                        sync_aggregate: sync_aggregate
                            .ok_or(BlockProductionError::MissingSyncAggregate)?,
                        _phantom: PhantomData,
                    },
                }),
                None,
                Uint256::ZERO,
            ),
            BeaconState::Bellatrix(_) => {
                let block_proposal_contents =
                    block_contents.ok_or(BlockProductionError::MissingExecutionPayload)?;
                let execution_payload_value = block_proposal_contents.block_value().to_owned();
                (
                    BeaconBlock::Bellatrix(BeaconBlockBellatrix {
                        slot,
                        proposer_index,
                        parent_root,
                        state_root: Hash256::zero(),
                        body: BeaconBlockBodyBellatrix {
                            randao_reveal,
                            eth1_data,
                            graffiti,
                            proposer_slashings: proposer_slashings
                                .try_into()
                                .map_err(BlockProductionError::SszTypesError)?,
                            attester_slashings: attester_slashings_base
                                .try_into()
                                .map_err(BlockProductionError::SszTypesError)?,
                            attestations: attestations_base
                                .try_into()
                                .map_err(BlockProductionError::SszTypesError)?,
                            deposits: deposits
                                .try_into()
                                .map_err(BlockProductionError::SszTypesError)?,
                            voluntary_exits: voluntary_exits
                                .try_into()
                                .map_err(BlockProductionError::SszTypesError)?,
                            sync_aggregate: sync_aggregate
                                .ok_or(BlockProductionError::MissingSyncAggregate)?,
                            execution_payload: block_proposal_contents
                                .to_payload()
                                .try_into()
                                .map_err(|_| BlockProductionError::InvalidPayloadFork)?,
                        },
                    }),
                    None,
                    execution_payload_value,
                )
            }
            BeaconState::Capella(_) => {
                let block_proposal_contents =
                    block_contents.ok_or(BlockProductionError::MissingExecutionPayload)?;
                let execution_payload_value = block_proposal_contents.block_value().to_owned();

                (
                    BeaconBlock::Capella(BeaconBlockCapella {
                        slot,
                        proposer_index,
                        parent_root,
                        state_root: Hash256::zero(),
                        body: BeaconBlockBodyCapella {
                            randao_reveal,
                            eth1_data,
                            graffiti,
                            proposer_slashings: proposer_slashings
                                .try_into()
                                .map_err(BlockProductionError::SszTypesError)?,
                            attester_slashings: attester_slashings_base
                                .try_into()
                                .map_err(BlockProductionError::SszTypesError)?,
                            attestations: attestations_base
                                .try_into()
                                .map_err(BlockProductionError::SszTypesError)?,
                            deposits: deposits
                                .try_into()
                                .map_err(BlockProductionError::SszTypesError)?,
                            voluntary_exits: voluntary_exits
                                .try_into()
                                .map_err(BlockProductionError::SszTypesError)?,
                            sync_aggregate: sync_aggregate
                                .ok_or(BlockProductionError::MissingSyncAggregate)?,
                            execution_payload: block_proposal_contents
                                .to_payload()
                                .try_into()
                                .map_err(|_| BlockProductionError::InvalidPayloadFork)?,
                            bls_to_execution_changes: bls_to_execution_changes
                                .try_into()
                                .map_err(BlockProductionError::SszTypesError)?,
                        },
                    }),
                    None,
                    execution_payload_value,
                )
            }
            BeaconState::Deneb(_) => {
                let (
                    payload,
                    kzg_commitments,
                    maybe_blobs_and_proofs,
                    _maybe_requests,
                    execution_payload_value,
                ) = block_contents
                    .ok_or(BlockProductionError::MissingExecutionPayload)?
                    .deconstruct();

                (
                    BeaconBlock::Deneb(BeaconBlockDeneb {
                        slot,
                        proposer_index,
                        parent_root,
                        state_root: Hash256::zero(),
                        body: BeaconBlockBodyDeneb {
                            randao_reveal,
                            eth1_data,
                            graffiti,
                            proposer_slashings: proposer_slashings
                                .try_into()
                                .map_err(BlockProductionError::SszTypesError)?,
                            attester_slashings: attester_slashings_base
                                .try_into()
                                .map_err(BlockProductionError::SszTypesError)?,
                            attestations: attestations_base
                                .try_into()
                                .map_err(BlockProductionError::SszTypesError)?,
                            deposits: deposits
                                .try_into()
                                .map_err(BlockProductionError::SszTypesError)?,
                            voluntary_exits: voluntary_exits
                                .try_into()
                                .map_err(BlockProductionError::SszTypesError)?,
                            sync_aggregate: sync_aggregate
                                .ok_or(BlockProductionError::MissingSyncAggregate)?,
                            execution_payload: payload
                                .try_into()
                                .map_err(|_| BlockProductionError::InvalidPayloadFork)?,
                            bls_to_execution_changes: bls_to_execution_changes
                                .try_into()
                                .map_err(BlockProductionError::SszTypesError)?,
                            blob_kzg_commitments: kzg_commitments.ok_or(
                                BlockProductionError::MissingKzgCommitment(
                                    "Kzg commitments missing from block contents".to_string(),
                                ),
                            )?,
                        },
                    }),
                    maybe_blobs_and_proofs,
                    execution_payload_value,
                )
            }
            BeaconState::Electra(_) => {
                let (
                    payload,
                    kzg_commitments,
                    maybe_blobs_and_proofs,
                    maybe_requests,
                    execution_payload_value,
                ) = block_contents
                    .ok_or(BlockProductionError::MissingExecutionPayload)?
                    .deconstruct();

                (
                    BeaconBlock::Electra(BeaconBlockElectra {
                        slot,
                        proposer_index,
                        parent_root,
                        state_root: Hash256::zero(),
                        body: BeaconBlockBodyElectra {
                            randao_reveal,
                            eth1_data,
                            graffiti,
                            proposer_slashings: proposer_slashings
                                .try_into()
                                .map_err(BlockProductionError::SszTypesError)?,
                            attester_slashings: attester_slashings_electra
                                .try_into()
                                .map_err(BlockProductionError::SszTypesError)?,
                            attestations: attestations_electra
                                .try_into()
                                .map_err(BlockProductionError::SszTypesError)?,
                            deposits: deposits
                                .try_into()
                                .map_err(BlockProductionError::SszTypesError)?,
                            voluntary_exits: voluntary_exits
                                .try_into()
                                .map_err(BlockProductionError::SszTypesError)?,
                            sync_aggregate: sync_aggregate
                                .ok_or(BlockProductionError::MissingSyncAggregate)?,
                            execution_payload: payload
                                .try_into()
                                .map_err(|_| BlockProductionError::InvalidPayloadFork)?,
                            bls_to_execution_changes: bls_to_execution_changes
                                .try_into()
                                .map_err(BlockProductionError::SszTypesError)?,
                            blob_kzg_commitments: kzg_commitments
                                .ok_or(BlockProductionError::InvalidPayloadFork)?,
                            execution_requests: maybe_requests
                                .ok_or(BlockProductionError::MissingExecutionRequests)?,
                        },
                    }),
                    maybe_blobs_and_proofs,
                    execution_payload_value,
                )
            }
            BeaconState::Fulu(_) => {
                let (
                    payload,
                    kzg_commitments,
                    maybe_blobs_and_proofs,
                    maybe_requests,
                    execution_payload_value,
                ) = block_contents
                    .ok_or(BlockProductionError::MissingExecutionPayload)?
                    .deconstruct();

                (
                    BeaconBlock::Fulu(BeaconBlockFulu {
                        slot,
                        proposer_index,
                        parent_root,
                        state_root: Hash256::zero(),
                        body: BeaconBlockBodyFulu {
                            randao_reveal,
                            eth1_data,
                            graffiti,
                            proposer_slashings: proposer_slashings
                                .try_into()
                                .map_err(BlockProductionError::SszTypesError)?,
                            attester_slashings: attester_slashings_electra
                                .try_into()
                                .map_err(BlockProductionError::SszTypesError)?,
                            attestations: attestations_electra
                                .try_into()
                                .map_err(BlockProductionError::SszTypesError)?,
                            deposits: deposits
                                .try_into()
                                .map_err(BlockProductionError::SszTypesError)?,
                            voluntary_exits: voluntary_exits
                                .try_into()
                                .map_err(BlockProductionError::SszTypesError)?,
                            sync_aggregate: sync_aggregate
                                .ok_or(BlockProductionError::MissingSyncAggregate)?,
                            execution_payload: payload
                                .try_into()
                                .map_err(|_| BlockProductionError::InvalidPayloadFork)?,
                            bls_to_execution_changes: bls_to_execution_changes
                                .try_into()
                                .map_err(BlockProductionError::SszTypesError)?,
                            blob_kzg_commitments: kzg_commitments
                                .ok_or(BlockProductionError::InvalidPayloadFork)?,
                            execution_requests: maybe_requests
                                .ok_or(BlockProductionError::MissingExecutionRequests)?,
                        },
                    }),
                    maybe_blobs_and_proofs,
                    execution_payload_value,
                )
            }
            BeaconState::Gloas(_) => {
                return Err(BlockProductionError::GloasNotImplemented(
                    "Attempting to produce gloas beacon block via non gloas code path".to_owned(),
                ));
            }
            BeaconState::Pq(_) => {
                return Err(BlockProductionError::PqNotImplemented(
                    "Attempting to produce pq beacon block via non gloas code path".to_owned(),
                ));
            }
            BeaconState::Heze(_) => {
                return Err(BlockProductionError::HezeNotImplemented(
                    "Attempting to produce heze beacon block via non heze code path".to_owned(),
                ));
            }
        };

        let block = SignedBeaconBlock::from_block(
            inner_block,
            // The block is not signed here, that is the task of a validator client.
            Signature::empty(),
        )
        .unwrap();

        let block_size = block.ssz_bytes_len();
        debug!(%block_size, "Produced block on state");

        metrics::observe(&metrics::BLOCK_SIZE, block_size as f64);

        if block_size > self.config.max_network_size {
            return Err(BlockProductionError::BlockTooLarge(block_size));
        }

        let process_timer = metrics::start_timer(&metrics::BLOCK_PRODUCTION_PROCESS_TIMES);
        let signature_strategy = match verification {
            ProduceBlockVerification::VerifyRandao => BlockSignatureStrategy::VerifyRandao,
            ProduceBlockVerification::NoVerification => BlockSignatureStrategy::NoVerification,
        };

        // Use a context without block root or proposer index so that both are checked.
        let mut ctxt = ConsensusContext::new(block.slot());

        let consensus_block_value = self
            .compute_beacon_block_reward(block.message(), &mut state)
            .map(|reward| reward.total)
            .unwrap_or(0);

        per_block_processing(
            &mut state,
            &block,
            signature_strategy,
            VerifyBlockRoot::True,
            &mut ctxt,
            &self.spec,
        )?;
        drop(process_timer);

        let state_root_timer = metrics::start_timer(&metrics::BLOCK_PRODUCTION_STATE_ROOT_TIMES);
        let state_root = state.update_tree_hash_cache()?;
        drop(state_root_timer);

        let (mut block, _) = block.deconstruct();
        *block.state_root_mut() = state_root;

        let blob_items = match maybe_blobs_and_proofs {
            Some((blobs, proofs)) => {
                let expected_kzg_commitments =
                    block.body().blob_kzg_commitments().map_err(|_| {
                        BlockProductionError::InvalidBlockVariant(
                            "deneb block does not contain kzg commitments".to_string(),
                        )
                    })?;

                if expected_kzg_commitments.len() != blobs.len() {
                    return Err(BlockProductionError::MissingKzgCommitment(format!(
                        "Missing KZG commitment for slot {}. Expected {}, got: {}",
                        block.slot(),
                        blobs.len(),
                        expected_kzg_commitments.len()
                    )));
                }

                Some((proofs, blobs))
            }
            None => None,
        };

        metrics::inc_counter(&metrics::BLOCK_PRODUCTION_SUCCESSES);

        trace!(
            parent = ?block.parent_root(),
            attestations = block.body().attestations_len(),
            slot = %block.slot(),
            "Produced beacon block"
        );

        Ok(BeaconBlockResponse {
            block,
            state,
            blob_items,
            execution_payload_value,
            consensus_block_value,
        })
    }

    /// This method must be called whenever an execution engine indicates that a payload is
    /// invalid.
    ///
    /// Fork choice will be run after the invalidation. The client may be shut down if the `op`
    /// results in the justified checkpoint being invalidated.
    ///
    /// See the documentation of `InvalidationOperation` for information about defining `op`.
    pub async fn process_invalid_execution_payload(
        self: &Arc<Self>,
        op: &InvalidationOperation,
    ) -> Result<(), Error> {
        debug!(?op, "Processing payload invalidation");

        // Update the execution status in fork choice.
        //
        // Use a blocking task since it interacts with the `canonical_head` lock. Lock contention
        // on the core executor is bad.
        let chain = self.clone();
        let inner_op = op.clone();
        let fork_choice_result = self
            .spawn_blocking_handle(
                move || {
                    chain
                        .canonical_head
                        .fork_choice_write_lock()
                        .on_invalid_execution_payload(&inner_op)
                },
                "invalid_payload_fork_choice_update",
            )
            .await?;

        // Update fork choice.
        if let Err(e) = fork_choice_result {
            crit!(
                error = ?e,
                latest_valid_ancestor = ?op.latest_valid_ancestor(),
                head_hash = ?op.head_hash(),
                "Failed to process invalid payload"
            );
        }

        // Run fork choice since it's possible that the payload invalidation might result in a new
        // head.
        self.recompute_head_at_current_slot().await;

        // Obtain the justified root from fork choice.
        //
        // Use a blocking task since it interacts with the `canonical_head` lock. Lock contention
        // on the core executor is bad.
        let chain = self.clone();
        let (justified_block, justified_block_is_invalid) = self
            .spawn_blocking_handle(
                move || {
                    let fork_choice = chain.canonical_head.fork_choice_read_lock();
                    let justified_block = fork_choice.get_justified_block()?;
                    // A Gloas justified block whose own payload is invalid is dead only on its
                    // `FULL` node; the checkpoint is invalid only when the payload its branch
                    // actually executed is. `inherited_execution_status` resolves that payload.
                    let is_invalid = fork_choice
                        .inherited_execution_status(&justified_block.root)?
                        .is_some_and(|verdict| verdict.is_invalid());
                    Ok::<_, ForkChoiceError>((justified_block, is_invalid))
                },
                "invalid_payload_fork_choice_get_justified",
            )
            .await??;

        if justified_block_is_invalid {
            crit!(
                msg = "ensure you are not connected to a malicious network. This error is not \
                recoverable, please reach out to the lighthouse developers for assistance.",
                "The justified checkpoint is invalid"
            );

            let mut shutdown_sender = self.shutdown_sender();
            if let Err(e) = shutdown_sender.try_send(ShutdownReason::Failure(
                INVALID_JUSTIFIED_PAYLOAD_SHUTDOWN_REASON,
            )) {
                crit!(
                    msg = "shut down may already be under way",
                    error = ?e,
                    "Unable to trigger client shut down"
                );
            }

            // Return an error here to try and prevent progression by upstream functions.
            return Err(Error::JustifiedPayloadInvalid {
                justified_root: justified_block.root,
                execution_block_hash: justified_block.block_hash(),
            });
        }

        Ok(())
    }

    pub fn block_is_known_to_fork_choice(&self, root: &Hash256) -> bool {
        self.canonical_head
            .fork_choice_read_lock()
            .contains_block(root)
    }

    pub fn envelope_is_known_to_fork_choice(&self, root: &Hash256) -> bool {
        self.canonical_head
            .fork_choice_read_lock()
            .is_payload_received(root)
    }

    /// Determines the beacon proposer for the next slot. If that proposer is registered in the
    /// `execution_layer`, provide the `execution_layer` with the necessary information to produce
    /// `PayloadAttributes` for future calls to fork choice.
    ///
    /// The `PayloadAttributes` are used by the EL to give it a look-ahead for preparing an optimal
    /// set of transactions for a new `ExecutionPayload`.
    ///
    /// This function will result in a call to `forkchoiceUpdated` on the EL if we're in the
    /// tail-end of the slot (as defined by `self.config.prepare_payload_lookahead`).
    ///
    /// Return `Ok(Some(head_block_root))` if this node prepared to propose at the next slot on
    /// top of `head_block_root`.
    pub async fn prepare_beacon_proposer(
        self: &Arc<Self>,
        current_slot: Slot,
    ) -> Result<Option<Hash256>, Error> {
        let prepare_slot = current_slot + 1;

        // There's no need to run the proposer preparation routine before the bellatrix fork.
        if self.slot_is_prior_to_bellatrix(prepare_slot) {
            return Ok(None);
        }

        // Nor is there anything to prepare when the node runs with no execution layer.
        let Some(execution_layer) = self.execution_layer.clone() else {
            return Ok(None);
        };

        // Nothing to do if there are no proposers registered with the EL, exit early to avoid
        // wasting cycles.
        if !self.config.always_prepare_payload
            && !execution_layer.has_any_proposer_preparation_data().await
        {
            return Ok(None);
        }

        // Load the cached head and its forkchoice update parameters.
        //
        // Use a blocking task since blocking the core executor on the canonical head read lock can
        // block the core tokio executor.
        let chain = self.clone();
        let tolerance_slots = self.config.sync_tolerance_epochs * T::EthSpec::slots_per_epoch();
        let maybe_prep_data = self
            .spawn_blocking_handle(
                move || {
                    let cached_head = chain.canonical_head.cached_head();

                    // Don't bother with proposer prep if the head is more than
                    // `sync_tolerance_epochs` prior to the current slot.
                    //
                    // This prevents the routine from running during sync.
                    let head_slot = cached_head.head_slot();
                    if head_slot + tolerance_slots < current_slot {
                        debug!(%head_slot, %current_slot, "Head too old for proposer prep");
                        return Ok(None);
                    }

                    let canonical_fcu_params = cached_head.forkchoice_update_parameters();
                    let mut fcu_params = if chain
                        .spec
                        .fork_name_at_slot::<T::EthSpec>(head_slot)
                        .gloas_enabled()
                    {
                        canonical_fcu_params
                    } else {
                        chain.overridden_forkchoice_update_params(canonical_fcu_params)?
                    };
                    let pre_payload_attributes = chain.get_pre_payload_attributes(
                        prepare_slot,
                        fcu_params.head_root,
                        &cached_head,
                    )?;
                    let bid_stream_proposer = pre_payload_attributes
                        .as_ref()
                        .filter(|_| chain.builder_bid_streams().is_some())
                        .and_then(|attributes| {
                            match signature_sets::get_bls_pubkey_from_state(
                                &cached_head.snapshot.beacon_state,
                                attributes.proposer_index as usize,
                            ) {
                                Ok(pubkey) => Some(pubkey.compress()),
                                Err(error) => {
                                    debug!(
                                        proposer_index = attributes.proposer_index,
                                        ?error,
                                        "Unable to resolve BLS proposer key for builder bid streams"
                                    );
                                    None
                                }
                            }
                        });
                    let proposer_shuffling_decision_root = cached_head
                        .snapshot
                        .beacon_state
                        .proposer_shuffling_decision_root_at_epoch(
                            prepare_slot.epoch(T::EthSpec::slots_per_epoch()),
                            fcu_params.head_root,
                            &chain.spec,
                        )?;
                    let head_payload_status = cached_head.head_payload_status();
                    // Use `should_build_on_full` for the proposal slot so prep matches block
                    // production and bid validation. Canonical head can be Full while PTC votes
                    // force building on Empty.
                    let mut build_payload_status = head_payload_status;
                    if chain
                        .spec
                        .fork_name_at_slot::<T::EthSpec>(prepare_slot)
                        .gloas_enabled()
                    {
                        // Keep status and head_hash consistent so cache, withdrawals, SSE, and
                        // prep FCU share the same build parent.
                        let fork_choice = chain.canonical_head.fork_choice_read_lock();
                        if let Some(proto_block) = fork_choice.get_block(&fcu_params.head_root) {
                            match fork_choice.should_build_on_full(
                                &fcu_params.head_root,
                                head_payload_status,
                                prepare_slot,
                            ) {
                                Ok(should_build_on_full) => {
                                    build_payload_status = if should_build_on_full {
                                        fork_choice::PayloadStatus::Full
                                    } else {
                                        fork_choice::PayloadStatus::Empty
                                    };
                                    let PayloadBlockHash::Hash(hash) =
                                        proto_block.head_payload_block_hash(build_payload_status)
                                    else {
                                        return Err(Error::PreMergeBlockHasNoExecutionHash(
                                            fcu_params.head_root,
                                        ));
                                    };
                                    fcu_params.head_hash = Some(hash);
                                }
                                Err(e) => {
                                    warn!(
                                        error = ?e,
                                        head_root = ?fcu_params.head_root,
                                        ?head_payload_status,
                                        %prepare_slot,
                                        "should_build_on_full failed during proposer prep; \
                                         using canonical payload status"
                                    );
                                }
                            }
                        } else {
                            warn!(
                                head_root = ?fcu_params.head_root,
                                "Missing proto array block for proposer prep build parent; \
                                 using canonical payload status"
                            );
                        }
                    }
                    if build_payload_status != head_payload_status {
                        debug!(
                            %prepare_slot,
                            head_root = ?fcu_params.head_root,
                            canonical_payload_status = ?head_payload_status,
                            build_payload_status = ?build_payload_status,
                            parent_block_hash = ?fcu_params.head_hash,
                            "Proposer prep build parent differs from canonical head payload status"
                        );
                    }
                    Ok::<_, Error>(Some((
                        fcu_params,
                        pre_payload_attributes,
                        build_payload_status,
                        proposer_shuffling_decision_root,
                        bid_stream_proposer,
                    )))
                },
                "prepare_beacon_proposer_head_read",
            )
            .await??;

        let Some((
            forkchoice_update_params,
            Some(pre_payload_attributes),
            build_payload_status,
            proposer_shuffling_decision_root,
            bid_stream_proposer,
        )) = maybe_prep_data
        else {
            // Appropriate log messages have already been logged above and in
            // `get_pre_payload_attributes`.
            return Ok(None);
        };

        // If the execution layer doesn't have any proposer data for this validator then we assume
        // it's not connected to this BN and no action is required.
        let proposer = pre_payload_attributes.proposer_index;
        if !self.config.always_prepare_payload
            && !execution_layer
                .has_proposer_preparation_data(proposer)
                .await
        {
            return Ok(None);
        }

        // The parent this node builds the proposal on is now known, so builder bid streams for it
        // can open.
        if let (Some(bid_streams), Some(proposer_pubkey)) =
            (self.builder_bid_streams(), bid_stream_proposer)
        {
            self.open_builder_bid_streams(
                bid_streams,
                current_slot,
                prepare_slot,
                forkchoice_update_params.head_root,
                forkchoice_update_params.head_hash,
                proposer_pubkey,
            );
        }

        let head_root = forkchoice_update_params.head_root;
        let prepare_slot_fork = self.spec.fork_name_at_slot::<T::EthSpec>(prepare_slot);

        // The inclusion list transactions for `prepare_slot` keep updating as lists arrive towards
        // the end of `current_slot`, so they are read on every call rather than served from the cache
        let inclusion_list_transactions = if prepare_slot_fork.heze_enabled() {
            let chain = self.clone();
            let transactions = self
                .spawn_blocking_handle(
                    move || chain.get_inclusion_list_transactions(head_root, current_slot, false),
                    "prepare_beacon_proposer_inclusion_list_transactions",
                )
                .await?;

            match transactions.and_then(|transactions| {
                ProgressiveTransactions::new(transactions).map_err(Into::into)
            }) {
                Ok(transactions) => Some(transactions),
                Err(e) => {
                    warn!(
                        ?head_root,
                        %current_slot,
                        error = ?e,
                        "Failed to read inclusion lists, keeping the cached ones"
                    );
                    None
                }
            }
        } else {
            None
        };

        // Fetch payload attributes from the execution layer's cache, or compute them from scratch
        // if no matching entry is found. This saves recomputing the withdrawals which can take
        // considerable time to compute if a state load is required.
        let payload_attributes = if let Some(mut payload_attributes) = execution_layer
            .payload_attributes(prepare_slot, head_root, build_payload_status)
            .await
        {
            // The `forkchoiceUpdated` call below reads the attributes back from the cache
            // rather than using the value here, so the entry is updated as well
            if let PayloadAttributes::V5(attributes) = &mut payload_attributes
                && let Some(new_inclusion_list_transactions) = inclusion_list_transactions
                && attributes.inclusion_list_transactions != new_inclusion_list_transactions
            {
                attributes.inclusion_list_transactions = new_inclusion_list_transactions;

                execution_layer
                    .insert_proposer(
                        prepare_slot,
                        head_root,
                        build_payload_status,
                        proposer,
                        payload_attributes.clone(),
                    )
                    .await;

                debug!(
                    %prepare_slot,
                    validator = proposer,
                    "Refreshed proposer inclusion list transactions"
                );
            }

            payload_attributes
        } else {
            let withdrawals = if prepare_slot_fork.capella_enabled() {
                let chain = self.clone();
                self.spawn_blocking_handle(
                    move || {
                        chain.compute_withdrawals_for_payload_attributes(
                            &forkchoice_update_params,
                            prepare_slot,
                        )
                    },
                    "prepare_beacon_proposer_withdrawals",
                )
                .await?
                .map(Some)?
            } else {
                None
            };

            let parent_beacon_block_root = if prepare_slot_fork.deneb_enabled() {
                Some(pre_payload_attributes.parent_beacon_block_root)
            } else {
                None
            };

            let slot_number = if prepare_slot_fork.gloas_enabled() {
                Some(prepare_slot.as_u64())
            } else {
                None
            };

            let target_gas_limit = if prepare_slot_fork.gloas_enabled() {
                let preferred_gas_limit = self
                    .gossip_verified_proposer_preferences_cache
                    .get_preferences(&prepare_slot, proposer_shuffling_decision_root)
                    .map(|preferences| preferences.message.target_gas_limit);
                if preferred_gas_limit.is_none() {
                    debug!(
                        %proposer,
                        "No proposer preferences, using the default gas limit"
                    );
                }
                Some(preferred_gas_limit.unwrap_or_else(|| {
                    self.spec
                        .default_gas_limit(prepare_slot.epoch(T::EthSpec::slots_per_epoch()))
                }))
            } else {
                None
            };

            let payload_attributes = PayloadAttributes::new(
                self.slot_clock
                    .start_of(prepare_slot)
                    .ok_or(Error::InvalidSlot(prepare_slot))?
                    .as_secs(),
                pre_payload_attributes.prev_randao,
                execution_layer.get_suggested_fee_recipient(proposer).await,
                withdrawals.map(Into::into),
                parent_beacon_block_root,
                slot_number,
                target_gas_limit,
                prepare_slot_fork.heze_enabled().then(|| {
                    inclusion_list_transactions.unwrap_or_else(ProgressiveTransactions::empty)
                }),
            );

            execution_layer
                .insert_proposer(
                    prepare_slot,
                    head_root,
                    build_payload_status,
                    proposer,
                    payload_attributes.clone(),
                )
                .await;

            // Only push a log to the user if this is the first time we've seen this proposer for
            // this slot.
            info!(
                %prepare_slot,
                validator = proposer,
                parent_root = ?head_root,
                payload_status = ?build_payload_status,
                "Prepared beacon proposer"
            );
            payload_attributes
        };

        // Push a server-sent event (probably to a block builder or relay).
        if let Some(event_handler) = &self.event_handler
            && event_handler.has_payload_attributes_subscribers()
        {
            let (safe_block_hash, finalized_block_hash) = if prepare_slot_fork.gloas_enabled() {
                (
                    Some(
                        forkchoice_update_params
                            .justified_hash
                            .unwrap_or_else(ExecutionBlockHash::zero),
                    ),
                    Some(
                        forkchoice_update_params
                            .finalized_hash
                            .unwrap_or_else(ExecutionBlockHash::zero),
                    ),
                )
            } else {
                (None, None)
            };

            event_handler.register(EventKind::PayloadAttributes(ForkVersionedResponse {
                data: SseExtendedPayloadAttributes {
                    proposal_slot: prepare_slot,
                    proposer_index: proposer,
                    parent_block_root: head_root,
                    parent_block_number: pre_payload_attributes
                        .parent_block_number
                        .map(|value| Quoted { value }),
                    parent_block_hash: forkchoice_update_params.head_hash.unwrap_or_default(),
                    safe_block_hash,
                    finalized_block_hash,
                    payload_attributes: payload_attributes.into(),
                },
                metadata: Default::default(),
                version: self.spec.fork_name_at_slot::<T::EthSpec>(prepare_slot),
            }));
        }

        let Some(till_prepare_slot) = self.slot_clock.duration_to_slot(prepare_slot) else {
            // `SlotClock::duration_to_slot` will return `None` when we are past the start
            // of `prepare_slot`. Don't bother sending a `forkchoiceUpdated` in that case,
            // it's too late.
            //
            // This scenario might occur on an overloaded/under-resourced node.
            warn!(
                %prepare_slot,
                validator = proposer,
                "Delayed proposer preparation"
            );
            return Ok(None);
        };

        // If we are close enough to the proposal slot, send an fcU, which will have payload
        // attributes filled in by the execution layer cache we just primed.
        if self.config.always_prepare_payload
            || till_prepare_slot <= self.config.prepare_payload_lookahead
        {
            debug!(
                ?till_prepare_slot,
                %prepare_slot,
                "Sending forkchoiceUpdate for proposer prep"
            );

            self.update_execution_engine_forkchoice(
                current_slot,
                forkchoice_update_params,
                build_payload_status,
                OverrideForkchoiceUpdate::AlreadyApplied,
            )
            .await?;
        }

        Ok(Some(head_root))
    }

    /// The builder bid streams, when enabled.
    pub fn builder_bid_streams(&self) -> Option<&BidStreams<T::EthSpec>> {
        self.builders
            .as_ref()
            .and_then(|builders| builders.bid_streams())
    }

    /// Open builder bid streams for the `builder_preferences` entries stored for the proposer of
    /// `prepare_slot`, building on `parent_root` and the execution payload `parent_hash`.
    ///
    /// Each call for a new parent replaces that proposal's streams for the previous parent.
    fn open_builder_bid_streams(
        &self,
        bid_streams: &BidStreams<T::EthSpec>,
        current_slot: Slot,
        prepare_slot: Slot,
        parent_root: Hash256,
        parent_hash: Option<ExecutionBlockHash>,
        proposer_pubkey: PublicKeyBytes,
    ) {
        let Some(parent_hash) = parent_hash else {
            return;
        };
        let ctx = BidRequestContext {
            slot: prepare_slot,
            executed_ancestor_hash: parent_hash,
            parent_root,
            proposer_pubkey,
            fork_name: self.spec.fork_name_at_slot::<T::EthSpec>(prepare_slot),
        };
        bid_streams.open_streams(&ctx, current_slot, &self.slot_clock);
    }

    pub async fn update_execution_engine_forkchoice(
        self: &Arc<Self>,
        current_slot: Slot,
        input_params: ForkchoiceUpdateParameters,
        head_payload_status: fork_choice::PayloadStatus,
        override_forkchoice_update: OverrideForkchoiceUpdate,
    ) -> Result<(), Error> {
        // There is no engine to notify when the node runs with no execution layer.
        let Some(execution_layer) = self.execution_layer.as_ref() else {
            return Ok(());
        };

        // Determine whether to override the forkchoiceUpdated message if we want to re-org
        // the current head at the next slot.
        let params = if override_forkchoice_update == OverrideForkchoiceUpdate::Yes {
            let chain = self.clone();
            self.spawn_blocking_handle(
                move || chain.overridden_forkchoice_update_params(input_params),
                "update_execution_engine_forkchoice_override",
            )
            .await??
        } else {
            input_params
        };

        // Notify custody for the EL's sparse blobpool (EIP-8070). Only relevant from Gloas
        // onwards, as fcuV4 is the first version that accepts custody columns.
        let custody_columns = self
            .custody_context
            .custody_columns_for_epoch(Some(current_slot.epoch(T::EthSpec::slots_per_epoch())));

        // Take the global lock for updating the execution engine fork choice.
        //
        // Whilst holding this lock we must:
        //
        // 1. Read the canonical head.
        // 2. Issue a forkchoiceUpdated call to the execution engine.
        //
        // This will allow us to ensure that we provide the execution layer with an *ordered* view
        // of the head. I.e., we will never communicate a past head after communicating a later
        // one.
        //
        // There is a "deadlock warning" in this function. The downside of this nice ordering is the
        // potential for deadlock. I would advise against any other use of
        // `execution_engine_forkchoice_lock` apart from the one here.
        let forkchoice_lock = execution_layer.execution_engine_forkchoice_lock().await;

        let (head_block_root, head_hash, justified_hash, finalized_hash) =
            if let Some(head_hash) = params.head_hash {
                (
                    params.head_root,
                    head_hash,
                    params
                        .justified_hash
                        .unwrap_or_else(ExecutionBlockHash::zero),
                    params
                        .finalized_hash
                        .unwrap_or_else(ExecutionBlockHash::zero),
                )
            } else {
                // Proposing the block for the merge is no longer supported.
                return Ok(());
            };

        let forkchoice_updated_response = execution_layer
            .notify_forkchoice_updated(
                head_hash,
                justified_hash,
                finalized_hash,
                current_slot,
                head_block_root,
                head_payload_status,
                custody_columns,
            )
            .await
            .map_err(Error::ExecutionForkChoiceUpdateFailed);

        // The head has been read and the execution layer has been updated. It is now valid to send
        // another fork choice update.
        drop(forkchoice_lock);

        match forkchoice_updated_response {
            Ok(status) => match status {
                PayloadStatus::Valid => {
                    // Ensure that fork choice knows that the payload is no longer optimistic. The
                    // EL judged `head_hash`, which for a Gloas head on its `EMPTY` node is an
                    // ancestor's payload, not the head block's.
                    let chain = self.clone();
                    let fork_choice_update_result = self
                        .spawn_blocking_handle(
                            move || {
                                chain
                                    .canonical_head
                                    .fork_choice_write_lock()
                                    .on_valid_execution_payload(head_hash)
                            },
                            "update_execution_engine_valid_payload",
                        )
                        .await?;
                    if let Err(e) = fork_choice_update_result {
                        error!(
                            error= ?e,
                            "Failed to validate payload"
                        )
                    };
                    Ok(())
                }
                // There's nothing to be done for a syncing response. If the block is already
                // `SYNCING` in fork choice, there's nothing to do. If already known to be `VALID`
                // or `INVALID` then we don't want to change it to syncing.
                PayloadStatus::Syncing => Ok(()),
                // The specification doesn't list `ACCEPTED` as a valid response to a fork choice
                // update. This response *seems* innocent enough, so we won't return early with an
                // error. However, we create a log to bring attention to the issue.
                PayloadStatus::Accepted => {
                    warn!(
                        msg = "execution engine provided an unexpected response to a fork \
                        choice update. although this is not a serious issue, please raise \
                        an issue.",
                        "Fork choice update received ACCEPTED"
                    );
                    Ok(())
                }
                PayloadStatus::Invalid {
                    latest_valid_hash,
                    ref validation_error,
                } => {
                    warn!(
                        ?validation_error,
                        ?latest_valid_hash,
                        ?head_hash,
                        head_block_root = ?head_block_root,
                        method = "fcU",
                        "Invalid execution payload"
                    );

                    // The EL judged `head_hash`, which for a Gloas head on its `EMPTY` node is an
                    // ancestor's payload, not the head block's.
                    match latest_valid_hash {
                        // The `latest_valid_hash` is set to `None` when the EE
                        // "cannot determine the ancestor of the invalid
                        // payload". In such a scenario we should only
                        // invalidate the head payload and nothing else.
                        None => {
                            self.process_invalid_execution_payload(
                                &InvalidationOperation::InvalidateOne { head_hash },
                            )
                            .await?;
                        }
                        // An all-zeros execution block hash implies that
                        // the terminal block was invalid. We are being
                        // explicit in invalidating only the head payload in
                        // this case.
                        Some(hash) if hash == ExecutionBlockHash::zero() => {
                            self.process_invalid_execution_payload(
                                &InvalidationOperation::InvalidateOne { head_hash },
                            )
                            .await?;
                        }
                        // The execution engine has stated that all blocks between the
                        // `head_execution_block_hash` and `latest_valid_hash` are invalid.
                        Some(latest_valid_hash) => {
                            self.process_invalid_execution_payload(
                                &InvalidationOperation::InvalidateMany {
                                    head_hash,
                                    always_invalidate_head: true,
                                    latest_valid_ancestor: latest_valid_hash,
                                },
                            )
                            .await?;
                        }
                    }

                    Err(BeaconChainError::ExecutionForkChoiceUpdateInvalid { status })
                }
                PayloadStatus::InvalidBlockHash {
                    ref validation_error,
                } => {
                    warn!(
                        ?validation_error,
                        ?head_hash,
                        ?head_block_root,
                        method = "fcU",
                        "Invalid execution payload block hash"
                    );
                    // The execution engine has stated that the head payload is invalid, however it
                    // hasn't returned a latest valid ancestor.
                    //
                    // Using a `None` latest valid ancestor will result in only the head payload
                    // being invalidated (no ancestors).
                    self.process_invalid_execution_payload(&InvalidationOperation::InvalidateOne {
                        head_hash,
                    })
                    .await?;

                    Err(BeaconChainError::ExecutionForkChoiceUpdateInvalid { status })
                }
            },
            Err(e) => Err(e),
        }
    }

    /// Returns `true` if the given slot is prior to the `bellatrix_fork_epoch`.
    pub fn slot_is_prior_to_bellatrix(&self, slot: Slot) -> bool {
        self.spec
            .bellatrix_fork_epoch
            .is_none_or(|bellatrix| slot.epoch(T::EthSpec::slots_per_epoch()) < bellatrix)
    }

    /// Returns the value of `execution_optimistic` for the current head block.
    /// You can optionally provide `head_info` if it was computed previously.
    ///
    /// Returns `Ok(false)` if the head block is pre-Bellatrix, or has `ExecutionVerdict::Valid`.
    /// Returns `Ok(true)` if the head block has `ExecutionVerdict::Optimistic` or `ExecutionVerdict::Invalid`.
    ///
    /// There is a potential race condition when syncing where the block root of `head_info` could
    /// be pruned from the fork choice store before being read.
    pub fn is_optimistic_or_invalid_head(&self) -> Result<bool, BeaconChainError> {
        self.canonical_head
            .head_execution_status()
            .map(|status| status.is_optimistic_or_invalid())
    }

    /// This function takes a configured weak subjectivity `Checkpoint` and the latest finalized `Checkpoint`.
    /// If the weak subjectivity checkpoint and finalized checkpoint share the same epoch, we compare
    /// roots. If we the weak subjectivity checkpoint is from an older epoch, we iterate back through
    /// roots in the canonical chain until we reach the finalized checkpoint from the correct epoch, and
    /// compare roots. This must called on startup and during verification of any block which causes a finality
    /// change affecting the weak subjectivity checkpoint.
    pub fn verify_weak_subjectivity_checkpoint(
        &self,
        wss_checkpoint: Checkpoint,
        beacon_block_root: Hash256,
        state: &BeaconState<T::EthSpec>,
    ) -> Result<(), BeaconChainError> {
        let finalized_checkpoint = state.finalized_checkpoint();
        info!(
            weak_subjectivity_epoch = %wss_checkpoint.epoch,
            weak_subjectivity_root = ?wss_checkpoint.root,
            "Verifying the configured weak subjectivity checkpoint"
        );
        // If epochs match, simply compare roots.
        if wss_checkpoint.epoch == finalized_checkpoint.epoch
            && wss_checkpoint.root != finalized_checkpoint.root
        {
            crit!(
                weak_subjectivity_root = ?wss_checkpoint.root,
                finalized_checkpoint_root = ?finalized_checkpoint.root,
                 "Root found at the specified checkpoint differs"
            );
            return Err(BeaconChainError::WeakSubjectivtyVerificationFailure);
        } else if wss_checkpoint.epoch < finalized_checkpoint.epoch {
            let slot = wss_checkpoint
                .epoch
                .start_slot(T::EthSpec::slots_per_epoch());

            // Iterate backwards through block roots from the given state. If first slot of the epoch is a skip-slot,
            // this will return the root of the closest prior non-skipped slot.
            match self.root_at_slot_from_state(slot, beacon_block_root, state)? {
                Some(root) => {
                    if root != wss_checkpoint.root {
                        crit!(
                            weak_subjectivity_root = ?wss_checkpoint.root,
                            finalized_checkpoint_root = ?finalized_checkpoint.root,
                             "Root found at the specified checkpoint differs"
                        );
                        return Err(BeaconChainError::WeakSubjectivtyVerificationFailure);
                    }
                }
                None => {
                    crit!(
                        wss_checkpoint_slot = ?slot,
                        "The root at the start slot of the given epoch could not be found"
                    );
                    return Err(BeaconChainError::WeakSubjectivtyVerificationFailure);
                }
            }
        }
        Ok(())
    }

    /// Called by the timer on every slot.
    ///
    /// Note: this function **MUST** be called from a non-async context since
    /// it contains a call to `fork_choice` which may eventually call
    /// `tokio::runtime::block_on` in certain cases.
    pub async fn per_slot_task(self: &Arc<Self>) {
        if let Some(slot) = self.slot_clock.now() {
            debug!(?slot, "Running beacon chain per slot tasks");

            // Always run the light-weight pruning tasks (these structures should be empty during
            // sync anyway).
            self.naive_aggregation_pool.write().prune(slot);
            self.block_times_cache.write().prune(slot);
            self.envelope_times_cache.write().prune(slot);
            self.gossip_verified_payload_bid_cache.prune(slot);
            self.gossip_verified_proposer_preferences_cache.prune(slot);
            self.pending_payload_envelopes.write().prune(slot);
            self.inclusion_list_store.write().prune(slot);
            self.circuit_breaker.prune(slot);
            metrics::set_gauge(
                &metrics::BUILDER_CIRCUIT_BREAKER_BAN_ENTRIES,
                self.circuit_breaker.num_ban_entries() as i64,
            );

            // Don't run heavy-weight tasks during sync.
            if self.best_slot() + MAX_PER_SLOT_FORK_CHOICE_DISTANCE < slot {
                return;
            }

            // Run fork choice and signal to any waiting task that it has completed.
            self.recompute_head_at_current_slot().await;

            // With the previous slot's attestations applied, decide whether the builder behind
            // the head block failed to reveal its payload.
            if let Err(e) = self.record_builder_ban_for_missed_reveal(slot) {
                warn!(error = ?e, %slot, "Failed to record builder ban for missed payload reveal");
            }

            // Send the notification regardless of fork choice success, this is a "best effort"
            // notification and we don't want block production to hit the timeout in case of error.
            // Use a blocking task to avoid blocking the core executor whilst waiting for locks
            // in `ForkChoiceSignalTx`.
            let chain = self.clone();
            self.task_executor.clone().spawn_blocking(
                move || {
                    // Signal block proposal for the next slot (if it happens to be waiting).
                    if let Some(tx) = &chain.fork_choice_signal_tx
                        && let Err(e) = tx.notify_fork_choice_complete(slot)
                    {
                        warn!(
                            error = ?e,
                            %slot,
                            "Error signalling fork choice waiter"
                        );
                    }
                },
                "per_slot_task_fc_signal_tx",
            );
        }
    }

    /// This function provides safe and efficient multi-threaded access to the beacon proposer cache.
    ///
    /// The arguments are:
    ///
    /// - `shuffling_decision_block`: The block root of the decision block for the desired proposer
    ///   shuffling. This should be computed using one of the methods for computing proposer
    ///   shuffling decision roots, e.g. `BeaconState::proposer_shuffling_decision_root_at_epoch`.
    /// - `proposal_epoch`: The epoch at which the proposer shuffling is required.
    /// - `accessor`: A closure to run against the proposers for the selected epoch. Usually this
    ///   closure just grabs a single proposer, or takes the vec of proposers for the epoch.
    /// - `state_provider`: A closure to compute a state suitable for determining the shuffling.
    ///   This closure is evaluated lazily ONLY in the case that a cache miss occurs. It is
    ///   recommended for code that wants to keep track of cache misses to produce a log and/or
    ///   increment a metric inside this closure .
    ///
    /// This function makes use of closures in order to efficiently handle concurrent accesses to
    /// the cache.
    ///
    /// The error type is polymorphic, if in doubt you can use `BeaconChainError`. You might need
    /// to use a turbofish if type inference can't work it out.
    pub fn with_proposer_cache<V, E: From<BeaconChainError> + From<BeaconStateError>>(
        &self,
        shuffling_decision_block: Hash256,
        proposal_epoch: Epoch,
        accessor: impl Fn(&EpochBlockProposers) -> Result<V, BeaconChainError>,
        state_provider: impl FnOnce() -> Result<(Hash256, BeaconState<T::EthSpec>), E>,
    ) -> Result<V, E> {
        crate::beacon_proposer_cache::with_proposer_cache(
            &self.beacon_proposer_cache,
            shuffling_decision_block,
            proposal_epoch,
            accessor,
            state_provider,
            self.builder_onboarding_cache.as_deref(),
            &self.spec,
        )
    }

    /// Runs the `map_fn` with the cached shuffling for `shuffling_epoch` from the chain with head
    /// `head_block_root`. The `map_fn` will be supplied two values:
    ///
    /// - `&CachedShuffling`: the committee cache and optional PTCs that serve the given parameters.
    /// - `Hash256`: the "shuffling decision root" which uniquely identifies the cached shuffling.
    ///
    /// It's not necessary that `head_block_root` matches our current view of the chain, it can be
    /// any block that is:
    ///
    /// - Known to us.
    /// - The finalized block or a descendant of the finalized block.
    ///
    /// It would be quite common for attestation verification operations to use a `head_block_root`
    /// that differs from our view of the head.
    ///
    /// ## Important
    ///
    /// This function is **not** suitable for determining proposer duties (only attester duties).
    ///
    /// ## Notes
    ///
    /// This function exists in this odd "map" pattern because efficiently obtaining a shuffling
    /// can be complex. It might involve reading straight from the `beacon_chain.shuffling_cache`
    /// or it might involve reading it from a state from the DB. Due to the complexities of
    /// `RwLock`s on the shuffling cache, a simple `Cow` isn't suitable here.
    ///
    /// If the shuffling for `(head_block_root, shuffling_epoch)` isn't found in the
    /// `shuffling_cache`, we will read a state from disk and then update the `shuffling_cache`.
    pub fn with_committee_cache<F, R>(
        &self,
        head_block_root: Hash256,
        shuffling_epoch: Epoch,
        map_fn: F,
    ) -> Result<R, Error>
    where
        F: Fn(&CachedShuffling<T::EthSpec>, Hash256) -> Result<R, Error>,
    {
        with_cached_shuffling(
            &self.canonical_head,
            &self.shuffling_cache,
            &self.store,
            self.builder_onboarding_cache.as_deref(),
            &self.spec,
            head_block_root,
            shuffling_epoch,
            map_fn,
        )
    }

    /// The ordered inclusion list committee for `slot`, and the dependent root that keys it.
    ///
    /// `parent_block_root` must not be from a later epoch than `slot`, since `with_committee_cache`
    /// cannot resolve a shuffling earlier than its own block's epoch.
    ///
    /// Takes a fork choice read lock (via `with_committee_cache`).
    pub fn inclusion_list_committee(
        &self,
        parent_block_root: Hash256,
        slot: Slot,
    ) -> Result<(InclusionListCommittee<T::EthSpec>, DependentRoot), Error> {
        let shuffling_epoch = slot.epoch(T::EthSpec::slots_per_epoch());
        let committee_size = T::EthSpec::inclusion_list_committee_size();

        self.with_committee_cache(
            parent_block_root,
            shuffling_epoch,
            |cached_shuffling, dependent_root| {
                let committee = cached_shuffling
                    .committee_cache
                    .get_inclusion_list_committee_at_slot(slot, committee_size)?
                    .into_iter()
                    .map(|index| index as u64)
                    .collect::<Vec<_>>();

                Ok((FixedVector::new(committee)?, dependent_root))
            },
        )
    }

    /// The deduplicated transactions from the inclusion lists stored for `slot`.
    ///
    /// Resolves the dependent root directly, since the committee cache is not needed here.
    ///
    /// Takes a fork choice read lock.
    pub fn get_inclusion_list_transactions(
        &self,
        parent_block_root: Hash256,
        slot: Slot,
        only_timely: bool,
    ) -> Result<Vec<ProgressiveVariableList<u8>>, Error> {
        let shuffling_epoch = slot.epoch(T::EthSpec::slots_per_epoch());
        let parent_block = self
            .canonical_head
            .fork_choice_read_lock()
            .get_block(&parent_block_root)
            .ok_or(Error::MissingBeaconBlock(parent_block_root))?;

        let dependent_root = BlockShufflingIds {
            current: parent_block.current_epoch_shuffling_id.clone(),
            next: parent_block.next_epoch_shuffling_id.clone(),
            previous: None,
            block_root: parent_block.root,
        }
        .id_for_epoch(shuffling_epoch)
        .map(|id| id.shuffling_decision_block)
        .ok_or(Error::InvalidShufflingId {
            shuffling_epoch,
            head_block_epoch: parent_block.slot.epoch(T::EthSpec::slots_per_epoch()),
        })?;

        Ok(self
            .inclusion_list_store
            .read()
            .get_inclusion_list_transactions(slot, dependent_root, only_timely))
    }

    /// The inclusion list committee bits for `slot` as observed by this node.
    pub fn get_inclusion_list_bits(
        &self,
        parent_block_root: Hash256,
        slot: Slot,
        only_timely: bool,
    ) -> Result<BitVector<<T::EthSpec as EthSpec>::InclusionListCommitteeSize>, Error> {
        let (il_committee, dependent_root) =
            self.inclusion_list_committee(parent_block_root, slot)?;

        self.inclusion_list_store
            .read()
            .get_inclusion_list_bits(slot, dependent_root, &il_committee, only_timely)
            .map_err(Into::into)
    }

    /// Whether `bits` covers every inclusion list this node observed for `slot`.
    pub fn is_inclusion_list_bits_inclusive(
        &self,
        parent_block_root: Hash256,
        slot: Slot,
        bits: &BitVector<<T::EthSpec as EthSpec>::InclusionListCommitteeSize>,
        only_timely: bool,
    ) -> Result<bool, Error> {
        let (il_committee, dependent_root) =
            self.inclusion_list_committee(parent_block_root, slot)?;

        self.inclusion_list_store
            .read()
            .is_inclusion_list_bits_inclusive(
                slot,
                dependent_root,
                &il_committee,
                bits,
                only_timely,
            )
            .map_err(Into::into)
    }

    /// Provides the inclusion list transactions for a
    /// payload built on `parent_root` for `proposal_slot`
    /// The return value falls back to an empty list if fetching the inclusion list transactions fails
    pub fn proposer_inclusion_list_transactions(
        &self,
        parent_root: Hash256,
        proposal_slot: Slot,
    ) -> ProgressiveTransactions {
        let il_slot = proposal_slot.saturating_sub(1u64);
        self.get_inclusion_list_transactions(parent_root, il_slot, false)
            .and_then(|transactions| ProgressiveTransactions::new(transactions).map_err(Into::into))
            .unwrap_or_else(|e| {
                warn!(
                    ?parent_root,
                    %il_slot,
                    error = ?e,
                    "Failed to read inclusion lists, building payload without them"
                );
                ProgressiveTransactions::empty()
            })
    }

    /// Dumps the entire canonical chain, from the head to genesis to a vector for analysis.
    ///
    /// This could be a very expensive operation and should only be done in testing/analysis
    /// activities.
    ///
    /// This dump function previously used a backwards iterator but has been swapped to a forwards
    /// iterator as it allows for MUCH better caching and rebasing. Memory usage of some tests went
    /// from 5GB per test to 90MB.
    #[allow(clippy::type_complexity)]
    pub fn chain_dump(&self) -> Result<Vec<ChainDumpSnapshot<T::EthSpec>>, Error> {
        self.chain_dump_from_slot(Slot::new(0))
    }

    /// As for `chain_dump` but dumping only the portion of the chain newer than `from_slot`.
    #[allow(clippy::type_complexity)]
    pub fn chain_dump_from_slot(
        &self,
        from_slot: Slot,
    ) -> Result<Vec<ChainDumpSnapshot<T::EthSpec>>, Error> {
        let mut dump = vec![];

        let mut prev_block_root = None;
        let mut prev_beacon_state = None;

        // Collect all blocks.
        let mut blocks = vec![];

        for res in self.forwards_iter_block_roots(from_slot)? {
            let (beacon_block_root, _) = res?;

            // Do not include snapshots at skipped slots.
            if Some(beacon_block_root) == prev_block_root {
                continue;
            }
            prev_block_root = Some(beacon_block_root);

            let beacon_block = self
                .store
                .get_blinded_block(&beacon_block_root)?
                .ok_or_else(|| {
                    Error::DBInconsistent(format!("Missing block {}", beacon_block_root))
                })?;
            blocks.push((beacon_block_root, Arc::new(beacon_block)));
        }

        // Collect envelopes, using the next blocks to determine if payloads are canonical
        // (the parent block was full).
        for (i, (block_root, block)) in blocks.iter().enumerate() {
            let opt_envelope = if block.fork_name_unchecked().gloas_enabled() {
                let opt_envelope = self
                    .store
                    .get_signed_payload_envelope(block_root)?
                    .map(Arc::new);
                let payload_is_canonical = if let Some((_, next_block)) = blocks.get(i + 1) {
                    let block_hash = block.payload_bid_block_hash()?;
                    next_block.is_parent_block_full(block_hash)
                } else {
                    // Last block in the sequence: use canonical head to determine
                    // whether the payload is canonical.
                    let head = self.canonical_head.cached_head();
                    assert_eq!(head.head_block_root(), *block_root);
                    head.head_payload_status() == fork_choice::PayloadStatus::Full
                };

                if !payload_is_canonical {
                    None
                } else if opt_envelope.is_none() {
                    // A retained summary with no body is the expected representation of a pruned
                    // finalized payload. A missing summary still indicates database corruption.
                    if !self.store.payload_envelope_summary_exists(block_root)? {
                        return Err(Error::DBInconsistent(format!(
                            "Missing envelope summary {block_root:?}"
                        )));
                    }
                    if block.slot() > self.store.get_split_slot() {
                        return Err(Error::DBInconsistent(format!(
                            "Missing unfinalized payload body {block_root:?}"
                        )));
                    }
                    None
                } else {
                    opt_envelope
                }
            } else {
                None
            };
            let state_root = block.state_root();

            let mut beacon_state = self
                .store
                .get_state(&state_root, Some(block.slot()), true)?
                .ok_or_else(|| Error::DBInconsistent(format!("Missing state {:?}", state_root)))?;

            // This beacon state might come from the freezer DB, which means it could have pending
            // updates or lots of untethered memory. We rebase it on the previous state in order to
            // address this.
            beacon_state.apply_pending_mutations()?;
            if let Some(prev) = prev_beacon_state {
                beacon_state.rebase_on(&prev, &self.spec)?;
            }
            beacon_state.build_caches(&self.spec)?;
            prev_beacon_state = Some(beacon_state.clone());

            let snapshot = BeaconSnapshot {
                beacon_block: block.clone(),
                execution_envelope: opt_envelope,
                beacon_block_root: *block_root,
                beacon_state,
            };
            dump.push(snapshot);
        }

        Ok(dump)
    }

    /// Gets the current `EnrForkId`.
    pub fn enr_fork_id(&self) -> EnrForkId {
        // If we are unable to read the slot clock we assume that it is prior to genesis and
        // therefore use the genesis slot.
        let slot = self.slot().unwrap_or(self.spec.genesis_slot);

        self.spec
            .enr_fork_id::<T::EthSpec>(slot, self.genesis_validators_root)
    }

    /// Returns the fork_digest corresponding to an epoch.
    /// See [`ChainSpec::compute_fork_digest`]
    pub fn compute_fork_digest(&self, epoch: Epoch) -> [u8; 4] {
        self.spec
            .compute_fork_digest(self.genesis_validators_root, epoch)
    }

    /// Calculates the `Duration` to the next fork digest (this could be either a regular or BPO
    /// hard fork) if it exists and returns it with its corresponding `Epoch`.
    pub fn duration_to_next_digest(&self) -> Option<(Epoch, Duration)> {
        // If we are unable to read the slot clock we assume that it is prior to genesis and
        // therefore use the genesis slot.
        let slot = self.slot().unwrap_or(self.spec.genesis_slot);
        let epoch = slot.epoch(T::EthSpec::slots_per_epoch());

        let next_digest_epoch = self.spec.next_digest_epoch(epoch)?;
        let next_digest_slot = next_digest_epoch.start_slot(T::EthSpec::slots_per_epoch());

        self.slot_clock
            .duration_to_slot(next_digest_slot)
            .map(|duration| (next_digest_epoch, duration))
    }

    /// Update data column custody info with the slot at which cgc was changed.
    pub fn update_data_column_custody_info(&self, slot: Option<Slot>) {
        self.store
            .put_data_column_custody_info(slot)
            .unwrap_or_else(|e| error!(error = ?e, "Failed to update data column custody info"));
    }

    /// Get the earliest epoch in which the node has met its custody requirements.
    /// A `None` response indicates that we've met our custody requirements up to the
    /// column data availability window
    pub fn earliest_custodied_data_column_epoch(&self) -> Option<Epoch> {
        self.store
            .get_data_column_custody_info()
            .and_then(|info| info.earliest_data_column_slot)
            .map(|slot| {
                let mut epoch = slot.epoch(T::EthSpec::slots_per_epoch());
                // If the earliest custodied slot isn't the first slot in the epoch
                // The node has only met its custody requirements for the next epoch.
                if slot > epoch.start_slot(T::EthSpec::slots_per_epoch()) {
                    epoch += 1;
                }
                epoch
            })
    }

    /// Safely update data column custody info by ensuring that:
    /// - cgc values at the updated epoch and the earliest custodied column epoch are equal
    /// - we are only decrementing the earliest custodied data column epoch by one epoch
    /// - the new earliest data column slot is set to the first slot in `effective_epoch`.
    pub fn safely_backfill_data_column_custody_info(
        &self,
        effective_epoch: Epoch,
    ) -> Result<(), Error> {
        let Some(earliest_data_column_epoch) = self.earliest_custodied_data_column_epoch() else {
            return Ok(());
        };

        if effective_epoch >= earliest_data_column_epoch {
            return Ok(());
        }

        let cgc_at_effective_epoch = self
            .custody_context
            .custody_group_count_at_epoch(effective_epoch);

        let cgc_at_earliest_data_colum_epoch = self
            .custody_context
            .custody_group_count_at_epoch(earliest_data_column_epoch);

        let can_update_data_column_custody_info = cgc_at_effective_epoch
            == cgc_at_earliest_data_colum_epoch
            && effective_epoch == earliest_data_column_epoch - 1;

        if can_update_data_column_custody_info {
            self.store.put_data_column_custody_info(Some(
                effective_epoch.start_slot(T::EthSpec::slots_per_epoch()),
            ))?;
        } else {
            error!(
                ?cgc_at_effective_epoch,
                ?cgc_at_earliest_data_colum_epoch,
                ?effective_epoch,
                ?earliest_data_column_epoch,
                "Couldn't update data column custody info"
            );
            return Err(Error::FailedColumnCustodyInfoUpdate);
        }

        Ok(())
    }

    /// Compare columns custodied for `epoch` versus columns custodied for the head of the chain
    /// and return any column indices that are missing.
    pub fn get_missing_columns_for_epoch(&self, epoch: Epoch) -> HashSet<ColumnIndex> {
        let columns_required = self
            .custody_context
            .custody_columns_for_epoch(None)
            .iter()
            .cloned()
            .collect::<HashSet<_>>();

        let current_columns_at_epoch = self
            .custody_context
            .custody_columns_for_epoch(Some(epoch))
            .iter()
            .cloned()
            .collect::<HashSet<_>>();

        columns_required
            .difference(&current_columns_at_epoch)
            .cloned()
            .collect::<HashSet<_>>()
    }

    /// This method serves to get a sense of the current chain health. It is used in block proposal
    /// to determine whether we should outsource payload production duties.
    ///
    /// Since we are likely calling this during the slot we are going to propose in, don't take into
    /// account the current slot when accounting for skips.
    ///
    /// This is the **pre-Gloas** circuit breaker and counts missed *slots*. After Gloas, block
    /// production uses [`CircuitBreaker`](crate::circuit_breaker::CircuitBreaker) instead, which
    /// counts missed *payloads* and bans builders that fail to reveal.
    pub fn is_healthy_pre_gloas(&self, parent_root: &Hash256) -> Result<ChainHealth, Error> {
        let cached_head = self.canonical_head.cached_head();
        if let Some(head_hash) = cached_head.forkchoice_update_parameters().head_hash {
            if ExecutionBlockHash::zero() == head_hash {
                return Ok(ChainHealth::PreMerge);
            }
        } else {
            return Ok(ChainHealth::PreMerge);
        };

        // Check that the parent is NOT optimistic.
        // worst case on wrong assumption: reports Optimistic for a healthy parent, never the reverse.
        if let Some(execution_status) = self
            .canonical_head
            .fork_choice_read_lock()
            .get_block_execution_status_assuming_full(parent_root)?
            && execution_status.is_optimistic()
        {
            return Ok(ChainHealth::Optimistic);
        }

        if self.config.builder_fallback_disable_checks {
            return Ok(ChainHealth::Healthy);
        }

        let current_slot = self.slot()?;

        // Check slots at the head of the chain.
        let prev_slot = current_slot.saturating_sub(Slot::new(1));
        let head_skips = prev_slot.saturating_sub(cached_head.head_slot());
        let head_skips_check = head_skips.as_usize() <= self.config.builder_fallback_skips;

        // Check if finalization is advancing.
        let current_epoch = current_slot.epoch(T::EthSpec::slots_per_epoch());
        let epochs_since_finalization =
            current_epoch.saturating_sub(cached_head.finalized_checkpoint().epoch);
        let finalization_check = epochs_since_finalization.as_usize()
            <= self.config.builder_fallback_epochs_since_finalization;

        // Check skip slots in the last `SLOTS_PER_EPOCH`.
        let start_slot = current_slot.saturating_sub(T::EthSpec::slots_per_epoch());
        let mut epoch_skips = 0;
        for slot in start_slot.as_u64()..current_slot.as_u64() {
            if self
                .block_root_at_slot_skips_none(Slot::new(slot))?
                .is_none()
            {
                epoch_skips += 1;
            }
        }
        let epoch_skips_check = epoch_skips <= self.config.builder_fallback_skips_per_epoch;

        let failed_condition = if !head_skips_check {
            Some(FailedCondition::Skips)
        } else if !finalization_check {
            Some(FailedCondition::EpochsSinceFinalization)
        } else if !epoch_skips_check {
            Some(FailedCondition::SkipsPerEpoch)
        } else {
            None
        };

        Ok(match failed_condition {
            Some(condition) => {
                metrics::inc_counter_vec(
                    &metrics::BUILDER_CIRCUIT_BREAKER_TRIPS,
                    &[condition.as_str()],
                );
                ChainHealth::Unhealthy(condition)
            }
            None => ChainHealth::Healthy,
        })
    }

    /// Post-Gloas: whether fork choice's attestation weight for `block_root` reaches the builder
    /// payment quorum. `false` if the block is unknown to fork choice.
    ///
    /// Only matches the on-chain payment weight for a block proposed in the previous slot, once
    /// fork choice has been recomputed for the current slot: an older block's weight also includes
    /// votes cast in later slots.
    pub fn fork_choice_weight_reaches_builder_payment_quorum(&self, block_root: &Hash256) -> bool {
        let (block_weight, total_effective_balance) = {
            let fork_choice = self.canonical_head.fork_choice_read_lock();
            (
                fork_choice.get_block_weight(block_root),
                fork_choice
                    .fc_store()
                    .justified_balances()
                    .total_effective_balance,
            )
        };
        builder_payment_quorum::<T::EthSpec>(total_effective_balance, &self.spec)
            .zip(block_weight)
            .is_some_and(|(quorum, weight)| weight >= quorum)
    }

    /// Post-Gloas: if the head block (proposed in the previous slot) carried an external
    /// builder's bid, received enough attestations for that builder to be charged, and its payload
    /// was never received (nor seen as timely *with available data* by the PTC), record a ban for
    /// the builder.
    ///
    /// Must run after fork choice has been recomputed for `current_slot`, so that the previous
    /// slot's attestations are reflected in the head block's weight.
    fn record_builder_ban_for_missed_reveal(&self, current_slot: Slot) -> Result<(), Error> {
        if self.circuit_breaker.disable_checks() {
            return Ok(());
        }

        // A clone: no lock is held while we read it.
        let head = self.canonical_head.cached_head();
        if head.head_slot().saturating_add(1u64) != current_slot {
            return Ok(());
        }
        let state = &head.snapshot.beacon_state;
        if !state.fork_name_unchecked().gloas_enabled() {
            return Ok(());
        }
        let bid = state.latest_execution_payload_bid()?;
        if bid.builder_index() == BUILDER_INDEX_SELF_BUILD {
            return Ok(());
        }
        let block_root = head.head_block_root();
        let block_slot = head.head_slot();

        // Whether the envelope reached this node by the PTC deadline of its slot. Observation is
        // recorded on gossip receipt, before import, so a slow EL does not turn a timely reveal
        // into an offence; a reveal after the deadline is one even if it was then imported.
        let envelope_observed_timely = {
            let observed = self.envelope_times_cache.read().time_observed(block_root);
            let deadline = self
                .slot_clock
                .start_of(block_slot)
                .map(|slot_start| slot_start + self.spec.get_payload_attestation_due());
            observed
                .zip(deadline)
                .is_some_and(|(observed, deadline)| observed <= deadline)
        };

        let (ptc_votes_timely, ptc_votes_data_available, block_weight, total_effective_balance) = {
            let fork_choice = self.canonical_head.fork_choice_read_lock();
            (
                fork_choice.ptc_votes_payload_timely(&block_root),
                fork_choice.ptc_votes_data_available(&block_root),
                fork_choice.get_block_weight(&block_root),
                fork_choice
                    .fc_store()
                    .justified_balances()
                    .total_effective_balance,
            )
        };

        // Justified balances are what fork choice weighs votes in, so they are the right units to
        // compare the block's weight against. They differ from `get_total_active_balance` of the
        // head state only by the justification lag, which is immaterial for local policy.
        let quorum = builder_payment_quorum::<T::EthSpec>(total_effective_balance, &self.spec)
            .ok_or(Error::ArithError(safe_arith::ArithError::Overflow))?;

        if !should_ban_for_missed_reveal(
            bid.builder_index(),
            envelope_observed_timely,
            ptc_votes_timely,
            ptc_votes_data_available,
            block_weight,
            quorum,
        ) {
            return Ok(());
        }

        let pubkey = state.get_builder(bid.builder_index())?.pubkey;
        if self
            .circuit_breaker
            .ban_builder(pubkey, block_root, block_slot, current_slot)
            == BanOutcome::New
        {
            warn!(
                builder_index = bid.builder_index(),
                %pubkey,
                %block_slot,
                ?block_root,
                block_weight,
                quorum,
                ban_slots = self.circuit_breaker.config().ban_slots,
                "Banning builder that failed to reveal its payload"
            );
            metrics::inc_counter_vec(&metrics::BUILDER_CIRCUIT_BREAKER_BANS, &["missed_reveal"]);
            metrics::set_gauge(
                &metrics::BUILDER_CIRCUIT_BREAKER_BAN_ENTRIES,
                self.circuit_breaker.num_ban_entries() as i64,
            );
        }
        Ok(())
    }

    /// Post-Gloas: record a ban for an external builder whose revealed envelope was rejected by
    /// the execution engine as definitively invalid (`Invalid` / `InvalidBlockHash`).
    ///
    /// Unlike a missed reveal, no attestation-weight or PTC gating applies: the envelope's
    /// signature was verified at gossip and its payload is hash-bound to the committed bid, so an
    /// EL-invalid verdict is attributable to the builder alone.
    pub(crate) fn record_builder_ban_for_invalid_payload(
        &self,
        builder_index: u64,
        block_root: Hash256,
        block_slot: Slot,
    ) {
        if self.circuit_breaker.disable_checks() || builder_index == BUILDER_INDEX_SELF_BUILD {
            return;
        }
        // The builder registry is append-only, so the head state resolves any index committed by
        // the envelope's (valid, imported) block. A miss is an internal inconsistency; skip.
        let head = self.canonical_head.cached_head();
        let Ok(builder) = head.snapshot.beacon_state.get_builder(builder_index) else {
            debug!(
                builder_index,
                ?block_root,
                "Builder unknown to the head state; skipping invalid-payload ban"
            );
            return;
        };
        let pubkey = builder.pubkey;
        let Ok(current_slot) = self.slot() else {
            return;
        };
        if self
            .circuit_breaker
            .ban_builder(pubkey, block_root, block_slot, current_slot)
            == BanOutcome::New
        {
            warn!(
                builder_index,
                %pubkey,
                %block_slot,
                ?block_root,
                ban_slots = self.circuit_breaker.config().ban_slots,
                "Banning builder that revealed an execution-invalid payload"
            );
            metrics::inc_counter_vec(&metrics::BUILDER_CIRCUIT_BREAKER_BANS, &["invalid_payload"]);
            metrics::set_gauge(
                &metrics::BUILDER_CIRCUIT_BREAKER_BAN_ENTRIES,
                self.circuit_breaker.num_ban_entries() as i64,
            );
        }
    }

    pub fn dump_as_dot<W: Write>(&self, output: &mut W) {
        let canonical_head_hash = self.canonical_head.cached_head().head_block_root();
        let mut visited: HashSet<Hash256> = HashSet::new();
        let mut finalized_blocks: HashSet<Hash256> = HashSet::new();
        let mut justified_blocks: HashSet<Hash256> = HashSet::new();

        let genesis_block_hash = Hash256::zero();
        writeln!(output, "digraph beacon {{").unwrap();
        writeln!(output, "\t_{:?}[label=\"zero\"];", genesis_block_hash).unwrap();

        // Canonical head needs to be processed first as otherwise finalized blocks aren't detected
        // properly.
        let heads = {
            let mut heads = self.heads();
            let canonical_head_index = heads
                .iter()
                .position(|(block_hash, _)| *block_hash == canonical_head_hash)
                .unwrap();
            let (canonical_head_hash, canonical_head_slot) =
                heads.swap_remove(canonical_head_index);
            heads.insert(0, (canonical_head_hash, canonical_head_slot));
            heads
        };

        for (head_hash, _head_slot) in heads {
            for maybe_pair in ParentRootBlockIterator::new(&*self.store, head_hash) {
                let (block_hash, signed_beacon_block) = maybe_pair.unwrap();
                if visited.contains(&block_hash) {
                    break;
                }
                visited.insert(block_hash);

                if signed_beacon_block.slot() % T::EthSpec::slots_per_epoch() == 0 {
                    let block = self.get_blinded_block(&block_hash).unwrap().unwrap();
                    // This branch is reached from the HTTP API. We assume the user wants
                    // to cache states so that future calls are faster.
                    let state = self
                        .get_state(&block.state_root(), Some(block.slot()), true)
                        .unwrap()
                        .unwrap();
                    finalized_blocks.insert(state.finalized_checkpoint().root);
                    justified_blocks.insert(state.current_justified_checkpoint().root);
                    justified_blocks.insert(state.previous_justified_checkpoint().root);
                }

                if block_hash == canonical_head_hash {
                    writeln!(
                        output,
                        "\t_{:?}[label=\"{} ({})\" shape=box3d];",
                        block_hash,
                        block_hash,
                        signed_beacon_block.slot()
                    )
                    .unwrap();
                } else if finalized_blocks.contains(&block_hash) {
                    writeln!(
                        output,
                        "\t_{:?}[label=\"{} ({})\" shape=Msquare];",
                        block_hash,
                        block_hash,
                        signed_beacon_block.slot()
                    )
                    .unwrap();
                } else if justified_blocks.contains(&block_hash) {
                    writeln!(
                        output,
                        "\t_{:?}[label=\"{} ({})\" shape=cds];",
                        block_hash,
                        block_hash,
                        signed_beacon_block.slot()
                    )
                    .unwrap();
                } else {
                    writeln!(
                        output,
                        "\t_{:?}[label=\"{} ({})\" shape=box];",
                        block_hash,
                        block_hash,
                        signed_beacon_block.slot()
                    )
                    .unwrap();
                }
                writeln!(
                    output,
                    "\t_{:?} -> _{:?};",
                    block_hash,
                    signed_beacon_block.parent_root()
                )
                .unwrap();
            }
        }

        writeln!(output, "}}").unwrap();
    }

    /// Get a channel to request shutting down.
    pub fn shutdown_sender(&self) -> Sender<ShutdownReason> {
        self.shutdown_sender.clone()
    }

    // Used for debugging
    #[allow(dead_code)]
    pub fn dump_dot_file(&self, file_name: &str) {
        let mut file = std::fs::File::create(file_name).unwrap();
        self.dump_as_dot(&mut file);
    }

    /// Checks if attestations have been seen from the given `validator_index` at the
    /// given `epoch`.
    pub fn validator_seen_at_epoch(&self, validator_index: usize, epoch: Epoch) -> bool {
        // It's necessary to assign these checks to intermediate variables to avoid a deadlock.
        //
        // See: https://github.com/sigp/lighthouse/pull/2230#discussion_r620013993
        let gossip_attested = self
            .observed_gossip_attesters
            .read()
            .index_seen_at_epoch(validator_index, epoch);
        let block_attested = self
            .observed_block_attesters
            .read()
            .index_seen_at_epoch(validator_index, epoch);
        let aggregated = self
            .observed_aggregators
            .read()
            .index_seen_at_epoch(validator_index, epoch);
        let produced_block = self
            .observed_block_producers
            .read()
            .index_seen_at_epoch(validator_index as u64, epoch);

        gossip_attested || block_attested || aggregated || produced_block
    }

    /// Gets the `LightClientBootstrap` object for a requested block root.
    ///
    /// Returns `None` when the state or block is not found in the database.
    #[allow(clippy::type_complexity)]
    pub fn get_light_client_bootstrap(
        &self,
        block_root: &Hash256,
    ) -> Result<Option<(LightClientBootstrap<T::EthSpec>, ForkName)>, Error> {
        let head_state = &self.head().snapshot.beacon_state;
        let finalized_period = head_state
            .finalized_checkpoint()
            .epoch
            .sync_committee_period(&self.spec)?;
        self.light_client_server_cache.get_light_client_bootstrap(
            &self.store,
            block_root,
            finalized_period,
            &self.spec,
        )
    }

    pub fn get_blobs_or_columns_store_op(
        &self,
        block_root: Hash256,
        block_slot: Slot,
        block_data: AvailableBlockData<T::EthSpec>,
    ) -> Option<StoreOp<'_, T::EthSpec>> {
        match block_data {
            AvailableBlockData::NoData => None,
            AvailableBlockData::Blobs(blobs) => {
                debug!(
                    %block_root,
                    count = blobs.len(),
                    "Writing blobs to store"
                );
                Some(StoreOp::PutBlobs(block_root, blobs))
            }
            AvailableBlockData::DataColumns(mut data_columns) => {
                let columns_to_custody = self.custody_context.custody_columns_for_epoch(Some(
                    block_slot.epoch(T::EthSpec::slots_per_epoch()),
                ));
                // Supernodes need to persist all sampled custody columns
                if columns_to_custody.len() != self.spec.number_of_custody_groups as usize {
                    data_columns
                        .retain(|data_column| columns_to_custody.contains(data_column.index()));
                }
                debug!(
                    %block_root,
                    count = data_columns.len(),
                    "Writing data columns to store"
                );
                Some(StoreOp::PutDataColumns(block_root, data_columns))
            }
        }
    }

    /// Retrieves block roots (in ascending slot order) within some slot range from fork choice.
    pub fn block_roots_from_fork_choice(
        &self,
        start_slot: u64,
        count: u64,
    ) -> Vec<(Hash256, Slot)> {
        let head_block_root = self.canonical_head.cached_head().head_block_root();
        let fork_choice_read_lock = self.canonical_head.fork_choice_read_lock();
        let block_roots_iter = fork_choice_read_lock
            .proto_array()
            .iter_block_roots(&head_block_root);
        let end_slot = start_slot.saturating_add(count);
        let mut roots = vec![];

        for (root, slot) in block_roots_iter {
            if slot < end_slot && slot >= start_slot {
                roots.push((root, slot));
            }
            if slot < start_slot {
                break;
            }
        }

        drop(fork_choice_read_lock);
        // return in ascending slot order
        roots.reverse();
        roots
    }
}

impl<T: BeaconChainTypes> Drop for BeaconChain<T> {
    fn drop(&mut self) {
        if self.canonical_head.fork_choice_poisoned() {
            warn!("Skipping persistence on drop: fork choice is poisoned");
            return;
        }

        let drop = || -> Result<(), Error> {
            self.persist_op_pool()?;
            self.persist_custody_context()?;
            self.persist_fork_choice()
        };

        if let Err(e) = drop() {
            error!(
                error = ?e,
                "Failed to persist on BeaconChain drop"
            )
        } else {
            info!("Saved beacon chain to disk")
        }
    }
}

impl From<DBError> for Error {
    fn from(e: DBError) -> Error {
        Error::DBError(e)
    }
}

impl From<ForkChoiceError> for Error {
    fn from(e: ForkChoiceError) -> Error {
        Error::ForkChoiceError(e)
    }
}

impl From<BeaconStateError> for Error {
    fn from(e: BeaconStateError) -> Error {
        Error::BeaconStateError(e)
    }
}

impl ChainSegmentResult {
    pub fn into_block_error(self) -> Result<(), BlockError> {
        match self {
            ChainSegmentResult::Failed { error, .. } => Err(error),
            ChainSegmentResult::Successful { .. } => Ok(()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cl_import_failure_keeps_invalid_input_distinct_from_missing_dependency() {
        let root = Hash256::repeat_byte(1);
        assert_eq!(
            cl_block_import_reason(&BlockError::NotFinalizedDescendant {
                block_parent_root: root
            }),
            "invalid_object",
        );
        assert_eq!(
            cl_block_import_reason(&BlockError::ParentUnknown {
                parent_root: root,
                parent_block_hash: None,
            }),
            "other",
        );
    }

    #[test]
    fn zero_hash_gloas_bid_is_an_empty_parent() {
        assert_eq!(
            gloas_parent_payload_status(Some(ExecutionBlockHash::default()), None),
            Some(fork_choice::PayloadStatus::Empty)
        );
        assert_eq!(gloas_parent_payload_status(None, None), None);
    }
}
