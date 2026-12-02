//! The `DutiesService` contains the attester/proposer duties for all local validators.
//!
//! It learns of the local validator via the `crate::ValidatorStore` struct. It keeps the duties
//! up-to-date by polling the beacon node on regular intervals.
//!
//! The `DutiesService` is also responsible for sending events to the `BlockService` which trigger
//! block production.

use crate::block_service::BlockServiceNotification;
use crate::sync::SyncDutiesMap;
use crate::sync::poll_sync_committee_duties;
use beacon_node_fallback::{ApiTopic, BeaconNodeFallback};
use bls::PublicKeyBytes;
use eth2::types::{
    AttesterData, BeaconCommitteeSelection, BeaconCommitteeSubscription, DutiesResponse,
    InclusionListDuty, ProposerData, PtcDuty, StateId, ValidatorId,
};
use futures::{
    StreamExt,
    stream::{self, FuturesUnordered, TryStreamExt},
};
use parking_lot::{RwLock, RwLockWriteGuard};
use safe_arith::{ArithError, SafeArith};
use serde::{Serialize, de::DeserializeOwned};
use slot_clock::SlotClock;
use std::cmp::min;
use std::collections::{BTreeMap, HashMap, HashSet, hash_map};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;
use task_executor::TaskExecutor;
use tokio::{sync::mpsc::Sender, time::sleep};
use tracing::{debug, error, info, warn};
use types::{ChainSpec, Epoch, EthSpec, ForkName, Hash256, SelectionProof, Slot};
use validator_metrics::{ATTESTATION_DUTY, get_int_gauge, set_int_gauge};
use validator_store::{DoppelgangerStatus, Error as ValidatorStoreError, ValidatorStore};

/// Only retain `HISTORICAL_DUTIES_EPOCHS` duties prior to the current epoch.
const HISTORICAL_DUTIES_EPOCHS: u64 = 2;

/// Minimum number of validators for which we auto-enable per-validator metrics.
/// For validators greater than this value, we need to manually set the `enable-per-validator-metrics`
/// flag in the cli to enable collection of per validator metrics.
const VALIDATOR_METRICS_MIN_COUNT: usize = 64;

/// The number of validators to request duty information for in the initial request.
/// The initial request is used to determine if further requests are required, so that it
/// reduces the amount of data that needs to be transferred.
const INITIAL_DUTIES_QUERY_SIZE: usize = 1;

/// Offsets from the attestation duty slot at which a subscription should be sent.
const ATTESTATION_SUBSCRIPTION_OFFSETS: [u64; 8] = [3, 4, 5, 6, 7, 8, 16, 32];

/// Check that `ATTESTATION_SUBSCRIPTION_OFFSETS` is sorted ascendingly.
const _: () = assert!({
    let mut i = 0;
    loop {
        let prev = if i > 0 {
            ATTESTATION_SUBSCRIPTION_OFFSETS[i - 1]
        } else {
            0
        };
        let curr = ATTESTATION_SUBSCRIPTION_OFFSETS[i];
        if curr < prev {
            break false;
        }
        i += 1;
        if i == ATTESTATION_SUBSCRIPTION_OFFSETS.len() {
            break true;
        }
    }
});
/// Since the BN does not like it when we subscribe to slots that are close to the current time, we
/// will only subscribe to slots which are further than 2 slots away.
///
/// This number is based upon `MIN_PEER_DISCOVERY_SLOT_LOOK_AHEAD` value in the
/// `beacon_node::network::attestation_service` crate. It is not imported directly to avoid
/// bringing in the entire crate.
const MIN_ATTESTATION_SUBSCRIPTION_LOOKAHEAD: u64 = 2;
const _: () = assert!(ATTESTATION_SUBSCRIPTION_OFFSETS[0] > MIN_ATTESTATION_SUBSCRIPTION_LOOKAHEAD);

// The info in the enum variants is displayed in logging, clippy thinks it's dead code.
#[derive(Debug)]
pub enum Error<T> {
    UnableToReadSlotClock,
    FailedToDownloadAttesters(#[allow(dead_code)] String),
    FailedToDownloadPtc(#[allow(dead_code)] String),
    FailedToDownloadInclusionListDuties(#[allow(dead_code)] String),
    FailedToProduceSelectionProof(#[allow(dead_code)] ValidatorStoreError<T>),
    InvalidModulo(#[allow(dead_code)] ArithError),
    Arith(#[allow(dead_code)] ArithError),
    SyncDutiesNotFound(#[allow(dead_code)] u64),
}

impl<T> From<ArithError> for Error<T> {
    fn from(e: ArithError) -> Self {
        Self::Arith(e)
    }
}

/// Neatly joins the server-generated `AttesterData` with the locally-generated `selection_proof`.
#[derive(Clone)]
pub struct DutyAndProof {
    pub duty: AttesterData,
    /// This value is only set to `Some` if the proof indicates that the validator is an aggregator.
    pub selection_proof: Option<SelectionProof>,
    /// Track which slots we should send subscriptions at for this duty.
    ///
    /// This value is updated after each subscription is successfully sent.
    pub subscription_slots: Arc<SubscriptionSlots>,
}

/// Tracker containing the slots at which an attestation subscription should be sent.
pub struct SubscriptionSlots {
    /// Pairs of `(slot, already_sent)` in slot-descending order.
    slots: Vec<(Slot, AtomicBool)>,
    /// The slot of the duty itself.
    duty_slot: Slot,
}

#[derive(Copy, Clone, Debug)]
pub struct SelectionProofConfig {
    pub lookahead_slot: u64,
    /// The seconds to compute the selection proof before a slot.
    pub computation_offset: Duration,
    /// Whether to call the selections endpoint, true for DVT with middleware.
    pub selections_endpoint: bool,
    /// Whether to sign the selection proof in parallel, true in distributed mode.
    pub parallel_sign: bool,
}

/// The default config for selection proofs covers the non-DVT case.
impl Default for SelectionProofConfig {
    fn default() -> Self {
        Self {
            lookahead_slot: 0,
            computation_offset: Duration::default(),
            selections_endpoint: false,
            parallel_sign: false,
        }
    }
}

/// Create a selection proof for `duty`.
///
/// Return `Ok(None)` if the attesting validator is not an aggregator.
async fn make_selection_proof<S: ValidatorStore>(
    duty: &AttesterData,
    validator_store: &S,
    spec: &ChainSpec,
) -> Result<Option<SelectionProof>, Error<S::Error>> {
    let selection_proof = validator_store
        .produce_selection_proof(duty.pubkey, duty.slot)
        .await
        .map_err(Error::FailedToProduceSelectionProof)?;

    selection_proof
        .is_aggregator(duty.committee_length as usize, spec)
        .map_err(Error::InvalidModulo)
        .map(|is_aggregator| {
            if is_aggregator {
                Some(selection_proof)
            } else {
                // Don't bother storing the selection proof if the validator isn't an
                // aggregator, we won't need it.
                None
            }
        })
}

/// Create a Vec<BeaconCommitteeSelection> for every epoch
/// so that when calling the selections_endpoint later, it calls once per epoch with duties of all slots in that epoch
async fn make_beacon_committee_selection<S: ValidatorStore, T: SlotClock>(
    duties_service: &Arc<DutiesService<S, T>>,
    duties: &[AttesterData],
) -> Result<Vec<BeaconCommitteeSelection>, Error<S::Error>> {
    // collect the BeaconCommitteeSelection in duties
    let beacon_committee_selections = duties
        .iter()
        .map(|duty| {
            let validator_store = &duties_service.validator_store;
            async move {
                let partial_selection_proof = validator_store
                    .produce_selection_proof(duty.pubkey, duty.slot)
                    .await
                    .map_err(Error::FailedToProduceSelectionProof)?;
                Ok::<BeaconCommitteeSelection, Error<S::Error>>(BeaconCommitteeSelection {
                    validator_index: duty.validator_index,
                    slot: duty.slot,
                    selection_proof: partial_selection_proof.into(),
                })
            }
        })
        .collect::<FuturesUnordered<_>>()
        .try_collect::<Vec<_>>()
        .await?;

    let epoch = duties
        .first()
        .map(|attester_data| attester_data.slot.epoch(S::E::slots_per_epoch()))
        .unwrap_or_default();

    debug!(
        %epoch,
        count = beacon_committee_selections.len(),
        "Sending selections to middleware"
    );

    let selections = duties_service
        .beacon_nodes
        .first_success(|beacon_node| {
            let selections = beacon_committee_selections.clone();
            async move {
                beacon_node
                    .post_validator_beacon_committee_selections(&selections)
                    .await
            }
        })
        .await
        .map_err(|e| {
            Error::FailedToProduceSelectionProof(ValidatorStoreError::Middleware(e.to_string()))
        })?
        .data;

    debug!(
        %epoch,
        count = beacon_committee_selections.len(),
        "Received selections from middleware"
    );

    Ok(selections)
}

impl DutyAndProof {
    pub fn is_aggregator(&self) -> bool {
        self.duty
            .is_aggregator
            .unwrap_or_else(|| self.selection_proof.is_some())
    }

    /// Create a new `DutyAndProof` with the selection proof waiting to be filled in.
    pub fn new_without_selection_proof(duty: AttesterData, current_slot: Slot) -> Self {
        let subscription_slots = SubscriptionSlots::new(duty.slot, current_slot);
        Self {
            duty,
            selection_proof: None,
            subscription_slots,
        }
    }
}

impl SubscriptionSlots {
    fn new(duty_slot: Slot, current_slot: Slot) -> Arc<Self> {
        let slots = ATTESTATION_SUBSCRIPTION_OFFSETS
            .into_iter()
            .filter_map(|offset| duty_slot.safe_sub(offset).ok())
            // Keep only scheduled slots that haven't happened yet. This avoids sending expired
            // subscriptions.
            .filter(|scheduled_slot| *scheduled_slot > current_slot)
            .map(|scheduled_slot| (scheduled_slot, AtomicBool::new(false)))
            .collect();
        Arc::new(Self { slots, duty_slot })
    }

    /// Return `true` if we should send a subscription at `slot`.
    fn should_send_subscription_at(&self, slot: Slot) -> bool {
        // Iterate slots from smallest to largest looking for one that hasn't been completed yet.
        slot + MIN_ATTESTATION_SUBSCRIPTION_LOOKAHEAD <= self.duty_slot
            && self
                .slots
                .iter()
                .rev()
                .any(|(scheduled_slot, already_sent)| {
                    slot >= *scheduled_slot && !already_sent.load(Ordering::Relaxed)
                })
    }

    /// Update our record of subscribed slots to account for successful subscription at `slot`.
    fn record_successful_subscription_at(&self, slot: Slot) {
        for (scheduled_slot, already_sent) in self.slots.iter().rev() {
            if slot >= *scheduled_slot {
                already_sent.store(true, Ordering::Relaxed);
            } else {
                break;
            }
        }
    }
}

/// A duty that is known one epoch in advance and keyed by dependent root, so it can be polled
/// for the current and next epoch with the same logic.
trait LookaheadDuty: Serialize + DeserializeOwned {
    /// Used in log messages.
    const NAME: &'static str;
    /// Task labels for the duties service timing metrics.
    const FETCH_METRIC: &'static str;
    const STORE_METRIC: &'static str;
    const CURRENT_EPOCH_METRIC: &'static str;
    const NEXT_EPOCH_METRIC: &'static str;

    fn pubkey(&self) -> PublicKeyBytes;
}

impl LookaheadDuty for PtcDuty {
    const NAME: &'static str = "PTC";
    const FETCH_METRIC: &'static str = validator_metrics::UPDATE_PTC_FETCH;
    const STORE_METRIC: &'static str = validator_metrics::UPDATE_PTC_STORE;
    const CURRENT_EPOCH_METRIC: &'static str = validator_metrics::UPDATE_PTC_CURRENT_EPOCH;
    const NEXT_EPOCH_METRIC: &'static str = validator_metrics::UPDATE_PTC_NEXT_EPOCH;

    fn pubkey(&self) -> PublicKeyBytes {
        self.pubkey
    }
}

impl LookaheadDuty for InclusionListDuty {
    const NAME: &'static str = "Inclusion List";
    const FETCH_METRIC: &'static str = validator_metrics::UPDATE_IL_DUTIES_FETCH;
    const STORE_METRIC: &'static str = validator_metrics::UPDATE_IL_DUTIES_STORE;
    const CURRENT_EPOCH_METRIC: &'static str = validator_metrics::UPDATE_IL_DUTIES_CURRENT_EPOCH;
    const NEXT_EPOCH_METRIC: &'static str = validator_metrics::UPDATE_IL_DUTIES_NEXT_EPOCH;

    fn pubkey(&self) -> PublicKeyBytes {
        self.pubkey
    }
}

/// To assist with readability, the dependent root for attester/proposer duties.
type DependentRoot = Hash256;

type AttesterMap = HashMap<PublicKeyBytes, HashMap<Epoch, (DependentRoot, DutyAndProof)>>;
type ProposerMap = HashMap<Epoch, (DependentRoot, Vec<ProposerData>)>;
type PtcMap = HashMap<Epoch, (DependentRoot, Vec<PtcDuty>)>;
type IlMap = HashMap<Epoch, (DependentRoot, Vec<InclusionListDuty>)>;

pub struct DutiesServiceBuilder<S, T> {
    /// Provides the canonical list of locally-managed validators.
    validator_store: Option<Arc<S>>,
    /// Tracks the current slot.
    slot_clock: Option<T>,
    /// Provides HTTP access to remote beacon nodes.
    beacon_nodes: Option<Arc<BeaconNodeFallback<T>>>,
    /// The runtime for spawning tasks.
    executor: Option<TaskExecutor>,
    /// The current chain spec.
    spec: Option<Arc<ChainSpec>>,
    //// Whether we permit large validator counts in the metrics.
    enable_high_validator_count_metrics: bool,
    /// Create attestation selection proof config
    attestation_selection_proof_config: SelectionProofConfig,
    /// Create sync selection proof config
    sync_selection_proof_config: SelectionProofConfig,
    disable_attesting: bool,
    disable_proposer_duties_v2: bool,
}

impl<S, T> Default for DutiesServiceBuilder<S, T> {
    fn default() -> Self {
        Self::new()
    }
}

impl<S, T> DutiesServiceBuilder<S, T> {
    pub fn new() -> Self {
        Self {
            validator_store: None,
            slot_clock: None,
            beacon_nodes: None,
            executor: None,
            spec: None,
            enable_high_validator_count_metrics: false,
            attestation_selection_proof_config: SelectionProofConfig::default(),
            sync_selection_proof_config: SelectionProofConfig::default(),
            disable_attesting: false,
            disable_proposer_duties_v2: false,
        }
    }

    pub fn validator_store(mut self, validator_store: Arc<S>) -> Self {
        self.validator_store = Some(validator_store);
        self
    }

    pub fn slot_clock(mut self, slot_clock: T) -> Self {
        self.slot_clock = Some(slot_clock);
        self
    }

    pub fn beacon_nodes(mut self, beacon_nodes: Arc<BeaconNodeFallback<T>>) -> Self {
        self.beacon_nodes = Some(beacon_nodes);
        self
    }

    pub fn executor(mut self, executor: TaskExecutor) -> Self {
        self.executor = Some(executor);
        self
    }

    pub fn spec(mut self, spec: Arc<ChainSpec>) -> Self {
        self.spec = Some(spec);
        self
    }

    pub fn enable_high_validator_count_metrics(
        mut self,
        enable_high_validator_count_metrics: bool,
    ) -> Self {
        self.enable_high_validator_count_metrics = enable_high_validator_count_metrics;
        self
    }

    pub fn attestation_selection_proof_config(
        mut self,
        attestation_selection_proof_config: SelectionProofConfig,
    ) -> Self {
        self.attestation_selection_proof_config = attestation_selection_proof_config;
        self
    }

    pub fn sync_selection_proof_config(
        mut self,
        sync_selection_proof_config: SelectionProofConfig,
    ) -> Self {
        self.sync_selection_proof_config = sync_selection_proof_config;
        self
    }

    pub fn disable_attesting(mut self, disable_attesting: bool) -> Self {
        self.disable_attesting = disable_attesting;
        self
    }

    pub fn disable_proposer_duties_v2(mut self, disable_proposer_duties_v2: bool) -> Self {
        self.disable_proposer_duties_v2 = disable_proposer_duties_v2;
        self
    }

    pub fn build(self) -> Result<DutiesService<S, T>, String> {
        Ok(DutiesService {
            attesters: Default::default(),
            proposers: Default::default(),
            sync_duties: SyncDutiesMap::new(self.sync_selection_proof_config),
            ptc_duties: Default::default(),
            il_duties: Default::default(),
            validator_store: self
                .validator_store
                .ok_or("Cannot build DutiesService without validator_store")?,
            unknown_validator_next_poll_slots: Default::default(),
            slot_clock: self
                .slot_clock
                .ok_or("Cannot build DutiesService without slot_clock")?,
            beacon_nodes: self
                .beacon_nodes
                .ok_or("Cannot build DutiesService without beacon_nodes")?,
            executor: self
                .executor
                .ok_or("Cannot build DutiesService without executor")?,
            spec: self.spec.ok_or("Cannot build DutiesService without spec")?,
            enable_high_validator_count_metrics: self.enable_high_validator_count_metrics,
            selection_proof_config: self.attestation_selection_proof_config,
            disable_attesting: self.disable_attesting,
            disable_proposer_duties_v2: self.disable_proposer_duties_v2,
        })
    }
}

/// See the module-level documentation.
pub struct DutiesService<S, T> {
    /// Maps a validator public key to their duties for each epoch.
    pub attesters: RwLock<AttesterMap>,
    /// Maps an epoch to all *local* proposers in this epoch. Notably, this does not contain
    /// proposals for any validators which are not registered locally.
    pub proposers: RwLock<ProposerMap>,
    /// Map from validator index to sync committee duties.
    pub sync_duties: SyncDutiesMap,
    /// Maps an epoch to PTC duties for locally-managed validators.
    pub ptc_duties: RwLock<PtcMap>,
    /// Maps an epoch to the IL committee duties for locally-managed validators.
    pub il_duties: RwLock<IlMap>,
    /// Provides the canonical list of locally-managed validators.
    pub validator_store: Arc<S>,
    /// Maps unknown validator pubkeys to the next slot time when a poll should be conducted again.
    pub unknown_validator_next_poll_slots: RwLock<HashMap<PublicKeyBytes, Slot>>,
    /// Tracks the current slot.
    pub slot_clock: T,
    /// Provides HTTP access to remote beacon nodes.
    pub beacon_nodes: Arc<BeaconNodeFallback<T>>,
    /// The runtime for spawning tasks.
    pub executor: TaskExecutor,
    /// The current chain spec.
    pub spec: Arc<ChainSpec>,
    /// Whether we permit large validator counts in the metrics.
    pub enable_high_validator_count_metrics: bool,
    /// Pass the config for distributed or non-distributed mode.
    pub selection_proof_config: SelectionProofConfig,
    pub disable_attesting: bool,
    /// Use the v1 proposer duties endpoint instead of v2. The v1 endpoint reports an incorrect
    /// dependent root, causing spurious "Proposer duties re-org" warnings. This flag exists for
    /// compatibility with beacon nodes that do not yet serve the v2 endpoint and can be removed
    /// after Gloas.
    pub disable_proposer_duties_v2: bool,
}

impl<S: ValidatorStore, T: SlotClock + 'static> DutiesService<S, T> {
    /// Returns the total number of validators known to the duties service.
    pub fn total_validator_count(&self) -> usize {
        self.validator_store.num_voting_validators()
    }

    /// Returns the total number of validators that should propose in the given epoch.
    pub fn proposer_count(&self, epoch: Epoch) -> usize {
        // Only collect validators that are considered safe in terms of doppelganger protection.
        let signing_pubkeys: HashSet<_> = self
            .validator_store
            .voting_pubkeys(DoppelgangerStatus::only_safe);

        self.proposers
            .read()
            .get(&epoch)
            .map_or(0, |(_, proposers)| {
                proposers
                    .iter()
                    .filter(|proposer_data| signing_pubkeys.contains(&proposer_data.pubkey))
                    .count()
            })
    }

    /// Returns the total number of validators that should attest in the given epoch.
    pub fn attester_count(&self, epoch: Epoch) -> usize {
        // Only collect validators that are considered safe in terms of doppelganger protection.
        let signing_pubkeys: HashSet<_> = self
            .validator_store
            .voting_pubkeys(DoppelgangerStatus::only_safe);
        self.attesters
            .read()
            .values()
            .filter_map(|map| map.get(&epoch))
            .map(|(_, duty_and_proof)| duty_and_proof)
            .filter(|duty_and_proof| signing_pubkeys.contains(&duty_and_proof.duty.pubkey))
            .count()
    }

    /// Returns the total number of validators that have PTC duties in the given epoch.
    pub fn ptc_count(&self, epoch: Epoch) -> usize {
        self.ptc_duties
            .read()
            .get(&epoch)
            .map(|(_, duties)| duties.len())
            .unwrap_or(0)
    }

    /// Returns the total number of validators that have IL duties in the given epoch.
    pub fn il_duties_count(&self, epoch: Epoch) -> usize {
        self.il_duties
            .read()
            .get(&epoch)
            .map(|(_, duties)| duties.len())
            .unwrap_or(0)
    }

    /// Returns the total number of validators that are in a doppelganger detection period.
    pub fn doppelganger_detecting_count(&self) -> usize {
        self.validator_store
            .voting_pubkeys::<HashSet<_>, _>(DoppelgangerStatus::only_unsafe)
            .len()
    }

    /// Returns the pubkeys of the validators which are assigned to propose in the given slot.
    ///
    /// It is possible that multiple validators have an identical proposal slot, however that is
    /// likely the result of heavy forking (lol) or inconsistent beacon node connections.
    pub fn block_proposers(&self, slot: Slot) -> HashSet<PublicKeyBytes> {
        let epoch = slot.epoch(S::E::slots_per_epoch());

        // Only collect validators that are considered safe in terms of doppelganger protection.
        let signing_pubkeys: HashSet<_> = self
            .validator_store
            .voting_pubkeys(DoppelgangerStatus::only_safe);

        self.proposers
            .read()
            .get(&epoch)
            .map(|(_, proposers)| {
                proposers
                    .iter()
                    .filter(|proposer_data| {
                        proposer_data.slot == slot
                            && signing_pubkeys.contains(&proposer_data.pubkey)
                    })
                    .map(|proposer_data| proposer_data.pubkey)
                    .collect()
            })
            .unwrap_or_default()
    }

    /// Returns all `ValidatorDuty` for the given `slot`.
    pub fn attesters(&self, slot: Slot) -> Vec<DutyAndProof> {
        let epoch = slot.epoch(S::E::slots_per_epoch());

        // Only collect validators that are considered safe in terms of doppelganger protection.
        let signing_pubkeys: HashSet<_> = self
            .validator_store
            .voting_pubkeys(DoppelgangerStatus::only_safe);

        self.attesters
            .read()
            .values()
            .filter_map(|map| map.get(&epoch))
            .map(|(_, duty_and_proof)| duty_and_proof)
            .filter(|duty_and_proof| {
                duty_and_proof.duty.slot == slot
                    && signing_pubkeys.contains(&duty_and_proof.duty.pubkey)
            })
            .cloned()
            .collect()
    }

    /// Returns `true` if we should collect per validator metrics and `false` otherwise.
    pub fn per_validator_metrics(&self) -> bool {
        self.enable_high_validator_count_metrics
            || self.total_validator_count() <= VALIDATOR_METRICS_MIN_COUNT
    }

    /// Get PTC duties for a specific slot.
    ///
    /// Returns duties for local validators who have PTC assignments at the given slot.
    pub fn get_ptc_duties_for_slot(&self, slot: Slot) -> Vec<PtcDuty> {
        let epoch = slot.epoch(S::E::slots_per_epoch());

        self.ptc_duties
            .read()
            .get(&epoch)
            .map(|(_, ptc_duties)| {
                ptc_duties
                    .iter()
                    .filter(|ptc_duty| ptc_duty.slot == slot)
                    .cloned()
                    .collect()
            })
            .unwrap_or_default()
    }

    /// Get IL committee duties for a specific slot.
    ///
    /// Returns the epoch's dependent root alongside the duties for local validators who have
    /// IL committee assignments at the given slot, or `None` if the duties for the slot's epoch
    /// have not been downloaded yet.
    pub fn get_il_duties_for_slot(
        &self,
        slot: Slot,
    ) -> Option<(DependentRoot, Vec<InclusionListDuty>)> {
        let epoch = slot.epoch(S::E::slots_per_epoch());

        self.il_duties
            .read()
            .get(&epoch)
            .map(|(dependent_root, il_duties)| {
                (
                    *dependent_root,
                    il_duties
                        .iter()
                        .filter(|il_duty| il_duty.slot == slot)
                        .cloned()
                        .collect(),
                )
            })
    }
}

/// Start the service that periodically polls the beacon node for validator duties. This will start
/// several sub-services.
///
/// ## Notes
///
/// The loops in this function are structured such that a new instance of that task will only start
/// once the current one is finished. This means that if a task happens to take more than one slot
/// to run, we might skip a slot. This is unfortunate, however the alternative is to *always*
/// process every slot, which has the chance of creating a theoretically unlimited backlog of tasks.
/// It was a conscious decision to choose to drop tasks on an overloaded/latent system rather than
/// overload it even more.
pub fn start_update_service<S: ValidatorStore + 'static, T: SlotClock + 'static>(
    core_duties_service: Arc<DutiesService<S, T>>,
    mut block_service_tx: Sender<BlockServiceNotification>,
) {
    /*
     * Spawn the task which updates the map of pubkey to validator index.
     */
    let duties_service = core_duties_service.clone();
    core_duties_service.executor.spawn(
        async move {
            loop {
                // Run this poll before the wait, this should hopefully download all the indices
                // before the block/attestation tasks need them.
                poll_validator_indices(&duties_service).await;

                if let Some(duration) = duties_service.slot_clock.duration_to_next_slot() {
                    sleep(duration).await;
                } else {
                    // Just sleep for one slot if we are unable to read the system clock, this gives
                    // us an opportunity for the clock to eventually come good.
                    sleep(duties_service.slot_clock.slot_duration()).await;
                }
            }
        },
        "duties_service_indices",
    );

    /*
     * Spawn the task which keeps track of local block proposal duties.
     */
    let duties_service = core_duties_service.clone();
    core_duties_service.executor.spawn(
        async move {
            loop {
                if let Some(duration) = duties_service.slot_clock.duration_to_next_slot() {
                    sleep(duration).await;
                } else {
                    // Just sleep for one slot if we are unable to read the system clock, this gives
                    // us an opportunity for the clock to eventually come good.
                    sleep(duties_service.slot_clock.slot_duration()).await;
                    continue;
                }

                if let Err(e) = poll_beacon_proposers(&duties_service, &mut block_service_tx).await
                {
                    error!(
                        error = ?e,
                       "Failed to poll beacon proposers"
                    )
                }
            }
        },
        "duties_service_proposers",
    );

    // Skip starting attestation duties or sync committee services.
    if core_duties_service.disable_attesting {
        return;
    }

    /*
     * Spawn the task which keeps track of local attestation duties.
     */
    let duties_service = core_duties_service.clone();
    core_duties_service.executor.spawn(
        async move {
            loop {
                if let Some(duration) = duties_service.slot_clock.duration_to_next_slot() {
                    sleep(duration).await;
                } else {
                    // Just sleep for one slot if we are unable to read the system clock, this gives
                    // us an opportunity for the clock to eventually come good.
                    sleep(duties_service.slot_clock.slot_duration()).await;
                    continue;
                }

                if let Err(e) = poll_beacon_attesters(&duties_service).await {
                    error!(
                        error = ?e,
                       "Failed to poll beacon attesters"
                    );
                }
            }
        },
        "duties_service_attesters",
    );

    // Spawn the task which keeps track of local sync committee duties.
    let duties_service = core_duties_service.clone();
    core_duties_service.executor.spawn(
        async move {
            loop {
                let pq = duties_service
                    .slot_clock
                    .now_or_genesis()
                    .is_some_and(|slot| {
                        duties_service.spec.fork_name_at_slot::<S::E>(slot) == ForkName::Pq
                    });
                if !pq && let Err(e) = poll_sync_committee_duties(&duties_service).await {
                    error!(
                        error = ?e,
                       "Failed to poll sync committee duties"
                    );
                }

                // Wait until the next slot before polling again.
                // This doesn't mean that the beacon node will get polled every slot
                // as the sync duties service will return early if it deems it already has
                // enough information.
                if let Some(duration) = duties_service.slot_clock.duration_to_next_slot() {
                    sleep(duration).await;
                } else {
                    // Just sleep for one slot if we are unable to read the system clock, this gives
                    // us an opportunity for the clock to eventually come good.
                    sleep(duties_service.slot_clock.slot_duration()).await;
                    continue;
                }
            }
        },
        "duties_service_sync_committee",
    );

    // Spawn the task which keeps track of local PTC duties.
    // Only start PTC duties service if Gloas fork is scheduled.
    if core_duties_service.spec.is_gloas_scheduled() {
        let duties_service = core_duties_service.clone();
        core_duties_service.executor.spawn(
            async move {
                loop {
                    // Check if we've reached the Gloas fork epoch before polling
                    let Some(current_slot) = duties_service.slot_clock.now() else {
                        // Unable to read slot clock, sleep and try again
                        sleep(duties_service.slot_clock.slot_duration()).await;
                        continue;
                    };

                    let current_epoch = current_slot.epoch(S::E::slots_per_epoch());
                    let Some(gloas_fork_epoch) = duties_service.spec.gloas_fork_epoch else {
                        // Gloas fork epoch not configured, should not reach here
                        break;
                    };

                    if current_epoch < gloas_fork_epoch {
                        // Wait until the next slot and check again
                        if let Some(duration) = duties_service.slot_clock.duration_to_next_slot() {
                            sleep(duration).await;
                        } else {
                            sleep(duties_service.slot_clock.slot_duration()).await;
                        }
                        continue;
                    }

                    let service = &duties_service;
                    let fetch_ptc_duties = |epoch: Epoch, indices: Vec<u64>| async move {
                        post_validator_duties_ptc(service, epoch, &indices).await
                    };
                    if let Err(e) =
                        poll_beacon_lookahead_duties(service, &service.ptc_duties, fetch_ptc_duties)
                            .await
                    {
                        error!(
                            error = ?e,
                            "Failed to poll PTC duties"
                        );
                    }

                    // Wait until the next slot before polling again.
                    // This doesn't mean that the beacon node will get polled every slot
                    // as the PTC duties service will return early if it deems it already has
                    // enough information.
                    if let Some(duration) = duties_service.slot_clock.duration_to_next_slot() {
                        sleep(duration).await;
                    } else {
                        // Just sleep for one slot if we are unable to read the system clock, this gives
                        // us an opportunity for the clock to eventually come good.
                        sleep(duties_service.slot_clock.slot_duration()).await;
                        continue;
                    }
                }
            },
            "duties_service_ptc",
        );
    }

    // Spawn the task which keeps track of the inclusion list committee duties.
    // Only track IL committee duties if the heze fork is scheduled
    if core_duties_service.spec.is_heze_scheduled() {
        let duties_service = core_duties_service.clone();
        core_duties_service.executor.spawn(
            async move {
                loop {
                    let Some(current_slot) = duties_service.slot_clock.now() else {
                        // Sleep for one slot if we are unable to read from the system clock
                        sleep(duties_service.slot_clock.slot_duration()).await;
                        continue;
                    };

                    let current_epoch = current_slot.epoch(S::E::slots_per_epoch());
                    let Some(heze_fork_epoch) = duties_service.spec.heze_fork_epoch else {
                        // Heze fork epoch not configured, should not reach here
                        break;
                    };

                    if current_epoch + 1 < heze_fork_epoch {
                        // Wait until the next slot and check again if the Heze fork epoch is close
                        if let Some(duration) = duties_service.slot_clock.duration_to_next_slot() {
                            sleep(duration).await;
                        } else {
                            sleep(duties_service.slot_clock.slot_duration()).await;
                        }
                        continue;
                    }

                    let service = &duties_service;
                    let fetch_il_duties = |epoch: Epoch, indices: Vec<u64>| async move {
                        post_validator_il_duties(service, epoch, &indices).await
                    };
                    if let Err(e) =
                        poll_beacon_lookahead_duties(service, &service.il_duties, fetch_il_duties)
                            .await
                    {
                        error!(
                            error = ?e,
                            "Failed to poll IL committee duties"
                        )
                    }

                    if let Some(duration) = duties_service.slot_clock.duration_to_next_slot() {
                        sleep(duration).await;
                    } else {
                        // Sleep for one slot if we are unable to read from the system clock
                        sleep(duties_service.slot_clock.slot_duration()).await;
                    }
                }
            },
            "duties_service_il_committee",
        )
    }
}

/// Iterate through all the voting pubkeys in the `ValidatorStore` and attempt to learn any unknown
/// validator indices.
pub async fn poll_validator_indices<S: ValidatorStore + 'static, T: SlotClock + 'static>(
    duties_service: &DutiesService<S, T>,
) {
    let _timer = validator_metrics::start_timer_vec(
        &validator_metrics::DUTIES_SERVICE_TIMES,
        &[validator_metrics::UPDATE_INDICES],
    );

    // Collect *all* pubkeys for resolving indices, even those undergoing doppelganger protection.
    //
    // Since doppelganger protection queries rely on validator indices it is important to ensure we
    // collect those indices.
    let all_pubkeys: Vec<_> = duties_service
        .validator_store
        .voting_pubkeys(DoppelgangerStatus::ignored);

    let pq = duties_service
        .slot_clock
        .now_or_genesis()
        .is_some_and(|slot| duties_service.spec.fork_name_at_slot::<S::E>(slot) == ForkName::Pq);
    if pq {
        duties_service
            .validator_store
            .load_pq_public_keys(all_pubkeys.clone())
            .await;
    }

    for pubkey in all_pubkeys {
        // This is on its own line to avoid some weirdness with locks and if statements.
        let is_known = duties_service
            .validator_store
            .validator_index(&pubkey)
            .is_some();

        if !is_known
            || (pq
                && !duties_service
                    .validator_store
                    .has_registered_pq_vrf_root(&pubkey))
        {
            let current_slot_opt = duties_service.slot_clock.now_or_genesis();

            if let Some(current_slot) = current_slot_opt {
                let is_first_slot_of_epoch = current_slot % S::E::slots_per_epoch() == 0;

                // Query an unknown validator later if it was queried within the last epoch, or if
                // the current slot is the first slot of an epoch.
                let poll_later = duties_service
                    .unknown_validator_next_poll_slots
                    .read()
                    .get(&pubkey)
                    .map(|&poll_slot| poll_slot > current_slot || is_first_slot_of_epoch)
                    .unwrap_or(false);
                if poll_later {
                    continue;
                }
            }

            // Query the remote BN to resolve a pubkey to a validator index.
            let validator_id = if pq {
                let Some(xmss_pubkey) = duties_service.validator_store.pq_public_key(&pubkey)
                else {
                    continue;
                };
                ValidatorId::PublicKey(xmss_pubkey)
            } else {
                ValidatorId::BlsPublicKey(pubkey)
            };
            let expected_genesis = if pq {
                duties_service.validator_store.pq_genesis_validators_root()
            } else {
                None
            };
            let download_result = duties_service
                .beacon_nodes
                .first_success(|beacon_node| {
                    let validator_id = validator_id.clone();
                    async move {
                        let _timer = validator_metrics::start_timer_vec(
                            &validator_metrics::DUTIES_SERVICE_TIMES,
                            &[validator_metrics::VALIDATOR_ID_HTTP_GET],
                        );
                        if let Some(expected_genesis) = expected_genesis {
                            let genesis = beacon_node
                                .get_beacon_genesis()
                                .await
                                .map_err(|e| e.to_string())?;
                            if genesis.data.genesis_validators_root != expected_genesis {
                                return Err(
                                    "Beacon node validator data is from a different genesis"
                                        .to_string(),
                                );
                            }
                        }
                        let response = beacon_node
                            .get_beacon_states_validator_id(StateId::Head, &validator_id)
                            .await
                            .map_err(|e| e.to_string())?;
                        if let (ValidatorId::PublicKey(expected_key), Some(response)) =
                            (&validator_id, &response)
                            && response.data.validator.pubkey != *expected_key
                        {
                            return Err("Beacon node returned a different XMSS validator identity"
                                .to_string());
                        }
                        Ok(response)
                    }
                })
                .await;

            let fee_recipient = duties_service
                .validator_store
                .get_fee_recipient(&pubkey)
                .map(|fr| fr.to_string())
                .unwrap_or_else(|| {
                    "Fee recipient for validator not set in validator_definitions.yml \
                    or provided with the `--suggested-fee-recipient` flag"
                        .to_string()
                });
            match download_result {
                Ok(Some(response)) => {
                    if expected_genesis.is_some()
                        && duties_service
                            .validator_store
                            .register_pq_vrf_root(pubkey, response.data.validator.vrf_root)
                    {
                        // Enqueue metadata only. One owned worker initializes background keys.
                        duties_service.validator_store.prepare_pq_vrf(pubkey).await;
                    }
                    info!(
                        ?pubkey,
                        validator_index = response.data.index,
                        fee_recipient,
                        "Validator exists in beacon chain"
                    );
                    duties_service
                        .validator_store
                        .set_validator_index(&pubkey, response.data.index);

                    duties_service
                        .unknown_validator_next_poll_slots
                        .write()
                        .remove(&pubkey);
                }
                // This is not necessarily an error, it just means the validator is not yet known to
                // the beacon chain.
                Ok(None) => {
                    if let Some(current_slot) = current_slot_opt {
                        let next_poll_slot = current_slot.saturating_add(S::E::slots_per_epoch());
                        duties_service
                            .unknown_validator_next_poll_slots
                            .write()
                            .insert(pubkey, next_poll_slot);
                    }

                    debug!(?pubkey, fee_recipient, "Validator without index")
                }
                // Don't exit early on an error, keep attempting to resolve other indices.
                Err(e) => {
                    error!(
                        error = %e,
                        ?pubkey,
                        fee_recipient,
                        "Failed to resolve pubkey to index"
                    )
                }
            }
        }
    }
}

/// Query the beacon node for attestation duties for any known validators.
///
/// This function will perform (in the following order):
///
/// 1. Poll for current-epoch duties and update the local `duties_service.attesters` map.
/// 2. As above, but for the next-epoch.
/// 3. Push out any attestation subnet subscriptions to the BN.
/// 4. Prune old entries from `duties_service.attesters`.
async fn poll_beacon_attesters<S: ValidatorStore + 'static, T: SlotClock + 'static>(
    duties_service: &Arc<DutiesService<S, T>>,
) -> Result<(), Error<S::Error>> {
    let current_epoch_timer = validator_metrics::start_timer_vec(
        &validator_metrics::DUTIES_SERVICE_TIMES,
        &[validator_metrics::UPDATE_ATTESTERS_CURRENT_EPOCH],
    );

    let current_slot = duties_service
        .slot_clock
        .now()
        .ok_or(Error::UnableToReadSlotClock)?;
    let current_epoch = current_slot.epoch(S::E::slots_per_epoch());
    let next_epoch = current_epoch + 1;

    // Collect *all* pubkeys, even those undergoing doppelganger protection.
    //
    // We must know the duties for doppelganger validators so that we can subscribe to their subnets
    // and get more information about other running instances.
    let local_pubkeys: HashSet<_> = duties_service
        .validator_store
        .voting_pubkeys(DoppelgangerStatus::ignored);

    let local_indices = {
        let mut local_indices = Vec::with_capacity(local_pubkeys.len());

        for &pubkey in &local_pubkeys {
            if let Some(validator_index) = duties_service.validator_store.validator_index(&pubkey) {
                local_indices.push(validator_index)
            }
        }
        local_indices
    };

    // Download the duties and update the duties for the current epoch.
    if let Err(e) = poll_beacon_attesters_for_epoch(
        duties_service,
        current_epoch,
        &local_indices,
        &local_pubkeys,
    )
    .await
    {
        error!(
            %current_epoch,
            request_epoch = %current_epoch,
            err = ?e,
            "Failed to download attester duties"
        )
    }

    update_per_validator_duty_metrics(duties_service, current_epoch, current_slot);

    drop(current_epoch_timer);
    let next_epoch_timer = validator_metrics::start_timer_vec(
        &validator_metrics::DUTIES_SERVICE_TIMES,
        &[validator_metrics::UPDATE_ATTESTERS_NEXT_EPOCH],
    );

    // Download the duties and update the duties for the next epoch.
    if let Err(e) =
        poll_beacon_attesters_for_epoch(duties_service, next_epoch, &local_indices, &local_pubkeys)
            .await
    {
        error!(
            %current_epoch,
            request_epoch = %next_epoch,
            err = ?e,
            "Failed to download attester duties"
        )
    }

    update_per_validator_duty_metrics(duties_service, next_epoch, current_slot);

    drop(next_epoch_timer);
    let subscriptions_timer = validator_metrics::start_timer_vec(
        &validator_metrics::DUTIES_SERVICE_TIMES,
        &[validator_metrics::SUBSCRIPTIONS],
    );

    // This vector is intentionally oversized by 10% so that it won't reallocate.
    // Each validator has 2 attestation duties occuring in the current and next epoch, for which
    // they must send `ATTESTATION_SUBSCRIPTION_OFFSETS.len()` subscriptions. These subscription
    // slots are approximately evenly distributed over the two epochs, usually with a slight lag
    // that balances out (some subscriptions for the current epoch were sent in the previous, and
    // some subscriptions for the next next epoch will be sent in the next epoch but aren't included
    // in our calculation). We cancel the factor of 2 from the formula for simplicity.
    let overallocation_numerator = 110;
    let overallocation_denominator = 100;
    let num_expected_subscriptions = overallocation_numerator
        * std::cmp::max(
            1,
            local_pubkeys.len() * ATTESTATION_SUBSCRIPTION_OFFSETS.len()
                / S::E::slots_per_epoch() as usize,
        )
        / overallocation_denominator;
    let mut subscriptions = Vec::with_capacity(num_expected_subscriptions);
    let mut measurement_keys = Vec::new();
    let mut subscription_slots_to_confirm = Vec::with_capacity(num_expected_subscriptions);

    // For this epoch and the next epoch, produce any beacon committee subscriptions.
    //
    // We are *always* pushing out subscriptions, even if we've subscribed before. This is
    // potentially excessive on the BN in normal cases, but it will help with fast re-subscriptions
    // if the BN goes offline or we swap to a different one.
    for epoch in &[current_epoch, next_epoch] {
        duties_service
            .attesters
            .read()
            .values()
            .filter_map(|map| map.get(epoch))
            .filter(|(_, duty_and_proof)| {
                duty_and_proof
                    .subscription_slots
                    .should_send_subscription_at(current_slot)
            })
            .for_each(|(_, duty_and_proof)| {
                let duty = &duty_and_proof.duty;
                let is_aggregator = duty_and_proof.is_aggregator();
                if pq_measurement::global().is_some() && is_aggregator {
                    if let Some(position) = duty.aggregator_position {
                        measurement_keys.push(pq_measurement::duty::committee_key(
                            duty.slot.as_u64(),
                            duty.committee_index,
                            position,
                        ));
                    }
                }

                subscriptions.push(BeaconCommitteeSubscription {
                    validator_index: duty.validator_index,
                    committee_index: duty.committee_index,
                    committees_at_slot: duty.committees_at_slot,
                    slot: duty.slot,
                    is_aggregator,
                });
                subscription_slots_to_confirm.push(duty_and_proof.subscription_slots.clone());
            });
    }

    // If there are any subscriptions, push them out to beacon nodes
    if !subscriptions.is_empty() {
        let subscriptions_ref = &subscriptions;
        let measurement = pq_measurement::handoff::encode(&measurement_keys);
        let measurement_ref = measurement.as_deref();
        let subscription_result = duties_service
            .beacon_nodes
            .request(ApiTopic::Subscriptions, |beacon_node| async move {
                let _timer = validator_metrics::start_timer_vec(
                    &validator_metrics::DUTIES_SERVICE_TIMES,
                    &[validator_metrics::SUBSCRIPTIONS_HTTP_POST],
                );
                beacon_node
                    .post_validator_beacon_committee_subscriptions_with_measurement(
                        subscriptions_ref,
                        measurement_ref,
                    )
                    .await
            })
            .await;
        if subscription_result.as_ref().is_ok() {
            debug!(
                count = subscriptions.len(),
                "Broadcast attestation subscriptions"
            );
            for subscription_slots in subscription_slots_to_confirm {
                subscription_slots.record_successful_subscription_at(current_slot);
            }
        } else if let Err(e) = subscription_result {
            if e.num_errors() < duties_service.beacon_nodes.num_total().await {
                warn!(
                    error = %e,
                    "Some subscriptions failed"
                );
                // If subscriptions were sent to at least one node, regard that as a success.
                // There is some redundancy built into the subscription schedule to handle failures.
                for subscription_slots in subscription_slots_to_confirm {
                    subscription_slots.record_successful_subscription_at(current_slot);
                }
            } else {
                error!(
                    error = %e,
                    "All subscriptions failed"
                );
            }
        }
    }

    drop(subscriptions_timer);

    // Prune old duties.
    duties_service
        .attesters
        .write()
        .iter_mut()
        .for_each(|(_, map)| {
            map.retain(|&epoch, _| epoch + HISTORICAL_DUTIES_EPOCHS >= current_epoch)
        });

    Ok(())
}

// After publication may have been handed to another process, its outcome is unknown here.
// Do not emit a second terminal record from a later refresh of a past duty.
fn measurement_before_cutoff(now: Option<Duration>, cutoff: Option<Duration>) -> bool {
    now.zip(cutoff).is_some_and(|(now, cutoff)| now < cutoff)
}

/// For the given `local_indices` and `local_pubkeys`, download the duties for the given `epoch` and
/// store them in `duties_service.attesters`.
async fn poll_beacon_attesters_for_epoch<S: ValidatorStore + 'static, T: SlotClock + 'static>(
    duties_service: &Arc<DutiesService<S, T>>,
    epoch: Epoch,
    local_indices: &[u64],
    local_pubkeys: &HashSet<PublicKeyBytes>,
) -> Result<(), Error<S::Error>> {
    // No need to bother the BN if we don't have any validators.
    if local_indices.is_empty() {
        debug!(
            %epoch,
            "No validators, not downloading duties"
        );
        return Ok(());
    }

    let fetch_timer = validator_metrics::start_timer_vec(
        &validator_metrics::DUTIES_SERVICE_TIMES,
        &[validator_metrics::UPDATE_ATTESTERS_FETCH],
    );

    // Request duties for all uninitialized validators. If there isn't any, we will just request for
    // `INITIAL_DUTIES_QUERY_SIZE` validators. We use the `dependent_root` in the response to
    // determine whether validator duties need to be updated. This is to ensure that we don't
    // request for extra data unless necessary in order to save on network bandwidth.
    let uninitialized_validators =
        get_uninitialized_validators(duties_service, &epoch, local_pubkeys);
    let initial_indices_to_request = if !uninitialized_validators.is_empty() {
        uninitialized_validators.as_slice()
    } else {
        &local_indices[0..min(INITIAL_DUTIES_QUERY_SIZE, local_indices.len())]
    };

    let response =
        post_validator_duties_attester(duties_service, epoch, initial_indices_to_request).await?;
    let dependent_root = response.dependent_root;

    // Find any validators which have conflicting (epoch, dependent_root) values or missing duties for the epoch.
    let validators_to_update: Vec<_> = {
        // Avoid holding the read-lock for any longer than required.
        let attesters = duties_service.attesters.read();
        local_pubkeys
            .iter()
            .filter(|pubkey| {
                attesters.get(pubkey).is_none_or(|duties| {
                    duties
                        .get(&epoch)
                        .is_none_or(|(prior, _)| *prior != dependent_root)
                })
            })
            .collect::<Vec<_>>()
    };

    if validators_to_update.is_empty() {
        // No validators have conflicting (epoch, dependent_root) values or missing duties for the epoch.
        return Ok(());
    }

    // Make a request for all indices that require updating which we have not already made a request
    // for.
    let indices_to_request = validators_to_update
        .iter()
        .filter_map(|pubkey| duties_service.validator_store.validator_index(pubkey))
        .filter(|validator_index| !initial_indices_to_request.contains(validator_index))
        .collect::<Vec<_>>();

    // Filter the initial duties by their relevance so that we don't hit the warning below about
    // overwriting duties. There was previously a bug here.
    let new_initial_duties = response
        .data
        .into_iter()
        .filter(|duty| validators_to_update.contains(&&duty.pubkey));

    let mut new_duties = if !indices_to_request.is_empty() {
        post_validator_duties_attester(duties_service, epoch, indices_to_request.as_slice())
            .await?
            .data
    } else {
        vec![]
    };
    new_duties.extend(new_initial_duties);

    drop(fetch_timer);

    let _store_timer = validator_metrics::start_timer_vec(
        &validator_metrics::DUTIES_SERVICE_TIMES,
        &[validator_metrics::UPDATE_ATTESTERS_STORE],
    );

    debug!(
        %dependent_root,
        num_new_duties = new_duties.len(),
        "Downloaded attester duties"
    );

    // Update the duties service with the new `DutyAndProof` messages.
    let mut attesters = duties_service.attesters.write();
    // Reuse this already-required map guard. Measurement work must not acquire another duty
    // lock. Only close a removed/replaced duty while its publication cutoff is still ahead.
    let mut superseded_measurement_duties = Vec::new();
    if pq_measurement::global().is_some()
        && duties_service.spec.fork_name_at_epoch(epoch) == ForkName::Pq
    {
        let replacements = new_duties
            .iter()
            .map(|duty| (duty.pubkey, duty))
            .collect::<HashMap<_, _>>();
        let now = duties_service.slot_clock.now_duration();
        for pubkey in &validators_to_update {
            if let Some((_, prior)) = attesters.get(*pubkey).and_then(|map| map.get(&epoch)) {
                if prior.is_aggregator()
                    && replacements
                        .get(*pubkey)
                        .is_none_or(|next| **next != prior.duty)
                {
                    if let Some(position) = prior.duty.aggregator_position {
                        let deadline =
                            duties_service
                                .slot_clock
                                .start_of(prior.duty.slot)
                                .map(|start| {
                                    start.saturating_add(
                                        duties_service.spec.get_pq_aggregate_due(position),
                                    )
                                });
                        if measurement_before_cutoff(now, deadline) {
                            superseded_measurement_duties.push(
                                pq_measurement::duty::committee_key(
                                    prior.duty.slot.as_u64(),
                                    prior.duty.committee_index,
                                    position,
                                ),
                            );
                        }
                    }
                }
            }
        }
    }
    let mut already_warned = Some(());
    let current_slot = duties_service
        .slot_clock
        .now_or_genesis()
        .unwrap_or_default();
    for duty in &new_duties {
        let attester_map = attesters.entry(duty.pubkey).or_default();

        // Create initial entries in the map without selection proofs. We'll compute them in the
        // background later to avoid creating a thundering herd of signing threads whenever new
        // duties are computed.
        let duty_and_proof = DutyAndProof::new_without_selection_proof(duty.clone(), current_slot);

        match attester_map.entry(epoch) {
            hash_map::Entry::Occupied(mut occupied) => {
                let mut_value = occupied.get_mut();
                let (prior_dependent_root, prior_duty_and_proof) = &mut_value;

                // Guard against overwriting an existing value for the same duty. If we did
                // overwrite we could lose a selection proof or information from
                // `subscription_slots`. Hitting this branch should be prevented by our logic for
                // fetching duties only for unknown indices.
                if dependent_root == *prior_dependent_root
                    && prior_duty_and_proof.duty == duty_and_proof.duty
                {
                    warn!(
                        %dependent_root,
                        validator_index = duty.validator_index,
                        "Redundant attester duty update"
                    );
                    continue;
                }

                // Using `already_warned` avoids excessive logs.
                if dependent_root != *prior_dependent_root && already_warned.take().is_some() {
                    warn!(
                        %prior_dependent_root,
                        %dependent_root,
                        note = "this may happen from time to time",
                        "Attester duties re-org"
                    )
                }
                *mut_value = (dependent_root, duty_and_proof);
            }
            hash_map::Entry::Vacant(vacant) => {
                vacant.insert((dependent_root, duty_and_proof));
            }
        }
    }
    drop(attesters);
    for key in superseded_measurement_duties {
        pq_measurement::duty::complete(&key, "superseded", "reorg", None);
    }

    if duties_service.spec.fork_name_at_epoch(epoch) == ForkName::Pq {
        if pq_measurement::global().is_some() {
            for duty in &new_duties {
                if duty.is_aggregator != Some(true) {
                    continue;
                }
                if let (Some(position), Some(start)) = (
                    duty.aggregator_position,
                    duties_service.slot_clock.start_of(duty.slot),
                ) {
                    if position >= types::consts::pq::AGGREGATORS_PER_COMMITTEE {
                        continue;
                    }
                    pq_measurement::duty::schedule(
                        pq_measurement::duty::committee_key(
                            duty.slot.as_u64(),
                            duty.committee_index,
                            position,
                        ),
                        serde_json::json!({"kind":"committee","slot":duty.slot.as_u64(),
                            "committee_index":duty.committee_index,"committee_members":duty.committee_length,
                            "committees_per_slot":duty.committees_at_slot,"aggregator_position":position,
                            "collection_unix_ns":start.saturating_add(duties_service.spec.get_pq_aggregation_cutoff(position)).as_nanos().to_string(),
                            "scheduled_publish_unix_ns":start.saturating_add(duties_service.spec.get_pq_aggregate_due(position)).as_nanos().to_string()}),
                        Some(duty.validator_index),
                    );
                }
            }
        }
        return Ok(());
    }

    // Spawn the background task to compute selection proofs.
    let subservice = duties_service.clone();
    duties_service.executor.spawn(
        async move {
            if subservice.selection_proof_config.selections_endpoint {
                fill_in_selection_proofs_selections_endpoint(
                    subservice,
                    new_duties,
                    dependent_root,
                    epoch,
                )
                .await;
            } else {
                fill_in_selection_proofs(subservice, new_duties, dependent_root).await;
            }
        },
        "duties_service_selection_proofs_background",
    );

    Ok(())
}

/// Get a filtered list of local validators for which we don't already know their duties for that epoch
fn get_uninitialized_validators<S: ValidatorStore, T: SlotClock + 'static>(
    duties_service: &Arc<DutiesService<S, T>>,
    epoch: &Epoch,
    local_pubkeys: &HashSet<PublicKeyBytes>,
) -> Vec<u64> {
    let attesters = duties_service.attesters.read();
    local_pubkeys
        .iter()
        .filter(|pubkey| {
            attesters
                .get(pubkey)
                .is_none_or(|duties| !duties.contains_key(epoch))
        })
        .filter_map(|pubkey| duties_service.validator_store.validator_index(pubkey))
        .collect::<Vec<_>>()
}

fn update_per_validator_duty_metrics<S: ValidatorStore, T: SlotClock + 'static>(
    duties_service: &Arc<DutiesService<S, T>>,
    epoch: Epoch,
    current_slot: Slot,
) {
    if duties_service.per_validator_metrics() {
        let attesters = duties_service.attesters.read();
        attesters.values().for_each(|attester_duties_by_epoch| {
            if let Some((_, duty_and_proof)) = attester_duties_by_epoch.get(&epoch) {
                let duty = &duty_and_proof.duty;
                let validator_index = duty.validator_index;
                let duty_slot = duty.slot;
                if let Some(existing_slot_gauge) =
                    get_int_gauge(&ATTESTATION_DUTY, &[&validator_index.to_string()])
                {
                    let existing_slot = Slot::new(existing_slot_gauge.get() as u64);
                    let existing_epoch = existing_slot.epoch(S::E::slots_per_epoch());

                    // First condition ensures that we switch to the next epoch duty slot
                    // once the current epoch duty slot passes.
                    // Second condition is to ensure that next epoch duties don't override
                    // current epoch duties.
                    if existing_slot < current_slot
                        || (duty_slot.epoch(S::E::slots_per_epoch()) <= existing_epoch
                            && duty_slot > current_slot
                            && duty_slot != existing_slot)
                    {
                        existing_slot_gauge.set(duty_slot.as_u64() as i64);
                    }
                } else {
                    set_int_gauge(
                        &ATTESTATION_DUTY,
                        &[&validator_index.to_string()],
                        duty_slot.as_u64() as i64,
                    );
                }
            }
        });
    }
}

async fn post_validator_duties_attester<S: ValidatorStore, T: SlotClock + 'static>(
    duties_service: &Arc<DutiesService<S, T>>,
    epoch: Epoch,
    validator_indices: &[u64],
) -> Result<DutiesResponse<Vec<AttesterData>>, Error<S::Error>> {
    let mut response = duties_service
        .beacon_nodes
        .first_success(|beacon_node| async move {
            let _timer = validator_metrics::start_timer_vec(
                &validator_metrics::DUTIES_SERVICE_TIMES,
                &[validator_metrics::ATTESTER_DUTIES_HTTP_POST],
            );
            beacon_node
                .post_validator_duties_attester(epoch, validator_indices)
                .await
        })
        .await
        .map_err(|e| Error::FailedToDownloadAttesters(e.to_string()))?;
    if duties_service.spec.fork_name_at_epoch(epoch) == ForkName::Pq {
        let keys = local_pq_duty_keys(duties_service);
        response
            .data
            .retain_mut(|duty| restore_local_pq_key(&keys, &mut duty.pubkey));
    }
    Ok(response)
}

fn local_pq_duty_keys<S: ValidatorStore, T: SlotClock + 'static>(
    duties_service: &DutiesService<S, T>,
) -> HashMap<PublicKeyBytes, PublicKeyBytes> {
    let pubkeys: Vec<_> = duties_service
        .validator_store
        .voting_pubkeys(DoppelgangerStatus::ignored);
    pubkeys
        .into_iter()
        .filter_map(|pubkey| {
            let key = duties_service.validator_store.pq_public_key(&pubkey)?;
            Some((eth2::types::pq_duty_pubkey(key).ok()?, pubkey))
        })
        .collect()
}

fn restore_local_pq_key(
    keys: &HashMap<PublicKeyBytes, PublicKeyBytes>,
    pubkey: &mut PublicKeyBytes,
) -> bool {
    if let Some(local) = keys.get(pubkey) {
        *pubkey = *local;
        true
    } else {
        false
    }
}

// Create a helper function here to reduce code duplication for normal and distributed mode
fn process_duty_and_proof<S: ValidatorStore>(
    attesters: &mut RwLockWriteGuard<AttesterMap>,
    result: Result<(AttesterData, Option<SelectionProof>), Error<S::Error>>,
    dependent_root: Hash256,
    current_slot: Slot,
) -> bool {
    let (duty, selection_proof) = match result {
        Ok(duty_and_proof) => duty_and_proof,
        Err(Error::FailedToProduceSelectionProof(ValidatorStoreError::UnknownPubkey(pubkey))) => {
            // A pubkey can be missing when a validator was recently removed via the API.
            warn!(
                info = "A validator may have recently been removed from this VC",
                ?pubkey,
                "Missing pubkey for duty and proof"
            );
            // Do not abort the entire batch for a single failure.
            // return true means continue processing duties.
            return true;
        }
        Err(e) => {
            error!(
                error = ?e,
                msg = "may impair attestation duties",
                "Failed to produce duty and proof"
            );
            return true;
        }
    };

    let attester_map = attesters.entry(duty.pubkey).or_default();
    let epoch = duty.slot.epoch(S::E::slots_per_epoch());
    match attester_map.entry(epoch) {
        hash_map::Entry::Occupied(mut entry) => {
            // No need to update duties for which no proof was computed.
            let Some(selection_proof) = selection_proof else {
                return true;
            };

            let (existing_dependent_root, existing_duty) = entry.get_mut();

            if *existing_dependent_root == dependent_root {
                // Replace existing proof.
                existing_duty.selection_proof = Some(selection_proof);
                true
            } else {
                // Our selection proofs are no longer relevant due to a reorg, abandon this entire background process.
                debug!(
                    reason = "re-org",
                    "Stopping selection proof background task"
                );
                false
            }
        }

        hash_map::Entry::Vacant(entry) => {
            // This probably shouldn't happen, but we have enough info to fill in the entry so we may as well.
            let subscription_slots = SubscriptionSlots::new(duty.slot, current_slot);
            let duty_and_proof = DutyAndProof {
                duty,
                selection_proof,
                subscription_slots,
            };
            entry.insert((dependent_root, duty_and_proof));
            true
        }
    }
}

async fn post_validator_duties_ptc<S: ValidatorStore, T: SlotClock + 'static>(
    duties_service: &Arc<DutiesService<S, T>>,
    epoch: Epoch,
    validator_indices: &[u64],
) -> Result<DutiesResponse<Vec<PtcDuty>>, Error<S::Error>> {
    let mut response = duties_service
        .beacon_nodes
        .first_success(|beacon_node| async move {
            let _timer = validator_metrics::start_timer_vec(
                &validator_metrics::DUTIES_SERVICE_TIMES,
                &[validator_metrics::PTC_DUTIES_HTTP_POST],
            );
            beacon_node
                .post_validator_duties_ptc(epoch, validator_indices)
                .await
        })
        .await
        .map_err(|e| Error::FailedToDownloadPtc(e.to_string()))?;
    if duties_service.spec.fork_name_at_epoch(epoch) == ForkName::Pq {
        let keys = local_pq_duty_keys(duties_service);
        response
            .data
            .retain_mut(|duty| restore_local_pq_key(&keys, &mut duty.pubkey));
    }
    Ok(response)
}

async fn post_validator_il_duties<S: ValidatorStore, T: SlotClock + 'static>(
    duties_service: &Arc<DutiesService<S, T>>,
    epoch: Epoch,
    validator_indices: &[u64],
) -> Result<DutiesResponse<Vec<InclusionListDuty>>, Error<S::Error>> {
    duties_service
        .beacon_nodes
        .first_success(|beacon_node| async move {
            let _timer = validator_metrics::start_timer_vec(
                &validator_metrics::DUTIES_SERVICE_TIMES,
                &[validator_metrics::IL_DUTIES_HTTP_POST],
            );
            beacon_node
                .post_validator_duties_inclusion_list(epoch, validator_indices)
                .await
        })
        .await
        .map_err(|e| Error::FailedToDownloadInclusionListDuties(e.to_string()))
}

/// Compute the attestation selection proofs for the `duties` and add them to the `attesters` map.
///
/// Duties are computed in batches each slot. If a re-org is detected then the process will
/// terminate early as it is assumed the selection proofs from `duties` are no longer relevant.
async fn fill_in_selection_proofs<S: ValidatorStore + 'static, T: SlotClock + 'static>(
    duties_service: Arc<DutiesService<S, T>>,
    duties: Vec<AttesterData>,
    dependent_root: Hash256,
) {
    // Sort duties by slot in a BTreeMap.
    let mut duties_by_slot: BTreeMap<Slot, Vec<_>> = BTreeMap::new();

    for duty in &duties {
        duties_by_slot
            .entry(duty.slot)
            .or_default()
            .push(duty.clone());
    }

    // At halfway through each slot when nothing else is likely to be getting signed, sign a batch
    // of selection proofs and insert them into the duties service `attesters` map.
    let slot_clock = &duties_service.slot_clock;

    while !duties_by_slot.is_empty() {
        if let Some(duration) = slot_clock.duration_to_next_slot() {
            sleep(
                duration.saturating_sub(duties_service.selection_proof_config.computation_offset),
            )
            .await;

            let Some(current_slot) = slot_clock.now() else {
                continue;
            };

            let selection_lookahead = duties_service.selection_proof_config.lookahead_slot;

            let lookahead_slot = current_slot + selection_lookahead;

            let relevant_duties = if duties_service.selection_proof_config.parallel_sign {
                // Remove old slot duties and only keep current duties in distributed mode
                duties_by_slot
                    .remove(&lookahead_slot)
                    .map(|duties| BTreeMap::from([(lookahead_slot, duties)]))
                    .unwrap_or_default()
            } else {
                let mut duties = duties_by_slot.split_off(&lookahead_slot);
                std::mem::swap(&mut duties, &mut duties_by_slot);
                duties
            };

            let batch_size = relevant_duties.values().map(Vec::len).sum::<usize>();

            if batch_size == 0 {
                continue;
            }

            let timer = validator_metrics::start_timer_vec(
                &validator_metrics::DUTIES_SERVICE_TIMES,
                &[validator_metrics::ATTESTATION_SELECTION_PROOFS],
            );

            // For distributed case that uses parallel_sign and not using selections endpoint (e.g. Anchor)
            if duties_service.selection_proof_config.parallel_sign {
                let mut duty_and_proof_results = relevant_duties
                    .into_values()
                    .flatten()
                    .map(|duty| async {
                        let opt_selection_proof = make_selection_proof(
                            &duty,
                            duties_service.validator_store.as_ref(),
                            &duties_service.spec,
                        )
                        .await?;
                        Ok((duty, opt_selection_proof))
                    })
                    .collect::<FuturesUnordered<_>>();

                while let Some(result) = duty_and_proof_results.next().await {
                    let mut attesters = duties_service.attesters.write();
                    // if process_duty_and_proof returns false, exit the loop
                    if !process_duty_and_proof::<S>(
                        &mut attesters,
                        result,
                        dependent_root,
                        current_slot,
                    ) {
                        return;
                    }
                }
            } else {
                // In normal (non-distributed case), sign selection proofs serially
                let duty_and_proof_results = stream::iter(relevant_duties.into_values().flatten())
                    .then(|duty| async {
                        let opt_selection_proof = make_selection_proof(
                            &duty,
                            duties_service.validator_store.as_ref(),
                            &duties_service.spec,
                        )
                        .await?;
                        Ok((duty, opt_selection_proof))
                    })
                    .collect::<Vec<_>>()
                    .await;

                // Add to attesters store.
                let mut attesters = duties_service.attesters.write();
                for result in duty_and_proof_results {
                    if !process_duty_and_proof::<S>(
                        &mut attesters,
                        result,
                        dependent_root,
                        current_slot,
                    ) {
                        return;
                    }
                }
                drop(attesters);
            };

            let time_taken_ms =
                Duration::from_secs_f64(timer.map_or(0.0, |t| t.stop_and_record())).as_millis();
            debug!(
                batch_size,
                %lookahead_slot,
                time_taken_ms,
                "Computed attestation selection proofs"
            );
        } else {
            // Just sleep for one slot if we are unable to read the system clock, this gives
            // us an opportunity for the clock to eventually come good.
            sleep(duties_service.slot_clock.slot_duration()).await;
        }
    }
}

/// fill_in_selection_proofs involving a middleware (e.g. Charon) in DVT mode
async fn fill_in_selection_proofs_selections_endpoint<
    S: ValidatorStore + 'static,
    T: SlotClock + 'static,
>(
    duties_service: Arc<DutiesService<S, T>>,
    duties: Vec<AttesterData>,
    dependent_root: Hash256,
    epoch: Epoch,
) {
    let slot_clock = &duties_service.slot_clock;
    let epoch_start_slot = epoch.start_slot(S::E::slots_per_epoch());
    let epoch_end_slot = epoch.end_slot(S::E::slots_per_epoch());

    loop {
        let Some(current_slot) = slot_clock.now() else {
            continue;
        };

        // If the current slot already passed the epoch, return early so we don't call the selections endpoint for stale duties
        if current_slot > epoch_end_slot {
            return;
        }

        let timer = validator_metrics::start_timer_vec(
            &validator_metrics::DUTIES_SERVICE_TIMES,
            &[validator_metrics::ATTESTATION_SELECTION_PROOFS],
        );

        let beacon_committee_selections =
            match make_beacon_committee_selection(&duties_service, &duties).await {
                Ok(selections) => selections,
                Err(e) => {
                    error!(
                        error = ?e,
                        %epoch,
                        "Failed to fetch selection proofs"
                    );
                    // If fails, retry at the next slot.
                    let duration_to_next_slot = slot_clock
                        .duration_to_next_slot()
                        .unwrap_or_else(|| slot_clock.slot_duration());
                    sleep(duration_to_next_slot).await;
                    continue;
                }
            };

        // Create a full_selection_proofs hashmap. Key is (validator_index (type u64), Slot) and Value is full_selection_proof
        let mut selection_hashmap = beacon_committee_selections
            .into_iter()
            .map(|selection| {
                (
                    (selection.validator_index, selection.slot),
                    SelectionProof::from(selection.selection_proof),
                )
            })
            .collect::<HashMap<_, _>>();

        for duty in &duties {
            let key = (duty.validator_index, duty.slot);
            let result = match selection_hashmap.remove(&key) {
                Some(selection_proof) => match selection_proof
                    .is_aggregator(duty.committee_length as usize, &duties_service.spec)
                {
                    // Aggregator, return the result
                    Ok(true) => Ok((duty.clone(), Some(selection_proof))),
                    // Not an aggregator, do nothing and continue
                    Ok(false) => continue,
                    Err(e) => Err(Error::InvalidModulo(e)),
                },
                None => Err(Error::FailedToProduceSelectionProof(
                    ValidatorStoreError::Middleware(format!(
                        "Missing selection proof for validator {} slot {}",
                        duty.validator_index, duty.slot
                    )),
                )),
            };

            let mut attesters = duties_service.attesters.write();
            // if process_duty_and_proof returns false, exit the loop
            if !process_duty_and_proof::<S>(&mut attesters, result, dependent_root, current_slot) {
                return;
            }
        }

        let time_taken_ms =
            Duration::from_secs_f64(timer.map_or(0.0, |t| t.stop_and_record())).as_millis();
        debug!(
            batch_size = duties.len(),
            %epoch,
            time_taken_ms,
            "Computed attestation full selection proofs"
        );

        let is_epoch_started = current_slot >= epoch_start_slot;
        // for current epoch request, return early when the task is successful
        // for next epoch request, this will be false and we wait till the next epoch to call the endpoint again
        if is_epoch_started {
            return;
        }

        // Wait until the next epoch such that the next epoch becomes the current epoch
        let duration_to_next_epoch = slot_clock
            .duration_to_slot(epoch_start_slot)
            .unwrap_or_else(|| slot_clock.slot_duration());
        sleep(duration_to_next_epoch).await;
    }
}

/// Download the proposer duties for the current epoch and store them in `duties_service.proposers`.
/// If there are any proposer for this slot, send out a notification to the block proposers.
///
/// ## Note
///
/// This function will potentially send *two* notifications to the `BlockService`; it will send a
/// notification initially, then it will download the latest duties and send a *second* notification
/// if those duties have changed. This behaviour simultaneously achieves the following:
///
/// 1. Block production can happen immediately and does not have to wait for the proposer duties to
///    download.
/// 2. We won't miss a block if the duties for the current slot happen to change with this poll.
///
/// This sounds great, but is it safe? Firstly, the additional notification will only contain block
/// producers that were not included in the first notification. This should be safe enough.
/// However, we also have the slashing protection as a second line of defence. These two factors
/// provide an acceptable level of safety.
///
/// It's important to note that since there is a 0-epoch look-ahead (i.e., no look-ahead) for block
/// proposers then it's very likely that a proposal for the first slot of the epoch will need go
/// through the slow path every time. I.e., the proposal will only happen after we've been able to
/// download and process the duties from the BN. This means it is very important to ensure this
/// function is as fast as possible.
async fn poll_beacon_proposers<S: ValidatorStore, T: SlotClock + 'static>(
    duties_service: &DutiesService<S, T>,
    block_service_tx: &mut Sender<BlockServiceNotification>,
) -> Result<(), Error<S::Error>> {
    let _timer = validator_metrics::start_timer_vec(
        &validator_metrics::DUTIES_SERVICE_TIMES,
        &[validator_metrics::UPDATE_PROPOSERS],
    );

    let current_slot = duties_service
        .slot_clock
        .now()
        .ok_or(Error::UnableToReadSlotClock)?;
    let current_epoch = current_slot.epoch(S::E::slots_per_epoch());

    // Notify the block proposal service for any proposals that we have in our cache.
    //
    // See the function-level documentation for more information.
    let initial_block_proposers = duties_service.block_proposers(current_slot);
    notify_block_production_service::<S>(
        current_slot,
        &initial_block_proposers,
        block_service_tx,
        duties_service.validator_store.as_ref(),
    )
    .await;

    // Collect *all* pubkeys, even those undergoing doppelganger protection.
    //
    // It is useful to keep the duties for all validators around, so they're on hand when
    // doppelganger finishes.
    let local_pubkeys: HashSet<_> = duties_service
        .validator_store
        .voting_pubkeys(DoppelgangerStatus::ignored);

    // Only download duties and push out additional block production events if we have some
    // validators.
    if !local_pubkeys.is_empty() {
        for epoch in [current_epoch, current_epoch + 1] {
            fetch_and_store_proposer_duties(duties_service, epoch, &local_pubkeys).await;
        }

        // Compute the block proposers for this slot again, now that we've received an update from
        // the BN.
        //
        // Then, compute the difference between these two sets to obtain a set of block proposers
        // which were not included in the initial notification to the `BlockService`.
        let additional_block_producers = duties_service
            .block_proposers(current_slot)
            .difference(&initial_block_proposers)
            .copied()
            .collect::<HashSet<PublicKeyBytes>>();

        // If there are any new proposers for this slot, send a notification so they produce a
        // block.
        //
        // See the function-level documentation for more reasoning about this behaviour.
        if !additional_block_producers.is_empty() {
            notify_block_production_service::<S>(
                current_slot,
                &additional_block_producers,
                block_service_tx,
                duties_service.validator_store.as_ref(),
            )
            .await;
            debug!(
                %current_slot,
                "Detected new block proposer"
            );
            validator_metrics::inc_counter(&validator_metrics::PROPOSAL_CHANGED);
        }
    }

    // Prune old duties.
    duties_service
        .proposers
        .write()
        .retain(|&epoch, _| epoch + HISTORICAL_DUTIES_EPOCHS >= current_epoch);

    Ok(())
}

async fn fetch_and_store_proposer_duties<S: ValidatorStore, T: SlotClock + 'static>(
    duties_service: &DutiesService<S, T>,
    epoch: Epoch,
    local_pubkeys: &HashSet<PublicKeyBytes>,
) {
    let use_v2 = !duties_service.disable_proposer_duties_v2;
    let download_result = duties_service
        .beacon_nodes
        .first_success(|beacon_node| async move {
            let _timer = validator_metrics::start_timer_vec(
                &validator_metrics::DUTIES_SERVICE_TIMES,
                &[validator_metrics::PROPOSER_DUTIES_HTTP_GET],
            );
            // Prefer the v2 endpoint, which reports the correct dependent root. The v1 endpoint
            // returns an incorrect dependent root, leading to spurious "Proposer duties re-org"
            // warnings.
            if use_v2 {
                beacon_node.get_validator_duties_proposer_v2(epoch).await
            } else {
                beacon_node.get_validator_duties_proposer(epoch).await
            }
        })
        .await;

    match download_result {
        Ok(mut response) => {
            let dependent_root = response.dependent_root;

            if duties_service.spec.fork_name_at_epoch(epoch) == ForkName::Pq {
                let keys = local_pq_duty_keys(duties_service);
                response
                    .data
                    .retain_mut(|duty| restore_local_pq_key(&keys, &mut duty.pubkey));
            }

            let relevant_duties = response
                .data
                .into_iter()
                .filter(|proposer_duty| local_pubkeys.contains(&proposer_duty.pubkey))
                .collect::<Vec<_>>();

            if duties_service.spec.fork_name_at_epoch(epoch) == ForkName::Pq {
                duties_service.validator_store.set_pq_proposer_hints(
                    epoch,
                    relevant_duties
                        .iter()
                        .map(|duty| (duty.slot, duty.pubkey))
                        .collect(),
                );
            }

            debug!(
                %dependent_root,
                %epoch,
                num_relevant_duties = relevant_duties.len(),
                "Downloaded proposer duties"
            );
            if pq_measurement::global().is_some()
                && duties_service.spec.fork_name_at_epoch(epoch) == ForkName::Pq
            {
                for duty in &relevant_duties {
                    if let Some(start) = duties_service.slot_clock.start_of(duty.slot) {
                        pq_measurement::duty::schedule(
                            pq_measurement::duty::proposal_key(duty.slot.as_u64()),
                            serde_json::json!({"kind":"proposal","slot":duty.slot.as_u64(),"scheduled_publish_unix_ns":start.as_nanos().to_string()}),
                            Some(duty.validator_index),
                        );
                    }
                }
            }

            let measured_proposal_keys = pq_measurement::global().map(|_| {
                relevant_duties
                    .iter()
                    .map(|duty| (duty.slot, duty.validator_index))
                    .collect::<HashSet<_>>()
            });
            if let Some((prior_dependent_root, prior_duties)) = duties_service
                .proposers
                .write()
                .insert(epoch, (dependent_root, relevant_duties))
                && dependent_root != prior_dependent_root
            {
                if let Some(keys) = measured_proposal_keys {
                    let now = duties_service.slot_clock.now_duration();
                    for prior in prior_duties {
                        if !keys.iter().any(|(slot, _)| *slot == prior.slot)
                            && measurement_before_cutoff(
                                now,
                                duties_service.slot_clock.start_of(prior.slot),
                            )
                        {
                            pq_measurement::duty::complete(
                                &pq_measurement::duty::proposal_key(prior.slot.as_u64()),
                                "superseded",
                                "reorg",
                                None,
                            );
                        }
                    }
                }
                warn!(
                    %prior_dependent_root,
                    %dependent_root,
                    %epoch,
                    msg = "this may happen from time to time",
                    "Proposer duties re-org"
                )
            }
        }
        Err(e) => error!(
            err = %e,
            %epoch,
            "Failed to download proposer duties"
        ),
    }
}

async fn poll_lookahead_duties_for_epoch<D, F, Fut, E>(
    epoch: Epoch,
    local_indices: &[u64],
    local_pubkeys: &HashSet<PublicKeyBytes>,
    duties_map: &RwLock<HashMap<Epoch, (DependentRoot, Vec<D>)>>,
    fetch_duties: F,
) -> Result<(), E>
where
    D: LookaheadDuty,
    F: Fn(Epoch, Vec<u64>) -> Fut,
    Fut: Future<Output = Result<DutiesResponse<Vec<D>>, E>>,
{
    if local_indices.is_empty() {
        debug!(
            %epoch,
            duty = D::NAME,
            "No validators, not downloading duties"
        );
        return Ok(());
    }

    let fetch_timer = validator_metrics::start_timer_vec(
        &validator_metrics::DUTIES_SERVICE_TIMES,
        &[D::FETCH_METRIC],
    );

    // TODO(gloas) limitation: only `dependent_root` changes are detected here, so validators
    // added mid-epoch won't get duties until the next epoch boundary.
    let initial_indices_to_request =
        &local_indices[0..min(INITIAL_DUTIES_QUERY_SIZE, local_indices.len())];

    let response = fetch_duties(epoch, initial_indices_to_request.to_vec()).await?;
    let dependent_root = response.dependent_root;

    // Check if we need to update duties for this epoch.
    // We update if we have no epoch data OR if the dependent_root changed.
    let needs_update = duties_map.read().get(&epoch).is_none_or(|(prior_root, _)| {
        // Update if dependent_root changed
        *prior_root != dependent_root
    });

    if !needs_update {
        // No validators have conflicting (epoch, dependent_root) values for this epoch.
        return Ok(());
    }
    // Make a request for all indices that require updating which we have not already made a request for.
    let indices_to_request = local_indices
        .iter()
        .filter(|validator_index| !initial_indices_to_request.contains(validator_index))
        .copied()
        .collect::<Vec<_>>();

    // Filter the initial duties by their relevance so that we don't hit warnings about
    // overwriting duties.
    let new_initial_duties = response
        .data
        .into_iter()
        .filter(|duty| local_pubkeys.contains(&duty.pubkey()));

    let mut new_duties = if !indices_to_request.is_empty() {
        fetch_duties(epoch, indices_to_request).await?.data
    } else {
        vec![]
    };
    new_duties.extend(new_initial_duties);

    drop(fetch_timer);

    let _store_timer = validator_metrics::start_timer_vec(
        &validator_metrics::DUTIES_SERVICE_TIMES,
        &[D::STORE_METRIC],
    );

    debug!(
        %dependent_root,
        duty = D::NAME,
        num_new_duties = new_duties.len(),
        "Downloaded duties"
    );

    // Update duties - we only reach here if dependent_root changed or epoch is missing
    match duties_map.write().entry(epoch) {
        hash_map::Entry::Occupied(mut entry) => {
            // Dependent root must have changed, so we do complete replacement.
            let (existing_root, _existing_duties) = entry.get();
            debug!(
                old_root = %existing_root,
                new_root = %dependent_root,
                duty = D::NAME,
                "Dependent root changed, replacing all duties"
            );

            *entry.get_mut() = (dependent_root, new_duties);
        }
        hash_map::Entry::Vacant(entry) => {
            // No existing duties for this epoch
            entry.insert((dependent_root, new_duties));
        }
    }

    Ok(())
}

/// Download the lookahead duties for the current and next epoch, store them in `duties_map`,
/// then prune duties older than `HISTORICAL_DUTIES_EPOCHS`.
async fn poll_beacon_lookahead_duties<D, S, T, F, Fut>(
    duties_service: &Arc<DutiesService<S, T>>,
    duties_map: &RwLock<HashMap<Epoch, (DependentRoot, Vec<D>)>>,
    fetch_duties: F,
) -> Result<(), Error<S::Error>>
where
    D: LookaheadDuty,
    S: ValidatorStore + 'static,
    T: SlotClock + 'static,
    F: Fn(Epoch, Vec<u64>) -> Fut,
    Fut: Future<Output = Result<DutiesResponse<Vec<D>>, Error<S::Error>>>,
{
    let current_epoch_timer = validator_metrics::start_timer_vec(
        &validator_metrics::DUTIES_SERVICE_TIMES,
        &[D::CURRENT_EPOCH_METRIC],
    );

    let current_slot = duties_service
        .slot_clock
        .now()
        .ok_or(Error::UnableToReadSlotClock)?;
    let current_epoch = current_slot.epoch(S::E::slots_per_epoch());

    // Collect *all* pubkeys, even those undergoing doppelganger protection.
    let local_pubkeys: HashSet<PublicKeyBytes> = duties_service
        .validator_store
        .voting_pubkeys(DoppelgangerStatus::ignored);
    let local_indices = local_pubkeys
        .iter()
        .filter_map(|pubkey| duties_service.validator_store.validator_index(pubkey))
        .collect::<Vec<_>>();

    // Poll for current epoch
    if let Err(e) = poll_lookahead_duties_for_epoch(
        current_epoch,
        &local_indices,
        &local_pubkeys,
        duties_map,
        &fetch_duties,
    )
    .await
    {
        error!(
            %current_epoch,
            request_epoch = %current_epoch,
            duty = D::NAME,
            error = ?e,
            "Failed to download duties"
        );
    }
    drop(current_epoch_timer);

    let next_epoch_timer = validator_metrics::start_timer_vec(
        &validator_metrics::DUTIES_SERVICE_TIMES,
        &[D::NEXT_EPOCH_METRIC],
    );

    // Poll for next epoch
    let next_epoch = current_epoch + 1;
    if let Err(e) = poll_lookahead_duties_for_epoch(
        next_epoch,
        &local_indices,
        &local_pubkeys,
        duties_map,
        &fetch_duties,
    )
    .await
    {
        error!(
            %current_epoch,
            request_epoch = %next_epoch,
            duty = D::NAME,
            error = ?e,
            "Failed to download duties"
        );
    }
    drop(next_epoch_timer);

    // Prune old duties
    duties_map
        .write()
        .retain(|&epoch, _| epoch + HISTORICAL_DUTIES_EPOCHS >= current_epoch);

    Ok(())
}

async fn notify_block_production_service<S: ValidatorStore>(
    current_slot: Slot,
    block_proposers: &HashSet<PublicKeyBytes>,
    block_service_tx: &mut Sender<BlockServiceNotification>,
    validator_store: &S,
) {
    let non_doppelganger_proposers = block_proposers
        .iter()
        .filter(|pubkey| validator_store.doppelganger_protection_allows_signing(**pubkey))
        .copied()
        .collect::<Vec<_>>();

    if !non_doppelganger_proposers.is_empty()
        && let Err(e) = block_service_tx
            .send(BlockServiceNotification {
                slot: current_slot,
                block_proposers: non_doppelganger_proposers,
            })
            .await
    {
        error!(
            %current_slot,
            error = %e,
            "Failed to notify block service"
        );
    };
}

#[cfg(test)]
mod test {
    use super::*;

    #[test]
    fn measurement_supersession_requires_a_known_future_cutoff() {
        let cutoff = Some(Duration::from_secs(10));
        assert!(measurement_before_cutoff(
            Some(Duration::from_secs(9)),
            cutoff
        ));
        assert!(!measurement_before_cutoff(
            Some(Duration::from_secs(10)),
            cutoff
        ));
        assert!(!measurement_before_cutoff(
            Some(Duration::from_secs(11)),
            cutoff
        ));
        assert!(!measurement_before_cutoff(None, cutoff));
        assert!(!measurement_before_cutoff(Some(Duration::ZERO), None));
    }

    use std::future::{Ready, ready};
    use types::test_utils::generate_deterministic_keypair;

    type InclusionListDutiesMap = RwLock<HashMap<Epoch, (DependentRoot, Vec<InclusionListDuty>)>>;
    type FetchDutiesResult = Result<DutiesResponse<Vec<InclusionListDuty>>, ()>;

    #[test]
    fn subscription_slots_exact() {
        // Set current slot in the past so no duties are considered expired.
        let current_slot = Slot::new(0);
        for duty_slot in [
            Slot::new(33),
            Slot::new(47),
            Slot::new(99),
            Slot::new(1002003),
        ] {
            let subscription_slots = SubscriptionSlots::new(duty_slot, current_slot);

            // Run twice to check idempotence (subscription slots shouldn't be marked as done until
            // we mark them manually).
            for _ in 0..2 {
                for offset in ATTESTATION_SUBSCRIPTION_OFFSETS {
                    assert!(subscription_slots.should_send_subscription_at(duty_slot - offset));
                }
            }

            // Mark each slot as complete and check that all prior slots are still marked
            // incomplete.
            for (i, offset) in ATTESTATION_SUBSCRIPTION_OFFSETS
                .into_iter()
                .rev()
                .enumerate()
            {
                subscription_slots.record_successful_subscription_at(duty_slot - offset);
                for lower_offset in ATTESTATION_SUBSCRIPTION_OFFSETS
                    .into_iter()
                    .rev()
                    .skip(i + 1)
                {
                    assert!(lower_offset < offset);
                    assert!(
                        subscription_slots.should_send_subscription_at(duty_slot - lower_offset)
                    );
                }
            }
        }
    }
    #[test]
    fn subscription_slots_mark_multiple() {
        for (i, offset) in ATTESTATION_SUBSCRIPTION_OFFSETS.into_iter().enumerate() {
            let current_slot = Slot::new(0);
            let duty_slot = Slot::new(64);
            let subscription_slots = SubscriptionSlots::new(duty_slot, current_slot);

            subscription_slots.record_successful_subscription_at(duty_slot - offset);

            // All past offsets (earlier slots) should be marked as complete.
            for (j, other_offset) in ATTESTATION_SUBSCRIPTION_OFFSETS.into_iter().enumerate() {
                let past = j >= i;
                assert_eq!(other_offset >= offset, past);
                assert_eq!(
                    subscription_slots.should_send_subscription_at(duty_slot - other_offset),
                    !past
                );
            }
        }
    }

    /// Test the boundary condition where all subscription slots are *just* expired.
    #[test]
    fn subscription_slots_expired() {
        let current_slot = Slot::new(100);
        let duty_slot = current_slot + ATTESTATION_SUBSCRIPTION_OFFSETS[0];
        let subscription_slots = SubscriptionSlots::new(duty_slot, current_slot);
        for offset in ATTESTATION_SUBSCRIPTION_OFFSETS.into_iter() {
            let slot = duty_slot - offset;
            assert!(!subscription_slots.should_send_subscription_at(slot));
        }
        assert!(subscription_slots.slots.is_empty());

        // If the duty slot is 1 later, we get a non-empty set of duties.
        let subscription_slots = SubscriptionSlots::new(duty_slot + 1, current_slot);
        assert_eq!(subscription_slots.slots.len(), 1);
        assert!(subscription_slots.should_send_subscription_at(current_slot + 1),);
    }

    /// Generate `n` local validators' details, containing their indices and their pubkeys.
    fn local_validators(n: usize) -> (Vec<u64>, Vec<PublicKeyBytes>) {
        let indices = (0..n as u64).collect();
        let pubkeys = (0..n)
            .map(|i| generate_deterministic_keypair(i).pk.compress())
            .collect();
        (indices, pubkeys)
    }

    /// One inclusion list duty per pubkey, with `validator_index` equal to its position.
    fn inclusion_list_duties(pubkeys: &[PublicKeyBytes]) -> Vec<InclusionListDuty> {
        pubkeys
            .iter()
            .enumerate()
            .map(|(i, pubkey)| InclusionListDuty {
                pubkey: *pubkey,
                validator_index: i as u64,
                slot: Slot::new(0),
            })
            .collect()
    }

    /// Returns a `fetch_duties` function that answers like the endpoint does:
    /// retrieve only the duties of the requested validator indices, under `dependent_root`.
    fn mock_fetch_duties(
        dependent_root: DependentRoot,
        duties: Vec<InclusionListDuty>,
    ) -> impl Fn(Epoch, Vec<u64>) -> Ready<FetchDutiesResult> {
        move |_epoch, validator_indices| {
            let data = duties
                .iter()
                .filter(|duty| validator_indices.contains(&duty.validator_index))
                .cloned()
                .collect();
            ready(Ok(DutiesResponse {
                dependent_root,
                execution_optimistic: Some(false),
                data,
            }))
        }
    }

    fn sorted(duties: &[InclusionListDuty]) -> Vec<InclusionListDuty> {
        let mut duties = duties.to_vec();
        duties.sort_by_key(|duty| duty.validator_index);
        duties
    }

    #[tokio::test]
    async fn poll_duties_for_epoch_with_no_indices_is_noop() {
        let epoch = Epoch::new(1);
        let (_, pubkeys) = local_validators(10);
        let local_pubkeys: HashSet<PublicKeyBytes> = pubkeys.iter().copied().collect();
        let duties_map = InclusionListDutiesMap::default();

        let dependent_root = Hash256::repeat_byte(1);
        let duties = inclusion_list_duties(&pubkeys);
        let fetch_duties = async |_epoch: Epoch, _validator_indices: Vec<u64>| {
            // the function should not be executed if local_indices is an empty array
            Ok::<_, ()>(DutiesResponse {
                dependent_root,
                execution_optimistic: Some(false),
                data: duties.clone(),
            })
        };

        // polling with an empty local_indices list should trigger an early return
        poll_lookahead_duties_for_epoch(epoch, &[], &local_pubkeys, &duties_map, fetch_duties)
            .await
            .unwrap();

        // nothing was stored in the duties map
        assert!(duties_map.read().is_empty());
    }

    #[tokio::test]
    async fn poll_duties_for_epoch_populates_empty_duties_map() {
        let epoch = Epoch::new(1);
        let (local_indices, pubkeys) = local_validators(10);
        let local_pubkeys: HashSet<PublicKeyBytes> = pubkeys.iter().copied().collect();
        let duties_map = InclusionListDutiesMap::default();

        let expected_dependent_root = Hash256::repeat_byte(1);
        let expected_duties = inclusion_list_duties(&pubkeys);
        let fetch_duties = mock_fetch_duties(expected_dependent_root, expected_duties.clone());

        poll_lookahead_duties_for_epoch(
            epoch,
            &local_indices,
            &local_pubkeys,
            &duties_map,
            fetch_duties,
        )
        .await
        .unwrap();

        let map = duties_map.read();
        let (dependent_root, duties) = map.get(&epoch).expect("should have duties for epoch");
        assert_eq!(*dependent_root, expected_dependent_root);
        // the duties map stores probe + the full-fetch results concatenated,
        // so we need to sort the stored duties before comparing
        assert_eq!(sorted(duties), expected_duties);
    }

    #[tokio::test]
    async fn poll_duties_for_epoch_same_root_keeps_stored_duties() {
        let epoch = Epoch::new(1);
        let validators_count = 10;
        let (local_indices, pubkeys) = local_validators(validators_count);
        let local_pubkeys: HashSet<PublicKeyBytes> = pubkeys.iter().copied().collect();
        let dependent_root = Hash256::repeat_byte(1);

        // The map already holds duties for the epoch and `dependent_root`
        let stored_duties = inclusion_list_duties(&pubkeys);
        let duties_map = InclusionListDutiesMap::default();
        duties_map
            .write()
            .insert(epoch, (dependent_root, stored_duties.clone()));

        let newer_duties: Vec<InclusionListDuty> = stored_duties
            .iter()
            .map(|duty| InclusionListDuty {
                slot: Slot::new(1),
                validator_index: duty.validator_index,
                pubkey: duty.pubkey,
            })
            .collect();
        let fetch_duties = mock_fetch_duties(dependent_root, newer_duties);

        poll_lookahead_duties_for_epoch(
            epoch,
            &local_indices,
            &local_pubkeys,
            &duties_map,
            fetch_duties,
        )
        .await
        .unwrap();

        // The duties corresponding to the epoch and the `dependent_root` should be unchanged
        let map = duties_map.read();
        let (root, duties) = map.get(&epoch).expect("should have duties for epoch");
        assert_eq!(*root, dependent_root);
        assert_eq!(sorted(duties), stored_duties);
    }

    #[tokio::test]
    async fn poll_duties_for_epoch_changed_dependent_root_updates_duties() {
        let epoch = Epoch::new(1);
        let validators_count = 10;
        let (local_indices, pubkeys) = local_validators(validators_count);
        let local_pubkeys: HashSet<PublicKeyBytes> = pubkeys.iter().copied().collect();
        let first_dependent_root = Hash256::repeat_byte(1);
        let second_dependent_root = Hash256::repeat_byte(2);

        // The map already holds duties for the epoch and `first_dependent_root`
        let stored_duties = inclusion_list_duties(&pubkeys);
        let duties_map = InclusionListDutiesMap::default();
        duties_map
            .write()
            .insert(epoch, (first_dependent_root, stored_duties.clone()));

        let new_duties: Vec<InclusionListDuty> = stored_duties
            .iter()
            .map(|duty| InclusionListDuty {
                slot: Slot::new(1),
                validator_index: duty.validator_index,
                pubkey: duty.pubkey,
            })
            .collect();

        let fetch_duties = mock_fetch_duties(second_dependent_root, new_duties.clone());

        poll_lookahead_duties_for_epoch(
            epoch,
            &local_indices,
            &local_pubkeys,
            &duties_map,
            fetch_duties,
        )
        .await
        .unwrap();

        // The duties corresponding to the epoch should now be changed to the ones corresponding
        // to the `second_dependent_root`
        let map = duties_map.read();
        let (root, duties) = map.get(&epoch).expect("should have duties for epoch");
        assert_eq!(*root, second_dependent_root);
        assert_eq!(sorted(duties), new_duties);
    }

    #[tokio::test]
    async fn poll_duties_for_epoch_only_stores_local_validators_duties() {
        let epoch = Epoch::new(1);
        let (local_indices, pubkeys) = local_validators(10);
        let local_pubkeys: HashSet<PublicKeyBytes> = pubkeys.iter().copied().collect();
        let external_pubkeys: HashSet<PublicKeyBytes> = (10..15)
            .map(|i| generate_deterministic_keypair(i).pk.compress())
            .collect();
        let all_pubkeys: HashSet<PublicKeyBytes> =
            local_pubkeys.union(&external_pubkeys).copied().collect();
        let duties_map = InclusionListDutiesMap::default();

        let expected_dependent_root = Hash256::repeat_byte(1);
        let expected_duties = inclusion_list_duties(&pubkeys);
        let fetch_duties = mock_fetch_duties(expected_dependent_root, expected_duties.clone());

        poll_lookahead_duties_for_epoch(
            epoch,
            &local_indices,
            &all_pubkeys,
            &duties_map,
            fetch_duties,
        )
        .await
        .unwrap();

        let map = duties_map.read();
        let (dependent_root, duties) = map.get(&epoch).expect("should have duties for epoch");
        assert_eq!(*dependent_root, expected_dependent_root);
        assert_eq!(sorted(duties), expected_duties);
    }
    #[tokio::test]
    async fn poll_duties_for_epoch_fetch_error_leaves_map_unchanged() {
        let epoch = Epoch::new(1);
        let (local_indices, pubkeys) = local_validators(10);
        let local_pubkeys: HashSet<PublicKeyBytes> = pubkeys.iter().copied().collect();
        let dependent_root = Hash256::repeat_byte(1);

        let stored_duties = inclusion_list_duties(&pubkeys);
        let duties_map = InclusionListDutiesMap::default();
        duties_map
            .write()
            .insert(epoch, (dependent_root, stored_duties.clone()));

        let fetch_duties = async |_epoch: Epoch, _validator_indices: Vec<u64>| {
            Err::<DutiesResponse<Vec<InclusionListDuty>>, ()>(())
        };

        let result = poll_lookahead_duties_for_epoch(
            epoch,
            &local_indices,
            &local_pubkeys,
            &duties_map,
            fetch_duties,
        )
        .await;
        assert!(result.is_err());

        let map = duties_map.read();
        let (root, duties) = map.get(&epoch).expect("should have duties for epoch");
        assert_eq!(*root, dependent_root);
        assert_eq!(sorted(duties), stored_duties);
    }
}
