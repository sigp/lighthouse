//! Allows for a list of `BeaconNodeHttpClient` to appear as a single entity which will exhibits
//! "fallback" behaviour; it will try a request on all of the nodes until one or none of them
//! succeed.

pub mod beacon_head_monitor;
pub mod beacon_node_health;

use beacon_head_monitor::{
    BeaconHeadCache, HeadEvent, PayloadAvailableEvent, poll_head_event_from_beacon_nodes,
    poll_payload_available_event_from_beacon_nodes,
};
use beacon_node_health::{
    BeaconNodeHealth, BeaconNodeSyncDistanceTiers, ExecutionEngineHealth, IsOptimistic,
    SyncDistanceTier, check_node_health,
};
use clap::ValueEnum;
use eth2::{BeaconNodeHttpClient, Timeouts};
use futures::future;
use futures::stream::{FuturesUnordered, StreamExt};
use sensitive_url::SensitiveUrl;
use serde::{Deserialize, Serialize, Serializer, ser::SerializeStruct};
use slot_clock::SlotClock;
use std::cmp::Ordering;
use std::fmt;
use std::fmt::Debug;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::time::{Duration, Instant};
use std::vec::Vec;
use strum::VariantNames;
use task_executor::TaskExecutor;
use tokio::{
    sync::{RwLock, broadcast, mpsc},
    time::sleep,
};
use tracing::{debug, error, warn};
use types::{ChainSpec, Config as ConfigSpec, EthSpec, Slot};
use validator_metrics::{ENDPOINT_ERRORS, ENDPOINT_REQUESTS, inc_counter_vec};

/// Message emitted when the VC detects the BN is using a different spec.
const UPDATE_REQUIRED_LOG_HINT: &str = "this VC or the remote BN may need updating";

/// The number of seconds *prior* to slot start that we will try and update the state of fallback
/// nodes.
///
/// Ideally this should be somewhere between 2/3rds through the slot and the end of it. If we set it
/// too early, we risk switching nodes between the time of publishing an attestation and publishing
/// an aggregate; this may result in a missed aggregation. If we set this time too late, we risk not
/// having the correct nodes up and running prior to the start of the slot.
const SLOT_LOOKAHEAD: Duration = Duration::from_secs(2);

/// If the beacon node slot_clock is within 1 slot, this is deemed acceptable. Otherwise the node
/// will be marked as CandidateError::TimeDiscrepancy.
const FUTURE_SLOT_TOLERANCE: Slot = Slot::new(1);

// Configuration for the Beacon Node fallback.
#[derive(Copy, Clone, Debug, Default, Serialize, Deserialize)]
pub struct Config {
    pub sync_tolerances: BeaconNodeSyncDistanceTiers,
}

/// Indicates a measurement of latency between the VC and a BN.
pub struct LatencyMeasurement {
    /// An identifier for the beacon node (e.g. the URL).
    pub beacon_node_id: String,
    /// The round-trip latency, if the BN responded successfully.
    pub latency: Option<Duration>,
}

/// Starts a service that will routinely try and update the status of the provided `beacon_nodes`.
///
/// See `SLOT_LOOKAHEAD` for information about when this should run.
pub fn start_fallback_updater_service<T: SlotClock + 'static, E: EthSpec>(
    executor: TaskExecutor,
    beacon_nodes: Arc<BeaconNodeFallback<T>>,
) -> Result<(), &'static str> {
    let Some(slot_clock) = beacon_nodes.slot_clock.clone() else {
        return Err("Cannot start fallback updater without slot clock");
    };

    let beacon_nodes_ref = beacon_nodes.clone();

    // the existence of head_monitor_send is overloaded with the predicate of
    // requirement of starting the head monitoring service or not.
    if beacon_nodes_ref.head_monitor_send.is_some() {
        let head_monitor_future = async move {
            loop {
                if let Err(error) =
                    poll_head_event_from_beacon_nodes::<E, T>(beacon_nodes_ref.clone()).await
                {
                    warn!(error, "Head service failed retrying starting next slot");

                    let sleep_time = beacon_nodes_ref
                        .slot_clock
                        .as_ref()
                        .and_then(|slot_clock| slot_clock.duration_to_next_slot())
                        .unwrap_or_else(|| beacon_nodes_ref.spec.get_slot_duration());
                    sleep(sleep_time).await
                }
            }
        };

        executor.spawn(head_monitor_future, "head_monitoring");
    }

    let beacon_nodes_ref = beacon_nodes.clone();

    if beacon_nodes_ref.payload_available_send.is_some()
        && let Some(gloas_fork_epoch) = beacon_nodes_ref.spec.gloas_fork_epoch
    {
        let gloas_fork_slot = gloas_fork_epoch.start_slot(E::slots_per_epoch());
        let slot_clock = slot_clock.clone();
        let pa_future = async move {
            while slot_clock
                .now()
                .is_none_or(|current_slot| current_slot < gloas_fork_slot)
            {
                let sleep_time = slot_clock
                    .duration_to_slot(gloas_fork_slot)
                    .unwrap_or_else(|| beacon_nodes_ref.spec.get_slot_duration());
                sleep(sleep_time).await;
            }
            loop {
                if let Err(error) =
                    poll_payload_available_event_from_beacon_nodes::<E, T>(beacon_nodes_ref.clone())
                        .await
                {
                    warn!(
                        error,
                        "payload_available service failed, retrying next slot"
                    );
                    let sleep_time = slot_clock
                        .duration_to_next_slot()
                        .unwrap_or_else(|| beacon_nodes_ref.spec.get_slot_duration());
                    sleep(sleep_time).await;
                }
            }
        };

        executor.spawn(pa_future, "payload_available_monitoring");
    }

    let future = async move {
        loop {
            beacon_nodes.update_all_candidates::<E>().await;

            let sleep_time = beacon_nodes
                .slot_clock
                .as_ref()
                .and_then(|slot_clock| {
                    let slot = slot_clock.now()?;
                    let till_next_slot = slot_clock.duration_to_slot(slot + 1)?;

                    till_next_slot.checked_sub(SLOT_LOOKAHEAD)
                })
                .unwrap_or_else(|| Duration::from_secs(1));

            sleep(sleep_time).await
        }
    };

    executor.spawn(future, "fallback");

    Ok(())
}

#[derive(Debug)]
pub enum Error<T> {
    /// We attempted to contact the node but it failed.
    RequestFailed(T),
    /// The beacon node with the requested index was not available.
    CandidateIndexUnknown(usize),
}

impl<T> Error<T> {
    pub fn request_failure(&self) -> Option<&T> {
        match self {
            Error::RequestFailed(e) => Some(e),
            Error::CandidateIndexUnknown(_) => None,
        }
    }
}

/// The list of errors encountered whilst attempting to perform a query.
pub struct Errors<T>(pub Vec<(String, Error<T>)>);

impl<T: Debug> fmt::Display for Errors<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if !self.0.is_empty() {
            write!(f, "Some endpoints failed, num_failed: {}", self.0.len())?;
        }
        for (i, (id, error)) in self.0.iter().enumerate() {
            let comma = if i + 1 < self.0.len() { "," } else { "" };

            write!(f, " {} => {:?}{}", id, error, comma)?;
        }
        Ok(())
    }
}

impl<T> Errors<T> {
    pub fn num_errors(&self) -> usize {
        self.0.len()
    }
}

type BroadcastFuture<Err> = Pin<Box<dyn Future<Output = Result<(), (String, Error<Err>)>> + Send>>;

/// In-flight broadcasts that still need to complete.
///
/// Dropping this value cancels the unfinished requests, so callers must [`Self::finish`] it.
#[must_use]
pub struct PendingBroadcast<Err> {
    remaining: FuturesUnordered<BroadcastFuture<Err>>,
}

impl<Err> PendingBroadcast<Err> {
    pub fn empty() -> Self {
        Self {
            remaining: FuturesUnordered::new(),
        }
    }

    pub fn is_empty(&self) -> bool {
        self.remaining.is_empty()
    }
}

impl<Err: Debug> PendingBroadcast<Err> {
    /// Wait for every remaining broadcast to finish, logging failures.
    pub async fn finish(self) {
        let mut remaining = self.remaining;
        while let Some(result) = remaining.next().await {
            if let Err((node, error)) = result {
                log_broadcast_failure(&node, &error);
            }
        }
    }
}

fn log_broadcast_failure<Err: Debug>(node: impl AsRef<str>, error: &Error<Err>) {
    let node = node.as_ref();
    warn!(
        node,
        error = ?error,
        "Broadcast to beacon node failed"
    );
}

/// Reasons why a candidate might not be ready.
#[derive(Debug, Clone, Copy, PartialEq, Deserialize, Serialize)]
pub enum CandidateError {
    PreGenesis,
    Uninitialized,
    Offline,
    Incompatible,
    TimeDiscrepancy,
}

impl std::fmt::Display for CandidateError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            CandidateError::PreGenesis => write!(f, "PreGenesis"),
            CandidateError::Uninitialized => write!(f, "Uninitialized"),
            CandidateError::Offline => write!(f, "Offline"),
            CandidateError::Incompatible => write!(f, "Incompatible"),
            CandidateError::TimeDiscrepancy => write!(f, "TimeDiscrepancy"),
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
pub struct CandidateInfo {
    pub index: usize,
    pub endpoint: String,
    pub health: Result<BeaconNodeHealth, CandidateError>,
}

impl Serialize for CandidateInfo {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        let mut state = serializer.serialize_struct("CandidateInfo", 2)?;

        state.serialize_field("index", &self.index)?;
        state.serialize_field("endpoint", &self.endpoint)?;

        // Serialize either the health or the error field based on the Result
        match &self.health {
            Ok(health) => {
                state.serialize_field("health", health)?;
            }
            Err(e) => {
                state.serialize_field("error", &e.to_string())?;
            }
        }

        state.end()
    }
}

/// Represents a `BeaconNodeHttpClient` inside a `BeaconNodeFallback` that may or may not be used
/// for a query.
#[derive(Clone, Debug)]
pub struct CandidateBeaconNode {
    pub index: usize,
    pub beacon_node: BeaconNodeHttpClient,
    pub health: Arc<RwLock<Result<BeaconNodeHealth, CandidateError>>>,
}

impl PartialEq for CandidateBeaconNode {
    fn eq(&self, other: &Self) -> bool {
        self.index == other.index && self.beacon_node == other.beacon_node
    }
}

impl Eq for CandidateBeaconNode {}

impl CandidateBeaconNode {
    /// Instantiate a new node.
    pub fn new(beacon_node: BeaconNodeHttpClient, index: usize) -> Self {
        Self {
            index,
            beacon_node,
            health: Arc::new(RwLock::new(Err(CandidateError::Uninitialized))),
        }
    }

    /// Returns the health of `self`.
    pub async fn health(&self) -> Result<BeaconNodeHealth, CandidateError> {
        *self.health.read().await
    }

    pub async fn refresh_health<E: EthSpec, T: SlotClock>(
        &self,
        distance_tiers: &BeaconNodeSyncDistanceTiers,
        slot_clock: Option<&T>,
        spec: &ChainSpec,
    ) -> Result<(), CandidateError> {
        if let Err(e) = self.is_compatible::<E>(spec).await {
            *self.health.write().await = Err(e);
            return Err(e);
        }

        if let Some(slot_clock) = slot_clock {
            match check_node_health(&self.beacon_node).await {
                Ok((head, is_optimistic, el_offline)) => {
                    let Some(slot_clock_head) = slot_clock.now() else {
                        let e = match slot_clock.is_prior_to_genesis() {
                            Some(true) => CandidateError::PreGenesis,
                            _ => CandidateError::Uninitialized,
                        };
                        *self.health.write().await = Err(e);
                        return Err(e);
                    };

                    if head > slot_clock_head + FUTURE_SLOT_TOLERANCE {
                        let e = CandidateError::TimeDiscrepancy;
                        *self.health.write().await = Err(e);
                        return Err(e);
                    }
                    let sync_distance = slot_clock_head.saturating_sub(head);

                    // Currently ExecutionEngineHealth is solely determined by online status.
                    let execution_status = if el_offline {
                        ExecutionEngineHealth::Unhealthy
                    } else {
                        ExecutionEngineHealth::Healthy
                    };

                    let optimistic_status = if is_optimistic {
                        IsOptimistic::Yes
                    } else {
                        IsOptimistic::No
                    };

                    let new_health = BeaconNodeHealth::from_status(
                        self.index,
                        sync_distance,
                        head,
                        optimistic_status,
                        execution_status,
                        distance_tiers,
                    );

                    *self.health.write().await = Ok(new_health);
                    Ok(())
                }
                Err(e) => {
                    // Set the health as `Err` which is sorted last in the list.
                    *self.health.write().await = Err(e);
                    Err(e)
                }
            }
        } else {
            // Slot clock will only be `None` at startup.
            let e = CandidateError::Uninitialized;
            *self.health.write().await = Err(e);
            Err(e)
        }
    }

    /// Checks if the node has the correct specification.
    async fn is_compatible<E: EthSpec>(&self, spec: &ChainSpec) -> Result<(), CandidateError> {
        let config = self
            .beacon_node
            .get_config_spec::<ConfigSpec>()
            .await
            .map_err(|e| {
                error!(
                    error = %e,
                    endpoint = %self.beacon_node,
                    "Unable to read spec from beacon node"
                );
                CandidateError::Offline
            })?
            .data;

        let beacon_node_spec = ChainSpec::from_config::<E>(&config).ok_or_else(|| {
            error!(
                endpoint = %self.beacon_node,
                "The minimal/mainnet spec type of the beacon node does not match the validator \
                client. See the --network command."

            );
            CandidateError::Incompatible
        })?;

        if beacon_node_spec.genesis_fork_version != spec.genesis_fork_version {
            error!(
                endpoint = %self.beacon_node,
                bn_genesis_fork = ?beacon_node_spec.genesis_fork_version,
                our_genesis_fork = ?spec.genesis_fork_version,
                "Beacon node is configured for a different network"
            );
            return Err(CandidateError::Incompatible);
        } else if beacon_node_spec.altair_fork_epoch != spec.altair_fork_epoch {
            warn!(
                endpoint = %self.beacon_node,
                endpoint_altair_fork_epoch = ?beacon_node_spec.altair_fork_epoch,
                hint = UPDATE_REQUIRED_LOG_HINT,
                "Beacon node has mismatched Altair fork epoch"
            );
        } else if beacon_node_spec.bellatrix_fork_epoch != spec.bellatrix_fork_epoch {
            warn!(
                endpoint = %self.beacon_node,
                endpoint_bellatrix_fork_epoch = ?beacon_node_spec.bellatrix_fork_epoch,
                hint = UPDATE_REQUIRED_LOG_HINT,
                "Beacon node has mismatched Bellatrix fork epoch"
            );
        } else if beacon_node_spec.capella_fork_epoch != spec.capella_fork_epoch {
            warn!(
                endpoint = %self.beacon_node,
                endpoint_capella_fork_epoch = ?beacon_node_spec.capella_fork_epoch,
                hint = UPDATE_REQUIRED_LOG_HINT,
                "Beacon node has mismatched Capella fork epoch"
            );
        } else if beacon_node_spec.deneb_fork_epoch != spec.deneb_fork_epoch {
            warn!(
                endpoint = %self.beacon_node,
                endpoint_deneb_fork_epoch = ?beacon_node_spec.deneb_fork_epoch,
                hint = UPDATE_REQUIRED_LOG_HINT,
                "Beacon node has mismatched Deneb fork epoch"
            );
        } else if beacon_node_spec.electra_fork_epoch != spec.electra_fork_epoch {
            warn!(
                endpoint = %self.beacon_node,
                endpoint_electra_fork_epoch = ?beacon_node_spec.electra_fork_epoch,
                hint = UPDATE_REQUIRED_LOG_HINT,
                "Beacon node has mismatched Electra fork epoch"
            );
        } else if beacon_node_spec.fulu_fork_epoch != spec.fulu_fork_epoch {
            warn!(
            endpoint = %self.beacon_node,
            endpoint_fulu_fork_epoch = ?beacon_node_spec.fulu_fork_epoch,
            hint = UPDATE_REQUIRED_LOG_HINT,
            "Beacon node has mismatched Fulu fork epoch"
            );
        } else if beacon_node_spec.gloas_fork_epoch != spec.gloas_fork_epoch {
            warn!(
            endpoint = %self.beacon_node,
            endpoint_gloas_fork_epoch = ?beacon_node_spec.gloas_fork_epoch,
            hint = UPDATE_REQUIRED_LOG_HINT,
            "Beacon node has mismatched Gloas fork epoch"
            );
        } else if beacon_node_spec.heze_fork_epoch != spec.heze_fork_epoch {
            warn!(
            endpoint = %self.beacon_node,
            endpoint_heze_fork_epoch = ?beacon_node_spec.heze_fork_epoch,
            hint = UPDATE_REQUIRED_LOG_HINT,
            "Beacon node has mismatched Heze fork epoch"
            );
        } else if beacon_node_spec.izar_fork_epoch != spec.izar_fork_epoch {
            warn!(
            endpoint = %self.beacon_node,
            endpoint_izar_fork_epoch = ?beacon_node_spec.izar_fork_epoch,
            hint = UPDATE_REQUIRED_LOG_HINT,
            "Beacon node has mismatched Izar fork epoch"
            );
        }

        Ok(())
    }
}

/// A collection of `CandidateBeaconNode` that can be used to perform requests with "fallback"
/// behaviour, where the failure of one candidate results in the next candidate receiving an
/// identical query.
#[derive(Clone, Debug)]
pub struct BeaconNodeFallback<T> {
    pub candidates: Arc<RwLock<Vec<CandidateBeaconNode>>>,
    distance_tiers: BeaconNodeSyncDistanceTiers,
    slot_clock: Option<T>,
    beacon_head_cache: Option<Arc<BeaconHeadCache>>,
    head_monitor_send: Option<broadcast::Sender<HeadEvent>>,
    payload_available_send: Option<Arc<mpsc::Sender<PayloadAvailableEvent>>>,
    broadcast_topics: Vec<ApiTopic>,
    spec: Arc<ChainSpec>,
}

impl<T: SlotClock> BeaconNodeFallback<T> {
    pub fn new(
        candidates: Vec<CandidateBeaconNode>,
        config: Config,
        broadcast_topics: Vec<ApiTopic>,
        spec: Arc<ChainSpec>,
    ) -> Self {
        let distance_tiers = config.sync_tolerances;
        Self {
            candidates: Arc::new(RwLock::new(candidates)),
            distance_tiers,
            slot_clock: None,
            beacon_head_cache: None,
            head_monitor_send: None,
            payload_available_send: None,
            broadcast_topics,
            spec,
        }
    }

    /// Used to update the slot clock post-instantiation.
    ///
    /// This is the result of a chicken-and-egg issue where `Self` needs a slot clock for some
    /// operations, but `Self` is required to obtain the slot clock since we need the genesis time
    /// from a beacon node.
    pub fn set_slot_clock(&mut self, slot_clock: T) {
        self.slot_clock = Some(slot_clock);
    }

    /// This the head monitor channel that streams events from all the beacon nodes that the
    /// validator client is connected in the `BeaconNodeFallback`. This also initializes the
    /// beacon_head_cache under the assumption the beacon_head_cache will always be needed when
    /// head_monitor_send is set.
    pub fn set_head_send(&mut self, head_monitor_send: broadcast::Sender<HeadEvent>) {
        self.head_monitor_send = Some(head_monitor_send);
        self.beacon_head_cache = Some(Arc::new(BeaconHeadCache::new()));
    }

    /// Subscribe to the stream of head events, if the head monitor is enabled.
    pub fn subscribe_to_head_events(&self) -> Option<broadcast::Receiver<HeadEvent>> {
        self.head_monitor_send
            .as_ref()
            .map(|sender| sender.subscribe())
    }

    /// This is the payload monitor channel that streams events from all the beacon nodes that the
    /// validator client is connected to in the `BeaconNodeFallback`.
    pub fn set_payload_available_send(
        &mut self,
        payload_available_send: Arc<mpsc::Sender<PayloadAvailableEvent>>,
    ) {
        self.payload_available_send = Some(payload_available_send);
    }

    /// The count of candidates, regardless of their state.
    pub async fn num_total(&self) -> usize {
        self.candidates.read().await.len()
    }

    /// The count of candidates that are online and compatible, but not necessarily synced.
    pub async fn num_available(&self) -> usize {
        let mut n = 0;
        for candidate in self.candidates.read().await.iter() {
            match candidate.health().await {
                Ok(_) | Err(CandidateError::Uninitialized) => n += 1,
                Err(_) => continue,
            }
        }
        n
    }

    // Returns all data required by the VC notifier.
    pub async fn get_notifier_info(&self) -> (Vec<CandidateInfo>, usize, usize) {
        let candidates = self.candidates.read().await;

        let mut candidate_info = Vec::with_capacity(candidates.len());
        let mut num_available = 0;
        let mut num_synced = 0;

        for candidate in candidates.iter() {
            let health = candidate.health().await;

            match health {
                Ok(health) => {
                    if self
                        .distance_tiers
                        .compute_distance_tier(health.health_tier.sync_distance)
                        == SyncDistanceTier::Synced
                    {
                        num_synced += 1;
                    }
                    num_available += 1;
                }
                Err(CandidateError::Uninitialized) => num_available += 1,
                Err(_) => (),
            }

            candidate_info.push(CandidateInfo {
                index: candidate.index,
                endpoint: candidate.beacon_node.to_string(),
                health,
            });
        }

        (candidate_info, num_available, num_synced)
    }

    /// Update the list of candidates with a new list.
    /// Returns `Ok(new_list)` if the update was successful.
    /// Returns `Err(some_err)` if the list is empty.
    pub async fn update_candidates_list(
        &self,
        new_list: Vec<SensitiveUrl>,
        use_long_timeouts: bool,
    ) -> Result<Vec<SensitiveUrl>, String> {
        if new_list.is_empty() {
            return Err("list cannot be empty".to_string());
        }

        let timeouts: Timeouts = if new_list.len() == 1 || use_long_timeouts {
            Timeouts::set_all(self.spec.get_slot_duration())
        } else {
            Timeouts::use_optimized_timeouts(self.spec.get_slot_duration())
        };

        let new_candidates: Vec<CandidateBeaconNode> = new_list
            .clone()
            .into_iter()
            .enumerate()
            .map(|(index, url)| {
                CandidateBeaconNode::new(BeaconNodeHttpClient::new(url, timeouts.clone()), index)
            })
            .collect();

        let mut candidates = self.candidates.write().await;
        *candidates = new_candidates;

        if let Some(cache) = &self.beacon_head_cache {
            cache.purge_cache().await;
        }

        Ok(new_list)
    }

    /// Loop through ALL candidates in `self.candidates` and update their sync status.
    ///
    /// It is possible for a node to return an unsynced status while continuing to serve
    /// low quality responses. To route around this it's best to poll all connected beacon nodes.
    /// A previous implementation of this function polled only the unavailable BNs.
    pub async fn update_all_candidates<E: EthSpec>(&self) {
        // Clone the vec, so we release the read lock immediately.
        // `candidate.health` is behind an Arc<RwLock>, so this would still allow us to mutate the values.
        let candidates = self.candidates.read().await.clone();
        let mut futures = Vec::with_capacity(candidates.len());
        let mut nodes = Vec::with_capacity(candidates.len());

        for candidate in candidates.iter() {
            futures.push(candidate.refresh_health::<E, T>(
                &self.distance_tiers,
                self.slot_clock.as_ref(),
                &self.spec,
            ));
            nodes.push(candidate.beacon_node.to_string());
        }

        // Run all updates concurrently.
        let future_results = future::join_all(futures).await;
        let results = future_results.iter().zip(nodes);

        for (result, node) in results {
            if let Err(e) = result {
                match e {
                    // Avoid spamming warns before genesis.
                    CandidateError::PreGenesis => {}
                    // Uninitialized *should* only occur during start-up before the
                    // slot clock has been initialized.
                    // Seeing this log in any other circumstance would indicate a serious bug.
                    CandidateError::Uninitialized => {
                        debug!(
                            error = ?e,
                            endpoint = %node,
                            "A connected beacon node is uninitialized"
                        );
                    }
                    _ => {
                        warn!(
                            error = ?e,
                            endpoint = %node,
                            "A connected beacon node errored during routine health check"
                        );
                    }
                }
            }
        }

        drop(candidates);

        let mut candidates = self.candidates.write().await;
        sort_nodes_by_health(&mut candidates).await;
    }

    /// Concurrently send a request to all candidates (regardless of
    /// offline/online) status and attempt to collect a rough reading on the
    /// latency between the VC and candidate.
    pub async fn measure_latency(&self) -> Vec<LatencyMeasurement> {
        let candidates = self.candidates.read().await;
        let futures: Vec<_> = candidates
            .clone()
            .into_iter()
            .map(|candidate| async move {
                let beacon_node_id = candidate.beacon_node.to_string();
                // The `node/version` endpoint is used since I imagine it would
                // require the least processing in the BN and therefore measure
                // the connection moreso than the BNs processing speed.
                //
                // I imagine all clients have the version string availble as a
                // pre-computed string.
                let response_instant = candidate
                    .beacon_node
                    .get_node_version()
                    .await
                    .ok()
                    .map(|_| Instant::now());
                (beacon_node_id, response_instant)
            })
            .collect();
        drop(candidates);

        let request_instant = Instant::now();

        // Send the request to all BNs at the same time. This might involve some
        // queueing on the sending host, however I hope it will avoid bias
        // caused by sending requests at different times.
        future::join_all(futures)
            .await
            .into_iter()
            .map(|(beacon_node_id, response_instant)| LatencyMeasurement {
                beacon_node_id,
                latency: response_instant
                    .and_then(|response| response.checked_duration_since(request_instant)),
            })
            .collect()
    }

    /// Run `func` against each candidate in `self`, returning immediately if a result is found.
    /// Otherwise, return all the errors encountered along the way.
    pub async fn first_success<F, O, Err, R>(&self, func: F) -> Result<O, Errors<Err>>
    where
        F: Fn(BeaconNodeHttpClient) -> R,
        R: Future<Output = Result<O, Err>>,
        Err: Debug,
    {
        let mut errors = vec![];

        // First pass: try `func` on all candidates. Candidate order has already been set in
        // `update_all_candidates`. This ensures the most suitable node is always tried first.
        let candidates = self.candidates.read().await;
        let mut futures = vec![];

        // Run `func` using a `candidate`, returning the value or capturing errors.
        for candidate in candidates.iter() {
            futures.push(Self::run_on_candidate(candidate.beacon_node.clone(), &func));
        }
        drop(candidates);

        for future in futures {
            match future.await {
                Ok(val) => return Ok(val),
                Err(e) => errors.push(e),
            }
        }

        // Second pass. No candidates returned successfully. Try again with the same order.
        // This will duplicate errors.
        let candidates = self.candidates.read().await;
        let mut futures = vec![];

        // Run `func` using a `candidate`, returning the value or capturing errors.
        for candidate in candidates.iter() {
            futures.push(Self::run_on_candidate(candidate.beacon_node.clone(), &func));
        }
        drop(candidates);

        for future in futures {
            match future.await {
                Ok(val) => return Ok(val),
                Err(e) => errors.push(e),
            }
        }

        // No candidates returned successfully.
        Err(Errors(errors))
    }

    /// Try `func` on a specific beacon node by index.
    ///
    /// Returns immediately if the preferred node succeeds, otherwise return an error.
    pub async fn run_on_candidate_index<F, O, Err, R>(
        &self,
        candidate_index: usize,
        func: F,
    ) -> Result<O, Error<Err>>
    where
        F: Fn(BeaconNodeHttpClient) -> R + Clone,
        R: Future<Output = Result<O, Err>>,
        Err: Debug,
    {
        // Find the requested beacon node or return an error.
        let candidates = self.candidates.read().await;
        let Some(candidate) = candidates.iter().find(|c| c.index == candidate_index) else {
            return Err(Error::CandidateIndexUnknown(candidate_index));
        };
        let candidate_node = candidate.beacon_node.clone();
        drop(candidates);

        Self::run_on_candidate(candidate_node, &func)
            .await
            .map_err(|(_, err)| err)
    }

    /// Run the future `func` on `candidate` while reporting metrics.
    async fn run_on_candidate<F, R, Err, O>(
        candidate: BeaconNodeHttpClient,
        func: F,
    ) -> Result<O, (String, Error<Err>)>
    where
        F: Fn(BeaconNodeHttpClient) -> R,
        R: Future<Output = Result<O, Err>>,
        Err: Debug,
    {
        inc_counter_vec(&ENDPOINT_REQUESTS, &[candidate.server().redacted()]);

        // There exists a race condition where `func` may be called when the candidate is
        // actually not ready. We deem this an acceptable inefficiency.
        match func(candidate.clone()).await {
            Ok(val) => Ok(val),
            Err(e) => {
                debug!(
                    node = %candidate,
                    error = ?e,
                    "Request to beacon node failed"
                );
                inc_counter_vec(&ENDPOINT_ERRORS, &[candidate.server().redacted()]);
                Err((candidate.to_string(), Error::RequestFailed(e)))
            }
        }
    }

    /// Run `func` against all candidates in `self`, collecting the result of `func` against each
    /// candidate.
    ///
    /// Note: This function returns `Ok(())` if `func` returned successfully on all beacon nodes.
    /// It returns a list of errors along with the beacon node id that failed for `func`.
    /// Since this ignores the actual result of `func`, this function should only be used for beacon
    /// node calls whose results we do not care about, only that they completed successfully.
    pub async fn broadcast<F, O, Err, R>(&self, func: F) -> Result<(), Errors<Err>>
    where
        F: Fn(BeaconNodeHttpClient) -> R,
        R: Future<Output = Result<O, Err>>,
        Err: Debug,
    {
        // Run `func` on all candidates.
        let candidates = self.candidates.read().await;
        let mut futures = vec![];

        // Run `func` using a `candidate`, returning the value or capturing errors.
        for candidate in candidates.iter() {
            futures.push(Self::run_on_candidate(candidate.beacon_node.clone(), &func));
        }
        drop(candidates);

        let results = future::join_all(futures).await;

        let errors: Vec<_> = results.into_iter().filter_map(|res| res.err()).collect();

        if !errors.is_empty() {
            Err(Errors(errors))
        } else {
            Ok(())
        }
    }

    /// Broadcast `func` to every candidate and return as soon as one candidate succeeds.
    ///
    /// Remaining requests are returned in [`PendingBroadcast`]. Callers must
    /// [`PendingBroadcast::finish`] that value so those requests are not cancelled.
    /// Returns [`Errors`] if every candidate fails.
    pub async fn broadcast_until_first_success<F, O, Err, R>(
        &self,
        func: F,
    ) -> Result<PendingBroadcast<Err>, Errors<Err>>
    where
        F: Fn(BeaconNodeHttpClient) -> R + Clone + Send + 'static,
        R: Future<Output = Result<O, Err>> + Send + 'static,
        O: Send + 'static,
        Err: Debug + Send + 'static,
    {
        let candidates = self.candidates.read().await;
        let mut remaining = FuturesUnordered::new();

        for candidate in candidates.iter() {
            let client = candidate.beacon_node.clone();
            let func = func.clone();
            remaining.push(Box::pin(async move {
                Self::run_on_candidate(client, func).await.map(|_| ())
            }) as BroadcastFuture<Err>);
        }
        drop(candidates);

        if remaining.is_empty() {
            return Ok(PendingBroadcast { remaining });
        }

        let mut errors = vec![];
        while let Some(result) = remaining.next().await {
            match result {
                Ok(()) => {
                    for (node, error) in &errors {
                        log_broadcast_failure(node, error);
                    }
                    return Ok(PendingBroadcast { remaining });
                }
                Err(e) => errors.push(e),
            }
        }

        Err(Errors(errors))
    }

    /// Call `func` on first beacon node that returns success or on all beacon nodes
    /// depending on the `topic` and configuration.
    pub async fn request<F, Err, R>(&self, topic: ApiTopic, func: F) -> Result<(), Errors<Err>>
    where
        F: Fn(BeaconNodeHttpClient) -> R,
        R: Future<Output = Result<(), Err>>,
        Err: Debug,
    {
        if self.broadcast_topics.contains(&topic) {
            self.broadcast(func).await
        } else {
            self.first_success(func).await?;
            Ok(())
        }
    }

    /// Like [`Self::request`], but returns as soon as one broadcast candidate succeeds.
    ///
    /// Remaining broadcasts are returned in [`PendingBroadcast`] and must be finished with
    /// [`PendingBroadcast::finish`]. If `topic` is not broadcast, this uses
    /// [`Self::first_success`] and returns an empty [`PendingBroadcast`].
    pub async fn request_until_first_success<F, O, Err, R>(
        &self,
        topic: ApiTopic,
        func: F,
    ) -> Result<PendingBroadcast<Err>, Errors<Err>>
    where
        F: Fn(BeaconNodeHttpClient) -> R + Clone + Send + 'static,
        R: Future<Output = Result<O, Err>> + Send + 'static,
        O: Send + 'static,
        Err: Debug + Send + 'static,
    {
        if self.broadcast_topics.contains(&topic) {
            self.broadcast_until_first_success(func).await
        } else {
            self.first_success(func).await?;
            Ok(PendingBroadcast::empty())
        }
    }
}

/// Helper functions to allow sorting candidate nodes by health.
async fn sort_nodes_by_health(nodes: &mut Vec<CandidateBeaconNode>) {
    // Fetch all health values.
    let health_results: Vec<Result<BeaconNodeHealth, CandidateError>> =
        future::join_all(nodes.iter().map(|node| node.health())).await;

    // Pair health results with their indices.
    let mut indices_with_health: Vec<(usize, Result<BeaconNodeHealth, CandidateError>)> =
        health_results.into_iter().enumerate().collect();

    // Sort indices based on their health.
    indices_with_health.sort_by(|a, b| match (&a.1, &b.1) {
        (Ok(health_a), Ok(health_b)) => health_a.cmp(health_b),
        (Err(_), Ok(_)) => Ordering::Greater,
        (Ok(_), Err(_)) => Ordering::Less,
        (Err(_), Err(_)) => Ordering::Equal,
    });

    // Reorder candidates based on the sorted indices.
    let sorted_nodes: Vec<CandidateBeaconNode> = indices_with_health
        .into_iter()
        .map(|(index, _)| nodes[index].clone())
        .collect();
    *nodes = sorted_nodes;
}

/// Serves as a cue for `BeaconNodeFallback` to tell which requests need to be broadcasted.
#[derive(Clone, Copy, Debug, PartialEq, Deserialize, Serialize, VariantNames, ValueEnum)]
#[strum(serialize_all = "kebab-case")]
pub enum ApiTopic {
    None,
    Attestations,
    Blocks,
    Subscriptions,
    SyncCommittee,
}

impl ApiTopic {
    pub fn all() -> Vec<ApiTopic> {
        use ApiTopic::*;
        vec![Attestations, Blocks, Subscriptions, SyncCommittee]
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::beacon_node_health::BeaconNodeHealthTier;
    use bls::Signature;
    use eth2::SensitiveUrl;
    use eth2::Timeouts;
    use eth2::types::PublishBlockRequest;
    use slot_clock::TestingSlotClock;
    use strum::VariantNames;
    use types::{BeaconBlock, BeaconBlockDeneb, ForkName, SignedBeaconBlock, Slot, Spec};
    use types::{EmptyBlock, SignedBeaconBlockDeneb, SignedBlindedBeaconBlock};
    use validator_test_rig::mock_beacon_node::MockBeaconNode;

    type E = Spec;

    #[test]
    fn api_topic_all() {
        let all = ApiTopic::all();
        // ignore NONE variant
        let mut variants = ApiTopic::VARIANTS.to_vec();
        variants.retain(|s| *s != "none");
        assert_eq!(all.len(), variants.len());
        assert!(
            variants
                .iter()
                .map(|topic| ApiTopic::from_str(topic, true).unwrap())
                .eq(all.into_iter())
        );
    }

    #[tokio::test]
    async fn check_candidate_order() {
        // These fields are irrelevant for sorting. They are set to arbitrary values.
        let head = Slot::new(99);
        let optimistic_status = IsOptimistic::No;
        let execution_status = ExecutionEngineHealth::Healthy;

        fn new_candidate(index: usize) -> CandidateBeaconNode {
            let beacon_node = BeaconNodeHttpClient::new(
                SensitiveUrl::parse(&format!("http://example_{index}.com")).unwrap(),
                Timeouts::set_all(Duration::from_secs(index as u64)),
            );
            CandidateBeaconNode::new(beacon_node, index)
        }

        let candidate_1 = new_candidate(1);
        let expected_candidate_1 = new_candidate(1);
        let candidate_2 = new_candidate(2);
        let expected_candidate_2 = new_candidate(2);
        let candidate_3 = new_candidate(3);
        let expected_candidate_3 = new_candidate(3);
        let candidate_4 = new_candidate(4);
        let expected_candidate_4 = new_candidate(4);
        let candidate_5 = new_candidate(5);
        let expected_candidate_5 = new_candidate(5);
        let candidate_6 = new_candidate(6);
        let expected_candidate_6 = new_candidate(6);

        let synced = SyncDistanceTier::Synced;
        let small = SyncDistanceTier::Small;

        // Despite `health_1` having a larger sync distance, it is inside the `synced` range which
        // does not tie-break on sync distance and so will tie-break on `user_index` instead.
        let health_1 = BeaconNodeHealth {
            user_index: 1,
            head,
            optimistic_status,
            execution_status,
            health_tier: BeaconNodeHealthTier::new(1, Slot::new(2), synced),
        };
        let health_2 = BeaconNodeHealth {
            user_index: 2,
            head,
            optimistic_status,
            execution_status,
            health_tier: BeaconNodeHealthTier::new(2, Slot::new(1), synced),
        };

        // `health_3` and `health_4` have the same health tier and sync distance so should
        // tie-break on `user_index`.
        let health_3 = BeaconNodeHealth {
            user_index: 3,
            head,
            optimistic_status,
            execution_status,
            health_tier: BeaconNodeHealthTier::new(3, Slot::new(9), small),
        };
        let health_4 = BeaconNodeHealth {
            user_index: 4,
            head,
            optimistic_status,
            execution_status,
            health_tier: BeaconNodeHealthTier::new(3, Slot::new(9), small),
        };

        // `health_5` has a smaller sync distance and is outside the `synced` range so should be
        // sorted first. Note the values of `user_index`.
        let health_5 = BeaconNodeHealth {
            user_index: 6,
            head,
            optimistic_status,
            execution_status,
            health_tier: BeaconNodeHealthTier::new(4, Slot::new(9), small),
        };
        let health_6 = BeaconNodeHealth {
            user_index: 5,
            head,
            optimistic_status,
            execution_status,
            health_tier: BeaconNodeHealthTier::new(4, Slot::new(10), small),
        };

        *candidate_1.health.write().await = Ok(health_1);
        *candidate_2.health.write().await = Ok(health_2);
        *candidate_3.health.write().await = Ok(health_3);
        *candidate_4.health.write().await = Ok(health_4);
        *candidate_5.health.write().await = Ok(health_5);
        *candidate_6.health.write().await = Ok(health_6);

        let mut candidates = vec![
            candidate_3,
            candidate_6,
            candidate_5,
            candidate_1,
            candidate_4,
            candidate_2,
        ];
        let expected_candidates = vec![
            expected_candidate_1,
            expected_candidate_2,
            expected_candidate_3,
            expected_candidate_4,
            expected_candidate_5,
            expected_candidate_6,
        ];

        sort_nodes_by_health(&mut candidates).await;

        assert_eq!(candidates, expected_candidates);
    }

    async fn new_mock_beacon_node(
        index: usize,
        spec: &ChainSpec,
    ) -> (MockBeaconNode<E>, CandidateBeaconNode) {
        let mut mock_beacon_node = MockBeaconNode::<E>::new().await;
        mock_beacon_node.mock_get_config_spec(spec);

        let beacon_node =
            CandidateBeaconNode::new(mock_beacon_node.beacon_api_client.clone(), index);

        (mock_beacon_node, beacon_node)
    }

    fn create_beacon_node_fallback(
        candidates: Vec<CandidateBeaconNode>,
        topics: Vec<ApiTopic>,
        spec: Arc<ChainSpec>,
    ) -> BeaconNodeFallback<TestingSlotClock> {
        let mut beacon_node_fallback =
            BeaconNodeFallback::new(candidates, Config::default(), topics, spec);

        beacon_node_fallback.set_slot_clock(TestingSlotClock::new(
            Slot::new(1),
            Duration::from_secs(0),
            Duration::from_secs(12),
        ));

        beacon_node_fallback
    }

    #[tokio::test]
    async fn update_all_candidates_should_update_sync_status() {
        let spec = Arc::new(E::default_spec());
        let (mut mock_beacon_node_1, beacon_node_1) = new_mock_beacon_node(0, &spec).await;
        let (mut mock_beacon_node_2, beacon_node_2) = new_mock_beacon_node(1, &spec).await;
        let (mut mock_beacon_node_3, beacon_node_3) = new_mock_beacon_node(2, &spec).await;

        let beacon_node_fallback = create_beacon_node_fallback(
            // Put this out of order to be sorted later
            vec![
                beacon_node_2.clone(),
                beacon_node_3.clone(),
                beacon_node_1.clone(),
            ],
            vec![],
            spec.clone(),
        );

        // BeaconNodeHealthTier 1
        mock_beacon_node_1.mock_get_node_syncing(eth2::types::SyncingData {
            is_syncing: false,
            is_optimistic: false,
            el_offline: false,
            head_slot: Slot::new(1),
            sync_distance: Slot::new(0),
        });
        // BeaconNodeHealthTier 3
        mock_beacon_node_2.mock_get_node_syncing(eth2::types::SyncingData {
            is_syncing: false,
            is_optimistic: false,
            el_offline: true,
            head_slot: Slot::new(1),
            sync_distance: Slot::new(0),
        });
        // BeaconNodeHealthTier 5
        mock_beacon_node_3.mock_get_node_syncing(eth2::types::SyncingData {
            is_syncing: false,
            is_optimistic: true,
            el_offline: false,
            head_slot: Slot::new(1),
            sync_distance: Slot::new(0),
        });

        beacon_node_fallback.update_all_candidates::<E>().await;

        let candidates = beacon_node_fallback.candidates.read().await;
        assert_eq!(
            vec![beacon_node_1, beacon_node_2, beacon_node_3],
            *candidates
        );
    }

    #[tokio::test]
    async fn broadcast_should_send_to_all_bns() {
        let spec = Arc::new(ForkName::Deneb.make_genesis_spec(E::default_spec()));
        let (mut mock_beacon_node_1, beacon_node_1) = new_mock_beacon_node(0, &spec).await;
        let (mut mock_beacon_node_2, beacon_node_2) = new_mock_beacon_node(1, &spec).await;

        let beacon_node_fallback = create_beacon_node_fallback(
            vec![beacon_node_1, beacon_node_2],
            vec![ApiTopic::Blocks],
            spec.clone(),
        );

        mock_beacon_node_1.mock_post_beacon_blinded_blocks_v2_ssz(Duration::from_secs(0));
        mock_beacon_node_2.mock_post_beacon_blinded_blocks_v2_ssz(Duration::from_secs(0));

        let signed_block = SignedBlindedBeaconBlock::<E>::Deneb(SignedBeaconBlockDeneb {
            message: BeaconBlockDeneb::empty(&spec),
            signature: Signature::empty(),
        });

        // trigger broadcast to `post_beacon_blinded_blocks_v2`
        let result = beacon_node_fallback
            .broadcast(|client| {
                let signed_block_cloned = signed_block.clone();
                async move {
                    client
                        .post_beacon_blinded_blocks_v2_ssz(&signed_block_cloned, None)
                        .await
                }
            })
            .await;

        assert!(result.is_ok());

        let received_blocks_from_bn_1 = mock_beacon_node_1.received_blinded_blocks.lock().unwrap();
        let received_blocks_from_bn_2 = mock_beacon_node_2.received_blinded_blocks.lock().unwrap();
        assert_eq!(received_blocks_from_bn_1.len(), 1);
        assert_eq!(received_blocks_from_bn_2.len(), 1);
    }

    #[tokio::test]
    async fn broadcast_until_first_success_returns_when_one_node_fails() {
        let spec = Arc::new(E::default_spec());
        let (mut mock_beacon_node_1, beacon_node_1) = new_mock_beacon_node(0, &spec).await;
        let (mut mock_beacon_node_2, beacon_node_2) = new_mock_beacon_node(1, &spec).await;

        let beacon_node_fallback =
            create_beacon_node_fallback(vec![beacon_node_1, beacon_node_2], vec![], spec);

        let mock_online = mock_beacon_node_1.mock_online_node();
        let mock_offline = mock_beacon_node_2.mock_offline_node();

        let result = beacon_node_fallback
            .broadcast_until_first_success(|client| async move { client.get_node_version().await })
            .await;

        let Ok(pending) = result else {
            panic!("one successful node should make the broadcast succeed");
        };
        pending.finish().await;

        mock_online.expect(1).assert();
        mock_offline.expect(1).assert();
    }

    #[tokio::test]
    async fn broadcast_until_first_success_does_not_wait_for_slow_node() {
        let spec = Arc::new(E::default_spec());
        let (mut mock_beacon_node_1, beacon_node_1) = new_mock_beacon_node(0, &spec).await;
        let (mut mock_beacon_node_2, beacon_node_2) = new_mock_beacon_node(1, &spec).await;

        let beacon_node_fallback = create_beacon_node_fallback(
            vec![beacon_node_1, beacon_node_2],
            vec![ApiTopic::Blocks],
            spec.clone(),
        );

        let fork_name = spec.fork_name_at_slot::<E>(Slot::new(0));
        mock_beacon_node_1.mock_post_beacon_blocks_v2_ssz(fork_name);
        mock_beacon_node_2
            .mock_post_beacon_blocks_v2_ssz_with_delay(fork_name, Duration::from_millis(400));

        let publish_request = PublishBlockRequest::<E>::Block(Arc::new(
            SignedBeaconBlock::from_block(BeaconBlock::empty(&spec), Signature::empty()),
        ));

        let result = beacon_node_fallback
            .broadcast_until_first_success({
                let publish_request = publish_request.clone();
                move |client| {
                    let publish_request = publish_request.clone();
                    async move {
                        client
                            .post_beacon_blocks_v2_ssz(&publish_request, None, None)
                            .await
                    }
                }
            })
            .await;

        let Ok(pending) = result else {
            panic!("the fast node should make the broadcast succeed");
        };
        assert_eq!(
            mock_beacon_node_1
                .received_full_blocks
                .lock()
                .unwrap()
                .len(),
            1
        );
        assert!(
            mock_beacon_node_2
                .received_full_blocks
                .lock()
                .unwrap()
                .is_empty(),
            "slow block post should still be in flight"
        );

        pending.finish().await;

        assert_eq!(
            mock_beacon_node_1
                .received_full_blocks
                .lock()
                .unwrap()
                .len(),
            1
        );
        assert_eq!(
            mock_beacon_node_2
                .received_full_blocks
                .lock()
                .unwrap()
                .len(),
            1
        );
    }

    #[tokio::test]
    async fn broadcast_until_first_success_errors_when_every_node_fails() {
        let spec = Arc::new(E::default_spec());
        let (mut mock_beacon_node_1, beacon_node_1) = new_mock_beacon_node(0, &spec).await;
        let (mut mock_beacon_node_2, beacon_node_2) = new_mock_beacon_node(1, &spec).await;

        let beacon_node_fallback =
            create_beacon_node_fallback(vec![beacon_node_1, beacon_node_2], vec![], spec);

        let _mock_offline_1 = mock_beacon_node_1.mock_offline_node();
        let _mock_offline_2 = mock_beacon_node_2.mock_offline_node();

        let result = beacon_node_fallback
            .broadcast_until_first_success(|client| async move { client.get_node_version().await })
            .await;

        assert!(result.is_err());
    }

    #[tokio::test]
    async fn request_until_first_success_uses_first_success_when_not_broadcasting() {
        let spec = Arc::new(E::default_spec());
        let (mut mock_beacon_node_1, beacon_node_1) = new_mock_beacon_node(0, &spec).await;
        let (mut mock_beacon_node_2, beacon_node_2) = new_mock_beacon_node(1, &spec).await;

        let beacon_node_fallback =
            create_beacon_node_fallback(vec![beacon_node_1, beacon_node_2], vec![], spec);

        let mock_offline = mock_beacon_node_1.mock_offline_node();
        let mock_online = mock_beacon_node_2.mock_online_node();

        let result = beacon_node_fallback
            .request_until_first_success(ApiTopic::Blocks, |client| async move {
                client.get_node_version().await
            })
            .await;

        let Ok(pending) = result else {
            panic!("the second node should make first_success succeed");
        };
        assert!(
            pending.is_empty(),
            "first_success should not leave remaining broadcasts"
        );
        pending.finish().await;

        mock_offline.expect(1).assert();
        mock_online.expect(1).assert();
    }

    #[tokio::test]
    async fn first_success_should_try_nodes_in_order() {
        let spec = Arc::new(E::default_spec());
        let (mut mock_beacon_node_1, beacon_node_1) = new_mock_beacon_node(0, &spec).await;
        let (mut mock_beacon_node_2, beacon_node_2) = new_mock_beacon_node(1, &spec).await;
        let (mut mock_beacon_node_3, beacon_node_3) = new_mock_beacon_node(2, &spec).await;

        let beacon_node_fallback = create_beacon_node_fallback(
            vec![beacon_node_1, beacon_node_2, beacon_node_3],
            vec![],
            spec.clone(),
        );

        let mock1 = mock_beacon_node_1.mock_offline_node();
        let mock2 = mock_beacon_node_2.mock_offline_node();
        let mock3 = mock_beacon_node_3.mock_online_node();

        let result_success = beacon_node_fallback
            .first_success(|client| async move { client.get_node_version().await })
            .await;

        // mock3 expects to be called once since it is online in the first pass
        mock3.expect(1).assert();
        assert!(result_success.is_ok());

        // make all beacon node offline and the result should error
        let _mock3 = mock_beacon_node_3.mock_offline_node();

        let result_failure = beacon_node_fallback
            .first_success(|client| async move { client.get_node_version().await })
            .await;

        assert!(result_failure.is_err());

        // Both mock1 and mock2 should be called 3 times:
        // - the first time is for the result_success case,
        // - the second time is when it calls all 3 mock beacon nodes and all fails in the first pass,
        // - which gives the third call because the function gives a second pass if no candidates succeeded in the first pass
        mock1.expect(3).assert();
        mock2.expect(3).assert();
    }

    #[tokio::test]
    async fn run_on_candidate_index_success() {
        let spec = Arc::new(E::default_spec());
        let (mut mock_beacon_node_1, beacon_node_1) = new_mock_beacon_node(0, &spec).await;
        let (mut mock_beacon_node_2, beacon_node_2) = new_mock_beacon_node(1, &spec).await;
        let (mut mock_beacon_node_3, beacon_node_3) = new_mock_beacon_node(2, &spec).await;

        let beacon_node_fallback = create_beacon_node_fallback(
            vec![beacon_node_1, beacon_node_2, beacon_node_3],
            vec![],
            spec.clone(),
        );

        let mock1 = mock_beacon_node_1.mock_offline_node();
        let _mock2 = mock_beacon_node_2.mock_online_node();
        let mock3 = mock_beacon_node_3.mock_online_node();

        // Request with preferred_index=1 (beacon_node_2)
        let result = beacon_node_fallback
            .run_on_candidate_index(1, |client| async move { client.get_node_version().await })
            .await;

        // Should succeed since beacon_node_2 is online
        assert!(result.is_ok());

        // mock1 should not be called since preferred node succeeds
        mock1.expect(0).assert();
        mock3.expect(0).assert();
    }

    #[tokio::test]
    async fn run_on_candidate_index_error() {
        let spec = Arc::new(E::default_spec());
        let (mut mock_beacon_node_1, beacon_node_1) = new_mock_beacon_node(0, &spec).await;
        let (mut mock_beacon_node_2, beacon_node_2) = new_mock_beacon_node(1, &spec).await;
        let (mut mock_beacon_node_3, beacon_node_3) = new_mock_beacon_node(2, &spec).await;

        let beacon_node_fallback = create_beacon_node_fallback(
            vec![beacon_node_1, beacon_node_2, beacon_node_3],
            vec![],
            spec.clone(),
        );

        let _mock1 = mock_beacon_node_1.mock_online_node();
        let _mock2 = mock_beacon_node_2.mock_offline_node();
        let _mock3 = mock_beacon_node_3.mock_offline_node();

        // Request with preferred_index=1 (beacon_node_2), but it's offline
        let result = beacon_node_fallback
            .run_on_candidate_index(1, |client| async move { client.get_node_version().await })
            .await;

        // Should fail.
        assert!(result.is_err());
    }
}
