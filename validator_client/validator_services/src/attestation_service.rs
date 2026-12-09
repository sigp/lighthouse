use crate::duties_service::{DutiesService, DutyAndProof};
use crate::pq_duty::{PqDuty, terminal_reason};
use beacon_node_fallback::{
    ApiTopic, BeaconNodeFallback,
    beacon_head_monitor::{HeadEvent, head_event_or_deadline},
};
use futures::StreamExt;
use logging::crit;
use slot_clock::SlotClock;
use std::collections::HashMap;
use std::ops::Deref;
use std::sync::Arc;
use task_executor::TaskExecutor;
use tokio::sync::{Mutex, broadcast};
use tokio::time::{Duration, Instant, sleep, sleep_until};
use tracing::{Instrument, debug, error, info, info_span, instrument, warn};
use tree_hash::TreeHash;
use types::{AttestationData, ChainSpec, CommitteeIndex, EthSpec, Hash256, Slot};
use validator_store::{
    AggregateAuthorization, AggregateToSign, AttestationToSign, DutyValidity, ValidatorStore,
};

fn aggregate_delay(to_next_slot: Duration, slot_duration: Duration, due: Duration) -> Duration {
    to_next_slot
        .saturating_add(due)
        .saturating_sub(slot_duration)
}

fn valid_pq_aggregator_position(position: Option<u64>) -> bool {
    position.is_some_and(|position| position < types::consts::pq::AGGREGATORS_PER_COMMITTEE)
}

/// Builds an `AttestationService`.
#[derive(Default)]
pub struct AttestationServiceBuilder<S: ValidatorStore, T: SlotClock + 'static> {
    duties_service: Option<Arc<DutiesService<S, T>>>,
    validator_store: Option<Arc<S>>,
    slot_clock: Option<T>,
    beacon_nodes: Option<Arc<BeaconNodeFallback<T>>>,
    executor: Option<TaskExecutor>,
    chain_spec: Option<Arc<ChainSpec>>,
    head_monitor_rx: Option<broadcast::Receiver<HeadEvent>>,
    disable: bool,
}

impl<S: ValidatorStore + 'static, T: SlotClock + 'static> AttestationServiceBuilder<S, T> {
    pub fn new() -> Self {
        Self {
            duties_service: None,
            validator_store: None,
            slot_clock: None,
            beacon_nodes: None,
            executor: None,
            chain_spec: None,
            head_monitor_rx: None,
            disable: false,
        }
    }

    pub fn duties_service(mut self, service: Arc<DutiesService<S, T>>) -> Self {
        self.duties_service = Some(service);
        self
    }

    pub fn validator_store(mut self, store: Arc<S>) -> Self {
        self.validator_store = Some(store);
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

    pub fn chain_spec(mut self, chain_spec: Arc<ChainSpec>) -> Self {
        self.chain_spec = Some(chain_spec);
        self
    }

    pub fn disable(mut self, disable: bool) -> Self {
        self.disable = disable;
        self
    }

    pub fn head_monitor_rx(
        mut self,
        head_monitor_rx: Option<broadcast::Receiver<HeadEvent>>,
    ) -> Self {
        self.head_monitor_rx = head_monitor_rx;
        self
    }
    pub fn build(self) -> Result<AttestationService<S, T>, String> {
        Ok(AttestationService {
            inner: Arc::new(Inner {
                duties_service: self
                    .duties_service
                    .ok_or("Cannot build AttestationService without duties_service")?,
                validator_store: self
                    .validator_store
                    .ok_or("Cannot build AttestationService without validator_store")?,
                slot_clock: self
                    .slot_clock
                    .ok_or("Cannot build AttestationService without slot_clock")?,
                beacon_nodes: self
                    .beacon_nodes
                    .ok_or("Cannot build AttestationService without beacon_nodes")?,
                executor: self
                    .executor
                    .ok_or("Cannot build AttestationService without executor")?,
                chain_spec: self
                    .chain_spec
                    .ok_or("Cannot build AttestationService without chain_spec")?,
                head_monitor_rx: Mutex::new(self.head_monitor_rx),
                disable: self.disable,
                latest_attested_slot: Mutex::new(Slot::default()),
            }),
        })
    }
}

/// Helper to minimise `Arc` usage.
pub struct Inner<S, T> {
    duties_service: Arc<DutiesService<S, T>>,
    validator_store: Arc<S>,
    slot_clock: T,
    beacon_nodes: Arc<BeaconNodeFallback<T>>,
    executor: TaskExecutor,
    chain_spec: Arc<ChainSpec>,
    head_monitor_rx: Mutex<Option<broadcast::Receiver<HeadEvent>>>,
    disable: bool,
    latest_attested_slot: Mutex<Slot>,
}

/// Attempts to produce attestations for all known validators at the fork-aware attestation
/// deadline or when a head event is received from the BNs.
///
/// If any validators are on the same committee, a single attestation will be downloaded and
/// returned to the beacon node. This attestation will have a signature from each of the
/// validators.
pub struct AttestationService<S, T> {
    inner: Arc<Inner<S, T>>,
}

impl<S, T> Clone for AttestationService<S, T> {
    fn clone(&self) -> Self {
        Self {
            inner: self.inner.clone(),
        }
    }
}

impl<S, T> Deref for AttestationService<S, T> {
    type Target = Inner<S, T>;

    fn deref(&self) -> &Self::Target {
        self.inner.deref()
    }
}

fn attestation_deadline<E: EthSpec>(
    slot_clock: &impl SlotClock,
    chain_spec: &ChainSpec,
    now: Duration,
) -> (Slot, Option<Duration>) {
    let attestation_slot = slot_clock
        .slot_of(now)
        .map_or_else(|| slot_clock.genesis_slot(), |slot| slot + 1);
    let duration_to_attestation_deadline = slot_clock
        .start_of(attestation_slot)
        .and_then(|slot_start| {
            slot_start.checked_add(chain_spec.get_attestation_due::<E>(attestation_slot))
        })
        .and_then(|deadline| deadline.checked_sub(now));
    (attestation_slot, duration_to_attestation_deadline)
}

impl<S: ValidatorStore + 'static, T: SlotClock + 'static> AttestationService<S, T> {
    /// Starts the service which periodically produces attestations.
    pub fn start_update_service(self, spec: &ChainSpec) -> Result<(), String> {
        if self.disable {
            info!("Attestation service disabled");
            return Ok(());
        }

        let slot_duration = spec.get_slot_duration();
        let duration_to_next_slot = self
            .slot_clock
            .duration_to_next_slot()
            .ok_or("Unable to determine duration to next slot")?;

        info!(
            next_update_millis = duration_to_next_slot.as_millis(),
            "Attestation production service started"
        );

        let executor = self.executor.clone();

        let interval_fut = async move {
            let mut head_monitor_rx = self.head_monitor_rx.lock().await.take();
            loop {
                let Some(now) = self.slot_clock.now_duration() else {
                    error!("Failed to read slot clock");
                    sleep(slot_duration).await;
                    continue;
                };
                let (attestation_slot, duration_to_attestation_deadline) =
                    attestation_deadline::<S::E>(&self.slot_clock, &self.chain_spec, now);
                let Some(duration_to_attestation_deadline) = duration_to_attestation_deadline
                else {
                    error!(%attestation_slot, "Failed to determine attestation deadline");
                    sleep(slot_duration).await;
                    continue;
                };

                let beacon_node_data = head_event_or_deadline(
                    &mut head_monitor_rx,
                    &self.slot_clock,
                    duration_to_attestation_deadline,
                )
                .await
                .map(|event| (event.beacon_node_index, event.beacon_block_root));

                let Some(current_slot) = self.slot_clock.now() else {
                    error!("Failed to read slot clock after trigger");
                    continue;
                };

                let mut last_slot = self.latest_attested_slot.lock().await;

                if current_slot <= *last_slot {
                    debug!(%current_slot, "Attestation already initiated for the slot");
                    continue;
                }

                match self.spawn_attestation_tasks(beacon_node_data).await {
                    Ok(_) => {
                        *last_slot = current_slot;
                    }
                    Err(e) => {
                        crit!(error = e, "Failed to spawn attestation tasks");
                    }
                }
            }
        };

        executor.spawn(interval_fut, "attestation_service");
        Ok(())
    }

    /// Spawn only one new task for attestation post-Electra
    /// For each required aggregates, spawn a new task that downloads, signs and uploads the
    /// aggregates to the beacon node.
    async fn spawn_attestation_tasks(
        &self,
        beacon_node_data: Option<(usize, Hash256)>,
    ) -> Result<(), String> {
        let slot = self.slot_clock.now().ok_or("Failed to read slot clock")?;

        let freshness = PqDuty::new(
            self.chain_spec.fork_name_at_slot::<S::E>(slot) == types::ForkName::Pq,
            DutyValidity::CurrentSlot(slot),
            &self.slot_clock,
            "attestation",
        );
        let freshness = &freshness;
        freshness
            .check(&self.slot_clock)
            .map_err(|error| format!("{error:?}"))?;

        // Create and publish an `Attestation` for all validators only once
        // as the committee_index is not included in AttestationData post-Electra
        let attestation_duties: Vec<_> = self.duties_service.attesters(slot).into_iter().collect();

        // Return early if there is no attestation duties
        if attestation_duties.is_empty() {
            return Ok(());
        }

        debug!(
            %slot,
            from_head_monitor = beacon_node_data.is_some(),
            "Starting attestation production"
        );

        let attestation_service = self.clone();

        let mut attestation_data_from_head_event = None;

        if let Some((beacon_node_index, expected_block_root)) = beacon_node_data {
            match attestation_service
                .beacon_nodes
                .run_on_candidate_index(beacon_node_index, |beacon_node| async move {
                    freshness
                        .check(&self.slot_clock)
                        .map_err(|error| format!("{error:?}"))?;
                    let _timer = validator_metrics::start_timer_vec(
                        &validator_metrics::ATTESTATION_SERVICE_TIMES,
                        &[validator_metrics::ATTESTATIONS_HTTP_GET],
                    );
                    let data = beacon_node
                        .get_validator_attestation_data(slot, 0)
                        .await
                        .map_err(|e| format!("Failed to produce attestation data: {:?}", e))?
                        .data;

                    if data.beacon_block_root != expected_block_root {
                        return Err(format!(
                            "Attestation block root mismatch: expected {:?}, got {:?}",
                            expected_block_root, data.beacon_block_root
                        ));
                    }
                    Ok(data)
                })
                .await
            {
                Ok(data) => attestation_data_from_head_event = Some(data),
                Err(error) => {
                    warn!(?error, "Failed to attest based on head event");
                }
            }
        }

        // If the beacon node that sent us the head failed to attest, wait until the attestation
        // deadline then try all BNs.
        let attestation_data = if let Some(attestation_data) = attestation_data_from_head_event {
            attestation_data
        } else {
            let duration_to_deadline = self
                .slot_clock
                .duration_to_slot(slot + 1)
                .and_then(|duration_to_next_slot| {
                    duration_to_next_slot
                        .checked_add(self.chain_spec.get_attestation_due::<S::E>(slot))
                })
                .map(|next_slot_deadline| {
                    next_slot_deadline.saturating_sub(self.chain_spec.get_slot_duration())
                })
                .unwrap_or(Duration::from_secs(0));
            sleep(duration_to_deadline).await;

            attestation_service
                .beacon_nodes
                .first_success(|beacon_node| async move {
                    freshness
                        .check(&self.slot_clock)
                        .map_err(|error| format!("{error:?}"))?;
                    let _timer = validator_metrics::start_timer_vec(
                        &validator_metrics::ATTESTATION_SERVICE_TIMES,
                        &[validator_metrics::ATTESTATIONS_HTTP_GET],
                    );
                    let data = beacon_node
                        .get_validator_attestation_data(slot, 0)
                        .await
                        .map_err(|e| format!("Failed to produce attestation data: {:?}", e))?
                        .data;
                    Ok::<AttestationData, String>(data)
                })
                .await
                .map_err(|e| e.to_string())?
        };

        freshness
            .check(&self.slot_clock)
            .map_err(|error| format!("{error:?}"))?;

        // PQ aggregate timers must not wait for the last local validator to finish signing.
        // The data is already known; proving is scheduled independently by the beacon node.
        let pq_aggregate_data = (self.chain_spec.fork_name_at_slot::<S::E>(slot)
            == types::ForkName::Pq)
            .then(|| attestation_data.clone());

        // Sign and publish attestations.
        let publication_handle = self
            .inner
            .executor
            .spawn_handle(
                async move {
                    attestation_service
                        .sign_and_publish_attestations(
                            slot,
                            &attestation_duties,
                            attestation_data.clone(),
                        )
                        .await
                        .map_err(|e| {
                            crit!(
                                error = e,
                                slot = slot.as_u64(),
                                "Error during attestation routine"
                            );
                            e
                        })?;
                    Ok::<AttestationData, String>(attestation_data)
                },
                "unaggregated attestation publication",
            )
            .ok_or("Failed to spawn attestation data task")?;

        // If a validator needs to publish an aggregate attestation, trigger it at the
        // fork-appropriate aggregate due time.
        let duration_to_next_slot = self
            .slot_clock
            .duration_to_slot(slot + 1)
            .ok_or("Unable to determine duration to next slot")?;
        let aggregate_clock_instant = Instant::now();
        let aggregate_production_instant = aggregate_clock_instant
            .checked_add(aggregate_delay(
                duration_to_next_slot,
                self.chain_spec.get_slot_duration(),
                self.chain_spec.get_aggregate_attestation_due::<S::E>(slot),
            ))
            .ok_or("Aggregate timer overflow")?;

        let aggregate_duties_by_committee_index: HashMap<
            (CommitteeIndex, u64, Option<u64>),
            Vec<DutyAndProof>,
        > = self
            .duties_service
            .attesters(slot)
            .into_iter()
            .filter(DutyAndProof::is_aggregator)
            .filter(|duty| {
                if pq_aggregate_data.is_some()
                    && !valid_pq_aggregator_position(duty.duty.aggregator_position)
                {
                    error!(slot = slot.as_u64(), validator_index = duty.duty.validator_index,
                            position = ?duty.duty.aggregator_position,
                            "Beacon node returned missing or invalid PQ aggregator position");
                    false
                } else {
                    true
                }
            })
            .fold(HashMap::new(), |mut map, duty_and_proof| {
                map.entry((
                    duty_and_proof.duty.committee_index,
                    duty_and_proof.duty.aggregator_position.unwrap_or(0),
                    pq_aggregate_data
                        .is_some()
                        .then_some(duty_and_proof.duty.validator_index),
                ))
                .or_default()
                .push(duty_and_proof);
                map
            });

        // Schedule PQ aggregation independently; legacy forks await attestation publication.
        let attestation_service_clone = self.clone();
        let executor = self.inner.executor.clone();
        self.inner.executor.spawn(
            async move {
                // Legacy paths require successful publication before attempting aggregation.
                let attestation_data = if let Some(data) = pq_aggregate_data {
                    // Dropping a Tokio JoinHandle detaches the already-running publication
                    // task. Its own error path logs signing/publication failures.
                    data
                } else {
                    match publication_handle.await {
                        Ok(Some(Ok(data))) => data,
                        Ok(Some(Err(err))) => {
                            error!(?err, "Attestation production failed");
                            return;
                        }
                        Ok(None) | Err(_) => {
                            info!("Aborting attestation production due to shutdown");
                            return;
                        }
                    }
                };

                // For each committee index for this slot:
                // Create and publish `SignedAggregateAndProof` for all aggregating validators.
                aggregate_duties_by_committee_index.into_iter().for_each(
                    |((committee_index, position, _), validator_duties)| {
                        let attestation_service = attestation_service_clone.clone();
                        let attestation_data = attestation_data.clone();
                        let production_instant = if attestation_service
                            .chain_spec
                            .fork_name_at_slot::<S::E>(slot)
                            == types::ForkName::Pq
                        {
                            let delay = aggregate_delay(
                                duration_to_next_slot,
                                attestation_service.chain_spec.get_slot_duration(),
                                attestation_service.chain_spec.get_pq_aggregate_due(position),
                            );
                            let Some(instant) = aggregate_clock_instant.checked_add(delay) else {
                                error!(%slot, committee_index, position, "PQ aggregate timer overflow");
                                return;
                            };
                            instant
                        } else {
                            aggregate_production_instant
                        };
                        executor.spawn_ignoring_error(
                            attestation_service.handle_aggregates(
                                slot,
                                committee_index,
                                validator_duties,
                                production_instant,
                                attestation_data,
                            ),
                            "aggregate publish",
                        );
                    },
                )
            },
            "attestation and aggregate publish",
        );

        // Schedule pruning of the slashing protection database once all unaggregated
        // attestations have (hopefully) been signed, i.e. at the same time as aggregate
        // production.
        self.spawn_slashing_protection_pruning_task(slot, aggregate_production_instant);

        Ok(())
    }

    #[instrument(
        name = "lh_handle_aggregates",
        skip_all,
        fields(%slot, %committee_index)
    )]
    async fn handle_aggregates(
        self,
        slot: Slot,
        committee_index: CommitteeIndex,
        validator_duties: Vec<DutyAndProof>,
        aggregate_production_instant: Instant,
        attestation_data: AttestationData,
    ) -> Result<(), ()> {
        // There's not need to produce `SignedAggregateAndProof` if we do not have
        // any validators for the given `slot` and `committee_index`.
        if validator_duties.is_empty() {
            return Ok(());
        }

        // Wait until the `aggregation_production_instant` (2/3rds
        // of the way though the slot). As verified in the
        // `delay_triggers_when_in_the_past` test, this code will still run
        // even if the instant has already elapsed.
        sleep_until(aggregate_production_instant).await;

        // Start the metrics timer *after* we've done the delay.
        let _aggregates_timer = validator_metrics::start_timer_vec(
            &validator_metrics::ATTESTATION_SERVICE_TIMES,
            &[validator_metrics::AGGREGATES],
        );

        // Download, sign and publish a `SignedAggregateAndProof` for each
        // validator that is elected to aggregate for this `slot` and
        // `committee_index`.
        self.produce_and_publish_aggregates(&attestation_data, committee_index, &validator_duties)
            .await
            .map_err(move |e| {
                if pq_measurement::global().is_some() {
                    for duty in &validator_duties {
                        if let Some(position) = duty.duty.aggregator_position {
                            pq_measurement::duty::complete(
                                &pq_measurement::duty::committee_key(
                                    slot.as_u64(),
                                    committee_index,
                                    position,
                                ),
                                "failed",
                                "other",
                                None,
                            );
                        }
                    }
                }
                crit!(
                    error = format!("{:?}", e),
                    committee_index,
                    slot = slot.as_u64(),
                    "Error during aggregate attestation routine"
                );
            })?;

        Ok(())
    }

    /// Performs the main steps of the attesting process: signing and publishing to the BN.
    ///
    /// https://github.com/ethereum/consensus-specs/blob/master/specs/phase0/validator.md#attesting
    ///
    /// ## Detail
    ///
    /// The given `validator_duties` should already be filtered to only contain those that match
    /// `slot`. Critical errors will be logged if this is not the case.
    #[instrument(name = "lh_sign_and_publish_attestations", skip_all, fields(%slot, %attestation_data.beacon_block_root))]
    async fn sign_and_publish_attestations(
        &self,
        slot: Slot,
        validator_duties: &[DutyAndProof],
        attestation_data: AttestationData,
    ) -> Result<(), String> {
        let freshness = PqDuty::new(
            self.chain_spec.fork_name_at_slot::<S::E>(slot) == types::ForkName::Pq,
            DutyValidity::CurrentSlot(slot),
            &self.slot_clock,
            "attestation",
        );
        let freshness = &freshness;
        freshness
            .check(&self.slot_clock)
            .map_err(|error| format!("{error:?}"))?;
        let _attestations_timer = validator_metrics::start_timer_vec(
            &validator_metrics::ATTESTATION_SERVICE_TIMES,
            &[validator_metrics::ATTESTATIONS],
        );

        let current_epoch = self
            .slot_clock
            .now()
            .ok_or("Unable to determine current slot from clock")?
            .epoch(S::E::slots_per_epoch());

        // Make sure the target epoch is not higher than the current epoch to avoid potential attacks.
        if attestation_data.target.epoch > current_epoch {
            return Err(format!(
                "Attestation target epoch {} is higher than current epoch {}",
                attestation_data.target.epoch, current_epoch
            ));
        }

        // Create attestations for each validator duty.
        let mut attestations_to_sign = Vec::with_capacity(validator_duties.len());

        for duty_and_proof in validator_duties {
            let duty = &duty_and_proof.duty;

            // Ensure that the attestation matches the duties.
            if !duty.match_attestation_data::<S::E>(&attestation_data, &self.chain_spec) {
                crit!(
                    validator = ?duty.pubkey,
                    duty_slot = %duty.slot,
                    attestation_slot = %attestation_data.slot,
                    duty_index = duty.committee_index,
                    attestation_index = attestation_data.index,
                    "Inconsistent validator duties during signing"
                );
                continue;
            }

            attestations_to_sign.push(AttestationToSign {
                attester_index: duty.validator_index,
                pubkey: duty.pubkey,
                committee_index: duty.committee_index,
                data: attestation_data.clone(),
            });
        }

        if attestations_to_sign.is_empty() {
            warn!("No valid attestations to sign");
            return Ok(());
        }

        freshness
            .check(&self.slot_clock)
            .map_err(|error| format!("{error:?}"))?;
        let attestation_stream = self.validator_store.sign_attestations(attestations_to_sign);
        tokio::pin!(attestation_stream);

        let fork_name = self
            .chain_spec
            .fork_name_at_slot::<S::E>(attestation_data.slot);

        // Publish each batch as it arrives from the stream.
        let mut received_non_empty_batch = false;
        while let Some(result) = freshness
            .wait(&self.slot_clock, attestation_stream.next())
            .await
            .map_err(|error| format!("{error:?}"))?
        {
            match result {
                Ok(batch) if !batch.is_empty() => {
                    received_non_empty_batch = true;

                    let single_attestations = &batch;
                    let validator_indices = single_attestations
                        .iter()
                        .map(|att| att.attester_index())
                        .collect::<Vec<_>>();
                    let published_count = single_attestations.len();

                    // Post the attestations to the BN.
                    match self
                        .beacon_nodes
                        .request(ApiTopic::Attestations, |beacon_node| async move {
                            freshness
                                .check(&self.slot_clock)
                                .map_err(|error| format!("{error:?}"))?;
                            let _timer = validator_metrics::start_timer_vec(
                                &validator_metrics::ATTESTATION_SERVICE_TIMES,
                                &[validator_metrics::ATTESTATIONS_HTTP_POST],
                            );

                            beacon_node
                                .post_beacon_pool_attestations_v2::<S::E>(
                                    single_attestations.clone(),
                                    fork_name,
                                )
                                .await
                                .map_err(|error| format!("{error:?}"))
                        })
                        .instrument(info_span!("publish_attestations", count = published_count))
                        .await
                    {
                        Ok(()) => info!(
                            count = published_count,
                            validator_indices = ?validator_indices,
                            head_block = ?attestation_data.beacon_block_root,
                            committee_index = attestation_data.index,
                            slot = attestation_data.slot.as_u64(),
                            "type" = "unaggregated",
                            "Successfully published attestations"
                        ),
                        Err(e) => error!(
                            error = %e,
                            committee_index = attestation_data.index,
                            slot = slot.as_u64(),
                            "type" = "unaggregated",
                            "Unable to publish attestations"
                        ),
                    }
                }
                Err(e) => {
                    crit!(error = ?e, "Failed to sign attestations");
                }
                _ => {}
            }
        }

        if !received_non_empty_batch {
            warn!("No attestations were published");
        }

        Ok(())
    }

    /// Performs the second step of the attesting process: downloading an aggregated `Attestation`,
    /// converting it into a `SignedAggregateAndProof` and returning it to the BN.
    ///
    /// https://github.com/ethereum/eth2.0-specs/blob/v0.12.1/specs/phase0/validator.md#broadcast-aggregate
    ///
    /// ## Detail
    ///
    /// The given `validator_duties` should already be filtered to only contain those that match
    /// `slot` and `committee_index`. Critical errors will be logged if this is not the case.
    ///
    /// Only one aggregated `Attestation` is downloaded from the BN. It is then cloned and signed
    /// by each validator and the list of individually-signed `SignedAggregateAndProof` objects is
    /// returned to the BN.
    #[instrument(skip_all, fields(slot = %attestation_data.slot, %committee_index))]
    async fn produce_and_publish_aggregates(
        &self,
        attestation_data: &AttestationData,
        committee_index: CommitteeIndex,
        validator_duties: &[DutyAndProof],
    ) -> Result<(), String> {
        if !validator_duties.iter().any(DutyAndProof::is_aggregator) {
            // Exit early if no validator is aggregator
            return Ok(());
        }

        let fork_name = self
            .chain_spec
            .fork_name_at_slot::<S::E>(attestation_data.slot);

        let is_pq = fork_name == types::ForkName::Pq;
        let validity = if is_pq {
            DutyValidity::pq_aggregate::<()>(
                attestation_data.slot,
                &self.chain_spec,
                &self.slot_clock,
            )
            .map_err(|error| format!("{error:?}"))?
        } else {
            DutyValidity::CurrentSlot(attestation_data.slot)
        };
        let freshness = PqDuty::new(is_pq, validity, &self.slot_clock, "aggregate");
        let freshness = &freshness;
        let record_failure = |error: validator_store::Error<()>| {
            let terminal = terminal_reason(&error);
            for duty in validator_duties {
                if let (Some(position), Some((outcome, reason, deadline))) =
                    (duty.duty.aggregator_position, terminal)
                {
                    pq_measurement::duty::complete(
                        &pq_measurement::duty::committee_key(
                            attestation_data.slot.as_u64(),
                            committee_index,
                            position,
                        ),
                        outcome,
                        reason,
                        deadline,
                    );
                }
            }
            format!("{error:?}")
        };
        let record_failure = &record_failure;
        freshness.check(&self.slot_clock).map_err(record_failure)?;
        let fetch = |beacon_node: eth2::BeaconNodeHttpClient| async move {
            freshness.check(&self.slot_clock).map_err(record_failure)?;
            let _timer = validator_metrics::start_timer_vec(
                &validator_metrics::ATTESTATION_SERVICE_TIMES,
                &[validator_metrics::AGGREGATES_HTTP_GET],
            );
            if fork_name == types::ForkName::Pq {
                let duty = &validator_duties
                    .iter()
                    .find(|duty| duty.is_aggregator())
                    .ok_or("Missing PQ aggregator duty")?
                    .duty;
                let result = beacon_node
                    .wait_for_validator_pq_aggregate_at(
                        attestation_data.slot,
                        attestation_data.tree_hash_root(),
                        committee_index,
                        duty.aggregator_position
                            .ok_or("Missing PQ aggregator position")?,
                        duty.validator_index,
                        validity
                            .remaining(&self.slot_clock)
                            .map_err(record_failure)?,
                    )
                    .await
                    .map_err(|error| format!("Failed to fetch PQ aggregate: {error:?}"))?
                    .ok_or_else(|| format!("No PQ aggregate available for {attestation_data:?}"))?;
                let entry = result.data;
                if result.version != fork_name
                    || &entry.aggregate.data != attestation_data
                    || entry.aggregate.get_committee_indices().as_slice() != [committee_index]
                    || entry.proof.is_empty()
                    || entry.aggregate.aggregation_bits.is_zero()
                {
                    return Err("Beacon node returned mismatched PQ aggregate".into());
                }
                Ok((types::Attestation::Pq(entry.aggregate), Some(entry.proof)))
            } else if fork_name.electra_enabled() {
                beacon_node
                    .get_validator_aggregate_attestation_v2(
                        attestation_data.slot,
                        attestation_data.tree_hash_root(),
                        committee_index,
                    )
                    .await
                    .map_err(|e| format!("Failed to produce an aggregate attestation: {:?}", e))?
                    .ok_or_else(|| format!("No aggregate available for {:?}", attestation_data))
                    .map(|result| (result.into_data(), None))
            } else {
                beacon_node
                    .get_validator_aggregate_attestation_v1(
                        attestation_data.slot,
                        attestation_data.tree_hash_root(),
                    )
                    .await
                    .map_err(|e| format!("Failed to produce an aggregate attestation: {:?}", e))?
                    .ok_or_else(|| format!("No aggregate available for {:?}", attestation_data))
                    .map(|result| (result.data, None))
            }
        };
        let (aggregated_attestation, pq_proof) = async {
            if is_pq {
                freshness
                    .wait(
                        &self.slot_clock,
                        self.beacon_nodes.first_success_parallel(fetch),
                    )
                    .await
                    .map_err(record_failure)?
            } else {
                self.beacon_nodes.first_success(fetch).await
            }
            .map_err(|error| error.to_string())
        }
        .instrument(info_span!("fetch_aggregate_attestation"))
        .await?;

        freshness.check(&self.slot_clock).map_err(record_failure)?;
        // Build the batch of aggregates to sign.
        let duty_epoch = attestation_data.slot.epoch(S::E::slots_per_epoch());
        let aggregates_to_sign: Vec<_> = validator_duties
            .iter()
            .filter_map(|duty_and_proof| {
                let duty = &duty_and_proof.duty;
                if !duty_and_proof.is_aggregator() {
                    return None;
                }
                if is_pq
                    && !self
                        .duties_service
                        .attesters
                        .read()
                        .get(&duty.pubkey)
                        .and_then(|by_epoch| by_epoch.get(&duty_epoch))
                        .is_some_and(|(_, current)| current.duty == *duty)
                {
                    debug!(%committee_index, slot = %duty.slot, validator = duty.validator_index,
                        "Skipping PQ aggregate after validator duty changed");
                    if let Some(position) = duty.aggregator_position {
                        pq_measurement::duty::complete(
                            &pq_measurement::duty::committee_key(
                                duty.slot.as_u64(),
                                committee_index,
                                position,
                            ),
                            "cancelled",
                            "reorg",
                            None,
                        );
                    }
                    return None;
                }
                let authorization = match &pq_proof {
                    Some(proof) => AggregateAuthorization::Pq(proof.clone()),
                    None => AggregateAuthorization::Bls(duty_and_proof.selection_proof.clone()?),
                };

                if !duty.match_attestation_data::<S::E>(attestation_data, &self.chain_spec) {
                    crit!("Inconsistent validator duties during signing");
                    if pq_measurement::global().is_some() {
                        if let Some(position) = duty.aggregator_position {
                            pq_measurement::duty::complete(
                                &pq_measurement::duty::committee_key(
                                    duty.slot.as_u64(),
                                    duty.committee_index,
                                    position,
                                ),
                                "cancelled",
                                "reorg",
                                None,
                            );
                        }
                    }
                    return None;
                }

                Some(AggregateToSign {
                    pubkey: duty.pubkey,
                    aggregator_index: duty.validator_index,
                    aggregate: aggregated_attestation.clone(),
                    authorization,
                })
            })
            .collect();

        // Keep input identities until signing has completed. The signer may omit individual
        // failures from an otherwise successful batch. Removing signed identities before HTTP
        // submission ensures a later HTTP timeout is never reported as a signing failure.
        let mut unsigned_measurement_duties: HashMap<u64, String> =
            if pq_measurement::global().is_some() {
                aggregates_to_sign
                    .iter()
                    .filter_map(|aggregate| {
                        let duty = validator_duties
                            .iter()
                            .find(|duty| duty.duty.validator_index == aggregate.aggregator_index)?;
                        let position = duty.duty.aggregator_position?;
                        Some((
                            aggregate.aggregator_index,
                            pq_measurement::duty::committee_key(
                                attestation_data.slot.as_u64(),
                                committee_index,
                                position,
                            ),
                        ))
                    })
                    .collect()
            } else {
                HashMap::new()
            };

        // Sign aggregates. Returns a stream of batches.
        freshness.check(&self.slot_clock).map_err(record_failure)?;
        let aggregate_stream = self
            .validator_store
            .sign_aggregate_and_proofs(aggregates_to_sign);
        tokio::pin!(aggregate_stream);

        // Publish each batch as it arrives from the stream.
        while let Some(result) = freshness
            .wait(&self.slot_clock, aggregate_stream.next())
            .await
            .map_err(record_failure)?
        {
            match result {
                Ok(batch) if !batch.is_empty() => {
                    let signed_aggregate_and_proofs = batch.as_slice();
                    for signed in signed_aggregate_and_proofs {
                        unsigned_measurement_duties.remove(&signed.message().aggregator_index());
                    }
                    let measurement_keys = if pq_measurement::global().is_some() {
                        validator_duties
                            .iter()
                            .filter_map(|duty| {
                                duty.duty.aggregator_position.map(|position| {
                                    pq_measurement::duty::committee_key(
                                        attestation_data.slot.as_u64(),
                                        committee_index,
                                        position,
                                    )
                                })
                            })
                            .collect::<Vec<_>>()
                    } else {
                        Vec::new()
                    };
                    let measurement_keys = &measurement_keys;
                    let measurement = pq_measurement::handoff::encode(measurement_keys);
                    let measurement_ref = measurement.as_deref();
                    match self
                        .beacon_nodes
                        .first_success(|beacon_node| async move {
                            freshness.check(&self.slot_clock).map_err(record_failure)?;
                            for signed in signed_aggregate_and_proofs {
                                if let Some(duty) = validator_duties.iter().find(|duty| {
                                    duty.duty.validator_index == signed.message().aggregator_index()
                                }) {
                                    if let Some(position) = duty.duty.aggregator_position {
                                        pq_measurement::duty::submitted(
                                            &pq_measurement::duty::committee_key(
                                                attestation_data.slot.as_u64(),
                                                committee_index,
                                                position,
                                            ),
                                        );
                                    }
                                }
                            }
                            let _timer = validator_metrics::start_timer_vec(
                                &validator_metrics::ATTESTATION_SERVICE_TIMES,
                                &[validator_metrics::AGGREGATES_HTTP_POST],
                            );
                            if fork_name.electra_enabled() {
                                beacon_node
                                    .post_validator_aggregate_and_proof_v2_with_measurement(
                                        signed_aggregate_and_proofs,
                                        fork_name,
                                        measurement_ref,
                                    )
                                    .await
                                    .map_err(|error| format!("{error:?}"))
                            } else {
                                beacon_node
                                    .post_validator_aggregate_and_proof_v1(
                                        signed_aggregate_and_proofs,
                                    )
                                    .await
                                    .map_err(|error| format!("{error:?}"))
                            }
                        })
                        .instrument(info_span!(
                            "publish_aggregates",
                            count = signed_aggregate_and_proofs.len()
                        ))
                        .await
                    {
                        Ok(()) => {
                            for signed_aggregate_and_proof in signed_aggregate_and_proofs {
                                let attestation = signed_aggregate_and_proof.message().aggregate();
                                info!(
                                    aggregator =
                                        signed_aggregate_and_proof.message().aggregator_index(),
                                    signatures = attestation.num_set_aggregation_bits(),
                                    head_block =
                                        format!("{:?}", attestation.data().beacon_block_root),
                                    committee_index = attestation.committee_index(),
                                    slot = attestation.data().slot.as_u64(),
                                    "type" = "aggregated",
                                    "Successfully published attestation"
                                );
                            }
                        }
                        Err(e) => {
                            for signed_aggregate_and_proof in signed_aggregate_and_proofs {
                                let attestation = &signed_aggregate_and_proof.message().aggregate();
                                crit!(
                                    error = %e,
                                    aggregator = signed_aggregate_and_proof
                                        .message()
                                        .aggregator_index(),
                                    committee_index = attestation.committee_index(),
                                    slot = attestation.data().slot.as_u64(),
                                    "type" = "aggregated",
                                    "Failed to publish attestation"
                                );
                            }
                        }
                    }
                }
                Err(e) => {
                    crit!(error = ?e, "Failed to sign aggregates");
                }
                _ => {}
            }
        }

        // Normal exhaustion proves these requested identities never produced a signed output
        // and therefore were never submitted by this routine. Interrupted streams remain unknown.
        for key in unsigned_measurement_duties.into_values() {
            pq_measurement::duty::complete(&key, "failed", "other", None);
        }
        Ok(())
    }

    /// Spawn a blocking task to run the slashing protection pruning process.
    ///
    /// Start the task at `pruning_instant` to avoid interference with other tasks.
    fn spawn_slashing_protection_pruning_task(&self, slot: Slot, pruning_instant: Instant) {
        let attestation_service = self.clone();
        let executor = self.inner.executor.clone();
        let current_epoch = slot.epoch(S::E::slots_per_epoch());

        // Wait for `pruning_instant` in a regular task, and then switch to a blocking one.
        self.inner.executor.spawn(
            async move {
                sleep_until(pruning_instant).await;

                executor.spawn_blocking(
                    move || {
                        attestation_service
                            .validator_store
                            .prune_slashing_protection_db(current_epoch, false)
                    },
                    "slashing_protection_pruning",
                )
            },
            "slashing_protection_pre_pruning",
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use futures::future::FutureExt;
    use parking_lot::RwLock;
    use slot_clock::ManualSlotClock;
    use types::{Epoch, Spec};

    #[test]
    fn duration_to_attestation_deadline_is_fork_aware() {
        type E = Spec;

        let mut spec = E::default_spec();
        let gloas_fork_epoch = Epoch::new(1);
        spec.gloas_fork_epoch = Some(gloas_fork_epoch);

        let slot_duration = spec.get_slot_duration();
        let genesis_time = slot_duration;
        let slot_clock = ManualSlotClock::new(Slot::new(0), genesis_time, slot_duration);
        let first_gloas_slot = gloas_fork_epoch.start_slot(E::slots_per_epoch());
        let last_pre_gloas_slot = first_gloas_slot - 1;
        let due = |bps| spec.compute_slot_component_duration(bps).unwrap();
        let pre_gloas_due = due(spec.attestation_due_bps);
        let gloas_due = due(spec.attestation_due_bps_gloas);

        let test_cases = [
            (
                "pre-genesis",
                genesis_time - Duration::from_secs(1),
                slot_clock.genesis_slot(),
                Duration::from_secs(1) + pre_gloas_due,
            ),
            (
                "pre-Gloas",
                slot_clock.start_of(last_pre_gloas_slot - 1).unwrap(),
                last_pre_gloas_slot,
                slot_duration + pre_gloas_due,
            ),
            (
                "post-Gloas",
                slot_clock.start_of(last_pre_gloas_slot).unwrap(),
                first_gloas_slot,
                slot_duration + gloas_due,
            ),
        ];

        for (case, now, expected_slot, expected_duration) in test_cases {
            assert_eq!(
                attestation_deadline::<E>(&slot_clock, &spec, now),
                (expected_slot, Some(expected_duration)),
                "{case}"
            );
        }
    }

    /// This test is to ensure that a `tokio_timer::Sleep` with an instant in the past will still
    /// trigger.
    #[tokio::test]
    async fn delay_triggers_when_in_the_past() {
        let in_the_past = Instant::now() - Duration::from_secs(2);
        let state_1 = Arc::new(RwLock::new(in_the_past));
        let state_2 = state_1.clone();

        sleep_until(in_the_past)
            .map(move |()| *state_1.write() = Instant::now())
            .await;

        assert!(
            *state_2.read() > in_the_past,
            "state should have been updated"
        );
    }
}

#[cfg(test)]
mod pq_position_tests {
    use super::{aggregate_delay, valid_pq_aggregator_position};
    use std::time::Duration;

    #[cfg(not(debug_assertions))]
    #[tokio::test]
    async fn pq_aggregate_http_wait_signs_and_posts_across_epoch_boundary() {
        use super::*;
        use crate::duties_service::DutiesServiceBuilder;
        use eth2::types::{AttesterData, PqAggregate};
        use types::consts::pq::{
            LEAF_OFFSET_AGGREGATE_AND_PROOF, XMSS_ATTESTATION_LEAVES, XMSS_BUILDER_BID_LEAVES,
            XMSS_LEAVES_PER_SLOT, XMSS_RESERVED_LEAVES,
        };
        use types::{Attestation, Checkpoint, ForkName, SignedAggregateAndProofPq, Spec};
        use validator_test_rig::validator_client_harness::ValidatorClientHarness;

        let spec = ForkName::Pq.make_genesis_spec(Spec::default_spec());
        let mut harness =
            ValidatorClientHarness::new_with_spec_and_config(1, spec, &Default::default()).await;
        let slot = Slot::new(Spec::slots_per_epoch() - 1);
        let epoch = slot.epoch(Spec::slots_per_epoch());
        let clock = harness.slot_clock.clone();
        let spec = Arc::clone(&harness.spec);
        let pubkey = harness.pubkeys[0];
        // Match service startup: expand and prepare the key before starting the duty timer.
        clock.set_slot(slot.as_u64());
        harness
            .validator_store
            .load_pq_public_keys(vec![pubkey])
            .await;
        assert!(harness.validator_store.pq_public_key(&pubkey).is_some());
        let start = clock.start_of(slot).unwrap();
        clock.set_current_time(start + spec.get_pq_aggregate_due(0));
        let data = AttestationData {
            slot,
            source: Checkpoint {
                epoch,
                root: Hash256::with_last_byte(1),
            },
            target: Checkpoint {
                epoch,
                root: Hash256::with_last_byte(2),
            },
            ..Default::default()
        };
        let Attestation::Pq(mut aggregate) = Attestation::<Spec>::empty_for_signing(
            0,
            1,
            slot,
            data.beacon_block_root,
            data.source,
            data.target,
            false,
            &spec,
        )
        .unwrap() else {
            panic!("expected PQ aggregate")
        };
        aggregate.aggregation_bits.set(0, true).unwrap();
        let data_root = data.tree_hash_root();
        let entry = PqAggregate {
            aggregate,
            proof: vec![42].try_into().unwrap(),
        };

        let mut unusable = entry.clone();
        unusable.proof = Default::default();
        let no_proof =
            harness
                .mock_beacon_node_2
                .mock_get_pq_aggregate(unusable, data_root, 0, 0, 0, || {});
        let post_clock = clock.clone();
        let get = harness.mock_beacon_node_1.mock_get_pq_aggregate(
            entry,
            data_root,
            0,
            0,
            0,
            move || {
                post_clock.set_slot((slot + 1).as_u64());
            },
        );
        let received = Arc::new(std::sync::Mutex::new(
            Vec::<SignedAggregateAndProofPq<Spec>>::new(),
        ));
        let capture = Arc::clone(&received);
        let post = harness
            .mock_beacon_node_1
            .mock_post_pq_aggregate(move |body| {
                capture.lock().unwrap().extend(body);
            });

        let executor = harness.test_runtime.task_executor.clone();
        let duties = Arc::new(
            DutiesServiceBuilder::new()
                .validator_store(Arc::clone(&harness.validator_store))
                .slot_clock(clock.clone())
                .beacon_nodes(Arc::clone(&harness.beacon_nodes))
                .executor(executor.clone())
                .spec(Arc::clone(&spec))
                .build()
                .unwrap(),
        );
        let duty = DutyAndProof::new_without_selection_proof(
            AttesterData {
                pubkey,
                validator_index: 0,
                committees_at_slot: 1,
                committee_index: 0,
                committee_length: 1,
                validator_committee_index: 0,
                slot,
                is_aggregator: Some(true),
                aggregator_position: Some(0),
            },
            slot,
        );
        duties
            .attesters
            .write()
            .entry(pubkey)
            .or_default()
            .insert(epoch, (Hash256::ZERO, duty.clone()));
        let service = AttestationServiceBuilder::new()
            .duties_service(duties)
            .validator_store(Arc::clone(&harness.validator_store))
            .slot_clock(clock.clone())
            .beacon_nodes(Arc::clone(&harness.beacon_nodes))
            .executor(executor)
            .chain_spec(spec)
            .build()
            .unwrap();
        service
            .produce_and_publish_aggregates(&data, 0, &[duty])
            .await
            .unwrap();
        get.expect(1).assert();
        post.expect(1).assert();
        drop(no_proof);
        assert_eq!(clock.now().unwrap(), slot + 1);
        let received = received.lock().unwrap();
        let [signed] = received.as_slice() else {
            panic!("expected a single signed aggregate")
        };
        assert_eq!(signed.message.aggregate.data, data);
        assert_eq!(signed.message.aggregator_index, 0);
        assert_eq!(
            u64::from(signed.signature.leaf_index()),
            XMSS_RESERVED_LEAVES
                + XMSS_ATTESTATION_LEAVES
                + XMSS_BUILDER_BID_LEAVES
                + slot.as_u64() * XMSS_LEAVES_PER_SLOT
                + LEAF_OFFSET_AGGREGATE_AND_PROOF
        );
    }

    #[test]
    fn delayed_start_preserves_each_positions_absolute_due_time() {
        // Called eight seconds into a 12-second slot: position zero is already due,
        // but position three is due one second from now, not 1.8 seconds from now.
        assert_eq!(
            aggregate_delay(
                Duration::from_secs(4),
                Duration::from_secs(12),
                Duration::from_millis(7200)
            ),
            Duration::ZERO
        );
        assert_eq!(
            aggregate_delay(
                Duration::from_secs(4),
                Duration::from_secs(12),
                Duration::from_secs(9)
            ),
            Duration::from_secs(1)
        );
    }

    #[test]
    fn rejects_missing_and_unbounded_positions_before_timer_arithmetic() {
        assert!(!valid_pq_aggregator_position(None));
        for position in 0..4 {
            assert!(valid_pq_aggregator_position(Some(position)));
        }
        assert!(!valid_pq_aggregator_position(Some(4)));
        assert!(!valid_pq_aggregator_position(Some(u64::MAX)));
    }
}
