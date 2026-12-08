//! Local-only observations of fixed sixteen-child merges on a non-validating PQ observer.

mod intake;
mod worker;

use crate::{
    BeaconChain, BeaconChainTypes,
    canonical_head::CachedHead,
    chain_config::{ChainConfig, PqProverConfig},
    pq::measurement::{
        hardware, ns,
        recorder::{Class, Record, Recorder},
        wall_now_ns,
    },
};
use intake::{
    Intake, MAX_RETAINED_BYTES, MAX_RETAINED_ENTRIES, MAX_VARIANTS, Offer, ROTATION_EPOCHS,
    Schedule, VoteRoot, Window,
};
use operation_pool::CompactIndexedAttestationPq;
use parking_lot::Mutex;
use serde::Serialize;
use serde_json::{Value, json};
use slot_clock::SlotClock;
use std::{
    future::{Future, pending},
    path::PathBuf,
    pin::Pin,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    time::{Duration, Instant},
};
use types::{ChainSpec, EthSpec, Hash256, RelativeEpoch, Slot};

const CHILDREN: usize = 16;
const CUTOFF_SLOTS: u64 = 2;
const MAX_WINDOW_SLOTS: u64 = CHILDREN as u64;
const MAX_CONSECUTIVE_FAILURES: u8 = 3;
const POLL: Duration = Duration::from_millis(250);
const CLOCK_JUMP: Duration = Duration::from_millis(500);

pub(crate) struct ObserverMerge<E: EthSpec> {
    intake: Mutex<Intake<E>>,
    contention: AtomicU64,
    origin: Instant,
    output: PathBuf,
    threads: usize,
    schedule: Schedule,
}

impl<E: EthSpec> ObserverMerge<E> {
    pub(crate) fn new(config: &ChainConfig, spec: &ChainSpec) -> Result<Option<Arc<Self>>, String> {
        let Some(output) = &config.pq_observer_merge_output else {
            return Ok(None);
        };
        if config.pq_aggregate_all || config.pq_measurement {
            return Err(
                "PQ observer merging requires legacy observer proving to be disabled".into(),
            );
        }
        let Some(PqProverConfig::InProcess { threads }) = config.pq_prover.as_ref() else {
            return Err("PQ observer merging requires the in-process prover".into());
        };
        let schedule =
            Schedule::new::<E>(spec).ok_or("PQ observer merging requires a scheduled PQ fork")?;
        Ok(Some(Arc::new(Self {
            intake: Mutex::default(),
            contention: AtomicU64::new(0),
            origin: Instant::now(),
            output: output.clone(),
            threads: *threads,
            schedule,
        })))
    }

    pub(crate) fn offer(
        &self,
        clock: &impl SlotClock,
        entry: &Arc<CompactIndexedAttestationPq<E>>,
    ) {
        // This is a post-verification observation. Never wait for the experiment on import.
        let received_at = Instant::now();
        let Some(mut intake) = self.intake.try_lock() else {
            self.contention.fetch_add(1, Ordering::Relaxed);
            return;
        };
        let Some(live_from) = intake.live_from else {
            intake.reject(Offer::Inactive);
            return;
        };
        let Some(now) = clock.now_duration() else {
            intake.reject(Offer::OutsideWindow);
            return;
        };
        let vote_slot = entry.attestation.data.slot;
        let epoch = vote_slot.epoch(self.schedule.slots_per_epoch).as_u64();
        let count = intake
            .static_counts
            .iter()
            .flatten()
            .find(|(observed_epoch, _)| *observed_epoch == epoch)
            .map(|(_, count)| *count);
        let Some(window) = self
            .schedule
            .geometry(vote_slot, count)
            .and_then(|g| g.covering(vote_slot))
        else {
            intake.reject(Offer::OutsideWindow);
            return;
        };
        if vote_slot < live_from || clock.slot_of(now).is_none_or(|slot| vote_slot > slot) {
            intake.reject(Offer::OutsideWindow);
            return;
        }
        if clock
            .start_of(window.cutoff())
            .is_none_or(|cutoff| now >= cutoff)
        {
            intake.reject(Offer::AfterCutoff);
            return;
        }
        let Some(committee) = entry.attestation.committee_index() else {
            intake.reject(Offer::WrongShape);
            return;
        };
        let signers = entry.statement.pubkeys.len();
        if committee >= window.geometry.committees
            || signers == 0
            || signers != entry.attesting_indices.len()
            || entry.proof.is_empty()
        {
            intake.reject(Offer::WrongShape);
            return;
        }
        let observed = Point {
            wall_ns: ns(now),
            mono_ns: ns(received_at.saturating_duration_since(self.origin)),
        };
        intake.retain(vote_slot, committee, entry, observed);
    }

    fn point(&self) -> Point {
        Point::now(self.origin)
    }
}

#[derive(Clone, Copy, Serialize)]
struct Point {
    #[serde(serialize_with = "decimal")]
    wall_ns: u64,
    #[serde(serialize_with = "decimal")]
    mono_ns: u64,
}

impl Point {
    fn now(origin: Instant) -> Self {
        let mono_ns = ns(origin.elapsed());
        Self {
            wall_ns: wall_now_ns(),
            mono_ns,
        }
    }
}

fn decimal<S: serde::Serializer>(value: &u64, serializer: S) -> Result<S::Ok, S::Error> {
    serializer.collect_str(value)
}

type Work = Pin<Box<dyn Future<Output = Result<worker::Outcome, tokio::task::JoinError>> + Send>>;

struct Active {
    window: Window,
    roots: Vec<VoteRoot>,
    generation: u64,
    fields: Value,
    work: Work,
}

struct Run<'a, E: EthSpec> {
    observer: &'a ObserverMerge<E>,
    recorder: Recorder,
    active: Option<Active>,
    last_cutoff_slot: Option<Slot>,
    previous_clock: Option<(Duration, Instant)>,
    previous_status: Option<&'static str>,
    previous_health_slot: Option<Slot>,
    consecutive_failures: u8,
}

impl<E: EthSpec> Run<'_, E> {
    fn emit(&self, class: Class, kind: &'static str, point: Point, fields: Value) {
        self.recorder.emit(
            class,
            Record {
                kind,
                wall_ns: point.wall_ns,
                mono_ns: point.mono_ns,
                fields,
            },
        );
    }

    fn health(&self, slot: Slot, status: &str) {
        let intake = self.observer.intake.lock();
        let (held_bytes, held_entries) = intake.held();
        self.emit(
            Class::Status,
            "health",
            self.observer.point(),
            json!({
                "slot": slot,
                "status": status,
                "live_from_vote_slot": intake.live_from,
                "sync_generation": intake.generation,
                "retained_bytes": held_bytes,
                "retained_entries": held_entries,
                "offer_counts": intake.counts,
                "contended_offers": self.observer.contention.load(Ordering::Relaxed),
                "in_flight": self.active.is_some(),
                "consecutive_slow_or_failed_jobs": self.consecutive_failures,
            }),
        );
    }
}

impl<E: EthSpec> Drop for Run<'_, E> {
    fn drop(&mut self) {
        self.observer.intake.lock().pause();
        if let Some(mut job) = self.active.take() {
            let terminal = self.observer.point();
            job.fields["terminal"] = json!(terminal);
            job.fields["outcome"] = json!("shutdown_interrupted");
            self.emit(Class::Work, "window", terminal, job.fields);
        }
        if let Some(slot) = self.last_cutoff_slot {
            self.health(slot, "shutdown");
        }
    }
}

impl<T: BeaconChainTypes> BeaconChain<T> {
    pub fn start_pq_observer_merge(
        self: &Arc<Self>,
        observer_peer_id: String,
        transport: &'static str,
        network_synced: impl Fn() -> bool + Send + Sync + 'static,
    ) {
        if self.pq_observer_merge.is_none() {
            return;
        }
        let chain = Arc::clone(self);
        self.task_executor.spawn(
            async move {
                chain
                    .run_pq_observer_merge(observer_peer_id, transport, network_synced)
                    .await
            },
            "pq_observer_merge",
        );
    }

    async fn run_pq_observer_merge(
        self: &Arc<Self>,
        observer_peer_id: String,
        transport: &'static str,
        network_synced: impl Fn() -> bool,
    ) {
        let (Some(observer), Some(provers)) = (&self.pq_observer_merge, &self.pq_provers) else {
            return;
        };
        let point = observer.point();
        let mut metadata = json!({
            "schema_version": 1,
            "experiment": "sixteen_live_committee_proofs",
            "observer_peer_id": observer_peer_id,
            "process_id": std::process::id(),
            "network": self.spec.config_name,
            "genesis_time": self.genesis_time,
            "genesis_slot": self.spec.genesis_slot,
            "genesis_validators_root": self.genesis_validators_root,
            "slot_duration_ns": ns(self.slot_clock.slot_duration()).to_string(),
            "lighthouse_version": lighthouse_version::version_with_platform(),
            "lighthouse_commit": (!lighthouse_version::COMMIT.is_empty()).then_some(lighthouse_version::COMMIT),
            "leanvm_revision": pq_prover::LEANVM_REV,
            "leanvm_protocol_version": pq_prover::PROTOCOL_VERSION,
            "transport_arm": transport,
            "legacy_observer_proving": false,
            "run_started": point,
        });
        metadata["prover"] = json!({
            "backend": provers.aggregate.name(),
            "log_inv_rate": 2,
            "threads_configured": observer.threads,
            "threads_effective": (observer.threads != 0).then_some(observer.threads),
            "cpu_tier_requested": std::env::var("LEANVM_TIER").ok(),
            "cpu_tier_effective": Value::Null,
            "backend_scope": "merge API wall time including adapter, possible proving-lock wait, proving and serialization",
            "output_verification_scope": "private exact-claim verify API wall time",
            "preparation_scope": "blocking worker start to merge API entry including clones and workload accounting",
            "resource_isolation": "single job without backlog; process-wide leanVM prover shared with beacon node",
        });
        metadata["schedule"] = json!({
            "pq_fork_slot": observer.schedule.fork_slot,
            "slots_per_epoch": observer.schedule.slots_per_epoch,
            "committee_count_rotation": observer.schedule.rotation,
            "static_committee_cap": self.spec.x_max_committee_count_per_slot,
            "epochs_per_rotation_stage": ROTATION_EPOCHS,
            "static_stage_epochs": 1,
            "target_child_proofs": CHILDREN,
            "nominal_active_validators": 65536,
            "cutoff_slots_after_end_vote_slot": CUTOFF_SLOTS,
            "anchor_policy": "end_vote_slot = stage_start + window_slots - 1 + n * max(window_slots, 3); stop before stage_end",
            "cutoff_policy": "first tick in cutoff slot; only observed before scheduled slot start",
            "selection": "one verified proof per vote slot and committee; prefer cached canonical block root, most signers, then first retained",
            "observation_boundary": "original verified inbound PQ aggregate after ordinary operation pool apply",
        });
        metadata["limits"] = json!({
            "max_retained_input_bytes": MAX_RETAINED_BYTES,
            "max_retained_entries": MAX_RETAINED_ENTRIES,
            "max_variants_per_committee": MAX_VARIANTS,
            "max_in_flight_jobs": 1,
        });
        let output = observer.output.clone();
        let Some(open) = self.task_executor.spawn_blocking_handle(
            move || {
                metadata["hardware"] = hardware();
                Recorder::open_observer(&output, point.wall_ns, metadata)
            },
            "pq_observer_merge_open",
        ) else {
            return;
        };
        let recorder = match open.await {
            Ok(Ok(recorder)) => recorder,
            Ok(Err(error)) => {
                tracing::error!(%error, "PQ observer merge experiment could not start");
                return;
            }
            Err(error) => {
                tracing::error!(%error, "PQ observer merge writer initialization failed");
                return;
            }
        };
        let mut run = Run {
            observer,
            recorder,
            active: None,
            last_cutoff_slot: None,
            previous_clock: None,
            previous_status: None,
            previous_health_slot: None,
            consecutive_failures: 0,
        };
        loop {
            self.observe_pq_merge_cutoff(&mut run, &network_synced)
                .await;
            let delay = self
                .slot_clock
                .duration_to_next_slot()
                .unwrap_or(POLL)
                .min(POLL)
                .max(Duration::from_millis(1));
            tokio::select! {
                // Release a completed job before evaluating the next cutoff if both are ready.
                biased;
                result = async {
                    match run.active.as_mut() {
                        Some(job) => job.work.as_mut().await,
                        None => pending().await,
                    }
                } => {
                    self.finish_pq_observer_merge(&mut run, result, &network_synced).await;
                }
                () = tokio::time::sleep(delay) => {}
            }
        }
    }

    async fn observe_pq_merge_cutoff(
        self: &Arc<Self>,
        run: &mut Run<'_, T::EthSpec>,
        network_synced: &impl Fn() -> bool,
    ) {
        let (Some(now), Some(provers)) = (self.slot_clock.now_duration(), &self.pq_provers) else {
            run.observer.intake.lock().pause();
            return;
        };
        let Some(slot) = self.slot_clock.slot_of(now) else {
            run.observer.intake.lock().pause();
            return;
        };
        let instant = Instant::now();
        let jumped = run
            .previous_clock
            .replace((now, instant))
            .is_some_and(|(wall, mono)| {
                let expected = wall.saturating_add(instant.saturating_duration_since(mono));
                now.abs_diff(expected) >= CLOCK_JUMP
            });
        let first_tick = run.last_cutoff_slot.is_none_or(|old| slot > old);
        let status = if jumped || run.last_cutoff_slot.is_some_and(|old| slot < old) {
            "clock_discontinuity"
        } else if !run.recorder.healthy() {
            "writer_unavailable"
        } else if run.consecutive_failures >= MAX_CONSECUTIVE_FAILURES {
            "repeated_slow_or_failed_jobs"
        } else if !network_synced() {
            "syncing"
        } else if slot < run.observer.schedule.fork_slot {
            "before_pq"
        } else if self.has_pq_local_validators().await {
            "local_validators"
        } else {
            "live"
        };
        let head = first_tick.then(|| self.canonical_head.cached_head());
        {
            let mut intake = run.observer.intake.lock();
            if status == "live" {
                // Open only for fresh vote slots after startup, resync or a clock jump.
                intake
                    .live_from
                    .get_or_insert_with(|| slot.saturating_add(1u64));
                intake.prune_before(slot.saturating_sub(MAX_WINDOW_SLOTS + CUTOFF_SLOTS - 1));
                if run.observer.schedule.rotation.is_empty()
                    && let Some(head) = &head
                {
                    let state = &head.snapshot.beacon_state;
                    let epoch = slot.epoch(T::EthSpec::slots_per_epoch());
                    intake.static_counts = [epoch.saturating_sub(1u64), epoch].map(|epoch| {
                        state
                            .get_committee_count_at_slot(
                                epoch.start_slot(T::EthSpec::slots_per_epoch()),
                            )
                            .ok()
                            .map(|count| (epoch.as_u64(), count))
                    });
                }
            } else {
                intake.pause();
            }
        }
        if run.previous_status != Some(status)
            || run
                .previous_health_slot
                .is_none_or(|old| slot.as_u64().saturating_sub(old.as_u64()) >= 16)
        {
            run.previous_status = Some(status);
            run.previous_health_slot = Some(slot);
            run.health(slot, status);
        }

        let Some(head) = head else {
            return;
        };
        if let Some(old) = run.last_cutoff_slot.replace(slot)
            && slot > old.saturating_add(1u64)
        {
            run.emit(
                Class::Status,
                "missed_cutoffs",
                run.observer.point(),
                json!({
                    "first_cutoff_slot": old.saturating_add(1u64),
                    "last_cutoff_slot": slot.saturating_sub(1u64),
                }),
            );
        }
        let Some(end) = slot.as_u64().checked_sub(CUTOFF_SLOTS).map(Slot::new) else {
            return;
        };
        if end < run.observer.schedule.fork_slot {
            return;
        }
        let actual_count = head
            .snapshot
            .beacon_state
            .get_committee_count_at_slot(end)
            .ok();
        let Some(geometry) = run.observer.schedule.geometry(end, actual_count) else {
            run.emit(
                Class::Status,
                "cutoff_geometry_unknown",
                run.observer.point(),
                json!({
                    "cutoff_slot": slot, "end_vote_slot": end,
                }),
            );
            return;
        };
        if geometry.span == 0 {
            // Unsupported geometry cannot define a valid window; emit a stage diagnostic
            // on first encounter and once per epoch while it persists.
            if end.as_u64().is_multiple_of(T::EthSpec::slots_per_epoch())
                || run.previous_health_slot == Some(slot)
            {
                run.emit(
                    Class::Status,
                    "unsupported_geometry",
                    run.observer.point(),
                    json!({
                        "cutoff_slot": slot, "end_vote_slot": end, "geometry": geometry,
                    }),
                );
            }
            return;
        }
        let Some(window) = geometry.covering(end).filter(|window| window.end == end) else {
            return;
        };
        let roots = canonical_roots(&head, window);
        let unavailable = if status != "live" {
            Some(status)
        } else if roots.is_none() {
            Some("head_behind_or_canonical_roots_unknown")
        } else if actual_count.is_some_and(|count| count != geometry.committees) {
            Some("committee_count_mismatch")
        } else {
            None
        };
        let worker_busy = run.active.is_some();
        let ordinary_prover_ready = unavailable.is_none()
            && !worker_busy
            && provers.scheduler.is_ready_for_observation()
            && provers.scheduler.active_job().is_none();
        let (selection, selected_children, generation, frozen, skip) = {
            let mut intake = run.observer.intake.lock();
            let frozen = run.observer.point();
            let mut selection = intake.freeze(window, roots.as_deref());
            let selected_children = selection.items.len();
            let skip = unavailable.or_else(|| {
                intake.admission_skip(
                    window,
                    selected_children,
                    worker_busy,
                    ordinary_prover_ready,
                )
            });
            if skip.is_none() {
                intake.set_in_flight(&selection);
            } else {
                // Release skipped references before making room for subsequent offers.
                selection.items.clear();
            }
            (
                selection,
                selected_children,
                intake.generation,
                frozen,
                skip,
            )
        };
        let active_validators = {
            let state = &head.snapshot.beacon_state;
            let epoch = end.epoch(T::EthSpec::slots_per_epoch());
            RelativeEpoch::from_epoch(state.current_epoch(), epoch)
                .ok()
                .and_then(|epoch| state.get_cached_active_validator_indices(epoch).ok())
                .map(|indices| indices.len())
        };
        let expected_mask = (1u32 << geometry.committees) - 1;
        let mut fields = json!({
            "job_id": slot,
            "scheduled_cutoff_slot": slot,
            "scheduled_cutoff_wall_ns": self.slot_clock.start_of(slot).map(|time| ns(time).to_string()),
            "scheduled_window_open_wall_ns": self.slot_clock.start_of(window.start).map(|time| ns(time).to_string()),
            "stage": geometry,
            "start_vote_slot": window.start,
            "end_vote_slot": window.end,
            "cadence_slots": geometry.cadence(),
            "target_child_proofs": CHILDREN,
            "head_at_freeze": head.head_block_root(),
            "count_from_head": actual_count,
            "active_validators_from_head": active_validators,
            "sync_generation": generation,
            "frozen": frozen,
            "vote_roots": roots,
            "expected_committee_mask_per_slot": expected_mask,
            "verified_committee_masks": selection.verified_masks,
            "canonical_committee_masks": roots.as_ref().map(|_| &selection.canonical_masks),
            "noncanonical_variants": roots.as_ref().map(|_| selection.noncanonical_variants),
            "selected_children": roots.as_ref().map(|_| selected_children),
            "contended_offers": run.observer.contention.load(Ordering::Relaxed),
        });
        if let Some(reason) = skip {
            let terminal = run.observer.point();
            fields["outcome"] = json!(reason);
            fields["terminal"] = json!(terminal);
            run.emit(Class::Work, "window", terminal, fields);
            return;
        }
        let Some(roots) = roots else {
            run.observer.intake.lock().clear_in_flight();
            return;
        };
        if !network_synced() {
            let mut intake = run.observer.intake.lock();
            intake.pause();
            intake.clear_in_flight();
            drop(intake);
            let terminal = run.observer.point();
            fields["outcome"] = json!("sync_changed_before_dispatch");
            fields["terminal"] = json!(terminal);
            run.emit(Class::Work, "window", terminal, fields);
            return;
        }
        let backend = Arc::clone(&provers.aggregate);
        let origin = run.observer.origin;
        let submitted = run.observer.point();
        fields["submitted"] = json!(submitted);
        let Some(work) = self.task_executor.spawn_blocking_handle(
            move || {
                worker::merge(
                    backend.as_ref(),
                    selection.items,
                    geometry.committees,
                    origin,
                )
            },
            "pq_observer_merge_worker",
        ) else {
            run.observer.intake.lock().clear_in_flight();
            let terminal = run.observer.point();
            fields["outcome"] = json!("worker_unavailable");
            fields["terminal"] = json!(terminal);
            run.emit(Class::Work, "window", terminal, fields);
            return;
        };
        // The lane reservation is synchronous and queue-free. The batch is already
        // admitted when submitted; dispatch can still be refused during shutdown.
        fields["admitted"] = json!(submitted);
        run.emit(
            Class::Work,
            "admitted",
            submitted,
            json!({
                "job_id": slot, "start_vote_slot": window.start,
                "end_vote_slot": window.end, "frozen": frozen, "submitted": submitted,
            }),
        );
        run.active = Some(Active {
            window,
            roots,
            generation,
            fields,
            work: Box::pin(work),
        });
    }

    async fn finish_pq_observer_merge(
        &self,
        run: &mut Run<'_, T::EthSpec>,
        result: Result<worker::Outcome, tokio::task::JoinError>,
        network_synced: &impl Fn() -> bool,
    ) {
        let Some(mut job) = run.active.take() else {
            return;
        };
        let same_live_generation = {
            let mut intake = run.observer.intake.lock();
            intake.clear_in_flight();
            intake.is_live_generation(job.generation)
        };
        let live =
            same_live_generation && network_synced() && !self.has_pq_local_validators().await;
        let head = self.canonical_head.cached_head();
        let canonical = canonical_roots(&head, job.window).map(|current| {
            current
                .iter()
                .zip(&job.roots)
                .all(|(new, old)| new.root == old.root)
        });
        let (outcome, failed) = match result {
            Ok(output) => {
                let budget = self
                    .slot_clock
                    .slot_duration()
                    .saturating_mul(job.window.geometry.cadence() as u32);
                let slow = output.elapsed > budget;
                let failed = !output.success() || slow;
                job.fields["execution"] = json!(output);
                job.fields["worker_exceeded_cadence"] = json!(slow);
                (output.outcome, failed)
            }
            Err(_) => ("worker_failed", true),
        };
        run.consecutive_failures = if failed {
            run.consecutive_failures.saturating_add(1)
        } else {
            0
        };
        let terminal = run.observer.point();
        job.fields["outcome"] = json!(outcome);
        job.fields["terminal"] = json!(terminal);
        job.fields["head_at_completion"] = json!(head.head_block_root());
        job.fields["canonical_at_completion"] = json!(canonical);
        job.fields["live_generation_at_completion"] = json!(live);
        run.emit(Class::Work, "window", terminal, job.fields);
    }
}

fn canonical_roots<E: EthSpec>(head: &CachedHead<E>, window: Window) -> Option<Vec<VoteRoot>> {
    (window.start.as_u64()..=window.end.as_u64())
        .map(|slot| {
            let slot = Slot::new(slot);
            let root = canonical_root(head, slot)?;
            let skipped_block = slot
                .as_u64()
                .checked_sub(1)
                .map(Slot::new)
                .and_then(|previous| canonical_root(head, previous))
                .map(|previous| previous == root);
            Some(VoteRoot {
                slot,
                root,
                skipped_block,
            })
        })
        .collect()
}

fn canonical_root<E: EthSpec>(head: &CachedHead<E>, slot: Slot) -> Option<Hash256> {
    if slot == head.head_slot() {
        Some(head.head_block_root())
    } else {
        head.snapshot
            .beacon_state
            .get_block_root(slot)
            .ok()
            .copied()
    }
}

#[cfg(test)]
mod tests;
