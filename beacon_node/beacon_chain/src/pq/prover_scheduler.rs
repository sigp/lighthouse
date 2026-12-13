//! The single proving lane for PQ committee and proposal work.

use super::{
    attestation_preparation::PreparedAttestations,
    measurement::{self, Job},
};
use crate::{BeaconChain, BeaconChainTypes, metrics};
use operation_pool::CompactIndexedAttestationPq;
use parking_lot::Mutex;
use pq_prover::Error;
use serde_json::json;
use slot_clock::SlotClock;
use std::{
    collections::BTreeMap,
    sync::{Arc, OnceLock, Weak},
    time::{Duration, Instant},
};
use task_executor::ShutdownReason;
use tokio::sync::{Notify, watch};
use tracing::{debug, error, warn};
use types::{AttestationPq, EthSpec, Hash256, Slot};

const PROVER_LOST: ShutdownReason =
    ShutdownReason::Failure("PQ prover became unavailable while serving local validators");

pub(super) const INITIAL_DELAY: Duration = Duration::from_secs(8);
pub(super) const SAFETY_MARGIN: Duration = Duration::from_millis(500);
pub(super) const SINGLE_COMMITTEE_ESTIMATE: Duration = Duration::from_secs(2);
pub(super) const MERGE_MULTIPLIER: f64 = 1.6;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Work {
    Committee(Slot, u64, u64),
    Initial(Slot),
    Improvement(Slot),
    Fallback(Slot),
}

impl Work {
    pub(super) fn slot(self) -> Slot {
        match self {
            Self::Committee(slot, _, _)
            | Self::Initial(slot)
            | Self::Improvement(slot)
            | Self::Fallback(slot) => slot,
        }
    }
    pub(super) fn reference_slot(self) -> Slot {
        match self {
            Self::Committee(slot, _, _) => slot,
            _ => self.slot().saturating_sub(2u64),
        }
    }

    pub(super) fn label(self) -> &'static str {
        match self {
            Self::Committee(..) => "committee",
            Self::Initial(_) => "initial",
            Self::Improvement(_) => "improvement",
            Self::Fallback(_) => "fallback",
        }
    }
}

#[derive(Clone, Copy)]
pub(super) struct Window {
    pub(super) start: Duration,
    pub(super) end: Duration,
}

#[cfg(test)]
pub(super) fn committee_window(start: Duration, attest: Duration, aggregate: Duration) -> Window {
    Window {
        start: start
            .saturating_add(attest)
            .saturating_add(aggregate.saturating_sub(attest) / 2),
        end: start.saturating_add(aggregate),
    }
}

pub(super) fn proposal_window(
    vote_start: Duration,
    target_start: Duration,
    slot_duration: Duration,
) -> (Window, Duration) {
    (
        Window {
            start: vote_start.saturating_add(INITIAL_DELAY),
            end: target_start.saturating_add(slot_duration),
        },
        target_start,
    )
}

pub(crate) fn fallback_deadline(slot_start: Duration, attestation_due: Duration) -> Duration {
    slot_start.saturating_add(attestation_due.mul_f64(0.75))
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct Attempt {
    work: Work,
    generation: u64,
    input_revision: u64,
    head_revision: u64,
    reservation_revision: u64,
    experiment: Option<u64>,
    round: u64,
    depth: u64,
    cutoff: Duration,
}

impl Attempt {
    pub(super) fn work(self) -> Work {
        self.work
    }

    pub(super) fn experiment(self) -> Option<u64> {
        self.experiment
    }

    pub(super) fn round(self) -> u64 {
        self.round
    }

    pub(super) fn depth(self) -> u64 {
        self.depth
    }

    pub(super) fn cutoff(self) -> Duration {
        self.cutoff
    }
}

/// Only a real, accepted local prover assignment owns a strong reference. Observers
/// retain weak references so they cannot extend its lifetime across a reorg or failure.
pub struct WapDuty<E: EthSpec> {
    pub input: AttestationPq<E>,
    pub assignment: Hash256,
    pub position: u64,
    pub validator: u64,
    pub deadline: Duration,
    /// Frozen at preparation. A later assignment may reuse the same duty key.
    /// This optional measurement identity never participates in scheduling.
    pub trace: Option<(pq_measurement::Reference, u64)>,
    /// At most one tracker may use additional credits for this prepared duty.
    pub claimed: std::sync::atomic::AtomicBool,
    /// Let trackers distinguish an aborted prover or shutdown from replacement
    /// without owning the prepared input or extending the scheduler's lifetime.
    pub stopped: Arc<OnceLock<pq_measurement::wap::End>>,
}

impl<E: EthSpec> WapDuty<E> {
    pub fn covered_by(&self, remote: &AttestationPq<E>, assignment: Hash256) -> bool {
        self.assignment == assignment
            && self.input.data == remote.data
            && self.input.committee_bits == remote.committee_bits
            && self.input.aggregation_bits.len() == remote.aggregation_bits.len()
            && !self.input.aggregation_bits.is_zero()
            && self
                .input
                .aggregation_bits
                .iter()
                .zip(remote.aggregation_bits.iter())
                .all(|(local, claimed)| !local || claimed)
    }
}

type WapSnapshot<E> = Arc<[Weak<WapDuty<E>>]>;
pub type WapDuties<E> = watch::Receiver<WapSnapshot<E>>;

struct Committee<E: EthSpec> {
    wap: Option<Arc<WapDuty<E>>>,
    window: Window,
    // The admission window ends at the nominal due time. Only pending or completed work
    // can outlive it and remain eligible until this wall-clock cutoff.
    publish_until: Duration,
    generation: u64,
    invalidated_at: u64,
    validator: Option<u64>,
    pending: Option<(Hash256, watch::Sender<()>)>,
    ready: Option<(Hash256, Arc<CompactIndexedAttestationPq<E>>)>,
    experiment: Option<u64>,
    priority: usize,
    attempted: Option<Attempt>,
    revision: u64,
}

struct Proposal<E: EthSpec> {
    window: Window,
    snapshot_forecast: Duration,
    validator: Option<u64>,
    experiment: Option<u64>,
    round: u64,
    depth: u64,
    backend_calls: u64,
    generation: u64,
    ready: Option<Arc<PreparedAttestations<E>>>,
    last_merge: Option<Duration>,
    attempted: Option<Attempt>,
}

type CommitteeKey = (Slot, u64, u64);
pub(super) type CommitteeDuties = BTreeMap<CommitteeKey, (Window, Duration, u64)>;
type CommitteeResult<E> = Arc<CompactIndexedAttestationPq<E>>;
pub(super) type ProposalDuties = BTreeMap<Slot, (Window, Duration, u64)>;

#[derive(Default)]
struct Schedule<E: EthSpec> {
    committees: BTreeMap<CommitteeKey, Committee<E>>,
    proposals: BTreeMap<Slot, Proposal<E>>,
    snapshots: BTreeMap<Slot, (Duration, Option<Arc<PreparedAttestations<E>>>)>,
    fallbacks: BTreeMap<Slot, Duration>,
    active: Option<Work>,
    active_job: Option<(u64, Option<u64>)>,
    preparing_proposal: bool,
    preparing_committee: bool,
    stopped: bool,
    duties_head_revision: u64,
    measurements_suspended: bool,
    unavailable: bool,
    generation: u64,
    input_revision: u64,
    network_revision: u64,
    head_revision: u64,
    reservation_revision: u64,
}

impl<E: EthSpec> Schedule<E> {
    fn expire(&mut self, now: Duration) {
        let count = self.committees.len() + self.proposals.len();
        self.committees.retain(|(slot, committee, position), duty| {
            if now < duty.window.end
                || (now < duty.publish_until && (duty.pending.is_some() || duty.ready.is_some()))
            {
                true
            } else {
                if duty.validator.is_some() && duty.attempted.is_none() {
                    pq_measurement::duty::complete(
                        &pq_measurement::duty::committee_key(slot.as_u64(), *committee, *position),
                        "missed_deadline",
                        "deadline",
                        Some(duty.window.end),
                    );
                }
                if duty.attempted.is_none() && duty.priority > 0 {
                    metrics::inc_counter(&metrics::PQ_PROOF_DEADLINE_MISSES);
                    debug!(%slot, committee, "PQ committee reservation expired before dispatch");
                }
                false
            }
        });
        self.proposals.retain(|slot, duty| {
            if now < duty.window.end || duty.experiment.is_some() {
                true
            } else {
                // Expiring proof preparation does not abandon the proposal: the VC may still
                // publish an empty/reused result. Only its actual terminal hook closes the duty.
                if duty.ready.is_none() {
                    metrics::inc_counter(&metrics::PQ_PROOF_DEADLINE_MISSES);
                    debug!(%slot, "PQ initial proposal preparation expired without a candidate");
                }
                false
            }
        });
        if self.committees.len() + self.proposals.len() != count {
            self.reservation_revision += 1;
        }
        self.snapshots.retain(|_, (end, _)| now < *end);
        self.fallbacks.retain(|_, end| now < *end);
    }

    fn replace(&mut self, now: Duration, committees: CommitteeDuties, proposals: ProposalDuties) {
        self.expire(now);
        let previous = (self.generation, self.committees.len(), self.proposals.len());
        let mut promoted_debug_duty = false;
        self.committees.retain(|key, old| {
            let next_validator = committees.get(key).map(|(_, _, validator)| *validator);
            // A debug reservation had no owner. Preserve its existing cutoff view when
            // it becomes a real duty before nominal publication.
            if old.experiment.is_none()
                && old.validator.is_none()
                && next_validator.is_some()
                && now < old.window.end
            {
                old.validator = next_validator;
                promoted_debug_duty = true;
            }
            if old.validator.is_some() && old.validator != next_validator {
                pq_measurement::duty::complete(
                    &pq_measurement::duty::committee_key(key.0.as_u64(), key.1, key.2),
                    "cancelled",
                    "reorg",
                    None,
                );
            }
            old.validator == next_validator
        });
        self.proposals.retain(|slot, old| {
            if old.experiment.is_none()
                && !proposals
                    .get(slot)
                    .is_some_and(|(_, _, validator)| old.validator == Some(*validator))
            {
                pq_measurement::duty::complete(
                    &pq_measurement::duty::proposal_key(slot.as_u64()),
                    "cancelled",
                    "reorg",
                    None,
                );
            }
            if old.experiment.is_some() {
                !proposals.contains_key(slot)
            } else {
                proposals
                    .get(slot)
                    .is_some_and(|(_, _, validator)| old.validator == Some(*validator))
            }
        });
        for (key, (window, publish_until, validator)) in committees {
            if now < window.end && !self.committees.contains_key(&key) {
                self.generation += 1;
                self.committees.insert(
                    key,
                    Committee {
                        window,
                        publish_until,
                        generation: self.generation,
                        invalidated_at: self.head_revision,
                        validator: Some(validator),
                        wap: None,
                        pending: None,
                        ready: None,
                        experiment: None,
                        priority: 0,
                        attempted: None,
                        revision: 0,
                    },
                );
            }
        }
        for (slot, (window, snapshot_forecast, validator)) in proposals {
            if now < window.end
                && !self.proposals.contains_key(&slot)
                && !self.snapshots.contains_key(&slot)
            {
                self.generation += 1;
                self.proposals.insert(
                    slot,
                    Proposal {
                        window,
                        snapshot_forecast,
                        validator: Some(validator),
                        experiment: None,
                        round: 0,
                        depth: 0,
                        backend_calls: 0,
                        generation: self.generation,
                        ready: None,
                        last_merge: None,
                        attempted: None,
                    },
                );
            }
        }
        if promoted_debug_duty
            || previous != (self.generation, self.committees.len(), self.proposals.len())
        {
            self.reservation_revision += 1;
        }
    }

    fn attempt(&self, work: Work) -> Option<Attempt> {
        let (generation, input_revision, experiment, round, depth, cutoff) = match work {
            Work::Committee(slot, committee, position) => {
                let duty = self.committees.get(&(slot, committee, position))?;
                (
                    duty.generation,
                    duty.revision,
                    duty.experiment,
                    0,
                    0,
                    duty.window.start,
                )
            }
            Work::Initial(slot) | Work::Improvement(slot) => {
                let duty = self.proposals.get(&slot)?;
                if (work == Work::Initial(slot)) != duty.ready.is_none() {
                    return None;
                }
                let revision = match work {
                    Work::Initial(_) if duty.experiment.is_some() => 0,
                    Work::Improvement(_) if duty.experiment.is_some() => self.network_revision,
                    _ => self.input_revision,
                };
                (
                    duty.generation,
                    revision,
                    duty.experiment,
                    duty.round.saturating_add(1),
                    duty.depth,
                    duty.window.start,
                )
            }
            Work::Fallback(_) => return None,
        };
        Some(Attempt {
            work,
            generation,
            input_revision,
            experiment,
            round,
            depth,
            cutoff,
            head_revision: self.head_revision,
            reservation_revision: if matches!(work, Work::Improvement(_)) {
                self.reservation_revision
            } else {
                0
            },
        })
    }

    fn due(&self, now: Duration) -> Option<(Duration, Attempt)> {
        let committees =
            self.committees
                .iter()
                .filter_map(|(&(slot, committee, position), duty)| {
                    let attempt = self.attempt(Work::Committee(slot, committee, position))?;
                    (now >= duty.window.start
                        && now < duty.window.end
                        && duty.ready.is_none()
                        && duty.attempted != Some(attempt))
                    .then_some((
                        duty.window.end,
                        false,
                        std::cmp::Reverse(duty.priority),
                        attempt,
                    ))
                });
        let proposals = self.proposals.iter().filter_map(|(&slot, duty)| {
            let attempt = self.attempt(Work::Initial(slot))?;
            (now >= duty.window.start && duty.attempted != Some(attempt)).then_some((
                duty.window.end,
                true,
                std::cmp::Reverse(0),
                attempt,
            ))
        });
        committees
            .chain(proposals)
            .min_by_key(|(deadline, is_proposal, priority, attempt)| {
                (*deadline, *is_proposal, *priority, attempt.work.slot())
            })
            .map(|(deadline, _, _, attempt)| (deadline, attempt))
    }

    fn estimate(duty: &Proposal<E>) -> Option<Duration> {
        let ready = duty.ready.as_ref()?;
        duty.last_merge
            .map(|elapsed| elapsed.mul_f64(MERGE_MULTIPLIER))
            .or_else(|| ready.single_committee.then_some(SINGLE_COMMITTEE_ESTIMATE))
    }

    fn next_reservation(&self, now: Duration) -> Option<Duration> {
        self.committees
            .values()
            .filter(|duty| duty.validator.is_some() || duty.experiment.is_some())
            .map(|duty| duty.window.start)
            .chain(
                self.proposals
                    .values()
                    .filter(|duty| duty.ready.is_none())
                    .map(|duty| duty.window.start),
            )
            .filter(|start| *start > now)
            .min()
    }

    fn improvement_fits(&self, now: Duration, slot: Slot) -> bool {
        let Some(duty) = self.proposals.get(&slot) else {
            return false;
        };
        let Some(estimate) = Self::estimate(duty) else {
            return false;
        };
        let reservation = self.next_reservation(now);
        let boundary = reservation
            .unwrap_or(Duration::MAX)
            .min(duty.snapshot_forecast);
        let fits = now.saturating_add(estimate).saturating_add(SAFETY_MARGIN) <= boundary;
        debug!(%slot, ?estimate, ?reservation, ?boundary, fits, "PQ improvement admission");
        fits
    }

    fn next(&mut self, now: Duration) -> Option<Attempt> {
        self.expire(now);
        if self.stopped
            || self.active.is_some()
            || self.unavailable
            || self.duties_head_revision != self.head_revision
        {
            return None;
        }
        if let Some((_, job)) = self.due(now) {
            return Some(job);
        }
        // An initial reservation with no inputs remains due. Other reserved jobs may proceed.
        if self
            .proposals
            .values()
            .any(|duty| duty.ready.is_none() && duty.window.start <= now && now < duty.window.end)
        {
            return None;
        }
        self.proposals.iter().find_map(|(&slot, duty)| {
            let job = self.attempt(Work::Improvement(slot))?;
            let standalone = duty.ready.as_ref().is_some_and(|ready| ready.standalone)
                && duty.last_merge.is_none()
                && now < duty.snapshot_forecast;
            (duty.attempted != Some(job) && (standalone || self.improvement_fits(now, slot)))
                .then_some(job)
        })
    }

    fn mark_attempt(&mut self, job: Attempt) {
        match job.work {
            Work::Committee(slot, committee, position) => {
                if let Some(duty) = self.committees.get_mut(&(slot, committee, position)) {
                    duty.attempted = Some(job);
                }
            }
            Work::Initial(slot) | Work::Improvement(slot) => {
                if let Some(duty) = self.proposals.get_mut(&slot) {
                    duty.attempted = Some(job);
                }
            }
            Work::Fallback(_) => {}
        }
    }

    fn next_wake(&self, now: Duration) -> Option<Duration> {
        self.committees
            .values()
            .flat_map(|duty| [duty.window.start, duty.window.end, duty.publish_until])
            .chain(
                self.proposals
                    .values()
                    .flat_map(|duty| [duty.window.start, duty.window.end]),
            )
            .filter(|time| *time > now)
            .min()
    }
}

#[derive(Default)]
pub(crate) struct ProverScheduler<E: EthSpec> {
    schedule: Mutex<Schedule<E>>,
    wap: OnceLock<watch::Sender<WapSnapshot<E>>>,
    changed: Notify,
}

impl<E: EthSpec> ProverScheduler<E> {
    fn wap_sender(&self) -> &watch::Sender<WapSnapshot<E>> {
        self.wap.get_or_init(|| watch::channel(Arc::default()).0)
    }

    pub(super) fn subscribe_wap(&self) -> WapDuties<E> {
        self.wap_sender().subscribe()
    }

    // Scheduler lock precedes the watch write. The network only clones the Arc
    // under its watch read guard and never enters the scheduler.
    fn notify_wap(&self, schedule: &Schedule<E>) {
        if let Some(sender) = self.wap.get() {
            let duties: WapSnapshot<E> = schedule
                .committees
                .values()
                .filter_map(|entry| entry.wap.as_ref().map(Arc::downgrade))
                .collect();
            // Subscription refreshes can repeat the identical live input set.
            // Do not wake the network task and rescan trackers for those.
            sender.send_if_modified(|previous| {
                if previous.len() == duties.len()
                    && previous.iter().zip(duties.iter()).all(|(a, b)| a.ptr_eq(b))
                {
                    return false;
                }
                *previous = duties;
                true
            });
        }
    }

    pub(super) fn prepared_for_wap(
        &self,
        job: Attempt,
        input: &AttestationPq<E>,
        assignment: Hash256,
    ) {
        let Work::Committee(slot, committee, position) = job.work else {
            return;
        };
        let mut schedule = self.schedule.lock();
        if schedule.stopped || job.experiment.is_some() {
            return;
        }
        let Some(entry) = schedule.committees.get_mut(&(slot, committee, position)) else {
            return;
        };
        let Some(validator) = entry.validator else {
            return;
        };
        if entry.attempted != Some(job)
            || entry.invalidated_at > job.head_revision
            || (entry.pending.is_none() && entry.ready.is_none())
        {
            return;
        }
        let trace = pq_measurement::duty::prepared_committee_reference(
            slot.as_u64(),
            committee,
            position,
            validator,
            input.aggregation_bits.len(),
            entry.window.end,
        );
        entry.wap = Some(Arc::new(WapDuty {
            trace,
            input: input.clone(),
            assignment,
            position,
            validator,
            deadline: entry.window.end,
            claimed: Default::default(),
            stopped: Default::default(),
        }));
        self.wap_sender();
        self.notify_wap(&schedule);
    }

    pub(super) fn replace(
        &self,
        now: Duration,
        committees: CommitteeDuties,
        proposals: ProposalDuties,
        head_revision: u64,
    ) {
        let mut schedule = self.schedule.lock();
        if schedule.head_revision == head_revision {
            schedule.replace(now, committees, proposals);
            self.notify_wap(&schedule);
            schedule.duties_head_revision = head_revision;
            self.changed.notify_one();
        }
    }

    pub(crate) fn head_revision(&self) -> u64 {
        self.schedule.lock().head_revision
    }

    pub(super) fn local_registrations_changed(&self) {
        self.changed.notify_one();
    }

    fn is_unavailable(&self) -> bool {
        self.schedule.lock().unavailable
    }

    /// Preserve duties earlier than the updated head on the same chain. Reorgs and changes
    /// to a duty's voting head revoke results and wake any requests waiting for them.
    pub(crate) fn head_changed(&self, unchanged_before: Option<Slot>) {
        let mut schedule = self.schedule.lock();
        schedule.head_revision += 1;
        let revision = schedule.head_revision;
        for (&(slot, _, _), duty) in &mut schedule.committees {
            if unchanged_before.is_none_or(|new_slot| slot >= new_slot) {
                duty.wap = None;
                duty.invalidated_at = revision;
                duty.pending = None;
                duty.ready = None;
            }
        }
        self.notify_wap(&schedule);
        self.changed.notify_one();
    }

    pub(crate) fn aggregate_changed(&self) {
        self.schedule.lock().input_revision += 1;
        self.changed.notify_one();
    }

    pub(crate) fn measurement_aggregate_changed(&self) {
        self.schedule.lock().network_revision += 1;
        self.changed.notify_one();
    }

    pub(super) fn accept_committee_input(
        &self,
        now: Duration,
        slot: Slot,
        committee: u64,
        debug_window: Option<(Window, Duration)>,
    ) -> bool {
        let mut schedule = self.schedule.lock();
        let key = (slot, committee, 0);
        if let Some((window, publish_until)) = debug_window
            && now < window.start
            && !schedule.committees.contains_key(&key)
        {
            schedule.generation += 1;
            let generation = schedule.generation;
            let invalidated_at = schedule.head_revision;
            schedule.committees.insert(
                key,
                Committee {
                    window,
                    publish_until,
                    generation,
                    invalidated_at,
                    wap: None,
                    validator: None,
                    pending: None,
                    ready: None,
                    experiment: None,
                    priority: 0,
                    attempted: None,
                    revision: 0,
                },
            );
            self.changed.notify_one();
        }
        schedule
            .committees
            .iter()
            .any(|(&(duty_slot, duty_committee, _), duty)| {
                duty_slot == slot
                    && duty_committee == committee
                    && duty.experiment.is_none()
                    && now < duty.window.start
            })
    }

    pub(super) fn committee_changed(
        &self,
        now: Duration,
        slot: Slot,
        committee: u64,
        priority: usize,
    ) {
        for (&(duty_slot, duty_committee, _), duty) in self.schedule.lock().committees.iter_mut() {
            if duty_slot == slot
                && duty_committee == committee
                && duty.attempted.is_none()
                && now < duty.window.start
            {
                duty.revision += 1;
                duty.priority = priority;
            }
        }
        self.changed.notify_one();
    }

    #[cfg(test)]
    pub(super) fn next(&self, now: Duration) -> Option<Attempt> {
        self.schedule.lock().next(now)
    }

    fn next_task(&self, now: Duration) -> Option<Attempt> {
        let mut schedule = self.schedule.lock();
        let job = schedule.next(now)?;
        let preparing = match job.work {
            Work::Committee(..) => &mut schedule.preparing_committee,
            Work::Initial(_) | Work::Improvement(_) => &mut schedule.preparing_proposal,
            Work::Fallback(_) => return None,
        };
        if *preparing {
            return None;
        }
        *preparing = true;
        Some(job)
    }

    fn task_finished(&self, job: Attempt) {
        let mut schedule = self.schedule.lock();
        match job.work {
            Work::Committee(slot, committee, position) => {
                schedule.preparing_committee = false;
                if let Some(duty) = schedule.committees.get_mut(&(slot, committee, position))
                    && duty.attempted == Some(job)
                {
                    duty.pending = None;
                    if duty.ready.is_none()
                        && let Some(wap) = duty.wap.take()
                    {
                        let _ = wap.stopped.set(pq_measurement::wap::End::Ineligible);
                        self.notify_wap(&schedule);
                    }
                }
            }
            Work::Initial(_) | Work::Improvement(_) => schedule.preparing_proposal = false,
            Work::Fallback(_) => {}
        }
        self.changed.notify_one();
    }

    pub(super) async fn wait(&self, now: Duration) {
        let next = self.schedule.lock().next_wake(now);
        if let Some(next) = next {
            tokio::select! {
                _ = self.changed.notified() => {},
                _ = tokio::time::sleep(next.saturating_sub(now)) => {},
            }
        } else {
            self.changed.notified().await;
        }
    }

    pub(super) fn ready(&self, job: Attempt) -> Option<Arc<PreparedAttestations<E>>> {
        self.schedule
            .lock()
            .proposals
            .get(&job.work.slot())
            .filter(|duty| duty.generation == job.generation)
            .and_then(|duty| duty.ready.clone())
    }

    pub(crate) fn snapshot(
        &self,
        slot: Slot,
        now: Duration,
        start: Duration,
        slot_duration: Duration,
    ) -> Option<Arc<PreparedAttestations<E>>> {
        let mut schedule = self.schedule.lock();
        schedule.expire(now);
        let expires = start.saturating_add(slot_duration);
        if now >= expires || start > now.saturating_add(slot_duration) {
            return None;
        }
        if let Some((_, ready)) = schedule.snapshots.get(&slot) {
            return ready.clone();
        }
        let ready = if schedule
            .proposals
            .get(&slot)
            .is_some_and(|duty| duty.experiment.is_some())
        {
            None
        } else {
            schedule.proposals.remove(&slot).and_then(|duty| {
                if duty.ready.is_none() {
                    metrics::inc_counter(&metrics::PQ_PROOF_DEADLINE_MISSES);
                    warn!(%slot, "PQ proposal reached its snapshot without a prepared proof");
                }
                duty.ready
            })
        };
        schedule.snapshots.insert(slot, (expires, ready.clone()));
        schedule.reservation_revision += 1;
        debug!(%slot, ready = ready.is_some(), active = ?schedule.active, "PQ proposal took its preparation snapshot");
        self.changed.notify_one();
        ready
    }

    pub(super) fn skip(&self, job: Attempt) {
        let mut schedule = self.schedule.lock();
        if schedule.attempt(job.work) == Some(job) {
            schedule.mark_attempt(job);
            if matches!(job.work, Work::Committee(..)) {
                schedule.reservation_revision += 1;
            }
        }
    }

    #[cfg(test)]
    pub(super) fn save(
        &self,
        now: Duration,
        job: Attempt,
        checked_head: u64,
        ready: Arc<PreparedAttestations<E>>,
    ) {
        self.save_candidate(|| Some(now), job, checked_head, ready, true);
    }

    pub(super) fn save_candidate(
        &self,
        clock: impl FnOnce() -> Option<Duration>,
        job: Attempt,
        checked_head: u64,
        ready: Arc<PreparedAttestations<E>>,
        merged: bool,
    ) -> Option<Duration> {
        let mut schedule = self.schedule.lock();
        let now = clock()?;
        schedule.expire(now);
        if schedule.stopped || schedule.head_revision != checked_head {
            return None;
        }
        let slot = job.work.slot();
        let duty = schedule.proposals.get_mut(&slot)?;
        if duty.generation != job.generation || now >= duty.window.end {
            return None;
        }
        debug!(%slot, participation = ready.participation, records = ready.attestations.len(), "Saved PQ proposal proof");
        duty.ready = Some(ready);
        // A better single-child replacement does not consume an improvement round.
        if merged || duty.round == 0 {
            duty.round = job.round;
        }
        duty.depth = job.depth.saturating_add(u64::from(merged));
        duty.attempted = None;
        self.changed.notify_one();
        Some(now)
    }

    pub(super) fn register_measurement(
        &self,
        id: u64,
        now: Duration,
        committee: Option<((Slot, u64), Window)>,
        proposal: Option<(Slot, Window)>,
    ) -> bool {
        let mut schedule = self.schedule.lock();
        if schedule.stopped
            || schedule.unavailable
            || schedule.measurements_suspended
            || committee.is_some_and(|(key, window)| {
                now >= window.start || schedule.committees.contains_key(&(key.0, key.1, 0))
            })
            || proposal.is_some_and(|(slot, window)| {
                now >= window.start
                    || schedule.proposals.contains_key(&slot)
                    || schedule.snapshots.contains_key(&slot)
            })
        {
            return false;
        }
        schedule.generation += 1;
        let generation = schedule.generation;
        if let Some((key, window)) = committee {
            schedule.committees.insert(
                (key.0, key.1, 0),
                Committee {
                    window,
                    publish_until: window.end,
                    generation,
                    invalidated_at: 0,
                    wap: None,
                    validator: None,
                    pending: None,
                    ready: None,
                    experiment: Some(id),
                    priority: 0,
                    attempted: None,
                    revision: 0,
                },
            );
        }
        if let Some((slot, window)) = proposal {
            schedule.proposals.insert(
                slot,
                Proposal {
                    window,
                    snapshot_forecast: window.end,
                    validator: None,
                    experiment: Some(id),
                    generation,
                    round: 0,
                    depth: 0,
                    backend_calls: 0,
                    ready: None,
                    last_merge: None,
                    attempted: None,
                },
            );
        }
        schedule.reservation_revision += 1;
        self.changed.notify_one();
        true
    }

    pub(super) fn measurement_committee_changed(
        &self,
        slot: Slot,
        committee: u64,
        priority: usize,
    ) {
        if let Some(duty) = self
            .schedule
            .lock()
            .committees
            .get_mut(&(slot, committee, 0))
            && duty.experiment.is_some()
        {
            duty.revision += 1;
            duty.priority = priority;
            self.changed.notify_one();
        }
    }

    pub(super) fn withdraw_measurements(&self) {
        self.remove_measurements(false);
    }

    pub(super) fn suspend_measurements(&self) {
        self.remove_measurements(true);
    }

    fn remove_measurements(&self, suspend: bool) {
        let mut schedule = self.schedule.lock();
        schedule.measurements_suspended |= suspend;
        let previous = schedule.committees.len() + schedule.proposals.len();
        schedule
            .committees
            .retain(|_, duty| duty.experiment.is_none());
        schedule
            .proposals
            .retain(|_, duty| duty.experiment.is_none());
        if previous != schedule.committees.len() + schedule.proposals.len() {
            schedule.reservation_revision += 1;
            self.changed.notify_one();
        }
    }

    pub(super) fn measurement_snapshot(
        &self,
        slot: Slot,
        id: u64,
        now: Duration,
    ) -> (
        Option<Arc<PreparedAttestations<E>>>,
        u64,
        u64,
        u64,
        Option<(u64, Option<u64>)>,
    ) {
        let mut schedule = self.schedule.lock();
        let active = schedule.active_job;
        if !schedule
            .proposals
            .get(&slot)
            .is_some_and(|duty| duty.experiment == Some(id) && now >= duty.window.end)
        {
            return (None, 0, 0, 0, active);
        }
        let ready = schedule.proposals.remove(&slot);
        schedule.reservation_revision += 1;
        self.changed.notify_one();
        ready.map_or((None, 0, 0, 0, active), |duty| {
            (
                duty.ready,
                duty.round,
                duty.depth,
                duty.backend_calls,
                active,
            )
        })
    }

    pub(crate) fn active_job(&self) -> Option<(u64, Option<u64>)> {
        self.schedule.lock().active_job
    }

    pub(super) fn is_ready_for_observation(&self) -> bool {
        !self.is_unavailable()
    }

    pub(super) fn start(self: &Arc<Self>, now: Duration, job: Attempt) -> Option<Active<E>> {
        self.start_job(|| Some(now), job, None)
    }

    pub(super) fn start_committee(
        self: &Arc<Self>,
        clock: impl FnOnce() -> Option<Duration>,
        job: Attempt,
        data_root: Option<Hash256>,
    ) -> Option<Active<E>> {
        self.start_job(clock, job, data_root)
    }

    fn start_job(
        self: &Arc<Self>,
        clock: impl FnOnce() -> Option<Duration>,
        job: Attempt,
        data_root: Option<Hash256>,
    ) -> Option<Active<E>> {
        let mut schedule = self.schedule.lock();
        let now = clock()?;
        let next = schedule.next(now)?;
        // New aggregates do not invalidate a checked proposal batch. Use the latest
        // schedule for priority and admission, and the original revision for retry.
        if next.work != job.work
            || next.generation != job.generation
            || next.head_revision != job.head_revision
            || (matches!(job.work, Work::Committee(..))
                && next.input_revision != job.input_revision)
        {
            return None;
        }
        if let Work::Improvement(slot) = job.work
            && !schedule.improvement_fits(now, slot)
        {
            return None;
        }
        let reserved_start = match job.work {
            Work::Committee(slot, committee, position) => schedule
                .committees
                .get(&(slot, committee, position))
                .map(|duty| duty.window.start),
            Work::Initial(slot) => schedule.proposals.get(&slot).map(|duty| duty.window.start),
            _ => None,
        };
        let reserve_delay = reserved_start.map(|start| now.saturating_sub(start));
        let next_reservation = schedule.next_reservation(now);
        let (deadline, nominal_committee_due) = match job.work {
            Work::Committee(slot, committee, position) => schedule
                .committees
                .get(&(slot, committee, position))
                .map_or((None, None), |duty| {
                    (Some(duty.publish_until), Some(duty.window.end))
                }),
            Work::Initial(slot) | Work::Improvement(slot) => (
                schedule
                    .proposals
                    .get(&slot)
                    .map(|duty| duty.snapshot_forecast),
                None,
            ),
            Work::Fallback(_) => (None, None),
        };
        let estimate = if let Work::Improvement(slot) = job.work {
            schedule.proposals.get(&slot).and_then(Schedule::estimate)
        } else {
            None
        };
        if matches!(job.work, Work::Initial(_) | Work::Improvement(_))
            && let Some(duty) = schedule.proposals.get_mut(&job.work.slot())
        {
            duty.backend_calls = duty.backend_calls.saturating_add(1);
        }
        schedule.active = Some(job.work);
        schedule.mark_attempt(job);
        if let Work::Committee(slot, committee, position) = job.work
            && let Some(root) = data_root
            && let Some(duty) = schedule.committees.get_mut(&(slot, committee, position))
        {
            duty.pending = Some((root, watch::channel(()).0));
        }
        debug!(work = ?job.work, ?reserve_delay, "Starting scheduled PQ proving work");
        Some(Active {
            scheduler: Arc::clone(self),
            work: job.work,
            generation: Some(job.generation),
            next_reservation,
            deadline,
            nominal_committee_due,
            estimate,
            completed: false,
        })
    }

    pub(crate) fn start_fallback(
        self: &Arc<Self>,
        now: Duration,
        slot: Slot,
        deadline: Duration,
    ) -> Option<Active<E>> {
        let mut schedule = self.schedule.lock();
        schedule.expire(now);
        if schedule.stopped
            || now >= deadline
            || schedule.active.is_some()
            || schedule.unavailable
            || schedule.fallbacks.contains_key(&slot)
            || schedule.due(now).is_some_and(|(end, _)| end < deadline)
        {
            return None;
        }
        let work = Work::Fallback(slot);
        schedule.active = Some(work);
        schedule.fallbacks.insert(slot, deadline);
        debug!(%slot, "Starting PQ proposal fallback proof");
        Some(Active {
            scheduler: Arc::clone(self),
            work,
            generation: None,
            next_reservation: schedule.next_reservation(now),
            deadline: Some(deadline),
            nominal_committee_due: None,
            estimate: None,
            completed: false,
        })
    }

    pub(super) fn committee_result_is_current(&self, now: Duration, job: Attempt) -> bool {
        let Work::Committee(slot, committee, position) = job.work else {
            return false;
        };
        let schedule = self.schedule.lock();
        schedule
            .committees
            .get(&(slot, committee, position))
            .is_some_and(|duty| {
                !schedule.stopped
                    && (job.experiment.is_none() || schedule.head_revision == job.head_revision)
                    && duty.generation == job.generation
                    && duty.invalidated_at <= job.head_revision
                    && now < duty.publish_until
            })
    }

    pub(super) fn reuse_committee_result(
        &self,
        now: Duration,
        job: Attempt,
        data_root: Hash256,
        attestation: &AttestationPq<E>,
        statement: &pq_prover::Statement,
    ) -> bool {
        let Work::Committee(slot, committee, position) = job.work else {
            return false;
        };
        let mut schedule = self.schedule.lock();
        if schedule.next(now) != Some(job) {
            return false;
        }
        let cached = schedule
            .committees
            .range((slot, committee, 0)..=(slot, committee, u64::MAX))
            .filter_map(|(_, duty)| duty.ready.as_ref())
            .find(|(root, result)| {
                *root == data_root
                    && result.statement == *statement
                    && result.attestation == *attestation
            })
            .cloned();
        let Some(cached) = cached else {
            return false;
        };
        let Some(duty) = schedule.committees.get_mut(&(slot, committee, position)) else {
            return false;
        };
        duty.ready = Some(cached);
        duty.attempted = Some(job);
        schedule.reservation_revision += 1;
        true
    }

    pub(super) fn save_committee_result(
        &self,
        clock: impl FnOnce() -> Option<Duration>,
        job: Attempt,
        result: CommitteeResult<E>,
        install: impl FnOnce(Duration),
    ) -> bool {
        let Work::Committee(slot, committee, position) = job.work else {
            return false;
        };
        let mut schedule = self.schedule.lock();
        if schedule.stopped {
            return false;
        }
        let Some(duty) = schedule.committees.get_mut(&(slot, committee, position)) else {
            return false;
        };
        let Some(now) = clock() else {
            return false;
        };
        if duty.attempted != Some(job)
            || duty.invalidated_at > job.head_revision
            || now >= duty.publish_until
        {
            return false;
        }
        let Some((root, pending)) = duty.pending.take() else {
            return false;
        };
        duty.ready = Some((root, result));
        install(now);
        drop(pending);
        true
    }

    pub(super) fn committee_result(
        &self,
        clock: impl FnOnce() -> Option<Duration>,
        key: CommitteeKey,
        data_root: Hash256,
        validator_index: Option<u64>,
    ) -> Option<CommitteeResult<E>> {
        let schedule = self.schedule.lock();
        let duty = schedule.committees.get(&key)?;
        let (root, result) = duty.ready.as_ref()?;
        (!schedule.stopped
            && clock().is_some_and(|now| now < duty.publish_until)
            && *root == data_root
            && validator_index.is_none_or(|validator| duty.validator == Some(validator)))
        .then(|| Arc::clone(result))
    }

    pub(super) async fn wait_for_committee_result(
        &self,
        clock: impl FnOnce() -> Option<Duration>,
        key: CommitteeKey,
        data_root: Hash256,
        validator_index: Option<u64>,
    ) {
        let pending = {
            let schedule = self.schedule.lock();
            schedule.committees.get(&key).and_then(|duty| {
                let (root, pending) = duty.pending.as_ref()?;
                let now = clock()?;
                (!schedule.stopped
                    && now < duty.publish_until
                    && *root == data_root
                    && validator_index.is_none_or(|validator| duty.validator == Some(validator)))
                .then(|| (pending.subscribe(), duty.publish_until - now))
            })
        };
        if let Some((mut pending, remaining)) = pending {
            // The sender is dropped after installation, invalidation or worker failure.
            let _ = tokio::time::timeout(remaining, pending.changed()).await;
        }
    }

    pub(super) fn improvement_can_merge(&self, now: Duration, job: Attempt) -> bool {
        match job.work {
            Work::Improvement(slot) => self.schedule.lock().improvement_fits(now, slot),
            _ => false,
        }
    }
}

// Cancelling the async driver closes the schedule, while the owned RPC still runs to completion.
struct Driver<E: EthSpec>(Arc<ProverScheduler<E>>);

impl<E: EthSpec> Drop for Driver<E> {
    fn drop(&mut self) {
        let mut schedule = self.0.schedule.lock();
        schedule.stopped = true;
        for duty in schedule.committees.values_mut() {
            if let Some(wap) = duty.wap.take() {
                let _ = wap.stopped.set(pq_measurement::wap::End::Cancelled);
            }
        }
        self.0.notify_wap(&schedule);
    }
}

impl<T: BeaconChainTypes> BeaconChain<T> {
    pub fn start_pq_aggregation(self: &Arc<Self>) {
        if !self.spec.is_pq_scheduled() || self.pq_provers.is_none() {
            return;
        }
        self.start_pq_duty_updates();
        let chain = Arc::clone(self);
        self.task_executor.spawn(async move {
            let Some(provers) = &chain.pq_provers else { return; };
            let scheduler = Driver(Arc::clone(&provers.scheduler));
            loop {
                if scheduler.0.is_unavailable() && chain.has_pq_local_validators().await {
                    error!(reason = PROVER_LOST.message(), "Shutting down beacon node");
                    if let Err(error) = chain.shutdown_sender().try_send(PROVER_LOST) {
                        error!(?error, "Unable to send PQ prover shutdown signal");
                    }
                    return;
                }

                let Some(now) = chain.slot_clock.now_duration() else { return; };
                let Some(job) = scheduler.0.next_task(now) else {
                    scheduler.0.wait(now).await;
                    continue;
                };
                let owner = Arc::clone(&chain);
                let worker_scheduler = Arc::clone(&scheduler.0);
                let trace = chain.pq_measurement.job(job, now);
                chain.task_executor.spawn_blocking(move || {
                    let result = match job.work() {
                        Work::Committee(slot, committee, position) => owner.prove_pq_committee(job, slot, committee, position, &trace),
                        Work::Initial(slot) | Work::Improvement(slot) => owner.prepare_pq_attestations_with_trace(job, slot, &trace),
                        Work::Fallback(_) => Ok(()),
                    };
                    if let Err(error) = result {
                        trace.emit("job_outcome", "failed", owner.slot_clock.now_duration().unwrap_or(now), || json!({}));
                        worker_scheduler.skip(job);
                        debug!(work = ?job.work(), ?error, "Unable to finish PQ proving job");
                    }
                    worker_scheduler.task_finished(job);
                }, "pq_prover_job");
            }
        }, "pq_prover_scheduler");
    }
}

/// Moved into the blocking RPC closure. Dropping an observer never drops this token.
pub(crate) struct Active<E: EthSpec> {
    scheduler: Arc<ProverScheduler<E>>,
    work: Work,
    generation: Option<u64>,
    next_reservation: Option<Duration>,
    deadline: Option<Duration>,
    nominal_committee_due: Option<Duration>,
    estimate: Option<Duration>,
    completed: bool,
}

impl<E: EthSpec> Active<E> {
    #[cfg(test)]
    pub(crate) fn run(
        self,
        backend: impl FnOnce() -> Result<pq_prover::Proof, Error>,
    ) -> Result<pq_prover::Proof, Error> {
        let started = Instant::now();
        let result = backend();
        self.complete(&result, started.elapsed());
        result
    }

    pub(crate) fn run_observed(
        self,
        job: &Job<E>,
        experiment: Option<u64>,
        clock: impl Fn() -> Option<Duration>,
        backend: impl FnOnce() -> Result<pq_prover::Proof, Error>,
    ) -> Result<pq_prover::Proof, Error> {
        let backend_calls = {
            let mut schedule = self.scheduler.schedule.lock();
            schedule.active_job = Some((job.id, experiment));
            schedule
                .proposals
                .get(&self.work.slot())
                .map(|duty| duty.backend_calls)
        };
        let started_wall = clock().unwrap_or_default();
        let wait = job.queue_wait();
        job.latency("queue", wait);
        job.emit("proof_started", "started", started_wall, || {
            json!({
                "queue_wait_ns": measurement::ns(wait),
            "backend_call_count": backend_calls,
                "estimated_ns": self.estimate.map(measurement::ns),
                "next_reservation_wall_ns": self.next_reservation.map(measurement::ns),
                "useful_deadline_wall_ns": self.deadline.map(measurement::ns),
                "nominal_publish_wall_ns": self.nominal_committee_due.map(measurement::ns),
                "margin_ns": measurement::ns(SAFETY_MARGIN),
            })
        });
        let started = Instant::now();
        let result = backend();
        let elapsed = started.elapsed();
        let finished = clock().unwrap_or(started_wall.saturating_add(elapsed));
        let deadline = self.deadline;
        let late = self
            .nominal_committee_due
            .or(deadline)
            .is_some_and(|end| finished >= end);
        self.complete(&result, elapsed);
        job.latency("backend", elapsed);
        job.emit("proof_finished", if result.is_ok() { "success" } else { "failed" }, finished, || json!({
            "backend_duration_ns": measurement::ns(elapsed),
            "late": late,
            "past_useful_deadline": deadline.is_some_and(|end| finished >= end),
            "proof_bytes": result.as_ref().ok().map(pq_prover::Proof::len),
            "proof_id": result.as_ref().ok().map(|proof| measurement::proof_id(proof.as_bytes())),
        }));
        result
    }

    fn complete(mut self, result: &Result<pq_prover::Proof, Error>, elapsed: Duration) {
        let uncertain = matches!(result, Err(Error::BackendPanicked));
        let mut schedule = self.scheduler.schedule.lock();
        schedule.active = None;
        schedule.active_job = None;
        if matches!(self.work, Work::Committee(..)) {
            schedule.reservation_revision += 1;
        }
        schedule.unavailable |= uncertain;
        let measured_merge = matches!(
            result,
            Ok(_) | Err(Error::ProvingFailed(_) | Error::ClaimsMismatch { .. })
        );
        if measured_merge
            && matches!(self.work, Work::Initial(_) | Work::Improvement(_))
            && let Some(duty) = schedule.proposals.get_mut(&self.work.slot())
            && Some(duty.generation) == self.generation
        {
            duty.last_merge = Some(elapsed);
        }
        debug!(work = ?self.work, ?elapsed, uncertain, "PQ backend request returned");
        if uncertain {
            warn!("PQ proving lane is unavailable after an internal leanVM failure");
        }
        self.completed = true;
        self.scheduler.changed.notify_one();
    }
}

impl<E: EthSpec> Drop for Active<E> {
    fn drop(&mut self) {
        if !self.completed {
            let mut schedule = self.scheduler.schedule.lock();
            schedule.active = None;
            schedule.active_job = None;
            schedule.unavailable = true;
            warn!("PQ proving operation exited without a completion");
            self.scheduler.changed.notify_one();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use pq_prover::Proof;
    use types::MinimalEthSpec;

    type Scheduler = ProverScheduler<MinimalEthSpec>;
    const TARGET: Slot = Slot::new(2);

    fn seconds(secs: u64) -> Duration {
        Duration::from_secs(secs)
    }

    fn proposal() -> ProposalDuties {
        let (window, forecast) = proposal_window(Duration::ZERO, seconds(24), seconds(12));
        BTreeMap::from([(TARGET, (window, forecast, 0))])
    }

    fn committee(committee: u64) -> CommitteeDuties {
        let window = committee_window(seconds(12), seconds(3), seconds(6));
        BTreeMap::from([((Slot::new(1), committee, 0), (window, seconds(33), 0))])
    }

    fn candidate(
        single_committee: bool,
        participation: u64,
    ) -> Arc<PreparedAttestations<MinimalEthSpec>> {
        Arc::new(PreparedAttestations {
            attestations: vec![],
            statements: vec![],
            proof: Default::default(),
            participation,
            single_committee,
            standalone: true,
        })
    }

    fn committee_candidate(slot: Slot) -> CommitteeResult<MinimalEthSpec> {
        Arc::new(CompactIndexedAttestationPq {
            attestation: AttestationPq {
                data: types::AttestationData {
                    slot,
                    ..Default::default()
                },
                committee_bits: Default::default(),
                aggregation_bits: ssz::ProgressiveBitList::with_capacity(1),
            },
            attesting_indices: vec![0],
            statement: pq_prover::Statement {
                pubkeys: vec![],
                message: [0; 32],
                leaf_index: 0,
            },
            proof: Default::default(),
        })
    }

    #[test]
    fn wap_preparation_is_live_only_for_the_current_local_attempt() {
        let scheduler = Arc::new(Scheduler::default());
        let mut duties = scheduler.subscribe_wap();
        let slot = Slot::new(1);
        let cutoff = Duration::from_millis(16_500);
        scheduler.replace(seconds(12), committee(0), BTreeMap::new(), 0);
        let job = scheduler.next(cutoff).unwrap();
        let _active = scheduler
            .start_committee(|| Some(cutoff), job, Some(Hash256::ZERO))
            .unwrap();
        assert!(duties.borrow().is_empty());
        let local = committee_candidate(slot);
        scheduler.prepared_for_wap(job, &local.attestation, Hash256::ZERO);
        let weak = duties.borrow_and_update()[0].clone();
        assert_eq!(weak.upgrade().unwrap().deadline, seconds(18));
        scheduler.head_changed(Some(Slot::new(2)));
        assert!(!duties.has_changed().unwrap());
        assert!(weak.upgrade().is_some());
        scheduler.head_changed(None);
        assert!(weak.upgrade().is_none());
        scheduler.prepared_for_wap(job, &local.attestation, Hash256::ZERO);
        assert!(duties.borrow().is_empty());
    }

    #[test]
    fn wap_aborted_attempt_and_shutdown_are_not_proof_replacement() {
        for shutdown in [false, true] {
            let scheduler = Arc::new(Scheduler::default());
            let duties = scheduler.subscribe_wap();
            let cutoff = Duration::from_millis(16_500);
            scheduler.replace(seconds(12), committee(0), BTreeMap::new(), 0);
            let job = scheduler.next(cutoff).unwrap();
            let _active = scheduler
                .start_committee(|| Some(cutoff), job, Some(Hash256::ZERO))
                .unwrap();
            let local = committee_candidate(Slot::new(1));
            scheduler.prepared_for_wap(job, &local.attestation, Hash256::ZERO);
            let duty = duties.borrow()[0].upgrade().unwrap();
            if shutdown {
                drop(Driver(Arc::clone(&scheduler)));
                assert!(matches!(
                    duty.stopped.get(),
                    Some(pq_measurement::wap::End::Cancelled)
                ));
            } else {
                scheduler.task_finished(job);
                assert!(matches!(
                    duty.stopped.get(),
                    Some(pq_measurement::wap::End::Ineligible)
                ));
            }
            assert!(duties.borrow().is_empty());
        }
    }

    #[tokio::test]
    async fn committee_publication_wait_tracks_exact_inflight_job() {
        let scheduler = Arc::new(Scheduler::default());
        let slot = Slot::new(1);
        let key = (slot, 0, 0);
        let cutoff = Duration::from_millis(16_500);
        let nominal_due = seconds(18);
        let expiry = seconds(33);
        let root = Hash256::with_last_byte(1);
        scheduler.replace(seconds(12), committee(0), BTreeMap::new(), 0);
        let job = scheduler.next(cutoff).unwrap();
        let active = scheduler
            .start_committee(|| Some(cutoff), job, Some(root))
            .unwrap();

        let wait = scheduler.wait_for_committee_result(|| Some(nominal_due), key, root, Some(0));
        tokio::pin!(wait);
        assert!(futures::poll!(&mut wait).is_pending());
        for (key, query_root, validator) in [
            (key, Hash256::ZERO, 0),
            ((slot, 0, 1), root, 0),
            (key, root, 1),
        ] {
            let unmatched = scheduler.wait_for_committee_result(
                || Some(nominal_due),
                key,
                query_root,
                Some(validator),
            );
            tokio::pin!(unmatched);
            assert!(futures::poll!(&mut unmatched).is_ready());
        }

        // A normal head advance and its duty refresh retain the exact source-slot duty.
        let late = seconds(26);
        scheduler.head_changed(Some(Slot::new(2)));
        scheduler.replace(late, committee(0), BTreeMap::new(), 1);
        let result = committee_candidate(slot);
        active.complete(&Ok(Proof::default()), late - cutoff);
        assert!(scheduler.next(late).is_none());
        assert!(scheduler.save_committee_result(|| Some(late), job, Arc::clone(&result), |_| {}));
        wait.await;
        for _ in 0..2 {
            let cached = scheduler
                .committee_result(|| Some(late), key, root, Some(0))
                .unwrap();
            assert!(Arc::ptr_eq(&cached, &result));
        }
        assert!(
            scheduler
                .committee_result(|| Some(late), key, root, Some(1))
                .is_none()
        );
        assert!(
            scheduler
                .committee_result(|| Some(expiry), key, root, Some(0))
                .is_none()
        );
        scheduler.next(expiry);
        assert!(scheduler.schedule.lock().committees.is_empty());
    }

    #[tokio::test]
    async fn committee_publication_rejects_reorg_reassignment_and_expiry() {
        let slot = Slot::new(1);
        let key = (slot, 0, 0);
        let root = Hash256::with_last_byte(1);
        for revoke in ["reorg", "same_slot_head", "reassignment", "expiry"] {
            let scheduler = Arc::new(Scheduler::default());
            scheduler.replace(seconds(12), committee(0), BTreeMap::new(), 0);
            let job = scheduler.next(seconds(17)).unwrap();
            let active = scheduler
                .start_committee(|| Some(seconds(17)), job, Some(root))
                .unwrap();
            let wait =
                scheduler.wait_for_committee_result(|| Some(seconds(18)), key, root, Some(0));
            tokio::pin!(wait);
            assert!(futures::poll!(&mut wait).is_pending());
            let now = match revoke {
                "reorg" => {
                    scheduler.head_changed(None);
                    seconds(20)
                }
                "same_slot_head" => {
                    scheduler.head_changed(Some(slot));
                    seconds(20)
                }
                "reassignment" => {
                    let mut new = committee(0);
                    new.get_mut(&key).unwrap().2 = 1;
                    scheduler.replace(seconds(17), new, BTreeMap::new(), 0);
                    seconds(20)
                }
                _ => seconds(33),
            };
            active.complete(&Ok(Proof::default()), seconds(1));
            assert!(!scheduler.save_committee_result(
                || Some(now),
                job,
                committee_candidate(slot),
                |_| panic!("revoked result was installed"),
            ));
            assert!(
                scheduler
                    .committee_result(|| Some(now), key, root, Some(0))
                    .is_none()
            );
            scheduler.next(now);
            assert!(futures::poll!(&mut wait).is_ready(), "{revoke}");
        }
    }

    #[test]
    fn pq_late_result_leaves_proving_admission_order_and_drops_overdue_work() {
        let scheduler = Arc::new(Scheduler::default());
        let old_slot = Slot::new(1);
        let next_slot = Slot::new(2);
        let root = Hash256::ZERO;
        let mut duties = committee(0);
        duties.insert(
            (old_slot, 0, 1),
            (
                Window {
                    start: seconds(17),
                    end: seconds(19),
                },
                seconds(33),
                1,
            ),
        );
        duties.insert(
            (next_slot, 0, 0),
            (
                Window {
                    start: seconds(29),
                    end: seconds(32),
                },
                seconds(45),
                2,
            ),
        );
        let (proposal_window, forecast) = proposal_window(seconds(12), seconds(36), seconds(12));
        scheduler.replace(
            seconds(12),
            duties,
            BTreeMap::from([(Slot::new(3), (proposal_window, forecast, 3))]),
            0,
        );
        let started = Duration::from_millis(16_500);
        let old = scheduler.next(started).unwrap();
        let active = scheduler
            .start_committee(|| Some(started), old, Some(root))
            .unwrap();
        // The old native call already occupies the lane across later windows.
        let late = seconds(30);
        assert!(scheduler.next(late).is_none());
        active.complete(&Ok(Proof::default()), late - started);
        assert!(scheduler.save_committee_result(
            || Some(late),
            old,
            committee_candidate(old_slot),
            |_| {},
        ));
        // Publishing the result needs no prover reservation. Normal earliest-deadline
        // ordering still runs the eligible next-slot work before the later proposal deadline.
        let next = scheduler.next(late).unwrap();
        assert_eq!(next.work(), Work::Committee(next_slot, 0, 0));
        scheduler.skip(next);
        assert_eq!(
            scheduler.next(late).unwrap().work(),
            Work::Initial(Slot::new(3))
        );
        assert!(
            !scheduler
                .schedule
                .lock()
                .committees
                .contains_key(&(old_slot, 0, 1))
        );
    }

    #[test]
    fn committee_publication_serves_on_time_results_without_waiting() {
        let scheduler = Arc::new(Scheduler::default());
        let slot = Slot::new(1);
        let key = (slot, 0, 0);
        let root = Hash256::with_last_byte(1);
        scheduler.replace(seconds(12), committee(0), BTreeMap::new(), 0);
        let now = seconds(17);
        let job = scheduler.next(now).unwrap();
        let active = scheduler
            .start_committee(|| Some(now), job, Some(root))
            .unwrap();
        active.complete(&Ok(Proof::default()), Duration::from_millis(100));
        assert!(scheduler.save_committee_result(
            || Some(now),
            job,
            committee_candidate(slot),
            |_| {}
        ));
        assert!(
            scheduler
                .committee_result(|| Some(now), key, root, Some(0))
                .is_some()
        );
        scheduler.head_changed(None);
        assert!(
            scheduler
                .committee_result(|| Some(now), key, root, Some(0))
                .is_none()
        );
    }

    #[test]
    fn measurement_respects_reservation_and_snapshot_boundary() {
        let scheduler = Arc::new(Scheduler::default());
        let committee_slot = Slot::new(1);
        let window = committee_window(seconds(12), seconds(3), seconds(6));
        let proposal = Window {
            start: seconds(8),
            end: seconds(24),
        };
        assert!(scheduler.register_measurement(
            0,
            seconds(1),
            Some(((committee_slot, 0), window)),
            Some((TARGET, proposal))
        ));
        scheduler.replace(seconds(2), BTreeMap::new(), BTreeMap::new(), 0);
        let initial = scheduler.next(seconds(8)).unwrap();
        assert_eq!(initial.experiment(), Some(0));
        assert_eq!(initial.round(), 1);
        scheduler
            .save_candidate(|| Some(seconds(8)), initial, 0, candidate(true, 1), false)
            .unwrap();

        let boundary = seconds(14);
        let improve = scheduler.next(boundary).unwrap();
        assert_eq!(improve.round(), 2);
        assert_eq!(improve.depth(), 0);
        assert!(
            scheduler
                .start(boundary + Duration::from_millis(1), improve)
                .is_none()
        );

        let deadline = seconds(24);
        assert!(
            scheduler
                .save_candidate(|| Some(deadline), improve, 0, candidate(true, 2), true)
                .is_none()
        );
        let (ready, round, depth, calls, _) = scheduler.measurement_snapshot(TARGET, 0, deadline);
        assert_eq!(ready.unwrap().participation, 1);
        assert_eq!((round, depth, calls), (1, 0, 0));
        assert!(scheduler.next(deadline).is_none());
    }

    #[test]
    fn staggered_local_positions_have_separate_reservations() {
        let scheduler = Arc::new(Scheduler::default());
        let slot = Slot::new(1);
        scheduler.replace(
            seconds(12),
            BTreeMap::from([
                (
                    (slot, 0, 0),
                    (
                        Window {
                            start: Duration::from_millis(16_800),
                            end: Duration::from_millis(19_200),
                        },
                        seconds(33),
                        0,
                    ),
                ),
                (
                    (slot, 0, 1),
                    (
                        Window {
                            start: Duration::from_millis(17_400),
                            end: Duration::from_millis(19_800),
                        },
                        seconds(33),
                        0,
                    ),
                ),
            ]),
            BTreeMap::new(),
            0,
        );
        scheduler.committee_changed(seconds(16), slot, 0, 1);
        let first = scheduler.next(Duration::from_millis(16_800)).unwrap();
        assert_eq!(first.work(), Work::Committee(slot, 0, 0));
        let active = scheduler
            .start(Duration::from_millis(16_800), first)
            .unwrap();
        assert!(scheduler.accept_committee_input(Duration::from_millis(17_000), slot, 0, None));
        scheduler.committee_changed(Duration::from_millis(17_000), slot, 0, 2);
        active.complete(&Ok(Proof::default()), Duration::from_millis(100));
        assert!(scheduler.next(Duration::from_millis(17_000)).is_none());
        let second = scheduler.next(Duration::from_millis(17_400)).unwrap();
        assert_eq!(second.work(), Work::Committee(slot, 0, 1));
        assert!(!scheduler.accept_committee_input(Duration::from_millis(17_400), slot, 0, None));
        assert_eq!(first.cutoff(), Duration::from_millis(16_800));
        assert_eq!(second.cutoff(), Duration::from_millis(17_400));
    }

    #[test]
    fn early_prover_schedules_initial_work_and_protects_known_reservations() {
        let scheduler = Arc::new(Scheduler::default());
        scheduler.replace(seconds(1), committee(0), proposal(), 0);
        assert!(scheduler.next(seconds(7)).is_none());
        let initial = scheduler.next(seconds(8)).unwrap();
        assert_eq!(initial.work(), Work::Initial(TARGET));
        let active = scheduler.start(seconds(8), initial).unwrap();
        active.complete(&Ok(Proof::default()), seconds(1));
        scheduler.save(seconds(8), initial, 0, candidate(true, 1));

        // Five measured seconds predict eight. The committee reserves 16.5.
        scheduler
            .schedule
            .lock()
            .proposals
            .get_mut(&TARGET)
            .unwrap()
            .last_merge = Some(seconds(5));
        let at_boundary = scheduler.next(seconds(8)).unwrap();
        assert_eq!(at_boundary.work(), Work::Improvement(TARGET));
        assert!(
            scheduler
                .start(seconds(8) + Duration::from_millis(1), at_boundary)
                .is_none()
        );

        let due = Duration::from_millis(16_500);
        let job = scheduler.next(due).unwrap();
        assert_eq!(job.work(), Work::Committee(Slot::new(1), 0, 0));
        let active = scheduler.start(due, job).unwrap();
        assert!(scheduler.next(seconds(18)).is_none());
        active.complete(&Ok(Proof::default()), seconds(1));

        scheduler
            .schedule
            .lock()
            .proposals
            .get_mut(&TARGET)
            .unwrap()
            .last_merge = Some(seconds(1));
        assert_eq!(
            scheduler.next(seconds(18)).unwrap().work(),
            Work::Improvement(TARGET)
        );
    }

    #[test]
    fn early_prover_dispatches_proposal_despite_new_aggregates() {
        let scheduler = Arc::new(Scheduler::default());
        scheduler.replace(seconds(1), committee(0), proposal(), 0);
        let initial = scheduler.next(seconds(8)).unwrap();
        scheduler.aggregate_changed();
        let active = scheduler.start(seconds(8), initial).unwrap();
        active.complete(&Ok(Proof::default()), seconds(1));
        scheduler.save(seconds(9), initial, 0, candidate(true, 1));

        let improvement = scheduler.next(seconds(9)).unwrap();
        scheduler.aggregate_changed();
        let active = scheduler.start(seconds(9), improvement).unwrap();
        let rejected = Err(Error::ProvingFailed("test failure".into()));
        active.complete(&rejected, seconds(4));
        let duty = scheduler.schedule.lock();
        assert_eq!(
            duty.proposals.get(&TARGET).unwrap().last_merge,
            Some(seconds(4))
        );
    }

    #[test]
    fn early_prover_refreshes_duties_and_drops_expired_or_withdrawn_jobs() {
        let scheduler = Arc::new(Scheduler::default());
        scheduler.replace(seconds(1), committee(0), proposal(), 0);
        let initial = scheduler.next(seconds(8)).unwrap();
        scheduler.skip(initial);
        assert!(
            scheduler.next(seconds(10)).is_none(),
            "wait for a changed input"
        );
        scheduler.aggregate_changed();
        assert_eq!(
            scheduler.next(seconds(10)).unwrap().work(),
            Work::Initial(TARGET)
        );

        let cutoff = Duration::from_millis(16_500);
        let old = scheduler.next(cutoff).unwrap();
        assert_eq!(old.work(), Work::Committee(Slot::new(1), 0, 0));
        assert!(scheduler.committee_result_is_current(cutoff, old));
        scheduler.head_changed(None);
        assert!(!scheduler.committee_result_is_current(cutoff, old));
        assert!(scheduler.start(cutoff, old).is_none());
        scheduler.replace(seconds(17), committee(0), proposal(), 0);
        assert!(
            scheduler.next(seconds(17)).is_none(),
            "reject stale head refresh"
        );
        scheduler.replace(seconds(17), committee(1), proposal(), 1);
        let current = scheduler.next(seconds(17)).unwrap();
        assert_eq!(current.work(), Work::Committee(Slot::new(1), 1, 0));
        assert!(scheduler.start(seconds(17), old).is_none());
        assert!(scheduler.start(seconds(18), current).is_none());
        assert!(scheduler.schedule.lock().committees.is_empty());
    }

    #[test]
    fn early_prover_uses_single_committee_estimate_and_reconsiders_after_reservation() {
        for single_committee in [false, true] {
            let scheduler = Arc::new(Scheduler::default());
            scheduler.replace(seconds(1), committee(0), proposal(), 0);
            let initial = scheduler.next(seconds(8)).unwrap();
            scheduler.save(seconds(8), initial, 0, candidate(single_committee, 1));

            let increase = scheduler.next(seconds(15)).unwrap();
            assert!(scheduler.start(seconds(15), increase).is_none());
            scheduler.skip(increase);
            let due = scheduler.next(Duration::from_millis(16_500)).unwrap();
            let active = scheduler.start(Duration::from_millis(16_500), due).unwrap();
            active.complete(&Ok(Proof::default()), seconds(1));

            let retry = scheduler.next(seconds(17)).unwrap();
            assert_eq!(retry.work(), Work::Improvement(TARGET));
            let observed = scheduler.start(seconds(17), retry);
            assert_eq!(observed.is_some(), single_committee);
            if let Some(active) = observed {
                active.complete(&Ok(Proof::default()), seconds(1));
            }

            if single_committee {
                scheduler.save(seconds(17), retry, 0, candidate(true, 2));
                for round in 3..=5 {
                    let job = scheduler.next(seconds(17)).unwrap();
                    scheduler
                        .start(seconds(17), job)
                        .unwrap()
                        .complete(&Ok(Proof::default()), seconds(1));
                    scheduler.save(seconds(17), job, 0, candidate(true, round));
                }
            }
        }
    }

    #[test]
    fn early_prover_snapshot_is_independent_of_running_improvement() {
        let scheduler = Arc::new(Scheduler::default());
        scheduler.replace(seconds(1), BTreeMap::new(), proposal(), 0);
        let initial = scheduler.next(seconds(8)).unwrap();
        let old = candidate(true, 1);
        scheduler.save(seconds(8), initial, 0, Arc::clone(&old));
        let improvement = scheduler.next(seconds(10)).unwrap();
        let active = scheduler.start(seconds(10), improvement).unwrap();

        let (continue_proof, backend_wait) = std::sync::mpsc::channel();
        let (report, caller) = tokio::sync::oneshot::channel();
        let backend = std::thread::spawn(move || {
            backend_wait.recv().unwrap();
            active.complete(&Ok(Proof::default()), seconds(1));
            let _ = report.send(());
        });

        // A caller disappearing cannot free the proving lane. Publication can take the ready Arc.
        drop(caller);
        let got = scheduler
            .snapshot(TARGET, seconds(24), seconds(24), seconds(12))
            .unwrap();
        assert!(Arc::ptr_eq(&got, &old));
        assert!(
            scheduler
                .start_fallback(seconds(24), TARGET, seconds(26))
                .is_none()
        );
        continue_proof.send(()).unwrap();
        backend.join().unwrap();

        scheduler.save(seconds(24), improvement, 0, candidate(true, 2));
        let retry = scheduler
            .snapshot(TARGET, seconds(25), seconds(24), seconds(12))
            .unwrap();
        assert!(Arc::ptr_eq(&retry, &old));
        assert!(
            scheduler
                .start_fallback(seconds(25), TARGET, seconds(26))
                .is_some()
        );
    }

    #[cfg(all(feature = "spec-minimal", not(debug_assertions)))]
    #[tokio::test]
    async fn early_prover_registered_shutdown_depends_on_local_interest() {
        use crate::test_utils::{BeaconChainHarness, EphemeralHarnessType};
        use eth2::types::ProposerPreparationData;
        use types::{Address, Epoch, ForkName, RelativeEpoch};

        type E = MinimalEthSpec;
        type Harness = BeaconChainHarness<EphemeralHarnessType<E>>;

        async fn shutdown(harness: &Harness) -> ShutdownReason {
            loop {
                if let Some(reason) = harness.shutdown_reasons().into_iter().next() {
                    return reason;
                }
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        }

        for register_proposer_first in [true, false] {
            let spec = Arc::new(ForkName::Pq.make_genesis_spec(E::default_spec()));
            let harness = Harness::builder(E::default())
                .spec(spec)
                .deterministic_keypairs(E::slots_per_epoch() as usize)
                .fresh_ephemeral_store()
                .mock_execution_layer()
                .build();
            let chain = &harness.chain;
            let scheduler = &chain.pq_provers.as_ref().unwrap().scheduler;
            let now = chain.slot_clock.now_duration().unwrap();

            if register_proposer_first {
                let registration = ProposerPreparationData {
                    validator_index: 0,
                    fee_recipient: Address::ZERO,
                };
                chain
                    .execution_layer
                    .as_ref()
                    .unwrap()
                    .update_proposer_preparation(Epoch::new(0), [(&registration, &None)])
                    .await;
            }
            chain.start_pq_aggregation();

            assert!(scheduler.start_fallback(now, Slot::new(0), now).is_none());
            let normal = scheduler
                .start_fallback(now, Slot::new(0), now + seconds(1))
                .unwrap();
            assert!(matches!(
                normal.run(|| Err(Error::InvalidInput("known completion".into()))),
                Err(Error::InvalidInput(_)),
            ));
            assert!(!scheduler.is_unavailable());
            assert!(harness.shutdown_reasons().is_empty());

            let failed = scheduler
                .start_fallback(now, Slot::new(1), now + seconds(1))
                .unwrap();
            assert!(matches!(
                failed.run(|| Err(Error::BackendPanicked)),
                Err(Error::BackendPanicked),
            ));
            assert!(scheduler.is_unavailable());
            assert!(
                scheduler
                    .start_fallback(now, Slot::new(2), now + seconds(1))
                    .is_none()
            );

            if !register_proposer_first {
                assert!(
                    tokio::time::timeout(Duration::from_millis(100), shutdown(&harness))
                        .await
                        .is_err(),
                    "an observer must stay up after the proving lane fails"
                );
                let state = harness.get_current_state();
                let duty = state
                    .get_attestation_duties(0, RelativeEpoch::Current)
                    .unwrap()
                    .unwrap();
                chain.register_pq_aggregation_duty(duty.slot, duty.index, 0);
            }

            assert_eq!(
                tokio::time::timeout(seconds(2), shutdown(&harness))
                    .await
                    .unwrap(),
                PROVER_LOST,
            );
            assert!(harness.shutdown_reasons().is_empty());
        }
    }

    #[test]
    fn early_prover_fails_closed_after_ambiguous_transport_error() {
        let scheduler = Arc::new(Scheduler::default());
        scheduler.replace(seconds(1), BTreeMap::new(), proposal(), 0);
        let job = scheduler.next(seconds(8)).unwrap();
        let active = scheduler.start(seconds(8), job).unwrap();
        active.complete(&Err(Error::BackendPanicked), seconds(1));
        assert!(
            scheduler
                .start_fallback(seconds(24), TARGET, seconds(26))
                .is_none()
        );
    }
}
