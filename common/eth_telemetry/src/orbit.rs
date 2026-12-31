//! Orbit records are owned by the production paths that observe them.
use crate::{Mode, Point, Recorder, Reference, orbit_global};
use serde_json::{Value, json};
use std::sync::{
    Arc, OnceLock,
    atomic::{AtomicBool, Ordering},
};
use std::time::{Duration, Instant, SystemTime};
use tokio::sync::Notify;

pub const DUTY_SCHEDULED: &str = "eth.orbit.duty_scheduled";
pub const DUTY_COMPLETED: &str = "eth.orbit.duty_completed";
pub const PROPOSAL_ATTEMPT: &str = "eth.orbit.proposal_attempt";
pub const BLOCK_VERIFICATION: &str = "eth.orbit.block_verification";

static DUTY_SCHEDULER_FINISHED: OnceLock<Notify> = OnceLock::new();

/// A guard owned by the scheduler until it has closed its outstanding duty records.
pub struct DutyScheduler(Option<&'static Notify>);

impl DutyScheduler {
    pub fn start() -> Self {
        Self(orbit_global().map(|_| DUTY_SCHEDULER_FINISHED.get_or_init(Notify::new)))
    }
}

impl Drop for DutyScheduler {
    fn drop(&mut self) {
        if let Some(finished) = self.0 {
            finished.notify_one();
        }
    }
}

/// Wait for the scheduler's exit cleanup before closing admission to the exporter.
pub async fn wait_for_duty_scheduler(timeout: Duration) -> bool {
    match DUTY_SCHEDULER_FINISHED.get() {
        Some(finished) => tokio::time::timeout(timeout, finished.notified())
            .await
            .is_ok(),
        None => true,
    }
}

pub struct Context {
    pub fork_digest: String,
    pub total_limit: u64,
    pub orbit_limit: u64,
    pub slashing_limit: u64,
    pub signature_bytes: usize,
    pub validator: bool,
    pub izar_scheduled: bool,
}

impl Context {
    pub fn for_izar<E: types::EthSpec>(
        spec: &types::ChainSpec,
        genesis_validators_root: types::Hash256,
        validator: bool,
    ) -> Self {
        use typenum::Unsigned;
        let epoch = spec.izar_fork_epoch.unwrap_or_else(E::genesis_epoch);
        let slashing_limit = if epoch >= spec.attester_slashings_disabled_epoch {
            0
        } else {
            2 * E::MaxAttesterSlashingsElectra::to_u64() * E::MaxValidatorsPerSlot::to_u64()
        };
        Self {
            fork_digest: format!(
                "0x{:08x}",
                u32::from_be_bytes(spec.compute_fork_digest(genesis_validators_root, epoch))
            ),
            total_limit: E::MaxAttestationSignaturesPerBlock::to_u64(),
            orbit_limit: E::MaxOrbitAttestationSignaturesPerBlock::to_u64(),
            slashing_limit,
            signature_bytes: xmss::XMSS_SIGNATURE_BYTES_LEN,
            validator,
            izar_scheduled: spec.is_izar_scheduled(),
        }
    }
}

pub fn context(
    genesis_root: &str,
    genesis_time: u64,
    slot_duration: Duration,
    revision: &str,
    deployment: &str,
    context: Context,
) -> Value {
    let hook = |available, description, gap| {
        if available {
            json!({"status":"available", "description":description})
        } else {
            json!({"status":"not_applicable", "description":gap})
        }
    };
    let duties = hook(
        context.validator && context.izar_scheduled,
        "VC proposer-duty response after local matching; native proposer dispatch, RANDAO, construction fallbacks, signing and submission. The HTTP response does not prove GossipSub acceptance. Cross-process construction/publication refs and publish invocation are not exposed. Actual stale-notification cutoff is the end of its slot; otherwise inactive observations expire when the scheduler advances. Changed local assignments cancel the obsolete reservation.",
        "This process does not own an Orbit validator scheduler.",
    );
    let packing = hook(
        !context.validator && context.izar_scheduled,
        "BN produce_block_on_state_izar, including its blocking workers and final construction result. Packing brackets the ordinary vote packer, including the pool read lock wait; acquiring that lock fixes the input snapshot. The inputs include the separately prepared attester-slashing reservation and ordinary limit. Assessed candidates have passed participation, committee and signature checks before group, orbit or total caps; assessed scope ends at the native cutoff. Final selected counts exclude discarded groups. Requests lost before a native proposer index is known cannot form a row. The standard Beacon API exposes no exact VC duty reference.",
        "This process does not construct Orbit blocks.",
    );
    let verification = hook(
        !context.validator && context.izar_scheduled,
        "BN ordinary XMSS positions in live single-block and range signature verification. Count positions at the existing worker check and preserve short-circuit failures. This verifier has no valid-result cache. Mixed signature work and multi-block batches have no isolated interval. Gossip CL processing is linked when it owns the same attempt; the range path has no CL gossip attempt.",
        "This process does not verify received Orbit blocks.",
    );
    json!({
        "chain": {
            "genesis_validators_root": genesis_root,
            "genesis_time_unix_seconds": genesis_time,
            "slot_duration_ns": slot_duration.as_nanos().to_string()
        },
        "fork_digest": context.fork_digest,
        "client_revision": if revision.is_empty() { "unknown" } else { revision },
        "instrumentation_revision": "lighthouse-orbit/spec-fbd0188-registry-0.19.0",
        "deployment_ref": deployment,
        "clock": {
            "source_process_id": "initialized-at-start",
            "wall_resolution_ns": crate::cl::WALL_RESOLUTION_NS,
            "monotonic_resolution_ns": "1",
            "monotonic_origin": "Recorder process start Instant"
        },
        "hooks": { "duty": duties, "packing": packing, "verification": verification },
        "signature_limits": {
            "total": context.total_limit,
            "orbit": context.orbit_limit,
            "attester_slashing": context.slashing_limit,
            "xmss_signature_bytes": context.signature_bytes
        }
    })
}

pub fn missing(reason: &str) -> Value {
    json!({"missing":reason})
}

fn observed<T: serde::Serialize>(value: Option<T>, reason: &str) -> Value {
    value.map_or_else(|| missing(reason), |value| json!(value))
}

pub struct Duty {
    recorder: &'static Recorder,
    reference: Reference,
    slot: u64,
    proposer_index: u64,
    signed_root: OnceLock<String>,
    signed_output: AtomicBool,
    submitted: AtomicBool,
    requested: AtomicBool,
    started: AtomicBool,
    closed: AtomicBool,
}

impl Duty {
    pub fn schedule(slot: u64, proposer_index: u64, target: Option<Duration>) -> Option<Arc<Self>> {
        let recorder = orbit_global()?;
        let known = recorder.point();
        let Some(target) = target else {
            recorder.record_orbit_observation_loss(DUTY_SCHEDULED);
            return None;
        };
        let duty = Arc::new(Self {
            recorder,
            reference: recorder.reference(),
            slot,
            proposer_index,
            signed_root: OnceLock::new(),
            signed_output: AtomicBool::new(false),
            submitted: AtomicBool::new(false),
            requested: AtomicBool::new(false),
            started: AtomicBool::new(false),
            closed: AtomicBool::new(false),
        });
        recorder.emit(
            DUTY_SCHEDULED,
            &known,
            Mode::Production,
            json!({
                "duty": duty.reference, "revision": 0,
                "slot": slot, "proposer_index": proposer_index,
                "known": known, "scheduled_publish_unix_ns": target.as_nanos().to_string()
            }),
        );
        Some(duty)
    }

    pub fn start(&self) {
        self.started.store(true, Ordering::Relaxed);
    }

    pub fn started(&self) -> bool {
        self.started.load(Ordering::Relaxed)
    }

    pub fn requested(&self) {
        self.requested.store(true, Ordering::Relaxed);
    }

    pub fn submitted(&self) {
        self.submitted.store(true, Ordering::Relaxed);
    }

    pub fn has_submitted(&self) -> bool {
        self.submitted.load(Ordering::Relaxed)
    }

    pub fn signed_output_produced(&self) {
        self.signed_output.store(true, Ordering::Relaxed);
    }

    pub fn signed(&self, root: String) {
        let _ = self.signed_root.set(root);
    }

    pub fn finish(&self, outcome: DutyOutcome) {
        if self.closed.swap(true, Ordering::AcqRel) {
            return;
        }
        let (result, cause, reason) = match outcome {
            DutyOutcome::Failed(reason) => ("failed", "resolved", reason),
            DutyOutcome::Cancelled(reason) => ("cancelled", "resolved", reason),
            DutyOutcome::Missed(_) => ("missed_deadline", "resolved", "deadline"),
            DutyOutcome::Unresolved(cause) => ("unknown", cause, "none"),
        };
        let requested = self.requested.load(Ordering::Relaxed);
        let submitted = self.submitted.load(Ordering::Relaxed);
        let signed = self.signed_output.load(Ordering::Relaxed);
        let at = self.recorder.point();
        let mut data = json!({
            "duty": self.reference, "revision": 0,
            "slot": self.slot, "proposer_index": self.proposer_index,
            "closed": {"at":at, "cause":cause},
            "outcome": result, "reason": reason,
            "proposal_attempt": missing(if requested {"not_exposed"} else {"not_reached"}),
            "block_root": observed(self.signed_root.get(), if signed {"not_exposed"} else {"not_reached"}),
            "cl_publication": missing(if submitted {"not_exposed"} else {"not_reached"}),
            "published_at": missing(if submitted {"not_exposed"} else {"not_reached"})
        });
        if let DutyOutcome::Missed(deadline) = outcome {
            data["deadline_unix_ns"] = json!(deadline.as_nanos().to_string());
        }
        self.recorder
            .emit(DUTY_COMPLETED, &at, Mode::Production, data);
    }
}

impl Drop for Duty {
    fn drop(&mut self) {
        self.finish(DutyOutcome::Unresolved("interrupted"));
    }
}

pub enum DutyOutcome {
    Failed(&'static str),
    Cancelled(&'static str),
    Missed(Duration),
    Unresolved(&'static str),
}

#[derive(Default)]
pub struct PackingCounts {
    pub slashing_reservation: Option<usize>,
    pub eligible_core: usize,
    pub eligible_orbit: usize,
    pub selected_core: usize,
    pub selected_orbit: usize,
    pub examined_subset: bool,
    pub eligibility_reached: bool,
    pub eligibility_finished: bool,
}

pub struct Packing {
    pub started: OnceLock<Point>,
    pub cut: OnceLock<Point>,
    pub budget: OnceLock<(usize, usize)>,
    // The finished point and the result are committed together by the packing worker.
    pub finished: OnceLock<(Point, bool, PackingCounts)>,
}

impl Packing {
    fn new() -> Self {
        Self {
            started: OnceLock::new(),
            cut: OnceLock::new(),
            budget: OnceLock::new(),
            finished: OnceLock::new(),
        }
    }

    fn record(&self) -> Value {
        let started = self.started.get();
        let (finished, success, counts) = match self.finished.get() {
            Some((finished, success, counts)) => (Some(finished), *success, Some(counts)),
            None => (None, false, None),
        };
        let (scope, core, orbit) = match counts {
            Some(counts) if counts.eligibility_finished || counts.eligibility_reached => (
                if counts.examined_subset || !counts.eligibility_finished {
                    "examined"
                } else {
                    "snapshot"
                },
                json!(counts.eligible_core),
                json!(counts.eligible_orbit),
            ),
            _ if started.is_some() && finished.is_none() => (
                "not_exposed",
                missing("not_exposed"),
                missing("not_exposed"),
            ),
            _ => (
                "not_reached",
                missing("not_reached"),
                missing("not_reached"),
            ),
        };
        let (selected_core, selected_orbit) = counts.filter(|_| success).map_or_else(
            || (missing("not_reached"), missing("not_reached")),
            |counts| (json!(counts.selected_core), json!(counts.selected_orbit)),
        );
        let (slashing, limit) = self.budget.get().map_or_else(
            || (missing("not_reached"), missing("not_reached")),
            |(slashing, limit)| (json!(slashing), json!(limit)),
        );
        let outcome = match (started, finished, success) {
            (None, _, _) => "not_reached",
            (Some(_), None, _) => "unknown",
            (_, Some(_), true) => "completed",
            (_, Some(_), false) => "failed",
        };
        json!({
            "started": observed(started, "not_reached"),
            "selection_cut": observed(self.cut.get(), "not_reached"),
            "finished": observed(finished, if started.is_some() {"not_exposed"} else {"not_reached"}),
            "outcome": outcome,
            "eligible": {"scope":scope, "core":core, "orbit":orbit},
            "selected": {"core":selected_core, "orbit":selected_orbit},
            "attester_slashing": {"selected":slashing, "reserved":counts.and_then(|c| c.slashing_reservation).map_or_else(|| missing(if self.budget.get().is_some() {"not_applicable"} else {"not_reached"}), |v| json!(v))},
            "ordinary_limit": limit
        })
    }
}

pub struct Proposal {
    pub recorder: &'static Recorder,
    attempt: Reference,
    slot: u64,
    parent_root: String,
    pub proposer: OnceLock<u64>,
    pub candidate: OnceLock<String>,
    pub packing: Packing,
}

impl Proposal {
    pub fn start(slot: u64, parent_root: impl FnOnce() -> String) -> Option<Arc<Self>> {
        let recorder = orbit_global()?;
        Some(Arc::new(Self {
            recorder,
            attempt: recorder.reference(),
            slot,
            parent_root: parent_root(),
            proposer: OnceLock::new(),
            candidate: OnceLock::new(),
            packing: Packing::new(),
        }))
    }

    pub fn finish(&self, result: Option<bool>) {
        let Some(proposer) = self.proposer.get() else {
            self.recorder
                .record_orbit_observation_loss(PROPOSAL_ATTEMPT);
            return;
        };
        let (outcome, cause, reason) = match result {
            Some(true) => ("built", "resolved", "none"),
            Some(false) => ("failed", "resolved", "construction"),
            None => ("unknown", "interrupted", "none"),
        };
        let at = self.recorder.point();
        self.recorder.emit(PROPOSAL_ATTEMPT, &at, Mode::Production, json!({
            "attempt": self.attempt, "duty": missing("not_exposed"),
            "slot": self.slot, "proposer_index": proposer,
            "closed": {"at":at, "cause":cause}, "outcome":outcome, "reason":reason,
            "parent_root": self.parent_root,
            "candidate_root": observed(self.candidate.get(), if result == Some(false) {"not_reached"} else {"not_exposed"}),
            "packing": self.packing.record()
        }));
    }
}

/// Keeps attempt closure on the async owner even if a blocking worker outlives it.
pub struct ProposalGuard(pub Option<Arc<Proposal>>);

impl ProposalGuard {
    pub fn finish(mut self, built: bool) {
        if let Some(proposal) = self.0.take() {
            proposal.finish(Some(built));
        }
    }
}

impl Drop for ProposalGuard {
    fn drop(&mut self) {
        if let Some(proposal) = self.0.take() {
            proposal.finish(None);
        }
    }
}

pub struct Verification {
    recorder: &'static Recorder,
    attempt: Reference,
    slot: u64,
    root: Option<String>,
    processing: Option<Reference>,
    started: Option<Point>,
    finished: Option<Point>,
    closure_reason: &'static str,
    closed: bool,
}

impl Verification {
    pub fn new(
        slot: u64,
        root: impl FnOnce() -> Option<String>,
        processing: Option<Reference>,
    ) -> Option<Self> {
        let recorder = orbit_global()?;
        Some(Self {
            recorder,
            attempt: recorder.reference(),
            slot,
            root: root(),
            processing,
            started: None,
            finished: None,
            closure_reason: "early_gate",
            closed: false,
        })
    }

    pub fn set_times(
        &mut self,
        started: Option<(SystemTime, Instant)>,
        finished: Option<(SystemTime, Instant)>,
    ) {
        self.started = started.map(|(wall, mono)| self.recorder.point_at(wall, mono));
        self.finished = finished.map(|(wall, mono)| self.recorder.point_at(wall, mono));
    }

    pub fn ignore(&mut self) {
        self.closed = true;
    }

    pub fn deferred(&mut self) {
        self.closure_reason = "deferred";
    }

    /// The early-block queue holds the decoded block, but the current attempt closes now.
    pub fn defer_for_reprocessing(&mut self) {
        self.deferred();
        self.close(None, 0, false, false, false);
    }

    pub fn begin_reprocessing_if_deferred(&mut self) {
        if self.closed && self.closure_reason == "deferred" {
            self.attempt = self.recorder.reference();
            self.processing = None;
            self.closure_reason = "early_gate";
            self.closed = false;
        }
    }

    pub fn close(
        &mut self,
        input: Option<usize>,
        fresh: usize,
        invalid: bool,
        native_valid: bool,
        comparable: bool,
    ) {
        self.closed = true;
        let (outcome, cause, reason, coverage) = if invalid {
            ("invalid", "resolved", "invalid_signature", "complete")
        } else if native_valid || input == Some(fresh) {
            ("valid", "resolved", "none", "complete")
        } else if fresh == 0 {
            (
                "not_reached",
                "resolved",
                self.closure_reason,
                "not_reached",
            )
        } else {
            // The enclosing native batch stopped after an unrelated signature failed. Rayon
            // has joined all workers, so both counters cover every decision actually reached.
            ("cancelled", "resolved", "cancelled", "complete")
        };
        let at = self.recorder.point();
        let (started, finished) = if outcome == "not_reached" {
            (missing("not_reached"), missing("not_reached"))
        } else if !comparable || input == Some(0) {
            (missing("not_applicable"), missing("not_applicable"))
        } else {
            (
                observed(self.started.as_ref(), "not_exposed"),
                observed(self.finished.as_ref(), "not_exposed"),
            )
        };
        self.recorder.emit(BLOCK_VERIFICATION, &at, Mode::Production, json!({
            "attempt": self.attempt, "slot": self.slot, "block_root": observed(self.root.as_deref(), "not_exposed"),
            "cl_processing": observed(self.processing.as_ref(), "not_exposed"),
            "closed": {"at":at,"cause":cause}, "outcome":outcome, "reason":reason,
            "started":started, "finished":finished, "counts_coverage":coverage,
            "input_signatures":observed(input, "not_exposed"),
            "fresh_verifications":if outcome == "not_reached" {missing("not_reached")} else {json!(fresh)},
            "cache_hits":if outcome == "not_reached" {missing("not_reached")} else {json!(0)}
        }));
    }
}

impl Drop for Verification {
    fn drop(&mut self) {
        if !self.closed {
            self.close(None, 0, false, false, false);
        }
    }
}

#[cfg(test)]
pub(crate) mod test_support {
    use super::*;

    pub(crate) fn emit() {
        let slot = 42;
        let root = || format!("0x{:064x}", 2);
        let target = Duration::from_secs(slot * 12);
        let duty = Duty::schedule(slot, 4, Some(target)).unwrap();
        duty.requested();
        let first = Proposal::start(slot, root).unwrap();
        first.proposer.set(4).unwrap();
        first.finish(Some(false));

        let proposal = Proposal::start(slot, root).unwrap();
        proposal.proposer.set(4).unwrap();
        let packing = &proposal.packing;
        packing.started.set(proposal.recorder.point()).unwrap();
        packing.cut.set(proposal.recorder.point()).unwrap();
        packing.budget.set((2, 1022)).unwrap();
        packing
            .finished
            .set((
                proposal.recorder.point(),
                true,
                PackingCounts {
                    eligible_core: 225,
                    eligible_orbit: 32,
                    selected_core: 224,
                    selected_orbit: 32,
                    examined_subset: true,
                    eligibility_reached: true,
                    eligibility_finished: true,
                },
            ))
            .ok()
            .unwrap();
        proposal.candidate.set(root()).unwrap();
        proposal.finish(Some(true));
        duty.finish(DutyOutcome::Failed("signing"));
        duty.finish(DutyOutcome::Unresolved("interrupted"));

        let mut verification = Verification::new(slot, || Some(root()), None).unwrap();
        let started = (SystemTime::now(), Instant::now());
        let finished = (SystemTime::now(), Instant::now());
        verification.set_times(Some(started), Some(finished));
        verification.close(Some(256), 256, false, true, true);
        let mut failed = Verification::new(slot, || Some(root()), None).unwrap();
        failed.close(Some(256), 15, true, false, false);
        let mut short_circuited = Verification::new(slot, || Some(root()), None).unwrap();
        short_circuited.close(Some(256), 11, false, false, false);
        let mut deferred = Verification::new(slot, || Some(root()), None).unwrap();
        deferred.deferred();
    }

    pub(crate) fn check(records: &[Value]) {
        let records: Vec<_> = records
            .iter()
            .filter(|record| {
                record["event_name"]
                    .as_str()
                    .is_some_and(|name| name.starts_with("eth.orbit."))
            })
            .collect();
        assert_eq!(records.len(), 9);
        let context = records
            .iter()
            .find(|record| record["event_name"] == "eth.orbit.context")
            .unwrap();
        assert!(
            records
                .iter()
                .all(|record| record["context_id"] == context["context_id"])
        );
        for family in [
            DUTY_SCHEDULED,
            DUTY_COMPLETED,
            PROPOSAL_ATTEMPT,
            BLOCK_VERIFICATION,
        ] {
            assert!(
                records.iter().any(|record| record["event_name"] == family),
                "{family}"
            );
        }
        let pack = records
            .iter()
            .find(|record| {
                record["event_name"] == PROPOSAL_ATTEMPT && record["data"]["outcome"] == "built"
            })
            .unwrap();
        assert_eq!(pack["data"]["packing"]["eligible"]["scope"], "examined");
        assert_eq!(pack["data"]["packing"]["selected"]["orbit"], 32);
        let duty = records
            .iter()
            .find(|record| record["event_name"] == DUTY_COMPLETED)
            .unwrap();
        assert_eq!(duty["data"]["reason"], "signing");
        let verifier = records
            .iter()
            .find(|record| {
                record["event_name"] == BLOCK_VERIFICATION && record["data"]["outcome"] == "valid"
            })
            .unwrap();
        assert_eq!(verifier["data"]["cache_hits"], 0);
        assert_eq!(verifier["data"]["fresh_verifications"], 256);
        let cancelled = records
            .iter()
            .find(|record| {
                record["event_name"] == BLOCK_VERIFICATION
                    && record["data"]["outcome"] == "cancelled"
            })
            .unwrap();
        assert_eq!(cancelled["data"]["counts_coverage"], "complete");
        assert_eq!(cancelled["data"]["fresh_verifications"], 11);
        assert_eq!(cancelled["data"]["cache_hits"], 0);
    }
}
