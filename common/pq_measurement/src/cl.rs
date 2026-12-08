//! Opt-in consensus-object lifecycle observations. The map protects only bounded, small metadata;
//! callers never wait for it or change consensus work on observation loss. Export happens unlocked.
use crate::{Mode, Point, Recorder, Reference, cl_global};
use serde_json::{Value, json};
use std::{
    collections::BTreeMap,
    sync::{
        Arc, LazyLock, Mutex, OnceLock, TryLockError,
        atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
    },
    time::Duration,
};

const LIMIT: usize = 4096;

/// One process-wide CL pending-summary reservation, including optional vote publications.
pub(crate) struct PendingPermit(Arc<AtomicUsize>);

impl PendingPermit {
    pub(crate) fn reserve(recorder: &Recorder) -> Option<Self> {
        recorder
            .cl_pending
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |pending| {
                (pending < LIMIT).then_some(pending.saturating_add(1))
            })
            .ok()
            .map(|_| Self(recorder.cl_pending.clone()))
    }
}

impl Drop for PendingPermit {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::Relaxed);
    }
}
const PROCESSED: &str = "eth.cl.object_processed";
const PUBLICATION: &str = "eth.cl.object_publication";
static STATE: OnceLock<Mutex<State>> = OnceLock::new();
static LOSS_EPOCH: AtomicU64 = AtomicU64::new(0);
static SLOT_NS: OnceLock<u64> = OnceLock::new();
static PRODUCER: OnceLock<Option<String>> = OnceLock::new();

pub fn missing(reason: &str) -> Value {
    json!({"missing":reason})
}
#[derive(Clone, Copy, Debug)]
pub enum Kind {
    Block,
    Envelope,
}
impl Kind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Block => "beacon_block",
            Self::Envelope => "execution_payload_envelope",
        }
    }
}
#[derive(Clone)]
struct Receipt {
    reference: Reference,
    kind: Kind,
    message: Value,
    object: Value,
    received: Point,
}
#[derive(Default)]
struct State {
    receipts: BTreeMap<String, Arc<Receipt>>,
    attempts: BTreeMap<String, PendingRecord>,
    publications: BTreeMap<String, PendingRecord>,
}
// The registry owns the data; guards only share terminal state so a completed guard's Drop
// does not contend with unrelated observations. No record data or queue is retained by a guard.
#[derive(Debug, Default)]
struct ObservationStatus {
    closed: AtomicBool,
    admitted: AtomicBool,
}

struct PendingRecord {
    _permit: PendingPermit,
    data: Value,
    status: Arc<ObservationStatus>,
}
impl PendingRecord {
    fn new(data: Value, permit: PendingPermit) -> Self {
        Self {
            _permit: permit,
            data,
            status: Arc::new(ObservationStatus::default()),
        }
    }
    fn close(mut self) -> Value {
        self.status.closed.store(true, Ordering::Release);
        if self.status.admitted.load(Ordering::Acquire) {
            self.data["_admitted"] = json!(true);
        }
        self.data
    }
}

// Fixed labels only. These count lost hook observations, not unique missing records.
static CORRELATION_EVENTS: LazyLock<metrics::Result<metrics::IntCounterVec>> =
    LazyLock::new(|| {
        metrics::try_create_int_counter_vec(
            "pq_measurement_cl_correlation_events_total",
            "CL measurement correlation observations by cause and hook",
            &["reason", "hook"],
        )
    });
fn diagnostic(reason: &'static str, hook: &'static str) {
    metrics::inc_counter_vec(&CORRELATION_EVENTS, &[reason, hook]);
}
fn lock(hook: &'static str) -> Option<std::sync::MutexGuard<'static, State>> {
    lock_inner(hook, false, None)
}
fn lock_inner(
    hook: &'static str,
    maintenance: bool,
    closed: Option<&AtomicBool>,
) -> Option<std::sync::MutexGuard<'static, State>> {
    match STATE.get_or_init(Mutex::default).try_lock() {
        Ok(state) => Some(state),
        Err(TryLockError::WouldBlock) if maintenance => {
            // No lifecycle boundary is lost by postponing a sweep. A later sweep can expire it.
            diagnostic("maintenance_skipped", hook);
            None
        }
        Err(TryLockError::WouldBlock) if closed.is_some_and(|c| c.load(Ordering::Acquire)) => {
            // Another terminal claimed this exact attempt between the Drop check and try_lock.
            None
        }
        Err(error) => {
            LOSS_EPOCH.fetch_add(1, Ordering::Relaxed);
            diagnostic(
                match error {
                    TryLockError::WouldBlock => "lock_contention",
                    TryLockError::Poisoned(_) => "lock_poisoned",
                },
                hook,
            );
            if let Some(r) = cl_global() {
                r.record_summary_eviction(PROCESSED);
            }
            None
        }
    }
}
fn matches_receipt(data: &Value, receipt: &Reference) -> bool {
    data["receipt"]["id"].as_str() == Some(receipt.id.as_str())
        && data["receipt"]["process_id"].as_str() == Some(receipt.process_id.as_str())
}
fn attempt_id(state: &State, message_id: &str) -> Option<String> {
    let receipt = &state.receipts.get(message_id)?.reference;
    state
        .attempts
        .iter()
        .find(|(_, entry)| matches_receipt(&entry.data, receipt))
        .map(|(id, _)| id.clone())
}
fn update_attempt(message_id: &str, hook: &'static str, update: impl FnOnce(&mut Value)) {
    if cl_global().is_none() {
        return;
    }
    if let Some(mut state) = lock(hook) {
        let State {
            receipts, attempts, ..
        } = &mut *state;
        if let Some(receipt) = receipts.get(message_id)
            && let Some(entry) = attempts
                .values_mut()
                .find(|entry| matches_receipt(&entry.data, &receipt.reference))
        {
            update(&mut entry.data);
        }
    }
}
fn take_attempt(state: &mut State, id: &str) -> Option<Value> {
    state.attempts.remove(id).map(PendingRecord::close)
}
fn mono(point: &Value) -> u64 {
    point["mono_ns"]
        .as_str()
        .and_then(|n| n.parse().ok())
        .unwrap_or_default()
}
#[cfg(test)]
thread_local! {
    static BEFORE_EMIT: std::cell::RefCell<Option<Box<dyn FnOnce()>>> = const { std::cell::RefCell::new(None) };
}
/// Why a summary closed. A definitive result visible at closure is always `Resolved`; the other
/// causes record the existing observation limit or shutdown ending observation without one.
#[derive(Clone, Copy)]
enum Cause {
    Resolved,
    Expired,
    Interrupted,
}
impl Cause {
    fn as_str(self) -> &'static str {
        match self {
            Self::Resolved => "resolved",
            Self::Expired => "expired",
            Self::Interrupted => "interrupted",
        }
    }
}
/// How an attempt's observation ended, before any saved verifier disposition is considered.
#[derive(Clone, Copy)]
enum Disposition<'a> {
    Decided(&'a str, &'a str),
    /// The queue refused the submission: `(reason, error return of the send)`.
    Refused(&'a str, &'a Point),
    Discarded,
    Unresolved(Cause),
}
fn is_point(value: &Value) -> bool {
    value.get("mono_ns").is_some()
}
fn emit_attempt(r: &Recorder, mut data: Value, disposition: Disposition) {
    if let Disposition::Refused(reason, at) = disposition {
        // Refused work never ran: the application decision and validation are unreached.
        if !is_point(&data["submitted"]) {
            data["submitted"] = missing("not_exposed");
        }
        data["admission"] = json!({"outcome":"rejected","at":at,"reason":reason});
        data["validation_started"] = missing("not_reached");
        data["validation_finished"] = missing("not_reached");
        data["outcome"] = json!("not_reached");
        data["reason"] = json!("none");
        emit(r, PROCESSED, data, Cause::Resolved);
        return;
    }
    // A verifier disposition saved for a path without a gossip verdict is a known result.
    let saved = data["outcome"]
        .as_str()
        .map(str::to_owned)
        .zip(data["reason"].as_str().map(str::to_owned));
    let (outcome, reason, cause) = match (disposition, saved) {
        (Disposition::Decided(outcome, reason), _) => {
            (outcome.to_owned(), reason.to_owned(), Cause::Resolved)
        }
        (_, Some((outcome, reason))) => (outcome, reason, Cause::Resolved),
        (Disposition::Unresolved(cause), None) => ("unknown".into(), "none".into(), cause),
        (_, None) => ("cancelled".into(), "cancelled".into(), Cause::Resolved),
    };
    // An unavailable decision carries no validation finish point.
    if outcome == "unknown" && is_point(&data["validation_finished"]) {
        data["validation_finished"] = missing("not_exposed");
    }
    // `submitted` is stamped directly before the queue send, after inline decode. The queue's
    // acceptance instant is never exposed. A refusal closes the attempt before its work guard
    // drops, so a decision, executed validation or a discarded submitted guard each establish
    // that the queue accepted the work.
    let submitted = is_point(&data["submitted"]);
    let ran = is_point(&data["validation_started"])
        || is_point(&data["validation_finished"])
        || (matches!(disposition, Disposition::Decided(..)) && outcome != "decode_error");
    data["admission"] = if outcome == "decode_error" {
        data["submitted"] = missing("not_reached");
        json!({"outcome":"not_reached"})
    } else if data["_admitted"] == true
        || ran
        || (submitted && matches!(disposition, Disposition::Discarded))
    {
        if !submitted {
            data["submitted"] = missing("not_exposed");
        }
        json!({"outcome":"accepted","at":missing("not_exposed")})
    } else if submitted {
        // Still unresolved at the observation limit: the send's result was not yet observed.
        json!({"outcome":"unknown"})
    } else {
        json!({"outcome":"not_reached"})
    };
    data["outcome"] = json!(outcome);
    data["reason"] = json!(reason);
    emit(r, PROCESSED, data, cause);
}
fn emit(r: &Recorder, name: &'static str, mut data: Value, cause: Cause) {
    let epoch = data.as_object_mut().and_then(|data| {
        data.remove("_created");
        data.remove("_admitted");
        data.remove("_loss_epoch")
    });
    if epoch.and_then(|v| v.as_u64()) != Some(LOSS_EPOCH.load(Ordering::Relaxed)) {
        // A failed nonblocking hook cannot tell its in-flight attempt that a point was lost.
        // Conservatively discard summaries spanning that failure rather than claim not_reached.
        diagnostic("epoch_suppressed", name);
        r.record_summary_eviction(name);
        return;
    }
    // Losing a boundary must never produce a fabricated successful lifecycle. Count the
    // incomplete observation before creating a logical event and retain the receipt as a gap.
    if (name == PROCESSED
        && data["outcome"] == "accepted"
        && (data["object"].get("kind").is_none()
            || !is_point(&data["validation_started"])
            || !is_point(&data["validation_finished"])))
        || (name == PUBLICATION
            && data["result"]["outcome"] == "accepted"
            && (!is_point(&data["invoked"]) || !is_point(&data["result"]["at"])))
    {
        diagnostic("incomplete_accepted", name);
        r.record_summary_eviction(name);
        return;
    }
    #[cfg(test)]
    BEFORE_EMIT.with(|hook| {
        if let Some(hook) = hook.borrow_mut().take() {
            hook();
        }
    });
    // Actual summary closure, which is also the record's occurrence time.
    let closed = r.point();
    data["closed"] = json!({"at":closed,"cause":cause.as_str()});
    r.emit(name, &closed, Mode::Production, data);
}
/// One actual native stage operation, independent of the bounded gossip attempt map.
/// Construct only when work begins. Move it into queued work so discarding that work observes
/// cancellation. Finish at the native result, outside consensus locks. Cached results call
/// `disarm` instead. No timer or recorder shutdown fabricates a stage result.
#[derive(Debug)]
pub struct Stage {
    kind: Kind,
    object: Option<Value>,
    stage: &'static str,
}
impl Stage {
    pub fn new(kind: Kind, stage: &'static str, object: impl FnOnce() -> Value) -> Self {
        Self {
            kind,
            stage,
            object: cl_global().map(|_| object()),
        }
    }
    pub fn finish(&mut self, outcome: &str, reason: &str) {
        if self.object.is_none() {
            return;
        }
        let observed = cl_global().map(|r| r.point());
        self.finish_at(outcome, reason, observed);
    }
    pub fn finish_at(&mut self, outcome: &str, reason: &str, observed: Option<Point>) {
        if let (Some(object), Some(observed), Some(r)) = (self.object.take(), observed, cl_global())
        {
            emit_stage(r, self.kind, self.stage, object, observed, outcome, reason);
        }
    }
    pub fn disarm(&mut self) {
        self.object = None;
    }
}
impl Drop for Stage {
    fn drop(&mut self) {
        if std::thread::panicking() {
            self.finish("error", "other");
        } else {
            self.finish("cancelled", "cancelled");
        }
    }
}
/// Capture at an actual result; emit only after releasing the caller's consensus locks.
/// No lookup by root is performed: a matching object is not proof of receipt causality.
fn emit_stage(
    r: &Recorder,
    kind: Kind,
    stage: &str,
    object: Value,
    observed: Point,
    outcome: &str,
    reason: &str,
) {
    let data = json!({"stage_id":r.reference(),"object_kind":kind.as_str(),"object":object,
        "message":missing("not_exposed"),"related_receipt":missing("not_exposed"),
        "related_attempt":missing("not_exposed"),"stage":stage,"observed":observed,
        "outcome":outcome,"reason":reason});
    r.emit("eth.cl.object_stage", &observed, Mode::Production, data);
}

/// Gaps already known when the attempt is created; nothing waits or watches to fill them. Actual
/// import, DA and EL results are native stages, which carry no attempt reference here.
fn readiness_gaps(kind: Kind) -> Value {
    let envelope_only = if matches!(kind, Kind::Block) {
        "not_applicable"
    } else {
        "not_exposed"
    };
    json!({"import":"not_exposed","data_availability":envelope_only,"execution":envelope_only})
}
/// `_created` is the attempt-creation stamp. It is never exported and only bounds observation of
/// an attempt that has not reached its queue submission (see `expire_at`). A first attempt is
/// created at delivery, before inline decode, and is not yet submitted; a retry is created
/// directly before its queue send, which is its submission.
fn attempt_data(r: &Recorder, receipt: &Receipt, decode: bool) -> Value {
    let created = json!(r.point());
    let submitted = if decode {
        missing("not_reached")
    } else {
        created.clone()
    };
    json!({"_loss_epoch":LOSS_EPOCH.load(Ordering::Relaxed),"_created":created,"attempt":r.reference(),"receipt":receipt.reference,"object_kind":receipt.kind.as_str(),"object":receipt.object,"message":receipt.message,"submitted":submitted,"decode_started":missing(if decode{"not_reached"}else{"not_applicable"}),"decode_finished":missing(if decode{"not_reached"}else{"not_applicable"}),"validation_started":missing("not_reached"),"validation_finished":missing("not_reached"),"readiness_gaps":readiness_gaps(receipt.kind)})
}
/// A future owns this guard before queue submission. Discarding it closes observation only.
#[derive(Debug)]
pub struct Attempt {
    id: String,
    status: Arc<ObservationStatus>,
}
impl Drop for Attempt {
    fn drop(&mut self) {
        if !self.id.is_empty() && !self.status.closed.load(Ordering::Acquire) {
            let data = lock_inner("attempt_drop", false, Some(&self.status.closed))
                .and_then(|mut state| take_attempt(&mut state, &self.id));
            if let (Some(r), Some(data)) = (cl_global(), data) {
                emit_attempt(r, data, Disposition::Discarded);
            }
        }
    }
}
impl Attempt {
    pub fn submission(&self) -> Submission {
        Submission {
            id: self.id.clone(),
            status: Arc::clone(&self.status),
        }
    }

    pub fn defer(self, message_id: &str) -> Option<Deferred> {
        let receipt = Arc::clone(lock("defer")?.receipts.get(message_id)?);
        Some(Deferred {
            original: Some(self),
            receipt,
        })
    }

    pub fn decode_started(&self) {
        self.set("decode_started", cl_global().map(|r| json!(r.point())));
    }
    pub fn decode_finished(&self) {
        self.set("decode_finished", cl_global().map(|r| json!(r.point())));
    }
    pub fn validation_started(&self) {
        self.set("validation_started", cl_global().map(|r| json!(r.point())));
    }
    pub fn validation_finished(&self) {
        self.set("validation_finished", cl_global().map(|r| json!(r.point())));
    }
    pub fn object(&self, object: Value) {
        self.set("object", Some(object));
    }
    fn set(&self, key: &'static str, value: Option<Value>) {
        if self.status.closed.load(Ordering::Acquire) {
            return;
        }
        if let Some(value) = value
            && let Some(mut state) = lock_inner(key, false, Some(&self.status.closed))
            && let Some(entry) = state.attempts.get_mut(&self.id)
        {
            entry.data[key] = value;
        }
    }
    pub fn finish(&self, outcome: &str, reason: &str) {
        let Some(r) = cl_global() else { return };
        if self.status.closed.load(Ordering::Acquire) {
            return;
        }
        let data = lock_inner("attempt_finish", false, Some(&self.status.closed))
            .and_then(|mut s| take_attempt(&mut s, &self.id));
        if let Some(data) = data {
            emit_attempt(r, data, Disposition::Decided(outcome, reason));
        }
    }
}
/// Called at complete libp2p application delivery, before SSZ decode. Existing message ID only.
pub fn received(kind: Kind, topic: &str, id: &str) -> Option<Attempt> {
    received_at(kind, topic, id, cl_global()?.point())
}
/// The caller captures the point before topic parsing or telemetry metadata allocation.
pub fn received_at(kind: Kind, topic: &str, id: &str, received: Point) -> Option<Attempt> {
    let r = cl_global()?;
    let receipt = Arc::new(Receipt {
        reference: r.reference(),
        kind,
        message: json!({"topic":topic,"gossip_id":id}),
        object: missing("not_decoded"),
        received: received.clone(),
    });
    let mut state = lock("received")?;
    if state.receipts.contains_key(id) {
        return None;
    }
    let permit = (state.receipts.len() < LIMIT)
        .then(|| PendingPermit::reserve(r))
        .flatten();
    let Some(permit) = permit else {
        diagnostic("capacity", "received");
        r.record_summary_eviction("eth.cl.object_received");
        return None;
    };
    let data = attempt_data(r, &receipt, true);
    let attempt_id = data["attempt"]["id"].as_str()?.to_owned();
    state.receipts.insert(id.into(), Arc::clone(&receipt));
    let entry = PendingRecord::new(data, permit);
    let status = Arc::clone(&entry.status);
    state.attempts.insert(attempt_id.clone(), entry);
    drop(state);
    r.emit("eth.cl.object_received",&received,Mode::Production,json!({"receipt":receipt.reference,"object_kind":kind.as_str(),"message":receipt.message,"source":"gossip","received":received}));
    Some(Attempt {
        id: attempt_id,
        status,
    })
}
pub fn decoded(attempt: &Attempt, id: &str, object: Value) {
    if cl_global().is_none() {
        return;
    }
    if let Some(mut state) = lock("decoded") {
        if let Some(entry) = state.attempts.get_mut(&attempt.id) {
            entry.data["object"] = object.clone();
        }
        if let Some(receipt) = state.receipts.get_mut(id) {
            Arc::make_mut(receipt).object = object;
        }
    }
}
pub fn decode_failed(attempt: &Attempt) {
    attempt.finish("decode_error", "decode_error");
}
/// Stamp the queue submission and transfer the attempt to its queued processor. Call directly
/// before the beacon-processor `try_send`; this is a submission point, never an acceptance time.
pub fn submit(id: &str) -> Option<Attempt> {
    let r = cl_global()?;
    let at = r.point();
    let mut state = lock("submit")?;
    let id = attempt_id(&state, id)?;
    let entry = state.attempts.get_mut(&id)?;
    entry.data["submitted"] = json!(at);
    let status = Arc::clone(&entry.status);
    Some(Attempt { id, status })
}
/// Stable ownership for the send result, even if a worker runs before try_send returns.
pub struct Submission {
    id: String,
    status: Arc<ObservationStatus>,
}

impl Submission {
    pub fn accepted(self) {
        self.status.admitted.store(true, Ordering::Release);
    }

    /// Resolve while the send error still owns the refused work.
    pub fn refused(self, reason: &str) {
        let Some(r) = cl_global() else { return };
        let at = r.point();
        let data = lock_inner("queue_refused", false, Some(&self.status.closed))
            .and_then(|mut state| take_attempt(&mut state, &self.id));
        if let Some(data) = data {
            emit_attempt(r, data, Disposition::Refused(reason, &at));
        }
    }
}

#[cfg(test)]
fn queue_refused(id: &str, reason: &str) {
    let submission = lock("queue_refused").and_then(|state| {
        let id = attempt_id(&state, id)?;
        Some(Submission {
            status: Arc::clone(&state.attempts.get(&id)?.status),
            id,
        })
    });
    if let Some(submission) = submission {
        submission.refused(reason);
    }
}

/// After handing ownership to a later queue, do not emit cancellation for the temporary guard.
pub fn handoff(mut attempt: Attempt) {
    attempt.id.clear();
}

/// Carries the receipt across dependency waiting without opening a retry attempt early.
pub struct Deferred {
    original: Option<Attempt>,
    receipt: Arc<Receipt>,
}

impl Deferred {
    pub fn resolve(&mut self, disposition: crate::DeferralOutcome) {
        let Some(original) = self.original.take() else {
            return;
        };
        let (outcome, reason) = match disposition {
            crate::DeferralOutcome::Retained => ("deferred", "unknown_parent"),
            crate::DeferralOutcome::Duplicate => ("ignored", "duplicate"),
            crate::DeferralOutcome::Full => ("dropped", "queue_full"),
            crate::DeferralOutcome::Closed => ("cancelled", "cancelled"),
        };
        original.finish(outcome, reason);
    }

    pub fn submit_retry(self) -> Option<Attempt> {
        retry_for(&self.receipt)
    }
}

/// Create the new attempt and stamp submission immediately before ready work is sent.
fn retry_for(receipt: &Receipt) -> Option<Attempt> {
    let r = cl_global()?;
    let mut state = lock("retry")?;
    let Some(permit) = PendingPermit::reserve(r) else {
        diagnostic("capacity", "retry");
        r.record_summary_eviction(PROCESSED);
        return None;
    };
    let data = attempt_data(r, receipt, false);
    let id = data["attempt"]["id"].as_str()?.to_owned();
    let entry = PendingRecord::new(data, permit);
    let status = Arc::clone(&entry.status);
    state.attempts.insert(id.clone(), entry);
    Some(Attempt { id, status })
}

#[cfg(test)]
fn retry(id: &str) -> Option<Attempt> {
    let receipt = Arc::clone(lock("retry")?.receipts.get(id)?);
    retry_for(&receipt)
}

#[derive(Debug)]
pub struct Publication {
    id: String,
    status: Arc<ObservationStatus>,
}
impl Drop for Publication {
    /// The handed-off message was discarded without a networking result.
    fn drop(&mut self) {
        let Some(r) = cl_global() else { return };
        if self.status.closed.load(Ordering::Acquire) {
            return;
        }
        if let Some(mut data) = self.take("publication_finish") {
            let cause = if is_point(&data["invoked"]) {
                // The call was made but its result was never observed.
                data["result"] = json!({"outcome":"unknown"});
                Cause::Interrupted
            } else {
                // Discarded before the networking API; only the closure time is measured.
                data["result"] = json!({"stage":"local","outcome":"cancelled",
                    "at":missing("not_exposed"),"reason":"cancelled"});
                Cause::Resolved
            };
            emit(r, PUBLICATION, data, cause);
        }
    }
}
impl Publication {
    pub fn invoked(&self) {
        if self.status.closed.load(Ordering::Acquire) {
            return;
        }
        let invoked = cl_global().map(|r| json!(r.point()));
        if let Some(invoked) = invoked
            && let Some(mut state) =
                lock_inner("publication_invoked", false, Some(&self.status.closed))
            && let Some(entry) = state.publications.get_mut(&self.id)
        {
            entry.data["invoked"] = invoked;
        }
    }
    pub fn finish(&self, topic: Option<&str>, id: Option<&str>, outcome: &str, reason: &str) {
        let Some(r) = cl_global() else { return };
        self.finish_at(topic, id, outcome, reason, r.point());
    }
    pub fn finish_at(
        &self,
        topic: Option<&str>,
        id: Option<&str>,
        outcome: &str,
        reason: &str,
        returned: Point,
    ) {
        let Some(r) = cl_global() else { return };
        if self.status.closed.load(Ordering::Acquire) {
            return;
        }
        if let Some(mut data) = self.take("publication_finish") {
            // A networking result proves the call happened even if its start stamp is missing.
            // An accepted result without that stamp stays suppressed as an incomplete observation.
            if !is_point(&data["invoked"]) && outcome != "accepted" {
                data["invoked"] = missing("not_exposed");
            }
            data["result"] =
                json!({"stage":"network","outcome":outcome,"at":returned,"reason":reason});
            if let (Some(topic), Some(id)) = (topic, id) {
                data["message"] = json!({"topic":topic,"gossip_id":id});
            }
            emit(r, PUBLICATION, data, Cause::Resolved);
        }
    }
    fn take(&self, hook: &'static str) -> Option<Value> {
        lock_inner(hook, false, Some(&self.status.closed)).and_then(|mut state| {
            state
                .publications
                .remove(&self.id)
                .map(PendingRecord::close)
        })
    }
}
/// Application handoff before network queue/encoding. API origin needs an explicit operator link.
pub fn publication(kind: Kind, object: Value, api: bool) -> Option<Publication> {
    let r = cl_global()?;
    let handoff = r.point();
    let reference = r.reference();
    let producer = PRODUCER.get().and_then(|v| v.as_deref()).filter(|_| api);
    let data = json!({"_loss_epoch":LOSS_EPOCH.load(Ordering::Relaxed),"publication":reference,"object_kind":kind.as_str(),"object":object,"message":missing("not_exposed"),"role":if producer.is_some(){"originator"}else if api{"api_submission"}else{"republication"},"origin":producer.map(|reference|json!({"basis":"configured_producer","reference":reference})).unwrap_or_else(||json!({"basis":"unknown"})),"handoff":handoff,"invoked":missing("not_reached")});
    let mut state = lock("publication")?;
    let Some(permit) = PendingPermit::reserve(r) else {
        diagnostic("capacity", "publication");
        r.record_summary_eviction(PUBLICATION);
        return None;
    };
    let entry = PendingRecord::new(data, permit);
    let status = Arc::clone(&entry.status);
    state.publications.insert(reference.id.clone(), entry);
    Some(Publication {
        id: reference.id,
        status,
    })
}
pub fn start(slot_duration: Duration, producer: Option<String>) {
    let _ = SLOT_NS.set(u64::try_from(slot_duration.as_nanos()).unwrap_or(u64::MAX));
    let _ = PRODUCER.set(producer);
    tokio::spawn(async {
        let mut interval = tokio::time::interval(Duration::from_secs(1));
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            interval.tick().await;
            if cl_global().is_none_or(|r| r.stopped.load(std::sync::atomic::Ordering::Acquire)) {
                break;
            }
            expire();
        }
    });
}
fn expire() {
    let Some(r) = cl_global() else { return };
    expire_at(r.monotonic_ns());
}
fn expire_at(now: u64) {
    let Some(r) = cl_global() else { return };
    let slot = SLOT_NS.get().copied().unwrap_or(12_000_000_000);
    let Some(mut state) = lock_inner("expire", true, None) else {
        return;
    };
    let mut expired = vec![];
    // Move finished records out instead of deep-cloning their JSON while holding STATE.
    let attempts: Vec<_> = state
        .attempts
        .iter()
        .filter(|(_, entry)| {
            // Two slots from the actual queue submission once reached, otherwise from the
            // start of the current attempt (delivery for its inline decode).
            let submitted = &entry.data["submitted"];
            let start = if is_point(submitted) {
                submitted
            } else {
                &entry.data["_created"]
            };
            now.saturating_sub(mono(start)) >= slot.saturating_mul(2)
        })
        .map(|(id, _)| id.clone())
        .collect();
    for id in attempts {
        if let Some(data) = take_attempt(&mut state, &id) {
            expired.push((PROCESSED, data));
        }
    }
    let publications: Vec<_> = state
        .publications
        .iter()
        .filter(|(_, entry)| {
            now.saturating_sub(mono(&entry.data["handoff"])) >= slot.saturating_mul(2)
        })
        .map(|(id, _)| id.clone())
        .collect();
    for id in publications {
        if let Some(entry) = state.publications.remove(&id) {
            expired.push((PUBLICATION, entry.close()));
        }
    }
    state.receipts.retain(|_, receipt| {
        now.saturating_sub(receipt.received.mono_ns.parse().unwrap_or_default())
            < slot.saturating_mul(64)
    });
    drop(state);
    // Observation expiry is a closure cause, never an outcome: the result stays unknown.
    for (name, mut data) in expired {
        if name == PUBLICATION {
            data["result"] = json!({"outcome":"unknown"});
            emit(r, name, data, Cause::Expired);
        } else {
            emit_attempt(r, data, Disposition::Unresolved(Cause::Expired));
        }
    }
}

/// Called after producers stop and before exporter drain. This terminates observation only.
pub fn shutdown() {
    let Some(r) = cl_global() else { return };
    let Some(mut state) = lock("shutdown") else {
        return;
    };
    let attempts = std::mem::take(&mut state.attempts);
    let publications = std::mem::take(&mut state.publications);
    let receipts = std::mem::take(&mut state.receipts);
    for entry in attempts.values().chain(publications.values()) {
        entry.status.closed.store(true, Ordering::Release);
    }
    drop(state);
    drop(receipts);
    for (_, entry) in attempts {
        emit_attempt(
            r,
            entry.close(),
            Disposition::Unresolved(Cause::Interrupted),
        );
    }
    for (_, mut entry) in publications {
        entry.data["result"] = json!({"outcome":"unknown"});
        emit(r, PUBLICATION, entry.data, Cause::Interrupted);
    }
}

pub fn context(
    genesis_root: &str,
    genesis_time: u64,
    slot_duration: Duration,
    revision: &str,
    node: &str,
    execution_enabled: bool,
) -> Value {
    let hook = |status: &str, description: &str| json!({"status":status,"description":description});
    let coverage = |kind: Kind| {
        json!({"object_kind":kind.as_str(),"hooks":{
        "handoff":hook("available","http_api::utils::publish_network_message before network channel; network processor sends distinguish republication; a handed-off message discarded before the networking call closes as a local cancelled result whose time is not exposed"),
        "network_result":hook("available","lighthouse_network::Service::publish immediately around gossipsub.publish; result is the synchronous rust-libp2p gossipsub return: success requires at least one peer queue insertion and exposes an ID, without a recipient count; typed duplicate, no-peers and all-queues-full errors are preserved; a publication still unresolved at the two-slot sweep or at shutdown closes with an unknown result, never pending"),
        "receipt":hook("available","lighthouse_network::inject_gs_event Event::Message before SSZ decode; partial gossip, RPC, API, self and replay receipts are outside coverage"),
        "decode":hook("available","PubsubMessage::decode start and return, including failures; decode runs inline in the network service before the queue submission (decode-before-queue), so decode points precede submitted and a failed decode reports submitted and admission not_reached"),
        "validation":hook("available","network_beacon_processor starts validation after inline SSZ decoding and before the public chain verifier; elapsed validation includes blocking-executor dispatch, state and snapshot access, internal lock acquisition and final gossip acceptance checks; envelope retry without a gossip verdict ends at verifier return; initial submission is the beacon-processor try_send, and envelope retry submission is the dependency scheduler ready-work try_send; dependency retention or discard closes the original envelope attempt while preserving its initial admission and validation; a refused validation send records queue_full or shutdown and leaves validation unreached; successful sends record accepted with the actual acceptance instant not exposed; early-block reprocess and RPC sync retries are outside coverage"),
        "import":hook("available","BeaconChain native block/envelope import after fork-choice/store commit and lock release, before notification; actual errors and task cancellation; gossip, HTTP and RPC; cached import replay emits no new success"),
        "payload_available":hook(if matches!(kind,Kind::Block){"not_applicable"}else{"available"},"PendingPayloadCache::check_availability first resolver result, post-EL gate; envelope-first/data-first, late gossip/RPC/engine-fetched/reconstructed columns; range-sync direct-import DA not exposed; no independent pre-EL decision"),
        "execution_validation":hook(if matches!(kind,Kind::Block) || !execution_enabled {"not_applicable"}else{"available"},"execution_payload::notify_new_payload logical envelope newPayload result before optimistic status collapse, including errors/cancellation; gossip/HTTP/RPC; no result for no-EL/local-hash/cached optimistic checks, no FCU inference")},
        "receipt_after_decompression":"yes","receipt_after_deduplication":"yes","receipt_after_validation_queue":"no","receive_sources":["gossip"],"publication_roles":["originator","api_submission","republication"]})
    };
    json!({"chain":{"genesis_validators_root":genesis_root,"genesis_time_unix_seconds":genesis_time,"slot_duration_ns":slot_duration.as_nanos().to_string()},"client_revision":revision,"instrumentation_revision":"lighthouse-cl/spec-2644078-registry-0.12.0; decode-before-queue submission","protocol":"gossipsub","protocol_variant":"whole-object-default","gossip_id_rule":"ethereum-altair:sha256(domain4||topic_len_le_u64||topic||uncompressed_ssz)[0..20];lowercase-0x-hex","deployment_ref":format!("deployment:{node}"),"clock":{"source_process_id":"initialized-at-start","wall_resolution_ns":"1","monotonic_resolution_ns":"1","monotonic_origin":"Recorder process start Instant"},"coverage":[coverage(Kind::Block),coverage(Kind::Envelope)],"limits":{"dedup_slots":64,"max_tracked_receipts":4096,"summary_timeout_slots":2}})
}

pub fn validation_started(id: &str) {
    let Some(r) = cl_global() else { return };
    let point = json!(r.point());
    update_attempt(id, "validation_started", |data| {
        data["validation_started"] = point
    });
}
pub fn validation_finished(id: &str) {
    let Some(r) = cl_global() else { return };
    let point = json!(r.point());
    update_attempt(id, "validation_finished", |data| {
        data["validation_finished"] = point
    });
}
pub fn finish(id: &str, outcome: &str, reason: &str) {
    finish_by_message(id, outcome, reason, None);
}
fn finish_by_message(id: &str, outcome: &str, reason: &str, finished: Option<Value>) {
    let Some(r) = cl_global() else { return };
    let data = lock("finish").and_then(|mut state| {
        let attempt = attempt_id(&state, id)?;
        let mut data = take_attempt(&mut state, &attempt)?;
        if let Some(finished) = finished {
            data["validation_finished"] = finished;
        }
        Some(data)
    });
    if let Some(data) = data {
        emit_attempt(r, data, Disposition::Decided(outcome, reason));
    }
}
pub fn block_root(id: &str, root: String) {
    let root = json!(root);
    update_attempt(id, "block_root", |data| {
        if data["object"].get("kind").is_some() {
            data["object"]["beacon_block_root"] = root;
        }
    });
}

#[cfg(test)]
pub(crate) fn exercise_test_queued_admission() {
    let (sender, mut receiver) = tokio::sync::mpsc::channel(1);
    for (suffix, cause) in [(920, Cause::Expired), (921, Cause::Interrupted)] {
        let id = format!("0x{suffix:040x}");
        let attempt = received(Kind::Block, REGRESSION_TOPIC, &id).unwrap();
        attempt.decode_started();
        attempt.decode_finished();
        decoded(&attempt, &id, block_object(suffix, 1));
        handoff(attempt);
        let queued = submit(&id).unwrap();
        let submission = queued.submission();
        sender.try_send(queued).unwrap();
        // Recording a successful return cannot contend with registry maintenance.
        let state = lock("test").unwrap();
        submission.accepted();
        drop(state);

        match cause {
            Cause::Expired => expire_at(u64::MAX),
            Cause::Interrupted => shutdown(),
            Cause::Resolved => unreachable!(),
        }
        let queued = receiver.try_recv().unwrap();
        assert!(queued.status.closed.load(Ordering::Acquire));
        drop(queued);
    }

    // A late sender return belongs to the prior attempt even after a retry exists.
    let id = format!("0x{:040x}", 922);
    let original = received(Kind::Block, REGRESSION_TOPIC, &id).unwrap();
    decoded(&original, &id, block_object(922, 1));
    handoff(original);
    let original = submit(&id).unwrap();
    let original_submission = original.submission();
    original.validation_started();
    original.validation_finished();
    original.finish("deferred", "unknown_parent");
    let retry = retry(&id).unwrap();
    original_submission.accepted();
    shutdown();
    drop(retry);
}

#[cfg(test)]
pub(crate) fn check_test_queued_admission(records: &[Value]) {
    for (suffix, cause) in [(920, "expired"), (921, "interrupted")] {
        let id = format!("0x{suffix:040x}");
        let mut processed = records.iter().filter(|record| {
            record["event_name"] == PROCESSED && record["data"]["message"]["gossip_id"] == id
        });
        let data = &processed.next().unwrap()["data"];
        assert_eq!(
            data["admission"],
            json!({"outcome":"accepted", "at":missing("not_exposed")})
        );
        assert_eq!(data["outcome"], "unknown");
        assert_eq!(data["closed"]["cause"], cause);
        assert!(processed.next().is_none());
    }

    let retry = records
        .iter()
        .find(|record| {
            record["event_name"] == PROCESSED
                && record["data"]["message"]["gossip_id"] == format!("0x{:040x}", 922)
                && record["data"]["closed"]["cause"] == "interrupted"
        })
        .unwrap();
    assert_eq!(retry["data"]["admission"], json!({"outcome":"unknown"}));
}

#[cfg(test)]
pub(crate) fn exercise_test_lifecycle() {
    let _ = PRODUCER.set(Some("deployment:test-bn/known-vc".into()));
    for (kind, n) in [(Kind::Block, 901), (Kind::Envelope, 902)] {
        let object = match kind {
            Kind::Block => {
                json!({"kind":"beacon_block","slot":1,"proposer_index":1,"beacon_block_root":format!("0x{n:064x}")})
            }
            Kind::Envelope => {
                json!({"kind":"execution_payload_envelope","slot":1,"builder_index":u64::MAX.to_string(),"beacon_block_root":format!("0x{:064x}",901),"execution_block_hash":format!("0x{:064x}",902),"signed_envelope_root":missing("not_exposed")})
            }
        };
        let topic = format!("/eth2/00000000/{}/ssz_snappy", kind.as_str());
        let id = format!("0x{n:040x}");
        let publication = publication(kind, object.clone(), true).unwrap();
        publication.invoked();
        publication.finish(Some(&topic), Some(&id), "accepted", "none");
        drop(publication);
        let attempt = received(kind, &topic, &id).unwrap();
        attempt.decode_started();
        attempt.decode_finished();
        decoded(&attempt, &id, object);
        assert!(received(kind, &topic, &id).is_none());
        // Inline decode precedes the queue submission, as in the network service.
        handoff(attempt);
        let attempt = submit(&id).unwrap();
        attempt.validation_started();
        attempt.validation_finished();
        attempt.finish("deferred", "unknown_parent");
        drop(attempt);
        let second = retry(&id).unwrap();
        second.validation_started();
        second.validation_finished();
        second.finish("accepted", "none");
        drop(second);
    }
    let malformed = received(
        Kind::Block,
        "/eth2/00000000/beacon_block/ssz_snappy",
        "0xdead",
    )
    .unwrap();
    malformed.decode_started();
    malformed.decode_finished();
    decode_failed(&malformed);
    drop(malformed);
    // A refused queue submission closes before the refused work's guard is dropped.
    for (kind, n, reason) in [
        (Kind::Block, 903, "queue_full"),
        (Kind::Envelope, 904, "shutdown"),
    ] {
        let topic = format!("/eth2/00000000/{}/ssz_snappy", kind.as_str());
        let id = format!("0x{n:040x}");
        let attempt = received(kind, &topic, &id).unwrap();
        attempt.decode_started();
        attempt.decode_finished();
        let object = match kind {
            Kind::Block => block_object(n, 1),
            Kind::Envelope => {
                envelope_object(n, 7, format!("0x{n:064x}"), format!("0x{:064x}", n + 1))
            }
        };
        decoded(&attempt, &id, object);
        handoff(attempt);
        let queued = submit(&id).unwrap();
        queue_refused(&id, reason);
        assert!(queued.status.closed.load(Ordering::Acquire));
        drop(queued);
    }
    let unsent = publication(Kind::Block, block_object(905, 1), false).unwrap();
    unsent.invoked();
    unsent.finish(
        Some("/eth2/00000000/beacon_block/ssz_snappy"),
        Some(&format!("0x{:040x}", 905)),
        "failed",
        "no_peers",
    );
    drop(unsent);
    let cancelled = received(
        Kind::Block,
        "/eth2/00000000/beacon_block/ssz_snappy",
        "0xaaaa",
    )
    .unwrap();
    drop(cancelled);
    let locked = STATE.get().unwrap().lock().unwrap();
    assert!(received(Kind::Block, "/eth2/x", "0xffff").is_none());
    drop(locked);
    // An unwatched queued attempt remains bounded and is closed by the periodic timeout sweep.
    let timeout = received(
        Kind::Block,
        "/eth2/00000000/beacon_block/ssz_snappy",
        "0xbbbb",
    )
    .unwrap();
    handoff(timeout);
    let cancelled_publication = publication(Kind::Envelope, missing("not_exposed"), false).unwrap();
    drop(cancelled_publication);
    let timeout_publication = publication(Kind::Envelope, missing("not_exposed"), false).unwrap();
    // Advancing the sweep clock does not alter captured source times or consensus execution.
    expire_at(
        cl_global()
            .unwrap()
            .monotonic_ns()
            .saturating_add(25_000_000_000),
    );
    drop(timeout_publication);

    // A lost start boundary must not be replaced with guessed success timings.
    let incomplete = received(
        Kind::Block,
        "/eth2/00000000/beacon_block/ssz_snappy",
        "0xcccc",
    )
    .unwrap();
    incomplete.decode_started();
    incomplete.decode_finished();
    decoded(&incomplete, "0xcccc", block_object(2, 1));
    let locked = STATE.get().unwrap().lock().unwrap();
    incomplete.validation_started();
    drop(locked);
    incomplete.validation_finished();
    incomplete.finish("accepted", "none");
    drop(incomplete);
    assert!(submit("0xcccc").is_none());

    // Pending publication and processing summaries share a single fixed memory budget.
    {
        let mut state = lock("test").unwrap();
        for n in 0..LIMIT {
            let permit = PendingPermit::reserve(cl_global().unwrap()).unwrap();
            state.publications.insert(
                format!("capacity-{n}"),
                PendingRecord::new(Value::Null, permit),
            );
        }
    }
    assert!(publication(Kind::Block, missing("not_exposed"), false).is_none());
    assert!(received(Kind::Block, "/eth2/x", "0xdddd").is_none());
    lock("test").unwrap().publications.clear();

    let pending = retry("0xcccc").unwrap();
    handoff(pending);
    let pending_publication = publication(Kind::Block, missing("not_exposed"), false).unwrap();
    shutdown();
    drop(pending_publication);
}
#[cfg(test)]
pub(crate) async fn exercise_test_stages() {
    let object = || {
        envelope_object(
            4,
            u64::MAX,
            format!("0x{:064x}", 4),
            format!("0x{:064x}", 5),
        )
    };
    let r = cl_global().unwrap();
    let count = || {
        r.snapshot()
            .families
            .into_iter()
            .find(|(name, _)| *name == "eth.cl.object_stage")
            .unwrap()
            .1
            .generated
    };
    let initial = count();
    // Retiring every gossip attempt never cancels native work or synthesizes a stage result.
    let mut late = Stage::new(Kind::Envelope, "data_availability", object);
    expire_at(r.monotonic_ns().saturating_add(25_000_000_000));
    shutdown();
    assert_eq!(count(), initial);
    late.finish("success", "none");
    late.finish("success", "none"); // repeated finish and Drop cannot duplicate results
    drop(late);
    assert_eq!(count(), initial + 1);
    let mut cached = Stage::new(Kind::Envelope, "import", object);
    cached.disarm();
    drop(cached);
    assert_eq!(count(), initial + 1);
    for (outcome, reason) in [
        ("valid", "none"),
        ("syncing", "none"),
        ("accepted", "none"),
        ("invalid", "invalid_object"),
        ("invalid", "invalid_block_hash"),
        ("error", "rpc_error"),
        ("error", "timeout"),
    ] {
        Stage::new(Kind::Envelope, "execution", object).finish(outcome, reason);
    }
    Stage::new(Kind::Envelope, "import", object).finish("error", "storage_error");
    Stage::new(Kind::Block, "import", || block_object(4, 2)).finish("success", "none");
    // An actually cancelled future owns the stage; exporter shutdown/timers do not.
    let (started, running) = tokio::sync::oneshot::channel();
    let task = tokio::spawn(async move {
        let _stage = Stage::new(Kind::Envelope, "execution", object);
        started.send(()).unwrap();
        std::future::pending::<()>().await;
    });
    running.await.unwrap();
    task.abort();
    assert!(task.await.unwrap_err().is_cancelled());
    assert_eq!(count(), initial + 11);
    // Stage capture doesn't contend for lifecycle map access, even when its mutex is held.
    let _locked = STATE.get().unwrap().lock().unwrap();
    Stage::new(Kind::Envelope, "import", object).finish("success", "none");
    assert_eq!(count(), initial + 12);
}

#[cfg(test)]
pub(crate) fn check_test_records(records: &[Value]) {
    let cl: Vec<_> = records
        .iter()
        .filter(|r| {
            r["event_name"].as_str().unwrap().starts_with("eth.cl.")
                && r["data"]["message"]["topic"] != REGRESSION_TOPIC
        })
        .collect();
    assert_eq!(
        cl.iter()
            .filter(|r| r["event_name"] == "eth.cl.object_received")
            .count(),
        8
    );
    assert_eq!(
        cl.iter().filter(|r| r["event_name"] == PROCESSED).count(),
        10
    );
    assert_eq!(
        cl.iter().filter(|r| r["event_name"] == PUBLICATION).count(),
        6
    );
    let cl_context = cl
        .iter()
        .find(|r| r["event_name"] == "eth.cl.context")
        .unwrap();
    let pq_context = records
        .iter()
        .find(|r| r["event_name"] == "pq.context")
        .unwrap();
    assert_ne!(cl_context["context_id"], pq_context["context_id"]);
    assert_eq!(cl_context["process_id"], pq_context["process_id"]);
    let mut sequences = std::collections::BTreeSet::new();
    for record in records {
        assert!(sequences.insert(record["event_seq"].as_u64().unwrap()));
    }
    for event in cl.iter().filter(|r| r["event_name"] == PROCESSED) {
        assert_eq!(event["context_id"], cl_context["context_id"]);
        let receipt = cl
            .iter()
            .find(|r| {
                r["event_name"] == "eth.cl.object_received"
                    && r["data"]["receipt"] == event["data"]["receipt"]
            })
            .unwrap();
        assert_eq!(receipt["data"]["message"], event["data"]["message"]);
    }
    let failed = cl
        .iter()
        .find(|r| r["event_name"] == PROCESSED && r["data"]["outcome"] == "decode_error")
        .unwrap();
    assert!(failed["data"]["decode_finished"]["mono_ns"].is_string());
    // Decode failed inline, before any queue submission.
    assert_eq!(
        failed["data"]["admission"],
        json!({"outcome":"not_reached"})
    );
    assert_eq!(failed["data"]["submitted"], missing("not_reached"));
    assert!(is_point(&failed["data"]["decode_started"]));
    // Expiry and shutdown are closure causes of an unavailable result, never outcomes.
    let closed = |name: &str, cause: &str| -> Vec<&Value> {
        cl.iter()
            .filter(|r| r["event_name"] == name && r["data"]["closed"]["cause"] == cause)
            .copied()
            .collect()
    };
    // The expired attempt never reached its queue submission; the interrupted retry had been
    // submitted, with the send's result not yet observed.
    for (cause, admission) in [("expired", "not_reached"), ("interrupted", "unknown")] {
        let processed = closed(PROCESSED, cause);
        assert_eq!(processed.len(), 1);
        assert_eq!(processed[0]["data"]["outcome"], "unknown");
        assert_eq!(processed[0]["data"]["reason"], "none");
        assert_eq!(
            processed[0]["data"]["admission"],
            json!({"outcome":admission})
        );
        assert_eq!(
            is_point(&processed[0]["data"]["submitted"]),
            admission == "unknown"
        );
        let publications = closed(PUBLICATION, cause);
        assert_eq!(publications.len(), 1);
        assert_eq!(
            publications[0]["data"]["result"],
            json!({"outcome":"unknown"})
        );
    }
    let resolved = closed(PUBLICATION, "resolved");
    assert_eq!(resolved.len(), 4);
    assert!(resolved.iter().any(|r| r["data"]["result"]
        == json!({"stage":"network","outcome":"failed","at":r["data"]["result"]["at"],"reason":"no_peers"})));
    // A message discarded before the networking call is a local result at an unexposed time.
    let local: Vec<_> = resolved
        .iter()
        .filter(|r| r["data"]["result"]["stage"] == "local")
        .collect();
    assert_eq!(local.len(), 1);
    assert_eq!(
        local[0]["data"]["result"],
        json!({"stage":"local","outcome":"cancelled","at":missing("not_exposed"),"reason":"cancelled"})
    );
    assert_eq!(local[0]["data"]["invoked"], missing("not_reached"));
    for record in cl
        .iter()
        .filter(|r| r["event_name"] == PROCESSED || r["event_name"] == PUBLICATION)
    {
        assert_eq!(
            record["timestamp_unix_ns"],
            record["data"]["closed"]["at"]["unix_ns"]
        );
    }
    let mut refusals = vec![];
    for record in closed(PROCESSED, "resolved") {
        let data = &record["data"];
        let admission = data["admission"]["outcome"].as_str().unwrap();
        assert_eq!(
            admission,
            if data["outcome"] == "not_reached" {
                "rejected"
            } else if is_point(&data["validation_started"]) {
                "accepted"
            } else {
                // Decode failure, or a receipt guard discarded before any submission.
                "not_reached"
            }
        );
        assert_eq!(is_point(&data["submitted"]), admission != "not_reached");
        if is_point(&data["decode_finished"]) && is_point(&data["submitted"]) {
            // Decode-before-queue: the submission stamp follows inline decode.
            assert!(mono(&data["decode_finished"]) <= mono(&data["submitted"]));
        }
        if admission == "rejected" {
            assert_eq!(data["reason"], "none");
            assert_eq!(data["validation_started"], missing("not_reached"));
            assert!(is_point(&data["decode_finished"]));
            assert!(mono(&data["submitted"]) <= mono(&data["admission"]["at"]));
            refusals.push(data["admission"]["reason"].as_str().unwrap());
        }
    }
    refusals.sort_unstable();
    assert_eq!(refusals, ["queue_full", "shutdown"]);
    assert!(
        cl.iter()
            .any(|r| r["data"]["object"]["builder_index"].as_str() == Some("18446744073709551615"))
    );
}

pub type Object = Value;
pub fn block_object(slot: u64, proposer: u64) -> Object {
    json!({"kind":"beacon_block","slot":slot,"proposer_index":proposer,"beacon_block_root":missing("not_exposed")})
}
pub fn envelope_object(
    slot: u64,
    builder: u64,
    beacon_root: String,
    execution_hash: String,
) -> Object {
    json!({"kind":"execution_payload_envelope","slot":slot,"builder_index":builder.to_string(),"beacon_block_root":beacon_root,"execution_block_hash":execution_hash,"signed_envelope_root":missing("not_exposed")})
}

/// Save verifier disposition for a path which terminates without a gossip verdict (e.g. retry failure).
pub fn verifier_result(id: &str, outcome: &str, reason: &str) {
    let outcome = json!(outcome);
    let reason = json!(reason);
    update_attempt(id, "verifier_result", |data| {
        data["outcome"] = outcome;
        data["reason"] = reason;
    });
}
/// Existing networking verdict is authoritative; include all final acceptance checks in timing.
pub fn verdict(bytes: &[u8], outcome: &str, reason: &str) {
    if cl_global().is_none() {
        return;
    }
    use std::fmt::Write;
    let mut id = String::from("0x");
    for byte in bytes {
        let _ = write!(&mut id, "{byte:02x}");
    }
    let Some(r) = cl_global() else { return };
    let finished = json!(r.point());
    finish_by_message(&id, outcome, reason, Some(finished));
}

#[cfg(test)]
const REGRESSION_TOPIC: &str = "/eth2/11111111/beacon_block/ssz_snappy";

/// Uses the one globally installed test recorder. Lock contention is forced, not timed.
#[cfg(test)]
pub(crate) fn exercise_test_registry_regressions() {
    fn id(n: u64) -> String {
        format!("0x{n:040x}")
    }
    fn ready(n: u64) -> Attempt {
        let id = id(n);
        let a = received(Kind::Block, REGRESSION_TOPIC, &id).unwrap();
        a.decode_started();
        a.decode_finished();
        decoded(&a, &id, block_object(n, 1));
        handoff(a);
        let a = submit(&id).unwrap();
        validation_started(&id);
        validation_finished(&id);
        a
    }
    let r = cl_global().unwrap();
    let generated = || {
        r.snapshot()
            .families
            .into_iter()
            .find(|(name, _)| *name == PROCESSED)
            .unwrap()
            .1
            .generated
    };

    // Busy maintenance loses no lifecycle boundary and must not taint a healthy attempt.
    let a = ready(10_001);
    let initial = generated();
    let epoch = LOSS_EPOCH.load(Ordering::Relaxed);
    let held = STATE.get().unwrap().lock().unwrap();
    expire_at(r.monotonic_ns().saturating_add(25_000_000_000));
    drop(held);
    assert_eq!(LOSS_EPOCH.load(Ordering::Relaxed), epoch);
    assert_eq!(
        CORRELATION_EVENTS
            .as_ref()
            .unwrap()
            .with_label_values(&["maintenance_skipped", "expire"])
            .get(),
        1
    );
    // The final verdict both stamps the actual finish and atomically closes every queued guard.
    let queued = Attempt {
        id: a.id.clone(),
        status: Arc::clone(&a.status),
    };
    let mut message_id = [0u8; 20];
    message_id[4..].copy_from_slice(&10_001u128.to_be_bytes());
    verdict(&message_id, "accepted", "none");
    assert!(a.status.closed.load(Ordering::Acquire));
    assert!(queued.status.closed.load(Ordering::Acquire));
    let held = STATE.get().unwrap().lock().unwrap();
    drop(a);
    drop(queued);
    drop(held);
    assert_eq!(LOSS_EPOCH.load(Ordering::Relaxed), epoch);
    assert_eq!(generated(), initial + 1);

    // A completed publication's Drop is equally harmless while the registry is busy.
    let p = publication(Kind::Block, block_object(10_001, 1), true).unwrap();
    p.invoked();
    p.finish(
        Some(REGRESSION_TOPIC),
        Some(&id(10_001)),
        "accepted",
        "none",
    );
    let held = STATE.get().unwrap().lock().unwrap();
    drop(p);
    drop(held);
    assert_eq!(LOSS_EPOCH.load(Ordering::Relaxed), epoch);

    // A genuine lost later finish cannot reuse the earlier timestamp or fabricate success.
    let a = ready(10_002);
    let initial = generated();
    let held = STATE.get().unwrap().lock().unwrap();
    validation_finished(&id(10_002));
    drop(held);
    a.finish("accepted", "none");
    drop(a);
    assert_eq!(generated(), initial);
    assert!(
        CORRELATION_EVENTS
            .as_ref()
            .unwrap()
            .with_label_values(&["epoch_suppressed", PROCESSED])
            .get()
            > 0
    );

    // A lost real terminal must not become a false cancellation when its work guard drops.
    let a = ready(10_003);
    let held = STATE.get().unwrap().lock().unwrap();
    finish(&id(10_003), "accepted", "none");
    drop(held);
    drop(a);
    assert_eq!(generated(), initial);
    assert!(submit(&id(10_003)).is_none());

    // Missing required accepted boundaries still suppress the record without export admission.
    let a = received(Kind::Block, REGRESSION_TOPIC, &id(10_004)).unwrap();
    a.finish("accepted", "none");
    drop(a);
    assert_eq!(generated(), initial);
    assert!(
        CORRELATION_EVENTS
            .as_ref()
            .unwrap()
            .with_label_values(&["incomplete_accepted", PROCESSED])
            .get()
            > 0
    );

    // Deferred retry is a distinct attempt; stale original guards cannot cancel it.
    let old = ready(10_005);
    verifier_result(&id(10_005), "deferred", "unknown_parent");
    finish(&id(10_005), "deferred", "unknown_parent");
    let retried = retry(&id(10_005)).unwrap();
    assert_ne!(old.id, retried.id);
    let epoch = LOSS_EPOCH.load(Ordering::Relaxed);
    let held = STATE.get().unwrap().lock().unwrap();
    drop(old);
    drop(held);
    assert_eq!(LOSS_EPOCH.load(Ordering::Relaxed), epoch);
    assert!(!retried.status.closed.load(Ordering::Acquire));
    retried.validation_started();
    retried.validation_finished();
    retried.finish("accepted", "none");
    drop(retried);

    // Actual queue cancellation and observation expiry still emit their truthful outcomes once.
    let cancelled = ready(10_006);
    drop(cancelled);
    let expired = ready(10_007);
    expire_at(r.monotonic_ns().saturating_add(25_000_000_000));
    assert!(expired.status.closed.load(Ordering::Acquire));
    let epoch = LOSS_EPOCH.load(Ordering::Relaxed);
    let held = STATE.get().unwrap().lock().unwrap();
    drop(expired);
    drop(held);
    assert_eq!(LOSS_EPOCH.load(Ordering::Relaxed), epoch);

    // Pause terminal serialization after claiming/removing, then race its queued guard and retry.
    // Export is outside STATE; the retry can finish first without stealing the old terminal.
    let old = ready(10_008);
    let (entered, waiting) = std::sync::mpsc::sync_channel(0);
    let (release, released) = std::sync::mpsc::sync_channel(0);
    let worker = std::thread::spawn(move || {
        BEFORE_EMIT.with(|hook| {
            *hook.borrow_mut() = Some(Box::new(move || {
                assert!(STATE.get().unwrap().try_lock().is_ok());
                entered.send(()).unwrap();
                released.recv_timeout(Duration::from_secs(5)).unwrap();
            }))
        });
        finish(&id(10_008), "deferred", "unknown_parent");
    });
    waiting.recv_timeout(Duration::from_secs(5)).unwrap();
    let held = STATE.get().unwrap().lock().unwrap();
    drop(old);
    drop(held);
    let retry = retry(&id(10_008)).unwrap();
    retry.validation_started();
    retry.validation_finished();
    retry.finish("accepted", "none");
    drop(retry);
    release.send(()).unwrap();
    worker.join().unwrap();

    // Export queue rejection never reopens terminal ownership or emits a second fallback record.
    let a = ready(10_009);
    let initial = r
        .snapshot()
        .families
        .into_iter()
        .find(|(n, _)| *n == PROCESSED)
        .unwrap()
        .1;
    let permits: Vec<_> = (0..r.sender.capacity())
        .map(|_| r.sender.try_reserve().unwrap())
        .collect();
    a.finish("accepted", "none");
    assert!(a.status.closed.load(Ordering::Acquire));
    drop(permits);
    drop(a);
    let after = r
        .snapshot()
        .families
        .into_iter()
        .find(|(n, _)| *n == PROCESSED)
        .unwrap()
        .1;
    assert_eq!(after.generated, initial.generated + 1);
    assert_eq!(after.dropped, initial.dropped + 1);
    assert!(submit(&id(10_009)).is_none());
}

#[cfg(test)]
pub(crate) fn check_registry_regression_records(records: &[Value]) {
    let events = |n: u64| {
        records.iter().filter(move |r| {
            r["event_name"] == PROCESSED
                && r["data"]["message"]["topic"] == REGRESSION_TOPIC
                && r["data"]["message"]["gossip_id"] == format!("0x{n:040x}")
        })
    };
    for n in [10_002, 10_003, 10_004, 10_009] {
        assert_eq!(events(n).count(), 0);
    }
    for (n, outcome) in [
        (10_001, "accepted"),
        (10_006, "cancelled"),
        (10_007, "unknown"),
    ] {
        let matched: Vec<_> = events(n).collect();
        assert_eq!(matched.len(), 1);
        assert_eq!(matched[0]["data"]["outcome"], outcome);
    }
    for n in [10_005, 10_008] {
        let matched: Vec<_> = events(n).collect();
        assert_eq!(matched.len(), 2);
        assert_ne!(matched[0]["data"]["attempt"], matched[1]["data"]["attempt"]);
        assert_eq!(matched[0]["data"]["receipt"], matched[1]["data"]["receipt"]);
        let mut outcomes: Vec<_> = matched
            .iter()
            .map(|r| r["data"]["outcome"].as_str().unwrap())
            .collect();
        outcomes.sort_unstable();
        assert_eq!(outcomes, ["accepted", "deferred"]);
    }
    for record in records.iter().filter(|r| {
        r["event_name"] == PROCESSED && r["data"]["message"]["topic"] == REGRESSION_TOPIC
    }) {
        let data = &record["data"];
        let receipt = records
            .iter()
            .find(|r| {
                r["event_name"] == "eth.cl.object_received"
                    && r["data"]["receipt"] == data["receipt"]
            })
            .unwrap();
        assert_eq!(receipt["data"]["message"], data["message"]);
        if data["outcome"] == "accepted" {
            assert!(mono(&data["validation_started"]) <= mono(&data["validation_finished"]));
            assert!(mono(&data["validation_finished"]) <= mono(&data["closed"]["at"]));
        }
    }
}
