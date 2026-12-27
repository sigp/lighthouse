//! Opt-in consensus-object lifecycle observations (`cl` profile). The registry protects only
//! bounded, small metadata and is touched solely on block and envelope paths; callers never wait for
//! it or change consensus work on observation loss. Export happens unlocked.
//!
//! Lock ordering: `STATE` is the only lock in this module. It is always acquired with `try_lock`,
//! never held across a call into the recorder/exporter, and never acquired while a caller's
//! consensus lock is required to be held (stage results are emitted without touching it).
use crate::{Mode, Point, Recorder, Reference, cl_global};
use serde_json::{Value, json};
use std::{
    collections::BTreeMap,
    sync::{
        Arc, LazyLock, Mutex, OnceLock, TryLockError,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    time::Duration,
};

const LIMIT: usize = 4096;
const RECEIVED: &str = "eth.cl.object_received";
const PROCESSED: &str = "eth.cl.object_processed";
const PUBLICATION: &str = "eth.cl.object_publication";
const STAGE: &str = "eth.cl.object_stage";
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

pub(crate) struct PendingPermit(Arc<AtomicU64>);

impl PendingPermit {
    pub(crate) fn reserve(recorder: &Recorder) -> Option<Self> {
        let pending = &recorder.cl_pending;
        pending
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |value| {
                (value < LIMIT as u64).then(|| value.saturating_add(1))
            })
            .ok()?;
        Some(Self(pending.clone()))
    }
}

impl Drop for PendingPermit {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::Relaxed);
    }
}

struct PendingRecord {
    data: Value,
    status: Arc<ObservationStatus>,
    _permit: Option<PendingPermit>,
}
impl PendingRecord {
    fn new(data: Value, permit: Option<PendingPermit>) -> Self {
        Self {
            data,
            status: Arc::new(ObservationStatus::default()),
            _permit: permit,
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
/// How an attempt's observation ended.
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
    let (outcome, reason, cause) = match disposition {
        Disposition::Decided(outcome, reason) => (outcome, reason, Cause::Resolved),
        Disposition::Unresolved(cause) => ("unknown", "none", cause),
        // The queued work was discarded without running to a decision. The cause (processor
        // queue overflow, drop-during-sync or shutdown) is not exposed at the guard.
        Disposition::Discarded | Disposition::Refused(..) => {
            ("cancelled", "cancelled", Cause::Resolved)
        }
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
    r.emit(STAGE, &observed, Mode::Production, data);
}

/// Gaps already known when the attempt is created; nothing waits or watches to fill them. Actual
/// native results are stage events, which carry no attempt reference here. Only stages that the
/// 0.6 schema can express for this kind are claimed: a block's data-availability and execution
/// work on embedded-payload forks has no representable gap marker other than `not_applicable`,
/// which would be false, so those keys are omitted (an absent key makes no claim).
fn readiness_gaps(kind: Kind) -> Value {
    match kind {
        Kind::Block => json!({"import":"not_exposed"}),
        Kind::Envelope => {
            json!({"import":"not_exposed","data_availability":"not_exposed","execution":"not_exposed"})
        }
    }
}
/// `_created` is the attempt-creation stamp. It is never exported and only bounds observation of
/// an attempt that has not reached its queue submission (see `expire_at`). An attempt is created
/// at delivery, before inline decode, and is not yet submitted.
fn attempt_data(r: &Recorder, receipt: &Receipt) -> Value {
    json!({
        "_loss_epoch": LOSS_EPOCH.load(Ordering::Relaxed),
        "_created": r.point(),
        "attempt": r.reference(),
        "receipt": receipt.reference,
        "object_kind": receipt.kind.as_str(),
        "object": receipt.object,
        "message": receipt.message,
        "submitted": missing("not_reached"),
        "decode_started": missing("not_reached"),
        "decode_finished": missing("not_reached"),
        "validation_started": missing("not_reached"),
        "validation_finished": missing("not_reached"),
        "readiness_gaps": readiness_gaps(receipt.kind),
    })
}
/// Existing work owns this guard. Discarding it closes observation only; it never changes or
/// cancels the work itself.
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
                let disposition = if std::thread::panicking() {
                    Disposition::Decided("error", "other")
                } else {
                    Disposition::Discarded
                };
                emit_attempt(r, data, disposition);
            }
        }
    }
}
impl Attempt {
    pub fn reference(&self) -> Option<crate::Reference> {
        let recorder = cl_global()?;
        Some(crate::Reference {
            process_id: recorder.process_id().to_owned(),
            id: self.id.clone(),
        })
    }

    pub fn submission(&self) -> Submission {
        Submission {
            id: self.id.clone(),
            status: Arc::clone(&self.status),
        }
    }
    pub fn decode_started(&self) {
        self.set("decode_started", cl_global().map(|r| json!(r.point())));
    }
    pub fn decode_finished(&self) {
        self.set("decode_finished", cl_global().map(|r| json!(r.point())));
    }
    /// First substantive application acceptance check of this attempt.
    pub fn validation_started(&self) {
        self.set("validation_started", cl_global().map(|r| json!(r.point())));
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
    /// Close on a disposition that involves no validation finish point (e.g. failed decode).
    pub fn finish(&self, outcome: &str, reason: &str) {
        self.close(outcome, reason, None, None);
    }
    /// The application disposition is fixed: stamp the validation finish at this call and close
    /// the attempt. `block_root` is an existing verification output, never hashed for telemetry.
    pub fn finish_validation(&self, block_root: Option<String>, outcome: &str, reason: &str) {
        let Some(r) = cl_global() else { return };
        self.close(outcome, reason, Some(r.point()), block_root);
    }
    fn close(
        &self,
        outcome: &str,
        reason: &str,
        validation_finished: Option<Point>,
        block_root: Option<String>,
    ) {
        let Some(r) = cl_global() else { return };
        if self.status.closed.load(Ordering::Acquire) {
            return;
        }
        let data =
            lock_inner("attempt_finish", false, Some(&self.status.closed)).and_then(|mut state| {
                let mut data = take_attempt(&mut state, &self.id)?;
                if let Some(root) = &block_root
                    && data["object"]["kind"] == "beacon_block"
                {
                    data["object"]["beacon_block_root"] = json!(root);
                    // Later attempts bound to this first observation reuse the known root.
                    if let Some(key) = data["message"]["gossip_id"].as_str()
                        && let Some(receipt) = state.receipts.get_mut(key)
                        && receipt.object["kind"] == "beacon_block"
                    {
                        Arc::make_mut(receipt).object["beacon_block_root"] = json!(root);
                    }
                }
                Some(data)
            });
        if let Some(mut data) = data {
            if let Some(finished) = validation_finished {
                data["validation_finished"] = json!(finished);
            }
            emit_attempt(r, data, Disposition::Decided(outcome, reason));
        }
    }
}
/// Called at complete libp2p application delivery, before SSZ decode. Existing message ID only.
pub fn received(kind: Kind, topic: &str, id: &str) -> Option<Attempt> {
    received_at(kind, topic, id, cl_global()?.point())
}
/// The caller captures the point before topic parsing or telemetry metadata allocation.
///
/// The first delivery of a message ID opens a first-observation window and emits the receipt
/// record before any application decode or validation. A later application delivery of the same
/// ID inside that window (possible once the networking library's duplicate cache has expired) is
/// a processed duplicate: it gets a fresh attempt bound to the first observation and no second
/// receipt record. Copies the library discards before delivery never reach this function.
pub fn received_at(kind: Kind, topic: &str, id: &str, received: Point) -> Option<Attempt> {
    let r = cl_global()?;
    let mut state = lock("received")?;
    let budget_exhausted = |state: &State| {
        state
            .attempts
            .len()
            .saturating_add(state.publications.len())
            >= LIMIT
    };
    if let Some(first) = state.receipts.get(id).cloned() {
        if state
            .attempts
            .values()
            .any(|entry| matches_receipt(&entry.data, &first.reference))
        {
            // The message-ID lookup used at queue submission cannot distinguish two open
            // attempts of one observation; the later copy stays unobserved and is counted.
            diagnostic("concurrent_copy", "received");
            r.record_summary_eviction(PROCESSED);
            return None;
        }
        if budget_exhausted(&state) {
            diagnostic("capacity", "received");
            r.record_summary_eviction(PROCESSED);
            return None;
        }
        let Some(permit) = PendingPermit::reserve(r) else {
            diagnostic("capacity", "received");
            r.record_summary_eviction(PROCESSED);
            return None;
        };
        let data = attempt_data(r, &first);
        let attempt_id = data["attempt"]["id"].as_str()?.to_owned();
        let entry = PendingRecord::new(data, Some(permit));
        let status = Arc::clone(&entry.status);
        state.attempts.insert(attempt_id.clone(), entry);
        return Some(Attempt {
            id: attempt_id,
            status,
        });
    }
    if state.receipts.len() >= LIMIT || budget_exhausted(&state) {
        diagnostic("capacity", "received");
        r.record_summary_eviction(RECEIVED);
        return None;
    }
    let Some(permit) = PendingPermit::reserve(r) else {
        diagnostic("capacity", "received");
        r.record_summary_eviction(RECEIVED);
        return None;
    };
    let receipt = Arc::new(Receipt {
        reference: r.reference(),
        kind,
        message: json!({"topic":topic,"gossip_id":id}),
        object: missing("not_decoded"),
        received: received.clone(),
    });
    let data = attempt_data(r, &receipt);
    let attempt_id = data["attempt"]["id"].as_str()?.to_owned();
    state.receipts.insert(id.into(), Arc::clone(&receipt));
    let entry = PendingRecord::new(data, Some(permit));
    let status = Arc::clone(&entry.status);
    state.attempts.insert(attempt_id.clone(), entry);
    drop(state);
    // The receipt record is admitted to the bounded exporter before decode or validation and is
    // independent of the eventual verdict.
    r.emit(
        RECEIVED,
        &received,
        Mode::Production,
        json!({"receipt":receipt.reference,"object_kind":kind.as_str(),"message":receipt.message,"source":"gossip","received":received}),
    );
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
        let State {
            receipts, attempts, ..
        } = &mut *state;
        let mut object = object;
        if let Some(receipt) = receipts.get_mut(id) {
            // Keep a root learned by an earlier attempt of the same observation.
            if let Some(root) = receipt
                .object
                .get("beacon_block_root")
                .filter(|root| root.is_string())
                && object.get("kind").is_some()
            {
                object["beacon_block_root"] = root.clone();
            }
            Arc::make_mut(receipt).object = object.clone();
        }
        if let Some(entry) = attempts.get_mut(&attempt.id) {
            entry.data["object"] = object;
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
    /// The send returned success. The acceptance instant itself is not exposed.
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

/// After handing ownership to a later queue, do not emit cancellation for the temporary guard.
pub fn handoff(mut attempt: Attempt) {
    attempt.id.clear();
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
/// What is known about why this process is publishing the object.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PublicationSource {
    /// Submitted through the beacon API by a caller of unknown provenance, unless the operator
    /// declared a configured producer for this node's API (`eth.cl.producer.ref`).
    Api,
    /// No origin evidence is retained (e.g. an already encoded gossip-cache retry).
    Unknown,
}
/// Application handoff before network queue/encoding. API origin needs an explicit operator link.
pub fn publication(kind: Kind, object: Value, source: PublicationSource) -> Option<Publication> {
    let r = cl_global()?;
    let handoff = r.point();
    let reference = r.reference();
    let producer = PRODUCER
        .get()
        .and_then(|v| v.as_deref())
        .filter(|_| source == PublicationSource::Api);
    let role = match (producer, source) {
        (Some(_), _) => "originator",
        (None, PublicationSource::Api) => "api_submission",
        (None, PublicationSource::Unknown) => "unknown",
    };
    let origin = producer
        .map(|reference| json!({"basis":"configured_producer","reference":reference}))
        .unwrap_or_else(|| json!({"basis":"unknown"}));
    let data = json!({
        "_loss_epoch": LOSS_EPOCH.load(Ordering::Relaxed),
        "publication": reference,
        "object_kind": kind.as_str(),
        "object": object,
        "message": missing("not_exposed"),
        "role": role,
        "origin": origin,
        "handoff": handoff,
        "invoked": missing("not_reached"),
    });
    let mut state = lock("publication")?;
    if state
        .attempts
        .len()
        .saturating_add(state.publications.len())
        >= LIMIT
    {
        diagnostic("capacity", "publication");
        r.record_summary_eviction(PUBLICATION);
        return None;
    }
    let Some(permit) = PendingPermit::reserve(r) else {
        diagnostic("capacity", "publication");
        r.record_summary_eviction(PUBLICATION);
        return None;
    };
    let entry = PendingRecord::new(data, Some(permit));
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

/// Wall-clock resolution of `SystemTime::now()` on this platform, in nanoseconds.
pub(crate) const WALL_RESOLUTION_NS: &str = if cfg!(target_os = "macos") {
    "1000"
} else {
    "1"
};
pub const INSTRUMENTATION_REVISION: &str = "lighthouse-cl/spec-fbd0188-registry-0.19.0; beacon_block and execution_payload_envelope; decode-before-queue; data-availability/execution stages not instrumented";

/// The immutable `eth.cl.context` body. Hook descriptions name the actual boundaries in this
/// client; anything that exists but is not instrumented is `not_exposed`, never `not_applicable`.
#[allow(clippy::too_many_arguments)]
pub fn context(
    genesis_root: &str,
    genesis_time: u64,
    slot_duration: Duration,
    revision: &str,
    deployment_ref: &str,
    execution_enabled: bool,
    envelope_scheduled: bool,
    network_library_revision: &str,
) -> Value {
    let hook =
        |status: &str, description: String| json!({"status":status,"description":description});
    const SCHEMA_GAP: &str = "Not instrumented: wire eth.telemetry/0.6 restricts beacon_block stage rows to import and forces block readiness gaps for this stage to not_applicable, which would be false here. No rows are emitted for it; absence is a coverage gap, not a healthy zero.";
    let block = json!({"object_kind":"beacon_block","hooks":{
        "handoff":hook("available","http_api::utils::publish_network_message, before the network-service channel send, for blocks submitted through the beacon API (role api_submission; originator only if the operator sets resource attribute eth.cl.producer.ref). A message discarded before the networking call closes as a local cancelled result whose time is not exposed. A gossip-cache retry of an already encoded block (lighthouse_network Network::inject_gs_event on Subscribed) is a separate publication with role unknown, object not_exposed and handoff taken directly before invocation. Received or forwarded blocks create no publication: library forwarding after validation is not a publication, and a validatorless node whose API is unused emits none.".into()),
        "network_result":hook("available",format!("lighthouse_network Network::publish_observed (and the gossip-cache retry) immediately around the synchronous gossipsub publish call on the network task; rust-libp2p {network_library_revision}. Ok returns the message ID and means at least one peer outbound queue accepted the message; it has no recipient count and is not delivery to any peer. Typed errors: Duplicate is duplicate_suppressed/duplicate; NoPeersSubscribedToTopic is failed/no_peers (the encoded message is then cached for a later retry); AllQueuesFull is failed/queue_full; other errors are failed/other. Failures expose no message ID. A publication still unresolved at the two-slot sweep or at shutdown closes with an unknown result, never pending.")),
        "receipt":hook("available","lighthouse_network Network::inject_gs_event, gossipsub Event::Message on a beacon_block topic: first complete-object application delivery, captured before PubsubMessage::decode and before any application queue or validation. Preceded by the connection-handler to behaviour dispatch, gossipsub snappy decompression, message-ID computation and gossipsub duplicate suppression. Gossip only: RPC range sync and lookups, HTTP API submissions and locally produced blocks create no receipt. A later application delivery of the same message ID inside the 64-slot window is a new attempt bound to the first receipt, without a second receipt record.".into()),
        "decode":hook("available","PubsubMessage::decode start and return, inline on the network task before queue submission (decode-before-queue), including failed returns: a failed decode closes decode_error with the object not_decoded and submitted/admission not_reached. Covers fork-digest resolution and SSZ decoding of the whole signed block including its embedded execution payload.".into()),
        "validation":hook("available","Queue: the beacon-processor event channel. submitted is stamped in NetworkBeaconProcessor::send_gossip_beacon_block directly before try_send of Work::GossipBlock; a refusal is a rejected admission (queue_full or shutdown) timed at the error return; success is accepted with the acceptance instant not exposed. Work discarded after admission (per-peer processor work-queue overflow or shutdown) closes cancelled with the cause not exposed. validation_started is taken in process_gossip_unverified_block directly before BeaconChain::verify_block_for_gossip and validation_finished at its return, where the typed BlockError fixes the disposition; there are no serialized-byte checks. The interval includes blocking-executor dispatch, state and proposer-shuffling access, lock waits and proposer signature verification; it excludes state transition, execution, data availability and import. Outcomes: accepted; rejected/invalid; ignored/duplicate; ignored/unknown_parent (the block is passed to sync block lookup, whose retention and later processing are not observed and open no retry attempt); ignored/other; error/other for internal errors. A block ahead of the slot clock is accepted here and its import deferred through the reprocess queue, which is not a validation retry.".into()),
        "import":hook("available","BeaconChain::import_block: success is captured after fork-choice on_block and the atomic store write have completed and the fork-choice write lock is released, before head recomputation and event notification; optimistic imports included. Errors are captured at the error return of the same function: finalized-ancestry and weak-subjectivity conflicts are error/invalid_object, store failures error/storage_error, others error/other; a block already in fork choice emits nothing. Covers gossip, RPC sync/lookup and HTTP API ingress; historical backfill does not use this path. related_receipt and related_attempt are not_exposed because the import task carries no receipt reference; join by beacon block root.".into()),
        "payload_available":hook("not_exposed",format!("The operation exists on this fork model: blocks carrying blob KZG commitments are imported only after the DataAvailabilityChecker decision (blobs before Fulu, custody data columns from Fulu), block-first or data-first. {SCHEMA_GAP}")),
        "execution_validation":if execution_enabled {
            hook("not_exposed",format!("The operation exists on this fork model: the logical engine newPayload result for the execution payload embedded in the block (execution_payload::notify_new_payload during block verification), before optimistic status collapse. {SCHEMA_GAP}"))
        } else {
            hook("not_applicable","No execution engine is configured for this process.".into())
        }},
        "receipt_after_decompression":"yes","receipt_after_deduplication":"yes","receipt_after_validation_queue":"no",
        "receive_sources":["gossip"],"publication_roles":["originator","api_submission","unknown"]});
    let mut coverage = vec![block];
    if envelope_scheduled {
        coverage.push(json!({"object_kind":"execution_payload_envelope","hooks":{
            "handoff":hook("available","http_api::utils::publish_network_message, before the network-service channel send, for envelopes submitted through the beacon API (beacon::execution_payload_envelopes, after gossip verification and, for consensus broadcast validation, after import; role api_submission, originator only if the operator sets resource attribute eth.cl.producer.ref). The object carries the decoded slot, beacon block root, builder index and execution block hash; signed_envelope_root is not_exposed. A message discarded before the networking call closes as a local cancelled result whose time is not exposed. A gossip-cache retry of an already encoded envelope (lighthouse_network Network::inject_gs_event on Subscribed) is a separate publication with role unknown, object not_exposed and handoff taken directly before invocation. Received or forwarded envelopes create no publication.".into()),
            "network_result":hook("available",format!("lighthouse_network Network::publish_observed (and the gossip-cache retry) immediately around the synchronous gossipsub publish call on the network task; rust-libp2p {network_library_revision}. Same typed results as beacon_block: Ok is accepted with the message ID (at least one peer outbound queue accepted it, not delivery); Duplicate is duplicate_suppressed/duplicate; NoPeersSubscribedToTopic is failed/no_peers; AllQueuesFull is failed/queue_full; other errors are failed/other. A publication still unresolved at the two-slot sweep or at shutdown closes with an unknown result.")),
            "receipt":hook("available","lighthouse_network Network::inject_gs_event, gossipsub Event::Message on an execution_payload topic: first complete-object application delivery, captured before PubsubMessage::decode and before any application queue or validation. Preceded by the connection-handler to behaviour dispatch, gossipsub snappy decompression, message-ID computation and gossipsub duplicate suppression. Gossip only: RPC envelope lookups and range sync, HTTP API submissions and locally built envelopes create no receipt. A later application delivery of the same message ID inside the 64-slot window is a new attempt bound to the first receipt.".into()),
            "decode":hook("available","PubsubMessage::decode start and return, inline on the network task before queue submission (decode-before-queue), including failed returns: a failed decode closes decode_error with the object not_decoded and submitted/admission not_reached. Covers fork-digest resolution and SSZ decoding of the whole signed envelope including its execution payload.".into()),
            "validation":hook("available","Queue: the beacon-processor event channel. submitted is stamped in NetworkBeaconProcessor::send_gossip_execution_payload directly before try_send of Work::GossipExecutionPayload; a refusal is a rejected admission (queue_full or shutdown) timed at the error return; success is accepted with the acceptance instant not exposed. Work discarded after admission closes cancelled with the cause not exposed. validation_started is taken in process_gossip_unverified_execution_payload_envelope directly before BeaconChain::verify_envelope_for_gossip and validation_finished at its return, where the typed EnvelopeError fixes the disposition; there are no serialized-byte checks. The interval includes blocking-executor dispatch, block and state access, lock waits and builder signature verification; it excludes the engine newPayload call and import. Outcomes: accepted; rejected/invalid; ignored/duplicate; ignored/other; error/other for internal errors and execution-layer failures that are not the envelope's fault. An envelope whose beacon block is unknown closes deferred/unknown_parent when the reprocess queue accepts it, or dropped/queue_full when that send fails; its later re-verification is not observed and opens no retry attempt. An envelope ahead of the slot clock is accepted here and its import deferred through the reprocess queue, which is not a validation retry.".into()),
            "import":hook("available","BeaconChain::import_execution_payload_envelope: success is captured after fork-choice on_payload_envelope_received and the atomic store write have completed and the fork-choice write lock is released, before event notification; optimistic imports included. Errors are captured at the error return of the same function: store failures are error/storage_error, others error/other. Covers gossip, RPC lookup, range sync and HTTP API ingress. related_receipt and related_attempt are not_exposed because the import task carries no receipt reference; join by beacon block root and execution block hash.".into()),
            "payload_available":hook("not_exposed","The operation exists: an envelope that commits to blobs is imported only after its custody data columns are available. Not instrumented in this build.".into()),
            "execution_validation":if execution_enabled {
                hook("not_exposed","The operation exists: the engine newPayload result for the envelope's execution payload (payload_envelope_verification::payload_notifier). Not instrumented in this build.".into())
            } else {
                hook("not_applicable","No execution engine is configured for this process.".into())
            }},
            "receipt_after_decompression":"yes","receipt_after_deduplication":"yes","receipt_after_validation_queue":"no",
            "receive_sources":["gossip"],"publication_roles":["originator","api_submission","unknown"]}));
    }
    json!({
        "chain":{"genesis_validators_root":genesis_root,"genesis_time_unix_seconds":genesis_time,"slot_duration_ns":slot_duration.as_nanos().to_string()},
        "client_revision":revision,
        "instrumentation_revision":INSTRUMENTATION_REVISION,
        "protocol":"gossipsub",
        "protocol_variant":"whole-object-default",
        "gossip_id_rule":"ethereum-altair:sha256(domain4||topic_len_le_u64||topic||uncompressed_ssz)[0..20];lowercase-0x-hex",
        "deployment_ref":deployment_ref,
        "clock":{"source_process_id":"initialized-at-start","wall_resolution_ns":WALL_RESOLUTION_NS,"monotonic_resolution_ns":"1","monotonic_origin":"Recorder process start Instant"},
        "coverage":coverage,
        "limits":{"dedup_slots":64,"max_tracked_receipts":4096,"summary_timeout_slots":2}
    })
}

pub type Object = Value;
pub fn block_object(slot: u64, proposer: u64) -> Object {
    json!({"kind":"beacon_block","slot":slot,"proposer_index":proposer,"beacon_block_root":missing("not_exposed")})
}
/// Decoded claims of a signed envelope. The signed-envelope root needs telemetry-only hashing,
/// so it is not exposed.
pub fn envelope_object(
    slot: u64,
    builder_index: u64,
    beacon_block_root: String,
    execution_block_hash: String,
) -> Object {
    json!({"kind":"execution_payload_envelope","slot":slot,"builder_index":builder_index.to_string(),
        "beacon_block_root":beacon_block_root,"execution_block_hash":execution_block_hash,
        "signed_envelope_root":missing("not_exposed")})
}
#[cfg(test)]
#[path = "cl_tests.rs"]
pub(crate) mod test_support;
