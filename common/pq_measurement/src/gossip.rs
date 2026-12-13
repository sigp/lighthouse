//! Bounded correlation for application aggregate processing. This is independent of observer
//! experiments. No networking/consensus locks may be held while calling these helpers.
use crate::{Mode, Point, Reference, global};
use serde::Serialize;
use serde_json::{Value, json};
use std::{
    collections::{HashMap, VecDeque},
    sync::{
        Arc, LazyLock, Mutex, OnceLock, TryLockError,
        atomic::{AtomicU64, Ordering},
    },
};

const CAPACITY: usize = 16_384;
pub const MAX_RECORDED_AGGREGATION_BITS: usize = 2_048;

/// A transport-native aggregate identity, qualified by its full fork topic.
#[derive(Clone, Debug, Serialize)]
pub struct AggregateMessage {
    topic: String,
    #[serde(flatten)]
    identity: AggregateIdentity,
}

#[derive(Clone, Debug, Serialize)]
#[serde(tag = "transport", rename_all = "snake_case")]
enum AggregateIdentity {
    Waggle {
        slot: u64,
        aggregator_index: u64,
        woof_header_root: String,
    },

    Gossipsub {
        #[serde(skip_serializing_if = "Option::is_none")]
        gossip_message_id: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        missing: Option<&'static str>,
    },
}

impl AggregateMessage {
    pub fn waggle(
        topic: String,
        slot: u64,
        aggregator_index: u64,
        woof_header_root: String,
    ) -> Self {
        Self {
            topic,
            identity: AggregateIdentity::Waggle {
                slot,
                aggregator_index,
                woof_header_root,
            },
        }
    }

    pub(crate) fn waggle_slot(&self) -> Option<u64> {
        match self.identity {
            AggregateIdentity::Waggle { slot, .. } => Some(slot),
            AggregateIdentity::Gossipsub { .. } => None,
        }
    }

    pub fn gossipsub(topic: &str, gossip_message_id: Option<&str>) -> Self {
        Self {
            topic: topic.into(),
            identity: AggregateIdentity::Gossipsub {
                gossip_message_id: gossip_message_id.map(str::to_owned),
                missing: gossip_message_id.is_none().then_some("not_created"),
            },
        }
    }
}

/// Decoded claims only: authentication and committee interpretation belong to validation.
/// This never retains proof bytes, and its bitlist input is bounded by the caller.
#[derive(Clone, Debug, PartialEq)]
pub struct AggregateMetadata {
    vote: Value,
    sizes: Value,
}
impl AggregateMetadata {
    #[allow(clippy::too_many_arguments)]
    pub fn decoded(
        slot: u64,
        committee_index: Option<u64>,
        data_root: String,
        signers: usize,
        bit_length: usize,
        bitlist_ssz: Option<Vec<u8>>,
        ssz_bytes: impl Into<Option<usize>>,
        proof_bytes: usize,
    ) -> Self {
        let bits = if bit_length > MAX_RECORDED_AGGREGATION_BITS {
            json!({"bit_length":bit_length,"missing":"limit_exceeded"})
        } else if let Some(bytes) = bitlist_ssz {
            use std::fmt::Write;
            let mut encoded = String::from("0x");
            for byte in bytes {
                let _ = write!(&mut encoded, "{byte:02x}");
            }
            json!({"bit_length":bit_length,"ssz":encoded})
        } else {
            json!({"missing":"not_exposed"})
        };
        Self {
            vote: json!({"slot":slot,"committee_index":committee_index.map_or_else(
                ||json!({"missing":"invalid_committee_bits"}), |index|json!(index)),
                "attestation_data_root":data_root,"signers":signers,"aggregation_bits":bits,
                "committee":{"missing":"not_checked"}}),
            sizes: json!({"ssz_bytes":ssz_bytes.into().map_or_else(||json!({"missing":"not_exposed"}), |n|json!(n)),"proof_bytes":proof_bytes,
                "compressed_payload_bytes":{"missing":"not_exposed"}}),
        }
    }

    /// A known decoded/constructed object whose enrichment hook was unavailable or lost.
    /// Do not infer fields, including a committee length, from signer counts.
    pub fn unavailable(ssz_bytes: Option<usize>) -> Self {
        let missing = json!({"missing":"not_exposed"});
        Self {
            vote: json!({"slot":missing,"committee_index":missing,"attestation_data_root":missing,
                "signers":missing,"aggregation_bits":missing,"committee":missing}),
            sizes: json!({"ssz_bytes":ssz_bytes.map_or_else(||missing.clone(), |n|json!(n)),
                "proof_bytes":missing,"compressed_payload_bytes":missing}),
        }
    }

    pub fn compressed_bytes(&mut self, bytes: Option<usize>) {
        if let Some(bytes) = bytes {
            self.sizes["compressed_payload_bytes"] = json!(bytes);
        }
    }

    fn add_to(&self, data: &mut Value, committee: Option<&Value>) {
        data["metadata_status"] = json!("decoded");
        data["vote"] = self.vote.clone();
        data["sizes"] = self.sizes.clone();
        if let Some(committee) = committee {
            data["vote"]["committee"] = committee.clone();
        }
    }
}
#[derive(Clone)]
struct Attempt {
    reference: Reference,
    submitted: Option<Point>,
    started: Option<Point>,
    finished: Option<Point>,
    wap_ready: Option<WapReadiness>,
    closed: bool,
    loss_epoch: u64,
    committee: Value,
}

#[derive(Clone, Copy)]
enum WapReadiness {
    Reached(crate::wap::CachePoint),
    NotReached,
}
#[derive(Clone)]
struct Receipt {
    message: Arc<AggregateMessage>,
    first: Reference,
    current: Attempt,
    // Terminal snapshots share immutable decoded claims; deep copies belong outside STATE.
    metadata: Option<Arc<AggregateMetadata>>,
    ssz_bytes: Option<usize>,
}
#[derive(Default)]
struct State {
    messages: HashMap<String, Receipt>,
    order: VecDeque<String>,
}
static STATE: OnceLock<Mutex<State>> = OnceLock::new();
// A failed nonblocking hook cannot safely mutate its attempt. Conservatively mark missing
// boundaries in all attempts spanning that loss as unknown, rather than asserting they never ran.
static LOSS_EPOCH: AtomicU64 = AtomicU64::new(0);
// Fixed reason/hook labels only; IDs and topics must never become metric labels.
static CORRELATION_EVENTS: LazyLock<metrics::Result<metrics::IntCounterVec>> =
    LazyLock::new(|| {
        metrics::try_create_int_counter_vec(
            "pq_measurement_gossip_correlation_events_total",
            "Gossip measurement correlation losses and removals by cause and hook",
            &["reason", "hook"],
        )
    });
fn diagnostic(reason: &'static str, hook: &'static str) {
    metrics::inc_counter_vec(&CORRELATION_EVENTS, &[reason, hook]);
}
fn with_state(hook: &'static str, f: impl FnOnce(&mut State)) {
    let _ = with_state_result(hook, f);
}
fn with_state_result<R>(hook: &'static str, f: impl FnOnce(&mut State) -> R) -> Option<R> {
    let recorder = global()?;
    match STATE
        .get_or_init(|| Mutex::new(State::default()))
        .try_lock()
    {
        Ok(mut state) => Some(f(&mut state)),
        Err(error) => {
            LOSS_EPOCH.fetch_add(1, Ordering::Relaxed);
            recorder.record_summary_eviction("pq.aggregate_processed");
            diagnostic(
                match error {
                    TryLockError::WouldBlock => "lock_contention",
                    TryLockError::Poisoned(_) => "lock_poisoned",
                },
                hook,
            );
            None
        }
    }
}
fn point(value: &Option<Point>, missing: &str) -> Value {
    value
        .as_ref()
        .map_or_else(|| json!({"missing":missing}), |p| json!(p))
}
fn fresh(reference: Reference) -> Attempt {
    Attempt {
        reference,
        submitted: None,
        started: None,
        finished: None,
        wap_ready: None,
        closed: false,
        loss_epoch: LOSS_EPOCH.load(Ordering::Relaxed),
        committee: json!({"missing":"not_checked"}),
    }
}
/// IDs are already computed by gossipsub. The caller supplies lowercase 0x hex.
pub fn received(topic: &str, id: &str, uncompressed_bytes: usize) {
    let Some(recorder) = global() else { return };
    let received = recorder.point();
    received_at(topic, id, uncompressed_bytes, received);
}
pub fn received_at(topic: &str, id: &str, uncompressed_bytes: usize, received: Point) {
    let _ = register_receipt(
        id,
        AggregateMessage::gossipsub(topic, Some(id)),
        received,
        Some(uncompressed_bytes),
        None,
        json!({}),
    );
}

/// The native receive reference handed to the worker. The bounded correlation entry
/// preserves the original first attempt and the transport-native message across retries.
#[derive(Clone, Debug)]
pub struct WaggleReceipt(Arc<str>);

impl WaggleReceipt {
    pub fn key(&self) -> &str {
        &self.0
    }

    pub fn submitted(&self) -> Option<WaggleSubmission> {
        submitted(self.key());
        Some(WaggleSubmission {
            receipt: self.clone(),
            attempt: Some(attempt(self.key())?),
        })
    }
}

/// Dropping an admitted WOOF job before execution closes its attempt. Refused work is
/// resolved by the send result while the returned WorkEvent still owns this guard.
pub struct WaggleSubmission {
    receipt: WaggleReceipt,
    attempt: Option<Reference>,
}

impl WaggleSubmission {
    pub fn executing(mut self) {
        self.attempt.take();
    }
}

impl Drop for WaggleSubmission {
    fn drop(&mut self) {
        if let Some(attempt) = &self.attempt {
            abandoned(self.receipt.key(), attempt);
        }
    }
}

pub(crate) enum ReceiptGap {
    Duplicate,
    ObservationLost,
}

pub(crate) fn waggle_received(
    message: AggregateMessage,
    received: Point,
    metadata: AggregateMetadata,
    extra: Value,
) -> Result<WaggleReceipt, ReceiptGap> {
    let AggregateIdentity::Waggle {
        slot,
        aggregator_index,
        woof_header_root,
    } = &message.identity
    else {
        return Err(ReceiptGap::ObservationLost);
    };
    let key = format!(
        "waggle:{}:{slot}:{aggregator_index}:{woof_header_root}",
        message.topic
    );
    register_receipt(&key, message, received, None, Some(metadata), extra)?;
    Ok(WaggleReceipt(key.into()))
}

fn register_receipt(
    id: &str,
    message: AggregateMessage,
    received: Point,
    ssz_bytes: Option<usize>,
    metadata: Option<AggregateMetadata>,
    mut data: Value,
) -> Result<(), ReceiptGap> {
    let Some(recorder) = global() else {
        return Err(ReceiptGap::ObservationLost);
    };
    let message = Arc::new(message);
    let metadata = metadata.map(Arc::new);
    // Install correlation atomically, but serialize/export after releasing the lock.
    // Concurrent processing can finish first; the original clock/IDs still join.
    let captured = with_state_result("received", |state| {
        if state.messages.contains_key(id) {
            return None;
        }
        let evicted = if state.messages.len() >= CAPACITY {
            state
                .order
                .pop_front()
                .and_then(|old| state.messages.remove(&old))
        } else {
            None
        };
        let attempt = recorder.reference();
        state.order.push_back(id.to_owned());
        state.messages.insert(
            id.to_owned(),
            Receipt {
                message: message.clone(),
                first: attempt.clone(),
                current: fresh(attempt.clone()),
                metadata,
                ssz_bytes,
            },
        );
        Some((attempt, evicted))
    });
    let (attempt, evicted) = match captured {
        Some(Some(entry)) => entry,
        Some(None) => {
            diagnostic("duplicate_receipt", "received");
            return Err(ReceiptGap::Duplicate);
        }
        None => {
            recorder.record_summary_eviction("pq.aggregate_received");
            return Err(ReceiptGap::ObservationLost);
        }
    };
    if let Some(evicted) = evicted {
        recorder.record_summary_eviction("pq.aggregate_received");
        diagnostic(
            if evicted.current.closed {
                "closed_eviction"
            } else {
                "open_eviction"
            },
            "received",
        );
    }
    #[cfg(test)]
    before_build("received");
    data["message"] = json!(message.as_ref());
    data["received"] = json!(received);
    data["attempt"] = json!(attempt);
    recorder.emit("pq.aggregate_received", &received, Mode::Production, data);
    Ok(())
}
/// Stamp before executor submission. This is a submission point, never an acceptance time: a
/// refused submission keeps it and records the refusal in `admission` (see `queue_refused`).
pub fn submitted(id: &str) {
    let Some(recorder) = global() else { return };
    let at = recorder.point();
    // The fixed diagnostic hook label predates the wire rename and is kept for metric continuity.
    with_state("queued", |state| {
        if let Some(receipt) = state.messages.get_mut(id) {
            if receipt.current.closed {
                receipt.current = fresh(recorder.reference());
            }
            receipt.current.submitted = Some(at);
        }
    });
}
pub fn started(id: &str) -> Option<ValidationScope> {
    let recorder = global()?;
    let at = recorder.point();
    let reference = with_state_result("started", |state| {
        if let Some(receipt) = state.messages.get_mut(id) {
            if receipt.current.closed {
                receipt.current = fresh(recorder.reference());
            }
            receipt.current.started = Some(at);
            // The verifier consumes a decoded object even if its enrichment hook was lost.
            if receipt.metadata.is_none() {
                receipt.metadata =
                    Some(Arc::new(AggregateMetadata::unavailable(receipt.ssz_bytes)));
            }
            return Some(receipt.current.reference.clone());
        }
        None
    })??;
    Some(ValidationScope::enter(id, reference))
}

pub fn started_waggle(id: &str) -> Option<ValidationScope> {
    let scope = started(id);
    if scope.is_none() {
        crate::wap::loss("suppression_ready", "attempt_state");
    }
    scope
}

thread_local! {
    static VALIDATION: std::cell::RefCell<Option<(String, Reference)>> = const { std::cell::RefCell::new(None) };
}
/// Scoped to the synchronous verifier invocation, including early errors and unwinding.
pub struct ValidationScope {
    previous: Option<(String, Reference)>,
    _thread_bound: std::marker::PhantomData<std::rc::Rc<()>>,
}
impl ValidationScope {
    fn enter(id: &str, reference: Reference) -> Self {
        let previous = VALIDATION.with(|value| value.replace(Some((id.to_owned(), reference))));
        Self {
            previous,
            _thread_bound: std::marker::PhantomData,
        }
    }
}
impl ValidationScope {
    /// Capture both boundaries against the exact Waggle attempt that entered validation.
    /// If correlation was lost, leave the base summary's existing loss handling in effect.
    pub fn finish_waggle(&self, ready: Option<crate::wap::CachePoint>) {
        let Some(recorder) = global() else { return };
        let finished = recorder.point();
        let captured = VALIDATION.with(|value| {
            let current = value.borrow();
            let (id, reference) = current.as_ref()?;
            with_state_result("finished_waggle", |state| {
                if let Some(receipt) = state.messages.get_mut(id)
                    && &receipt.current.reference == reference
                    && !receipt.current.closed
                {
                    receipt.current.finished = Some(finished);
                    receipt.current.wap_ready =
                        Some(ready.map_or(WapReadiness::NotReached, WapReadiness::Reached));
                    return true;
                }
                false
            })
        });
        if captured != Some(true) {
            crate::wap::loss("suppression_ready", "attempt_state");
        }
    }
}

impl Drop for ValidationScope {
    fn drop(&mut self) {
        VALIDATION.with(|value| *value.borrow_mut() = self.previous.take());
    }
}
/// Called only where the verifier already obtained its actual ordered committee.
/// The head block root is not necessarily this state's root; no root is invented or hashed here.
pub fn committee_members(members: usize) {
    if global().is_none() {
        return;
    }
    VALIDATION.with(|value| {
        if let Some((id, reference)) = value.borrow().as_ref() {
            with_state("committee_members", |state| {
                if let Some(receipt) = state.messages.get_mut(id)
                    && &receipt.current.reference == reference
                    && !receipt.current.closed
                {
                    receipt.current.committee =
                        json!({"members":members,"state_root":{"missing":"not_exposed"}});
                }
            });
        }
    });
}
pub fn finished(id: &str) {
    let Some(recorder) = global() else { return };
    let at = recorder.point();
    with_state("finished", |state| {
        if let Some(receipt) = state.messages.get_mut(id) {
            receipt.current.finished = Some(at);
        }
    });
}
struct Completion {
    // None means an uncertain fallback was closed without inventing a terminal outcome.
    snapshot: Option<(Receipt, &'static str)>,
}

/// Queue disposition evidence held by the closing hook. No hook exposes an acceptance instant.
#[derive(Clone, Copy)]
enum Admission {
    /// Closed before any submission, such as a failed decode.
    NotReached,
    /// The executor's `try_send` refused the work; captured at its error return.
    Refused(&'static str),
    /// The work left the queue it was submitted to.
    Accepted,
    /// A deferred retry discarded unexecuted: unreached before its ready callback stamped a
    /// submission, otherwise the ready-work queue's disposition is unavailable.
    Retry,
}
/// One summary closure: the application decision and the independent pool resolution.
struct Close<'a> {
    hook: &'static str,
    outcome: &'a str,
    decision_stage: Option<&'static str>,
    reason: &'a str,
    pool: &'a str,
    pool_reason: Option<&'a str>,
    usable: Option<Point>,
    admission: Admission,
}
impl<'a> Close<'a> {
    /// An application decision that never reached the production pool.
    fn decision(
        outcome: &'a str,
        decision_stage: &'static str,
        reason: &'a str,
        admission: Admission,
    ) -> Self {
        Self {
            hook: decision_stage,
            outcome,
            decision_stage: Some(decision_stage),
            reason,
            pool: "not_applicable",
            pool_reason: None,
            usable: None,
            admission,
        }
    }
    /// A pool resolution of an accepted aggregate, observed at the insertion call's return.
    fn pool(pool: &'a str, pool_reason: Option<&'a str>, usable: Option<Point>) -> Self {
        Self {
            hook: "pool",
            outcome: "accepted",
            decision_stage: Some("validation"),
            reason: "none",
            pool,
            pool_reason,
            usable,
            admission: Admission::Accepted,
        }
    }
}
fn complete(id: &str, close: Close) {
    complete_if(id, close, None);
}
fn complete_if(id: &str, close: Close, expected: Option<&Reference>) {
    let Some(recorder) = global() else { return };
    let closed = recorder.point();
    let hook = if expected.is_some() {
        "fallback"
    } else {
        close.hook
    };
    let captured = with_state_result(hook, |state| {
        let receipt = state.messages.get_mut(id)?;
        let attempt = &mut receipt.current;
        if attempt.closed || expected.is_some_and(|reference| reference != &attempt.reference) {
            return None;
        }
        let missing = if attempt.loss_epoch != LOSS_EPOCH.load(Ordering::Relaxed) {
            "not_exposed"
        } else {
            "not_reached"
        };
        // Claim completion before unlocking. Concurrent discard/completion cannot emit
        // twice, and a later retry cannot mutate this captured attempt.
        attempt.closed = true;
        if expected.is_some() && missing == "not_exposed" {
            // The real terminal may have been lost; never invent a cancellation.
            return Some(Completion { snapshot: None });
        }
        Some(Completion {
            snapshot: Some((receipt.clone(), missing)),
        })
    })
    .flatten();
    let Some(captured) = captured else { return };
    let Some((receipt, missing)) = captured.snapshot else {
        recorder.record_summary_eviction("pq.aggregate_processed");
        diagnostic("fallback_suppressed", "fallback");
        return;
    };
    #[cfg(test)]
    before_build("processed");
    let attempt = &receipt.current;
    let unexposed = json!({"missing":"not_exposed"});
    let unreached = json!({"missing":"not_reached"});
    // A known disposition of a submission whose stamp is missing leaves that stamp unexposed.
    let (admission, submitted_missing) = match close.admission {
        Admission::NotReached => (json!({"outcome":"not_reached"}), "not_reached"),
        Admission::Refused(reason) => (
            json!({"outcome":"rejected","at":closed,"reason":reason}),
            "not_exposed",
        ),
        Admission::Accepted => (json!({"outcome":"accepted","at":unexposed}), "not_exposed"),
        Admission::Retry if attempt.submitted.is_some() => {
            (json!({"outcome":"unknown"}), "not_exposed")
        }
        Admission::Retry => (json!({"outcome":"not_reached"}), "not_reached"),
    };
    let refused = matches!(close.admission, Admission::Refused(_));
    // The pool disposition is observed by this hook, so it alone fixes the usability marker.
    let usable = match close.pool {
        "inserted" => point(&close.usable, "not_exposed"),
        "already_available" => json!({"missing":"not_applicable"}),
        _ => unreached.clone(),
    };
    let mut data = json!({
        "message":receipt.message.as_ref(),"attempt":attempt.reference,"receipt_attempt":receipt.first,
        "submitted":point(&attempt.submitted,submitted_missing),"admission":admission,
        "started":point(&attempt.started,missing),"finished":point(&attempt.finished,missing),"usable":usable,
        "outcome":close.outcome,"pool_outcome":close.pool,"reason":close.reason,
        "closed":{"at":closed,"cause":"resolved"}
    });
    if recorder.wap_enabled && receipt.message.waggle_slot().is_some() {
        data["wap_suppression_ready"] = match attempt.wap_ready {
            Some(WapReadiness::Reached(ready)) => json!(ready.point(recorder)),
            Some(WapReadiness::NotReached) => unreached.clone(),
            None if refused || matches!(close.decision_stage, Some("queue" | "decode")) => {
                unreached.clone()
            }
            None if attempt.started.is_some() || close.decision_stage == Some("validation") => {
                unexposed.clone()
            }
            None => json!({"missing":missing}),
        };
    }
    if let Some(stage) = close.decision_stage {
        data["decision_stage"] = json!(stage);
    }
    if let Some(pool_reason) = close.pool_reason {
        data["pool_reason"] = json!(pool_reason);
    }
    if refused {
        // Refused work never started, even if unrelated observations were lost meanwhile.
        data["started"] = unreached.clone();
        data["finished"] = unreached.clone();
    }
    if close.decision_stage == Some("decode") {
        data["metadata_status"] = json!("malformed");
        // A failed SSZ decode cannot have reached queue/validation/pool, even if
        // unrelated observations were lost elsewhere during this attempt.
        for boundary in ["submitted", "started", "finished", "usable"] {
            data[boundary] = unreached.clone();
        }
    } else if let Some(metadata) = &receipt.metadata {
        let committee =
            if missing == "not_exposed" && attempt.committee == json!({"missing":"not_checked"}) {
                json!({"missing":"not_exposed"})
            } else {
                attempt.committee.clone()
            };
        metadata.add_to(&mut data, Some(&committee));
    } else if close.outcome == "accepted" || close.usable.is_some() || attempt.finished.is_some() {
        AggregateMetadata::unavailable(receipt.ssz_bytes).add_to(&mut data, None);
    } else {
        data["metadata_status"] = json!(if missing == "not_exposed" {
            "not_exposed"
        } else {
            "not_decoded"
        });
    }
    recorder.emit("pq.aggregate_processed", &closed, Mode::Production, data);
}

pub fn decode_failed(id: &str) {
    complete(
        id,
        Close::decision("rejected", "decode", "decode_error", Admission::NotReached),
    );
}
/// The executor refused the submission. The application decision is unreached; `reason` is
/// `queue_full`, or `shutdown` when the executor's channel is closed.
pub fn queue_refused(id: &str, reason: &'static str) {
    queue_refused_if(id, reason, None);
}

fn queue_refused_if(id: &str, reason: &'static str, expected: Option<&Reference>) {
    complete_if(
        id,
        Close {
            hook: "queue",
            outcome: "not_reached",
            decision_stage: None,
            reason: "none",
            pool: "not_applicable",
            pool_reason: None,
            usable: None,
            admission: Admission::Refused(reason),
        },
        expected,
    );
}
/// The processor discarded already admitted work at its sync gate.
pub fn sync_dropped(id: &str) {
    complete(
        id,
        Close::decision("dropped", "queue", "early_gate", Admission::Accepted),
    );
}
pub fn validation_failed(id: &str, outcome: &str, reason: &str) {
    complete(
        id,
        Close::decision(outcome, "validation", reason, Admission::Accepted),
    );
}
/// Invoked directly after the production proposal-pool insertion returns.
pub fn pool_result(id: &str, outcome: &str) {
    let Some(recorder) = global() else { return };
    let close = match outcome {
        "inserted" => Close::pool("inserted", None, Some(recorder.point())),
        "covered" => Close::pool("already_available", Some("already_covered"), None),
        "expired" => Close::pool("not_inserted", Some("deadline"), None),
        "capacity" => Close::pool("not_inserted", Some("queue_full"), None),
        "invalid" => Close::pool("not_inserted", Some("invalid"), None),
        _ => Close::pool("not_inserted", Some("other"), None),
    };
    complete(id, close);
}
pub fn pool_error(id: &str) {
    complete(id, Close::pool("error", Some("pool_error"), None));
}

// Publication ID capture spans only the synchronous libp2p call.
thread_local! {
    static PUBLICATION_ID: std::cell::RefCell<Option<Option<String>>> = const { std::cell::RefCell::new(None) };
    // Active only within the synchronous GossipSub publish invocation.
    static ORIGIN_DISPATCH: std::cell::RefCell<Option<Option<Point>>> = const { std::cell::RefCell::new(None) };
    static PUBLICATION_COMPRESSED: std::cell::Cell<Option<usize>> = const { std::cell::Cell::new(None) };
}
pub fn publication_started(pq_aggregate: bool) -> Option<Point> {
    let recorder = global().or_else(crate::cl_global)?;
    let point = recorder.point();
    PUBLICATION_ID.with(|value| *value.borrow_mut() = Some(None));
    ORIGIN_DISPATCH
        .with(|value| *value.borrow_mut() = (pq_aggregate && global().is_some()).then_some(None));
    PUBLICATION_COMPRESSED.with(|value| value.set(None));
    Some(point)
}
/// GossipSub calls its payload observer only after queue acceptance. Publish is synchronous
/// and can enqueue only the current full object and control messages in this scope.
pub fn observe_origin_dispatch() {
    ORIGIN_DISPATCH.with(|value| {
        if let Some(at @ None) = value.borrow_mut().as_mut()
            && let Some(recorder) = global()
        {
            *at = Some(recorder.point());
        }
    });
}

pub fn publication_dispatch() -> Option<Point> {
    ORIGIN_DISPATCH.with(|value| value.borrow_mut().take().flatten())
}

/// Observe the ID already computed by the configured libp2p callback, without hashing again.
/// This synchronous scope also retains IDs when publication fails after ID creation.
pub fn observe_message_id(id: &[u8]) {
    if crate::cl_votes::recorder().is_some() {
        crate::cl_votes::observe_native_id(id);
    }
    if global().or_else(crate::cl_global).is_none() {
        return;
    }
    PUBLICATION_ID.with(|value| {
        if let Some(pending) = value.borrow_mut().as_mut() {
            let mut text = String::from("0x");
            use std::fmt::Write;
            for byte in id {
                let _ = write!(&mut text, "{byte:02x}");
            }
            *pending = Some(text);
        }
    });
}
pub fn publication_id() -> Option<String> {
    PUBLICATION_ID.with(|value| value.borrow_mut().take().flatten())
}
/// Actual output of the existing compression operation, never recompression for telemetry.
pub fn observe_compressed_payload(bytes: usize) {
    if global().or_else(crate::cl_global).is_some()
        && PUBLICATION_ID.with(|value| value.borrow().is_some())
    {
        PUBLICATION_COMPRESSED.with(|value| value.set(Some(bytes)));
    }
}
pub fn publication_compressed_bytes() -> Option<usize> {
    PUBLICATION_COMPRESSED.with(|value| value.take())
}

pub enum HandoffAdmission {
    Accepted,
    Refused(&'static str),
}

/// Boundaries of a whole-object publication, closed at the deciding hook.
pub struct Publication<'a> {
    pub handoff: Option<&'a Point>,
    pub handoff_admission: Option<HandoffAdmission>,
    pub invoked: Option<&'a Point>,
    pub returned: &'a Point,
    pub dispatch: Option<&'a Point>,
    pub observes_dispatch: bool,
    pub outcome: &'static str,
    pub reason: &'static str,
}

pub fn published(
    message: AggregateMessage,
    publication: Publication<'_>,
    aggregate: AggregateMetadata,
    mut metadata: Value,
) -> Option<Reference> {
    let recorder = global()?;
    let closed = recorder.point();
    let reference = recorder.reference();
    let unreached = json!({"missing":"not_reached"});
    if let Some(handoff) = publication.handoff {
        metadata["handoff"] = json!(handoff);
    }
    if let Some(admission) = publication.handoff_admission {
        metadata["handoff_admission"] = match admission {
            HandoffAdmission::Accepted => {
                json!({"outcome":"accepted","at":{"missing":"not_exposed"}})
            }
            HandoffAdmission::Refused(reason) => {
                json!({"outcome":"rejected","at":publication.returned,"reason":reason})
            }
        };
    }
    metadata["message"] = json!(message);
    metadata["publication"] = json!(reference);
    metadata["invoked"] = publication
        .invoked
        .map_or_else(|| unreached.clone(), |point| json!(point));
    metadata["origin_dispatch"] = publication.dispatch.map_or_else(
        || {
            if publication.outcome == "accepted" && !publication.observes_dispatch {
                json!({"missing":"not_exposed"})
            } else {
                unreached.clone()
            }
        },
        |point| json!(point),
    );
    metadata["result"] = json!({
        "stage":if publication.invoked.is_some() {"network"} else {"local"},
        "outcome":publication.outcome,"at":publication.returned,"reason":publication.reason
    });
    metadata["closed"] = json!({"at":closed,"cause":"resolved"});
    aggregate.add_to(&mut metadata, None);
    recorder.emit(
        "pq.aggregate_publication",
        &closed,
        Mode::Production,
        metadata,
    );
    Some(reference)
}

/// Metadata enrichment is deliberately after the receipt timestamp and does not delay it.
pub fn annotate(id: &str, metadata: AggregateMetadata) {
    let mut metadata = Some(Arc::new(metadata));
    let previous = with_state_result("annotate", |state| {
        let receipt = state.messages.get_mut(id)?;
        std::mem::replace(&mut receipt.metadata, metadata.take())
    });
    // Release replaced metadata after unlocking, including its final large JSON allocation.
    drop(previous);
}

/// Keeps the original validation attempt open until the dependency store decides.
pub struct Deferred {
    id: String,
    reference: Reference,
    unresolved: bool,
}

impl Deferred {
    pub fn new(id: String) -> Option<Self> {
        Some(Self {
            reference: attempt(&id)?,
            id,
            unresolved: true,
        })
    }

    pub fn resolve(&mut self, disposition: crate::DeferralOutcome) {
        if !std::mem::take(&mut self.unresolved) {
            return;
        }
        let (outcome, reason) = match disposition {
            crate::DeferralOutcome::Retained => ("deferred", "missing_state"),
            crate::DeferralOutcome::Duplicate => ("ignored", "duplicate"),
            crate::DeferralOutcome::Full => ("dropped", "queue_full"),
            crate::DeferralOutcome::Closed => ("cancelled", "other"),
        };
        complete_if(
            &self.id,
            Close::decision(outcome, "validation", reason, Admission::Accepted),
            Some(&self.reference),
        );
    }

    pub fn submit_retry(self) -> Option<RetryGuard> {
        let recorder = global()?;
        let at = recorder.point();
        let reference = with_state_result("retry", |state| {
            let current = &mut state.messages.get_mut(&self.id)?.current;
            if current.reference != self.reference {
                return None;
            }
            *current = fresh(recorder.reference());
            current.submitted = Some(at);
            Some(current.reference.clone())
        })??;
        Some(RetryGuard {
            id: self.id.clone(),
            reference: Some(reference),
            armed: true,
            submitted: true,
        })
    }
}

impl Drop for Deferred {
    fn drop(&mut self) {
        self.resolve(crate::DeferralOutcome::Closed);
    }
}

/// Identifies a submitted attempt without taking ownership of its cancellation guard.
pub struct RetrySubmission {
    id: String,
    reference: Reference,
}

impl RetrySubmission {
    pub fn refused(self, reason: &'static str) {
        queue_refused_if(&self.id, reason, Some(&self.reference));
    }
}

/// Carries a deferred attempt through the existing dependency queue. Dropping a queued callback
/// without executing it closes this attempt as cancelled rather than inventing validation.
pub struct RetryGuard {
    id: String,
    reference: Option<Reference>,
    armed: bool,
    submitted: bool,
}
impl RetryGuard {
    #[cfg(test)]
    fn new(id: String) -> Self {
        // Capture ownership atomically with creating the attempt. A lost capture must never
        // fall back to an unqualified cancellation of whatever later attempt occupies this ID.
        let reference = global().and_then(|recorder| {
            with_state_result("retry", |state| {
                let receipt = state.messages.get_mut(&id)?;
                receipt.current = fresh(recorder.reference());
                Some(receipt.current.reference.clone())
            })
            .flatten()
        });
        Self {
            id,
            reference,
            armed: true,
            submitted: false,
        }
    }

    pub fn submission(&self) -> Option<RetrySubmission> {
        Some(RetrySubmission {
            id: self.id.clone(),
            reference: self.reference.clone()?,
        })
    }

    pub fn executing(mut self) {
        self.armed = false;
    }
}
impl Drop for RetryGuard {
    fn drop(&mut self) {
        if self.armed
            && let Some(reference) = &self.reference
        {
            complete_if(
                &self.id,
                Close::decision(
                    "cancelled",
                    "queue",
                    "other",
                    if self.submitted {
                        Admission::Accepted
                    } else {
                        Admission::Retry
                    },
                ),
                Some(reference),
            );
        }
    }
}

pub fn attempt(id: &str) -> Option<Reference> {
    let mut result = None;
    with_state("attempt", |state| {
        result = state.messages.get(id).map(|r| r.current.reference.clone());
    });
    result
}
/// An admitted package was discarded unprocessed. A refused submission is closed first by
/// `queue_refused`, so reaching this fallback establishes that the executor accepted the work.
pub fn abandoned(id: &str, expected: &Reference) {
    complete_if(
        id,
        Close::decision("cancelled", "queue", "other", Admission::Accepted),
        Some(expected),
    );
}

#[cfg(test)]
pub(crate) fn with_test_state_locked(f: impl FnOnce()) {
    let _locked = STATE.get().unwrap().lock().unwrap();
    f();
}

#[cfg(test)]
pub(crate) fn exercise_test_observation_loss() {
    let topic = "/eth2/01234567/beacon_aggregate_and_proof/ssz_snappy";
    let id = format!("0x{:040x}", 201);
    received(topic, &id, 500);
    submitted(&id);
    {
        let _locked = STATE.get().unwrap().lock().unwrap();
        started(&id);
    }
    finished(&id);
    pool_result(&id, "inserted");

    let id = format!("0x{:040x}", 202);
    received(topic, &id, 500);
    submitted(&id);
    started(&id);
    {
        let _locked = STATE.get().unwrap().lock().unwrap();
        finished(&id);
    }
    pool_result(&id, "capacity");

    let id = format!("0x{:040x}", 203);
    received(topic, &id, 500);
    submitted(&id);
    started(&id);
    finished(&id);
    validation_failed(&id, "deferred", "missing_state");
    let unowned = {
        let _locked = STATE.get().unwrap().lock().unwrap();
        RetryGuard::new(id.clone())
    };
    assert!(unowned.reference.is_none());
    let retry = RetryGuard::new(id.clone());
    let owned = retry.reference.clone().unwrap();
    drop(unowned);
    assert_eq!(attempt(&id), Some(owned));
    assert!(
        !STATE.get().unwrap().lock().unwrap().messages[&id]
            .current
            .closed
    );
    submitted(&id);
    retry.executing();
    started(&id);
    finished(&id);
    pool_result(&id, "inserted");

    // Losing the actual successful terminal must not let the package's fallback Drop guard
    // rewrite it as a queue cancellation.
    let contention_before = diagnostic_count("lock_contention", "pool");
    let fallback_before = diagnostic_count("fallback_suppressed", "fallback");
    let id = format!("0x{:040x}", 204);
    received(topic, &id, 500);
    submitted(&id);
    started(&id);
    finished(&id);
    let reference = attempt(&id).unwrap();
    {
        let _locked = STATE.get().unwrap().lock().unwrap();
        pool_result(&id, "inserted");
    }
    abandoned(&id, &reference);
    assert_eq!(
        diagnostic_count("lock_contention", "pool"),
        contention_before + 1
    );
    assert_eq!(
        diagnostic_count("fallback_suppressed", "fallback"),
        fallback_before + 1
    );
}

#[cfg(test)]
pub(crate) fn exercise_test_lifecycle() {
    let topic = "/eth2/01234567/beacon_aggregate_and_proof/ssz_snappy";
    let first = format!("0x{:040x}", 1);
    received(topic, &first, 500);
    received(topic, &first, 500); // The first-receipt record is unique.
    let metadata = AggregateMetadata::decoded(
        1,
        Some(0),
        format!("0x{}", "33".repeat(32)),
        3,
        10,
        Some(vec![9, 6]),
        500,
        100,
    );
    annotate(&first, metadata.clone());
    submitted(&first);
    let scope = started(&first);
    committee_members(10);
    finished(&first);
    drop(scope);
    pool_result(&first, "inserted");
    for (number, failure) in [
        (2, decode_failed as fn(&str)),
        (3, |id| queue_refused(id, "queue_full")),
        (4, sync_dropped),
    ] {
        let id = format!("0x{number:040x}");
        received(topic, &id, 500);
        if number != 2 {
            annotate(&id, metadata.clone());
            submitted(&id);
        }
        failure(&id);
    }
    let id = format!("0x{:040x}", 5);
    received(topic, &id, 500);
    annotate(&id, metadata.clone());
    submitted(&id);
    let scope = started(&id);
    committee_members(11); // An actual invalid assignment can precede a failed verdict.
    finished(&id);
    drop(scope);
    let original = attempt(&id).expect("recorded attempt");
    validation_failed(&id, "deferred", "missing_state");
    let retry = RetryGuard::new(id.clone());
    // Dropping the old package must not cancel its new deferred retry.
    abandoned(&id, &original);
    submitted(&id);
    retry.executing();
    let scope = started(&id);
    committee_members(10); // Reprocessing must not retain the previous assignment.
    finished(&id);
    drop(scope);
    pool_result(&id, "covered");
    let cancelled = format!("0x{:040x}", 6);
    received(topic, &cancelled, 500);
    submitted(&cancelled);
    started(&cancelled);
    finished(&cancelled);
    validation_failed(&cancelled, "deferred", "missing_state");
    drop(RetryGuard::new(cancelled));
    let failed_pool = format!("0x{:040x}", 7);
    received(topic, &failed_pool, 500);
    submitted(&failed_pool);
    let scope = started(&failed_pool);
    finished(&failed_pool);
    drop(scope);
    pool_error(&failed_pool);
    let recorder = global().expect("test installs recorder");
    let requested = publication_started(true).expect("enabled");
    observe_message_id(&[11; 20]);
    let id = publication_id().expect("observed existing ID");
    published(
        AggregateMessage::gossipsub(topic, Some(&id)),
        Publication {
            handoff: None,
            handoff_admission: None,
            invoked: Some(&requested),
            returned: &recorder.point(),
            dispatch: None,
            observes_dispatch: false,
            outcome: "failed",
            reason: "no_peers",
        },
        AggregateMetadata::unavailable(Some(500)),
        json!({}),
    );
    let requested = publication_started(true).expect("enabled");
    assert!(publication_id().is_none());
    published(
        AggregateMessage::gossipsub(topic, None),
        Publication {
            handoff: None,
            handoff_admission: None,
            invoked: Some(&requested),
            returned: &recorder.point(),
            dispatch: None,
            observes_dispatch: false,
            outcome: "failed",
            reason: "other",
        },
        AggregateMetadata::unavailable(Some(500)),
        json!({}),
    );
    let requested = publication_started(true).expect("enabled");
    observe_message_id(&[9; 20]);
    let id = publication_id().expect("observed existing ID");
    published(
        AggregateMessage::gossipsub(topic, Some(&id)),
        Publication {
            handoff: None,
            handoff_admission: None,
            invoked: Some(&requested),
            returned: &recorder.point(),
            dispatch: None,
            observes_dispatch: false,
            outcome: "duplicate_suppressed",
            reason: "duplicate",
        },
        AggregateMetadata::unavailable(Some(500)),
        json!({}),
    );
    let handoff = recorder.point();
    let requested = publication_started(true).expect("enabled");
    observe_message_id(&[10; 20]);
    observe_origin_dispatch();
    observe_origin_dispatch();
    let dispatch = publication_dispatch();
    observe_compressed_payload(450);
    let id = publication_id().expect("observed existing ID");
    let mut metadata = metadata;
    metadata.compressed_bytes(publication_compressed_bytes());
    published(
        AggregateMessage::gossipsub(topic, Some(&id)),
        Publication {
            handoff: Some(&handoff),
            handoff_admission: Some(HandoffAdmission::Accepted),
            invoked: Some(&requested),
            returned: &recorder.point(),
            dispatch: dispatch.as_ref(),
            observes_dispatch: true,
            outcome: "accepted",
            reason: "none",
        },
        metadata,
        json!({}),
    );
}

/// Resolve an already-observed message without recomputing its identity or retaining payloads.
pub fn message(id: &str) -> Option<Value> {
    let message = with_state_result("message", |state| {
        state
            .messages
            .get(id)
            .map(|receipt| receipt.message.clone())
    })??;
    #[cfg(test)]
    before_build("message");
    Some(json!(message.as_ref()))
}

// Pause only the calling test thread after capture, before JSON construction/export.
#[cfg(test)]
type BeforeBuildHook = Box<dyn FnOnce(&'static str)>;
#[cfg(test)]
thread_local! {
    static BEFORE_BUILD: std::cell::RefCell<Option<BeforeBuildHook>> = const { std::cell::RefCell::new(None) };
}
#[cfg(test)]
fn before_build(family: &'static str) {
    let hook = BEFORE_BUILD.with(|hook| hook.borrow_mut().take());
    if let Some(hook) = hook {
        hook(family);
    }
}

#[cfg(test)]
pub(crate) fn exercise_test_unlocked_emission() -> Point {
    let loss_before = LOSS_EPOCH.load(Ordering::Relaxed);
    use std::sync::mpsc::sync_channel;
    let topic = "/eth2/01234567/beacon_aggregate_and_proof/ssz_snappy";
    let id = format!("0x{:040x}", 301);
    let received = global().unwrap().point();
    let expected_received = received.clone();
    let (entered, waiting) = sync_channel(0);
    let (resume, resumed) = sync_channel(0);
    let receipt_id = id.clone();
    let receipt = std::thread::spawn(move || {
        BEFORE_BUILD.with(|hook| {
            *hook.borrow_mut() = Some(Box::new(move |family| {
                assert_eq!(family, "received");
                assert!(STATE.get().unwrap().try_lock().is_ok());
                entered.send(()).unwrap();
                resumed
                    .recv_timeout(std::time::Duration::from_secs(5))
                    .unwrap();
            }))
        });
        received_at(topic, &receipt_id, 500, received);
    });
    waiting
        .recv_timeout(std::time::Duration::from_secs(5))
        .unwrap();
    // While the receipt's event construction is paused, duplicate receipt and actual
    // validation/completion can access the correlation entry without losing a hook.
    received_at(topic, &id, 500, global().unwrap().point());
    submitted(&id);
    started(&id);
    finished(&id);
    pool_result(&id, "inserted");
    resume.send(()).unwrap();
    receipt.join().unwrap();

    let id = format!("0x{:040x}", 302);
    received_at(topic, &id, 500, expected_received.clone());
    let mut bits = vec![u8::MAX; MAX_RECORDED_AGGREGATION_BITS / 8];
    bits.push(1); // Canonical SSZ delimiter after the maximum recorded bit length.
    let metadata = AggregateMetadata::decoded(
        302,
        Some(1),
        format!("0x{}", "11".repeat(32)),
        MAX_RECORDED_AGGREGATION_BITS,
        MAX_RECORDED_AGGREGATION_BITS,
        Some(bits),
        500,
        100,
    );
    annotate(&id, metadata.clone());
    let retained_metadata = {
        let state = STATE.get().unwrap().lock().unwrap();
        Arc::downgrade(state.messages[&id].metadata.as_ref().unwrap())
    };
    submitted(&id);
    {
        let _scope = started(&id);
        committee_members(MAX_RECORDED_AGGREGATION_BITS);
        finished(&id);
    }
    let original = attempt(&id).unwrap();
    let (entered, waiting) = sync_channel(0);
    let (resume, resumed) = sync_channel(0);
    let completion_id = id.clone();
    let completion = std::thread::spawn(move || {
        BEFORE_BUILD.with(|hook| {
            *hook.borrow_mut() = Some(Box::new(move |family| {
                assert_eq!(family, "processed");
                assert!(STATE.get().unwrap().try_lock().is_ok());
                entered.send(()).unwrap();
                resumed
                    .recv_timeout(std::time::Duration::from_secs(5))
                    .unwrap();
            }))
        });
        pool_result(&completion_id, "inserted");
    });
    waiting
        .recv_timeout(std::time::Duration::from_secs(5))
        .unwrap();
    // Completion owns an immutable snapshot and has already claimed its attempt.
    assert_eq!(retained_metadata.strong_count(), 2);
    pool_result(&id, "capacity");
    abandoned(&id, &original);
    let retry = RetryGuard::new(id.clone());
    let next = attempt(&id).unwrap();
    assert_ne!(original, next);
    // Retrying retains the decoded claims; replacing the map's copy cannot release
    // the old allocation while the terminal snapshot still needs it.
    assert_eq!(retained_metadata.strong_count(), 2);
    annotate(&id, metadata);
    assert_eq!(retained_metadata.strong_count(), 1);
    submitted(&id);
    retry.executing();
    {
        let _scope = started(&id);
        committee_members(MAX_RECORDED_AGGREGATION_BITS);
        finished(&id);
    }
    pool_result(&id, "covered");
    abandoned(&id, &original);
    resume.send(()).unwrap();
    completion.join().unwrap();
    assert!(retained_metadata.upgrade().is_none());

    // A handoff keeps only the captured topic. Removing correlation while construction
    // is paused must not lose or alter that message, and must not retain its metadata.
    let retained_metadata = {
        let state = STATE.get().unwrap().lock().unwrap();
        Arc::downgrade(state.messages[&id].metadata.as_ref().unwrap())
    };
    let (entered, waiting) = sync_channel(0);
    let (resume, resumed) = sync_channel(0);
    let message_id = id.clone();
    let handoff = std::thread::spawn(move || {
        BEFORE_BUILD.with(|hook| {
            *hook.borrow_mut() = Some(Box::new(move |family| {
                assert_eq!(family, "message");
                assert!(STATE.get().unwrap().try_lock().is_ok());
                entered.send(()).unwrap();
                resumed
                    .recv_timeout(std::time::Duration::from_secs(5))
                    .unwrap();
            }))
        });
        message(&message_id)
    });
    waiting
        .recv_timeout(std::time::Duration::from_secs(5))
        .unwrap();
    let removed = with_state_result("test_removal", |state| {
        state.order.retain(|queued| queued != &id);
        state.messages.remove(&id)
    })
    .unwrap();
    drop(removed);
    assert!(retained_metadata.upgrade().is_none());
    resume.send(()).unwrap();
    assert_eq!(
        handoff.join().unwrap(),
        Some(json!(AggregateMessage::gossipsub(&topic, Some(&id))))
    );
    assert!(message(&id).is_none());
    assert_eq!(LOSS_EPOCH.load(Ordering::Relaxed), loss_before);
    expected_received
}

#[cfg(test)]
fn diagnostic_count(reason: &'static str, hook: &'static str) -> u64 {
    CORRELATION_EVENTS
        .as_ref()
        .unwrap()
        .with_label_values(&[reason, hook])
        .get()
}

#[cfg(test)]
pub(crate) fn exercise_test_eviction_and_full_export_queue() {
    let recorder = global().unwrap();
    let topic = "/eth2/01234567/beacon_aggregate_and_proof/ssz_snappy";
    let open_before = diagnostic_count("open_eviction", "received");
    let closed_before = diagnostic_count("closed_eviction", "received");
    // Seed bounded correlation state without manufacturing thousands of export records.
    let original = {
        let mut state = STATE.get().unwrap().lock().unwrap();
        let original = std::mem::take(&mut *state);
        for n in 0..CAPACITY {
            let id = format!("seed-{n}");
            let reference = recorder.reference();
            let mut current = fresh(reference.clone());
            current.closed = n == 0;
            state.order.push_back(id.clone());
            state.messages.insert(
                id.clone(),
                Receipt {
                    message: Arc::new(AggregateMessage::gossipsub(topic, Some(&id))),
                    first: reference,
                    current,
                    metadata: None,
                    ssz_bytes: Some(500),
                },
            );
        }
        original
    };
    for n in [401, 402] {
        let id = format!("0x{n:040x}");
        received(topic, &id, 500);
        submitted(&id);
        queue_refused(&id, if n == 401 { "queue_full" } else { "shutdown" });
        assert_eq!(
            STATE.get().unwrap().lock().unwrap().messages.len(),
            CAPACITY
        );
    }
    assert_eq!(
        diagnostic_count("open_eviction", "received"),
        open_before + 1
    );
    assert_eq!(
        diagnostic_count("closed_eviction", "received"),
        closed_before + 1
    );
    *STATE.get().unwrap().lock().unwrap() = original;

    // Reserve every free queue slot. The current-thread test runtime cannot drain it
    // during these synchronous hooks: full-queue rejection is deterministic.
    let before = recorder.snapshot();
    let permits: Vec<_> = (0..recorder.sender.capacity())
        .map(|_| recorder.sender.try_reserve().unwrap())
        .collect();
    let id = format!("0x{:040x}", 501);
    received(topic, &id, 500);
    submitted(&id);
    queue_refused(&id, "queue_full");
    // Failed export does not reopen the attempt or create a duplicate terminal.
    pool_result(&id, "inserted");
    let reference = attempt(&id).unwrap();
    abandoned(&id, &reference);
    {
        let state = STATE.get().unwrap().lock().unwrap();
        assert!(state.messages[&id].current.closed);
        assert!(state.messages[&id].current.submitted.is_some());
    }
    let after = recorder.snapshot();
    for family in ["pq.aggregate_received", "pq.aggregate_processed"] {
        let before = &before
            .families
            .iter()
            .find(|(name, _)| *name == family)
            .unwrap()
            .1;
        let after = &after
            .families
            .iter()
            .find(|(name, _)| *name == family)
            .unwrap()
            .1;
        assert_eq!(after.generated, before.generated + 1);
        assert_eq!(after.dropped, before.dropped + 1);
    }
    drop(permits);
}
