//! Bounded correlation for application aggregate processing. This is independent of observer
//! experiments. No networking/consensus locks may be held while calling these helpers.
use crate::{Mode, Point, Reference, global};
use serde_json::{Value, json};
use std::{
    collections::{HashMap, VecDeque},
    sync::{
        Mutex, OnceLock,
        atomic::{AtomicU64, Ordering},
    },
};

const CAPACITY: usize = 16_384;
pub const MAX_RECORDED_AGGREGATION_BITS: usize = 2_048;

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
        ssz_bytes: usize,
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
            sizes: json!({"ssz_bytes":ssz_bytes,"proof_bytes":proof_bytes,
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
    queued: Option<Point>,
    started: Option<Point>,
    finished: Option<Point>,
    closed: bool,
    loss_epoch: u64,
    committee: Value,
}
struct Receipt {
    topic: String,
    first: Reference,
    current: Attempt,
    metadata: Option<AggregateMetadata>,
    ssz_bytes: usize,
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
fn with_state(f: impl FnOnce(&mut State)) {
    let _ = with_state_result(f);
}
fn with_state_result<R>(f: impl FnOnce(&mut State) -> R) -> Option<R> {
    let recorder = global()?;
    match STATE
        .get_or_init(|| Mutex::new(State::default()))
        .try_lock()
    {
        Ok(mut state) => Some(f(&mut state)),
        Err(_) => {
            LOSS_EPOCH.fetch_add(1, Ordering::Relaxed);
            recorder.record_summary_eviction("pq.aggregate_processed");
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
        queued: None,
        started: None,
        finished: None,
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
    let Some(recorder) = global() else { return };
    with_state(|state| {
        if state.messages.contains_key(id) {
            return;
        }
        if state.messages.len() >= CAPACITY
            && let Some(old) = state.order.pop_front()
        {
            state.messages.remove(&old);
            recorder.record_summary_eviction("pq.aggregate_received");
        }
        let attempt = recorder.reference();
        recorder.emit(
            "pq.aggregate_received",
            &received,
            Mode::Production,
            json!({
                "message":{"topic":topic,"gossip_id":id},"attempt":attempt,"received":received
            }),
        );
        state.order.push_back(id.to_owned());
        state.messages.insert(
            id.to_owned(),
            Receipt {
                topic: topic.to_owned(),
                first: attempt.clone(),
                current: fresh(attempt),
                metadata: None,
                ssz_bytes: uncompressed_bytes,
            },
        );
    });
}
/// Stamp before executor submission. If admission fails, `queue_dropped` removes this tentative
/// stamp, preserving the contract's distinction between attempted and successful admission.
pub fn queued(id: &str) {
    let Some(recorder) = global() else { return };
    let at = recorder.point();
    with_state(|state| {
        if let Some(receipt) = state.messages.get_mut(id) {
            if receipt.current.closed {
                receipt.current = fresh(recorder.reference());
            }
            receipt.current.queued = Some(at);
        }
    });
}
pub fn started(id: &str) -> Option<ValidationScope> {
    let recorder = global()?;
    let at = recorder.point();
    let reference = with_state_result(|state| {
        if let Some(receipt) = state.messages.get_mut(id) {
            if receipt.current.closed {
                receipt.current = fresh(recorder.reference());
            }
            receipt.current.started = Some(at);
            // The verifier consumes a decoded object even if its enrichment hook was lost.
            if receipt.metadata.is_none() {
                receipt.metadata = Some(AggregateMetadata::unavailable(Some(receipt.ssz_bytes)));
            }
            return Some(receipt.current.reference.clone());
        }
        None
    })??;
    Some(ValidationScope::enter(id, reference))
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
            with_state(|state| {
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
    with_state(|state| {
        if let Some(receipt) = state.messages.get_mut(id) {
            receipt.current.finished = Some(at);
        }
    });
}
fn complete(
    id: &str,
    validation: &str,
    pool: &str,
    stage: &str,
    reason: &str,
    usable: Option<Point>,
    rejected_admission: bool,
) {
    complete_if(
        id,
        validation,
        pool,
        stage,
        reason,
        usable,
        rejected_admission,
        None,
    );
}
#[allow(clippy::too_many_arguments)]
fn complete_if(
    id: &str,
    validation: &str,
    pool: &str,
    stage: &str,
    reason: &str,
    usable: Option<Point>,
    rejected_admission: bool,
    expected: Option<&Reference>,
) {
    let Some(recorder) = global() else { return };
    let terminal = recorder.point();
    with_state(|state| {
        if let Some(receipt) = state.messages.get_mut(id) {
            let attempt = &mut receipt.current;
            if attempt.closed || expected.is_some_and(|reference| reference != &attempt.reference) {
                return;
            }
            if rejected_admission {
                attempt.queued = None;
            }
            let missing = if attempt.loss_epoch != LOSS_EPOCH.load(Ordering::Relaxed) {
                "not_exposed"
            } else {
                "not_reached"
            };
            if expected.is_some() && missing == "not_exposed" {
                // A fallback Drop guard cannot distinguish cancelled work from a successful
                // terminal hook lost to contention. Leave that result unknown instead of
                // replacing it with an invented queue cancellation.
                attempt.closed = true;
                recorder.record_summary_eviction("pq.aggregate_processed");
                return;
            }
            let queued_missing = if attempt.started.is_some() && attempt.queued.is_none() {
                "not_exposed"
            } else {
                missing
            };
            let mut data = json!({
                "message":{"topic":receipt.topic,"gossip_id":id},"attempt":attempt.reference,"receipt_attempt":receipt.first,
                "queued":point(&attempt.queued,queued_missing),"started":point(&attempt.started,missing),
                "finished":point(&attempt.finished,missing),"usable":point(&usable,if pool=="already_available" {"not_applicable"} else {missing}),
                "validation_outcome":validation,"pool_outcome":pool,"terminal_stage":stage,"reason":reason
            });
            if stage == "decode" {
                data["metadata_status"] = json!("malformed");
                // A failed SSZ decode cannot have reached queue/validation/pool, even if
                // unrelated observations were lost elsewhere during this attempt.
                for boundary in ["queued", "started", "finished", "usable"] {
                    data[boundary] = json!({"missing":"not_reached"});
                }
            } else if let Some(metadata) = &receipt.metadata {
                let committee = if missing == "not_exposed"
                    && attempt.committee == json!({"missing":"not_checked"})
                {
                    json!({"missing":"not_exposed"})
                } else {
                    attempt.committee.clone()
                };
                metadata.add_to(&mut data, Some(&committee));
            } else if validation == "accepted" || usable.is_some() || attempt.finished.is_some() {
                AggregateMetadata::unavailable(Some(receipt.ssz_bytes)).add_to(&mut data, None);
            } else {
                data["metadata_status"] = json!(if missing == "not_exposed" {
                    "not_exposed"
                } else {
                    "not_decoded"
                });
            }
            recorder.emit("pq.aggregate_processed", &terminal, Mode::Production, data);
            attempt.closed = true;
        }
    });
}
pub fn decode_failed(id: &str) {
    complete(
        id,
        "rejected",
        "not_applicable",
        "decode",
        "decode_error",
        None,
        false,
    );
}
pub fn queue_dropped(id: &str) {
    complete(
        id,
        "dropped",
        "not_applicable",
        "queue",
        "queue_full",
        None,
        true,
    );
}
pub fn sync_dropped(id: &str) {
    complete(
        id,
        "dropped",
        "not_applicable",
        "queue",
        "early_gate",
        None,
        false,
    );
}
pub fn validation_failed(id: &str, outcome: &str, reason: &str) {
    complete(
        id,
        outcome,
        "not_applicable",
        "validation",
        reason,
        None,
        false,
    );
}
/// Invoked directly after the production proposal-pool insertion returns.
pub fn pool_result(id: &str, outcome: &str) {
    let Some(recorder) = global() else { return };
    let inserted = outcome == "inserted";
    let usable = inserted.then(|| recorder.point());
    complete(
        id,
        "accepted",
        if inserted {
            "inserted"
        } else if outcome == "covered" {
            "already_available"
        } else {
            "not_inserted"
        },
        "pool",
        if inserted {
            "none"
        } else {
            match outcome {
                "covered" => "already_covered",
                "expired" => "deadline",
                "capacity" => "queue_full",
                "invalid" => "invalid",
                _ => "other",
            }
        },
        usable,
        false,
    );
}
pub fn pool_error(id: &str) {
    complete(id, "accepted", "error", "pool", "pool_error", None, false);
}

// Publication ID capture spans only the synchronous libp2p call.
thread_local! {
    static PUBLICATION_ID: std::cell::RefCell<Option<Option<String>>> = const { std::cell::RefCell::new(None) };
    static PUBLICATION_COMPRESSED: std::cell::Cell<Option<usize>> = const { std::cell::Cell::new(None) };
}
pub fn publication_started() -> Option<Point> {
    let recorder = global()?;
    let point = recorder.point();
    PUBLICATION_ID.with(|value| *value.borrow_mut() = Some(None));
    PUBLICATION_COMPRESSED.with(|value| value.set(None));
    Some(point)
}
/// Observe the ID already computed by the configured libp2p callback, without hashing again.
/// This synchronous scope also retains IDs when publication fails after ID creation.
pub fn observe_message_id(id: &[u8]) {
    if global().is_none() {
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
    if global().is_some() && PUBLICATION_ID.with(|value| value.borrow().is_some()) {
        PUBLICATION_COMPRESSED.with(|value| value.set(Some(bytes)));
    }
}
pub fn publication_compressed_bytes() -> Option<usize> {
    PUBLICATION_COMPRESSED.with(|value| value.take())
}

#[allow(clippy::too_many_arguments)]
pub fn published(
    topic: &str,
    id: Option<&str>,
    requested: &Point,
    returned: &Point,
    reason: &str,
    aggregate: AggregateMetadata,
    accepted: bool,
    metadata: Value,
) -> Option<Reference> {
    let recorder = global()?;
    let publication = recorder.reference();
    let message = id.map_or_else(
        || json!({"topic":topic,"missing":"not_created"}),
        |id| json!({"topic":topic,"gossip_id":id}),
    );
    let mut data = json!({
        "message":message,"publication":publication,"requested":requested,"returned":returned,
        "outcome":if accepted{"accepted"}else{"failed"},"reason":reason
    });
    if let (Some(data), Some(metadata)) = (data.as_object_mut(), metadata.as_object()) {
        data.extend(
            metadata
                .iter()
                .map(|(key, value)| (key.clone(), value.clone())),
        );
    }
    aggregate.add_to(&mut data, None);
    recorder.emit("pq.aggregate_published", returned, Mode::Production, data);
    Some(publication)
}

/// Metadata enrichment is deliberately after the receipt timestamp and does not delay it.
pub fn annotate(id: &str, metadata: AggregateMetadata) {
    with_state(|state| {
        if let Some(receipt) = state.messages.get_mut(id) {
            receipt.metadata = Some(metadata);
        }
    });
}

/// Carries a deferred attempt through the existing dependency queue. Dropping a queued callback
/// without executing it closes this attempt as cancelled rather than inventing validation.
pub struct RetryGuard {
    id: String,
    reference: Option<Reference>,
    armed: bool,
}
impl RetryGuard {
    pub fn new(id: String) -> Self {
        // Capture ownership atomically with creating the attempt. A lost capture must never
        // fall back to an unqualified cancellation of whatever later attempt occupies this ID.
        let reference = global().and_then(|recorder| {
            with_state_result(|state| {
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
        }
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
                "cancelled",
                "not_applicable",
                "queue",
                "other",
                None,
                false,
                Some(reference),
            );
        }
    }
}

pub fn attempt(id: &str) -> Option<Reference> {
    let mut result = None;
    with_state(|state| {
        result = state.messages.get(id).map(|r| r.current.reference.clone());
    });
    result
}
pub fn abandoned(id: &str, expected: &Reference) {
    complete_if(
        id,
        "cancelled",
        "not_applicable",
        "queue",
        "other",
        None,
        false,
        Some(expected),
    );
}

#[cfg(test)]
pub(crate) fn exercise_test_observation_loss() {
    let topic = "/eth2/01234567/beacon_aggregate_and_proof/ssz_snappy";
    let id = format!("0x{:040x}", 201);
    received(topic, &id, 500);
    queued(&id);
    {
        let _locked = STATE.get().unwrap().lock().unwrap();
        started(&id);
    }
    finished(&id);
    pool_result(&id, "inserted");

    let id = format!("0x{:040x}", 202);
    received(topic, &id, 500);
    queued(&id);
    started(&id);
    {
        let _locked = STATE.get().unwrap().lock().unwrap();
        finished(&id);
    }
    pool_result(&id, "capacity");

    let id = format!("0x{:040x}", 203);
    received(topic, &id, 500);
    queued(&id);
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
    queued(&id);
    retry.executing();
    started(&id);
    finished(&id);
    pool_result(&id, "inserted");

    // Losing the actual successful terminal must not let the package's fallback Drop guard
    // rewrite it as a queue cancellation.
    let id = format!("0x{:040x}", 204);
    received(topic, &id, 500);
    queued(&id);
    started(&id);
    finished(&id);
    let reference = attempt(&id).unwrap();
    {
        let _locked = STATE.get().unwrap().lock().unwrap();
        pool_result(&id, "inserted");
    }
    abandoned(&id, &reference);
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
    queued(&first);
    let scope = started(&first);
    committee_members(10);
    finished(&first);
    drop(scope);
    pool_result(&first, "inserted");
    for (number, failure) in [
        (2, decode_failed as fn(&str)),
        (3, queue_dropped),
        (4, sync_dropped),
    ] {
        let id = format!("0x{number:040x}");
        received(topic, &id, 500);
        if number != 2 {
            annotate(&id, metadata.clone());
            queued(&id);
        }
        failure(&id);
    }
    let id = format!("0x{:040x}", 5);
    received(topic, &id, 500);
    annotate(&id, metadata.clone());
    queued(&id);
    let scope = started(&id);
    committee_members(11); // An actual invalid assignment can precede a failed verdict.
    finished(&id);
    drop(scope);
    let original = attempt(&id).expect("recorded attempt");
    validation_failed(&id, "deferred", "missing_state");
    let retry = RetryGuard::new(id.clone());
    // Dropping the old package must not cancel its new deferred retry.
    abandoned(&id, &original);
    queued(&id);
    retry.executing();
    let scope = started(&id);
    committee_members(10); // Reprocessing must not retain the previous assignment.
    finished(&id);
    drop(scope);
    pool_result(&id, "covered");
    let cancelled = format!("0x{:040x}", 6);
    received(topic, &cancelled, 500);
    queued(&cancelled);
    started(&cancelled);
    finished(&cancelled);
    validation_failed(&cancelled, "deferred", "missing_state");
    drop(RetryGuard::new(cancelled));
    let recorder = global().expect("test installs recorder");
    let requested = publication_started().expect("enabled");
    assert!(publication_id().is_none());
    published(
        topic,
        None,
        &requested,
        &recorder.point(),
        "other",
        AggregateMetadata::unavailable(Some(500)),
        false,
        json!({}),
    );
    let requested = publication_started().expect("enabled");
    observe_message_id(&[9; 20]);
    let id = publication_id().expect("observed existing ID");
    published(
        topic,
        Some(&id),
        &requested,
        &recorder.point(),
        "duplicate_suppressed",
        AggregateMetadata::unavailable(Some(500)),
        false,
        json!({}),
    );
    let requested = publication_started().expect("enabled");
    observe_message_id(&[10; 20]);
    observe_compressed_payload(450);
    let id = publication_id().expect("observed existing ID");
    let mut metadata = metadata;
    metadata.compressed_bytes(publication_compressed_bytes());
    published(
        topic,
        Some(&id),
        &requested,
        &recorder.point(),
        "none",
        metadata,
        true,
        json!({}),
    );
}

/// Resolve an already-observed message without recomputing its identity or retaining payloads.
pub fn message(id: &str) -> Option<Value> {
    let mut result = None;
    with_state(|state| {
        result = state
            .messages
            .get(id)
            .map(|receipt| json!({"topic":receipt.topic,"gossip_id":id}));
    });
    result
}
