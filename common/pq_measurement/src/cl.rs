//! Opt-in consensus-object lifecycle observations. The map protects only bounded, small metadata;
//! callers never wait for it or change consensus work on observation loss. Export happens unlocked.
use crate::{Mode, Point, Recorder, Reference, cl_global};
use serde_json::{Value, json};
use std::{
    collections::BTreeMap,
    sync::{
        Arc, Mutex, OnceLock,
        atomic::{AtomicU64, Ordering},
    },
    time::Duration,
};

const LIMIT: usize = 4096;
const PROCESSED: &str = "eth.cl.object_processed";
const PUBLISHED: &str = "eth.cl.object_published";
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
    attempts: BTreeMap<String, Value>,
    publications: BTreeMap<String, Value>,
}
fn lock() -> Option<std::sync::MutexGuard<'static, State>> {
    match STATE.get_or_init(Mutex::default).try_lock() {
        Ok(state) => Some(state),
        Err(_) => {
            LOSS_EPOCH.fetch_add(1, Ordering::Relaxed);
            if let Some(r) = cl_global() {
                r.record_summary_eviction(PROCESSED);
            }
            None
        }
    }
}
fn mono(point: &Value) -> u64 {
    point["mono_ns"]
        .as_str()
        .and_then(|n| n.parse().ok())
        .unwrap_or_default()
}
fn emit(r: &Recorder, name: &'static str, mut data: Value, outcome: &str, reason: &str) {
    let epoch = data
        .as_object_mut()
        .and_then(|data| data.remove("_loss_epoch"));
    if epoch.and_then(|v| v.as_u64()) != Some(LOSS_EPOCH.load(Ordering::Relaxed)) {
        // A failed nonblocking hook cannot tell its in-flight attempt that a point was lost.
        // Conservatively discard summaries spanning that failure rather than claim not_reached.
        r.record_summary_eviction(name);
        return;
    }
    // Losing a boundary must never produce a fabricated successful lifecycle. Count the
    // incomplete observation before creating a logical event and retain the receipt as a gap.
    if outcome == "accepted"
        && ((name == PROCESSED
            && (data["object"].get("kind").is_none()
                || data["validation_started"].get("mono_ns").is_none()
                || data["validation_finished"].get("mono_ns").is_none()))
            || (name == PUBLISHED
                && (data["invoked"].get("mono_ns").is_none()
                    || data["returned"].get("mono_ns").is_none())))
    {
        r.record_summary_eviction(name);
        return;
    }
    let terminal = r.point();
    data["terminal"] = json!(terminal);
    data["outcome"] = json!(outcome);
    data["reason"] = json!(reason);
    r.emit(name, &terminal, Mode::Production, data);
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

fn readiness(kind: Kind) -> Value {
    json!({"imported":missing("not_exposed"),"payload_available":missing(if matches!(kind,Kind::Block){"not_applicable"}else{"not_exposed"}),"execution_validated":missing(if matches!(kind,Kind::Block){"not_applicable"}else{"not_exposed"}),"execution_status":if matches!(kind,Kind::Block){"not_applicable"}else{"not_observed"}})
}
fn attempt_data(r: &Recorder, receipt: &Receipt, decode: bool) -> Value {
    json!({"_loss_epoch":LOSS_EPOCH.load(Ordering::Relaxed),"attempt":r.reference(),"receipt":receipt.reference,"object_kind":receipt.kind.as_str(),"object":receipt.object,"message":receipt.message,"admitted":r.point(),"decode_started":missing(if decode{"not_reached"}else{"not_applicable"}),"decode_finished":missing(if decode{"not_reached"}else{"not_applicable"}),"validation_started":missing("not_reached"),"validation_finished":missing("not_reached"),"readiness":readiness(receipt.kind)})
}
/// A future owns this guard before queue submission. Discarding it closes observation only.
#[derive(Debug)]
pub struct Attempt {
    id: String,
}
impl Drop for Attempt {
    fn drop(&mut self) {
        if !self.id.is_empty() {
            let data = lock().and_then(|mut state| state.attempts.remove(&self.id));
            if let (Some(r), Some(data)) = (cl_global(), data) {
                let outcome = data["outcome"].as_str().unwrap_or("cancelled").to_owned();
                let reason = data["reason"].as_str().unwrap_or("cancelled").to_owned();
                emit(r, PROCESSED, data, &outcome, &reason);
            }
        }
    }
}
impl Attempt {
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
    fn set(&self, key: &str, value: Option<Value>) {
        if let Some(value) = value
            && let Some(mut state) = lock()
            && let Some(data) = state.attempts.get_mut(&self.id)
        {
            data[key] = value;
        }
    }
    pub fn finish(&self, outcome: &str, reason: &str) {
        let Some(r) = cl_global() else { return };
        let data = lock().and_then(|mut s| s.attempts.remove(&self.id));
        if let Some(data) = data {
            emit(r, PROCESSED, data, outcome, reason);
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
    let mut state = lock()?;
    if state.receipts.contains_key(id) {
        return None;
    }
    if state.receipts.len() >= LIMIT
        || state
            .attempts
            .len()
            .saturating_add(state.publications.len())
            >= LIMIT
    {
        r.record_summary_eviction("eth.cl.object_received");
        return None;
    }
    let data = attempt_data(r, &receipt, true);
    let attempt_id = data["attempt"]["id"].as_str()?.to_owned();
    state.receipts.insert(id.into(), Arc::clone(&receipt));
    state.attempts.insert(attempt_id.clone(), data);
    drop(state);
    r.emit("eth.cl.object_received",&received,Mode::Production,json!({"receipt":receipt.reference,"object_kind":kind.as_str(),"message":receipt.message,"source":"gossip","received":received}));
    Some(Attempt { id: attempt_id })
}
pub fn decoded(attempt: &Attempt, id: &str, object: Value) {
    if cl_global().is_none() {
        return;
    }
    if let Some(mut state) = lock() {
        if let Some(data) = state.attempts.get_mut(&attempt.id) {
            data["object"] = object.clone();
        }
        if let Some(receipt) = state.receipts.get_mut(id) {
            Arc::make_mut(receipt).object = object;
        }
    }
}
pub fn decode_failed(attempt: &Attempt) {
    attempt.finish("decode_error", "decode_error");
}
/// Transfer the initial decoding attempt to its queued processor without changing its admission.
pub fn resume(id: &str) -> Option<Attempt> {
    cl_global()?;
    let state = lock()?;
    let receipt = &state.receipts.get(id)?.reference;
    let id = state
        .attempts
        .iter()
        .find(|(_, data)| data["receipt"] == json!(receipt))
        .map(|(id, _)| id.clone())?;
    Some(Attempt { id })
}
/// After handing ownership to a later queue, do not emit cancellation for the temporary guard.
pub fn handoff(mut attempt: Attempt) {
    attempt.id.clear();
}
/// Reprocessing has its own admission and active-validation interval, retaining original receipt.
pub fn retry(id: &str) -> Option<Attempt> {
    let r = cl_global()?;
    let mut state = lock()?;
    if state
        .attempts
        .len()
        .saturating_add(state.publications.len())
        >= LIMIT
    {
        r.record_summary_eviction(PROCESSED);
        return None;
    }
    let receipt = Arc::clone(state.receipts.get(id)?);
    let data = attempt_data(r, &receipt, false);
    let id = data["attempt"]["id"].as_str()?.to_owned();
    state.attempts.insert(id.clone(), data);
    Some(Attempt { id })
}

#[derive(Debug)]
pub struct Publication {
    id: String,
}
impl Drop for Publication {
    fn drop(&mut self) {
        self.finish(None, None, "failed", "cancelled");
    }
}
impl Publication {
    pub fn invoked(&self) {
        if let Some(r) = cl_global()
            && let Some(mut state) = lock()
            && let Some(data) = state.publications.get_mut(&self.id)
        {
            data["invoked"] = json!(r.point());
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
        if let Some(mut data) = lock().and_then(|mut state| state.publications.remove(&self.id)) {
            if data["invoked"].get("mono_ns").is_some() {
                data["returned"] = json!(returned);
            }
            if let (Some(topic), Some(id)) = (topic, id) {
                data["message"] = json!({"topic":topic,"gossip_id":id});
            }
            emit(r, PUBLISHED, data, outcome, reason);
        }
    }
}
/// Application handoff before network queue/encoding. API origin needs an explicit operator link.
pub fn publication(kind: Kind, object: Value, api: bool) -> Option<Publication> {
    let r = cl_global()?;
    let handoff = r.point();
    let reference = r.reference();
    let producer = PRODUCER.get().and_then(|v| v.as_deref()).filter(|_| api);
    let data = json!({"_loss_epoch":LOSS_EPOCH.load(Ordering::Relaxed),"publication":reference,"object_kind":kind.as_str(),"object":object,"message":missing("not_exposed"),"role":if producer.is_some(){"originator"}else if api{"api_submission"}else{"republication"},"origin":producer.map(|reference|json!({"basis":"configured_producer","reference":reference})).unwrap_or_else(||json!({"basis":"unknown"})),"handoff":handoff,"invoked":missing("not_reached"),"returned":missing("not_reached")});
    let mut state = lock()?;
    if state
        .attempts
        .len()
        .saturating_add(state.publications.len())
        >= LIMIT
    {
        r.record_summary_eviction(PUBLISHED);
        return None;
    }
    state.publications.insert(reference.id.clone(), data);
    Some(Publication { id: reference.id })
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
    let Some(mut state) = lock() else { return };
    let mut expired = vec![];
    state.attempts.retain(|_, data| {
        if now.saturating_sub(mono(&data["admitted"])) >= slot.saturating_mul(2) {
            expired.push((PROCESSED, data.clone()));
            false
        } else {
            true
        }
    });
    state.publications.retain(|_, data| {
        if now.saturating_sub(mono(&data["handoff"])) >= slot.saturating_mul(2) {
            expired.push((PUBLISHED, data.clone()));
            false
        } else {
            true
        }
    });
    state.receipts.retain(|_, receipt| {
        now.saturating_sub(receipt.received.mono_ns.parse().unwrap_or_default())
            < slot.saturating_mul(64)
    });
    drop(state);
    for (name, mut data) in expired {
        if name == PUBLISHED {
            data["returned"] = missing("not_exposed");
            emit(r, name, data, "not_observed", "timeout");
        } else {
            emit(r, name, data, "expired", "timeout");
        }
    }
}

/// Called after producers stop and before exporter drain. This terminates observation only.
pub fn shutdown() {
    let Some(r) = cl_global() else { return };
    let Some(mut state) = lock() else { return };
    let attempts = std::mem::take(&mut state.attempts);
    let publications = std::mem::take(&mut state.publications);
    let receipts = std::mem::take(&mut state.receipts);
    drop(state);
    drop(receipts);
    for (_, data) in attempts {
        emit(r, PROCESSED, data, "cancelled", "cancelled");
    }
    for (_, data) in publications {
        emit(r, PUBLISHED, data, "failed", "cancelled");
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
        "handoff":hook("available","http_api::utils::publish_network_message before network channel; network processor sends distinguish republication"),
        "network_result":hook("available","lighthouse_network::Service::publish immediately around gossipsub.publish"),
        "receipt":hook("available","lighthouse_network::inject_gs_event Event::Message before SSZ decode; partial/RPC/API ingress not instrumented"),
        "decode":hook("available","PubsubMessage::decode start and return, including failures"),
        "validation":hook("available","network_beacon_processor before public chain verifier through final gossip acceptance disposition; retry without gossip verdict ends at verifier return"),
        "import":hook("available","BeaconChain native block/envelope import after fork-choice/store commit and lock release, before notification; actual errors and task cancellation; gossip, HTTP and RPC; cached import replay emits no new success"),
        "payload_available":hook(if matches!(kind,Kind::Block){"not_applicable"}else{"available"},"PendingPayloadCache::check_availability first resolver result, post-EL gate; envelope-first/data-first, late gossip/RPC/engine-fetched/reconstructed columns; range-sync direct-import DA not exposed; no independent pre-EL decision"),
        "execution_validation":hook(if matches!(kind,Kind::Block) || !execution_enabled {"not_applicable"}else{"available"},"execution_payload::notify_new_payload logical envelope newPayload result before optimistic status collapse, including errors/cancellation; gossip/HTTP/RPC; no result for no-EL/local-hash/cached optimistic checks, no FCU inference")},
        "receipt_after_decompression":"yes","receipt_after_deduplication":"yes","receipt_after_validation_queue":"no","receive_sources":["gossip"],"publication_roles":["originator","api_submission","republication"]})
    };
    json!({"chain":{"genesis_validators_root":genesis_root,"genesis_time_unix_seconds":genesis_time,"slot_duration_ns":slot_duration.as_nanos().to_string()},"client_revision":revision,"instrumentation_revision":"lighthouse-cl/spec-31f70ac-registry-0.6.0","protocol":"gossipsub","protocol_variant":"whole-object-default","gossip_id_rule":"ethereum-altair:sha256(domain4||topic_len_le_u64||topic||uncompressed_ssz)[0..20];lowercase-0x-hex","deployment_ref":format!("deployment:{node}"),"clock":{"source_process_id":"initialized-at-start","wall_resolution_ns":"1","monotonic_resolution_ns":"1","monotonic_origin":"Recorder process start Instant"},"coverage":[coverage(Kind::Block),coverage(Kind::Envelope)],"limits":{"dedup_slots":64,"max_tracked_receipts":4096,"summary_timeout_slots":2}})
}

pub fn validation_started(id: &str) {
    if let Some(attempt) = resume(id) {
        attempt.validation_started();
        handoff(attempt);
    }
}
pub fn validation_finished(id: &str) {
    if let Some(attempt) = resume(id) {
        attempt.validation_finished();
        handoff(attempt);
    }
}
pub fn finish(id: &str, outcome: &str, reason: &str) {
    if let Some(attempt) = resume(id) {
        attempt.finish(outcome, reason);
    }
}
pub fn block_root(id: &str, root: String) {
    if let Some(attempt) = resume(id) {
        if let Some(mut state) = lock()
            && let Some(data) = state.attempts.get_mut(&attempt.id)
            && data["object"].get("kind").is_some()
        {
            data["object"]["beacon_block_root"] = json!(root);
        }
        handoff(attempt);
    }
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
    assert!(resume("0xcccc").is_none());

    // Pending publication and processing summaries share a single fixed memory budget.
    {
        let mut state = lock().unwrap();
        for n in 0..LIMIT {
            state
                .publications
                .insert(format!("capacity-{n}"), Value::Null);
        }
    }
    assert!(publication(Kind::Block, missing("not_exposed"), false).is_none());
    assert!(received(Kind::Block, "/eth2/x", "0xdddd").is_none());
    lock().unwrap().publications.clear();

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
        .filter(|r| r["event_name"].as_str().unwrap().starts_with("eth.cl."))
        .collect();
    assert_eq!(
        cl.iter()
            .filter(|r| r["event_name"] == "eth.cl.object_received")
            .count(),
        6
    );
    assert_eq!(
        cl.iter().filter(|r| r["event_name"] == PROCESSED).count(),
        8
    );
    assert_eq!(
        cl.iter().filter(|r| r["event_name"] == PUBLISHED).count(),
        5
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
    if let Some(attempt) = resume(id) {
        attempt.set("outcome", Some(json!(outcome)));
        attempt.set("reason", Some(json!(reason)));
        handoff(attempt);
    }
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
    if let Some(attempt) = resume(&id) {
        attempt.validation_finished();
        attempt.finish(outcome, reason);
    }
}
