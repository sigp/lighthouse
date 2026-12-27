//! Lifecycle exercises against the one process-wide recorder. They drive the production hook API
//! with synthetic inputs; lock contention is forced, not timed. `tests.rs` installs the recorder,
//! runs these in order and checks the records that reached a real loopback OTLP collector.
use super::*;

const BLOCK_TOPIC: &str = "/eth2/00000000/beacon_block/ssz_snappy";
const ENVELOPE_TOPIC: &str = "/eth2/00000000/execution_payload/ssz_snappy";
const REGRESSION_TOPIC: &str = "/eth2/11111111/beacon_block/ssz_snappy";

fn gossip_id(n: u64) -> String {
    format!("0x{n:040x}")
}
fn root(n: u64) -> String {
    format!("0x{n:064x}")
}
fn object(kind: Kind, n: u64) -> Value {
    match kind {
        Kind::Block => block_object(n, 1),
        Kind::Envelope => envelope_object(n, u64::MAX, root(n), root(n + 1)),
    }
}
/// The disposition of an attempt that waits for a dependency of this kind.
fn waiting(kind: Kind) -> &'static str {
    match kind {
        Kind::Block => "ignored",
        Kind::Envelope => "deferred",
    }
}
fn generated(name: &str) -> u64 {
    cl_global()
        .unwrap()
        .snapshot()
        .families
        .into_iter()
        .find(|(n, _)| *n == name)
        .unwrap()
        .1
        .generated
}
fn correlation(reason: &str, hook: &str) -> u64 {
    CORRELATION_EVENTS
        .as_ref()
        .unwrap()
        .with_label_values(&[reason, hook])
        .get()
}
/// A second handle on the same attempt, as held by work queued behind the first.
fn alias(attempt: &Attempt) -> Attempt {
    Attempt {
        id: attempt.id.clone(),
        status: Arc::clone(&attempt.status),
    }
}
/// Delivery, inline decode and queue submission, as the network service performs them.
fn delivered(kind: Kind, topic: &str, id: &str, object: Value) -> Attempt {
    let attempt = received(kind, topic, id).unwrap();
    attempt.decode_started();
    attempt.decode_finished();
    decoded(&attempt, id, object);
    handoff(attempt);
    submit(id).unwrap()
}

pub(crate) fn exercise_lifecycle() {
    let _ = PRODUCER.set(Some("deployment:test-bn/known-vc".into()));
    for (kind, topic, n) in [
        (Kind::Block, BLOCK_TOPIC, 901),
        (Kind::Envelope, ENVELOPE_TOPIC, 902),
    ] {
        let object = object(kind, n);
        let id = gossip_id(n);
        let publication = publication(kind, object.clone(), PublicationSource::Api).unwrap();
        publication.invoked();
        publication.finish(Some(topic), Some(&id), "accepted", "none");
        drop(publication);

        let attempt = received(kind, topic, &id).unwrap();
        attempt.decode_started();
        attempt.decode_finished();
        decoded(&attempt, &id, object.clone());
        // A copy arriving while the first attempt is still open cannot be told apart at the
        // message-ID lookup; it is counted and stays unobserved.
        let before = correlation("concurrent_copy", "received");
        assert!(received(kind, topic, &id).is_none());
        assert_eq!(correlation("concurrent_copy", "received"), before + 1);
        // Inline decode precedes the queue submission, as in the network service.
        handoff(attempt);
        let attempt = submit(&id).unwrap();
        attempt.submission().accepted();
        attempt.validation_started();
        attempt.finish_validation(Some(root(n)), waiting(kind), "unknown_parent");
        drop(attempt);

        // A later application delivery of the same message is a processed duplicate: a fresh
        // attempt on the first observation, with its own queue evidence and no second receipt.
        let receipts = generated(RECEIVED);
        let second = received(kind, topic, &id).unwrap();
        assert_eq!(generated(RECEIVED), receipts);
        second.decode_started();
        second.decode_finished();
        decoded(&second, &id, object);
        handoff(second);
        let second = submit(&id).unwrap();
        second.submission().accepted();
        second.validation_started();
        second.finish_validation(Some(root(n)), "accepted", "none");
        drop(second);
    }

    let malformed = received(Kind::Block, BLOCK_TOPIC, "0xdead").unwrap();
    malformed.decode_started();
    malformed.decode_finished();
    decode_failed(&malformed);
    drop(malformed);

    // A refused queue submission closes before the refused work's guard is dropped.
    for (kind, topic, n, reason) in [
        (Kind::Block, BLOCK_TOPIC, 903, "queue_full"),
        (Kind::Envelope, ENVELOPE_TOPIC, 904, "shutdown"),
    ] {
        let queued = delivered(kind, topic, &gossip_id(n), object(kind, n));
        queued.submission().refused(reason);
        assert!(queued.status.closed.load(Ordering::Acquire));
        drop(queued);
    }

    let unsent = publication(
        Kind::Envelope,
        missing("not_exposed"),
        PublicationSource::Unknown,
    )
    .unwrap();
    unsent.invoked();
    unsent.finish(None, None, "failed", "no_peers");
    drop(unsent);
    let suppressed = publication(
        Kind::Block,
        block_object(905, 1),
        PublicationSource::Unknown,
    )
    .unwrap();
    suppressed.invoked();
    suppressed.finish(None, None, "duplicate_suppressed", "duplicate");
    drop(suppressed);

    // Work discarded before it reached a queue: closed once, without an invented verdict.
    let cancelled = received(Kind::Block, BLOCK_TOPIC, "0xaaaa").unwrap();
    drop(cancelled);

    // A busy registry loses the observation instead of delaying the delivery path.
    let locked = STATE.get().unwrap().lock().unwrap();
    assert!(received(Kind::Block, "/eth2/x", "0xffff").is_none());
    drop(locked);

    // An unwatched attempt remains bounded and is closed by the periodic sweep.
    let timeout = received(Kind::Block, BLOCK_TOPIC, "0xbbbb").unwrap();
    handoff(timeout);
    let cancelled_publication = publication(
        Kind::Block,
        missing("not_exposed"),
        PublicationSource::Unknown,
    )
    .unwrap();
    drop(cancelled_publication);
    let timeout_publication = publication(
        Kind::Block,
        missing("not_exposed"),
        PublicationSource::Unknown,
    )
    .unwrap();
    // Advancing the sweep clock does not alter captured source times or consensus execution.
    expire_at(
        cl_global()
            .unwrap()
            .monotonic_ns()
            .saturating_add(25_000_000_000),
    );
    drop(timeout_publication);

    // A lost start boundary must not be replaced with guessed success timings.
    let incomplete = received(Kind::Block, BLOCK_TOPIC, "0xcccc").unwrap();
    incomplete.decode_started();
    incomplete.decode_finished();
    decoded(&incomplete, "0xcccc", block_object(2, 1));
    let locked = STATE.get().unwrap().lock().unwrap();
    incomplete.validation_started();
    drop(locked);
    incomplete.finish_validation(None, "accepted", "none");
    drop(incomplete);
    assert!(submit("0xcccc").is_none());

    // Pending publication and processing summaries share a single fixed memory budget.
    {
        let mut state = lock("test").unwrap();
        for n in 0..LIMIT {
            state.publications.insert(
                format!("capacity-{n}"),
                PendingRecord::new(Value::Null, None),
            );
        }
    }
    let lost = cl_global()
        .unwrap()
        .snapshot()
        .families
        .into_iter()
        .map(|(_, f)| f.summary_evictions)
        .sum::<u64>();
    assert!(
        publication(
            Kind::Block,
            missing("not_exposed"),
            PublicationSource::Unknown
        )
        .is_none()
    );
    assert!(received(Kind::Block, "/eth2/x", "0xdddd").is_none());
    // The later copy of a known observation is also refused at capacity, and counted.
    assert!(received(Kind::Block, BLOCK_TOPIC, "0xcccc").is_none());
    assert_eq!(
        cl_global()
            .unwrap()
            .snapshot()
            .families
            .into_iter()
            .map(|(_, f)| f.summary_evictions)
            .sum::<u64>(),
        lost + 3
    );
    lock("test").unwrap().publications.clear();

    // Steady arrivals recover once capacity is available again.
    let pending = received(Kind::Block, BLOCK_TOPIC, "0xcccc").unwrap();
    handoff(pending);
    let pending = submit("0xcccc").unwrap();
    handoff(pending);
    let pending_publication = publication(
        Kind::Block,
        missing("not_exposed"),
        PublicationSource::Unknown,
    )
    .unwrap();
    shutdown();
    drop(pending_publication);
}

pub(crate) fn check_lifecycle(records: &[Value]) {
    let cl: Vec<_> = records
        .iter()
        .filter(|r| {
            r["event_name"].as_str().unwrap().starts_with("eth.cl.")
                && r["data"]["message"]["topic"] != REGRESSION_TOPIC
        })
        .collect();
    let named = |name: &str| -> Vec<&Value> {
        cl.iter()
            .filter(|r| r["event_name"] == name)
            .copied()
            .collect()
    };
    // 901, 902, dead, 903, 904, aaaa, bbbb, cccc: one receipt per first observation only.
    assert_eq!(named(RECEIVED).len(), 8);
    // 901 x2, 902 x2, dead, 903, 904, aaaa, bbbb (expired), cccc retry (interrupted).
    assert_eq!(named(PROCESSED).len(), 10);
    assert_eq!(named(PUBLICATION).len(), 7);
    let context = named("eth.cl.context")[0];
    assert_eq!(
        context["data"]["clock"]["source_process_id"],
        context["process_id"]
    );
    let mut sequences = std::collections::BTreeSet::new();
    for record in records {
        assert!(sequences.insert(record["event_seq"].as_u64().unwrap()));
        assert_eq!(record["context_id"], context["context_id"]);
        assert_eq!(record["process_id"], context["process_id"]);
    }
    for event in named(PROCESSED) {
        let receipt = named(RECEIVED)
            .into_iter()
            .find(|r| r["data"]["receipt"] == event["data"]["receipt"])
            .unwrap();
        assert_eq!(receipt["data"]["message"], event["data"]["message"]);
        // The receipt is captured before, and independently of, the eventual verdict.
        assert!(mono(&receipt["data"]["received"]) <= mono(&event["data"]["closed"]["at"]));
        // Data availability and execution are never labelled not_applicable.
        match event["data"]["object_kind"].as_str().unwrap() {
            "beacon_block" => assert_eq!(
                event["data"]["readiness_gaps"],
                json!({"import":"not_exposed"})
            ),
            "execution_payload_envelope" => assert_eq!(
                event["data"]["readiness_gaps"],
                json!({"import":"not_exposed","data_availability":"not_exposed","execution":"not_exposed"})
            ),
            kind => panic!("unexpected kind {kind}"),
        }
    }
    // The processed duplicate shares the first observation and keeps its own attempt.
    for (n, kind, waiting) in [
        (901, "beacon_block", "ignored"),
        (902, "execution_payload_envelope", "deferred"),
    ] {
        let attempts: Vec<_> = named(PROCESSED)
            .into_iter()
            .filter(|r| r["data"]["message"]["gossip_id"] == gossip_id(n))
            .collect();
        assert_eq!(attempts.len(), 2);
        assert_eq!(
            attempts[0]["data"]["receipt"],
            attempts[1]["data"]["receipt"]
        );
        assert_ne!(
            attempts[0]["data"]["attempt"],
            attempts[1]["data"]["attempt"]
        );
        let mut outcomes: Vec<_> = attempts
            .iter()
            .map(|r| {
                (
                    r["data"]["outcome"].as_str().unwrap(),
                    r["data"]["reason"].as_str().unwrap(),
                )
            })
            .collect();
        outcomes.sort_unstable();
        assert_eq!(
            outcomes,
            [("accepted", "none"), (waiting, "unknown_parent")]
        );
        for attempt in attempts {
            assert_eq!(attempt["data"]["object_kind"], kind);
            assert_eq!(attempt["data"]["object"]["kind"], kind);
            assert_eq!(attempt["data"]["object"]["beacon_block_root"], root(n));
            assert_eq!(
                attempt["data"]["admission"],
                json!({"outcome":"accepted","at":missing("not_exposed")})
            );
        }
    }
    let failed = named(PROCESSED)
        .into_iter()
        .find(|r| r["data"]["outcome"] == "decode_error")
        .unwrap();
    assert!(is_point(&failed["data"]["decode_started"]));
    assert!(is_point(&failed["data"]["decode_finished"]));
    assert_eq!(failed["data"]["object"], missing("not_decoded"));
    // Decode failed inline, before any queue submission.
    assert_eq!(
        failed["data"]["admission"],
        json!({"outcome":"not_reached"})
    );
    assert_eq!(failed["data"]["submitted"], missing("not_reached"));
    assert_eq!(failed["data"]["validation_started"], missing("not_reached"));

    let closed = |name: &str, cause: &str| -> Vec<&Value> {
        named(name)
            .into_iter()
            .filter(|r| r["data"]["closed"]["cause"] == cause)
            .collect()
    };
    // Expiry and shutdown are closure causes of an unavailable result, never outcomes. The
    // expired attempt never reached its queue submission; the interrupted one had been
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
        assert!(!is_point(&processed[0]["data"]["validation_finished"]));
        let publications = closed(PUBLICATION, cause);
        assert_eq!(publications.len(), 1);
        assert_eq!(
            publications[0]["data"]["result"],
            json!({"outcome":"unknown"})
        );
    }
    let resolved = closed(PUBLICATION, "resolved");
    assert_eq!(resolved.len(), 5);
    let result = |outcome: &str| -> &Value {
        resolved
            .iter()
            .find(|r| r["data"]["result"]["outcome"] == outcome)
            .unwrap()
    };
    // Typed publication results stay distinct, and only API acceptance carries a message ID.
    let failed = result("failed");
    assert_eq!(failed["data"]["result"]["reason"], "no_peers");
    assert_eq!(failed["data"]["role"], "unknown");
    assert_eq!(failed["data"]["message"], missing("not_exposed"));
    let suppressed = result("duplicate_suppressed");
    assert_eq!(suppressed["data"]["result"]["reason"], "duplicate");
    assert_eq!(suppressed["data"]["role"], "unknown");
    let accepted: Vec<_> = resolved
        .iter()
        .filter(|r| r["data"]["result"]["outcome"] == "accepted")
        .collect();
    assert_eq!(accepted.len(), 2);
    for record in accepted {
        assert_eq!(record["data"]["role"], "originator");
        assert_eq!(record["data"]["origin"]["basis"], "configured_producer");
        assert!(record["data"]["message"]["gossip_id"].is_string());
        assert!(
            mono(&record["data"]["handoff"]) <= mono(&record["data"]["invoked"])
                && mono(&record["data"]["invoked"]) <= mono(&record["data"]["result"]["at"])
        );
    }
    // A message discarded before the networking call is a local result at an unexposed time.
    let local = result("cancelled");
    assert_eq!(
        local["data"]["result"],
        json!({"stage":"local","outcome":"cancelled","at":missing("not_exposed"),"reason":"cancelled"})
    );
    assert_eq!(local["data"]["invoked"], missing("not_reached"));

    for record in named(PROCESSED).into_iter().chain(named(PUBLICATION)) {
        assert_eq!(
            record["timestamp_unix_ns"],
            record["data"]["closed"]["at"]["unix_ns"]
        );
    }
    for record in named(RECEIVED) {
        assert_eq!(
            record["timestamp_unix_ns"],
            record["data"]["received"]["unix_ns"]
        );
        assert_eq!(record["data"]["source"], "gossip");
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
    let discarded: Vec<_> = named(PROCESSED)
        .into_iter()
        .filter(|r| r["data"]["outcome"] == "cancelled")
        .collect();
    assert_eq!(discarded.len(), 1);
    assert_eq!(discarded[0]["data"]["reason"], "cancelled");
}

/// Queue acceptance is known from the successful send even when the work is still queued at
/// observation expiry or shutdown, and a late send return never leaks into a later attempt.
pub(crate) fn exercise_queued_admission() {
    let (sender, mut receiver) = tokio::sync::mpsc::channel(1);
    for (n, cause) in [(920, Cause::Expired), (921, Cause::Interrupted)] {
        let queued = delivered(
            Kind::Block,
            REGRESSION_TOPIC,
            &gossip_id(n),
            block_object(n, 1),
        );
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

    let id = gossip_id(922);
    let original = delivered(Kind::Block, REGRESSION_TOPIC, &id, block_object(922, 1));
    let original_submission = original.submission();
    original.validation_started();
    original.finish_validation(None, "ignored", "unknown_parent");
    let later = received(Kind::Block, REGRESSION_TOPIC, &id).unwrap();
    handoff(later);
    let later = submit(&id).unwrap();
    original_submission.accepted();
    shutdown();
    drop(later);
}

pub(crate) fn check_queued_admission(records: &[Value]) {
    let processed = |n: u64| -> Vec<&Value> {
        records
            .iter()
            .filter(|record| {
                record["event_name"] == PROCESSED
                    && record["data"]["message"]["gossip_id"] == gossip_id(n)
            })
            .collect()
    };
    for (n, cause) in [(920, "expired"), (921, "interrupted")] {
        let matched = processed(n);
        assert_eq!(matched.len(), 1);
        let data = &matched[0]["data"];
        assert_eq!(
            data["admission"],
            json!({"outcome":"accepted", "at":missing("not_exposed")})
        );
        assert!(is_point(&data["submitted"]));
        assert_eq!(data["outcome"], "unknown");
        assert_eq!(data["closed"]["cause"], cause);
    }
    let later = processed(922)
        .into_iter()
        .find(|record| record["data"]["closed"]["cause"] == "interrupted")
        .unwrap();
    assert_eq!(later["data"]["admission"], json!({"outcome":"unknown"}));
}

/// Native stage results are independent of the gossip attempt registry and of observation
/// expiry; only an actual result or an actually discarded operation produces a record.
pub(crate) async fn exercise_stages() {
    let block = || {
        let mut object = block_object(4, 2);
        object["beacon_block_root"] = json!(root(4));
        object
    };
    let r = cl_global().unwrap();
    let count = || generated(STAGE);
    let initial = count();
    // Retiring every gossip attempt never cancels native work or synthesizes a stage result.
    let mut late = Stage::new(Kind::Block, "import", block);
    expire_at(r.monotonic_ns().saturating_add(25_000_000_000));
    shutdown();
    assert_eq!(count(), initial);
    late.finish("success", "none");
    late.finish("success", "none"); // repeated finish and Drop cannot duplicate results
    drop(late);
    assert_eq!(count(), initial + 1);
    // A cached or already-imported object produces no fresh result.
    let mut cached = Stage::new(Kind::Block, "import", block);
    cached.disarm();
    drop(cached);
    assert_eq!(count(), initial + 1);
    for reason in ["invalid_object", "storage_error", "other"] {
        Stage::new(Kind::Block, "import", block).finish("error", reason);
    }
    assert_eq!(count(), initial + 4);
    // An actually cancelled future owns the stage; exporter shutdown/timers do not.
    let (started, running) = tokio::sync::oneshot::channel();
    let task = tokio::spawn(async move {
        let _stage = Stage::new(Kind::Block, "import", block);
        started.send(()).unwrap();
        std::future::pending::<()>().await;
    });
    running.await.unwrap();
    task.abort();
    assert!(task.await.unwrap_err().is_cancelled());
    assert_eq!(count(), initial + 5);
    // Envelope import results are stages of their own kind.
    let envelope = || envelope_object(4, 7, root(4), root(5));
    Stage::new(Kind::Envelope, "import", envelope).finish("success", "none");
    Stage::new(Kind::Envelope, "import", envelope).finish("error", "storage_error");
    drop(Stage::new(Kind::Envelope, "import", envelope));
    assert_eq!(count(), initial + 8);
    // Stage capture doesn't contend for lifecycle map access, even when its mutex is held.
    let _locked = STATE.get().unwrap().lock().unwrap();
    Stage::new(Kind::Block, "import", block).finish("success", "none");
    assert_eq!(count(), initial + 9);
}

pub(crate) fn check_stages(records: &[Value]) {
    let stages: Vec<_> = records
        .iter()
        .filter(|r| r["event_name"] == STAGE)
        .collect();
    assert_eq!(stages.len(), 9);
    let mut ids = std::collections::BTreeSet::new();
    for stage in &stages {
        let data = &stage["data"];
        assert!(ids.insert(data["stage_id"]["id"].as_str().unwrap().to_owned()));
        assert_eq!(stage["timestamp_unix_ns"], data["observed"]["unix_ns"]);
        // No root lookup assigns ownership: the references stay explicitly unavailable.
        assert_eq!(data["related_receipt"], missing("not_exposed"));
        assert_eq!(data["related_attempt"], missing("not_exposed"));
        // Only `import` stage rows are produced.
        assert_eq!(data["stage"], "import");
        assert_eq!(data["object"]["kind"], data["object_kind"]);
        assert_eq!(data["object"]["beacon_block_root"], root(4));
    }
    let count = |kind: &str, outcome: &str, reason: &str| {
        stages
            .iter()
            .filter(|r| {
                r["data"]["object_kind"] == kind
                    && r["data"]["outcome"] == outcome
                    && r["data"]["reason"] == reason
            })
            .count()
    };
    let block = "beacon_block";
    assert_eq!(count(block, "success", "none"), 2);
    assert_eq!(count(block, "error", "invalid_object"), 1);
    assert_eq!(count(block, "error", "storage_error"), 1);
    assert_eq!(count(block, "error", "other"), 1);
    assert_eq!(count(block, "cancelled", "cancelled"), 1);
    let envelope = "execution_payload_envelope";
    assert_eq!(count(envelope, "success", "none"), 1);
    assert_eq!(count(envelope, "error", "storage_error"), 1);
    assert_eq!(count(envelope, "cancelled", "cancelled"), 1);
    for stage in stages
        .iter()
        .filter(|r| r["data"]["object_kind"] == envelope)
    {
        let object = &stage["data"]["object"];
        assert_eq!(object["builder_index"], "7");
        assert_eq!(object["execution_block_hash"], root(5));
        assert_eq!(object["signed_envelope_root"], missing("not_exposed"));
    }
}

pub(crate) fn exercise_registry_regressions() {
    fn ready(n: u64) -> Attempt {
        let attempt = delivered(
            Kind::Block,
            REGRESSION_TOPIC,
            &gossip_id(n),
            block_object(n, 1),
        );
        attempt.validation_started();
        attempt
    }
    let r = cl_global().unwrap();
    let processed = || generated(PROCESSED);

    // Busy maintenance loses no lifecycle boundary and must not taint a healthy attempt.
    let a = ready(10_001);
    let initial = processed();
    let epoch = LOSS_EPOCH.load(Ordering::Relaxed);
    let skipped = correlation("maintenance_skipped", "expire");
    let held = STATE.get().unwrap().lock().unwrap();
    expire_at(r.monotonic_ns().saturating_add(25_000_000_000));
    drop(held);
    assert_eq!(LOSS_EPOCH.load(Ordering::Relaxed), epoch);
    assert_eq!(correlation("maintenance_skipped", "expire"), skipped + 1);
    // The disposition both stamps the actual finish and atomically closes every queued guard.
    let queued = alias(&a);
    a.finish_validation(Some(root(10_001)), "accepted", "none");
    assert!(a.status.closed.load(Ordering::Acquire));
    assert!(queued.status.closed.load(Ordering::Acquire));
    let held = STATE.get().unwrap().lock().unwrap();
    drop(a);
    drop(queued);
    drop(held);
    assert_eq!(LOSS_EPOCH.load(Ordering::Relaxed), epoch);
    assert_eq!(processed(), initial + 1);

    // A completed publication's Drop is equally harmless while the registry is busy.
    let p = publication(Kind::Block, block_object(10_001, 1), PublicationSource::Api).unwrap();
    p.invoked();
    p.finish(
        Some(REGRESSION_TOPIC),
        Some(&gossip_id(10_001)),
        "accepted",
        "none",
    );
    let held = STATE.get().unwrap().lock().unwrap();
    drop(p);
    drop(held);
    assert_eq!(LOSS_EPOCH.load(Ordering::Relaxed), epoch);

    // A boundary lost to contention cannot be backfilled or turned into a fabricated success.
    let a = delivered(
        Kind::Block,
        REGRESSION_TOPIC,
        &gossip_id(10_002),
        block_object(10_002, 1),
    );
    let initial = processed();
    let suppressed = correlation("epoch_suppressed", PROCESSED);
    let held = STATE.get().unwrap().lock().unwrap();
    a.validation_started();
    drop(held);
    a.finish_validation(None, "accepted", "none");
    drop(a);
    assert_eq!(processed(), initial);
    assert_eq!(correlation("epoch_suppressed", PROCESSED), suppressed + 1);

    // A lost real terminal must not become a false cancellation when its work guard drops.
    let a = ready(10_003);
    let held = STATE.get().unwrap().lock().unwrap();
    a.finish_validation(None, "accepted", "none");
    drop(held);
    drop(a);
    assert_eq!(processed(), initial);
    assert!(submit(&gossip_id(10_003)).is_none());

    // Missing required accepted boundaries still suppress the record without export admission.
    let incomplete = correlation("incomplete_accepted", PROCESSED);
    let a = received(Kind::Block, REGRESSION_TOPIC, &gossip_id(10_004)).unwrap();
    a.finish("accepted", "none");
    drop(a);
    assert_eq!(processed(), initial);
    assert_eq!(
        correlation("incomplete_accepted", PROCESSED),
        incomplete + 1
    );

    // A later copy is a distinct attempt; stale guards of the first cannot cancel it.
    let old = ready(10_005);
    old.finish_validation(None, "ignored", "unknown_parent");
    let later = delivered(
        Kind::Block,
        REGRESSION_TOPIC,
        &gossip_id(10_005),
        block_object(10_005, 1),
    );
    assert_ne!(old.id, later.id);
    let epoch = LOSS_EPOCH.load(Ordering::Relaxed);
    let held = STATE.get().unwrap().lock().unwrap();
    drop(old);
    drop(held);
    assert_eq!(LOSS_EPOCH.load(Ordering::Relaxed), epoch);
    assert!(!later.status.closed.load(Ordering::Acquire));
    later.validation_started();
    later.finish_validation(None, "accepted", "none");
    drop(later);

    // Actual queue discard and observation expiry still emit their truthful outcomes once.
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

    // Pause terminal serialization after claiming/removing, then race its queued guard and a
    // later copy. Export is outside STATE; the later attempt can finish first without stealing
    // the old terminal.
    let old = ready(10_008);
    let finishing = alias(&old);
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
        finishing.finish_validation(None, "ignored", "unknown_parent");
    });
    waiting.recv_timeout(Duration::from_secs(5)).unwrap();
    let held = STATE.get().unwrap().lock().unwrap();
    drop(old);
    drop(held);
    let later = delivered(
        Kind::Block,
        REGRESSION_TOPIC,
        &gossip_id(10_008),
        block_object(10_008, 1),
    );
    later.validation_started();
    later.finish_validation(None, "accepted", "none");
    drop(later);
    release.send(()).unwrap();
    worker.join().unwrap();

    // Export queue rejection never reopens terminal ownership or emits a second fallback record.
    let a = ready(10_009);
    let family = || {
        r.snapshot()
            .families
            .into_iter()
            .find(|(n, _)| *n == PROCESSED)
            .unwrap()
            .1
    };
    let initial = family();
    let permits: Vec<_> = (0..r.sender.capacity())
        .map(|_| r.sender.try_reserve().unwrap())
        .collect();
    a.finish_validation(None, "accepted", "none");
    assert!(a.status.closed.load(Ordering::Acquire));
    drop(permits);
    drop(a);
    let after = family();
    assert_eq!(after.generated, initial.generated + 1);
    assert_eq!(after.dropped, initial.dropped + 1);
    assert!(submit(&gossip_id(10_009)).is_none());
}

pub(crate) fn check_registry_regressions(records: &[Value]) {
    let events = |n: u64| {
        records.iter().filter(move |r| {
            r["event_name"] == PROCESSED
                && r["data"]["message"]["topic"] == REGRESSION_TOPIC
                && r["data"]["message"]["gossip_id"] == gossip_id(n)
        })
    };
    for n in [10_002, 10_003, 10_004, 10_009] {
        assert_eq!(events(n).count(), 0, "{n}");
    }
    for (n, outcome) in [
        (10_001, "accepted"),
        (10_006, "cancelled"),
        (10_007, "unknown"),
    ] {
        let matched: Vec<_> = events(n).collect();
        assert_eq!(matched.len(), 1, "{n}");
        assert_eq!(matched[0]["data"]["outcome"], outcome);
    }
    for n in [10_005, 10_008] {
        let matched: Vec<_> = events(n).collect();
        assert_eq!(matched.len(), 2, "{n}");
        assert_ne!(matched[0]["data"]["attempt"], matched[1]["data"]["attempt"]);
        assert_eq!(matched[0]["data"]["receipt"], matched[1]["data"]["receipt"]);
        let mut outcomes: Vec<_> = matched
            .iter()
            .map(|r| r["data"]["outcome"].as_str().unwrap())
            .collect();
        outcomes.sort_unstable();
        assert_eq!(outcomes, ["accepted", "ignored"]);
    }
    for record in records.iter().filter(|r| {
        r["event_name"] == PROCESSED && r["data"]["message"]["topic"] == REGRESSION_TOPIC
    }) {
        let data = &record["data"];
        let receipt = records
            .iter()
            .find(|r| r["event_name"] == RECEIVED && r["data"]["receipt"] == data["receipt"])
            .unwrap();
        assert_eq!(receipt["data"]["message"], data["message"]);
        if data["outcome"] == "accepted" {
            assert!(mono(&data["validation_started"]) <= mono(&data["validation_finished"]));
            assert!(mono(&data["validation_finished"]) <= mono(&data["closed"]["at"]));
        }
    }
}
