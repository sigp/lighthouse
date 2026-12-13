//! Receive observations owned by the native WOOF tracker.
use crate::{
    Mode, Point, Reference, global,
    gossip::{AggregateMessage, AggregateMetadata, ReceiptGap, WaggleReceipt},
    wap::{self, Cohort, Requests},
};
use serde_json::{Value, json};
use std::sync::{
    LazyLock,
    atomic::{AtomicUsize, Ordering::Relaxed},
};

const PIECES: usize = 64;
const NEVER_RETAINED: u32 = u32::MAX;
const SAMPLE_CAPACITY: usize = 256;
static ACTIVE: AtomicUsize = AtomicUsize::new(0);
static PROGRESS: LazyLock<metrics::Result<metrics::IntCounterVec>> = LazyLock::new(|| {
    metrics::try_create_int_counter_vec(
        "pq_measurement_waggle_progress_total",
        "Native receive trackers and the disposition of their sampled Waggle progress",
        &["outcome"],
    )
});

pub(crate) const SAMPLING_POLICY: &str = "One sixteenth of remote native trackers: the low nibble of the first SHA-256 byte of the 48-byte AggregateID equals the corresponding nibble of SHA-256(eth.node.id). At most 256 active vectors across the process. Progress health reports candidate trackers, selected, attached, lost and duplicate complete observations. Origin-only tracking and duplicate complete delivery are excluded.";

fn progress(outcome: &'static str) {
    metrics::inc_counter_vec(&PROGRESS, &[outcome]);
}

#[derive(Debug)]
struct PieceProgress {
    header_ready: Option<Point>,
    first_piece: Option<Point>,
    offsets: [u32; PIECES],
    valid: bool,
    requests: Option<Box<Requests>>,
}

impl PieceProgress {
    fn new() -> Option<Box<Self>> {
        ACTIVE
            .try_update(Relaxed, Relaxed, |count| {
                (count < SAMPLE_CAPACITY).then(|| count.saturating_add(1))
            })
            .ok()?;
        Some(Box::new(Self {
            header_ready: None,
            first_piece: None,
            offsets: [NEVER_RETAINED; PIECES],
            valid: true,
            requests: None,
        }))
    }

    fn retain(&mut self, index: usize, at: &Point) {
        let Some(offset) = self.offsets.get_mut(index) else {
            self.valid = false;
            return;
        };
        if *offset != NEVER_RETAINED {
            return;
        }
        let first = self.first_piece.get_or_insert_with(|| at.clone());
        if let Some(elapsed) = at.elapsed_ns_since(first)
            && let Ok(value) = u32::try_from(elapsed / 1000)
            && value != NEVER_RETAINED
        {
            *offset = value;
        } else {
            self.valid = false;
        }
    }

    fn data(&self) -> Option<Value> {
        self.valid.then(|| {
            json!({
                "format": "woof_all_64_v1",
                "header_ready": point(&self.header_ready, "not_reached"),
                "first_valid_piece": point(&self.first_piece, "not_reached"),
                "piece_offsets_us": self.offsets.as_slice()
            })
        })
    }
}

impl Drop for PieceProgress {
    fn drop(&mut self) {
        ACTIVE.fetch_sub(1, Relaxed);
    }
}

pub struct Reception {
    message: AggregateMessage,
    tracking: Option<Reference>,
    ready: Option<Point>,
    progress: Option<Box<PieceProgress>>,
    cohort: Option<Cohort>,
}

impl Reception {
    pub fn new(
        message: AggregateMessage,
        object_id: &[u8],
        chunks: usize,
        committee: impl FnOnce() -> Option<u64>,
    ) -> Option<Box<Self>> {
        let recorder = global()?;
        let started = recorder
            .wap_enabled
            .then(|| wap::CachePoint::capture(recorder));
        progress("tracker");
        let ordinary = chunks == PIECES && wap::ordinary(recorder, object_id);
        let cohort = if recorder.wap_enabled
            && let Some(slot) = message.waggle_slot()
        {
            wap::tracker("all", "candidate");
            if chunks == PIECES {
                Some(Cohort::at_creation(slot, ordinary, committee))
            } else {
                wap::loss("requests", "unsupported_piece_count");
                None
            }
        } else {
            None
        };
        let wap_sample = cohort.as_ref().and_then(Cohort::sample);
        let selected = ordinary || wap_sample.is_some();
        let mut sample = selected.then(PieceProgress::new).flatten();
        if selected {
            progress("selected");
            if sample.is_none() {
                progress("capacity");
            }
        }
        if let Some(cohort) = wap_sample
            && let Some(started) = started
        {
            wap::tracker(cohort, "selected");
            if let Some(sample) = &mut sample {
                sample.requests = Some(Requests::new(recorder, started));
            } else {
                wap::tracker(cohort, "capacity");
                wap::loss("requests", "capacity");
            }
        }
        Some(Box::new(Self {
            message,
            tracking: Some(recorder.reference()),
            ready: None,
            progress: sample,
            cohort,
        }))
    }

    /// Select before the first request, including those made before header validation.
    pub fn observe_acceleration(&mut self, strategy: wap::Strategy) {
        if matches!(
            self.cohort.as_ref().and_then(Cohort::sample),
            Some("duty" | "both")
        ) {
            strategy.count("selected");
            if let Some(requests) = self.requests() {
                requests.acceleration = Some(wap::Acceleration::new(strategy));
            } else {
                wap::loss("acceleration", "request_capacity");
            }
        }
    }

    pub fn acceleration(&mut self) -> Option<&mut wap::Acceleration> {
        self.requests()?.acceleration.as_deref_mut()
    }

    pub fn observes_acceleration(&self) -> bool {
        self.progress.as_ref().is_some_and(|p| {
            p.requests
                .as_ref()
                .is_some_and(|r| r.acceleration.is_some())
        })
    }

    pub fn requests(&mut self) -> Option<&mut Requests> {
        self.progress.as_mut()?.requests.as_deref_mut()
    }

    pub fn observes_requests(&self) -> bool {
        self.progress.as_ref().is_some_and(|p| p.requests.is_some())
    }

    pub fn header(&mut self, committee: impl FnOnce() -> Option<u64>) {
        if let Some(sample) = &mut self.progress {
            sample.header_ready = crate::point();
        }
        if let Some(cohort) = &mut self.cohort
            && let Some(committee) = committee()
        {
            let previous_sample = cohort.sample();
            cohort.verified_committee(committee);
            if let Some(previous) = previous_sample
                && previous_sample != cohort.sample()
            {
                wap::tracker(previous, "resolved_other_committee");
                if let Some(requests) = self.progress.as_mut().and_then(|p| p.requests.as_mut()) {
                    requests.acceleration = None;
                }
                if !cohort.ordinary {
                    self.progress = None;
                }
            }
        }
    }

    fn add_samples(&self, data: &mut Value, sample: &PieceProgress, terminal: &Point) -> bool {
        let wap_sample = self.cohort.as_ref().and_then(Cohort::sample);
        if let Some(value) = sample.data() {
            data["waggle_progress"] = value;
            if let (Some(cohort), Some(requests)) = (wap_sample, &sample.requests) {
                if let Some(value) = requests.data(cohort, terminal) {
                    data["wap_requests"] = value;
                    if let Some(capture) = &requests.acceleration
                        && let Some(value) = capture.data(terminal)
                    {
                        data["wap_acceleration"] = value;
                    }
                    return true;
                }
                wap::loss("requests", "invalid_capture");
            }
        } else if sample.requests.is_some() {
            wap::loss("requests", "invalid_progress");
        }
        if sample
            .requests
            .as_ref()
            .and_then(|r| r.acceleration.as_ref())
            .is_some_and(|a| a.eligible_observed())
        {
            wap::loss("acceleration", "request_observation");
        }
        false
    }

    /// Called once per newly retained, validated index. The final index and readiness
    /// share the timestamp and are captured before forwarding or assembly.
    pub fn retain(&mut self, index: usize, completes: bool) {
        if (completes || self.progress.is_some())
            && let Some(at) = crate::point()
        {
            if let Some(sample) = &mut self.progress {
                sample.retain(index, &at);
            }
            if completes {
                if let Some(capture) = self.acceleration() {
                    capture.end(&at, wap::End::Complete);
                }
                self.ready = Some(at);
            }
        }
    }

    pub fn complete(
        mut self,
        received: Point,
        metadata: AggregateMetadata,
    ) -> Option<WaggleReceipt> {
        let tracking = self.tracking.take()?;
        if let Some(cohort) = &self.cohort {
            cohort.close();
        }
        let sample = self.progress.take();
        let mut data = json!({
            "tracking": tracking, "reconstruction_ready": point(&self.ready, "not_exposed")
        });
        let attached = sample
            .as_ref()
            .is_some_and(|sample| self.add_samples(&mut data, sample, &received));
        let accelerated = data.get("wap_acceleration").is_some();
        let receipt =
            crate::gossip::waggle_received(self.message.clone(), received, metadata, data);
        if accelerated && let Err(gap) = &receipt {
            wap::loss(
                "acceleration",
                match gap {
                    ReceiptGap::Duplicate => "duplicate_complete",
                    ReceiptGap::ObservationLost => "receipt_state",
                },
            );
        }
        if let Some(sample) = sample {
            progress(match (sample.valid, &receipt) {
                (false, _) => "invalid_capture",
                (true, Ok(_)) => "attached",
                (true, Err(ReceiptGap::Duplicate)) => "duplicate_complete",
                (true, Err(ReceiptGap::ObservationLost)) => "state_lost",
            });
        }
        if attached && let Some(cohort) = self.cohort.as_ref().and_then(Cohort::sample) {
            match receipt {
                Ok(_) => wap::tracker(cohort, "attached"),
                Err(ReceiptGap::Duplicate) => wap::tracker(cohort, "duplicate_complete"),
                Err(ReceiptGap::ObservationLost) => wap::loss("requests", "receipt_state"),
            }
        }
        receipt.ok()
    }

    pub fn incomplete(mut self, terminal: &Point, outcome: &'static str, reason: &'static str) {
        let Some(tracking) = self.tracking.take() else {
            return;
        };
        let mut data = json!({
            "message":self.message, "tracking":tracking, "terminal":terminal,
            "outcome":outcome, "reason":reason,
            "reconstruction_ready":point(&self.ready, if reason == "assembly_error" {"not_exposed"} else {"not_reached"}),
        });
        if let Some(cohort) = &self.cohort {
            cohort.close();
        }
        if let Some(sample) = self.progress.take() {
            if self.add_samples(&mut data, &sample, terminal)
                && let Some(cohort) = self.cohort.as_ref().and_then(Cohort::sample)
            {
                wap::tracker(cohort, "attached");
            }
            progress(if sample.valid {
                "attached"
            } else {
                "invalid_capture"
            });
        }
        crate::emit(
            "pq.aggregate_receive_incomplete",
            terminal,
            Mode::Production,
            data,
        );
    }
}

impl Drop for Reception {
    fn drop(&mut self) {
        if self.tracking.is_some()
            && let Some(recorder) = global()
        {
            recorder.record_summary_eviction("pq.aggregate_receive_incomplete");
            if self.progress.is_some() {
                progress("state_lost");
            }
            if self.observes_acceleration() {
                wap::loss("acceleration", "tracker_dropped");
            }
            if self.observes_requests() {
                wap::loss("requests", "tracker_dropped");
            }
        }
    }
}

fn point(at: &Option<Point>, missing: &str) -> Value {
    at.as_ref()
        .map_or_else(|| json!({"missing":missing}), |point| json!(point))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn indexed_offsets_preserve_first_retention_and_zero() {
        let mut progress = PieceProgress::new().unwrap();
        let point = |ns: u64| Point {
            process_id: "process".into(),
            unix_ns: ns.to_string(),
            mono_ns: ns.to_string(),
        };
        assert_eq!(
            progress.data().unwrap()["first_valid_piece"]["missing"],
            "not_reached"
        );
        progress.retain(63, &point(100));
        progress.retain(1, &point(1099));
        progress.retain(0, &point(1100));
        progress.retain(63, &point(1400));
        assert_eq!(progress.offsets[63], 0);
        assert_eq!(progress.offsets[1], 0);
        assert_eq!(progress.offsets[0], 1);
        assert_eq!(progress.offsets[62], NEVER_RETAINED);
        progress.retain(62, &point(u64::from(NEVER_RETAINED) * 1000 + 100));
        assert!(progress.data().is_none());
    }
}

#[cfg(test)]
pub(crate) async fn exercise_export() {
    use crate::gossip;
    use sha2::{Digest, Sha256};

    let recorder = global().unwrap();
    let node_offset = Sha256::digest(recorder.node_id())[0] & 0x0f;
    let new = |slot: u64, ordinary: bool| {
        let mut object_id = [0_u8; 48];
        object_id[..8].copy_from_slice(&slot.to_le_bytes());
        object_id[8..16].copy_from_slice(&42_u64.to_le_bytes());
        for value in 0..=u8::MAX {
            object_id[16] = value;
            if (Sha256::digest(object_id)[0] & 0x0f == node_offset) == ordinary {
                let root = object_id[16..]
                    .iter()
                    .fold(String::from("0x"), |mut text, value| {
                        use std::fmt::Write;
                        write!(&mut text, "{value:02x}").unwrap();
                        text
                    });
                let message = AggregateMessage::waggle(
                    "/eth2/01234567/beacon_aggregate_and_proof/ssz_snappy".into(),
                    slot,
                    42,
                    root,
                );
                let tracker = Reception::new(message.clone(), &object_id, 64, || None).unwrap();
                return (message, tracker, object_id);
            }
        }
        panic!("test identity selection failed");
    };

    let (_, empty, _) = new(3100, true);
    // An actual later duty does not promote an ordinary tracker.
    wap::note_duty(3100, 3);
    empty.incomplete(&recorder.point(), "expired", "timeout");

    wap::note_duty(3101, 3);
    let (_, mut failed, _) = new(3101, false);
    let full = wap::Snapshot {
        remaining: 64,
        best_provider: 3,
    };
    failed.observe_acceleration(wap::Strategy::for_vote_slot(3101));
    failed.header(|| Some(3));
    failed
        .acceleration()
        .unwrap()
        .eligible(3, None, recorder.point(), full);
    for index in (0..PIECES).rev() {
        failed.retain(index, index == 0);
    }
    failed.incomplete(&recorder.point(), "failed", "assembly_error");

    let metadata = |slot| {
        AggregateMetadata::decoded(
            slot,
            Some(3),
            format!("0x{:064x}", 4),
            2,
            3,
            Some(vec![0x0b]),
            None,
            85,
        )
    };
    let key = crate::duty::committee_key(3102, 3, 0);
    let owner = crate::duty::schedule(
        key.clone(),
        json!({
            "kind": "committee", "slot": 3102, "committee_index": 3, "committee_members": 64,
            "committees_per_slot": 16, "aggregator_position": 0, "collection_unix_ns": "100",
            "scheduled_publish_unix_ns": "200"
        }),
        Some(22),
    )
    .unwrap();
    let owner_for = |position, validator, members, deadline| {
        crate::duty::prepared_committee_reference(
            3102,
            3,
            position,
            validator,
            members,
            std::time::Duration::from_nanos(deadline),
        )
    };
    assert!(owner_for(0, 21, 64, 200).is_none());
    assert!(owner_for(1, 22, 64, 200).is_none());
    assert!(owner_for(0, 22, 128, 200).is_none());
    assert!(owner_for(0, 22, 64, 201).is_none());
    let reference = owner_for(0, 22, 64, 200);
    assert_eq!(reference, Some(owner));
    wap::note_duty(3102, 3);
    let (message, mut received, object_id) = new(3102, true);
    received.observe_acceleration(wap::Strategy::for_vote_slot(3102));
    received.header(|| Some(3));
    let capture = received.acceleration().unwrap();
    capture.eligible(3, reference, recorder.point(), full);
    capture.activate(recorder.point(), full);
    let requests = received.requests().unwrap();
    requests.advertised((0..PIECES).map(|index| [0, 1, 63].contains(&index)));
    let mut available = [1; PIECES];
    available[63] = 2;
    requests.admitted_batch(1 | (1 << 63), &available, &[3; PIECES], true);
    requests.expired(0);
    requests.expired(0);
    requests.admitted_batch(1, &[3; PIECES], &[3; PIECES], false);
    requests.admitted_hedge(1 << 63, true);
    let mut failed_write = requests.frame(1).unwrap();
    failed_write.poll_started();
    failed_write.poll_finished(None);
    let mut flushed_write = requests.frame(1 << 63).unwrap();
    flushed_write.poll_started();
    let at = std::time::Instant::now();
    flushed_write.poll_finished(Some(wap::FlushTimes {
        poll_started: at,
        flushed_at: at,
    }));
    for index in (0..PIECES).rev() {
        received.retain(index, index == 0);
    }
    let receipt = received.complete(recorder.point(), metadata(3102)).unwrap();
    // A response is attributed solely to the specific request that queued it.
    let bitmap = (1 << 0) | (1 << 2) | (1 << 63);
    let (mut request, observation) =
        wap::ProviderRequest::decoded(&object_id, || bitmap, || message.clone()).unwrap();
    let failed = request.response(2).unwrap();
    let mut response = request.response(63).unwrap();
    drop(request);
    drop(failed);
    response.poll_started();
    let at = std::time::Instant::now();
    response.poll_finished(Some(wap::FlushTimes {
        poll_started: at,
        flushed_at: at,
    }));
    observation.emit().await;

    let (repeated, observation) =
        wap::ProviderRequest::decoded(&object_id, || bitmap, || message.clone()).unwrap();
    drop(repeated);
    observation.emit().await;
    let retry_observation = receipt.submitted().unwrap();
    retry_observation.executing();
    let scope = gossip::started_waggle(receipt.key()).unwrap();
    scope.finish_waggle(None);
    drop(scope);
    let mut deferred = gossip::Deferred::new(receipt.key().into()).unwrap();
    deferred.resolve(crate::DeferralOutcome::Retained);
    let retry = deferred.submit_retry().unwrap();
    retry.executing();
    let scope = gossip::started_waggle(receipt.key()).unwrap();
    scope.finish_waggle(wap::CachePoint::now());
    drop(scope);
    gossip::pool_result(receipt.key(), "capacity");

    // A known slot with an unresolved committee is retained. A validated header for
    // another committee drops a duty-only candidate's progress and request attachment.
    for (slot, committee) in [(3103, None), (3104, Some(4))] {
        wap::note_duty(slot, 3);
        let (_, mut tracker, _) = new(slot, false);
        tracker.header(|| committee);
        tracker.incomplete(&recorder.point(), "expired", "timeout");
    }

    wap::note_duty(3108, 3);
    let (_, mut partial, _) = new(3108, false);
    partial.observe_acceleration(wap::Strategy::for_vote_slot(3108));
    partial.header(|| Some(3));
    let capture = partial.acceleration().unwrap();
    capture.eligible(3, None, recorder.point(), full);
    capture.activate(recorder.point(), full);
    capture.end(&recorder.point(), wap::End::Deadline);
    partial
        .requests()
        .unwrap()
        .admitted_batch(1, &[1; PIECES], &[1; PIECES], false);
    partial.incomplete(&recorder.point(), "expired", "timeout");

    // Every block of epoch 97, including eligible but never activated treatments.
    for slot in [3109, 3112, 3120, 3128] {
        wap::note_duty(slot, 3);
        let (_, mut tracker, _) = new(slot, false);
        tracker.observe_acceleration(wap::Strategy::for_vote_slot(slot));
        tracker.header(|| Some(3));
        let capture = tracker.acceleration().unwrap();
        capture.eligible(3, None, recorder.point(), full);
        capture.end(&recorder.point(), wap::End::Deadline);
        tracker.incomplete(&recorder.point(), "expired", "timeout");
    }

    // Arm D can export all 64 overlapping admissions, including the high bit.
    let slot = 3129;
    wap::note_duty(slot, 3);
    let (_, mut tracker, _) = new(slot, false);
    tracker.observe_acceleration(wap::Strategy::for_vote_slot(slot));
    tracker.header(|| Some(3));
    let capture = tracker.acceleration().unwrap();
    capture.eligible(3, None, recorder.point(), full);
    capture.activate(recorder.point(), full);
    let requests = tracker.requests().unwrap();
    for start in (0..PIECES).step_by(16) {
        let batch = 0xffff_u64 << start;
        requests.admitted_batch(batch, &[2; PIECES], &[2; PIECES], true);
        requests.admitted_hedge(batch, true);
    }
    tracker.incomplete(&recorder.point(), "expired", "timeout");

    // Duty-only and ordinary trackers use the same bounded progress allocation.
    wap::note_duty(3105, 3);
    let capacity = (0..SAMPLE_CAPACITY)
        .map(|_| new(3105, false).1)
        .collect::<Vec<_>>();
    assert!(capacity.iter().all(|r| r.observes_requests()));
    let mut overflow = new(3105, false).1;
    overflow.observe_acceleration(wap::Strategy::for_vote_slot(3105));
    assert!(!overflow.observes_acceleration());
    assert!(!overflow.observes_requests());
    overflow.incomplete(&recorder.point(), "expired", "timeout");
    for tracker in capacity {
        // No need to fill the OTLP queue to test state capacity.
        drop(tracker);
    }

    for (slot, correlated) in [(3106, false), (3107, true)] {
        let (_, mut tracker, _) = new(slot, false);
        tracker.retain(PIECES - 1, true);
        let receipt = tracker.complete(recorder.point(), metadata(slot)).unwrap();
        receipt.submitted().unwrap().executing();
        if correlated {
            let scope = gossip::started_waggle(receipt.key()).unwrap();
            scope.finish_waggle(None);
            drop(scope);
        }
        // An uncorrelated validation is unknown. An unrelated loss cannot erase
        // the other attempt's confirmed lack of new coverage.
        gossip::with_test_state_locked(|| {
            let id = if correlated { "other" } else { receipt.key() };
            assert!(gossip::started_waggle(id).is_none());
        });
        gossip::pool_result(receipt.key(), "capacity");
    }

    let handoff = recorder.point();
    let invoked = recorder.point();
    gossip::published(
        message,
        gossip::Publication {
            handoff: Some(&handoff),
            handoff_admission: Some(gossip::HandoffAdmission::Accepted),
            invoked: Some(&invoked),
            returned: &recorder.point(),
            dispatch: None,
            observes_dispatch: true,
            outcome: "accepted",
            reason: "none",
        },
        metadata(3102),
        json!({}),
    );
}

#[cfg(test)]
pub(crate) fn check_export(records: &[Value]) {
    let context = records
        .iter()
        .find(|record| record["event_name"] == "pq.context")
        .unwrap();
    assert_eq!(
        context["data"]["wap"]["acceleration"],
        wap::Strategy::context()
    );
    let waggle = |name, slot| {
        records
            .iter()
            .filter(move |event| {
                event["event_name"] == name
                    && event["data"]["message"]["transport"] == "waggle"
                    && event["data"]["message"]["slot"] == slot
            })
            .map(|record| &record["data"])
    };
    let expiry = waggle("pq.aggregate_receive_incomplete", 3100)
        .next()
        .unwrap();
    assert_eq!(expiry["reconstruction_ready"]["missing"], "not_reached");
    assert_eq!(expiry["wap_requests"]["sample"], "ordinary");
    assert_eq!(
        expiry["wap_requests"]["first_request_us"][63],
        NEVER_RETAINED
    );
    assert_eq!(expiry["wap_requests"]["providers_at_request"][63], 0);
    assert!(
        expiry["waggle_progress"]["piece_offsets_us"]
            .as_array()
            .unwrap()
            .iter()
            .all(|offset| offset == NEVER_RETAINED)
    );
    let failure = waggle("pq.aggregate_receive_incomplete", 3101)
        .next()
        .unwrap();
    assert!(failure["reconstruction_ready"]["mono_ns"].is_string());
    assert_eq!(failure["wap_requests"]["sample"], "duty");
    let pending = &failure["wap_acceleration"];
    assert_eq!(pending["termination"], "complete");
    assert_eq!(pending["ended_at"], failure["reconstruction_ready"]);
    assert!(pending.get("activated_at").is_none());
    assert_eq!(pending["accelerated_requests"], "0x0000000000000000");
    assert!(
        failure["waggle_progress"]["piece_offsets_us"]
            .as_array()
            .unwrap()
            .iter()
            .all(|offset| offset.as_u64().unwrap() < u64::from(NEVER_RETAINED))
    );
    let receipt = waggle("pq.aggregate_received", 3102).next().unwrap();
    let requests = &receipt["wap_requests"];
    assert_eq!(requests["sample"], "both");
    let active = &receipt["wap_acceleration"];
    assert!(active["duty"].get("missing").is_none());
    assert_eq!(active["duty_revision"], 0);
    assert_eq!(active["strategy"], "hedged");
    assert_eq!(active["max_outstanding_per_peer"], 16);
    assert_eq!(
        wap::Strategy::for_attachment(receipt),
        Some(wap::Strategy::Hedged16Window250)
    );
    assert!(active["activated_at"]["mono_ns"].is_string());
    // This is the loopback export, after runtime record admission. Both
    // attachments and their complete vectors must survive the default bounds.
    assert_eq!(global().unwrap().max_record_bytes, 65_536);
    assert_eq!(requests["first_write_us"].as_array().unwrap().len(), PIECES);
    assert_eq!(
        active["advertising_providers"].as_array().unwrap().len(),
        PIECES
    );
    assert_eq!(active["accelerated_requests"], "0x0100000000000080");
    assert_eq!(active["distinct_providers_used"], 2);
    assert_eq!(active["redundant_requests"], "0x0000000000000080");
    assert_eq!(active["max_concurrent_requests"][63], 2);
    assert_eq!(requests["retries"][63], 1);
    assert_eq!(requests["timeouts"][63], 0);
    assert_eq!(active["first_request_batch_size"][0], 2);
    assert_eq!(active["first_request_batch_size"][63], 2);
    assert_eq!(active["advertising_providers"][0], 3);
    assert_eq!(active["max_concurrent_requests"][0], 1);
    assert_eq!(active["ended_at"], receipt["reconstruction_ready"]);
    assert_eq!(requests["first_write_us"][0], NEVER_RETAINED);
    assert_eq!(requests["first_write_us"][1], NEVER_RETAINED);
    assert_ne!(requests["first_write_us"][63], NEVER_RETAINED);
    assert!(
        requests["first_write_us"][63].as_u64().unwrap()
            >= requests["first_request_us"][63].as_u64().unwrap()
    );
    assert!(requests.get("first_write_tags").is_none());
    assert_eq!(requests["providers_at_request"][0], 1);
    assert_eq!(requests["providers_at_request"][63], 2);
    assert_eq!(
        requests["first_request_us"][0],
        requests["first_request_us"][63]
    );
    assert_eq!(requests["retries"][0], 1);
    assert_eq!(requests["timeouts"][0], 1);
    assert_eq!(requests["first_available_us"][2], NEVER_RETAINED);
    assert_eq!(requests["first_request_us"][1], NEVER_RETAINED);
    let service = waggle("pq.wap_service", 3102).collect::<Vec<_>>();
    assert_eq!(service.len(), 2);
    assert_eq!(service[0]["requested_indices"], json!([0, 2, 63]));
    assert_eq!(service[0]["response_offsets_us"][0], NEVER_RETAINED);
    assert_eq!(service[0]["response_offsets_us"][1], NEVER_RETAINED);
    assert_ne!(service[0]["response_offsets_us"][2], NEVER_RETAINED);
    assert!(service[0].get("request_tag").is_none());
    assert_eq!(
        service[1]["response_offsets_us"],
        json!(vec![NEVER_RETAINED; 3])
    );
    let attempts = waggle("pq.aggregate_processed", 3102).collect::<Vec<_>>();
    assert_eq!(attempts.len(), 2);
    assert!(
        attempts
            .iter()
            .all(|attempt| attempt["receipt_attempt"] == receipt["attempt"])
    );
    assert_ne!(attempts[0]["attempt"], attempts[1]["attempt"]);
    assert!(
        attempts
            .iter()
            .any(|attempt| attempt["pool_outcome"] == "not_inserted")
    );
    let uncached = attempts
        .iter()
        .find(|attempt| attempt["wap_suppression_ready"]["missing"] == "not_reached")
        .unwrap();
    assert_ne!(uncached["pool_outcome"], "not_inserted");
    let cached = attempts
        .iter()
        .find(|attempt| attempt["pool_outcome"] == "not_inserted")
        .unwrap();
    assert!(cached["wap_suppression_ready"]["mono_ns"].is_string());
    assert_eq!(cached["usable"]["missing"], "not_reached");
    let mono = |value: &Value| value["mono_ns"].as_str().unwrap().parse::<u64>().unwrap();
    assert!(mono(&cached["started"]) <= mono(&cached["wap_suppression_ready"]));
    assert!(mono(&cached["wap_suppression_ready"]) <= mono(&cached["finished"]));
    for (slot, cap, arm) in [
        (3109, 16, wap::Strategy::Hedged16Window250),
        (3112, 8, wap::Strategy::Hedged8Window250),
        (3120, 8, wap::Strategy::Hedged8Window150),
        (3128, 16, wap::Strategy::Hedged16Window250Budget64),
    ] {
        let record = waggle("pq.aggregate_receive_incomplete", slot)
            .next()
            .unwrap();
        let observed = &record["wap_acceleration"];
        assert_eq!(wap::Strategy::for_attachment(record), Some(arm));
        assert_eq!(observed["redundant_requests"], "0x0000000000000000");
        assert_eq!(observed["strategy"], "hedged");
        assert!(observed.get("hedge_window_ms").is_none());
        assert!(observed.get("overlap_budget").is_none());
        assert_eq!(observed["max_outstanding_per_peer"], cap);
        assert_eq!(observed["duty"], json!({"missing":"not_exposed"}));
        assert!(observed.get("duty_revision").is_none());
        assert!(observed.get("activated_at").is_none());
        assert_eq!(observed["distinct_providers_used"], 0);
        assert_eq!(observed["accelerated_requests"], "0x0000000000000000");
    }
    let record = waggle("pq.aggregate_receive_incomplete", 3129)
        .next()
        .unwrap();
    assert_eq!(
        wap::Strategy::for_attachment(record),
        Some(wap::Strategy::Hedged16Window250Budget64)
    );
    let observed = &record["wap_acceleration"];
    assert_eq!(observed["redundant_requests"], "0xffffffffffffffff");
    assert_eq!(observed["max_concurrent_requests"], json!(vec![2; PIECES]));
    assert_eq!(record["wap_requests"]["retries"], json!(vec![1; PIECES]));

    let partial = waggle("pq.aggregate_receive_incomplete", 3108)
        .next()
        .unwrap();
    let closed = &partial["wap_acceleration"];
    assert_eq!(closed["termination"], "deadline");
    assert_eq!(closed["distinct_providers_used"], 0);
    assert_eq!(closed["first_request_batch_size"][0], 1);
    assert_eq!(closed["accelerated_requests"], "0x0000000000000000");
    let unresolved = waggle("pq.aggregate_receive_incomplete", 3103)
        .next()
        .unwrap();
    assert_eq!(unresolved["wap_requests"]["sample"], "duty");
    for slot in [3104, 3105] {
        let unsampled = waggle("pq.aggregate_receive_incomplete", slot)
            .next()
            .unwrap();
        assert!(unsampled.get("wap_requests").is_none());
        assert!(unsampled.get("waggle_progress").is_none());
    }
    for (slot, missing) in [(3106, "not_exposed"), (3107, "not_reached")] {
        let attempt = waggle("pq.aggregate_processed", slot).next().unwrap();
        assert_eq!(attempt["wap_suppression_ready"]["missing"], missing);
    }
    let publication = waggle("pq.aggregate_publication", 3102).next().unwrap();
    assert_eq!(publication["result"]["outcome"], "accepted");
    assert_eq!(publication["origin_dispatch"]["missing"], "not_reached");
}
