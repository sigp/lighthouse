//! Opt-in native Waggle requester, provider and publication-suppression observations.
use crate::{Point, Recorder, global};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
mod acceleration;
pub use acceleration::{Acceleration, End, Snapshot, Strategy};
mod flush;
pub use flush::{FlushTimes, ProviderRequest, RequestFrame, ResponseFrame, ServiceObservation};

use std::{
    collections::BTreeMap,
    sync::{Arc, LazyLock, Mutex, OnceLock},
};

pub const PIECES: usize = 64;
const NEVER: u32 = u32::MAX;
const DUTY_SLOTS: usize = 256;
static SAMPLE_NODE_OFFSET: OnceLock<u8> = OnceLock::new();
static DUTIES: Mutex<BTreeMap<u64, u64>> = Mutex::new(BTreeMap::new());
static COHORTS: LazyLock<metrics::Result<metrics::IntCounterVec>> = LazyLock::new(|| {
    metrics::try_create_int_counter_vec(
        "pq_measurement_wap_trackers_total",
        "Native remote receive tracker selections and attachment dispositions",
        &["sample", "outcome"],
    )
});
static LOSSES: LazyLock<metrics::Result<metrics::IntCounterVec>> = LazyLock::new(|| {
    metrics::try_create_int_counter_vec(
        "pq_measurement_wap_observation_losses_total",
        "WAP observations lost before a record or attachment exists",
        &["hook", "reason"],
    )
});

pub(crate) const SAMPLING_POLICY: &str = "Remote tracker creation, including incomplete. Ordinary if SHA256(48-byte SSZ AggregateID)[0] and SHA256(eth.node.id)[0] match low nibbles. Duty if known local committee or ambiguous slot candidate. Narrow by verified header, retain unresolved. Both count once. Cap 256 active per process.";

pub(crate) fn context(observed: bool) -> Value {
    let coverage = if observed {
        "observed"
    } else {
        "not_applicable"
    };
    json!({
        "requests": {
            "coverage": coverage,
            "description": if observed {"Use aggregate_transports.waggle.piece_progress.sampling_policy. Validated BN duties retained 256 slots. Contention loses duty selection only. No late promotion or request tags. Accepted metadata, providers with credit at reservation, native admission. Timeout once per live attempt at expiry scan or overdue other-peer retention. Health tracks selection, capacity, attachments, late discovery and loss."} else {"No native Waggle requester in this process."}
        },
        "request_writes": {
            "coverage": coverage,
            "description": if observed {"Same request tracker cohort, local correlation and closure. Synchronous Waggle writer flush of the complete frame with final coalesced SSZ bitmap. Unresolved ordering or invalid timing counts as loss."} else {"No native Waggle requester in this process."}
        },
        "suppression_ready": {
            "coverage": coverage,
            "description": if observed {"All Waggle attempts. Verifier under cache write lock after insertion/replacement before pool admission. No update gives not_reached, lost join not_exposed."} else {"No native Waggle aggregate validator in this process."}
        },
        "suppression": {
            "coverage": coverage,
            "description": if observed {"Publisher cache hit or final observe under lock. Once per unique local duty revision or validated HTTP handoff revision. Boolean only, no covering ID."} else {"No native Waggle publication verifier in this process."}
        },
        "service": {
            "coverage": coverage,
            "description": if observed {"Ordinary 1/16 IDs at AggregateID and SSZ decode of nonempty 64-piece requests, including malformed companion pieces and rejected requests. Correlate only their response flushes locally until final disposition, disconnect or 2s. Cap 256 active. Pending flush/shutdown gaps count as loss."} else {"No native Waggle provider in this process."}
        }
    })
}

pub(crate) fn ordinary(recorder: &Recorder, object_id: &[u8]) -> bool {
    let node_offset =
        *SAMPLE_NODE_OFFSET.get_or_init(|| Sha256::digest(recorder.node_id())[0] & 0x0f);
    Sha256::digest(object_id)[0] & 0x0f == node_offset
}

pub fn enabled() -> bool {
    global().is_some_and(|recorder| recorder.wap_enabled)
}

pub(crate) fn tracker(sample: &'static str, outcome: &'static str) {
    metrics::inc_counter_vec(&COHORTS, &[sample, outcome]);
}

pub(crate) fn loss(hook: &'static str, reason: &'static str) {
    metrics::inc_counter_vec(&LOSSES, &[hook, reason]);
}

pub fn record_unbound_decision() {
    loss("suppression", "duty_unavailable");
}

fn committee_bit(committee: u64) -> Option<u64> {
    1_u64.checked_shl(committee.try_into().ok()?)
}

/// Called at real BN duty discovery, before receipt or publication. This does not inform
/// dissemination policy. Both this writer and the network tracker reader use try_lock.
pub fn note_duty(slot: u64, committee: u64) {
    if !enabled() {
        return;
    }
    let Some(bit) = committee_bit(committee) else {
        loss("duty_selection", "overflow");
        return;
    };
    let Ok(mut duties) = DUTIES.try_lock() else {
        loss("duty_selection", "contention");
        return;
    };
    if duties.len() == DUTY_SLOTS && !duties.contains_key(&slot) {
        // Keep the newest bounded window from repeated duty refreshes.
        if duties
            .first_key_value()
            .is_some_and(|(&oldest, _)| slot <= oldest)
        {
            return;
        }
        duties.pop_first();
    }
    *duties.entry(slot).or_default() |= bit;
}

fn duties_at(slot: u64) -> Option<u64> {
    match DUTIES.try_lock() {
        Ok(duties) => Some(duties.get(&slot).copied().unwrap_or_default()),
        Err(_) => {
            loss("duty_selection", "contention");
            None
        }
    }
}

#[derive(Debug)]
pub(crate) struct Cohort {
    pub(crate) ordinary: bool,
    slot: u64,
    known_duties: Option<u64>,
    committee: Option<u64>,
    duty_candidate: bool,
}

impl Cohort {
    pub(crate) fn at_creation(
        slot: u64,
        ordinary: bool,
        committee: impl FnOnce() -> Option<u64>,
    ) -> Self {
        let known_duties = duties_at(slot);
        let mut cohort = Self {
            ordinary,
            slot,
            known_duties,
            committee: known_duties
                .filter(|&duties| duties != 0)
                .and_then(|_| committee()),
            duty_candidate: false,
        };
        cohort.duty_candidate = cohort.matches_creation_duty();
        cohort
    }

    fn duty_matches(&self, duties: u64) -> bool {
        match self.committee {
            Some(committee) => committee_bit(committee).is_some_and(|bit| duties & bit != 0),
            None => duties != 0,
        }
    }

    fn matches_creation_duty(&self) -> bool {
        self.known_duties
            .is_some_and(|duties| self.duty_matches(duties))
    }

    pub(crate) fn sample(&self) -> Option<&'static str> {
        match (
            self.ordinary,
            self.duty_candidate && self.matches_creation_duty(),
        ) {
            (true, true) => Some("both"),
            (true, false) => Some("ordinary"),
            (false, true) => Some("duty"),
            (false, false) => None,
        }
    }

    pub(crate) fn verified_committee(&mut self, committee: u64) {
        self.committee = Some(committee);
        if !self.duty_candidate && self.matches_creation_duty() {
            loss("duty_selection", "committee_changed");
        }
    }

    pub(crate) fn close(&self) {
        if self.known_duties.is_some()
            && !self.matches_creation_duty()
            && duties_at(self.slot).is_some_and(|duties| self.duty_matches(duties))
        {
            tracker(self.sample().unwrap_or("unselected"), "late_duty");
        }
    }
}

/// Fixed-size storage for a sampled native tracker; no peer identifiers are retained.
#[derive(Debug)]
pub struct Requests {
    pub(crate) acceleration: Option<Box<Acceleration>>,
    started: Point,
    started_ns: u64,
    first_available_us: [u32; PIECES],
    first_request_us: [u32; PIECES],
    writes: flush::SharedCapture<flush::FrameStamps>,
    providers_at_request: [u16; PIECES],
    retries: [u16; PIECES],
    timeouts: [u16; PIECES],
    timed_out: u64,
    valid: bool,
}

impl Requests {
    pub(crate) fn new(recorder: &Recorder, started: CachePoint) -> Box<Self> {
        Box::new(Self {
            acceleration: None,
            started: started.point(recorder),
            started_ns: started.mono_ns,
            first_available_us: [NEVER; PIECES],
            first_request_us: [NEVER; PIECES],
            writes: Arc::new(Box::new(flush::FrameStamps::default())),
            providers_at_request: [0; PIECES],
            retries: [0; PIECES],
            timeouts: [0; PIECES],
            timed_out: 0,
            valid: true,
        })
    }

    pub fn advertised(&mut self, have: impl Iterator<Item = bool>) {
        if let Some(recorder) = global() {
            self.advertised_at(recorder.monotonic_ns(), have);
        }
    }

    fn advertised_at(&mut self, now: u64, have: impl Iterator<Item = bool>) {
        let elapsed = self.offset(now);
        for (advertised, current) in have.zip(&mut self.first_available_us) {
            if advertised && *current == NEVER {
                if let Some(value) = elapsed {
                    *current = value;
                } else {
                    self.valid = false;
                }
            }
        }
    }

    pub fn needs_providers(&self, index: usize) -> bool {
        self.first_request_us.get(index) == Some(&NEVER)
    }

    /// All pieces from one successfully admitted metadata update share its local timestamp.
    pub fn admitted(&mut self, pieces: impl IntoIterator<Item = (usize, usize)>) {
        if let Some(recorder) = global() {
            let now = recorder.monotonic_ns();
            for (index, providers) in pieces {
                self.admitted_at(now, index, providers);
            }
        }
    }

    fn admitted_at(&mut self, now: u64, index: usize, providers: usize) {
        let elapsed = self.offset(now);
        let Some(bit) = committee_bit(index as u64) else {
            self.valid = false;
            return;
        };
        self.timed_out &= !bit;
        if self.needs_providers(index) {
            if let (Some(value), Ok(providers), Some(first), Some(count)) = (
                elapsed,
                u16::try_from(providers),
                self.first_request_us.get_mut(index),
                self.providers_at_request.get_mut(index),
            ) {
                *first = value;
                *count = providers;
            } else {
                self.valid = false;
            }
        } else {
            self.valid &= increment(&mut self.retries, index);
        }
    }

    /// The native attempt is still outstanding and the caller observed its effective expiry.
    pub fn expired(&mut self, index: usize) {
        let Some(bit) = committee_bit(index as u64) else {
            self.valid = false;
            return;
        };
        if self.timed_out & bit == 0 {
            self.valid &= !self.needs_providers(index) && increment(&mut self.timeouts, index);
            self.timed_out |= bit;
        }
    }

    pub fn frame(&self, bitmap: u64) -> Option<RequestFrame> {
        (bitmap != 0).then(|| RequestFrame::new(&self.writes, bitmap))
    }

    fn offset(&self, now: u64) -> Option<u32> {
        offset_us(self.started_ns, now)
    }

    pub fn data(&self, sample: &str, terminal: &Point) -> Option<Value> {
        let first_write_us = self
            .writes
            .offsets(self.started_ns, terminal.mono_ns.parse().ok()?, u64::MAX)
            .map_err(|reason| loss("request_writes", reason))
            .ok()?;
        for (&write, &request) in first_write_us.iter().zip(&self.first_request_us) {
            if write != NEVER && (request == NEVER || write < request) {
                loss("request_writes", "write_without_admission");
                return None;
            }
        }
        self.valid.then(|| {
            json!({
                "started": self.started,
                "sample": sample,
                "first_available_us": self.first_available_us.as_slice(),
                "first_request_us": self.first_request_us.as_slice(),
                "first_write_us": first_write_us.as_slice(),
                "providers_at_request": self.providers_at_request.as_slice(),
                "retries": self.retries.as_slice(),
                "timeouts": self.timeouts.as_slice()
            })
        })
    }
}

fn offset_us(started: u64, now: u64) -> Option<u32> {
    u32::try_from(now.checked_sub(started)? / 1000)
        .ok()
        .filter(|&elapsed| elapsed != NEVER)
}

fn increment(counts: &mut [u16; PIECES], index: usize) -> bool {
    if let Some(count) = counts.get_mut(index)
        && let Some(incremented) = count.checked_add(1)
    {
        *count = incremented;
        return true;
    }
    false
}

/// Compact paired reading taken under the observed-attestations guard. Convert it after
/// releasing the native lock so no telemetry mutex or allocation is used at the boundary.
#[derive(Debug, Clone, Copy)]
pub struct CachePoint {
    mono_ns: u64,
    unix_ns: u64,
}

impl CachePoint {
    pub fn now() -> Option<Self> {
        Some(Self::capture(global()?))
    }

    pub(crate) fn capture(recorder: &Recorder) -> Self {
        let (mono_ns, unix_ns) = recorder.source_times();
        Self { mono_ns, unix_ns }
    }

    pub(crate) fn point(self, recorder: &Recorder) -> Point {
        Point {
            process_id: recorder.process_id().to_owned(),
            mono_ns: self.mono_ns.to_string(),
            unix_ns: self.unix_ns.to_string(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Decision {
    Suppress,
    Proceed,
}

#[derive(Debug, Clone, Copy)]
pub struct Suppression {
    checked: CachePoint,
    decision: Decision,
}

impl Suppression {
    pub fn observe(decision: Decision) -> Option<Self> {
        Some(Self {
            checked: CachePoint::now()?,
            decision,
        })
    }

    pub(crate) fn data(self, recorder: &Recorder) -> Value {
        let decision = match self.decision {
            Decision::Suppress => "suppress",
            Decision::Proceed => "proceed",
        };
        json!({"checked": self.checked.point(recorder), "decision": decision})
    }
}

#[cfg(test)]
pub(crate) fn exercise_duties() {
    use crate::{duty, handoff};

    let recorder = global().unwrap();
    let schedule = |slot, committee| {
        json!({"kind":"committee","slot":slot,"committee_index":committee,"committee_members":64,
            "committees_per_slot":16,"aggregator_position":0,
            "collection_unix_ns":"100","scheduled_publish_unix_ns":"200"})
    };
    let early = duty::committee_key(3110, 0, 0);
    duty::schedule(early.clone(), schedule(3110, 0), Some(42)).unwrap();
    let committee = duty::committee_for_wap(&[], 3110, 0, 42).unwrap();
    committee
        .checked(Suppression::observe(Decision::Suppress).unwrap())
        .finish(
            &recorder.point(),
            "suppressed",
            "already_covered",
            None,
            None,
        );

    let selected = duty::committee_key(3111, 0, 0);
    let first = duty::schedule(selected.clone(), schedule(3111, 0), Some(42)).unwrap();
    let stale = handoff::encode(std::slice::from_ref(&selected)).unwrap();
    let mut revised = schedule(3111, 0);
    revised["scheduled_publish_unix_ns"] = json!("300");
    let second = duty::schedule(selected.clone(), revised, Some(42)).unwrap();
    assert_eq!(second, (first.0, 1));
    let current = handoff::encode(std::slice::from_ref(&selected)).unwrap();
    duty::forget_for_test(&selected);

    let mut imported = Vec::new();
    handoff::import_observed(
        &current,
        |_| true,
        |entry| {
            imported.push(duty::CommitteeDuty::imported(entry).unwrap());
        },
    );
    handoff::import_observed(
        &stale,
        |_| true,
        |entry| {
            let old = duty::CommitteeDuty::imported(entry).unwrap();
            old.checked(Suppression::observe(Decision::Suppress).unwrap())
                .finish(
                    &recorder.point(),
                    "suppressed",
                    "already_covered",
                    None,
                    None,
                );
        },
    );
    assert_eq!(duty::get(&selected), Some(second.clone()));
    let committee = duty::committee_for_wap(&imported, 3111, 0, 42).unwrap();
    committee
        .checked(Suppression::observe(Decision::Proceed).unwrap())
        .finish(&recorder.point(), "failed", "queue_full", None, None);
    assert!(duty::get(&selected).is_none());
}

#[cfg(test)]
pub(crate) fn check_duties(records: &[Value]) {
    let event = |slot| {
        records
            .iter()
            .map(|event| &event["data"])
            .find(|data| data["slot"] == slot && data.get("wap_suppression").is_some())
            .unwrap()
    };
    let early = event(3110);
    assert_eq!(early["outcome"], "suppressed");
    assert_eq!(early["wap_suppression"]["decision"], "suppress");
    assert!(early["wap_suppression"].get("covering_message").is_none());
    let later = event(3111);
    assert_eq!(later["revision"], 1);
    assert_eq!(later["outcome"], "failed");
    assert_eq!(later["reason"], "queue_full");
    assert_eq!(later["wap_suppression"]["decision"], "proceed");
    assert!(later.get("published_at").is_none());
}

#[cfg(test)]
mod tests {
    use super::*;

    fn requests() -> Requests {
        Requests {
            acceleration: None,
            started: Point {
                process_id: "p".into(),
                unix_ns: "100".into(),
                mono_ns: "100".into(),
            },
            started_ns: 100,
            first_available_us: [NEVER; PIECES],
            first_request_us: [NEVER; PIECES],
            writes: Arc::new(Box::new(flush::FrameStamps::default())),
            providers_at_request: [0; PIECES],
            retries: [0; PIECES],
            timeouts: [0; PIECES],
            timed_out: 0,
            valid: true,
        }
    }

    fn terminal() -> Point {
        Point {
            process_id: "p".into(),
            unix_ns: "2400".into(),
            mono_ns: "2400".into(),
        }
    }

    #[test]
    fn covering_vote_slot_permutations_have_stable_portable_vectors_and_balanced_blocks() {
        // Independent hashlib vectors. Exercise every offset, including the last u64 slot.
        for (epoch, expected) in [
            (0_u64, [2, 4, 1, 8]),
            (1, [4, 2, 8, 1]),
            (2, [2, 1, 8, 4]),
            (42, [1, 4, 2, 8]),
            (0x0010_2030_4050_6070, [4, 2, 1, 8]),
            (u64::MAX / 32, [2, 4, 1, 8]),
        ] {
            for offset in 0..32 {
                let key = Strategy::for_vote_slot(epoch * 32 + offset) as u8;
                assert_eq!(key, expected[(offset / 8) as usize]);
            }
        }
        for epoch in 0..128 {
            let mut arms = [0, 8, 16, 24].map(|offset| {
                let first = epoch * 32 + offset;
                let arm = Strategy::for_vote_slot(first);
                assert!((first..first + 8).all(|slot| Strategy::for_vote_slot(slot) == arm));
                (arm.limit(), arm.hedge_budget(), arm.hedge_window_ms())
            });
            arms.sort_unstable();
            assert_eq!(
                arms,
                [(8, 32, 150), (8, 32, 250), (16, 32, 250), (16, 64, 250)]
            );
        }
    }

    #[test]
    fn unselected_covering_proof_never_activates_and_tracks_pre_header_requests() {
        let mut trace = requests();
        trace.acceleration = Some(Acceleration::new(Strategy::Hedged8Window150));
        trace.admitted_batch(1, &[1; PIECES], &[3; PIECES], true);
        let capture = trace.acceleration.as_mut().unwrap();
        let snapshot = Snapshot {
            remaining: 63,
            best_provider: 42,
        };
        capture.eligible(1, None, terminal(), snapshot);
        capture.end(&terminal(), End::Superseded);
        capture.activate(terminal(), snapshot);
        capture.end(&terminal(), End::Complete);
        let data = capture.data(&terminal()).unwrap();
        assert!(data.get("activated_at").is_none());
        assert_eq!(data["termination"], "superseded");
        assert_eq!(data["strategy"], "hedged");
        assert_eq!(data["max_outstanding_per_peer"], 8);
        assert_eq!(data["first_request_batch_size"][0], 1);
        assert_eq!(data["advertising_providers"][0], 3);
        assert_eq!(data["distinct_providers_used"], 0);
        assert_eq!(data["accelerated_requests"], "0x0000000000000000");
    }

    #[test]
    fn verified_header_can_narrow_but_never_add_duty_selection() {
        for (committee, ordinary, initially, verified, finally) in [
            (Some(3), true, Some("both"), 4, Some("ordinary")),
            (Some(3), false, Some("duty"), 4, None),
            (Some(4), true, Some("ordinary"), 3, Some("ordinary")),
            (None, false, Some("duty"), 3, Some("duty")),
        ] {
            let mut cohort = Cohort {
                ordinary,
                slot: 0,
                known_duties: Some(1 << 3),
                committee,
                duty_candidate: false,
            };
            cohort.duty_candidate = cohort.matches_creation_duty();
            assert_eq!(cohort.sample(), initially);
            cohort.verified_committee(verified);
            assert_eq!(cohort.sample(), finally);
        }
    }

    #[test]
    fn duty_lookup_contention_keeps_ordinary_selection() {
        let _guard = DUTIES.lock().unwrap();
        let cohort = Cohort::at_creation(42, true, || panic!("no duty lookup"));
        assert_eq!(cohort.sample(), Some("ordinary"));
        assert_eq!(cohort.known_duties, None);
        let outside = Cohort::at_creation(42, false, || panic!("no duty lookup"));
        assert_eq!(outside.sample(), None);
    }

    #[test]
    fn requester_preserves_zero_first_observation_and_native_attempt_identity() {
        let mut requests = requests();
        requests.advertised_at(1099, (0..PIECES).map(|index| index == 63));
        requests.advertised_at(1100, (0..PIECES).map(|index| index >= 62));
        assert_eq!(requests.first_available_us[63], 0);
        assert_eq!(requests.first_available_us[62], 1);
        assert_eq!(requests.first_available_us[61], NEVER);
        requests.admitted_at(500, 63, 2);
        // Repeated scans, and a late reply from another provider, can see the same deadline.
        requests.expired(63);
        requests.expired(63);
        // A subsequent admitted attempt starts a new deadline even after native cancellation.
        requests.admitted_at(1200, 63, 1);
        requests.admitted_at(2200, 63, 3);
        requests.expired(63);
        assert_eq!(requests.first_request_us[63], 0);
        assert_eq!(requests.providers_at_request[63], 2);
        assert_eq!(requests.retries[63], 2);
        assert_eq!(requests.timeouts[63], 2);
        assert!(requests.data("ordinary", &terminal()).is_some());
        assert_eq!(requests.providers_at_request[62], 0);
        assert_eq!(requests.timeouts[62], 0);
    }

    #[test]
    fn requester_drops_invalid_and_overflowed_vectors() {
        let mut overflow = requests();
        overflow.admitted_at(100, 0, usize::from(u16::MAX) + 1);
        assert!(overflow.data("ordinary", &terminal()).is_none());

        let mut overflow = requests();
        overflow.admitted_at(100, 0, 1);
        overflow.retries[0] = u16::MAX;
        overflow.admitted_at(100, 0, 1);
        assert!(overflow.data("ordinary", &terminal()).is_none());

        let mut overflow = requests();
        overflow.advertised_at(100 + 1_000 * u64::from(NEVER), std::iter::once(true));
        assert!(overflow.data("ordinary", &terminal()).is_none());

        let mut missed_admission = requests();
        missed_admission.expired(0);
        assert!(missed_admission.data("ordinary", &terminal()).is_none());
    }

    #[test]
    fn immutable_coverage_identifies_all_native_hooks() {
        for observed in [false, true] {
            let context = context(observed);
            for field in [
                "requests",
                "request_writes",
                "suppression_ready",
                "suppression",
                "service",
            ] {
                assert_eq!(
                    context[field]["coverage"],
                    if observed {
                        "observed"
                    } else {
                        "not_applicable"
                    }
                );
            }
        }
    }
}
