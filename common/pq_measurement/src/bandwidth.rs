//! Bounded gossip payload-copy accounting. The network task owns callback and timer invocation.
//! No exporter work or JSON allocation occurs under the numeric collector lock.
use crate::{
    MAX_COUNT, Mode, Point, Recorder,
    traffic::{self, BUCKET_NS, Direction, Topic, WINDOW_NS},
};
use serde_json::{Value, json};
use std::{
    collections::VecDeque,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
};

pub const SERIES: usize = 8;
const RETAIN: usize = 8;
pub const CATEGORIES: [&str; 6] = [
    "attestation",
    "aggregate",
    "beacon_block",
    "execution_payload_envelope",
    "data_availability",
    "other_cl_gossip",
];
#[derive(Clone, Copy, Default)]
struct Count {
    bytes: u64,
    units: u64,
    lost: bool,
}
impl Count {
    fn add(&mut self, bytes: u64) -> bool {
        match (self.bytes.checked_add(bytes), self.units.checked_add(1)) {
            (Some(b), Some(n)) => {
                self.bytes = b;
                self.units = n;
                false
            }
            _ => {
                self.lost = true;
                true
            }
        }
    }
    fn value(&self, enabled: bool) -> Value {
        if !enabled {
            json!({"missing":"not_applicable"})
        } else if self.lost {
            json!({"missing":"not_observed"})
        } else {
            json!({"payload_bytes":self.bytes.to_string(),"units":self.units.to_string()})
        }
    }
    fn legacy(&self) -> traffic::Counts {
        traffic::Counts {
            payload_bytes: self.bytes,
            message_copies: self.units,
            lost: self.lost || self.bytes > MAX_COUNT || self.units > MAX_COUNT,
        }
    }
}
#[derive(Clone)]
struct Batch {
    index: u64,
    series: [[[Count; 2]; 10]; SERIES],
    legacy: [[[Count; 2]; 10]; traffic::MAX_TOPICS],
}
impl Batch {
    fn new(index: u64) -> Self {
        Self {
            index,
            series: [[[Count::default(); 2]; 10]; SERIES],
            legacy: [[[Count::default(); 2]; 10]; traffic::MAX_TOPICS],
        }
    }
    fn lose(&mut self) {
        for entry in self
            .series
            .iter_mut()
            .flatten()
            .flatten()
            .chain(self.legacy.iter_mut().flatten().flatten())
        {
            entry.lost = true;
        }
    }
}
struct State {
    current: Batch,
    completed: VecDeque<Batch>,
}
impl State {
    fn advance(&mut self, target: u64) -> u64 {
        if target <= self.current.index {
            return 0;
        }
        let delta = target - self.current.index;
        let mut evicted = 0;
        if delta > RETAIN as u64 {
            evicted = self.completed.len() as u64 + delta - RETAIN as u64;
            self.completed.clear();
            // A stalled polling task cannot establish complete observation for catch-up windows.
            for i in target - RETAIN as u64..target {
                let mut b = Batch::new(i);
                b.lose();
                self.completed.push_back(b);
            }
            self.current = Batch::new(target);
        } else {
            for _ in 0..delta {
                let index = self.current.index + 1;
                let done = std::mem::replace(&mut self.current, Batch::new(index));
                if self.completed.len() == RETAIN {
                    self.completed.pop_front();
                    evicted += 1;
                }
                self.completed.push_back(done);
            }
        }
        evicted
    }
    fn lose(&mut self) {
        self.current.lose();
        for b in &mut self.completed {
            b.lose();
        }
    }
}

pub struct Collector {
    recorder: Arc<Recorder>,
    anchor: Point,
    origin: u64,
    wall: u64,
    enabled: [bool; SERIES],
    count: usize,
    topics: Vec<Topic>,
    context: Value,
    state: Mutex<State>,
    dirty: AtomicBool,
    stopped: AtomicBool,
}
impl Collector {
    pub fn new(
        recorder: Arc<Recorder>,
        topics: Vec<Topic>,
        partials: bool,
        envelope: bool,
        da: bool,
        exact_mirror: bool,
    ) -> Result<Arc<Self>, String> {
        let mut context = recorder
            .bandwidth_context_data
            .clone()
            .ok_or("bandwidth profile disabled")?;
        if topics.len() > traffic::MAX_TOPICS {
            return Err("bandwidth legacy topics exceed 32".into());
        }
        let anchor = recorder.point();
        let origin = anchor
            .mono_ns
            .parse()
            .map_err(|_| "invalid monotonic anchor")?;
        let wall = anchor.unix_ns.parse().map_err(|_| "invalid clock anchor")?;
        let enabled = [true, true, true, envelope, da, true, partials, partials];
        let count = if partials { 8 } else { 6 };
        let capability = |on, rx| {
            json!({"status":if on{"observed"}else{"not_applicable"},
            "hook":if !on {"path absent from configured forks"} else if rx {"gossipsub Behaviour HandlerEvent::Message before peer/subscription filters; decoded valid and invalid payloads"} else {"gossipsub Behaviour::send_message after successful per-peer try_push"},
            "dispatch_before_hook":if rx {"connection handler to Behaviour dispatch"}else{"none"}})
        };
        context["clock_anchor"] = json!(anchor);
        context["window_origin_mono_ns"] = json!(anchor.mono_ns);
        context["effective_from_mono_ns"] = json!(anchor.mono_ns);
        context["bucket_ns"] = json!(BUCKET_NS.to_string());
        context["window_ns"] = json!(WINDOW_NS.to_string());
        context["descriptors"]=json!(enabled.iter().copied().take(count).enumerate().map(|(id, on)|json!({"id":id,
            "category":CATEGORIES.get(id).copied().unwrap_or("data_availability"),"protocol":"gossipsub",
            "representation":match id {6=>"partial_body",7=>"partial_metadata",_=>"complete_payload"},
            "encoding":if id<6 {"snappy"}else{"opaque"},"rx":capability(on,true),"tx":capability(on,false)})).collect::<Vec<_>>());
        context["legacy_aggregate"] = if recorder.pq_enabled && !topics.is_empty() {
            json!({"mode":if exact_mirror {"mirror"}else{"not_comparable"},"topics":topics.iter().map(|t|t.name.clone()).collect::<Vec<_>>(),"pq_context_id":recorder.context_id(),"reason":if exact_mirror {"same capture, clock and loss state"}else{"legacy covers PQ aggregate topics only; bandwidth includes other configured forks"}})
        } else {
            json!({"mode":"disabled","topics":[],"reason":"no legacy aggregate traffic producer"})
        };
        let this = Arc::new(Self {
            recorder,
            anchor,
            origin,
            wall,
            enabled,
            count,
            topics,
            context,
            state: Mutex::new(State {
                current: Batch::new(0),
                completed: VecDeque::with_capacity(RETAIN),
            }),
            dirty: AtomicBool::new(false),
            stopped: AtomicBool::new(false),
        });
        this.emit_context();
        Ok(this)
    }
    fn boundary(&self, index: u64) -> Option<Point> {
        let n = index.checked_mul(WINDOW_NS)?;
        Some(Point {
            process_id: self.anchor.process_id.clone(),
            mono_ns: self.origin.checked_add(n)?.to_string(),
            unix_ns: self.wall.checked_add(n)?.to_string(),
        })
    }
    fn emit_context(&self) {
        self.recorder.emit(
            "eth.cl.traffic_context",
            &self.recorder.point(),
            Mode::Production,
            self.context.clone(),
        );
    }
    fn loss(&self) {
        self.dirty.store(true, Ordering::Release);
        self.recorder.record_summary_eviction("eth.cl.traffic");
        self.recorder
            .record_summary_evictions("pq.aggregate_traffic", self.topics.len() as u64);
    }
    /// The caller resolves configured topic grammar to a fixed descriptor without allocation.
    pub fn observe(&self, direction: Direction, series: usize, topic: &str, bytes: usize) {
        self.observe_at(
            direction,
            series,
            topic,
            bytes as u64,
            self.recorder.monotonic_ns(),
        );
    }
    pub fn observe_parts(
        &self,
        direction: Direction,
        topic: &str,
        body: Option<usize>,
        metadata: Option<usize>,
    ) {
        let now = self.recorder.monotonic_ns();
        if let Some(bytes) = body.filter(|n| *n > 0) {
            self.observe_at(direction, 6, topic, bytes as u64, now);
        }
        if let Some(bytes) = metadata {
            self.observe_at(direction, 7, topic, bytes as u64, now);
        }
    }
    fn observe_at(&self, direction: Direction, series: usize, topic: &str, bytes: u64, now: u64) {
        if self.stopped.load(Ordering::Relaxed)
            || series >= self.count
            || !self.enabled.get(series).copied().unwrap_or(false)
        {
            return;
        }
        let Some(elapsed) = now.checked_sub(self.origin) else {
            self.loss();
            return;
        };
        let Ok(mut state) = self.state.try_lock() else {
            self.loss();
            return;
        };
        let lost = state.advance(elapsed / WINDOW_NS);
        self.recorder
            .record_summary_evictions("eth.cl.traffic", lost);
        self.recorder.record_summary_evictions(
            "pq.aggregate_traffic",
            lost.saturating_mul(self.topics.len() as u64),
        );
        if self.dirty.swap(false, Ordering::AcqRel) {
            state.lose();
        }
        if elapsed / WINDOW_NS != state.current.index {
            state.lose();
            self.loss();
            return;
        }
        let dir = match direction {
            Direction::Rx => 0,
            Direction::Tx => 1,
        };
        let bucket = ((elapsed % WINDOW_NS) / BUCKET_NS) as usize;
        if let Some(entry) = state
            .current
            .series
            .get_mut(series)
            .and_then(|v| v.get_mut(bucket))
            .and_then(|v| v.get_mut(dir))
            && entry.add(bytes)
        {
            self.recorder.record_summary_eviction("eth.cl.traffic");
        }
        if series == 1
            && let Some(i) = self.topics.iter().position(|t| t.name == topic)
            && let Some(entry) = state
                .current
                .legacy
                .get_mut(i)
                .and_then(|v| v.get_mut(bucket))
                .and_then(|v| v.get_mut(dir))
        {
            let complete = !entry.lost && entry.bytes <= MAX_COUNT && entry.units <= MAX_COUNT;
            entry.add(bytes);
            if complete && (entry.lost || entry.bytes > MAX_COUNT || entry.units > MAX_COUNT) {
                self.recorder
                    .record_summary_eviction("pq.aggregate_traffic");
            }
        }
    }
    pub fn tick(&self) {
        if !self.stopped.load(Ordering::Relaxed) {
            self.flush_at(self.recorder.monotonic_ns());
        }
    }
    pub fn shutdown(&self) {
        if !self.stopped.swap(true, Ordering::AcqRel) {
            self.flush_at(self.recorder.monotonic_ns());
            self.recorder.record_summary_eviction("eth.cl.traffic");
            self.recorder
                .record_summary_evictions("pq.aggregate_traffic", self.topics.len() as u64);
        }
    }
    fn flush_at(&self, now: u64) {
        let Some(elapsed) = now.checked_sub(self.origin) else {
            self.loss();
            return;
        };
        let Ok(mut state) = self.state.try_lock() else {
            self.loss();
            return;
        };
        let lost = state.advance(elapsed / WINDOW_NS);
        self.recorder
            .record_summary_evictions("eth.cl.traffic", lost);
        self.recorder.record_summary_evictions(
            "pq.aggregate_traffic",
            lost.saturating_mul(self.topics.len() as u64),
        );
        if self.dirty.swap(false, Ordering::AcqRel) {
            state.lose();
        }
        let batches = state.completed.drain(..).collect::<Vec<_>>();
        drop(state);
        for b in batches {
            let (Some(start), Some(close)) = (
                self.boundary(b.index),
                self.boundary(b.index.saturating_add(1)),
            ) else {
                self.loss();
                continue;
            };
            if b.index > 0 && b.index % 60 == 0 {
                self.emit_context();
            }
            let series = b
                .series
                .iter()
                .zip(self.enabled)
                .take(self.count)
                .enumerate()
                .map(|(id, (buckets, enabled))| {
                    let buckets = buckets
                        .iter()
                        .map(|[rx, tx]| json!({"rx":rx.value(enabled),"tx":tx.value(enabled)}))
                        .collect::<Vec<_>>();
                    json!({"descriptor_id":id,"buckets":buckets})
                })
                .collect::<Vec<_>>();
            self.recorder.emit(
                "eth.cl.traffic",
                &close,
                Mode::Production,
                json!({"window_start":start,"bucket_ns":BUCKET_NS.to_string(),"series":series}),
            );
            for (topic, counts) in self.topics.iter().zip(&b.legacy) {
                let window = traffic::Window {
                    topic: topic.name.clone(),
                    start: start.clone(),
                    rx_scope: topic.rx_scope.clone(),
                    tx_scope: topic.tx_scope.clone(),
                    rx: (*counts).map(|[rx, _]| rx.legacy()),
                    tx: (*counts).map(|[_, tx]| tx.legacy()),
                };
                self.recorder.emit(
                    "pq.aggregate_traffic",
                    &close,
                    Mode::Production,
                    window.data(),
                );
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::traffic::{CopyBasis, Encoding, Scope};
    fn topic() -> Topic {
        Topic {
            name: "/eth2/01234567/beacon_aggregate_and_proof/ssz_snappy".into(),
            rx_scope: Scope {
                code_location: "test prefilter".into(),
                payload_encoding: Encoding::Compressed,
                copy_basis: CopyBasis::AllReceivedCopies,
            },
            tx_scope: Scope {
                code_location: "test accepted queue".into(),
                payload_encoding: Encoding::Compressed,
                copy_basis: CopyBasis::PerRecipient,
            },
        }
    }
    fn base() -> Value {
        let examples: Value =
            serde_json::from_str(include_str!("../tests/fixtures/examples.json")).unwrap();
        let pq = &examples[0]["data"];
        json!({"network":pq["network"],"genesis_validators_root":pq["genesis_root"],"genesis_time_unix_ns":pq["genesis_unix_ns"],"slot_duration_ns":pq["slot_ns"],"client_version":"test","network_library_revision":"e132621d","instrumentation_revision":"bandwidth0.7.0","deployment_ref":"unknown","subscription_config_ref":"unknown"})
    }

    #[test]
    fn exact_uint64_overflow_and_legacy_limits() {
        let mut c = Count::default();
        assert!(!c.add(u64::MAX));
        assert_eq!(c.value(true)["payload_bytes"], u64::MAX.to_string());
        assert!(c.legacy().lost);
        assert!(c.add(1));
        assert_eq!(c.value(true), json!({"missing":"not_observed"}));
        assert_eq!(c.value(false), json!({"missing":"not_applicable"}));
    }
    #[test]
    fn catchup_is_bounded_and_does_not_invent_observed_zeros() {
        let mut s = State {
            current: Batch::new(0),
            completed: VecDeque::new(),
        };
        assert_eq!(s.advance(10000), 9992);
        assert_eq!(s.completed.len(), RETAIN);
        assert!(s.completed.iter().all(|b| b.series[0][0][0].lost));
    }
    #[tokio::test]
    async fn bandwidth_sdk_capture_mirror_and_profile_isolation() {
        let (endpoint, sink, stop) = crate::tests::collector().await;
        let mut cfg = crate::tests::config(&endpoint);
        cfg.bandwidth_context_data = Some(base());
        let recorder = Recorder::start(cfg).unwrap();
        let t = topic();
        let c = Collector::new(recorder.clone(), vec![t.clone()], true, true, true, true).unwrap();
        let o = c.origin;
        c.observe_at(Direction::Rx, 1, &t.name, 42, o + BUCKET_NS - 1);
        c.observe_at(Direction::Rx, 1, &t.name, 43, o + BUCKET_NS);
        c.observe_at(Direction::Tx, 2, "block", 80, o + BUCKET_NS);
        c.observe_parts(Direction::Rx, "partial", Some(0), Some(0));
        c.observe_parts(Direction::Rx, "partial", Some(100), None);
        // Dropped callback invalidates both mirror and bandwidth, never partial totals.
        {
            let _guard = c.state.lock().unwrap();
            c.observe_at(Direction::Tx, 1, &t.name, 1, o + BUCKET_NS);
        }
        c.observe_at(Direction::Rx, 0, "attest", u64::MAX, o + 2 * BUCKET_NS);
        tokio::time::sleep(std::time::Duration::from_millis(1050)).await;
        c.tick();
        assert!(recorder.shutdown(std::time::Duration::from_secs(2)).await);
        let rows = crate::tests::collector_records(&sink);
        let ctx = rows
            .iter()
            .find(|r| r["event_name"] == "eth.cl.traffic_context")
            .unwrap();
        let row = rows
            .iter()
            .find(|r| r["event_name"] == "eth.cl.traffic")
            .unwrap();
        assert_eq!(row["context_id"], ctx["context_id"]);
        assert_eq!(ctx["data"]["legacy_aggregate"]["mode"], "mirror");
        let old = rows
            .iter()
            .find(|r| r["event_name"] == "pq.aggregate_traffic")
            .unwrap();
        assert_eq!(row["data"]["window_start"], old["data"]["window_start"]);
        assert_eq!(
            row["data"]["series"][1]["buckets"][0]["rx"]["missing"],
            "not_observed"
        );
        assert_eq!(old["data"]["buckets"][0]["rx"]["missing"], "not_observed");
        assert!(rows.iter().all(|r| r["event_name"] != "eth.cl.context"));
        if let Ok(path) = std::env::var("BANDWIDTH_CAPTURE") {
            std::fs::write(path, serde_json::to_vec_pretty(&rows).unwrap()).unwrap();
        }
        let _ = stop.send(());
    }
    #[tokio::test]
    async fn bandwidth_only_partial_metadata_and_no_implicit_other_profiles() {
        let (endpoint, sink, stop) = crate::tests::collector().await;
        let mut cfg = crate::tests::config(&endpoint);
        cfg.pq_enabled = false;
        cfg.bandwidth_context_data = Some(base());
        let recorder = Recorder::start(cfg).unwrap();
        let c = Collector::new(recorder.clone(), vec![], true, true, true, false).unwrap();
        c.observe_parts(Direction::Rx, "partial", Some(0), Some(0));
        c.observe_parts(Direction::Rx, "partial", Some(100), None);
        c.observe_parts(Direction::Tx, "partial", Some(200), Some(3));
        tokio::time::sleep(std::time::Duration::from_millis(1050)).await;
        c.tick();
        assert!(recorder.shutdown(std::time::Duration::from_secs(2)).await);
        let rows = crate::tests::collector_records(&sink);
        assert!(rows.iter().all(|r| {
            r["event_name"]
                .as_str()
                .unwrap()
                .starts_with("eth.cl.traffic")
        }));
        let data = &rows
            .iter()
            .find(|r| r["event_name"] == "eth.cl.traffic")
            .unwrap()["data"];
        let total = |id: usize, d: &str, key: &str| {
            data["series"][id]["buckets"]
                .as_array()
                .unwrap()
                .iter()
                .map(|b| b[d][key].as_str().unwrap().parse::<u64>().unwrap())
                .sum::<u64>()
        };
        assert_eq!(total(6, "rx", "payload_bytes"), 100);
        assert_eq!(total(6, "rx", "units"), 1);
        assert_eq!(total(7, "rx", "payload_bytes"), 0);
        assert_eq!(total(7, "rx", "units"), 1);
        assert_eq!(total(6, "tx", "payload_bytes"), 200);
        assert_eq!(total(7, "tx", "payload_bytes"), 3);
        assert!(
            recorder
                .snapshot()
                .families
                .iter()
                .all(|(_, c)| c.dropped == 0)
        );
        if let Ok(path) = std::env::var("BANDWIDTH_CAPTURE") {
            std::fs::write(
                format!("{path}.partial.json"),
                serde_json::to_vec_pretty(&rows).unwrap(),
            )
            .unwrap();
        }
        let _ = stop.send(());
    }

    #[tokio::test]
    async fn bandwidth_boundaries_idle_and_exact_mirror() {
        let (endpoint, sink, stop) = crate::tests::collector().await;
        let mut cfg = crate::tests::config(&endpoint);
        cfg.bandwidth_context_data = Some(base());
        let recorder = Recorder::start(cfg).unwrap();
        let t = topic();
        let c =
            Collector::new(recorder.clone(), vec![t.clone()], false, false, false, true).unwrap();
        c.observe_at(Direction::Rx, 1, &t.name, 42, c.origin + BUCKET_NS - 1);
        c.observe_at(Direction::Rx, 1, &t.name, 43, c.origin + BUCKET_NS);
        c.observe_at(Direction::Tx, 1, &t.name, 44, c.origin + WINDOW_NS);
        tokio::time::sleep(std::time::Duration::from_millis(2050)).await;
        c.tick();
        c.shutdown();
        assert!(recorder.shutdown(std::time::Duration::from_secs(2)).await);
        let rows = crate::tests::collector_records(&sink);
        let new = rows
            .iter()
            .filter(|r| r["event_name"] == "eth.cl.traffic")
            .collect::<Vec<_>>();
        let old = rows
            .iter()
            .filter(|r| r["event_name"] == "pq.aggregate_traffic")
            .collect::<Vec<_>>();
        assert_eq!(new.len(), 2);
        assert_eq!(old.len(), 2);
        for (n, o) in new.iter().zip(old) {
            for i in 0..10 {
                for d in ["rx", "tx"] {
                    assert_eq!(
                        n["data"]["series"][1]["buckets"][i][d]["payload_bytes"],
                        o["data"]["buckets"][i][d]["payload_bytes"].to_string()
                    );
                }
            }
        }
        assert_eq!(
            new[0]["data"]["series"][1]["buckets"][0]["rx"]["payload_bytes"],
            "42"
        );
        assert_eq!(
            new[0]["data"]["series"][1]["buckets"][1]["rx"]["payload_bytes"],
            "43"
        );
        assert_eq!(
            new[1]["data"]["series"][1]["buckets"][0]["tx"]["payload_bytes"],
            "44"
        );
        assert_eq!(
            new[0]["data"]["series"][3]["buckets"][0]["rx"]["missing"],
            "not_applicable"
        );
        if let Ok(path) = std::env::var("BANDWIDTH_CAPTURE") {
            std::fs::write(
                format!("{path}.mirror.json"),
                serde_json::to_vec_pretty(&rows).unwrap(),
            )
            .unwrap();
        }
        let _ = stop.send(());
    }
}
