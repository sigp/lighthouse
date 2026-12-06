use super::{Family, Kind};
use crate::{Mode, Recorder};
use serde_json::{Value, json};
use std::{
    collections::{BTreeMap, btree_map::Entry},
    sync::{
        Arc, OnceLock,
        atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
    },
    time::Duration,
};
use tokio::sync::{Notify, mpsc};

pub const WINDOW_NS: u64 = 1_000_000_000;
pub const MAX_ROWS_PER_WINDOW: usize = 4_096;
pub(super) const MAX_PENDING_WINDOWS: usize = 4;
const QUEUE_CAPACITY: usize = 8_192;
const BATCH_ROWS: usize = 16;
const CLOCK_TOLERANCE_NS: u64 = 50_000_000;
const EVENT: &str = "eth.cl.traffic_object_bytes";

/// Fixed-size native identity. Keeping the exact topic avoids merging forks or DA subnets.
#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct Key {
    pub kind: Kind,
    topic: [u8; 96],
    id: [u8; 48],
    topic_len: u8,
    id_len: u8,
}

impl Key {
    pub fn new(kind: Kind, topic: &[u8], id: &[u8]) -> Option<Self> {
        if topic.is_empty() || id.is_empty() {
            return None;
        }
        let mut key = Self {
            kind,
            topic: [0; 96],
            id: [0; 48],
            topic_len: u8::try_from(topic.len()).ok()?,
            id_len: u8::try_from(id.len()).ok()?,
        };
        key.topic.get_mut(..topic.len())?.copy_from_slice(topic);
        key.id.get_mut(..id.len())?.copy_from_slice(id);
        Some(key)
    }

    fn fields(&self) -> Option<(&str, &[u8])> {
        Some((
            std::str::from_utf8(self.topic.get(..usize::from(self.topic_len))?).ok()?,
            self.id.get(..usize::from(self.id_len))?,
        ))
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Alias {
    pub rule: &'static str,
    pub commitment: [u8; 32],
    pub slot: u64,
    pub column_index: Option<u64>,
    pub provenance: &'static str,
    pub native_binding: bool,
}

impl Alias {
    fn value(self) -> Value {
        let mut value = json!({
            "rule": self.rule,
            "commitment": hex(&self.commitment),
            "slot": self.slot,
            "provenance": self.provenance,
            "evidence": if self.native_binding { "verified_native_binding" } else { "verified_typed_object" },
        });
        if let Some(index) = self.column_index {
            value["column_index"] = json!(index);
        }
        value
    }
}

#[derive(Debug)]
enum Sample {
    Bytes(Key, [u64; 3]),
    Alias(Key, Alias),
    Unresolved(u64),
}

struct Timed {
    mono: u64,
    sample: Sample,
}

#[derive(Default)]
struct Activity {
    active: AtomicUsize,
    loss_through: AtomicU64, // one-based maximum index, with conservative earlier-window censoring
    stopping: AtomicBool,
    cutoff: OnceLock<Start>,
    done: AtomicBool,
    wake: Notify,
    finished: Notify,
}

struct InFlight<'a>(&'a AtomicUsize);

impl Drop for InFlight<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

/// Bounded producer that never waits on the exporter or accumulator.
pub struct Capture {
    family: Family,
    sender: mpsc::Sender<Timed>,
    activity: Arc<Activity>,
    recorder: Arc<Recorder>,
    clock: Start,
}

#[derive(Clone, Copy)]
struct Start {
    mono: u64,
    wall: u64,
}

impl Start {
    fn index(self, mono: u64) -> u64 {
        mono.saturating_sub(self.mono)
            .saturating_add(self.wall % WINDOW_NS)
            / WINDOW_NS
    }

    // Monotonic source time of the nominal UTC boundary at the original clock mapping.
    fn mono_boundary(self, index: u64) -> u64 {
        self.mono
            .saturating_add(index.saturating_mul(WINDOW_NS))
            .saturating_sub(self.wall % WINDOW_NS)
    }
}

impl Capture {
    pub(super) fn start(family: Family, recorder: Arc<Recorder>) -> Arc<Self> {
        let (mono, wall) = recorder.source_times();
        let clock = Start { mono, wall };
        let (sender, receiver) = mpsc::channel(QUEUE_CAPACITY);
        let activity = Arc::new(Activity::default());
        let driver = Driver::new(family, clock);
        tokio::spawn(driver.run(receiver, activity.clone(), recorder.clone()));
        Arc::new(Self {
            family,
            sender,
            activity,
            recorder,
            clock,
        })
    }

    pub(super) fn family(&self) -> Family {
        self.family
    }

    pub fn bytes(&self, key: Key, bytes: [u64; 3]) {
        self.submit(Sample::Bytes(key, bytes));
    }

    pub fn unresolved(&self, bytes: u64) {
        self.submit(Sample::Unresolved(bytes));
    }

    /// Submit verified evidence even if the frame's accounting window already closed.
    pub fn alias(&self, key: Key, alias: Alias) {
        self.submit(Sample::Alias(key, alias));
    }

    fn submit(&self, sample: Sample) {
        // Register before assigning time. A drain that sees no active submitter after
        // a boundary can close that window after draining all previously queued items.
        self.activity.active.fetch_add(1, Ordering::SeqCst);
        let _active = InFlight(&self.activity.active);
        let mono = self.recorder.monotonic_ns();
        if self
            .activity
            .cutoff
            .get()
            .is_some_and(|cutoff| mono >= cutoff.mono)
        {
            return;
        }
        if self.sender.try_send(Timed { mono, sample }).is_err() {
            self.activity
                .loss_through
                .fetch_max(self.clock.index(mono).saturating_add(1), Ordering::SeqCst);
        }
    }

    pub(in crate::bandwidth) fn prepare_shutdown(&self) {
        // Freeze closure before sampling the cutoff. Writes during this short preparation
        // still carry their original time, so the worker can keep only the pre-cutoff ones.
        self.activity.stopping.store(true, Ordering::SeqCst);
    }

    pub(in crate::bandwidth) fn finish_admission(&self, mono: u64, wall: u64) {
        let _ = self.activity.cutoff.set(Start { mono, wall });
        self.activity.wake.notify_one();
    }

    pub(in crate::bandwidth) async fn wait_for_shutdown(&self) {
        if !self.activity.done.load(Ordering::Acquire) {
            self.activity.finished.notified().await;
        }
    }
}

#[derive(Default)]
struct Row {
    bytes: Option<[u64; 3]>,
    aliases: Vec<Alias>,
}

#[derive(Default)]
struct Window {
    rows: BTreeMap<Key, Row>,
    row_count: usize,
    start: u64,
    end: u64,
    unresolved: u64,
    lost: bool,
    uncertain_since: Option<u64>,
}

impl Window {
    fn add(&mut self, sample: Sample) {
        let (key, alias) = match sample {
            Sample::Bytes(key, bytes) => {
                if let Some(row) = self.row(key) {
                    let prior = row.bytes.unwrap_or_default();
                    if let Some(sum) = sum_bytes(prior, bytes) {
                        row.bytes = Some(sum);
                    } else {
                        self.lost = true;
                    }
                }
                return;
            }
            Sample::Alias(key, alias) => (key, alias),
            Sample::Unresolved(bytes) => {
                if let Some(total) = self
                    .unresolved
                    .checked_add(bytes)
                    .filter(|n| i64::try_from(*n).is_ok())
                {
                    self.unresolved = total;
                } else {
                    self.lost = true;
                }
                return;
            }
        };
        let spare = self.row_count < MAX_ROWS_PER_WINDOW;
        if let Some(row) = self.row(key)
            && !row.aliases.contains(&alias)
        {
            // One alias can share the keyed byte row. Further conflicting evidence gets
            // alias-only rows, subject to the same total row limit.
            if row.aliases.is_empty() {
                row.aliases.push(alias);
            } else if spare {
                row.aliases.push(alias);
                self.row_count = self.row_count.saturating_add(1);
            } else {
                self.lost = true;
            }
        }
    }

    fn row(&mut self, key: Key) -> Option<&mut Row> {
        match self.rows.entry(key) {
            Entry::Occupied(entry) => Some(entry.into_mut()),
            Entry::Vacant(entry) if self.row_count < MAX_ROWS_PER_WINDOW => {
                self.row_count = self.row_count.saturating_add(1);
                Some(entry.insert(Row::default()))
            }
            Entry::Vacant(_) => {
                self.lost = true;
                None
            }
        }
    }

    fn emit(self, recorder: &Recorder, family: Family, clock_lost: Option<u64>) {
        let mut clock_marker = self.uncertain_since.or(clock_lost);
        let bounds = json!({
            "protocol": family.name(),
            "direction": "transmit",
            "window_start_unix_ns": self.start.to_string(),
            "window_end_unix_ns": self.end.to_string()
        });
        let mut batches = 0usize;
        let mut batch = Vec::with_capacity(BATCH_ROWS);
        let mut rows_lost = self.lost;
        let mut export = |rows: &mut Vec<Value>| {
            let mut value = bounds.clone();
            value["batch"] = json!({"index": batches, "rows": rows});
            batches = batches.saturating_add(1);
            rows.clear();
            rows_lost |= !emit(recorder, value, self.start, self.end, &mut clock_marker);
        };
        let mut invalid_key = false;
        for (key, row) in self.rows {
            let Some((topic, id)) = key.fields() else {
                invalid_key = true;
                continue;
            };
            let mut aliases = row.aliases.into_iter();
            let mut value = json!({"kind": key.kind.name(), "topic": topic, "native_id": hex(id)});
            if let Some([data, control, framing]) = row.bytes {
                value["bytes"] = json!({
                    "data_bytes": data, "control_bytes": control, "framing_bytes": framing
                });
            }
            if let Some(alias) = aliases.next() {
                value["alias"] = alias.value();
            }
            if value.get("bytes").is_some() || value.get("alias").is_some() {
                batch.push(value);
                if batch.len() == BATCH_ROWS {
                    export(&mut batch);
                }
            }
            for alias in aliases {
                batch.push(json!({
                    "kind": key.kind.name(), "topic": topic, "native_id": hex(id), "alias": alias.value()
                }));
                if batch.len() == BATCH_ROWS {
                    export(&mut batch);
                }
            }
        }
        if !batch.is_empty() {
            export(&mut batch);
        }

        let at = recorder.point();
        let wall = at.unix_ns.parse::<u64>().unwrap_or_default();
        if wall < self.end && clock_marker.is_none() {
            clock_marker = Some(0);
        }
        let partial = rows_lost || invalid_key || self.unresolved > 0 || clock_marker.is_some();
        let mut seal = bounds;
        seal["seal"] = json!({
            "batch_count": batches,
            "status": if partial { "partial" } else { "complete" },
            "unresolved_bytes": self.unresolved
        });
        if !rows_lost && !invalid_key {
            seal["seal"]["capture_lost_bytes"] = json!(0);
        }
        emit_at(recorder, &at, seal, self.start, clock_marker);
    }
}

fn sum_bytes(prior: [u64; 3], delta: [u64; 3]) -> Option<[u64; 3]> {
    let [old_data, old_control, old_framing] = prior;
    let [data, control, framing] = delta;
    let data = old_data.checked_add(data)?;
    let control = old_control.checked_add(control)?;
    let framing = old_framing.checked_add(framing)?;
    let total = data.checked_add(control)?.checked_add(framing)?;
    (total > 0 && i64::try_from(total).is_ok()).then_some([data, control, framing])
}

fn emit(
    recorder: &Recorder,
    data: Value,
    start: u64,
    end: u64,
    clock_marker: &mut Option<u64>,
) -> bool {
    let at = recorder.point();
    if at.unix_ns.parse::<u64>().is_ok_and(|wall| wall < end) && clock_marker.is_none() {
        *clock_marker = Some(0);
    }
    emit_at(recorder, &at, data, start, *clock_marker)
}

fn emit_at(
    recorder: &Recorder,
    at: &crate::Point,
    mut data: Value,
    start: u64,
    clock_marker: Option<u64>,
) -> bool {
    if let Some(since) = clock_marker {
        let wall = at.unix_ns.parse::<u64>().unwrap_or_default();
        data["clock_uncertain_since_unix_ns"] = json!(since.min(start).min(wall).to_string());
    }
    recorder.emit(EVENT, at, Mode::Production, data)
}

fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write;
    let mut text = String::with_capacity(2usize.saturating_add(bytes.len().saturating_mul(2)));
    text.push_str("0x");
    for byte in bytes {
        let _ = write!(text, "{byte:02x}");
    }
    text
}

struct Driver {
    family: Family,
    start: Start,
    windows: BTreeMap<u64, Window>,
    next: u64,
    last_end: u64,
    wall_offset: i128,
    reanchor: bool,
    mark_resumed: Option<u64>,
    last_wall_sample: u64,
}

impl Driver {
    fn new(family: Family, start: Start) -> Self {
        let wall_offset = i128::from(start.wall) - i128::from(start.mono);
        Self {
            family,
            start,
            windows: BTreeMap::new(),
            next: 0,
            last_end: 0,
            wall_offset,
            reanchor: false,
            mark_resumed: None,
            last_wall_sample: start.wall,
        }
    }

    fn wall_start(&self, index: u64) -> Option<u64> {
        if index == 0 && self.last_end == 0 {
            return Some(self.start.wall.saturating_sub(self.start.wall % WINDOW_NS));
        }
        u64::try_from(i128::from(self.start.mono_boundary(index)) + self.wall_offset).ok()
    }

    fn observe_clock(&mut self, mono: u64, wall: u64) {
        let actual_offset = i128::from(wall) - i128::from(mono);
        if actual_offset.abs_diff(self.wall_offset) > u128::from(CLOCK_TOLERANCE_NS) {
            let since = self
                .last_wall_sample
                .saturating_sub(CLOCK_TOLERANCE_NS)
                .min(wall);
            for window in self.windows.values_mut() {
                window.uncertain_since =
                    Some(window.uncertain_since.map_or(since, |old| old.min(since)));
            }
            self.wall_offset = actual_offset;
            self.reanchor = true;
            self.mark_resumed = Some(self.mark_resumed.map_or(since, |old| old.min(since)));
        } else if self.reanchor {
            // A second consistent paired reading is required before opening new bounds.
            self.reanchor = false;
        }
        self.last_wall_sample = wall;
    }

    fn open_through(&mut self, current: u64) {
        if self.reanchor || current < self.next {
            return;
        }
        if current.saturating_sub(self.next) >= MAX_PENDING_WINDOWS as u64 {
            // Scheduler stall. Skip uncovered old intervals instead of manufacturing zeros.
            self.next = current.saturating_sub((MAX_PENDING_WINDOWS as u64).saturating_sub(1));
        }
        while self.next <= current && self.windows.len() < MAX_PENDING_WINDOWS {
            let index = self.next;
            self.next = self.next.saturating_add(1);
            let Some(start) = self
                .wall_start(index)
                .filter(|&start| start >= self.last_end)
            else {
                // A backward step overlaps bounds already assigned to older windows.
                continue;
            };
            let end = start.saturating_add(WINDOW_NS);
            self.last_end = end;
            self.windows.insert(
                index,
                Window {
                    start,
                    end,
                    lost: index == 0 && !self.start.wall.is_multiple_of(WINDOW_NS),
                    uncertain_since: self.mark_resumed.take(),
                    ..Window::default()
                },
            );
        }
    }

    fn drain(
        &mut self,
        receiver: &mut mpsc::Receiver<Timed>,
        activity: &Activity,
        cutoff: Option<Start>,
    ) {
        for _ in 0..QUEUE_CAPACITY {
            let Ok(Timed { mono, sample }) = receiver.try_recv() else {
                break;
            };
            if cutoff.is_some_and(|cutoff| mono >= cutoff.mono) {
                continue;
            }
            let index = self.start.index(mono);
            // A write at the new boundary may arrive while the tick is draining.
            if index >= self.next && cutoff.is_none() {
                self.open_through(index);
            }
            if let Some(window) = self.windows.get_mut(&index) {
                window.add(sample);
            } else if index >= self.next {
                activity
                    .loss_through
                    .fetch_max(index.saturating_add(1), Ordering::SeqCst);
            }
        }
    }

    fn close(
        &mut self,
        recorder: &Recorder,
        activity: &Activity,
        observation: Start,
        quiescent: bool,
        shutting_down: bool,
    ) {
        let Start { mono, wall } = observation;
        let current = self.start.index(mono);
        while let Some((&index, window)) = self.windows.first_key_value() {
            if !shutting_down
                && (index >= current
                    || (window.uncertain_since.is_none()
                        && mono
                            < self
                                .start
                                .mono_boundary(index.saturating_add(1))
                                .saturating_add(CLOCK_TOLERANCE_NS))
                    || (!quiescent && current.saturating_sub(index) < 3))
            {
                break;
            }
            if let Some((_, mut window)) = self.windows.pop_first() {
                if shutting_down && self.start.mono_boundary(index) >= mono {
                    continue;
                }
                let straddles_stop =
                    shutting_down && self.start.mono_boundary(index.saturating_add(1)) > mono;
                window.lost |= !quiescent
                    || straddles_stop
                    || index < activity.loss_through.load(Ordering::SeqCst);
                if straddles_stop && window.uncertain_since.is_none() {
                    if wall <= window.start {
                        continue;
                    }
                    // Only the observed part of an otherwise aligned shutdown tail has bounds.
                    window.end = window.end.min(wall);
                }
                window.emit(
                    recorder,
                    self.family,
                    self.mark_resumed.filter(|_| self.reanchor),
                );
            }
        }
    }

    fn turn(
        &mut self,
        receiver: &mut mpsc::Receiver<Timed>,
        activity: &Activity,
        recorder: &Recorder,
        arrival: Start,
    ) -> bool {
        // Sample before checking the stop gate. A live turn can only close at
        // an observation made before a concurrently requested cutoff.
        let cutoff = if activity.stopping.load(Ordering::SeqCst) {
            let Some(cutoff) = activity.cutoff.get() else {
                return false;
            };
            Some(*cutoff)
        } else {
            None
        };
        let observation = cutoff.unwrap_or(arrival);
        self.observe_clock(observation.mono, observation.wall);
        self.open_through(self.start.index(observation.mono));
        let quiescent = activity.active.load(Ordering::SeqCst) == 0;
        self.drain(receiver, activity, cutoff);
        self.close(recorder, activity, observation, quiescent, cutoff.is_some());
        cutoff.is_some() || receiver.is_closed()
    }

    async fn run(
        mut self,
        mut receiver: mpsc::Receiver<Timed>,
        activity: Arc<Activity>,
        recorder: Arc<Recorder>,
    ) {
        let mut timer = tokio::time::interval(Duration::from_millis(100));
        timer.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            tokio::select! {
                _ = timer.tick() => {}
                _ = activity.wake.notified() => {}
            }
            let (mono, wall) = recorder.source_times();
            if self.turn(&mut receiver, &activity, &recorder, Start { mono, wall }) {
                break;
            }
        }
        activity.done.store(true, Ordering::Release);
        activity.finished.notify_one();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(id: u64) -> Key {
        Key::new(
            Kind::Aggregate,
            b"/eth2/01020304/beacon_aggregate_and_proof/ssz_snappy",
            &id.to_le_bytes(),
        )
        .unwrap()
    }

    #[test]
    fn row_limit_preserves_existing_deltas_and_marks_overflow() {
        let mut window = Window::default();
        for id in 0..MAX_ROWS_PER_WINDOW as u64 {
            window.add(Sample::Bytes(key(id), [1, 0, 2]));
        }
        assert!(!window.lost);
        window.add(Sample::Bytes(key(MAX_ROWS_PER_WINDOW as u64), [10, 0, 5]));
        assert!(window.lost);
        window.add(Sample::Bytes(key(0), [0, 7, 0]));
        assert_eq!(window.rows.get(&key(0)).unwrap().bytes, Some([1, 7, 2]));
        assert_eq!(window.row_count, MAX_ROWS_PER_WINDOW);
    }

    #[test]
    fn conflicting_aliases_preserve_one_delta_and_distinct_evidence() {
        let mut window = Window::default();
        let key = key(1);
        let alias = Alias {
            rule: "test-signed-object",
            commitment: [1; 32],
            slot: 2,
            column_index: None,
            provenance: "test valid typed object",
            native_binding: false,
        };
        window.add(Sample::Alias(key.clone(), alias));
        window.add(Sample::Bytes(key.clone(), [(1 << 53) + 1, 0, 2]));
        window.add(Sample::Alias(key.clone(), alias));
        window.add(Sample::Alias(
            key.clone(),
            Alias {
                commitment: [2; 32],
                ..alias
            },
        ));
        let row = window.rows.get(&key).unwrap();
        assert_eq!(row.bytes, Some([(1 << 53) + 1, 0, 2]));
        assert_eq!(row.aliases.len(), 2);
        assert_eq!(window.row_count, 2);
        assert!(!window.lost);
        assert!(sum_bytes([i64::MAX as u64, 0, 0], [0, 0, 1]).is_none());
    }

    #[tokio::test]
    async fn delayed_shutdown_seals_at_admission_cutoff() {
        const WALL: u64 = 1_700_000_000 * WINDOW_NS;
        let (endpoint, sink, stop) = crate::tests::collector().await;
        let mut cfg = crate::tests::config(&endpoint);
        cfg.pq_enabled = false;
        cfg.bandwidth_context_data = Some(json!({}));
        let recorder = Recorder::start(cfg).unwrap();
        let (sender, mut receiver) = mpsc::channel(QUEUE_CAPACITY);
        let activity = Activity::default();
        let mut driver = Driver::new(
            Family::Gossipsub,
            Start {
                mono: 0,
                wall: WALL,
            },
        );
        let cutoff_mono = 1900 * 1_000_000;
        for mono in [100 * 1_000_000, 1500 * 1_000_000, 2000 * 1_000_000] {
            sender
                .try_send(Timed {
                    mono,
                    sample: Sample::Bytes(key(1), [7, 0, 1]),
                })
                .unwrap();
        }
        activity.stopping.store(true, Ordering::SeqCst);
        assert!(
            activity
                .cutoff
                .set(Start {
                    mono: cutoff_mono,
                    wall: WALL + cutoff_mono
                })
                .is_ok()
        );

        let wake_mono = 2100 * 1_000_000;
        assert!(driver.turn(
            &mut receiver,
            &activity,
            &recorder,
            Start {
                mono: wake_mono,
                wall: WALL + wake_mono
            }
        ));
        assert!(recorder.shutdown(Duration::from_secs(2)).await);
        let logs = crate::tests::collector_records(&sink);
        let bounds: Vec<_> = logs
            .iter()
            .filter(|record| record["data"].get("seal").is_some())
            .map(|record| {
                let data = &record["data"];
                (
                    data["window_start_unix_ns"]
                        .as_str()
                        .unwrap()
                        .parse::<u64>()
                        .unwrap(),
                    data["window_end_unix_ns"]
                        .as_str()
                        .unwrap()
                        .parse::<u64>()
                        .unwrap(),
                    data["seal"]["status"].as_str().unwrap(),
                )
            })
            .collect();
        assert_eq!(
            bounds,
            [
                (WALL, WALL + WINDOW_NS, "complete"),
                (WALL + WINDOW_NS, WALL + cutoff_mono, "partial"),
            ]
        );
        assert_eq!(
            logs.iter()
                .filter_map(|record| record["data"]["batch"]["rows"].as_array())
                .flatten()
                .map(|row| row["bytes"]["data_bytes"].as_u64().unwrap())
                .sum::<u64>(),
            14,
        );
        let _ = stop.send(());
    }

    #[test]
    fn backward_clock_step_preserves_open_bounds_and_skips_overlap() {
        let mut driver = Driver::new(
            Family::Gossipsub,
            Start {
                mono: WINDOW_NS,
                wall: 10 * WINDOW_NS,
            },
        );
        driver.open_through(1);
        driver.observe_clock(2 * WINDOW_NS, 8 * WINDOW_NS);
        assert_eq!(driver.windows.get(&1).unwrap().start, 11 * WINDOW_NS);
        assert_eq!(driver.windows.get(&1).unwrap().end, 12 * WINDOW_NS);
        assert!(driver.windows.get(&1).unwrap().uncertain_since.is_some());
        driver.open_through(2);
        assert!(!driver.windows.contains_key(&2));

        driver.observe_clock(3 * WINDOW_NS, 9 * WINDOW_NS);
        driver.open_through(2);
        assert!(!driver.windows.contains_key(&2));
        driver.open_through(5);
        let resumed = driver.windows.get(&5).unwrap();
        assert_eq!(resumed.start, 12 * WINDOW_NS);
        assert!(resumed.uncertain_since.unwrap() <= 8 * WINDOW_NS);
    }
}
