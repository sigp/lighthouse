use super::{Family, Kind};
use crate::{Mode, Recorder};
use serde_json::{Value, json};
use std::{
    collections::{BTreeMap, btree_map::Entry},
    future::poll_fn,
    sync::{
        Arc, OnceLock,
        atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
    },
    task::Poll,
    time::Duration,
};
use tokio::sync::{Notify, mpsc};

pub const WINDOW_NS: u64 = 1_000_000_000;
pub const MAX_ROWS_PER_WINDOW: usize = 4_096;
pub(super) const MAX_PENDING_WINDOWS: usize = 4;
const QUEUE_CAPACITY: usize = 8_192;
const DRAIN_CHUNK: usize = 64;
const TICK: Duration = Duration::from_millis(100);
const STOP_DRAIN_NS: u64 = 250_000_000;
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
    loss_through: AtomicU64, // latest lost monotonic timestamp plus one
    stopping: AtomicBool,
    cutoff: OnceLock<ClockSample>,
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
}

#[derive(Clone, Copy)]
struct ClockSample {
    mono: u64,
    wall: u64,
}

impl ClockSample {
    fn offset(self) -> i128 {
        i128::from(self.wall) - i128::from(self.mono)
    }

    fn advance(self, duration: u64) -> Self {
        Self {
            mono: self.mono.saturating_add(duration),
            wall: self.wall.saturating_add(duration),
        }
    }
}

impl Capture {
    pub(super) fn start(family: Family, recorder: Arc<Recorder>) -> Arc<Self> {
        let (mono, wall) = recorder.source_times();
        let clock = ClockSample { mono, wall };
        let (sender, receiver) = mpsc::channel(QUEUE_CAPACITY);
        let activity = Arc::new(Activity::default());
        let driver = Driver::new(family, clock);
        tokio::spawn(driver.run(receiver, activity.clone(), recorder.clone()));
        Arc::new(Self {
            family,
            sender,
            activity,
            recorder,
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
        if self.activity.cutoff.get().is_some() {
            return;
        }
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
                .fetch_max(mono.saturating_add(1), Ordering::SeqCst);
        }
    }

    pub(in crate::bandwidth) fn prepare_shutdown(&self) -> bool {
        // Freeze closure before sampling the cutoff. Writes during this short preparation
        // still carry their original time, so the worker can keep only the pre-cutoff ones.
        !self.activity.stopping.swap(true, Ordering::SeqCst)
    }

    pub(in crate::bandwidth) fn finish_admission(&self, mono: u64, wall: u64) {
        let _ = self.activity.cutoff.set(ClockSample { mono, wall });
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
    mono_end: u64,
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

    async fn emit(self, recorder: &Recorder, family: Family) {
        let mut clock_marker = self.uncertain_since;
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
                    tokio::task::yield_now().await;
                }
            }
            for alias in aliases {
                batch.push(json!({
                    "kind": key.kind.name(), "topic": topic, "native_id": hex(id), "alias": alias.value()
                }));
                if batch.len() == BATCH_ROWS {
                    export(&mut batch);
                    tokio::task::yield_now().await;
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
    // The key and mono_end are the original monotonic bounds. Wall bounds survive a step.
    windows: BTreeMap<u64, Window>,
    next: Option<ClockSample>,
    last_end: ClockSample,
    reference: ClockSample,
    last_sample: ClockSample,
    mark_resumed: Option<u64>,
    settled_through: u64,
    pending: Option<Timed>,
    // Clock-step detection consumes the captured cutoff once even if shutdown needs more turns.
    observed_stop: bool,
}

impl Driver {
    fn new(family: Family, start: ClockSample) -> Self {
        let phase = start.wall % WINDOW_NS;
        let end = start.advance(WINDOW_NS.saturating_sub(phase));
        let windows = BTreeMap::from([(
            start.mono,
            Window {
                start: start.wall.saturating_sub(phase),
                end: end.wall,
                mono_end: end.mono,
                lost: phase != 0,
                ..Window::default()
            },
        )]);
        Self {
            family,
            windows,
            next: Some(end),
            last_end: end,
            reference: start,
            last_sample: start,
            mark_resumed: None,
            settled_through: start.mono,
            pending: None,
            observed_stop: false,
        }
    }

    fn observe_clock(&mut self, now: ClockSample) {
        if now.offset().abs_diff(self.reference.offset()) > u128::from(CLOCK_TOLERANCE_NS) {
            let since = self
                .last_sample
                .wall
                .saturating_sub(CLOCK_TOLERANCE_NS)
                .min(now.wall);
            if self.windows.is_empty() {
                self.mark_resumed = Some(self.mark_resumed.map_or(since, |old| old.min(since)));
            }
            for window in self.windows.values_mut() {
                window.uncertain_since =
                    Some(window.uncertain_since.map_or(since, |old| old.min(since)));
            }
            self.next = None;
            self.reference = now;
        } else if self.next.is_none()
            && now.mono.saturating_sub(self.reference.mono) >= CLOCK_TOLERANCE_NS
        {
            // Wait for a second consistent reading. Align to a future whole UTC second
            // that is disjoint in both clocks from every interval already assigned.
            let earliest_wall = now
                .wall
                .saturating_add(self.last_end.mono.saturating_sub(now.mono).max(1))
                .max(self.last_end.wall);
            let phase = earliest_wall % WINDOW_NS;
            let wall = if phase == 0 {
                earliest_wall
            } else {
                earliest_wall.saturating_add(WINDOW_NS.saturating_sub(phase))
            };
            self.next = Some(now.advance(wall.saturating_sub(now.wall)));
            self.reference = now;
        }
        self.last_sample = now;
    }

    fn open_through(&mut self, mono: u64) {
        let Some(mut next) = self.next else { return };
        if next.mono > mono {
            return;
        }
        let intervals = mono.saturating_sub(next.mono) / WINDOW_NS + 1;
        if intervals > MAX_PENDING_WINDOWS as u64 {
            // A long scheduler/collector pause leaves a gap. Bound catch-up before allocation.
            next = next.advance(
                intervals
                    .saturating_sub(MAX_PENDING_WINDOWS as u64)
                    .saturating_mul(WINDOW_NS),
            );
        }
        while next.mono <= mono && self.windows.len() < MAX_PENDING_WINDOWS {
            let end = next.advance(WINDOW_NS);
            self.windows.insert(
                next.mono,
                Window {
                    start: next.wall,
                    end: end.wall,
                    mono_end: end.mono,
                    uncertain_since: self.mark_resumed.take(),
                    ..Window::default()
                },
            );
            self.last_end = end;
            next = end;
        }
        self.next = Some(next);
    }

    async fn drain(
        &mut self,
        receiver: &mut mpsc::Receiver<Timed>,
        activity: &Activity,
        horizon: u64,
        stopped: bool,
    ) {
        // No producer registered before this observation may still be publishing if the
        // active count is zero. Queue occupancy then upper-bounds the prefix to settle.
        // Reservations by newer producers may delay a claim, but cannot advance it.
        let fence = (activity.active.load(Ordering::SeqCst) == 0).then(|| {
            receiver.max_capacity().saturating_sub(receiver.capacity())
                + usize::from(self.pending.is_some())
        });
        let mut consumed = 0usize;
        for _ in 0..=QUEUE_CAPACITY {
            let timed = if let Some(timed) = self.pending.take() {
                timed
            } else {
                // A reserved queue slot may still be unpublished. poll_recv yields
                // Pending across that hole; Tokio's try_recv parks the OS thread.
                let poll = poll_fn(|cx| Poll::Ready(receiver.poll_recv(cx))).await;
                let Poll::Ready(Some(timed)) = poll else {
                    break;
                };
                timed
            };
            if timed.mono >= horizon {
                if !stopped {
                    self.pending = Some(timed);
                    break;
                }
                // Including a producer that raced the cutoff publication.
            } else if let Some((_, window)) = self.windows.range_mut(..=timed.mono).next_back()
                && timed.mono < window.mono_end
            {
                window.add(timed.sample);
            } else if self.next.is_some_and(|next| timed.mono >= next.mono) {
                // Window allocation was capped. Preserve the sample until closure
                // frees space, or report a partial window at the drain deadline.
                self.pending = Some(timed);
                break;
            }
            // A clock/scheduler gap has no window or implied zero.
            consumed = consumed.saturating_add(1);
            if consumed.is_multiple_of(DRAIN_CHUNK) {
                tokio::task::yield_now().await;
            }
        }
        if fence.is_some_and(|fence| consumed >= fence) {
            self.settled_through = self.settled_through.max(horizon);
        }
    }

    async fn close(
        &mut self,
        recorder: &Recorder,
        activity: &Activity,
        horizon: ClockSample,
        stop_done: bool,
    ) {
        while let Some((&start, window)) = self.windows.first_key_value() {
            if !stop_done
                && (window.mono_end > horizon.mono
                    || (window.uncertain_since.is_none()
                        && horizon.mono < window.mono_end.saturating_add(CLOCK_TOLERANCE_NS))
                    || (self.settled_through < window.mono_end
                        && horizon.mono.saturating_sub(window.mono_end)
                            < (MAX_PENDING_WINDOWS as u64)
                                .saturating_sub(1)
                                .saturating_mul(WINDOW_NS)))
            {
                break;
            }
            if let Some((_, mut window)) = self.windows.pop_first() {
                if start >= horizon.mono {
                    continue;
                }
                let straddles_stop = stop_done
                    && (window.mono_end > horizon.mono
                        || (window.uncertain_since.is_none() && window.end > horizon.wall));
                window.lost |= self.settled_through < window.mono_end
                    || start < activity.loss_through.load(Ordering::SeqCst)
                    || straddles_stop;
                if straddles_stop && window.uncertain_since.is_none() {
                    let missing = window.mono_end.saturating_sub(horizon.mono);
                    window.end = window.end.saturating_sub(missing).min(horizon.wall);
                    if window.end <= window.start {
                        continue;
                    }
                }
                window.emit(recorder, self.family).await;
            }
        }
    }

    async fn turn(
        &mut self,
        receiver: &mut mpsc::Receiver<Timed>,
        activity: &Activity,
        recorder: &Recorder,
        arrival: ClockSample,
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
        let horizon = cutoff.unwrap_or(arrival);
        if !self.observed_stop {
            self.observe_clock(horizon);
            self.observed_stop = cutoff.is_some();
        }
        if let Some(open_through) = if cutoff.is_some() {
            horizon.mono.checked_sub(1)
        } else {
            Some(horizon.mono)
        } {
            self.open_through(open_through);
        }
        self.drain(receiver, activity, horizon.mono, cutoff.is_some())
            .await;
        let stop_done = cutoff.is_some()
            && (self.settled_through >= horizon.mono
                || arrival.mono.saturating_sub(horizon.mono) >= STOP_DRAIN_NS);
        self.close(recorder, activity, horizon, stop_done).await;
        stop_done || receiver.is_closed()
    }

    async fn run(
        mut self,
        mut receiver: mpsc::Receiver<Timed>,
        activity: Arc<Activity>,
        recorder: Arc<Recorder>,
    ) {
        let mut timer = tokio::time::interval(TICK);
        timer.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            tokio::select! {
                _ = timer.tick() => {}
                _ = activity.wake.notified() => {}
            }
            let (mono, wall) = recorder.source_times();
            if self
                .turn(
                    &mut receiver,
                    &activity,
                    &recorder,
                    ClockSample { mono, wall },
                )
                .await
            {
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

    const WALL: u64 = 1_700_000_000 * WINDOW_NS;
    const MS: u64 = 1_000_000;

    fn save_replay(sink: &crate::tests::Collector, case: &str) {
        if let Some(dir) = std::env::var_os("LIGHTHOUSE_OBJECT_REVIEW_CAPTURE_DIR") {
            let dir = std::path::Path::new(&dir).join(case);
            std::fs::create_dir_all(&dir).unwrap();
            for (index, request) in crate::tests::collector_protobuf(sink)
                .into_iter()
                .enumerate()
            {
                std::fs::write(dir.join(format!("{index}.pb")), request).unwrap();
            }
        }
    }

    fn elapsed(ms: u64, offset_ms: i64) -> ClockSample {
        ClockSample {
            mono: ms * MS,
            wall: (WALL + ms * MS)
                .checked_add_signed(offset_ms * MS as i64)
                .unwrap(),
        }
    }

    fn bounds(logs: &[Value]) -> Vec<(u64, u64, &str)> {
        logs.iter()
            .filter(|record| record["data"].get("seal").is_some())
            .map(|record| {
                let data = &record["data"];
                (
                    data["window_start_unix_ns"]
                        .as_str()
                        .unwrap()
                        .parse()
                        .unwrap(),
                    data["window_end_unix_ns"]
                        .as_str()
                        .unwrap()
                        .parse()
                        .unwrap(),
                    data["seal"]["status"].as_str().unwrap(),
                )
            })
            .collect()
    }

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
        let (endpoint, sink, stop) = crate::tests::collector().await;
        let mut cfg = crate::tests::config(&endpoint);
        cfg.pq_enabled = false;
        cfg.bandwidth_context_data = Some(json!({}));
        let recorder = Recorder::start(cfg).unwrap();
        let (sender, mut receiver) = mpsc::channel(QUEUE_CAPACITY);
        let activity = Activity::default();
        let mut driver = Driver::new(
            Family::Gossipsub,
            ClockSample {
                mono: 0,
                wall: WALL,
            },
        );
        let cutoff_mono = 1900 * MS;
        for mono in [100 * MS, 1500 * MS, 2000 * MS] {
            sender
                .try_send(Timed {
                    mono,
                    sample: Sample::Bytes(key(1), [7, 0, 1]),
                })
                .unwrap();
        }
        activity.active.fetch_add(1, Ordering::SeqCst);
        let in_flight = InFlight(&activity.active);
        let reserved = sender.try_reserve().unwrap();
        activity.stopping.store(true, Ordering::SeqCst);
        assert!(activity.cutoff.set(elapsed(1900, 0)).is_ok());

        // The first shutdown turn happens after the next boundary and before the
        // last pre-stop write is published. The late write belongs to the old interval.
        assert!(
            !driver
                .turn(&mut receiver, &activity, &recorder, elapsed(2100, 0))
                .await
        );
        assert_eq!(driver.windows.len(), 2);
        reserved.send(Timed {
            mono: 800 * MS,
            sample: Sample::Bytes(key(1), [4, 0, 1]),
        });
        drop(in_flight);
        assert!(
            driver
                .turn(&mut receiver, &activity, &recorder, elapsed(2125, 0))
                .await
        );
        assert!(recorder.shutdown(Duration::from_secs(2)).await);
        let logs = crate::tests::collector_records(&sink);
        assert_eq!(
            bounds(&logs),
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
            18,
        );
        save_replay(&sink, "shutdown");
        let _ = stop.send(());
    }

    #[tokio::test]
    async fn fractional_clock_steps_recover_whole_slot_boundaries() {
        for (step, first_resumed, case) in [(250, 3, "clock-forward"), (-250, 2, "clock-backward")]
        {
            let (endpoint, sink, stop) = crate::tests::collector().await;
            let mut cfg = crate::tests::config(&endpoint);
            cfg.pq_enabled = false;
            cfg.bandwidth_context_data = Some(json!({}));
            let recorder = Recorder::start(cfg).unwrap();
            let (sender, mut receiver) = mpsc::channel(QUEUE_CAPACITY);
            let activity = Activity::default();
            let mut driver = Driver::new(Family::Gossipsub, elapsed(0, 0));
            driver
                .turn(&mut receiver, &activity, &recorder, elapsed(1100, 0))
                .await;
            driver
                .turn(&mut receiver, &activity, &recorder, elapsed(1300, step))
                .await;
            assert!(driver.next.is_none());
            sender
                .try_send(Timed {
                    mono: 1450 * MS,
                    sample: Sample::Bytes(key(1), [3, 0, 0]),
                })
                .unwrap();
            driver
                .turn(&mut receiver, &activity, &recorder, elapsed(1400, step))
                .await;
            assert_eq!(driver.next.unwrap().wall, WALL + first_resumed * WINDOW_NS);
            assert_eq!(
                driver.next.unwrap().mono as i64,
                (first_resumed * WINDOW_NS) as i64 - step * MS as i64
            );

            let step_adjusted = |utc_ms: i64| elapsed((utc_ms - step) as u64, step);
            for utc_ms in [3200, 4200, 5200, 6200] {
                if utc_ms == 4200 {
                    sender
                        .try_send(Timed {
                            mono: step_adjusted(4000).mono,
                            sample: Sample::Bytes(key(1), [19, 0, 2]),
                        })
                        .unwrap();
                }
                driver
                    .turn(&mut receiver, &activity, &recorder, step_adjusted(utc_ms))
                    .await;
            }
            assert!(recorder.shutdown(Duration::from_secs(2)).await);
            let logs = crate::tests::collector_records(&sink);
            let emitted = bounds(&logs);
            assert_eq!(emitted[0], (WALL, WALL + WINDOW_NS, "complete"));
            assert_eq!(
                emitted[1],
                (WALL + WINDOW_NS, WALL + 2 * WINDOW_NS, "partial")
            );
            assert_eq!(emitted[2].0, WALL + first_resumed * WINDOW_NS);
            assert!(
                emitted
                    .iter()
                    .all(|(start, end, _)| start.is_multiple_of(WINDOW_NS)
                        && end.is_multiple_of(WINDOW_NS))
            );
            assert!(emitted.contains(&(WALL + 4 * WINDOW_NS, WALL + 5 * WINDOW_NS, "complete")));
            assert!(emitted.contains(&(WALL + 5 * WINDOW_NS, WALL + 6 * WINDOW_NS, "complete")));
            assert!(logs.iter().any(|record| {
                let data = &record["data"];
                data.get("clock_uncertain_since_unix_ns").is_some()
                    && data["batch"]["rows"][0]["bytes"]["data_bytes"] == 3
            }));
            assert!(logs.iter().all(|record| {
                let time = record["timestamp_unix_ns"]
                    .as_str()
                    .unwrap()
                    .parse::<u64>()
                    .unwrap();
                let end = record["data"]["window_end_unix_ns"]
                    .as_str()
                    .unwrap()
                    .parse::<u64>()
                    .unwrap();
                time >= end
                    || record["data"]
                        .get("clock_uncertain_since_unix_ns")
                        .is_some()
            }));
            save_replay(&sink, case);
            let _ = stop.send(());
        }
    }

    #[tokio::test]
    async fn paired_utc_cutoff_limits_a_tail_with_small_clock_drift() {
        let (endpoint, sink, stop) = crate::tests::collector().await;
        let mut cfg = crate::tests::config(&endpoint);
        cfg.pq_enabled = false;
        cfg.bandwidth_context_data = Some(json!({}));
        let recorder = Recorder::start(cfg).unwrap();
        let (_sender, mut receiver) = mpsc::channel(QUEUE_CAPACITY);
        let activity = Activity::default();
        let mut driver = Driver::new(Family::Gossipsub, elapsed(0, 0));

        // The monotonic boundary is behind us, but the source's paired UTC
        // reading is still 20 ms before the nominal second.
        activity.stopping.store(true, Ordering::SeqCst);
        assert!(activity.cutoff.set(elapsed(1010, -30)).is_ok());
        assert!(
            driver
                .turn(&mut receiver, &activity, &recorder, elapsed(1210, -30))
                .await
        );
        assert!(recorder.shutdown(Duration::from_secs(2)).await);
        assert_eq!(
            bounds(&crate::tests::collector_records(&sink)),
            [(WALL, WALL + 980 * MS, "partial")]
        );
        let _ = stop.send(());
    }

    #[tokio::test]
    async fn both_families_stop_before_waiting_for_either_worker() {
        let (endpoint, _sink, stop) = crate::tests::collector().await;
        let recorder = Recorder::start(crate::tests::config(&endpoint)).unwrap();
        let make = |family| {
            let (sender, receiver) = mpsc::channel(2);
            let activity = Arc::new(Activity::default());
            (
                Arc::new(Capture {
                    family,
                    sender,
                    activity,
                    recorder: recorder.clone(),
                }),
                receiver,
            )
        };
        let (mesh, mut mesh_events) = make(Family::Gossipsub);
        let (waggle, mut waggle_events) = make(Family::Waggle);
        mesh.bytes(key(1), [8, 0, 1]);
        waggle.bytes(key(2), [4, 0, 1]);

        // Both workers remain unstarted until after this call.
        crate::bandwidth::stop_object_admission(&[mesh.clone(), waggle.clone()], &recorder);
        let mesh_cut = *mesh.activity.cutoff.get().unwrap();
        let waggle_cut = *waggle.activity.cutoff.get().unwrap();
        assert_eq!(
            (mesh_cut.mono, mesh_cut.wall),
            (waggle_cut.mono, waggle_cut.wall)
        );
        for (capture, receiver) in [(mesh, &mut mesh_events), (waggle, &mut waggle_events)] {
            assert!(!capture.activity.done.load(Ordering::Acquire));
            capture.bytes(key(3), [8, 0, 1]);
            assert_eq!(receiver.len(), 1);
            assert!(receiver.recv().await.unwrap().mono < mesh_cut.mono);
        }
        assert!(recorder.shutdown(Duration::from_secs(2)).await);
        let _ = stop.send(());
    }

    #[tokio::test]
    async fn full_queue_with_inflight_publisher_yields_to_network_and_export() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let (endpoint, sink, stop) = crate::tests::collector().await;
        let mut cfg = crate::tests::config(&endpoint);
        cfg.bandwidth_context_data = Some(json!({}));
        let recorder = Recorder::start(cfg).unwrap();
        let (sender, mut receiver) = mpsc::channel(QUEUE_CAPACITY);
        let activity = Arc::new(Activity::default());
        let capture = Capture {
            family: Family::Gossipsub,
            sender: sender.clone(),
            activity: activity.clone(),
            recorder: recorder.clone(),
        };
        let mut driver = Driver::new(Family::Gossipsub, elapsed(0, 0));
        activity.active.fetch_add(1, Ordering::SeqCst);
        let in_flight = InFlight(&activity.active);
        let reservation = sender.try_reserve().unwrap();
        for _ in 1..QUEUE_CAPACITY {
            sender
                .try_send(Timed {
                    mono: 100 * MS,
                    sample: Sample::Bytes(key(1), [1, 0, 0]),
                })
                .unwrap();
        }
        assert_eq!(sender.capacity(), 0);
        capture.bytes(key(2), [7, 0, 1]);
        assert!(activity.loss_through.load(Ordering::SeqCst) > 0);

        let ready = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = ready.local_addr().unwrap();
        let network_progress = tokio::spawn(async move {
            let (mut stream, _) = ready.accept().await.unwrap();
            let mut byte = [0];
            stream.read_exact(&mut byte).await.unwrap();
            assert_eq!(byte, [42]);
        });
        let client = tokio::spawn(async move {
            tokio::net::TcpStream::connect(addr)
                .await
                .unwrap()
                .write_all(&[42])
                .await
                .unwrap();
        });
        assert!(recorder.emit(
            "pq.aggregate_received",
            &recorder.point(),
            Mode::Production,
            json!({"review_progress": true})
        ));
        driver
            .turn(&mut receiver, &activity, &recorder, elapsed(1100, 0))
            .await;

        tokio::time::timeout(Duration::from_secs(2), async {
            network_progress.await.unwrap();
            client.await.unwrap();
            while !crate::tests::collector_records(&sink)
                .iter()
                .any(|r| r["data"]["review_progress"] == true)
            {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .unwrap();
        assert!(bounds(&crate::tests::collector_records(&sink)).is_empty());
        reservation.send(Timed {
            mono: 100 * MS,
            sample: Sample::Bytes(key(1), [1, 0, 0]),
        });
        drop(in_flight);
        driver
            .turn(&mut receiver, &activity, &recorder, elapsed(1200, 0))
            .await;
        assert!(recorder.shutdown(Duration::from_secs(2)).await);
        let logs = crate::tests::collector_records(&sink);
        assert_eq!(bounds(&logs), [(WALL, WALL + WINDOW_NS, "partial")]);
        let seal = logs
            .iter()
            .find(|r| r["data"].get("seal").is_some())
            .unwrap();
        assert!(seal["data"]["seal"].get("capture_lost_bytes").is_none());
        let batch = logs
            .iter()
            .find(|r| r["data"].get("batch").is_some())
            .unwrap();
        assert_eq!(
            batch["data"]["batch"]["rows"][0]["bytes"]["data_bytes"],
            QUEUE_CAPACITY
        );
        save_replay(&sink, "queue");
        let _ = stop.send(());
    }
}
