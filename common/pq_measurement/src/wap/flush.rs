use super::{CachePoint, NEVER, PIECES, loss, offset_us, ordinary};
use crate::{Mode, global, gossip::AggregateMessage};
use serde_json::json;
use std::{
    fmt,
    future::Future,
    pin::Pin,
    sync::{
        Arc, LazyLock, OnceLock, Weak,
        atomic::{
            AtomicBool, AtomicU64, AtomicUsize,
            Ordering::{AcqRel, Relaxed, SeqCst},
        },
    },
    time::{Duration, Instant, SystemTime},
};
use tokio::sync::{Notify, oneshot};

const NO_STAMP: u64 = u64::MAX;
const SERVICE_CAPACITY: usize = 256;
const SERVICE_WINDOW: Duration = Duration::from_secs(2);
const SERVICE_EVENT: &str = "pq.wap_service";
static SERVICE_OBSERVATIONS: LazyLock<metrics::Result<metrics::IntCounterVec>> =
    LazyLock::new(|| {
        metrics::try_create_int_counter_vec(
            "pq_measurement_wap_service_observations_total",
            "Inbound WAP service observation selections and dispositions",
            &["outcome"],
        )
    });
static ACTIVE_SERVICES: AtomicUsize = AtomicUsize::new(0);

// Frames and deferred messages can outlive a closure. Their weak references keep
// only the Arc allocation alive, so the boxed capture state can be freed.
#[allow(
    clippy::redundant_allocation,
    reason = "weak frame references outlive the boxed capture"
)]
pub(super) type SharedCapture<T> = Arc<Box<T>>;

#[derive(Debug)]
pub(super) struct FrameStamps {
    flushes: [FlushStamp; PIECES],
    polling: AtomicUsize,
    invalid: AtomicBool,
}

impl Default for FrameStamps {
    fn default() -> Self {
        Self {
            flushes: [const {
                FlushStamp {
                    first_poll_started: AtomicU64::new(NO_STAMP),
                    first_flushed_at: AtomicU64::new(NO_STAMP),
                }
            }; PIECES],
            polling: AtomicUsize::new(0),
            invalid: AtomicBool::new(false),
        }
    }
}

#[derive(Debug)]
struct FlushStamp {
    first_poll_started: AtomicU64,
    first_flushed_at: AtomicU64,
}

/// Clock readings immediately before polling the sink and after its successful return.
pub struct FlushTimes {
    pub poll_started: Instant,
    pub flushed_at: Instant,
}

impl FrameStamps {
    fn flush(&self, bitmap: u64, times: FlushTimes) {
        let Some((poll_started, flushed_at)) = global().and_then(|recorder| {
            let poll_started = recorder.monotonic_at(times.poll_started)?;
            let flushed_at = recorder.monotonic_at(times.flushed_at)?;
            (poll_started <= flushed_at && flushed_at != NO_STAMP)
                .then_some((poll_started, flushed_at))
        }) else {
            self.invalid.store(true, Relaxed);
            return;
        };
        for index in indices(bitmap) {
            if let Some(stamp) = self.flushes.get(index) {
                stamp.first_poll_started.fetch_min(poll_started, Relaxed);
                stamp.first_flushed_at.fetch_min(flushed_at, Relaxed);
            }
        }
    }

    // The writer opens the fence before polling the sink and closes it only after
    // committing the result. A snapshot taken after the terminal reading either
    // sees prior results or detects a poll that could straddle that reading.
    // A poll starting after the fence read can only produce a later stamp.
    pub(super) fn offsets(
        &self,
        started: u64,
        terminal: u64,
        cutoff: u64,
    ) -> Result<[u32; PIECES], &'static str> {
        if self.polling.load(SeqCst) != 0 {
            return Err("flush_poll_in_flight");
        }
        self.capture_offsets(started, terminal, cutoff)
    }

    fn capture_offsets(
        &self,
        started: u64,
        terminal: u64,
        cutoff: u64,
    ) -> Result<[u32; PIECES], &'static str> {
        if self.invalid.load(Relaxed) {
            return Err("invalid_flush_clock");
        }
        let mut offsets = [NEVER; PIECES];
        let limit = terminal.min(cutoff);
        for (stamp, offset) in self.flushes.iter().zip(&mut offsets) {
            let at = stamp.first_flushed_at.load(Relaxed);
            if at != NO_STAMP && at <= limit {
                *offset = offset_us(started, at).ok_or("invalid_offset")?;
            } else {
                let begin = stamp.first_poll_started.load(Relaxed);
                if begin != NO_STAMP && begin <= limit {
                    // The sink may have completed before the close and been
                    // preempted before its timestamp was read. Do not infer a miss.
                    return Err("flush_straddled_closure");
                }
            }
        }
        Ok(offsets)
    }
}

pub(super) fn indices(mut bitmap: u64) -> impl Iterator<Item = usize> {
    std::iter::from_fn(move || {
        if bitmap == 0 {
            return None;
        }
        let index = bitmap.trailing_zeros() as usize;
        bitmap &= bitmap - 1;
        Some(index)
    })
}

pub struct RequestFrame {
    stamps: Weak<Box<FrameStamps>>,
    polling: Option<SharedCapture<FrameStamps>>,
    bitmap: u64,
}

impl RequestFrame {
    pub(super) fn new(stamps: &SharedCapture<FrameStamps>, bitmap: u64) -> Self {
        Self {
            stamps: Arc::downgrade(stamps),
            polling: None,
            bitmap,
        }
    }

    pub fn poll_started(&mut self) {
        self.polling = self.stamps.upgrade();
        if let Some(stamps) = &self.polling {
            stamps.polling.fetch_add(1, SeqCst);
        }
    }

    pub fn poll_finished(&mut self, flushed: Option<FlushTimes>) {
        if let Some(stamps) = self.polling.take() {
            if let Some(flushed) = flushed {
                stamps.flush(self.bitmap, flushed);
            }
            stamps.polling.fetch_sub(1, SeqCst);
        }
    }
}

impl Drop for RequestFrame {
    fn drop(&mut self) {
        self.poll_finished(None);
    }
}

#[derive(Debug)]
struct ServiceState {
    request: u64,
    settled: AtomicU64,
    terminal: OnceLock<CachePoint>,
    notify: Notify,
    stamps: FrameStamps,
}

impl ServiceState {
    fn settle(&self, bitmap: u64) {
        let previous = self.settled.fetch_or(bitmap, AcqRel);
        if previous != self.request
            && (previous | bitmap) == self.request
            && let Some(terminal) = CachePoint::now()
        {
            let _ = self.terminal.set(terminal);
            self.notify.notify_one();
        }
    }

    async fn terminal(&self) -> CachePoint {
        loop {
            if let Some(terminal) = self.terminal.get() {
                return *terminal;
            }
            self.notify.notified().await;
        }
    }
}

type SubscriptionEnd = Pin<Box<dyn Future<Output = Option<(Instant, SystemTime)>> + Send>>;

/// Native request guard. Transfers individual bits to the exact queued response,
/// and settles unserved bits when handling ends or a deferred message is discarded.
pub struct ProviderRequest {
    state: Weak<Box<ServiceState>>,
    unserved: u64,
    subscription_end: Option<oneshot::Sender<SubscriptionEnd>>,
}

impl fmt::Debug for ProviderRequest {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ProviderRequest")
            .field("unserved", &self.unserved)
            .finish_non_exhaustive()
    }
}

impl ProviderRequest {
    pub fn decoded(
        object_id: &[u8],
        bitmap: impl FnOnce() -> u64,
        message: impl FnOnce() -> AggregateMessage,
    ) -> Option<(Self, ServiceObservation)> {
        let recorder = global().filter(|recorder| recorder.wap_enabled)?;
        let received = CachePoint::capture(recorder);
        let bitmap = bitmap();
        if bitmap == 0 {
            return None;
        }
        metrics::inc_counter_vec(&SERVICE_OBSERVATIONS, &["candidate"]);
        if !ordinary(recorder, object_id) {
            return None;
        }
        metrics::inc_counter_vec(&SERVICE_OBSERVATIONS, &["selected"]);
        if ACTIVE_SERVICES
            .try_update(Relaxed, Relaxed, |active| {
                (active < SERVICE_CAPACITY).then(|| active + 1)
            })
            .is_err()
        {
            loss("service", "capacity");
            return None;
        }
        let state = Arc::new(Box::new(ServiceState {
            request: bitmap,
            settled: AtomicU64::new(0),
            terminal: OnceLock::new(),
            notify: Notify::new(),
            stamps: FrameStamps::default(),
        }));
        let (bind_subscription, subscription_end) = oneshot::channel();
        let request = Self {
            state: Arc::downgrade(&state),
            unserved: bitmap,
            subscription_end: Some(bind_subscription),
        };
        let observation = ServiceObservation {
            state,
            message: message(),
            received,
            subscription_end,
            open: true,
        };
        Some((request, observation))
    }

    /// Binds all responses to the exact native writer that can carry them.
    pub fn bind_subscription(
        &mut self,
        ended: impl Future<Output = Option<(Instant, SystemTime)>> + Send + 'static,
    ) {
        if let Some(bind) = self.subscription_end.take() {
            let _ = bind.send(Box::pin(ended));
        }
    }

    pub fn response(&mut self, index: usize) -> Option<ResponseFrame> {
        let bit = 1_u64.checked_shl(index.try_into().ok()?)?;
        if self.unserved & bit == 0 {
            return None;
        }
        self.unserved &= !bit;
        Some(ResponseFrame {
            state: self.state.clone(),
            polling: None,
            bit,
        })
    }
}

impl Drop for ProviderRequest {
    fn drop(&mut self) {
        if self.unserved != 0
            && let Some(state) = self.state.upgrade()
        {
            state.settle(self.unserved);
        }
    }
}

pub struct ResponseFrame {
    state: Weak<Box<ServiceState>>,
    polling: Option<SharedCapture<ServiceState>>,
    bit: u64,
}

impl ResponseFrame {
    pub fn poll_started(&mut self) {
        self.polling = self.state.upgrade();
        if let Some(state) = &self.polling {
            state.stamps.polling.fetch_add(1, SeqCst);
        }
    }

    pub fn poll_finished(&mut self, flushed: Option<FlushTimes>) {
        if let Some(state) = self.polling.take() {
            if let Some(flushed) = flushed {
                state.stamps.flush(self.bit, flushed);
                state.settle(self.bit);
                self.bit = 0;
            }
            state.stamps.polling.fetch_sub(1, SeqCst);
        }
    }
}

impl Drop for ResponseFrame {
    fn drop(&mut self) {
        self.poll_finished(None);
        if self.bit != 0
            && let Some(state) = self.state.upgrade()
        {
            state.settle(self.bit);
        }
    }
}

/// Bounded observation owned by the native topic task, separate from wire and queue state.
pub struct ServiceObservation {
    state: SharedCapture<ServiceState>,
    message: AggregateMessage,
    received: CachePoint,
    subscription_end: oneshot::Receiver<SubscriptionEnd>,
    open: bool,
}

impl ServiceObservation {
    pub async fn emit(mut self) {
        let Some(recorder) = global() else {
            return;
        };
        let deadline_ns = self
            .received
            .mono_ns
            .saturating_add(crate::duration_ns(SERVICE_WINDOW));
        let remaining = Duration::from_nanos(deadline_ns.saturating_sub(recorder.monotonic_ns()));
        let (terminal, outcome) = tokio::select! {
            biased;
            Some(closed) = async {
                let ended = (&mut self.subscription_end).await.ok()?;
                let (mono, wall) = ended.await?;
                let mono_ns = recorder.monotonic_at(mono)?;
                (mono_ns >= self.received.mono_ns).then(|| CachePoint {
                    mono_ns,
                    unix_ns: crate::unix_ns(wall),
                })
            } => {
                if let Some(settled) = self.state.terminal.get()
                    && settled.mono_ns <= closed.mono_ns
                {
                    (*settled, "settled")
                } else {
                    (closed, "subscription_closed")
                }
            },
            terminal = self.state.terminal() => (terminal, "settled"),
            _ = tokio::time::sleep(remaining) => {
                (CachePoint::capture(recorder), "deadline")
            }
        };
        self.open = false;
        let offsets = if outcome == "deadline" {
            self.state
                .stamps
                .offsets(self.received.mono_ns, terminal.mono_ns, deadline_ns)
        } else {
            // Final dispositions are published after the stamps. Subscriptions
            // also publish their close only after their final writer poll.
            self.state
                .stamps
                .capture_offsets(self.received.mono_ns, terminal.mono_ns, deadline_ns)
        };
        let offsets = match offsets {
            Ok(offsets) => offsets,
            Err(reason) => {
                loss("service", reason);
                return;
            }
        };
        metrics::inc_counter_vec(&SERVICE_OBSERVATIONS, &[outcome]);
        let terminal = terminal.point(recorder);
        let requested_indices = indices(self.state.request).collect::<Vec<_>>();
        let response_offsets_us = requested_indices
            .iter()
            .filter_map(|&index| offsets.get(index).copied())
            .collect::<Vec<_>>();
        recorder.emit(
            SERVICE_EVENT,
            &terminal,
            Mode::Production,
            json!({
                "message": self.message,
                "request_received": self.received.point(recorder),
                "requested_indices": requested_indices,
                "response_offsets_us": response_offsets_us,
                "terminal": terminal,
            }),
        );
    }
}

impl Drop for ServiceObservation {
    fn drop(&mut self) {
        ACTIVE_SERVICES.fetch_sub(1, Relaxed);
        if self.open {
            loss("service", "observation_dropped");
            if let Some(recorder) = global() {
                recorder.record_summary_eviction(SERVICE_EVENT);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn closure_fences_an_unresolved_poll_and_excludes_late_flushes() {
        let stamps = Arc::new(Box::new(FrameStamps::default()));
        let mut frame = RequestFrame::new(&stamps, (1 << 0) | (1 << 63));
        frame.poll_started();
        assert_eq!(
            stamps.offsets(100, 2500, u64::MAX),
            Err("flush_poll_in_flight")
        );
        frame.poll_finished(None);
        assert_eq!(
            stamps.offsets(100, 2500, u64::MAX).unwrap(),
            [NEVER; PIECES]
        );

        let stamp = |index: usize, began, ended| {
            let stamp = &stamps.flushes[index];
            stamp.first_poll_started.store(began, Relaxed);
            stamp.first_flushed_at.store(ended, Relaxed);
        };
        stamp(0, 1000, 1099);
        stamp(1, 1000, 1100);
        stamp(62, 2501, 2502);
        stamp(63, 2500, 2500);
        let offsets = stamps.offsets(100, 2500, u64::MAX).unwrap();
        assert_eq!(
            (offsets[0], offsets[1], offsets[62], offsets[63]),
            (0, 1, NEVER, 2)
        );
        let offsets = stamps.offsets(100, 2500, 2499).unwrap();
        assert_eq!(offsets[63], NEVER);

        // A successful poll can publish after a preemption straddling the
        // observation limit, with no callback still in flight at snapshot.
        stamp(62, 2499, 2501);
        assert_eq!(
            stamps.offsets(100, 2500, u64::MAX),
            Err("flush_straddled_closure")
        );
        assert_eq!(
            stamps.capture_offsets(100, 2700, 2500),
            Err("flush_straddled_closure")
        );
        stamp(62, 2501, 2502);
        stamp(0, 90, 99);
        assert_eq!(stamps.offsets(100, 2500, u64::MAX), Err("invalid_offset"));
        stamp(0, 100, 100 + 1000 * u64::from(NEVER));
        assert_eq!(
            stamps.offsets(100, u64::MAX, u64::MAX),
            Err("invalid_offset")
        );
    }
}
