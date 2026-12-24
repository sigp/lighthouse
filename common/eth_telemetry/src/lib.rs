//! Dedicated, bounded `eth.telemetry/0.6` measurement events for the `cl`, `orbit` and `bandwidth`
//! profiles. This does not install a tracing subscriber or an OpenTelemetry global provider.
//! Hooks capture clocks at their boundary and use `try_send`; collector connectivity never lies
//! on a consensus or networking path.

pub mod bandwidth;
pub mod cl;
pub mod cl_votes;
pub mod client;
pub mod orbit;
mod settings;
#[cfg(test)]
mod tests;
mod transport;
pub use settings::{ExportSettings, Protocol};

use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, LazyLock, OnceLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::sync::{Notify, mpsc};
use url::Url;

pub const SCHEMA_VERSION: &str = "eth.telemetry/0.6";
pub const MAX_COUNT: u64 = (1_u64 << 53) - 1;
pub const EVENT_NAMES: [&str; 12] = [
    "eth.cl.context",
    "eth.cl.object_publication",
    "eth.cl.object_received",
    "eth.cl.object_processed",
    "eth.cl.object_stage",
    "eth.cl.traffic_context",
    "eth.cl.attestation_subscription",
    "eth.orbit.context",
    "eth.orbit.duty_scheduled",
    "eth.orbit.duty_completed",
    "eth.orbit.proposal_attempt",
    "eth.orbit.block_verification",
];

static GLOBAL: OnceLock<Arc<Recorder>> = OnceLock::new();
static GENERATED: LazyLock<metrics::Result<metrics::IntCounterVec>> = LazyLock::new(|| {
    metrics::try_create_int_counter_vec(
        "pq_measurement_generated_total",
        "Logical measurement records generated, excluding transport retries",
        &["event"],
    )
});
static DROPPED: LazyLock<metrics::Result<metrics::IntCounterVec>> = LazyLock::new(|| {
    metrics::try_create_int_counter_vec(
        "pq_measurement_dropped_total",
        "Logical measurement records terminally discarded locally or rejected by the collector",
        &["event"],
    )
});
static UNCONFIRMED: LazyLock<metrics::Result<metrics::IntCounterVec>> = LazyLock::new(|| {
    metrics::try_create_int_counter_vec(
        "pq_measurement_export_unconfirmed_total",
        "Measurement records acknowledged without rejection, with durable delivery unconfirmed",
        &["event"],
    )
});
static EVICTED: LazyLock<metrics::Result<metrics::IntCounterVec>> = LazyLock::new(|| {
    metrics::try_create_int_counter_vec(
        "pq_measurement_summary_evictions_total",
        "Measurement correlation/summary observations lost",
        &["event"],
    )
});
static OBSERVATION_LOSSES: LazyLock<metrics::Result<metrics::IntCounterVec>> =
    LazyLock::new(|| {
        metrics::try_create_int_counter_vec(
            "pq_measurement_observation_losses_total",
            "Native observations lost before they could form a measurement record",
            &["event", "reason"],
        )
    });
static EXPORT_ERRORS: LazyLock<metrics::Result<metrics::IntCounter>> = LazyLock::new(|| {
    metrics::try_create_int_counter(
        "pq_measurement_export_errors_total",
        "Measurement export requests failing or exceeding their timeout",
    )
});

static EXPORT_REJECTED: LazyLock<metrics::Result<metrics::IntCounterVec>> = LazyLock::new(|| {
    metrics::try_create_int_counter_vec(
        "pq_measurement_export_rejected_total",
        "Measurement record submissions rejected in valid OTLP partial-success responses",
        &["event"],
    )
});
static EXPORT_WARNINGS: LazyLock<metrics::Result<metrics::IntCounter>> = LazyLock::new(|| {
    metrics::try_create_int_counter(
        "pq_measurement_export_warnings_total",
        "Measurement export requests acknowledged with a warning and zero rejected records",
    )
});

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Mode {
    Production,
    Experiment,
    Replay,
}

impl Mode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Production => "production",
            Self::Experiment => "experiment",
            Self::Replay => "replay",
        }
    }
}

/// Paired wall/monotonic times read together at a source boundary. Strings preserve nanoseconds
/// in export.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Point {
    pub process_id: String,
    pub unix_ns: String,
    pub mono_ns: String,
}

impl Point {
    /// No duration can be inferred between clocks from different process starts.
    pub fn elapsed_ns_since(&self, earlier: &Self) -> Option<u64> {
        if self.process_id != earlier.process_id {
            return None;
        }
        self.mono_ns
            .parse::<u64>()
            .ok()?
            .checked_sub(earlier.mono_ns.parse().ok()?)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Reference {
    pub process_id: String,
    pub id: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Record {
    pub schema_version: String,
    pub event_name: String,
    pub node_id: String,
    pub service_name: String,
    pub process_id: String,
    pub event_seq: u64,
    pub context_id: String,
    pub timestamp_unix_ns: String,
    pub mode: Mode,
    pub data: Value,
}

/// Validate a gRPC URL without opening a connection. HTTP endpoints use protocol-aware settings.
pub fn validate_endpoint(endpoint: &str) -> Result<Url, String> {
    settings::validate_url(endpoint, Protocol::Grpc)
}

#[derive(Debug, Clone)]
pub struct Config {
    pub endpoint: String,
    pub node_id: String,
    pub service_name: String,
    /// Prefix of the per-family context identifiers (`<id>-cl`, `<id>-traffic`).
    pub context_id: String,
    pub cl_context_data: Option<Value>,
    pub orbit_context_data: Option<Value>,
    pub vote_config: Option<cl_votes::Config>,
    pub bandwidth_context_data: Option<Value>,
    pub settings: ExportSettings,
    pub queue_capacity: usize,
    pub batch_size: usize,
    pub max_record_bytes: usize,
    pub export_timeout: Duration,
    pub flush_interval: Duration,
}
impl Config {
    pub fn from_settings(
        settings: ExportSettings,
        context_id: impl Into<String>,
    ) -> Result<Self, String> {
        let config = Self {
            endpoint: settings.endpoint.clone(),
            node_id: settings.node_id.clone(),
            service_name: settings.service_name.clone(),
            context_id: context_id.into(),
            cl_context_data: None,
            orbit_context_data: None,
            vote_config: None,
            bandwidth_context_data: None,
            export_timeout: settings.timeout,
            settings,
            queue_capacity: 2048,
            batch_size: 32,
            max_record_bytes: 65_536,
            flush_interval: Duration::from_secs(1),
        };
        config.validate()?;
        Ok(config)
    }
    /// Explicit gRPC configuration for embedders and tests, independent of the environment.
    pub fn new(
        endpoint: impl Into<String>,
        node_id: impl Into<String>,
        context_id: impl Into<String>,
    ) -> Result<Self, String> {
        let settings = ExportSettings {
            endpoint: endpoint.into(),
            protocol: Protocol::Grpc,
            node_id: node_id.into(),
            service_name: "lighthouse-test".into(),
            resources: Default::default(),
            headers: Default::default(),
            gzip: false,
            timeout: Duration::from_secs(2),
            certificate: None,
            client_certificate: None,
            client_key: None,
            ignored_instance_id: false,
        };
        Self::from_settings(settings, context_id)
    }
    fn validate(&self) -> Result<(), String> {
        settings::validate_url(&self.endpoint, self.settings.protocol)?;
        if self.node_id.is_empty()
            || self.service_name.is_empty()
            || self.context_id.is_empty()
            || self
                .cl_context_data
                .as_ref()
                .is_some_and(|data| !data.is_object())
            || self
                .bandwidth_context_data
                .as_ref()
                .is_some_and(|data| !data.is_object())
            || self
                .orbit_context_data
                .as_ref()
                .is_some_and(|data| !data.is_object())
            || self.queue_capacity == 0
            || self.queue_capacity > 65_536
            || self.batch_size == 0
            || self.batch_size > 256
            || self.max_record_bytes == 0
            || self.max_record_bytes > 1_048_576
            || self.export_timeout.is_zero()
            || self.flush_interval.is_zero()
        {
            return Err("invalid measurement identity or bounded exporter configuration".into());
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Default)]
pub struct FamilyCounters {
    pub generated: u64,
    pub dropped: u64,
    pub export_unconfirmed: u64,
    pub summary_evictions: u64,
    pub export_rejected: u64,
}

#[derive(Debug, Clone)]
pub struct Counters {
    pub families: Vec<(&'static str, FamilyCounters)>,
    pub export_errors: u64,
    pub export_warnings: u64,
    pub queue_depth: usize,
}

#[derive(Debug, Default)]
struct FamilyAtomic {
    generated: AtomicU64,
    dropped: AtomicU64,
    unconfirmed: AtomicU64,
    evicted: AtomicU64,
    rejected: AtomicU64,
}

struct ProducerCounters {
    generated: Option<metrics::IntCounter>,
    dropped: Option<metrics::IntCounter>,
    evicted: Option<metrics::IntCounter>,
}

static PRODUCER_COUNTERS: LazyLock<[ProducerCounters; EVENT_NAMES.len()]> = LazyLock::new(|| {
    EVENT_NAMES.map(|event| ProducerCounters {
        generated: metrics::get_int_counter(&GENERATED, &[event]),
        dropped: metrics::get_int_counter(&DROPPED, &[event]),
        evicted: metrics::get_int_counter(&EVICTED, &[event]),
    })
});

#[derive(Debug, Default)]
pub(crate) struct Health {
    families: [FamilyAtomic; EVENT_NAMES.len()],
    export_errors: AtomicU64,
    export_warnings: AtomicU64,
}

impl Health {
    fn initialize_metrics() {
        let _ = LazyLock::force(&PRODUCER_COUNTERS);
        for name in EVENT_NAMES {
            let _ = metrics::get_int_counter(&UNCONFIRMED, &[name]);
            let _ = metrics::get_int_counter(&EXPORT_REJECTED, &[name]);
        }
        let _ = metrics::get_int_counter(&OBSERVATION_LOSSES, &[orbit::PROPOSAL_ATTEMPT, "other"]);
        let _ = metrics::get_int_counter(&OBSERVATION_LOSSES, &[orbit::DUTY_SCHEDULED, "other"]);
        let _ = LazyLock::force(&EXPORT_ERRORS);
        let _ = LazyLock::force(&EXPORT_WARNINGS);
    }

    pub(crate) fn unconfirmed(&self, index: usize, count: u64) {
        if let (Some(f), Some(name)) = (self.families.get(index), EVENT_NAMES.get(index)) {
            f.unconfirmed.fetch_add(count, Ordering::Relaxed);
            metrics::inc_counter_vec_by(&UNCONFIRMED, &[name], count);
        }
    }
    fn generated(&self, index: usize) {
        if let (Some(family), Some(counters)) =
            (self.families.get(index), PRODUCER_COUNTERS.get(index))
        {
            family.generated.fetch_add(1, Ordering::Relaxed);
            if let Some(counter) = &counters.generated {
                counter.inc();
            }
        }
    }
    pub(crate) fn dropped(&self, index: usize, count: u64) {
        if let (Some(family), Some(counters)) =
            (self.families.get(index), PRODUCER_COUNTERS.get(index))
        {
            family.dropped.fetch_add(count, Ordering::Relaxed);
            if let Some(counter) = &counters.dropped {
                counter.inc_by(count);
            }
        }
    }
    pub(crate) fn export_error(&self) {
        self.export_errors.fetch_add(1, Ordering::Relaxed);
        metrics::inc_counter(&EXPORT_ERRORS);
    }
    pub(crate) fn export_rejected(&self, index: usize, count: u64) {
        if let (Some(family), Some(name)) = (self.families.get(index), EVENT_NAMES.get(index)) {
            family.rejected.fetch_add(count, Ordering::Relaxed);
            metrics::inc_counter_vec_by(&EXPORT_REJECTED, &[name], count);
        }
    }
    pub(crate) fn export_warning(&self) {
        self.export_warnings.fetch_add(1, Ordering::Relaxed);
        metrics::inc_counter(&EXPORT_WARNINGS);
    }
}

pub struct Recorder {
    process_id: String,
    node_id: String,
    service_name: String,
    context_id: String,
    cl_context_id: Option<String>,
    orbit_context_id: Option<String>,
    vote_context_ids: [Option<String>; 2],
    votes: Option<cl_votes::Capture>,
    cl_pending: Arc<AtomicU64>,
    bandwidth_context_data: Option<Value>,
    meter_provider: Option<opentelemetry_sdk::metrics::SdkMeterProvider>,
    origin: Instant,
    next_seq: AtomicU64,
    next_ref: AtomicU64,
    max_record_bytes: usize,
    sender: mpsc::Sender<transport::Entry>,
    _provider: opentelemetry_sdk::logs::SdkLoggerProvider,
    logger: opentelemetry_sdk::logs::SdkLogger,
    health: Arc<Health>,
    stopped: Arc<AtomicBool>,
    stop: Arc<Notify>,
    finished: Arc<Notify>,
    done: Arc<AtomicBool>,
}

impl Recorder {
    /// Requires an entered Tokio runtime; connection establishment remains asynchronous/lazy.
    pub fn start(config: Config) -> Result<Arc<Self>, String> {
        config.validate()?;
        tokio::runtime::Handle::try_current()
            .map_err(|_| "measurement exporter requires a Tokio runtime")?;
        let process_id = uuid::Uuid::new_v4().to_string();
        let resource = transport::resource(&config, &process_id);
        let client = transport::Exporter::new(&config, &resource)?;
        let meter_provider = config
            .bandwidth_context_data
            .as_ref()
            .map(|_| bandwidth::meter_provider(resource.clone()))
            .transpose()?;
        let (votes, vote_worker) = match config.vote_config.as_ref() {
            Some(vote_config) => {
                if !vote_config.profiles.validate()
                    || vote_config.slot_duration.is_zero()
                    || !(1..=256).contains(&vote_config.deployment_ref.len())
                {
                    return Err("invalid CL vote timing configuration".into());
                }
                let (capture, worker) = cl_votes::Capture::new(vote_config, config.queue_capacity);
                (Some(capture), Some(worker))
            }
            None => (None, None),
        };
        let vote_contexts: Vec<_> = config
            .vote_config
            .iter()
            .flat_map(cl_votes::Config::contexts)
            .collect();
        let mut vote_context_ids: [Option<String>; 2] = Default::default();
        for (profile, _) in &vote_contexts {
            vote_context_ids[*profile as usize] = Some(format!(
                "{}-{}",
                config.context_id,
                profile.context_suffix()
            ));
        }
        let (sender, receiver) = mpsc::channel(config.queue_capacity);
        let health = Arc::new(Health::default());
        let (provider, logger) = transport::provider(sender.clone(), health.clone(), resource);
        let recorder = Arc::new(Self {
            process_id,
            node_id: config.node_id.clone(),
            service_name: config.service_name.clone(),
            context_id: config.context_id.clone(),
            cl_context_id: config
                .cl_context_data
                .as_ref()
                .map(|_| format!("{}-cl", config.context_id)),
            orbit_context_id: config
                .orbit_context_data
                .as_ref()
                .map(|_| format!("{}-orbit", config.context_id)),
            bandwidth_context_data: config.bandwidth_context_data.clone(),
            vote_context_ids,
            votes,
            cl_pending: Arc::new(AtomicU64::new(0)),
            meter_provider,
            origin: Instant::now(),
            next_seq: AtomicU64::new(0),
            next_ref: AtomicU64::new(0),
            max_record_bytes: config.max_record_bytes,
            sender,
            health,
            _provider: provider,
            logger,
            stopped: Arc::new(AtomicBool::new(false)),
            stop: Arc::new(Notify::new()),
            finished: Arc::new(Notify::new()),
            done: Arc::new(AtomicBool::new(false)),
        });
        let mut contexts = Vec::new();
        for (name, data) in [
            ("eth.cl.context", config.cl_context_data.clone()),
            ("eth.orbit.context", config.orbit_context_data.clone()),
        ] {
            if let Some(mut data) = data {
                data["clock"]["source_process_id"] = serde_json::json!(recorder.process_id());
                let sequence = recorder.next_seq.fetch_add(1, Ordering::Relaxed);
                contexts.push(recorder.record(
                    name,
                    sequence,
                    &recorder.point(),
                    Mode::Production,
                    data,
                ));
            }
        }
        for (profile, mut data) in vote_contexts {
            data["clock"]["source_process_id"] = serde_json::json!(recorder.process_id());
            let sequence = recorder.next_seq.fetch_add(1, Ordering::Relaxed);
            let mut record = recorder.record(
                "eth.cl.context",
                sequence,
                &recorder.point(),
                Mode::Production,
                data,
            );
            record.context_id = recorder.vote_context_ids[profile as usize]
                .clone()
                .unwrap_or_default();
            contexts.push(record);
        }
        if contexts
            .iter()
            .any(|context| !valid_body(&context.data, CONTEXT_BUDGET))
        {
            return Err("measurement context exceeds bounded export limits".into());
        }
        Health::initialize_metrics();
        for context in &contexts {
            if let Some(index) = EVENT_NAMES
                .iter()
                .position(|name| *name == context.event_name)
            {
                recorder.health.generated(index);
            }
        }
        tokio::spawn(transport::run(
            client,
            config,
            receiver,
            contexts
                .iter()
                .map(|context| transport::context(&recorder.logger, context))
                .collect(),
            recorder.health.clone(),
            recorder.stop.clone(),
            recorder.finished.clone(),
            recorder.done.clone(),
        ));
        if let Some(worker) = vote_worker {
            tokio::spawn(worker.run(recorder.clone()));
        }
        Ok(recorder)
    }

    fn source_times(&self) -> (u64, u64) {
        let wall = SystemTime::now();
        (self.monotonic_ns(), unix_ns(wall))
    }

    pub fn process_id(&self) -> &str {
        &self.process_id
    }
    pub fn node_id(&self) -> &str {
        &self.node_id
    }
    pub fn context_id(&self) -> &str {
        &self.context_id
    }

    pub fn point_at(&self, wall: SystemTime, monotonic: Instant) -> Point {
        Point {
            process_id: self.process_id.clone(),
            unix_ns: unix_ns(wall).to_string(),
            mono_ns: duration_ns(monotonic.saturating_duration_since(self.origin)).to_string(),
        }
    }

    pub fn point(&self) -> Point {
        // Re-read UTC at every boundary so wall-clock steps remain observable.
        let wall = SystemTime::now();
        let mono = self.origin.elapsed();
        Point {
            process_id: self.process_id.clone(),
            unix_ns: unix_ns(wall).to_string(),
            mono_ns: duration_ns(mono).to_string(),
        }
    }

    /// Process-relative monotonic timestamp without a wall-clock read or string allocation.
    pub fn monotonic_ns(&self) -> u64 {
        duration_ns(self.origin.elapsed())
    }

    pub fn new_id(&self) -> String {
        match self
            .next_ref
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |n| n.checked_add(1))
        {
            Ok(n) => n.to_string(),
            // Never reuse a local ID even after exhausting the counter.
            Err(_) => uuid::Uuid::new_v4().to_string(),
        }
    }

    pub fn reference(&self) -> Reference {
        Reference {
            process_id: self.process_id.clone(),
            id: self.new_id(),
        }
    }

    /// Assign a logical record identity before attempting bounded admission. False means lost.
    pub fn emit(&self, event_name: &'static str, at: &Point, mode: Mode, data: Value) -> bool {
        let family = family_prefix(event_name);
        let enabled = match family {
            "eth.cl.traffic" => self.bandwidth_context_data.is_some(),
            "eth.orbit" => self.orbit_context_id.is_some(),
            _ => self.cl_context_id.is_some(),
        };
        if !enabled {
            return false;
        }
        self.emit_with_context(event_name, at, mode, data, None)
    }

    pub(crate) fn emit_vote(
        &self,
        profile: cl_votes::Profile,
        event_name: &'static str,
        at: &Point,
        data: Value,
    ) -> bool {
        self.vote_context_ids[profile as usize]
            .as_deref()
            .is_some_and(|context| {
                self.emit_with_context(event_name, at, Mode::Production, data, Some(context))
            })
    }

    fn emit_with_context(
        &self,
        event_name: &'static str,
        at: &Point,
        mode: Mode,
        data: Value,
        context: Option<&str>,
    ) -> bool {
        let Some(index) = EVENT_NAMES.iter().position(|n| *n == event_name) else {
            return false;
        };
        self.health.generated(index);
        let sequence = self
            .next_seq
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |n| {
                (n < MAX_COUNT).then(|| n.saturating_add(1))
            });
        let Ok(sequence) = sequence else {
            self.health.dropped(index, 1);
            return false;
        };
        if self.stopped.load(Ordering::Relaxed)
            || at.unix_ns.parse::<u64>().is_err()
            || at.process_id != self.process_id
            || !valid_body(
                &data,
                if family_prefix(event_name) == "eth.cl.traffic" {
                    CONTEXT_BUDGET
                } else {
                    self.max_record_bytes
                },
            )
        {
            self.health.dropped(index, 1);
            return false;
        }
        let mut record = self.record(event_name, sequence, at, mode, data);
        if let Some(context) = context {
            record.context_id = context.to_owned();
        }
        transport::emit(&self.logger, &record)
    }

    fn record(
        &self,
        event_name: &str,
        event_seq: u64,
        at: &Point,
        mode: Mode,
        data: Value,
    ) -> Record {
        Record {
            schema_version: SCHEMA_VERSION.into(),
            event_name: event_name.into(),
            node_id: self.node_id.clone(),
            service_name: self.service_name.clone(),
            process_id: self.process_id.clone(),
            event_seq,
            context_id: match family_prefix(event_name) {
                "eth.cl.traffic" => format!("{}-traffic", self.context_id),
                "eth.orbit" => self.orbit_context_id.clone().unwrap_or_default(),
                _ => self.cl_context_id.clone().unwrap_or_default(),
            },
            timestamp_unix_ns: at.unix_ns.clone(),
            mode,
            data,
        }
    }

    pub(crate) fn record_orbit_observation_loss(&self, family: &'static str) {
        metrics::inc_counter_vec(&OBSERVATION_LOSSES, &[family, "other"]);
    }

    pub fn record_summary_eviction(&self, family: &'static str) {
        self.record_summary_evictions(family, 1);
    }

    /// Account bounded-window catch-up losses without looping once per discarded window.
    pub fn record_summary_evictions(&self, family: &'static str, count: u64) {
        if count == 0 {
            return;
        }
        if let Some(index) = EVENT_NAMES.iter().position(|n| *n == family)
            && let Some(f) = self.health.families.get(index)
        {
            f.evicted.fetch_add(count, Ordering::Relaxed);
            if let Some(counter) = PRODUCER_COUNTERS
                .get(index)
                .and_then(|series| series.evicted.as_ref())
            {
                counter.inc_by(count);
            }
        }
    }

    pub fn snapshot(&self) -> Counters {
        Counters {
            families: EVENT_NAMES
                .iter()
                .zip(self.health.families.iter())
                .map(|(name, f)| {
                    (
                        *name,
                        FamilyCounters {
                            generated: f.generated.load(Ordering::Relaxed),
                            dropped: f.dropped.load(Ordering::Relaxed),
                            export_unconfirmed: f.unconfirmed.load(Ordering::Relaxed),
                            summary_evictions: f.evicted.load(Ordering::Relaxed),
                            export_rejected: f.rejected.load(Ordering::Relaxed),
                        },
                    )
                })
                .collect(),
            export_errors: self.health.export_errors.load(Ordering::Relaxed),
            export_warnings: self.health.export_warnings.load(Ordering::Relaxed),
            queue_depth: self
                .sender
                .max_capacity()
                .saturating_sub(self.sender.capacity()),
        }
    }

    /// Stop accepting records and drain already admitted records. The caller chooses its own
    /// shutdown deadline; exporter failure never prevents process shutdown.
    pub async fn shutdown(&self, timeout: Duration) -> bool {
        let started = Instant::now();
        let votes = if let Some(capture) = &self.votes {
            capture.shutdown(timeout.min(Duration::from_secs(1))).await
        } else {
            true
        };
        let remaining = timeout.saturating_sub(started.elapsed());
        let metrics = self.meter_provider.clone().map(|provider| {
            tokio::task::spawn_blocking(move || provider.shutdown_with_timeout(remaining).is_ok())
        });
        self.stopped.store(true, Ordering::Relaxed);
        self.stop.notify_one();
        let completed = self.finished.notified();
        tokio::pin!(completed);
        completed.as_mut().enable();
        let logs = self.done.load(Ordering::Acquire)
            || tokio::time::timeout(remaining, completed).await.is_ok();
        let metrics = match metrics {
            Some(task) => tokio::time::timeout(timeout.saturating_sub(started.elapsed()), task)
                .await
                .is_ok_and(|result| result.unwrap_or(false)),
            None => true,
        };
        votes && logs && metrics
    }
}

/// Conservative-charge budget of the once-per-process context record. The schema permits two
/// coverage entries of eight 2048-byte hook descriptions; the charge is six times the raw bytes.
pub(crate) const CONTEXT_BUDGET: usize = 262_144;

pub fn install_global(recorder: Arc<Recorder>) -> Result<(), Arc<Recorder>> {
    GLOBAL.set(recorder)
}
pub fn cl_global() -> Option<&'static Arc<Recorder>> {
    GLOBAL
        .get()
        .filter(|recorder| recorder.cl_context_id.is_some())
}
pub fn orbit_global() -> Option<&'static Arc<Recorder>> {
    GLOBAL
        .get()
        .filter(|recorder| recorder.orbit_context_id.is_some())
}

pub(crate) fn family_prefix(event_name: &str) -> &'static str {
    if event_name.starts_with("eth.orbit.") {
        "eth.orbit"
    } else if event_name.starts_with("eth.cl.traffic_") {
        "eth.cl.traffic"
    } else {
        "eth.cl"
    }
}

/// The installed recorder, whichever profiles it serves. Used for shutdown.
pub fn installed() -> Option<&'static Arc<Recorder>> {
    GLOBAL.get()
}

pub(crate) fn unix_ns(time: SystemTime) -> u64 {
    time.duration_since(UNIX_EPOCH)
        .map(duration_ns)
        .unwrap_or_default()
}
fn duration_ns(duration: Duration) -> u64 {
    u64::try_from(duration.as_nanos()).unwrap_or(u64::MAX)
}

// Bounded traversal rejects null/floating point/nonrepresentable integer values rather than
// silently changing their type in protobuf. Charge for container/allocator overhead and worst
// case JSON escaping without serializing on a duty thread. This is deliberately conservative.
fn valid_body(value: &Value, budget: usize) -> bool {
    fn visit(value: &Value, remaining: &mut usize, depth: usize) -> bool {
        if depth > 32 || *remaining < 128 {
            return false;
        }
        *remaining = remaining.saturating_sub(128);
        match value {
            Value::Null => false,
            Value::Bool(_) => true,
            Value::Number(n) => n.as_i64().is_some_and(|v| v.unsigned_abs() <= MAX_COUNT),
            Value::String(s) => {
                let charge = s.len().saturating_mul(6);
                let fits = charge <= *remaining;
                *remaining = remaining.saturating_sub(charge);
                fits
            }
            Value::Array(values) => values
                .iter()
                .all(|v| visit(v, remaining, depth.saturating_add(1))),
            Value::Object(values) => values.iter().all(|(k, v)| {
                let charge = k.len().saturating_mul(6).saturating_add(128);
                if charge > *remaining {
                    return false;
                }
                *remaining = remaining.saturating_sub(charge);
                visit(v, remaining, depth.saturating_add(1))
            }),
        }
    }
    let mut remaining = budget;
    value.is_object() && visit(value, &mut remaining, 0)
}

/// Recorder selected for the independent bandwidth profile.
pub fn bandwidth_global() -> Option<&'static Arc<Recorder>> {
    GLOBAL.get().filter(|r| r.bandwidth_context_data.is_some())
}
