//! Dedicated, bounded PQ measurements. This does not install a tracing subscriber or an
//! OpenTelemetry global provider. Hooks capture clocks before building their JSON body and use
//! `try_send`; collector connectivity never lies on the duty execution path.

pub mod bandwidth;
pub mod cl;
pub mod cl_votes;
pub mod client;
pub mod duty;
pub mod gossip;

/// The dependency scheduler's disposition of already validated work.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DeferralOutcome {
    Retained,
    Duplicate,
    Full,
    Closed,
}

pub mod handoff;
pub mod proof;
mod settings;
#[cfg(test)]
mod tests;
pub mod traffic;
mod transport;
pub mod waggle;
pub mod wap;
pub use settings::{ExportSettings, Protocol};

use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, LazyLock, OnceLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::sync::{Notify, mpsc};
use url::Url;

pub const SCHEMA_VERSION: &str = "eth.telemetry/0.6";
pub const MAX_COUNT: u64 = (1_u64 << 53) - 1;
pub const EVENT_NAMES: [&str; 20] = [
    "pq.context",
    "pq.aggregate_received",
    "pq.aggregate_receive_incomplete",
    "pq.aggregate_processed",
    "pq.aggregate_publication",
    "pq.validation_batch",
    "pq.operation_admitted",
    "pq.operation_completed",
    "pq.duty_scheduled",
    "pq.duty_completed",
    "pq.aggregate_traffic",
    "pq.wap_service",
    "eth.cl.context",
    "eth.cl.object_publication",
    "eth.cl.object_received",
    "eth.cl.object_processed",
    "eth.cl.object_stage",
    "eth.cl.traffic_context",
    "eth.cl.traffic_object_bytes",
    "eth.cl.attestation_subscription",
];

static GLOBAL: OnceLock<Arc<Recorder>> = OnceLock::new();
static GENERATED: LazyLock<metrics::Result<metrics::IntCounterVec>> = LazyLock::new(|| {
    metrics::try_create_int_counter_vec(
        "pq_measurement_generated_total",
        "Logical PQ records generated, excluding transport retries",
        &["event"],
    )
});
static DROPPED: LazyLock<metrics::Result<metrics::IntCounterVec>> = LazyLock::new(|| {
    metrics::try_create_int_counter_vec(
        "pq_measurement_dropped_total",
        "Logical PQ records terminally discarded locally or rejected by the collector",
        &["event"],
    )
});
static UNCONFIRMED: LazyLock<metrics::Result<metrics::IntCounterVec>> = LazyLock::new(|| {
    metrics::try_create_int_counter_vec(
        "pq_measurement_export_unconfirmed_total",
        "PQ records acknowledged without rejection, with durable delivery unconfirmed",
        &["event"],
    )
});
static EVICTED: LazyLock<metrics::Result<metrics::IntCounterVec>> = LazyLock::new(|| {
    metrics::try_create_int_counter_vec(
        "pq_measurement_summary_evictions_total",
        "PQ measurement correlation/summary observations lost",
        &["event"],
    )
});
static EXPORT_ERRORS: LazyLock<metrics::Result<metrics::IntCounter>> = LazyLock::new(|| {
    metrics::try_create_int_counter(
        "pq_measurement_export_errors_total",
        "PQ export requests failing or exceeding their timeout",
    )
});

static EXPORT_REJECTED: LazyLock<metrics::Result<metrics::IntCounterVec>> = LazyLock::new(|| {
    metrics::try_create_int_counter_vec(
        "pq_measurement_export_rejected_total",
        "PQ record submissions rejected in valid OTLP partial-success responses",
        &["event"],
    )
});
static EXPORT_WARNINGS: LazyLock<metrics::Result<metrics::IntCounter>> = LazyLock::new(|| {
    metrics::try_create_int_counter(
        "pq_measurement_export_warnings_total",
        "PQ export requests acknowledged with a warning and zero rejected records",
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

/// Paired wall/monotonic times. Ordinary events use actual readings; nominal traffic-window
/// boundaries use the observer's fixed paired anchor. Strings preserve nanoseconds in export.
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
    pub context_id: String,
    pub context_data: Value,
    pub pq_enabled: bool,
    pub wap_enabled: bool,
    pub cl_context_data: Option<Value>,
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
    pub fn from_env(
        default_service_name: &str,
        context_id: impl Into<String>,
        context_data: Value,
    ) -> Result<Self, String> {
        Self::from_settings(
            ExportSettings::from_env(default_service_name)?,
            context_id,
            context_data,
        )
    }
    pub fn validate_env(default_service_name: &str) -> Result<(), String> {
        ExportSettings::from_env(default_service_name).map(|_| ())
    }
    pub fn from_settings(
        settings: ExportSettings,
        context_id: impl Into<String>,
        context_data: Value,
    ) -> Result<Self, String> {
        let config = Self {
            endpoint: settings.endpoint.clone(),
            node_id: settings.node_id.clone(),
            service_name: settings.service_name.clone(),
            context_id: context_id.into(),
            context_data,
            pq_enabled: true,
            wap_enabled: false,
            cl_context_data: None,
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
        context_data: Value,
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
        Self::from_settings(settings, context_id, context_data)
    }
    fn validate(&self) -> Result<(), String> {
        settings::validate_url(&self.endpoint, self.settings.protocol)?;
        if self.node_id.is_empty()
            || self.service_name.is_empty()
            || self.context_id.is_empty()
            || !self.context_data.is_object()
            || (self.wap_enabled && !self.pq_enabled)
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

#[derive(Debug, Default)]
pub(crate) struct Health {
    families: [FamilyAtomic; EVENT_NAMES.len()],
    export_errors: AtomicU64,
    export_warnings: AtomicU64,
}

impl Health {
    fn initialize_metrics() {
        for name in EVENT_NAMES {
            let _ = metrics::get_int_counter(&GENERATED, &[name]);
            let _ = metrics::get_int_counter(&DROPPED, &[name]);
            let _ = metrics::get_int_counter(&UNCONFIRMED, &[name]);
            let _ = metrics::get_int_counter(&EXPORT_REJECTED, &[name]);
        }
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
        if let (Some(f), Some(name)) = (self.families.get(index), EVENT_NAMES.get(index)) {
            f.generated.fetch_add(1, Ordering::Relaxed);
            metrics::inc_counter_vec(&GENERATED, &[name]);
        }
    }
    pub(crate) fn dropped(&self, index: usize, count: u64) {
        if let (Some(f), Some(name)) = (self.families.get(index), EVENT_NAMES.get(index)) {
            f.dropped.fetch_add(count, Ordering::Relaxed);
            metrics::inc_counter_vec_by(&DROPPED, &[name], count);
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
    pq_enabled: bool,
    wap_enabled: bool,
    cl_context_id: Option<String>,
    cl_pending: Arc<AtomicUsize>,
    votes: Option<cl_votes::Capture>,
    vote_context_ids: [Option<String>; 2],
    bandwidth_context_data: Option<Value>,
    meter_provider: Option<opentelemetry_sdk::metrics::SdkMeterProvider>,
    protocol_metrics: Option<Arc<bandwidth::protocol::export::ProtocolMetrics>>,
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
    pub fn protocol_partition_enabled(&self) -> bool {
        self.protocol_metrics.is_some()
    }

    /// Requires an entered Tokio runtime; connection establishment remains asynchronous/lazy.
    pub fn start(config: Config) -> Result<Arc<Self>, String> {
        config.validate()?;
        tokio::runtime::Handle::try_current()
            .map_err(|_| "PQ measurement exporter requires a Tokio runtime")?;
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
            pq_enabled: config.pq_enabled,
            wap_enabled: config.wap_enabled,
            cl_context_id: config
                .cl_context_data
                .as_ref()
                .map(|_| format!("{}-cl", config.context_id)),
            cl_pending: Arc::new(AtomicUsize::new(0)),
            votes,
            vote_context_ids,
            bandwidth_context_data: config.bandwidth_context_data.clone(),
            meter_provider: meter_provider
                .as_ref()
                .map(|(provider, _)| provider.clone()),
            protocol_metrics: meter_provider.and_then(|(_, metrics)| metrics),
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
        if config.pq_enabled {
            contexts.push(recorder.record(
                "pq.context",
                recorder.next_seq.fetch_add(1, Ordering::Relaxed),
                &recorder.point(),
                Mode::Production,
                config.context_data.clone(),
            ));
        }
        if let Some(mut data) = config.cl_context_data.clone() {
            data["clock"]["source_process_id"] = serde_json::json!(recorder.process_id());
            let sequence = recorder.next_seq.fetch_add(1, Ordering::Relaxed);
            contexts.push(recorder.record(
                "eth.cl.context",
                sequence,
                &recorder.point(),
                Mode::Production,
                data,
            ));
        }
        for (profile, mut data) in vote_contexts {
            data["clock"]["source_process_id"] = serde_json::json!(recorder.process_id());
            let sequence = recorder.next_seq.fetch_add(1, Ordering::Relaxed);
            contexts.push(recorder.record_with_context(
                "eth.cl.context",
                sequence,
                &recorder.point(),
                Mode::Production,
                data,
                recorder.vote_context_ids[profile as usize].clone(),
            ));
        }
        if contexts
            .iter()
            .any(|context| !valid_body(&context.data, config.max_record_bytes))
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

    pub fn process_id(&self) -> &str {
        &self.process_id
    }
    pub fn node_id(&self) -> &str {
        &self.node_id
    }
    pub fn context_id(&self) -> &str {
        &self.context_id
    }

    pub fn point(&self) -> Point {
        let (mono, wall) = self.source_times();
        Point {
            process_id: self.process_id.clone(),
            unix_ns: wall.to_string(),
            mono_ns: mono.to_string(),
        }
    }

    fn source_times(&self) -> (u64, u64) {
        // Re-read UTC at every boundary so wall-clock steps remain observable.
        let wall = SystemTime::now();
        (self.monotonic_ns(), unix_ns(wall))
    }

    /// Process-relative monotonic timestamp without a wall-clock read or string allocation.
    /// Traffic callbacks use this to select buckets anchored by one paired `point()` reading.
    pub fn monotonic_ns(&self) -> u64 {
        duration_ns(self.origin.elapsed())
    }

    fn monotonic_at(&self, instant: Instant) -> Option<u64> {
        u64::try_from(instant.checked_duration_since(self.origin)?.as_nanos()).ok()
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
        if (event_name.starts_with("pq.") && !self.pq_enabled)
            || (event_name.starts_with("eth.cl.traffic") && self.bandwidth_context_data.is_none())
            || (event_name.starts_with("eth.cl.")
                && !event_name.starts_with("eth.cl.traffic")
                && self.cl_context_id.is_none())
        {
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
            .as_ref()
            .is_some_and(|context_id| {
                self.emit_with_context(
                    event_name,
                    at,
                    Mode::Production,
                    data,
                    Some(context_id.clone()),
                )
            })
    }

    fn emit_with_context(
        &self,
        event_name: &'static str,
        at: &Point,
        mode: Mode,
        mut data: Value,
        context_id: Option<String>,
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
        {
            self.health.dropped(index, 1);
            return false;
        }
        // Strip the dependent observation first. A complete request trace remains
        // useful even when the larger experiment record exceeds the export bound.
        let mut valid = self.valid_record_body(event_name, &data);
        if !valid
            && is_wap_request_record(event_name, &data)
            && data.get("wap_acceleration").is_some()
            && let Some(fields) = data.as_object_mut()
        {
            fields.remove("wap_acceleration");
            wap::loss("acceleration", "record_size");
            valid = self.valid_record_body(event_name, &data);
        }
        if !valid {
            let dropped_attachment = is_wap_request_record(event_name, &data)
                && data
                    .as_object_mut()
                    .and_then(|data| data.remove("wap_requests"))
                    .is_some();
            if dropped_attachment {
                wap::loss("requests", "record_size");
            }
            if !dropped_attachment || !self.valid_record_body(event_name, &data) {
                self.health.dropped(index, 1);
                return false;
            }
        }
        let arm = match data
            .get("wap_acceleration")
            .and_then(|a| a["strategy"].as_str())
        {
            Some("parallel") => Some(wap::Strategy::Parallel),
            Some("baseline") => Some(wap::Strategy::Baseline),
            _ => None,
        };
        let admitted = transport::emit(
            &self.logger,
            &self.record_with_context(event_name, sequence, at, mode, data, context_id),
        );
        if let Some(strategy) = arm {
            if admitted {
                strategy.count(if event_name == "pq.aggregate_received" {
                    "attached_complete"
                } else {
                    "attached_incomplete"
                });
            } else {
                wap::loss("acceleration", "export_admission");
            }
        }
        admitted
    }

    fn valid_record_body(&self, event_name: &str, data: &Value) -> bool {
        let object_record = event_name == "eth.cl.traffic_object_bytes";
        let expanded_context = event_name == "eth.cl.traffic_context"
            && (data.get("rpc_io").is_some() || data.get("protocol_io").is_some());
        if object_record
            || expanded_context
            || is_wap_request_record(event_name, data)
            || event_name == "pq.wap_service"
        {
            // The closed protocol/context maps, bounded object batches and fixed-length WAP
            // vectors contain many small nested values. Keep the serialized record limit.
            let integer_limit = if object_record {
                i64::MAX as u64
            } else {
                MAX_COUNT
            };
            valid_body_with_integer_limit(
                data,
                self.max_record_bytes.saturating_add(196_608),
                integer_limit,
            ) && serde_json::to_vec(data)
                .is_ok_and(|encoded| encoded.len() <= self.max_record_bytes)
        } else {
            valid_body(data, self.max_record_bytes)
        }
    }

    fn record(
        &self,
        event_name: &str,
        event_seq: u64,
        at: &Point,
        mode: Mode,
        data: Value,
    ) -> Record {
        self.record_with_context(event_name, event_seq, at, mode, data, None)
    }

    fn record_with_context(
        &self,
        event_name: &str,
        event_seq: u64,
        at: &Point,
        mode: Mode,
        data: Value,
        context_id: Option<String>,
    ) -> Record {
        Record {
            schema_version: SCHEMA_VERSION.into(),
            event_name: event_name.into(),
            node_id: self.node_id.clone(),
            service_name: self.service_name.clone(),
            process_id: self.process_id.clone(),
            event_seq,
            context_id: context_id.unwrap_or_else(|| {
                if event_name.starts_with("eth.cl.traffic") {
                    format!("{}-traffic", self.context_id)
                } else if event_name.starts_with("eth.cl.") {
                    self.cl_context_id.clone().unwrap_or_default()
                } else {
                    self.context_id.clone()
                }
            }),
            timestamp_unix_ns: at.unix_ns.clone(),
            mode,
            data,
        }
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
            metrics::inc_counter_vec_by(&EVICTED, &[family], count);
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
        let (votes, timeout) = if let Some(votes) = &self.votes {
            let started = Instant::now();
            let stopped = votes.shutdown(timeout).await;
            (stopped, timeout.saturating_sub(started.elapsed()))
        } else {
            (true, timeout)
        };
        let bandwidth = bandwidth::shutdown(self, timeout).await;
        let metrics = self.meter_provider.clone().map(|provider| {
            tokio::task::spawn_blocking(move || provider.shutdown_with_timeout(timeout).is_ok())
        });
        self.stopped.store(true, Ordering::Relaxed);
        self.stop.notify_one();
        let completed = self.finished.notified();
        tokio::pin!(completed);
        completed.as_mut().enable();
        let logs = self.done.load(Ordering::Acquire)
            || tokio::time::timeout(timeout, completed).await.is_ok();
        let metrics = match metrics {
            Some(task) => tokio::time::timeout(timeout, task)
                .await
                .is_ok_and(|result| result.unwrap_or(false)),
            None => true,
        };
        votes && bandwidth && logs && metrics
    }
}

pub fn install_global(recorder: Arc<Recorder>) -> Result<(), Arc<Recorder>> {
    GLOBAL.set(recorder)
}
pub fn global() -> Option<&'static Arc<Recorder>> {
    GLOBAL.get().filter(|recorder| recorder.pq_enabled)
}
pub fn cl_global() -> Option<&'static Arc<Recorder>> {
    GLOBAL
        .get()
        .filter(|recorder| recorder.cl_context_id.is_some())
}
pub fn point() -> Option<Point> {
    global().map(|r| r.point())
}
pub fn emit(event_name: &'static str, at: &Point, mode: Mode, data: Value) -> bool {
    global().is_some_and(|r| r.emit(event_name, at, mode, data))
}

pub(crate) fn unix_ns(time: SystemTime) -> u64 {
    time.duration_since(UNIX_EPOCH)
        .map(duration_ns)
        .unwrap_or_default()
}
fn duration_ns(duration: Duration) -> u64 {
    u64::try_from(duration.as_nanos()).unwrap_or(u64::MAX)
}

fn is_wap_request_record(event_name: &str, data: &Value) -> bool {
    matches!(
        event_name,
        "pq.aggregate_received" | "pq.aggregate_receive_incomplete"
    ) && data.get("wap_requests").is_some()
}

// Bounded traversal rejects null/floating point/nonrepresentable integer values rather than
// silently changing their type in protobuf. Charge for container/allocator overhead and worst
// case JSON escaping without serializing on a duty thread. This is deliberately conservative.
fn valid_body(value: &Value, budget: usize) -> bool {
    valid_body_with_integer_limit(value, budget, MAX_COUNT)
}

fn valid_body_with_integer_limit(value: &Value, budget: usize, max_integer: u64) -> bool {
    fn visit(value: &Value, remaining: &mut usize, depth: usize, max_integer: u64) -> bool {
        if depth > 32 || *remaining < 128 {
            return false;
        }
        *remaining = remaining.saturating_sub(128);
        match value {
            Value::Null => false,
            Value::Bool(_) => true,
            Value::Number(n) => n.as_i64().is_some_and(|v| v.unsigned_abs() <= max_integer),
            Value::String(s) => {
                let charge = s.len().saturating_mul(6);
                let fits = charge <= *remaining;
                *remaining = remaining.saturating_sub(charge);
                fits
            }
            Value::Array(values) => values
                .iter()
                .all(|v| visit(v, remaining, depth.saturating_add(1), max_integer)),
            Value::Object(values) => values.iter().all(|(k, v)| {
                let charge = k.len().saturating_mul(6).saturating_add(128);
                if charge > *remaining {
                    return false;
                }
                *remaining = remaining.saturating_sub(charge);
                visit(v, remaining, depth.saturating_add(1), max_integer)
            }),
        }
    }
    let mut remaining = budget;
    value.is_object() && visit(value, &mut remaining, 0, max_integer)
}

/// Recorder selected for the independent bandwidth profile.
pub fn bandwidth_global() -> Option<&'static Arc<Recorder>> {
    GLOBAL.get().filter(|r| r.bandwidth_context_data.is_some())
}
