//! SDK Logs provider and bounded per-family admission and delivery accounting.
mod otlp;

use crate::{Config, EVENT_NAMES, Health, Record};
use opentelemetry::{
    Context, InstrumentationScope, Key, KeyValue,
    logs::{AnyValue, LogRecord as _, Logger, LoggerProvider, Severity},
};
use opentelemetry_sdk::{
    Resource,
    error::OTelSdkResult,
    logs::{LogProcessor, SdkLogRecord, SdkLogger, SdkLoggerProvider},
};
pub(crate) use otlp::Exporter;
use otlp::{ExportError, Outcome};
use serde_json::Value;
use std::{
    cell::Cell,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use tokio::sync::{Notify, mpsc};

pub(crate) type Entry = (SdkLogRecord, InstrumentationScope);

thread_local! { static ADMITTED: Cell<Option<bool>> = const { Cell::new(None) }; }
#[derive(Debug)]
struct Processor {
    sender: mpsc::Sender<Entry>,
    health: Arc<Health>,
}
impl LogProcessor for Processor {
    fn emit(&self, record: &mut SdkLogRecord, scope: &InstrumentationScope) {
        let Some(index) = record
            .event_name()
            .and_then(|name| EVENT_NAMES.iter().position(|n| *n == name))
        else {
            return;
        };
        let admitted = self
            .sender
            .try_send((record.clone(), scope.clone()))
            .is_ok();
        if !admitted {
            self.health.dropped(index, 1)
        }
        ADMITTED.with(|result| result.set(Some(admitted)));
    }
    fn force_flush(&self) -> OTelSdkResult {
        Ok(())
    }
    fn shutdown_with_timeout(&self, _timeout: Duration) -> OTelSdkResult {
        Ok(())
    }
}
pub(crate) fn provider(
    sender: mpsc::Sender<Entry>,
    health: Arc<Health>,
    resource: Resource,
) -> (SdkLoggerProvider, SdkLogger) {
    let provider = SdkLoggerProvider::builder()
        .with_resource(resource)
        .with_log_processor(Processor { sender, health })
        .build();
    let logger = provider.logger_with_scope(scope());
    (provider, logger)
}
fn scope() -> InstrumentationScope {
    InstrumentationScope::builder("lighthouse.eth.telemetry")
        .with_version(env!("CARGO_PKG_VERSION"))
        .build()
}
pub(crate) fn resource(config: &Config, process: &str) -> Resource {
    let mut values = config.settings.resources.clone();
    values.insert("eth.node.id".into(), config.node_id.clone());
    values.insert("service.name".into(), config.service_name.clone());
    values.insert("service.instance.id".into(), process.into());
    Resource::builder_empty()
        .with_attributes(
            values
                .into_iter()
                .map(|(key, value)| KeyValue::new(key, value)),
        )
        .build()
}
pub(crate) fn value(value: &Value) -> AnyValue {
    match value {
        Value::String(v) => AnyValue::String(v.clone().into()),
        Value::Bool(v) => AnyValue::Boolean(*v),
        Value::Number(v) => AnyValue::Int(v.as_i64().unwrap_or_default()),
        Value::Array(v) => AnyValue::ListAny(Box::new(v.iter().map(self::value).collect())),
        Value::Object(v) => AnyValue::Map(Box::new(
            v.iter()
                .map(|(k, v)| (Key::new(k.clone()), self::value(v)))
                .collect(),
        )),
        Value::Null => AnyValue::String("invalid-null".into()), // rejected before SDK admission
    }
}
const PROCESSING_FAILURES: &[&str] = &["rejected", "error", "dropped", "decode_error"];
/// `(scope, outcome field, failure outcomes, reason field)`, in the specification's order.
type FailureRule = (
    Option<&'static str>,
    &'static str,
    &'static [&'static str],
    &'static str,
);
fn failure_rules(event_name: &str) -> &'static [FailureRule] {
    match event_name {
        "eth.cl.object_stage" => &[(None, "outcome", &["invalid", "error"], "reason")],
        "eth.cl.object_publication" | "pq.aggregate_publication" => {
            &[(Some("result"), "outcome", &["failed"], "reason")]
        }
        "eth.cl.object_processed" => &[
            (None, "outcome", PROCESSING_FAILURES, "reason"),
            (Some("admission"), "outcome", &["rejected"], "reason"),
        ],
        "pq.aggregate_processed" => &[
            (None, "pool_outcome", &["error"], "pool_reason"),
            (None, "outcome", PROCESSING_FAILURES, "reason"),
            (Some("admission"), "outcome", &["rejected"], "reason"),
        ],
        "pq.aggregate_receive_incomplete" => &[(None, "outcome", &["failed", "expired"], "reason")],
        "pq.validation_batch" => &[(None, "outcome", &["failed"], "reason")],
        "pq.operation_completed" => &[(None, "outcome", &["failed", "expired"], "reason")],
        "pq.duty_completed" => &[(
            None,
            "outcome",
            &["failed", "unavailable", "missed_deadline"],
            "reason",
        )],
        _ => &[],
    }
}
/// The first matching actual failure. Observation expiry, unavailable results and plain
/// cancellation alone project no `error.type`.
pub(crate) fn error_type(record: &Record) -> Option<&str> {
    failure_rules(&record.event_name)
        .iter()
        .find_map(|(scope, field, failures, reason_field)| {
            let result = scope.map_or(&record.data, |scope| &record.data[scope]);
            let outcome = result[*field].as_str().filter(|v| failures.contains(v))?;
            Some(
                result[*reason_field]
                    .as_str()
                    .filter(|v| !v.is_empty() && *v != "none")
                    .unwrap_or(outcome),
            )
        })
}
fn sdk_record(logger: &SdkLogger, record: &Record) -> SdkLogRecord {
    let mut log = logger.create_log_record();
    if let Some(name) = EVENT_NAMES.iter().find(|name| **name == record.event_name) {
        log.set_event_name(name)
    }
    log.set_timestamp(
        UNIX_EPOCH + Duration::from_nanos(record.timestamp_unix_ns.parse().unwrap_or_default()),
    );
    log.set_severity_number(Severity::Info);
    for (key, value) in [
        (
            "eth.telemetry.schema_version",
            record.schema_version.as_str(),
        ),
        ("eth.telemetry.context_id", record.context_id.as_str()),
        ("eth.telemetry.mode", record.mode.as_str()),
    ] {
        log.add_attribute(key, value.to_owned());
    }
    log.add_attribute(
        "eth.telemetry.event_seq",
        i64::try_from(record.event_seq).unwrap_or(i64::MAX),
    );
    if let Some(data) = record.data.as_object() {
        for (key, v) in data {
            let prefix = if record.event_name.starts_with("eth.cl.traffic") {
                "eth.cl.traffic"
            } else if record.event_name.starts_with("eth.cl.") {
                "eth.cl"
            } else {
                "pq"
            };
            log.add_attribute(format!("{prefix}.{key}"), value(v));
        }
    }
    if let Some(error) = error_type(record) {
        log.add_attribute("error.type", error.to_owned());
    }
    log
}
pub(crate) fn emit(logger: &SdkLogger, record: &Record) -> bool {
    ADMITTED.with(|result| result.set(None));
    // Events are independent of trace sampling and ambient telemetry suppression; never attach
    // the current application's span or ordinary log bridge to this dedicated provider.
    let _context = Context::new().attach();
    logger.emit(sdk_record(logger, record));
    ADMITTED.with(|result| result.take().unwrap_or(false))
}
pub(crate) fn context(logger: &SdkLogger, record: &Record) -> Entry {
    let mut record = sdk_record(logger, record);
    record.set_observed_timestamp(SystemTime::now());
    (record, scope())
}
// An explicit rejection ends this request. A later data batch can announce the same context
// again with the original logical identity, so record the rejection as an attempt only.
#[derive(Default)]
enum ContextAttempt {
    #[default]
    Initial,
    OnData,
    Complete,
}

#[derive(Default)]
struct ContextExport {
    attempt: ContextAttempt,
    acknowledged: bool,
}

fn context_id(record: &SdkLogRecord) -> Option<&str> {
    record
        .attributes_iter()
        .find_map(|(key, value)| match value {
            AnyValue::String(value) if key.as_str() == "eth.telemetry.context_id" => {
                Some(value.as_str())
            }
            _ => None,
        })
}

async fn flush(
    exporter: &mut Exporter,
    contexts: &[Entry],
    batch: &mut Vec<Entry>,
    health: &Health,
    context_exports: &mut [ContextExport],
) {
    if batch.is_empty()
        && !context_exports
            .iter()
            .any(|state| matches!(state.attempt, ContextAttempt::Initial))
    {
        return;
    }
    let mut unavailable_contexts = Vec::new();
    for (context, context_export) in contexts.iter().zip(context_exports.iter_mut()) {
        let index = context
            .0
            .event_name()
            .and_then(|name| EVENT_NAMES.iter().position(|n| *n == name))
            .unwrap_or(0);
        let mut context_available = true;
        if !matches!(context_export.attempt, ContextAttempt::Complete) {
            match exporter.export(std::slice::from_ref(context)).await {
                Ok(outcome @ (Outcome::Full | Outcome::Warning)) => {
                    if matches!(outcome, Outcome::Warning) {
                        health.export_warning();
                    }
                    context_export.attempt = ContextAttempt::Complete;
                    if !context_export.acknowledged {
                        health.unconfirmed(index, 1);
                        context_export.acknowledged = true;
                    }
                }
                Ok(Outcome::Rejected(count)) => {
                    health.export_rejected(index, count);
                    context_export.attempt = ContextAttempt::OnData;
                    context_available &= context_export.acknowledged;
                }
                Err(error) => {
                    health.export_error();
                    if matches!(error, ExportError::Failed) {
                        context_export.attempt = ContextAttempt::OnData;
                        context_available &= context_export.acknowledged;
                    } else {
                        context_available = false;
                    }
                }
            }
        }
        if !context_available && let Some(id) = context_id(&context.0) {
            unavailable_contexts.push(id);
        }
    }
    let mut groups: [Vec<Entry>; EVENT_NAMES.len()] = std::array::from_fn(|_| Vec::new());
    for record in batch.drain(..) {
        if let Some(index) = record
            .0
            .event_name()
            .and_then(|name| EVENT_NAMES.iter().position(|n| *n == name))
            && let Some(group) = groups.get_mut(index)
        {
            group.push(record);
        }
    }
    let mut exporter_available = true;
    for (index, group) in groups
        .iter_mut()
        .enumerate()
        .filter(|(_, group)| !group.is_empty())
    {
        let original_count = group.len() as u64;
        if !exporter_available {
            health.dropped(index, original_count);
            continue;
        }
        if !unavailable_contexts.is_empty() {
            group.retain(|record| {
                context_id(&record.0).is_none_or(|id| !unavailable_contexts.contains(&id))
            });
        }
        let count = group.len() as u64;
        if count < original_count {
            health.dropped(index, original_count - count);
        }
        if group.is_empty() {
            continue;
        }
        match exporter.export(group).await {
            Ok(Outcome::Full) => health.unconfirmed(index, count),
            Ok(Outcome::Warning) => {
                health.export_warning();
                health.unconfirmed(index, count);
            }
            Ok(Outcome::Rejected(rejected)) => {
                health.export_rejected(index, rejected);
                health.dropped(index, rejected);
                health.unconfirmed(index, count - rejected);
            }
            Err(error) => {
                health.export_error();
                health.dropped(index, count);
                if matches!(error, ExportError::Unavailable) {
                    exporter_available = false;
                }
                for state in context_exports.iter_mut() {
                    state.attempt = ContextAttempt::OnData;
                }
            }
        }
    }
}
// One immutable traffic context, learned when the network observer starts after the recorder.
// Periodic announcements have fresh sequence IDs; replaced unacknowledged announcements are losses.
fn receive_record(
    record: Entry,
    contexts: &mut Vec<Entry>,
    states: &mut Vec<ContextExport>,
    batch: &mut Vec<Entry>,
    health: &Health,
) {
    if record.0.event_name() != Some("eth.cl.traffic_context") {
        batch.push(record);
        return;
    }
    if let Some(index) = contexts
        .iter()
        .position(|c| c.0.event_name() == Some("eth.cl.traffic_context"))
    {
        if states.get(index).is_some_and(|s| !s.acknowledged)
            && let Some(family) = EVENT_NAMES
                .iter()
                .position(|n| *n == "eth.cl.traffic_context")
        {
            health.dropped(family, 1);
        }
        if let (Some(context), Some(state)) = (contexts.get_mut(index), states.get_mut(index)) {
            *context = record;
            *state = ContextExport::default();
        }
    } else {
        contexts.push(record);
        states.push(ContextExport::default());
    }
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn run(
    mut exporter: Exporter,
    config: Config,
    mut receiver: mpsc::Receiver<Entry>,
    mut contexts: Vec<Entry>,
    health: Arc<Health>,
    stop: Arc<Notify>,
    finished: Arc<Notify>,
    done: Arc<AtomicBool>,
) {
    let mut batch = Vec::with_capacity(config.batch_size);
    let mut context_exports: Vec<_> = contexts.iter().map(|_| ContextExport::default()).collect();
    let mut interval = tokio::time::interval(config.flush_interval);
    interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    loop {
        tokio::select! {
            _=stop.notified()=>{receiver.close();break},
            record=receiver.recv()=>match record {
                Some(record)=>{
                    receive_record(record,&mut contexts,&mut context_exports,&mut batch,&health);
                    if batch.len()>=config.batch_size {flush(&mut exporter,&contexts,&mut batch,&health,&mut context_exports).await}
                },None=>break
            },
            _=interval.tick()=>{flush(&mut exporter,&contexts,&mut batch,&health,&mut context_exports).await;}
        }
    }
    while let Some(record) = receiver.recv().await {
        receive_record(
            record,
            &mut contexts,
            &mut context_exports,
            &mut batch,
            &health,
        );
        if batch.len() >= config.batch_size {
            flush(
                &mut exporter,
                &contexts,
                &mut batch,
                &health,
                &mut context_exports,
            )
            .await;
        }
    }
    // Even immediate shutdown before the first tick must attempt the initial context.
    flush(
        &mut exporter,
        &contexts,
        &mut batch,
        &health,
        &mut context_exports,
    )
    .await;
    for (context, state) in contexts.iter().zip(context_exports) {
        if !state.acknowledged
            && let Some(index) = context
                .0
                .event_name()
                .and_then(|name| EVENT_NAMES.iter().position(|n| *n == name))
        {
            health.dropped(index, 1);
        }
    }
    done.store(true, Ordering::Release);
    finished.notify_waiters();
}

#[cfg(test)]
pub(crate) fn request(
    records: &[&Record],
) -> opentelemetry_proto::tonic::collector::logs::v1::ExportLogsServiceRequest {
    // Test mapping uses the SDK's own protobuf transformer, never an alternate wire encoder.
    let Some(first) = records.first() else {
        return Default::default();
    };
    let resource = Resource::builder_empty()
        .with_attributes([
            KeyValue::new("eth.node.id", first.node_id.clone()),
            KeyValue::new("service.name", first.service_name.clone()),
            KeyValue::new("service.instance.id", first.process_id.clone()),
        ])
        .build();
    let provider = SdkLoggerProvider::builder()
        .with_resource(resource.clone())
        .build();
    let logger = provider.logger("lighthouse.eth.telemetry");
    let entries: Vec<_> = records
        .iter()
        .map(|record| context(&logger, record))
        .collect();
    otlp::request(&(&resource).into(), &entries)
}
