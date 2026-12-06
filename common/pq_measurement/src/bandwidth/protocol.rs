//! Fixed selected-protocol totals, optional partitions and bounded native TX accounting.

pub(crate) mod export;
mod objects;

use super::{Direction, IoBytes};
use crate::Recorder;
use opentelemetry::{
    KeyValue,
    metrics::{Meter, ObservableCounter},
};
use serde_json::{Value, json};
use std::{
    sync::{
        Arc, OnceLock,
        atomic::{AtomicU64, AtomicUsize, Ordering::SeqCst},
    },
    time::{SystemTime, UNIX_EPOCH},
};

pub use objects::{Alias, Capture, Key, MAX_ROWS_PER_WINDOW, WINDOW_NS};

#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub enum Kind {
    Aggregate,
    Ptc,
    Attestation,
    BeaconBlock,
    ExecutionPayloadEnvelope,
    DataColumnFull,
    DataColumnPartial,
    ProposerPreferences,
}

impl Kind {
    pub const ALL: [Self; 8] = [
        Self::Aggregate,
        Self::Ptc,
        Self::Attestation,
        Self::BeaconBlock,
        Self::ExecutionPayloadEnvelope,
        Self::DataColumnFull,
        Self::DataColumnPartial,
        Self::ProposerPreferences,
    ];

    pub const fn name(self) -> &'static str {
        match self {
            Self::Aggregate => "aggregate",
            Self::Ptc => "ptc",
            Self::Attestation => "attestation",
            Self::BeaconBlock => "beacon_block",
            Self::ExecutionPayloadEnvelope => "execution_payload_envelope",
            Self::DataColumnFull => "data_column_full",
            Self::DataColumnPartial => "data_column_partial",
            Self::ProposerPreferences => "proposer_preferences",
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum Category {
    Attestation,
    Aggregate,
    BeaconBlock,
    ExecutionPayloadEnvelope,
    DataAvailability,
    OtherClGossip,
    Ptc,
    ProposerPreferences,
}

impl Category {
    const ALL: [Self; 8] = [
        Self::Attestation,
        Self::Aggregate,
        Self::BeaconBlock,
        Self::ExecutionPayloadEnvelope,
        Self::DataAvailability,
        Self::OtherClGossip,
        Self::Ptc,
        Self::ProposerPreferences,
    ];

    pub fn from_id(id: u8) -> Option<Self> {
        Self::ALL.get(usize::from(id)).copied()
    }

    pub const fn name(self) -> &'static str {
        match self {
            Self::Attestation => "attestation",
            Self::Aggregate => "aggregate",
            Self::BeaconBlock => "beacon_block",
            Self::ExecutionPayloadEnvelope => "execution_payload_envelope",
            Self::DataAvailability => "data_availability",
            Self::OtherClGossip => "other_cl_gossip",
            Self::Ptc => "ptc",
            Self::ProposerPreferences => "proposer_preferences",
        }
    }
}

#[derive(Clone, Copy)]
pub enum Remainder {
    SharedFraming,
    UnresolvedTopic,
    UncoveredTopic,
    ProtocolControl,
    UnknownField,
    UnclassifiedIo,
    CaptureLoss,
}

impl Remainder {
    const ALL: [Self; 7] = [
        Self::SharedFraming,
        Self::UnresolvedTopic,
        Self::UncoveredTopic,
        Self::ProtocolControl,
        Self::UnknownField,
        Self::UnclassifiedIo,
        Self::CaptureLoss,
    ];

    pub const fn name(self) -> &'static str {
        match self {
            Self::SharedFraming => "shared_framing",
            Self::UnresolvedTopic => "unresolved_topic",
            Self::UncoveredTopic => "uncovered_topic",
            Self::ProtocolControl => "protocol_control",
            Self::UnknownField => "unknown_field",
            Self::UnclassifiedIo => "unclassified_io",
            Self::CaptureLoss => "capture_loss",
        }
    }
}

/// A topic category or remainder in one settled measurement update.
#[derive(Clone, Copy)]
pub enum ByteClass {
    Topic(Category),
    Remainder(Remainder),
}

const SNAPSHOT_ATTEMPTS: usize = 4;

#[derive(Default)]
struct Counts {
    active: AtomicUsize,
    completed: AtomicU64,
    total: AtomicU64,
    categories: [AtomicU64; Category::ALL.len()],
    remainders: [AtomicU64; Remainder::ALL.len()],
    last_sample: AtomicU64,
}

struct Update<'a>(&'a Counts);

impl Drop for Update<'_> {
    fn drop(&mut self) {
        self.0.completed.fetch_add(1, SeqCst);
        self.0.active.fetch_sub(1, SeqCst);
    }
}

impl Counts {
    fn begin(&self) -> Update<'_> {
        self.active.fetch_add(1, SeqCst);
        Update(self)
    }

    fn sample(&self, epoch: u64) -> Option<Snapshot> {
        for _ in 0..SNAPSHOT_ATTEMPTS {
            let completed = self.completed.load(SeqCst);
            if self.active.load(SeqCst) != 0 {
                continue;
            }
            let point = Snapshot {
                total: self.total.load(SeqCst),
                categories: self
                    .categories
                    .each_ref()
                    .map(|counter| counter.load(SeqCst)),
                remainders: self
                    .remainders
                    .each_ref()
                    .map(|counter| counter.load(SeqCst)),
                end: unix_ns()?,
            };
            // A single ordering across all counters and update markers excludes any
            // writer that overlaps the copy, including concurrent writers and settlement.
            if self.active.load(SeqCst) == 0 && self.completed.load(SeqCst) == completed {
                if epoch == 0
                    || point.end < epoch
                    || point.total > i64::MAX as u64
                    || point.end <= self.last_sample.fetch_max(point.end, SeqCst)
                {
                    return None;
                }
                return Some(point);
            }
        }
        None
    }
}

fn unix_ns() -> Option<u64> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()?
        .as_nanos()
        .try_into()
        .ok()
}

struct Snapshot {
    total: u64,
    categories: [u64; Category::ALL.len()],
    remainders: [u64; Remainder::ALL.len()],
    end: u64,
}

/// Fixed counters with no topic strings or native IDs at the reporting boundary.
pub struct Partition {
    directions: [Counts; 2],
    observed: [bool; Category::ALL.len()],
    epoch: u64,
}

impl Partition {
    fn new(categories: impl IntoIterator<Item = Category>) -> Self {
        let mut state = Self {
            directions: Default::default(),
            observed: [false; Category::ALL.len()],
            epoch: unix_ns().unwrap_or_default(),
        };
        for category in categories {
            if let Some(observed) = state.observed.get_mut(category as usize) {
                *observed = true;
            }
        }
        state
    }

    fn observes(&self, category: Category) -> bool {
        self.observed.get(category as usize) == Some(&true)
    }

    /// A write supplies its accepted total and all runs together. A read supplies its
    /// accepted total first, and each subsequent settlement has a zero accepted total.
    pub fn record(
        &self,
        direction: Direction,
        accepted: usize,
        spans: impl IntoIterator<Item = (ByteClass, usize)>,
    ) {
        let Some(counts) = self.directions.get(direction as usize) else {
            return;
        };
        let _update = counts.begin();
        if accepted != 0 {
            counts.total.fetch_add(accepted as u64, SeqCst);
        }
        for (class, bytes) in spans {
            let counter = match class {
                ByteClass::Topic(category) if self.observes(category) => {
                    counts.categories.get(category as usize)
                }
                ByteClass::Topic(_) => counts.remainders.get(Remainder::UncoveredTopic as usize),
                ByteClass::Remainder(reason) => counts.remainders.get(reason as usize),
            };
            if bytes != 0
                && let Some(counter) = counter
            {
                counter.fetch_add(bytes as u64, SeqCst);
            }
        }
    }

    fn sample(&self, direction: Direction) -> Option<Snapshot> {
        self.directions.get(direction as usize)?.sample(self.epoch)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Family {
    Gossipsub,
    Waggle,
}

impl Family {
    pub const fn name(self) -> &'static str {
        match self {
            Self::Gossipsub => "gossipsub",
            Self::Waggle => "waggle",
        }
    }

    fn ids(self) -> &'static [&'static str] {
        match self {
            Self::Gossipsub => &[
                "/meshsub/1.0.0",
                "/meshsub/1.1.0",
                "/meshsub/1.2.0",
                "/meshsub/1.3.0",
            ],
            Self::Waggle => &["/waggle/1.0"],
        }
    }

    fn total_hook(self) -> &'static str {
        match self {
            Self::Gossipsub => {
                "rust-libp2p MeshSub upgrades, positive plaintext I/O before the protobuf framer"
            }
            Self::Waggle => {
                "Waggle inbound and outbound selected upgrades, positive plaintext I/O from subscription through piece codec"
            }
        }
    }

    fn object_hook(self) -> &'static str {
        match self {
            Self::Gossipsub => {
                "MeshSub serialized native publish/partial frame and successful write prefix; complete IDs use Lighthouse SHA-256 trunc20, topic included from Altair"
            }
            Self::Waggle => {
                "Waggle serialized WOOF aggregate piece entries and successful write prefix, including metadata-only entries; other application paths are out of scope"
            }
        }
    }
}

/// This handle is also installed on the selected stream by the network library adapter.
#[derive(Clone)]
pub struct Protocol {
    pub family: Family,
    pub totals: Arc<IoBytes>,
    pub capture: Option<Arc<Capture>>,
    pub partition: Option<Arc<Partition>>,
    reference_bounds: Option<ReferenceBounds>,
    applicable: [bool; Kind::ALL.len()],
    net_scoped_publish_ids: bool,
    followup_ns: u64,
}

/// Limits supplied by the MeshSub library's bounded native evidence hooks.
#[derive(Clone, Copy)]
pub struct ReferenceBounds {
    pub rx_entries: usize,
    pub tx_entries: usize,
    pub age_ns: u64,
}

impl Protocol {
    pub fn new(
        family: Family,
        recorder: &Arc<Recorder>,
        kinds: impl IntoIterator<Item = Kind>,
        capture_objects: bool,
        net_scoped_publish_ids: bool,
        followup_ns: u64,
    ) -> Self {
        let mut applicable = [false; Kind::ALL.len()];
        for kind in kinds {
            if let Some(active) = applicable.get_mut(kind as usize) {
                *active = true;
            }
        }
        let capture = (capture_objects
            && Kind::ALL.iter().any(|&kind| {
                kind != Kind::ProposerPreferences && applicable.get(kind as usize) == Some(&true)
            }))
        .then(|| Capture::start(family, recorder.clone()));
        Self {
            family,
            totals: Arc::new(IoBytes::default()),
            capture,
            partition: None,
            reference_bounds: None,
            applicable,
            net_scoped_publish_ids,
            followup_ns: followup_ns.max(WINDOW_NS),
        }
    }

    pub fn with_partition(
        mut self,
        categories: impl IntoIterator<Item = Category>,
        reference_bounds: Option<ReferenceBounds>,
    ) -> Self {
        self.partition = Some(Arc::new(Partition::new(categories)));
        self.reference_bounds = reference_bounds;
        self
    }

    /// Positive raw I/O for a totals-only direction, or an unsettled receive.
    pub fn record_total(&self, direction: Direction, bytes: usize) {
        if let Some(partition) = &self.partition {
            partition.record(direction, bytes, []);
        } else {
            self.totals.add(direction, bytes);
        }
    }

    fn coverage(&self, direction: Direction) -> Value {
        let tx = matches!(direction, Direction::Tx);
        let partition = if let Some(partition) = &self.partition {
            let categories: serde_json::Map<_, _> = Category::ALL
                .into_iter()
                .filter(|category| {
                    self.family != Family::Waggle || *category == Category::Aggregate
                })
                .map(|category| {
                    (
                        category.name().into(),
                        json!(if partition.observes(category) {
                            "observed"
                        } else {
                            "not_applicable"
                        }),
                    )
                })
                .collect();
            json!({
                "status": "observed",
                "hook": if tx {
                    "actual encoded protobuf spans and successful selected plaintext write prefixes; contended snapshots omitted together"
                } else {
                    "original protobuf spans on selected plaintext reads and terminal settlement; contended snapshots omitted together"
                },
                "dispatch_before_hook": match (self.family, tx) {
                    (_, true) => "native peer queues and framing",
                    (Family::Gossipsub, false) => "plaintext read-ahead and framing; ID-only controls wait for the handler-to-behaviour dispatch",
                    (Family::Waggle, false) => "plaintext read-ahead and framing",
                },
                "categories": categories
            })
        } else {
            json!({
                "status": "not_exposed",
                "hook": "topic partition opt-in is disabled",
                "dispatch_before_hook": "none"
            })
        };
        let mut kinds = serde_json::Map::new();
        let mut observed = false;
        for kind in Kind::ALL {
            if self.family == Family::Waggle && kind != Kind::Aggregate {
                continue;
            }
            let active = self.applicable.get(kind as usize) == Some(&true);
            let has_bytes =
                tx && active && self.capture.is_some() && kind != Kind::ProposerPreferences;
            let mut coverage = json!({
                "owned_frames": if has_bytes { "observed" } else if active { "not_exposed" } else { "not_applicable" },
                "reference_control": if active && kind != Kind::DataColumnPartial && self.family == Family::Gossipsub {
                    "not_exposed"
                } else {
                    "not_applicable"
                }
            });
            if has_bytes {
                observed = true;
                let (rule, network) = match (self.family, kind) {
                    (Family::Waggle, _) => ("woof-aggregate-id-v1", true),
                    (_, Kind::DataColumnPartial) => ("lighthouse-data-column-group-id-v1", true),
                    _ => (
                        "lighthouse-meshsub-message-id-v1",
                        self.net_scoped_publish_ids,
                    ),
                };
                coverage["id_rule"] = json!(rule);
                coverage["id_scope"] = json!(if network { "network" } else { "process" });
            }
            kinds.insert(kind.name().into(), coverage);
        }
        let mut objects = json!({ "kinds": kinds });
        if observed {
            objects["hook"] = json!({
                "hook": self.family.object_hook(),
                "dispatch_before_hook": "native peer queue and encoding before each local write. Eligible-origin coverage requires separate handoff evidence."
            });
            objects["followup_ns"] = json!(self.followup_ns.to_string());
            objects["max_window_ns"] = json!(WINDOW_NS.to_string());
            objects["max_rows_per_window"] = json!(MAX_ROWS_PER_WINDOW);
            objects["max_pending_windows"] = json!(objects::MAX_PENDING_WINDOWS);
        }
        let mut coverage = json!({
            "total": {
                "status": "observed",
                "hook": self.family.total_hook(),
                "dispatch_before_hook": if tx { "protocol queues and framing" } else { "decrypted stream buffering until read" }
            },
            "partition": partition,
            "objects": objects
        });
        if let Some(bounds) = self.reference_bounds {
            coverage["id_topic_resolution"] = json!({
                "max_entries": if tx { bounds.tx_entries } else { bounds.rx_entries },
                "max_age_ns": bounds.age_ns.to_string(),
                "evidence": if tx {
                    "same-peer original IHAVE topic agreement in final shuffled, truncated IWANT order; native topic at IDONTWANT generation"
                } else {
                    "same-process native ID and topic from local production and accepted pubsub inputs; bounded ID-hash loss buckets, with conflicts and expiry unresolved"
                }
            });
        }
        coverage
    }
}

static GOSSIPSUB_ALIASES: OnceLock<Arc<Capture>> = OnceLock::new();

/// Early gate for validated identity hooks. Object capture is independent of PQ and CL.
pub fn gossipsub_capture() -> Option<&'static Capture> {
    GOSSIPSUB_ALIASES.get().map(Arc::as_ref)
}

pub(super) fn register_alias_capture(capture: &Arc<Capture>) {
    if capture.family() == Family::Gossipsub {
        let _ = GOSSIPSUB_ALIASES.set(capture.clone());
    }
}

pub(super) fn install(
    meter: &Meter,
    context: &mut Value,
    protocols: Vec<Protocol>,
) -> Vec<ObservableCounter<u64>> {
    if protocols.is_empty() {
        return Vec::new();
    }
    let mut scope = serde_json::Map::new();
    let mut series = Vec::new();
    for protocol in protocols {
        scope.insert(
            protocol.family.name().into(),
            json!({
                "negotiated_ids": protocol.family.ids(),
                "rx": protocol.coverage(Direction::Rx),
                "tx": protocol.coverage(Direction::Tx)
            }),
        );
        if protocol.partition.is_some() {
            continue;
        }
        for (dir, name) in [(Direction::Rx, "receive"), (Direction::Tx, "transmit")] {
            series.push((
                protocol.totals.clone(),
                dir,
                [
                    KeyValue::new("eth.cl.p2p.protocol.family", protocol.family.name()),
                    KeyValue::new("network.io.direction", name),
                ],
            ));
        }
    }
    context["protocol_io"] = Value::Object(scope);
    if series.is_empty() {
        return Vec::new();
    }
    vec![
        meter
            .u64_observable_counter(export::TOTAL)
            .with_unit("By")
            .with_description("Positive plaintext I/O on selected dissemination protocol streams")
            .with_callback(move |observer| {
                for (totals, direction, attributes) in &series {
                    super::p2p::observe_bytes(observer, totals.get(*direction), attributes);
                }
            })
            .build(),
    ]
}
