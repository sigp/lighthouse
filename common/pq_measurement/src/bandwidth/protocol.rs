//! Fixed selected-protocol counters and optional, bounded native TX accounting.

mod objects;

use super::{Direction, IoBytes};
use crate::Recorder;
use opentelemetry::{
    KeyValue,
    metrics::{Meter, ObservableCounter},
};
use serde_json::{Value, json};
use std::sync::{Arc, OnceLock};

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
    applicable: [bool; Kind::ALL.len()],
    net_scoped_publish_ids: bool,
    followup_ns: u64,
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
            applicable,
            net_scoped_publish_ids,
            followup_ns: followup_ns.max(WINDOW_NS),
        }
    }

    fn coverage(&self, direction: Direction) -> Value {
        let tx = matches!(direction, Direction::Tx);
        let partition = json!({
            "status": "not_exposed",
            "hook": "no topic or remainder accounting",
            "dispatch_before_hook": "none"
        });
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
        json!({
            "total": {
                "status": "observed",
                "hook": self.family.total_hook(),
                "dispatch_before_hook": if tx { "protocol queues and framing" } else { "decrypted stream buffering until read" }
            },
            "partition": partition,
            "objects": objects
        })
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
) -> Option<ObservableCounter<u64>> {
    if protocols.is_empty() {
        return None;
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
    Some(
        meter
            .u64_observable_counter("eth.cl.p2p.protocol.io")
            .with_unit("By")
            .with_description("Positive plaintext I/O on selected dissemination protocol streams")
            .with_callback(move |observer| {
                for (totals, direction, attributes) in &series {
                    super::p2p::observe_bytes(observer, totals.get(*direction), attributes);
                }
            })
            .build(),
    )
}
