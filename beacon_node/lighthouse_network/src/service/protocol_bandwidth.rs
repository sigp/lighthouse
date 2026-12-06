//! Selected-protocol byte accounting and native object observations.

use crate::types::{GossipEncoding, GossipKind, GossipTopic, all_topics_at_fork};
use libp2p::core::protocol_io::{
    Direction as ProtocolDirection, ObjectBytes, ObjectKey, ObjectPath, Observe, Observer,
    PartitionLabel,
};
use libp2p::gossipsub::{MAX_CACHED_IDS, MAX_REFERENCE_AGE, MAX_REQUEST_IDS};
use pq_measurement::{
    Recorder,
    bandwidth::{
        Direction,
        protocol::{ByteClass, Category, Family, Key, Kind, Protocol, ReferenceBounds, Remainder},
    },
};
use std::sync::Arc;
use types::{ChainSpec, Epoch, EthSpec, ForkContext};

pub(super) struct ProtocolTopics {
    family: Family,
    topics: Vec<(String, Category, Option<Kind>)>,
    partial: bool,
}

impl ProtocolTopics {
    pub(super) fn gossipsub<E: EthSpec>(
        spec: &ChainSpec,
        forks: &ForkContext,
        partial: bool,
    ) -> Self {
        let mut topics = Vec::new();
        for epoch in spec.all_digest_epochs() {
            let fork = spec.fork_name_at_epoch(epoch);
            for kind in all_topics_at_fork::<E>(fork, spec) {
                let (category, object) = match &kind {
                    GossipKind::BeaconAggregateAndProof => {
                        (Category::Aggregate, Some(Kind::Aggregate))
                    }
                    GossipKind::PayloadAttestation => (Category::Ptc, Some(Kind::Ptc)),
                    GossipKind::Attestation(_) => (Category::Attestation, Some(Kind::Attestation)),
                    GossipKind::BeaconBlock => (Category::BeaconBlock, Some(Kind::BeaconBlock)),
                    GossipKind::ExecutionPayload => (
                        Category::ExecutionPayloadEnvelope,
                        Some(Kind::ExecutionPayloadEnvelope),
                    ),
                    GossipKind::DataColumnSidecar(_) => {
                        (Category::DataAvailability, Some(Kind::DataColumnFull))
                    }
                    GossipKind::ProposerPreferences => (
                        Category::ProposerPreferences,
                        Some(Kind::ProposerPreferences),
                    ),
                    _ => (Category::OtherClGossip, None),
                };
                let topic =
                    GossipTopic::new(kind, GossipEncoding::default(), forks.context_bytes(epoch));
                topics.push((topic.to_string(), category, object));
            }
        }
        topics.sort_unstable();
        topics.dedup();
        Self {
            family: Family::Gossipsub,
            topics,
            partial,
        }
    }

    pub(super) fn waggle(spec: &ChainSpec, forks: &ForkContext) -> Self {
        let mut topics: Vec<_> = spec
            .all_digest_epochs()
            .filter(|&epoch| epoch >= forks.current_fork_epoch())
            .flat_map(|epoch| {
                crate::types::WaggleTopic::all_at_fork(
                    spec.fork_name_at_epoch(epoch),
                    forks.context_bytes(epoch),
                )
            })
            .map(|topic| {
                (
                    topic.to_string(),
                    Category::Aggregate,
                    Some(Kind::Aggregate),
                )
            })
            .collect();
        topics.sort_unstable();
        topics.dedup();
        Self {
            family: Family::Waggle,
            topics,
            partial: false,
        }
    }

    pub(super) fn start<E: EthSpec>(&self, recorder: &Arc<Recorder>, spec: &ChainSpec) -> Protocol {
        let capture_objects =
            std::env::var_os("LIGHTHOUSE_TELEMETRY_BANDWIDTH_OBJECTS").is_some_and(|v| v == "1");
        let followup = u64::try_from(spec.get_slot_duration().as_nanos())
            .unwrap_or(u64::MAX)
            .saturating_mul(E::slots_per_epoch())
            .saturating_mul(2);
        let partial = self.partial
            && self
                .topics
                .iter()
                .any(|(_, _, kind)| *kind == Some(Kind::DataColumnFull));
        let kinds = self
            .topics
            .iter()
            .filter_map(|(_, _, kind)| *kind)
            .chain(partial.then_some(Kind::DataColumnPartial));
        let protocol = Protocol::new(
            self.family,
            recorder,
            kinds,
            capture_objects,
            spec.fork_name_at_epoch(Epoch::new(0)).altair_enabled(),
            followup,
        );
        if !recorder.protocol_partition_enabled() {
            return protocol;
        }
        let reference_bounds = (self.family == Family::Gossipsub).then_some(ReferenceBounds {
            rx_entries: MAX_CACHED_IDS,
            tx_entries: MAX_REQUEST_IDS,
            age_ns: u64::try_from(MAX_REFERENCE_AGE.as_nanos()).unwrap_or(u64::MAX),
        });
        protocol.with_partition(
            self.topics.iter().map(|(_, category, _)| *category),
            reference_bounds,
        )
    }

    pub(super) fn observer(self, protocol: Protocol) -> Observer {
        Observer(Arc::new(NetworkObserver {
            protocol,
            topics: self,
        }))
    }

    fn topic(&self, topic: &[u8]) -> Option<&(String, Category, Option<Kind>)> {
        let index = self
            .topics
            .binary_search_by(|(name, _, _)| name.as_bytes().cmp(topic))
            .ok()?;
        self.topics.get(index)
    }

    fn kind(&self, path: ObjectPath, topic: &[u8]) -> Option<Kind> {
        let kind = self.topic(topic)?.2?;
        match (path, kind) {
            (ObjectPath::GossipPublish, Kind::ProposerPreferences) => None,
            (ObjectPath::GossipPublish, kind) => Some(kind),
            (ObjectPath::GossipPartial, Kind::DataColumnFull) if self.partial => {
                Some(Kind::DataColumnPartial)
            }
            (ObjectPath::WagglePiece, Kind::Aggregate) => Some(Kind::Aggregate),
            _ => None,
        }
    }
}

struct NetworkObserver {
    protocol: Protocol,
    topics: ProtocolTopics,
}

impl Observe for NetworkObserver {
    fn received(&self, bytes: usize) {
        self.protocol.record_total(Direction::Rx, bytes);
    }

    fn transmitted(&self, bytes: usize) {
        self.protocol.record_total(Direction::Tx, bytes);
    }

    fn observes_partition(&self, _: ProtocolDirection) -> bool {
        self.protocol.partition.is_some()
    }

    fn topic_category(&self, topic: &[u8]) -> PartitionLabel {
        self.topics
            .topic(topic)
            .map(|(_, category, _)| PartitionLabel::Topic(*category as u8))
            .unwrap_or(PartitionLabel::UncoveredTopic)
    }

    fn partitioned_io(
        &self,
        direction: ProtocolDirection,
        accepted: usize,
        runs: &mut dyn Iterator<Item = (PartitionLabel, usize)>,
    ) {
        let Some(partition) = &self.protocol.partition else {
            return;
        };
        let direction = match direction {
            ProtocolDirection::Receive => Direction::Rx,
            ProtocolDirection::Transmit => Direction::Tx,
        };
        partition.record(
            direction,
            accepted,
            runs.map(|(label, bytes)| {
                let class = match label {
                    PartitionLabel::Topic(id) => Category::from_id(id).map_or(
                        ByteClass::Remainder(Remainder::CaptureLoss),
                        ByteClass::Topic,
                    ),
                    PartitionLabel::SharedFraming => ByteClass::Remainder(Remainder::SharedFraming),
                    PartitionLabel::UnresolvedTopic => {
                        ByteClass::Remainder(Remainder::UnresolvedTopic)
                    }
                    PartitionLabel::UncoveredTopic => {
                        ByteClass::Remainder(Remainder::UncoveredTopic)
                    }
                    PartitionLabel::ProtocolControl => {
                        ByteClass::Remainder(Remainder::ProtocolControl)
                    }
                    PartitionLabel::UnknownField => ByteClass::Remainder(Remainder::UnknownField),
                    PartitionLabel::UnclassifiedIo => {
                        ByteClass::Remainder(Remainder::UnclassifiedIo)
                    }
                    PartitionLabel::CaptureLoss => ByteClass::Remainder(Remainder::CaptureLoss),
                };
                (class, bytes)
            }),
        );
    }

    fn observes_object(&self, path: ObjectPath, topic: &[u8]) -> bool {
        self.protocol.capture.is_some() && self.topics.kind(path, topic).is_some()
    }

    fn transmitted_object(&self, key: &ObjectKey, bytes: ObjectBytes) {
        let Some(capture) = &self.protocol.capture else {
            return;
        };
        let [data, control, framing] = [
            bytes.data as u64,
            bytes.control as u64,
            bytes.framing as u64,
        ];
        let valid_id_len = match key.path() {
            ObjectPath::GossipPublish => key.id().len() == 20,
            ObjectPath::GossipPartial => matches!(key.id().len(), 33 | 41),
            ObjectPath::WagglePiece => key.id().len() == 48,
        };
        if valid_id_len
            && let Some(kind) = self.topics.kind(key.path(), key.topic())
            && let Some(key) = Key::new(kind, key.topic(), key.id())
        {
            capture.bytes(key, [data, control, framing]);
        } else {
            capture.unresolved(data.saturating_add(control).saturating_add(framing));
        }
    }

    fn unresolved_object(&self, bytes: usize) {
        if let Some(capture) = &self.protocol.capture {
            capture.unresolved(bytes as u64);
        }
    }
}
