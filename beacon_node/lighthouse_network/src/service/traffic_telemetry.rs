//! Gossip payload-copy accounting of the opt-in `bandwidth` telemetry-event profile
//! (`--telemetry-events=bandwidth`).
//!
//! Observation only: installing the observers changes no subscription, mesh, scoring or
//! validation behaviour. Counts are taken by the gossipsub behaviour itself at two boundaries
//! and nothing is inferred from mesh size or publish recipient estimates:
//!
//! * RX: every decoded publish copy delivered by a connection handler, before duplicate, peer,
//!   subscription and validation filtering (duplicates and invalid copies included);
//! * TX: every copy accepted by a peer's bounded outbound queue (publish, forward and IWANT
//!   responses), one count per recipient. Refused queue insertions are not counted.
//!
//! The workspace GossipSub crate exposes these boundaries. The default
//! `gossipsub-payload-observer` feature wires them to the bandwidth profile. Without the
//! feature the context reports applicable descriptors as `not_exposed` and exports no
//! gossip copy series.
//!
//! The callbacks do no allocation, hashing or serialization. The enabled libp2p outbound
//! observer retains the existing topic across queue admission.
//!
//! The observer callbacks run on the network task. They do a binary search over the fixed
//! topic allowlist and relaxed atomic additions.
//! Metric attributes are the fixed category, representation and direction only.

use crate::NetworkConfig;
use crate::rpc::{Protocol, bandwidth::CountingStream};
use crate::types::{GossipEncoding, GossipKind, GossipTopic, all_topics_at_fork};
use eth_telemetry::bandwidth::{Capability, Gossip, IoBytes, P2pBandwidth, RpcIo};
use futures::ready;
use libp2p::core::muxing::{StreamMuxer, StreamMuxerBox, StreamMuxerEvent, SubstreamBox};
use std::sync::Arc;
use std::{
    io,
    pin::Pin,
    task::{Context, Poll},
};
use strum::IntoEnumIterator;
use types::{ChainSpec, EthSpec, ForkContext};

/// Indices into `eth_telemetry::bandwidth::CATEGORIES`.
const ATTESTATION: usize = 0;
const AGGREGATE: usize = 1;
const BEACON_BLOCK: usize = 2;
const EXECUTION_PAYLOAD_ENVELOPE: usize = 3;
const DATA_AVAILABILITY: usize = 4;
const OTHER_CL_GOSSIP: usize = 5;

pub(super) struct Traffic {
    pub(super) stream: Arc<IoBytes>,
    pub(super) rpc: RpcIo,
    // Used only by the feature-gated observers; the instruments live in the process-wide
    // `Gossip` either way.
    #[cfg_attr(not(feature = "gossipsub-payload-observer"), allow(dead_code))]
    gossip: Arc<Gossip>,
    #[cfg_attr(not(feature = "gossipsub-payload-observer"), allow(dead_code))]
    categories: Arc<Vec<(String, usize)>>,
}

impl Traffic {
    /// `None` unless the bandwidth profile is enabled for this process.
    pub(super) fn new<E: EthSpec>(
        spec: &ChainSpec,
        forks: &ForkContext,
        config: &NetworkConfig,
    ) -> Result<Option<Self>, String> {
        let Some(recorder) = eth_telemetry::bandwidth_global() else {
            return Ok(None);
        };
        let categories = Arc::new(configured_categories::<E>(spec, forks));
        let has = |category| categories.iter().any(|(_, c)| *c == category);
        let stream = Arc::new(IoBytes::default());
        let rpc = RpcIo::new(Protocol::iter().map(<&'static str>::from));
        let gossip = Gossip::install(
            recorder.clone(),
            Capability {
                hooks: eth_telemetry::client::PAYLOAD_OBSERVER,
                partials: config.enable_partial_columns,
                aggregate: has(AGGREGATE),
                envelope: has(EXECUTION_PAYLOAD_ENVELOPE),
                da: has(DATA_AVAILABILITY),
            },
            P2pBandwidth {
                stream: Some(stream.clone()),
                rpc: Some(rpc.clone()),
            },
        )?;
        Ok(Some(Self {
            gossip,
            categories,
            stream,
            rpc,
        }))
    }
}

/// Count at the decrypted mux substream. This is below negotiation and the RPC codec,
/// regardless of whether this connection uses TCP/Yamux, TCP/Mplex or QUIC.
pub(super) struct CountingMuxer {
    inner: StreamMuxerBox,
    bytes: Arc<IoBytes>,
}

impl CountingMuxer {
    pub(super) fn wrap(inner: StreamMuxerBox, bytes: Arc<IoBytes>) -> StreamMuxerBox {
        StreamMuxerBox::new(Self { inner, bytes })
    }
}

impl StreamMuxer for CountingMuxer {
    type Substream = CountingStream<SubstreamBox>;
    type Error = io::Error;

    fn poll(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Result<StreamMuxerEvent, Self::Error>> {
        Pin::new(&mut self.inner).poll(cx)
    }

    fn poll_inbound(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Result<Self::Substream, Self::Error>> {
        let stream = ready!(Pin::new(&mut self.inner).poll_inbound(cx))?;
        Poll::Ready(Ok(CountingStream::from_bytes(stream, self.bytes.clone())))
    }

    fn poll_outbound(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Result<Self::Substream, Self::Error>> {
        let stream = ready!(Pin::new(&mut self.inner).poll_outbound(cx))?;
        Poll::Ready(Ok(CountingStream::from_bytes(stream, self.bytes.clone())))
    }

    fn poll_close(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        Pin::new(&mut self.inner).poll_close(cx)
    }
}

#[cfg(feature = "gossipsub-payload-observer")]
mod observers {
    use super::*;
    use eth_telemetry::bandwidth::Direction;
    use libp2p::gossipsub::{PayloadDirection, TopicHash};

    fn direction(direction: PayloadDirection) -> Direction {
        match direction {
            PayloadDirection::Inbound => Direction::Rx,
            PayloadDirection::Outbound => Direction::Tx,
        }
    }

    impl Traffic {
        /// Complete publish payload copies; `bytes` is the wire (compressed) payload length.
        pub(in super::super) fn observer(
            &self,
        ) -> impl Fn(PayloadDirection, &TopicHash, usize) + Send + Sync + 'static {
            let gossip = self.gossip.clone();
            let categories = self.categories.clone();
            move |payload_direction, topic, bytes| {
                if let Some(category) = category(&categories, topic.as_str()) {
                    gossip.observe(direction(payload_direction), category, bytes);
                }
            }
        }

        /// Partial data-column messages: body and metadata fields as they are on the wire.
        pub(in super::super) fn partial_observer(
            &self,
        ) -> impl Fn(PayloadDirection, &TopicHash, Option<usize>, Option<usize>) + Send + Sync + 'static
        {
            let gossip = self.gossip.clone();
            let categories = self.categories.clone();
            move |payload_direction, topic, body, metadata| {
                if category(&categories, topic.as_str()) == Some(DATA_AVAILABILITY) {
                    gossip.observe_parts(direction(payload_direction), body, metadata);
                }
            }
        }
    }
}

/// The category of an allowlisted topic. Topics outside the configured set (which this node
/// never subscribes to) are not counted in any category.
#[cfg_attr(not(feature = "gossipsub-payload-observer"), allow(dead_code))]
fn category(categories: &[(String, usize)], topic: &str) -> Option<usize> {
    categories
        .binary_search_by(|(name, _)| name.as_str().cmp(topic))
        .ok()
        .and_then(|index| categories.get(index))
        .map(|(_, category)| *category)
}

/// Every topic of every scheduled fork digest of this network, sorted, with its fixed category.
/// The set is bounded by the network configuration; nothing is added at runtime.
fn configured_categories<E: EthSpec>(
    spec: &ChainSpec,
    forks: &ForkContext,
) -> Vec<(String, usize)> {
    let mut result = Vec::new();
    for epoch in spec
        .all_digest_epochs()
        .filter(|epoch| *epoch != spec.far_future_epoch)
    {
        let fork = spec.fork_name_at_epoch(epoch);
        for kind in all_topics_at_fork::<E>(fork, spec) {
            let category = match &kind {
                GossipKind::Attestation(_) => ATTESTATION,
                GossipKind::BeaconAggregateAndProof => AGGREGATE,
                GossipKind::BeaconBlock => BEACON_BLOCK,
                GossipKind::ExecutionPayload => EXECUTION_PAYLOAD_ENVELOPE,
                GossipKind::DataColumnSidecar(_) => DATA_AVAILABILITY,
                _ => OTHER_CL_GOSSIP,
            };
            result.push((
                GossipTopic::new(kind, GossipEncoding::default(), forks.context_bytes(epoch))
                    .to_string(),
                category,
            ));
        }
    }
    result.sort_unstable();
    result.dedup();
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    use types::{Epoch, Hash256, MainnetEthSpec, Slot};

    fn categories(spec: &ChainSpec) -> Vec<(String, usize)> {
        let forks = ForkContext::new::<MainnetEthSpec>(Slot::new(0), Hash256::ZERO, spec);
        configured_categories::<MainnetEthSpec>(spec, &forks)
    }

    #[test]
    fn category_indices_match_the_metric_registry() {
        use eth_telemetry::bandwidth::CATEGORIES;
        assert_eq!(CATEGORIES[ATTESTATION], "attestation");
        assert_eq!(CATEGORIES[AGGREGATE], "aggregate");
        assert_eq!(CATEGORIES[BEACON_BLOCK], "beacon_block");
        assert_eq!(
            CATEGORIES[EXECUTION_PAYLOAD_ENVELOPE],
            "execution_payload_envelope"
        );
        assert_eq!(CATEGORIES[DATA_AVAILABILITY], "data_availability");
        assert_eq!(CATEGORIES[OTHER_CL_GOSSIP], "other_cl_gossip");
    }

    /// A network whose last scheduled fork is Fulu has no separate envelope topic.
    #[test]
    fn fulu_allowlist_has_data_columns_and_no_envelope() {
        let mut spec = ChainSpec::mainnet();
        spec.gloas_fork_epoch = None;
        spec.heze_fork_epoch = None;
        spec.izar_fork_epoch = None;
        assert!(spec.is_fulu_scheduled() && !spec.is_gloas_scheduled());
        let categories = categories(&spec);
        assert!(categories.windows(2).all(|pair| pair[0].0 < pair[1].0));
        for present in [
            ATTESTATION,
            AGGREGATE,
            BEACON_BLOCK,
            DATA_AVAILABILITY,
            OTHER_CL_GOSSIP,
        ] {
            assert!(categories.iter().any(|(_, c)| *c == present), "{present}");
        }
        assert!(
            categories
                .iter()
                .all(|(_, c)| *c != EXECUTION_PAYLOAD_ENVELOPE)
        );
        for (name, c) in &categories {
            assert_eq!(name.contains("/beacon_attestation_"), *c == ATTESTATION);
            assert_eq!(
                name.contains("/data_column_sidecar_"),
                *c == DATA_AVAILABILITY
            );
            assert_eq!(
                name.ends_with("/beacon_block/ssz_snappy"),
                *c == BEACON_BLOCK
            );
            assert_eq!(
                name.contains("/beacon_aggregate_and_proof/"),
                *c == AGGREGATE
            );
        }
        // Unknown digests and arbitrary peer-chosen topic strings create no series.
        assert_eq!(
            category(&categories, "/eth2/deadbeef/beacon_block/ssz_snappy"),
            None
        );
        assert_eq!(category(&categories, "anything"), None);
        let (name, expected) = categories.first().unwrap();
        assert_eq!(category(&categories, name), Some(*expected));
    }

    #[test]
    fn scheduled_envelope_fork_adds_the_envelope_category() {
        let mut spec = ChainSpec::mainnet();
        spec.gloas_fork_epoch = Some(Epoch::new(500_000));
        let categories = categories(&spec);
        assert!(
            categories
                .iter()
                .any(|(name, c)| *c == EXECUTION_PAYLOAD_ENVELOPE
                    && name.contains("/execution_payload/"))
        );
    }

    /// Disabled profile: nothing is installed and gossipsub is built exactly as before.
    #[test]
    fn disabled_profile_installs_nothing() {
        if eth_telemetry::bandwidth_global().is_some() {
            return;
        }
        let spec = ChainSpec::mainnet();
        let forks = ForkContext::new::<MainnetEthSpec>(Slot::new(0), Hash256::ZERO, &spec);
        let traffic =
            Traffic::new::<MainnetEthSpec>(&spec, &forks, &NetworkConfig::default()).unwrap();
        assert!(traffic.is_none());
    }
}
