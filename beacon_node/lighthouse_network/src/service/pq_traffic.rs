//! Complete and partial gossip payload-copy accounting. All observer callbacks and timer drains run on
//! the owning network task. No traffic is inferred from publication recipient estimates.

use super::protocol_bandwidth::ProtocolTopics;
use crate::NetworkConfig;
use crate::rpc::Protocol;
use crate::types::{GossipEncoding, GossipKind, GossipTopic};
use libp2p::core::protocol_io::Observer;
use libp2p::gossipsub::{PayloadDirection, TopicHash};
use libp2p::metrics::StreamByteCounters;
use pq_measurement::bandwidth::{
    self, Gossip, P2pBandwidth, RpcIo,
    protocol::{Family, Protocol as ProtocolIo},
};
use pq_measurement::traffic::{Collector, CopyBasis, Direction, Encoding, Limits, Scope, Topic};
use std::sync::{Arc, OnceLock};
use std::time::Duration;
use strum::IntoEnumIterator;
use types::{ChainSpec, EthSpec, ForkContext, ForkName};

pub(super) struct PqTraffic {
    collector: Option<Arc<Collector>>,
    gossip: Option<Arc<Gossip>>,
    p2p: Option<&'static P2pIo>,
    gossipsub_protocol: Option<Observer>,
    waggle_protocol: Option<Observer>,
    categories: Arc<Vec<(String, usize)>>,
    interval: tokio::time::Interval,
}

pub(super) struct P2pIo {
    pub(super) stream: StreamByteCounters,
    pub(super) rpc: RpcIo,
}

impl P2pIo {
    fn global() -> &'static Self {
        static COUNTERS: OnceLock<P2pIo> = OnceLock::new();
        COUNTERS.get_or_init(|| Self {
            stream: StreamByteCounters::default(),
            // Inbound protocol advertisement depends on the fork and light-client server.
            // The outbound RPC upgrade supports all these methods.
            rpc: RpcIo::new(Protocol::iter().map(|protocol| <&'static str>::from(protocol))),
        })
    }

    fn profile(&self, protocols: Vec<ProtocolIo>) -> P2pBandwidth {
        let counters = self.stream.clone();
        P2pBandwidth {
            stream: Some(Box::new(move || {
                let totals = counters.totals();
                [totals.received, totals.transmitted]
            })),
            rpc: Some(self.rpc.clone()),
            protocols,
        }
    }
}

impl PqTraffic {
    pub(super) fn new<E: EthSpec>(
        spec: &ChainSpec,
        forks: &ForkContext,
        config: &NetworkConfig,
    ) -> Result<Option<Self>, String> {
        let names = match pq_measurement::global() {
            Some(_) => configured_topics::<E>(spec, forks),
            None => vec![],
        };
        let collector = match pq_measurement::global() {
            Some(recorder) if !names.is_empty() => {
                let topics = names
                    .into_iter()
                    .map(|name| Topic {
                        name,
                        rx_scope: Scope {
                            code_location: "gossipsub::Behaviour::on_connection_handler_event Message entry, both decoded lists before filtering".into(),
                            payload_encoding: Encoding::Compressed,
                            copy_basis: CopyBasis::AllReceivedCopies,
                        },
                        tx_scope: Scope {
                            code_location: "gossipsub::Behaviour::send_message after peer.messages.try_push succeeds".into(),
                            payload_encoding: Encoding::Compressed,
                            copy_basis: CopyBasis::PerRecipient,
                        },
                    })
                    .collect();
                Some(Collector::new(recorder.clone(), topics, Limits::default())?)
            }
            _ => None,
        };
        let categories = Arc::new(match pq_measurement::bandwidth_global() {
            Some(_) => configured_categories::<E>(spec, forks),
            None => vec![],
        });
        let (gossip, p2p, gossipsub_protocol, waggle_protocol) =
            match pq_measurement::bandwidth_global() {
                Some(recorder) => {
                    let da = categories.iter().any(|(_, c)| *c == 4);
                    let p2p = P2pIo::global();
                    let topics =
                        ProtocolTopics::gossipsub::<E>(spec, forks, config.enable_partial_columns);
                    let protocol = topics.start::<E>(recorder, spec);
                    let waggle_topics = ProtocolTopics::waggle(spec, forks);
                    let waggle_protocol = waggle_topics.start::<E>(recorder, spec);
                    let gossip = Gossip::install(
                        recorder.clone(),
                        config.enable_partial_columns && da,
                        categories.iter().any(|(_, c)| *c == 3),
                        da,
                        p2p.profile(vec![protocol, waggle_protocol]),
                        bandwidth::AggregateCoverage {
                            gossipsub: categories.iter().any(|(_, category)| *category == 1),
                            waggle: spec.all_digest_epochs().any(|epoch| {
                                epoch >= forks.current_fork_epoch()
                                    && crate::types::WaggleKind::BeaconAggregateAndProof
                                        .exists_at(spec.fork_name_at_epoch(epoch))
                            }),
                        },
                    )?;
                    let observer = gossip
                        .protocol(Family::Gossipsub)
                        .map(|protocol| topics.observer(protocol));
                    let waggle = gossip
                        .protocol(Family::Waggle)
                        .map(|protocol| waggle_topics.observer(protocol));
                    (Some(gossip), Some(p2p), observer, waggle)
                }
                None => (None, None, None, None),
            };
        if collector.is_none() && gossip.is_none() {
            return Ok(None);
        }
        let mut interval = tokio::time::interval_at(
            tokio::time::Instant::now() + Duration::from_secs(1),
            Duration::from_secs(1),
        );
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        Ok(Some(Self {
            collector,
            gossip,
            p2p,
            gossipsub_protocol,
            waggle_protocol,
            categories,
            interval,
        }))
    }

    pub(super) fn protocol_observer(&self) -> Option<Observer> {
        self.gossipsub_protocol.clone()
    }

    pub(super) fn waggle_protocol_observer(&self) -> Option<Observer> {
        self.waggle_protocol.clone()
    }

    pub(super) fn observer(
        &self,
    ) -> impl Fn(PayloadDirection, &TopicHash, usize) + Send + Sync + 'static {
        let collector = self.collector.clone();
        let gossip = self.gossip.clone();
        let categories = self.categories.clone();
        move |direction, topic, bytes| {
            if let Some(collector) = &collector {
                if matches!(direction, PayloadDirection::Outbound)
                    && topic
                        .as_str()
                        .ends_with("/beacon_aggregate_and_proof/ssz_snappy")
                {
                    pq_measurement::gossip::observe_origin_dispatch();
                }
                collector.observe(
                    match direction {
                        PayloadDirection::Inbound => Direction::Rx,
                        PayloadDirection::Outbound => Direction::Tx,
                    },
                    topic.as_str(),
                    bytes,
                );
            }
            if let Some(gossip) = &gossip
                && let Some(category) = category(&categories, topic)
            {
                gossip.observe(direction_of(direction), category, bytes);
            }
        }
    }

    pub(super) fn has_bandwidth(&self) -> bool {
        self.gossip.is_some()
    }

    pub(super) fn p2p(&self) -> Option<&P2pIo> {
        self.p2p
    }

    pub(super) fn partial_observer(
        &self,
    ) -> impl Fn(PayloadDirection, &TopicHash, Option<usize>, Option<usize>) + Send + Sync + 'static
    {
        let gossip = self.gossip.clone();
        let categories = self.categories.clone();
        move |direction, topic, body, metadata| {
            if let Some(gossip) = &gossip
                && category(&categories, topic) == Some(4)
            {
                gossip.observe_parts(direction_of(direction), body, metadata);
            }
        }
    }

    pub(super) fn flush(&self) {
        if let Some(c) = &self.collector {
            c.tick();
        }
        if let Some(g) = &self.gossip {
            g.tick();
        }
    }
}

fn category(categories: &[(String, usize)], topic: &TopicHash) -> Option<usize> {
    categories
        .binary_search_by(|(name, _)| name.as_str().cmp(topic.as_str()))
        .ok()
        .and_then(|index| categories.get(index))
        .map(|(_, category)| *category)
}

fn direction_of(direction: PayloadDirection) -> bandwidth::Direction {
    match direction {
        PayloadDirection::Inbound => bandwidth::Direction::Rx,
        PayloadDirection::Outbound => bandwidth::Direction::Tx,
    }
}

fn configured_categories<E: EthSpec>(
    spec: &ChainSpec,
    forks: &ForkContext,
) -> Vec<(String, usize)> {
    let mut result = Vec::new();
    for epoch in spec.all_digest_epochs() {
        let fork = spec.fork_name_at_epoch(epoch);
        for kind in crate::types::all_topics_at_fork::<E>(fork, spec) {
            let category = match &kind {
                GossipKind::Attestation(_) => 0,
                GossipKind::BeaconAggregateAndProof => 1,
                GossipKind::BeaconBlock => 2,
                GossipKind::ExecutionPayload => 3,
                GossipKind::DataColumnSidecar(_) => 4,
                _ => 5,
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

fn configured_topics<E: EthSpec>(spec: &ChainSpec, forks: &ForkContext) -> Vec<String> {
    let mut names = spec
        .all_digest_epochs()
        .filter(|epoch| {
            let fork = spec.fork_name_at_epoch(*epoch);
            fork == ForkName::Pq
                && crate::types::all_topics_at_fork::<E>(fork, spec)
                    .contains(&GossipKind::BeaconAggregateAndProof)
        })
        .map(|epoch| {
            GossipTopic::new(
                GossipKind::BeaconAggregateAndProof,
                GossipEncoding::default(),
                forks.context_bytes(epoch),
            )
            .to_string()
        })
        .collect::<Vec<_>>();
    names.sort_unstable();
    names.dedup();
    names
}

impl Drop for PqTraffic {
    fn drop(&mut self) {
        // Queue only windows whose nominal close has passed. Partial shutdown windows stay unknown.
        if let Some(c) = &self.collector {
            c.shutdown();
        }
    }
}

pub(super) async fn wait_tick(traffic: &mut Option<PqTraffic>) {
    match traffic {
        Some(traffic) => {
            traffic.interval.tick().await;
        }
        None => std::future::pending().await,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use types::{Epoch, Hash256, MainnetEthSpec, Slot};

    #[test]
    fn bandwidth_allowlist_maps_configured_subnets_without_dynamic_series() {
        let mut spec = ChainSpec::mainnet();
        spec.pq_fork_epoch = Some(Epoch::new(0));
        let forks = ForkContext::new::<MainnetEthSpec>(Slot::new(0), Hash256::ZERO, &spec);
        let categories = configured_categories::<MainnetEthSpec>(&spec, &forks);
        assert!(categories.windows(2).all(|pair| pair[0].0 < pair[1].0));
        for category in 0..6 {
            // [Modified in Pq:EIP8529] Aggregates are disseminated over waggle, so they have no
            // gossipsub topic whose payload copies could be accounted for.
            assert_eq!(
                categories.iter().any(|(_, c)| *c == category),
                category != 1,
                "category{category}"
            );
        }
        for (name, c) in &categories {
            if name.contains("/beacon_attestation_") {
                assert_eq!(*c, 0);
            }
            if name.contains("/data_column_sidecar_") {
                assert_eq!(*c, 4);
            }
        }
        assert!(
            categories
                .binary_search_by(|(name, _)| name
                    .as_str()
                    .cmp("/eth2/deadbeef/beacon_block/ssz_snappy"))
                .is_err()
        );
        assert!(categories.iter().all(|(_, c)| *c < 6));
    }

    #[test]
    fn aggregate_traffic_allowlist_does_not_observe_a_removed_gossipsub_topic() {
        let mut spec = ChainSpec::mainnet();
        spec.pq_fork_epoch = Some(Epoch::new(0));
        let forks = ForkContext::new::<MainnetEthSpec>(Slot::new(0), Hash256::ZERO, &spec);
        assert!(configured_topics::<MainnetEthSpec>(&spec, &forks).is_empty());

        let spec = ChainSpec::mainnet();
        let forks = ForkContext::new::<MainnetEthSpec>(Slot::new(0), Hash256::ZERO, &spec);
        assert!(
            configured_categories::<MainnetEthSpec>(&spec, &forks)
                .iter()
                .any(|(_, category)| *category == 1)
        );
        assert!(configured_topics::<MainnetEthSpec>(&spec, &forks).is_empty());
    }
}
