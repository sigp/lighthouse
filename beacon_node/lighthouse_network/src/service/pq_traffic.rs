//! Complete and partial gossip payload-copy accounting. All observer callbacks and timer drains run on
//! the owning network task. No traffic is inferred from publication recipient estimates.

use crate::NetworkConfig;
use crate::types::{GossipEncoding, GossipKind, GossipTopic};
use libp2p::gossipsub::{PayloadDirection, TopicHash};
use pq_measurement::traffic::{Collector, CopyBasis, Direction, Encoding, Limits, Scope, Topic};
use std::sync::Arc;
use std::time::Duration;
use types::{ChainSpec, EthSpec, ForkContext, ForkName};

pub(super) struct PqTraffic {
    collector: Option<Arc<Collector>>,
    bandwidth: Option<Arc<pq_measurement::bandwidth::Collector>>,
    categories: Arc<Vec<(String, usize)>>,
    interval: tokio::time::Interval,
}

impl PqTraffic {
    pub(super) fn new<E: EthSpec>(
        spec: &ChainSpec,
        forks: &ForkContext,
        config: &NetworkConfig,
    ) -> Result<Option<Self>, String> {
        let recorder = pq_measurement::bandwidth_global().or_else(pq_measurement::global);
        let Some(recorder) = recorder else {
            return Ok(None);
        };
        let bandwidth_enabled = pq_measurement::bandwidth_global().is_some();
        let names = if pq_measurement::global().is_some() {
            configured_topics(spec, forks)
        } else {
            vec![]
        };
        if names.is_empty() && !bandwidth_enabled {
            return Ok(None);
        }
        let topics:Vec<Topic> = names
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
        let categories = Arc::new(if bandwidth_enabled {
            configured_categories::<E>(spec, forks)
        } else {
            vec![]
        });
        let envelope = categories.iter().any(|(_, c)| *c == 3);
        let da = categories.iter().any(|(_, c)| *c == 4);
        let exact_mirror = categories
            .iter()
            .filter(|(_, c)| *c == 1)
            .all(|(name, _)| topics.iter().any(|t| t.name == *name));
        let (collector, bandwidth) = if bandwidth_enabled {
            (
                None,
                Some(pq_measurement::bandwidth::Collector::new(
                    recorder.clone(),
                    topics,
                    config.enable_partial_columns && da,
                    envelope,
                    da,
                    exact_mirror,
                )?),
            )
        } else {
            (
                Some(Collector::new(recorder.clone(), topics, Limits::default())?),
                None,
            )
        };
        let mut interval = tokio::time::interval_at(
            tokio::time::Instant::now() + Duration::from_secs(1),
            Duration::from_secs(1),
        );
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        Ok(Some(Self {
            collector,
            bandwidth,
            categories,
            interval,
        }))
    }

    pub(super) fn observer(
        &self,
    ) -> impl Fn(PayloadDirection, &TopicHash, usize) + Send + Sync + 'static {
        let collector = self.collector.clone();
        let bandwidth = self.bandwidth.clone();
        let categories = self.categories.clone();
        move |direction, topic, bytes| {
            let direction = match direction {
                PayloadDirection::Inbound => Direction::Rx,
                PayloadDirection::Outbound => Direction::Tx,
            };
            if let Some(collector) = &collector {
                collector.observe(direction, topic.as_str(), bytes);
            }
            if let Some(bandwidth) = &bandwidth
                && let Ok(index) =
                    categories.binary_search_by(|(name, _)| name.as_str().cmp(topic.as_str()))
            {
                if let Some((_, category)) = categories.get(index) {
                    bandwidth.observe(direction, *category, topic.as_str(), bytes);
                }
            }
        }
    }

    pub(super) fn has_bandwidth(&self) -> bool {
        self.bandwidth.is_some()
    }

    pub(super) fn partial_observer(
        &self,
    ) -> impl Fn(PayloadDirection, &TopicHash, Option<usize>, Option<usize>) + Send + Sync + 'static
    {
        let bandwidth = self.bandwidth.clone();
        let categories = self.categories.clone();
        move |direction, topic, body, metadata| {
            let Some(c) = &bandwidth else {
                return;
            };
            let Ok(index) =
                categories.binary_search_by(|(name, _)| name.as_str().cmp(topic.as_str()))
            else {
                return;
            };
            if categories.get(index).map(|(_, c)| *c) != Some(4) {
                return;
            }
            let direction = match direction {
                PayloadDirection::Inbound => Direction::Rx,
                PayloadDirection::Outbound => Direction::Tx,
            };
            c.observe_parts(direction, topic.as_str(), body, metadata);
        }
    }

    pub(super) fn flush(&self) {
        if let Some(c) = &self.collector {
            c.tick();
        }
        if let Some(c) = &self.bandwidth {
            c.tick();
        }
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

fn configured_topics(spec: &ChainSpec, forks: &ForkContext) -> Vec<String> {
    let mut names = spec
        .all_digest_epochs()
        .filter(|epoch| spec.fork_name_at_epoch(*epoch) == ForkName::Pq)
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
        if let Some(c) = &self.bandwidth {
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
            assert!(
                categories.iter().any(|(_, c)| *c == category),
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
    fn aggregate_traffic_allowlist_uses_configured_pq_digest_only() {
        let mut spec = ChainSpec::mainnet();
        let forks = ForkContext::new::<MainnetEthSpec>(Slot::new(0), Hash256::ZERO, &spec);
        assert!(configured_topics(&spec, &forks).is_empty());
        spec.pq_fork_epoch = Some(Epoch::new(0));
        let forks = ForkContext::new::<MainnetEthSpec>(Slot::new(0), Hash256::ZERO, &spec);
        let topics = configured_topics(&spec, &forks);
        assert!(!topics.is_empty());
        assert!(topics.iter().all(|topic| {
            topic.contains("/beacon_aggregate_and_proof/") && topic.ends_with("/ssz_snappy")
        }));
        let mut unique = topics.clone();
        unique.sort_unstable();
        unique.dedup();
        assert_eq!(unique, topics);
        // A different genesis root has a different valid topic set: arbitrary remote topics
        // cannot extend this allowlist or allocate measurement state.
        let other =
            ForkContext::new::<MainnetEthSpec>(Slot::new(0), Hash256::repeat_byte(1), &spec);
        assert!(
            topics
                .iter()
                .all(|topic| !configured_topics(&spec, &other).contains(topic))
        );
    }
}
