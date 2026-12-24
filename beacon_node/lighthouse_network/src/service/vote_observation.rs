//! Serialized GossipSub membership and vote observation at the network owner.
use crate::types::{GossipKind, GossipTopic};
use eth_telemetry::{
    Recorder,
    cl_votes::{self, Profile, Profiles, Receipts, Route, Stamp, Subscription, Vote},
};
use libp2p::gossipsub::TopicHash;
use std::{
    collections::BTreeMap,
    pin::Pin,
    sync::Arc,
    time::{Duration, Instant, SystemTime},
};
use tokio::time::{Sleep, sleep};
use types::{ForkContext, ForkName};

pub(super) struct Observer {
    recorder: Arc<Recorder>,
    pub profiles: Profiles,
    receipts: Receipts,
    history: Option<History>,
}

impl Observer {
    pub fn new() -> Option<Self> {
        let recorder = cl_votes::recorder()?.clone();
        let profiles = cl_votes::profiles();
        Some(Self {
            history: profiles
                .profile_enabled(Profile::Attestation)
                .then(History::new),
            receipts: Receipts::new(recorder.clone()),
            recorder,
            profiles,
        })
    }

    pub fn received(
        &mut self,
        vote: Vote,
        route: Route,
        native_topic: &str,
        id: &[u8],
        (mono, wall): (Instant, SystemTime),
        signed_vote_root: impl FnOnce() -> Option<[u8; 32]>,
    ) {
        let stamp = Stamp::capture(&self.recorder, mono, wall);
        self.receipts
            .observe(vote, route, native_topic, id, stamp, signed_vote_root);
    }

    pub fn decode_failed(&self, profile: Profile) {
        if self.profiles.profile_enabled(profile) {
            self.recorder
                .record_summary_eviction("eth.cl.object_received");
        }
    }

    pub fn refresh<'a>(
        &mut self,
        current: [u8; 4],
        target: Option<[u8; 4]>,
        forks: &ForkContext,
        topics: impl Iterator<Item = &'a TopicHash>,
    ) {
        let Some(history) = &mut self.history else {
            return;
        };
        let recorder = &self.recorder;
        let now = Stamp::now(recorder);
        let (epoch, until_next) = cl_votes::subscription_epoch(recorder, now);
        let epoch = epoch.max(history.epoch.unwrap_or_default());
        let losses = cl_votes::subscription_loss_generation(recorder);
        let recovered = losses != history.losses;
        let needs_target = target.is_some_and(|digest| {
            !history
                .streams
                .get(&digest)
                .is_some_and(|stream| stream.active)
        });
        let refresh = history.epoch != Some(epoch)
            || history.current != Some(current)
            || recovered
            || history.dirty
            || needs_target;
        if !refresh {
            history.reset_timer(until_next);
            return;
        }

        history.epoch = Some(epoch);
        history.current = Some(current);
        history.losses = losses;
        history.dirty = false;
        // GossipSub's current topics are native membership. NetworkGlobals also
        // includes requested subscriptions rejected by the native transport.
        let mut memberships = BTreeMap::<[u8; 4], u64>::new();
        for digest in [Some(current), target].into_iter().flatten() {
            if forks
                .get_fork_from_context_bytes(digest)
                .is_some_and(|fork| fork.electra_enabled())
            {
                memberships.insert(digest, 0);
            }
        }
        for native_topic in topics {
            if let Ok(topic) = GossipTopic::decode(native_topic.as_str())
                && let Some((
                    Profile::Attestation,
                    Route {
                        digest,
                        subnet: Some(subnet),
                    },
                )) = route(&topic, forks)
                && let Some(bit) = 1_u64.checked_shl(u32::try_from(subnet).unwrap_or(u32::MAX))
            {
                *memberships.entry(digest).or_default() |= bit;
            }
        }
        // No asynchronous operation occurs between inspecting membership and stamping it.
        let observed = Stamp::now(recorder);
        for (digest, stream) in &mut history.streams {
            if stream.active && !memberships.contains_key(digest) {
                stream.active = false;
            }
        }
        for (digest, members) in memberships {
            let stream = history.streams.entry(digest).or_default();
            if stream.next_seq != 0 && (!stream.active || stream.members != members) {
                // Actual membership disagreed with our continuous observations, or the stream
                // had stopped. This gap leaves the preceding interval unknown before recovery.
                recorder.record_summary_eviction("eth.cl.attestation_subscription");
                stream.next_seq = stream.next_seq.saturating_add(1);
            }
            stream.active = true;
            stream.members = members;
            history.dirty |=
                !stream.emit(recorder, digest, Subscription::Snapshot(members), observed);
        }
        history.reset_timer(until_next);
    }

    pub fn changed(&mut self, digest: [u8; 4], subnet: u64, subscribed: bool) {
        let Some(history) = &mut self.history else {
            return;
        };
        let observed = Stamp::now(&self.recorder);
        let Some(stream) = history.streams.get_mut(&digest) else {
            return;
        };
        let Some(bit) = 1_u64.checked_shl(u32::try_from(subnet).unwrap_or(u32::MAX)) else {
            self.recorder
                .record_summary_eviction("eth.cl.attestation_subscription");
            stream.next_seq = stream.next_seq.saturating_add(1);
            history.dirty = true;
            return;
        };
        let change = if subscribed {
            stream.members |= bit;
            Subscription::Subscribe(subnet)
        } else {
            stream.members &= !bit;
            Subscription::Unsubscribe(subnet)
        };
        history.dirty |= !stream.emit(&self.recorder, digest, change, observed);
    }

    pub fn subscriptions_enabled(&self) -> bool {
        self.history.is_some()
    }
}

struct History {
    timer: Pin<Box<Sleep>>,
    epoch: Option<u64>,
    current: Option<[u8; 4]>,
    losses: u64,
    dirty: bool,
    // Only known digests from the pinned, finite fork schedule enter this map.
    // Retired streams retain their sequence if native membership later resumes.
    streams: BTreeMap<[u8; 4], Stream>,
}

impl History {
    fn new() -> Self {
        Self {
            timer: Box::pin(sleep(Duration::ZERO)),
            epoch: None,
            current: None,
            losses: 0,
            dirty: false,
            streams: BTreeMap::new(),
        }
    }

    fn reset_timer(&mut self, until_next: Duration) {
        self.timer
            .as_mut()
            .reset(tokio::time::Instant::now() + until_next.min(Duration::from_secs(1)));
    }
}

#[derive(Default)]
struct Stream {
    next_seq: u64,
    members: u64,
    active: bool,
}

impl Stream {
    fn emit(
        &mut self,
        recorder: &Recorder,
        digest: [u8; 4],
        change: Subscription,
        observed: Stamp,
    ) -> bool {
        let seq = self.next_seq;
        self.next_seq = seq.saturating_add(1);
        cl_votes::observe_subscription(recorder, digest, seq, change, observed)
    }
}

pub(super) async fn wait_tick(observer: &mut Option<Observer>) {
    match observer
        .as_mut()
        .and_then(|observer| observer.history.as_mut())
    {
        Some(history) => history.timer.as_mut().await,
        None => std::future::pending().await,
    }
}

pub(super) fn route(topic: &GossipTopic, forks: &ForkContext) -> Option<(Profile, Route)> {
    let (profile, subnet) = match topic.kind() {
        GossipKind::Attestation(subnet) => (Profile::Attestation, Some(u64::from(*subnet))),
        GossipKind::PayloadAttestation => (Profile::Ptc, None),
        _ => return None,
    };
    let fork = *forks.get_fork_from_context_bytes(topic.fork_digest)?;
    let supported = match profile {
        Profile::Attestation => fork.electra_enabled(),
        Profile::Ptc => fork == ForkName::Izar || fork.gloas_enabled(),
    };
    supported.then_some((
        profile,
        Route {
            digest: topic.fork_digest,
            subnet,
        },
    ))
}

pub(super) fn is_vote_topic(topic: &str) -> bool {
    topic.split('/').nth(3).is_some_and(|kind| {
        kind.starts_with(crate::types::BEACON_ATTESTATION_PREFIX)
            || kind == crate::types::PAYLOAD_ATTESTATION
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::service::{Network, NetworkEvent, ObservedPublication, PubsubMessage};
    use crate::types::GossipEncoding;
    use crate::{Context, NetworkConfig};
    use eth_telemetry::{Config, Protocol, Recorder, install_global};
    use std::net::Ipv4Addr;
    use std::path::Path;
    use task_executor::test_utils::TestRuntime;
    use types::{
        AttestationData, BeaconBlock, ChainSpec, EnrForkId, EthSpec, Hash256, MainnetEthSpec,
        PayloadAttestationData, PayloadAttestationMessageByFork, PayloadAttestationMessageIzar,
        SignedBeaconBlock, SingleAttestationIzar, Slot,
    };

    use xmss::XmssSignature;

    type E = MainnetEthSpec;

    async fn node(
        runtime: &TestRuntime,
        spec: &Arc<ChainSpec>,
        forks: &Arc<ForkContext>,
        path: &Path,
    ) -> Network<E> {
        let mut config = NetworkConfig {
            network_dir: path.to_path_buf(),
            disable_discovery: true,
            disable_quic_support: true,
            ..NetworkConfig::default()
        };
        config.set_ipv4_listening_address(Ipv4Addr::LOCALHOST, 0, 0, 0);
        Network::new(
            runtime.task_executor.clone(),
            Context {
                config: Arc::new(config),
                enr_fork_id: EnrForkId {
                    fork_digest: forks.current_fork_digest(),
                    ..Default::default()
                },
                fork_context: forks.clone(),
                chain_spec: spec.clone(),
                libp2p_registry: None,
            },
            spec.custody_requirement,
            libp2p::identity::Keypair::generate_secp256k1(),
        )
        .await
        .unwrap()
        .0
    }

    fn attestation(slot: u64, root: u8) -> PubsubMessage<E> {
        PubsubMessage::AttestationIzar(Box::new((
            0u64.into(),
            SingleAttestationIzar {
                committee_index: 3,
                attester_index: 5,
                data: AttestationData {
                    slot: Slot::new(slot),
                    beacon_block_root: Hash256::repeat_byte(root),
                    ..Default::default()
                },
                signature: XmssSignature::empty(),
            },
        )))
    }

    fn ptc(slot: u64, root: u8) -> PubsubMessage<E> {
        PubsubMessage::PayloadAttestation(PayloadAttestationMessageByFork::Izar(Box::new(
            PayloadAttestationMessageIzar {
                validator_index: 6,
                data: PayloadAttestationData {
                    slot: Slot::new(slot),
                    beacon_block_root: Hash256::repeat_byte(root),
                    blob_data_available: true,
                    payload_present: true,
                },
                signature: XmssSignature::empty(),
            },
        )))
    }

    #[tokio::test]
    async fn orbit_votes_use_native_topics_signed_identity_and_independent_schedules() {
        let profiles = Profiles::parse(
            "cl-attestation,cl-ptc",
            Some("4,6,10,18,26"),
            Some("4,8,16,24"),
            E::slots_per_epoch(),
        )
        .unwrap();
        assert!(profiles.includes(Profile::Ptc, 36));
        assert!(profiles.includes(Profile::Attestation, 36));
        assert!(!profiles.includes(Profile::Ptc, 40));
        assert!(!profiles.includes(Profile::Attestation, 38));
        assert!(!profiles.includes(Profile::Ptc, 5));
        assert!(Profiles::parse("cl", Some("4"), None, 32).is_err());

        let runtime = TestRuntime::default();
        let spec = Arc::new(ForkName::Izar.make_genesis_spec(E::default_spec()));
        assert_eq!(spec.attestation_subnet_count_izar, 1);
        let genesis_root = Hash256::repeat_byte(3);
        let forks = Arc::new(ForkContext::new::<E>(Slot::new(0), genesis_root, &spec));
        let remote_path = tempfile::tempdir().unwrap();
        // Start the remote node before enabling the local recorder. Only one instance in this
        // test process observes membership and receipt, matching a production network owner.
        let mut remote = node(&runtime, &spec, &forks, remote_path.path()).await;

        let genesis = SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs()
            .saturating_sub(12 * 30);
        let genesis_hex = format!("{genesis_root:#x}");
        let mut config = Config::new("http://127.0.0.1:1", "orbit-votes-test", "test").unwrap();
        let collector_enabled =
            if let Ok(endpoint) = std::env::var("LIGHTHOUSE_ORBIT_VOTE_TEST_COLLECTOR") {
                config.endpoint = endpoint.clone();
                config.settings.endpoint = endpoint;
                config.settings.protocol = Protocol::HttpProtobuf;
                true
            } else {
                false
            };
        config.cl_context_data = Some(eth_telemetry::cl::context(
            &genesis_hex,
            genesis,
            Duration::from_secs(12),
            "orbit-votes-test",
            "test",
            false,
            true,
            eth_telemetry::client::NETWORK_LIBRARY_REVISION,
        ));
        // The wire replay checks that the bandwidth context is independent of vote sampling.
        if collector_enabled {
            config.bandwidth_context_data = Some(serde_json::json!({
                "network":"orbit-test", "genesis_validators_root":genesis_hex,
                "genesis_time_unix_ns": Duration::from_secs(genesis).as_nanos().to_string(),
                "slot_duration_ns":Duration::from_secs(12).as_nanos().to_string(),
                "client_version":"orbit-votes-test", "network_library_revision":eth_telemetry::client::NETWORK_LIBRARY_REVISION,
                "instrumentation_revision":"orbit-votes-test", "deployment_ref":"test", "subscription_config_ref":"test"
            }));
        }
        config.vote_config = Some(cl_votes::Config {
            profiles,
            genesis_root: genesis_hex,
            genesis_time: genesis,
            slot_duration: Duration::from_secs(12),
            client_revision: "orbit-votes-test".into(),
            deployment_ref: "test".into(),
            producer_ref: Some("orbit-vote-test-vc".into()),
        });
        let recorder = Recorder::start(config).unwrap();
        assert!(install_global(recorder.clone()).is_ok());
        let local_path = tempfile::tempdir().unwrap();
        let mut local = node(&runtime, &spec, &forks, local_path.path()).await;

        let digest = forks.current_fork_digest();
        let topics = [
            GossipKind::Attestation(0u64.into()),
            GossipKind::PayloadAttestation,
            GossipKind::BeaconBlock,
        ]
        .map(|kind| GossipTopic::new(kind, GossipEncoding::default(), digest));
        for topic in topics {
            assert!(local.subscribe(topic.clone()));
            assert!(remote.subscribe(topic));
        }

        let listen = tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                if let NetworkEvent::NewListenAddr(address) = local.next_event().await {
                    break address;
                }
            }
        })
        .await
        .unwrap();
        remote
            .swarm
            .dial(listen.with(libp2p::multiaddr::Protocol::P2p(local.local_peer_id)))
            .unwrap();
        tokio::time::timeout(Duration::from_secs(8), async {
            loop {
                let local_ready = local
                    .gossipsub()
                    .all_peers()
                    .any(|(_, topics)| topics.len() >= 3);
                let remote_ready = remote
                    .gossipsub()
                    .all_peers()
                    .any(|(_, topics)| topics.len() >= 3);
                if local_ready && remote_ready {
                    break;
                }
                tokio::select! {
                    _ = local.next_event() => {}
                    _ = remote.next_event() => {}
                    _ = tokio::time::sleep(Duration::from_millis(10)) => {}
                }
            }
        })
        .await
        .unwrap();

        local.publish_observed(
            [attestation(4, 4), ptc(4, 4), attestation(5, 4), ptc(5, 4)].map(|message| {
                let vote = message.vote_metadata(profiles).and_then(|vote| {
                    cl_votes::publication(&recorder, vote, || message.signed_vote_root())
                });
                ObservedPublication {
                    message,
                    cl: None,
                    vote,
                }
            }),
        );
        let mut block = BeaconBlock::<E>::empty(&spec);
        *block.slot_mut() = Slot::new(5);
        let block = SignedBeaconBlock::from_block(block, Arc::new(XmssSignature::empty())).unwrap();
        remote.publish(vec![
            attestation(4, 8),
            ptc(4, 8),
            attestation(5, 8),
            ptc(5, 8),
            PubsubMessage::BeaconBlock(Arc::new(block)),
        ]);
        tokio::time::timeout(Duration::from_secs(8), async {
            let mut deliveries = 0;
            while deliveries < 5 {
                tokio::select! {
                    event = local.next_event() => {
                        if matches!(event, NetworkEvent::PubsubMessage { .. }) {
                            deliveries += 1;
                        }
                    }
                    _ = remote.next_event() => {}
                }
            }
        })
        .await
        .unwrap();
        let _ = recorder.shutdown(Duration::from_secs(4)).await;
        let snapshot = recorder.snapshot();
        let generated = |event| {
            snapshot
                .families
                .iter()
                .find(|(name, _)| *name == event)
                .unwrap()
                .1
                .generated
        };
        assert_eq!(generated("eth.cl.object_received"), 3);
        assert_eq!(generated("eth.cl.object_publication"), 2);
        assert!(generated("eth.cl.attestation_subscription") >= 2);
        assert_eq!(
            generated("eth.cl.traffic_context"),
            u64::from(collector_enabled)
        );
    }
}
