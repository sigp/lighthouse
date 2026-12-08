use crate::common::{fork_context, spec_with_all_forks_enabled};
use lighthouse_network::discovery::load_enr_from_disk;
use lighthouse_network::rpc::methods::MetaDataV2;
use lighthouse_network::service::{Network, utils::METADATA_FILENAME};
use lighthouse_network::{Context, Eth2Enr, GossipTopic, NetworkConfig, NetworkGlobals, Subnet};
use ssz::{Decode, Encode};
use std::net::Ipv4Addr;
use std::path::Path;
use std::sync::Arc;
use task_executor::test_utils::TestRuntime;
use types::{ChainSpec, EnrForkId, ForkContext, ForkName, Spec};

type E = Spec;

async fn build_network(
    runtime: &TestRuntime,
    path: &Path,
    fork: ForkName,
    spec: Arc<ChainSpec>,
    subscribe_all_subnets: bool,
) -> (Network<E>, Arc<NetworkGlobals<E>>, Arc<ForkContext>) {
    let mut config = NetworkConfig::default();
    config.network_dir = path.to_path_buf();
    config.disable_discovery = true;
    config.subscribe_all_subnets = subscribe_all_subnets;
    config.set_ipv4_listening_address(Ipv4Addr::LOCALHOST, 0, 0, 0);
    let context = Arc::new(fork_context(fork, &spec));
    let (network, globals) = Network::<E>::new(
        runtime.task_executor.clone(),
        Context {
            config: Arc::new(config),
            enr_fork_id: EnrForkId {
                fork_digest: context.current_fork_digest(),
                ..Default::default()
            },
            fork_context: context.clone(),
            chain_spec: spec.clone(),
            libp2p_registry: None,
        },
        spec.custody_requirement,
        lighthouse_network::identity::Keypair::generate_secp256k1(),
    )
    .await
    .unwrap();
    (network, globals, context)
}

fn check_advertisement(globals: &NetworkGlobals<E>, attnets: [u8; 8], syncnets: [u8; 1]) {
    for enr in [
        globals.local_enr(),
        load_enr_from_disk(&globals.config.network_dir).unwrap(),
    ] {
        assert_eq!(
            enr.attestation_bitfield::<E>().unwrap().as_ssz_bytes(),
            attnets
        );
        assert_eq!(
            enr.sync_committee_bitfield::<E>().unwrap().as_ssz_bytes(),
            syncnets
        );
    }
    let stored = std::fs::read(globals.config.network_dir.join(METADATA_FILENAME)).unwrap();
    let persisted = MetaDataV2::<E>::from_ssz_bytes(&stored).unwrap();
    let metadata = globals.local_metadata.read();
    assert_eq!(metadata.attnets().as_ssz_bytes(), attnets);
    assert_eq!(metadata.syncnets().unwrap().as_ssz_bytes(), syncnets);
    assert_eq!(persisted.attnets, *metadata.attnets());
    assert_eq!(persisted.syncnets, *metadata.syncnets().unwrap());
    assert_eq!(persisted.seq_number, *metadata.seq_number());
}

fn check_pq_topics(network: &Network<E>, digest: [u8; 4]) {
    let mut attestation_subnets = vec![];
    for subnet in network
        .gossipsub()
        .topics()
        .map(|hash| GossipTopic::decode(hash.as_str()).unwrap())
        .filter(|topic| topic.fork_digest == digest)
        .filter_map(|topic| topic.subnet_id())
    {
        match subnet {
            Subnet::Attestation(id) => attestation_subnets.push(*id),
            Subnet::SyncCommittee(id) => panic!("Unexpected PQ sync committee subnet {id:?}"),
            Subnet::DataColumn(_) => continue,
        }
    }
    attestation_subnets.sort_unstable();
    assert_eq!(attestation_subnets, (0..16).collect::<Vec<_>>());
}

#[tokio::test]
async fn pq_at_genesis_advertises_only_the_active_subnets() {
    let runtime = TestRuntime::default();
    let path = tempfile::tempdir().unwrap();
    let spec = Arc::new(ForkName::Pq.make_genesis_spec(spec_with_all_forks_enabled()));
    let (mut network, globals, context) =
        build_network(&runtime, path.path(), ForkName::Pq, spec, true).await;
    check_advertisement(&globals, [0; 8], [0]);

    let digest = context.current_fork_digest();
    network.subscribe_new_fork_topics(ForkName::Pq, digest);
    network.update_core_subnet_advertisement();
    check_advertisement(&globals, [255, 255, 0, 0, 0, 0, 0, 0], [0]);
    check_pq_topics(&network, digest);

    let seq = *globals.local_metadata.read().seq_number();
    network.update_core_subnet_advertisement();
    assert_eq!(*globals.local_metadata.read().seq_number(), seq);
}

#[tokio::test]
async fn pq_transition_clears_legacy_subnet_advertisements() {
    let runtime = TestRuntime::default();
    let spec = Arc::new(spec_with_all_forks_enabled());
    for subscribe_all in [true, false] {
        let path = tempfile::tempdir().unwrap();
        let (mut network, globals, context) = build_network(
            &runtime,
            path.path(),
            ForkName::Gloas,
            spec.clone(),
            subscribe_all,
        )
        .await;
        network.subscribe_new_fork_topics(ForkName::Gloas, context.current_fork_digest());
        if subscribe_all {
            network.update_core_subnet_advertisement();
            check_advertisement(&globals, [255; 8], [15]);
        } else {
            network.update_enr_subnet(Subnet::Attestation(1.into()), true);
            network.update_enr_subnet(Subnet::Attestation(17.into()), true);
            network.update_enr_subnet(Subnet::SyncCommittee(0.into()), true);
            check_advertisement(&globals, [2, 0, 2, 0, 0, 0, 0, 0], [1]);
        }

        let pq_context = fork_context(ForkName::Pq, &spec);
        let digest = pq_context.current_fork_digest();
        network.subscribe_new_fork_topics(ForkName::Pq, digest);
        context.update_current_fork(ForkName::Pq, digest, pq_context.current_fork_epoch());
        network.update_fork_version(EnrForkId {
            fork_digest: digest,
            ..Default::default()
        });

        let expected = if subscribe_all {
            [255, 255, 0, 0, 0, 0, 0, 0]
        } else {
            [2, 0, 0, 0, 0, 0, 0, 0]
        };
        check_advertisement(&globals, expected, [0]);
        let seq = *globals.local_metadata.read().seq_number();
        network.update_enr_subnet(Subnet::Attestation(17.into()), true);
        network.update_enr_subnet(Subnet::SyncCommittee(0.into()), true);
        network.update_core_subnet_advertisement();
        check_advertisement(&globals, expected, [0]);
        assert_eq!(*globals.local_metadata.read().seq_number(), seq);
        if subscribe_all {
            check_pq_topics(&network, digest);
        }
    }
}

#[tokio::test]
#[ignore = "installs a process-wide recorder; run this native loopback test in isolation"]
async fn vote_profiles_observe_native_gossip_and_effective_subnet_changes() {
    use lighthouse_network::{MessageAcceptance, NetworkEvent, PubsubMessage, Topic};
    use pq_measurement::{Recorder, cl_votes};
    use std::time::{Duration, SystemTime, UNIX_EPOCH};
    use types::{
        AttestationData, Checkpoint, EthSpec, Hash256, PayloadAttestationData,
        PayloadAttestationMessagePq, SingleAttestation, SingleAttestationPq, XmssSignature,
    };

    let runtime = TestRuntime::default();
    let paths = [tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap()];
    let spec = Arc::new(ForkName::Pq.make_genesis_spec(spec_with_all_forks_enabled()));
    // Create the uninstrumented peer before installing the process observer.
    let (mut peer, _, _) =
        build_network(&runtime, paths[0].path(), ForkName::Pq, spec.clone(), false).await;
    let profiles = cl_votes::Profiles::parse(
        "cl-ptc,cl-attestation",
        Some("6"),
        Some("4"),
        E::slots_per_epoch(),
    )
    .unwrap();
    let genesis = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
        - 1188;
    let endpoint = std::env::var("LIGHTHOUSE_VOTE_NETWORK_TEST_ENDPOINT")
        .unwrap_or_else(|_| "http://127.0.0.1:9".into());
    let mut config = pq_measurement::Config::new(
        endpoint,
        "vote-network-test",
        "lighthouse-bn",
        "{}".parse().unwrap(),
    )
    .unwrap();
    config.pq_enabled = false;
    config.vote_config = Some(cl_votes::Config {
        profiles,
        genesis_root: format!("0x{:064x}", 0),
        genesis_time: genesis,
        slot_duration: Duration::from_secs(12),
        client_revision: "network-test".into(),
        deployment_ref: "native-gossip-fixture".into(),
    });
    let recorder = Recorder::start(config).unwrap();
    assert!(pq_measurement::install_global(recorder.clone()).is_ok());

    let (mut network, _, fork_context) =
        build_network(&runtime, paths[1].path(), ForkName::Pq, spec, false).await;
    let digest = fork_context.current_fork_digest();
    let attestation_topic = GossipTopic::new(
        lighthouse_network::types::GossipKind::Attestation(0.into()),
        Default::default(),
        digest,
    );
    let ptc_topic = GossipTopic::new(
        lighthouse_network::types::GossipKind::PayloadAttestation,
        Default::default(),
        digest,
    );
    assert!(network.subscribe(attestation_topic.clone()));
    assert!(network.subscribe(attestation_topic.clone())); // Native no-op.
    assert!(network.subscribe(ptc_topic.clone()));
    assert!(peer.subscribe(attestation_topic.clone()));
    assert!(peer.subscribe(ptc_topic.clone()));

    let address = tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            if let NetworkEvent::NewListenAddr(addr) = network.next_event().await
                && addr
                    .iter()
                    .any(|p| matches!(p, lighthouse_network::multiaddr::Protocol::Tcp(_)))
            {
                break addr;
            }
        }
    })
    .await
    .unwrap();
    peer.testing_dial(address).unwrap();
    let ready = async {
        let tick = tokio::time::sleep(Duration::from_secs(2));
        tokio::pin!(tick);
        loop {
            tokio::select! {
                _ = peer.next_event() => {},
                _ = network.next_event() => {},
                _ = &mut tick => break,
            }
        }
    };
    ready.await;

    let attestation = |slot| {
        PubsubMessage::<E>::Attestation(Box::new((
            0.into(),
            SingleAttestation::Pq(SingleAttestationPq {
                committee_index: 2,
                attester_index: 0,
                data: AttestationData {
                    slot,
                    index: 1,
                    beacon_block_root: Hash256::ZERO,
                    source: Checkpoint::default(),
                    target: Checkpoint::default(),
                },
                signature: XmssSignature::empty(),
            }),
        )))
    };
    let ptc = |slot| {
        PubsubMessage::<E>::PayloadAttestationPq(Box::new(PayloadAttestationMessagePq {
            validator_index: 0,
            data: PayloadAttestationData {
                slot,
                beacon_block_root: Hash256::ZERO,
                payload_present: true,
                blob_data_available: false,
            },
            signature: XmssSignature::empty(),
        }))
    };

    let epoch = E::slots_per_epoch();
    for (topic, vote) in [
        (attestation_topic.clone(), attestation((epoch + 4).into())),
        (attestation_topic.clone(), attestation((epoch + 5).into())),
        (ptc_topic.clone(), ptc((epoch + 6).into())),
        (ptc_topic.clone(), ptc((epoch + 7).into())),
    ] {
        peer.gossipsub_mut()
            .publish(Topic::from(topic), vote.encode(Default::default()))
            .unwrap();
    }

    let published = attestation((epoch * 2 + 4).into());
    let observation =
        cl_votes::publication(&recorder, published.vote_metadata(profiles).unwrap()).unwrap();
    network.publish_observed([lighthouse_network::service::ObservedPublication {
        message: published,
        cl: None,
        pq_handoff: None,
        vote: Some(observation),
    }]);

    tokio::time::timeout(Duration::from_secs(5), async {
        let mut messages = 0;
        while messages < 4 {
            tokio::select! {
                _ = peer.next_event() => {},
                event = network.next_event() => {
                    if let NetworkEvent::PubsubMessage { id, source, .. } = event {
                        // A rejected payload still had an actual complete pre-validation delivery.
                        network.report_message_validation_result(&source, id, MessageAcceptance::Reject);
                        messages += 1;
                    }
                },
            }
        }
    }).await.unwrap();

    assert!(network.unsubscribe(attestation_topic.clone()));
    assert!(!network.unsubscribe(attestation_topic));
    let _ = recorder.shutdown(Duration::from_secs(3)).await;
    let counters = recorder.snapshot();
    let generated = |event| {
        counters
            .families
            .iter()
            .find(|(name, _)| *name == event)
            .unwrap()
            .1
            .generated
    };
    assert_eq!(generated("eth.cl.context"), 2);
    assert_eq!(generated("eth.cl.object_received"), 2);
    assert_eq!(generated("eth.cl.object_publication"), 1);
    assert_eq!(generated("eth.cl.attestation_subscription"), 3);
    assert_eq!(generated("eth.cl.object_processed"), 0);
}
