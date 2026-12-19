use super::*;
use crate::NetworkConfig;
use std::sync::atomic::{AtomicBool, Ordering};
use task_executor::test_utils::TestRuntime;
use types::Spec;

#[tokio::test]
async fn attester_slashing_retries_across_activation() {
    let dir = tempfile::tempdir().unwrap();
    let mut config = NetworkConfig {
        network_dir: dir.path().to_owned(),
        disable_discovery: true,
        disable_quic_support: true,
        upnp_enabled: false,
        ..NetworkConfig::default()
    };
    config.set_ipv4_listening_address(std::net::Ipv4Addr::LOCALHOST, 0, 0, 0);
    let runtime = TestRuntime::default();
    let spec = Arc::new(Spec::default_spec());
    let fork_context = ForkContext::new::<Spec>(Slot::new(0), Default::default(), &spec);
    let digest = fork_context.current_fork_digest();
    let context = ServiceContext {
        config: Arc::new(config),
        enr_fork_id: EnrForkId::default(),
        fork_context: Arc::new(fork_context),
        chain_spec: spec.clone(),
        attester_slashings_disabled: Box::new(|| false),
        libp2p_registry: None,
    };
    let (mut network, _) = Network::<Spec>::new(
        runtime.task_executor.clone(),
        context,
        spec.custody_requirement,
        libp2p::identity::secp256k1::Keypair::generate().into(),
    )
    .await
    .unwrap();

    let topic = |kind| GossipTopic::new(kind, GossipEncoding::default(), digest);
    let attester = topic(GossipKind::AttesterSlashing);
    let proposer = topic(GossipKind::ProposerSlashing);
    let retry_attempts = |network: &mut Network<Spec>, topic: &GossipTopic| {
        // A synthetic subscription with no connected peers makes every attempted publish fail.
        let failed = metrics::get_int_counter(
            &metrics::GOSSIP_FAILED_LATE_PUBLISH_PER_TOPIC_KIND,
            &[topic.kind().as_ref()],
        )
        .unwrap();
        let before = failed.get();
        network.inject_gs_event(Event::Subscribed {
            peer_id: PeerId::random(),
            topic: Topic::from(topic.clone()).hash(),
            supports_partial: false,
            requests_partial: false,
        });
        failed.get() - before
    };

    network.gossip_cache.insert(attester.clone(), vec![1]);
    network.gossip_cache.insert(attester.clone(), vec![0]);
    network.gossip_cache.insert(proposer.clone(), vec![2]);
    // The first retry precedes activation. The next retry sees the suspension.
    let suspended = AtomicBool::new(false);
    network.attester_slashings_disabled = Box::new(move || suspended.swap(true, Ordering::Relaxed));
    assert_eq!(retry_attempts(&mut network, &attester), 1);
    network.attester_slashings_disabled =
        Box::new(|| panic!("proposer slashing queried the attester policy"));
    assert_eq!(retry_attempts(&mut network, &proposer), 1);
    network.attester_slashings_disabled = Box::new(|| false);
    assert_eq!(
        retry_attempts(&mut network, &attester),
        0,
        "suppressed retries are discarded"
    );
    network.gossip_cache.insert(attester.clone(), vec![3]);
    assert_eq!(retry_attempts(&mut network, &attester), 1);
}
