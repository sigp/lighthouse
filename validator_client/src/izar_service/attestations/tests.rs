use super::*;
use beacon_node_fallback::{CandidateBeaconNode, beacon_head_monitor::HeadEvent};
use eth2::{Timeouts, types::DutiesResponse};
use slot_clock::TestingSlotClock;
use ssz::Encode;
use tokio::sync::{broadcast, mpsc, oneshot};
use types::MinimalEthSpec as E;

async fn mock_node(
    index: usize,
    slot: Slot,
    root: Hash256,
) -> (
    mockito::ServerGuard,
    CandidateBeaconNode,
    [mockito::Mock; 2],
) {
    let mut server = mockito::Server::new_async().await;
    let client = BeaconNodeHttpClient::new(
        server.url().parse().unwrap(),
        Timeouts::set_all(Duration::from_secs(3)),
    );
    let duty = AttesterData {
        pubkey: format!("0x{}", "42".repeat(40))
            .parse::<ValidatorPubkey>()
            .unwrap(),
        validator_index: 7,
        committees_at_slot: 4,
        committee_index: 3,
        committee_length: 1,
        validator_committee_index: 0,
        slot,
    };
    let response = DutiesResponse {
        dependent_root: Hash256::ZERO,
        execution_optimistic: Some(false),
        data: vec![duty],
    };
    let duties = server
        .mock("POST", "/eth/v1/validator/duties/attester/0")
        .with_body(serde_json::to_vec(&response).unwrap())
        .create_async()
        .await;
    let data = AttestationData {
        slot,
        beacon_block_root: root,
        ..Default::default()
    };
    let datum = server
        .mock(
            "GET",
            "/eth/v1/validator/attestation_data?slot=1&committee_index=0",
        )
        .with_body(data.as_ssz_bytes())
        .create_async()
        .await;
    (
        server,
        CandidateBeaconNode::new(client, index),
        [duties, datum],
    )
}

#[tokio::test]
async fn head_event_selects_reporting_node_and_root_mismatch_waits_for_deadline() {
    let slot = Slot::new(1);
    let clock = TestingSlotClock::new(Slot::new(0), Duration::ZERO, Duration::from_secs(12));
    clock.set_slot(1);
    let fallback_root = Hash256::repeat_byte(1);
    let early_root = Hash256::repeat_byte(2);
    let (_fallback_server, fallback, fallback_mocks) = mock_node(0, slot, fallback_root).await;
    let (_early_server, early, early_mocks) = mock_node(1, slot, early_root).await;
    let mut nodes = BeaconNodeFallback::new(
        vec![fallback, early],
        Default::default(),
        vec![],
        Arc::new(E::default_spec()),
    );
    let (sender, _) = broadcast::channel(4);
    nodes.set_head_send(sender.clone());

    for (matches, wait) in [
        (true, Duration::from_secs(10)),
        (false, Duration::from_millis(250)),
    ] {
        let start = Instant::now();
        let inputs =
            attestation_inputs_at_head_or_deadline::<E, _>(&nodes, &clock, slot, &[7], wait);
        tokio::pin!(inputs);
        assert!(futures::poll!(&mut inputs).is_pending());
        sender
            .send(HeadEvent {
                beacon_node_index: 1,
                slot,
                beacon_block_root: if matches { early_root } else { Hash256::ZERO },
            })
            .unwrap();
        let (duties, data) = tokio::time::timeout(Duration::from_secs(3), inputs)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert_eq!(duties[0].committee_index, 3);
        assert_eq!(
            data.beacon_block_root,
            if matches { early_root } else { fallback_root }
        );
        if !matches {
            assert!(start.elapsed() >= wait);
        }
    }
    for mock in early_mocks {
        mock.expect(2).assert_async().await;
    }
    for mock in fallback_mocks {
        mock.expect(1).assert_async().await;
    }
}

#[tokio::test]
async fn no_head_keeps_deadline_fallback() {
    let slot = Slot::new(1);
    let clock = TestingSlotClock::new(Slot::new(0), Duration::ZERO, Duration::from_secs(12));
    clock.set_slot(1);
    let root = Hash256::repeat_byte(3);
    let (_server, node, mocks) = mock_node(0, slot, root).await;
    let nodes = BeaconNodeFallback::new(
        vec![node],
        Default::default(),
        vec![],
        Arc::new(E::default_spec()),
    );
    let start = Instant::now();
    let wait = Duration::from_millis(50);
    let (_, data) =
        attestation_inputs_at_head_or_deadline::<E, _>(&nodes, &clock, slot, &[7], wait)
            .await
            .unwrap()
            .unwrap();
    assert!(start.elapsed() >= wait);
    assert_eq!(data.beacon_block_root, root);
    for mock in mocks {
        mock.assert_async().await;
    }
}

#[tokio::test]
async fn ready_votes_are_posted_while_another_key_is_still_signing() {
    let (release, slow) = oneshot::channel::<()>();
    let (posted, mut received) = mpsc::unbounded_channel();
    let task = tokio::spawn(async move {
        let workers = VoteWorkers::new(2);
        let duties = [(0, Some(slow)), (1, None), (2, None)].into_iter();
        let batches = workers.sign(Slot::new(1), duties, |index, wait| {
            if let Some(wait) = wait {
                wait.blocking_recv().unwrap();
            }
            Ok(index)
        });
        publish_vote_batches(Slot::new(1), batches, |batch| {
            for index in batch {
                posted.send(index).unwrap();
            }
            std::future::ready(Ok(()))
        })
        .await;
    });
    let mut fast = tokio::time::timeout(Duration::from_secs(5), async {
        [
            received.recv().await.unwrap(),
            received.recv().await.unwrap(),
        ]
    })
    .await
    .unwrap();
    fast.sort();
    assert_eq!(fast, [1, 2]);
    release.send(()).unwrap();
    task.await.unwrap();
    assert_eq!(received.recv().await, Some(0));
    assert_eq!(received.recv().await, None);
}
