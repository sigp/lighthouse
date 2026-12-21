// Copyright 2025 Sigma Prime Pty Ltd.
//
// Permission is hereby granted, free of charge, to any person obtaining a
// copy of this software and associated documentation files (the "Software"),
// to deal in the Software without restriction, including without limitation
// the rights to use, copy, modify, merge, publish, distribute, sublicense,
// and/or sell copies of the Software, and to permit persons to whom the
// Software is furnished to do so, subject to the following conditions:
//
// The above copyright notice and this permission notice shall be included in
// all copies or substantial portions of the Software.
//
// THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS
// OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
// FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
// AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
// LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING
// FROM, OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER
// DEALINGS IN THE SOFTWARE.

//! Tests for publishing and fanout functionality.

use super::{DefaultBehaviourTestBuilder, delivery_scoring, record_first_deliveries};
use crate::{
    IdentTopic as Topic,
    config::{Config, ConfigBuilder},
    peer_score::{PeerScoreState, PeerScoreThresholds},
    topic::TopicHash,
    transform::DataTransform,
    types::RpcOut,
};

/// Test local node publish to subscribed topic
#[test]
fn test_publish_without_flood_publishing() {
    // node should:
    // - Send publish message to all peers
    // - Insert message into gs.mcache and gs.received

    // turn off flood publish to test old behaviour
    let config = ConfigBuilder::default()
        .flood_publish(false)
        .build()
        .unwrap();

    let publish_topic = String::from("test_publish");
    let (mut gs, _, queues, topic_hashes) = DefaultBehaviourTestBuilder::default()
        .peer_no(20)
        .topics(vec![publish_topic.clone()])
        .to_subscribe(true)
        .gs_config(config)
        .create_network();

    assert!(
        gs.mesh.contains_key(&topic_hashes[0]),
        "Subscribe should add a new entry to the mesh[topic] hashmap"
    );

    // all peers should be subscribed to the topic
    assert_eq!(
        gs.connected_peers
            .values()
            .filter(|p| p.topics.contains(&topic_hashes[0]))
            .count(),
        20,
        "Peers should be subscribed to the topic"
    );

    // publish on topic
    let publish_data = vec![0; 42];
    gs.publish(Topic::new(publish_topic), publish_data).unwrap();

    // Collect all publish messages
    let publishes = queues
        .into_values()
        .fold(vec![], |mut collected_publish, mut queue| {
            while !queue.is_empty() {
                if let Some(RpcOut::Publish { message, .. }) = queue.try_pop() {
                    collected_publish.push(message);
                }
            }
            collected_publish
        });

    // Transform the inbound message
    let message = &gs
        .data_transform
        .inbound_transform(
            publishes
                .first()
                .expect("Should contain > 0 entries")
                .clone(),
        )
        .unwrap();

    let msg_id = gs.config.message_id(message);

    let config: Config = Config::default();
    assert_eq!(
        publishes.len(),
        config.mesh_n(),
        "Should send a publish message to at least mesh_n peers"
    );

    assert!(
        gs.mcache.get(&msg_id).is_some(),
        "Message cache should contain published message"
    );
}

/// Test local node publish to unsubscribed topic
#[test]
fn test_fanout() {
    // node should:
    // - Populate fanout peers
    // - Send publish message to fanout peers
    // - Insert message into gs.mcache and gs.received

    // turn off flood publish to test fanout behaviour
    let config = ConfigBuilder::default()
        .flood_publish(false)
        .build()
        .unwrap();

    let fanout_topic = String::from("test_fanout");
    let (mut gs, _, queues, topic_hashes) = DefaultBehaviourTestBuilder::default()
        .peer_no(20)
        .topics(vec![fanout_topic.clone()])
        .to_subscribe(true)
        .gs_config(config)
        .create_network();

    assert!(
        gs.mesh.contains_key(&topic_hashes[0]),
        "Subscribe should add a new entry to the mesh[topic] hashmap"
    );
    // Unsubscribe from topic
    assert!(
        gs.unsubscribe(&Topic::new(fanout_topic.clone())),
        "should be able to unsubscribe successfully from topic"
    );

    // Publish on unsubscribed topic
    let publish_data = vec![0; 42];
    gs.publish(Topic::new(fanout_topic.clone()), publish_data)
        .unwrap();

    assert_eq!(
        gs.fanout
            .get(&TopicHash::from_raw(fanout_topic))
            .unwrap()
            .len(),
        gs.config.mesh_n(),
        "Fanout should contain `mesh_n` peers for fanout topic"
    );

    // Collect all publish messages
    let publishes = queues
        .into_values()
        .fold(vec![], |mut collected_publish, mut queue| {
            while !queue.is_empty() {
                if let Some(RpcOut::Publish { message, .. }) = queue.try_pop() {
                    collected_publish.push(message);
                }
            }
            collected_publish
        });

    // Transform the inbound message
    let message = &gs
        .data_transform
        .inbound_transform(
            publishes
                .first()
                .expect("Should contain > 0 entries")
                .clone(),
        )
        .unwrap();

    let msg_id = gs.config.message_id(message);

    assert_eq!(
        publishes.len(),
        gs.config.mesh_n(),
        "Should send a publish message to `mesh_n` fanout peers"
    );

    assert!(
        gs.mcache.get(&msg_id).is_some(),
        "Message cache should contain published message"
    );
}

#[test]
fn test_flood_publish() {
    let config: Config = Config::default();

    let topic = "test";
    // Adds more peers than mesh can hold to test flood publishing
    let (mut gs, _, queues, _) = DefaultBehaviourTestBuilder::default()
        .peer_no(config.mesh_n_high() + 10)
        .topics(vec![topic.into()])
        .to_subscribe(true)
        .create_network();

    // publish message
    let publish_data = vec![0; 42];
    gs.publish(Topic::new(topic), publish_data).unwrap();

    // Collect all publish messages
    let publishes = queues
        .into_values()
        .fold(vec![], |mut collected_publish, mut queue| {
            while !queue.is_empty() {
                if let Some(RpcOut::Publish { message, .. }) = queue.try_pop() {
                    collected_publish.push(message);
                }
            }
            collected_publish
        });

    // Transform the inbound message
    let message = &gs
        .data_transform
        .inbound_transform(
            publishes
                .first()
                .expect("Should contain > 0 entries")
                .clone(),
        )
        .unwrap();

    let msg_id = gs.config.message_id(message);

    let config: Config = Config::default();
    assert_eq!(
        publishes.len(),
        config.mesh_n_high() + 10,
        "Should send a publish message to all known peers"
    );

    assert!(
        gs.mcache.get(&msg_id).is_some(),
        "Message cache should contain published message"
    );
}

#[test]
fn first_copy_defers_other_copies_and_cache_until_acknowledged() {
    use std::{task::Context, time::Duration};

    let topic = Topic::new("first_copy");
    let config = ConfigBuilder::default()
        .message_id_fn(|message| crate::MessageId::new(&message.data))
        .build()
        .unwrap();
    let (mut gs, peers, mut queues, _) = DefaultBehaviourTestBuilder::default()
        .peer_no(3)
        .topics(vec!["first_copy".into()])
        .to_subscribe(true)
        .scoring(Some((
            delivery_scoring(&[&topic]),
            PeerScoreThresholds::default(),
        )))
        .gs_config(config)
        .create_network();
    let preferred = peers[0];
    record_first_deliveries(&mut gs.peer_score, preferred, &topic, 3);
    gs.quic_connections
        .insert(gs.connected_peers[&preferred].connections[0]);
    let data = vec![7; 42];
    let id = gs
        .publish_with_first_copy(
            topic.clone(),
            data.clone(),
            &[(preferred, Duration::from_millis(15))],
            Duration::from_secs(1),
        )
        .unwrap();

    assert!(gs.mcache.get(&id).is_none());
    assert!(gs.publish(topic, data).is_err());
    for peer in &peers[1..] {
        let queue = queues.get_mut(peer).unwrap();
        while let Some(rpc) = queue.try_pop() {
            assert!(!matches!(
                rpc,
                RpcOut::Publish { .. } | RpcOut::FirstCopy { .. }
            ));
        }
    }
    let chosen = queues.get_mut(&preferred).unwrap();
    let completion = loop {
        match chosen
            .try_pop()
            .expect("first-copy RPC in the preferred queue")
        {
            RpcOut::FirstCopy {
                message_id,
                completion,
                ..
            } => {
                assert_eq!(message_id, id);
                break completion;
            }
            RpcOut::Publish { .. } => panic!("ordinary copy queued to preferred peer"),
            _ => {}
        }
    };
    let mut cx = Context::from_waker(futures::task::noop_waker_ref());
    gs.poll_first_copy(&mut cx);
    assert!(gs.mcache.get(&id).is_none());
    completion.send(()).unwrap();
    gs.poll_first_copy(&mut cx);
    assert!(gs.mcache.get(&id).is_some());
    assert!(queues.get_mut(&preferred).unwrap().try_pop().is_none());
    for peer in &peers[1..] {
        assert!(
            matches!(queues.get_mut(peer).unwrap().try_pop(), Some(RpcOut::Publish { message_id, .. }) if message_id == id)
        );
        assert!(queues.get_mut(peer).unwrap().try_pop().is_none());
    }
}

#[test]
fn first_copy_releases_fanout_on_cancellation_disconnect_or_deadline() {
    use std::time::{Duration, Instant};

    let deadline = Duration::from_millis(300);
    for failure in ["cancellation", "disconnect", "deadline"] {
        let topic = Topic::new("fallback");
        let (mut gs, peers, mut queues, _) = DefaultBehaviourTestBuilder::default()
            .peer_no(3)
            .topics(vec!["fallback".into()])
            .to_subscribe(true)
            .scoring(Some((
                delivery_scoring(&[&topic]),
                PeerScoreThresholds::default(),
            )))
            .create_network();
        let preferred = peers[0];
        let connection = gs.connected_peers[&preferred].connections[0];
        gs.quic_connections.insert(connection);
        record_first_deliveries(&mut gs.peer_score, preferred, &topic, 3);
        let started = Instant::now();
        let id = gs
            .publish_with_first_copy(
                topic,
                vec![8; 42],
                &[(preferred, Duration::from_millis(5))],
                deadline,
            )
            .unwrap();
        assert!(gs.pending_first_copy.is_some());
        match failure {
            "cancellation" => {
                // A canceled target queue entry drops the acknowledgement sender.
                assert_eq!(
                    queues
                        .get_mut(&preferred)
                        .unwrap()
                        .remove_data_messages([&id]),
                    1
                );
            }
            "disconnect" => assert!(gs.quic_connections.remove(&connection)),
            _ => {}
        }
        futures::executor::block_on(futures::future::poll_fn(|cx| {
            gs.poll_first_copy(cx);
            if gs.pending_first_copy.is_none() {
                std::task::Poll::Ready(())
            } else {
                std::task::Poll::Pending
            }
        }));
        if failure == "deadline" {
            assert!(started.elapsed() >= deadline);
        }
        assert!(gs.mcache.get(&id).is_some());
        for peer in &peers[1..] {
            let queue = queues.get_mut(peer).unwrap();
            let mut found = false;
            while let Some(rpc) = queue.try_pop() {
                if matches!(rpc, RpcOut::Publish { ref message_id, .. } if message_id == &id) {
                    assert!(!found, "duplicate fallback copy");
                    found = true;
                }
            }
            assert!(found);
        }
    }
}

#[test]
fn first_copy_uses_ordinary_fanout_when_recent_topic_history_is_insufficient() {
    use std::time::Duration;

    let topic = Topic::new("beacon-block");
    let other_topic = Topic::new("other-topic");
    let (mut gs, peers, mut queues, _) = DefaultBehaviourTestBuilder::default()
        .peer_no(3)
        .topics(vec!["beacon-block".into(), "other-topic".into()])
        .to_subscribe(true)
        .scoring(Some((
            delivery_scoring(&[&topic, &other_topic]),
            PeerScoreThresholds::default(),
        )))
        .create_network();
    let peer = peers[0];
    gs.quic_connections
        .insert(gs.connected_peers[&peer].connections[0]);
    record_first_deliveries(&mut gs.peer_score, peer, &topic, 3);
    record_first_deliveries(&mut gs.peer_score, peer, &other_topic, 10);
    let PeerScoreState::Active(score) = &mut gs.peer_score else {
        panic!("peer scoring must be active");
    };
    score.refresh_scores();
    let id = gs
        .publish_with_first_copy(
            topic,
            vec![9; 42],
            &[(peer, Duration::from_millis(5))],
            Duration::from_secs(1),
        )
        .unwrap();
    assert!(gs.pending_first_copy.is_none());
    assert!(gs.mcache.get(&id).is_some());
    for queue in queues.values_mut() {
        let mut copies = 0;
        while let Some(rpc) = queue.try_pop() {
            assert!(!matches!(rpc, RpcOut::FirstCopy { .. }));
            if matches!(rpc, RpcOut::Publish { ref message_id, .. } if message_id == &id) {
                copies += 1;
            }
        }
        assert_eq!(copies, 1);
    }
}

#[test]
fn first_copy_queue_rejection_immediately_publishes_to_other_recipients() {
    use std::time::Duration;

    let topic = Topic::new("queue-rejection");
    let config = ConfigBuilder::default()
        .connection_handler_queue_len(1)
        .build()
        .unwrap();
    let (mut gs, peers, mut queues, _) = DefaultBehaviourTestBuilder::default()
        .peer_no(3)
        .topics(vec!["queue-rejection".into()])
        .to_subscribe(true)
        .scoring(Some((
            delivery_scoring(&[&topic]),
            PeerScoreThresholds::default(),
        )))
        .gs_config(config)
        .create_network();
    let preferred = peers[0];
    gs.quic_connections
        .insert(gs.connected_peers[&preferred].connections[0]);
    record_first_deliveries(&mut gs.peer_score, preferred, &topic, 3);
    assert!(gs.send_message(preferred, RpcOut::TestExtension));

    let id = gs
        .publish_with_first_copy(
            topic,
            vec![9; 42],
            &[(preferred, Duration::from_millis(5))],
            Duration::from_millis(300),
        )
        .unwrap();
    assert!(gs.pending_first_copy.is_none());
    assert!(gs.mcache.get(&id).is_some());
    // The full queue rejected both the prioritized send and the ordinary fanout attempt.
    assert_eq!(gs.failed_messages[&preferred].non_priority, 2);
    for (peer, queue) in &mut queues {
        let mut copies = 0;
        while let Some(rpc) = queue.try_pop() {
            assert!(!matches!(rpc, RpcOut::FirstCopy { .. }));
            if matches!(rpc, RpcOut::Publish { ref message_id, .. } if message_id == &id) {
                copies += 1;
            }
        }
        assert_eq!(copies, usize::from(*peer != preferred));
    }
}

#[test]
fn first_copy_ranks_comparable_delivery_histories_by_rtt() {
    use std::time::Duration;

    let topic = Topic::new("rtt");
    let (mut gs, peers, _queues, _) = DefaultBehaviourTestBuilder::default()
        .peer_no(3)
        .topics(vec!["rtt".into()])
        .to_subscribe(true)
        .scoring(Some((
            delivery_scoring(&[&topic]),
            PeerScoreThresholds::default(),
        )))
        .create_network();
    for (index, peer) in peers.iter().enumerate() {
        let id = libp2p_swarm::ConnectionId::new_unchecked(index);
        gs.connected_peers.get_mut(peer).unwrap().connections = vec![id];
        gs.quic_connections.insert(id);
    }
    // The strongest raw score is 5. The peer with 4.8 is comparable and has a lower
    // RTT. The fastest peer's score of 3 is outside that window.
    record_first_deliveries(&mut gs.peer_score, peers[1], &topic, 6);
    let PeerScoreState::Active(score) = &mut gs.peer_score else {
        panic!("peer scoring must be active");
    };
    score.refresh_scores();
    record_first_deliveries(&mut gs.peer_score, peers[0], &topic, 3);
    record_first_deliveries(&mut gs.peer_score, peers[2], &topic, 5);
    let measured = [
        (peers[0], Duration::from_millis(1)),
        (peers[1], Duration::from_millis(10)),
        (peers[2], Duration::from_millis(50)),
    ];
    gs.publish_with_first_copy(topic, vec![7; 42], &measured, Duration::from_millis(300))
        .unwrap();
    assert_eq!(
        gs.pending_first_copy.as_ref().unwrap().selected.peer,
        peers[1]
    );
}

#[test]
fn first_copy_keeps_subscription_publish_score_and_single_quic_requirements() {
    use std::time::Duration;

    let topic = Topic::new("eligibility");
    let (mut gs, peers, _queues, _) = DefaultBehaviourTestBuilder::default()
        .peer_no(5)
        .topics(vec!["eligibility".into()])
        .to_subscribe(true)
        .scoring(Some((
            delivery_scoring(&[&topic]),
            PeerScoreThresholds::default(),
        )))
        .create_network();
    // Peers 0 through 3 have stronger history and lower RTT but fail one requirement each.
    for (index, peer) in peers.iter().enumerate() {
        let id = libp2p_swarm::ConnectionId::new_unchecked(index);
        gs.connected_peers.get_mut(peer).unwrap().connections = vec![id];
        if index != 0 {
            gs.quic_connections.insert(id);
        }
        record_first_deliveries(
            &mut gs.peer_score,
            *peer,
            &topic,
            if index == 4 { 3 } else { 9 },
        );
    }
    gs.connected_peers
        .get_mut(&peers[1])
        .unwrap()
        .topics
        .clear();
    assert!(gs.set_application_score(&peers[2], -100.0));
    gs.connected_peers
        .get_mut(&peers[3])
        .unwrap()
        .connections
        .push(libp2p_swarm::ConnectionId::new_unchecked(5));
    let measured = peers
        .iter()
        .enumerate()
        .map(|(i, peer)| (*peer, Duration::from_millis(i as u64 + 1)))
        .collect::<Vec<_>>();
    gs.publish_with_first_copy(topic, vec![7; 42], &measured, Duration::from_millis(300))
        .unwrap();
    assert_eq!(
        gs.pending_first_copy.as_ref().unwrap().selected.peer,
        peers[4]
    );
}

#[test]
fn first_copy_precedes_queued_data_and_survives_fanout_timeout() {
    use std::time::Duration;
    let topic = Topic::new("priority");
    let (mut gs, peers, mut queues, _) = DefaultBehaviourTestBuilder::default()
        .peer_no(3)
        .topics(vec!["priority".into()])
        .to_subscribe(true)
        .scoring(Some((
            delivery_scoring(&[&topic]),
            PeerScoreThresholds::default(),
        )))
        .create_network();
    let preferred = peers[0];
    record_first_deliveries(&mut gs.peer_score, preferred, &topic, 3);
    gs.quic_connections
        .insert(gs.connected_peers[&preferred].connections[0]);
    let earlier = gs.publish(topic.clone(), vec![1; 12]).unwrap();
    assert!(gs.pending_first_copy.is_none());
    assert!(gs.mcache.get(&earlier).is_some());
    let id = gs
        .publish_with_first_copy(
            topic,
            vec![2; 42],
            &[(preferred, Duration::from_millis(1))],
            Duration::ZERO,
        )
        .unwrap();
    futures::executor::block_on(futures::future::poll_fn(|cx| {
        gs.poll_first_copy(cx);
        if gs.pending_first_copy.is_none() {
            std::task::Poll::Ready(())
        } else {
            std::task::Poll::Pending
        }
    }));
    let queue = queues.get_mut(&preferred).unwrap();
    let first = loop {
        match queue.try_pop().unwrap() {
            RpcOut::Publish { .. } => panic!("ordinary data passed the block"),
            rpc @ RpcOut::FirstCopy { .. } => break rpc,
            _ => {}
        }
    };
    assert!(
        matches!(&first, RpcOut::FirstCopy { message_id, completion, .. } if *message_id == id && completion.is_canceled())
    );
    let (rpc, _) = first.into_rpc_with_completion();
    assert_eq!(rpc.publish.len(), 1);
    assert_eq!(rpc.publish[0].data.as_deref(), Some(&[2; 42][..]));
    assert!(
        matches!(queue.try_pop(), Some(RpcOut::Publish { message_id, .. }) if message_id == earlier)
    );
    assert!(queue.try_pop().is_none());
}

/// Run through the real codec, handler, boxed muxer and UDP transport. Intercept
/// the completion so a dropped sender or a deadline cannot masquerade as an ACK.
#[tokio::test]
async fn first_copy_quic_handler_signals_before_fanout() {
    use std::time::Duration;

    use futures::{StreamExt, channel::oneshot};
    use libp2p_core::{Transport, muxing::StreamMuxerBox};
    use libp2p_identity::Keypair;
    use libp2p_swarm::{Swarm, SwarmEvent};

    let topic = Topic::new("first-copy-quic");
    let build = || {
        let key = Keypair::generate_ed25519();
        let transport = libp2p_quic::tokio::Transport::new(libp2p_quic::Config::new(&key))
            .map(|(peer, muxer), _| (peer, StreamMuxerBox::new(muxer)))
            .boxed();
        let config = ConfigBuilder::default()
            .max_transmit_size(2_000_000)
            .build()
            .unwrap();
        let mut behaviour =
            crate::Behaviour::new(crate::MessageAuthenticity::Signed(key.clone()), config).unwrap();
        behaviour
            .with_peer_score(delivery_scoring(&[&topic]), PeerScoreThresholds::default())
            .unwrap();
        behaviour.subscribe(&topic).unwrap();
        Swarm::new(
            transport,
            behaviour,
            key.public().to_peer_id(),
            libp2p_swarm::Config::with_tokio_executor()
                .with_idle_connection_timeout(Duration::from_secs(30)),
        )
    };
    let mut sender: Swarm<crate::Behaviour> = build();
    let mut preferred = build();
    let mut other = build();
    tokio::time::timeout(Duration::from_secs(10), async {
        sender
            .listen_on("/ip4/127.0.0.1/udp/0/quic-v1".parse().unwrap())
            .unwrap();
        let address = loop {
            if let SwarmEvent::NewListenAddr { address, .. } = sender.select_next_some().await {
                break address;
            }
        };
        preferred.dial(address.clone()).unwrap();
        other.dial(address).unwrap();
        let mut subscriptions = 0;
        while subscriptions < 2 {
            tokio::select! {
                event = sender.select_next_some() => {
                    if let SwarmEvent::Behaviour(crate::Event::Subscribed { .. }) = event {
                        subscriptions += 1;
                    }
                }
                _ = preferred.select_next_some() => {}
                _ = other.select_next_some() => {}
            }
        }
        let block = vec![42; 1_100_000];
        record_first_deliveries(
            &mut sender.behaviour_mut().peer_score,
            *preferred.local_peer_id(),
            &topic,
            6,
        );
        let id = sender
            .behaviour_mut()
            .publish_with_first_copy(
                topic.clone(),
                block.clone(),
                &[(*preferred.local_peer_id(), Duration::from_millis(1))],
                Duration::from_secs(20),
            )
            .unwrap();
        let (release, gate) = oneshot::channel();
        let pending = sender.behaviour_mut().pending_first_copy.as_mut().unwrap();
        let mut ack = std::mem::replace(&mut pending.acknowledgement, gate);
        let mut release = Some(release);
        let mut got_first = false;
        let mut got_other = false;
        while !got_first || !got_other {
            tokio::select! {
                _ = sender.select_next_some() => {}
                result = &mut ack, if release.is_some() => {
                    result.expect("QUIC acknowledged the frame");
                    assert!(sender.behaviour().mcache.get(&id).is_none());
                    release.take().unwrap().send(()).unwrap();
                }
                event = preferred.select_next_some() => {
                    if let SwarmEvent::Behaviour(crate::Event::Message { message, .. }) = event {
                        assert_eq!(message.data, block);
                        got_first = true;
                    }
                }
                event = other.select_next_some() => {
                    if let SwarmEvent::Behaviour(crate::Event::Message { message, .. }) = event {
                        assert!(release.is_none());
                        assert_eq!(message.data, block);
                        got_other = true;
                    }
                }
            }
        }
    })
    .await
    .expect("first-copy delivery timed out");
}
