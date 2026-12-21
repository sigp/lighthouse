//! Payload accounting exercises the real decoder, behaviour and peer queue boundaries.
use std::sync::{Arc, Mutex};

use asynchronous_codec::{Decoder, Encoder};
use bytes::BytesMut;

use super::*;
use crate::{PayloadDirection, config::ConfigBuilder, protocol::GossipsubCodec};

type Observations = Arc<Mutex<Vec<(PayloadDirection, TopicHash, usize)>>>;

fn observed() -> (Behaviour, Observations) {
    let observations: Observations = Arc::default();
    let sink = observations.clone();
    let config = ConfigBuilder::default()
        .validation_mode(ValidationMode::Anonymous)
        .message_id_fn(|message| MessageId::new(&message.data))
        .build()
        .unwrap();
    let gs = Behaviour::new(MessageAuthenticity::Anonymous, config)
        .unwrap()
        .with_payload_observer(move |direction, topic, bytes| {
            sink.lock().unwrap().push((direction, topic.clone(), bytes));
        });
    (gs, observations)
}

fn codec() -> GossipsubCodec {
    GossipsubCodec::new(
        65536,
        ValidationMode::Anonymous,
        HashMap::new(),
        32,
        4096,
        32,
    )
}

fn encoded(messages: Vec<proto::Message>) -> BytesMut {
    let mut bytes = BytesMut::new();
    codec()
        .encode(
            proto::Rpc {
                publish: messages,
                ..Default::default()
            },
            &mut bytes,
        )
        .unwrap();
    bytes
}

fn publish(topic: &TopicHash, data: Vec<u8>) -> proto::Message {
    proto::Message {
        topic: topic.to_string(),
        data: Some(data),
        ..Default::default()
    }
}

fn receive(gs: &mut Behaviour, peer: PeerId, bytes: &mut BytesMut) {
    let event = codec().decode(bytes).unwrap().unwrap();
    gs.on_connection_handler_event(peer, ConnectionId::new_unchecked(0), event);
}

fn count(observations: &Observations, direction: PayloadDirection) -> usize {
    observations
        .lock()
        .unwrap()
        .iter()
        .filter(|(d, _, _)| *d == direction)
        .count()
}

#[test]
fn payload_observer_decoder_duplicates_invalid_and_empty() {
    let (mut gs, observations) = observed();
    let topic = Topic::new("payload");
    gs.subscribe(&topic).unwrap();
    let (peer, _) = add_peer(&mut gs, &[topic.hash()], false, false);
    let (other, _) = add_peer(&mut gs, &[topic.hash()], false, false);
    let mut invalid = publish(&topic.hash(), vec![9; 7]);
    invalid.signature = Some(vec![1]); // Invalid in anonymous mode; retains its payload.
    let messages = vec![
        publish(&topic.hash(), vec![1; 11]),
        invalid,
        publish(&topic.hash(), vec![]),
    ];
    let original = encoded(messages);
    receive(&mut gs, peer, &mut original.clone());
    receive(&mut gs, other, &mut original.clone());
    let received: Vec<_> = observations
        .lock()
        .unwrap()
        .iter()
        .filter(|(direction, _, _)| *direction == PayloadDirection::Inbound)
        .map(|(_, topic, bytes)| (topic.clone(), *bytes))
        .collect();
    // Decoder routes valid then invalid entries; each entry is seen exactly once per copy.
    assert_eq!(
        received,
        vec![
            (topic.hash(), 11),
            (topic.hash(), 0),
            (topic.hash(), 7),
            (topic.hash(), 11),
            (topic.hash(), 0),
            (topic.hash(), 7)
        ]
    );
    let delivered = gs
        .events
        .iter()
        .filter(|event| matches!(event, ToSwarm::GenerateEvent(Event::Message { .. })))
        .count();
    assert_eq!(
        delivered, 2,
        "Only distinct valid messages reach the application"
    );
}

#[test]
fn payload_observer_precedes_graylisting() {
    let (mut gs, observations) = observed();
    gs.with_peer_score(PeerScoreParams::default(), PeerScoreThresholds::default())
        .unwrap();
    let topic = Topic::new("payload");
    let (peer, _) = add_peer(&mut gs, &[topic.hash()], false, false);
    gs.as_peer_score_mut().add_penalty(&peer, 1000);
    assert!(
        gs.peer_score
            .below_threshold(&peer, |thresholds| thresholds.graylist_threshold)
            .0
    );
    let mut invalid = publish(&topic.hash(), vec![3; 5]);
    invalid.signature = Some(vec![1]);
    receive(
        &mut gs,
        peer,
        &mut encoded(vec![publish(&topic.hash(), vec![1; 13]), invalid]),
    );
    assert_eq!(count(&observations, PayloadDirection::Inbound), 2);
    assert!(
        !gs.events
            .iter()
            .any(|event| matches!(event, ToSwarm::GenerateEvent(Event::Message { .. })))
    );
}

#[test]
fn payload_observer_rejects_frames_before_attribution() {
    let (mut gs, observations) = observed();
    let topic = Topic::new("payload");
    let (peer, _) = add_peer(&mut gs, &[], false, false);
    let bytes = encoded(vec![publish(&topic.hash(), vec![1; 20])]);
    let mut truncated = bytes[..bytes.len() - 1].into();
    assert!(codec().decode(&mut truncated).unwrap().is_none());
    let mut oversized = encoded(vec![publish(&topic.hash(), vec![1; 20]); 33]);
    assert!(codec().decode(&mut oversized).is_err());
    let mut malformed = BytesMut::from(&[1, 0xff][..]);
    assert!(codec().decode(&mut malformed).is_err());
    // Empty/control-only decoder deliveries count no publish payloads.
    receive(&mut gs, peer, &mut encoded(vec![]));
    assert!(observations.lock().unwrap().is_empty());
}

#[test]
fn payload_observer_counts_only_successful_fanout_and_keeps_removed_copies() {
    let (mut gs, observations) = observed();
    let topic = Topic::new("payload").hash();
    let (full, _) = add_peer(&mut gs, std::slice::from_ref(&topic), false, false);
    let (ready, _) = add_peer(&mut gs, std::slice::from_ref(&topic), false, false);
    gs.connected_peers.get_mut(&full).unwrap().messages = Queue::new(0);
    // Two connections still share a single peer queue/copy.
    gs.connected_peers
        .get_mut(&ready)
        .unwrap()
        .connections
        .push(ConnectionId::new_unchecked(50));
    let id = gs.publish(topic.clone(), vec![2; 59]).unwrap();
    assert_eq!(
        *observations.lock().unwrap(),
        vec![(PayloadDirection::Outbound, topic.clone(), 59)]
    );
    assert_eq!(
        gs.connected_peers
            .get_mut(&ready)
            .unwrap()
            .messages
            .remove_data_messages([&id]),
        1
    );
    assert_eq!(count(&observations, PayloadDirection::Outbound), 1);
    gs.connected_peers.get_mut(&ready).unwrap().messages = Queue::new(0);
    assert!(matches!(
        gs.publish(topic.clone(), vec![3; 17]),
        Err(PublishError::AllQueuesFull(_))
    ));
    assert_eq!(count(&observations, PayloadDirection::Outbound), 1);
    assert!(!gs.send_message(
        PeerId::random(),
        RpcOut::Graft(Graft {
            topic_hash: topic.clone()
        })
    ));
    assert!(gs.send_message(ready, RpcOut::Graft(Graft { topic_hash: topic })));
    assert_eq!(count(&observations, PayloadDirection::Outbound), 1);
}

#[test]
fn payload_observer_forwarding_and_repeated_iwant() {
    let (mut gs, observations) = observed();
    let topic = Topic::new("payload").hash();
    let (source, _) = add_peer(&mut gs, std::slice::from_ref(&topic), false, false);
    let (recipient, mut queue) = add_peer(&mut gs, std::slice::from_ref(&topic), false, false);
    gs.mesh
        .insert(topic.clone(), [source, recipient].into_iter().collect());
    let raw = RawMessage {
        source: None,
        data: vec![7; 31],
        sequence_number: None,
        topic: topic.clone(),
        signature: None,
        key: None,
        validated: true,
    };
    let id = gs
        .config
        .message_id(&gs.data_transform.inbound_transform(raw.clone()).unwrap());
    gs.mcache.put(&id, raw.clone());
    assert!(gs.forward_msg(&id, raw, Some(&source), HashSet::new()));
    assert_eq!(count(&observations, PayloadDirection::Outbound), 1);
    for _ in 0..2 {
        while queue.try_pop().is_some() {}
        gs.handle_iwant(&recipient, vec![id.clone()]);
    }
    assert_eq!(
        *observations.lock().unwrap(),
        vec![(PayloadDirection::Outbound, topic, 31); 3]
    );
}

#[test]
fn payload_observer_disabled_preserves_delivery_and_queue_behavior() {
    let (mut gs, observations) = observed();
    gs.payload_observer = None;
    let topic = Topic::new("payload");
    gs.subscribe(&topic).unwrap();
    let (peer, mut queue) = add_peer(&mut gs, &[topic.hash()], false, false);
    gs.publish(topic.hash(), vec![1; 19]).unwrap();
    assert!(
        std::iter::from_fn(|| queue.try_pop()).any(|rpc| matches!(rpc, RpcOut::Publish { .. }))
    );
    receive(
        &mut gs,
        peer,
        &mut encoded(vec![publish(&topic.hash(), vec![2; 21])]),
    );
    assert!(
        gs.events
            .iter()
            .any(|event| matches!(event, ToSwarm::GenerateEvent(Event::Message { .. })))
    );
    assert!(observations.lock().unwrap().is_empty());
}

#[cfg(feature = "partial-messages")]
#[test]
fn payload_observer_excludes_partial_messages() {
    let (mut gs, observations) = observed();
    let (peer, _) = add_peer(&mut gs, &[], false, false);
    let rpc = || {
        RpcOut::PartialMessage(crate::partial_messages::PartialMessage {
            group_id: vec![1],
            topic_hash: TopicHash::from_raw("partial"),
            body: Some(vec![7; 50]),
            metadata: Some(vec![1]),
        })
    };
    let proto = rpc().into_protobuf();
    assert!(gs.send_message(peer, rpc()));
    let mut bytes = BytesMut::new();
    codec().encode(proto, &mut bytes).unwrap();
    receive(&mut gs, peer, &mut bytes);
    assert!(observations.lock().unwrap().is_empty());
}

#[test]
fn payload_observer_uses_transformed_bytes_even_when_transform_rejects() {
    // Simple reversible run-length representation; invalid compressed input is rejected.
    #[derive(Clone, Default)]
    struct Transform;
    impl DataTransform for Transform {
        fn inbound_transform(&self, raw: RawMessage) -> Result<Message, std::io::Error> {
            if raw.data.len() != 2 {
                return Err(std::io::Error::other("invalid compressed representation"));
            }
            Ok(Message {
                source: raw.source,
                sequence_number: raw.sequence_number,
                topic: raw.topic,
                data: vec![raw.data[0]; raw.data[1] as usize],
            })
        }
        fn outbound_transform(
            &self,
            _: &TopicHash,
            data: Vec<u8>,
        ) -> Result<Vec<u8>, std::io::Error> {
            assert!(data.iter().all(|byte| *byte == data[0]));
            Ok(vec![data[0], u8::try_from(data.len()).unwrap()])
        }
    }
    let observations: Observations = Arc::default();
    let sink = observations.clone();
    let config = ConfigBuilder::default()
        .validation_mode(ValidationMode::Anonymous)
        .message_id_fn(|message| MessageId::new(&message.data))
        .build()
        .unwrap();
    let mut gs: Behaviour<Transform> =
        Behaviour::new_with_transform(MessageAuthenticity::Anonymous, config, Transform)
            .unwrap()
            .with_payload_observer(move |direction, topic, size| {
                sink.lock().unwrap().push((direction, topic.clone(), size));
            });
    let topic = Topic::new("payload");
    gs.subscribe(&topic).unwrap();
    let (peer, mut queue) = add_peer(&mut gs, &[topic.hash()], false, false);
    gs.publish(topic.hash(), vec![7; 100]).unwrap();
    let sent = std::iter::from_fn(|| queue.try_pop())
        .find_map(|rpc| match rpc {
            RpcOut::Publish { message, .. } => Some(message),
            _ => None,
        })
        .unwrap();
    assert_eq!(sent.data, vec![7, 100]);
    assert!(sent.raw_protobuf_len() > sent.data.len());
    let mut bytes = encoded(vec![
        publish(&topic.hash(), vec![1, 200]),
        publish(&topic.hash(), vec![9; 3]),
    ]);
    let event = codec().decode(&mut bytes).unwrap().unwrap();
    gs.on_connection_handler_event(peer, ConnectionId::new_unchecked(0), event);
    assert_eq!(
        *observations.lock().unwrap(),
        vec![
            (PayloadDirection::Outbound, topic.hash(), 2),
            (PayloadDirection::Inbound, topic.hash(), 2),
            (PayloadDirection::Inbound, topic.hash(), 3),
        ]
    );
    assert_eq!(
        gs.events
            .iter()
            .filter(|event| matches!(event, ToSwarm::GenerateEvent(Event::Message { .. })))
            .count(),
        1
    );
}

#[cfg(feature = "partial-messages")]
#[test]
fn partial_observer_preserves_fields_and_counts_only_admission() {
    let (gs, complete) = observed();
    let captures = Arc::new(Mutex::new(Vec::new()));
    let sink = captures.clone();
    let mut gs = gs.with_partial_payload_observer(move |d, topic, body, metadata| {
        sink.lock()
            .unwrap()
            .push((d, topic.clone(), body, metadata));
    });
    let (peer, _) = add_peer(&mut gs, &[], false, false);
    let rpc = |body, metadata| {
        RpcOut::PartialMessage(crate::partial_messages::PartialMessage {
            group_id: vec![1],
            topic_hash: TopicHash::from_raw("partial"),
            body,
            metadata,
        })
    };
    assert!(!gs.send_message(PeerId::random(), rpc(Some(vec![1]), None)));
    assert!(captures.lock().unwrap().is_empty());
    for (body, metadata) in [
        (Some(vec![7; 50]), Some(vec![1])),
        (None, Some(vec![])),
        (Some(vec![]), None),
    ] {
        let proto = rpc(body.clone(), metadata.clone()).into_protobuf();
        let msg = rpc(body, metadata);
        assert!(gs.send_message(peer, msg));
        let mut bytes = BytesMut::new();
        codec().encode(proto, &mut bytes).unwrap();
        receive(&mut gs, peer, &mut bytes);
    }
    let rows = captures.lock().unwrap();
    assert_eq!(rows.len(), 6);
    assert_eq!((rows[0].2, rows[0].3), (Some(50), Some(1)));
    assert_eq!((rows[2].2, rows[2].3), (None, Some(0)));
    assert_eq!((rows[3].2, rows[3].3), (None, Some(0)));
    assert!(complete.lock().unwrap().is_empty());
    drop(rows);
    // Fill actual queue: a rejected partial must not appear as an accepted handoff.
    while gs.send_message(peer, rpc(Some(vec![2]), None)) {}
    let before = captures.lock().unwrap().len();
    assert!(!gs.send_message(peer, rpc(Some(vec![2]), None)));
    assert_eq!(captures.lock().unwrap().len(), before);
}

#[test]
fn first_copy_counts_selected_and_deferred_queue_admissions_once() {
    use std::time::Duration;
    let (mut gs, observations) = observed();
    let topic = Topic::new("payload");
    gs.with_peer_score(delivery_scoring(&[&topic]), PeerScoreThresholds::default())
        .unwrap();
    gs.subscribe(&topic).unwrap();
    let (preferred, mut queue) = add_peer(&mut gs, &[topic.hash()], false, false);
    let (_other, _queue) = add_peer(&mut gs, &[topic.hash()], false, false);
    record_first_deliveries(&mut gs.peer_score, preferred, &topic, 3);
    gs.quic_connections
        .insert(gs.connected_peers[&preferred].connections[0]);
    gs.publish_with_first_copy(
        topic,
        vec![3; 123],
        &[(preferred, Duration::from_millis(1))],
        Duration::from_secs(1),
    )
    .unwrap();
    assert_eq!(count(&observations, PayloadDirection::Outbound), 1);
    loop {
        if let RpcOut::FirstCopy { completion, .. } = queue.try_pop().unwrap() {
            completion.send(()).unwrap();
            break;
        }
    }
    gs.poll_first_copy(&mut std::task::Context::from_waker(
        futures::task::noop_waker_ref(),
    ));
    assert_eq!(count(&observations, PayloadDirection::Outbound), 2);
    assert!(
        observations
            .lock()
            .unwrap()
            .iter()
            .all(|(_, _, bytes)| *bytes == 123)
    );
}
