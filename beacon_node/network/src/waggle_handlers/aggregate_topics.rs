//! The channels to the aggregate dissemination services, and the lifecycle of the services.
//!
//! There is one `AggregateDisseminationService` per aggregate topic, i.e. per fork digest. The
//! channel to each of them is created at startup, for the current and every scheduled fork digest,
//! so the senders never change and are shared without a lock. Aggregates are thereby published on
//! the service of their topic directly, without going through the network service.
//!
//! The network service only does what requires the swarm: it subscribes to the topics, and learns
//! which peers subscribed to them. It tells `AggregateDisseminationServices` about both, which
//! runs the service of a topic for as long as we are subscribed to it.

use super::aggregate::{
    AggregateDisseminationMessage, AggregateDisseminationService, ForkDigest, NewAggregate,
};
use crate::NetworkBeaconProcessor;
use beacon_chain::BeaconChainTypes;
use lighthouse_network::PeerId;
use lighthouse_network::libp2p::swarm::ConnectionId;
use lighthouse_network::types::WaggleKind;
use pq_measurement::gossip::HandoffAdmission;
use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use tokio::sync::mpsc::{self, error::TrySendError};
use tokio::sync::oneshot;
use tracing::{debug, warn};
use types::{Epoch, EthSpec, ForkContext};
use waggle::handler::{PieceSender, TopicEvent};

/// The size of the message queue of each aggregate dissemination service: the aggregates we
/// publish, of which there are few per slot, and the peers that subscribed to its topic.
const MESSAGE_QUEUE_SIZE: usize = 1_024;

type MessageSender<E> = mpsc::Sender<AggregateDisseminationMessage<E>>;
type MessageReceiver<E> = mpsc::Receiver<AggregateDisseminationMessage<E>>;

/// A topic: its fork digest, and the sender to its service.
struct Topic<E: EthSpec> {
    fork_digest: ForkDigest,
    sender: MessageSender<E>,
    /// Whether we subscribed to the topic, which starts its service. Until then, nothing takes
    /// the messages off the queue of the service.
    subscribed: AtomicBool,
}

/// Why a message did not reach an aggregate dissemination service.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AggregateDisseminationError {
    /// There is no topic for the fork digest: it is of a fork whose aggregates are not
    /// disseminated over waggle, or of one that was already over when we started.
    NoTopic,
    /// The service of the topic ended, as we unsubscribed from the topic.
    Unsubscribed,
    /// The message queue of the service is full.
    QueueFull,
}

/// The senders to the aggregate dissemination services, of which there is one per topic, i.e. per
/// fork digest.
#[derive(Clone)]
pub struct AggregateDisseminationSenders<E: EthSpec> {
    /// The fork digest of each topic and the sender to its service, by the epoch the fork digest
    /// applies from. `None` for the fork digests without a topic, whose aggregates are not
    /// disseminated over waggle.
    topics: Arc<BTreeMap<Epoch, Option<Topic<E>>>>,
    fork_digests: Arc<BTreeMap<Epoch, ForkDigest>>,
}

/// The receiving ends of `AggregateDisseminationSenders`, by the fork digest of their topic. Each
/// is handed to the service of its topic once we subscribe to it.
pub struct AggregateDisseminationReceivers<E: EthSpec> {
    receivers: HashMap<ForkDigest, MessageReceiver<E>>,
}

impl<E: EthSpec> AggregateDisseminationSenders<E> {
    /// Creates the channels to the services of the aggregate topics of the current and the
    /// scheduled fork digests. These are all the topics we will ever subscribe to, as we never
    /// subscribe to the topics of forks that are over.
    pub fn new(fork_context: &ForkContext) -> (Self, AggregateDisseminationReceivers<E>) {
        let spec = &fork_context.spec;
        let current_fork_epoch = fork_context.current_fork_epoch();

        let mut topics = BTreeMap::new();
        let mut fork_digests = BTreeMap::new();
        let mut receivers = HashMap::new();
        for epoch in spec.all_digest_epochs() {
            if pq_measurement::global().is_some() {
                fork_digests.insert(epoch, fork_context.context_bytes(epoch));
            }
            if epoch < current_fork_epoch {
                continue;
            }
            if !WaggleKind::BeaconAggregateAndProof.exists_at(spec.fork_name_at_epoch(epoch)) {
                topics.insert(epoch, None);
                continue;
            }
            let fork_digest = fork_context.context_bytes(epoch);
            let (sender, receiver) = mpsc::channel(MESSAGE_QUEUE_SIZE);
            let topic = Topic {
                fork_digest,
                sender,
                subscribed: AtomicBool::new(false),
            };
            topics.insert(epoch, Some(topic));
            receivers.insert(fork_digest, receiver);
        }

        (
            Self {
                topics: Arc::new(topics),
                fork_digests: Arc::new(fork_digests),
            },
            AggregateDisseminationReceivers { receivers },
        )
    }

    /// Returns senders without any topic, which drop every message.
    pub fn disabled() -> Self {
        Self {
            topics: Arc::new(BTreeMap::new()),
            fork_digests: Arc::new(BTreeMap::new()),
        }
    }

    /// Returns whether the aggregates of `epoch` are disseminated over waggle: on a topic that
    /// we subscribed to at some point, or will.
    pub fn has_topic(&self, epoch: Epoch) -> bool {
        self.topic(epoch).is_some()
    }

    /// Publishes `aggregate` through the service of the topic it is disseminated on, which is the
    /// one of the fork digest at its slot.
    ///
    /// We subscribe to the topic once we are synced. Until then, there is no peer to disseminate
    /// the aggregate to, and it is dropped, like a message published on a gossipsub topic that
    /// no peer of ours is subscribed to.
    pub fn publish(
        &self,
        mut aggregate: NewAggregate<E>,
    ) -> Result<(), AggregateDisseminationError> {
        let handoff = pq_measurement::point();
        let epoch = aggregate.slot().epoch(E::slots_per_epoch());
        let topic = self.topic(epoch);
        let fork_digest = topic.map(|topic| topic.fork_digest).or_else(|| {
            handoff.as_ref()?;
            self.fork_digests
                .range(..=epoch)
                .next_back()
                .map(|(_, digest)| *digest)
        });
        let mut publication = handoff
            .zip(fork_digest)
            .and_then(|(handoff, digest)| aggregate.observe_publication(digest, handoff));

        let Some(topic) = topic else {
            if let Some(publication) = &mut publication {
                publication.finish(None, None, None, "failed", "no_topic");
            } else {
                aggregate.fail_wap();
            }
            return Err(AggregateDisseminationError::NoTopic);
        };
        if !topic.subscribed.load(Ordering::Relaxed) {
            debug!(
                slot = %aggregate.slot(),
                "Not publishing aggregate on a topic we are not subscribed to yet"
            );
            if let Some(publication) = &mut publication {
                publication.finish(None, None, None, "suppressed", "unsubscribed");
            }
            return Ok(());
        }

        topic
            .sender
            .try_send(AggregateDisseminationMessage::NewAggregate {
                aggregate,
                publication,
            })
            .map_err(|error| {
                let (result, reason) = match &error {
                    TrySendError::Closed(_) => {
                        (AggregateDisseminationError::Unsubscribed, "shutdown")
                    }
                    TrySendError::Full(_) => {
                        warn!("Aggregate dissemination queue is full");
                        (AggregateDisseminationError::QueueFull, "queue_full")
                    }
                };
                if let AggregateDisseminationMessage::NewAggregate {
                    publication: Some(mut publication),
                    ..
                } = error.into_inner()
                {
                    publication.finish(
                        Some(HandoffAdmission::Refused(reason)),
                        None,
                        None,
                        "failed",
                        reason,
                    );
                }
                result
            })
    }

    /// Returns the topic of the fork digest at `epoch`, if it has one.
    ///
    /// The fork digests before the first one have no entry, so this finds no topic for their
    /// epochs, rather than the one of another fork digest.
    fn topic(&self, epoch: Epoch) -> Option<&Topic<E>> {
        let (_, topic) = self.topics.range(..=epoch).next_back()?;
        topic.as_ref()
    }

    /// Returns the epochs that the fork digest `fork_digest` of a topic applies to: from the first
    /// one, to before the second one, if another fork digest is scheduled.
    fn topic_epochs(&self, fork_digest: ForkDigest) -> Option<(Epoch, Option<Epoch>)> {
        let (first_epoch, _) = self.topics.iter().find(|(_, topic)| {
            topic
                .as_ref()
                .is_some_and(|topic| topic.fork_digest == fork_digest)
        })?;
        let next_fork_digest_epoch = self
            .topics
            .range(first_epoch.saturating_add(1u64)..)
            .next()
            .map(|(epoch, _)| *epoch);
        Some((*first_epoch, next_fork_digest_epoch))
    }

    /// Returns the topic of `fork_digest`, if it has one.
    fn topic_of(&self, fork_digest: ForkDigest) -> Option<&Topic<E>> {
        self.topics
            .values()
            .flatten()
            .find(|topic| topic.fork_digest == fork_digest)
    }

    /// Notes that we subscribed to the topic of `fork_digest`, so that its service runs, and the
    /// aggregates we publish are handed to it.
    fn set_subscribed(&self, fork_digest: ForkDigest) {
        if let Some(topic) = self.topic_of(fork_digest) {
            topic.subscribed.store(true, Ordering::Relaxed);
        }
    }

    /// Sends `message` to the service of the topic of `fork_digest`.
    fn send(
        &self,
        fork_digest: ForkDigest,
        message: AggregateDisseminationMessage<E>,
    ) -> Result<(), AggregateDisseminationError> {
        let topic = self
            .topic_of(fork_digest)
            .ok_or(AggregateDisseminationError::NoTopic)?;
        try_send(&topic.sender, message)
    }
}

fn try_send<E: EthSpec>(
    sender: &MessageSender<E>,
    message: AggregateDisseminationMessage<E>,
) -> Result<(), AggregateDisseminationError> {
    sender.try_send(message).map_err(|error| match error {
        TrySendError::Closed(_) => AggregateDisseminationError::Unsubscribed,
        TrySendError::Full(_) => {
            warn!("Aggregate dissemination queue is full");
            AggregateDisseminationError::QueueFull
        }
    })
}

/// A topic we did not subscribe to yet, so its service is not running.
struct PendingTopic<E: EthSpec> {
    /// Handed to the service once it starts.
    message_recv: MessageReceiver<E>,
    /// The peers that subscribed to the topic already, which they may do before us ahead of a
    /// fork, each with the connection it subscribed on.
    ///
    /// Kept here rather than queued for the service, as nothing drains its queue yet: a peer
    /// could fill it by subscribing over and over, and we would miss the peers subscribing after.
    peers: HashMap<PeerId, (ConnectionId, PieceSender)>,
}

/// Runs the `AggregateDisseminationService` of each aggregate topic for as long as we are
/// subscribed to the topic.
///
/// Owned by the network service, which tells us when it subscribed to a topic, when a peer did,
/// and which topics to unsubscribe from.
pub struct AggregateDisseminationServices<T: BeaconChainTypes> {
    senders: AggregateDisseminationSenders<T::EthSpec>,
    /// The topics we did not subscribe to yet, by fork digest.
    pending: HashMap<ForkDigest, PendingTopic<T::EthSpec>>,
    /// The topics we are subscribed to, by fork digest. Dropping the sender of a topic ends its
    /// service, which unsubscribes from the topic.
    ///
    /// This is not a message to the service, as a full queue must not keep us subscribed.
    subscribed: HashMap<ForkDigest, oneshot::Sender<()>>,
    network_beacon_processor: Arc<NetworkBeaconProcessor<T>>,
}

impl<T: BeaconChainTypes> AggregateDisseminationServices<T> {
    pub fn new(
        senders: AggregateDisseminationSenders<T::EthSpec>,
        receivers: AggregateDisseminationReceivers<T::EthSpec>,
        network_beacon_processor: Arc<NetworkBeaconProcessor<T>>,
    ) -> Self {
        let pending = receivers
            .receivers
            .into_iter()
            .map(|(fork_digest, message_recv)| {
                let topic = PendingTopic {
                    message_recv,
                    peers: HashMap::new(),
                };
                (fork_digest, topic)
            })
            .collect();
        Self {
            senders,
            pending,
            subscribed: HashMap::new(),
            network_beacon_processor,
        }
    }

    /// Starts the service of the topic of `fork_digest`, which we subscribed to. The events of the
    /// topic arrive on `topic_events`, and dropping it unsubscribes.
    pub fn subscribed(
        &mut self,
        fork_digest: ForkDigest,
        topic_events: async_channel::Receiver<TopicEvent>,
    ) {
        let (Some(topic), Some(epochs)) = (
            self.pending.remove(&fork_digest),
            self.senders.topic_epochs(fork_digest),
        ) else {
            // We unsubscribe again by dropping `topic_events`.
            warn!(
                fork_digest = hex::encode(fork_digest),
                "No aggregate dissemination service to start for topic"
            );
            return;
        };
        let (unsubscribe_send, unsubscribe_recv) = oneshot::channel();
        AggregateDisseminationService::spawn(
            fork_digest,
            epochs,
            topic.message_recv,
            topic_events,
            unsubscribe_recv,
            topic.peers,
            self.network_beacon_processor.clone(),
        );
        self.senders.set_subscribed(fork_digest);
        self.subscribed.insert(fork_digest, unsubscribe_send);
    }

    /// Records that `peer_id` subscribed to the topic of `fork_digest` on the connection
    /// `connection_id`. Pieces queued on `sender` are sent to the peer.
    pub fn peer_subscribed(
        &mut self,
        fork_digest: ForkDigest,
        peer_id: PeerId,
        connection_id: ConnectionId,
        sender: PieceSender,
    ) {
        if let Some(topic) = self.pending.get_mut(&fork_digest) {
            // Forget the peers whose subscription ended since, so that we remember no more peers
            // than are connected.
            topic.peers.retain(|_, (_, sender)| !sender.is_closed());
            // Keep the subscription on the newest connection of the peer, like the service does.
            if topic
                .peers
                .get(&peer_id)
                .is_none_or(|(known, _)| *known <= connection_id)
            {
                topic.peers.insert(peer_id, (connection_id, sender));
            }
            return;
        }
        // Peers may subscribe to topics we have none for, or unsubscribed from. Dropping `sender`
        // ends their subscription.
        if let Err(error) = self.senders.send(
            fork_digest,
            AggregateDisseminationMessage::PeerSubscribed {
                peer_id,
                connection_id,
                sender,
            },
        ) {
            debug!(
                ?error,
                %peer_id,
                fork_digest = hex::encode(fork_digest),
                "Ignoring subscription to aggregate topic"
            );
        }
    }

    /// Unsubscribes from the topics whose fork digest is not in `fork_digests`, by ending their
    /// services.
    pub fn unsubscribe_except(&mut self, fork_digests: &[ForkDigest]) {
        self.subscribed
            .retain(|fork_digest, _| fork_digests.contains(fork_digest));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ssz_types::VariableList;
    use types::{
        AggregateAndProofPq, AttestationPq, BlobParameters, BlobSchedule, ForkName, Hash256,
        MainnetEthSpec, SignedAggregateAndProofPq, Slot, XmssSignature,
    };

    type E = MainnetEthSpec;

    /// The epoch the blob parameters change at, and with them the fork digest.
    const BPO_EPOCH: u64 = 20;
    /// The epoch of the fork after Pq, whose aggregates are not disseminated over waggle.
    const HEZE_EPOCH: u64 = 30;

    /// Returns the fork context of a chain at `current_epoch`, with Pq from genesis.
    fn fork_context(current_epoch: u64) -> ForkContext {
        let mut spec = ForkName::Pq.make_genesis_spec(E::default_spec());
        spec.heze_fork_epoch = Some(Epoch::new(HEZE_EPOCH));
        spec.blob_schedule = BlobSchedule::new(vec![BlobParameters {
            epoch: Epoch::new(BPO_EPOCH),
            max_blobs_per_block: 12,
        }]);
        ForkContext::new::<E>(slot(current_epoch), Hash256::repeat_byte(1), &spec)
    }

    fn slot(epoch: u64) -> Slot {
        Epoch::new(epoch).start_slot(E::slots_per_epoch())
    }

    /// Returns an aggregate of the first slot of `epoch`.
    fn aggregate(epoch: u64) -> NewAggregate<E> {
        let mut aggregate = AttestationPq::<E> {
            aggregation_bits: ssz::ProgressiveBitList::with_capacity(8),
            data: Default::default(),
            committee_bits: Default::default(),
        };
        aggregate.data.slot = slot(epoch);
        NewAggregate::new(&SignedAggregateAndProofPq {
            message: AggregateAndProofPq {
                aggregator_index: 0,
                aggregate,
                proof: VariableList::new(vec![1; 100]).unwrap(),
            },
            signature: XmssSignature::empty(),
        })
        .unwrap()
    }

    /// Returns the slots of the aggregates queued for the service of the topic of `fork_digest`.
    fn queued_aggregates(
        receivers: &mut AggregateDisseminationReceivers<E>,
        fork_digest: ForkDigest,
    ) -> Vec<Slot> {
        let receiver = receivers.receivers.get_mut(&fork_digest).unwrap();
        let mut slots = vec![];
        while let Ok(message) = receiver.try_recv() {
            match message {
                AggregateDisseminationMessage::NewAggregate { aggregate, .. } => {
                    slots.push(aggregate.slot())
                }
                AggregateDisseminationMessage::PeerSubscribed { .. } => {
                    panic!("unexpected peer subscription")
                }
            }
        }
        slots
    }

    #[test]
    fn aggregates_are_routed_by_the_fork_digest_at_their_slot() {
        let fork_context = fork_context(0);
        let pq_fork_digest = fork_context.context_bytes(Epoch::new(0));
        let bpo_fork_digest = fork_context.context_bytes(Epoch::new(BPO_EPOCH));
        assert_ne!(pq_fork_digest, bpo_fork_digest);
        let (senders, mut receivers) = AggregateDisseminationSenders::<E>::new(&fork_context);
        for fork_digest in [pq_fork_digest, bpo_fork_digest] {
            senders.set_subscribed(fork_digest);
        }

        // The fork after Pq has no aggregate topic.
        assert_eq!(receivers.receivers.len(), 2);
        for epoch in [HEZE_EPOCH, HEZE_EPOCH + 5] {
            assert!(!senders.has_topic(Epoch::new(epoch)));
            assert_eq!(
                senders.publish(aggregate(epoch)),
                Err(AggregateDisseminationError::NoTopic)
            );
        }

        for epoch in [0, BPO_EPOCH - 1, BPO_EPOCH, HEZE_EPOCH - 1] {
            assert!(senders.has_topic(Epoch::new(epoch)));
            assert_eq!(senders.publish(aggregate(epoch)), Ok(()));
        }
        assert_eq!(
            queued_aggregates(&mut receivers, pq_fork_digest),
            vec![slot(0), slot(BPO_EPOCH - 1)]
        );
        assert_eq!(
            queued_aggregates(&mut receivers, bpo_fork_digest),
            vec![slot(BPO_EPOCH), slot(HEZE_EPOCH - 1)]
        );

        // Each topic is that of the epochs its fork digest applies to.
        assert_eq!(
            senders.topic_epochs(pq_fork_digest),
            Some((Epoch::new(0), Some(Epoch::new(BPO_EPOCH))))
        );
        assert_eq!(
            senders.topic_epochs(bpo_fork_digest),
            Some((Epoch::new(BPO_EPOCH), Some(Epoch::new(HEZE_EPOCH))))
        );
        assert_eq!(senders.topic_epochs([0xff; 4]), None);

        // The service of a topic drops its receiver when we unsubscribe from the topic.
        receivers.receivers.remove(&pq_fork_digest);
        assert_eq!(
            senders.publish(aggregate(0)),
            Err(AggregateDisseminationError::Unsubscribed)
        );
        assert_eq!(senders.publish(aggregate(BPO_EPOCH)), Ok(()));
    }

    #[test]
    fn aggregates_are_dropped_until_we_subscribe_to_their_topic() {
        let fork_context = fork_context(0);
        let pq_fork_digest = fork_context.context_bytes(Epoch::new(0));
        let bpo_fork_digest = fork_context.context_bytes(Epoch::new(BPO_EPOCH));
        let (senders, mut receivers) = AggregateDisseminationSenders::<E>::new(&fork_context);

        // We are not synced yet, so we subscribed to no topic, and no service runs. However many
        // aggregates we publish, none is queued for a service, and none fails for a full queue.
        for _ in 0..=MESSAGE_QUEUE_SIZE {
            assert_eq!(senders.publish(aggregate(0)), Ok(()));
        }
        assert!(queued_aggregates(&mut receivers, pq_fork_digest).is_empty());

        // Once we subscribed to a topic, its aggregates are handed to its service.
        senders.set_subscribed(pq_fork_digest);
        assert_eq!(senders.publish(aggregate(0)), Ok(()));
        assert_eq!(senders.publish(aggregate(BPO_EPOCH)), Ok(()));
        assert_eq!(
            queued_aggregates(&mut receivers, pq_fork_digest),
            vec![slot(0)]
        );
        assert!(queued_aggregates(&mut receivers, bpo_fork_digest).is_empty());
    }

    #[test]
    fn fork_digests_that_are_over_have_no_topic() {
        let fork_context = fork_context(BPO_EPOCH + 5);
        let bpo_fork_digest = fork_context.context_bytes(Epoch::new(BPO_EPOCH));
        let (senders, mut receivers) = AggregateDisseminationSenders::<E>::new(&fork_context);
        senders.set_subscribed(bpo_fork_digest);

        assert_eq!(
            receivers.receivers.keys().collect::<Vec<_>>(),
            vec![&bpo_fork_digest]
        );
        // The aggregate is not routed to the topic of another fork digest.
        assert_eq!(
            senders.publish(aggregate(BPO_EPOCH - 1)),
            Err(AggregateDisseminationError::NoTopic)
        );
        assert_eq!(senders.publish(aggregate(BPO_EPOCH + 5)), Ok(()));
        assert_eq!(
            queued_aggregates(&mut receivers, bpo_fork_digest),
            vec![slot(BPO_EPOCH + 5)]
        );
        // The last fork digest of a topic applies until the fork that has none.
        assert_eq!(
            senders.topic_epochs(bpo_fork_digest),
            Some((Epoch::new(BPO_EPOCH), Some(Epoch::new(HEZE_EPOCH))))
        );
    }

    #[test]
    fn forks_before_pq_have_no_topic() {
        let mut spec = ForkName::Gloas.make_genesis_spec(E::default_spec());
        spec.pq_fork_epoch = Some(Epoch::new(BPO_EPOCH));
        // No changes of the blob parameters, each of which makes a fork digest of its own.
        spec.blob_schedule = BlobSchedule::new(vec![]);
        let fork_context = ForkContext::new::<E>(slot(0), Hash256::repeat_byte(1), &spec);
        let pq_fork_digest = fork_context.context_bytes(Epoch::new(BPO_EPOCH));
        let (senders, receivers) = AggregateDisseminationSenders::<E>::new(&fork_context);

        assert_eq!(
            receivers.receivers.keys().collect::<Vec<_>>(),
            vec![&pq_fork_digest]
        );
        assert!(!senders.has_topic(Epoch::new(BPO_EPOCH - 1)));
        assert!(senders.has_topic(Epoch::new(BPO_EPOCH)));
        // No other fork digest is scheduled.
        assert_eq!(
            senders.topic_epochs(pq_fork_digest),
            Some((Epoch::new(BPO_EPOCH), None))
        );
    }

    #[test]
    fn disabled_senders_have_no_topic() {
        assert_eq!(
            AggregateDisseminationSenders::<E>::disabled().publish(aggregate(0)),
            Err(AggregateDisseminationError::NoTopic)
        );
    }
}
