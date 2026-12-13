//! Dissemination of the aggregates of the PQ fork over waggle (EIP-8529).
//!
//! An aggregate is disseminated as its `SignedAggregateHeader` and the chunks of its proof. The
//! header commits to the chunks, so each chunk is verified on its own, and served to our peers
//! before the proof is complete. Once every chunk is valid, the aggregate is handed to the beacon
//! processor, which verifies the proof and imports the aggregate.

mod covering;
mod hedging;
use covering::{Cover, Experiment};

use super::telemetry::{self, OriginMetadata, OriginPublication};
use crate::NetworkBeaconProcessor;
use crate::metrics;
use crate::network_beacon_processor::{AggregateHeaderVerdict, WaggleAggregateOutcome};
use crate::service::NetworkMessage;
use beacon_chain::{
    BeaconChainTypes, WAGGLE_PUSH_PHASE as PUSH_PHASE, WAGGLE_REQUEST_DELAY as REQUEST_DELAY,
};
use bytes::Bytes;
use futures::FutureExt;
use futures::future::BoxFuture;
use futures::stream::{FuturesUnordered, StreamExt};
use lighthouse_network::libp2p::swarm::ConnectionId;
use lighthouse_network::{PeerAction, PeerId, ReportSource};
use pq_measurement::{
    Point,
    bandwidth::{Direction, waggle::WaggleIo},
    gossip::{HandoffAdmission, WaggleReceipt},
    waggle::Reception,
    wap::{self, FlushTimes, ProviderRequest, RequestFrame, ResponseFrame},
};
use rand::seq::SliceRandom;
use slot_clock::SlotClock;
use ssz::{Decode, DecodeError, Encode};
use ssz_types::VariableList;
use std::cmp::Ordering;
use std::collections::HashMap;
use std::collections::hash_map::{DefaultHasher, Entry};
use std::hash::{Hash, Hasher};
use std::ops::RangeInclusive;
use std::sync::Arc;
use std::time::Duration;
use tokio::select;
use tokio::sync::{mpsc, oneshot};
use tokio::task::coop::consume_budget;
use tokio::time::{Instant, sleep_until};
use tracing::{debug, error, warn};
use tree_hash::TreeHash;
use types::{
    AggregateId, AggregatePiece, AttestationPq, Epoch, EthSpec, Hash256, ProofChunk,
    ProofChunkBitmap, ProofChunkError, ProofChunkMetadata, SignedAggregateAndProof,
    SignedAggregateAndProofPq, SignedAggregateHeader, Slot, proof_from_chunks,
};
use waggle::handler::{FlushObserver, FlushOutcome, ObjectPieces, PieceSender, TopicEvent};

/// The number of peers each valid chunk is pushed to, if as many peers aren't known to have the
/// chunk. The other peers learn about the chunk from our metadata, and may request it.
///
/// A peer need not have told us about the aggregate: the first chunk it gets brings the header.
const PUSH_PEERS: usize = 2;

/// How many times its share of our pushes of an aggregate a peer may get at most, where its share
/// is what it would get if the pushes were spread evenly over our peers, see
/// `max_pushes_per_peer`.
///
/// Without a limit, the peers with the shortest send queues would get all of the chunks of an
/// aggregate we publish from us, and the others none.
const MAX_PUSH_SHARE: usize = 2;

/// How long to wait for a requested chunk before requesting it again, possibly from another peer,
/// not counting the time it takes to send the chunk, see `REQUEST_TIMEOUT_PER_BYTE`.
///
/// A peer that announces chunks and never sends them holds up each chunk we request from it for
/// this long, so it should be no longer than an honest peer needs.
const REQUEST_TIMEOUT: Duration = Duration::from_millis(500);

/// The time added to `REQUEST_TIMEOUT` for every byte of the chunks of an aggregate, see
/// `request_timeout`: a peer needs longer to send a long chunk than a short one. This allows for
/// 0.5 Mbit/s.
const REQUEST_TIMEOUT_PER_BYTE: Duration = Duration::from_micros(16);

/// The time between the rounds in which we announce what we have of an aggregate, see
/// `Aggregate::announce`, so that one announcement covers the chunks that become valid in the
/// meantime. The first round is made right away if none was made for this long, so at most this
/// long after a chunk became valid.
const ANNOUNCE_INTERVAL: Duration = Duration::from_millis(50);

/// The maximum number of peers that are told what we have of an aggregate in each round of
/// announcements. The other peers are told in the rounds that follow, in turn.
///
/// Without a limit, every chunk we get would be announced to every peer, most of which get it
/// elsewhere in the meantime. The peers that are told what we have along with a chunk or a
/// request, and the ones that are told nothing, do not count.
const ANNOUNCE_PEERS: usize = 6;

/// How long to wait before trying again to request the chunks that we could not ask a peer for,
/// as its subscription ended in the meantime. They are then requested from another peer.
const REQUEST_RETRY_DELAY: Duration = Duration::from_millis(100);

/// How long to wait before trying again to request the chunks of an aggregate whose header we
/// lack, if none were requested as the beacon processor verified no headers at the time, see
/// `AggregateProcessor::verifies_headers`.
const HEADER_RETRY_DELAY: Duration = Duration::from_secs(1);

/// The maximum number of requests of an aggregate outstanding with a peer. Bounds the load on the
/// aggregator, which every peer hears from first, and spreads the requests over the peers.
const MAX_REQUESTS_PER_PEER: usize = 1;

/// The number of messages and events the service handles in a row before it does what it
/// leaves until there is none to handle: wake up for what is due, request chunks, and announce
/// news.
///
/// Leaving these until then requests no chunk that is about to be handled, and announces the
/// chunks that arrive in a burst at once. But peers can send messages faster than we handle
/// them, also ones that are ignored without a penalty. Without a limit, we would then request
/// and announce nothing, and never stop tracking an aggregate, for as long as they do.
const MAX_HANDLED_IN_A_ROW: usize = 128;

/// The maximum number of messages about an aggregate that are held back while its header is
/// being verified, see `Header::Verifying`. Any more are dropped.
///
/// Verifying a header takes milliseconds. In the meantime, the peer that sent it may send the
/// chunks it pushes after the first, and other peers what we requested from them.
const MAX_DEFERRED_MESSAGES: usize = 128;

/// The fork digest of a topic.
pub(crate) type ForkDigest = [u8; 4];

/// The peers on the topic.
type TopicPeers = HashMap<PeerId, Peer>;

/// The times of the dissemination that the devnets differ in. They are those of the devnet this
/// node is built for, see `Default`, and are kept with the service and its aggregates so that
/// the cases can run with the ones of the other devnets too.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Timing {
    /// How long we push the chunks of an aggregate for after the first one a peer sent us became
    /// valid, see `WAGGLE_PUSH_PHASE`.
    push_phase: Duration,
    /// How long we request no chunks of an aggregate for after we started to track it, see
    /// `WAGGLE_REQUEST_DELAY`.
    request_delay: Duration,
}

impl Default for Timing {
    fn default() -> Self {
        Self {
            push_phase: PUSH_PHASE,
            request_delay: REQUEST_DELAY,
        }
    }
}

impl Timing {
    /// Whether the nodes push the chunks they receive, for the time of the push phase. Without
    /// one, a chunk is only pushed by the aggregator that publishes it, and every other node
    /// announces the chunks it receives, for its peers to request them.
    fn pushes_received_chunks(&self) -> bool {
        !self.push_phase.is_zero()
    }
}

/// What the aggregate dissemination service needs of the beacon chain.
///
/// Verifying a header and processing an aggregate are work for the beacon processor, which
/// reports back on the channel it is given, or drops the channel if the work is not done, as when
/// its queues are full or we are syncing.
pub(crate) trait AggregateProcessor<E: EthSpec>: Send + Sync + 'static {
    /// Whether `aggregator_index` is in the aggregation committee of one of the committees of
    /// `slot`. `None` if the state of the head block doesn't tell.
    fn is_aggregator_at_slot(&self, slot: Slot, aggregator_index: u64) -> Option<bool>;

    /// A unique committee from the head state, for prospective WAP selection only.
    fn wap_committee_at_slot(&self, _slot: Slot, _aggregator_index: u64) -> Option<u64> {
        None
    }

    /// Whether a valid aggregate with the attestation data and committee of `attestation` is
    /// known whose attesters include all attesters of `attestation`.
    fn is_superset_known(&self, attestation: &AttestationPq<E>) -> bool;

    /// Verifies `signed_header`, which was received with a chunk of its proof.
    fn verify_header(
        &self,
        signed_header: Arc<SignedAggregateHeader<E>>,
        verdict_tx: oneshot::Sender<AggregateHeaderVerdict>,
    );

    /// Whether the beacon processor verifies the headers it is handed by `verify_header`. It
    /// drops them while we are syncing.
    fn verifies_headers(&self) -> bool;

    /// Verifies and imports `aggregate`, which was reassembled from the chunks of its proof.
    /// `peer_id` is a peer that holds it.
    fn process_aggregate(
        &self,
        aggregate_id: AggregateId,
        peer_id: PeerId,
        aggregate: SignedAggregateAndProof<E>,
        measurement: Option<WaggleReceipt>,
        outcome_tx: oneshot::Sender<WaggleAggregateOutcome>,
    );

    /// Reports `peer_id` to the peer manager.
    fn report_peer(&self, peer_id: PeerId, action: PeerAction, msg: &'static str);
}

impl<T: BeaconChainTypes> AggregateProcessor<T::EthSpec> for Arc<NetworkBeaconProcessor<T>> {
    fn is_aggregator_at_slot(&self, slot: Slot, aggregator_index: u64) -> Option<bool> {
        self.chain.is_pq_aggregator_at_slot(slot, aggregator_index)
    }

    fn wap_committee_at_slot(&self, slot: Slot, aggregator_index: u64) -> Option<u64> {
        self.chain
            .pq_aggregation_committee_at_slot(slot, aggregator_index)
    }

    fn is_superset_known(&self, attestation: &AttestationPq<T::EthSpec>) -> bool {
        self.chain.is_pq_aggregate_superset_known(attestation)
    }

    fn verify_header(
        &self,
        signed_header: Arc<SignedAggregateHeader<T::EthSpec>>,
        verdict_tx: oneshot::Sender<AggregateHeaderVerdict>,
    ) {
        // On error the verdict channel is dropped, which tells the service.
        if let Err(err) = self.send_waggle_aggregate_header(signed_header, verdict_tx) {
            debug!(%err, "Unable to send aggregate header to the beacon processor");
        }
    }

    fn verifies_headers(&self) -> bool {
        // The work of verifying a header is dropped during sync, see
        // `send_waggle_aggregate_header`.
        !self.network_globals.sync_state.read().is_syncing()
    }

    fn process_aggregate(
        &self,
        aggregate_id: AggregateId,
        peer_id: PeerId,
        aggregate: SignedAggregateAndProof<T::EthSpec>,
        measurement: Option<WaggleReceipt>,
        outcome_tx: oneshot::Sender<WaggleAggregateOutcome>,
    ) {
        let seen_timestamp = self.chain.slot_clock.now_duration().unwrap_or_default();
        // On error the outcome channel is dropped, which tells the service.
        if let Err(err) = self.send_waggle_aggregate(
            aggregate_id,
            peer_id,
            aggregate,
            seen_timestamp,
            measurement,
            outcome_tx,
        ) {
            warn!(
                %err,
                ?aggregate_id,
                "Unable to send reassembled aggregate to the beacon processor"
            );
        }
    }

    fn report_peer(&self, peer_id: PeerId, action: PeerAction, msg: &'static str) {
        // Nothing to do on error, the network service is shutting down.
        let _ = self.network_tx.send(NetworkMessage::ReportPeer {
            peer_id,
            action,
            source: ReportSource::Waggle,
            msg,
        });
    }
}

/// A message to the aggregate dissemination service of a topic.
#[derive(Debug)]
pub(crate) enum AggregateDisseminationMessage<E: EthSpec> {
    /// A peer subscribed to the topic on the connection `connection_id`. Pieces queued on `sender`
    /// are sent to it.
    PeerSubscribed {
        peer_id: PeerId,
        connection_id: ConnectionId,
        sender: PieceSender,
    },
    NewAggregate {
        aggregate: NewAggregate<E>,
        publication: Option<Box<OriginPublication>>,
    },
}

/// An aggregate to publish: its header and every chunk of its proof. It is disseminated on the
/// topic of the fork digest at its slot.
#[derive(Debug)]
pub struct NewAggregate<E: EthSpec> {
    signed_header: Arc<SignedAggregateHeader<E>>,
    /// The chunks of the proof, in order.
    chunks: Vec<Arc<ProofChunk<E>>>,
    origin_metadata: Option<Box<OriginMetadata>>,
}

impl<E: EthSpec> NewAggregate<E> {
    /// Splits the proof of `aggregate` into its chunks.
    ///
    /// The aggregate must have passed the gossip validation, which is what tells that its
    /// signature is over the header that is built here.
    pub fn new(aggregate: &SignedAggregateAndProofPq<E>) -> Result<Self, ProofChunkError> {
        let (chunks, proof_chunks_root) = ProofChunk::build_proof_chunks(&aggregate.message.proof)?;
        let signed_header = SignedAggregateHeader {
            message: types::AggregateHeader {
                aggregator_index: aggregate.message.aggregator_index,
                aggregate: aggregate.message.aggregate.clone(),
                proof_chunks_root,
            },
            signature: aggregate.signature.clone(),
        };
        Ok(Self {
            signed_header: Arc::new(signed_header),
            chunks: chunks.into_iter().map(Arc::new).collect(),
            origin_metadata: OriginMetadata::new(aggregate),
        })
    }

    pub fn attach_wap(&mut self, checked: pq_measurement::duty::CheckedCommittee) {
        if let Some(metadata) = &mut self.origin_metadata {
            metadata.attach_wap(checked);
        }
    }

    pub(super) fn fail_wap(&mut self) {
        if let Some(metadata) = &mut self.origin_metadata {
            metadata.fail_wap();
        }
    }

    pub(super) fn observe_publication(
        &mut self,
        fork_digest: ForkDigest,
        handoff: Point,
    ) -> Option<Box<OriginPublication>> {
        Some(OriginPublication::new(
            AggregateId::from_header(&self.signed_header.message),
            fork_digest,
            handoff,
            *self.origin_metadata.take()?,
        ))
    }

    /// The slot of the aggregate.
    pub fn slot(&self) -> Slot {
        self.signed_header.message.aggregate.data.slot
    }
}

/// Disseminates the aggregates of one topic, i.e. of one fork digest, for as long as we are
/// subscribed to the topic.
pub struct AggregateDisseminationService<E: EthSpec, S: SlotClock, P: AggregateProcessor<E>> {
    /// The fork digest of the topic.
    fork_digest: ForkDigest,
    /// The epochs the fork digest of the topic applies to: from the first one, to before the
    /// second one, if another fork digest is scheduled.
    epochs: (Epoch, Option<Epoch>),
    message_recv: mpsc::Receiver<AggregateDisseminationMessage<E>>,
    /// The events of the topic. Dropping the receiver unsubscribes from the topic.
    topic_events: async_channel::Receiver<TopicEvent>,
    /// Resolves once we are to unsubscribe from the topic.
    unsubscribe: oneshot::Receiver<()>,
    processor: P,
    slot_clock: S,
    /// The `MAXIMUM_GOSSIP_CLOCK_DISPARITY`.
    clock_disparity: Duration,
    /// The number of slots after its own that an aggregate is tracked for: the
    /// `MIN_ATTESTATION_INCLUSION_DELAY_PQ`, as the block of that slot is the first that can
    /// include the aggregate.
    ///
    /// Nodes that don't get an aggregate during its slot can so still get it from us in time for
    /// that block or the next. There is no other way to get an aggregate.
    tracked_slots_after_own: u64,
    /// When to next clean up: once the tracking window moved on, see `clean_up`.
    next_clean_up: Instant,
    /// The push phase and the request delay of the aggregates we track.
    timing: Timing,
    /// Whether a peer may have made chunks of some aggregate requestable since we last requested
    /// any, see `Aggregate::requests_pending`.
    requests_pending: bool,
    /// The peers on the topic.
    peers: TopicPeers,
    /// The aggregates we track, by ID.
    aggregates: HashMap<AggregateId, Aggregate<E>>,
    /// What we know about the aggregates of each aggregator, by the slot and the index of the
    /// aggregator.
    aggregators: HashMap<(Slot, u64), Aggregator>,
    /// The verdicts on the headers the beacon processor is verifying, see `Header::Verifying`.
    header_verdicts: FuturesUnordered<BoxFuture<'static, (AggregateId, AggregateHeaderVerdict)>>,
    /// The outcomes of the reassembled aggregates the beacon processor is processing. `None` if
    /// there is none, as the aggregate was not processed.
    aggregate_outcomes:
        FuturesUnordered<BoxFuture<'static, (AggregateId, Option<WaggleAggregateOutcome>)>>,
    service_observations: FuturesUnordered<BoxFuture<'static, ()>>,
    experiment: Option<Experiment<E>>,
}

/// What we know about the aggregates of an aggregator at a slot.
struct Aggregator {
    /// Which of its aggregates we track.
    tracked: TrackedAggregates,
    /// The aggregates of the aggregator that each peer named, i.e. sent us a message about,
    /// whether we track them or not.
    named_by: HashMap<PeerId, NamedAggregate>,
}

impl Default for Aggregator {
    fn default() -> Self {
        Self {
            tracked: TrackedAggregates::Announced(vec![]),
            named_by: HashMap::new(),
        }
    }
}

/// The aggregates we track of an aggregator at a slot.
///
/// An aggregator has one leanXMSS leaf per slot for its aggregate, so an honest one signs one
/// header. We hold the header of at most one of its aggregates, the first valid one we received,
/// and from then on track no other one.
enum TrackedAggregates {
    /// The aggregate whose header we hold, by its header root.
    Held(Hash256),
    /// The aggregates that peers announced, by header root, none of whose headers we hold. An
    /// honest aggregator signed at most one of them.
    ///
    /// Each peer names at most one of them, which bounds them by the number of our peers, see
    /// `AggregateDisseminationService::track`.
    Announced(Vec<Hash256>),
}

/// The aggregates of an aggregator at a slot that a peer named.
///
/// A node holds the header of one aggregate per slot and aggregator, and only asks the peers
/// that announced an aggregate for it, so an honest peer names one.
#[derive(Clone, Copy, PartialEq, Eq)]
enum NamedAggregate {
    /// One aggregate, by its header root.
    One(Hash256),
    /// More than one. The peer was penalized for it, and nothing it tells us about the aggregator
    /// at the slot is used anymore.
    Several,
}

/// A peer on the topic, as of its newest connection.
///
/// The two subscriptions with a peer, ours to it and its to us, are reported on different channels,
/// so their events are not ordered relative to each other: those of a previous connection can
/// arrive after those of the current one. The connection tells them apart. A peer has one
/// connection at a time, and libp2p assigns connection IDs from a counter, so the higher ID is the
/// newer connection. Events of a newer connection replace what we know about the peer, and events
/// of an older one are ignored, see `peer_on_connection`.
struct Peer {
    /// The newest connection of the peer we heard of, which the fields below are about.
    connection_id: ConnectionId,
    /// Sends pieces and our metadata to the peer, if it is subscribed to us.
    sender: Option<PieceSender>,
    /// Whether our subscription stream to the peer is open.
    subscribed: bool,
    /// The number of our requests that the peer left unanswered, less the chunks we lacked that
    /// it sent us since. Among the peers that have a chunk, the ones that left the fewest
    /// unanswered are asked first.
    ///
    /// A peer that announces chunks and never sends them holds up each chunk we request from it
    /// for the timeout. Such a peer is still asked, if no other one can be: it is the only one to
    /// ask for the chunks that it alone has, and nothing but a request makes a peer send a chunk
    /// outside the push phase. The peer is not penalized: an honest one with a slow uplink leaves
    /// requests unanswered too.
    unanswered_requests: usize,
}

impl Peer {
    fn new(connection_id: ConnectionId) -> Self {
        Self {
            connection_id,
            sender: None,
            subscribed: false,
            unanswered_requests: 0,
        }
    }

    /// Notes that the peer did not send a chunk we requested from it within the timeout.
    fn request_timed_out(&mut self) {
        self.unanswered_requests = self.unanswered_requests.saturating_add(1);
    }

    /// Notes that the peer sent us a chunk we lacked, which makes up for an unanswered request.
    fn sent_new_chunk(&mut self) {
        self.unanswered_requests = self.unanswered_requests.saturating_sub(1);
    }

    /// Whether either subscription is alive. The other one may still be established, or again:
    /// the peer can subscribe to us again on the same connection.
    fn keep(&self) -> bool {
        self.subscribed
            || self
                .sender
                .as_ref()
                .is_some_and(|sender| !sender.is_closed())
    }

    fn sender(&self) -> Option<&PieceSender> {
        // Ignore peers with a closed sender or if the subscription isn't mutual.
        if self.subscribed
            && let Some(sender) = self.sender.as_ref()
            && !sender.is_closed()
        {
            Some(sender)
        } else {
            None
        }
    }
}

/// Returns what we know about `peer_id` on the connection `connection_id`, to apply an event of
/// that connection to. Returns `None` if the event is stale, as the peer has a newer connection.
///
/// If the connection is newer than the one we know, what we know is replaced, which drops the
/// sender of the previous connection.
fn peer_on_connection(
    peers: &mut TopicPeers,
    peer_id: PeerId,
    connection_id: ConnectionId,
) -> Option<&mut Peer> {
    match peers.entry(peer_id) {
        Entry::Vacant(entry) => Some(entry.insert(Peer::new(connection_id))),
        Entry::Occupied(entry) => {
            let peer = entry.into_mut();
            match connection_id.cmp(&peer.connection_id) {
                Ordering::Greater => {
                    *peer = Peer::new(connection_id);
                    Some(peer)
                }
                Ordering::Equal => Some(peer),
                Ordering::Less => None,
            }
        }
    }
}

/// Removes `peer_id`, as our subscription stream to it on the connection `connection_id` ended,
/// unless the peer has a newer connection.
///
/// Waggle does not subscribe again on the same connection, so the peer is of no use until it
/// connects again. Removing it drops its sender, which ends its subscription to us too.
fn remove_peer_on_connection(peers: &mut TopicPeers, peer_id: PeerId, connection_id: ConnectionId) {
    if peers
        .get(&peer_id)
        .is_some_and(|peer| peer.connection_id == connection_id)
    {
        peers.remove(&peer_id);
    }
}

/// An aggregate we track.
///
/// We hold its header if and only if we hold at least one of its chunks: a header is only kept
/// if it arrived with a valid chunk, and a chunk can only be verified against the header.
struct Aggregate<E: EthSpec> {
    id: AggregateId,
    reception: Option<Box<Reception>>,
    /// Fixed by the aggregate vote slot at tracker creation for both scheduler
    /// and telemetry. Never recomputed when a header, retry or duty arrives.
    covering_strategy: Option<wap::Strategy>,
    cover: Option<Cover<E>>,
    hedges: Option<Box<hedging::Hedges>>,
    bandwidth: Option<&'static WaggleIo>,
    observe_origin_dispatch: bool,
    origin_dispatch: Option<Point>,
    /// The ID as the object ID of our messages about the aggregate, which share it.
    object_id: Bytes,
    header: Header<E>,
    /// Our metadata without requests, encoded, for what we have: the peers that are told the
    /// same share it.
    announcement: Option<(ProofChunkBitmap<E>, Bytes)>,
    chunks: Vec<Chunk<E>>,
    /// The push phase and the request delay of the aggregate.
    timing: Timing,
    /// When we started to track the aggregate. See `Timing::request_delay`.
    tracked_since: Instant,
    peers: HashMap<PeerId, AggregatePeer<E>>,
    /// Whether the application has the complete aggregate, either because it gave it to us or
    /// because we sent it after reassembling it.
    complete: bool,
    /// Whether the aggregate is invalid: its chunks are not the ones its proof is split into, or
    /// the beacon processor rejected it, e.g. for its proof. Its chunks are no longer served.
    ///
    /// No peer is penalized for it: each of them only sent chunks that the aggregator committed
    /// to. Until we held every chunk, we could not tell.
    invalid: bool,
    /// Whether a valid aggregate with the same attestation data and committee is known whose
    /// attesters include all of this one's, so this one would be ignored. We stop requesting its
    /// chunks, and still serve the ones we hold.
    superseded: bool,
    /// Whether a peer may have made chunks requestable since we last requested any: it told us
    /// about more chunks, or sent one we requested, so that it can be asked for another.
    requests_pending: bool,
    /// Whether a peer may be to be told what we have, so that a round of announcements is to be
    /// made, see `announce`: what we have changed, a peer subscribed, or the last round left
    /// peers for the next one.
    announcement_pending: bool,
    /// When we last made a round of announcements, see `ANNOUNCE_INTERVAL`.
    last_announced: Option<Instant>,
    /// Decides the order in which our peers are taken by the rounds of announcements, see
    /// `announce_position`. Random, so that the order and the peer it starts from differ from
    /// one aggregate to the next.
    announce_seed: u64,
    /// The position of the peer that the last round of announcements took last. The next round
    /// goes on behind it.
    ///
    /// It is a place in the order of all peers rather than in a list of them, so it is kept as
    /// peers come and go, and as what we have changes.
    announce_cursor: Option<(u64, PeerId)>,
    /// The peers whose subscription ends just as we tell them our metadata, see
    /// `update_metadata`. The cases can't make that happen otherwise: a sender whose
    /// subscription ended before is not used to begin with, see `Peer::sender`.
    #[cfg(test)]
    closing: std::collections::HashSet<PeerId>,
    /// When the first chunk a peer sent us became valid, see `Timing::push_phase`.
    first_chunk_at: Option<Instant>,
    /// When to try again to request chunks, if a peer could not be asked as its subscription
    /// ended, see `REQUEST_RETRY_DELAY`, or if none were requested as the header would not have
    /// been verified, see `HEADER_RETRY_DELAY`.
    request_retry_at: Option<Instant>,
    /// When we last looked for chunks to request, see `request_missing_chunks`. What became
    /// requestable by then is no longer woken up for, see `next_request_at`.
    last_request_check: Option<Instant>,
}

/// Per-pass scratch retained only on a successful local reservation.
struct ProviderCounts {
    eligible: [usize; wap::PIECES],
    advertisers: [usize; wap::PIECES],
}

struct Reservation<'a, E: EthSpec> {
    pieces: &'a ProofChunkBitmap<E>,
    peers: &'a TopicPeers,
    providers: Option<&'a ProviderCounts>,
    hedge: bool,
}

/// What we have of the header of an aggregate.
enum Header<E: EthSpec> {
    /// Nothing: peers announced the aggregate, and we requested chunks of it. The first chunk we
    /// get brings the header.
    Unknown,
    /// The beacon processor is verifying the header that `peer_id` sent in `message`, along with
    /// a chunk that is valid if the header is.
    ///
    /// Until the verdict is in, nothing can be told about the chunks of the aggregate. The
    /// messages about it are held back in `deferred`, and handled once it is.
    Verifying {
        peer_id: PeerId,
        signed_header: Arc<SignedAggregateHeader<E>>,
        message: Box<Message<E>>,
        deferred: Vec<(PeerId, Message<E>)>,
    },
    /// The header is valid, and we hold it.
    Held(Arc<SignedAggregateHeader<E>>),
}

/// A chunk of the proof of an aggregate. We only keep valid chunks, as each chunk is validated on
/// receipt.
#[derive(Clone)]
enum Chunk<E: EthSpec> {
    Unknown {
        /// The peer we last requested the chunk from, and when.
        requested: Option<(PeerId, Instant)>,
    },
    Valid {
        chunk: Arc<ProofChunk<E>>,
        /// The chunk as we send it to the peers that hold the header, encoded with
        /// `encode_piece`, once we sent it. Kept, as we send each chunk to several peers, whose
        /// messages share it: cloning it does not copy it.
        ///
        /// This is always our own encoding, also of the chunks we received: a peer may compress a
        /// chunk badly on purpose, and forwarding its bytes would pass them on to our peers.
        encoded: Option<Bytes>,
        /// The chunk with the header, as we send it to the peers that are not known to hold the
        /// header, once we sent it.
        encoded_with_header: Option<Bytes>,
        /// The number of peers we pushed the chunk to, see `PUSH_PEERS`.
        pushes: usize,
    },
}

impl<E: EthSpec> Chunk<E> {
    /// Returns a chunk we don't have and did not request yet.
    fn unknown() -> Self {
        Chunk::Unknown { requested: None }
    }

    /// Returns the valid `chunk`, which was not sent to any peer yet.
    fn valid(chunk: Arc<ProofChunk<E>>) -> Self {
        Chunk::Valid {
            chunk,
            encoded: None,
            encoded_with_header: None,
            pushes: 0,
        }
    }
}

/// What we know about a peer and an aggregate.
#[derive(Default)]
struct AggregatePeer<E: EthSpec> {
    /// The chunks the peer last told us it has, if it told us anything yet.
    has: Option<ProofChunkBitmap<E>>,
    sent_to: ProofChunkBitmap<E>,
    /// The valid chunks the peer sent us.
    received_from: ProofChunkBitmap<E>,
    /// The chunks we last told the peer we have, if we told it anything yet. Waggle may not have
    /// sent it yet: our metadata is sent once the stream of the peer takes it, as of then.
    announced: Option<ProofChunkBitmap<E>>,
    /// Whether we sent the peer the header, on its current connection.
    header_sent: bool,
    /// The number of chunks we pushed to the peer, i.e. sent without it requesting them, which is
    /// limited, see `max_pushes_per_peer`.
    pushes: usize,
    /// Whether we are done with the peer as to the aggregate: what it tells us about it is
    /// dropped, and nothing about it is sent to the peer. So once the peer was penalized for a
    /// message about the aggregate, or named another aggregate of its slot and aggregator.
    banned: bool,
    /// Whether the peer leaves out the header though we hold none: it sent us the header, which
    /// we did not keep as the beacon processor did not verify it, or a chunk without it.
    ///
    /// A peer sends the header once, so its chunks are of no use to us until another peer brings
    /// the header. None are requested from it until then.
    assumes_header: bool,
    /// Retained across reconnects, like the other per-object peer state.
    accelerated_request_admitted: bool,
}

impl<E: EthSpec> AggregatePeer<E> {
    /// Returns the chunks the peer is known to have: it told us it has them, we sent them to it,
    /// or it sent them to us.
    fn known_chunks(&self) -> ProofChunkBitmap<E> {
        let known = self.sent_to.union(&self.received_from);
        match &self.has {
            Some(has) => known.union(has),
            None => known,
        }
    }

    /// Whether the peer is known to have every chunk, see `known_chunks`. What we have is of no
    /// use to it then: it has nothing to request from us.
    fn has_every_chunk(&self) -> bool {
        self.known_chunks().num_set_bits() == E::total_proof_chunks()
    }

    /// Whether what we have, which is `have`, is news to a peer that only requests chunks: we
    /// have a chunk that it may request from us, as it is not known to have the chunk, see
    /// `known_chunks`, and that we did not tell it we have.
    ///
    /// A chunk the peer has is of no use to it, so that we have it too is no news.
    fn is_news(&self, have: &ProofChunkBitmap<E>) -> bool {
        let requestable = have.difference(&self.known_chunks());
        match &self.announced {
            Some(announced) => !requestable.difference(announced).is_zero(),
            None => !requestable.is_zero(),
        }
    }

    /// Whether we omit announcing to the peer that we have `have`, which is what we have now:
    /// it is told nothing, and does not count as a peer that is still to be told.
    ///
    /// So if it has every chunk, see `has_every_chunk`: it has nothing to request from us.
    ///
    /// A peer that has every chunk we have, and lacks others, has nothing to request from us
    /// either. But it also learns from what we announce which chunks not to push to us, and its
    /// push phase may end later than ours, so it is told of the chunks it has too.
    ///
    /// Unless the nodes push no chunks they receive, which `timing` tells, see
    /// `Timing::pushes_received_chunks`. A peer then has no use for what we announce but to
    /// request it, so the announcement is omitted as well while what we have is no news to it,
    /// see `is_news`: it is told nothing until we have another chunk it lacks, and then all we
    /// have. The aggregator still pushes its aggregate, but it has every chunk.
    fn omits_announcement(&self, have: &ProofChunkBitmap<E>, timing: Timing) -> bool {
        self.has_every_chunk() || (!timing.pushes_received_chunks() && !self.is_news(have))
    }

    /// Whether the peer is still to be told that we have `have`, which is what we have now, by
    /// a round of announcements, see `Aggregate::announce`.
    ///
    /// Not if we told it already, on its own, or along with a chunk or a request. Nor if the
    /// announcement is omitted, see `omits_announcement`, or if we are done with the peer.
    fn awaits_announcement(&self, have: &ProofChunkBitmap<E>, timing: Timing) -> bool {
        !self.banned
            && self.announced.as_ref() != Some(have)
            && !self.omits_announcement(have, timing)
    }

    /// Whether the peer is known to hold the header, so that it need not be sent along with a
    /// chunk: it announced a chunk, which it verified against the header, it sent us a valid
    /// chunk, or we sent it the header before.
    fn holds_header(&self) -> bool {
        self.header_sent
            || !self.received_from.is_zero()
            || self.has.as_ref().is_some_and(|has| !has.is_zero())
    }
}

/// A peer to push chunks of an aggregate to, see `Aggregate::push_chunks`.
struct PushCandidate<'a, E: EthSpec> {
    peer_id: PeerId,
    sender: &'a PieceSender,
    /// The length of the send queue of the peer when we looked, plus what we queued since. Kept
    /// here, as reading it from the queue for every chunk and candidate is slow.
    queued: usize,
    /// The number of chunks we may still push to the peer, see `max_pushes_per_peer`.
    remaining_pushes: usize,
    /// The chunks not to push to the peer: the ones it is known to have, and the ones we tried to
    /// push to it since.
    skip: ProofChunkBitmap<E>,
}

/// A peer that may be asked for chunks of an aggregate, see
/// `Aggregate::request_missing_chunks`.
///
/// What is looked at for every missing chunk and candidate is kept here, as looking it up by
/// peer ID each time is slow.
struct RequestCandidate<'a, E: EthSpec> {
    peer_id: PeerId,
    sender: &'a PieceSender,
    /// The chunks the peer told us it has.
    has: ProofChunkBitmap<E>,
    /// The number of requests the peer left unanswered, see `Peer::unanswered_requests`.
    unanswered: usize,
    /// The number of requests outstanding with the peer, including the ones of `request`.
    outstanding: usize,
    /// The chunks to request from the peer now.
    request: ProofChunkBitmap<E>,
}

impl<E: EthSpec> RequestCandidate<'_, E> {
    /// Whether the peer told us that it has the chunk at `index`.
    fn has_chunk(&self, index: usize) -> bool {
        self.has.get(index).unwrap_or(false)
    }
}

/// What the checks of the piece of a message found, see
/// `AggregateDisseminationService::check_piece`.
enum PieceCheck {
    /// The chunk is valid, and we lacked it.
    New,
    /// The chunk is valid, and we held it already.
    Duplicate,
    /// The chunk fits the header the piece carries, which is to be verified.
    VerifyHeader,
    /// We hold no header to verify the chunk against, and the piece carries none.
    NoHeader,
    /// A [REJECT] check failed.
    Reject(PeerAction, &'static str),
}

impl<T: BeaconChainTypes>
    AggregateDisseminationService<T::EthSpec, T::SlotClock, Arc<NetworkBeaconProcessor<T>>>
{
    /// Spawns the service of the topic of `fork_digest`, which we subscribed to, and which the
    /// aggregates of the epochs `epochs` are disseminated on.
    ///
    /// The events of the topic arrive on `topic_events`. The service runs until `unsubscribe`
    /// resolves, and unsubscribes from the topic as it ends. `subscribed_peers` are the peers
    /// that subscribed to the topic before us, with the connections they did so on.
    pub(crate) fn spawn(
        fork_digest: ForkDigest,
        epochs: (Epoch, Option<Epoch>),
        message_recv: mpsc::Receiver<AggregateDisseminationMessage<T::EthSpec>>,
        topic_events: async_channel::Receiver<TopicEvent>,
        unsubscribe: oneshot::Receiver<()>,
        subscribed_peers: HashMap<PeerId, (ConnectionId, PieceSender)>,
        network_beacon_processor: Arc<NetworkBeaconProcessor<T>>,
    ) {
        let peers = subscribed_peers
            .into_iter()
            .map(|(peer_id, (connection_id, sender))| {
                let peer = Peer {
                    sender: Some(sender),
                    ..Peer::new(connection_id)
                };
                (peer_id, peer)
            })
            .collect();

        let executor = network_beacon_processor.executor.clone();
        let chain = &network_beacon_processor.chain;
        let service = AggregateDisseminationService {
            fork_digest,
            epochs,
            message_recv,
            topic_events,
            unsubscribe,
            slot_clock: chain.slot_clock.clone(),
            clock_disparity: chain.spec.maximum_gossip_clock_disparity(),
            tracked_slots_after_own: chain.spec.min_attestation_inclusion_delay_pq,
            experiment: chain.wap_duties().map(|duties| Experiment { duties }),
            processor: network_beacon_processor,
            // Due right away, which sets the time of the next one.
            next_clean_up: Instant::now(),
            timing: Timing::default(),
            requests_pending: false,
            peers,
            aggregates: HashMap::new(),
            aggregators: HashMap::new(),
            header_verdicts: FuturesUnordered::new(),
            aggregate_outcomes: FuturesUnordered::new(),
            service_observations: FuturesUnordered::new(),
        };

        executor.spawn(service.start(), "aggregate_dissemination");
    }
}

impl<E: EthSpec, S: SlotClock, P: AggregateProcessor<E>> AggregateDisseminationService<E, S, P> {
    async fn start(mut self) {
        let fork_digest = hex::encode(self.fork_digest);
        debug!(fork_digest, "Aggregate dissemination service starting");

        // The number of messages and events handled since there was last none to handle.
        let mut handled_in_a_row = 0usize;
        loop {
            // Yield to the runtime once the budget of the task is used up. Otherwise the task
            // would keep its worker for as long as there are events: taking them uses none of
            // the budget, as `topic_events` is no Tokio channel.
            consume_budget().await;

            // What is left until there is nothing else to do is not left for ever.
            if handled_in_a_row >= MAX_HANDLED_IN_A_ROW {
                handled_in_a_row = 0;
                self.catch_up();
                // Make bounded telemetry progress under sustained native traffic.
                let _ = self.service_observations.next().now_or_never();
            }

            let wake_at = self.next_wake(Instant::now());
            let result = select! {
                // Biased, so that chunks are only requested and announcements only made once
                // there is nothing else to do, see `MAX_HANDLED_IN_A_ROW`.
                biased;
                // Also resolves if the sender is dropped, which is how we are told to unsubscribe.
                _ = &mut self.unsubscribe => break,
                message = self.message_recv.recv() => {
                    let Some(message) = message else {
                        // Shutting down.
                        break;
                    };
                    handled_in_a_row = handled_in_a_row.saturating_add(1);
                    self.handle_application_message(message)
                },
                alive = Experiment::changed(&mut self.experiment) => {
                    handled_in_a_row = handled_in_a_row.saturating_add(1);
                    if alive {
                        self.refresh_covering_duties();
                    } else {
                        self.experiment = None;
                        for aggregate in self.aggregates.values_mut() {
                            aggregate.end_cover(wap::End::Cancelled, &self.peers);
                            self.requests_pending |= aggregate.requests_pending;
                        }
                    }
                    Ok(())
                },
                // The verdicts before the events: the messages about an aggregate are held back
                // until the verdict on its header is in.
                Some((id, verdict)) = self.header_verdicts.next() => {
                    handled_in_a_row = handled_in_a_row.saturating_add(1);
                    self.on_header_verdict(id, verdict);
                    Ok(())
                },
                Some((id, outcome)) = self.aggregate_outcomes.next() => {
                    handled_in_a_row = handled_in_a_row.saturating_add(1);
                    self.on_aggregate_outcome(id, outcome);
                    Ok(())
                },
                topic_event = self.topic_events.recv() => {
                    let Ok(topic_event) = topic_event else {
                        // Shutting down.
                        break;
                    };
                    handled_in_a_row = handled_in_a_row.saturating_add(1);
                    self.handle_waggle_event(topic_event);
                    Ok(())
                },
                _ = sleep_until(wake_at) => {
                    handled_in_a_row = 0;
                    self.on_wake();
                    Ok(())
                }
                _ = std::future::ready(()),
                    if self.requests_pending || self.announcements_pending() =>
                {
                    handled_in_a_row = 0;
                    self.request_and_announce();
                    Ok(())
                }
                Some(()) = self.service_observations.next() => Ok(()),
            };

            if let Err(err) = result {
                error!(%err, "Error in aggregate dissemination");
            }
        }
        for aggregate in self.aggregates.values_mut() {
            aggregate.close_reception("cancelled", "cancelled", &self.peers);
        }
        // Dropping deferred messages settles their requests. Export completed observations;
        // work still pending in the stream is accounted as lost when its future drops.
        self.aggregates.clear();
        while self
            .service_observations
            .next()
            .now_or_never()
            .flatten()
            .is_some()
        {}
        // Dropping `self.topic_events` unsubscribes from the topic.
        debug!(fork_digest, "Aggregate dissemination service shutting down");
    }

    fn refresh_covering_duties(&mut self) {
        let Some(experiment) = &self.experiment else {
            return;
        };
        let duties = experiment.snapshot();
        // When several valid headers predate preparation, reserve the single
        // treatment opportunity deterministically, independently of HashMap order.
        let mut candidates = self
            .aggregates
            .values_mut()
            .filter(|a| matches!(a.cover, Some(Cover::Verified(_) | Cover::Eligible { .. })))
            .collect::<Vec<_>>();
        candidates
            .sort_unstable_by_key(|a| (a.tracked_since, a.id.aggregator_index, a.id.header_root));
        for aggregate in candidates {
            self.requests_pending |= aggregate.consider_cover(
                &self.peers,
                &duties,
                self.slot_clock.now_duration(),
                |input| self.processor.is_superset_known(input),
            );
            self.requests_pending |= aggregate.requests_pending;
        }
    }

    /// Returns when there is next something to do that no message or event makes us do, see
    /// `on_wake`: clean up, request chunks, or announce news that is held back.
    ///
    /// This is before `now` if it is due already, as the messages and events are handled first:
    /// the service then wakes up right away. `on_wake` gets done what is due, so the service
    /// does not wake up for it over and over.
    fn next_wake(&self, now: Instant) -> Instant {
        self.aggregates
            .values()
            .filter_map(|aggregate| aggregate.next_wake(now))
            .fold(self.next_clean_up, Instant::min)
    }

    /// Does what is due, see `next_wake`. News that is no longer held back is announced by
    /// `flush_announcements`, once there is nothing else to do.
    fn on_wake(&mut self) {
        let now = Instant::now();
        if self.experiment.is_some() {
            // An experiment-only cutoff must not cause ordinary trackers to
            // request earlier than the native timer would have allowed.
            let mut experiment_woke = false;
            for aggregate in self.aggregates.values_mut() {
                if aggregate.cover_deadline().is_some_and(|at| at <= now) {
                    aggregate.expire_cover(now, &self.peers);
                    self.requests_pending |= aggregate.requests_pending;
                    experiment_woke = true;
                } else if aggregate.next_hedge_at().is_some_and(|at| at <= now) {
                    // Reserve unique pieces first, including any newly advertised
                    // during a burst. The timer never advances unrelated trackers.
                    if std::mem::take(&mut aggregate.requests_pending)
                        || aggregate.next_request_at().is_some_and(|at| at <= now)
                    {
                        aggregate.request_missing_chunks(&mut self.peers, now);
                    }
                    aggregate.request_hedges(&self.peers, now);
                    self.requests_pending |= aggregate.requests_pending;
                    experiment_woke = true;
                }
            }
            if experiment_woke && self.next_wake(now) > now {
                return;
            }
        }
        if now >= self.next_clean_up {
            self.clean_up();
            let wait = time_to_next_tracking_window(&self.slot_clock, self.clock_disparity);
            self.next_clean_up = now.checked_add(wait).unwrap_or(now);
        }
        self.request_missing_chunks(true);
    }

    /// Requests the chunks that peers may have made requestable, and makes the rounds of
    /// announcements that are due, which is done once there is nothing else to do.
    fn request_and_announce(&mut self) {
        // Requests first: they carry our metadata, which saves announcing it to the peers we
        // request from, and leaves the rounds of announcements to the other peers.
        if std::mem::take(&mut self.requests_pending) {
            self.request_missing_chunks(false);
        }
        self.flush_announcements();
    }

    /// Does what is otherwise left until there is no message or event to handle, though there
    /// may be some: wakes up if that is due, requests chunks, and announces news, see
    /// `MAX_HANDLED_IN_A_ROW`.
    fn catch_up(&mut self) {
        let now = Instant::now();
        if self.next_wake(now) <= now {
            self.on_wake();
        }
        self.request_and_announce();
    }

    /// A queued alternate belongs to exactly one outgoing stream. Retire it
    /// before dropping that stream, ignoring stale close and open events.
    fn retire_connection_hedges(
        &mut self,
        peer: PeerId,
        retiring: impl FnOnce(ConnectionId) -> bool,
    ) {
        if self.experiment.is_some()
            && self
                .peers
                .get(&peer)
                .is_some_and(|p| retiring(p.connection_id))
        {
            for aggregate in self.aggregates.values_mut() {
                aggregate.cancel_hedges(&self.peers, |_, id| id == peer);
            }
        }
    }

    fn handle_application_message(
        &mut self,
        message: AggregateDisseminationMessage<E>,
    ) -> Result<(), Error> {
        match message {
            AggregateDisseminationMessage::PeerSubscribed {
                peer_id,
                connection_id,
                sender,
            } => {
                // If the subscription is of a previous connection, dropping `sender` ends it.
                // A peer may also subscribe again on its existing connection.
                self.retire_connection_hedges(peer_id, |old| connection_id >= old);
                if let Some(peer) = peer_on_connection(&mut self.peers, peer_id, connection_id) {
                    peer.sender = Some(sender);
                    self.try_inform_new_peer(peer_id);
                }
                Ok(())
            }
            AggregateDisseminationMessage::NewAggregate {
                aggregate,
                mut publication,
            } => {
                let invoked = publication.as_ref().and_then(|_| pq_measurement::point());
                let id = publication.as_ref().map(|observation| observation.id);
                let result = self.publish(aggregate, id);
                if let Some(publication) = &mut publication {
                    let (outcome, reason, dispatch) = match &result {
                        Ok(PublishDisposition::Accepted(dispatch)) => {
                            ("accepted", "none", dispatch.as_ref())
                        }
                        Ok(PublishDisposition::Stale) => ("suppressed", "stale", None),
                        Ok(PublishDisposition::Duplicate) => {
                            ("duplicate_suppressed", "duplicate", None)
                        }
                        Err(_) => ("failed", "invalid", None),
                    };
                    publication.finish(
                        Some(HandoffAdmission::Accepted),
                        invoked.as_ref(),
                        dispatch,
                        outcome,
                        reason,
                    );
                }
                result.map(|_| ())
            }
        }
    }

    /// Starts to disseminate `new_aggregate`, which we publish: we hold its header and every
    /// chunk of its proof.
    fn publish(
        &mut self,
        new_aggregate: NewAggregate<E>,
        observed_id: Option<AggregateId>,
    ) -> Result<PublishDisposition, Error> {
        let NewAggregate {
            signed_header,
            chunks,
            ..
        } = new_aggregate;
        let id = observed_id.unwrap_or_else(|| AggregateId::from_header(&signed_header.message));

        // We only track aggregates during their tracking window, and on their topic.
        if !self.is_tracked_slot(id.slot) || !self.is_topic_of(id.slot) {
            debug!(?id, "Not publishing aggregate outside its tracking window");
            return Ok(PublishDisposition::Stale);
        }
        if chunks.len() != E::total_proof_chunks() {
            return Err(Error::UnexpectedPiecesLen(chunks.len()));
        }
        if chunks
            .iter()
            .enumerate()
            .any(|(index, chunk)| chunk.index as usize != index)
        {
            return Err(Error::ChunkIndexMismatch);
        }
        if let Some(Aggregator {
            tracked: TrackedAggregates::Held(header_root),
            ..
        }) = self.aggregators.get(&(id.slot, id.aggregator_index))
            && *header_root != id.header_root
        {
            // The aggregator signed two headers for the slot, and its other aggregate reached us
            // over the network first. Our peers hold one header per slot and aggregator too.
            return Err(Error::OtherHeaderHeld(id));
        }

        let timing = self.timing;
        let aggregate = self.aggregates.entry(id).or_insert_with(|| {
            metrics::inc_counter(&metrics::AGGREGATE_DISSEMINATION_AGGREGATES_TRACKED);
            Aggregate::with_timing(id, timing)
        });
        aggregate.close_reception("cancelled", "cancelled", &self.peers);
        // A peer may have sent us the header already, which is still being verified. Ours is
        // valid, so what was held back can be handled now.
        let deferred = match std::mem::replace(&mut aggregate.header, Header::Unknown) {
            Header::Verifying {
                peer_id,
                message,
                mut deferred,
                ..
            } => {
                deferred.insert(0, (peer_id, *message));
                deferred
            }
            Header::Held(_) | Header::Unknown => vec![],
        };
        self.hold_header(id, signed_header);

        let Some(aggregate) = self.aggregates.get_mut(&id) else {
            return Ok(PublishDisposition::Stale);
        };
        let was_complete = aggregate.complete;
        let mut new_chunks = vec![];
        for (index, (chunk, new_chunk)) in aggregate.chunks.iter_mut().zip(chunks).enumerate() {
            if let Chunk::Valid { .. } = chunk {
                // We already have this chunk, nothing to do.
                continue;
            }
            *chunk = Chunk::valid(new_chunk);
            new_chunks.push(index);
        }

        // No need to send the complete aggregate to the application, we got it from there.
        if !aggregate.complete {
            aggregate.complete = true;
            metrics::inc_counter_vec(
                &metrics::AGGREGATE_DISSEMINATION_AGGREGATES_COMPLETED,
                &["published"],
            );
        }

        let peers = &self.peers;
        aggregate.observe_origin_dispatch = observed_id.is_some() && !was_complete;
        aggregate.push_chunks(new_chunks, peers);
        // Tell our peers what we have, so that they request the chunks we don't push to them.
        // This is important, so the first round of announcements is made right away, unless
        // one was made less than `ANNOUNCE_INTERVAL` ago. The peers it leaves out are told by
        // the rounds that follow, see `flush_announcements`.
        aggregate.announcement_pending = true;
        let now = Instant::now();
        if aggregate.announcement_due(now) {
            aggregate.announce(peers, now);
        }
        aggregate.observe_origin_dispatch = false;
        let dispatch = aggregate.origin_dispatch.take();

        for (peer_id, message) in deferred {
            self.handle_message(peer_id, message);
        }
        // The aggregates that ours supersedes need not be requested.
        self.update_superseded(id.slot);
        Ok(if was_complete {
            PublishDisposition::Duplicate
        } else {
            PublishDisposition::Accepted(dispatch)
        })
    }

    fn handle_waggle_event(&mut self, event: TopicEvent) {
        match event {
            TopicEvent::Opened {
                peer_id,
                connection_id,
            } => {
                self.retire_connection_hedges(peer_id, |old| connection_id > old);
                if let Some(peer) = peer_on_connection(&mut self.peers, peer_id, connection_id) {
                    peer.subscribed = true;
                    self.try_inform_new_peer(peer_id);
                }
            }
            TopicEvent::Pieces {
                peer_id,
                connection_id,
                pieces,
            } => {
                let received_bytes = [&pieces.metadata, &pieces.pieces]
                    .into_iter()
                    .flatten()
                    .fold(0usize, |bytes, data| bytes.saturating_add(data.len()));
                metrics::inc_counter_by(
                    &metrics::AGGREGATE_DISSEMINATION_BYTES_RECEIVED,
                    received_bytes as u64,
                );
                if self
                    .peers
                    .get(&peer_id)
                    .is_some_and(|peer| peer.connection_id > connection_id)
                {
                    // Sent on a previous connection of the peer, and delivered late. The peer
                    // starts over on its new connection, so this is no longer of use.
                    debug!(%peer_id, "Ignoring waggle message of a previous connection");
                    return;
                }
                let message = match Message::<E>::decode(pieces, |id, object_id, request| {
                    if !wap::enabled()
                        || request.is_zero()
                        || E::total_proof_chunks() != wap::PIECES
                    {
                        return None;
                    }
                    let (request, observation) = ProviderRequest::decoded(
                        object_id,
                        || piece_bits(request.iter()),
                        || telemetry::message(self.fork_digest, id),
                    )?;
                    self.service_observations.push(observation.emit().boxed());
                    Some(request)
                }) {
                    Ok(message) => message,
                    Err(err) => {
                        // The peer sent garbage, this is not an error on our side.
                        debug!(%err, %peer_id, "Malformed waggle message");
                        self.penalize_peer(
                            peer_id,
                            None,
                            PeerAction::LowToleranceError,
                            "waggle_malformed_message",
                        );
                        return;
                    }
                };
                self.handle_message(peer_id, message);
            }
            TopicEvent::Closed {
                peer_id,
                connection_id,
            } => {
                self.retire_connection_hedges(peer_id, |old| connection_id == old);
                remove_peer_on_connection(&mut self.peers, peer_id, connection_id);
            }
        }
    }

    /// Handles a well-formed message of `peer_id`: checks it, and uses what it carries.
    ///
    /// A message that fails a check is dropped: nothing more of it is used. A chunk that passed
    /// its checks is kept even if the metadata that came with it does not, as its inclusion
    /// proof makes it valid whoever sent it.
    fn handle_message(&mut self, peer_id: PeerId, message: Message<E>) {
        let id = message.id;
        if !self.track(peer_id, id) {
            if message.piece.is_some() {
                count_received_chunk("untracked");
            }
            return;
        }
        let Some(aggregate) = self.aggregates.get_mut(&id) else {
            return;
        };
        if aggregate.peers.entry(peer_id).or_default().banned {
            debug!(%peer_id, ?id, "Message from banned peer");
            if message.piece.is_some() {
                count_received_chunk("ignored");
            }
            return;
        }
        // Whatever the peer tells us may make chunks requestable: it has more chunks, or sent
        // one we requested, so that it can be asked for another.
        aggregate.requests_pending = true;
        self.requests_pending = true;

        // While the header is being verified, nothing can be told about the chunks.
        if let Header::Verifying { deferred, .. } = &mut aggregate.header {
            if deferred.len() < MAX_DEFERRED_MESSAGES {
                deferred.push((peer_id, message));
            } else {
                debug!(%peer_id, ?id, "Dropping message about aggregate with unverified header");
                if message.piece.is_some() {
                    count_received_chunk("ignored");
                }
            }
            return;
        }

        if let Some(piece) = &message.piece {
            let check = self.check_piece(peer_id, id, piece);
            if matches!(check, PieceCheck::New | PieceCheck::Duplicate)
                && let Some(aggregate) = self.aggregates.get_mut(&id)
            {
                // The peer holds the chunk, and the header it verified the chunk against. It
                // must not send the chunk again.
                let aggregate_peer = aggregate.peers.entry(peer_id).or_default();
                let _ = aggregate_peer
                    .received_from
                    .set(piece.chunk.index as usize, true);
            }
            match check {
                PieceCheck::New => {
                    count_received_chunk("valid");
                    self.accept_chunk(peer_id, id, piece.chunk.clone());
                }
                PieceCheck::Duplicate => count_received_chunk("duplicate"),
                PieceCheck::VerifyHeader => {
                    // The message is handled once the verdict is in, see `on_header_verdict`.
                    self.verify_header(peer_id, message);
                    return;
                }
                PieceCheck::NoHeader => {
                    // The peer assumed that we hold the header, as it would if a message of ours
                    // or of its own got lost. Another peer sends the header with its first chunk.
                    debug!(%peer_id, ?id, "Ignoring chunk of aggregate without header");
                    count_received_chunk("no_header");
                    if let Some(aggregate) = self.aggregates.get_mut(&id) {
                        aggregate.peers.entry(peer_id).or_default().assumes_header = true;
                    }
                    return;
                }
                PieceCheck::Reject(action, reason) => {
                    count_received_chunk("invalid");
                    self.penalize_peer(peer_id, Some(id), action, reason);
                    return;
                }
            }
        }

        if let Some(metadata) = message.metadata {
            self.handle_metadata(peer_id, id, metadata, message.service);
        }
    }

    /// Checks the ID of an aggregate that `peer_id` sent a message about, and starts to track
    /// the aggregate if we don't yet. Returns whether we track it: if not, the message is to be
    /// dropped.
    ///
    /// Until we hold a header, peers can announce several aggregates of an aggregator at a slot,
    /// of which an honest one signed at most one. What we keep about them is bounded, as each
    /// peer may name one of them only. A peer that makes up an aggregate can so make us request
    /// chunks of that one, from itself.
    fn track(&mut self, peer_id: PeerId, id: AggregateId) -> bool {
        // [IGNORE] The slot is not from the future, and the tracking window has not ended.
        // [IGNORE] The message arrived on the topic of the fork digest of the epoch of the slot.
        if !self.is_tracked_slot(id.slot) || !self.is_topic_of(id.slot) {
            debug!(%peer_id, ?id, "Ignoring message about aggregate outside its tracking window");
            return false;
        }

        let key = (id.slot, id.aggregator_index);
        if !self.aggregators.contains_key(&key) {
            // [REJECT] The aggregator is in the aggregation committee of one of the committees
            // of the slot. Checked once for all aggregates of the slot and aggregator.
            match self
                .processor
                .is_aggregator_at_slot(id.slot, id.aggregator_index)
            {
                Some(true) => {}
                Some(false) => {
                    debug!(%peer_id, ?id, "Message about aggregate of ineligible aggregator");
                    self.penalize_peer(
                        peer_id,
                        None,
                        PeerAction::LowToleranceError,
                        "waggle_ineligible_aggregator",
                    );
                    return false;
                }
                None => {
                    // Our head is too far behind the slot to know its aggregators, as when we
                    // are syncing. Nothing can be told about the aggregate.
                    debug!(%peer_id, ?id, "Ignoring message about aggregate of unknown committee");
                    return false;
                }
            }
        }

        let aggregator = self.aggregators.entry(key).or_default();

        // [REJECT] The peer named no other aggregate of the slot and aggregator. An aggregate
        // counts as named from here on, whatever becomes of the message below: also if we hold
        // the header of another one.
        let named = aggregator
            .named_by
            .entry(peer_id)
            .or_insert(NamedAggregate::One(id.header_root));
        match *named {
            NamedAggregate::One(header_root) if header_root == id.header_root => {}
            NamedAggregate::One(header_root) => {
                *named = NamedAggregate::Several;
                debug!(%peer_id, ?id, "Message about second aggregate of an aggregator");
                // A protocol violation that might be caused by a bug rather than by malice: a
                // node that requested chunks of one aggregate from a peer, and then got the
                // header of another one, must take care not to tell that peer about it, see
                // `hold_header`. The peer is penalized once, and we are done with it as to the
                // aggregate it named first too.
                let first_id = AggregateId { header_root, ..id };
                self.penalize_peer(
                    peer_id,
                    Some(first_id),
                    PeerAction::MidToleranceError,
                    "waggle_second_aggregate_id",
                );
                return false;
            }
            NamedAggregate::Several => {
                debug!(%peer_id, ?id, "Ignoring peer that named several aggregates of an aggregator");
                return false;
            }
        }

        let header_roots = match &mut aggregator.tracked {
            // [IGNORE] We do not hold the header of another aggregate of the slot and aggregator.
            TrackedAggregates::Held(header_root) => {
                if *header_root == id.header_root {
                    return true;
                }
                // The peer has no use for the aggregate we hold the header of, as it holds
                // another header, so nothing more about ours is sent to it.
                let held_id = AggregateId {
                    header_root: *header_root,
                    ..id
                };
                if let Some(held) = self.aggregates.get_mut(&held_id) {
                    held.peers.entry(peer_id).or_default().banned = true;
                    held.cancel_hedges(&self.peers, |_, id| id == peer_id);
                }
                return false;
            }
            TrackedAggregates::Announced(header_roots) => header_roots,
        };
        if !header_roots.contains(&id.header_root) {
            header_roots.push(id.header_root);
            let mut aggregate = Aggregate::with_timing(id, self.timing);
            if pq_measurement::global().is_some() {
                aggregate.reception = Reception::new(
                    telemetry::message(self.fork_digest, id),
                    &aggregate.object_id,
                    E::total_proof_chunks(),
                    || {
                        self.processor
                            .wap_committee_at_slot(id.slot, id.aggregator_index)
                    },
                );
            }
            if self.experiment.is_some() {
                let arm = wap::Strategy::for_vote_slot(id.slot.as_u64());
                aggregate.covering_strategy = Some(arm);
                if let Some(reception) = &mut aggregate.reception {
                    reception.observe_acceleration(arm);
                }
            }
            self.aggregates.insert(id, aggregate);
            metrics::inc_counter(&metrics::AGGREGATE_DISSEMINATION_AGGREGATES_TRACKED);
        }
        true
    }

    /// Checks the piece `piece` that `peer_id` sent of the aggregate `id`, which we track.
    fn check_piece(&self, peer_id: PeerId, id: AggregateId, piece: &Piece<E>) -> PieceCheck {
        let Some(aggregate) = self.aggregates.get(&id) else {
            return PieceCheck::NoHeader;
        };
        let chunk = &piece.chunk;
        let index = chunk.index as usize;

        // If we hold the header, the one the piece carries is ignored without checking it.
        let (proof_chunks_root, verify_header) = match (&aggregate.header, &piece.signed_header) {
            (Header::Held(signed_header), _) => (signed_header.message.proof_chunks_root, false),
            (_, None) => return PieceCheck::NoHeader,
            (_, Some(signed_header)) => {
                let header = &signed_header.message;
                // [REJECT] The header is the one the ID names.
                if header.tree_hash_root() != id.header_root
                    || header.aggregate.data.slot != id.slot
                    || header.aggregator_index != id.aggregator_index
                {
                    return PieceCheck::Reject(
                        PeerAction::LowToleranceError,
                        "waggle_header_mismatch",
                    );
                }
                // The checks of the chunk are made against the header before it is verified:
                // they are cheap, and whatever fails, the message is rejected.
                (header.proof_chunks_root, true)
            }
        };

        // [REJECT] The index is in bounds. The inclusion proof would not tell: it only binds
        // the low bits of the index.
        let Some(local_chunk) = aggregate.chunks.get(index) else {
            return PieceCheck::Reject(
                PeerAction::LowToleranceError,
                "waggle_chunk_index_out_of_bounds",
            );
        };
        // [REJECT] The sender has not sent us this chunk before. A protocol violation that might
        // be caused by a bug rather than by malice.
        if aggregate
            .peers
            .get(&peer_id)
            .is_some_and(|peer| peer.received_from.get(index).unwrap_or(true))
        {
            return PieceCheck::Reject(PeerAction::MidToleranceError, "waggle_duplicate_chunk");
        }
        // [REJECT] The inclusion proof is valid. The index is in bounds, as
        // `verify_inclusion_proof` requires. A chunk we hold is compared instead.
        let (valid, held) = match local_chunk {
            Chunk::Valid {
                chunk: held_chunk, ..
            } => (*held_chunk == *chunk, true),
            Chunk::Unknown { .. } => (chunk.verify_inclusion_proof(proof_chunks_root), false),
        };
        if !valid {
            return PieceCheck::Reject(PeerAction::LowToleranceError, "waggle_invalid_chunk");
        }

        if verify_header {
            PieceCheck::VerifyHeader
        } else if held {
            PieceCheck::Duplicate
        } else {
            PieceCheck::New
        }
    }

    /// Hands the header that the piece of `message` carries to the beacon processor, and holds
    /// back the messages about the aggregate until its verdict is in.
    fn verify_header(&mut self, peer_id: PeerId, message: Message<E>) {
        let id = message.id;
        let Some(signed_header) = message
            .piece
            .as_ref()
            .and_then(|piece| piece.signed_header.clone())
        else {
            return;
        };
        let Some(aggregate) = self.aggregates.get_mut(&id) else {
            return;
        };

        let (verdict_tx, verdict_rx) = oneshot::channel();
        self.processor
            .verify_header(signed_header.clone(), verdict_tx);
        self.header_verdicts.push(
            async move {
                // Without a verdict, the header was not verified.
                let verdict = verdict_rx.await.unwrap_or(AggregateHeaderVerdict::Ignored);
                (id, verdict)
            }
            .boxed(),
        );
        aggregate.header = Header::Verifying {
            peer_id,
            signed_header,
            message: Box::new(message),
            deferred: vec![],
        };
    }

    /// Acts on the verdict of the beacon processor on the header of the aggregate `id`: keeps a
    /// valid header, and handles the messages that were held back for it.
    fn on_header_verdict(&mut self, id: AggregateId, verdict: AggregateHeaderVerdict) {
        // We stopped tracking the aggregate in the meantime, e.g. as we hold the header of
        // another aggregate of its aggregator by now.
        let Some(aggregate) = self.aggregates.get_mut(&id) else {
            return;
        };
        let (peer_id, signed_header, message, deferred) =
            match std::mem::replace(&mut aggregate.header, Header::Unknown) {
                Header::Verifying {
                    peer_id,
                    signed_header,
                    message,
                    deferred,
                } => (peer_id, signed_header, message, deferred),
                // We hold the header by now, as we published the aggregate ourselves.
                header => {
                    aggregate.header = header;
                    return;
                }
            };
        // Whether we are done with the peer by now, as it named another aggregate of the
        // aggregator while its header was being verified.
        let sender_banned = aggregate
            .peers
            .get(&peer_id)
            .is_some_and(|peer| peer.banned);

        match verdict {
            AggregateHeaderVerdict::Valid | AggregateHeaderVerdict::ValidWithAssignment(_)
                if sender_banned =>
            {
                // Nothing the peer told us about the aggregate is used anymore, so neither the
                // header nor its chunk is kept. We get them from another peer.
                debug!(%peer_id, ?id, "Dropping aggregate header of banned peer");
                count_received_header("ignored");
                count_received_chunk("ignored");
            }
            AggregateHeaderVerdict::Valid | AggregateHeaderVerdict::ValidWithAssignment(_) => {
                count_received_header("valid");
                self.hold_header(id, signed_header);
                if let AggregateHeaderVerdict::ValidWithAssignment(assignment) = verdict
                    && let Some(exp) = &self.experiment
                    && let Some(aggregate) = self.aggregates.get_mut(&id)
                {
                    aggregate.cover = Some(Cover::Verified(assignment));
                    self.requests_pending |= aggregate.consider_cover(
                        &self.peers,
                        &exp.snapshot(),
                        self.slot_clock.now_duration(),
                        |input| self.processor.is_superset_known(input),
                    );
                }
                // The chunk the header arrived with fits it, so the header is kept.
                self.handle_message(peer_id, *message);
            }
            AggregateHeaderVerdict::Rejected => {
                count_received_header("invalid");
                count_received_chunk("invalid");
                self.penalize_peer(
                    peer_id,
                    Some(id),
                    PeerAction::LowToleranceError,
                    "waggle_invalid_header",
                );
            }
            AggregateHeaderVerdict::Ignored => {
                // We could not verify the header, so it is dropped along with its chunk. The
                // peer believes that we hold both, so we get them from another peer.
                debug!(%peer_id, ?id, "Aggregate header was not verified");
                count_received_header("ignored");
                count_received_chunk("ignored");
                if let Some(aggregate) = self.aggregates.get_mut(&id) {
                    aggregate.peers.entry(peer_id).or_default().assumes_header = true;
                }
            }
        }

        // What was held back may bring the header, if we still lack it.
        for (peer_id, message) in deferred {
            self.handle_message(peer_id, message);
        }
        if let Some(aggregate) = self.aggregates.get_mut(&id) {
            aggregate.requests_pending = true;
            self.requests_pending = true;
        }
    }

    /// Keeps `signed_header` as the header of the aggregate `id`, which is valid, and stops
    /// tracking the other aggregates of its slot and aggregator. The peers that named one of
    /// those are told nothing about the aggregate.
    fn hold_header(&mut self, id: AggregateId, signed_header: Arc<SignedAggregateHeader<E>>) {
        let Some(aggregate) = self.aggregates.get_mut(&id) else {
            return;
        };
        // A valid aggregate with all of its attesters may be known already.
        aggregate.superseded = self
            .processor
            .is_superset_known(&signed_header.message.aggregate);
        aggregate.header = Header::Held(signed_header);
        if let Some(reception) = &mut aggregate.reception
            && let Header::Held(header) = &aggregate.header
        {
            reception.header(|| header.message.aggregate.committee_index());
        }

        let aggregator = self
            .aggregators
            .entry((id.slot, id.aggregator_index))
            .or_default();
        // Nothing about the aggregate is sent to the peers that named another one of its slot
        // and aggregator. We may have requested chunks of that one from them, so they would
        // reject what we tell them about this one, as we do in `track`. Nor have they any use
        // for it: they hold another header.
        for (peer_id, named) in &aggregator.named_by {
            if *named != NamedAggregate::One(id.header_root) {
                aggregate.peers.entry(*peer_id).or_default().banned = true;
            }
        }
        let previous = std::mem::replace(
            &mut aggregator.tracked,
            TrackedAggregates::Held(id.header_root),
        );
        if let TrackedAggregates::Announced(header_roots) = previous {
            for header_root in header_roots {
                if header_root != id.header_root
                    && let Some(mut aggregate) =
                        self.aggregates.remove(&AggregateId { header_root, ..id })
                {
                    aggregate.close_reception("expired", "evicted", &self.peers);
                }
            }
        }
    }

    /// Keeps the valid chunk `chunk` of the aggregate `id`, which `peer_id` sent and we lacked,
    /// and disseminates it. Hands the aggregate to the beacon processor once every chunk is
    /// valid.
    fn accept_chunk(&mut self, peer_id: PeerId, id: AggregateId, chunk: Arc<ProofChunk<E>>) {
        let Some(aggregate) = self.aggregates.get_mut(&id) else {
            return;
        };
        let index = chunk.index as usize;
        let Some(Chunk::Unknown { requested }) = aggregate.chunks.get(index) else {
            return;
        };

        // The peer we requested the chunk from, if it left the request unanswered and another
        // peer sent the chunk.
        let request_timeout = request_timeout(chunk.chunk.len());
        let unanswered_by = requested
            .filter(|(requested_from, requested_at)| {
                *requested_from != peer_id && requested_at.elapsed() >= request_timeout
            })
            .map(|(requested_from, _)| requested_from);
        if unanswered_by.is_some()
            && let Some(requests) = aggregate.reception.as_mut().and_then(|r| r.requests())
        {
            requests.expired(index);
        }
        if let Some(peer) = unanswered_by.and_then(|peer| self.peers.get_mut(&peer)) {
            peer.request_timed_out();
        }
        if let Some(peer) = self.peers.get_mut(&peer_id) {
            peer.sent_new_chunk();
        }

        if aggregate.cover.is_some() {
            aggregate.expire_cover(Instant::now(), &self.peers);
        }
        if let Some(local_chunk) = aggregate.chunks.get_mut(index) {
            *local_chunk = Chunk::valid(chunk);
        }
        aggregate.cancel_hedges(&self.peers, |i, _| i == index);
        if aggregate.on_chunk_valid(index, &self.peers) {
            self.process_complete(id, peer_id);
        }
    }

    /// Hands the aggregate `id`, every chunk of which is valid, to the beacon processor, which
    /// verifies its proof and imports it. `peer_id` is a peer that holds the aggregate.
    fn process_complete(&mut self, id: AggregateId, peer_id: PeerId) {
        let Some(aggregate) = self.aggregates.get_mut(&id) else {
            return;
        };
        let (Header::Held(signed_header), Some(chunks)) =
            (&aggregate.header, aggregate.valid_chunks())
        else {
            return;
        };
        metrics::observe_duration(
            &metrics::AGGREGATE_DISSEMINATION_REASSEMBLY_SECONDS,
            aggregate.tracked_since.elapsed(),
        );

        // The chunks are valid, but may not be the ones a proof is split into: an aggregator can
        // commit to any chunks. The proof of an aggregate thereby has one valid set of chunks.
        let proof = match proof_from_chunks::<E>(chunks.iter().map(|chunk| &chunk.chunk)) {
            Ok(proof) => proof,
            Err(err) => {
                debug!(?err, ?id, "Proof of aggregate is not split into its chunks");
                aggregate.invalid = true;
                aggregate.close_reception("failed", "assembly_error", &self.peers);
                metrics::inc_counter_vec(
                    &metrics::AGGREGATE_DISSEMINATION_AGGREGATES_COMPLETED,
                    &["non_canonical"],
                );
                return;
            }
        };
        let signed_aggregate =
            SignedAggregateHeader::clone(signed_header).into_signed_aggregate_and_proof(proof);
        let measurement = aggregate.reception.take().and_then(|reception| {
            let received = pq_measurement::point()?;
            let metadata =
                lighthouse_network::service::pq_metadata::decoded(&signed_aggregate, None);
            reception.complete(received, metadata)
        });
        metrics::inc_counter_vec(
            &metrics::AGGREGATE_DISSEMINATION_AGGREGATES_COMPLETED,
            &["reassembled"],
        );

        let (outcome_tx, outcome_rx) = oneshot::channel();
        self.processor.process_aggregate(
            id,
            peer_id,
            SignedAggregateAndProof::Pq(signed_aggregate),
            measurement,
            outcome_tx,
        );
        self.aggregate_outcomes
            .push(async move { (id, outcome_rx.await.ok()) }.boxed());
    }

    /// Acts on what became of the reassembled aggregate `id` in the beacon processor.
    fn on_aggregate_outcome(&mut self, id: AggregateId, outcome: Option<WaggleAggregateOutcome>) {
        metrics::inc_counter_vec(
            &metrics::AGGREGATE_DISSEMINATION_AGGREGATES_PROCESSED,
            &[match outcome {
                Some(WaggleAggregateOutcome::Valid) => "valid",
                Some(WaggleAggregateOutcome::Ignored) => "ignored",
                Some(WaggleAggregateOutcome::Invalid) => "invalid",
                None => "dropped",
            }],
        );
        match outcome {
            Some(WaggleAggregateOutcome::Valid) => {
                // The aggregates that this one supersedes need not be requested.
                self.update_superseded(id.slot);
            }
            Some(WaggleAggregateOutcome::Invalid) => {
                // We stop serving the chunks, so that the aggregate spreads no further through
                // us. No peer is penalized: each of them sent what the aggregator committed to.
                if let Some(aggregate) = self.aggregates.get_mut(&id) {
                    aggregate.invalid = true;
                }
            }
            Some(WaggleAggregateOutcome::Ignored) | None => {}
        }
    }

    /// Marks the aggregates of `slot` we lack chunks of as superseded, if a valid aggregate with
    /// the same attestation data and committee is known by now whose attesters include all of
    /// theirs. Their chunks are no longer requested.
    fn update_superseded(&mut self, slot: Slot) {
        for aggregate in self.aggregates.values_mut() {
            if aggregate.id.slot == slot
                && let Some(Cover::Eligible { duty, .. }) = &aggregate.cover
                && let Some(duty) = duty.upgrade()
                && self.processor.is_superset_known(&duty.input)
            {
                aggregate.expire_cover(Instant::now(), &self.peers);
                aggregate.end_cover(wap::End::Superseded, &self.peers);
                self.requests_pending |= aggregate.requests_pending;
            }
            if aggregate.id.slot == slot
                && !aggregate.complete
                && !aggregate.superseded
                && let Header::Held(signed_header) = &aggregate.header
                && self
                    .processor
                    .is_superset_known(&signed_header.message.aggregate)
            {
                debug!(id = ?aggregate.id, "Aggregate is superseded");
                metrics::inc_counter(&metrics::AGGREGATE_DISSEMINATION_AGGREGATES_SUPERSEDED);
                aggregate.end_cover(wap::End::Superseded, &self.peers);
                aggregate.superseded = true;
            }
        }
    }

    /// Handles the metadata `metadata` that `peer_id` sent about the aggregate `id`, which we
    /// track: notes what the peer has, and serves what it requests.
    ///
    /// The metadata is not answered with ours, and no round of announcements is made for it:
    /// what a peer tells us leaves no peer to be told that was not before. The peer is told what
    /// we have along with the chunks it is served, and else by the rounds, like any other peer,
    /// see `Aggregate::announce`.
    fn handle_metadata(
        &mut self,
        peer_id: PeerId,
        id: AggregateId,
        metadata: ProofChunkMetadata<E>,
        mut service: Option<ProviderRequest>,
    ) {
        let Some(aggregate) = self.aggregates.get_mut(&id) else {
            return;
        };
        let peer = aggregate.peers.entry(peer_id).or_default();

        // [REJECT] The peer still has every chunk it announced before.
        if let Some(has) = &peer.has
            && !has.difference(&metadata.have).is_zero()
        {
            self.penalize_peer(
                peer_id,
                Some(id),
                PeerAction::MidToleranceError,
                "waggle_lost_chunk",
            );
            return;
        }
        // [REJECT] The peer requests none of the chunks it announced or sent us.
        if !metadata
            .request
            .intersection(&metadata.have.union(&peer.received_from))
            .is_zero()
        {
            self.penalize_peer(
                peer_id,
                Some(id),
                PeerAction::MidToleranceError,
                "waggle_request_for_held_chunk",
            );
            return;
        }

        peer.has = Some(metadata.have.clone());
        if let Some(requests) = aggregate.reception.as_mut().and_then(|r| r.requests()) {
            requests.advertised(metadata.have.iter());
        }

        // Serve the requests right away. We never send a peer a chunk twice. The chunks of an
        // invalid aggregate are not served.
        let send = metadata
            .request
            .iter()
            .zip(peer.sent_to.iter())
            .zip(aggregate.chunks.iter())
            .enumerate()
            .filter_map(|(index, ((requested, sent_to), chunk))| {
                (requested && !sent_to && matches!(chunk, Chunk::Valid { .. })).then_some(index)
            })
            .collect::<Vec<_>>();
        let sender = self.peers.get(&peer_id).and_then(Peer::sender);
        if !send.is_empty()
            && !aggregate.invalid
            && let Some(sender) = sender
        {
            if let Some(service) = &mut service {
                service.bind_subscription(sender.subscription_ended());
            }
            let have = aggregate.have();
            for index in send {
                if !aggregate.send_chunk(index, peer_id, sender, &have, service.as_mut()) {
                    break;
                }
                metrics::inc_counter_vec(
                    &metrics::AGGREGATE_DISSEMINATION_CHUNKS_SENT,
                    &["served"],
                );
            }
        }
    }

    /// Returns the slots whose aggregates are in their tracking window, see `tracked_slots`.
    fn tracked_slots(&self) -> Option<RangeInclusive<Slot>> {
        tracked_slots(
            &self.slot_clock,
            self.clock_disparity,
            self.tracked_slots_after_own,
        )
    }

    /// Whether an aggregate of `slot` is in its tracking window.
    fn is_tracked_slot(&self, slot: Slot) -> bool {
        self.tracked_slots()
            .is_some_and(|tracked_slots| tracked_slots.contains(&slot))
    }

    /// Whether the aggregates of `slot` are disseminated on our topic, which is the one of the
    /// fork digest of the epoch of `slot`.
    fn is_topic_of(&self, slot: Slot) -> bool {
        let epoch = slot.epoch(E::slots_per_epoch());
        let (first_epoch, next_fork_digest_epoch) = self.epochs;
        first_epoch <= epoch && next_fork_digest_epoch.is_none_or(|next| epoch < next)
    }

    /// Stops tracking aggregates once their tracking window is over, and drops the peers neither
    /// of whose subscriptions is alive anymore.
    ///
    /// This is done whenever the tracking window moved on, see `time_to_next_tracking_window`,
    /// as a window that is over is all there is to clean up for. The peers are dropped along
    /// with it: until then, they are of no harm, as nothing is sent to them.
    fn clean_up(&mut self) {
        let tracked_slots = self.tracked_slots();
        let is_tracked = |slot: &Slot| {
            tracked_slots
                .as_ref()
                .is_some_and(|tracked_slots| tracked_slots.contains(slot))
        };
        self.aggregates.retain(|id, aggregate| {
            let tracked = is_tracked(&id.slot);
            if !tracked {
                let reason = if tracked_slots.is_some() {
                    "timeout"
                } else {
                    "evicted"
                };
                aggregate.close_reception("expired", reason, &self.peers);
            }
            // The aggregates we never held the header of may not exist.
            if !tracked
                && !aggregate.complete
                && !aggregate.superseded
                && matches!(aggregate.header, Header::Held(_))
            {
                metrics::inc_counter(&metrics::AGGREGATE_DISSEMINATION_AGGREGATES_INCOMPLETE);
            }
            tracked
        });
        self.aggregators.retain(|(slot, _), _| is_tracked(slot));

        // What we know about a peer and the aggregates we track is kept: if the peer comes
        // back, it must not be sent the chunks again that we sent it before.
        self.peers.retain(|_, peer| {
            // The subscription of the peer to us ended. It may subscribe again.
            if peer.sender.as_ref().is_some_and(PieceSender::is_closed) {
                peer.sender = None;
            }
            peer.keep()
        });
    }

    /// Makes sure that `peer_id`, which we may be mutually subscribed with by now, is told what
    /// we have of the aggregates we track, and is pushed the chunks that are still to be pushed.
    fn try_inform_new_peer(&mut self, peer_id: PeerId) {
        if self.peers.get(&peer_id).and_then(Peer::sender).is_none() {
            // This peer either has no sender yet or the sub isn't yet mutual.
            return;
        }
        for aggregate in self.aggregates.values_mut() {
            // The peer may have reconnected, and what we sent it may have been lost. It sends us
            // the header again for the same reason.
            if let Some(aggregate_peer) = aggregate.peers.get_mut(&peer_id) {
                aggregate_peer.announced = None;
                aggregate_peer.header_sent = false;
                aggregate_peer.assumes_header = false;
            }
            aggregate.push_pending_chunks(&self.peers);
            // The peer is told what we have by the next round of announcements of each
            // aggregate, like any peer that is still to be told. That round is made right away,
            // unless one was made less than `ANNOUNCE_INTERVAL` ago, see `flush_announcements`.
            aggregate.announcement_pending = true;
            // The peer may have chunks we lack, as it told us before.
            aggregate.requests_pending = true;
        }
        self.requests_pending = true;
    }

    /// Whether a round of announcements of any aggregate is due.
    fn announcements_pending(&self) -> bool {
        let now = Instant::now();
        self.aggregates
            .values()
            .any(|aggregate| aggregate.announcement_pending && aggregate.announcement_due(now))
    }

    /// Makes the rounds of announcements that are due, see `Aggregate::announce`: of the
    /// aggregates that have peers that may still be to be told what we have.
    ///
    /// Announcing as soon as a chunk becomes valid would send a message per chunk to every peer
    /// whose stream keeps up. Instead, we wait until there is nothing else to do, which
    /// coalesces the announcements of chunks received in a burst.
    ///
    /// A round that is not due yet, see `Aggregate::announcement_due`, is held back until it
    /// is. The service wakes up for it by then, see `next_wake`.
    fn flush_announcements(&mut self) {
        let now = Instant::now();
        for aggregate in self.aggregates.values_mut() {
            if aggregate.announcement_pending && aggregate.announcement_due(now) {
                aggregate.announce(&self.peers, now);
            }
        }
    }

    /// Requests the chunks we lack of the aggregates we track, see
    /// `Aggregate::request_missing_chunks`: of every aggregate if `all`, and else of the ones
    /// that a peer may have made chunks requestable of.
    ///
    /// Chunks become requestable as time passes, which the service wakes up for, see
    /// `Aggregate::next_request_at`, or as peers tell us more, see `Aggregate::requests_pending`.
    ///
    /// While the beacon processor verifies no headers, as we are syncing, no chunk is requested
    /// of the aggregates whose header we lack. The chunk would bring the header, which we could
    /// not keep, and its sender would not send it again: once we are synced, no peer we asked
    /// could bring the header anymore.
    fn request_missing_chunks(&mut self, all: bool) {
        let now = Instant::now();
        let verifies_headers = self.processor.verifies_headers();
        for aggregate in self.aggregates.values_mut() {
            if std::mem::take(&mut aggregate.requests_pending) || all {
                if verifies_headers || !aggregate.lacks_header() {
                    aggregate.request_missing_chunks(&mut self.peers, now);
                } else {
                    aggregate.hold_requests(now);
                }
            }
        }
    }

    /// Reports `peer_id` to the peer manager, and ignores it for the rest of the aggregate `id`,
    /// if any.
    fn penalize_peer(
        &mut self,
        peer_id: PeerId,
        id: Option<AggregateId>,
        action: PeerAction,
        msg: &'static str,
    ) {
        if let Some(id) = id
            && let Some(aggregate) = self.aggregates.get_mut(&id)
        {
            aggregate.peers.entry(peer_id).or_default().banned = true;
            // Request the chunks we requested from the peer elsewhere.
            for chunk in &mut aggregate.chunks {
                if let Chunk::Unknown { requested } = chunk
                    && requested.is_some_and(|(requested_from, _)| requested_from == peer_id)
                {
                    *requested = None;
                }
            }
            aggregate.cancel_stale_hedges(&self.peers);
            // Do not leave unsent requests for those indices at the banned
            // peer when reassigning them without waiting for a timeout.
            if aggregate.covering_strategy.is_some()
                && let Some(sender) = self.peers.get(&peer_id).and_then(Peer::sender)
            {
                aggregate.retire_expired_bitmap(peer_id, sender, &ProofChunkBitmap::<E>::new());
            }
            aggregate.requests_pending = true;
            self.requests_pending = true;
        };
        self.processor.report_peer(peer_id, action, msg);
    }
}

/// Returns how long to wait for a requested chunk of an aggregate whose chunks are `chunk_len`
/// bytes long: `REQUEST_TIMEOUT`, and `REQUEST_TIMEOUT_PER_BYTE` for every byte.
fn request_timeout(chunk_len: usize) -> Duration {
    let chunk_len = u32::try_from(chunk_len).unwrap_or(u32::MAX);
    REQUEST_TIMEOUT.saturating_add(REQUEST_TIMEOUT_PER_BYTE.saturating_mul(chunk_len))
}

/// Returns the maximum number of chunks of an aggregate to push to one peer, if we could push to
/// `peer_count` peers: `MAX_PUSH_SHARE` times what each of them would get if we spread our
/// pushes, `PUSH_PEERS` per chunk, evenly over them.
///
/// With few peers, this is more than a proof has chunks, and so no limit.
fn max_pushes_per_peer<E: EthSpec>(peer_count: usize) -> usize {
    E::total_proof_chunks()
        .saturating_mul(PUSH_PEERS)
        .saturating_mul(MAX_PUSH_SHARE)
        .div_ceil(peer_count.max(1))
}

/// Returns the slots whose aggregates are in their tracking window, if the slot clock works: the
/// current slot and the `tracked_slots_after_own` slots before it, allowing for a clock disparity
/// of `disparity`.
///
/// An aggregate is so tracked from its slot, as one of a future slot is ignored, until
/// `disparity` after the end of the slot `tracked_slots_after_own` after its own.
fn tracked_slots(
    slot_clock: &impl SlotClock,
    disparity: Duration,
    tracked_slots_after_own: u64,
) -> Option<RangeInclusive<Slot>> {
    let earliest_current_slot = slot_clock.now_with_past_tolerance(disparity)?;
    let latest_current_slot = slot_clock.now_with_future_tolerance(disparity)?;
    Some(earliest_current_slot.saturating_sub(tracked_slots_after_own)..=latest_current_slot)
}

/// Returns how long it takes until the tracking window moves on, i.e. until the first of the
/// `tracked_slots` is over: until the next slot starts, allowing for a clock disparity of
/// `disparity`. A slot, if the slot clock doesn't work.
fn time_to_next_tracking_window(slot_clock: &impl SlotClock, disparity: Duration) -> Duration {
    let time_to_next_window = || {
        let earliest_current_slot = slot_clock.now_with_past_tolerance(disparity)?;
        slot_clock
            .start_of(earliest_current_slot.saturating_add(1u64))?
            .checked_add(disparity)?
            .checked_sub(slot_clock.now_duration()?)
    };
    time_to_next_window().unwrap_or_else(|| slot_clock.slot_duration())
}

impl<E: EthSpec> Aggregate<E> {
    /// Returns the state of the aggregate `id`, which we start to track, with the push phase and
    /// the request delay of this node.
    #[cfg(test)]
    fn new(id: AggregateId) -> Self {
        Self::with_timing(id, Timing::default())
    }

    /// Returns the state of the aggregate `id`, which we start to track, with the push phase and
    /// the request delay of `timing`.
    fn with_timing(id: AggregateId, timing: Timing) -> Self {
        Aggregate {
            id,
            reception: None,
            covering_strategy: None,
            cover: None,
            hedges: None,
            bandwidth: WaggleIo::active(),
            observe_origin_dispatch: false,
            origin_dispatch: None,
            object_id: Bytes::from(id.as_ssz_bytes()),
            header: Header::Unknown,
            announcement: None,
            chunks: vec![Chunk::unknown(); E::total_proof_chunks()],
            timing,
            tracked_since: Instant::now(),
            peers: HashMap::new(),
            complete: false,
            invalid: false,
            superseded: false,
            requests_pending: false,
            announcement_pending: false,
            last_announced: None,
            announce_seed: rand::random(),
            announce_cursor: None,
            #[cfg(test)]
            closing: Default::default(),
            first_chunk_at: None,
            request_retry_at: None,
            last_request_check: None,
        }
    }

    fn close_reception(&mut self, outcome: &'static str, reason: &'static str, peers: &TopicPeers) {
        if self.cover.is_some() {
            self.expire_cover(Instant::now(), peers);
            if outcome == "cancelled" {
                self.end_cover(wap::End::Cancelled, peers);
            }
            self.cover = Some(Cover::Ended);
        }
        self.cancel_hedges(peers, |_, _| true);
        self.hedges = None;
        if let Some(reception) = self.reception.take()
            && let Some(terminal) = pq_measurement::point()
        {
            reception.incomplete(&terminal, outcome, reason);
        }
    }

    /// Whether a round of announcements may be made at `now`: `ANNOUNCE_INTERVAL` after the last
    /// one, or right away if there was none. Rounds are never closer to each other, whatever
    /// we got in the meantime.
    fn announcement_due(&self, now: Instant) -> bool {
        self.last_announced
            .is_none_or(|last| now.saturating_duration_since(last) >= ANNOUNCE_INTERVAL)
    }

    /// Returns when the service is to wake up for the aggregate, if nothing else happens, see
    /// `AggregateDisseminationService::next_wake`: to make the round of announcements that is
    /// held back at `now`, or to request chunks, which may be due already.
    fn next_wake(&self, now: Instant) -> Option<Instant> {
        let announce_at = self
            .last_announced
            .filter(|_| self.announcement_pending && !self.announcement_due(now))
            .and_then(|last| last.checked_add(ANNOUNCE_INTERVAL));
        [
            announce_at,
            self.next_request_at(),
            self.cover_deadline(),
            self.next_hedge_at(),
        ]
        .into_iter()
        .flatten()
        .min()
    }

    /// Whether we are past the time we push the chunks we receive of the aggregate, see
    /// `Timing::push_phase`. Never of an aggregate we publish, none of whose chunks a peer sent
    /// us.
    fn push_phase_over(&self) -> bool {
        self.first_chunk_at
            .is_some_and(|first_chunk_at| first_chunk_at.elapsed() >= self.timing.push_phase)
    }

    /// Whether the chunks we lack are to be requested: not if we hold every chunk, if the
    /// aggregate is of no use, or while its header is being verified.
    fn requestable(&self) -> bool {
        !self.complete
            && !self.invalid
            && !self.superseded
            && !matches!(self.header, Header::Verifying { .. })
    }

    /// Whether we neither hold the header nor have one that is being verified, so that the next
    /// chunk is of use only if it brings the header, and the header is verified.
    fn lacks_header(&self) -> bool {
        matches!(self.header, Header::Unknown)
    }

    /// Returns when `request_missing_chunks` is next to be called, if no peer tells us anything
    /// until then: once the request delay passed, and from then on whenever a request times out,
    /// or requesting is to be tried again, see `request_retry_at`.
    ///
    /// The time may have passed already. The service handles what its peers send first, so it
    /// can be late to wake up, and the chunks are still to be requested then. A time is
    /// returned until `request_missing_chunks` ran at or after it, and no longer from then on:
    /// a chunk whose request timed out and that no peer can be asked for is requested once a
    /// peer tells us more, so there is nothing to wake up for.
    fn next_request_at(&self) -> Option<Instant> {
        if !self.requestable() {
            return None;
        }
        let request_at = self.tracked_since.checked_add(self.timing.request_delay)?;
        // Nothing is requested before `request_at`, so there is no earlier time to wake up at.
        let Some(last_request_check) = self.last_request_check else {
            return Some(request_at);
        };
        let request_timeout = self.request_timeout();
        self.chunks
            .iter()
            .filter_map(|chunk| match chunk {
                Chunk::Unknown {
                    requested: Some((_, requested_at)),
                } => requested_at.checked_add(request_timeout),
                _ => None,
            })
            .chain(self.request_retry_at)
            .filter(|at| *at > last_request_check)
            .min()
    }

    /// Returns the chunks we have, i.e. the valid ones.
    fn have(&self) -> ProofChunkBitmap<E> {
        let mut have = ProofChunkBitmap::<E>::new();
        for (idx, chunk) in self.chunks.iter().enumerate() {
            // Can't fail, we have exactly as many chunks as bits.
            let _ = have.set(idx, matches!(chunk, Chunk::Valid { .. }));
        }
        have
    }

    /// Returns all chunks if every one of them is valid.
    fn valid_chunks(&self) -> Option<Vec<Arc<ProofChunk<E>>>> {
        self.chunks
            .iter()
            .map(|chunk| match chunk {
                Chunk::Valid { chunk, .. } => Some(chunk.clone()),
                Chunk::Unknown { .. } => None,
            })
            .collect()
    }

    /// Disseminates the chunk at `index`, which a peer sent us and just became valid. Returns
    /// whether it completes the aggregate, which is then to be handed to the beacon processor.
    fn on_chunk_valid(&mut self, index: usize, peers: &TopicPeers) -> bool {
        self.first_chunk_at.get_or_insert_with(Instant::now);
        let completes =
            !self.complete && self.chunks.iter().all(|c| matches!(c, Chunk::Valid { .. }));
        if let Some(reception) = &mut self.reception {
            reception.retain(index, completes);
        }
        self.push_chunk(index, peers);
        self.announcement_pending = true;

        if completes {
            self.complete = true;
            self.cover = None;
            self.hedges = None;
        }
        completes
    }

    /// Returns the valid chunk at `index`, encoded with `encode_piece`, along with the header if
    /// `with_header`.
    ///
    /// The chunk is encoded when it is first sent, and the encoding kept with it.
    fn encoded_piece(&mut self, index: usize, with_header: bool) -> Option<Bytes> {
        let Header::Held(signed_header) = &self.header else {
            return None;
        };
        let Some(Chunk::Valid {
            chunk,
            encoded,
            encoded_with_header,
            ..
        }) = self.chunks.get_mut(index)
        else {
            return None;
        };
        let encoded = if with_header {
            encoded_with_header
        } else {
            encoded
        };
        if encoded.is_none() {
            match encode_piece(with_header.then_some(signed_header.as_ref()), chunk) {
                Ok(encoded_piece) => *encoded = Some(encoded_piece.into()),
                Err(err) => {
                    error!(
                        ?err,
                        id = ?self.id,
                        index,
                        "Unable to encode proof chunk"
                    );
                    return None;
                }
            }
        }
        encoded.clone()
    }

    /// Returns our metadata without requests for `have`, which is what we have now, encoded.
    ///
    /// Like gossipsub control messages, the metadata is not compressed, as it is too small to
    /// benefit.
    fn announcement(&mut self, have: &ProofChunkBitmap<E>) -> Bytes {
        match &self.announcement {
            // What we announced to another peer already.
            Some((announced, metadata)) if announced == have => metadata.clone(),
            _ => {
                let metadata = ProofChunkMetadata::<E> {
                    have: have.clone(),
                    request: ProofChunkBitmap::<E>::new(),
                };
                let metadata = Bytes::from(metadata.as_ssz_bytes());
                self.announcement = Some((have.clone(), metadata.clone()));
                metadata
            }
        }
    }

    /// Returns the chunks we lack that we last requested from `peer_id`.
    fn requested_from(chunks: &[Chunk<E>], peer_id: PeerId) -> ProofChunkBitmap<E> {
        let mut requested_from = ProofChunkBitmap::<E>::new();
        for (index, chunk) in chunks.iter().enumerate() {
            if let Chunk::Unknown {
                requested: Some((requested_peer, _)),
            } = chunk
                && *requested_peer == peer_id
            {
                // Can't fail, we have exactly as many chunks as bits.
                let _ = requested_from.set(index, true);
            }
        }
        requested_from
    }

    fn live_requests(
        chunks: &[Chunk<E>],
        hedges: Option<&hedging::Hedges>,
        peer_id: PeerId,
    ) -> ProofChunkBitmap<E> {
        let mut mask = Self::requested_from(chunks, peer_id);
        if let Some(h) = hedges {
            let pending = h.pending_mask(peer_id);
            for index in 0..wap::PIECES {
                if pending & (1u64 << index) != 0 {
                    let _ = mask.set(index, true);
                }
            }
        }
        mask
    }

    /// Queues the valid chunk at `index` for `peer_id`. Returns the number of bytes queued, or
    /// `None` if the chunk was not queued: the send queue of the peer is full, or its
    /// subscription ended.
    ///
    /// The chunk comes with the header unless the peer is known to hold it.
    fn queue_chunk(
        &mut self,
        index: usize,
        peer_id: PeerId,
        sender: &PieceSender,
        service: Option<&mut ProviderRequest>,
    ) -> Option<usize> {
        let with_header = !self
            .peers
            .get(&peer_id)
            .is_some_and(AggregatePeer::holds_header);
        let encoded_piece = self.encoded_piece(index, with_header)?;
        let pieces_bytes = encoded_piece.len();
        let observation = service
            .and_then(|request| request.response(index))
            .map(|response| WapFlush::Response(response).boxed());
        if let Err(err) =
            sender.try_send_observed(self.object_id.clone(), encoded_piece, observation)
        {
            debug!(%err, %peer_id, index, "Unable to send chunk");
            metrics::inc_counter_vec(&metrics::AGGREGATE_DISSEMINATION_SEND_ERRORS, &["chunk"]);
            return None;
        }

        let aggregate_peer = self.peers.entry(peer_id).or_default();
        let _ = aggregate_peer.sent_to.set(index, true);
        if with_header {
            aggregate_peer.header_sent = true;
            metrics::inc_counter(&metrics::AGGREGATE_DISSEMINATION_HEADERS_SENT);
        }
        Some(pieces_bytes)
    }

    /// Returns our metadata for `peer_id` that is to replace `unsent`, the one that waggle did
    /// not send to the peer yet, if any: it tells that we have `have`, and requests the chunks
    /// of `request`, if any, as well as the ones that `unsent` requested, and that we still
    /// lack and last requested from the peer, see `requested_from`.
    ///
    /// `announcement` is the metadata that tells that we have `have` and requests nothing, see
    /// `announcement`.
    fn replacing_metadata(
        chunks: &[Chunk<E>],
        hedges: Option<&hedging::Hedges>,
        peer_id: PeerId,
        unsent: Option<&[u8]>,
        have: &ProofChunkBitmap<E>,
        request: Option<&ProofChunkBitmap<E>>,
        announcement: Bytes,
    ) -> (Bytes, ProofChunkBitmap<E>) {
        let mut request = request.cloned().unwrap_or_else(ProofChunkBitmap::<E>::new);
        if let Some(unsent_request) = unsent
            .and_then(|metadata| ProofChunkMetadata::<E>::from_ssz_bytes(metadata).ok())
            .map(|metadata| metadata.request)
            .filter(|unsent_request| !unsent_request.is_zero())
        {
            let still_requested =
                unsent_request.intersection(&Self::live_requests(chunks, hedges, peer_id));
            request = request.union(&still_requested);
        }
        if request.is_zero() {
            (announcement, request)
        } else {
            let metadata = ProofChunkMetadata::<E> {
                have: have.clone(),
                request,
            };
            (Bytes::from(metadata.as_ssz_bytes()), metadata.request)
        }
    }

    /// Tells `peer_id` our metadata about the aggregate: that we have `have`, which is what we
    /// have now, and that we request the chunks of `request`, if any. Returns the number of
    /// bytes this adds to what is sent to the peer, or `None` if the peer could not be told, as
    /// its subscription ended.
    ///
    /// The metadata is not queued. Waggle keeps the current metadata of the aggregate for the
    /// peer, and sends it once the stream of the peer takes it: along with the next chunk of the
    /// aggregate, or on its own ahead of the chunks queued of other aggregates. So telling the
    /// peer needs no room in its send queue, and what it is told is up to date when it is sent.
    ///
    /// Metadata that waggle did not send yet is replaced, which adds nothing to what is sent.
    /// The chunks it requested, and that we still lack and last requested from the peer, are
    /// requested by the metadata that replaces it: the peer was never asked for them.
    ///
    /// The peer counts as told that we have `have` once waggle took our metadata, whether it is
    /// sent on its own or along with a chunk, see `AggregatePeer::announced`. It is not queued
    /// with the chunk it may go along with, so it is sent whatever becomes of the chunk. If
    /// waggle did not take it, the peer was not told, and is still to be told by the rounds of
    /// announcements, see `announce`.
    ///
    /// `kind` is what the metadata is sent for, to tell the send errors apart.
    fn update_metadata(
        &mut self,
        peer_id: PeerId,
        sender: &PieceSender,
        have: &ProofChunkBitmap<E>,
        reservation: Option<Reservation<'_, E>>,
        kind: &'static str,
    ) -> Option<usize> {
        #[cfg(test)]
        if self.closing.contains(&peer_id) {
            return None;
        }
        let announcement = self.announcement(have);
        let request = reservation.as_ref().map(|r| r.pieces);
        // Preserve early writes that can precede the local duty preparation.
        // Trackers outside the experiment never allocate these observers.
        if request.is_some()
            && self.covering_strategy.is_some()
            && matches!(self.cover, None | Some(Cover::Verified(_)))
        {
            self.hedges.get_or_insert_with(Default::default);
        }
        let hedge_timeout = reservation
            .as_ref()
            .filter(|r| r.hedge)
            .map(|_| self.request_timeout());
        let chunks = &self.chunks;
        let guard = self
            .cover
            .as_ref()
            .filter(|_| request.is_some() && self.accelerating());
        let first_accelerated_peer = guard.is_some()
            && self
                .peers
                .get(&peer_id)
                .is_some_and(|peer| !peer.accelerated_request_admitted);
        let mut requests = self.reception.as_mut().and_then(|r| r.requests());
        let hedges = &mut self.hedges;
        let update = sender.update_metadata_observed(self.object_id.clone(), |unsent| {
            // A revocation or cutoff may occur while waiting for the writer's
            // metadata lock. Check at admission and preserve any older observation.
            let reason = guard.and_then(|cover| cover.expired(Instant::now()));
            let stale = hedge_timeout.is_some_and(|timeout| {
                guard.is_none()
                    || request.is_some_and(|bits| {
                        bits.iter().zip(chunks).any(|(set, chunk)| match chunk {
                            Chunk::Unknown {
                                requested: Some((_, at)),
                            } => set && at.elapsed() >= timeout,
                            _ => set,
                        })
                    })
            });
            if reason.is_some() || stale {
                let observation = unsent.as_deref().and_then(|bytes| {
                    let old = ProofChunkMetadata::<E>::from_ssz_bytes(bytes).ok()?;
                    hedging::request_observer(
                        hedges.as_deref_mut(),
                        requests.as_deref(),
                        peer_id,
                        piece_bits(old.request.iter()),
                    )
                });
                return (Err(reason), observation);
            }
            let (metadata, final_request) = Self::replacing_metadata(
                chunks,
                hedges.as_deref(),
                peer_id,
                unsent.as_deref(),
                have,
                request,
                announcement,
            );
            // Our metadata is as long whatever it tells, so replacing it adds nothing.
            let added_bytes = if unsent.is_some() { 0 } else { metadata.len() };
            *unsent = Some(metadata);
            // Count only new reservations. Replacements may carry older bits.
            if let Some(reservation) = &reservation {
                let mask = piece_bits(reservation.pieces.iter());
                if reservation.hedge
                    && let Some(h) = hedges.as_mut()
                {
                    h.admit(peer_id, mask);
                }
                if let Some(requests) = requests.as_deref_mut() {
                    if reservation.hedge {
                        requests.admitted_hedge(mask, first_accelerated_peer);
                    } else if let Some(providers) = reservation.providers {
                        requests.admitted_batch(
                            mask,
                            &providers.eligible,
                            &providers.advertisers,
                            first_accelerated_peer,
                        );
                    }
                }
            }
            let observation = hedging::request_observer(
                hedges.as_deref_mut(),
                requests.as_deref(),
                peer_id,
                piece_bits(final_request.iter()),
            );
            (Ok(added_bytes), observation)
        });

        match update {
            Ok(Err(reason)) => {
                if let (Some(reason), Some(reservation)) = (reason, &reservation) {
                    self.end_cover(reason, reservation.peers);
                }
                None
            }
            Ok(Ok(added_bytes)) => {
                let peer = self.peers.entry(peer_id).or_default();
                peer.announced = Some(have.clone());
                peer.accelerated_request_admitted |= first_accelerated_peer;
                Some(added_bytes)
            }
            Err(err) => {
                debug!(%err, %peer_id, kind, "Unable to send metadata");
                metrics::inc_counter_vec(&metrics::AGGREGATE_DISSEMINATION_SEND_ERRORS, &[kind]);
                None
            }
        }
    }

    /// Brings up to date what waggle is yet to send to the peers that a round of announcements
    /// tells nothing, though they were not told that we have `have`, which is what we have now:
    /// the ones whose announcement is omitted, see `AggregatePeer::omits_announcement`.
    ///
    /// The metadata that waggle did not send to such a peer yet would else stay as it is. It may
    /// request a chunk that we got from another peer in the meantime, which the peer would then
    /// send us as well. So it is replaced as by `update_metadata`: by one that tells that we
    /// have `have`, and that requests no chunks but the ones still requested from the peer.
    /// That adds nothing to what is sent, and the peer then counts as told what we have.
    ///
    /// A peer that waggle has nothing to send to about the aggregate is left alone: it is told
    /// nothing.
    fn refresh_unsent_metadata(&mut self, peers: &TopicPeers, have: &ProofChunkBitmap<E>) {
        let omitted = peers
            .iter()
            .filter_map(|(peer_id, peer)| {
                let sender = peer.sender()?;
                let aggregate_peer = self.peers.get(peer_id)?;
                (!aggregate_peer.banned
                    && aggregate_peer.announced.as_ref() != Some(have)
                    && aggregate_peer.omits_announcement(have, self.timing))
                .then_some((*peer_id, sender))
            })
            .collect::<Vec<_>>();
        if omitted.is_empty() {
            return;
        }

        let announcement = self.announcement(have);
        for (peer_id, sender) in omitted {
            let chunks = &self.chunks;
            let requests = self.reception.as_mut().and_then(|r| r.requests());
            let hedges = &mut self.hedges;
            let refreshed = sender.update_metadata_observed(self.object_id.clone(), |unsent| {
                if unsent.is_none() {
                    return (false, None);
                }
                let (metadata, final_request) = Self::replacing_metadata(
                    chunks,
                    hedges.as_deref(),
                    peer_id,
                    unsent.as_deref(),
                    have,
                    None,
                    announcement.clone(),
                );
                *unsent = Some(metadata);
                let observation = hedging::request_observer(
                    hedges.as_deref_mut(),
                    requests.as_deref(),
                    peer_id,
                    piece_bits(final_request.iter()),
                );
                (true, observation)
            });
            // If the subscription of the peer ended, there is nothing left to send to it.
            if matches!(refreshed, Ok(true)) {
                self.peers.entry(peer_id).or_default().announced = Some(have.clone());
            }
        }
    }

    /// Notes what we handed to waggle for a peer in one go: `pieces_bytes` of a chunk that was
    /// queued, and `metadata_bytes` of our metadata, unless it replaced metadata that was not
    /// sent yet.
    fn observe_sent(&mut self, pieces_bytes: usize, metadata_bytes: usize) {
        if pieces_bytes == 0 && metadata_bytes == 0 {
            return;
        }
        if self.observe_origin_dispatch && self.origin_dispatch.is_none() {
            self.origin_dispatch = pq_measurement::point();
        }
        if let Some(bandwidth) = self.bandwidth {
            bandwidth.observe(
                Direction::Tx,
                pieces_bytes,
                metadata_bytes,
                self.object_id.len(),
            );
        }
        count_sent_bytes(metadata_bytes.saturating_add(pieces_bytes));
    }

    /// Sends the valid chunk at `index` to `peer_id`, and returns whether it was queued for
    /// sending.
    ///
    /// The peer is told our metadata as well if it doesn't know that we have `have`, which is
    /// what we have now. Waggle sends it along with the chunk, unless chunks of other aggregates
    /// are queued ahead: then it is sent ahead of those, on its own. It carries no requests,
    /// those are made by `request_missing_chunks`.
    fn send_chunk(
        &mut self,
        index: usize,
        peer_id: PeerId,
        sender: &PieceSender,
        have: &ProofChunkBitmap<E>,
        service: Option<&mut ProviderRequest>,
    ) -> bool {
        let Some(pieces_bytes) = self.queue_chunk(index, peer_id, sender, service) else {
            return false;
        };
        let is_news = self
            .peers
            .get(&peer_id)
            .is_none_or(|aggregate_peer| aggregate_peer.announced.as_ref() != Some(have));
        let metadata_bytes = if is_news {
            self.update_metadata(peer_id, sender, have, None, "chunk")
                .unwrap_or_default()
        } else {
            0
        };
        self.observe_sent(pieces_bytes, metadata_bytes);
        true
    }

    /// Pushes the valid chunk at `index` to peers that aren't known to have the chunk, until it
    /// was pushed to `PUSH_PEERS` peers, preferring peers with a short send queue. No peer gets
    /// more of the aggregate's chunks pushed than `max_pushes_per_peer`.
    ///
    /// A peer need not have told us about the aggregate: the first chunk it gets brings the
    /// header. If too few peers can be pushed to yet, the remaining pushes are made as more of
    /// them subscribe, see `push_pending_chunks`.
    fn push_chunk(&mut self, index: usize, peers: &TopicPeers) {
        self.push_chunks(vec![index], peers);
    }

    /// Pushes the valid chunks at `indices` like `push_chunk`, one peer at a time: every chunk is
    /// pushed to a first peer before any is pushed to a second one. The chunks pushed to the
    /// fewest peers so far go first, in random order among them.
    ///
    /// The send queue of a peer is sent in order. Pushing one chunk to all of its peers before
    /// the next would queue the chunks in the same order for every peer, and the last one would
    /// leave us only after all the others did, to every peer. An aggregate is only of use with
    /// all of its chunks, so it would reach the network as late as possible. For the same reason,
    /// a peer that may only get some of the chunks gets the ones we pushed the least.
    fn push_chunks(&mut self, mut indices: Vec<usize>, peers: &TopicPeers) {
        // The chunks of an invalid aggregate are not spread further.
        if self.invalid {
            return;
        }
        // Past the time we push the chunks we received for.
        if self.push_phase_over() {
            return;
        }
        indices.retain(|index| {
            matches!(
                self.chunks.get(*index),
                Some(Chunk::Valid { pushes, .. }) if *pushes < PUSH_PEERS
            )
        });
        if indices.is_empty() {
            return;
        }

        // The peers we can push to share our pushes.
        let peer_count = peers
            .values()
            .filter(|peer| peer.sender().is_some())
            .count();
        let max_pushes = max_pushes_per_peer::<E>(peer_count);

        // Look up the peers once, rather than for every push.
        let mut candidates = peers
            .iter()
            .filter_map(|(peer_id, peer)| {
                let sender = peer.sender()?;
                // We know nothing about a peer that told us nothing about the aggregate.
                let (pushes, skip) = match self.peers.get(peer_id) {
                    Some(aggregate_peer) if aggregate_peer.banned => return None,
                    Some(aggregate_peer) => (aggregate_peer.pushes, aggregate_peer.known_chunks()),
                    None => (0, ProofChunkBitmap::<E>::new()),
                };
                let remaining_pushes = max_pushes.saturating_sub(pushes);
                if remaining_pushes == 0 {
                    return None;
                }
                Some(PushCandidate {
                    peer_id: *peer_id,
                    sender,
                    queued: sender.len(),
                    remaining_pushes,
                    skip,
                })
            })
            .collect::<Vec<_>>();
        if candidates.is_empty() {
            return;
        }
        // Random order, so that ties between peers with equally long send queues are broken
        // randomly.
        let mut rng = rand::rng();
        candidates.shuffle(&mut rng);

        let have = self.have();
        for _ in 0..PUSH_PEERS {
            // The chunks pushed to the fewest peers first, in random order among them.
            indices.shuffle(&mut rng);
            let chunks = &self.chunks;
            indices.sort_by_key(|index| match chunks.get(*index) {
                Some(Chunk::Valid { pushes, .. }) => *pushes,
                _ => usize::MAX,
            });
            // A chunk that can't be pushed to another peer now can't be later in this call.
            indices.retain(|index| self.push_chunk_to_one(*index, &mut candidates, &have));
            if indices.is_empty() {
                break;
            }
        }
    }

    /// Pushes the valid chunk at `index` to the candidate with the shortest send queue that may
    /// get another push, unless the chunk was pushed to `PUSH_PEERS` peers already. Returns
    /// whether it was pushed.
    fn push_chunk_to_one(
        &mut self,
        index: usize,
        candidates: &mut [PushCandidate<'_, E>],
        have: &ProofChunkBitmap<E>,
    ) -> bool {
        if !matches!(
            self.chunks.get(index),
            Some(Chunk::Valid { pushes, .. }) if *pushes < PUSH_PEERS
        ) {
            return false;
        }

        loop {
            // The first of the candidates with the shortest queue, which are in random order.
            let Some(candidate) = candidates
                .iter_mut()
                .filter(|candidate| {
                    candidate.remaining_pushes > 0 && !candidate.skip.get(index).unwrap_or(true)
                })
                .min_by_key(|candidate| candidate.queued)
            else {
                return false;
            };
            let _ = candidate.skip.set(index, true);
            // If the chunk can't be sent to the peer, it is pushed to another one instead.
            if self.send_chunk(index, candidate.peer_id, candidate.sender, have, None) {
                metrics::inc_counter_vec(
                    &metrics::AGGREGATE_DISSEMINATION_CHUNKS_SENT,
                    &["pushed"],
                );
                candidate.queued = candidate.queued.saturating_add(1);
                candidate.remaining_pushes = candidate.remaining_pushes.saturating_sub(1);
                if let Some(aggregate_peer) = self.peers.get_mut(&candidate.peer_id) {
                    aggregate_peer.pushes = aggregate_peer.pushes.saturating_add(1);
                }
                if let Some(Chunk::Valid { pushes, .. }) = self.chunks.get_mut(index) {
                    *pushes = pushes.saturating_add(1);
                }
                return true;
            }
        }
    }

    /// Pushes the valid chunks that were not pushed to `PUSH_PEERS` peers yet, as too few peers
    /// could be pushed to so far, see `push_chunks`.
    fn push_pending_chunks(&mut self, peers: &TopicPeers) {
        self.push_chunks((0..self.chunks.len()).collect(), peers);
    }

    /// Returns the position of `peer_id` in the order in which the rounds of announcements take
    /// our peers, see `announce`.
    ///
    /// It only depends on the peer and on the `announce_seed` of the aggregate. So the order is
    /// the same in every round, whichever peers come and go in the meantime, and nothing is
    /// kept per peer for it. No peer can tell its position, or choose it.
    fn announce_position(&self, peer_id: &PeerId) -> u64 {
        let mut hasher = DefaultHasher::new();
        self.announce_seed.hash(&mut hasher);
        peer_id.hash(&mut hasher);
        hasher.finish()
    }

    /// Makes a round of announcements at `now`: tells up to `ANNOUNCE_PEERS` of the peers we are
    /// mutually subscribed with, and that are still to be told what we have now, our metadata,
    /// see `announce_to`. The peers that are left are told by the rounds that follow, which
    /// `announcement_pending` then tells there are to be, `ANNOUNCE_INTERVAL` apart.
    ///
    /// A peer is still to be told unless it was told what we have now, on its own, or along
    /// with a chunk or a request, see `update_metadata`, or its announcement is omitted, see
    /// `AggregatePeer::awaits_announcement`. Only the peers that are told in the round count
    /// toward `ANNOUNCE_PEERS`: the others take none of its announcements.
    ///
    /// The peers are taken in turn, in an order that is random for each aggregate, see
    /// `announce_position`, from where the last round stopped. With `P` peers, each of them is
    /// so told within `ceil(P / ANNOUNCE_PEERS)` rounds. What we have changing does not start
    /// the order over: if it did, the peers at its end would never be told while chunks keep
    /// becoming valid. A round tells its peers what we have by then, so a peer is told once of
    /// the chunks that became valid since it was last told.
    ///
    /// There are no more rounds once no peer is left to be told, until what we have changes or
    /// a peer subscribes, see `announcement_pending`.
    ///
    /// The peers whose announcement is omitted are told nothing. But what waggle is yet to send
    /// to them is brought up to date, see `refresh_unsent_metadata`, which is no further
    /// message, and makes no round.
    fn announce(&mut self, peers: &TopicPeers, now: Instant) {
        self.announcement_pending = false;
        let have = self.have();
        // While we hold no chunk, we have nothing to announce. Nor of an invalid aggregate, whose
        // chunks we no longer serve.
        if have.is_zero() || self.invalid {
            return;
        }
        self.refresh_unsent_metadata(peers, &have);

        let mut untold = peers
            .iter()
            .filter_map(|(peer_id, peer)| {
                let sender = peer.sender()?;
                // A peer we know nothing about was told nothing.
                if self.peers.get(peer_id).is_some_and(|aggregate_peer| {
                    !aggregate_peer.awaits_announcement(&have, self.timing)
                }) {
                    return None;
                }
                Some(((self.announce_position(peer_id), *peer_id), sender))
            })
            .collect::<Vec<_>>();
        if untold.is_empty() {
            // No round is made, so the next one need not wait for the interval to pass.
            return;
        }
        self.last_announced = Some(now);

        // In turn, from behind the peer that the last round took last.
        untold.sort_unstable_by_key(|(position, _)| *position);
        let behind_cursor = self.announce_cursor.map_or(0, |cursor| {
            untold.partition_point(|(position, _)| *position <= cursor)
        });
        let mut told = 0usize;
        for (position, sender) in untold.iter().cycle().skip(behind_cursor).take(untold.len()) {
            if told >= ANNOUNCE_PEERS {
                break;
            }
            self.announce_cursor = Some(*position);
            // A peer that could not be told, as its subscription ended, is not counted, and
            // another peer is told in its place. It is still to be told if it subscribes again.
            if self.announce_to(position.1, sender, &have) {
                told = told.saturating_add(1);
            }
        }
        // The peers that this round left out are told by the next ones.
        self.announcement_pending = told < untold.len();
    }

    /// Tells `peer_id` our metadata: that we have `have`, which is what we have now. Returns
    /// whether the peer was told, which it is not if its subscription ended. It carries no
    /// requests but the ones that are still to be sent to the peer, see `update_metadata`:
    /// requests are made by `request_missing_chunks`.
    ///
    /// Whether the peer is to be told is up to the caller, see `announce`.
    fn announce_to(
        &mut self,
        peer_id: PeerId,
        sender: &PieceSender,
        have: &ProofChunkBitmap<E>,
    ) -> bool {
        // If the subscription of the peer ended, the peer is cleaned up. An announcement that
        // replaces one waggle did not send yet is no further message.
        let Some(metadata_bytes) =
            self.update_metadata(peer_id, sender, have, None, "announcement")
        else {
            return false;
        };
        if metadata_bytes > 0 {
            self.observe_sent(0, metadata_bytes);
            metrics::inc_counter(&metrics::AGGREGATE_DISSEMINATION_ANNOUNCEMENTS_SENT);
        }
        true
    }

    /// How long to wait for a requested chunk before requesting it again, see
    /// `request_timeout`. The chunks of a proof are equally long, but for the last ones, which
    /// can be shorter. Until we have one of them, the chunks count as empty.
    fn request_timeout(&self) -> Duration {
        let chunk_len = self
            .chunks
            .iter()
            .filter_map(|chunk| match chunk {
                Chunk::Valid { chunk, .. } => Some(chunk.chunk.len()),
                Chunk::Unknown { .. } => None,
            })
            .max()
            .unwrap_or_default();
        request_timeout(chunk_len)
    }

    /// Whether chunks may be requested at `now`: they are to be requested, see `requestable`,
    /// and we started to track the aggregate at least the request delay before. If so, notes
    /// that we looked for chunks to request at `now`, see `next_request_at`.
    fn start_request_check(&mut self, now: Instant) -> bool {
        if !self.requestable()
            || now.saturating_duration_since(self.tracked_since) < self.timing.request_delay
        {
            return false;
        }
        self.last_request_check = Some(now);
        self.request_retry_at = None;
        true
    }

    /// Requests no chunks at `now`, in place of `request_missing_chunks`: the header that the
    /// first of them is to bring would not be verified at the moment. It is tried again after
    /// `HEADER_RETRY_DELAY`, as nothing tells us once headers are verified again.
    fn hold_requests(&mut self, now: Instant) {
        if self.start_request_check(now) {
            self.request_retry_at = now.checked_add(HEADER_RETRY_DELAY);
        }
    }

    /// Requests the chunks we lack from the peers that have them, if we started to track the
    /// aggregate at least the request delay before `now`, see `Timing::request_delay`.
    ///
    /// Each primary request targets one peer. Deadline hedges are handled separately.
    /// A chunk is requested again once it was not received within the
    /// timeout, see `request_timeout`, from another peer if one has it. The request then counts
    /// as left unanswered by the peer it was made to.
    ///
    /// The normal `MAX_REQUESTS_PER_PEER` cap rises only for the selected covering
    /// tracker while its duty is pending. All earlier credits still count. Among the peers
    /// that have a chunk, the one that left the fewest requests unanswered is asked, and of
    /// those the one with the fewest outstanding requests, which spreads the requests. The
    /// chunks that the fewest peers have are requested first.
    ///
    /// A request is our metadata with the requested chunks set, so it tells the peer what we have
    /// as well. While we hold no chunk, that is nothing, and the chunk we get brings the header.
    /// It needs no room in the send queue of the peer, see `update_metadata`. If the subscription
    /// of the peer ended, the chunks are requested again after `REQUEST_RETRY_DELAY`.
    fn request_missing_chunks(&mut self, peers: &mut TopicPeers, now: Instant) {
        if self.cover.is_some() {
            self.expire_cover(Instant::now(), peers);
        }
        if !self.start_request_check(now) {
            return;
        }
        let parallel = self.parallel_pass(peers);
        let limit = if parallel {
            self.covering_strategy
                .map_or(MAX_REQUESTS_PER_PEER, wap::Strategy::limit)
        } else {
            MAX_REQUESTS_PER_PEER
        };
        // The chunk we get is to bring the header, see `AggregatePeer::assumes_header`.
        let lacks_header = self.lacks_header();

        let request_timeout = self.request_timeout();
        // The chunks to request, and the number of requests outstanding with each peer.
        let mut missing = vec![];
        let mut expired_peers = Vec::new();
        let mut outstanding = HashMap::<PeerId, usize>::new();
        for (index, chunk) in self.chunks.iter().enumerate() {
            let Chunk::Unknown { requested } = chunk else {
                continue;
            };
            match requested {
                Some((peer_id, requested_at))
                    if now.saturating_duration_since(*requested_at) < request_timeout =>
                {
                    let requests = outstanding.entry(*peer_id).or_default();
                    *requests = requests.saturating_add(1);
                }
                previous => {
                    if let Some((peer, _)) = previous {
                        if let Some(requests) = self.reception.as_mut().and_then(|r| r.requests()) {
                            requests.expired(index);
                        }
                        // Even before the header or local duty is available,
                        // retire the old queued bit before switching peers. A
                        // later covering match would otherwise inherit a
                        // duplicate outside the overlap window and budget.
                        if self.covering_strategy.is_some() {
                            expired_peers.push(*peer);
                        }
                    }
                    missing.push(index);
                }
            }
        }
        if self.hedges.is_some() {
            self.cancel_stale_hedges(peers);
            self.cancel_hedges(peers, |i, _| missing.contains(&i));
            if let Some(h) = &self.hedges {
                h.count_outstanding(&mut outstanding);
            }
        }
        if missing.is_empty() {
            return;
        }
        let mut missing_chunks = ProofChunkBitmap::<E>::new();
        for index in &missing {
            let _ = missing_chunks.set(*index, true);
        }

        expired_peers.sort_unstable();
        expired_peers.dedup();
        for peer in expired_peers {
            if let Some(sender) = peers.get(&peer).and_then(Peer::sender) {
                self.retire_expired_bitmap(peer, sender, &missing_chunks);
            }
        }

        // Look up the peers that can be asked once, rather than for every chunk.
        let mut candidates = peers
            .iter()
            .filter_map(|(peer_id, peer)| {
                let sender = peer.sender()?;
                let aggregate_peer = self.peers.get(peer_id)?;
                if aggregate_peer.banned || (lacks_header && aggregate_peer.assumes_header) {
                    return None;
                }
                // A peer that told us nothing yet has no chunk to ask for. Most peers have none
                // of the chunks to request while an aggregate is new, or once few are left to
                // get.
                let has = aggregate_peer.has.as_ref()?;
                if has.intersection(&missing_chunks).is_zero() {
                    return None;
                }
                Some(RequestCandidate::<E> {
                    peer_id: *peer_id,
                    sender,
                    has: has.clone(),
                    unanswered: peer.unanswered_requests,
                    outstanding: outstanding.get(peer_id).copied().unwrap_or_default(),
                    request: ProofChunkBitmap::<E>::new(),
                })
            })
            .collect::<Vec<_>>();
        // Usually, every peer that has chunks we lack is busy with a request, as this is called
        // whenever a peer told us anything.
        if candidates
            .iter()
            .all(|candidate| candidate.outstanding >= limit)
        {
            return;
        }
        // Random order, so that ties between peers and between chunks are broken randomly.
        candidates.shuffle(&mut rand::rng());
        missing.shuffle(&mut rand::rng());
        // Request the chunks first that the fewest peers have. Otherwise, a peer that has them
        // could be asked for chunks that other peers have too, and have no requests left.
        missing.sort_by_cached_key(|index| {
            candidates
                .iter()
                .filter(|candidate| candidate.has_chunk(*index))
                .count()
        });

        let mut providers = if self
            .reception
            .as_ref()
            .is_some_and(|r| r.observes_requests())
        {
            Some(ProviderCounts {
                eligible: [0; wap::PIECES],
                advertisers: [0; wap::PIECES],
            })
        } else {
            None
        };
        for index in missing {
            // The peer that did not send the chunk in time, if we requested it before.
            let timed_out = match self.chunks.get(index) {
                Some(Chunk::Unknown {
                    requested: Some((peer_id, _)),
                }) => Some(*peer_id),
                _ => None,
            };
            let eligible = |candidate: &&mut RequestCandidate<'_, E>| {
                candidate.outstanding < limit && candidate.has_chunk(index)
            };
            let preference = |candidate: &&mut RequestCandidate<'_, E>| {
                (
                    Some(candidate.peer_id) == timed_out,
                    candidate.unanswered,
                    candidate.outstanding,
                )
            };
            let chosen = if let Some((count, advertising)) = providers
                .as_mut()
                .and_then(|p| p.eligible.get_mut(index).zip(p.advertisers.get_mut(index)))
                && self
                    .reception
                    .as_mut()
                    .and_then(|r| r.requests())
                    .is_some_and(|r| r.needs_providers(index))
            {
                // Count the same candidates we may reserve below, after prior
                // reservations consumed some of their outstanding request capacity.
                candidates
                    .iter_mut()
                    .filter(|candidate| candidate.has_chunk(index))
                    .inspect(|candidate| {
                        // Use the same sender snapshot for both observations. A sender
                        // can close between candidate discovery and this reservation.
                        if !candidate.sender.is_closed() {
                            *advertising += 1;
                            *count += usize::from(candidate.outstanding < limit);
                        }
                    })
                    .filter(|candidate| candidate.outstanding < limit)
                    .min_by_key(preference)
            } else {
                candidates
                    .iter_mut()
                    .filter(eligible)
                    .min_by_key(preference)
            };
            let Some(candidate) = chosen else {
                continue;
            };
            candidate.outstanding = candidate.outstanding.saturating_add(1);
            let _ = candidate.request.set(index, true);
        }

        let have = self.have();
        // The peers that let the previous request of a chunk we request again time out.
        let mut unanswered_by = vec![];
        for candidate in &candidates {
            let (peer_id, request) = (candidate.peer_id, &candidate.request);
            if request.is_zero() {
                continue;
            }
            if parallel {
                self.expire_cover(Instant::now(), peers);
                if !self.accelerating() {
                    // Re-evaluate the unsent reservations under native credits.
                    self.request_retry_at = now.checked_add(REQUEST_RETRY_DELAY);
                    break;
                }
            }
            let Some(metadata_bytes) = self.update_metadata(
                peer_id,
                candidate.sender,
                &have,
                Some(Reservation {
                    pieces: request,
                    peers,
                    providers: providers.as_ref(),
                    hedge: false,
                }),
                "request",
            ) else {
                // The subscription of the peer ended. Nothing tells us to ask another peer, so
                // try again in a while.
                self.request_retry_at = now.checked_add(REQUEST_RETRY_DELAY);
                continue;
            };
            self.observe_sent(0, metadata_bytes);
            for (requested, chunk) in request.iter().zip(&mut self.chunks) {
                if requested
                    && let Chunk::Unknown {
                        requested: previous_request,
                    } = chunk
                {
                    metrics::inc_counter(&metrics::AGGREGATE_DISSEMINATION_CHUNKS_REQUESTED);
                    // A chunk is only requested again once its previous request timed out.
                    if let Some((previous_peer, _)) = previous_request {
                        metrics::inc_counter(
                            &metrics::AGGREGATE_DISSEMINATION_CHUNK_REQUESTS_RETRIED,
                        );
                        unanswered_by.push(*previous_peer);
                    }
                    *previous_request = Some((peer_id, now));
                }
            }
        }
        for peer_id in unanswered_by {
            if let Some(peer) = peers.get_mut(&peer_id) {
                peer.request_timed_out();
            }
        }
    }
}

/// Counts a chunk received from a peer, by what became of it.
fn count_received_chunk(result: &str) {
    metrics::inc_counter_vec(&metrics::AGGREGATE_DISSEMINATION_CHUNKS_RECEIVED, &[result]);
}

/// Counts a header received from a peer that we did not hold, by what became of it.
fn count_received_header(result: &str) {
    metrics::inc_counter_vec(
        &metrics::AGGREGATE_DISSEMINATION_HEADERS_RECEIVED,
        &[result],
    );
}

/// Counts the bytes of a chunk queued for a peer, or of our metadata that is to be sent to it.
fn count_sent_bytes(bytes: usize) {
    metrics::inc_counter_by(&metrics::AGGREGATE_DISSEMINATION_BYTES_SENT, bytes as u64);
}

/// This is just named error as it is private to this module.
enum PublishDisposition {
    Accepted(Option<Point>),
    Stale,
    Duplicate,
}

#[derive(Debug, Clone, thiserror::Error)]
enum Error {
    #[error("unexpected number of pieces: {0}")]
    UnexpectedPiecesLen(usize),
    #[error("chunk index mismatch")]
    ChunkIndexMismatch,
    #[error("the header of another aggregate of the slot and aggregator is held: {0:?}")]
    OtherHeaderHeld(AggregateId),
    // `DecodeError` implements neither `Display` nor `std::error::Error`.
    #[error("SSZ decode error: {0:?}")]
    SszDecodeError(DecodeError),
    #[error("SSZ types error: {0:?}")]
    SszTypesError(ssz_types::Error),
    #[error("snappy error: {0}")]
    Snappy(snap::Error),
    /// A piece decompresses to more bytes than the largest valid piece has.
    #[error("piece decompresses to {0} bytes, more than the largest valid piece")]
    DecompressedTooLarge(usize),
    /// A piece is longer than Snappy compresses its uncompressed length to, at worst.
    #[error("compressed piece of {0} bytes is longer than its worst case compression")]
    CompressedTooLarge(usize),
    /// The header of a piece is longer than the largest valid header.
    #[error("header of {0} bytes is longer than the largest valid header")]
    HeaderTooLarge(usize),
}

/// A waggle message about an aggregate, decoded.
#[derive(Debug)]
struct Message<E: EthSpec> {
    id: AggregateId,
    metadata: Option<ProofChunkMetadata<E>>,
    piece: Option<Piece<E>>,
    service: Option<ProviderRequest>,
}

/// An `AggregatePiece`, decoded: a chunk, and the header if the sender included it.
#[derive(Debug)]
struct Piece<E: EthSpec> {
    signed_header: Option<Arc<SignedAggregateHeader<E>>>,
    chunk: Arc<ProofChunk<E>>,
}

/// Returns a waggle message about the aggregate `id` as a peer sends it, carrying its SSZ encoded
/// metadata and a piece encoded with `encode_piece`.
#[cfg(test)]
fn object_pieces(id: AggregateId, metadata: Option<Bytes>, piece: Option<Bytes>) -> ObjectPieces {
    ObjectPieces {
        object_id: Bytes::from(id.as_ssz_bytes()),
        metadata,
        pieces: piece,
    }
}

/// Encodes `chunk`, along with `signed_header` if any, as an `AggregatePiece` for a waggle
/// message: snappy compressed SSZ, like gossipsub message data.
fn encode_piece<E: EthSpec>(
    signed_header: Option<&SignedAggregateHeader<E>>,
    chunk: &ProofChunk<E>,
) -> Result<Vec<u8>, Error> {
    let piece = AggregatePiece::<E> {
        signed_header: VariableList::new(signed_header.cloned().into_iter().collect())
            .map_err(Error::SszTypesError)?,
        chunk: chunk.clone(),
    };
    snap::raw::Encoder::new()
        .compress_vec(&piece.as_ssz_bytes())
        .map_err(Error::Snappy)
}

/// Decodes a piece encoded with `encode_piece`.
fn decode_piece<E: EthSpec>(data: &[u8]) -> Result<Piece<E>, Error> {
    // Check the length before decompressing, so that peers can't make us allocate more than the
    // largest piece takes.
    let len = snap::raw::decompress_len(data).map_err(Error::Snappy)?;
    if len > AggregatePiece::<E>::max_ssz_len() {
        return Err(Error::DecompressedTooLarge(len));
    }
    // Snappy never compresses this badly.
    if data.len() > snap::raw::max_compress_len(len) {
        return Err(Error::CompressedTooLarge(data.len()));
    }
    let ssz_bytes = snap::raw::Decoder::new()
        .decompress_vec(data)
        .map_err(Error::Snappy)?;
    let AggregatePiece {
        signed_header,
        chunk,
    } = AggregatePiece::<E>::from_ssz_bytes(&ssz_bytes).map_err(Error::SszDecodeError)?;
    let signed_header = Vec::from(signed_header).pop();
    if let Some(header_len) = signed_header
        .as_ref()
        .map(Encode::ssz_bytes_len)
        .filter(|header_len| *header_len > E::max_signed_aggregate_header_size())
    {
        return Err(Error::HeaderTooLarge(header_len));
    }
    Ok(Piece {
        signed_header: signed_header.map(Arc::new),
        chunk: Arc::new(chunk),
    })
}

impl<E: EthSpec> TryFrom<ObjectPieces> for Message<E> {
    type Error = Error;

    fn try_from(value: ObjectPieces) -> Result<Self, Self::Error> {
        Self::decode(value, |_, _, _| None)
    }
}

impl<E: EthSpec> Message<E> {
    fn decode(
        value: ObjectPieces,
        observe: impl FnOnce(AggregateId, &[u8], &ProofChunkBitmap<E>) -> Option<ProviderRequest>,
    ) -> Result<Self, Error> {
        let id = AggregateId::from_ssz_bytes(&value.object_id).map_err(Error::SszDecodeError)?;
        let metadata = value
            .metadata
            .map(|metadata| ProofChunkMetadata::from_ssz_bytes(&metadata))
            .transpose()
            .map_err(Error::SszDecodeError)?;
        let service = metadata
            .as_ref()
            .and_then(|metadata| observe(id, &value.object_id, &metadata.request));
        Ok(Self {
            id,
            metadata,
            piece: value.pieces.map(|piece| decode_piece(&piece)).transpose()?,
            service,
        })
    }
}

fn piece_bits(bitmap: impl Iterator<Item = bool>) -> u64 {
    bitmap
        .take(wap::PIECES)
        .enumerate()
        .fold(0_u64, |bits, (index, set)| bits | (u64::from(set) << index))
}

enum WapFlush {
    Request {
        frame: Option<RequestFrame>,
        write: Option<hedging::WriteStamp>,
    },
    Response(ResponseFrame),
}

impl WapFlush {
    fn boxed(self) -> Box<dyn FlushObserver> {
        Box::new(self)
    }
}

impl FlushObserver for WapFlush {
    fn poll_started(&mut self) {
        match self {
            Self::Request { frame, .. } => {
                if let Some(frame) = frame {
                    frame.poll_started();
                }
            }
            Self::Response(frame) => frame.poll_started(),
        }
    }

    fn poll_finished(&mut self, outcome: FlushOutcome) {
        let flushed = match outcome {
            FlushOutcome::Flushed {
                poll_started,
                flushed_at,
            } => Some(FlushTimes {
                poll_started,
                flushed_at,
            }),
            FlushOutcome::Pending | FlushOutcome::Failed => None,
        };
        match self {
            Self::Request { frame, write } => {
                if let (Some(stamp), Some(times)) = (write, &flushed) {
                    let _ = stamp.set(times.flushed_at);
                }
                if let Some(frame) = frame {
                    frame.poll_finished(flushed);
                }
            }
            Self::Response(frame) => frame.poll_finished(flushed),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use merkle_proof::MerkleTree;
    use parking_lot::Mutex;
    use slot_clock::ManualSlotClock;
    use ssz_types::FixedVector;
    use std::collections::HashSet;
    use std::num::NonZeroUsize;
    use types::{
        AggregateAndProofPq, AggregateHeader, AttestationData, Checkpoint, MainnetEthSpec,
        ProofChunkData, XmssSignature,
    };
    use waggle::handler::PieceReceiver;

    type E = MainnetEthSpec;

    /// The slot the clock of a `Rig` is at, and of the aggregates of the cases.
    const SLOT: Slot = Slot::new(70);

    /// The validator that signed the aggregates of the cases, unless they say otherwise.
    const AGGREGATOR: u64 = 7;

    /// The number of validators in the committee of the aggregates of the cases.
    const COMMITTEE_LEN: usize = 128;

    /// An aggregate, and what it is disseminated as.
    struct TestAggregate {
        signed_aggregate: SignedAggregateAndProofPq<E>,
        id: AggregateId,
        signed_header: Arc<SignedAggregateHeader<E>>,
        /// The chunks of the proof, with their inclusion proofs.
        chunks: Vec<Arc<ProofChunk<E>>>,
    }

    impl TestAggregate {
        /// Returns the aggregate of `aggregator_index` at `slot`, of the validators at
        /// `attesters` of the committee, whose proof is `proof`.
        fn with_proof(
            slot: Slot,
            aggregator_index: u64,
            attesters: &[usize],
            proof: Vec<u8>,
        ) -> Self {
            let mut aggregate = AttestationPq::<E> {
                aggregation_bits: ssz::ProgressiveBitList::with_capacity(COMMITTEE_LEN),
                data: AttestationData {
                    slot,
                    index: 0,
                    beacon_block_root: Hash256::repeat_byte(1),
                    source: Checkpoint::default(),
                    target: Checkpoint {
                        epoch: slot.epoch(E::slots_per_epoch()),
                        root: Hash256::repeat_byte(2),
                    },
                },
                committee_bits: Default::default(),
            };
            for attester in attesters {
                aggregate.aggregation_bits.set(*attester, true).unwrap();
            }
            aggregate.committee_bits.set(0, true).unwrap();
            let signed_aggregate = SignedAggregateAndProofPq {
                message: AggregateAndProofPq {
                    aggregator_index,
                    aggregate,
                    proof: VariableList::new(proof).unwrap(),
                },
                signature: XmssSignature::empty(),
            };
            let NewAggregate {
                signed_header,
                chunks,
                ..
            } = NewAggregate::new(&signed_aggregate).unwrap();
            Self {
                id: AggregateId::from_header(&signed_header.message),
                signed_aggregate,
                signed_header,
                chunks,
            }
        }

        /// Returns an aggregate of `aggregator_index` at `slot`, see `with_proof`. The bytes of
        /// its proof vary, so that no two chunks are equal, and differ between aggregators.
        fn new(slot: Slot, aggregator_index: u64, attesters: &[usize]) -> Self {
            let proof = (0..10_000usize)
                .map(|i| (i.wrapping_mul(aggregator_index as usize + 3) % 251) as u8)
                .collect();
            Self::with_proof(slot, aggregator_index, attesters, proof)
        }

        /// Returns the aggregate of `AGGREGATOR` at `SLOT`.
        fn default() -> Self {
            Self::new(SLOT, AGGREGATOR, &[0, 1, 2])
        }

        fn new_aggregate(&self) -> NewAggregate<E> {
            NewAggregate {
                signed_header: self.signed_header.clone(),
                chunks: self.chunks.clone(),
                origin_metadata: None,
            }
        }

        /// Returns the piece that carries the chunk at `index`, and the header if `with_header`.
        fn piece(&self, index: usize, with_header: bool) -> Piece<E> {
            Piece {
                signed_header: with_header.then(|| self.signed_header.clone()),
                chunk: self.chunks[index].clone(),
            }
        }

        /// Returns the chunk at `index` with other content, which its inclusion proof doesn't
        /// fit.
        fn altered_chunk(&self, index: usize) -> Arc<ProofChunk<E>> {
            let mut chunk = (*self.chunks[index]).clone();
            let len = chunk.chunk.len();
            chunk.chunk = VariableList::new(vec![0xff; len]).unwrap();
            Arc::new(chunk)
        }

        /// Returns the state of an aggregate we hold the header and the chunks at `valid` of,
        /// none of which a peer sent us: we publish the aggregate.
        fn held(&self, valid: &[usize]) -> Aggregate<E> {
            let mut aggregate = Aggregate::<E>::new(self.id);
            aggregate.header = Header::Held(self.signed_header.clone());
            for index in valid {
                aggregate.chunks[*index] = Chunk::valid(self.chunks[*index].clone());
            }
            aggregate
        }
    }

    /// Returns a bitmap with the bits at `indices` set.
    fn bitmap(indices: &[usize]) -> ProofChunkBitmap<E> {
        let mut bitmap = ProofChunkBitmap::<E>::new();
        for index in indices {
            bitmap.set(*index, true).unwrap();
        }
        bitmap
    }

    /// Returns the indices of the bits of `bitmap` that are set.
    fn indices(bitmap: &ProofChunkBitmap<E>) -> Vec<usize> {
        bitmap
            .iter()
            .enumerate()
            .filter_map(|(index, set)| set.then_some(index))
            .collect()
    }

    /// Returns metadata of a peer that has the chunks at `have`, and requests the ones at
    /// `request`.
    fn metadata(have: &[usize], request: &[usize]) -> ProofChunkMetadata<E> {
        ProofChunkMetadata {
            have: bitmap(have),
            request: bitmap(request),
        }
    }

    /// The length of the send queue of a peer, which the cases do not fill unless they say so.
    const QUEUE_LEN: usize = 1024;

    /// What we send to a peer, as waggle writes it to the stream of the peer.
    ///
    /// A message is put together as it is taken: our metadata about an aggregate goes along with
    /// the next chunk of that aggregate, or on its own ahead of the chunks of other aggregates,
    /// and is as of then, whatever we told the peer before.
    struct SentMessages(Mutex<PieceReceiver>);

    impl SentMessages {
        /// Takes the next message, if there is anything to send.
        fn try_recv(&self) -> Option<ObjectPieces> {
            self.0.lock().next().now_or_never().flatten()
        }

        /// Whether the subscription ended, as its sender was dropped, with nothing left to send.
        fn is_closed(&self) -> bool {
            self.0.lock().next().now_or_never() == Some(None)
        }
    }

    /// Returns the sender of a subscription of a peer whose send queue holds `queue_len` chunks,
    /// and what is sent on it.
    fn piece_channel(queue_len: usize) -> (PieceSender, SentMessages) {
        let (sender, receiver) = waggle::handler::piece_channel(
            NonZeroUsize::new(queue_len).unwrap(),
            NonZeroUsize::new(1024).unwrap(),
        );
        (sender, SentMessages(Mutex::new(receiver)))
    }

    /// Adds a peer we are mutually subscribed with to `peers`, returning its ID and the messages
    /// we send it.
    fn add_peer(peers: &mut TopicPeers) -> (PeerId, SentMessages) {
        let (sender, receiver) = piece_channel(QUEUE_LEN);
        let peer_id = PeerId::random();
        peers.insert(
            peer_id,
            Peer {
                sender: Some(sender),
                subscribed: true,
                ..Peer::new(connection(0))
            },
        );
        (peer_id, receiver)
    }

    /// Notes that `peer_id` announced that it has the chunks at `have` of `aggregate`.
    fn announced(aggregate: &mut Aggregate<E>, peer_id: PeerId, have: &[usize]) {
        let aggregate_peer = aggregate.peers.entry(peer_id).or_default();
        let has = aggregate_peer
            .has
            .get_or_insert_with(ProofChunkBitmap::<E>::new);
        for index in have {
            has.set(*index, true).unwrap();
        }
    }

    /// Returns the number of peers the valid chunk at `index` was pushed to.
    fn pushes(aggregate: &Aggregate<E>, index: usize) -> usize {
        let Chunk::Valid { pushes, .. } = &aggregate.chunks[index] else {
            panic!("the chunk should be valid");
        };
        *pushes
    }

    /// Returns the messages sent to a peer so far.
    fn sent(receiver: &SentMessages) -> Vec<Message<E>> {
        let mut messages = vec![];
        while let Some(message) = receiver.try_recv() {
            messages.push(Message::<E>::try_from(message).unwrap());
        }
        messages
    }

    /// Returns the indices of the chunks sent to a peer so far.
    fn sent_chunks(receiver: &SentMessages) -> Vec<usize> {
        sent(receiver)
            .into_iter()
            .filter_map(|message| Some(message.piece?.chunk.index as usize))
            .collect()
    }

    /// Returns the chunks requested from a peer so far, in messages that carry no chunk.
    fn requested_chunks(receiver: &SentMessages) -> Vec<usize> {
        let mut requested = vec![];
        for message in sent(receiver) {
            assert!(message.piece.is_none());
            requested.extend(indices(&message.metadata.unwrap().request));
        }
        requested.sort();
        requested
    }

    fn connection(id: usize) -> ConnectionId {
        ConnectionId::new_unchecked(id)
    }

    #[test]
    fn encoded_messages_decode() {
        let aggregate = TestAggregate::default();
        let metadata = metadata(&[3], &[4, 5]);

        for with_header in [false, true] {
            let signed_header = with_header.then_some(aggregate.signed_header.as_ref());
            let encoded_piece = encode_piece(signed_header, &aggregate.chunks[3]).unwrap();
            let message = Message::<E>::try_from(object_pieces(
                aggregate.id,
                Some(metadata.as_ssz_bytes().into()),
                Some(encoded_piece.into()),
            ))
            .unwrap();

            assert_eq!(message.id, aggregate.id);
            assert_eq!(message.metadata.unwrap(), metadata);
            let piece = message.piece.unwrap();
            assert_eq!(piece.chunk, aggregate.chunks[3]);
            assert_eq!(
                piece.signed_header,
                with_header.then(|| aggregate.signed_header.clone())
            );
        }

        // A message may carry neither.
        let message = Message::<E>::try_from(object_pieces(aggregate.id, None, None)).unwrap();
        assert!(message.metadata.is_none() && message.piece.is_none());
    }

    #[test]
    fn malformed_messages_are_rejected() {
        let aggregate = TestAggregate::default();
        let object_id = aggregate.id.as_ssz_bytes();

        // The object ID is an `AggregateId`, of 48 bytes.
        for len in [0, 32, 47, 49] {
            let mut object_id = object_id.clone();
            object_id.resize(len, 0);
            let pieces = ObjectPieces {
                object_id: object_id.into(),
                metadata: None,
                pieces: None,
            };
            assert!(matches!(
                Message::<E>::try_from(pieces),
                Err(Error::SszDecodeError(_))
            ));
        }
        // The metadata is two bitmaps of the chunks.
        let pieces = object_pieces(aggregate.id, Some(vec![0; 15].into()), None);
        assert!(matches!(
            Message::<E>::try_from(pieces),
            Err(Error::SszDecodeError(_))
        ));
        // The pieces are snappy compressed.
        let ssz_piece = AggregatePiece::<E> {
            signed_header: VariableList::default(),
            chunk: (*aggregate.chunks[0]).clone(),
        }
        .as_ssz_bytes();
        let pieces = object_pieces(aggregate.id, None, Some(vec![0xff; 100].into()));
        assert!(matches!(
            Message::<E>::try_from(pieces),
            Err(Error::Snappy(_))
        ));
        // And an `AggregatePiece`.
        let truncated = snap::raw::Encoder::new()
            .compress_vec(&ssz_piece[..100])
            .unwrap();
        assert!(matches!(
            decode_piece::<E>(&truncated),
            Err(Error::SszDecodeError(_))
        ));
    }

    #[test]
    fn oversized_pieces_are_not_decompressed() {
        for (len, valid) in [
            (AggregatePiece::<E>::max_ssz_len(), true),
            (AggregatePiece::<E>::max_ssz_len() + 1, false),
        ] {
            let data = snap::raw::Encoder::new()
                .compress_vec(&vec![0; len])
                .unwrap();
            let result = decode_piece::<E>(&data);
            // Zeroes are no valid `AggregatePiece`, but are only decoded if short enough.
            if valid {
                assert!(matches!(result, Err(Error::SszDecodeError(_))));
            } else {
                assert!(matches!(result, Err(Error::DecompressedTooLarge(_))));
            }
        }
    }

    #[test]
    fn padded_pieces_are_rejected() {
        let aggregate = TestAggregate::default();
        let mut data = encode_piece(None, &aggregate.chunks[0]).unwrap();
        let len = snap::raw::decompress_len(&data).unwrap();
        data.resize(snap::raw::max_compress_len(len) + 1, 0);
        assert!(matches!(
            decode_piece::<E>(&data),
            Err(Error::CompressedTooLarge(_))
        ));
    }

    #[test]
    fn oversized_headers_are_rejected() {
        // More aggregation bits than the validators of all committees of a slot have.
        let mut signed_header = (*TestAggregate::default().signed_header).clone();
        signed_header.message.aggregate.aggregation_bits =
            ssz::ProgressiveBitList::with_capacity(8 * E::max_signed_aggregate_header_size());
        let chunk = ProofChunk::<E> {
            index: 0,
            chunk: ProofChunkData::<E>::default(),
            chunk_inclusion_proof: FixedVector::default(),
        };
        assert!(signed_header.as_ssz_bytes().len() < AggregatePiece::<E>::max_ssz_len());

        let data = encode_piece(Some(&signed_header), &chunk).unwrap();
        assert!(matches!(
            decode_piece::<E>(&data),
            Err(Error::HeaderTooLarge(_))
        ));
    }

    #[test]
    fn events_of_a_newer_connection_replace_the_peer() {
        let mut peers = TopicPeers::new();
        let peer_id = PeerId::random();

        // Both subscriptions are established on a connection.
        let (old_sender, old_receiver) = piece_channel(QUEUE_LEN);
        peer_on_connection(&mut peers, peer_id, connection(1))
            .unwrap()
            .subscribed = true;
        peer_on_connection(&mut peers, peer_id, connection(1))
            .unwrap()
            .sender = Some(old_sender);
        assert!(peers[&peer_id].sender().is_some());

        // The peer subscribes on a newer connection, which starts over and ends the subscription
        // on the previous one.
        let (new_sender, _new_receiver) = piece_channel(QUEUE_LEN);
        peer_on_connection(&mut peers, peer_id, connection(2))
            .unwrap()
            .sender = Some(new_sender);
        assert!(old_receiver.is_closed());
        assert_eq!(peers[&peer_id].connection_id, connection(2));
        assert!(!peers[&peer_id].subscribed);
        assert!(peers[&peer_id].sender().is_none());

        // The events of the previous connection are stale. Its `Closed` in particular, which can
        // be delivered late, does not remove the peer.
        assert!(peer_on_connection(&mut peers, peer_id, connection(1)).is_none());
        remove_peer_on_connection(&mut peers, peer_id, connection(1));
        assert_eq!(peers[&peer_id].connection_id, connection(2));

        // The `Closed` of the newest connection does.
        remove_peer_on_connection(&mut peers, peer_id, connection(2));
        assert!(peers.is_empty());
    }

    #[test]
    fn peers_are_kept_while_a_subscription_is_alive() {
        let (sender, receiver) = piece_channel(QUEUE_LEN);
        let mut peer = Peer {
            sender: Some(sender),
            ..Peer::new(connection(1))
        };
        // The peer is subscribed to us, and we may still subscribe to it.
        assert!(peer.keep());
        assert!(peer.sender().is_none());

        // Its subscription ended, and we never subscribed.
        drop(receiver);
        assert!(!peer.keep());

        // We are subscribed to the peer, and it may subscribe to us again.
        peer.subscribed = true;
        assert!(peer.keep());
        assert!(peer.sender().is_none());
    }

    #[test]
    fn valid_chunks_are_encoded_once() {
        let test_aggregate = TestAggregate::default();
        let mut aggregate = test_aggregate.held(&[1]);
        assert!(aggregate.encoded_piece(0, false).is_none());

        for with_header in [false, true] {
            let encoded = aggregate.encoded_piece(1, with_header).unwrap();
            let piece = decode_piece::<E>(&encoded).unwrap();
            assert_eq!(piece.chunk.index, 1);
            assert_eq!(piece.signed_header.is_some(), with_header);
            // The encoding is kept with the chunk, and returned again.
            let Chunk::Valid {
                encoded: without,
                encoded_with_header: with,
                ..
            } = &aggregate.chunks[1]
            else {
                panic!("the chunk should be valid");
            };
            let kept = if with_header { with } else { without };
            assert_eq!(kept.as_ref(), Some(&encoded));
            assert_eq!(aggregate.encoded_piece(1, with_header), Some(encoded));
        }

        // Nothing is encoded of an aggregate whose header we don't hold.
        let mut aggregate = Aggregate::<E>::new(test_aggregate.id);
        aggregate.chunks[1] = Chunk::valid(test_aggregate.chunks[1].clone());
        assert!(aggregate.encoded_piece(1, true).is_none());
    }

    #[test]
    fn a_published_aggregate_is_pushed_to_peers_that_told_us_nothing() {
        let test_aggregate = TestAggregate::default();
        let mut aggregate = test_aggregate.held(&[0, 1]);
        let mut peers = TopicPeers::new();
        let (told_nothing, told_nothing_receiver) = add_peer(&mut peers);
        let (has_one, has_one_receiver) = add_peer(&mut peers);
        announced(&mut aggregate, has_one, &[1]);

        aggregate.push_chunk(0, &peers);
        aggregate.push_chunk(1, &peers);

        // Both peers get the chunk they lack. The one that told us nothing gets the header with
        // its first chunk only, and the one that has a chunk holds the header already.
        let messages = sent(&told_nothing_receiver);
        assert_eq!(messages.len(), 2);
        let pieces = messages
            .into_iter()
            .map(|message| message.piece.unwrap())
            .collect::<Vec<_>>();
        assert_eq!(pieces[0].chunk.index, 0);
        assert_eq!(
            pieces[0].signed_header,
            Some(test_aggregate.signed_header.clone())
        );
        assert_eq!(pieces[1].chunk.index, 1);
        assert!(pieces[1].signed_header.is_none());
        assert!(aggregate.peers[&told_nothing].header_sent);

        let messages = sent(&has_one_receiver);
        assert_eq!(messages.len(), 1);
        let piece = messages[0].piece.as_ref().unwrap();
        assert_eq!(piece.chunk.index, 0);
        assert!(piece.signed_header.is_none());
        assert!(!aggregate.peers[&has_one].header_sent);

        assert_eq!([pushes(&aggregate, 0), pushes(&aggregate, 1)], [2, 1]);
    }

    #[test]
    fn the_header_is_sent_to_peers_not_known_to_hold_it() {
        let mut peer = AggregatePeer::<E>::default();
        assert!(!peer.holds_header());
        // A peer that requests its first chunk announces that it has none.
        peer.has = Some(bitmap(&[]));
        assert!(!peer.holds_header());

        // A peer that announces a chunk verified it against the header.
        peer.has = Some(bitmap(&[4]));
        assert!(peer.holds_header());
        // As did a peer that sent us a valid chunk.
        let peer = AggregatePeer::<E> {
            received_from: bitmap(&[4]),
            ..Default::default()
        };
        assert!(peer.holds_header());
        // And we sent the header along with the first chunk.
        let peer = AggregatePeer::<E> {
            header_sent: true,
            ..Default::default()
        };
        assert!(peer.holds_header());
    }

    #[test]
    fn every_chunk_is_pushed_once_before_any_is_pushed_twice() {
        let chunks = (0..8).collect::<Vec<usize>>();
        let mut aggregate = TestAggregate::default().held(&chunks);
        let mut peers = TopicPeers::new();
        let receivers = (0..PUSH_PEERS)
            .map(|_| add_peer(&mut peers).1)
            .collect::<Vec<_>>();

        aggregate.push_chunks(chunks.clone(), &peers);

        // Every chunk is pushed to every peer, as there are no more peers than `PUSH_PEERS`.
        let queues = receivers.iter().map(sent_chunks).collect::<Vec<_>>();
        for queue in &queues {
            let mut sorted = queue.clone();
            sorted.sort();
            assert_eq!(sorted, chunks);
        }

        // The first pushes of the chunks are spread over the peers, so the chunks at the front of
        // the queues are all of them: no chunk waits behind the others in every queue.
        let mut first = queues
            .iter()
            .flat_map(|queue| &queue[..chunks.len() / queues.len()])
            .copied()
            .collect::<Vec<_>>();
        first.sort();
        assert_eq!(first, chunks);
    }

    #[test]
    fn peers_get_at_most_twice_their_share_of_pushes() {
        let chunk_count = E::total_proof_chunks();
        // Few peers can each get every chunk.
        assert!(max_pushes_per_peer::<E>(0) >= chunk_count);
        assert!(max_pushes_per_peer::<E>(3) >= chunk_count);
        assert!(max_pushes_per_peer::<E>(2 * PUSH_PEERS) >= chunk_count);
        // With more peers, each gets twice what an even spread would give it, rounded up.
        assert_eq!(max_pushes_per_peer::<E>(4 * PUSH_PEERS), chunk_count / 2);
        assert_eq!(
            max_pushes_per_peer::<E>(25 * PUSH_PEERS),
            (2 * chunk_count).div_ceil(25)
        );

        // We have every chunk, and push them to our peers.
        let chunks = (0..chunk_count).collect::<Vec<_>>();
        let mut aggregate = TestAggregate::default().held(&chunks);
        let mut peers = TopicPeers::new();
        let peer_count = 4 * PUSH_PEERS;
        let max_pushes = max_pushes_per_peer::<E>(peer_count);
        let receivers = (0..peer_count)
            .map(|_| add_peer(&mut peers).1)
            .collect::<Vec<_>>();
        aggregate.push_pending_chunks(&peers);

        // Every chunk is pushed to `PUSH_PEERS` peers, none of which gets more than its limit.
        let pushed = receivers.iter().map(sent_chunks).collect::<Vec<_>>();
        assert!(pushed.iter().all(|pushed| pushed.len() <= max_pushes));
        assert!((0..chunk_count).all(|index| pushes(&aggregate, index) == PUSH_PEERS));
        assert_eq!(
            pushed.iter().map(Vec::len).sum::<usize>(),
            chunk_count * PUSH_PEERS
        );
        // No peer gets a chunk twice.
        for pushed in pushed {
            assert_eq!(pushed.iter().collect::<HashSet<_>>().len(), pushed.len());
        }
        // Nothing is left to push.
        aggregate.push_pending_chunks(&peers);
        assert!(
            receivers
                .iter()
                .all(|receiver| receiver.try_recv().is_none())
        );
    }

    #[test]
    fn chunks_are_pushed_during_the_push_phase_only() {
        // Without a push phase, no chunk we receive is pushed on.
        if PUSH_PHASE.is_zero() {
            return;
        }
        let mut aggregate = TestAggregate::default().held(&[0, 1, 2]);
        let mut peers = TopicPeers::new();
        let (_, receiver) = add_peer(&mut peers);

        // An aggregate we publish is pushed whenever: none of its chunks arrived.
        aggregate.push_chunk(0, &peers);
        assert_eq!(sent_chunks(&receiver), vec![0]);

        // An aggregate we receive is pushed for a while after its first chunk arrived.
        let now = Instant::now();
        aggregate.first_chunk_at = Some(now);
        aggregate.push_chunk(1, &peers);
        assert_eq!(sent_chunks(&receiver), vec![1]);

        // Afterwards, its chunks are left for the peers to request.
        aggregate.first_chunk_at = now.checked_sub(PUSH_PHASE);
        assert!(aggregate.first_chunk_at.is_some());
        aggregate.push_chunk(2, &peers);
        aggregate.push_pending_chunks(&peers);
        assert!(receiver.try_recv().is_none());
    }

    #[test]
    fn the_chunks_of_an_invalid_aggregate_are_not_pushed() {
        let mut aggregate = TestAggregate::default().held(&[0]);
        aggregate.invalid = true;
        let mut peers = TopicPeers::new();
        let (_, receiver) = add_peer(&mut peers);

        aggregate.push_chunk(0, &peers);
        assert!(receiver.try_recv().is_none());
        // Nor announced.
        aggregate.announce(&peers, Instant::now());
        assert!(receiver.try_recv().is_none());
    }

    #[test]
    fn metadata_is_sent_along_with_chunks_if_news() {
        let mut aggregate = TestAggregate::default().held(&[0, 1]);
        let mut peers = TopicPeers::new();
        let (_, receiver) = add_peer(&mut peers);
        let now = Instant::now();
        let next_message = || Message::<E>::try_from(receiver.try_recv().unwrap()).unwrap();

        // The peer doesn't know what we have, so the first chunk comes with our metadata.
        aggregate.push_chunk(0, &peers);
        let message = next_message();
        assert_eq!(message.piece.unwrap().chunk.index, 0);
        let metadata = message.metadata.unwrap();
        assert_eq!(metadata.have, aggregate.have());
        assert!(metadata.request.is_zero());

        // Now it knows, so the next chunk comes without, and there is nothing to announce.
        aggregate.push_chunk(1, &peers);
        let message = next_message();
        assert_eq!(message.piece.unwrap().chunk.index, 1);
        assert!(message.metadata.is_none());
        aggregate.announce(&peers, now);
        assert!(receiver.try_recv().is_none());

        // Once we have another chunk, we have news again.
        aggregate.chunks[2] = aggregate.chunks[1].clone();
        aggregate.announce(&peers, now);
        let message = next_message();
        assert!(message.piece.is_none());
        assert_eq!(indices(&message.metadata.unwrap().have), vec![0, 1, 2]);
    }

    #[test]
    fn nothing_is_announced_while_we_hold_no_chunk() {
        let mut aggregate = Aggregate::<E>::new(TestAggregate::default().id);
        let mut peers = TopicPeers::new();
        let (peer_id, receiver) = add_peer(&mut peers);
        announced(&mut aggregate, peer_id, &[0]);

        // There is nothing to announce, so every peer knows what it is to know.
        aggregate.announce(&peers, Instant::now());
        assert!(receiver.try_recv().is_none());

        // Our metadata only requests chunks, with an empty `have`.
        aggregate.request_missing_chunks(&mut peers, aggregate.tracked_since + REQUEST_DELAY);
        let messages = sent(&receiver);
        assert_eq!(messages.len(), 1);
        let metadata = messages[0].metadata.as_ref().unwrap();
        assert!(metadata.have.is_zero());
        assert_eq!(indices(&metadata.request), vec![0]);
    }

    #[test]
    fn nothing_is_announced_to_the_peers_that_have_every_chunk() {
        let mut aggregate = TestAggregate::default().held(&[0, 1]);
        let mut peers = TopicPeers::new();
        let (complete, complete_receiver) = add_peer(&mut peers);
        let (lacking, lacking_receiver) = add_peer(&mut peers);
        let all_chunks = (0..E::total_proof_chunks()).collect::<Vec<_>>();
        announced(&mut aggregate, complete, &all_chunks);
        announced(&mut aggregate, lacking, &all_chunks[1..]);
        let now = Instant::now();

        // A peer that has every chunk has nothing to request from us, so it is told nothing,
        // and knows what it is to know. A peer that lacks a chunk is told.
        aggregate.announce(&peers, now);
        assert!(complete_receiver.try_recv().is_none());
        let messages = sent(&lacking_receiver);
        assert_eq!(messages.len(), 1);
        assert_eq!(
            indices(&messages[0].metadata.as_ref().unwrap().have),
            [0, 1]
        );

        // Once we sent it the chunk it lacked, it has every chunk as well, so our next chunk is
        // no news to either.
        let sender = peers[&lacking].sender().unwrap();
        assert!(aggregate.send_chunk(0, lacking, sender, &aggregate.have(), None));
        assert_eq!(sent_chunks(&lacking_receiver), vec![0]);
        aggregate.chunks[2] = aggregate.chunks[1].clone();
        aggregate.announce(&peers, now);
        assert!(complete_receiver.try_recv().is_none());
        assert!(lacking_receiver.try_recv().is_none());
    }

    #[test]
    fn with_a_push_phase_peers_are_told_of_the_chunks_they_have_too() {
        let timing = WAGGLE;
        assert!(timing.pushes_received_chunks());
        let mut aggregate = TestAggregate::default().held(&[0, 1]);
        aggregate.timing = timing;
        let mut peers = TopicPeers::new();
        let (ahead, ahead_receiver) = add_peer(&mut peers);
        let (level, level_receiver) = add_peer(&mut peers);
        announced(&mut aggregate, ahead, &[0, 1, 2, 3]);
        announced(&mut aggregate, level, &[0, 1]);
        let now = Instant::now();
        aggregate.first_chunk_at = Some(now);
        let told = |receiver: &SentMessages| {
            sent(receiver)
                .into_iter()
                .map(|message| {
                    assert!(message.piece.is_none());
                    indices(&message.metadata.unwrap().have)
                })
                .collect::<Vec<_>>()
        };

        // The peers have every chunk we have, so they have nothing to request from us. They
        // are told what we have nonetheless, so that they push us none of it.
        aggregate.announce(&peers, now);
        assert_eq!(told(&ahead_receiver), [vec![0, 1]]);
        assert_eq!(told(&level_receiver), [vec![0, 1]]);
        aggregate.chunks[2] = aggregate.chunks[1].clone();
        aggregate.announce(&peers, now);
        assert_eq!(told(&ahead_receiver), [vec![0, 1, 2]]);
        assert_eq!(told(&level_receiver), [vec![0, 1, 2]]);

        // Also once our push phase is over: theirs may end later.
        aggregate.first_chunk_at = now.checked_sub(timing.push_phase);
        assert!(aggregate.first_chunk_at.is_some());
        assert!(aggregate.push_phase_over());
        aggregate.chunks[3] = aggregate.chunks[1].clone();
        announced(&mut aggregate, level, &[2, 3]);
        aggregate.announce(&peers, now);
        assert_eq!(told(&ahead_receiver), [vec![0, 1, 2, 3]]);
        assert_eq!(told(&level_receiver), [vec![0, 1, 2, 3]]);

        // Each of them is told once: there is nothing to tell until what we have changes.
        aggregate.announce(&peers, now);
        assert!(told(&ahead_receiver).is_empty());
        assert!(told(&level_receiver).is_empty());
    }

    #[test]
    fn without_a_push_phase_chunks_are_announced_to_the_peers_that_lack_them_only() {
        let timing = WAP;
        assert!(!timing.pushes_received_chunks());
        let mut aggregate = TestAggregate::default().held(&[0, 1]);
        aggregate.timing = timing;
        let mut peers = TopicPeers::new();
        let (ahead, ahead_receiver) = add_peer(&mut peers);
        let (behind, behind_receiver) = add_peer(&mut peers);
        announced(&mut aggregate, ahead, &[0, 1, 2, 3]);
        announced(&mut aggregate, behind, &[1, 2]);
        let now = Instant::now();
        let told = |receiver: &SentMessages| {
            sent(receiver)
                .into_iter()
                .map(|message| {
                    assert!(message.piece.is_none());
                    indices(&message.metadata.unwrap().have)
                })
                .collect::<Vec<_>>()
        };

        // No peer pushes the chunks it receives, so a peer has no use for what we have but to
        // request it. A peer that has every chunk we have has nothing to request from us, so
        // it is told nothing. A peer that lacks one of them is told.
        for first_chunk_at in [None, Some(now)] {
            // Whether we published the chunks or peers sent them to us.
            aggregate.first_chunk_at = first_chunk_at;
            aggregate.announce(&peers, now);
            assert!(told(&ahead_receiver).is_empty());
        }
        assert_eq!(told(&behind_receiver), [vec![0, 1]]);

        // A chunk that both have is news to neither.
        aggregate.chunks[2] = aggregate.chunks[1].clone();
        aggregate.announce(&peers, now);
        assert!(told(&ahead_receiver).is_empty());
        assert!(told(&behind_receiver).is_empty());

        // A chunk that one of them lacks is news to it, and it is told all we have.
        aggregate.chunks[3] = aggregate.chunks[1].clone();
        aggregate.announce(&peers, now);
        assert!(told(&ahead_receiver).is_empty());
        assert_eq!(told(&behind_receiver), [vec![0, 1, 2, 3]]);

        // So is a chunk that both lack, to both.
        aggregate.chunks[4] = aggregate.chunks[1].clone();
        aggregate.announce(&peers, now);
        assert_eq!(told(&ahead_receiver), [vec![0, 1, 2, 3, 4]]);
        assert_eq!(told(&behind_receiver), [vec![0, 1, 2, 3, 4]]);

        // A peer that tells us it got a chunk elsewhere is no longer told about it.
        aggregate.chunks[5] = aggregate.chunks[1].clone();
        announced(&mut aggregate, behind, &[5]);
        aggregate.announce(&peers, now);
        assert_eq!(told(&ahead_receiver), [vec![0, 1, 2, 3, 4, 5]]);
        assert!(told(&behind_receiver).is_empty());
    }

    #[test]
    fn announcements_are_made_at_intervals() {
        let mut aggregate = TestAggregate::default().held(&[0]);
        let mut peers = TopicPeers::new();
        let (_, receiver) = add_peer(&mut peers);
        let now = Instant::now();
        // The first round of announcements is made right away.
        assert!(aggregate.announcement_due(now));
        aggregate.announce(&peers, now);
        assert_eq!(sent(&receiver).len(), 1);

        // The next one waits for the interval to pass, so that the chunks that become valid in
        // the meantime are announced together.
        assert_eq!(aggregate.last_announced, Some(now));
        assert!(!aggregate.announcement_due(now + ANNOUNCE_INTERVAL - Duration::from_millis(1)));
        assert!(aggregate.announcement_due(now + ANNOUNCE_INTERVAL));

        // Also once we have every chunk: the rounds are never closer to each other.
        aggregate.complete = true;
        assert!(!aggregate.announcement_due(now + ANNOUNCE_INTERVAL - Duration::from_millis(1)));

        // A round that finds no peer to tell is none, so the next one need not wait for it.
        let later = now + ANNOUNCE_INTERVAL * 3;
        aggregate.announce(&peers, later);
        assert!(receiver.try_recv().is_none());
        assert_eq!(aggregate.last_announced, Some(now));
        assert!(aggregate.announcement_due(later));
    }

    #[test]
    fn our_metadata_needs_no_room_in_the_send_queue() {
        let mut aggregate = TestAggregate::default().held(&[0, 1]);
        let mut peers = TopicPeers::new();
        let (peer_id, _receiver) = add_peer(&mut peers);
        let (sender, receiver) = piece_channel(1);
        peers.get_mut(&peer_id).unwrap().sender = Some(sender);
        let now = Instant::now() + REQUEST_DELAY;
        // No chunk is requestable, so there is nothing else to wake up for.
        aggregate.request_missing_chunks(&mut peers, now);

        // The first chunk fills the send queue of the peer, so the next one can't be pushed.
        aggregate.push_chunk(0, &peers);
        aggregate.push_chunk(1, &peers);
        assert_eq!([pushes(&aggregate, 0), pushes(&aggregate, 1)], [1, 0]);

        // We get another chunk. Our metadata is not queued, so the peer is told nonetheless, and
        // there is nothing to try again later.
        aggregate.chunks[2] = aggregate.chunks[1].clone();
        aggregate.announce(&peers, now);
        assert_eq!(aggregate.next_wake(now), None);

        // The peer is told once: what we have by now replaces what we told it along with the
        // chunk, which waggle did not send yet.
        let messages = sent(&receiver);
        assert_eq!(messages.len(), 1);
        assert_eq!(messages[0].piece.as_ref().unwrap().chunk.index, 0);
        assert_eq!(
            indices(&messages[0].metadata.as_ref().unwrap().have),
            vec![0, 1, 2]
        );
    }

    #[test]
    fn unsent_requests_are_kept_by_the_metadata_that_replaces_them() {
        let mut aggregate = TestAggregate::default().held(&[0]);
        let mut peers = TopicPeers::new();
        let (peer_a, receiver_a) = add_peer(&mut peers);
        let (peer_b, receiver_b) = add_peer(&mut peers);
        announced(&mut aggregate, peer_a, &[3]);
        let timeout = aggregate.request_timeout();
        let mut now = aggregate.tracked_since + REQUEST_DELAY;
        // Returns what the one message that waggle sends to a peer tells it: what we have, and
        // what we request.
        let told = |receiver: &SentMessages| {
            let messages = sent(receiver);
            assert_eq!(messages.len(), 1);
            assert!(messages[0].piece.is_none());
            let metadata = messages[0].metadata.as_ref().unwrap();
            (indices(&metadata.have), indices(&metadata.request))
        };
        // Makes the chunk at `index` valid, and announces it.
        let get_chunk = |aggregate: &mut Aggregate<E>, peers: &TopicPeers, index: usize| {
            aggregate.chunks[index] = aggregate.chunks[0].clone();
            aggregate.announce(peers, Instant::now());
        };

        // We request a chunk, and get another one before waggle sent the request. What we have
        // by then replaces the request, and requests the chunk in its place.
        aggregate.request_missing_chunks(&mut peers, now);
        get_chunk(&mut aggregate, &peers, 1);
        assert_eq!(told(&receiver_a), (vec![0, 1], vec![3]));

        // Once the request was sent, it is not made again.
        get_chunk(&mut aggregate, &peers, 2);
        assert_eq!(told(&receiver_a), (vec![0, 1, 2], vec![]));

        // The request times out, and is made again. Before waggle sent it, it times out once
        // more, and the chunk is requested from another peer, which announced it meanwhile. The
        // first peer is then no longer asked for it.
        now += timeout;
        aggregate.request_missing_chunks(&mut peers, now);
        announced(&mut aggregate, peer_b, &[3]);
        sent(&receiver_b);
        now += timeout;
        aggregate.request_missing_chunks(&mut peers, now);
        assert_eq!(told(&receiver_b), (vec![0, 1, 2], vec![3]));
        get_chunk(&mut aggregate, &peers, 6);
        assert_eq!(told(&receiver_a), (vec![0, 1, 2, 6], vec![]));

        // It is asked again once the other peer left the request unanswered too. Before waggle
        // sent the request, we get the chunk, so it is not requested anymore.
        now += timeout;
        aggregate.request_missing_chunks(&mut peers, now);
        assert_eq!(
            indices(&Aggregate::requested_from(&aggregate.chunks, peer_a)),
            vec![3]
        );
        get_chunk(&mut aggregate, &peers, 3);
        assert_eq!(told(&receiver_a), (vec![0, 1, 2, 3, 6], vec![]));
    }

    #[test]
    fn what_waggle_is_yet_to_send_to_the_peers_that_are_told_nothing_is_brought_up_to_date() {
        let all_chunks = (0..E::total_proof_chunks()).collect::<Vec<_>>();
        // Returns what the one message that waggle sends to a peer tells it: what we have, and
        // what we request.
        let told = |receiver: &SentMessages| {
            let messages = sent(receiver);
            assert_eq!(messages.len(), 1);
            assert!(messages[0].piece.is_none());
            let metadata = messages[0].metadata.as_ref().unwrap();
            (indices(&metadata.have), indices(&metadata.request))
        };
        // Makes the chunk at `index` valid, as another peer sent it to us, and makes a round of
        // announcements.
        let get_chunk = |aggregate: &mut Aggregate<E>, peers: &TopicPeers, index: usize| {
            assert!(matches!(aggregate.chunks[index], Chunk::Unknown { .. }));
            aggregate.chunks[index] = aggregate.chunks[0].clone();
            aggregate.announcement_pending = true;
            aggregate.announce(peers, Instant::now());
        };

        for timing in TIMINGS {
            // A peer that has every chunk is told nothing, with either timing.
            let mut aggregate = TestAggregate::default().held(&[0]);
            aggregate.timing = timing;
            let mut peers = TopicPeers::new();
            let (complete, receiver) = add_peer(&mut peers);
            announced(&mut aggregate, complete, &all_chunks);
            let now = aggregate.tracked_since + timing.request_delay;
            let requested = |aggregate: &Aggregate<E>| {
                let requested = indices(&Aggregate::requested_from(&aggregate.chunks, complete));
                assert_eq!(requested.len(), MAX_REQUESTS_PER_PEER);
                requested[0]
            };

            // We request a chunk from it, and get the chunk from another peer before waggle
            // sent the request. The peer is not announced to, but the request is taken back:
            // what waggle is yet to send tells what we have by then, and requests nothing.
            aggregate.request_missing_chunks(&mut peers, now);
            let first = requested(&aggregate);
            get_chunk(&mut aggregate, &peers, first);
            let mut have = vec![0, first];
            have.sort();
            assert_eq!(told(&receiver), (have.clone(), vec![]));
            assert_eq!(aggregate.peers[&complete].announced, Some(aggregate.have()));
            // That is no round of announcements, so the next one need not wait for it.
            assert!(!aggregate.announcement_pending);
            assert_eq!(aggregate.last_announced, None);

            // We request another chunk from it, and get one that we did not request before
            // waggle sent the request. The request is kept, and goes with what we have by then.
            aggregate.request_missing_chunks(&mut peers, now);
            let second = requested(&aggregate);
            let other = (0..E::total_proof_chunks())
                .find(|index| !have.contains(index) && *index != second)
                .unwrap();
            get_chunk(&mut aggregate, &peers, other);
            have.push(other);
            have.sort();
            assert_eq!(told(&receiver), (have.clone(), vec![second]));

            // Once waggle sent it, there is nothing to bring up to date, and the peer is sent
            // nothing about the chunks we get.
            let another = (0..E::total_proof_chunks())
                .find(|index| !have.contains(index) && *index != second)
                .unwrap();
            get_chunk(&mut aggregate, &peers, another);
            assert!(receiver.try_recv().is_none());
            assert_eq!(aggregate.last_announced, None);
        }

        // Without a push phase, a peer that has every chunk we have is told nothing either.
        let mut aggregate = TestAggregate::default().held(&[0]);
        aggregate.timing = WAP;
        let mut peers = TopicPeers::new();
        let (level, receiver) = add_peer(&mut peers);
        announced(&mut aggregate, level, &[3]);
        let now = aggregate.tracked_since + WAP.request_delay;

        // The chunk we requested from it, and got from another peer before waggle sent the
        // request, is no news to it. The request is taken back all the same.
        aggregate.request_missing_chunks(&mut peers, now);
        assert_eq!(
            indices(&Aggregate::requested_from(&aggregate.chunks, level)),
            vec![3]
        );
        get_chunk(&mut aggregate, &peers, 3);
        assert_eq!(told(&receiver), (vec![0, 3], vec![]));
        assert_eq!(aggregate.last_announced, None);

        // With a push phase, such a peer is told by the round instead.
        let mut aggregate = TestAggregate::default().held(&[0]);
        aggregate.timing = WAGGLE;
        announced(&mut aggregate, level, &[3]);
        let now = aggregate.tracked_since + WAGGLE.request_delay;
        aggregate.request_missing_chunks(&mut peers, now);
        get_chunk(&mut aggregate, &peers, 3);
        assert_eq!(told(&receiver), (vec![0, 3], vec![]));
        assert!(aggregate.last_announced.is_some());
    }

    #[test]
    fn chunks_are_requested_from_the_peers_that_announced_them() {
        // Without a request delay, there is no time at which nothing is requested yet.
        if REQUEST_DELAY.is_zero() {
            return;
        }
        let mut aggregate = TestAggregate::default().held(&[0]);
        let mut peers = TopicPeers::new();
        let (announcer, announcer_receiver) = add_peer(&mut peers);
        let (_, other_receiver) = add_peer(&mut peers);
        announced(&mut aggregate, announcer, &[0, 3]);
        let now = aggregate.tracked_since + REQUEST_DELAY;

        // Nothing is requested while chunks are still being pushed to us.
        aggregate.request_missing_chunks(&mut peers, now - Duration::from_millis(1));
        assert!(announcer_receiver.try_recv().is_none());

        aggregate.request_missing_chunks(&mut peers, now);
        // The chunk we lack is requested from the peer that has it, with what we have.
        let messages = sent(&announcer_receiver);
        assert_eq!(messages.len(), 1);
        assert!(messages[0].piece.is_none());
        let metadata = messages[0].metadata.as_ref().unwrap();
        assert_eq!(indices(&metadata.have), vec![0]);
        assert_eq!(indices(&metadata.request), vec![3]);
        assert!(other_receiver.try_recv().is_none());

        // The request is outstanding until it times out.
        let timeout_at = now + aggregate.request_timeout();
        aggregate.request_missing_chunks(&mut peers, timeout_at - Duration::from_millis(1));
        assert!(announcer_receiver.try_recv().is_none());
        aggregate.request_missing_chunks(&mut peers, timeout_at);
        assert_eq!(requested_chunks(&announcer_receiver), vec![3]);
    }

    #[test]
    fn requests_are_spread_over_peers() {
        let mut aggregate = Aggregate::<E>::new(TestAggregate::default().id);
        let mut peers = TopicPeers::new();
        let (peer_a, receiver_a) = add_peer(&mut peers);
        let (peer_b, receiver_b) = add_peer(&mut peers);
        // More chunks than we may request from the peers.
        let chunks = (0..3 * MAX_REQUESTS_PER_PEER).collect::<Vec<_>>();
        announced(&mut aggregate, peer_a, &chunks);
        announced(&mut aggregate, peer_b, &chunks[..MAX_REQUESTS_PER_PEER]);
        let now = aggregate.tracked_since + REQUEST_DELAY;

        aggregate.request_missing_chunks(&mut peers, now);
        let requested_a = requested_chunks(&receiver_a);
        let requested_b = requested_chunks(&receiver_b);
        // Each peer is asked for as many chunks as allowed, and no chunk is requested twice. The
        // chunks that fewer peers have go first, so the peer that has every chunk is not asked
        // for the ones the other has too.
        assert_eq!(requested_a.len(), MAX_REQUESTS_PER_PEER);
        assert_eq!(requested_b.len(), MAX_REQUESTS_PER_PEER);
        assert!(requested_a.iter().all(|index| !requested_b.contains(index)));
        assert!(
            requested_b
                .iter()
                .all(|index| *index < MAX_REQUESTS_PER_PEER)
        );

        // No more is requested while these requests are outstanding.
        aggregate.request_missing_chunks(&mut peers, now + Duration::from_millis(1));
        assert!(receiver_a.try_recv().is_none());
        assert!(receiver_b.try_recv().is_none());
    }

    fn covering_duty() -> beacon_chain::WapDuty<E> {
        beacon_chain::WapDuty {
            input: TestAggregate::new(SLOT, 8, &[0, 2])
                .signed_header
                .message
                .aggregate
                .clone(),
            assignment: Hash256::ZERO,
            position: 1,
            validator: 8,
            trace: None,
            deadline: Duration::from_secs(2),
            claimed: Default::default(),
            stopped: Default::default(),
        }
    }

    #[test]
    fn covering_requires_a_verified_matching_superset_and_live_duty() {
        let peers = TopicPeers::new();
        let test = TestAggregate::default();
        let mut ag = test.held(&[0]);
        let mut duty = covering_duty();
        let remote = &test.signed_header.message.aggregate;
        assert!(duty.covered_by(remote, Hash256::ZERO));
        assert!(!duty.covered_by(remote, Hash256::repeat_byte(1)));
        duty.input.committee_bits.set(0, false).unwrap();
        duty.input.committee_bits.set(1, true).unwrap();
        assert!(!duty.covered_by(remote, Hash256::ZERO));
        duty.input.committee_bits = remote.committee_bits.clone();
        duty.input.data.slot = SLOT + 1;
        assert!(!duty.covered_by(remote, Hash256::ZERO));
        duty.input.data.slot = SLOT;
        duty.input.data.beacon_block_root = Hash256::ZERO;
        assert!(!duty.covered_by(remote, Hash256::ZERO));
        duty.input.data = remote.data.clone();
        duty.input.aggregation_bits.set(3, true).unwrap();
        assert!(!duty.covered_by(remote, Hash256::ZERO));
        duty.input.aggregation_bits = ssz::ProgressiveBitList::with_capacity(1);
        duty.input.aggregation_bits.set(0, true).unwrap();
        assert!(!duty.covered_by(remote, Hash256::ZERO));
        let duty = Arc::new(covering_duty());
        let duties = [Arc::downgrade(&duty)];
        ag.covering_strategy = Some(wap::Strategy::Hedged8Window150);
        assert!(!ag.consider_cover(&peers, &duties, Some(Duration::ZERO), |_| false));
        ag.cover = Some(Cover::Verified(Hash256::ZERO));
        assert!(!ag.consider_cover(&peers, &duties, Some(duty.deadline), |_| false));
        assert!(!ag.consider_cover(&peers, &duties, None, |_| false));
        // A job can finish while a snapshot still contains its weak reference.
        // Never let a stopped duty claim the only acceleration opportunity.
        let stopped = Arc::new(covering_duty());
        stopped.stopped.set(wap::End::Cancelled).unwrap();
        assert!(!ag.consider_cover(
            &peers,
            &[Arc::downgrade(&stopped)],
            Some(Duration::ZERO),
            |_| false
        ));
        assert!(matches!(ag.cover, Some(Cover::Verified(_))));
        let mut stale = test.held(&[0]);
        stale.covering_strategy = ag.covering_strategy;
        stale.cover = Some(Cover::Verified(Hash256::ZERO));
        assert!(!stale.consider_cover(&peers, &duties, Some(Duration::ZERO), |_| true));
        assert!(matches!(stale.cover, Some(Cover::Ended)));
        assert!(ag.consider_cover(&peers, &duties, Some(Duration::ZERO), |_| false));
        drop(duty);
        ag.expire_cover(Instant::now(), &peers);
        assert!(matches!(ag.cover, Some(Cover::Ended)));
        assert!(!ag.parallel_pass(&peers));
    }

    #[test]
    fn covering_arms_bind_the_same_first_duty_and_never_retarget() {
        for strategy in wap::Strategy::ALL {
            let peer_set = TopicPeers::new();
            let earliest = Arc::new(covering_duty());
            let mut other = covering_duty();
            other.validator = 9;
            other.position = 2;
            let other = Arc::new(other);
            let mut later = covering_duty();
            later.validator = 10;
            later.position = 0;
            later.deadline += Duration::from_secs(1);
            let later = Arc::new(later);
            let mut ag = TestAggregate::default().held(&[0]);
            ag.covering_strategy = Some(strategy);
            ag.cover = Some(Cover::Verified(Hash256::ZERO));
            let duties = [
                Arc::downgrade(&later),
                Arc::downgrade(&other),
                Arc::downgrade(&earliest),
            ];
            ag.consider_cover(&peer_set, &duties, Some(Duration::ZERO), |_| false);
            let Some(Cover::Eligible { duty, .. }) = &ag.cover else {
                panic!("expected the tie to resolve to a pending duty");
            };
            assert!(duty.ptr_eq(&Arc::downgrade(&earliest)));
            drop(earliest);
            assert!(!ag.consider_cover(&peer_set, &duties, Some(Duration::ZERO), |_| { false }));
            assert!(matches!(ag.cover, Some(Cover::Ended)));
        }
    }

    #[test]
    fn covering_parallel_reuses_native_credits_and_bounds_the_number_of_candidates() {
        for arm in wap::Strategy::ALL {
            let test = TestAggregate::default();
            let mut ag = test.held(&[0]);
            ag.timing = WAP;
            ag.covering_strategy = Some(arm);
            let mut peers = TopicPeers::new();
            let (peer, receiver) = add_peer(&mut peers);
            announced(&mut ag, peer, &(1..=20).collect::<Vec<_>>());
            let now = ag.tracked_since;
            ag.cover = Some(Cover::Verified(Hash256::ZERO));
            // Header before preparation. A native admission is already outstanding.
            assert!(!ag.consider_cover(&peers, &[], Some(Duration::ZERO), |_| false));
            ag.request_missing_chunks(&mut peers, now);
            let first = requested_chunks(&receiver);
            assert_eq!(first.len(), 1);
            let duty = Arc::new(covering_duty());
            let duties = [Arc::downgrade(&duty)];
            assert!(ag.consider_cover(&peers, &duties, Some(Duration::ZERO), |_| false));
            assert!(ag.cover_deadline().is_some());
            ag.request_missing_chunks(&mut peers, now);
            let next = requested_chunks(&receiver);
            assert_eq!(next.len(), arm.limit() - 1);
            assert!(!next.contains(&first[0]));
            ag.request_missing_chunks(&mut peers, now);
            assert!(receiver.try_recv().is_none());
            // Other matching trackers stay eligible for diagnostics but do not
            // multiply the extra credits available for this one duty.
            let mut second = TestAggregate::new(SLOT, 9, &[0, 2]).held(&[0]);
            second.covering_strategy = Some(arm);
            second.cover = Some(Cover::Verified(Hash256::ZERO));
            assert!(!second.consider_cover(&peers, &duties, Some(Duration::ZERO), |_| false));
            assert!(second.cover_deadline().is_some());
            assert!(!second.parallel_pass(&peers));
            let timeout = ag.request_timeout();
            ag.request_missing_chunks(&mut peers, now + timeout);
            assert_eq!(requested_chunks(&receiver).len(), arm.limit());
            ag.expire_cover(ag.cover_deadline().unwrap(), &peers);
            ag.request_missing_chunks(&mut peers, now + timeout + timeout);
            assert_eq!(requested_chunks(&receiver).len(), 1);
        }
    }

    #[test]
    fn covering_retries_retire_unsent_bits_before_reusing_credit() {
        for strategy in wap::Strategy::ALL {
            let cap = strategy.limit();
            let first = (1..=cap).collect::<Vec<_>>();
            let second = (cap + 1..=2 * cap).collect::<Vec<_>>();
            let test = TestAggregate::default();
            let mut ag = test.held(&[0]);
            ag.timing = WAP;
            ag.covering_strategy = Some(strategy);
            ag.cover = Some(Cover::Verified(Hash256::ZERO));
            let duty = Arc::new(covering_duty());
            let mut peers = TopicPeers::new();
            let (a, a_rx) = add_peer(&mut peers);
            let (b, b_rx) = add_peer(&mut peers);
            announced(&mut ag, a, &first);
            ag.consider_cover(
                &peers,
                &[Arc::downgrade(&duty)],
                Some(Duration::ZERO),
                |_| false,
            );
            let mut now = ag.tracked_since;
            ag.request_missing_chunks(&mut peers, now);
            assert_eq!(indices(&Aggregate::requested_from(&ag.chunks, a)), first);
            // Leave A's first request queued for every arm. Reassigning those
            // indices to B must not resurrect the old request.
            announced(&mut ag, a, &(1..=2 * cap).collect::<Vec<_>>());
            announced(&mut ag, b, &first);
            now += ag.request_timeout();
            ag.request_missing_chunks(&mut peers, now);
            assert_eq!(requested_chunks(&a_rx), second);
            assert_eq!(requested_chunks(&b_rx), first);
            // After cutoff live requests stay in flight until expiry. Reuse just
            // one credit even if neither metadata frame has been written.
            now += ag.request_timeout();
            ag.request_missing_chunks(&mut peers, now);
            ag.expire_cover(ag.cover_deadline().unwrap(), &peers);
            now += ag.request_timeout();
            ag.request_missing_chunks(&mut peers, now);
            assert_eq!(requested_chunks(&a_rx).len(), 1);
            assert_eq!(requested_chunks(&b_rx).len(), 1);
        }
    }

    fn select_cover(
        ag: &mut Aggregate<E>,
        peers: &TopicPeers,
        arm: wap::Strategy,
    ) -> Arc<beacon_chain::WapDuty<E>> {
        ag.timing = WAP;
        ag.covering_strategy = Some(arm);
        ag.cover = Some(Cover::Verified(Hash256::ZERO));
        let duty = Arc::new(covering_duty());
        assert!(ag.consider_cover(
            peers,
            &[Arc::downgrade(&duty)],
            Some(Duration::from_millis(1800)),
            |_| false
        ));
        duty
    }

    // The test receiver drains frames without the production writer callback.
    // Use the actual frame's operational stamp, with no telemetry configured.
    fn primary_observer(ag: &Aggregate<E>, index: usize) -> WapFlush {
        WapFlush::Request {
            frame: None,
            write: Some(ag.hedges.as_ref().unwrap().stamp(index)),
        }
    }

    fn flushed() -> FlushOutcome {
        let now = Instant::now().into_std();
        FlushOutcome::Flushed {
            poll_started: now,
            flushed_at: now,
        }
    }

    #[tokio::test(start_paused = true)]
    async fn covering_hedge_wakes_follow_the_publication_deadline_without_advancing_other_trackers()
    {
        for (arm, window_ms) in [
            (wap::Strategy::Hedged8Window150, 150),
            (wap::Strategy::Hedged8Window250, 250),
            (wap::Strategy::Hedged16Window250, 250),
            (wap::Strategy::Hedged16Window250Budget64, 250),
        ] {
            let mut rig = Rig::with_timing(WAP);
            let (_duties_tx, duties) = tokio::sync::watch::channel(Arc::default());
            rig.service.experiment = Some(Experiment { duties });
            // Schedule the normal cleanup before measuring hedge-only wakes.
            rig.service.on_wake();
            let proof = TestAggregate::default();
            let ordinary = TestAggregate::new(SLOT, AGGREGATOR + 1, &[0]);
            rig.hold(&proof, &[0]);
            rig.hold(&ordinary, &[0]);
            let (a, a_rx) = rig.add_peer();
            let (b, b_rx) = rig.add_peer();
            let (other_peer, other_rx) = rig.add_peer();
            let duty = Arc::new(covering_duty());
            let now = Instant::now();
            let lead = Duration::from_millis(350);
            let peers = &mut rig.service.peers;
            let ag = rig.service.aggregates.get_mut(&ordinary.id).unwrap();
            ag.timing = WAP;
            announced(ag, other_peer, &[1, 2]);
            ag.request_missing_chunks(peers, now);
            assert_eq!(requested_chunks(&other_rx).len(), MAX_REQUESTS_PER_PEER);

            let ag = rig.service.aggregates.get_mut(&proof.id).unwrap();
            ag.timing = WAP;
            ag.covering_strategy = Some(arm);
            ag.cover = Some(Cover::Verified(Hash256::ZERO));
            assert!(ag.consider_cover(
                peers,
                &[Arc::downgrade(&duty)],
                Some(duty.deadline - lead),
                |_| false,
            ));
            let deadline = now + lead;
            let opening = deadline - Duration::from_millis(window_ms);
            assert_eq!(ag.cover_deadline(), Some(deadline));
            assert_eq!(ag.next_hedge_at(), Some(opening));

            announced(ag, a, &[1, 2, 3]);
            ag.request_missing_chunks(peers, now);
            assert_eq!(requested_chunks(&a_rx), [1, 2, 3]);
            primary_observer(ag, 1).poll_finished(flushed());
            announced(ag, b, &[1]);

            let tick = Duration::from_nanos(1);
            tokio::time::advance(opening - now - tick).await;
            assert_eq!(rig.service.next_wake(Instant::now()), opening);
            assert!(b_rx.try_recv().is_none());
            tokio::time::advance(tick).await;
            rig.service.on_wake();
            assert_eq!(requested_chunks(&b_rx), [1]);
            let ag = rig.aggregate(proof.id);
            assert!(
                matches!(&ag.chunks[1], Chunk::Unknown{requested:Some((peer, at))} if *peer == a && *at == now)
            );
            assert_eq!(ag.next_request_at(), Some(now + ag.request_timeout()));
            assert_eq!(rig.aggregate(ordinary.id).last_request_check, Some(now));

            // The service can handle a due recheck late while busy with peer events.
            tokio::time::advance(deadline - opening - tick).await;
            announced(rig.aggregate(proof.id), b, &[2]);
            assert!(rig.service.next_wake(Instant::now()) <= Instant::now());
            rig.service.on_wake();
            assert_eq!(requested_chunks(&b_rx), [2]);
            assert_eq!(rig.service.next_wake(Instant::now()), deadline);
            tokio::time::advance(tick).await;
            announced(rig.aggregate(proof.id), b, &[3]);
            rig.service.on_wake();
            assert!(b_rx.try_recv().is_none());
            let ag = rig.aggregate(proof.id);
            assert!(ag.hedges.is_none());
            assert!(matches!(ag.cover, Some(Cover::Ended)));
            assert_eq!(rig.aggregate(ordinary.id).last_request_check, Some(now));
            assert!(other_rx.try_recv().is_none());
        }
    }

    #[tokio::test(start_paused = true)]
    async fn covering_late_selection_can_hedge_an_already_written_primary() {
        let mut peers = TopicPeers::new();
        let (a, a_rx) = add_peer(&mut peers);
        let (b, b_rx) = add_peer(&mut peers);
        let mut ag = TestAggregate::default().held(&[0]);
        let arm = wap::Strategy::Hedged8Window250;
        ag.timing = WAP;
        ag.covering_strategy = Some(arm);
        announced(&mut ag, a, &[1]);
        let now = Instant::now();
        ag.request_missing_chunks(&mut peers, now);
        assert_eq!(requested_chunks(&a_rx), [1]);
        primary_observer(&ag, 1).poll_finished(flushed());
        announced(&mut ag, b, &[1]);
        ag.request_hedges(&peers, now);
        assert!(b_rx.try_recv().is_none());
        assert!(ag.next_hedge_at().is_none());

        // Only 200 ms remain when the matching duty appears.
        let _duty = select_cover(&mut ag, &peers, arm);
        assert_eq!(ag.next_hedge_at(), Some(now));
        announced(&mut ag, a, &[2]);
        ag.request_missing_chunks(&mut peers, now);
        assert_eq!(requested_chunks(&a_rx), [2]);
        ag.request_hedges(&peers, now);
        assert_eq!(requested_chunks(&b_rx), [1]);
    }

    #[tokio::test(start_paused = true)]
    async fn covering_hedges_oldest_writes_once_under_each_arms_lifetime_budget_and_peer_cap() {
        for (arm, budget) in [
            (wap::Strategy::Hedged8Window150, 32),
            (wap::Strategy::Hedged8Window250, 32),
            (wap::Strategy::Hedged16Window250, 32),
            (wap::Strategy::Hedged16Window250Budget64, 64),
        ] {
            let cap = arm.limit();
            let mut peers = TopicPeers::new();
            // Keep all 64 pieces missing to exercise D's full budget.
            let mut ag = TestAggregate::default().held(&[]);
            let _duty = select_cover(&mut ag, &peers, arm);
            let mut starts = (0..wap::PIECES).step_by(cap).collect::<Vec<_>>();
            // Flush the second batch before the first to distinguish age from index order.
            starts.swap(0, 1);
            let primaries = add_peers(&mut peers, starts.len());
            for (&start, (primary, rx)) in starts.iter().zip(&primaries) {
                let batch = (start..start + cap).collect::<Vec<_>>();
                announced(&mut ag, *primary, &batch);
                ag.request_missing_chunks(&mut peers, Instant::now());
                assert_eq!(requested_chunks(rx), batch);
                primary_observer(&ag, start).poll_finished(flushed());
                tokio::time::advance(Duration::from_millis(1)).await;
            }
            let (alternate, rx) = add_peer(&mut peers);
            announced(&mut ag, alternate, &(0..wap::PIECES).collect::<Vec<_>>());
            let wait = ag
                .next_hedge_at()
                .unwrap()
                .saturating_duration_since(Instant::now());
            tokio::time::advance(wait).await;
            ag.closing.insert(alternate);
            ag.request_hedges(&peers, Instant::now());
            assert!(rx.try_recv().is_none());
            ag.closing.remove(&alternate);

            let recheck = Duration::from_millis(10);
            for (batch, start) in starts.into_iter().take(budget / cap).enumerate() {
                tokio::time::advance(recheck).await;
                ag.request_hedges(&peers, Instant::now());
                assert_eq!(
                    requested_chunks(&rx),
                    (start..start + cap).collect::<Vec<_>>()
                );
                if batch == 0 {
                    // The alternate provider is at its cap until its credits retire.
                    tokio::time::advance(recheck).await;
                    ag.request_hedges(&peers, Instant::now());
                    assert!(rx.try_recv().is_none());
                }
                // Releasing provider credit allows the next batch of distinct pieces.
                ag.cancel_hedges(&peers, |_, _| true);
            }
            assert!(ag.next_hedge_at().is_none());
            tokio::time::advance(recheck).await;
            ag.request_hedges(&peers, Instant::now());
            assert!(rx.try_recv().is_none());
            assert!(ag.accelerating());
        }
    }

    #[tokio::test(start_paused = true)]
    async fn covering_only_hedges_written_pieces_to_spare_advertised_credit() {
        for arm in wap::Strategy::ALL {
            let mut peers = TopicPeers::new();
            let (a, a_rx) = add_peer(&mut peers);
            let (b, b_rx) = add_peer(&mut peers);
            let (c, c_rx) = add_peer(&mut peers);
            let mut ag = TestAggregate::default().held(&[0]);
            let _duty = select_cover(&mut ag, &peers, arm);
            announced(&mut ag, a, &[1, 2, 3]);
            ag.request_missing_chunks(&mut peers, Instant::now());
            assert_eq!(requested_chunks(&a_rx), [1, 2, 3]);
            let mut observer = primary_observer(&ag, 1);
            observer.poll_finished(FlushOutcome::Pending);
            let last_primary = arm.limit() + 2;
            announced(&mut ag, b, &(2..=last_primary).collect::<Vec<_>>());
            let wait = ag
                .next_hedge_at()
                .unwrap()
                .saturating_duration_since(Instant::now());
            tokio::time::advance(wait).await;
            ag.request_missing_chunks(&mut peers, Instant::now());
            ag.request_hedges(&peers, Instant::now());
            assert_eq!(
                requested_chunks(&b_rx),
                (4..=last_primary).collect::<Vec<_>>()
            );
            assert!(ag.next_hedge_at().unwrap() > Instant::now());
            observer.poll_finished(flushed());
            ag.closing.insert(b);
            tokio::time::advance(Duration::from_millis(10)).await;
            ag.request_hedges(&peers, Instant::now());
            assert_eq!(ag.hedges.as_ref().unwrap().pending_mask(b), 0);
            ag.closing.remove(&b);
            tokio::time::advance(Duration::from_millis(10)).await;
            ag.request_hedges(&peers, Instant::now());
            assert_eq!(requested_chunks(&b_rx), [2]);
            assert!(c_rx.try_recv().is_none());
            ag.cancel_hedges(&peers, |_, _| true);
            announced(&mut ag, c, &[2]);
            tokio::time::advance(Duration::from_millis(10)).await;
            ag.request_hedges(&peers, Instant::now());
            assert_eq!(requested_chunks(&b_rx), [3]);
            assert!(c_rx.try_recv().is_none());
            assert!(a_rx.try_recv().is_none());
        }
    }

    #[tokio::test(start_paused = true)]
    async fn covering_expired_retry_preference_does_not_occupy_an_alternate_credit() {
        let mut peers = TopicPeers::new();
        let (a, a_rx) = add_peer(&mut peers);
        let (b, b_rx) = add_peer(&mut peers);
        let mut ag = TestAggregate::default().held(&[0]);
        let _duty = select_cover(&mut ag, &peers, wap::Strategy::Hedged16Window250);
        announced(&mut ag, a, &[1]);
        announced(&mut ag, b, &(2..=16).collect::<Vec<_>>());
        ag.request_missing_chunks(&mut peers, Instant::now());
        assert_eq!(requested_chunks(&a_rx), [1]);
        assert_eq!(requested_chunks(&b_rx), (2..=16).collect::<Vec<_>>());
        primary_observer(&ag, 1).poll_finished(flushed());
        // Native state still remembers a request on B's previous connection.
        // B currently advertises no copy of piece 17, but can serve piece 1.
        ag.chunks[17] = Chunk::Unknown {
            requested: Some((b, Instant::now() - ag.request_timeout())),
        };
        announced(&mut ag, b, &[1]);
        tokio::time::advance(Duration::from_millis(50)).await;
        ag.request_missing_chunks(&mut peers, Instant::now());
        ag.request_hedges(&peers, Instant::now());
        assert_eq!(requested_chunks(&b_rx), [1]);
    }

    #[tokio::test(start_paused = true)]
    async fn covering_late_preparation_does_not_inherit_a_stale_queued_primary() {
        for arm in wap::Strategy::ALL {
            for ban in [false, true] {
                let mut rig = Rig::with_timing(WAP);
                let test = TestAggregate::default();
                rig.hold(&test, &[0]);
                let (a, a_rx) = rig.add_peer();
                let (b, b_rx) = rig.add_peer();
                let ag = rig.service.aggregates.get_mut(&test.id).unwrap();
                ag.covering_strategy = Some(arm);
                ag.cover = Some(Cover::Verified(Hash256::ZERO));
                announced(ag, a, &[1]);
                ag.request_missing_chunks(&mut rig.service.peers, Instant::now());
                assert_eq!(indices(&Aggregate::requested_from(&ag.chunks, a)), [1]);
                // A's frame is still queued when the scheduler switches
                // provider. Preparation happens after that native retry.
                announced(ag, b, &[1]);
                if ban {
                    rig.service.penalize_peer(
                        a,
                        Some(test.id),
                        PeerAction::MidToleranceError,
                        "invalid",
                    );
                } else {
                    tokio::time::advance(ag.request_timeout()).await;
                }
                let ag = rig.service.aggregates.get_mut(&test.id).unwrap();
                ag.request_missing_chunks(&mut rig.service.peers, Instant::now());
                assert_eq!(indices(&Aggregate::requested_from(&ag.chunks, b)), [1]);
                let _duty = select_cover(ag, &rig.service.peers, arm);
                ag.request_missing_chunks(&mut rig.service.peers, Instant::now());
                assert_eq!(requested_chunks(&b_rx), [1]);
                assert!(requested_chunks(&a_rx).is_empty(), "{arm:?}, ban={ban}");
            }
        }
    }

    #[tokio::test(start_paused = true)]
    async fn covering_late_write_from_a_timed_out_primary_cannot_trigger_a_hedge() {
        let mut peers = TopicPeers::new();
        let (a, a_rx) = add_peer(&mut peers);
        let (b, b_rx) = add_peer(&mut peers);
        let mut ag = TestAggregate::default().held(&[0]);
        ag.timing = WAP;
        ag.covering_strategy = Some(wap::Strategy::Hedged16Window250);
        announced(&mut ag, a, &[1]);
        ag.request_missing_chunks(&mut peers, Instant::now());
        assert_eq!(requested_chunks(&a_rx), [1]);
        let mut stale = primary_observer(&ag, 1);
        assert!(ag.next_hedge_at().is_none());
        tokio::time::advance(ag.request_timeout()).await;
        announced(&mut ag, b, &[1]);
        let _duty = select_cover(&mut ag, &peers, wap::Strategy::Hedged16Window250);
        ag.request_missing_chunks(&mut peers, Instant::now());
        assert_eq!(requested_chunks(&b_rx), [1]);
        stale.poll_finished(flushed());
        tokio::time::advance(Duration::from_millis(50)).await;
        ag.request_hedges(&peers, Instant::now());
        assert!(a_rx.try_recv().is_none());
        primary_observer(&ag, 1).poll_finished(flushed());
        tokio::time::advance(Duration::from_millis(10)).await;
        ag.request_hedges(&peers, Instant::now());
        assert_eq!(requested_chunks(&a_rx), [1]);
    }

    #[tokio::test(start_paused = true)]
    async fn covering_queued_alternate_expires_with_the_primary_without_resetting_timeout() {
        let mut peers = TopicPeers::new();
        let (a, a_rx) = add_peer(&mut peers);
        let (b, b_rx) = add_peer(&mut peers);
        let mut ag = TestAggregate::default().held(&[0]);
        ag.timing = WAP;
        ag.covering_strategy = Some(wap::Strategy::Hedged16Window250);
        announced(&mut ag, a, &[1]);
        ag.request_missing_chunks(&mut peers, Instant::now());
        assert_eq!(requested_chunks(&a_rx), [1]);
        primary_observer(&ag, 1).poll_finished(flushed());
        tokio::time::advance(ag.request_timeout() - Duration::from_millis(60)).await;
        let _duty = select_cover(&mut ag, &peers, wap::Strategy::Hedged16Window250);
        announced(&mut ag, b, &[1]);
        ag.request_missing_chunks(&mut peers, Instant::now());
        tokio::time::advance(Duration::from_millis(50)).await;
        ag.request_hedges(&peers, Instant::now());
        assert_eq!(ag.hedges.as_ref().unwrap().pending_mask(b), 2);
        // B's hedge wasn't sent. At the original expiry the ordinary retry
        // may request this piece from B, consuming just one primary credit.
        tokio::time::advance(Duration::from_millis(10)).await;
        ag.request_missing_chunks(&mut peers, Instant::now());
        assert_eq!(ag.hedges.as_ref().unwrap().pending_mask(b), 0);
        assert_eq!(requested_chunks(&b_rx), [1]);
        assert_eq!(peers[&a].unanswered_requests, 1);
        assert_eq!(peers[&b].unanswered_requests, 0);
        assert_eq!(
            ag.next_request_at(),
            Some(Instant::now() + ag.request_timeout())
        );
    }

    #[tokio::test(start_paused = true)]
    async fn covering_queued_hedges_retire_on_deadline_revocation_and_disconnect() {
        for stop in 0..3 {
            let test = TestAggregate::default();
            let mut rig = Rig::with_timing(WAP);
            rig.service.experiment = Some(Experiment {
                duties: tokio::sync::watch::channel(Arc::default()).1,
            });
            rig.hold(&test, &[0]);
            let (a, a_rx) = rig.add_peer();
            let (b, b_rx) = rig.add_peer();
            let ag = rig.service.aggregates.get_mut(&test.id).unwrap();
            let peers = &mut rig.service.peers;
            let duty = select_cover(ag, peers, wap::Strategy::Hedged16Window250);
            announced(ag, a, &[1, 2]);
            ag.request_missing_chunks(peers, Instant::now());
            assert_eq!(requested_chunks(&a_rx), [1, 2]);
            primary_observer(ag, 1).poll_finished(flushed());
            announced(ag, b, &[1, 2, 3]);
            tokio::time::advance(Duration::from_millis(50)).await;
            rig.service.on_wake();
            let ag = rig.aggregate(test.id);
            assert_eq!(ag.hedges.as_ref().unwrap().pending_mask(b), 6);
            assert!(ag.next_hedge_at().unwrap() > Instant::now());
            match stop {
                0 => {
                    tokio::time::advance(Duration::from_millis(150)).await;
                    rig.service.on_wake();
                }
                1 => {
                    duty.stopped.set(wap::End::Ineligible).unwrap();
                    rig.service.refresh_covering_duties();
                }
                _ => {
                    let connection_id = rig.service.peers.get(&b).unwrap().connection_id;
                    rig.service.handle_waggle_event(TopicEvent::Closed {
                        peer_id: b,
                        connection_id,
                    });
                }
            }
            let ag = rig.aggregate(test.id);
            if stop == 2 {
                assert_eq!(ag.hedges.as_ref().unwrap().pending_mask(b), 0);
            } else {
                assert!(ag.hedges.is_none());
            }
            assert_eq!(requested_chunks(&b_rx), [3]);
        }
    }

    #[tokio::test(start_paused = true)]
    async fn covering_cutoff_releases_credits_for_newly_announced_ordinary_pieces() {
        let test = TestAggregate::default();
        let mut rig = Rig::with_timing(WAP);
        rig.service.experiment = Some(Experiment {
            duties: tokio::sync::watch::channel(Arc::default()).1,
        });
        rig.hold(&test, &[0]);
        let (a, a_rx) = rig.add_peer();
        let (b, b_rx) = rig.add_peer();
        let ag = rig.service.aggregates.get_mut(&test.id).unwrap();
        let peers = &mut rig.service.peers;
        let _duty = select_cover(ag, peers, wap::Strategy::Hedged16Window250);
        let pieces = (1..=16).collect::<Vec<_>>();
        announced(ag, a, &pieces);
        ag.request_missing_chunks(peers, Instant::now());
        assert_eq!(requested_chunks(&a_rx), pieces);
        primary_observer(ag, 1).poll_finished(flushed());
        announced(ag, b, &pieces);
        tokio::time::advance(Duration::from_millis(50)).await;
        rig.service.on_wake();
        assert_eq!(requested_chunks(&b_rx), pieces);
        let ag = rig.service.aggregates.get_mut(&test.id).unwrap();
        announced(ag, b, &[17]);
        ag.request_missing_chunks(&mut rig.service.peers, Instant::now());
        assert!(b_rx.try_recv().is_none());
        tokio::time::advance(Duration::from_millis(150)).await;
        rig.service.on_wake();
        rig.service.request_and_announce();
        assert_eq!(requested_chunks(&b_rx), [17]);
    }

    #[tokio::test(start_paused = true)]
    async fn covering_first_valid_copy_wins_and_cancels_any_unsent_alternate() {
        for alternate_wins in [true, false] {
            let test = TestAggregate::default();
            let mut rig = Rig::with_timing(WAP);
            rig.hold(&test, &[0]);
            let (a, a_rx) = rig.add_peer();
            let (b, b_rx) = rig.add_peer();
            let ag = rig.service.aggregates.get_mut(&test.id).unwrap();
            let peers = &mut rig.service.peers;
            let _duty = select_cover(ag, peers, wap::Strategy::Hedged16Window250);
            announced(ag, a, &[1]);
            ag.request_missing_chunks(peers, Instant::now());
            assert_eq!(requested_chunks(&a_rx), [1]);
            primary_observer(ag, 1).poll_finished(flushed());
            announced(ag, b, &[1]);
            tokio::time::advance(Duration::from_millis(50)).await;
            ag.request_hedges(peers, Instant::now());
            let (winner, loser) = if alternate_wins {
                assert_eq!(requested_chunks(&b_rx), [1]);
                (b, a)
            } else {
                (a, b)
            };
            peers.get_mut(&loser).unwrap().unanswered_requests = 1;
            rig.service
                .accept_chunk(winner, test.id, test.chunks[1].clone());
            assert!(rig.holds_chunk(test.id, 1));
            assert_eq!(
                rig.aggregate(test.id)
                    .hedges
                    .as_ref()
                    .unwrap()
                    .pending_mask(b),
                0
            );
            if !alternate_wins {
                assert!(requested_chunks(&b_rx).is_empty());
            }
            rig.service
                .accept_chunk(loser, test.id, test.chunks[1].clone());
            assert_eq!(
                rig.service.peers.get(&loser).unwrap().unanswered_requests,
                1
            );
        }
    }

    #[tokio::test(start_paused = true)]
    async fn covering_rechecks_cutoff_and_revocation_at_metadata_admission() {
        for cutoff in [false, true] {
            let test = TestAggregate::default();
            let mut ag = test.held(&[0]);
            ag.timing = WAP;
            ag.covering_strategy = Some(wap::Strategy::Hedged8Window150);
            ag.cover = Some(Cover::Verified(Hash256::ZERO));
            let mut peers = TopicPeers::new();
            let (peer, receiver) = add_peer(&mut peers);
            announced(&mut ag, peer, &[1]);
            ag.request_missing_chunks(&mut peers, ag.tracked_since);
            let duty = Arc::new(covering_duty());
            ag.consider_cover(
                &peers,
                &[Arc::downgrade(&duty)],
                Some(Duration::ZERO),
                |_| false,
            );
            assert!(ag.parallel_pass(&peers));
            // Simulate a duty ending between selection and metadata admission.
            if cutoff {
                tokio::time::advance(duty.deadline).await;
            } else {
                duty.stopped.set(wap::End::Ineligible).unwrap();
            }
            let sender = peers.get(&peer).unwrap().sender().unwrap();
            let request = metadata(&[], &[2, 3]).request;
            assert!(
                ag.update_metadata(
                    peer,
                    sender,
                    &ag.have(),
                    Some(Reservation {
                        pieces: &request,
                        peers: &peers,
                        providers: None,
                        hedge: false
                    }),
                    "request"
                )
                .is_none()
            );
            assert!(!ag.accelerating());
            assert_eq!(requested_chunks(&receiver), vec![1]);
        }
    }

    #[tokio::test(start_paused = true)]
    async fn covering_banned_peer_loses_pending_bitmap_before_reassignment() {
        let mut rig = Rig::with_timing(WAP);
        let test = TestAggregate::default();
        rig.hold(&test, &[0]);
        let (a, a_rx) = rig.add_peer();
        let (b, b_rx) = rig.add_peer();
        let duty = Arc::new(covering_duty());
        let peers = &mut rig.service.peers;
        let ag = rig.service.aggregates.get_mut(&test.id).unwrap();
        ag.covering_strategy = Some(wap::Strategy::Hedged8Window150);
        ag.cover = Some(Cover::Verified(Hash256::ZERO));
        announced(ag, a, &[1, 2, 3, 4]);
        ag.consider_cover(
            peers,
            &[Arc::downgrade(&duty)],
            Some(Duration::ZERO),
            |_| false,
        );
        ag.request_missing_chunks(peers, ag.tracked_since);
        assert_eq!(
            indices(&Aggregate::requested_from(&ag.chunks, a)),
            [1, 2, 3, 4]
        );
        announced(ag, b, &[1, 2, 3, 4]);
        rig.service
            .penalize_peer(a, Some(test.id), PeerAction::MidToleranceError, "invalid");
        rig.service.request_and_announce();
        assert_eq!(requested_chunks(&b_rx), [1, 2, 3, 4]);
        assert!(requested_chunks(&a_rx).is_empty());
    }

    #[tokio::test(start_paused = true)]
    async fn covering_nodes_agree_across_epoch_rollover_without_telemetry_or_cli() {
        // Vote 63 uses A (150 ms). A tracker opened in slot 64 would get B
        // (250 ms) if it used the local arrival slot instead of the vote slot.
        let test = TestAggregate::new(Slot::new(63), AGGREGATOR, &[0, 1, 2]);
        for (arrival, enabled) in [(63, true), (64, true), (64, false)] {
            let mut rig = Rig::with_timing(WAP);
            if enabled {
                rig.service.experiment = Some(Experiment {
                    duties: tokio::sync::watch::channel(Arc::default()).1,
                });
            }
            let (peer, _rx) = rig.add_peer();
            let expected = enabled.then_some(wap::Strategy::Hedged8Window150);
            for slot in [arrival, 65] {
                rig.clean_up_in_slot(Slot::new(slot));
                rig.receive(peer, test.id, Some(metadata(&[1, 2], &[])), None);
                rig.service.request_and_announce();
                assert_eq!(rig.aggregate(test.id).covering_strategy, expected);
                assert!(!rig.aggregate(test.id).accelerating());
            }
        }
    }

    #[tokio::test]
    async fn covering_late_preparation_wakes_requests_without_suppressing_a_proof() {
        let mut rig = Rig::with_timing(WAP);
        let (tx, duties) = tokio::sync::watch::channel(Arc::default());
        rig.service.experiment = Some(Experiment { duties });
        let (peer, receiver) = rig.add_peer();
        let test = TestAggregate::default();
        let id = test.id;
        rig.receive(
            peer,
            id,
            Some(metadata(&[0, 1, 2, 3, 4, 5], &[])),
            Some(test.piece(0, true)),
        );
        assert!(!rig.aggregate(id).accelerating());
        rig.verdict(Some(AggregateHeaderVerdict::ValidWithAssignment(
            Hash256::ZERO,
        )))
        .await;
        assert!(rig.holds_chunk(id, 0));
        rig.service.request_and_announce();
        assert_eq!(requested_chunks(&receiver).len(), 1);
        let mut local = covering_duty();
        local.deadline = rig.service.slot_clock.now_duration().unwrap() + Duration::from_secs(2);
        let duty = Arc::new(local);
        tx.send_replace(Arc::from([Arc::downgrade(&duty)]));
        assert!(Experiment::changed(&mut rig.service.experiment).await);
        rig.service.refresh_covering_duties();
        rig.service.request_and_announce();
        // Vote slot 70 belongs to arm B in the first block of epoch 2.
        assert_eq!(
            rig.aggregate(id).covering_strategy,
            Some(wap::Strategy::Hedged8Window250)
        );
        assert_eq!(requested_chunks(&receiver).len(), 4);
        assert!(rig.aggregate(id).accelerating());
        assert!(rig.processor.valid_aggregates.lock().is_empty());
        // A different, fully validated proof covers the local input but not the
        // larger remote aggregate. Keep the tracker and restore native credits.
        rig.processor
            .valid_aggregates
            .lock()
            .push(duty.input.clone());
        rig.service.update_superseded(SLOT);
        assert!(!rig.aggregate(id).accelerating());
        assert!(!rig.aggregate(id).superseded);
    }

    #[tokio::test(start_paused = true)]
    async fn covering_observed_mixed_frame_keeps_first_admissions_and_counts_only_one_hedge() {
        let mut config = pq_measurement::Config::new(
            "http://127.0.0.1:1",
            "wap-hedge-test",
            "wap-hedge-test",
            serde_json::json!({}),
        )
        .unwrap();
        config.wap_enabled = true;
        assert!(
            pq_measurement::install_global(pq_measurement::Recorder::start(config).unwrap())
                .is_ok()
        );

        let mut rig = Rig::with_timing(WAP);
        let test = TestAggregate::default();
        let id = test.id;
        wap::note_duty(id.slot.as_u64(), 0);
        let (a, a_rx) = rig.add_peer();
        let (b, b_rx) = rig.add_peer();
        let (c, c_rx) = rig.add_peer();
        rig.hold(&test, &[0]);
        let ag = rig.service.aggregates.get_mut(&id).unwrap();
        let peers = &mut rig.service.peers;
        let arm = wap::Strategy::Hedged8Window250;
        let mut reception = Reception::new(
            telemetry::message(rig.service.fork_digest, id),
            &ag.object_id,
            E::total_proof_chunks(),
            || Some(0),
        )
        .unwrap();
        reception.observe_acceleration(arm);
        reception.header(|| Some(0));
        reception.retain(0, false);
        assert!(reception.observes_acceleration());
        ag.reception = Some(reception);
        let _duty = select_cover(ag, peers, arm);
        announced(ag, a, &[1]);
        announced(ag, b, &[2]);
        ag.request_missing_chunks(peers, Instant::now());
        assert_eq!(requested_chunks(&a_rx), [1]);
        primary_observer(ag, 1).poll_finished(flushed());
        let mut replaced = primary_observer(ag, 2);
        announced(ag, b, &[1]);
        tokio::time::advance(Duration::from_millis(50)).await;
        ag.request_hedges(peers, Instant::now());
        assert_eq!(requested_chunks(&b_rx), [1, 2]);
        // The old queued frame must no longer be able to arm piece 2.
        replaced.poll_finished(flushed());
        announced(ag, c, &[1, 2]);
        tokio::time::advance(Duration::from_millis(10)).await;
        ag.request_hedges(peers, Instant::now());
        assert!(c_rx.try_recv().is_none());
        let requests = ag.reception.as_mut().unwrap().requests().unwrap();
        let observed = requests
            .data("duty", &pq_measurement::point().unwrap())
            .unwrap();
        assert_eq!(observed["retries"][1], 1);
        assert_eq!(observed["retries"][2], 0);
        assert_eq!(observed["timeouts"][1], 0);
        assert_eq!(observed["providers_at_request"][1], 1);
        assert_eq!(observed["providers_at_request"][2], 1);
    }

    #[tokio::test]
    async fn wap_requester_counts_native_reservations_admissions_and_expiry() {
        use pq_measurement::wap;

        // Assert the default has no native capture before installing an opt-in recorder.
        assert!(!wap::enabled());
        let mut config = pq_measurement::Config::new(
            "http://127.0.0.1:1",
            "wap-native-test",
            "wap-native-test",
            serde_json::json!({}),
        )
        .unwrap();
        config.wap_enabled = true;
        let recorder = pq_measurement::Recorder::start(config).unwrap();
        assert!(pq_measurement::install_global(recorder).is_ok());

        let mut rig = Rig::with_timing(WAP);
        let id = TestAggregate::default().id;
        wap::note_duty(id.slot.as_u64(), 0);
        let (rare, rare_rx) = rig.add_peer();
        let (common, common_rx) = rig.add_peer();
        let (closing, closing_rx) = rig.add_peer();
        let (banned, _banned_rx) = rig.add_peer();
        let (needs_header, _needs_header_rx) = rig.add_peer();
        let (closed_sender, _) = rig.add_peer();
        let (reject, _reject_rx) = rig.add_peer();
        for (peer, indices) in [
            (rare, &[0, 1][..]),
            (common, &[1]),
            (closing, &[2]),
            (banned, &[0, 1]),
            (needs_header, &[0, 1]),
            (closed_sender, &[0, 1]),
        ] {
            rig.receive(peer, id, Some(metadata(indices, &[])), None);
        }
        rig.receive(reject, id, Some(metadata(&[3], &[3])), None);
        let tracked = rig.aggregate(id);
        tracked.peers.get_mut(&banned).unwrap().banned = true;
        tracked.peers.get_mut(&needs_header).unwrap().assumes_header = true;
        tracked.closing.insert(closing);
        let start = tracked.tracked_since;
        let timeout = tracked.request_timeout();
        let run = |rig: &mut Rig, at| {
            let service = &mut rig.service;
            service
                .aggregates
                .get_mut(&id)
                .unwrap()
                .request_missing_chunks(&mut service.peers, at);
        };
        let snapshot = |rig: &mut Rig| {
            rig.aggregate(id)
                .reception
                .as_mut()
                .unwrap()
                .requests()
                .unwrap()
                .data("duty", &pq_measurement::point().unwrap())
                .unwrap()
        };

        run(&mut rig, start);
        assert_eq!(requested_chunks(&rare_rx), [0]);
        assert_eq!(requested_chunks(&common_rx), [1]);
        assert!(closing_rx.try_recv().is_none());
        let first = snapshot(&mut rig);
        assert_eq!(first["providers_at_request"][0], 1);
        assert_eq!(first["providers_at_request"][1], 1);
        assert_eq!(first["providers_at_request"][2], 0);
        assert_eq!(first["first_request_us"][2], u32::MAX);
        assert_ne!(first["first_available_us"][2], u32::MAX);
        assert_eq!(first["first_available_us"][3], u32::MAX);

        // A failed admission left the piece untouched. A ban clears an admitted piece
        // before its deadline, so choosing another peer counts as a retry without expiry.
        rig.aggregate(id).closing.remove(&closing);
        rig.service
            .penalize_peer(rare, Some(id), PeerAction::MidToleranceError, "test_ban");
        let (replacement, replacement_rx) = rig.add_peer();
        rig.receive(replacement, id, Some(metadata(&[0], &[])), None);
        run(&mut rig, start);
        assert_eq!(requested_chunks(&replacement_rx), [0]);
        assert_eq!(requested_chunks(&closing_rx), [2]);
        let subsequent = snapshot(&mut rig);
        assert_eq!(subsequent["retries"][0], 1);
        assert_eq!(subsequent["timeouts"][0], 0);
        assert_eq!(subsequent["providers_at_request"][0], 1);
        assert_eq!(subsequent["providers_at_request"][2], 1);
        assert_eq!(subsequent["retries"][2], 0);

        // The provider leaves while its attempt is still outstanding. A scan observes
        // expiry with no replacement, and repeated scans cannot count it again.
        rig.service.peers.remove(&replacement);
        run(&mut rig, start + timeout);
        run(&mut rig, start + timeout);
        let final_state = snapshot(&mut rig);
        assert_eq!(final_state["timeouts"][0], 1);
        assert_eq!(final_state["retries"][0], 1);

        // Publication without an exact handoff must not close even a foreign duty with
        // the right slot, committee and validator from an earlier request.
        let key = pq_measurement::duty::committee_key(id.slot.as_u64(), 0, 0);
        let stale = pq_measurement::global().unwrap().reference();
        pq_measurement::duty::import_reference(
            key.clone(),
            stale.clone(),
            0,
            serde_json::json!({"kind":"committee","slot":id.slot.as_u64(),"committee_index":0}),
            Some(id.aggregator_index),
        );
        assert!(
            pq_measurement::duty::committee_for_wap(&[], id.slot.as_u64(), 0, id.aggregator_index)
                .is_none()
        );
        let candidate = TestAggregate::default();
        let mut origin = NewAggregate::new(&candidate.signed_aggregate).unwrap();
        let observed_at = pq_measurement::point().unwrap();
        let mut publication = origin
            .observe_publication(rig.service.fork_digest, observed_at.clone())
            .unwrap();
        publication.finish(
            Some(pq_measurement::gossip::HandoffAdmission::Accepted),
            Some(&observed_at),
            None,
            "accepted",
            "none",
        );
        assert_eq!(pq_measurement::duty::get(&key), Some((stale, 0)));
    }

    #[tokio::test(start_paused = true)]
    async fn wap_provider_captures_malformed_and_only_serves_causal_chunks() {
        let mut config = pq_measurement::Config::new(
            "http://127.0.0.1:1",
            "wap-native-provider",
            "wap-native-provider",
            serde_json::json!({}),
        )
        .unwrap();
        config.wap_enabled = true;
        let recorder = pq_measurement::Recorder::start(config).unwrap();
        assert!(pq_measurement::install_global(recorder.clone()).is_ok());

        let mut rig = Rig::with_timing(WAP);
        let (peer, receiver) = rig.add_peer();
        let send = |rig: &mut Rig, peer, id, requested: &[usize], piece| {
            rig.service.handle_waggle_event(TopicEvent::Pieces {
                peer_id: peer,
                connection_id: connection(0),
                pieces: object_pieces(
                    id,
                    Some(metadata(&[], requested).as_ssz_bytes().into()),
                    piece,
                ),
            });
        };

        // Decode selection is independent of the later rejection of the broken chunk.
        let held = (0..256)
            .map(|aggregator| TestAggregate::new(SLOT, aggregator, &[0, 1, 2]))
            .find(|aggregate| {
                send(&mut rig, peer, aggregate.id, &[7, 8, 9], Some(Bytes::new()));
                !rig.service.service_observations.is_empty()
            })
            .expect("the test identities include an ordinary sample");
        assert!(!rig.tracks(held.id));
        assert_eq!(
            rig.service.service_observations.next().now_or_never(),
            Some(Some(()))
        );

        rig.hold(&held, &[7, 8, 10, 11]);
        let sender = rig.service.peers[&peer].sender().unwrap().clone();
        let aggregate = rig.aggregate(held.id);
        assert!(aggregate.send_chunk(7, peer, &sender, &aggregate.have(), None));
        send(&mut rig, peer, held.id, &[7, 8, 9], None);
        // The push is already queued. Only 8 is a causal reply, and we lack 9.
        assert_eq!(rig.service.service_observations.next().now_or_never(), None);
        let take = || {
            Message::<E>::try_from(receiver.try_recv().unwrap())
                .unwrap()
                .piece
                .unwrap()
                .chunk
                .index
        };
        assert_eq!(take(), 7);
        assert_eq!(rig.service.service_observations.next().now_or_never(), None);
        assert_eq!(take(), 8);
        // A test receiver discards the frame observation without a transport flush.
        assert_eq!(
            rig.service.service_observations.next().now_or_never(),
            Some(Some(()))
        );

        send(&mut rig, peer, held.id, &[7, 8, 9], None);
        assert_eq!(
            rig.service.service_observations.next().now_or_never(),
            Some(Some(()))
        );
        assert!(receiver.try_recv().is_none());

        // A queued but unflushed response does not keep the observation open indefinitely.
        send(&mut rig, peer, held.id, &[10], None);
        assert_eq!(rig.service.service_observations.next().now_or_never(), None);
        tokio::time::advance(Duration::from_secs(2)).await;
        assert_eq!(rig.service.service_observations.next().await, Some(()));
        assert_eq!(take(), 10);

        // The subscription's close settles the response even while sender
        // clones keep the native send queue alive.
        send(&mut rig, peer, held.id, &[11], None);
        assert_eq!(rig.service.service_observations.next().now_or_never(), None);
        drop(receiver);
        assert_eq!(sender.len(), 1);
        assert_eq!(
            rig.service.service_observations.next().now_or_never(),
            Some(Some(()))
        );
        // A decoded request keeps its own observation through native header deferral.
        let mut deferred = Rig::with_timing(WAP);
        let (header_sender, _header_receiver) = deferred.add_peer();
        let (requester, responses) = deferred.add_peer();
        deferred.receive(header_sender, held.id, None, Some(held.piece(11, true)));
        assert_eq!(deferred.headers_to_verify(), 1);
        send(&mut deferred, requester, held.id, &[11], None);
        assert_eq!(
            deferred.service.service_observations.next().now_or_never(),
            None
        );
        assert!(responses.try_recv().is_none());
        deferred.verdict(Some(AggregateHeaderVerdict::Valid)).await;
        assert_eq!(
            deferred.service.service_observations.next().now_or_never(),
            None
        );
        assert_eq!(sent(&responses)[0].piece.as_ref().unwrap().chunk.index, 11);
        assert_eq!(
            deferred.service.service_observations.next().now_or_never(),
            Some(Some(()))
        );

        let generated = recorder
            .snapshot()
            .families
            .into_iter()
            .find(|(name, _)| *name == "pq.wap_service")
            .unwrap()
            .1
            .generated;
        assert_eq!(generated, 6);
    }

    #[test]
    fn timed_out_requests_are_made_to_another_peer() {
        let mut aggregate = Aggregate::<E>::new(TestAggregate::default().id);
        let mut peers = TopicPeers::new();
        let (peer_a, receiver_a) = add_peer(&mut peers);
        let (peer_b, receiver_b) = add_peer(&mut peers);
        announced(&mut aggregate, peer_a, &[0]);
        announced(&mut aggregate, peer_b, &[0]);
        let now = aggregate.tracked_since + REQUEST_DELAY;

        aggregate.request_missing_chunks(&mut peers, now);
        let first_to_a = requested_chunks(&receiver_a) == vec![0];
        assert_ne!(first_to_a, requested_chunks(&receiver_b) == vec![0]);

        // The peer did not send the chunk in time, so the other one is asked.
        aggregate.request_missing_chunks(&mut peers, now + REQUEST_TIMEOUT);
        let (asked_before, asked_now, unanswering) = if first_to_a {
            (&receiver_a, &receiver_b, peer_a)
        } else {
            (&receiver_b, &receiver_a, peer_b)
        };
        assert!(asked_before.try_recv().is_none());
        assert_eq!(requested_chunks(asked_now), vec![0]);
        assert_eq!(peers[&unanswering].unanswered_requests, 1);
    }

    #[test]
    fn the_request_timeout_grows_with_the_chunks() {
        assert_eq!(request_timeout(0), REQUEST_TIMEOUT);
        assert_eq!(
            request_timeout(1000),
            REQUEST_TIMEOUT + REQUEST_TIMEOUT_PER_BYTE * 1000
        );

        // We don't know how long the chunks of a proof are until we have one.
        let test_aggregate = TestAggregate::default();
        let mut aggregate = Aggregate::<E>::new(test_aggregate.id);
        assert_eq!(aggregate.request_timeout(), REQUEST_TIMEOUT);
        aggregate.chunks[3] = Chunk::valid(test_aggregate.chunks[3].clone());
        assert_eq!(
            aggregate.request_timeout(),
            request_timeout(test_aggregate.chunks[3].chunk.len())
        );
    }

    #[test]
    fn peers_that_answered_are_asked_first() {
        let mut aggregate = Aggregate::<E>::new(TestAggregate::default().id);
        let mut peers = TopicPeers::new();
        let (unanswering, unanswering_receiver) = add_peer(&mut peers);
        let (answering, answering_receiver) = add_peer(&mut peers);
        announced(&mut aggregate, unanswering, &[0]);
        announced(&mut aggregate, answering, &[0]);
        peers.get_mut(&unanswering).unwrap().request_timed_out();

        aggregate.request_missing_chunks(&mut peers, aggregate.tracked_since + REQUEST_DELAY);
        assert!(unanswering_receiver.try_recv().is_none());
        assert_eq!(requested_chunks(&answering_receiver), vec![0]);
    }

    #[test]
    fn a_peer_that_left_requests_unanswered_is_asked_if_no_other_has_the_chunk() {
        let mut aggregate = Aggregate::<E>::new(TestAggregate::default().id);
        let mut peers = TopicPeers::new();
        // The only peer that has the chunk, so that it is asked again after every timeout: with
        // no push phase, nothing but a request makes a peer send a chunk.
        let (peer_id, receiver) = add_peer(&mut peers);
        announced(&mut aggregate, peer_id, &[0]);
        let now = aggregate.tracked_since + REQUEST_DELAY;
        let timeout = aggregate.request_timeout();

        for unanswered in 0..4 {
            aggregate.request_missing_chunks(&mut peers, now + timeout * unanswered);
            assert_eq!(requested_chunks(&receiver), vec![0]);
            assert_eq!(peers[&peer_id].unanswered_requests, unanswered as usize);
        }

        // A chunk we lacked makes up for a request.
        peers.get_mut(&peer_id).unwrap().sent_new_chunk();
        assert_eq!(peers[&peer_id].unanswered_requests, 2);
    }

    #[test]
    fn the_service_wakes_up_once_chunks_are_to_be_requested() {
        // Without a request delay, there is no wait for it to pass to wake up from.
        if REQUEST_DELAY.is_zero() {
            return;
        }
        let test_aggregate = TestAggregate::default();
        let mut aggregate = Aggregate::<E>::new(test_aggregate.id);
        let mut peers = TopicPeers::new();
        let (peer_id, _receiver) = add_peer(&mut peers);
        let now = aggregate.tracked_since + REQUEST_DELAY;

        // Once the request delay passed.
        assert_eq!(aggregate.next_wake(aggregate.tracked_since), Some(now));
        // From then on, no chunk becomes requestable unless a peer tells us more.
        aggregate.request_missing_chunks(&mut peers, now);
        assert_eq!(aggregate.next_wake(now), None);

        // Once a request timed out.
        announced(&mut aggregate, peer_id, &[0]);
        aggregate.request_missing_chunks(&mut peers, now);
        let timeout_at = now + aggregate.request_timeout();
        assert_eq!(aggregate.next_wake(now), Some(timeout_at));

        // A request needs no room in the send queue of the peer, so it is made to a peer whose
        // queue is full like to any other, and there is nothing to try again later.
        let (sender, _full_receiver) = piece_channel(1);
        sender
            .try_send(aggregate.object_id.clone(), Bytes::new())
            .unwrap();
        assert!(sender.is_full());
        peers.get_mut(&peer_id).unwrap().sender = Some(sender.clone());
        aggregate.request_missing_chunks(&mut peers, timeout_at);
        assert_eq!(sender.pending_metadata(), 1);
        assert_eq!(
            aggregate.next_wake(timeout_at),
            Some(timeout_at + aggregate.request_timeout())
        );

        // Never for an aggregate we have every chunk of, or whose chunks are of no use.
        for set in [
            |aggregate: &mut Aggregate<E>| aggregate.complete = true,
            |aggregate: &mut Aggregate<E>| aggregate.superseded = true,
            |aggregate: &mut Aggregate<E>| aggregate.invalid = true,
        ] {
            let mut aggregate = Aggregate::<E>::new(test_aggregate.id);
            announced(&mut aggregate, peer_id, &[0]);
            peers.get_mut(&peer_id).unwrap().sender = Some(piece_channel(QUEUE_LEN).0);
            set(&mut aggregate);
            aggregate.request_missing_chunks(&mut peers, now);
            assert_eq!(aggregate.next_wake(now), None);
            assert!(
                aggregate
                    .chunks
                    .iter()
                    .all(|chunk| matches!(chunk, Chunk::Unknown { requested: None }))
            );
        }
    }

    #[test]
    fn a_wake_up_stays_due_until_the_chunks_were_requested() {
        let mut aggregate = Aggregate::<E>::new(TestAggregate::default().id);
        let mut peers = TopicPeers::new();
        let (peer_a, receiver_a) = add_peer(&mut peers);
        let (peer_b, receiver_b) = add_peer(&mut peers);
        announced(&mut aggregate, peer_a, &[0]);
        let request_at = aggregate.tracked_since + REQUEST_DELAY;
        let late = Duration::from_secs(1);

        // The service was busy with what its peers sent while the request delay passed, so it is
        // late to wake up. The chunks are still to be requested.
        assert_eq!(aggregate.next_wake(request_at + late), Some(request_at));
        let requested_at = request_at + late;
        aggregate.request_missing_chunks(&mut peers, requested_at);
        assert_eq!(requested_chunks(&receiver_a), vec![0]);

        // As it is while the request times out, and another peer announces the chunk meanwhile:
        // the timeout is not woken up for at the time, and is due from then on.
        let timeout_at = requested_at + aggregate.request_timeout();
        assert_eq!(aggregate.next_wake(requested_at), Some(timeout_at));
        announced(&mut aggregate, peer_b, &[0]);
        assert_eq!(aggregate.next_wake(timeout_at + late), Some(timeout_at));
        aggregate.request_missing_chunks(&mut peers, timeout_at + late);
        assert_eq!(requested_chunks(&receiver_b), vec![0]);

        // Once the chunks were requested, what was due is not woken up for again, also if no
        // peer can be asked for a chunk whose request timed out.
        let timeout_at = timeout_at + late + aggregate.request_timeout();
        assert_eq!(aggregate.next_wake(timeout_at), Some(timeout_at));
        peers.clear();
        aggregate.request_missing_chunks(&mut peers, timeout_at);
        assert_eq!(aggregate.next_wake(timeout_at), None);
        assert_eq!(aggregate.next_wake(timeout_at + late), None);
    }

    #[test]
    fn the_service_wakes_up_once_held_back_news_is_due() {
        let mut aggregate = TestAggregate::default().held(&[0]);
        // No chunk is requestable, so there is nothing else to wake up for.
        let now = aggregate.tracked_since + REQUEST_DELAY;
        aggregate.request_missing_chunks(&mut TopicPeers::new(), now);
        assert_eq!(aggregate.next_wake(now), None);

        // The first news is due right away.
        aggregate.announcement_pending = true;
        assert_eq!(aggregate.next_wake(now), None);
        // Later news is held back for the announce interval.
        aggregate.last_announced = Some(now);
        assert_eq!(aggregate.next_wake(now), Some(now + ANNOUNCE_INTERVAL));
        assert_eq!(aggregate.next_wake(now + ANNOUNCE_INTERVAL), None);
        // Without news, there is nothing to announce.
        aggregate.announcement_pending = false;
        assert_eq!(aggregate.next_wake(now), None);
    }

    #[test]
    fn aggregates_are_tracked_until_the_first_block_that_can_include_them() {
        let slot_duration = Duration::from_secs(12);
        let disparity = Duration::from_millis(500);
        let slot_clock = ManualSlotClock::new(Slot::new(0), Duration::ZERO, slot_duration);
        let slot = Slot::new(5);
        let slot_start = slot_duration * 5;
        let tracked_at = |time| {
            slot_clock.set_current_time(time);
            tracked_slots(&slot_clock, disparity, 2).unwrap()
        };

        // Not before its slot, allowing for clock disparity.
        assert!(!tracked_at(slot_start - disparity * 2).contains(&slot));
        assert!(tracked_at(slot_start - disparity).contains(&slot));
        // During its slot and the two after, the second of which can first include it.
        assert!(tracked_at(slot_start).contains(&slot));
        assert!(tracked_at(slot_start + slot_duration).contains(&slot));
        assert!(tracked_at(slot_start + slot_duration * 2).contains(&slot));
        assert!(
            tracked_at(slot_start + slot_duration * 3 - Duration::from_millis(1)).contains(&slot)
        );
        // And no longer after, allowing for clock disparity.
        assert!(tracked_at(slot_start + slot_duration * 3 + disparity / 2).contains(&slot));
        assert!(!tracked_at(slot_start + slot_duration * 3 + disparity).contains(&slot));

        // In the first slot, there is no slot before.
        assert_eq!(tracked_at(disparity), Slot::new(0)..=Slot::new(0));
    }

    #[test]
    fn the_tracking_window_moves_on_as_a_slot_starts() {
        let slot_duration = Duration::from_secs(12);
        let disparity = Duration::from_millis(500);
        let slot_clock = ManualSlotClock::new(Slot::new(0), Duration::ZERO, slot_duration);
        let slot_start = slot_duration * 5;
        let wait_at = |time| {
            slot_clock.set_current_time(time);
            time_to_next_tracking_window(&slot_clock, disparity)
        };

        // The window moves on once the slot started, allowing for clock disparity.
        assert_eq!(wait_at(slot_start - disparity), disparity * 2);
        assert_eq!(wait_at(slot_start), disparity);
        assert_eq!(wait_at(slot_start + disparity / 2), disparity / 2);
        // From then on, it stays for a slot.
        assert_eq!(wait_at(slot_start + disparity), slot_duration);
        assert_eq!(wait_at(slot_start + slot_duration), disparity);
    }

    /// A header that is to be verified, with the channel of its verdict.
    type HeaderToVerify = (
        Arc<SignedAggregateHeader<E>>,
        oneshot::Sender<AggregateHeaderVerdict>,
    );

    /// A reassembled aggregate that is to be processed, with the channel of its outcome.
    type AggregateToProcess = (
        AggregateId,
        SignedAggregateAndProof<E>,
        oneshot::Sender<WaggleAggregateOutcome>,
    );

    /// What a `Rig` hands to the beacon processor, and what it tells the service of the chain.
    /// The push phase and the request delay of the devnet that pushes the chunks it receives.
    const WAGGLE: Timing = Timing {
        push_phase: Duration::from_millis(250),
        request_delay: Duration::from_millis(100),
    };

    /// The push phase and the request delay of the devnet that only announces the chunks it
    /// receives, and requests the ones it lacks as soon as it learns of them.
    const WAP: Timing = Timing {
        push_phase: Duration::ZERO,
        request_delay: Duration::ZERO,
    };

    /// The timings the cases of the rounds of announcements run with.
    const TIMINGS: [Timing; 2] = [WAGGLE, WAP];

    #[test]
    fn the_timing_of_this_node_is_covered() {
        // The cases that run with every timing of `TIMINGS` so cover the one of this node.
        assert!(TIMINGS.contains(&Timing::default()));
    }

    /// Adds `count` peers we are mutually subscribed with to `peers`, see `add_peer`.
    fn add_peers(peers: &mut TopicPeers, count: usize) -> Vec<(PeerId, SentMessages)> {
        (0..count).map(|_| add_peer(peers)).collect()
    }

    /// Returns the peers that we announced what we have to since the last call, with the chunks
    /// each of them was told we have: the ones that were sent our metadata on its own, without
    /// requests. No peer is sent anything else in the meantime.
    fn told_by_announcement(receivers: &[(PeerId, SentMessages)]) -> Vec<(PeerId, Vec<usize>)> {
        receivers
            .iter()
            .filter_map(|(peer_id, receiver)| {
                let messages = sent(receiver);
                if messages.is_empty() {
                    return None;
                }
                assert_eq!(messages.len(), 1);
                assert!(messages[0].piece.is_none());
                let metadata = messages[0].metadata.as_ref().unwrap();
                assert!(metadata.request.is_zero());
                Some((*peer_id, indices(&metadata.have)))
            })
            .collect()
    }

    #[test]
    fn a_round_of_announcements_tells_at_most_six_peers() {
        assert_eq!(ANNOUNCE_PEERS, 6);
        assert_eq!(ANNOUNCE_INTERVAL, Duration::from_millis(50));
        let peer_count = 20usize;
        let mut aggregate = TestAggregate::default().held(&[0]);
        let mut peers = TopicPeers::new();
        let receivers = add_peers(&mut peers, peer_count);
        // No chunk is requestable, so there is nothing else to wake up for.
        let start = aggregate.tracked_since + REQUEST_DELAY;
        aggregate.request_missing_chunks(&mut TopicPeers::new(), start);

        // Every peer is told within as many rounds as it takes at six peers a round.
        let rounds = peer_count.div_ceil(ANNOUNCE_PEERS);
        let mut told = HashSet::new();
        let mut now = start;
        aggregate.announcement_pending = true;
        for round in 0..rounds {
            assert!(aggregate.announcement_pending && aggregate.announcement_due(now));
            aggregate.announce(&peers, now);

            let told_now = told_by_announcement(&receivers);
            let left = peer_count - round * ANNOUNCE_PEERS;
            assert_eq!(told_now.len(), left.min(ANNOUNCE_PEERS));
            for (peer_id, have) in told_now {
                assert_eq!(have, vec![0]);
                // No peer is told twice.
                assert!(told.insert(peer_id));
            }

            if left > ANNOUNCE_PEERS {
                // The peers that are left are told by the next round, an interval later.
                assert!(aggregate.announcement_pending);
                assert!(
                    !aggregate.announcement_due(now + ANNOUNCE_INTERVAL - Duration::from_millis(1))
                );
                assert_eq!(aggregate.next_wake(now), Some(now + ANNOUNCE_INTERVAL));
                now += ANNOUNCE_INTERVAL;
            }
        }
        assert_eq!(told.len(), peer_count);

        // Once every peer was told, there are no more rounds, and nothing to wake up for.
        assert!(!aggregate.announcement_pending);
        assert_eq!(aggregate.next_wake(now), None);
        aggregate.announce(&peers, now + ANNOUNCE_INTERVAL);
        assert!(told_by_announcement(&receivers).is_empty());

        // They resume once what we have changes.
        aggregate.chunks[1] = aggregate.chunks[0].clone();
        aggregate.announcement_pending = true;
        now += ANNOUNCE_INTERVAL;
        aggregate.announce(&peers, now);
        let told_now = told_by_announcement(&receivers);
        assert_eq!(told_now.len(), ANNOUNCE_PEERS);
        assert!(told_now.iter().all(|(_, have)| *have == [0, 1]));
        assert!(aggregate.announcement_pending);
    }

    #[test]
    fn the_peers_are_taken_in_turn_from_a_random_start_for_each_aggregate() {
        let peer_count = 20usize;
        let rounds_per_cycle = peer_count.div_ceil(ANNOUNCE_PEERS);
        let mut peers = TopicPeers::new();
        let receivers = add_peers(&mut peers, peer_count);
        // Returns the peers that each round of announcements tells, of an aggregate with the
        // seed `seed`, for `cycles` times that we get a chunk and every peer is told of it.
        let rounds_of = |seed: u64, cycles: usize| {
            let mut aggregate = TestAggregate::default().held(&[0]);
            aggregate.announce_seed = seed;
            let mut now = Instant::now();
            let mut rounds = vec![];
            for cycle in 0..cycles {
                aggregate.chunks[cycle + 1] = aggregate.chunks[0].clone();
                aggregate.announcement_pending = true;
                for _ in 0..rounds_per_cycle {
                    aggregate.announce(&peers, now);
                    now += ANNOUNCE_INTERVAL;
                    let told = told_by_announcement(&receivers)
                        .into_iter()
                        .map(|(peer_id, _)| peer_id)
                        .collect::<HashSet<_>>();
                    rounds.push(told);
                }
                assert!(!aggregate.announcement_pending);
            }
            (aggregate, rounds)
        };

        // The rounds take the peers in the order of their positions, from the first one.
        let (aggregate, rounds) = rounds_of(1, 2);
        let positions = |round: &HashSet<PeerId>| {
            round
                .iter()
                .map(|peer_id| aggregate.announce_position(peer_id))
                .collect::<Vec<_>>()
        };
        for round in 1..rounds_per_cycle {
            let previous = positions(&rounds[round - 1]);
            let next = positions(&rounds[round]);
            assert!(previous.iter().max().unwrap() < next.iter().min().unwrap());
        }
        // Every peer has its turn once, and then again in the same order: each round tells the
        // peers that the round `rounds_per_cycle` before it told.
        assert_eq!(
            rounds.iter().map(HashSet::len).sum::<usize>(),
            2 * peer_count
        );
        assert_eq!(
            rounds[..rounds_per_cycle]
                .iter()
                .flatten()
                .collect::<HashSet<_>>()
                .len(),
            peer_count
        );
        assert_eq!(rounds[..rounds_per_cycle], rounds[rounds_per_cycle..]);

        // The order is that of the seed of the aggregate.
        assert_eq!(rounds_of(1, 1).1, rounds[..rounds_per_cycle]);
        // So the peers that are told first differ from one aggregate to the next.
        let first_rounds = (0..16)
            .map(|seed| {
                let mut first = rounds_of(seed, 1)
                    .1
                    .swap_remove(0)
                    .into_iter()
                    .collect::<Vec<_>>();
                first.sort();
                first
            })
            .collect::<HashSet<_>>();
        assert!(first_rounds.len() > 1);
        // The seed of an aggregate is random.
        let id = TestAggregate::default().id;
        assert_ne!(
            Aggregate::<E>::new(id).announce_seed,
            Aggregate::<E>::new(id).announce_seed
        );
    }

    #[test]
    fn what_we_have_changing_does_not_start_the_turns_over() {
        let peer_count = 20usize;
        let rounds_per_cycle = peer_count.div_ceil(ANNOUNCE_PEERS);
        let mut aggregate = TestAggregate::default().held(&[0]);
        let mut peers = TopicPeers::new();
        let receivers = add_peers(&mut peers, peer_count);
        let mut now = Instant::now();

        // We get another chunk before every round, so no round finds a peer that was told what
        // we have by then.
        let rounds = 3 * rounds_per_cycle;
        let mut told_in = HashMap::<PeerId, Vec<usize>>::new();
        for round in 0..rounds {
            aggregate.chunks[round + 1] = aggregate.chunks[0].clone();
            aggregate.announcement_pending = true;
            aggregate.announce(&peers, now);
            now += ANNOUNCE_INTERVAL;

            let told = told_by_announcement(&receivers);
            assert_eq!(told.len(), ANNOUNCE_PEERS);
            for (peer_id, have) in told {
                // A peer is told what we have by the time of its round.
                assert_eq!(have, (0..=round + 1).collect::<Vec<_>>());
                told_in.entry(peer_id).or_default().push(round);
            }
            assert!(aggregate.announcement_pending);
        }

        // Every peer has its turn nonetheless: it is first told within the rounds it takes to
        // tell every peer, and then again within as many rounds, every time.
        assert_eq!(told_in.len(), peer_count);
        for told_in in told_in.values() {
            assert!(told_in[0] < rounds_per_cycle);
            assert!(
                told_in
                    .windows(2)
                    .all(|rounds| rounds[1] - rounds[0] <= rounds_per_cycle)
            );
            assert!(rounds - told_in[told_in.len() - 1] <= rounds_per_cycle);
        }
    }

    #[test]
    fn peers_that_are_told_along_with_a_chunk_or_a_request_are_not_announced_to() {
        for timing in TIMINGS {
            let mut aggregate = TestAggregate::default().held(&[0, 1]);
            aggregate.timing = timing;
            let mut peers = TopicPeers::new();
            let receivers = add_peers(&mut peers, 9);
            let (served, served_receiver) = &receivers[0];
            let (asked, asked_receiver) = &receivers[1];

            // We send a peer a chunk, and our metadata goes along with it.
            let have = aggregate.have();
            let sender = peers[served].sender().unwrap();
            assert!(aggregate.send_chunk(0, *served, sender, &have, None));
            let messages = sent(served_receiver);
            assert_eq!(messages.len(), 1);
            assert_eq!(messages[0].piece.as_ref().unwrap().chunk.index, 0);
            assert_eq!(
                indices(&messages[0].metadata.as_ref().unwrap().have),
                [0, 1]
            );

            // We request a chunk from another peer, once we may, and the request tells it what
            // we have.
            announced(&mut aggregate, *asked, &[5]);
            let now = aggregate.tracked_since + timing.request_delay;
            if !timing.request_delay.is_zero() {
                aggregate.request_missing_chunks(&mut peers, now - Duration::from_millis(1));
                assert!(asked_receiver.try_recv().is_none());
            }
            aggregate.request_missing_chunks(&mut peers, now);
            let messages = sent(asked_receiver);
            assert_eq!(messages.len(), 1);
            assert!(messages[0].piece.is_none());
            let metadata = messages[0].metadata.as_ref().unwrap();
            assert_eq!(indices(&metadata.have), [0, 1]);
            assert_eq!(indices(&metadata.request), [5]);

            // Neither of them is announced to, and neither takes one of the six announcements
            // of the round: those go to six of the other seven peers.
            aggregate.announcement_pending = true;
            aggregate.announce(&peers, now);
            assert_eq!(told_by_announcement(&receivers[2..]).len(), ANNOUNCE_PEERS);
            assert!(aggregate.announcement_pending);
            aggregate.announce(&peers, now + ANNOUNCE_INTERVAL);
            assert_eq!(told_by_announcement(&receivers[2..]).len(), 1);
            assert!(!aggregate.announcement_pending);
            assert!(served_receiver.try_recv().is_none());
            assert!(asked_receiver.try_recv().is_none());

            // Once we have another chunk, they are still to be told like every other peer.
            aggregate.chunks[2] = aggregate.chunks[1].clone();
            aggregate.announcement_pending = true;
            aggregate.announce(&peers, now + ANNOUNCE_INTERVAL * 2);
            aggregate.announce(&peers, now + ANNOUNCE_INTERVAL * 3);
            let told = told_by_announcement(&receivers);
            assert_eq!(told.len(), receivers.len());
            assert!(told.iter().all(|(_, have)| *have == [0, 1, 2]));
            assert!(!aggregate.announcement_pending);
        }
    }

    /// Sorts `receivers` by the turns of their peers in the rounds of announcements of
    /// `aggregate`, see `Aggregate::announce_position`, and returns the peers with their
    /// positions, in that order.
    fn in_turn(
        aggregate: &Aggregate<E>,
        receivers: &mut [(PeerId, SentMessages)],
    ) -> Vec<(u64, PeerId)> {
        receivers.sort_by_key(|(peer_id, _)| (aggregate.announce_position(peer_id), *peer_id));
        receivers
            .iter()
            .map(|(peer_id, _)| (aggregate.announce_position(peer_id), *peer_id))
            .collect()
    }

    #[test]
    fn omitted_peers_take_none_of_the_announcements_of_a_round() {
        let mut aggregate = TestAggregate::default().held(&[0, 1]);
        aggregate.announce_seed = 3;
        let mut peers = TopicPeers::new();
        let all_chunks = (0..E::total_proof_chunks()).collect::<Vec<_>>();
        // The peers that are told nothing all have their turns ahead of the ones that are to be
        // told, whatever their IDs.
        let mut receivers = add_peers(&mut peers, 10 + ANNOUNCE_PEERS);
        in_turn(&aggregate, &mut receivers);
        let (omitted, lacking) = receivers.split_at(10);
        // The peers that have every chunk are told nothing.
        for (peer_id, _) in &omitted[..5] {
            announced(&mut aggregate, *peer_id, &all_chunks);
        }
        // Nor are the ones we are done with.
        for (peer_id, _) in &omitted[5..8] {
            aggregate.peers.entry(*peer_id).or_default().banned = true;
        }
        // Nor the ones that are not subscribed to us, or we to them.
        peers.get_mut(&omitted[8].0).unwrap().subscribed = false;
        peers.get_mut(&omitted[9].0).unwrap().sender = None;
        // The others are, whether they lack every chunk, or one.
        announced(&mut aggregate, lacking[0].0, &all_chunks[1..]);

        // One round tells every peer that is to be told: the others do not count toward its
        // six peers.
        let now = Instant::now();
        aggregate.announcement_pending = true;
        aggregate.announce(&peers, now);
        assert_eq!(told_by_announcement(lacking).len(), ANNOUNCE_PEERS);
        for (_, receiver) in omitted {
            assert!(receiver.try_recv().is_none());
        }
        // So there is no further round.
        assert!(!aggregate.announcement_pending);
        aggregate.announce(&peers, now + ANNOUNCE_INTERVAL);
        assert!(told_by_announcement(lacking).is_empty());
    }

    #[test]
    fn without_a_push_phase_peers_that_have_what_we_have_take_none_of_the_announcements() {
        let mut aggregate = TestAggregate::default().held(&[0, 1]);
        aggregate.timing = WAP;
        let mut peers = TopicPeers::new();
        // More peers than a round tells have every chunk we have, and lack others. As many as
        // a round tells lack one of ours.
        let level = add_peers(&mut peers, ANNOUNCE_PEERS + 4);
        let lacking = add_peers(&mut peers, ANNOUNCE_PEERS);
        for (peer_id, _) in &level {
            announced(&mut aggregate, *peer_id, &[0, 1, 2]);
        }
        for (peer_id, _) in &lacking {
            announced(&mut aggregate, *peer_id, &[1, 2]);
        }

        // One round tells every peer that lacks a chunk we have. The others are told nothing,
        // and do not count toward its six peers, wherever their turns are.
        let now = Instant::now();
        aggregate.announcement_pending = true;
        aggregate.announce(&peers, now);
        assert_eq!(told_by_announcement(&lacking).len(), ANNOUNCE_PEERS);
        assert!(told_by_announcement(&level).is_empty());
        // So there is no further round.
        assert!(!aggregate.announcement_pending);
        assert_eq!(aggregate.last_announced, Some(now));

        // A chunk that every peer has leaves no peer to be told, so no round is made for it,
        // and the next one need not wait for it.
        aggregate.chunks[2] = aggregate.chunks[1].clone();
        aggregate.announcement_pending = true;
        let later = now + ANNOUNCE_INTERVAL;
        aggregate.announce(&peers, later);
        assert!(told_by_announcement(&lacking).is_empty());
        assert!(told_by_announcement(&level).is_empty());
        assert!(!aggregate.announcement_pending);
        assert_eq!(aggregate.last_announced, Some(now));

        // With a push phase, every one of them is told of it, over the rounds that takes.
        aggregate.timing = WAGGLE;
        aggregate.announcement_pending = true;
        let mut told = 0;
        let mut rounds = 0;
        while aggregate.announcement_pending {
            aggregate.announce(&peers, later + ANNOUNCE_INTERVAL * rounds);
            told += told_by_announcement(&level).len() + told_by_announcement(&lacking).len();
            rounds += 1;
        }
        assert_eq!(told, peers.len());
        assert_eq!(rounds as usize, peers.len().div_ceil(ANNOUNCE_PEERS));
    }

    #[test]
    fn a_peer_whose_subscription_ends_as_it_is_told_takes_none_of_the_announcements() {
        let mut aggregate = TestAggregate::default().held(&[0]);
        aggregate.announce_seed = 7;
        let mut peers = TopicPeers::new();
        let mut receivers = add_peers(&mut peers, 9);
        let turns = in_turn(&aggregate, &mut receivers);
        let told = || {
            told_by_announcement(&receivers)
                .into_iter()
                .map(|(peer_id, _)| peer_id)
                .collect::<HashSet<_>>()
        };
        let peers_at = |range: std::ops::Range<usize>| {
            turns[range]
                .iter()
                .map(|(_, peer_id)| *peer_id)
                .collect::<HashSet<_>>()
        };
        let now = Instant::now();

        // The subscription of the peer whose turn is first ends just as it is told. It does not
        // count as told, and takes none of the six announcements of the round: the six peers
        // behind it are told.
        let closing = turns[0].1;
        aggregate.closing.insert(closing);
        aggregate.announcement_pending = true;
        aggregate.announce(&peers, now);
        assert_eq!(told(), peers_at(1..7));
        assert!(
            aggregate
                .peers
                .get(&closing)
                .is_none_or(|peer| peer.announced.is_none())
        );
        // It is still to be told, so there are further rounds. They go on behind the last peer
        // that was told.
        assert!(aggregate.announcement_pending);
        assert_eq!(aggregate.announce_cursor, Some(turns[6]));

        // Its turn comes again once every other peer had its own.
        aggregate.announce(&peers, now + ANNOUNCE_INTERVAL);
        assert_eq!(told(), peers_at(7..9));
        assert!(aggregate.announcement_pending);
        assert_eq!(aggregate.announce_cursor, Some(turns[0]));

        // So it is not tried ahead of the other peers every time: once we have another chunk,
        // the rounds go on behind it.
        aggregate.chunks[1] = aggregate.chunks[0].clone();
        aggregate.announce(&peers, now + ANNOUNCE_INTERVAL * 2);
        assert_eq!(told(), peers_at(1..7));
        assert_eq!(aggregate.announce_cursor, Some(turns[6]));
        aggregate.announce(&peers, now + ANNOUNCE_INTERVAL * 3);
        assert_eq!(told(), peers_at(7..9));
        assert_eq!(aggregate.announce_cursor, Some(turns[0]));
        assert!(aggregate.announcement_pending);

        // It is told once it can be, and then there are no more rounds.
        aggregate.closing.clear();
        aggregate.announce(&peers, now + ANNOUNCE_INTERVAL * 4);
        assert_eq!(told_by_announcement(&receivers), [(closing, vec![0, 1])]);
        assert_eq!(aggregate.peers[&closing].announced, Some(aggregate.have()));
        assert!(!aggregate.announcement_pending);
    }

    #[test]
    fn a_peer_that_could_not_be_told_is_still_to_be_told() {
        let mut aggregate = TestAggregate::default().held(&[0, 1]);
        let have = aggregate.have();
        let mut peers = TopicPeers::new();
        let now = Instant::now();

        // The send queue of a peer is full, so the chunk that our metadata would go along with
        // is not queued for it. The peer does not count as told.
        let (full, _) = add_peer(&mut peers);
        let (sender, receiver) = piece_channel(1);
        let other_object = Bytes::from_static(b"other");
        sender.try_send(other_object.clone(), Bytes::new()).unwrap();
        peers.get_mut(&full).unwrap().sender = Some(sender);
        let sender = peers[&full].sender().unwrap();
        assert!(!aggregate.send_chunk(0, full, sender, &have, None));
        assert!(
            aggregate
                .peers
                .get(&full)
                .is_none_or(|peer| peer.announced.is_none() && peer.sent_to.is_zero())
        );
        // It is told by the next round: our metadata needs no room in the queue.
        aggregate.announcement_pending = true;
        aggregate.announce(&peers, now);
        assert_eq!(aggregate.peers[&full].announced, Some(have.clone()));
        assert!(!aggregate.announcement_pending);
        let message = receiver.try_recv().unwrap();
        assert_eq!(message.object_id, aggregate.object_id);
        assert!(message.pieces.is_none());
        let metadata = ProofChunkMetadata::<E>::from_ssz_bytes(&message.metadata.unwrap()).unwrap();
        assert_eq!(metadata.have, have);
        assert_eq!(receiver.try_recv().unwrap().object_id, other_object);

        // The subscription of a peer ended, so it can't be told, and does not count as told.
        let (sender, receiver) = piece_channel(QUEUE_LEN);
        drop(receiver);
        let gone = PeerId::random();
        assert!(!aggregate.announce_to(gone, &sender, &have));
        assert!(
            aggregate
                .peers
                .get(&gone)
                .is_none_or(|peer| peer.announced.is_none())
        );

        // Such a peer takes none of the announcements of a round, and no round waits for it.
        peers.insert(
            gone,
            Peer {
                sender: Some(sender),
                subscribed: true,
                ..Peer::new(connection(0))
            },
        );
        let receivers = add_peers(&mut peers, ANNOUNCE_PEERS);
        aggregate.announcement_pending = true;
        aggregate.announce(&peers, now + ANNOUNCE_INTERVAL);
        assert_eq!(told_by_announcement(&receivers).len(), ANNOUNCE_PEERS);
        assert!(!aggregate.announcement_pending);

        // It is told once it subscribes again.
        let (sender, receiver) = piece_channel(QUEUE_LEN);
        peers.get_mut(&gone).unwrap().sender = Some(sender);
        aggregate.announcement_pending = true;
        aggregate.announce(&peers, now + ANNOUNCE_INTERVAL * 2);
        assert_eq!(sent(&receiver).len(), 1);
        assert_eq!(aggregate.peers[&gone].announced, Some(have));
        assert!(!aggregate.announcement_pending);
    }

    #[derive(Default)]
    struct MockProcessor {
        /// The validators that are no aggregators of any slot.
        ineligible: Mutex<HashSet<u64>>,
        /// Whether the aggregators of the slots are unknown, as when our head is far behind.
        committees_unknown: Mutex<bool>,
        /// Whether we are syncing, so that the headers that are to be verified are dropped.
        syncing: Mutex<bool>,
        /// The attestations of the valid aggregates that are known.
        valid_aggregates: Mutex<Vec<AttestationPq<E>>>,
        /// The headers that are to be verified.
        headers: Mutex<Vec<HeaderToVerify>>,
        /// The reassembled aggregates that are to be processed.
        aggregates: Mutex<Vec<AggregateToProcess>>,
        /// The peers that were reported, with the reasons.
        reports: Mutex<Vec<(PeerId, &'static str)>>,
        /// The number of times the service looked for chunks to request, which it does whenever
        /// it wakes up, and whenever a peer may have made chunks requestable.
        request_checks: Mutex<usize>,
    }

    impl AggregateProcessor<E> for Arc<MockProcessor> {
        fn is_aggregator_at_slot(&self, _slot: Slot, aggregator_index: u64) -> Option<bool> {
            (!*self.committees_unknown.lock())
                .then(|| !self.ineligible.lock().contains(&aggregator_index))
        }

        fn is_superset_known(&self, attestation: &AttestationPq<E>) -> bool {
            self.valid_aggregates.lock().iter().any(|valid| {
                valid.data == attestation.data
                    && valid.committee_bits == attestation.committee_bits
                    && attestation
                        .aggregation_bits
                        .iter()
                        .zip(valid.aggregation_bits.iter())
                        .all(|(attester, valid_attester)| !attester || valid_attester)
            })
        }

        fn verify_header(
            &self,
            signed_header: Arc<SignedAggregateHeader<E>>,
            verdict_tx: oneshot::Sender<AggregateHeaderVerdict>,
        ) {
            self.headers.lock().push((signed_header, verdict_tx));
        }

        fn verifies_headers(&self) -> bool {
            *self.request_checks.lock() += 1;
            !*self.syncing.lock()
        }

        fn process_aggregate(
            &self,
            aggregate_id: AggregateId,
            _peer_id: PeerId,
            aggregate: SignedAggregateAndProof<E>,
            _measurement: Option<WaggleReceipt>,
            outcome_tx: oneshot::Sender<WaggleAggregateOutcome>,
        ) {
            self.aggregates
                .lock()
                .push((aggregate_id, aggregate, outcome_tx));
        }

        fn report_peer(&self, peer_id: PeerId, _action: PeerAction, msg: &'static str) {
            self.reports.lock().push((peer_id, msg));
        }
    }

    /// What a service that is run is controlled with, see `Rig::with_controls`. The service
    /// ends once this is dropped.
    struct Controls {
        _messages: mpsc::Sender<AggregateDisseminationMessage<E>>,
        /// The events of the topic.
        events: async_channel::Sender<TopicEvent>,
        _unsubscribe: oneshot::Sender<()>,
    }

    /// An aggregate dissemination service a second into `SLOT`, to pass the messages of peers to.
    struct Rig {
        service: AggregateDisseminationService<E, ManualSlotClock, Arc<MockProcessor>>,
        processor: Arc<MockProcessor>,
    }

    impl Rig {
        /// Returns a service with the push phase and the request delay of this node.
        fn new() -> Self {
            Self::with_timing(Timing::default())
        }

        /// Returns a service with the push phase and the request delay of `timing`, which is not
        /// run: the cases call what it does.
        fn with_timing(timing: Timing) -> Self {
            Self::with_controls(timing).0
        }

        /// Returns a service with the push phase and the request delay of `timing`, and what a
        /// case that runs it controls it with.
        fn with_controls(timing: Timing) -> (Self, Controls) {
            let slot_duration = Duration::from_secs(12);
            let slot_clock = ManualSlotClock::new(Slot::new(0), Duration::ZERO, slot_duration);
            // Past the clock disparity that tracking windows allow for, so that the slots before
            // and after are told apart.
            slot_clock
                .set_current_time(slot_duration * SLOT.as_u64() as u32 + Duration::from_secs(1));
            let processor = Arc::new(MockProcessor::default());
            let (messages, message_recv) = mpsc::channel(1);
            let (events, topic_events) = async_channel::unbounded();
            let (unsubscribe_tx, unsubscribe) = oneshot::channel();
            let service = AggregateDisseminationService {
                fork_digest: [0; 4],
                epochs: (Epoch::new(0), None),
                message_recv,
                topic_events,
                unsubscribe,
                experiment: None,
                processor: processor.clone(),
                slot_clock,
                clock_disparity: Duration::from_millis(500),
                tracked_slots_after_own: 2,
                next_clean_up: Instant::now(),
                timing,
                requests_pending: false,
                peers: TopicPeers::new(),
                aggregates: HashMap::new(),
                aggregators: HashMap::new(),
                header_verdicts: FuturesUnordered::new(),
                aggregate_outcomes: FuturesUnordered::new(),
                service_observations: FuturesUnordered::new(),
            };
            let controls = Controls {
                _messages: messages,
                events,
                _unsubscribe: unsubscribe_tx,
            };
            (Rig { service, processor }, controls)
        }

        /// Adds a peer we are mutually subscribed with, see `add_peer`.
        fn add_peer(&mut self) -> (PeerId, SentMessages) {
            add_peer(&mut self.service.peers)
        }

        /// The state of the tracked aggregate `id`.
        fn aggregate(&mut self, id: AggregateId) -> &mut Aggregate<E> {
            self.service.aggregates.get_mut(&id).unwrap()
        }

        fn tracks(&self, id: AggregateId) -> bool {
            self.service.aggregates.contains_key(&id)
        }

        fn holds_header(&self, id: AggregateId) -> bool {
            self.service
                .aggregates
                .get(&id)
                .is_some_and(|aggregate| matches!(aggregate.header, Header::Held(_)))
        }

        fn holds_chunk(&self, id: AggregateId, index: usize) -> bool {
            self.service
                .aggregates
                .get(&id)
                .is_some_and(|aggregate| matches!(aggregate.chunks[index], Chunk::Valid { .. }))
        }

        /// Makes us hold the header and the chunks at `valid` of `aggregate`, as if peers sent
        /// them to us a while ago: the push phase of the aggregate is over.
        fn hold(&mut self, aggregate: &TestAggregate, valid: &[usize]) {
            let id = aggregate.id;
            let mut held = aggregate.held(valid);
            held.first_chunk_at = Instant::now().checked_sub(PUSH_PHASE);
            assert!(held.first_chunk_at.is_some());
            self.service.aggregates.insert(id, held);
            self.service.aggregators.insert(
                (id.slot, id.aggregator_index),
                Aggregator {
                    tracked: TrackedAggregates::Held(id.header_root),
                    ..Aggregator::default()
                },
            );
        }

        /// Passes a message of `peer_id` about the aggregate `id` to the service.
        fn receive(
            &mut self,
            peer_id: PeerId,
            id: AggregateId,
            metadata: Option<ProofChunkMetadata<E>>,
            piece: Option<Piece<E>>,
        ) {
            let message = Message {
                id,
                metadata,
                piece,
                service: None,
            };
            self.service.handle_message(peer_id, message);
        }

        /// Returns the number of headers the beacon processor is to verify.
        fn headers_to_verify(&self) -> usize {
            self.processor.headers.lock().len()
        }

        /// Makes the beacon processor reach `verdict` on the header it was first handed, and
        /// passes the verdict to the service. Without one, the beacon processor drops the header.
        async fn verdict(&mut self, verdict: Option<AggregateHeaderVerdict>) {
            let (_, verdict_tx) = self.processor.headers.lock().remove(0);
            if let Some(verdict) = verdict {
                verdict_tx.send(verdict).unwrap();
            } else {
                drop(verdict_tx);
            }
            let (id, verdict) = self.service.header_verdicts.next().await.unwrap();
            self.service.on_header_verdict(id, verdict);
        }

        /// Makes us hold the header of `aggregate` and its chunk at `index`, by receiving them
        /// from `peer_id`.
        async fn receive_first_chunk(
            &mut self,
            peer_id: PeerId,
            aggregate: &TestAggregate,
            index: usize,
        ) {
            self.receive(
                peer_id,
                aggregate.id,
                None,
                Some(aggregate.piece(index, true)),
            );
            self.verdict(Some(AggregateHeaderVerdict::Valid)).await;
            assert!(self.holds_header(aggregate.id));
            assert!(self.holds_chunk(aggregate.id, index));
        }

        /// Returns the reassembled aggregates handed to the beacon processor since the last call.
        fn reassembled(&mut self) -> Vec<AggregateToProcess> {
            std::mem::take(&mut *self.processor.aggregates.lock())
        }

        /// Passes the outcome of a reassembled aggregate, sent on `outcome_tx`, to the service.
        async fn outcome(
            &mut self,
            outcome_tx: oneshot::Sender<WaggleAggregateOutcome>,
            outcome: WaggleAggregateOutcome,
        ) {
            outcome_tx.send(outcome).unwrap();
            let (id, outcome) = self.service.aggregate_outcomes.next().await.unwrap();
            self.service.on_aggregate_outcome(id, outcome);
        }

        /// Sets the clock of the service to the start of `slot`, plus the clock disparity that
        /// tracking windows allow for, and does the clean up that the service does periodically.
        fn clean_up_in_slot(&mut self, slot: Slot) {
            let slot_clock = &self.service.slot_clock;
            slot_clock.set_current_time(
                slot_clock.slot_duration() * slot.as_u64() as u32 + self.service.clock_disparity,
            );
            self.service.clean_up();
        }

        /// Returns the peers the service reported since the last call, with the reasons.
        fn reports(&mut self) -> Vec<(PeerId, &'static str)> {
            std::mem::take(&mut *self.processor.reports.lock())
        }
    }

    #[tokio::test(start_paused = true)]
    async fn the_first_chunk_brings_the_header() {
        // The chunks are pushed on, and the chunk we lack is requested only later: that takes a
        // push phase and a request delay.
        if PUSH_PHASE.is_zero() || REQUEST_DELAY.is_zero() {
            return;
        }
        let mut rig = Rig::new();
        let aggregate = TestAggregate::default();
        let id = aggregate.id;
        let sender = PeerId::random();
        let (other, other_receiver) = rig.add_peer();

        // We never heard of the aggregate. Its first chunk comes with the header, which is
        // handed to the beacon processor. Until its verdict is in, nothing is kept.
        rig.receive(sender, id, None, Some(aggregate.piece(3, true)));
        assert_eq!(rig.headers_to_verify(), 1);
        assert_eq!(rig.processor.headers.lock()[0].0, aggregate.signed_header);
        assert!(rig.tracks(id));
        assert!(!rig.holds_header(id) && !rig.holds_chunk(id, 3));

        // What peers send in the meantime is held back: the next chunks of the sender, which
        // come without the header, and what another peer tells us.
        rig.receive(sender, id, None, Some(aggregate.piece(4, false)));
        rig.receive(other, id, Some(metadata(&[5], &[])), None);
        assert_eq!(rig.headers_to_verify(), 1);
        assert!(!rig.holds_chunk(id, 4));

        // The header is valid, so it is kept, along with the chunk it arrived with. What was
        // held back is handled.
        rig.verdict(Some(AggregateHeaderVerdict::Valid)).await;
        assert!(rig.holds_header(id));
        assert!(rig.holds_chunk(id, 3) && rig.holds_chunk(id, 4));
        assert_eq!(rig.aggregate(id).peers[&other].has, Some(bitmap(&[5])));
        assert!(rig.reports().is_empty());

        // The chunks are pushed on to the other peer as they become valid, the first one with
        // the header. What we have goes along with the first one that waggle sends, as of then.
        let messages = sent(&other_receiver);
        assert_eq!(messages.len(), 2);
        for (message, index) in messages.iter().zip([3, 4]) {
            let piece = message.piece.as_ref().unwrap();
            assert_eq!(piece.chunk.index, index);
            assert_eq!(piece.signed_header.is_some(), index == 3);
        }
        let metadata = messages[0].metadata.as_ref().unwrap();
        assert_eq!(indices(&metadata.have), vec![3, 4]);
        assert!(metadata.request.is_zero());
        assert!(messages[1].metadata.is_none());

        // Once the request delay passed, the other peer is asked for the chunk it has.
        rig.service.request_missing_chunks(false);
        assert!(other_receiver.try_recv().is_none());
        tokio::time::advance(REQUEST_DELAY).await;
        rig.service.request_missing_chunks(true);
        let messages = sent(&other_receiver);
        assert_eq!(messages.len(), 1);
        assert!(messages[0].piece.is_none());
        let request = messages[0].metadata.as_ref().unwrap();
        assert_eq!(indices(&request.have), vec![3, 4]);
        assert_eq!(indices(&request.request), vec![5]);

        // From now on, a header that comes with a chunk is ignored without checking it, even if
        // it is not the header of the aggregate.
        let other_aggregate = TestAggregate::new(SLOT, AGGREGATOR + 1, &[0]);
        let mut piece = aggregate.piece(6, false);
        piece.signed_header = Some(other_aggregate.signed_header.clone());
        rig.receive(PeerId::random(), id, None, Some(piece));
        assert!(rig.holds_chunk(id, 6));
        assert_eq!(rig.headers_to_verify(), 0);
        assert!(rig.reports().is_empty());
    }

    #[tokio::test]
    async fn an_invalid_header_is_penalized() {
        let mut rig = Rig::new();
        let aggregate = TestAggregate::default();
        let id = aggregate.id;
        let (liar, honest) = (PeerId::random(), PeerId::random());

        rig.receive(liar, id, None, Some(aggregate.piece(3, true)));
        // Held back, and handled once the verdict is in.
        rig.receive(honest, id, None, Some(aggregate.piece(4, true)));
        rig.verdict(Some(AggregateHeaderVerdict::Rejected)).await;

        // Neither the header nor the chunk is kept, and the sender is penalized.
        assert_eq!(rig.reports(), vec![(liar, "waggle_invalid_header")]);
        assert!(!rig.holds_header(id) && !rig.holds_chunk(id, 3));
        // The peer is ignored for the rest of the aggregate.
        rig.receive(liar, id, None, Some(aggregate.piece(5, true)));
        assert!(rig.reports().is_empty());

        // The header that the other peer sent is verified in turn. The beacon processor may
        // reach another verdict, e.g. as its head changed.
        assert_eq!(rig.headers_to_verify(), 1);
        rig.verdict(Some(AggregateHeaderVerdict::Valid)).await;
        assert!(rig.holds_header(id) && rig.holds_chunk(id, 4));
        assert!(rig.reports().is_empty());
    }

    #[tokio::test]
    async fn an_unverified_header_is_dropped_without_penalty() {
        let mut rig = Rig::new();
        let aggregate = TestAggregate::default();
        let id = aggregate.id;
        let peer_id = PeerId::random();

        for verdict in [Some(AggregateHeaderVerdict::Ignored), None] {
            rig.receive(PeerId::random(), id, None, Some(aggregate.piece(3, true)));
            rig.verdict(verdict).await;
            assert!(rig.tracks(id));
            assert!(!rig.holds_header(id) && !rig.holds_chunk(id, 3));
            assert!(rig.reports().is_empty());
        }

        // Another peer brings the header.
        rig.receive_first_chunk(peer_id, &aggregate, 3).await;
        assert!(rig.reports().is_empty());
    }

    #[tokio::test(start_paused = true)]
    async fn no_chunk_is_requested_from_a_peer_that_leaves_out_the_header_we_lack() {
        let mut rig = Rig::new();
        let aggregate = TestAggregate::default();
        let id = aggregate.id;
        let (sent_header, sent_header_receiver) = rig.add_peer();
        let (left_out_header, left_out_header_receiver) = rig.add_peer();
        let (other, other_receiver) = rig.add_peer();
        let all_chunks = (0..E::total_proof_chunks()).collect::<Vec<_>>();
        for peer_id in [sent_header, left_out_header] {
            rig.receive(peer_id, id, Some(metadata(&all_chunks, &[])), None);
        }

        // A peer sends us the header, which the beacon processor does not verify, so it is not
        // kept. Another one sends a chunk without the header, as it assumes that we hold it.
        rig.receive(sent_header, id, None, Some(aggregate.piece(3, true)));
        rig.verdict(None).await;
        rig.receive(left_out_header, id, None, Some(aggregate.piece(4, false)));
        assert!(!rig.holds_header(id));

        // Neither sends the header again, so their chunks are of no use until another peer
        // brings it. None are requested from them.
        tokio::time::advance(REQUEST_DELAY).await;
        rig.service.request_missing_chunks(true);
        assert!(sent(&sent_header_receiver).is_empty());
        assert!(sent(&left_out_header_receiver).is_empty());

        // A peer that may still bring the header is asked.
        rig.receive(other, id, Some(metadata(&[5], &[])), None);
        rig.service.request_missing_chunks(false);
        assert_eq!(requested_chunks(&other_receiver), vec![5]);
        assert!(sent(&sent_header_receiver).is_empty());
        rig.receive_first_chunk(other, &aggregate, 5).await;

        // Once we hold the header, the chunks of the first two are requested as well.
        rig.service.request_missing_chunks(false);
        for receiver in [&sent_header_receiver, &left_out_header_receiver] {
            assert_eq!(requested_chunks(receiver).len(), MAX_REQUESTS_PER_PEER);
        }
        assert!(rig.reports().is_empty());
    }

    #[tokio::test(start_paused = true)]
    async fn the_header_is_not_requested_while_we_are_syncing() {
        let mut rig = Rig::new();
        let lacking = TestAggregate::default();
        let held = TestAggregate::new(SLOT, AGGREGATOR + 1, &[0]);
        let (peer_id, receiver) = rig.add_peer();
        // The clean up is due right away.
        rig.service.on_wake();

        // A peer announces chunks of two aggregates. We hold the header of one of them.
        rig.hold(&held, &[0]);
        rig.receive(peer_id, held.id, Some(metadata(&[0, 1], &[])), None);
        rig.receive(peer_id, lacking.id, Some(metadata(&[1], &[])), None);
        sent(&receiver);

        // We are syncing, so the beacon processor would drop the header that the first chunk of
        // the other one brings, and the peer would not send it again. No chunk of that one is
        // requested.
        *rig.processor.syncing.lock() = true;
        tokio::time::advance(REQUEST_DELAY).await;
        rig.service.request_missing_chunks(false);
        let requests = sent(&receiver);
        assert_eq!(requests.len(), 1);
        assert_eq!(requests[0].id, held.id);

        // Nothing tells the service once we are synced, so it wakes up to try again.
        let now = Instant::now();
        assert_eq!(
            rig.aggregate(lacking.id).next_wake(now),
            Some(now + HEADER_RETRY_DELAY)
        );
        tokio::time::advance(HEADER_RETRY_DELAY).await;
        rig.service.on_wake();
        assert!(sent(&receiver).iter().all(|message| message.id == held.id));

        // Once we are synced, the chunk is requested, and brings the header.
        *rig.processor.syncing.lock() = false;
        let now = Instant::now();
        assert_eq!(
            rig.aggregate(lacking.id).next_wake(now),
            Some(now + HEADER_RETRY_DELAY)
        );
        tokio::time::advance(HEADER_RETRY_DELAY).await;
        rig.service.on_wake();
        let requests = sent(&receiver)
            .into_iter()
            .filter(|message| message.id == lacking.id)
            .collect::<Vec<_>>();
        assert_eq!(requests.len(), 1);
        let request = requests[0].metadata.as_ref().unwrap();
        assert!(request.have.is_zero());
        assert_eq!(indices(&request.request), vec![1]);
    }

    #[tokio::test]
    async fn a_header_other_than_the_one_named_is_rejected() {
        let mut rig = Rig::new();
        let aggregate = TestAggregate::default();
        // The header of the aggregate of another aggregator, of another slot, and one that
        // differs in its attesters only.
        for other in [
            TestAggregate::new(SLOT, AGGREGATOR + 1, &[0, 1, 2]),
            TestAggregate::new(SLOT - 1, AGGREGATOR, &[0, 1, 2]),
            TestAggregate::new(SLOT, AGGREGATOR, &[0, 1]),
        ] {
            let peer_id = PeerId::random();
            rig.receive(peer_id, aggregate.id, None, Some(other.piece(3, true)));
            assert_eq!(rig.reports(), vec![(peer_id, "waggle_header_mismatch")]);
            // The header is not even verified.
            assert_eq!(rig.headers_to_verify(), 0);
        }
        assert!(!rig.holds_header(aggregate.id));
    }

    #[tokio::test]
    async fn chunks_without_header_are_ignored_until_we_hold_it() {
        let mut rig = Rig::new();
        let aggregate = TestAggregate::default();
        let id = aggregate.id;
        let peer_id = PeerId::random();

        // The peer assumes that we hold the header. We can't verify the chunk, so it is dropped,
        // without penalty.
        rig.receive(peer_id, id, None, Some(aggregate.piece(3, false)));
        assert!(rig.tracks(id));
        assert!(!rig.holds_chunk(id, 3));
        assert_eq!(rig.headers_to_verify(), 0);
        assert!(rig.reports().is_empty());

        // The header comes with the first chunk of another peer.
        rig.receive_first_chunk(PeerId::random(), &aggregate, 4)
            .await;
        // The first peer may send its chunk again, as we never kept it.
        rig.receive(peer_id, id, None, Some(aggregate.piece(3, false)));
        assert!(rig.holds_chunk(id, 3));
        assert!(rig.reports().is_empty());
    }

    #[tokio::test]
    async fn invalid_chunks_are_rejected_and_their_sender_ignored() {
        let mut rig = Rig::new();
        let aggregate = TestAggregate::default();
        let id = aggregate.id;

        // The chunk doesn't fit the header it comes with, so the header is not even verified.
        let peer_id = PeerId::random();
        let piece = Piece {
            chunk: aggregate.altered_chunk(3),
            ..aggregate.piece(3, true)
        };
        rig.receive(peer_id, id, None, Some(piece));
        assert_eq!(rig.reports(), vec![(peer_id, "waggle_invalid_chunk")]);
        assert_eq!(rig.headers_to_verify(), 0);
        assert!(!rig.holds_header(id));

        // The chunk doesn't fit the header we hold.
        rig.receive_first_chunk(PeerId::random(), &aggregate, 0)
            .await;
        let peer_id = PeerId::random();
        let piece = Piece {
            chunk: aggregate.altered_chunk(3),
            ..aggregate.piece(3, false)
        };
        rig.receive(peer_id, id, None, Some(piece));
        assert!(!rig.holds_chunk(id, 3));
        assert_eq!(rig.reports(), vec![(peer_id, "waggle_invalid_chunk")]);

        // The peer is ignored for the rest of the aggregate, also if it sends a valid chunk.
        rig.receive(peer_id, id, None, Some(aggregate.piece(4, false)));
        assert!(!rig.holds_chunk(id, 4));
        assert!(rig.reports().is_empty());

        // A chunk that differs from the one we hold is invalid too.
        let peer_id = PeerId::random();
        let piece = Piece {
            chunk: aggregate.altered_chunk(0),
            ..aggregate.piece(0, false)
        };
        rig.receive(peer_id, id, None, Some(piece));
        assert_eq!(rig.reports(), vec![(peer_id, "waggle_invalid_chunk")]);

        // And a chunk at another index than the one it was committed at.
        let peer_id = PeerId::random();
        let mut chunk = (*aggregate.chunks[5]).clone();
        chunk.index = 6;
        let piece = Piece {
            signed_header: None,
            chunk: Arc::new(chunk),
        };
        rig.receive(peer_id, id, None, Some(piece));
        assert_eq!(rig.reports(), vec![(peer_id, "waggle_invalid_chunk")]);
    }

    #[tokio::test]
    async fn a_chunk_sent_twice_is_penalized() {
        let mut rig = Rig::new();
        let aggregate = TestAggregate::default();
        let id = aggregate.id;
        let peer_id = PeerId::random();
        rig.receive_first_chunk(peer_id, &aggregate, 3).await;

        // The chunk that came with the header.
        rig.receive(peer_id, id, None, Some(aggregate.piece(3, false)));
        assert_eq!(rig.reports(), vec![(peer_id, "waggle_duplicate_chunk")]);

        // Another peer may send a chunk we hold already, once.
        let peer_id = PeerId::random();
        rig.receive(peer_id, id, None, Some(aggregate.piece(3, false)));
        assert!(rig.reports().is_empty());
        assert!(rig.aggregate(id).peers[&peer_id].holds_header());
        rig.receive(peer_id, id, None, Some(aggregate.piece(3, false)));
        assert_eq!(rig.reports(), vec![(peer_id, "waggle_duplicate_chunk")]);
    }

    #[tokio::test]
    async fn a_chunk_with_an_index_out_of_bounds_is_penalized() {
        let mut rig = Rig::new();
        let aggregate = TestAggregate::default();
        rig.receive_first_chunk(PeerId::random(), &aggregate, 0)
            .await;

        // The inclusion proof of the chunk at index 3 fits the index 3 + 64 as well: it only
        // binds the low bits of the index.
        let peer_id = PeerId::random();
        let mut chunk = (*aggregate.chunks[3]).clone();
        chunk.index += E::total_proof_chunks() as u8;
        assert!(chunk.verify_inclusion_proof(aggregate.signed_header.message.proof_chunks_root));
        let piece = Piece {
            signed_header: None,
            chunk: Arc::new(chunk),
        };
        rig.receive(peer_id, aggregate.id, None, Some(piece));

        assert_eq!(
            rig.reports(),
            vec![(peer_id, "waggle_chunk_index_out_of_bounds")]
        );
        assert!(!rig.holds_chunk(aggregate.id, 3));
    }

    #[tokio::test]
    async fn the_aggregate_is_handed_over_once_every_chunk_is_valid() {
        let mut rig = Rig::new();
        let aggregate = TestAggregate::default();
        let id = aggregate.id;
        let peer_id = PeerId::random();
        rig.receive_first_chunk(peer_id, &aggregate, 0).await;

        let last = E::total_proof_chunks() - 1;
        for index in 1..last {
            rig.receive(peer_id, id, None, Some(aggregate.piece(index, false)));
        }
        assert!(!rig.aggregate(id).complete);
        assert!(rig.reassembled().is_empty());

        // The last chunk completes the proof. The aggregate is handed to the beacon processor,
        // as the aggregator signed it.
        rig.receive(peer_id, id, None, Some(aggregate.piece(last, false)));
        assert!(rig.aggregate(id).complete);
        let mut reassembled = rig.reassembled();
        assert_eq!(reassembled.len(), 1);
        let (reassembled_id, reassembled_aggregate, outcome_tx) = reassembled.remove(0);
        assert_eq!(reassembled_id, id);
        assert_eq!(
            reassembled_aggregate,
            SignedAggregateAndProof::Pq(aggregate.signed_aggregate.clone())
        );

        // It is handed over once, also if peers keep sending its chunks.
        rig.receive(
            PeerId::random(),
            id,
            None,
            Some(aggregate.piece(last, false)),
        );
        assert!(rig.reassembled().is_empty());

        // It is valid, so its chunks are served.
        rig.outcome(outcome_tx, WaggleAggregateOutcome::Valid).await;
        let (requester, receiver) = rig.add_peer();
        rig.receive(requester, id, Some(metadata(&[], &[7])), None);
        assert_eq!(sent_chunks(&receiver), vec![7]);
        assert!(rig.reports().is_empty());
    }

    /// Returns the header and the chunks of an aggregate like `aggregate`, whose aggregator
    /// commits to chunks other than the ones its proof is split into: the first chunk gives its
    /// last byte to the second.
    fn non_canonical(aggregate: &TestAggregate) -> TestAggregate {
        let mut chunks = aggregate
            .chunks
            .iter()
            .map(|chunk| chunk.chunk.to_vec())
            .collect::<Vec<_>>();
        let moved = chunks[0].pop().unwrap();
        chunks[1].insert(0, moved);

        let depth = E::proof_chunk_inclusion_proof_depth();
        let leaves = chunks
            .iter()
            .map(|chunk| Hash256::from(ethereum_hashing::hash_fixed(chunk)))
            .collect::<Vec<_>>();
        let tree = MerkleTree::create(&leaves, depth);
        let chunks = chunks
            .into_iter()
            .enumerate()
            .map(|(index, chunk)| {
                Arc::new(ProofChunk::<E> {
                    index: index as u8,
                    chunk: VariableList::new(chunk).unwrap(),
                    chunk_inclusion_proof: FixedVector::new(
                        tree.generate_proof(index, depth).unwrap().1,
                    )
                    .unwrap(),
                })
            })
            .collect::<Vec<_>>();
        let message = AggregateHeader {
            proof_chunks_root: tree.hash(),
            ..aggregate.signed_header.message.clone()
        };
        TestAggregate {
            id: AggregateId::from_header(&message),
            signed_aggregate: aggregate.signed_aggregate.clone(),
            signed_header: Arc::new(SignedAggregateHeader {
                message,
                signature: XmssSignature::empty(),
            }),
            chunks,
        }
    }

    #[tokio::test]
    async fn a_proof_that_is_not_split_into_its_chunks_is_not_handed_over() {
        let mut rig = Rig::new();
        let aggregate = non_canonical(&TestAggregate::default());
        let id = aggregate.id;
        let peer_id = PeerId::random();

        // Every chunk is valid: the aggregator committed to it.
        rig.receive_first_chunk(peer_id, &aggregate, 0).await;
        for index in 1..E::total_proof_chunks() {
            rig.receive(peer_id, id, None, Some(aggregate.piece(index, false)));
            assert!(rig.holds_chunk(id, index));
        }

        // The aggregate is invalid all the same. No peer is penalized: until we held every
        // chunk, none of them could tell.
        assert!(rig.aggregate(id).complete && rig.aggregate(id).invalid);
        assert!(rig.reassembled().is_empty());
        assert!(rig.reports().is_empty());

        // Its chunks are no longer served.
        let (requester, receiver) = rig.add_peer();
        rig.receive(requester, id, Some(metadata(&[], &[7])), None);
        assert!(receiver.try_recv().is_none());
    }

    #[tokio::test]
    async fn the_chunks_of_a_rejected_aggregate_are_no_longer_served() {
        let mut rig = Rig::new();
        let aggregate = TestAggregate::default();
        let id = aggregate.id;
        let peer_id = PeerId::random();
        rig.receive_first_chunk(peer_id, &aggregate, 0).await;
        for index in 1..E::total_proof_chunks() {
            rig.receive(peer_id, id, None, Some(aggregate.piece(index, false)));
        }
        let (_, _, outcome_tx) = rig.reassembled().remove(0);

        // While the beacon processor verifies the proof, the chunks are served.
        let (requester, receiver) = rig.add_peer();
        rig.receive(requester, id, Some(metadata(&[], &[7])), None);
        assert_eq!(sent_chunks(&receiver), vec![7]);

        // The proof is invalid. No peer is penalized for it.
        rig.outcome(outcome_tx, WaggleAggregateOutcome::Invalid)
            .await;
        assert!(rig.aggregate(id).invalid);
        rig.receive(requester, id, Some(metadata(&[], &[8])), None);
        assert!(receiver.try_recv().is_none());
        assert!(rig.reports().is_empty());
    }

    #[tokio::test]
    async fn a_peer_that_lost_a_chunk_is_penalized() {
        let mut rig = Rig::new();
        let aggregate = TestAggregate::default();
        let id = aggregate.id;
        let peer_id = PeerId::random();

        // A peer has more chunks over time.
        rig.receive(peer_id, id, Some(metadata(&[1], &[])), None);
        rig.receive(peer_id, id, Some(metadata(&[1, 2], &[])), None);
        assert!(rig.reports().is_empty());

        // It never has fewer.
        rig.receive(peer_id, id, Some(metadata(&[2], &[])), None);
        assert_eq!(rig.reports(), vec![(peer_id, "waggle_lost_chunk")]);
    }

    #[tokio::test]
    async fn requested_chunks_are_served_once_and_the_first_one_with_the_header() {
        let mut rig = Rig::new();
        let aggregate = TestAggregate::default();
        let id = aggregate.id;
        rig.hold(&aggregate, &[1, 2, 3]);
        let (peer_id, receiver) = rig.add_peer();

        // The peer holds no chunk, and requests one we have, and one we lack.
        rig.receive(peer_id, id, Some(metadata(&[], &[1, 5])), None);

        // We send the one we have, along with the header, and with what we have, as the peer
        // doesn't know yet.
        let messages = sent(&receiver);
        assert_eq!(messages.len(), 1);
        let piece = messages[0].piece.as_ref().unwrap();
        assert_eq!(piece.chunk.index, 1);
        assert_eq!(piece.signed_header, Some(aggregate.signed_header.clone()));
        assert_eq!(
            indices(&messages[0].metadata.as_ref().unwrap().have),
            vec![1, 2, 3]
        );
        // A chunk served on request is no push.
        assert_eq!(pushes(rig.aggregate(id), 1), 0);

        // The next chunk comes without the header, as we sent it before.
        rig.receive(peer_id, id, Some(metadata(&[], &[2])), None);
        let messages = sent(&receiver);
        assert_eq!(messages.len(), 1);
        let piece = messages[0].piece.as_ref().unwrap();
        assert_eq!(piece.chunk.index, 2);
        assert!(piece.signed_header.is_none());

        // No chunk is sent to the peer again.
        rig.receive(peer_id, id, Some(metadata(&[], &[1])), None);
        assert!(sent(&receiver).is_empty());
        assert!(rig.reports().is_empty());

        // A peer that announces a chunk holds the header.
        let (peer_id, receiver) = rig.add_peer();
        rig.receive(peer_id, id, Some(metadata(&[9], &[3])), None);
        let messages = sent(&receiver);
        assert_eq!(messages.len(), 1);
        assert!(messages[0].piece.as_ref().unwrap().signed_header.is_none());
    }

    #[tokio::test]
    async fn requests_for_held_chunks_are_penalized() {
        let mut rig = Rig::new();
        let aggregate = TestAggregate::default();
        let id = aggregate.id;
        rig.hold(&aggregate, &[1]);

        // The peer requests a chunk it claims to have.
        let (peer_id, receiver) = rig.add_peer();
        rig.receive(peer_id, id, Some(metadata(&[1], &[1])), None);
        assert_eq!(
            rig.reports(),
            vec![(peer_id, "waggle_request_for_held_chunk")]
        );
        assert!(sent(&receiver).is_empty());

        // The peer requests a chunk it sent us.
        let (peer_id, receiver) = rig.add_peer();
        rig.receive(peer_id, id, None, Some(aggregate.piece(3, false)));
        rig.receive(peer_id, id, Some(metadata(&[], &[3])), None);
        assert_eq!(
            rig.reports(),
            vec![(peer_id, "waggle_request_for_held_chunk")]
        );
        assert!(sent(&receiver).is_empty());
    }

    #[tokio::test]
    async fn a_valid_chunk_is_kept_even_if_its_metadata_is_rejected() {
        let mut rig = Rig::new();
        let aggregate = TestAggregate::default();
        let id = aggregate.id;
        rig.hold(&aggregate, &[1]);
        let peer_id = PeerId::random();

        // The chunk is valid whoever sent it, and whatever else the message carries.
        let piece = aggregate.piece(3, false);
        rig.receive(peer_id, id, Some(metadata(&[3], &[3])), Some(piece));
        assert_eq!(
            rig.reports(),
            vec![(peer_id, "waggle_request_for_held_chunk")]
        );
        assert!(rig.holds_chunk(id, 3));
    }

    #[tokio::test]
    async fn metadata_is_answered_with_the_chunks_it_requests_only() {
        let mut rig = Rig::new();
        let aggregate = TestAggregate::default();
        let id = aggregate.id;
        rig.hold(&aggregate, &[1]);
        let (peer_id, receiver) = rig.add_peer();
        let (sender_id, sender_receiver) = rig.add_peer();

        // A peer tells us what it has. That is not answered with what we have, and no round of
        // announcements is made for it either: the peer is told by the rounds that are made as
        // what we have changes, like any other peer.
        rig.receive(peer_id, id, Some(metadata(&[], &[])), None);
        assert!(!rig.aggregate(id).announcement_pending);
        rig.service.flush_announcements();
        assert!(receiver.try_recv().is_none());
        assert!(sender_receiver.try_recv().is_none());

        // Unless it requests a chunk, which what we have goes along with.
        rig.receive(peer_id, id, Some(metadata(&[], &[1])), None);
        let messages = sent(&receiver);
        assert_eq!(messages.len(), 1);
        assert_eq!(messages[0].piece.as_ref().unwrap().chunk.index, 1);
        assert_eq!(
            indices(&messages[0].metadata.as_ref().unwrap().have),
            vec![1]
        );
        assert!(!rig.aggregate(id).announcement_pending);

        // A peer sends a chunk, with its metadata. That is not answered either: the chunk makes
        // a round of announcements, which tells our peers what we have by now once the burst
        // is over.
        rig.receive(
            sender_id,
            id,
            Some(metadata(&[2], &[])),
            Some(aggregate.piece(2, false)),
        );
        assert!(rig.holds_chunk(id, 2));
        assert!(sent(&sender_receiver).is_empty());
        assert!(rig.aggregate(id).announcement_pending);
        rig.service.flush_announcements();
        for receiver in [&receiver, &sender_receiver] {
            let messages = sent(receiver);
            assert_eq!(messages.len(), 1);
            assert!(messages[0].piece.is_none());
            assert_eq!(
                indices(&messages[0].metadata.as_ref().unwrap().have),
                vec![1, 2]
            );
        }
        assert!(rig.reports().is_empty());
    }

    #[tokio::test]
    async fn aggregates_of_ineligible_aggregators_are_rejected() {
        let mut rig = Rig::new();
        let aggregate = TestAggregate::default();
        rig.processor.ineligible.lock().insert(AGGREGATOR);
        let peer_id = PeerId::random();

        // Whatever the message carries.
        rig.receive(peer_id, aggregate.id, Some(metadata(&[1], &[])), None);
        assert_eq!(
            rig.reports(),
            vec![(peer_id, "waggle_ineligible_aggregator")]
        );
        rig.receive(peer_id, aggregate.id, None, Some(aggregate.piece(3, true)));
        assert_eq!(
            rig.reports(),
            vec![(peer_id, "waggle_ineligible_aggregator")]
        );
        assert!(!rig.tracks(aggregate.id));
        assert_eq!(rig.headers_to_verify(), 0);
        assert!(rig.service.aggregators.is_empty());
    }

    #[tokio::test]
    async fn aggregates_are_ignored_while_the_aggregators_are_unknown() {
        let mut rig = Rig::new();
        let aggregate = TestAggregate::default();
        *rig.processor.committees_unknown.lock() = true;
        let peer_id = PeerId::random();

        rig.receive(peer_id, aggregate.id, None, Some(aggregate.piece(3, true)));
        assert!(!rig.tracks(aggregate.id));
        assert_eq!(rig.headers_to_verify(), 0);
        assert!(rig.reports().is_empty());

        // Once our head caught up, the aggregate is tracked.
        *rig.processor.committees_unknown.lock() = false;
        rig.receive(peer_id, aggregate.id, Some(metadata(&[1], &[])), None);
        assert!(rig.tracks(aggregate.id));
    }

    #[tokio::test]
    async fn aggregates_are_tracked_in_their_tracking_window_only() {
        let mut rig = Rig::new();
        let peer_id = PeerId::random();

        // Not the ones of future slots, nor the ones that can no longer be included in time.
        // Peers may send them, as their clocks differ from ours.
        for slot in [SLOT + 1, SLOT - 3] {
            let aggregate = TestAggregate::new(slot, AGGREGATOR, &[0]);
            rig.receive(peer_id, aggregate.id, Some(metadata(&[1], &[])), None);
            rig.receive(peer_id, aggregate.id, None, Some(aggregate.piece(3, true)));
            assert!(!rig.tracks(aggregate.id));
        }
        // The ones of the current slot and the two before are.
        let aggregates = [SLOT, SLOT - 1, SLOT - 2].map(|slot| {
            let aggregate = TestAggregate::new(slot, AGGREGATOR, &[0]);
            rig.receive(peer_id, aggregate.id, Some(metadata(&[1], &[])), None);
            assert!(rig.tracks(aggregate.id));
            aggregate
        });
        assert!(rig.reports().is_empty());
        assert_eq!(rig.headers_to_verify(), 0);

        // As the window moves on, they are dropped.
        rig.clean_up_in_slot(SLOT + 1);
        assert!(rig.tracks(aggregates[0].id) && rig.tracks(aggregates[1].id));
        assert!(!rig.tracks(aggregates[2].id));
        rig.clean_up_in_slot(SLOT + 3);
        assert!(rig.service.aggregates.is_empty());
        assert!(rig.service.aggregators.is_empty());
    }

    #[tokio::test]
    async fn aggregates_of_the_epochs_of_another_fork_digest_are_ignored() {
        let mut rig = Rig::new();
        let epoch = SLOT.epoch(E::slots_per_epoch());
        let aggregate = TestAggregate::default();
        let peer_id = PeerId::random();

        // Our topic is that of a fork digest that applies from the next epoch, or that applied
        // until this one.
        for epochs in [(epoch + 1, None), (Epoch::new(0), Some(epoch))] {
            rig.service.epochs = epochs;
            rig.receive(peer_id, aggregate.id, Some(metadata(&[1], &[])), None);
            assert!(!rig.tracks(aggregate.id));
            // We don't publish on it either.
            rig.service
                .publish(aggregate.new_aggregate(), None)
                .unwrap();
            assert!(!rig.tracks(aggregate.id));
        }
        assert!(rig.reports().is_empty());

        rig.service.epochs = (epoch, Some(epoch + 1));
        rig.receive(peer_id, aggregate.id, Some(metadata(&[1], &[])), None);
        assert!(rig.tracks(aggregate.id));
    }

    #[tokio::test]
    async fn the_header_of_one_aggregate_is_held_per_slot_and_aggregator() {
        let mut rig = Rig::new();
        // The aggregator signed two headers for the slot.
        let first = TestAggregate::new(SLOT, AGGREGATOR, &[0, 1]);
        let second = TestAggregate::new(SLOT, AGGREGATOR, &[0, 1, 2]);
        assert_ne!(first.id, second.id);
        let (peer_a, peer_b) = (PeerId::random(), PeerId::random());

        // Until we hold a header, both are tracked: we can't tell which one exists.
        rig.receive(peer_a, first.id, Some(metadata(&[1], &[])), None);
        rig.receive(peer_b, second.id, Some(metadata(&[1], &[])), None);
        assert!(rig.tracks(first.id) && rig.tracks(second.id));

        // The first valid header we receive is kept, and the other aggregate dropped.
        rig.receive(peer_b, second.id, None, Some(second.piece(3, true)));
        rig.verdict(Some(AggregateHeaderVerdict::Valid)).await;
        assert!(rig.holds_header(second.id));
        assert!(!rig.tracks(first.id));

        // Messages about the other one are ignored from then on, without penalty: the peers
        // that hold its header can't tell that there is another one.
        rig.receive(peer_a, first.id, Some(metadata(&[1, 2], &[])), None);
        rig.receive(peer_a, first.id, None, Some(first.piece(3, true)));
        assert!(!rig.tracks(first.id));
        assert_eq!(rig.headers_to_verify(), 0);
        assert!(rig.reports().is_empty());

        // The aggregates of the other aggregators are not affected.
        let other = TestAggregate::new(SLOT, AGGREGATOR + 1, &[0]);
        rig.receive(peer_a, other.id, Some(metadata(&[1], &[])), None);
        assert!(rig.tracks(other.id));
    }

    #[tokio::test]
    async fn a_header_verified_after_another_one_of_its_aggregator_is_dropped() {
        let mut rig = Rig::new();
        let first = TestAggregate::new(SLOT, AGGREGATOR, &[0, 1]);
        let second = TestAggregate::new(SLOT, AGGREGATOR, &[0, 1, 2]);

        // Both headers are being verified at the same time.
        rig.receive(PeerId::random(), first.id, None, Some(first.piece(3, true)));
        rig.receive(
            PeerId::random(),
            second.id,
            None,
            Some(second.piece(3, true)),
        );
        assert_eq!(rig.headers_to_verify(), 2);

        rig.verdict(Some(AggregateHeaderVerdict::Valid)).await;
        rig.verdict(Some(AggregateHeaderVerdict::Valid)).await;
        assert!(rig.holds_header(first.id));
        assert!(!rig.tracks(second.id));
        assert!(rig.reports().is_empty());
    }

    #[tokio::test(start_paused = true)]
    async fn a_peer_may_name_one_aggregate_per_slot_and_aggregator() {
        let mut rig = Rig::new();
        let real = TestAggregate::new(SLOT, AGGREGATOR, &[0, 1]);
        let (liar, liar_receiver) = rig.add_peer();
        let (honest, _honest_receiver) = rig.add_peer();
        let made_up = |byte| AggregateId {
            header_root: Hash256::repeat_byte(byte),
            ..real.id
        };

        // A peer makes up an aggregate of an eligible aggregator. We can't tell before we hold a
        // header, so we track it, and request a chunk of it, from the peer.
        rig.receive(liar, made_up(1), Some(metadata(&[1], &[])), None);
        assert!(rig.tracks(made_up(1)));
        tokio::time::advance(REQUEST_DELAY).await;
        rig.service.request_missing_chunks(false);
        assert_eq!(requested_chunks(&liar_receiver), vec![1]);
        // Announcing an aggregate that doesn't exist is not penalized: we can't tell.
        assert!(rig.reports().is_empty());

        // It may not name another one, whatever the message carries.
        rig.receive(liar, made_up(2), Some(metadata(&[1], &[])), None);
        assert_eq!(rig.reports(), vec![(liar, "waggle_second_aggregate_id")]);
        assert!(!rig.tracks(made_up(2)));
        // From then on, nothing it tells us about the aggregator is used: not about the one it
        // named first either. It is penalized once.
        rig.receive(liar, made_up(3), Some(metadata(&[1], &[])), None);
        rig.receive(liar, made_up(1), Some(metadata(&[1, 2], &[])), None);
        rig.receive(liar, real.id, None, Some(real.piece(4, true)));
        assert_eq!(rig.service.aggregates.len(), 1);
        assert_eq!(rig.headers_to_verify(), 0);
        assert!(rig.reports().is_empty());
        // Nor is it asked for the chunks of the one it named first anymore.
        let now = Instant::now() + REQUEST_TIMEOUT * 100;
        for aggregate in rig.service.aggregates.values_mut() {
            aggregate.request_missing_chunks(&mut rig.service.peers, now);
        }
        assert!(sent(&liar_receiver).is_empty());

        // The aggregate that honest peers announce is tracked along with it.
        rig.receive(honest, real.id, Some(metadata(&[3], &[])), None);
        assert_eq!(rig.service.aggregates.len(), 2);
        assert!(rig.reports().is_empty());

        // Once we hold a header, the made up one is dropped. The peer that made it up is told
        // nothing about the one we hold, unlike a peer that named none.
        let (_, bystander_receiver) = rig.add_peer();
        rig.receive_first_chunk(honest, &real, 3).await;
        assert_eq!(rig.service.aggregates.len(), 1);
        rig.service.flush_announcements();
        assert!(!sent(&bystander_receiver).is_empty());
        assert!(sent(&liar_receiver).is_empty());

        // The aggregates of the other aggregators and slots are not affected.
        for other in [
            TestAggregate::new(SLOT, AGGREGATOR + 1, &[0]),
            TestAggregate::new(SLOT - 1, AGGREGATOR, &[0]),
        ] {
            rig.receive(liar, other.id, Some(metadata(&[1], &[])), None);
            assert!(rig.tracks(other.id));
        }
        assert!(rig.reports().is_empty());
    }

    #[tokio::test]
    async fn a_second_aggregate_is_rejected_even_if_we_hold_another_header() {
        let mut rig = Rig::new();
        // The aggregator signed two headers for the slot.
        let first = TestAggregate::new(SLOT, AGGREGATOR, &[0, 1]);
        let second = TestAggregate::new(SLOT, AGGREGATOR, &[0, 1, 2]);
        let (peer_a, peer_b) = (PeerId::random(), PeerId::random());

        // We hold the header of the first one. The second one counts as named by the peer that
        // told us about it, though its message is ignored.
        rig.receive_first_chunk(peer_a, &first, 3).await;
        rig.receive(peer_b, second.id, Some(metadata(&[1], &[])), None);
        assert!(!rig.tracks(second.id));
        assert!(rig.reports().is_empty());

        // So that peer may not name the first one.
        rig.receive(peer_b, first.id, Some(metadata(&[], &[3])), None);
        assert_eq!(rig.reports(), vec![(peer_b, "waggle_second_aggregate_id")]);
        // Neither may the peer that sent us the first one name the second one. It is done with
        // the first one too.
        rig.receive(peer_a, second.id, Some(metadata(&[1], &[])), None);
        assert_eq!(rig.reports(), vec![(peer_a, "waggle_second_aggregate_id")]);
        rig.receive(peer_a, first.id, None, Some(first.piece(4, false)));
        assert!(!rig.holds_chunk(first.id, 4));
        assert!(rig.reports().is_empty());
    }

    #[tokio::test(start_paused = true)]
    async fn nothing_is_sent_about_an_aggregate_to_peers_that_named_another_one() {
        let mut rig = Rig::new();
        // The aggregator signed two headers for the slot.
        let first = TestAggregate::new(SLOT, AGGREGATOR, &[0, 1]);
        let second = TestAggregate::new(SLOT, AGGREGATOR, &[0, 1, 2]);
        let (peer_a, receiver_a) = rig.add_peer();
        let (peer_b, _receiver_b) = rig.add_peer();
        let (_peer_c, receiver_c) = rig.add_peer();

        // A peer announces the first one, and we request a chunk of it from the peer: we named
        // the first one to it.
        rig.receive(peer_a, first.id, Some(metadata(&[1], &[])), None);
        tokio::time::advance(REQUEST_DELAY).await;
        rig.service.request_missing_chunks(false);
        assert_eq!(requested_chunks(&receiver_a), vec![1]);

        // The header of the second one reaches us before the chunk does. The peer would reject
        // what we tell it about the second one, so it is told nothing, unlike the other peers.
        rig.receive_first_chunk(peer_b, &second, 3).await;
        rig.service.flush_announcements();
        assert!(sent(&receiver_a).is_empty());
        assert!(!sent(&receiver_c).is_empty());

        // Neither is a peer that names the first one only now: it holds another header.
        let (peer_d, receiver_d) = rig.add_peer();
        rig.receive(peer_d, first.id, Some(metadata(&[1], &[])), None);
        rig.receive(peer_b, second.id, None, Some(second.piece(4, false)));
        assert!(rig.holds_chunk(second.id, 4));
        tokio::time::advance(ANNOUNCE_INTERVAL).await;
        rig.service.flush_announcements();
        assert!(sent(&receiver_a).is_empty());
        assert!(sent(&receiver_d).is_empty());
        assert!(!sent(&receiver_c).is_empty());

        // Nor are they told about the one we publish, if we hold no header yet.
        let other = TestAggregate::new(SLOT, AGGREGATOR + 1, &[0, 1]);
        let published = TestAggregate::new(SLOT, AGGREGATOR + 1, &[0, 1, 2]);
        rig.receive(peer_a, other.id, Some(metadata(&[1], &[])), None);
        rig.service
            .publish(published.new_aggregate(), None)
            .unwrap();
        assert!(sent(&receiver_a).is_empty());
        assert!(!sent(&receiver_c).is_empty());

        // The peers hold what an aggregator signed, so none of them is penalized.
        assert!(rig.reports().is_empty());
    }

    #[tokio::test]
    async fn the_header_of_a_peer_that_names_a_second_aggregate_meanwhile_is_dropped() {
        let mut rig = Rig::new();
        let first = TestAggregate::new(SLOT, AGGREGATOR, &[0, 1]);
        let second = TestAggregate::new(SLOT, AGGREGATOR, &[0, 1, 2]);
        let (peer_a, peer_b) = (PeerId::random(), PeerId::random());

        // While the header a peer sent is being verified, the peer names another aggregate of
        // the aggregator.
        rig.receive(peer_a, first.id, None, Some(first.piece(3, true)));
        assert_eq!(rig.headers_to_verify(), 1);
        rig.receive(peer_a, second.id, Some(metadata(&[1], &[])), None);
        assert_eq!(rig.reports(), vec![(peer_a, "waggle_second_aggregate_id")]);

        // Nothing it told us is used, so neither the header nor its chunk is kept.
        rig.verdict(Some(AggregateHeaderVerdict::Valid)).await;
        assert!(rig.tracks(first.id));
        assert!(!rig.holds_header(first.id));
        assert!(!rig.holds_chunk(first.id, 3));
        assert!(rig.reports().is_empty());

        // Another peer brings them.
        rig.receive_first_chunk(peer_b, &first, 3).await;
        assert!(rig.reports().is_empty());
    }

    #[tokio::test(start_paused = true)]
    async fn the_chunks_of_a_superseded_aggregate_are_not_requested() {
        let mut rig = Rig::new();
        let superset = TestAggregate::new(SLOT, AGGREGATOR, &[0, 1, 2]);
        let subset = TestAggregate::new(SLOT, AGGREGATOR + 1, &[0, 1]);
        let other = TestAggregate::new(SLOT, AGGREGATOR + 2, &[0, 3]);
        let (peer_id, receiver) = rig.add_peer();
        let all_chunks = (0..E::total_proof_chunks()).collect::<Vec<_>>();

        // We hold the headers of three aggregates of the same committee, and lack chunks.
        for aggregate in [&superset, &subset, &other] {
            rig.receive_first_chunk(PeerId::random(), aggregate, 0)
                .await;
            rig.receive(
                peer_id,
                aggregate.id,
                Some(metadata(&all_chunks, &[])),
                None,
            );
        }
        tokio::time::advance(REQUEST_DELAY).await;
        rig.service.request_missing_chunks(false);
        let requests = sent(&receiver)
            .into_iter()
            .filter(|message| {
                message
                    .metadata
                    .as_ref()
                    .is_some_and(|metadata| !metadata.request.is_zero())
            })
            .count();
        assert_eq!(requests, 3);
        assert!(!rig.aggregate(subset.id).superseded);

        // One of them is complete and valid, and its attesters include all of another one's.
        for index in 1..E::total_proof_chunks() {
            rig.receive(
                peer_id,
                superset.id,
                None,
                Some(superset.piece(index, false)),
            );
        }
        let (_, valid, outcome_tx) = rig.reassembled().remove(0);
        let SignedAggregateAndProof::Pq(valid) = valid else {
            panic!("the aggregate should be a PQ one");
        };
        rig.processor
            .valid_aggregates
            .lock()
            .push(valid.message.aggregate);
        rig.outcome(outcome_tx, WaggleAggregateOutcome::Valid).await;

        // That one would be ignored, so its chunks are no longer requested. The chunks of the
        // one that adds an attester still are.
        assert!(rig.aggregate(subset.id).superseded);
        assert!(!rig.aggregate(other.id).superseded);
        sent(&receiver);
        let now = Instant::now() + REQUEST_TIMEOUT * 100;
        for aggregate in rig.service.aggregates.values_mut() {
            aggregate.request_missing_chunks(&mut rig.service.peers, now);
        }
        let messages = sent(&receiver);
        assert_eq!(messages.len(), 1);
        assert_eq!(messages[0].id, other.id);

        // The chunks we hold of it are still served.
        let (requester, requester_receiver) = rig.add_peer();
        rig.receive(requester, subset.id, Some(metadata(&[], &[0])), None);
        assert_eq!(sent_chunks(&requester_receiver), vec![0]);

        // An aggregate whose header we receive later is superseded right away.
        let late = TestAggregate::new(SLOT, AGGREGATOR + 3, &[1, 2]);
        rig.receive_first_chunk(PeerId::random(), &late, 0).await;
        assert!(rig.aggregate(late.id).superseded);
    }

    #[tokio::test]
    async fn a_published_aggregate_is_pushed_announced_and_served() {
        let mut rig = Rig::new();
        let aggregate = TestAggregate::default();
        let id = aggregate.id;
        let chunk_count = E::total_proof_chunks();
        let peers = (0..3).map(|_| rig.add_peer()).collect::<Vec<_>>();

        rig.service
            .publish(aggregate.new_aggregate(), None)
            .unwrap();
        assert!(rig.holds_header(id));
        assert!(rig.aggregate(id).complete);
        // The application gave us the aggregate, so there is nothing to hand over or verify.
        assert!(rig.reassembled().is_empty());
        assert_eq!(rig.headers_to_verify(), 0);

        // Every chunk is pushed to `PUSH_PEERS` peers, the first one to each of them with the
        // header, and every peer knows that we have every chunk.
        let mut pushed = 0;
        for (_, receiver) in &peers {
            let messages = sent(receiver);
            let pieces = messages
                .iter()
                .filter_map(|message| message.piece.as_ref())
                .collect::<Vec<_>>();
            pushed += pieces.len();
            assert!(pieces[0].signed_header.is_some());
            assert!(
                pieces[1..]
                    .iter()
                    .all(|piece| piece.signed_header.is_none())
            );
            let have = messages
                .iter()
                .find_map(|message| message.metadata.as_ref())
                .map(|metadata| metadata.have.num_set_bits());
            assert_eq!(have, Some(chunk_count));
        }
        assert_eq!(pushed, chunk_count * PUSH_PEERS);

        // A peer that requests a chunk we did not push to it gets it.
        let (peer_id, receiver) = &peers[0];
        let lacking = (0..chunk_count)
            .find(|index| {
                !rig.aggregate(id).peers[peer_id]
                    .sent_to
                    .get(*index)
                    .unwrap()
            })
            .unwrap();
        rig.receive(*peer_id, id, Some(metadata(&[], &[lacking])), None);
        assert_eq!(sent_chunks(receiver), vec![lacking]);

        // Publishing it again changes nothing.
        rig.service
            .publish(aggregate.new_aggregate(), None)
            .unwrap();
        assert!(
            peers
                .iter()
                .all(|(_, receiver)| receiver.try_recv().is_none())
        );

        // We hold one header per slot and aggregator, so we can't publish another aggregate of
        // the aggregator.
        let other = TestAggregate::new(SLOT, AGGREGATOR, &[5]);
        assert!(matches!(
            rig.service.publish(other.new_aggregate(), None),
            Err(Error::OtherHeaderHeld(_))
        ));
        assert!(rig.reports().is_empty());
    }

    #[tokio::test]
    async fn peers_with_a_full_send_queue_are_told_what_we_have() {
        let mut rig = Rig::new();
        let aggregate = TestAggregate::default();
        let id = aggregate.id;
        // Adds a peer whose send queue is full, of a chunk of another aggregate, and returns
        // what is sent to it.
        let other = TestAggregate::new(SLOT, AGGREGATOR + 1, &[0]);
        let other_piece =
            Bytes::from(encode_piece(Some(&other.signed_header), &other.chunks[0]).unwrap());
        let add_peer_with_full_queue = |rig: &mut Rig| {
            let (peer_id, _) = rig.add_peer();
            let (sender, receiver) = piece_channel(1);
            sender
                .try_send(other.id.as_ssz_bytes().into(), other_piece.clone())
                .unwrap();
            rig.service.peers.get_mut(&peer_id).unwrap().sender = Some(sender);
            (peer_id, receiver)
        };
        // Returns the chunks the peer is told we have of the aggregate, which it is told ahead
        // of the chunk that fills its queue.
        let told = |receiver: &SentMessages| {
            let messages = sent(receiver);
            assert_eq!(messages.len(), 2);
            assert_eq!(messages[0].id, id);
            assert!(messages[0].piece.is_none());
            assert_eq!(messages[1].id, other.id);
            messages[0].metadata.as_ref().unwrap().have.num_set_bits()
        };

        // We publish an aggregate. No chunk can be queued for our peer, so it is not told what
        // we have along with one. But our metadata is not queued: the peer is told what we have
        // by the first round of announcements, which is made right away, and there is nothing
        // to tell it later.
        let (peer_id, receiver) = add_peer_with_full_queue(&mut rig);
        rig.service
            .publish(aggregate.new_aggregate(), None)
            .unwrap();
        assert!(rig.aggregate(id).peers[&peer_id].sent_to.is_zero());
        assert!(!rig.aggregate(id).announcement_pending);
        assert_eq!(told(&receiver), E::total_proof_chunks());
    }

    #[tokio::test]
    async fn an_aggregate_is_published_while_its_header_is_being_verified() {
        let mut rig = Rig::new();
        let aggregate = TestAggregate::default();
        let id = aggregate.id;
        let peer_id = PeerId::random();

        // A peer sends us the aggregate our validator made, as it got it from another node of
        // ours, before the validator gives it to us.
        rig.receive(peer_id, id, None, Some(aggregate.piece(3, true)));
        rig.receive(peer_id, id, Some(metadata(&[3, 4], &[])), None);
        rig.service
            .publish(aggregate.new_aggregate(), None)
            .unwrap();

        // We know the header to be valid, so what was held back is handled.
        assert!(rig.holds_header(id) && rig.aggregate(id).complete);
        assert_eq!(rig.aggregate(id).peers[&peer_id].has, Some(bitmap(&[3, 4])));
        assert!(
            rig.aggregate(id).peers[&peer_id]
                .received_from
                .get(3)
                .unwrap()
        );
        // The verdict changes nothing.
        rig.verdict(Some(AggregateHeaderVerdict::Rejected)).await;
        assert!(rig.holds_header(id));
        assert!(rig.reports().is_empty());
    }

    #[tokio::test(start_paused = true)]
    async fn a_peer_that_subscribes_is_told_what_we_have() {
        let mut rig = Rig::new();
        let aggregate = TestAggregate::default();
        let id = aggregate.id;
        rig.hold(&aggregate, &[1, 2]);
        // An aggregate we hold nothing of is not announced.
        rig.receive(
            PeerId::random(),
            TestAggregate::new(SLOT, AGGREGATOR + 1, &[0]).id,
            Some(metadata(&[1], &[])),
            None,
        );

        let (sender, receiver) = piece_channel(QUEUE_LEN);
        let peer_id = PeerId::random();
        rig.service
            .handle_application_message(AggregateDisseminationMessage::PeerSubscribed {
                peer_id,
                connection_id: connection(1),
                sender,
            })
            .unwrap();
        // The subscription is not mutual yet.
        rig.service.flush_announcements();
        assert!(receiver.try_recv().is_none());

        // Once it is, the peer is told by the next round of announcements, which is made as
        // soon as there is nothing else to do: none was made of late.
        rig.service.handle_waggle_event(TopicEvent::Opened {
            peer_id,
            connection_id: connection(1),
        });
        assert!(rig.service.announcements_pending());
        rig.service.flush_announcements();
        let messages = sent(&receiver);
        assert_eq!(messages.len(), 1);
        assert_eq!(messages[0].id, id);
        assert_eq!(
            indices(&messages[0].metadata.as_ref().unwrap().have),
            vec![1, 2]
        );

        // We serve the peer a chunk, with the header.
        rig.receive(peer_id, id, Some(metadata(&[], &[1])), None);
        assert!(
            sent(&receiver)[0]
                .piece
                .as_ref()
                .unwrap()
                .signed_header
                .is_some()
        );

        // The peer connects again. What we sent it may have been lost, so it is told again what
        // we have, and gets the header again. It is never sent a chunk twice.
        let (sender, receiver) = piece_channel(QUEUE_LEN);
        rig.service
            .handle_application_message(AggregateDisseminationMessage::PeerSubscribed {
                peer_id,
                connection_id: connection(2),
                sender,
            })
            .unwrap();
        rig.service.handle_waggle_event(TopicEvent::Opened {
            peer_id,
            connection_id: connection(2),
        });
        tokio::time::advance(ANNOUNCE_INTERVAL).await;
        rig.service.flush_announcements();
        assert_eq!(sent(&receiver).len(), 1);
        rig.receive(peer_id, id, Some(metadata(&[], &[1, 2])), None);
        let messages = sent(&receiver);
        assert_eq!(messages.len(), 1);
        let piece = messages[0].piece.as_ref().unwrap();
        assert_eq!(piece.chunk.index, 2);
        assert!(piece.signed_header.is_some());
    }

    #[tokio::test(start_paused = true)]
    async fn a_peer_that_has_every_chunk_is_not_told_what_we_have() {
        let mut rig = Rig::new();
        let aggregate = TestAggregate::default();
        let id = aggregate.id;
        rig.hold(&aggregate, &[1, 2]);
        let (lacking, lacking_receiver) = rig.add_peer();
        let (complete, complete_receiver) = rig.add_peer();
        let all_chunks = (0..E::total_proof_chunks()).collect::<Vec<_>>();

        // A peer that lacks chunks is told what we have by a round of announcements, as it may
        // request it. A peer that has every chunk is not: it has no use for what we have.
        rig.receive(complete, id, Some(metadata(&all_chunks, &[])), None);
        rig.receive(lacking, id, Some(metadata(&[1], &[])), None);
        rig.aggregate(id).announcement_pending = true;
        rig.service.flush_announcements();
        let messages = sent(&lacking_receiver);
        assert_eq!(messages.len(), 1);
        assert_eq!(
            indices(&messages[0].metadata.as_ref().unwrap().have),
            vec![1, 2]
        );
        assert!(complete_receiver.try_recv().is_none());
        // There is nothing left to tell it, so no round is to be made for it.
        assert!(!rig.aggregate(id).announcement_pending);

        // Nor is it told about the chunks we get from then on.
        rig.receive(complete, id, None, Some(aggregate.piece(3, false)));
        assert!(rig.holds_chunk(id, 3));
        assert!(rig.aggregate(id).announcement_pending);
        tokio::time::advance(ANNOUNCE_INTERVAL).await;
        rig.service.flush_announcements();
        assert!(!rig.aggregate(id).announcement_pending);
        assert!(complete_receiver.try_recv().is_none());
        let messages = sent(&lacking_receiver);
        assert_eq!(messages.len(), 1);
        assert_eq!(
            indices(&messages[0].metadata.as_ref().unwrap().have),
            vec![1, 2, 3]
        );
        assert!(rig.reports().is_empty());
    }

    #[tokio::test(start_paused = true)]
    async fn chunks_are_requested_even_if_the_service_is_late_to_wake_up() {
        let mut rig = Rig::new();
        let aggregate = TestAggregate::default();
        let (peer_id, receiver) = rig.add_peer();
        // The clean up is due right away. From then on, there is nothing to wake up for.
        rig.service.on_wake();
        assert!(rig.service.next_wake(Instant::now()) > Instant::now());

        // A peer announces a chunk. Once there is nothing else to do, the chunk is requested,
        // unless the request delay has yet to pass.
        rig.receive(peer_id, aggregate.id, Some(metadata(&[1], &[])), None);
        rig.service.request_missing_chunks(false);
        sent(&receiver);

        // The service is then busy with what its peers send, for longer than the request delay
        // and the timeout of the request take. It wakes up as soon as it can, and requests the
        // chunk.
        tokio::time::advance(REQUEST_DELAY + REQUEST_TIMEOUT * 2).await;
        let now = Instant::now();
        assert!(rig.service.next_wake(now) <= now);
        rig.service.on_wake();
        assert_eq!(requested_chunks(&receiver), vec![1]);

        // Next it wakes up once that request timed out.
        assert_eq!(rig.service.next_wake(now), now + REQUEST_TIMEOUT);
    }

    #[tokio::test(start_paused = true)]
    async fn chunks_are_requested_while_peers_keep_the_service_busy() {
        let mut rig = Rig::new();
        let lacking = TestAggregate::default();
        let held = TestAggregate::new(SLOT, AGGREGATOR + 1, &[0]);
        rig.hold(&held, &[0]);
        let (peer_id, receiver) = rig.add_peer();
        // A peer announces a chunk, which is to be requested.
        rig.receive(peer_id, lacking.id, Some(metadata(&[1], &[])), None);

        // The service runs, and the peer sends more messages than the service handles in a row.
        // They are about an aggregate of a future slot, so they are ignored without a penalty.
        // With the last one, the peer requests a chunk we hold.
        let (topic_events_send, topic_events) = async_channel::unbounded();
        rig.service.topic_events = topic_events;
        let (_message_send, message_recv) = mpsc::channel(1);
        rig.service.message_recv = message_recv;
        let (unsubscribe_send, unsubscribe) = oneshot::channel();
        rig.service.unsubscribe = unsubscribe;
        let message = |id, metadata: Option<ProofChunkMetadata<E>>| TopicEvent::Pieces {
            peer_id,
            connection_id: connection(0),
            pieces: object_pieces(
                id,
                metadata.map(|metadata| metadata.as_ssz_bytes().into()),
                None,
            ),
        };
        let ignored_id = AggregateId {
            slot: SLOT + 10,
            ..lacking.id
        };
        for _ in 0..10 * MAX_HANDLED_IN_A_ROW {
            topic_events_send
                .try_send(message(ignored_id, None))
                .unwrap();
        }
        topic_events_send
            .try_send(message(held.id, Some(metadata(&[], &[0]))))
            .unwrap();
        let sender = rig.service.peers[&peer_id].sender.clone().unwrap();
        let Rig { service, processor } = rig;
        let service = tokio::spawn(service.start());
        tokio::time::advance(REQUEST_DELAY).await;
        for _ in 0..10_000 {
            // The chunk the peer requested is queued for it.
            if topic_events_send.is_empty() && !sender.is_empty() {
                break;
            }
            tokio::task::yield_now().await;
        }

        // The chunk was requested before the service was through with the messages, the last
        // of which it answered with the chunk the peer requested.
        let messages = sent(&receiver);
        assert_eq!(messages.len(), 2);
        assert_eq!(messages[0].id, lacking.id);
        assert!(messages[0].piece.is_none());
        let request = messages[0].metadata.as_ref().unwrap();
        assert_eq!(indices(&request.request), vec![1]);
        assert_eq!(messages[1].id, held.id);
        assert_eq!(messages[1].piece.as_ref().unwrap().chunk.index, 0);

        drop(unsubscribe_send);
        service.await.unwrap();
        assert!(processor.reports.lock().is_empty());
    }

    #[tokio::test]
    async fn malformed_messages_are_penalized() {
        let mut rig = Rig::new();
        let aggregate = TestAggregate::default();
        let (peer_id, _receiver) = rig.add_peer();

        rig.service.handle_waggle_event(TopicEvent::Pieces {
            peer_id,
            connection_id: connection(0),
            pieces: object_pieces(aggregate.id, Some(vec![0; 3].into()), None),
        });
        assert_eq!(rig.reports(), vec![(peer_id, "waggle_malformed_message")]);
        assert!(!rig.tracks(aggregate.id));

        // A well-formed one of a previous connection is ignored.
        rig.service.peers.get_mut(&peer_id).unwrap().connection_id = connection(1);
        rig.service.handle_waggle_event(TopicEvent::Pieces {
            peer_id,
            connection_id: connection(0),
            pieces: object_pieces(
                aggregate.id,
                Some(metadata(&[1], &[]).as_ssz_bytes().into()),
                None,
            ),
        });
        assert!(!rig.tracks(aggregate.id));
        rig.service.handle_waggle_event(TopicEvent::Pieces {
            peer_id,
            connection_id: connection(1),
            pieces: object_pieces(
                aggregate.id,
                Some(metadata(&[1], &[]).as_ssz_bytes().into()),
                None,
            ),
        });
        assert!(rig.tracks(aggregate.id));
        assert!(rig.reports().is_empty());
    }

    /// What a service sent to its peers in one go, see `Sendings::take`.
    #[derive(Default)]
    struct Sendings {
        /// The peers that were announced what we have: sent our metadata on its own, without
        /// requests.
        announced_to: Vec<PeerId>,
        /// The peers that were sent a chunk, with the message that carried it.
        chunks: Vec<(PeerId, Message<E>)>,
        /// The peers that chunks were requested from, with our metadata.
        requests: Vec<(PeerId, ProofChunkMetadata<E>)>,
    }

    impl Sendings {
        /// Takes what was sent to the peers of `receivers` since the last call.
        fn take(receivers: &[(PeerId, SentMessages)]) -> Self {
            let mut sendings = Self::default();
            for (peer_id, receiver) in receivers {
                for message in sent(receiver) {
                    if message.piece.is_some() {
                        sendings.chunks.push((*peer_id, message));
                    } else if let Some(metadata) = message.metadata {
                        if metadata.request.is_zero() {
                            sendings.announced_to.push(*peer_id);
                        } else {
                            sendings.requests.push((*peer_id, metadata));
                        }
                    }
                }
            }
            sendings
        }
    }

    #[tokio::test(start_paused = true)]
    async fn rounds_of_announcements_are_made_an_interval_apart_with_either_timing() {
        for timing in TIMINGS {
            let mut rig = Rig::with_timing(timing);
            let aggregate = TestAggregate::default();
            let id = aggregate.id;
            let receivers = (0..20).map(|_| rig.add_peer()).collect::<Vec<_>>();
            let source = receivers[0].0;
            let all_chunks = (0..E::total_proof_chunks()).collect::<Vec<_>>();

            // A peer that has every chunk sends us the first one.
            rig.receive(
                source,
                id,
                Some(metadata(&all_chunks, &[])),
                Some(aggregate.piece(3, true)),
            );
            rig.verdict(Some(AggregateHeaderVerdict::Valid)).await;
            assert!(rig.holds_chunk(id, 3));
            assert_eq!(rig.aggregate(id).timing, timing);

            // During the push phase, the chunk is pushed on, along with the header and our
            // metadata. Without one, it is not.
            let pushes = Sendings::take(&receivers);
            assert!(pushes.announced_to.is_empty() && pushes.requests.is_empty());
            let pushed_to = if timing.push_phase.is_zero() {
                0
            } else {
                PUSH_PEERS
            };
            assert_eq!(pushes.chunks.len(), pushed_to);
            let mut told = HashSet::new();
            for (peer_id, message) in pushes.chunks {
                assert!(message.piece.unwrap().signed_header.is_some());
                assert_eq!(indices(&message.metadata.unwrap().have), [3]);
                assert!(told.insert(peer_id));
            }

            // The first round of announcements is made once there is nothing else to do: at
            // most an interval after the chunk became valid. It tells six of the peers that
            // were not told along with a chunk. The peer that has every chunk is told nothing.
            let untold = receivers.len() - 1 - pushed_to;
            let mut rounds = 0;
            loop {
                assert!(rig.service.announcements_pending());
                rig.service.catch_up();
                rounds += 1;
                let sendings = Sendings::take(&receivers);
                let left = untold - (rounds - 1) * ANNOUNCE_PEERS;
                assert_eq!(sendings.announced_to.len(), left.min(ANNOUNCE_PEERS));
                for peer_id in sendings.announced_to {
                    assert_ne!(peer_id, source);
                    assert!(told.insert(peer_id));
                }
                // Chunks are requested from the peer that has them, once the request delay
                // passed, and from no other peer.
                assert!(sendings.chunks.is_empty());
                let since_tracked = ANNOUNCE_INTERVAL * (rounds as u32 - 1);
                for (peer_id, metadata) in &sendings.requests {
                    assert_eq!(*peer_id, source);
                    assert_eq!(indices(&metadata.have), [3]);
                    assert!(since_tracked >= timing.request_delay);
                }
                if since_tracked >= timing.request_delay
                    && since_tracked < timing.request_delay + ANNOUNCE_INTERVAL
                {
                    assert_eq!(sendings.requests.len(), 1);
                }
                if left <= ANNOUNCE_PEERS {
                    break;
                }

                // The next round is held back until the interval passed, and the service wakes
                // up for it by then.
                let now = Instant::now();
                assert!(rig.aggregate(id).announcement_pending);
                assert!(!rig.service.announcements_pending());
                assert_eq!(
                    rig.aggregate(id).next_wake(now),
                    Some(now + ANNOUNCE_INTERVAL)
                );
                tokio::time::advance(ANNOUNCE_INTERVAL - Duration::from_millis(1)).await;
                assert!(!rig.service.announcements_pending());
                rig.service.catch_up();
                assert!(Sendings::take(&receivers).announced_to.is_empty());
                tokio::time::advance(Duration::from_millis(1)).await;
            }

            // Every peer but the one that has every chunk was told once, within the rounds
            // that takes at six peers a round, and there are no more rounds.
            assert_eq!(rounds, untold.div_ceil(ANNOUNCE_PEERS));
            assert_eq!(told.len(), receivers.len() - 1);
            assert!(!rig.aggregate(id).announcement_pending);
            assert!(!rig.service.announcements_pending());
            tokio::time::advance(ANNOUNCE_INTERVAL).await;
            rig.service.catch_up();
            assert!(Sendings::take(&receivers).announced_to.is_empty());
            assert!(rig.reports().is_empty());
        }
    }

    #[tokio::test(start_paused = true)]
    async fn the_first_chunk_brings_the_header_whenever_a_peer_is_told_with_either_timing() {
        for timing in TIMINGS {
            let mut rig = Rig::with_timing(timing);
            let aggregate = TestAggregate::default();
            let id = aggregate.id;
            let receivers = (0..11).map(|_| rig.add_peer()).collect::<Vec<_>>();
            let (source, source_receiver) = &receivers[0];
            let all_chunks = (0..E::total_proof_chunks()).collect::<Vec<_>>();

            // A peer announces an aggregate we know nothing of. We hold no chunk of it, so we
            // have nothing to announce, and no round of announcements is made.
            rig.receive(*source, id, Some(metadata(&all_chunks, &[])), None);
            rig.service.catch_up();
            assert!(!rig.aggregate(id).announcement_pending);
            assert!(!rig.service.announcements_pending());
            // We request a first chunk of it, once the request delay passed, with nothing in
            // what we have: the chunk is to bring the header.
            if !timing.request_delay.is_zero() {
                assert!(Sendings::take(&receivers).requests.is_empty());
                tokio::time::advance(timing.request_delay).await;
                rig.service.catch_up();
            }
            let mut sendings = Sendings::take(&receivers);
            assert!(sendings.announced_to.is_empty() && sendings.chunks.is_empty());
            assert_eq!(sendings.requests.len(), 1);
            let (asked, request) = sendings.requests.remove(0);
            assert_eq!(asked, *source);
            assert!(request.have.is_zero());
            assert_eq!(request.request.num_set_bits(), MAX_REQUESTS_PER_PEER);
            let first = indices(&request.request)[0];

            // The peer serves it, with the header.
            rig.receive(*source, id, None, Some(aggregate.piece(first, true)));
            rig.verdict(Some(AggregateHeaderVerdict::Valid)).await;
            assert!(rig.holds_header(id) && rig.holds_chunk(id, first));

            // We request the next chunk from it, which tells it what we have, and make the
            // first round of announcements. During the push phase, the chunk was pushed on.
            rig.service.catch_up();
            let sendings = Sendings::take(&receivers);
            assert_eq!(sendings.requests.len(), 1);
            assert_eq!(sendings.requests[0].0, *source);
            assert_eq!(indices(&sendings.requests[0].1.have), [first]);
            assert_eq!(sendings.announced_to.len(), ANNOUNCE_PEERS);
            let pushed_to = sendings
                .chunks
                .iter()
                .map(|(peer_id, _)| *peer_id)
                .collect::<Vec<_>>();
            assert_eq!(
                pushed_to.len(),
                if timing.push_phase.is_zero() {
                    0
                } else {
                    PUSH_PEERS
                }
            );
            assert!(source_receiver.try_recv().is_none());

            // A peer we announced the chunk to requests it. It holds nothing, so it gets the
            // header with the chunk. It knows what we have, so our metadata is not sent again.
            let told = sendings.announced_to[0];
            let receiver_of = |peer_id: PeerId| {
                &receivers
                    .iter()
                    .find(|(receiver_id, _)| *receiver_id == peer_id)
                    .unwrap()
                    .1
            };
            rig.receive(told, id, Some(metadata(&[], &[first])), None);
            let messages = sent(receiver_of(told));
            assert_eq!(messages.len(), 1);
            let piece = messages[0].piece.as_ref().unwrap();
            assert_eq!(piece.chunk.index as usize, first);
            assert!(piece.signed_header.is_some());
            assert!(messages[0].metadata.is_none());

            // A peer whose turn has not come requests the chunk as well. It is sent one
            // message: the chunk, with the header, and with our metadata, which goes along
            // with the chunk rather than ahead of it or after it.
            let untold = receivers
                .iter()
                .map(|(peer_id, _)| *peer_id)
                .find(|peer_id| {
                    peer_id != source
                        && !sendings.announced_to.contains(peer_id)
                        && !pushed_to.contains(peer_id)
                })
                .unwrap();
            rig.receive(untold, id, Some(metadata(&[], &[first])), None);
            let messages = sent(receiver_of(untold));
            assert_eq!(messages.len(), 1);
            let piece = messages[0].piece.as_ref().unwrap();
            assert_eq!(piece.chunk.index as usize, first);
            assert!(piece.signed_header.is_some());
            assert_eq!(
                indices(&messages[0].metadata.as_ref().unwrap().have),
                [first]
            );

            // So it is told, and the rounds that follow leave it out: they tell the peers that
            // are left, and no peer twice.
            let mut announced_to = sendings.announced_to.clone();
            while rig.aggregate(id).announcement_pending {
                tokio::time::advance(ANNOUNCE_INTERVAL).await;
                rig.service.catch_up();
                let sendings = Sendings::take(&receivers);
                assert!(sendings.chunks.is_empty());
                announced_to.extend(sendings.announced_to);
            }
            assert!(!announced_to.contains(&untold));
            assert_eq!(announced_to.len(), receivers.len() - 2 - pushed_to.len());
            assert_eq!(
                announced_to.iter().collect::<HashSet<_>>().len(),
                announced_to.len()
            );
            assert!(rig.reports().is_empty());
        }
    }

    #[tokio::test(start_paused = true)]
    async fn the_peer_that_sent_us_a_chunk_is_told_we_have_it_only_with_a_push_phase() {
        for timing in TIMINGS {
            let mut rig = Rig::with_timing(timing);
            let aggregate = TestAggregate::default();
            let id = aggregate.id;
            let receivers = (0..2).map(|_| rig.add_peer()).collect::<Vec<_>>();
            let (source, other) = (receivers[0].0, receivers[1].0);

            // A peer sends us the one chunk it has, and we make a round of announcements.
            rig.receive(
                source,
                id,
                Some(metadata(&[3], &[])),
                Some(aggregate.piece(3, true)),
            );
            rig.verdict(Some(AggregateHeaderVerdict::Valid)).await;
            assert!(rig.holds_chunk(id, 3));
            assert_eq!(rig.aggregate(id).timing, timing);
            rig.service.catch_up();
            let sendings = Sendings::take(&receivers);
            assert!(sendings.requests.is_empty());
            let pushed_to = sendings
                .chunks
                .iter()
                .map(|(peer_id, _)| *peer_id)
                .collect::<Vec<_>>();

            if timing.pushes_received_chunks() {
                // During the push phase, the chunk is pushed on to our other peer, which what
                // we have goes along with. The peer that sent it has nothing to request from
                // us, and is told what we have nonetheless, like every peer that lacks chunks.
                assert_eq!(pushed_to, [other]);
                assert_eq!(sendings.announced_to, [source]);
            } else {
                // Without one, it is announced to our other peer, which may request it. The
                // peer that sent it has no use for that, so it is told nothing.
                assert!(pushed_to.is_empty());
                assert_eq!(sendings.announced_to, [other]);
            }
            // Either way, no peer is left to be told, so there is no further round.
            assert!(!rig.aggregate(id).announcement_pending);
            tokio::time::advance(ANNOUNCE_INTERVAL).await;
            rig.service.catch_up();
            assert!(Sendings::take(&receivers).announced_to.is_empty());
            assert!(rig.reports().is_empty());
        }
    }

    #[tokio::test(start_paused = true)]
    async fn peers_that_come_and_go_are_told_in_turn() {
        let mut rig = Rig::new();
        let aggregate = TestAggregate::default();
        let id = aggregate.id;
        rig.hold(&aggregate, &[1, 2]);
        let mut receivers = (0..13).map(|_| rig.add_peer()).collect::<Vec<_>>();
        let peer_count = receivers.len();

        // The first round tells six of our peers.
        rig.aggregate(id).announcement_pending = true;
        rig.service.flush_announcements();
        let mut told = Sendings::take(&receivers).announced_to;
        assert_eq!(told.len(), ANNOUNCE_PEERS);

        // A peer that is still to be told leaves, and another one subscribes.
        let left = receivers
            .iter()
            .map(|(peer_id, _)| *peer_id)
            .find(|peer_id| !told.contains(peer_id))
            .unwrap();
        rig.service.handle_waggle_event(TopicEvent::Closed {
            peer_id: left,
            connection_id: connection(0),
        });
        let (sender, receiver) = piece_channel(QUEUE_LEN);
        let joined = PeerId::random();
        rig.service
            .handle_application_message(AggregateDisseminationMessage::PeerSubscribed {
                peer_id: joined,
                connection_id: connection(1),
                sender,
            })
            .unwrap();
        rig.service.handle_waggle_event(TopicEvent::Opened {
            peer_id: joined,
            connection_id: connection(1),
        });
        receivers.push((joined, SentMessages(receiver.0)));

        // Neither is told ahead of the next round, which waits for the interval to pass.
        rig.service.flush_announcements();
        assert!(Sendings::take(&receivers).announced_to.is_empty());

        // The rounds go on with the peers we have by then: every one of them is told once,
        // within the rounds it takes to tell as many peers, and the one that left is not.
        for _ in 1..peer_count.div_ceil(ANNOUNCE_PEERS) {
            assert!(rig.aggregate(id).announcement_pending);
            tokio::time::advance(ANNOUNCE_INTERVAL).await;
            rig.service.flush_announcements();
            told.extend(Sendings::take(&receivers).announced_to);
        }
        assert!(!rig.aggregate(id).announcement_pending);
        assert_eq!(told.len(), peer_count);
        assert_eq!(told.iter().collect::<HashSet<_>>().len(), peer_count);
        assert!(told.contains(&joined) && !told.contains(&left));

        // A peer that connects again is told again, as what we told it may have been lost.
        // The other peers are not.
        let again = told[0];
        let (sender, receiver) = piece_channel(QUEUE_LEN);
        rig.service
            .handle_application_message(AggregateDisseminationMessage::PeerSubscribed {
                peer_id: again,
                connection_id: connection(2),
                sender,
            })
            .unwrap();
        rig.service.handle_waggle_event(TopicEvent::Opened {
            peer_id: again,
            connection_id: connection(2),
        });
        tokio::time::advance(ANNOUNCE_INTERVAL).await;
        rig.service.flush_announcements();
        assert_eq!(sent(&receiver).len(), 1);
        assert!(Sendings::take(&receivers).announced_to.is_empty());
        assert!(!rig.aggregate(id).announcement_pending);

        // Nothing is kept for the turns of the peers but where the last round stopped, and what
        // we told each peer, which is dropped along with the aggregate.
        assert!(rig.aggregate(id).announce_cursor.is_some());
        assert!(!rig.aggregate(id).peers.contains_key(&left));
        assert_eq!(rig.aggregate(id).peers.len(), peer_count);

        // Once the tracking window of the aggregate is over, no round is made for it, though
        // one was to be.
        rig.receive(told[1], id, None, Some(aggregate.piece(3, false)));
        assert!(rig.aggregate(id).announcement_pending);
        rig.clean_up_in_slot(SLOT + 3);
        assert!(!rig.tracks(id));
        tokio::time::advance(ANNOUNCE_INTERVAL).await;
        assert!(!rig.service.announcements_pending());
        rig.service.flush_announcements();
        assert!(Sendings::take(&receivers).announced_to.is_empty());
        assert!(rig.reports().is_empty());
    }

    #[tokio::test(start_paused = true)]
    async fn publishing_makes_no_round_of_announcements_ahead_of_the_interval() {
        let mut rig = Rig::new();
        let aggregate = TestAggregate::default();
        let id = aggregate.id;
        // Peers sent us chunks of the aggregate of our validator, which they got from another
        // node of ours, and we made a round of announcements just now.
        rig.hold(&aggregate, &[1, 2]);
        let receivers = (0..14).map(|_| rig.add_peer()).collect::<Vec<_>>();
        rig.aggregate(id).announcement_pending = true;
        rig.service.flush_announcements();
        assert_eq!(
            Sendings::take(&receivers).announced_to.len(),
            ANNOUNCE_PEERS
        );
        tokio::time::advance(ANNOUNCE_INTERVAL - Duration::from_millis(1)).await;

        // Our validator gives us the aggregate. Its push phase is over, so no chunk is pushed.
        // Nor is a round of announcements made, as the interval has not passed: publishing
        // makes none ahead of time.
        rig.service
            .publish(aggregate.new_aggregate(), None)
            .unwrap();
        assert!(rig.aggregate(id).complete);
        let sendings = Sendings::take(&receivers);
        assert!(sendings.announced_to.is_empty());
        assert!(sendings.chunks.is_empty() && sendings.requests.is_empty());

        // The round is made once the interval passed, and the service wakes up for it.
        let now = Instant::now();
        assert!(rig.aggregate(id).announcement_pending);
        assert!(!rig.service.announcements_pending());
        assert_eq!(
            rig.aggregate(id).next_wake(now),
            Some(now + Duration::from_millis(1))
        );
        tokio::time::advance(Duration::from_millis(1)).await;
        assert!(rig.service.announcements_pending());
        rig.service.flush_announcements();
        assert_eq!(
            Sendings::take(&receivers).announced_to.len(),
            ANNOUNCE_PEERS
        );
        assert!(rig.aggregate(id).announcement_pending);
    }

    #[tokio::test(start_paused = true)]
    async fn each_aggregate_has_its_own_rounds_of_announcements() {
        let mut rig = Rig::new();
        let first = TestAggregate::default();
        let second = TestAggregate::new(SLOT, AGGREGATOR + 1, &[0]);
        rig.hold(&first, &[1]);
        rig.hold(&second, &[2]);
        rig.aggregate(first.id).announce_seed = 1;
        rig.aggregate(second.id).announce_seed = 2;
        let receivers = (0..13).map(|_| rig.add_peer()).collect::<Vec<_>>();
        // The peers in the order of their turns, which differs between the aggregates.
        let mut turns = [first.id, second.id].map(|id| {
            let aggregate = rig.aggregate(id);
            let mut turns = receivers
                .iter()
                .map(|(peer_id, _)| (aggregate.announce_position(peer_id), *peer_id))
                .collect::<Vec<_>>();
            turns.sort();
            turns
                .into_iter()
                .map(|(_, peer_id)| peer_id)
                .collect::<Vec<_>>()
        });
        let second_turns = std::mem::take(&mut turns[1]);
        let first_turns = std::mem::take(&mut turns[0]);
        assert_ne!(first_turns, second_turns);
        // Returns the peers that were announced what we have of each of the two aggregates
        // since the last call.
        let announced_to = || {
            let mut announced_to = [HashSet::new(), HashSet::new()];
            for (peer_id, receiver) in &receivers {
                for message in sent(receiver) {
                    assert!(message.piece.is_none());
                    assert!(message.metadata.unwrap().request.is_zero());
                    let aggregate = usize::from(message.id == second.id);
                    assert!(announced_to[aggregate].insert(*peer_id));
                }
            }
            announced_to
        };
        let set = |peers: &[PeerId]| peers.iter().copied().collect::<HashSet<_>>();
        let none = HashSet::new();

        // The rounds of the first one start, and tell six peers each.
        rig.aggregate(first.id).announcement_pending = true;
        rig.service.flush_announcements();
        assert_eq!(announced_to(), [set(&first_turns[..6]), none.clone()]);

        // The ones of the second one start later. They do not wait for those of the first one,
        // and tell six peers of their own, in their own order.
        tokio::time::advance(Duration::from_millis(20)).await;
        rig.aggregate(second.id).announcement_pending = true;
        rig.service.flush_announcements();
        assert_eq!(announced_to(), [none.clone(), set(&second_turns[..6])]);

        // Each of them makes its next round an interval after its last one.
        tokio::time::advance(Duration::from_millis(30)).await;
        rig.service.flush_announcements();
        assert_eq!(announced_to(), [set(&first_turns[6..12]), none.clone()]);
        tokio::time::advance(Duration::from_millis(20)).await;
        rig.service.flush_announcements();
        assert_eq!(announced_to(), [none.clone(), set(&second_turns[6..12])]);
        tokio::time::advance(Duration::from_millis(30)).await;
        rig.service.flush_announcements();
        assert_eq!(announced_to(), [set(&first_turns[12..]), none.clone()]);
        tokio::time::advance(Duration::from_millis(20)).await;
        rig.service.flush_announcements();
        assert_eq!(announced_to(), [none.clone(), set(&second_turns[12..])]);
        assert!(!rig.aggregate(first.id).announcement_pending);
        assert!(!rig.aggregate(second.id).announcement_pending);

        // We get a chunk of both at once. Each of them tells six peers in the same interval,
        // from where its own rounds stopped.
        tokio::time::advance(ANNOUNCE_INTERVAL).await;
        for (aggregate, index) in [(&first, 1), (&second, 2)] {
            let state = rig.aggregate(aggregate.id);
            state.chunks[index + 1] = state.chunks[index].clone();
            state.announcement_pending = true;
        }
        rig.service.flush_announcements();
        assert_eq!(
            announced_to(),
            [set(&first_turns[..6]), set(&second_turns[..6])]
        );
    }

    /// Lets the service that is run handle what it was sent, and do what is due.
    async fn settle() {
        for _ in 0..32 {
            tokio::task::yield_now().await;
        }
    }

    #[tokio::test(start_paused = true)]
    async fn the_running_service_makes_the_rounds_of_announcements_as_they_are_due() {
        for timing in TIMINGS {
            let (mut rig, controls) = Rig::with_controls(timing);
            let aggregate = TestAggregate::default();
            let id = aggregate.id;
            rig.hold(&aggregate, &[1, 2]);
            let receivers = (0..14).map(|_| rig.add_peer()).collect::<Vec<_>>();
            let source = receivers[0].0;
            let all_chunks = (0..E::total_proof_chunks()).collect::<Vec<_>>();
            let Rig { service, processor } = rig;
            let running = tokio::spawn(service.start());

            // No peer is to be told anything yet.
            settle().await;
            let sendings = Sendings::take(&receivers);
            assert!(sendings.announced_to.is_empty());

            // A peer that has every chunk sends us one. The service makes the first round of
            // announcements as soon as it has nothing else to do, which tells six of the other
            // thirteen peers.
            let metadata = metadata(&all_chunks, &[]).as_ssz_bytes();
            let piece = encode_piece(None, &aggregate.chunks[3]).unwrap();
            controls
                .events
                .send(TopicEvent::Pieces {
                    peer_id: source,
                    connection_id: connection(0),
                    pieces: object_pieces(id, Some(metadata.into()), Some(piece.into())),
                })
                .await
                .unwrap();
            settle().await;
            let mut told = Sendings::take(&receivers).announced_to;
            assert_eq!(told.len(), ANNOUNCE_PEERS);

            // It wakes up for each of the next rounds an interval after the last one, and no
            // earlier.
            for left in [7, 1] {
                tokio::time::advance(ANNOUNCE_INTERVAL - Duration::from_millis(1)).await;
                settle().await;
                assert!(Sendings::take(&receivers).announced_to.is_empty());
                tokio::time::advance(Duration::from_millis(1)).await;
                settle().await;
                let sendings = Sendings::take(&receivers);
                assert_eq!(sendings.announced_to.len(), left.min(ANNOUNCE_PEERS));
                told.extend(sendings.announced_to);
            }
            assert_eq!(told.iter().collect::<HashSet<_>>().len(), 13);
            assert!(!told.contains(&source));

            // Once every peer was told, it does not wake up anymore: there is nothing to do
            // until the chunk it requested by now is overdue.
            let request_checks = *processor.request_checks.lock();
            assert!(request_checks > 0);
            for _ in 0..7 {
                tokio::time::advance(ANNOUNCE_INTERVAL).await;
                settle().await;
            }
            let sendings = Sendings::take(&receivers);
            assert!(sendings.announced_to.is_empty());
            assert!(sendings.chunks.is_empty() && sendings.requests.is_empty());
            assert_eq!(*processor.request_checks.lock(), request_checks);
            assert!(processor.reports.lock().is_empty());

            // The service ends once we unsubscribe.
            drop(controls);
            running.await.unwrap();
        }
    }

    /// A node of the cases in which an aggregate spreads from the aggregator to every node.
    struct Node {
        peer_id: PeerId,
        rig: Rig,
        /// The messages the node sends to each of the nodes at these indices.
        links: Vec<(usize, SentMessages)>,
    }

    /// Connects the nodes at `a` and `b`, which are mutually subscribed from then on.
    fn connect(nodes: &mut [Node], a: usize, b: usize) {
        for (from, to) in [(a, b), (b, a)] {
            let (sender, receiver) = piece_channel(QUEUE_LEN);
            let to_peer_id = nodes[to].peer_id;
            nodes[from].rig.service.peers.insert(
                to_peer_id,
                Peer {
                    sender: Some(sender),
                    subscribed: true,
                    ..Peer::new(connection(0))
                },
            );
            nodes[from].links.push((to, receiver));
        }
    }

    /// Nodes in a line, each of which is only connected to the ones next to it. The aggregator
    /// publishes its aggregate at one end, and every node gets all of it.
    #[tokio::test(start_paused = true)]
    async fn the_aggregate_spreads_from_the_aggregator_to_every_node() {
        let aggregate = TestAggregate::default();
        let id = aggregate.id;
        let mut nodes = (0..4)
            .map(|_| Node {
                peer_id: PeerId::random(),
                rig: Rig::new(),
                links: vec![],
            })
            .collect::<Vec<_>>();
        for index in 1..nodes.len() {
            connect(&mut nodes, index - 1, index);
        }

        nodes[0]
            .rig
            .service
            .publish(aggregate.new_aggregate(), None)
            .unwrap();

        let mut headers_sent = 0;
        let mut chunks_sent = 0;
        for _ in 0..1_000 {
            // Deliver what the nodes sent each other.
            let mut delivered = false;
            for from in 0..nodes.len() {
                let from_peer_id = nodes[from].peer_id;
                let messages = nodes[from]
                    .links
                    .iter()
                    .flat_map(|(to, receiver)| {
                        std::iter::from_fn(|| receiver.try_recv()).map(|message| (*to, message))
                    })
                    .collect::<Vec<_>>();
                for (to, pieces) in messages {
                    delivered = true;
                    let message = Message::<E>::try_from(pieces).unwrap();
                    if let Some(piece) = &message.piece {
                        chunks_sent += 1;
                        headers_sent += usize::from(piece.signed_header.is_some());
                    }
                    nodes[to].rig.service.handle_message(from_peer_id, message);
                }
            }
            // Let the beacon processors verify the headers, and the services do what they do
            // once there is nothing else to do.
            for node in &mut nodes {
                while node.rig.headers_to_verify() > 0 {
                    node.rig.verdict(Some(AggregateHeaderVerdict::Valid)).await;
                }
                node.rig.service.request_missing_chunks(false);
                node.rig.service.flush_announcements();
            }
            if !delivered
                && nodes.iter().all(|node| {
                    node.rig
                        .service
                        .aggregates
                        .get(&id)
                        .is_some_and(|a| a.complete)
                })
            {
                break;
            }
            tokio::time::advance(ANNOUNCE_INTERVAL).await;
        }

        // Every node reassembled the aggregate that the aggregator signed, and handed it over.
        for node in &mut nodes[1..] {
            assert!(node.rig.service.aggregates[&id].complete);
            let reassembled = node.rig.reassembled();
            assert_eq!(reassembled.len(), 1);
            assert_eq!(
                reassembled[0].1,
                SignedAggregateAndProof::Pq(aggregate.signed_aggregate.clone())
            );
        }
        // No node was penalized, so no node was sent a chunk twice, or a chunk it has.
        for node in &mut nodes {
            assert!(node.rig.reports().is_empty());
        }
        // Each node got each chunk once, as it has one neighbour to get it from, and the header
        // once, with its first chunk.
        assert_eq!(chunks_sent, (nodes.len() - 1) * E::total_proof_chunks());
        assert_eq!(headers_sent, nodes.len() - 1);
    }

    /// Nodes each of which is connected to every other one, so to more peers than a round of
    /// announcements tells. The aggregator publishes its aggregate, and every node gets all of
    /// it, whether the nodes push the chunks they receive or only announce them.
    #[tokio::test(start_paused = true)]
    async fn the_aggregate_spreads_through_a_mesh_with_either_timing() {
        for timing in TIMINGS {
            let aggregate = TestAggregate::default();
            let id = aggregate.id;
            let mut nodes = (0..ANNOUNCE_PEERS + 3)
                .map(|_| Node {
                    peer_id: PeerId::random(),
                    rig: Rig::with_timing(timing),
                    links: vec![],
                })
                .collect::<Vec<_>>();
            for a in 0..nodes.len() {
                for b in a + 1..nodes.len() {
                    connect(&mut nodes, a, b);
                }
            }

            nodes[0]
                .rig
                .service
                .publish(aggregate.new_aggregate(), None)
                .unwrap();

            let mut complete = false;
            for _ in 0..1_000 {
                // Deliver what the nodes sent each other.
                let mut delivered = false;
                for from in 0..nodes.len() {
                    let from_peer_id = nodes[from].peer_id;
                    let messages = nodes[from]
                        .links
                        .iter()
                        .flat_map(|(to, receiver)| {
                            std::iter::from_fn(|| receiver.try_recv()).map(|message| (*to, message))
                        })
                        .collect::<Vec<_>>();
                    // What a node sent since the nodes last did what they do once there is
                    // nothing else to do, so in one round of announcements at most: no more
                    // peers are announced to than a round may tell.
                    let mut announced_to = 0;
                    for (to, pieces) in messages {
                        delivered = true;
                        let message = Message::<E>::try_from(pieces).unwrap();
                        if message.piece.is_none()
                            && message
                                .metadata
                                .as_ref()
                                .is_some_and(|metadata| metadata.request.is_zero())
                        {
                            announced_to += 1;
                        }
                        nodes[to].rig.service.handle_message(from_peer_id, message);
                    }
                    assert!(announced_to <= ANNOUNCE_PEERS);
                }
                // Let the beacon processors verify the headers, and the services do what they
                // do once there is nothing else to do.
                for node in &mut nodes {
                    while node.rig.headers_to_verify() > 0 {
                        node.rig.verdict(Some(AggregateHeaderVerdict::Valid)).await;
                    }
                    node.rig.service.catch_up();
                }
                complete = nodes.iter().all(|node| {
                    node.rig
                        .service
                        .aggregates
                        .get(&id)
                        .is_some_and(|a| a.complete)
                });
                if !delivered && complete {
                    break;
                }
                tokio::time::advance(ANNOUNCE_INTERVAL).await;
            }
            assert!(complete);

            // Every node reassembled the aggregate that the aggregator signed, and handed it
            // over.
            for node in &mut nodes[1..] {
                let reassembled = node.rig.reassembled();
                assert_eq!(reassembled.len(), 1);
                assert_eq!(
                    reassembled[0].1,
                    SignedAggregateAndProof::Pq(aggregate.signed_aggregate.clone())
                );
            }
            // No node was penalized, so no node was sent a chunk twice by a peer, or asked for
            // a chunk it was known to lack.
            for node in &mut nodes {
                assert!(node.rig.reports().is_empty());
            }
        }
    }
}
