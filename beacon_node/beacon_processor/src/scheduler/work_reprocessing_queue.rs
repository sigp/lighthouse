//! Provides a mechanism which queues work for later processing.
//!
//! When the `beacon_processor::Worker` imports a block that is acceptably early (i.e., within the
//! gossip propagation tolerance) it will send it to this queue where it will be placed in a
//! `DelayQueue` until the slot arrives. Once the block has been determined to be ready, it will be
//! sent back out on a channel to be processed by the `BeaconProcessor` again.
//!
//! There is the edge-case where the slot arrives before this queue manages to process it. In that
//! case, the block will be sent off for immediate processing (skipping the `DelayQueue`).
//!
//! Aggregated and unaggregated attestations, as well as payload attestation messages, that failed
//! verification due to referencing an unknown block will be re-queued until their block is
//! imported, or until they expire.
//!
//! Gossip execution payload envelopes that arrive before their beacon block are deferred until
//! `BlockImported`, or until a one-slot timeout. Recently imported roots are retained so a
//! deferred envelope can still be released if it registers after that notification.
use crate::metrics;
use crate::{AsyncFn, BlockingFn, Work, WorkEvent};
use fnv::FnvHashMap;
use futures::task::Poll;
use futures::{Stream, StreamExt};
use itertools::Itertools;
use logging::TimeLatch;
use logging::crit;
use slot_clock::SlotClock;
use std::collections::hash_map::Entry;
use std::collections::{HashMap, HashSet, VecDeque};
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::task::Context;
use std::time::Duration;
use strum::AsRefStr;
use task_executor::TaskExecutor;
use tokio::sync::mpsc::{self, Receiver, Sender};
use tokio_util::time::delay_queue::{DelayQueue, Key as DelayKey};
use tracing::{debug, error, trace, warn};
use types::{BuilderIndex, EthSpec, Hash256, Slot};

const TASK_NAME: &str = "beacon_processor_reprocess_queue";
const GOSSIP_BLOCKS: &str = "gossip_blocks";
const GOSSIP_ENVELOPES: &str = "gossip_envelopes";
const EARLY_ENVELOPES: &str = "early_envelopes";
const RPC_BLOCKS: &str = "rpc_blocks";
const ATTESTATIONS: &str = "attestations";
const ATTESTATIONS_PER_ROOT: &str = "attestations_per_root";
const LIGHT_CLIENT_UPDATES: &str = "lc_updates";
const LIGHT_CLIENT_UPDATES_PER_PARENT_ROOT: &str = "lc_updates_per_parent_root";

/// Queue blocks for re-processing with an `ADDITIONAL_QUEUED_BLOCK_DELAY` after the slot starts.
/// This is to account for any slight drift in the system clock.
pub const ADDITIONAL_QUEUED_BLOCK_DELAY: Duration = Duration::from_millis(5);

/// For how long to queue aggregated and unaggregated attestations, as well as payload attestation
/// messages, for re-processing.
pub const QUEUED_ATTESTATION_DELAY: Duration = Duration::from_secs(12);

/// For how long to queue light client updates for re-processing.
pub const QUEUED_LIGHT_CLIENT_UPDATE_DELAY: Duration = Duration::from_secs(12);

/// Data column timeout as a multiplier of slot duration. Columns waiting for their block will be
/// sent for processing after this many slots worth of time, even if the block hasn't arrived.
const QUEUED_DATA_COLUMN_DELAY_SLOTS: u32 = 1;

/// Envelope timeout as a multiplier of slot duration. Envelopes waiting for their block will be
/// sent for processing after this many slots worth of time, even if the block hasn't arrived.
pub const QUEUED_ENVELOPE_DELAY_SLOTS: u32 = 1;

/// For how long to queue rpc blocks before sending them back for reprocessing.
pub const QUEUED_RPC_BLOCK_DELAY: Duration = Duration::from_secs(4);

/// For how long to queue sampling requests for reprocessing.
pub const QUEUED_SAMPLING_REQUESTS_DELAY: Duration = Duration::from_secs(12);

/// For how long to queue delayed column reconstruction.
pub const QUEUED_RECONSTRUCTION_DELAY: Duration = Duration::from_millis(150);

/// Set an arbitrary upper-bound on the number of queued blocks to avoid DoS attacks. The fact that
/// we signature-verify blocks before putting them in the queue *should* protect against this, but
/// it's nice to have extra protection.
const MAXIMUM_QUEUED_BLOCKS: usize = 16;

/// Set an arbitrary upper-bound on the number of queued envelopes to avoid DoS attacks.
const MAXIMUM_QUEUED_ENVELOPES: usize = 16;

/// Envelopes from distinct builders queued per block root, so an envelope that arrives first
/// cannot crowd out the real one.
const MAXIMUM_QUEUED_ENVELOPES_PER_ROOT: usize = 2;

/// The max number of block roots a builder can have envelopes queued for. This helps prevent a
/// builder from filling the queue with junk. Queued envelopes time out after one slot, so 2 covers
/// a builder that wins back-to-back slots.
const MAXIMUM_QUEUED_ROOTS_PER_BUILDER: usize = 2;

/// How many recently imported block roots to retain for deferred envelope release.
const MAXIMUM_RECENTLY_IMPORTED_BLOCK_ROOTS_FOR_ENVELOPES: usize = 2 * MAXIMUM_QUEUED_ENVELOPES;

/// How many attestations we keep before new ones get dropped.
const MAXIMUM_QUEUED_ATTESTATIONS: usize = 16_384;

/// How many columns we keep before new ones get dropped.
const MAXIMUM_QUEUED_DATA_COLUMNS: usize = 256;

/// How many light client updates we keep before new ones get dropped.
const MAXIMUM_QUEUED_LIGHT_CLIENT_UPDATES: usize = 128;

// Process backfill batch 50%, 60%, 80% through each slot.
//
// Note: use caution to set these fractions in a way that won't cause panic-y
// arithmetic.
pub const BACKFILL_SCHEDULE_IN_SLOT: [(u32, u32); 3] = [
    // One half: 6s on mainnet, 2.5s on Gnosis.
    (1, 2),
    // Three fifths: 7.2s on mainnet, 3s on Gnosis.
    (3, 5),
    // Four fifths: 9.6s on mainnet, 4s on Gnosis.
    (4, 5),
];

/// Fraction of slot duration after which column reconstruction is triggered, makes it easier for
/// different slot timings to have a generalised deadline
pub const RECONSTRUCTION_DEADLINE: (u64, u64) = (1, 4);

/// Messages that the scheduler can receive.
#[derive(AsRefStr)]
pub enum ReprocessQueueMessage {
    /// A block that has been received early and we should queue for later processing.
    EarlyBlock(QueuedGossipBlock),
    /// An execution payload envelope that references a block not yet in fork choice.
    UnknownBlockForEnvelope(QueuedGossipEnvelope),
    /// A verified execution payload envelope that arrived before its slot and should be queued
    /// until the slot arrives.
    EarlyEnvelope(QueuedGossipEnvelope),
    /// A gossip block for hash `X` is being imported, we should queue the rpc block for the same
    /// hash until the gossip block is imported.
    RpcBlock(QueuedRpcBlock),
    /// A block that was successfully processed. We use this to handle attestations updates
    /// for unknown blocks.
    BlockImported { block_root: Hash256 },
    /// A block's execution payload envelope was imported. We use this to release attestations that
    /// claim payload-present (`index == 1`) for a block whose payload had not yet been seen.
    PayloadEnvelopeImported { block_root: Hash256 },
    /// A new `LightClientOptimisticUpdate` has been produced. We use this to handle light client
    /// updates for unknown parent blocks.
    NewLightClientOptimisticUpdate { parent_root: Hash256 },
    /// An unaggregated attestation that references an unknown block.
    UnknownBlockUnaggregate(QueuedUnaggregate),
    /// An aggregated attestation that references an unknown block.
    UnknownBlockAggregate(QueuedAggregate),
    /// A payload attestation message that references an unknown block.
    UnknownBlockPayloadAttestation(QueuedPayloadAttestation),
    /// An unaggregated attestation (`index == 1`) whose block's execution payload envelope has not
    /// been seen yet.
    UnknownPayloadUnaggregate(QueuedUnaggregate),
    /// An aggregated attestation (`index == 1`) whose block's execution payload envelope has not
    /// been seen yet.
    UnknownPayloadAggregate(QueuedAggregate),
    /// A light client optimistic update that references a parent root that has not been seen as a parent.
    UnknownLightClientOptimisticUpdate(QueuedLightClientUpdate),
    /// A new backfill batch that needs to be scheduled for processing.
    BackfillSync(QueuedBackfillBatch),
    /// A gossip data column that references an unknown block.
    UnknownBlockDataColumn(QueuedGossipDataColumn),
    /// A delayed column reconstruction that needs checking
    DelayColumnReconstruction(QueuedColumnReconstruction),
}

/// Events sent by the scheduler once they are ready for re-processing.
pub enum ReadyWork {
    Block(QueuedGossipBlock),
    Envelope(QueuedGossipEnvelope),
    RpcBlock(QueuedRpcBlock),
    IgnoredRpcBlock(IgnoredRpcBlock),
    Unaggregate(QueuedUnaggregate),
    Aggregate(QueuedAggregate),
    PayloadAttestation(QueuedPayloadAttestation),
    LightClientUpdate(QueuedLightClientUpdate),
    BackfillSync(QueuedBackfillBatch),
    ColumnReconstruction(QueuedColumnReconstruction),
    DataColumn(QueuedGossipDataColumn),
}

/// An Attestation for which the corresponding block was not seen while processing, queued for
/// later.
pub struct QueuedUnaggregate {
    pub beacon_block_root: Hash256,
    pub process_fn: BlockingFn,
}

/// An aggregated attestation for which the corresponding block was not seen while processing, queued for
/// later.
pub struct QueuedAggregate {
    pub beacon_block_root: Hash256,
    pub process_fn: BlockingFn,
}

/// A payload attestation message for which the corresponding block was not seen while processing,
/// queued for later.
pub struct QueuedPayloadAttestation {
    pub beacon_block_root: Hash256,
    pub process_fn: BlockingFn,
}

/// A light client update for which the corresponding parent block was not seen while processing,
/// queued for later.
pub struct QueuedLightClientUpdate {
    pub parent_root: Hash256,
    pub process_fn: BlockingFn,
}

/// A block that arrived early and has been queued for later import.
pub struct QueuedGossipBlock {
    pub beacon_block_slot: Slot,
    pub beacon_block_root: Hash256,
    pub process_fn: AsyncFn,
}

/// An execution payload envelope that arrived early and has been queued for later import.
pub struct QueuedGossipEnvelope {
    pub beacon_block_slot: Slot,
    pub beacon_block_root: Hash256,
    pub builder_index: BuilderIndex,
    pub process_fn: AsyncFn,
}

/// A block that arrived for processing when the same block was being imported over gossip.
/// It is queued for later import.
pub struct QueuedRpcBlock {
    pub peer_id: lighthouse_network::PeerId,
    pub beacon_block_root: Hash256,
    /// Processes/imports the block.
    pub process_fn: AsyncFn,
    /// Ignores the block.
    pub ignore_fn: BlockingFn,
}

/// A block that arrived for processing when the same block was being imported over gossip.
/// It is queued for later import.
pub struct IgnoredRpcBlock {
    pub process_fn: BlockingFn,
}

/// A backfill batch work that has been queued for processing later.
pub struct QueuedBackfillBatch(pub BlockingFn);

pub struct QueuedColumnReconstruction {
    pub block_root: Hash256,
    pub slot: Slot,
    pub process_fn: AsyncFn,
}

/// A gossip data column that references an unknown block, queued for later reprocessing.
pub struct QueuedGossipDataColumn {
    pub beacon_block_root: Hash256,
    pub process_fn: BlockingFn,
}

impl<E: EthSpec> TryFrom<WorkEvent<E>> for QueuedBackfillBatch {
    type Error = WorkEvent<E>;

    fn try_from(event: WorkEvent<E>) -> Result<Self, WorkEvent<E>> {
        match event {
            WorkEvent {
                work: Work::ChainSegmentBackfill(process_fn),
                ..
            } => Ok(QueuedBackfillBatch(process_fn)),
            _ => Err(event),
        }
    }
}

impl<E: EthSpec> From<QueuedBackfillBatch> for WorkEvent<E> {
    fn from(queued_backfill_batch: QueuedBackfillBatch) -> WorkEvent<E> {
        WorkEvent {
            drop_during_sync: false,
            work: Work::ChainSegmentBackfill(queued_backfill_batch.0),
        }
    }
}

/// Unifies the different messages processed by the block delay queue.
enum InboundEvent {
    /// A gossip block that was queued for later processing and is ready for import.
    ReadyGossipBlock(QueuedGossipBlock),
    /// An envelope whose block has been imported and is now ready for processing.
    ReadyEnvelope(Hash256),
    /// An early envelope that was queued until its slot and is now ready for processing.
    ReadyEarlyEnvelope(QueuedGossipEnvelope),
    /// A rpc block that was queued because the same gossip block was being imported
    /// will now be retried for import.
    ReadyRpcBlock(QueuedRpcBlock),
    /// An aggregated or unaggregated attestation is ready for re-processing.
    ReadyAttestation(QueuedAttestationId),
    /// A light client update that is ready for re-processing.
    ReadyLightClientUpdate(QueuedLightClientUpdateId),
    /// A backfill batch that was queued is ready for processing.
    ReadyBackfillSync(QueuedBackfillBatch),
    /// A column reconstruction that was queued is ready for processing.
    ReadyColumnReconstruction(QueuedColumnReconstruction),
    /// A gossip data column that is ready for re-processing.
    ReadyDataColumn(Hash256),
    /// A message sent to the `ReprocessQueue`
    Msg(ReprocessQueueMessage),
}

/// Manages scheduling works that need to be later re-processed.
struct ReprocessQueue<S> {
    /// Receiver of messages relevant to schedule works for reprocessing.
    work_reprocessing_rx: Receiver<ReprocessQueueMessage>,
    /// Sender of works once they become ready
    ready_work_tx: Sender<ReadyWork>,

    /* Queues */
    /// Queue to manage scheduled early blocks.
    gossip_block_delay_queue: DelayQueue<QueuedGossipBlock>,
    /// Queue to manage envelope timeouts (keyed by block root).
    envelope_delay_queue: DelayQueue<Hash256>,
    /// Queue to manage scheduled early envelopes.
    early_envelope_delay_queue: DelayQueue<QueuedGossipEnvelope>,
    /// Queue to manage scheduled early blocks.
    rpc_block_delay_queue: DelayQueue<QueuedRpcBlock>,
    /// Queue to manage scheduled attestations.
    attestations_delay_queue: DelayQueue<QueuedAttestationId>,
    /// Queue to manage scheduled light client updates.
    lc_updates_delay_queue: DelayQueue<QueuedLightClientUpdateId>,
    /// Queue to manage scheduled column reconstructions.
    column_reconstructions_delay_queue: DelayQueue<QueuedColumnReconstruction>,
    /// Queue to manage gossip data column timeouts.
    data_columns_delay_queue: DelayQueue<Hash256>,

    /* Queued items */
    /// Queued blocks.
    queued_gossip_block_roots: HashSet<Hash256>,
    /// Queued envelopes awaiting their block, keyed by block root.
    awaiting_envelopes_per_root: HashMap<Hash256, (Vec<QueuedGossipEnvelope>, DelayKey)>,
    /// Recently imported block roots for releasing deferred envelopes after `BlockImported`.
    recently_imported_block_roots_for_envelopes: VecDeque<Hash256>,
    /// Block roots of queued early envelopes.
    queued_early_envelope_block_roots: HashSet<Hash256>,
    /// Queued aggregated attestations.
    queued_aggregates: FnvHashMap<usize, (QueuedAggregate, DelayKey)>,
    /// Queued attestations.
    queued_unaggregates: FnvHashMap<usize, (QueuedUnaggregate, DelayKey)>,
    /// Queued payload attestation messages.
    queued_payload_attestations: FnvHashMap<usize, (QueuedPayloadAttestation, DelayKey)>,
    /// Attestations (aggregated, unaggregated and payload attestation messages) per root.
    awaiting_attestations_per_root: HashMap<Hash256, Vec<QueuedAttestationId>>,
    /// Attestations (aggregated and unaggregated) awaiting a block's execution payload envelope,
    /// keyed by block root. Released on `PayloadEnvelopeImported`.
    awaiting_attestations_per_payload: HashMap<Hash256, Vec<QueuedAttestationId>>,
    /// Queued Light Client Updates.
    queued_lc_updates: FnvHashMap<usize, (QueuedLightClientUpdate, DelayKey)>,
    /// Light Client Updates per parent_root.
    awaiting_lc_updates_per_parent_root: HashMap<Hash256, Vec<QueuedLightClientUpdateId>>,
    /// Column reconstruction per block root. `None` means reconstruction was already dispatched.
    queued_column_reconstructions: HashMap<Hash256, Option<DelayKey>>,
    /// Queued backfill batches
    queued_backfill_batches: Vec<QueuedBackfillBatch>,
    /// Queued gossip data columns awaiting their block, keyed by block root.
    awaiting_data_columns_per_root: HashMap<Hash256, (Vec<QueuedGossipDataColumn>, DelayKey)>,
    /// Total number of queued gossip data columns across all roots.
    queued_data_columns_count: usize,

    /* Aux */
    /// Next attestation id, used for both aggregated and unaggregated attestations
    next_attestation: usize,
    next_lc_update: usize,
    early_block_debounce: TimeLatch,
    envelope_delay_debounce: TimeLatch,
    early_envelope_debounce: TimeLatch,
    rpc_block_debounce: TimeLatch,
    attestation_delay_debounce: TimeLatch,
    lc_update_delay_debounce: TimeLatch,
    data_column_delay_debounce: TimeLatch,
    next_backfill_batch_event: Option<Pin<Box<tokio::time::Sleep>>>,
    slot_clock: Arc<S>,
}

pub type QueuedLightClientUpdateId = usize;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum QueuedAttestationId {
    Aggregate(usize),
    Unaggregate(usize),
    PayloadAttestation(usize),
}

/// An attestation queued for re-processing, of either aggregation kind, or a payload
/// attestation message.
enum QueuedAttestation {
    Aggregate(QueuedAggregate),
    Unaggregate(QueuedUnaggregate),
    PayloadAttestation(QueuedPayloadAttestation),
}

/// The component an attestation is waiting on before it can be re-processed.
enum AwaitingComponent {
    /// The attestation's head block has not been seen.
    Block,
    /// The block's execution payload envelope has not been seen (`index == 1`, post-Gloas).
    Payload,
}

impl QueuedAggregate {
    pub fn beacon_block_root(&self) -> &Hash256 {
        &self.beacon_block_root
    }
}

impl QueuedUnaggregate {
    pub fn beacon_block_root(&self) -> &Hash256 {
        &self.beacon_block_root
    }
}

impl QueuedPayloadAttestation {
    pub fn beacon_block_root(&self) -> &Hash256 {
        &self.beacon_block_root
    }
}

impl<S: SlotClock> Stream for ReprocessQueue<S> {
    type Item = InboundEvent;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        // NOTE: implementing `Stream` is not necessary but allows to maintain the future selection
        // order fine-grained and separate from the logic of handling each message, which is nice.

        // Poll for expired blocks *before* we try to process new blocks.
        //
        // The sequential nature of blockchains means it is generally better to try and import all
        // existing blocks before new ones.
        match self.gossip_block_delay_queue.poll_expired(cx) {
            Poll::Ready(Some(queued_block)) => {
                return Poll::Ready(Some(InboundEvent::ReadyGossipBlock(
                    queued_block.into_inner(),
                )));
            }
            // `Poll::Ready(None)` means that there are no more entries in the delay queue and we
            // will continue to get this result until something else is added into the queue.
            Poll::Ready(None) | Poll::Pending => (),
        }

        match self.envelope_delay_queue.poll_expired(cx) {
            Poll::Ready(Some(block_root)) => {
                return Poll::Ready(Some(InboundEvent::ReadyEnvelope(block_root.into_inner())));
            }
            Poll::Ready(None) | Poll::Pending => (),
        }

        match self.early_envelope_delay_queue.poll_expired(cx) {
            Poll::Ready(Some(queued_envelope)) => {
                return Poll::Ready(Some(InboundEvent::ReadyEarlyEnvelope(
                    queued_envelope.into_inner(),
                )));
            }
            Poll::Ready(None) | Poll::Pending => (),
        }

        match self.rpc_block_delay_queue.poll_expired(cx) {
            Poll::Ready(Some(queued_block)) => {
                return Poll::Ready(Some(InboundEvent::ReadyRpcBlock(queued_block.into_inner())));
            }
            // `Poll::Ready(None)` means that there are no more entries in the delay queue and we
            // will continue to get this result until something else is added into the queue.
            Poll::Ready(None) | Poll::Pending => (),
        }

        match self.attestations_delay_queue.poll_expired(cx) {
            Poll::Ready(Some(attestation_id)) => {
                return Poll::Ready(Some(InboundEvent::ReadyAttestation(
                    attestation_id.into_inner(),
                )));
            }
            // `Poll::Ready(None)` means that there are no more entries in the delay queue and we
            // will continue to get this result until something else is added into the queue.
            Poll::Ready(None) | Poll::Pending => (),
        }

        match self.lc_updates_delay_queue.poll_expired(cx) {
            Poll::Ready(Some(lc_id)) => {
                return Poll::Ready(Some(InboundEvent::ReadyLightClientUpdate(
                    lc_id.into_inner(),
                )));
            }
            // `Poll::Ready(None)` means that there are no more entries in the delay queue and we
            // will continue to get this result until something else is added into the queue.
            Poll::Ready(None) | Poll::Pending => (),
        }

        match self.column_reconstructions_delay_queue.poll_expired(cx) {
            Poll::Ready(Some(reconstruction)) => {
                return Poll::Ready(Some(InboundEvent::ReadyColumnReconstruction(
                    reconstruction.into_inner(),
                )));
            }
            Poll::Ready(None) | Poll::Pending => (),
        }

        match self.data_columns_delay_queue.poll_expired(cx) {
            Poll::Ready(Some(block_root)) => {
                return Poll::Ready(Some(InboundEvent::ReadyDataColumn(block_root.into_inner())));
            }
            Poll::Ready(None) | Poll::Pending => (),
        }

        if let Some(next_backfill_batch_event) = self.next_backfill_batch_event.as_mut() {
            match next_backfill_batch_event.as_mut().poll(cx) {
                Poll::Ready(_) => {
                    let maybe_batch = self.queued_backfill_batches.pop();
                    self.recompute_next_backfill_batch_event();

                    if let Some(batch) = maybe_batch {
                        return Poll::Ready(Some(InboundEvent::ReadyBackfillSync(batch)));
                    }
                }
                Poll::Pending => (),
            }
        }

        // Last empty the messages channel.
        match self.work_reprocessing_rx.poll_recv(cx) {
            Poll::Ready(Some(message)) => return Poll::Ready(Some(InboundEvent::Msg(message))),
            Poll::Ready(None) | Poll::Pending => {}
        }

        Poll::Pending
    }
}

/// Starts the job that manages scheduling works that need re-processing. The returned `Sender`
/// gives the communicating channel to receive those works. Once a work is ready, it is sent back
/// via `ready_work_tx`.
pub fn spawn_reprocess_scheduler<S: SlotClock + 'static>(
    ready_work_tx: Sender<ReadyWork>,
    work_reprocessing_rx: Receiver<ReprocessQueueMessage>,
    executor: &TaskExecutor,
    slot_clock: Arc<S>,
    maximum_gossip_clock_disparity: Duration,
) -> Result<(), String> {
    // Sanity check
    if ADDITIONAL_QUEUED_BLOCK_DELAY >= maximum_gossip_clock_disparity {
        return Err("The block delay and gossip disparity don't match.".to_string());
    }
    let mut queue = ReprocessQueue::new(ready_work_tx, work_reprocessing_rx, slot_clock);

    executor.spawn(
        async move {
            while let Some(msg) = queue.next().await {
                queue.handle_message(msg);
            }

            debug!(msg = "shutting down", "Re-process queue stopped");
        },
        TASK_NAME,
    );
    Ok(())
}

impl<S: SlotClock> ReprocessQueue<S> {
    fn new(
        ready_work_tx: Sender<ReadyWork>,
        work_reprocessing_rx: Receiver<ReprocessQueueMessage>,
        slot_clock: Arc<S>,
    ) -> Self {
        ReprocessQueue {
            work_reprocessing_rx,
            ready_work_tx,
            gossip_block_delay_queue: DelayQueue::new(),
            envelope_delay_queue: DelayQueue::new(),
            early_envelope_delay_queue: DelayQueue::new(),
            rpc_block_delay_queue: DelayQueue::new(),
            attestations_delay_queue: DelayQueue::new(),
            lc_updates_delay_queue: DelayQueue::new(),
            column_reconstructions_delay_queue: DelayQueue::new(),
            data_columns_delay_queue: DelayQueue::new(),
            queued_gossip_block_roots: HashSet::new(),
            awaiting_envelopes_per_root: HashMap::new(),
            recently_imported_block_roots_for_envelopes: VecDeque::new(),
            queued_early_envelope_block_roots: HashSet::new(),
            queued_lc_updates: FnvHashMap::default(),
            queued_aggregates: FnvHashMap::default(),
            queued_unaggregates: FnvHashMap::default(),
            queued_payload_attestations: FnvHashMap::default(),
            awaiting_attestations_per_root: HashMap::new(),
            awaiting_attestations_per_payload: HashMap::new(),
            awaiting_lc_updates_per_parent_root: HashMap::new(),
            queued_backfill_batches: Vec::new(),
            queued_column_reconstructions: HashMap::new(),
            awaiting_data_columns_per_root: HashMap::new(),
            queued_data_columns_count: 0,
            next_attestation: 0,
            next_lc_update: 0,
            early_block_debounce: TimeLatch::default(),
            envelope_delay_debounce: TimeLatch::default(),
            early_envelope_debounce: TimeLatch::default(),
            rpc_block_debounce: TimeLatch::default(),
            attestation_delay_debounce: TimeLatch::default(),
            lc_update_delay_debounce: TimeLatch::default(),
            data_column_delay_debounce: TimeLatch::default(),
            next_backfill_batch_event: None,
            slot_clock,
        }
    }

    fn remember_imported_block_root_for_envelope(&mut self, block_root: Hash256) {
        if self
            .recently_imported_block_roots_for_envelopes
            .contains(&block_root)
        {
            return;
        }
        if self.recently_imported_block_roots_for_envelopes.len()
            >= MAXIMUM_RECENTLY_IMPORTED_BLOCK_ROOTS_FOR_ENVELOPES
        {
            self.recently_imported_block_roots_for_envelopes.pop_front();
        }
        self.recently_imported_block_roots_for_envelopes
            .push_back(block_root);
    }

    fn is_recently_imported_for_envelope(&self, block_root: Hash256) -> bool {
        self.recently_imported_block_roots_for_envelopes
            .contains(&block_root)
    }

    /// Queue an attestation for re-processing once the component it is waiting on (`awaiting`) is
    /// imported. Shared by the unknown-block and unknown-payload paths for both aggregate and
    /// unaggregate attestations.
    fn queue_awaiting_attestation(
        &mut self,
        attestation: QueuedAttestation,
        awaiting: AwaitingComponent,
    ) {
        if self.attestations_delay_queue.len() >= MAXIMUM_QUEUED_ATTESTATIONS {
            if self.attestation_delay_debounce.elapsed() {
                error!(
                    queue_size = MAXIMUM_QUEUED_ATTESTATIONS,
                    msg = "system resources may be saturated",
                    "Attestation delay queue is full"
                );
            }
            // Drop the attestation.
            return;
        }

        let id = self.next_attestation;
        let (att_id, beacon_block_root) = match &attestation {
            QueuedAttestation::Aggregate(a) => {
                (QueuedAttestationId::Aggregate(id), *a.beacon_block_root())
            }
            QueuedAttestation::Unaggregate(u) => {
                (QueuedAttestationId::Unaggregate(id), *u.beacon_block_root())
            }
            QueuedAttestation::PayloadAttestation(p) => (
                QueuedAttestationId::PayloadAttestation(id),
                *p.beacon_block_root(),
            ),
        };

        // Register the delay.
        let delay_key = self
            .attestations_delay_queue
            .insert(att_id, QUEUED_ATTESTATION_DELAY);

        // Register this attestation against the component it awaits.
        match awaiting {
            AwaitingComponent::Block => &mut self.awaiting_attestations_per_root,
            AwaitingComponent::Payload => &mut self.awaiting_attestations_per_payload,
        }
        .entry(beacon_block_root)
        .or_default()
        .push(att_id);

        // Store the attestation and its info.
        match attestation {
            QueuedAttestation::Aggregate(queued_aggregate) => {
                self.queued_aggregates
                    .insert(id, (queued_aggregate, delay_key));
            }
            QueuedAttestation::Unaggregate(queued_unaggregate) => {
                self.queued_unaggregates
                    .insert(id, (queued_unaggregate, delay_key));
            }
            QueuedAttestation::PayloadAttestation(queued_payload_attestation) => {
                self.queued_payload_attestations
                    .insert(id, (queued_payload_attestation, delay_key));
            }
        }

        self.next_attestation += 1;
    }

    fn handle_message(&mut self, msg: InboundEvent) {
        use ReprocessQueueMessage::*;
        match msg {
            // Some block has been indicated as "early" and should be processed when the
            // appropriate slot arrives.
            InboundEvent::Msg(EarlyBlock(early_block)) => {
                let block_slot = early_block.beacon_block_slot;
                let block_root = early_block.beacon_block_root;

                // Don't add the same block to the queue twice. This prevents DoS attacks.
                if self.queued_gossip_block_roots.contains(&block_root) {
                    return;
                }

                if let Some(duration_till_slot) = self.slot_clock.duration_to_slot(block_slot) {
                    // Check to ensure this won't over-fill the queue.
                    if self.queued_gossip_block_roots.len() >= MAXIMUM_QUEUED_BLOCKS {
                        if self.early_block_debounce.elapsed() {
                            warn!(
                                queue_size = MAXIMUM_QUEUED_BLOCKS,
                                msg = "system resources may be saturated",
                                "Early blocks queue is full"
                            );
                        }
                        // Drop the block.
                        return;
                    }

                    self.queued_gossip_block_roots.insert(block_root);
                    // Queue the block until the start of the appropriate slot, plus
                    // `ADDITIONAL_QUEUED_BLOCK_DELAY`.
                    self.gossip_block_delay_queue.insert(
                        early_block,
                        duration_till_slot + ADDITIONAL_QUEUED_BLOCK_DELAY,
                    );
                } else {
                    // If there is no duration till the next slot, check to see if the slot
                    // has already arrived. If it has already arrived, send it out for
                    // immediate processing.
                    //
                    // If we can't read the slot or the slot hasn't arrived, simply drop the
                    // block.
                    //
                    // This logic is slightly awkward since `SlotClock::duration_to_slot`
                    // doesn't distinguish between a slot that has already arrived and an
                    // error reading the slot clock.
                    if let Some(now) = self.slot_clock.now()
                        && block_slot <= now
                        && self
                            .ready_work_tx
                            .try_send(ReadyWork::Block(early_block))
                            .is_err()
                    {
                        error!("Failed to send block");
                    }
                }
            }
            // A verified envelope that has been indicated as early (envelope slot > chain slot)
            // and should be processed when the appropriate slot arrives.
            InboundEvent::Msg(EarlyEnvelope(early_envelope)) => {
                let envelope_slot = early_envelope.beacon_block_slot;
                let block_root = early_envelope.beacon_block_root;

                // Don't add the same envelope to the queue twice. This prevents DoS attacks.
                if self.queued_early_envelope_block_roots.contains(&block_root) {
                    return;
                }

                if let Some(duration_till_slot) = self.slot_clock.duration_to_slot(envelope_slot) {
                    // Check to ensure this won't over-fill the queue.
                    if self.queued_early_envelope_block_roots.len() >= MAXIMUM_QUEUED_ENVELOPES {
                        if self.early_envelope_debounce.elapsed() {
                            warn!(
                                queue_size = MAXIMUM_QUEUED_ENVELOPES,
                                msg = "system resources may be saturated",
                                "Early envelopes queue is full"
                            );
                        }
                        // Drop the envelope.
                        return;
                    }

                    self.queued_early_envelope_block_roots.insert(block_root);
                    // Queue the envelope until the start of the appropriate slot, plus
                    // `ADDITIONAL_QUEUED_BLOCK_DELAY`.
                    self.early_envelope_delay_queue.insert(
                        early_envelope,
                        duration_till_slot + ADDITIONAL_QUEUED_BLOCK_DELAY,
                    );
                } else {
                    // If there is no duration till the next slot, check to see if the slot
                    // has already arrived. If it has already arrived, send it out for
                    // immediate processing.
                    //
                    // If we can't read the slot or the slot hasn't arrived, simply drop the
                    // envelope.
                    if let Some(now) = self.slot_clock.now()
                        && envelope_slot <= now
                        && self
                            .ready_work_tx
                            .try_send(ReadyWork::Envelope(early_envelope))
                            .is_err()
                    {
                        error!(?block_root, "Failed to send early envelope");
                    }
                }
            }
            // An envelope that references an unknown block. Queue it until the block is
            // imported, or until the timeout expires.
            InboundEvent::Msg(UnknownBlockForEnvelope(mut queued_envelope)) => {
                let block_root = queued_envelope.beacon_block_root;

                let builder_roots = self
                    .awaiting_envelopes_per_root
                    .values()
                    .filter(|(queued, _)| {
                        queued
                            .iter()
                            .any(|queued| queued.builder_index == queued_envelope.builder_index)
                    })
                    .count();
                if builder_roots >= MAXIMUM_QUEUED_ROOTS_PER_BUILDER {
                    trace!(
                        ?block_root,
                        builder_index = queued_envelope.builder_index,
                        "Builder has too many queued envelopes, dropping"
                    );
                    return;
                }

                // Release immediately if `BlockImported` was already observed for this root.
                if self.is_recently_imported_for_envelope(block_root) {
                    match self
                        .ready_work_tx
                        .try_send(ReadyWork::Envelope(queued_envelope))
                    {
                        Ok(()) => {
                            debug!(
                                ?block_root,
                                "Releasing deferred envelope for recently imported block"
                            );
                            return;
                        }
                        // Ready channel full/closed: recover the envelope and fall through.
                        Err(mpsc::error::TrySendError::Full(ReadyWork::Envelope(envelope)))
                        | Err(mpsc::error::TrySendError::Closed(ReadyWork::Envelope(envelope))) => {
                            queued_envelope = envelope;
                        }
                        _ => {
                            crit!("Unexpected return from try_send error");
                            return;
                        }
                    }
                }

                if let Some((queued, _)) = self.awaiting_envelopes_per_root.get_mut(&block_root) {
                    if queued.len() >= MAXIMUM_QUEUED_ENVELOPES_PER_ROOT
                        || queued
                            .iter()
                            .any(|queued| queued.builder_index == queued_envelope.builder_index)
                    {
                        trace!(
                            ?block_root,
                            "Envelope already queued for block root, dropping"
                        );
                    } else {
                        queued.push(queued_envelope);
                    }
                    return;
                }

                // When the queue is full, drop the new envelope.
                if self.awaiting_envelopes_per_root.len() >= MAXIMUM_QUEUED_ENVELOPES {
                    if self.envelope_delay_debounce.elapsed() {
                        warn!(
                            queue_size = MAXIMUM_QUEUED_ENVELOPES,
                            msg = "system resources may be saturated",
                            "Envelope delay queue is full, dropping envelope"
                        );
                    }
                    return;
                }

                // Register the timeout.
                let delay_key = self.envelope_delay_queue.insert(
                    block_root,
                    self.slot_clock.slot_duration() * QUEUED_ENVELOPE_DELAY_SLOTS,
                );

                // Store the envelope keyed by block root.
                self.awaiting_envelopes_per_root
                    .insert(block_root, (vec![queued_envelope], delay_key));
            }
            // A rpc block arrived for processing at the same time when a gossip block
            // for the same block hash is being imported. We wait for `QUEUED_RPC_BLOCK_DELAY`
            // and then send the rpc block back for processing assuming the gossip import
            // has completed by then.
            InboundEvent::Msg(RpcBlock(rpc_block)) => {
                // Check to ensure this won't over-fill the queue.
                if self.rpc_block_delay_queue.len() >= MAXIMUM_QUEUED_BLOCKS {
                    if self.rpc_block_debounce.elapsed() {
                        warn!(
                            queue_size = MAXIMUM_QUEUED_BLOCKS,
                            msg = "system resources may be saturated",
                            "RPC blocks queue is full"
                        );
                    }
                    // This only notifies sync; never queue the notification behind limited work.
                    (rpc_block.ignore_fn)();
                    return;
                }

                // Queue the block for 1/3rd of a slot
                self.rpc_block_delay_queue
                    .insert(rpc_block, QUEUED_RPC_BLOCK_DELAY);
            }
            InboundEvent::ReadyRpcBlock(queued_rpc_block) => {
                debug!(
                    %queued_rpc_block.beacon_block_root,
                    "Sending rpc block for reprocessing"
                );
                if let Err(error) = self
                    .ready_work_tx
                    .try_send(ReadyWork::RpcBlock(queued_rpc_block))
                {
                    error!("Failed to send rpc block to beacon processor");
                    if let ReadyWork::RpcBlock(block) = error.into_inner() {
                        (block.ignore_fn)();
                    }
                }
            }
            InboundEvent::Msg(UnknownBlockAggregate(queued_aggregate)) => self
                .queue_awaiting_attestation(
                    QueuedAttestation::Aggregate(queued_aggregate),
                    AwaitingComponent::Block,
                ),
            InboundEvent::Msg(UnknownBlockUnaggregate(queued_unaggregate)) => self
                .queue_awaiting_attestation(
                    QueuedAttestation::Unaggregate(queued_unaggregate),
                    AwaitingComponent::Block,
                ),
            InboundEvent::Msg(UnknownBlockPayloadAttestation(queued_payload_attestation)) => self
                .queue_awaiting_attestation(
                    QueuedAttestation::PayloadAttestation(queued_payload_attestation),
                    AwaitingComponent::Block,
                ),
            InboundEvent::Msg(UnknownPayloadAggregate(queued_aggregate)) => self
                .queue_awaiting_attestation(
                    QueuedAttestation::Aggregate(queued_aggregate),
                    AwaitingComponent::Payload,
                ),
            InboundEvent::Msg(UnknownPayloadUnaggregate(queued_unaggregate)) => self
                .queue_awaiting_attestation(
                    QueuedAttestation::Unaggregate(queued_unaggregate),
                    AwaitingComponent::Payload,
                ),
            InboundEvent::Msg(UnknownBlockDataColumn(queued_data_column)) => {
                let block_root = queued_data_column.beacon_block_root;

                if self.queued_data_columns_count >= MAXIMUM_QUEUED_DATA_COLUMNS {
                    if self.data_column_delay_debounce.elapsed() {
                        warn!(
                            queue_size = MAXIMUM_QUEUED_DATA_COLUMNS,
                            msg = "system resources may be saturated",
                            "Data column delay queue is full, dropping column"
                        );
                    }
                    return;
                }

                if let Some((columns, _delay_key)) =
                    self.awaiting_data_columns_per_root.get_mut(&block_root)
                {
                    // Append to existing entry; the timer for this root is already running.
                    columns.push(queued_data_column);
                } else {
                    let delay_key = self.data_columns_delay_queue.insert(
                        block_root,
                        self.slot_clock.slot_duration() * QUEUED_DATA_COLUMN_DELAY_SLOTS,
                    );

                    self.awaiting_data_columns_per_root
                        .insert(block_root, (vec![queued_data_column], delay_key));
                }

                self.queued_data_columns_count += 1;
            }
            InboundEvent::Msg(UnknownLightClientOptimisticUpdate(
                queued_light_client_optimistic_update,
            )) => {
                if self.lc_updates_delay_queue.len() >= MAXIMUM_QUEUED_LIGHT_CLIENT_UPDATES {
                    if self.lc_update_delay_debounce.elapsed() {
                        error!(
                            queue_size = MAXIMUM_QUEUED_LIGHT_CLIENT_UPDATES,
                            msg = "system resources may be saturated",
                            "Light client updates delay queue is full"
                        );
                    }
                    // Drop the light client update.
                    return;
                }

                let lc_id: QueuedLightClientUpdateId = self.next_lc_update;

                // Register the delay.
                let delay_key = self
                    .lc_updates_delay_queue
                    .insert(lc_id, QUEUED_LIGHT_CLIENT_UPDATE_DELAY);

                // Register the light client update for the corresponding root.
                self.awaiting_lc_updates_per_parent_root
                    .entry(queued_light_client_optimistic_update.parent_root)
                    .or_default()
                    .push(lc_id);

                // Store the light client update and its info.
                self.queued_lc_updates.insert(
                    self.next_lc_update,
                    (queued_light_client_optimistic_update, delay_key),
                );

                self.next_lc_update += 1;
            }
            InboundEvent::Msg(BlockImported { block_root }) => {
                // Unqueue the envelopes we have for this root, if any.
                if let Some((envelopes, delay_key)) =
                    self.awaiting_envelopes_per_root.remove(&block_root)
                {
                    self.envelope_delay_queue.remove(&delay_key);
                    for envelope in envelopes {
                        if self
                            .ready_work_tx
                            .try_send(ReadyWork::Envelope(envelope))
                            .is_err()
                        {
                            error!(
                                ?block_root,
                                "Failed to send envelope for reprocessing after block import"
                            );
                        }
                    }
                }

                // Remember the root for a deferred envelope that registers after this notification.
                self.remember_imported_block_root_for_envelope(block_root);

                // Unqueue the attestations we have for this root, if any.
                if let Some(queued_ids) = self.awaiting_attestations_per_root.remove(&block_root) {
                    let mut sent_count = 0;
                    let mut failed_to_send_count = 0;

                    for id in queued_ids {
                        metrics::inc_counter(
                            &metrics::BEACON_PROCESSOR_REPROCESSING_QUEUE_MATCHED_ATTESTATIONS,
                        );

                        if let Some((work, delay_key)) = match id {
                            QueuedAttestationId::Aggregate(id) => self
                                .queued_aggregates
                                .remove(&id)
                                .map(|(aggregate, delay_key)| {
                                    (ReadyWork::Aggregate(aggregate), delay_key)
                                }),
                            QueuedAttestationId::Unaggregate(id) => self
                                .queued_unaggregates
                                .remove(&id)
                                .map(|(unaggregate, delay_key)| {
                                    (ReadyWork::Unaggregate(unaggregate), delay_key)
                                }),
                            QueuedAttestationId::PayloadAttestation(id) => self
                                .queued_payload_attestations
                                .remove(&id)
                                .map(|(payload_attestation, delay_key)| {
                                    (
                                        ReadyWork::PayloadAttestation(payload_attestation),
                                        delay_key,
                                    )
                                }),
                        } {
                            // Remove the delay.
                            self.attestations_delay_queue.remove(&delay_key);

                            // Send the work.
                            if self.ready_work_tx.try_send(work).is_err() {
                                failed_to_send_count += 1;
                            } else {
                                sent_count += 1;
                            }
                        } else {
                            // There is a mismatch between the attestation ids registered for this
                            // root and the queued attestations. This should never happen.
                            error!(
                                ?block_root,
                                att_id = ?id,
                                "Unknown queued attestation for block root"
                            );
                        }
                    }

                    if failed_to_send_count > 0 {
                        error!(
                            hint = "system may be overloaded",
                            ?block_root,
                            failed_count = failed_to_send_count,
                            sent_count,
                            "Ignored scheduled attestation(s) for block"
                        );
                    }
                }

                // Unqueue the data columns we have for this root, if any.
                if let Some((data_columns, delay_key)) =
                    self.awaiting_data_columns_per_root.remove(&block_root)
                {
                    self.data_columns_delay_queue.remove(&delay_key);
                    self.queued_data_columns_count = self
                        .queued_data_columns_count
                        .saturating_sub(data_columns.len());
                    for data_column in data_columns {
                        if self
                            .ready_work_tx
                            .try_send(ReadyWork::DataColumn(data_column))
                            .is_err()
                        {
                            error!(?block_root, "Failed to send data column for reprocessing");
                        }
                    }
                }
            }
            InboundEvent::Msg(PayloadEnvelopeImported { block_root }) => {
                // Release attestations that were awaiting this block's execution payload envelope.
                if let Some(queued_ids) = self.awaiting_attestations_per_payload.remove(&block_root)
                {
                    let mut failed_to_send_count = 0;

                    for id in queued_ids {
                        metrics::inc_counter(
                            &metrics::BEACON_PROCESSOR_REPROCESSING_QUEUE_MATCHED_ATTESTATIONS,
                        );

                        if let Some((work, delay_key)) = match id {
                            QueuedAttestationId::Aggregate(id) => self
                                .queued_aggregates
                                .remove(&id)
                                .map(|(aggregate, delay_key)| {
                                    (ReadyWork::Aggregate(aggregate), delay_key)
                                }),
                            QueuedAttestationId::Unaggregate(id) => self
                                .queued_unaggregates
                                .remove(&id)
                                .map(|(unaggregate, delay_key)| {
                                    (ReadyWork::Unaggregate(unaggregate), delay_key)
                                }),
                            // Payload attestations are only ever queued awaiting a block.
                            QueuedAttestationId::PayloadAttestation(_) => None,
                        } {
                            // Remove the delay.
                            self.attestations_delay_queue.remove(&delay_key);

                            // Send the work.
                            if self.ready_work_tx.try_send(work).is_err() {
                                failed_to_send_count += 1;
                            }
                        } else {
                            // There is a mismatch between the attestation ids registered for this
                            // root and the queued attestations. This should never happen.
                            error!(
                                ?block_root,
                                att_id = ?id,
                                "Unknown queued attestation for payload envelope"
                            );
                        }
                    }

                    if failed_to_send_count > 0 {
                        error!(
                            hint = "system may be overloaded",
                            ?block_root,
                            failed_count = failed_to_send_count,
                            "Ignored scheduled attestation(s) for payload envelope"
                        );
                    }
                }
            }
            InboundEvent::Msg(NewLightClientOptimisticUpdate { parent_root }) => {
                // Unqueue the light client optimistic updates we have for this root, if any.
                if let Some(queued_lc_id) = self
                    .awaiting_lc_updates_per_parent_root
                    .remove(&parent_root)
                {
                    debug!(
                        %parent_root,
                        count = queued_lc_id.len(),
                        "Dequeuing light client optimistic updates"
                    );

                    for lc_id in queued_lc_id {
                        metrics::inc_counter(
                            &metrics::BEACON_PROCESSOR_REPROCESSING_QUEUE_MATCHED_OPTIMISTIC_UPDATES,
                        );
                        if let Some((work, delay_key)) = self.queued_lc_updates.remove(&lc_id).map(
                            |(light_client_optimistic_update, delay_key)| {
                                (
                                    ReadyWork::LightClientUpdate(light_client_optimistic_update),
                                    delay_key,
                                )
                            },
                        ) {
                            // Remove the delay
                            self.lc_updates_delay_queue.remove(&delay_key);

                            // Send the work
                            match self.ready_work_tx.try_send(work) {
                                Ok(_) => trace!("reprocessing light client update sent"),
                                Err(_) => error!("Failed to send scheduled light client update"),
                            }
                        } else {
                            // There is a mismatch between the light client update ids registered for this
                            // root and the queued light client updates. This should never happen.
                            error!(
                                ?parent_root,
                                ?lc_id,
                                "Unknown queued light client update for parent root"
                            );
                        }
                    }
                }
            }
            InboundEvent::Msg(BackfillSync(queued_backfill_batch)) => {
                self.queued_backfill_batches
                    .insert(0, queued_backfill_batch);
                // only recompute if there is no `next_backfill_batch_event` already scheduled
                if self.next_backfill_batch_event.is_none() {
                    self.recompute_next_backfill_batch_event();
                }
            }
            InboundEvent::Msg(DelayColumnReconstruction(request)) => {
                let mut reconstruction_delay = QUEUED_RECONSTRUCTION_DELAY;
                let slot_duration = self.slot_clock.slot_duration().as_millis() as u64;
                let reconstruction_deadline_millis =
                    (slot_duration * RECONSTRUCTION_DEADLINE.0) / RECONSTRUCTION_DEADLINE.1;
                let reconstruction_deadline = Duration::from_millis(reconstruction_deadline_millis);
                if let Some(duration_from_current_slot) =
                    self.slot_clock.millis_from_current_slot_start()
                    && let Some(current_slot) = self.slot_clock.now()
                    && duration_from_current_slot >= reconstruction_deadline
                    && current_slot == request.slot
                {
                    reconstruction_delay = Duration::from_secs(0);
                }
                match self.queued_column_reconstructions.entry(request.block_root) {
                    Entry::Occupied(entry) => {
                        if let Some(delay_key) = entry.get() {
                            self.column_reconstructions_delay_queue
                                .reset(delay_key, reconstruction_delay);
                        }
                    }
                    Entry::Vacant(vacant) => {
                        let delay_key = self
                            .column_reconstructions_delay_queue
                            .insert(request, reconstruction_delay);
                        vacant.insert(Some(delay_key));
                    }
                }
            }
            // A block that was queued for later processing is now ready to be processed.
            InboundEvent::ReadyGossipBlock(ready_block) => {
                let block_root = ready_block.beacon_block_root;

                if !self.queued_gossip_block_roots.remove(&block_root) {
                    // Log an error to alert that we've made a bad assumption about how this
                    // program works, but still process the block anyway.
                    error!(?block_root, "Unknown block in delay queue");
                }

                if self
                    .ready_work_tx
                    .try_send(ReadyWork::Block(ready_block))
                    .is_err()
                {
                    error!("Failed to pop queued block");
                }
            }
            // An envelope's timeout has expired. Send it for processing regardless of
            // whether the block has been imported.
            InboundEvent::ReadyEnvelope(block_root) => {
                if let Some((envelopes, _delay_key)) =
                    self.awaiting_envelopes_per_root.remove(&block_root)
                {
                    debug!(
                        ?block_root,
                        "Envelope timed out waiting for block, sending for processing"
                    );
                    for envelope in envelopes {
                        if self
                            .ready_work_tx
                            .try_send(ReadyWork::Envelope(envelope))
                            .is_err()
                        {
                            error!(?block_root, "Failed to send envelope after timeout");
                        }
                    }
                }
            }
            // An early envelope's slot has arrived. Send it for processing.
            InboundEvent::ReadyEarlyEnvelope(early_envelope) => {
                let block_root = early_envelope.beacon_block_root;

                if !self.queued_early_envelope_block_roots.remove(&block_root) {
                    error!(?block_root, "Unknown early envelope in delay queue");
                }

                if self
                    .ready_work_tx
                    .try_send(ReadyWork::Envelope(early_envelope))
                    .is_err()
                {
                    error!(?block_root, "Failed to send early envelope for processing");
                }
            }
            InboundEvent::ReadyAttestation(queued_id) => {
                metrics::inc_counter(
                    &metrics::BEACON_PROCESSOR_REPROCESSING_QUEUE_EXPIRED_ATTESTATIONS,
                );

                if let Some((root, work)) = match queued_id {
                    QueuedAttestationId::Aggregate(id) => {
                        self.queued_aggregates
                            .remove(&id)
                            .map(|(aggregate, _delay_key)| {
                                (
                                    *aggregate.beacon_block_root(),
                                    ReadyWork::Aggregate(aggregate),
                                )
                            })
                    }
                    QueuedAttestationId::Unaggregate(id) => self
                        .queued_unaggregates
                        .remove(&id)
                        .map(|(unaggregate, _delay_key)| {
                            (
                                *unaggregate.beacon_block_root(),
                                ReadyWork::Unaggregate(unaggregate),
                            )
                        }),
                    QueuedAttestationId::PayloadAttestation(id) => self
                        .queued_payload_attestations
                        .remove(&id)
                        .map(|(payload_attestation, _delay_key)| {
                            (
                                *payload_attestation.beacon_block_root(),
                                ReadyWork::PayloadAttestation(payload_attestation),
                            )
                        }),
                } {
                    if self.ready_work_tx.try_send(work).is_err() {
                        error!(
                            hint = "system may be overloaded",
                            beacon_block_root = ?root,
                            "Ignored scheduled attestation"
                        );
                    }

                    // The attestation is awaiting either its block or its payload envelope; prune it
                    // from whichever map holds it (the other lookup is a no-op) to avoid leaking the
                    // entry on expiry.
                    for awaiting in [
                        &mut self.awaiting_attestations_per_root,
                        &mut self.awaiting_attestations_per_payload,
                    ] {
                        if let Entry::Occupied(mut queued_atts) = awaiting.entry(root)
                            && let Some(index) =
                                queued_atts.get().iter().position(|&id| id == queued_id)
                        {
                            let queued_atts_mut = queued_atts.get_mut();
                            queued_atts_mut.swap_remove(index);

                            // If the vec is empty after this attestation's removal, we need to
                            // delete the entry to prevent bloating the hashmap indefinitely.
                            if queued_atts_mut.is_empty() {
                                queued_atts.remove_entry();
                            }
                        }
                    }
                }
            }
            InboundEvent::ReadyLightClientUpdate(queued_id) => {
                metrics::inc_counter(
                    &metrics::BEACON_PROCESSOR_REPROCESSING_QUEUE_EXPIRED_OPTIMISTIC_UPDATES,
                );

                if let Some((parent_root, work)) = self.queued_lc_updates.remove(&queued_id).map(
                    |(queued_lc_update, _delay_key)| {
                        (
                            queued_lc_update.parent_root,
                            ReadyWork::LightClientUpdate(queued_lc_update),
                        )
                    },
                ) {
                    if self.ready_work_tx.try_send(work).is_err() {
                        error!("Failed to send scheduled light client optimistic update");
                    }

                    if let Entry::Occupied(mut queued_lc_updates) =
                        self.awaiting_lc_updates_per_parent_root.entry(parent_root)
                        && let Some(index) = queued_lc_updates
                            .get()
                            .iter()
                            .position(|&id| id == queued_id)
                    {
                        let queued_lc_updates_mut = queued_lc_updates.get_mut();
                        queued_lc_updates_mut.swap_remove(index);

                        if queued_lc_updates_mut.is_empty() {
                            queued_lc_updates.remove_entry();
                        }
                    }
                }
            }
            InboundEvent::ReadyBackfillSync(queued_backfill_batch) => {
                let millis_from_slot_start = self
                    .slot_clock
                    .millis_from_current_slot_start()
                    .map_or("null".to_string(), |duration| {
                        duration.as_millis().to_string()
                    });

                debug!(%millis_from_slot_start, "Sending scheduled backfill work");

                match self
                    .ready_work_tx
                    .try_send(ReadyWork::BackfillSync(queued_backfill_batch))
                {
                    // The message was sent successfully.
                    Ok(()) => (),
                    // The message was not sent, recover it from the returned `Err`.
                    Err(mpsc::error::TrySendError::Full(ReadyWork::BackfillSync(batch)))
                    | Err(mpsc::error::TrySendError::Closed(ReadyWork::BackfillSync(batch))) => {
                        error!(
                            info = "sending work back to queue",
                            "Failed to send scheduled backfill work"
                        );
                        self.queued_backfill_batches.insert(0, batch);

                        // only recompute if there is no `next_backfill_batch_event` already scheduled
                        if self.next_backfill_batch_event.is_none() {
                            self.recompute_next_backfill_batch_event();
                        }
                    }
                    // The message was not sent and we didn't get the correct
                    // return result. This is a logic error.
                    _ => {
                        crit!("Unexpected return from try_send error");
                    }
                }
            }
            InboundEvent::ReadyColumnReconstruction(column_reconstruction) => {
                self.queued_column_reconstructions
                    .retain(|_, v| v.is_some());
                self.queued_column_reconstructions
                    .insert(column_reconstruction.block_root, None);
                if self
                    .ready_work_tx
                    .try_send(ReadyWork::ColumnReconstruction(column_reconstruction))
                    .is_err()
                {
                    error!(
                        hint = "system may be overloaded",
                        "Ignored scheduled column reconstruction"
                    );
                }
            }
            InboundEvent::ReadyDataColumn(block_root) => {
                if let Some((data_columns, _)) =
                    self.awaiting_data_columns_per_root.remove(&block_root)
                {
                    self.queued_data_columns_count = self
                        .queued_data_columns_count
                        .saturating_sub(data_columns.len());
                    for data_column in data_columns {
                        if self
                            .ready_work_tx
                            .try_send(ReadyWork::DataColumn(data_column))
                            .is_err()
                        {
                            error!(
                                hint = "system may be overloaded",
                                "Ignored expired gossip data column"
                            );
                        }
                    }
                }
            }
        }

        metrics::set_gauge_vec(
            &metrics::BEACON_PROCESSOR_REPROCESSING_QUEUE_TOTAL,
            &[GOSSIP_BLOCKS],
            self.gossip_block_delay_queue.len() as i64,
        );
        metrics::set_gauge_vec(
            &metrics::BEACON_PROCESSOR_REPROCESSING_QUEUE_TOTAL,
            &[GOSSIP_ENVELOPES],
            self.awaiting_envelopes_per_root.len() as i64,
        );
        metrics::set_gauge_vec(
            &metrics::BEACON_PROCESSOR_REPROCESSING_QUEUE_TOTAL,
            &[EARLY_ENVELOPES],
            self.early_envelope_delay_queue.len() as i64,
        );
        metrics::set_gauge_vec(
            &metrics::BEACON_PROCESSOR_REPROCESSING_QUEUE_TOTAL,
            &[RPC_BLOCKS],
            self.rpc_block_delay_queue.len() as i64,
        );
        metrics::set_gauge_vec(
            &metrics::BEACON_PROCESSOR_REPROCESSING_QUEUE_TOTAL,
            &[ATTESTATIONS],
            self.attestations_delay_queue.len() as i64,
        );
        metrics::set_gauge_vec(
            &metrics::BEACON_PROCESSOR_REPROCESSING_QUEUE_TOTAL,
            &[ATTESTATIONS_PER_ROOT],
            self.awaiting_attestations_per_root.len() as i64,
        );
        metrics::set_gauge_vec(
            &metrics::BEACON_PROCESSOR_REPROCESSING_QUEUE_TOTAL,
            &[LIGHT_CLIENT_UPDATES],
            self.lc_updates_delay_queue.len() as i64,
        );
        metrics::set_gauge_vec(
            &metrics::BEACON_PROCESSOR_REPROCESSING_QUEUE_TOTAL,
            &[LIGHT_CLIENT_UPDATES_PER_PARENT_ROOT],
            self.awaiting_lc_updates_per_parent_root.len() as i64,
        );
    }

    fn recompute_next_backfill_batch_event(&mut self) {
        // only recompute the `next_backfill_batch_event` if there are backfill batches in the queue
        if !self.queued_backfill_batches.is_empty() {
            self.next_backfill_batch_event = Some(Box::pin(tokio::time::sleep(
                ReprocessQueue::<S>::duration_until_next_backfill_batch_event(&self.slot_clock),
            )));
        } else {
            self.next_backfill_batch_event = None
        }
    }

    /// Returns duration until the next scheduled processing time. The schedule ensure that backfill
    /// processing is done in windows of time that aren't critical
    fn duration_until_next_backfill_batch_event(slot_clock: &S) -> Duration {
        let slot_duration = slot_clock.slot_duration();
        slot_clock
            .millis_from_current_slot_start()
            .and_then(|duration_from_slot_start| {
                BACKFILL_SCHEDULE_IN_SLOT
                    .into_iter()
                    // Convert fractions to seconds from slot start.
                    .map(|(multiplier, divisor)| (slot_duration / divisor) * multiplier)
                    .find_or_first(|&event_duration_from_slot_start| {
                        event_duration_from_slot_start > duration_from_slot_start
                    })
                    .map(|next_event_time| {
                        if duration_from_slot_start >= next_event_time {
                            // event is in the next slot, add duration to next slot
                            let duration_to_next_slot = slot_duration - duration_from_slot_start;
                            duration_to_next_slot + next_event_time
                        } else {
                            next_event_time - duration_from_slot_start
                        }
                    })
            })
            // If we can't read the slot clock, just wait another slot.
            .unwrap_or(slot_duration)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::BeaconProcessorConfig;
    use logging::create_test_tracing_subscriber;
    use slot_clock::{ManualSlotClock, TestingSlotClock};
    use std::ops::Add;
    use std::sync::Arc;
    use task_executor::test_utils::TestRuntime;

    #[test]
    fn backfill_processing_schedule_calculation() {
        let slot_duration = Duration::from_secs(12);
        let slot_clock = TestingSlotClock::new(Slot::new(0), Duration::from_secs(0), slot_duration);
        let current_slot_start = slot_clock.start_of(Slot::new(100)).unwrap();
        slot_clock.set_current_time(current_slot_start);

        let event_times = BACKFILL_SCHEDULE_IN_SLOT
            .map(|(multiplier, divisor)| (slot_duration / divisor) * multiplier);

        for &event_duration_from_slot_start in event_times.iter() {
            let duration_to_next_event =
                ReprocessQueue::<TestingSlotClock>::duration_until_next_backfill_batch_event(
                    &slot_clock,
                );

            let current_time = slot_clock.millis_from_current_slot_start().unwrap();

            assert_eq!(
                duration_to_next_event,
                event_duration_from_slot_start - current_time
            );

            slot_clock.set_current_time(current_slot_start + event_duration_from_slot_start)
        }

        // check for next event beyond the current slot
        let duration_to_next_slot = slot_clock.duration_to_next_slot().unwrap();
        let duration_to_next_event =
            ReprocessQueue::<TestingSlotClock>::duration_until_next_backfill_batch_event(
                &slot_clock,
            );
        assert_eq!(
            duration_to_next_event,
            duration_to_next_slot + event_times[0]
        );
    }

    // Regression test for issue #5504.
    // See: https://github.com/sigp/lighthouse/issues/5504#issuecomment-2050930045
    #[tokio::test]
    async fn backfill_schedule_failed_should_reschedule() {
        create_test_tracing_subscriber();
        let runtime = TestRuntime::default();
        let (work_reprocessing_tx, work_reprocessing_rx) = mpsc::channel(1);
        let (ready_work_tx, mut ready_work_rx) = mpsc::channel(1);
        let slot_duration = 12;
        let slot_clock = Arc::new(testing_slot_clock(slot_duration));

        spawn_reprocess_scheduler(
            ready_work_tx.clone(),
            work_reprocessing_rx,
            &runtime.task_executor,
            slot_clock.clone(),
            Duration::from_millis(500),
        )
        .unwrap();

        // Pause time so it only advances manually
        tokio::time::pause();

        // Send some random work to `ready_work_tx` to fill up the capacity first.
        ready_work_tx
            .try_send(ReadyWork::IgnoredRpcBlock(IgnoredRpcBlock {
                process_fn: Box::new(|| {}),
            }))
            .unwrap();

        // Now queue a backfill sync batch.
        work_reprocessing_tx
            .try_send(ReprocessQueueMessage::BackfillSync(QueuedBackfillBatch(
                Box::new(|| {}),
            )))
            .unwrap();
        tokio::task::yield_now().await;

        // Advance the time by more than 1/2 the slot to trigger a scheduled backfill batch to be sent.
        // This should fail as the `ready_work` channel is at capacity, and it should be rescheduled.
        let duration_to_next_event =
            ReprocessQueue::duration_until_next_backfill_batch_event(slot_clock.as_ref());
        let one_ms = Duration::from_millis(1);
        advance_time(&slot_clock, duration_to_next_event.add(one_ms)).await;

        // Now drain the `ready_work` channel.
        assert!(matches!(
            ready_work_rx.try_recv(),
            Ok(ReadyWork::IgnoredRpcBlock { .. })
        ));
        assert!(ready_work_rx.try_recv().is_err());

        // Advance time again, and assert that the re-scheduled batch is successfully sent.
        let duration_to_next_event =
            ReprocessQueue::duration_until_next_backfill_batch_event(slot_clock.as_ref());
        advance_time(&slot_clock, duration_to_next_event.add(one_ms)).await;
        assert!(matches!(
            ready_work_rx.try_recv(),
            Ok(ReadyWork::BackfillSync { .. })
        ));
    }

    #[tokio::test]
    async fn early_envelope_released_when_slot_arrives() {
        create_test_tracing_subscriber();
        let runtime = TestRuntime::default();
        let (work_reprocessing_tx, work_reprocessing_rx) = mpsc::channel(16);
        let (ready_work_tx, mut ready_work_rx) = mpsc::channel(16);
        let slot_duration = 12;
        let slot_clock = Arc::new(testing_slot_clock(slot_duration));

        spawn_reprocess_scheduler(
            ready_work_tx,
            work_reprocessing_rx,
            &runtime.task_executor,
            slot_clock.clone(),
            Duration::from_millis(500),
        )
        .unwrap();

        // Pause time so it only advances manually
        tokio::time::pause();

        // Queue an envelope that arrived one slot early.
        let envelope_slot = slot_clock.now().unwrap() + 1;
        let block_root = Hash256::repeat_byte(0xab);
        work_reprocessing_tx
            .try_send(ReprocessQueueMessage::EarlyEnvelope(QueuedGossipEnvelope {
                beacon_block_slot: envelope_slot,
                beacon_block_root: block_root,
                builder_index: 0,
                process_fn: Box::pin(async {}),
            }))
            .unwrap();
        tokio::task::yield_now().await;

        // The envelope is not released before its slot arrives.
        assert!(ready_work_rx.try_recv().is_err());

        // Advance to the start of the envelope's slot, plus the additional queuing delay.
        let duration_to_slot = slot_clock.duration_to_next_slot().unwrap();
        advance_time(
            &slot_clock,
            duration_to_slot + ADDITIONAL_QUEUED_BLOCK_DELAY + Duration::from_millis(1),
        )
        .await;

        let ready_work = tokio::time::timeout(Duration::from_secs(60), ready_work_rx.recv())
            .await
            .expect("the early envelope should be released when its slot arrives")
            .expect("the reprocess scheduler should be alive");
        match ready_work {
            ReadyWork::Envelope(envelope) => {
                assert_eq!(envelope.beacon_block_root, block_root)
            }
            _ => panic!("expected a ready envelope, got a different work type"),
        }
    }

    #[tokio::test]
    async fn early_envelope_deduplicated_by_block_root() {
        create_test_tracing_subscriber();
        let runtime = TestRuntime::default();
        let (work_reprocessing_tx, work_reprocessing_rx) = mpsc::channel(16);
        let (ready_work_tx, mut ready_work_rx) = mpsc::channel(16);
        let slot_duration = 12;
        let slot_clock = Arc::new(testing_slot_clock(slot_duration));

        spawn_reprocess_scheduler(
            ready_work_tx,
            work_reprocessing_rx,
            &runtime.task_executor,
            slot_clock.clone(),
            Duration::from_millis(500),
        )
        .unwrap();

        // Pause time so it only advances manually
        tokio::time::pause();

        // Queue two early envelopes for the same block root.
        let envelope_slot = slot_clock.now().unwrap() + 1;
        let block_root = Hash256::repeat_byte(0xab);
        for _ in 0..2 {
            work_reprocessing_tx
                .try_send(ReprocessQueueMessage::EarlyEnvelope(QueuedGossipEnvelope {
                    beacon_block_slot: envelope_slot,
                    beacon_block_root: block_root,
                    builder_index: 0,
                    process_fn: Box::pin(async {}),
                }))
                .unwrap();
            tokio::task::yield_now().await;
        }

        let duration_to_slot = slot_clock.duration_to_next_slot().unwrap();
        advance_time(
            &slot_clock,
            duration_to_slot + ADDITIONAL_QUEUED_BLOCK_DELAY + Duration::from_millis(1),
        )
        .await;

        // Only one envelope is released for the duplicated root.
        let ready_work = tokio::time::timeout(Duration::from_secs(60), ready_work_rx.recv())
            .await
            .expect("the early envelope should be released when its slot arrives")
            .expect("the reprocess scheduler should be alive");
        assert!(matches!(ready_work, ReadyWork::Envelope(_)));
        assert!(ready_work_rx.try_recv().is_err());
    }

    #[tokio::test]
    async fn early_envelope_queue_is_bounded() {
        create_test_tracing_subscriber();
        let runtime = TestRuntime::default();
        let (work_reprocessing_tx, work_reprocessing_rx) =
            mpsc::channel(2 * MAXIMUM_QUEUED_ENVELOPES);
        let (ready_work_tx, mut ready_work_rx) = mpsc::channel(2 * MAXIMUM_QUEUED_ENVELOPES);
        let slot_duration = 12;
        let slot_clock = Arc::new(testing_slot_clock(slot_duration));

        spawn_reprocess_scheduler(
            ready_work_tx,
            work_reprocessing_rx,
            &runtime.task_executor,
            slot_clock.clone(),
            Duration::from_millis(500),
        )
        .unwrap();

        // Pause time so it only advances manually
        tokio::time::pause();

        // Queue one more early envelope than the queue can hold, each for a distinct block root.
        let envelope_slot = slot_clock.now().unwrap() + 1;
        for i in 0..=MAXIMUM_QUEUED_ENVELOPES {
            work_reprocessing_tx
                .try_send(ReprocessQueueMessage::EarlyEnvelope(QueuedGossipEnvelope {
                    beacon_block_slot: envelope_slot,
                    beacon_block_root: Hash256::repeat_byte(i as u8),
                    builder_index: 0,
                    process_fn: Box::pin(async {}),
                }))
                .unwrap();
            tokio::task::yield_now().await;
        }

        let duration_to_slot = slot_clock.duration_to_next_slot().unwrap();
        advance_time(
            &slot_clock,
            duration_to_slot + ADDITIONAL_QUEUED_BLOCK_DELAY + Duration::from_millis(1),
        )
        .await;

        // Exactly `MAXIMUM_QUEUED_ENVELOPES` envelopes are released; the excess one was dropped.
        let mut released_roots = HashSet::new();
        for _ in 0..MAXIMUM_QUEUED_ENVELOPES {
            let ready_work = tokio::time::timeout(Duration::from_secs(60), ready_work_rx.recv())
                .await
                .expect("queued early envelopes should be released when their slot arrives")
                .expect("the reprocess scheduler should be alive");
            match ready_work {
                ReadyWork::Envelope(envelope) => {
                    released_roots.insert(envelope.beacon_block_root);
                }
                _ => panic!("expected a ready envelope, got a different work type"),
            }
        }
        let expected_roots: HashSet<_> = (0..MAXIMUM_QUEUED_ENVELOPES)
            .map(|i| Hash256::repeat_byte(i as u8))
            .collect();
        assert_eq!(released_roots, expected_roots);
        assert!(ready_work_rx.try_recv().is_err());
    }

    /// Advances slot clock and test clock time by the same duration.
    async fn advance_time(slot_clock: &ManualSlotClock, duration: Duration) {
        slot_clock.advance_time(duration);
        tokio::time::advance(duration).await;
        // NOTE: The `tokio::time::advance` fn actually calls `yield_now()` after advancing the
        // clock. Why do we need an extra `yield_now`?
        tokio::task::yield_now().await;
    }

    fn testing_slot_clock(slot_duration: u64) -> ManualSlotClock {
        TestingSlotClock::new(
            Slot::new(0),
            Duration::from_secs(0),
            Duration::from_secs(slot_duration),
        )
    }

    fn test_queue() -> ReprocessQueue<ManualSlotClock> {
        create_test_tracing_subscriber();

        let config = BeaconProcessorConfig::default();
        let (ready_work_tx, _) = mpsc::channel::<ReadyWork>(config.max_scheduled_work_queue_len);
        let (_, reprocess_work_rx) =
            mpsc::channel::<ReprocessQueueMessage>(config.max_scheduled_work_queue_len);
        let slot_clock = Arc::new(testing_slot_clock(12));

        ReprocessQueue::new(ready_work_tx, reprocess_work_rx, slot_clock)
    }

    fn rpc_block_with_ignore_counter(
        counter: Arc<std::sync::atomic::AtomicUsize>,
    ) -> QueuedRpcBlock {
        QueuedRpcBlock {
            peer_id: lighthouse_network::PeerId::random(),
            beacon_block_root: Hash256::ZERO,
            process_fn: Box::pin(async {}),
            ignore_fn: Box::new(move || {
                counter.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            }),
        }
    }

    #[tokio::test]
    async fn rpc_reprocessing_queue_full_notifies_rejected_work() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        let mut queue = test_queue();
        let counter = Arc::new(AtomicUsize::new(0));
        for _ in 0..MAXIMUM_QUEUED_BLOCKS {
            queue.handle_message(InboundEvent::Msg(ReprocessQueueMessage::RpcBlock(
                rpc_block_with_ignore_counter(counter.clone()),
            )));
        }
        assert_eq!(counter.load(Ordering::SeqCst), 0);
        queue.handle_message(InboundEvent::Msg(ReprocessQueueMessage::RpcBlock(
            rpc_block_with_ignore_counter(counter.clone()),
        )));
        assert_eq!(counter.load(Ordering::SeqCst), 1);
        assert_eq!(queue.rpc_block_delay_queue.len(), MAXIMUM_QUEUED_BLOCKS);
    }

    #[tokio::test]
    async fn rpc_reprocessing_ready_send_failure_notifies_once() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        let mut queue = test_queue();
        let (ready_tx, ready_rx) = mpsc::channel(1);
        ready_tx
            .try_send(ReadyWork::IgnoredRpcBlock(IgnoredRpcBlock {
                process_fn: Box::new(|| {}),
            }))
            .unwrap();
        queue.ready_work_tx = ready_tx;
        let counter = Arc::new(AtomicUsize::new(0));

        // Full channel.
        queue.handle_message(InboundEvent::ReadyRpcBlock(rpc_block_with_ignore_counter(
            counter.clone(),
        )));
        assert_eq!(counter.load(Ordering::SeqCst), 1);

        // Closed channel.
        drop(ready_rx);
        queue.handle_message(InboundEvent::ReadyRpcBlock(rpc_block_with_ignore_counter(
            counter.clone(),
        )));
        assert_eq!(counter.load(Ordering::SeqCst), 2);
    }

    // This is a regression test for a memory leak in `awaiting_attestations_per_root`.
    // See: https://github.com/sigp/lighthouse/pull/8065
    #[tokio::test]
    async fn prune_awaiting_attestations_per_root() {
        create_test_tracing_subscriber();

        let mut queue = test_queue();

        // Pause time so it only advances manually
        tokio::time::pause();

        let beacon_block_root = Hash256::repeat_byte(0xaf);

        // Insert an attestation.
        let att = ReprocessQueueMessage::UnknownBlockUnaggregate(QueuedUnaggregate {
            beacon_block_root,
            process_fn: Box::new(|| {}),
        });

        // Process the event to enter it into the delay queue.
        queue.handle_message(InboundEvent::Msg(att));

        // Check that it is queued.
        assert_eq!(queue.awaiting_attestations_per_root.len(), 1);
        assert!(
            queue
                .awaiting_attestations_per_root
                .contains_key(&beacon_block_root)
        );

        // Advance time to expire the attestation.
        advance_time(&queue.slot_clock, 2 * QUEUED_ATTESTATION_DELAY).await;
        let ready_msg = queue.next().await.unwrap();
        assert!(matches!(ready_msg, InboundEvent::ReadyAttestation(_)));
        queue.handle_message(ready_msg);

        // The entry for the block root should be gone.
        assert!(queue.awaiting_attestations_per_root.is_empty());
    }

    /// Tests that a queued payload attestation message is released when its block is imported.
    #[tokio::test]
    async fn payload_attestation_released_on_block_imported() {
        create_test_tracing_subscriber();

        let mut queue = test_queue();

        // Pause time so it only advances manually
        tokio::time::pause();

        let beacon_block_root = Hash256::repeat_byte(0xaf);

        // Insert a payload attestation.
        let msg = ReprocessQueueMessage::UnknownBlockPayloadAttestation(QueuedPayloadAttestation {
            beacon_block_root,
            process_fn: Box::new(|| {}),
        });

        // Process the event to enter it into the delay queue.
        queue.handle_message(InboundEvent::Msg(msg));

        // Check that it is queued.
        assert_eq!(queue.queued_payload_attestations.len(), 1);
        assert!(
            queue
                .awaiting_attestations_per_root
                .contains_key(&beacon_block_root)
        );

        // Simulate block import.
        let imported = ReprocessQueueMessage::BlockImported {
            block_root: beacon_block_root,
        };
        queue.handle_message(InboundEvent::Msg(imported));

        // The entry for the block root should be gone.
        assert!(queue.queued_payload_attestations.is_empty());
        assert!(queue.awaiting_attestations_per_root.is_empty());
        // Delay queue entry should also be cancelled.
        assert_eq!(queue.attestations_delay_queue.len(), 0);
    }

    /// Tests that an expired payload attestation message is pruned from
    /// `awaiting_attestations_per_root`.
    #[tokio::test]
    async fn prune_awaiting_payload_attestations_per_root() {
        create_test_tracing_subscriber();

        let mut queue = test_queue();

        // Pause time so it only advances manually
        tokio::time::pause();

        let beacon_block_root = Hash256::repeat_byte(0xaf);

        // Insert a payload attestation.
        let msg = ReprocessQueueMessage::UnknownBlockPayloadAttestation(QueuedPayloadAttestation {
            beacon_block_root,
            process_fn: Box::new(|| {}),
        });

        // Process the event to enter it into the delay queue.
        queue.handle_message(InboundEvent::Msg(msg));

        // Check that it is queued.
        assert_eq!(queue.awaiting_attestations_per_root.len(), 1);
        assert!(
            queue
                .awaiting_attestations_per_root
                .contains_key(&beacon_block_root)
        );

        // Advance time to expire the payload attestation.
        advance_time(&queue.slot_clock, 2 * QUEUED_ATTESTATION_DELAY).await;
        let ready_msg = queue.next().await.unwrap();
        assert!(matches!(ready_msg, InboundEvent::ReadyAttestation(_)));
        queue.handle_message(ready_msg);

        // The entry for the block root should be gone.
        assert!(queue.queued_payload_attestations.is_empty());
        assert!(queue.awaiting_attestations_per_root.is_empty());
    }

    // Regression test for the same memory leak as `prune_awaiting_attestations_per_root`, but for
    // attestations awaiting a block's execution payload envelope.
    #[tokio::test]
    async fn prune_awaiting_attestations_per_payload() {
        create_test_tracing_subscriber();

        let mut queue = test_queue();

        // Pause time so it only advances manually
        tokio::time::pause();

        let beacon_block_root = Hash256::repeat_byte(0xaf);

        // Insert a payload-present attestation awaiting its payload envelope.
        let att = ReprocessQueueMessage::UnknownPayloadUnaggregate(QueuedUnaggregate {
            beacon_block_root,
            process_fn: Box::new(|| {}),
        });
        queue.handle_message(InboundEvent::Msg(att));

        // Check that it is queued.
        assert_eq!(queue.awaiting_attestations_per_payload.len(), 1);
        assert!(
            queue
                .awaiting_attestations_per_payload
                .contains_key(&beacon_block_root)
        );

        // Advance time to expire the attestation.
        advance_time(&queue.slot_clock, 2 * QUEUED_ATTESTATION_DELAY).await;
        let ready_msg = queue.next().await.unwrap();
        assert!(matches!(ready_msg, InboundEvent::ReadyAttestation(_)));
        queue.handle_message(ready_msg);

        // The entry should be pruned on expiry.
        assert!(queue.awaiting_attestations_per_payload.is_empty());
    }

    // The payload envelope import releases attestations awaiting that block's payload.
    #[tokio::test]
    async fn release_awaiting_attestations_on_payload_envelope_imported() {
        create_test_tracing_subscriber();

        let mut queue = test_queue();
        tokio::time::pause();

        let beacon_block_root = Hash256::repeat_byte(0xaf);

        let att = ReprocessQueueMessage::UnknownPayloadUnaggregate(QueuedUnaggregate {
            beacon_block_root,
            process_fn: Box::new(|| {}),
        });
        queue.handle_message(InboundEvent::Msg(att));
        assert_eq!(queue.awaiting_attestations_per_payload.len(), 1);

        // Importing the payload envelope drains the awaiting attestations for that root.
        queue.handle_message(InboundEvent::Msg(
            ReprocessQueueMessage::PayloadEnvelopeImported {
                block_root: beacon_block_root,
            },
        ));
        assert!(queue.awaiting_attestations_per_payload.is_empty());
    }

    // As `prune_awaiting_attestations_per_payload`, but for an aggregated payload-present
    // attestation (`UnknownPayloadAggregate`).
    #[tokio::test]
    async fn prune_awaiting_attestations_per_payload_aggregate() {
        create_test_tracing_subscriber();

        let mut queue = test_queue();
        tokio::time::pause();

        let beacon_block_root = Hash256::repeat_byte(0xaf);

        let att = ReprocessQueueMessage::UnknownPayloadAggregate(QueuedAggregate {
            beacon_block_root,
            process_fn: Box::new(|| {}),
        });
        queue.handle_message(InboundEvent::Msg(att));

        assert_eq!(queue.awaiting_attestations_per_payload.len(), 1);
        assert!(
            queue
                .awaiting_attestations_per_payload
                .contains_key(&beacon_block_root)
        );

        // Advance time to expire the attestation.
        advance_time(&queue.slot_clock, 2 * QUEUED_ATTESTATION_DELAY).await;
        let ready_msg = queue.next().await.unwrap();
        assert!(matches!(ready_msg, InboundEvent::ReadyAttestation(_)));
        queue.handle_message(ready_msg);

        // The entry should be pruned on expiry.
        assert!(queue.awaiting_attestations_per_payload.is_empty());
    }

    // As `release_awaiting_attestations_on_payload_envelope_imported`, but for an aggregated
    // payload-present attestation (`UnknownPayloadAggregate`).
    #[tokio::test]
    async fn release_awaiting_aggregate_on_payload_envelope_imported() {
        create_test_tracing_subscriber();

        let mut queue = test_queue();
        tokio::time::pause();

        let beacon_block_root = Hash256::repeat_byte(0xaf);

        let att = ReprocessQueueMessage::UnknownPayloadAggregate(QueuedAggregate {
            beacon_block_root,
            process_fn: Box::new(|| {}),
        });
        queue.handle_message(InboundEvent::Msg(att));
        assert_eq!(queue.awaiting_attestations_per_payload.len(), 1);

        // Importing the payload envelope drains the awaiting attestations for that root.
        queue.handle_message(InboundEvent::Msg(
            ReprocessQueueMessage::PayloadEnvelopeImported {
                block_root: beacon_block_root,
            },
        ));
        assert!(queue.awaiting_attestations_per_payload.is_empty());
    }

    // This is a regression test for a memory leak in `awaiting_lc_updates_per_parent_root`.
    // See: https://github.com/sigp/lighthouse/pull/8065
    #[tokio::test]
    async fn prune_awaiting_lc_updates_per_parent_root() {
        create_test_tracing_subscriber();

        let mut queue = test_queue();

        // Pause time so it only advances manually
        tokio::time::pause();

        let parent_root = Hash256::repeat_byte(0xaf);

        // Insert an attestation.
        let msg =
            ReprocessQueueMessage::UnknownLightClientOptimisticUpdate(QueuedLightClientUpdate {
                parent_root,
                process_fn: Box::new(|| {}),
            });

        // Process the event to enter it into the delay queue.
        queue.handle_message(InboundEvent::Msg(msg));

        // Check that it is queued.
        assert_eq!(queue.awaiting_lc_updates_per_parent_root.len(), 1);
        assert!(
            queue
                .awaiting_lc_updates_per_parent_root
                .contains_key(&parent_root)
        );

        // Advance time to expire the update.
        advance_time(&queue.slot_clock, 2 * QUEUED_LIGHT_CLIENT_UPDATE_DELAY).await;
        let ready_msg = queue.next().await.unwrap();
        assert!(matches!(ready_msg, InboundEvent::ReadyLightClientUpdate(_)));
        queue.handle_message(ready_msg);

        // The entry for the block root should be gone.
        assert!(queue.awaiting_lc_updates_per_parent_root.is_empty());
    }

    async fn test_reconstruction_immediate_at_deadline(slot_duration_secs: u64) {
        let config = BeaconProcessorConfig::default();
        let (ready_work_tx, _) = mpsc::channel::<ReadyWork>(config.max_scheduled_work_queue_len);
        let (_, reprocess_work_rx) =
            mpsc::channel::<ReprocessQueueMessage>(config.max_scheduled_work_queue_len);
        let slot_clock = Arc::new(testing_slot_clock(slot_duration_secs));
        let mut queue = ReprocessQueue::new(ready_work_tx, reprocess_work_rx, slot_clock);

        let slot_duration = queue.slot_clock.slot_duration();
        let reconstruction_deadline_millis = (slot_duration.as_millis() as u64
            * RECONSTRUCTION_DEADLINE.0)
            / RECONSTRUCTION_DEADLINE.1;
        let reconstruction_deadline = Duration::from_millis(reconstruction_deadline_millis);

        // Advance time to just after the deadline
        advance_time(
            &queue.slot_clock,
            reconstruction_deadline + Duration::from_millis(10),
        )
        .await;

        let current_slot = queue.slot_clock.now().unwrap();
        let block_root = Hash256::repeat_byte(0xaa);

        // Queue a reconstruction for the current slot after the deadline
        let reconstruction_request = QueuedColumnReconstruction {
            block_root,
            slot: current_slot,
            process_fn: Box::pin(async {}),
        };
        queue.handle_message(InboundEvent::Msg(
            ReprocessQueueMessage::DelayColumnReconstruction(reconstruction_request),
        ));

        assert_eq!(queue.queued_column_reconstructions.len(), 1);

        // Should be immediately ready (0 delay since we're past deadline)
        let ready_msg = queue.next().await.unwrap();
        assert!(matches!(
            ready_msg,
            InboundEvent::ReadyColumnReconstruction(_)
        ));

        if let InboundEvent::ReadyColumnReconstruction(reconstruction) = ready_msg {
            assert_eq!(reconstruction.block_root, block_root);
            queue.handle_message(InboundEvent::ReadyColumnReconstruction(reconstruction));
        }

        assert_eq!(
            queue.queued_column_reconstructions.get(&block_root),
            Some(&None)
        );
    }

    /// Tests that column reconstruction queued after the deadline is triggered immediately
    /// on mainnet (12s slots).
    ///
    /// When a reconstruction for the current slot is queued after the reconstruction deadline
    /// (1/4 of slot duration = 3s for mainnet), it should be processed immediately with 0 delay.
    #[tokio::test]
    async fn column_reconstruction_immediate_processing_at_deadline_mainnet() {
        tokio::time::pause();
        test_reconstruction_immediate_at_deadline(12).await;
    }

    /// Tests that column reconstruction queued after the deadline is triggered immediately
    /// on Gnosis (5s slots).
    ///
    /// When a reconstruction for the current slot is queued after the reconstruction deadline
    /// (1/4 of slot duration = 1.25s for Gnosis), it should be processed immediately with 0 delay.
    #[tokio::test]
    async fn column_reconstruction_immediate_processing_at_deadline_gnosis() {
        tokio::time::pause();
        test_reconstruction_immediate_at_deadline(5).await;
    }

    /// Tests that column reconstruction uses the standard delay when queued before the deadline.
    ///
    /// When a reconstruction for the current slot is queued before the deadline, it should wait
    /// for the standard QUEUED_RECONSTRUCTION_DELAY (150ms) before being triggered.
    #[tokio::test]
    async fn column_reconstruction_uses_standard_delay() {
        tokio::time::pause();

        let mut queue = test_queue();
        let current_slot = queue.slot_clock.now().unwrap();
        let block_root = Hash256::repeat_byte(0xcc);

        // Queue a reconstruction at the start of the slot (before deadline)
        let reconstruction_request = QueuedColumnReconstruction {
            block_root,
            slot: current_slot,
            process_fn: Box::pin(async {}),
        };
        queue.handle_message(InboundEvent::Msg(
            ReprocessQueueMessage::DelayColumnReconstruction(reconstruction_request),
        ));

        assert_eq!(queue.queued_column_reconstructions.len(), 1);

        // Advance time by QUEUED_RECONSTRUCTION_DELAY
        advance_time(&queue.slot_clock, QUEUED_RECONSTRUCTION_DELAY).await;

        // Should be ready after the standard delay
        let ready_msg = queue.next().await.unwrap();
        assert!(matches!(
            ready_msg,
            InboundEvent::ReadyColumnReconstruction(_)
        ));

        if let InboundEvent::ReadyColumnReconstruction(reconstruction) = ready_msg {
            assert_eq!(reconstruction.block_root, block_root);
        }
    }

    // Test that envelopes are properly cleaned up from `awaiting_envelopes_per_root` on timeout.
    #[tokio::test]
    async fn prune_awaiting_envelopes_per_root() {
        create_test_tracing_subscriber();

        let mut queue = test_queue();

        // Pause time so it only advances manually
        tokio::time::pause();

        let beacon_block_root = Hash256::repeat_byte(0xaf);

        // Insert an envelope.
        let msg = ReprocessQueueMessage::UnknownBlockForEnvelope(QueuedGossipEnvelope {
            beacon_block_slot: Slot::new(1),
            beacon_block_root,
            builder_index: 0,
            process_fn: Box::pin(async {}),
        });

        // Process the event to enter it into the delay queue.
        queue.handle_message(InboundEvent::Msg(msg));

        // Check that it is queued.
        assert_eq!(queue.awaiting_envelopes_per_root.len(), 1);
        assert!(
            queue
                .awaiting_envelopes_per_root
                .contains_key(&beacon_block_root)
        );

        // Advance time to expire the envelope.
        advance_time(
            &queue.slot_clock,
            queue.slot_clock.slot_duration() * QUEUED_ENVELOPE_DELAY_SLOTS * 2,
        )
        .await;
        let ready_msg = queue.next().await.unwrap();
        assert!(matches!(ready_msg, InboundEvent::ReadyEnvelope(_)));
        queue.handle_message(ready_msg);

        // The entry for the block root should be gone.
        assert!(queue.awaiting_envelopes_per_root.is_empty());
    }

    #[tokio::test]
    async fn envelope_released_on_block_imported() {
        create_test_tracing_subscriber();

        let mut queue = test_queue();

        // Pause time so it only advances manually
        tokio::time::pause();

        let beacon_block_root = Hash256::repeat_byte(0xaf);

        // Insert an envelope.
        let msg = ReprocessQueueMessage::UnknownBlockForEnvelope(QueuedGossipEnvelope {
            beacon_block_slot: Slot::new(1),
            beacon_block_root,
            builder_index: 0,
            process_fn: Box::pin(async {}),
        });

        // Process the event to enter it into the delay queue.
        queue.handle_message(InboundEvent::Msg(msg));

        // Check that it is queued.
        assert_eq!(queue.awaiting_envelopes_per_root.len(), 1);

        // Simulate block import.
        let imported = ReprocessQueueMessage::BlockImported {
            block_root: beacon_block_root,
        };
        queue.handle_message(InboundEvent::Msg(imported));

        // The entry for the block root should be gone.
        assert!(queue.awaiting_envelopes_per_root.is_empty());
        // Delay queue entry should also be cancelled.
        assert_eq!(queue.envelope_delay_queue.len(), 0);
    }

    // Regression test for issue #10519.
    // See: https://github.com/sigp/lighthouse/issues/10519
    #[tokio::test]
    async fn envelope_released_when_block_imported_before_registration() {
        create_test_tracing_subscriber();

        let config = BeaconProcessorConfig::default();
        let (ready_work_tx, mut ready_work_rx) =
            mpsc::channel::<ReadyWork>(config.max_scheduled_work_queue_len);
        let (_, reprocess_work_rx) =
            mpsc::channel::<ReprocessQueueMessage>(config.max_scheduled_work_queue_len);
        let slot_clock = Arc::new(testing_slot_clock(12));
        let mut queue = ReprocessQueue::new(ready_work_tx, reprocess_work_rx, slot_clock);

        tokio::time::pause();

        let beacon_block_root = Hash256::repeat_byte(0xaf);

        // Import notification before the deferred envelope is registered.
        queue.handle_message(InboundEvent::Msg(ReprocessQueueMessage::BlockImported {
            block_root: beacon_block_root,
        }));

        queue.handle_message(InboundEvent::Msg(
            ReprocessQueueMessage::UnknownBlockForEnvelope(QueuedGossipEnvelope {
                beacon_block_slot: Slot::new(1),
                beacon_block_root,
                builder_index: 0,
                process_fn: Box::pin(async {}),
            }),
        ));

        let ready = ready_work_rx
            .try_recv()
            .expect("envelope should be ready without waiting for the timeout");
        assert!(matches!(ready, ReadyWork::Envelope(_)));
        assert!(queue.awaiting_envelopes_per_root.is_empty());
        assert_eq!(queue.envelope_delay_queue.len(), 0);
    }

    // Ready channel full: fall back to the delay queue rather than dropping the envelope.
    #[tokio::test]
    async fn envelope_recently_imported_falls_back_when_ready_work_full() {
        create_test_tracing_subscriber();

        let (ready_work_tx, _ready_work_rx) = mpsc::channel::<ReadyWork>(1);
        let (_, reprocess_work_rx) = mpsc::channel::<ReprocessQueueMessage>(16);
        let slot_clock = Arc::new(testing_slot_clock(12));
        let mut queue = ReprocessQueue::new(ready_work_tx.clone(), reprocess_work_rx, slot_clock);

        tokio::time::pause();

        // Fill the ready-work channel so the immediate release cannot send.
        ready_work_tx
            .try_send(ReadyWork::IgnoredRpcBlock(IgnoredRpcBlock {
                process_fn: Box::new(|| {}),
            }))
            .expect("fill ready work channel");

        let beacon_block_root = Hash256::repeat_byte(0xaf);

        queue.handle_message(InboundEvent::Msg(ReprocessQueueMessage::BlockImported {
            block_root: beacon_block_root,
        }));

        queue.handle_message(InboundEvent::Msg(
            ReprocessQueueMessage::UnknownBlockForEnvelope(QueuedGossipEnvelope {
                beacon_block_slot: Slot::new(1),
                beacon_block_root,
                builder_index: 0,
                process_fn: Box::pin(async {}),
            }),
        ));

        assert_eq!(queue.awaiting_envelopes_per_root.len(), 1);
        assert!(
            queue
                .awaiting_envelopes_per_root
                .contains_key(&beacon_block_root)
        );
        assert_eq!(queue.envelope_delay_queue.len(), 1);
    }

    #[tokio::test]
    async fn envelope_dedup_drops_second() {
        create_test_tracing_subscriber();

        let mut queue = test_queue();

        // Pause time so it only advances manually
        tokio::time::pause();

        let beacon_block_root = Hash256::repeat_byte(0xaf);

        // Insert an envelope.
        let msg1 = ReprocessQueueMessage::UnknownBlockForEnvelope(QueuedGossipEnvelope {
            beacon_block_slot: Slot::new(1),
            beacon_block_root,
            builder_index: 0,
            process_fn: Box::pin(async {}),
        });
        let msg2 = ReprocessQueueMessage::UnknownBlockForEnvelope(QueuedGossipEnvelope {
            beacon_block_slot: Slot::new(1),
            beacon_block_root,
            builder_index: 0,
            process_fn: Box::pin(async {}),
        });

        // Process both events.
        queue.handle_message(InboundEvent::Msg(msg1));
        queue.handle_message(InboundEvent::Msg(msg2));

        // Only one should be queued.
        assert_eq!(queue.awaiting_envelopes_per_root.len(), 1);
        assert_eq!(
            queue.awaiting_envelopes_per_root[&beacon_block_root]
                .0
                .len(),
            1
        );
        assert_eq!(queue.envelope_delay_queue.len(), 1);
    }

    /// Envelopes from distinct builders share a block root up to the per-root limit, and are
    /// all released when the block is imported.
    #[tokio::test]
    async fn envelopes_from_distinct_builders_queued_per_root() {
        create_test_tracing_subscriber();

        let config = BeaconProcessorConfig::default();
        let (ready_work_tx, mut ready_work_rx) =
            mpsc::channel::<ReadyWork>(config.max_scheduled_work_queue_len);
        let (_, reprocess_work_rx) =
            mpsc::channel::<ReprocessQueueMessage>(config.max_scheduled_work_queue_len);
        let slot_clock = Arc::new(testing_slot_clock(12));
        let mut queue = ReprocessQueue::new(ready_work_tx, reprocess_work_rx, slot_clock);

        tokio::time::pause();

        let beacon_block_root = Hash256::repeat_byte(0xaf);
        for builder_index in 0..=MAXIMUM_QUEUED_ENVELOPES_PER_ROOT as u64 {
            queue.handle_message(InboundEvent::Msg(
                ReprocessQueueMessage::UnknownBlockForEnvelope(QueuedGossipEnvelope {
                    beacon_block_slot: Slot::new(1),
                    beacon_block_root,
                    builder_index,
                    process_fn: Box::pin(async {}),
                }),
            ));
        }

        assert_eq!(queue.awaiting_envelopes_per_root.len(), 1);
        assert_eq!(
            queue.awaiting_envelopes_per_root[&beacon_block_root]
                .0
                .len(),
            MAXIMUM_QUEUED_ENVELOPES_PER_ROOT
        );
        assert_eq!(queue.envelope_delay_queue.len(), 1);

        queue.handle_message(InboundEvent::Msg(ReprocessQueueMessage::BlockImported {
            block_root: beacon_block_root,
        }));

        assert!(queue.awaiting_envelopes_per_root.is_empty());
        assert_eq!(queue.envelope_delay_queue.len(), 0);
        for _ in 0..MAXIMUM_QUEUED_ENVELOPES_PER_ROOT {
            assert!(matches!(
                ready_work_rx.try_recv(),
                Ok(ReadyWork::Envelope(_))
            ));
        }
        assert!(ready_work_rx.try_recv().is_err());
    }

    /// One builder can queue envelopes for at most `MAXIMUM_QUEUED_ROOTS_PER_BUILDER` block
    /// roots, on new roots and on roots other builders already queued. Released roots free up
    /// space for the builder.
    #[tokio::test]
    async fn envelopes_per_builder_limited_across_roots() {
        create_test_tracing_subscriber();

        let config = BeaconProcessorConfig::default();
        let (ready_work_tx, _ready_work_rx) =
            mpsc::channel::<ReadyWork>(config.max_scheduled_work_queue_len);
        let (_, reprocess_work_rx) =
            mpsc::channel::<ReprocessQueueMessage>(config.max_scheduled_work_queue_len);
        let slot_clock = Arc::new(testing_slot_clock(12));
        let mut queue = ReprocessQueue::new(ready_work_tx, reprocess_work_rx, slot_clock);

        tokio::time::pause();

        let attacker = 7;
        let mut queue_envelope = |block_root: Hash256, builder_index: u64| {
            queue.handle_message(InboundEvent::Msg(
                ReprocessQueueMessage::UnknownBlockForEnvelope(QueuedGossipEnvelope {
                    beacon_block_slot: Slot::new(1),
                    beacon_block_root: block_root,
                    builder_index,
                    process_fn: Box::pin(async {}),
                }),
            ));
        };

        let other_root = Hash256::repeat_byte(0xee);
        queue_envelope(other_root, 0);
        for i in 0..MAXIMUM_QUEUED_ENVELOPES as u8 {
            queue_envelope(Hash256::repeat_byte(i), attacker);
        }
        queue_envelope(other_root, attacker);

        let attacker_roots = |queue: &ReprocessQueue<_>| {
            queue
                .awaiting_envelopes_per_root
                .values()
                .filter(|(queued, _)| queued.iter().any(|q| q.builder_index == attacker))
                .count()
        };
        assert_eq!(attacker_roots(&queue), MAXIMUM_QUEUED_ROOTS_PER_BUILDER);
        assert_eq!(
            queue.awaiting_envelopes_per_root.len(),
            1 + MAXIMUM_QUEUED_ROOTS_PER_BUILDER
        );
        assert_eq!(queue.awaiting_envelopes_per_root[&other_root].0.len(), 1);

        queue.handle_message(InboundEvent::Msg(ReprocessQueueMessage::BlockImported {
            block_root: Hash256::repeat_byte(0),
        }));
        queue.handle_message(InboundEvent::Msg(
            ReprocessQueueMessage::UnknownBlockForEnvelope(QueuedGossipEnvelope {
                beacon_block_slot: Slot::new(1),
                beacon_block_root: other_root,
                builder_index: attacker,
                process_fn: Box::pin(async {}),
            }),
        ));
        assert_eq!(attacker_roots(&queue), MAXIMUM_QUEUED_ROOTS_PER_BUILDER);
        assert_eq!(queue.awaiting_envelopes_per_root[&other_root].0.len(), 2);
    }

    /// Tests that a queued gossip data column is released when its block is imported.
    #[tokio::test]
    async fn data_column_released_on_block_imported() {
        create_test_tracing_subscriber();

        let config = BeaconProcessorConfig::default();
        let (ready_work_tx, mut ready_work_rx) =
            mpsc::channel::<ReadyWork>(config.max_scheduled_work_queue_len);
        let (_, reprocess_work_rx) =
            mpsc::channel::<ReprocessQueueMessage>(config.max_scheduled_work_queue_len);
        let slot_clock = Arc::new(testing_slot_clock(12));
        let mut queue = ReprocessQueue::new(ready_work_tx, reprocess_work_rx, slot_clock);

        tokio::time::pause();

        let beacon_block_root = Hash256::repeat_byte(0xbb);

        let msg = ReprocessQueueMessage::UnknownBlockDataColumn(QueuedGossipDataColumn {
            beacon_block_root,
            process_fn: Box::new(|| {}),
        });
        queue.handle_message(InboundEvent::Msg(msg));

        assert_eq!(queue.awaiting_data_columns_per_root.len(), 1);
        assert!(
            queue
                .awaiting_data_columns_per_root
                .contains_key(&beacon_block_root)
        );
        assert_eq!(queue.data_columns_delay_queue.len(), 1);

        // Simulate block import.
        queue.handle_message(InboundEvent::Msg(ReprocessQueueMessage::BlockImported {
            block_root: beacon_block_root,
        }));

        // Internal state should be cleaned up.
        assert!(queue.awaiting_data_columns_per_root.is_empty());
        assert_eq!(queue.data_columns_delay_queue.len(), 0);

        // The column should have been sent to the ready_work channel.
        let ready = ready_work_rx.try_recv().expect("column should be ready");
        assert!(matches!(ready, ReadyWork::DataColumn(_)));
    }

    /// Tests that an expired gossip data column is pruned cleanly from all internal state.
    #[tokio::test]
    async fn prune_awaiting_data_columns_per_root() {
        create_test_tracing_subscriber();

        let mut queue = test_queue();

        tokio::time::pause();

        let beacon_block_root = Hash256::repeat_byte(0xcd);

        let msg = ReprocessQueueMessage::UnknownBlockDataColumn(QueuedGossipDataColumn {
            beacon_block_root,
            process_fn: Box::new(|| {}),
        });
        queue.handle_message(InboundEvent::Msg(msg));

        assert_eq!(queue.awaiting_data_columns_per_root.len(), 1);
        assert!(
            queue
                .awaiting_data_columns_per_root
                .contains_key(&beacon_block_root)
        );

        // Advance time past the delay so the entry expires.
        advance_time(
            &queue.slot_clock,
            2 * queue.slot_clock.slot_duration() * QUEUED_DATA_COLUMN_DELAY_SLOTS,
        )
        .await;
        let ready_msg = queue.next().await.unwrap();
        assert!(matches!(ready_msg, InboundEvent::ReadyDataColumn(_)));
        queue.handle_message(ready_msg);

        // All internal state should be cleaned up.
        assert!(queue.awaiting_data_columns_per_root.is_empty());
    }
}
