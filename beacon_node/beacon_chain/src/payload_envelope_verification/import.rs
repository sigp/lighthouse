use std::sync::Arc;
use std::time::Duration;

use eth2::types::{EventKind, SseExecutionPayload, SseExecutionPayloadAvailable};
use execution_layer::PayloadStatus;
use fork_choice::PayloadVerificationStatus;
use slot_clock::SlotClock;
use state_processing::{
    VerifySignatures,
    envelope_processing::{
        verify_execution_payload_envelope, verify_execution_payload_envelope_at_slot,
    },
};
use store::StoreOp;
use tracing::{debug, error, info, info_span, instrument, warn};
use types::{
    BlockImportSource, Hash256, SignedBeaconBlock, SignedExecutionPayloadBid,
    SignedExecutionPayloadEnvelope,
};

use super::{
    AvailableEnvelope, AvailableExecutedEnvelope, EnvelopeError,
    gossip_verified_envelope::GossipVerifiedEnvelope,
};
use crate::{
    AvailabilityProcessingStatus, BeaconChain, BeaconChainError, BeaconChainTypes, BlockError,
    ExecutionPayloadError, NotifyExecutionLayer,
    block_verification_types::AvailableBlockData,
    metrics,
    payload_envelope_verification::{
        AvailabilityPendingExecutedEnvelope, ExecutionPendingEnvelope,
        load_snapshot_from_state_root, payload_notifier::PayloadNotifier,
        verify_envelope_payload_hash,
    },
    validator_monitor::get_slot_delay_ms,
};

const ENVELOPE_METRICS_CACHE_SLOT_LIMIT: u32 = 64;

impl<T: BeaconChainTypes> BeaconChain<T> {
    /// Returns `Ok(status)` if the given `unverified_envelope` was successfully verified and
    /// imported into the chain.
    ///
    /// ## Errors
    ///
    /// Returns an `Err` if the given payload envelope was invalid, or an error was encountered during
    /// verification.
    ///
    /// Note: Returns a `BlockError` even though its an envelope processing function.
    /// The reason is that this function actually imports the envelope in `check_envelope_availability_and_import`
    /// which is coupled tightly with the block and data column import functions.
    /// These functions return one error type for consistency across function signatures.
    /// In the future, we could make the import error types more generic and then
    /// this function could return an `EnvelopeError` as well.
    #[instrument(skip_all, fields(block_root = ?block_root, envelope_source = %envelope_source))]
    pub async fn process_execution_payload_envelope(
        self: &Arc<Self>,
        block_root: Hash256,
        unverified_envelope: GossipVerifiedEnvelope<T>,
        notify_execution_layer: NotifyExecutionLayer,
        envelope_source: BlockImportSource,
        publish_fn: impl FnOnce() -> Result<(), EnvelopeError>,
    ) -> Result<AvailabilityProcessingStatus, BlockError> {
        let block_slot = unverified_envelope.signed_envelope.slot();
        let bid = Arc::new(
            unverified_envelope
                .block
                .message()
                .body()
                .signed_execution_payload_bid()?
                .clone(),
        );
        let builder_index = bid.message.builder_index;

        // Set observed time if not already set. Usually this should be set by gossip or RPC,
        // but just in case we set it again here (useful for tests).
        if let Some(seen_timestamp) = self.slot_clock.now_duration() {
            self.envelope_times_cache.write().set_time_observed(
                block_root,
                block_slot,
                seen_timestamp,
                None,
            );
        }

        // TODO(gloas) insert the pre-executed envelope into some type of cache?

        let _full_timer = metrics::start_timer(&metrics::ENVELOPE_PROCESSING_TIMES);

        metrics::inc_counter(&metrics::ENVELOPE_PROCESSING_REQUESTS);

        // A small closure to group the verification and import errors.
        let chain = self.clone();
        let import_envelope = async move {
            let execution_pending = unverified_envelope
                .into_execution_pending_envelope(&chain, notify_execution_layer)?;
            publish_fn()?;

            // Record the time it took to complete consensus verification.
            if let Some(timestamp) = chain.slot_clock.now_duration() {
                chain
                    .envelope_times_cache
                    .write()
                    .set_time_consensus_verified(block_root, block_slot, timestamp);
            }

            let envelope_times_cache = chain.envelope_times_cache.clone();
            let slot_clock = chain.slot_clock.clone();

            // TODO(gloas): rename/refactor these `into_` names to be less similar and more clear
            // about what the function actually does.
            let executed_envelope = chain
                .into_executed_payload_envelope(execution_pending)
                .await?;

            // Record the time it took to wait for execution layer verification.
            if let Some(timestamp) = slot_clock.now_duration() {
                envelope_times_cache
                    .write()
                    .set_time_executed(block_root, block_slot, timestamp);
            }

            self.check_envelope_availability_and_import(executed_envelope, &bid)
                .await
        };

        // Verify and import the payload envelope.
        match import_envelope.await {
            // The payload envelope was successfully verified and imported.
            Ok(status @ AvailabilityProcessingStatus::Imported(slot, block_root)) => {
                info!(
                    ?block_root,
                    %slot,
                    source = %envelope_source,
                    "Execution payload envelope imported"
                );

                // TODO(gloas) do we need to send a `PayloadImported` event to the reprocess queue?

                metrics::inc_counter(&metrics::ENVELOPE_PROCESSING_SUCCESSES);

                Ok(status)
            }
            Ok(status @ AvailabilityProcessingStatus::MissingComponents(slot, block_root)) => {
                debug!(?block_root, %slot, "Payload envelope awaiting blobs");

                Ok(status)
            }
            // Already logged by the import.
            Err(err @ BlockError::DuplicateFullyImported(_)) => Err(err),
            Err(err) => {
                // A definitive EL rejection is attributable to the builder: the envelope's
                // signature was verified at gossip and its payload is hash-bound to the committed
                // bid, so no peer could have forged it and no other payload satisfies the bid.
                // Transient failures (EL unreachable, syncing) never take this error path.
                if let BlockError::EnvelopeError(envelope_error) = &err
                    && let EnvelopeError::ExecutionPayloadError(
                        ExecutionPayloadError::RejectedByExecutionEngine {
                            status:
                                PayloadStatus::Invalid { .. } | PayloadStatus::InvalidBlockHash { .. },
                        },
                    ) = envelope_error.as_ref()
                {
                    self.record_builder_ban_for_invalid_payload(
                        builder_index,
                        block_root,
                        block_slot,
                    );
                }
                warn!(
                    reason = err.to_string(),
                    "Execution payload envelope rejected"
                );
                Err(err)
            }
        }
    }

    #[instrument(skip_all)]
    async fn check_envelope_availability_and_import(
        self: &Arc<Self>,
        envelope: AvailabilityPendingExecutedEnvelope<T::EthSpec>,
        bid: &Arc<SignedExecutionPayloadBid<T::EthSpec>>,
    ) -> Result<AvailabilityProcessingStatus, BlockError> {
        let slot = envelope.envelope.slot();
        let availability = self
            .pending_payload_cache
            .put_executed_payload_envelope(envelope, bid)?;
        self.process_payload_envelope_availability(slot, availability, || Ok(()))
            .await
    }

    /// Accepts a fully-verified payload envelope and awaits on its payload verification handle to
    /// get a fully `ExecutedEnvelope`.
    ///
    /// An error is returned if the verification handle couldn't be awaited.
    #[instrument(skip_all, level = "debug")]
    async fn into_executed_payload_envelope(
        self: Arc<Self>,
        pending_envelope: ExecutionPendingEnvelope<T::EthSpec>,
    ) -> Result<AvailabilityPendingExecutedEnvelope<T::EthSpec>, EnvelopeError> {
        let ExecutionPendingEnvelope {
            signed_envelope,
            block_root,
            payload_verification_handle,
        } = pending_envelope;

        let payload_verification_outcome = payload_verification_handle
            .await
            .map_err(BeaconChainError::TokioJoin)?
            .ok_or(BeaconChainError::RuntimeShutdown)??;

        Ok(AvailabilityPendingExecutedEnvelope::new(
            signed_envelope,
            block_root,
            payload_verification_outcome,
        ))
    }

    /// Imports an available envelope.
    ///
    /// Returns `DuplicateFullyImported` if the payload was already imported and nothing changed.
    #[instrument(skip_all)]
    pub async fn import_available_execution_payload_envelope(
        self: &Arc<Self>,
        envelope: Box<AvailableExecutedEnvelope<T::EthSpec>>,
    ) -> Result<AvailabilityProcessingStatus, EnvelopeError> {
        let AvailableExecutedEnvelope {
            envelope,
            block_root,
            payload_verification_outcome,
        } = *envelope;
        let slot = envelope.envelope.slot();

        let chain = self.clone();
        self.spawn_blocking_handle(
            move || {
                chain.import_execution_payload_envelope(
                    envelope,
                    block_root,
                    payload_verification_outcome.payload_verification_status,
                )
            },
            "payload_verification_handle",
        )
        .await??;

        Ok(AvailabilityProcessingStatus::Imported(slot, block_root))
    }

    /// Accepts a fully-verified and available envelope and imports it into the chain without performing any
    /// additional verification.
    ///
    /// An error is returned if the envelope was unable to be imported. It may be partially imported
    /// (i.e., this function is not atomic).
    ///
    /// Returns `DuplicateFullyImported` if the payload was already imported and nothing changed.
    #[allow(clippy::too_many_arguments)]
    #[instrument(skip_all)]
    fn import_execution_payload_envelope(
        &self,
        signed_envelope: AvailableEnvelope<T::EthSpec>,
        block_root: Hash256,
        payload_verification_status: PayloadVerificationStatus,
    ) -> Result<(), EnvelopeError> {
        // Everything in this initial section is on the hot path for processing the envelope.
        // Take an upgradable read lock on fork choice so we can check if this block has already
        // been imported. We don't want to repeat work importing a block that is already imported.
        let fork_choice_reader = self.canonical_head.fork_choice_upgradable_read_lock();
        if !fork_choice_reader.contains_block(&block_root) {
            return Err(EnvelopeError::BlockRootNotInForkChoice(block_root));
        }

        // A payload can reach this point again after import. Component entry points reject data
        // for an imported payload, but a component that passed that check just before the import
        // finished still completes the pending components, which are never removed from the
        // pending payload cache. A re-delivered envelope is also imported again. Only the first
        // import may proceed. Imports are serialized on this lock, and an import only releases it
        // once the payload is persisted or fork choice is poisoned, so a received payload is fully
        // imported here unless fork choice is poisoned.
        if fork_choice_reader.is_payload_received(&block_root) {
            if self.canonical_head.fork_choice_poisoned() {
                return Err(BeaconChainError::ForkChoicePoisoned.into());
            }

            // The EL may have verified the payload since it was imported optimistically.
            let promotes_optimistic_payload = payload_verification_status
                == PayloadVerificationStatus::Verified
                && fork_choice_reader
                    .get_block_execution_status_assuming_full(&block_root)
                    .map_err(|e| EnvelopeError::InternalError(format!("{e:?}")))?
                    .is_some_and(|verdict| verdict.is_optimistic());
            if promotes_optimistic_payload {
                fork_choice_reader
                    .upgrade()
                    .on_payload_envelope_received(
                        block_root,
                        payload_verification_status,
                        signed_envelope.message().payload.block_hash,
                    )
                    .map_err(|e| EnvelopeError::InternalError(format!("{e:?}")))?;
            }
            debug!(
                ?block_root,
                promotes_optimistic_payload, "Payload envelope already imported"
            );
            // A promotion changed fork choice, so report it as an import.
            return if promotes_optimistic_payload {
                Ok(())
            } else {
                Err(EnvelopeError::DuplicateFullyImported(block_root))
            };
        }

        // Take an exclusive write-lock on fork choice. It's very important to prevent deadlocks by
        // avoiding taking other locks whilst holding this lock.
        let mut fork_choice = fork_choice_reader.upgrade();

        // Update the block's payload to received in fork choice, which creates the `Full` virtual
        // node which can be eligible for head.
        fork_choice
            .on_payload_envelope_received(
                block_root,
                payload_verification_status,
                signed_envelope.message().payload.block_hash,
            )
            .map_err(|e| EnvelopeError::InternalError(format!("{e:?}")))?;

        // It is important NOT to return errors here before the database commit, because the envelope
        // has already been added to fork choice and the database would be left in an inconsistent
        // state if we returned early without committing. In other words, an error here would
        // corrupt the node's database permanently.

        // Store the envelope, its post-state, and any data columns.
        // If the write fails, poison fork choice and shut down, else we can end up with envelopes
        // in fork choice that are missing from disk.
        // See https://github.com/sigp/lighthouse/issues/2028
        let (signed_envelope, columns) = signed_envelope.deconstruct();

        let mut ops = vec![];

        if let Some(blobs_or_columns_store_op) = self.get_blobs_or_columns_store_op(
            block_root,
            signed_envelope.slot(),
            AvailableBlockData::DataColumns(columns),
        ) {
            ops.push(blobs_or_columns_store_op);
        }

        let db_write_timer = metrics::start_timer(&metrics::ENVELOPE_PROCESSING_DB_WRITE);

        ops.push(StoreOp::PutPayloadEnvelope(
            block_root,
            signed_envelope.clone(),
        ));

        let db_span = info_span!("persist_payloads_and_blobs").entered();

        if let Err(e) = self.store.do_atomically_with_block_and_blobs_cache(ops) {
            error!(
                error = ?e,
                "Database write failed!"
            );
            self.handle_import_block_db_write_error(fork_choice, block_root);
            return Err(e.into());
        }

        drop(db_span);

        // The fork choice write-lock is dropped *after* the on-disk database has been updated.
        // This prevents inconsistency between the two at the expense of concurrency.
        drop(fork_choice);

        self.observed_execution_payloads.insert(
            signed_envelope.message.payload.block_hash,
            signed_envelope.message.payload.gas_limit,
        );

        // We're declaring the envelope "imported" at this point, since fork choice and the DB know
        // about it.
        let envelope_time_imported = self.slot_clock.now_duration().unwrap_or(Duration::MAX);

        // TODO(gloas) depending on what happens with light clients
        // we might need to do some light client related computations here

        metrics::stop_timer(db_write_timer);

        self.import_envelope_update_metrics_and_events(
            signed_envelope,
            block_root,
            envelope_time_imported,
        );

        Ok(())
    }

    fn import_envelope_update_metrics_and_events(
        &self,
        signed_envelope: Arc<SignedExecutionPayloadEnvelope<T::EthSpec>>,
        block_root: Hash256,
        envelope_time_imported: Duration,
    ) {
        let envelope_slot = signed_envelope.slot();
        let envelope_delay_total =
            get_slot_delay_ms(envelope_time_imported, envelope_slot, &self.slot_clock);

        // Do not write to the cache for envelopes older than 2 epochs, this helps reduce writes
        // to the cache during sync.
        if envelope_delay_total
            < self
                .slot_clock
                .slot_duration()
                .saturating_mul(ENVELOPE_METRICS_CACHE_SLOT_LIMIT)
        {
            self.envelope_times_cache.write().set_time_imported(
                block_root,
                envelope_slot,
                envelope_time_imported,
            );
        }

        if let Some(event_handler) = self.event_handler.as_ref()
            && event_handler.has_execution_payload_subscribers()
        {
            let execution_optimistic = match self
                .canonical_head
                .fork_choice_read_lock()
                .get_block_execution_status_assuming_full(&block_root)
            {
                Ok(Some(verdict)) => verdict.is_optimistic_or_invalid(),
                // Unreachable: never claim a verification we could not read.
                Ok(None) | Err(_) => true,
            };

            event_handler.register(EventKind::ExecutionPayload(SseExecutionPayload {
                slot: envelope_slot,
                builder_index: signed_envelope.message.builder_index,
                block_hash: signed_envelope.block_hash(),
                block_root,
                execution_optimistic,
            }));
        }

        // TODO(gloas): once the DA checker handles envelopes, this event should also be
        // emitted from the DA resolution path (similar to `process_availability` for blocks).
        if let Some(event_handler) = self.event_handler.as_ref()
            && event_handler.has_execution_payload_available_subscribers()
        {
            event_handler.register(EventKind::ExecutionPayloadAvailable(
                SseExecutionPayloadAvailable {
                    slot: envelope_slot,
                    block_root,
                },
            ));
        }
    }

    /// Process an envelope received during range sync. The associated block must already
    /// be imported into fork choice. This performs signature verification, state processing,
    /// EL verification and import.
    #[instrument(skip_all, level = "debug")]
    pub async fn process_range_sync_envelope(
        self: &Arc<Self>,
        available_envelope: AvailableEnvelope<T::EthSpec>,
        block_root: Hash256,
        block: Arc<SignedBeaconBlock<T::EthSpec>>,
    ) -> Result<(), EnvelopeError> {
        let signed_envelope = available_envelope.envelope().clone();

        let split = self.store.get_split_info();
        if block_root == split.block_root && block.slot() < split.slot {
            // The anchor's post-state isn't stored, so verify against the split state.
            let state = self
                .store
                .get_hot_state(&split.state_root, false)?
                .ok_or_else(|| {
                    BeaconChainError::DBInconsistent(format!(
                        "Missing split state {:?}",
                        split.state_root
                    ))
                })?;
            verify_execution_payload_envelope_at_slot(
                &state,
                &signed_envelope,
                VerifySignatures::True,
                block.state_root(),
                block.slot(),
                &self.spec,
            )?;
        } else {
            // Load the state snapshot for envelope processing
            let snapshot =
                load_snapshot_from_state_root::<T>(block_root, block.state_root(), &self.store)?;

            // Verify envelope signature and state processing
            verify_execution_payload_envelope(
                &snapshot.pre_state,
                &signed_envelope,
                VerifySignatures::True,
                snapshot.state_root,
                &self.spec,
            )?;
        }

        // No execution layer to check the payload hash, so check it here.
        if self.execution_layer.is_none() {
            verify_envelope_payload_hash(&signed_envelope, &block)?;
        }

        // Send to EL for verification
        let payload_notifier = PayloadNotifier::new(
            self.clone(),
            signed_envelope.clone(),
            block,
            NotifyExecutionLayer::Yes,
        )?;

        let payload_verification_status = payload_notifier.notify_new_payload().await?;

        // Import directly — we already have all components (envelope + columns).
        let chain = self.clone();
        // Propagate both the spawn_blocking_handle error (the `?`) and the
        // import_execution_payload_envelope error (the match below). So a failed envelope import
        // returns Err(EnvelopeError) and is retried.
        let import_result = self
            .spawn_blocking_handle(
                move || {
                    chain.import_execution_payload_envelope(
                        available_envelope,
                        block_root,
                        payload_verification_status,
                    )
                },
                "range_sync_envelope_import",
            )
            .await
            .map_err(|e| EnvelopeError::BeaconChainError(Box::new(e)))?;

        match import_result {
            // Range sync re-processes envelopes of already imported blocks, so a duplicate is not
            // a failure.
            Ok(()) | Err(EnvelopeError::DuplicateFullyImported(_)) => Ok(()),
            Err(e) => Err(e),
        }
    }
}
