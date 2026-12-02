use std::sync::Arc;
use std::time::Duration;

use eth2::types::{EventKind, SseExecutionPayload, SseExecutionPayloadAvailable};
use execution_layer::PayloadStatus;
use fork_choice::PayloadVerificationStatus;
use slot_clock::SlotClock;
use state_processing::{VerifySignatures, envelope_processing::verify_execution_payload_envelope};
use store::StoreOp;
use tracing::{debug, info, info_span, instrument, warn};
use types::{
    BlockImportSource, Hash256, SignedBeaconBlock, SignedExecutionPayloadBid,
    SignedExecutionPayloadEnvelopeGloas,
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
                .clone_as_signed_execution_payload_bid(),
        );
        let builder_index = bid.message().builder_index();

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
    pub(super) async fn check_envelope_availability_and_import(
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

        let block_root = {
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
            .await??
        };

        Ok(AvailabilityProcessingStatus::Imported(slot, block_root))
    }

    /// Accepts a fully-verified and available envelope and imports it into the chain without performing any
    /// additional verification.
    ///
    /// An error is returned if the envelope was unable to be imported. It may be partially imported
    /// (i.e., this function is not atomic).
    #[allow(clippy::too_many_arguments)]
    #[instrument(skip_all)]
    fn import_execution_payload_envelope(
        &self,
        signed_envelope: AvailableEnvelope<T::EthSpec>,
        block_root: Hash256,
        payload_verification_status: PayloadVerificationStatus,
    ) -> Result<Hash256, EnvelopeError> {
        let mut stage =
            pq_measurement::cl::Stage::new(pq_measurement::cl::Kind::Envelope, "import", || {
                let message = signed_envelope.message();
                pq_measurement::cl::envelope_object(
                    signed_envelope.message().payload.slot_number.as_u64(),
                    message.builder_index,
                    format!("{block_root:#x}"),
                    format!("{:#x}", message.payload.block_hash.0),
                )
            });
        let result = self.import_execution_payload_envelope_observed(
            signed_envelope,
            block_root,
            payload_verification_status,
            &mut stage,
        );
        if let Err(error) = &result {
            let reason = match error {
                EnvelopeError::BeaconChainError(error)
                    if matches!(error.as_ref(), BeaconChainError::DBError(_)) =>
                {
                    "storage_error"
                }
                _ => "other",
            };
            stage.finish("error", reason);
        }
        result
    }

    fn import_execution_payload_envelope_observed(
        &self,
        signed_envelope: AvailableEnvelope<T::EthSpec>,
        block_root: Hash256,
        payload_verification_status: PayloadVerificationStatus,
        cl_stage: &mut pq_measurement::cl::Stage,
    ) -> Result<Hash256, EnvelopeError> {
        // Everything in this initial section is on the hot path for processing the envelope.
        // Take an upgradable read lock on fork choice so we can check if this block has already
        // been imported. We don't want to repeat work importing a block that is already imported.
        let fork_choice_reader = self.canonical_head.fork_choice_upgradable_read_lock();
        if !fork_choice_reader.contains_block(&block_root) {
            return Err(EnvelopeError::BlockRootNotInForkChoice(block_root));
        }

        // Gossip and RPC may race for the same reveal. A duplicate can still carry a stronger
        // execution verdict, which fork choice propagates along the executed branch.
        let already_received = fork_choice_reader.is_payload_received(&block_root);
        if already_received {
            cl_stage.disarm();
        }
        if already_received && payload_verification_status == PayloadVerificationStatus::Optimistic
        {
            return Ok(block_root);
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

        // The original envelope and columns were committed under the same lock.
        if already_received {
            return Ok(block_root);
        }

        // It is important NOT to return errors here before the database commit, because the envelope
        // has already been added to fork choice and the database would be left in an inconsistent
        // state if we returned early without committing. In other words, an error here would
        // corrupt the node's database permanently.

        // Store the envelope, its post-state, and any data columns.
        // If the write fails, shut down and restore the last persisted fork choice on restart.
        // See https://github.com/sigp/lighthouse/issues/2028
        let pq_auth = signed_envelope.pq_auth.clone();
        let is_pq = pq_auth.is_some();
        let (signed_envelope, columns) = signed_envelope.deconstruct();

        let mut ops = vec![];
        if let Some(auth) = pq_auth {
            use ssz::Encode;
            ops.push(StoreOp::KeyValueOp(store::KeyValueStoreOp::PutKeyValue(
                store::DBColumn::PqPayloadAuth,
                block_root.as_slice().to_vec(),
                auth.as_ssz_bytes(),
            )));
        }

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

        if let Err(error) = self.store.do_atomically_with_block_and_blobs_cache(ops) {
            drop(db_span);
            self.handle_import_db_write_error(fork_choice, block_root);
            return Err(error.into());
        }

        drop(db_span);

        // The fork choice write-lock is dropped *after* the on-disk database has been updated.
        // This prevents inconsistency between the two at the expense of concurrency.
        drop(fork_choice);

        cl_stage.finish("success", "none");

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

        if is_pq {
            info!(
                ?block_root,
                slot = %signed_envelope.slot(),
                "Execution payload envelope imported"
            );
        }

        self.import_envelope_update_metrics_and_events(
            signed_envelope,
            block_root,
            envelope_time_imported,
        );

        Ok(block_root)
    }

    fn import_envelope_update_metrics_and_events(
        &self,
        signed_envelope: Arc<SignedExecutionPayloadEnvelopeGloas<T::EthSpec>>,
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
        if let Some(envelope) = available_envelope.pq_envelope() {
            let verified = match self.verify_pq_envelope_for_rpc(Arc::new(envelope)).await {
                Ok(verified) => verified,
                Err(EnvelopeError::EnvelopeAlreadySeen { .. }) => return Ok(()),
                Err(error) => return Err(error),
            };
            let (executed, _) = self.execute_pq_envelope(verified).await?;
            let status = executed
                .payload_verification_outcome
                .payload_verification_status;
            let chain = self.clone();
            self.spawn_blocking_handle(
                move || {
                    chain.import_execution_payload_envelope(available_envelope, block_root, status)
                },
                "range_sync_pq_envelope_import",
            )
            .await
            .map_err(|error| EnvelopeError::BeaconChainError(Box::new(error)))??;
            return Ok(());
        }

        let signed_envelope = available_envelope.envelope().clone();

        // Load the state snapshot for envelope processing
        let state_root = block.state_root();
        let snapshot = load_snapshot_from_state_root::<T>(block_root, state_root, &self.store)?;

        // Verify envelope signature and state processing
        verify_execution_payload_envelope(
            &snapshot.pre_state,
            &signed_envelope,
            VerifySignatures::True,
            snapshot.state_root,
            &self.spec,
        )?;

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
        // Propagate both the spawn_blocking_handle (outer `?`) and the import_execution_payload_envelope error (inner `?`).
        // So a failed envelope import returns Err(EnvelopeError) and retried
        self.spawn_blocking_handle(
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
        .map_err(|e| EnvelopeError::BeaconChainError(Box::new(e)))??;

        Ok(())
    }
}
