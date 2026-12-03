use super::{
    AvailabilityPendingExecutedEnvelope, EnvelopeError, EnvelopeSource,
    load_snapshot_from_state_root,
};
use crate::{
    AvailabilityProcessingStatus, BeaconChain, BeaconChainError, BeaconChainTypes, BlockError,
    PayloadVerificationOutcome, metrics,
};
use eth2::types::{EventKind, SseExecutionPayloadGossip};
use execution_layer::{NewPayloadRequest, NewPayloadRequestGloas};
use slot_clock::SlotClock;
use ssz::Encode;
use state_processing::{
    envelope_processing::verify_pq_execution_payload_envelope,
    per_block_processing::deneb::kzg_commitment_to_versioned_hash,
};
use std::sync::Arc;
use store::DatabaseBlock;
use types::{
    EthSpec, ExecutionRequestsRef, ForkName, SignedBeaconBlock, SignedExecutionPayloadBid,
    SignedExecutionPayloadEnvelopePq,
};

pub struct VerifiedPqEnvelope<T: BeaconChainTypes> {
    envelope: Arc<SignedExecutionPayloadEnvelopePq<T::EthSpec>>,
    bid: Arc<SignedExecutionPayloadBid<T::EthSpec>>,
    pub block: Arc<SignedBeaconBlock<T::EthSpec>>,
}

impl<T: BeaconChainTypes> VerifiedPqEnvelope<T> {
    pub fn blob_commitment_count(&self) -> usize {
        self.bid.message().blob_kzg_commitments().len()
    }
}

impl<T: BeaconChainTypes> BeaconChain<T> {
    pub async fn verify_pq_envelope_for_gossip(
        self: &Arc<Self>,
        envelope: Arc<SignedExecutionPayloadEnvelopePq<T::EthSpec>>,
    ) -> Result<VerifiedPqEnvelope<T>, EnvelopeError> {
        self.verify_pq_envelope(envelope, EnvelopeSource::Gossip)
            .await
    }

    pub async fn verify_pq_envelope_for_rpc(
        self: &Arc<Self>,
        envelope: Arc<SignedExecutionPayloadEnvelopePq<T::EthSpec>>,
    ) -> Result<VerifiedPqEnvelope<T>, EnvelopeError> {
        self.verify_pq_envelope(envelope, EnvelopeSource::Rpc).await
    }

    async fn verify_pq_envelope(
        self: &Arc<Self>,
        envelope: Arc<SignedExecutionPayloadEnvelopePq<T::EthSpec>>,
        source: EnvelopeSource,
    ) -> Result<VerifiedPqEnvelope<T>, EnvelopeError> {
        let chain = Arc::clone(self);
        let observed = self.slot_clock.now_duration();
        self.task_executor.spawn_blocking_handle(move || {
            let message = &envelope.message;
            let block_root = message.beacon_block_root;
            let slot = message.payload.slot_number;
            let finalized = chain.canonical_head.cached_head().finalized_checkpoint().epoch.start_slot(T::EthSpec::slots_per_epoch());
            if source == EnvelopeSource::Gossip && slot < finalized {
                return Err(EnvelopeError::PriorToFinalization { payload_slot: slot, latest_finalized_slot: finalized });
            }
            let proto_block = chain.canonical_head.fork_choice_read_lock().get_block(&block_root)
                .ok_or(EnvelopeError::BlockRootUnknown { block_root })?;
            if proto_block.payload_received {
                return Err(EnvelopeError::EnvelopeAlreadySeen { block_root, builder_index: message.builder_index });
            }
            let Some(DatabaseBlock::Full(SignedBeaconBlock::Pq(block))) = chain.store.try_get_full_block(&block_root)? else {
                return Err(EnvelopeError::from(BeaconChainError::MissingBeaconBlock(block_root)));
            };
            if chain.spec.fork_name_at_slot::<T::EthSpec>(slot) != ForkName::Pq || slot != block.message.slot {
                return Err(EnvelopeError::SlotMismatch { block: block.message.slot, envelope: slot });
            }
            if source == EnvelopeSource::Gossip {
                let bid = &block.message.body.signed_execution_payload_bid.message;
                super::gossip_verified_envelope::verify_payload_transaction_count(
                    message.payload.transactions.len(),
                    bid.gas_limit,
                    chain.observed_execution_payloads.get_gas_limit(bid.parent_block_hash),
                )?;
            }
            let snapshot = load_snapshot_from_state_root::<T>(block_root, block.message.state_root, &chain.store)?;
            state_processing::per_block_processing::verify_pq_execution_request_list_lengths(&message.execution_requests)
                .map_err(|error| EnvelopeError::InvalidPqExecutionRequests(format!("{error:?}")))?;
            let _signature_timer = metrics::start_timer(&metrics::PQ_XMSS_VERIFY_SECONDS);
            verify_pq_execution_payload_envelope(&snapshot.pre_state, &envelope, snapshot.state_root, &chain.spec)?;
            drop(_signature_timer);
            let bid = Arc::new(SignedExecutionPayloadBid::Pq(block.message.body.signed_execution_payload_bid.clone()));
            let request = payload_request::<T::EthSpec>(&envelope, &bid);
            if chain.config.verify_envelope_payload_hash_on_cl || chain.execution_layer.is_none() {
                request.perform_optimistic_sync_verifications()
                    .map_err(|error| EnvelopeError::InvalidPayloadHash(format!("{error:?}")))?;
            }
            // The shared pending/storage path retains the exact PQ authentication
            // separately from the common payload header and body.
            if envelope.ssz_bytes_len() > chain.config.max_network_size {
                return Err(EnvelopeError::OperationListTooLong {
                    kind: "pq_envelope_bytes",
                    length: envelope.ssz_bytes_len(),
                    max: chain.config.max_network_size,
                });
            }
            if source == EnvelopeSource::Gossip && let Some(timestamp) = observed {
                chain.envelope_times_cache.write().set_time_observed(block_root, slot, timestamp, None);
            }
            if source == EnvelopeSource::Gossip && let Some(timestamp) = chain.slot_clock.now_duration() {
                chain.envelope_times_cache.write().set_time_consensus_verified(block_root, slot, timestamp);
            }
            // Notify only after all gossip checks pass, before execution/import. The shared
            // observation cache is pruned at finalization and suppresses concurrent/retried
            // notifications without preventing an otherwise valid import retry.
            if source == EnvelopeSource::Gossip
                && chain.observed_payload_envelopes.observe_envelope_identity(slot, block_root, message.builder_index)
                && let Some(event_handler) = chain.event_handler.as_ref()
                && event_handler.has_execution_payload_gossip_subscribers()
            {
                event_handler.register(EventKind::ExecutionPayloadGossip(SseExecutionPayloadGossip {
                    slot,
                    builder_index: message.builder_index,
                    block_hash: message.payload.block_hash,
                    block_root,
                }));
            }
            Ok(VerifiedPqEnvelope { envelope, bid, block: Arc::new(SignedBeaconBlock::Pq(block)) })
        }, "pq_verify_envelope")
            .ok_or(BeaconChainError::RuntimeShutdown)?
            .await.map_err(BeaconChainError::TokioJoin)?
    }

    pub async fn process_verified_pq_envelope(
        self: &Arc<Self>,
        verified: VerifiedPqEnvelope<T>,
    ) -> Result<AvailabilityProcessingStatus, BlockError> {
        let (envelope, bid) = self.execute_pq_envelope(verified).await?;
        self.check_envelope_availability_and_import(envelope, &bid)
            .await
    }

    pub(super) async fn execute_pq_envelope(
        self: &Arc<Self>,
        verified: VerifiedPqEnvelope<T>,
    ) -> Result<
        (
            AvailabilityPendingExecutedEnvelope<T::EthSpec>,
            Arc<SignedExecutionPayloadBid<T::EthSpec>>,
        ),
        EnvelopeError,
    > {
        let VerifiedPqEnvelope { envelope, bid, .. } = verified;
        let message = &envelope.message;
        let block_root = message.beacon_block_root;
        let slot = message.payload.slot_number;
        let request = payload_request::<T::EthSpec>(&envelope, &bid);
        let status = crate::execution_payload::notify_new_payload(
            self,
            slot,
            request,
            pq_measurement::cl_global().map(|_| {
                pq_measurement::cl::envelope_object(
                    slot.as_u64(),
                    message.builder_index,
                    format!("{block_root:#x}"),
                    format!("{:#x}", message.payload.block_hash.0),
                )
            }),
        )
        .await
        .map_err(EnvelopeError::from)?;
        if let Some(timestamp) = self.slot_clock.now_duration() {
            self.envelope_times_cache
                .write()
                .set_time_executed(block_root, slot, timestamp);
        }
        let (projected, auth) = Arc::unwrap_or_clone(envelope).into_projection();
        Ok((
            AvailabilityPendingExecutedEnvelope {
                envelope: Arc::new(projected),
                pq_auth: Some(Arc::new(auth)),
                block_root,
                payload_verification_outcome: PayloadVerificationOutcome {
                    payload_verification_status: status,
                },
            },
            bid,
        ))
    }
}

fn payload_request<'a, E: EthSpec>(
    envelope: &'a SignedExecutionPayloadEnvelopePq<E>,
    bid: &'a SignedExecutionPayloadBid<E>,
) -> NewPayloadRequest<'a, E> {
    NewPayloadRequest::Gloas(NewPayloadRequestGloas {
        execution_payload: &envelope.message.payload,
        versioned_hashes: bid
            .message()
            .blob_kzg_commitments()
            .iter()
            .map(kzg_commitment_to_versioned_hash)
            .collect(),
        parent_beacon_block_root: envelope.message.parent_beacon_block_root,
        execution_requests: ExecutionRequestsRef::Pq(&envelope.message.execution_requests),
    })
}
