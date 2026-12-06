use crate::sync::manager::BlockProcessType;
use crate::{service::NetworkMessage, sync::manager::SyncMessage};
use beacon_chain::block_verification_types::{LookupBlock, RangeSyncBlock};
use beacon_chain::data_column_verification::{
    GossipDataColumnError, KzgVerifiedCustodyDataColumn, observe_gossip_data_column,
};
use beacon_chain::fetch_blobs::{
    FetchEngineBlobError, PartialHeaderOrBid, fetch_and_process_engine_blobs,
};
use beacon_chain::partial_data_column_assembler::AssemblyColumn;
use beacon_chain::payload_envelope_verification::EnvelopeSource;
use beacon_chain::test_utils::{BeaconChainHarness, EphemeralHarnessType};
use beacon_chain::{AvailabilityProcessingStatus, BeaconChain, BeaconChainTypes, BlockError};
use beacon_processor::work_reprocessing_queue::ReprocessQueueMessage;
use beacon_processor::{
    BeaconProcessorSend, DuplicateCache, GossipAggregatePackage, GossipAttestationPackage,
    GossipSyncDrop, Work, WorkEvent as BeaconWorkEvent,
};
use lighthouse_network::rpc::InboundRequestId;
use lighthouse_network::rpc::methods::{
    BlobsByRangeRequest, BlobsByRootRequest, BlocksByHeadRequest, DataColumnsByRangeRequest,
    DataColumnsByRootRequest, LightClientUpdatesByRangeRequest, PayloadEnvelopesByRangeRequest,
    PayloadEnvelopesByRootRequest,
};
use lighthouse_network::service::api_types::CustodyBackfillBatchId;
use lighthouse_network::{
    Client, GossipTopic, MessageId, NetworkConfig, NetworkGlobals, PeerId, PubsubMessage,
    PubsubPartialMessage,
    rpc::{BlocksByRangeRequest, BlocksByRootRequest, LightClientBootstrapRequest, StatusMessage},
};
use logging::crit;
use rand::prelude::SliceRandom;
use ssz_types::{ProgressiveVariableList, VariableList};
use std::collections::HashSet;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use task_executor::TaskExecutor;
use tokio::sync::mpsc::{self, error::TrySendError};
use tokio::sync::oneshot;
use tracing::{Instrument, Span, debug, error, instrument, trace, warn};
use types::*;
use {
    beacon_chain::builder::Witness, beacon_processor::BeaconProcessorChannels,
    slot_clock::ManualSlotClock, store::MemoryStore, tokio::sync::mpsc::UnboundedSender,
};

pub use sync_methods::{BlockProcessingResult, ChainSegmentProcessId};

pub use gossip_methods::ReprocessAllowance;
pub(crate) use gossip_methods::{AggregateHeaderVerdict, WaggleAggregateOutcome};

pub type Error<T> = Box<TrySendError<BeaconWorkEvent<T>>>;

mod gossip_methods;
mod rpc_methods;
pub(crate) mod sync_methods;
mod tests;

pub(crate) const FUTURE_SLOT_TOLERANCE: u64 = 1;

/// Defines if and where we will store the SSZ files of invalid blocks.
#[derive(Clone)]
pub enum InvalidBlockStorage {
    Enabled(PathBuf),
    Disabled,
}

/// Provides an interface to a `BeaconProcessor` running in some other thread.
/// The wider `networking` crate should use this struct to interface with the
/// beacon processor.
pub struct NetworkBeaconProcessor<T: BeaconChainTypes> {
    pub beacon_processor_send: BeaconProcessorSend<T::EthSpec>,
    pub duplicate_cache: DuplicateCache,
    pub chain: Arc<BeaconChain<T>>,
    pub network_tx: mpsc::UnboundedSender<NetworkMessage<T::EthSpec>>,
    pub sync_tx: mpsc::UnboundedSender<SyncMessage<T::EthSpec>>,
    pub network_globals: Arc<NetworkGlobals<T::EthSpec>>,
    pub invalid_block_storage: InvalidBlockStorage,
    pub executor: TaskExecutor,
}

/// Telemetry reason for a refused beacon-processor submission.
fn send_refusal_reason<E: EthSpec>(error: &TrySendError<BeaconWorkEvent<E>>) -> &'static str {
    match error {
        TrySendError::Full(_) => "queue_full",
        TrySendError::Closed(_) => "shutdown",
    }
}

impl<T: BeaconChainTypes> NetworkBeaconProcessor<T> {
    fn try_send(&self, event: BeaconWorkEvent<T::EthSpec>) -> Result<(), Error<T::EthSpec>> {
        self.beacon_processor_send.try_send(event)
    }

    /// Observe the result while a refused WorkEvent still owns its closures.
    fn observe_cl_send(
        submission: Option<pq_measurement::cl::Submission>,
        result: &Result<(), Error<T::EthSpec>>,
    ) {
        if let Some(submission) = submission {
            match result {
                Ok(()) => submission.accepted(),
                Err(error) => submission.refused(send_refusal_reason(error)),
            }
        }
    }

    /// A refusal here is downstream of validation admission and prevents retention.
    fn submit_reprocess(&self, message: ReprocessQueueMessage) -> bool {
        match self.beacon_processor_send.try_send(BeaconWorkEvent {
            drop_during_sync: false,
            work: Work::Reprocess(message),
        }) {
            Ok(()) => true,
            Err(error) => {
                let disposition = match error.as_ref() {
                    TrySendError::Full(_) => pq_measurement::DeferralOutcome::Full,
                    TrySendError::Closed(_) => pq_measurement::DeferralOutcome::Closed,
                };
                if let Work::Reprocess(mut message) = error.into_inner().work {
                    message.rejected(disposition);
                }
                false
            }
        }
    }

    fn report_pq_sync_drop(
        &self,
        kind: beacon_chain::PqGossipKind,
        message_id: &MessageId,
        slot: Slot,
        received_at: Option<Instant>,
    ) -> Option<GossipSyncDrop> {
        received_at.map(|received_at| {
            let chain = self.chain.clone();
            let message_id = message_id.clone();
            GossipSyncDrop::new(move || {
                if matches!(kind, beacon_chain::PqGossipKind::Aggregate)
                    && pq_measurement::global().is_some()
                {
                    pq_measurement::gossip::sync_dropped(&format!(
                        "0x{}",
                        hex::encode(&message_id.0)
                    ));
                }
                let wall = SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .unwrap_or_default();
                chain.record_pq_gossip_validation(
                    kind,
                    || message_id.to_string(),
                    slot,
                    Some(received_at),
                    Instant::now(),
                    u64::try_from(wall.as_nanos()).unwrap_or(u64::MAX),
                    beacon_chain::PqValidationOutcome::SyncDropped,
                );
            })
        })
    }

    /// Create a new `Work` event for some unaggregated attestation.
    pub fn send_unaggregated_attestation(
        self: &Arc<Self>,
        message_id: MessageId,
        peer_id: PeerId,
        attestation: SingleAttestation,
        subnet_id: SubnetId,
        should_import: bool,
        seen_timestamp: Duration,
        received_at: Option<Instant>,
    ) -> Result<(), Error<T::EthSpec>> {
        // Define a closure for processing individual attestations.
        let processor = self.clone();
        let process_individual = move |package: GossipAttestationPackage<SingleAttestation>| {
            processor.process_gossip_attestation(
                package.message_id,
                package.peer_id,
                package.attestation,
                package.subnet_id,
                package.should_import,
                ReprocessAllowance::BlockAndPayload,
                package.seen_timestamp,
                package.received_at,
            )
        };

        // Define a closure for processing batches of attestations.
        let processor = self.clone();
        let process_batch = move |attestations| {
            processor
                .process_gossip_attestation_batch(attestations, ReprocessAllowance::BlockAndPayload)
        };

        let on_sync_drop = self.report_pq_sync_drop(
            beacon_chain::PqGossipKind::Individual,
            &message_id,
            attestation.data().slot,
            received_at,
        );
        self.try_send(BeaconWorkEvent {
            drop_during_sync: true,
            work: Work::GossipAttestation {
                attestation: Box::new(GossipAttestationPackage {
                    message_id,
                    peer_id,
                    attestation: Box::new(attestation),
                    subnet_id,
                    should_import,
                    seen_timestamp,
                    received_at,
                    on_sync_drop,
                }),
                process_individual: Box::new(process_individual),
                process_batch: Box::new(process_batch),
            },
        })
    }

    /// Create a new `Work` event for some aggregated attestation.
    pub fn send_aggregated_attestation(
        self: &Arc<Self>,
        message_id: MessageId,
        peer_id: PeerId,
        aggregate: SignedAggregateAndProof<T::EthSpec>,
        seen_timestamp: Duration,
        received_at: Option<Instant>,
    ) -> Result<(), Error<T::EthSpec>> {
        // Define a closure for processing individual attestations.
        let processor = self.clone();
        let process_individual = move |package: GossipAggregatePackage<T::EthSpec>| {
            processor.process_gossip_aggregate(
                package.message_id,
                package.peer_id,
                package.aggregate,
                ReprocessAllowance::BlockAndPayload,
                package.seen_timestamp,
                package.received_at,
            )
        };

        // Define a closure for processing batches of attestations.
        let processor = self.clone();
        let process_batch = move |aggregates| {
            processor
                .process_gossip_aggregate_batch(aggregates, ReprocessAllowance::BlockAndPayload)
        };

        let beacon_block_root = aggregate.message().aggregate().data().beacon_block_root;
        let on_sync_drop = self.report_pq_sync_drop(
            beacon_chain::PqGossipKind::Aggregate,
            &message_id,
            aggregate.message().aggregate().data().slot,
            received_at,
        );
        let measurement_id =
            pq_measurement::global().map(|_| format!("0x{}", hex::encode(&message_id.0)));
        if let Some(id) = &measurement_id {
            pq_measurement::gossip::submitted(id);
        }
        let result = self.try_send(BeaconWorkEvent {
            drop_during_sync: true,
            work: Work::GossipAggregate {
                aggregate: Box::new(GossipAggregatePackage {
                    message_id,
                    peer_id,
                    aggregate: Box::new(aggregate),
                    beacon_block_root,
                    seen_timestamp,
                    received_at,
                    on_sync_drop,
                    on_discard: measurement_id.as_ref().and_then(|id| {
                        let attempt = pq_measurement::gossip::attempt(id)?;
                        let id = id.clone();
                        Some(beacon_processor::GossipDiscard::new(move || {
                            pq_measurement::gossip::abandoned(&id, &attempt)
                        }))
                    }),
                }),
                process_individual: Box::new(process_individual),
                process_batch: Box::new(process_batch),
            },
        });
        if let (Err(error), Some(id)) = (&result, &measurement_id) {
            pq_measurement::gossip::queue_refused(id, send_refusal_reason(error));
        }
        result
    }

    /// Create a new `Work` event to verify the header of an aggregate, as received over waggle
    /// with a chunk of its proof (EIP-8529).
    ///
    /// The verdict is sent on `verdict_tx`, which is dropped if the header is not verified, as the
    /// beacon processor is busy or we are syncing.
    pub fn send_waggle_aggregate_header(
        self: &Arc<Self>,
        signed_header: Arc<SignedAggregateHeader<T::EthSpec>>,
        verdict_tx: oneshot::Sender<AggregateHeaderVerdict>,
    ) -> Result<(), Error<T::EthSpec>> {
        let processor = self.clone();
        let process_fn = move || {
            let verdict = processor.process_waggle_aggregate_header(&signed_header);
            // Nothing to do on error: the dissemination service stopped.
            let _ = verdict_tx.send(verdict);
        };

        self.try_send(BeaconWorkEvent {
            drop_during_sync: true,
            work: Work::WaggleAggregateHeader(Box::new(process_fn)),
        })
    }

    /// Create a new `Work` event for an aggregate whose proof was reassembled from the chunks
    /// received over waggle (EIP-8529), each of which has a valid inclusion proof against the
    /// `proof_chunks_root` of its header.
    ///
    /// `peer_id` is a peer that holds the aggregate. The outcome is sent on `outcome_tx`, which is
    /// dropped if there is none.
    pub fn send_waggle_aggregate(
        self: &Arc<Self>,
        aggregate_id: AggregateId,
        peer_id: PeerId,
        aggregate: SignedAggregateAndProof<T::EthSpec>,
        seen_timestamp: Duration,
        measurement: Option<pq_measurement::gossip::WaggleReceipt>,
        outcome_tx: oneshot::Sender<WaggleAggregateOutcome>,
    ) -> Result<(), Error<T::EthSpec>> {
        let processor = self.clone();
        let worker_receipt = measurement.clone();
        let observation = measurement.as_ref().and_then(|receipt| receipt.submitted());
        let process_fn = move || {
            if let Some(observation) = observation {
                observation.executing();
            }
            processor.process_waggle_aggregate(
                aggregate_id,
                peer_id,
                Box::new(aggregate),
                ReprocessAllowance::BlockAndPayload,
                seen_timestamp,
                worker_receipt,
                outcome_tx,
            )
        };

        let result = self.try_send(BeaconWorkEvent {
            drop_during_sync: true,
            work: Work::WaggleAggregate(Box::new(process_fn)),
        });
        if let (Err(error), Some(receipt)) = (&result, measurement) {
            pq_measurement::gossip::queue_refused(receipt.key(), send_refusal_reason(error));
        }
        result
    }

    /// Create a new `Work` event for some block.
    pub fn send_gossip_beacon_block(
        self: &Arc<Self>,
        message_id: MessageId,
        peer_id: PeerId,
        peer_client: Client,
        block: Arc<SignedBeaconBlock<T::EthSpec>>,
        seen_timestamp: Duration,
    ) -> Result<(), Error<T::EthSpec>> {
        let cl_id =
            pq_measurement::cl_global().map(|_| format!("0x{}", hex::encode(&message_id.0)));
        let cl_guard = cl_id.as_deref().and_then(pq_measurement::cl::submit);
        let submission = cl_guard
            .as_ref()
            .map(pq_measurement::cl::Attempt::submission);
        let processor = self.clone();
        let process_peer_id = peer_id;
        let process_fn = async move {
            let _cl_guard = cl_guard;
            let invalid_block_storage = processor.invalid_block_storage.clone();
            let duplicate_cache = processor.duplicate_cache.clone();
            processor
                .process_gossip_block(
                    message_id,
                    process_peer_id,
                    peer_client,
                    block,
                    duplicate_cache,
                    invalid_block_storage,
                    seen_timestamp,
                )
                .await;
        };

        let result = self.try_send(BeaconWorkEvent {
            drop_during_sync: false,
            work: Work::GossipBlock {
                peer_id,
                process_fn: Box::pin(process_fn),
            },
        });
        Self::observe_cl_send(submission, &result);
        result
    }

    /// Create a new `Work` event for some data column sidecar.
    pub fn send_gossip_data_column_sidecar(
        self: &Arc<Self>,
        message_id: MessageId,
        peer_id: PeerId,
        subnet_id: DataColumnSubnetId,
        column_sidecar: Arc<DataColumnSidecar<T::EthSpec>>,
        seen_timestamp: Duration,
        allow_reprocess: bool,
        object_key: Option<Box<pq_measurement::bandwidth::protocol::Key>>,
    ) -> Result<(), Error<T::EthSpec>> {
        let processor = self.clone();
        let process_fn = async move {
            processor
                .process_gossip_data_column_sidecar(
                    message_id,
                    peer_id,
                    subnet_id,
                    column_sidecar,
                    seen_timestamp,
                    allow_reprocess,
                    object_key,
                )
                .await
        };

        self.try_send(BeaconWorkEvent {
            drop_during_sync: false,
            work: Work::GossipDataColumnSidecar(Box::pin(process_fn)),
        })
    }

    /// Create a new `Work` event for some partial data column sidecar.
    pub fn send_gossip_partial_data_column_sidecar(
        self: &Arc<Self>,
        peer_id: PeerId,
        column_sidecar: Box<PartialDataColumn<T::EthSpec>>,
        seen_timestamp: Duration,
        topic: GossipTopic,
        object_key: Option<Box<pq_measurement::bandwidth::protocol::Key>>,
    ) -> Result<(), Error<T::EthSpec>> {
        let processor = self.clone();
        let process_fn = async move {
            processor
                .process_gossip_partial_data_column_sidecar(
                    peer_id,
                    column_sidecar,
                    seen_timestamp,
                    topic,
                    object_key,
                )
                .await
        };

        self.try_send(BeaconWorkEvent {
            drop_during_sync: false,
            work: Work::GossipPartialDataColumnSidecar(Box::pin(process_fn)),
        })
    }

    /// Create a new `Work` event for some sync committee signature.
    pub fn send_gossip_sync_signature(
        self: &Arc<Self>,
        message_id: MessageId,
        peer_id: PeerId,
        sync_signature: SyncCommitteeMessage,
        subnet_id: SyncSubnetId,
        seen_timestamp: Duration,
    ) -> Result<(), Error<T::EthSpec>> {
        let processor = self.clone();
        let process_fn = move || {
            processor.process_gossip_sync_committee_signature(
                message_id,
                peer_id,
                sync_signature,
                subnet_id,
                seen_timestamp,
            )
        };

        self.try_send(BeaconWorkEvent {
            drop_during_sync: true,
            work: Work::GossipSyncSignature(Box::new(process_fn)),
        })
    }

    /// Create a new `Work` event for some sync committee contribution.
    pub fn send_gossip_sync_contribution(
        self: &Arc<Self>,
        message_id: MessageId,
        peer_id: PeerId,
        sync_contribution: SignedContributionAndProof<T::EthSpec>,
        seen_timestamp: Duration,
    ) -> Result<(), Error<T::EthSpec>> {
        let processor = self.clone();
        let process_fn = move || {
            processor.process_sync_committee_contribution(
                message_id,
                peer_id,
                sync_contribution,
                seen_timestamp,
            )
        };

        self.try_send(BeaconWorkEvent {
            drop_during_sync: true,
            work: Work::GossipSyncContribution(Box::new(process_fn)),
        })
    }

    /// Create a new `Work` event for some exit.
    pub fn send_gossip_voluntary_exit(
        self: &Arc<Self>,
        message_id: MessageId,
        peer_id: PeerId,
        voluntary_exit: Box<SignedVoluntaryExit>,
    ) -> Result<(), Error<T::EthSpec>> {
        let processor = self.clone();
        let process_fn =
            move || processor.process_gossip_voluntary_exit(message_id, peer_id, *voluntary_exit);

        self.try_send(BeaconWorkEvent {
            drop_during_sync: false,
            work: Work::GossipVoluntaryExit(Box::new(process_fn)),
        })
    }

    /// Create a new `Work` event for some proposer slashing.
    pub fn send_gossip_proposer_slashing(
        self: &Arc<Self>,
        message_id: MessageId,
        peer_id: PeerId,
        proposer_slashing: Box<ProposerSlashingBase>,
    ) -> Result<(), Error<T::EthSpec>> {
        let processor = self.clone();
        let process_fn = move || {
            processor.process_gossip_proposer_slashing(message_id, peer_id, *proposer_slashing);
        };

        self.try_send(BeaconWorkEvent {
            drop_during_sync: false,
            work: Work::GossipProposerSlashing(Box::new(process_fn)),
        })
    }

    pub fn send_gossip_pq_proposer_slashing(
        self: &Arc<Self>,
        message_id: MessageId,
        peer_id: PeerId,
        slashing: Box<ProposerSlashingPq>,
    ) -> Result<(), Error<T::EthSpec>> {
        let processor = Arc::clone(self);
        self.try_send(BeaconWorkEvent {
            drop_during_sync: false,
            work: Work::GossipProposerSlashing(Box::new(move || {
                processor.process_gossip_pq_proposer_slashing(message_id, peer_id, *slashing);
            })),
        })
    }

    /// Create a new `Work` event for some light client finality update.
    pub fn send_gossip_light_client_finality_update(
        self: &Arc<Self>,
        message_id: MessageId,
        peer_id: PeerId,
        light_client_finality_update: LightClientFinalityUpdate<T::EthSpec>,
        seen_timestamp: Duration,
    ) -> Result<(), Error<T::EthSpec>> {
        let processor = self.clone();
        let process_fn = move || {
            processor.process_gossip_finality_update(
                message_id,
                peer_id,
                light_client_finality_update,
                seen_timestamp,
            )
        };

        self.try_send(BeaconWorkEvent {
            drop_during_sync: true,
            work: Work::GossipLightClientFinalityUpdate(Box::new(process_fn)),
        })
    }

    /// Create a new `Work` event for some light client optimistic update.
    pub fn send_gossip_light_client_optimistic_update(
        self: &Arc<Self>,
        message_id: MessageId,
        peer_id: PeerId,
        light_client_optimistic_update: LightClientOptimisticUpdate<T::EthSpec>,
        seen_timestamp: Duration,
    ) -> Result<(), Error<T::EthSpec>> {
        let processor = self.clone();
        let process_fn = move || {
            processor.process_gossip_optimistic_update(
                message_id,
                peer_id,
                light_client_optimistic_update,
                true,
                seen_timestamp,
            )
        };

        self.try_send(BeaconWorkEvent {
            drop_during_sync: true,
            work: Work::GossipLightClientOptimisticUpdate(Box::new(process_fn)),
        })
    }

    /// Create a new `Work` event for some attester slashing.
    pub fn send_gossip_attester_slashing(
        self: &Arc<Self>,
        message_id: MessageId,
        peer_id: PeerId,
        attester_slashing: Box<AttesterSlashing<T::EthSpec>>,
    ) -> Result<(), Error<T::EthSpec>> {
        let processor = self.clone();
        let process_fn = move || {
            processor.process_gossip_attester_slashing(message_id, peer_id, *attester_slashing);
        };

        self.try_send(BeaconWorkEvent {
            drop_during_sync: false,
            work: Work::GossipAttesterSlashing(Box::new(process_fn)),
        })
    }

    /// Create a new `Work` event for some BLS to execution change.
    pub fn send_gossip_bls_to_execution_change(
        self: &Arc<Self>,
        message_id: MessageId,
        peer_id: PeerId,
        bls_to_execution_change: Box<SignedBlsToExecutionChange>,
    ) -> Result<(), Error<T::EthSpec>> {
        let processor = self.clone();
        let process_fn = move || {
            processor.process_gossip_bls_to_execution_change(
                message_id,
                peer_id,
                *bls_to_execution_change,
            )
        };

        self.try_send(BeaconWorkEvent {
            drop_during_sync: false,
            work: Work::GossipBlsToExecutionChange(Box::new(process_fn)),
        })
    }

    /// Create a new `Work` event for some execution payload envelope.
    pub fn send_gossip_execution_payload(
        self: &Arc<Self>,
        message_id: MessageId,
        peer_id: PeerId,
        execution_payload: Box<SignedExecutionPayloadEnvelopeGloas<T::EthSpec>>,
        seen_timestamp: Duration,
    ) -> Result<(), Error<T::EthSpec>> {
        let cl_id =
            pq_measurement::cl_global().map(|_| format!("0x{}", hex::encode(&message_id.0)));
        let cl_guard = cl_id.as_deref().and_then(pq_measurement::cl::submit);
        let submission = cl_guard
            .as_ref()
            .map(pq_measurement::cl::Attempt::submission);
        let processor = self.clone();
        let process_fn = async move {
            processor
                .process_gossip_execution_payload_envelope(
                    message_id,
                    peer_id,
                    Arc::new(*execution_payload),
                    seen_timestamp,
                    cl_guard,
                )
                .await
        };

        let result = self.try_send(BeaconWorkEvent {
            drop_during_sync: false,
            work: Work::GossipExecutionPayload(Box::pin(process_fn)),
        });
        Self::observe_cl_send(submission, &result);
        result
    }

    pub fn send_gossip_execution_payload_pq(
        self: &Arc<Self>,
        message_id: MessageId,
        peer_id: PeerId,
        envelope: Box<types::SignedExecutionPayloadEnvelopePq<T::EthSpec>>,
    ) -> Result<(), Error<T::EthSpec>> {
        let cl_id =
            pq_measurement::cl_global().map(|_| format!("0x{}", hex::encode(&message_id.0)));
        let cl_guard = cl_id.as_deref().and_then(pq_measurement::cl::submit);
        let submission = cl_guard
            .as_ref()
            .map(pq_measurement::cl::Attempt::submission);
        let processor = Arc::clone(self);
        let result = self.try_send(BeaconWorkEvent {
            drop_during_sync: false,
            work: Work::GossipExecutionPayload(Box::pin(async move {
                processor
                    .process_gossip_execution_payload_pq(
                        message_id,
                        peer_id,
                        Arc::from(envelope),
                        cl_guard,
                    )
                    .await;
            })),
        });
        Self::observe_cl_send(submission, &result);
        result
    }

    pub fn send_gossip_payload_attestation_pq(
        self: &Arc<Self>,
        message_id: MessageId,
        peer_id: PeerId,
        message: Box<types::PayloadAttestationMessagePq>,
    ) -> Result<(), Error<T::EthSpec>> {
        let processor = Arc::clone(self);
        self.try_send(BeaconWorkEvent {
            drop_during_sync: false,
            work: Work::GossipPayloadAttestation(Box::new(move || {
                processor.process_gossip_payload_attestation_pq(message_id, peer_id, &message);
            })),
        })
    }

    /// Create a new `Work` event for some execution proof.
    pub fn send_gossip_execution_proof(
        self: &Arc<Self>,
        message_id: MessageId,
        peer_id: PeerId,
        execution_proof: Arc<SignedExecutionProofEnvelope>,
    ) -> Result<(), Error<T::EthSpec>> {
        let processor = self.clone();
        let process_fn = async move {
            processor
                .process_gossip_execution_proof(message_id, peer_id, execution_proof)
                .await
        };

        self.try_send(BeaconWorkEvent {
            drop_during_sync: true,
            work: Work::GossipExecutionProof(Box::pin(process_fn)),
        })
    }

    /// Create a new `Work` event for some execution payload bid
    pub fn send_gossip_execution_payload_bid(
        self: &Arc<Self>,
        message_id: MessageId,
        peer_id: PeerId,
        execution_payload_bid: Box<SignedExecutionPayloadBid<T::EthSpec>>,
    ) -> Result<(), Error<T::EthSpec>> {
        let processor = self.clone();
        let process_fn = move || {
            processor.process_gossip_execution_payload_bid(
                message_id,
                peer_id,
                Arc::new(*execution_payload_bid),
            )
        };

        self.try_send(BeaconWorkEvent {
            drop_during_sync: true,
            work: Work::GossipExecutionPayloadBid(Box::new(process_fn)),
        })
    }

    /// Create a new `Work` event for some payload attestation
    pub fn send_gossip_payload_attestation(
        self: &Arc<Self>,
        message_id: MessageId,
        peer_id: PeerId,
        payload_attestation_message: Box<PayloadAttestationMessageGloas>,
    ) -> Result<(), Error<T::EthSpec>> {
        let processor = self.clone();
        let process_fn = move || {
            processor.process_gossip_payload_attestation(
                message_id,
                peer_id,
                payload_attestation_message,
                ReprocessAllowance::BlockOnly,
            )
        };

        self.try_send(BeaconWorkEvent {
            drop_during_sync: true,
            work: Work::GossipPayloadAttestation(Box::new(process_fn)),
        })
    }

    /// Create a new `Work` event for some proposer preferences
    pub fn send_gossip_proposer_preferences(
        self: &Arc<Self>,
        message_id: MessageId,
        peer_id: PeerId,
        proposer_preferences: Arc<SignedProposerPreferencesGloas>,
    ) -> Result<(), Error<T::EthSpec>> {
        let processor = self.clone();
        let process_fn = move || {
            processor.process_gossip_proposer_preferences(message_id, peer_id, proposer_preferences)
        };

        self.try_send(BeaconWorkEvent {
            drop_during_sync: true,
            work: Work::GossipProposerPreferences(Box::new(process_fn)),
        })
    }

    pub fn send_gossip_proposer_preferences_pq(
        self: &Arc<Self>,
        message_id: MessageId,
        peer_id: PeerId,
        preferences: Arc<types::SignedProposerPreferencesPq>,
    ) -> Result<(), Error<T::EthSpec>> {
        let processor = Arc::clone(self);
        self.try_send(BeaconWorkEvent {
            drop_during_sync: true,
            work: Work::GossipProposerPreferences(Box::new(move || {
                processor.process_gossip_proposer_preferences_pq(message_id, peer_id, preferences);
            })),
        })
    }

    /// Create a new `Work` event for some inclusion list
    pub fn send_gossip_inclusion_list(
        self: &Arc<Self>,
        message_id: MessageId,
        peer_id: PeerId,
        inclusion_list: Box<SignedInclusionList>,
        seen_timestamp: Duration,
    ) -> Result<(), Error<T::EthSpec>> {
        let processor = self.clone();
        let process_fn = move || {
            processor.process_gossip_inclusion_list(
                message_id,
                peer_id,
                inclusion_list,
                seen_timestamp,
            )
        };

        self.try_send(BeaconWorkEvent {
            drop_during_sync: true,
            work: Work::GossipInclusionList(Box::new(process_fn)),
        })
    }

    /// Create a new `Work` event for some block, where the result from computation (if any) is
    /// sent to the other side of `result_tx`.
    pub fn send_lookup_beacon_block(
        self: &Arc<Self>,
        peer_id: PeerId,
        block_root: Hash256,
        block: LookupBlock<T::EthSpec>,
        process_type: BlockProcessType,
    ) -> Result<(), Error<T::EthSpec>> {
        let (process_fn, ignore_fn) =
            self.clone()
                .generate_lookup_beacon_block_fns(peer_id, block_root, block, process_type);
        self.try_send(BeaconWorkEvent {
            drop_during_sync: false,
            work: Work::RpcBlock {
                peer_id,
                process_fn,
                ignore_fn,
                beacon_block_root: block_root,
            },
        })
    }

    /// Create a new `Work` event for an RPC-fetched payload envelope. `process_lookup_envelope`
    /// reports the result back to sync.
    pub fn send_lookup_envelope(
        self: &Arc<Self>,
        block_root: Hash256,
        envelope: Arc<types::SignedExecutionPayloadEnvelope<T::EthSpec>>,
        process_type: BlockProcessType,
    ) -> Result<(), Error<T::EthSpec>> {
        let s = self.clone();
        self.try_send(BeaconWorkEvent {
            drop_during_sync: false,
            work: Work::RpcEnvelope(Box::pin(async move {
                s.process_lookup_envelope(block_root, envelope, process_type)
                    .await;
            })),
        })
    }

    /// Create a new `Work` event for some custody columns. `process_rpc_custody_columns` reports
    /// the result back to sync.
    pub fn send_rpc_custody_columns(
        self: &Arc<Self>,
        block_root: Hash256,
        custody_columns: DataColumnSidecarList<T::EthSpec>,
        process_type: BlockProcessType,
    ) -> Result<(), Error<T::EthSpec>> {
        let s = self.clone();
        self.try_send(BeaconWorkEvent {
            drop_during_sync: false,
            work: Work::RpcCustodyColumn(Box::pin(async move {
                s.process_rpc_custody_columns(block_root, custody_columns, process_type)
                    .await;
            })),
        })
    }

    pub fn send_historic_data_columns(
        self: &Arc<Self>,
        batch_id: CustodyBackfillBatchId,
        data_columns: DataColumnSidecarList<T::EthSpec>,
        expected_cgc: u64,
    ) -> Result<(), Error<T::EthSpec>> {
        let processor = self.clone();
        let process_fn =
            move || processor.process_historic_data_columns(batch_id, data_columns, expected_cgc);

        let work = Work::ChainSegmentBackfill(Box::new(process_fn));

        self.try_send(BeaconWorkEvent {
            drop_during_sync: true,
            work,
        })
    }

    /// Create a new work event to import `blocks` as a beacon chain segment.
    pub fn send_chain_segment(
        self: &Arc<Self>,
        process_id: ChainSegmentProcessId,
        blocks: Vec<RangeSyncBlock<T::EthSpec>>,
    ) -> Result<(), Error<T::EthSpec>> {
        debug!(blocks = blocks.len(), id = ?process_id, "Batch sending for process");
        let processor = self.clone();

        // Back-sync batches are dispatched with a different `Work` variant so
        // they can be rate-limited.
        let work = match process_id {
            ChainSegmentProcessId::RangeBatchId(chain_id, epoch) => {
                let process_fn = async move {
                    processor.process_chain_segment(process_id, blocks).await;
                };
                Work::ChainSegment {
                    process_fn: Box::pin(process_fn),
                    process_id: (chain_id, epoch.as_u64()),
                }
            }
            ChainSegmentProcessId::BackSyncBatchId(_) => {
                let process_fn =
                    move || processor.process_chain_segment_backfill(process_id, blocks);
                Work::ChainSegmentBackfill(Box::new(process_fn))
            }
        };

        self.try_send(BeaconWorkEvent {
            drop_during_sync: false,
            work,
        })
    }

    /// Create a new work event to process `StatusMessage`s from the RPC network.
    pub fn send_status_message(
        self: &Arc<Self>,
        peer_id: PeerId,
        message: StatusMessage,
    ) -> Result<(), Error<T::EthSpec>> {
        let processor = self.clone();
        let process_fn = move || processor.process_status(peer_id, message);

        self.try_send(BeaconWorkEvent {
            drop_during_sync: false,
            work: Work::Status(Box::new(process_fn)),
        })
    }

    /// Create a new work event to process `BlocksByRangeRequest`s from the RPC network.
    pub fn send_blocks_by_range_request(
        self: &Arc<Self>,
        peer_id: PeerId,
        inbound_request_id: InboundRequestId, // Use ResponseId here
        request: BlocksByRangeRequest,
    ) -> Result<(), Error<T::EthSpec>> {
        let processor = self.clone();
        let process_fn = async move {
            processor
                .handle_blocks_by_range_request(peer_id, inbound_request_id, request)
                .await;
        };

        self.try_send(BeaconWorkEvent {
            drop_during_sync: false,
            work: Work::BlocksByRangeRequest(Box::pin(process_fn)),
        })
    }

    /// Create a new work event to process `BlocksByHeadRequest`s from the RPC network.
    pub fn send_blocks_by_head_request(
        self: &Arc<Self>,
        peer_id: PeerId,
        inbound_request_id: InboundRequestId,
        request: BlocksByHeadRequest,
    ) -> Result<(), Error<T::EthSpec>> {
        let processor = self.clone();
        let process_fn = async move {
            processor
                .handle_blocks_by_head_request(peer_id, inbound_request_id, request)
                .await;
        };

        self.try_send(BeaconWorkEvent {
            drop_during_sync: false,
            work: Work::BlocksByHeadRequest(Box::pin(process_fn)),
        })
    }

    /// Create a new work event to process `BlocksByRootRequest`s from the RPC network.
    pub fn send_blocks_by_roots_request(
        self: &Arc<Self>,
        peer_id: PeerId,
        inbound_request_id: InboundRequestId, // Use ResponseId here
        request: BlocksByRootRequest,
    ) -> Result<(), Error<T::EthSpec>> {
        let processor = self.clone();
        let process_fn = async move {
            processor
                .handle_blocks_by_root_request(peer_id, inbound_request_id, request)
                .await;
        };

        self.try_send(BeaconWorkEvent {
            drop_during_sync: false,
            work: Work::BlocksByRootsRequest(Box::pin(process_fn)),
        })
    }

    /// Create a new work event to process `PayloadEnvelopesByRootRequest`s from the RPC network.
    pub fn send_payload_envelopes_by_roots_request(
        self: &Arc<Self>,
        peer_id: PeerId,
        inbound_request_id: InboundRequestId, // Use ResponseId here
        request: PayloadEnvelopesByRootRequest,
    ) -> Result<(), Error<T::EthSpec>> {
        let processor = self.clone();
        let process_fn = async move {
            processor
                .handle_payload_envelopes_by_root_request(peer_id, inbound_request_id, request)
                .await;
        };

        self.try_send(BeaconWorkEvent {
            drop_during_sync: false,
            work: Work::PayloadEnvelopesByRootRequest(Box::pin(process_fn)),
        })
    }

    /// Create a new work event to process `PayloadEnvelopesByRangeRequest`s from the RPC network.
    pub fn send_payload_envelopes_by_range_request(
        self: &Arc<Self>,
        peer_id: PeerId,
        inbound_request_id: InboundRequestId,
        request: PayloadEnvelopesByRangeRequest,
    ) -> Result<(), Error<T::EthSpec>> {
        let processor = self.clone();
        let process_fn = async move {
            processor
                .handle_payload_envelopes_by_range_request(peer_id, inbound_request_id, request)
                .await;
        };

        self.try_send(BeaconWorkEvent {
            drop_during_sync: false,
            work: Work::PayloadEnvelopesByRangeRequest(Box::pin(process_fn)),
        })
    }

    /// Create a new work event to process `BlobsByRangeRequest`s from the RPC network.
    pub fn send_blobs_by_range_request(
        self: &Arc<Self>,
        peer_id: PeerId,
        inbound_request_id: InboundRequestId,
        request: BlobsByRangeRequest,
    ) -> Result<(), Error<T::EthSpec>> {
        let processor = self.clone();
        let process_fn =
            move || processor.handle_blobs_by_range_request(peer_id, inbound_request_id, request);

        self.try_send(BeaconWorkEvent {
            drop_during_sync: false,
            work: Work::BlobsByRangeRequest(Box::new(process_fn)),
        })
    }

    /// Create a new work event to process `BlobsByRootRequest`s from the RPC network.
    pub fn send_blobs_by_roots_request(
        self: &Arc<Self>,
        peer_id: PeerId,
        inbound_request_id: InboundRequestId,
        request: BlobsByRootRequest,
    ) -> Result<(), Error<T::EthSpec>> {
        let processor = self.clone();
        let process_fn =
            move || processor.handle_blobs_by_root_request(peer_id, inbound_request_id, request);

        self.try_send(BeaconWorkEvent {
            drop_during_sync: false,
            work: Work::BlobsByRootsRequest(Box::new(process_fn)),
        })
    }

    /// Create a new work event to process `DataColumnsByRootRequest`s from the RPC network.
    pub fn send_data_columns_by_roots_request(
        self: &Arc<Self>,
        peer_id: PeerId,
        inbound_request_id: InboundRequestId,
        request: DataColumnsByRootRequest<T::EthSpec>,
    ) -> Result<(), Error<T::EthSpec>> {
        let processor = self.clone();
        let process_fn = move || {
            processor.handle_data_columns_by_root_request(peer_id, inbound_request_id, request)
        };

        self.try_send(BeaconWorkEvent {
            drop_during_sync: false,
            work: Work::DataColumnsByRootsRequest(Box::new(process_fn)),
        })
    }

    /// Create a new work event to process `DataColumnsByRange`s from the RPC network.
    pub fn send_data_columns_by_range_request(
        self: &Arc<Self>,
        peer_id: PeerId,
        inbound_request_id: InboundRequestId,
        request: DataColumnsByRangeRequest,
    ) -> Result<(), Error<T::EthSpec>> {
        let processor = self.clone();
        let process_fn = move || {
            processor.handle_data_columns_by_range_request(peer_id, inbound_request_id, request)
        };

        self.try_send(BeaconWorkEvent {
            drop_during_sync: false,
            work: Work::DataColumnsByRangeRequest(Box::new(process_fn)),
        })
    }

    /// Create a new work event to process `LightClientBootstrap`s from the RPC network.
    pub fn send_light_client_bootstrap_request(
        self: &Arc<Self>,
        peer_id: PeerId,
        inbound_request_id: InboundRequestId,
        request: LightClientBootstrapRequest,
    ) -> Result<(), Error<T::EthSpec>> {
        let processor = self.clone();
        let process_fn =
            move || processor.handle_light_client_bootstrap(peer_id, inbound_request_id, request);

        self.try_send(BeaconWorkEvent {
            drop_during_sync: true,
            work: Work::LightClientBootstrapRequest(Box::new(process_fn)),
        })
    }

    /// Create a new work event to process a `LightClientOptimisticUpdate` request from the RPC network.
    pub fn send_light_client_optimistic_update_request(
        self: &Arc<Self>,
        peer_id: PeerId,
        inbound_request_id: InboundRequestId,
    ) -> Result<(), Error<T::EthSpec>> {
        let processor = self.clone();
        let process_fn =
            move || processor.handle_light_client_optimistic_update(peer_id, inbound_request_id);

        self.try_send(BeaconWorkEvent {
            drop_during_sync: true,
            work: Work::LightClientOptimisticUpdateRequest(Box::new(process_fn)),
        })
    }

    /// Create a new work event to process a `LightClientFinalityUpdate` request from the RPC network.
    pub fn send_light_client_finality_update_request(
        self: &Arc<Self>,
        peer_id: PeerId,
        inbound_request_id: InboundRequestId,
    ) -> Result<(), Error<T::EthSpec>> {
        let processor = self.clone();
        let process_fn =
            move || processor.handle_light_client_finality_update(peer_id, inbound_request_id);

        self.try_send(BeaconWorkEvent {
            drop_during_sync: true,
            work: Work::LightClientFinalityUpdateRequest(Box::new(process_fn)),
        })
    }

    /// Create a new work event to process a `LightClientUpdatesByRange` request from the RPC network.
    pub fn send_light_client_updates_by_range_request(
        self: &Arc<Self>,
        peer_id: PeerId,
        inbound_request_id: InboundRequestId,
        request: LightClientUpdatesByRangeRequest,
    ) -> Result<(), Error<T::EthSpec>> {
        let processor = self.clone();
        let process_fn = move || {
            processor.handle_light_client_updates_by_range(peer_id, inbound_request_id, request)
        };

        self.try_send(BeaconWorkEvent {
            drop_during_sync: true,
            work: Work::LightClientUpdatesByRangeRequest(Box::new(process_fn)),
        })
    }

    /// Send a message to `sync_tx`.
    ///
    /// Creates a log if there is an internal error.
    pub(crate) fn send_sync_message(&self, message: SyncMessage<T::EthSpec>) {
        self.sync_tx
            .send(message)
            .unwrap_or_else(|e| debug!(error = %e, "Could not send message to the sync service"));
    }

    /// Send a message to `network_tx`.
    ///
    /// Creates a log if there is an internal error.
    fn send_network_message(&self, message: NetworkMessage<T::EthSpec>) {
        self.network_tx.send(crate::service::observe_publication(message, false)).unwrap_or_else(|e| {
            debug!(error = %e, "Could not send message to the network service. Likely shutdown")
        });
    }

    /// Starts retrieving the custody columns of a block whose blob data we do not hold yet:
    /// attempts to fetch the blobs from the EL, then requests the missing cells from peers via
    /// partial columns. The retrieval is traced within `span`.
    pub(crate) fn spawn_fetch_block_columns(
        self: &Arc<Self>,
        block_root: Hash256,
        block: Arc<SignedBeaconBlock<T::EthSpec>>,
        source: EnvelopeSource,
        span: Span,
    ) {
        let task_name = match source {
            EnvelopeSource::Gossip => "fetch_blobs_gossip",
            EnvelopeSource::Rpc => "fetch_blobs_rpc",
            EnvelopeSource::Http => "fetch_blobs_http",
        };
        let publish_blobs = true;
        let self_clone = self.clone();
        self.executor.spawn(
            async move {
                // Building the Fulu header hashes the block body, so keep it off the caller's path.
                let Some(header_or_bid) = PartialHeaderOrBid::try_from_block(block.as_ref()) else {
                    debug!("Pre-Fulu block passed to spawn_fetch_block_columns");
                    return;
                };
                self_clone
                    .fetch_engine_blobs_and_publish_full(
                        header_or_bid.clone(),
                        block_root,
                        publish_blobs,
                        source,
                    )
                    .await;
                self_clone
                    .publish_partial_data_columns(header_or_bid, block_root)
                    .await
            }
            .instrument(span),
            task_name,
        );
    }

    pub async fn fetch_engine_blobs_and_publish_full(
        self: &Arc<Self>,
        header_or_bid: PartialHeaderOrBid<T::EthSpec>,
        block_root: Hash256,
        publish_blobs: bool,
        source: EnvelopeSource,
    ) {
        if self.chain.config.disable_get_blobs {
            return;
        }
        let epoch = header_or_bid.slot().epoch(T::EthSpec::slots_per_epoch());
        let custody_columns = self.chain.custody_context.sampling_columns_for_epoch(epoch);
        let self_cloned = self.clone();
        let publish_fn = move |columns: Vec<KzgVerifiedCustodyDataColumn<T::EthSpec>>| {
            if publish_blobs {
                self_cloned.publish_data_columns_gradually(
                    columns.into_iter().map(|c| c.clone_arc()).collect(),
                    block_root,
                );
            }
        };

        match fetch_and_process_engine_blobs(
            self.chain.clone(),
            block_root,
            header_or_bid,
            custody_columns,
            publish_fn,
        )
        .await
        {
            Ok(Some(availability)) => match availability {
                AvailabilityProcessingStatus::Imported(slot, block_root) => {
                    debug!(
                        result = "imported block and custody columns",
                        %block_root,
                        "Block components retrieved from EL"
                    );
                    self.chain.recompute_head_at_current_slot().await;
                    self.notify_import_after_column(slot, block_root, source);
                }
                AvailabilityProcessingStatus::MissingComponents(_, _) => {
                    debug!(
                        %block_root,
                        "Still missing blobs after engine blobs processed successfully"
                    );
                }
            },
            Ok(None) => {
                debug!(
                    %block_root,
                    "Fetch blobs completed without import"
                );
            }
            Err(FetchEngineBlobError::BlobProcessingError(BlockError::DuplicateFullyImported(
                ..,
            ))) => {
                debug!(
                    %block_root,
                    "Fetch blobs duplicate import"
                );
            }
            Err(e) => {
                error!(
                    error = ?e,
                    %block_root,
                    "Error fetching or processing blobs from EL"
                );
            }
        }
    }

    pub async fn publish_partial_data_columns(
        self: &Arc<Self>,
        header_or_bid: PartialHeaderOrBid<T::EthSpec>,
        block_root: Hash256,
    ) {
        if header_or_bid.kzg_commitments().is_empty() {
            return;
        }

        if !self.chain.config.enable_partial_columns {
            return;
        }
        let epoch = header_or_bid.slot().epoch(T::EthSpec::slots_per_epoch());
        let custody_columns = self.chain.custody_context.sampling_columns_for_epoch(epoch);

        let mut present_indices: HashSet<ColumnIndex> = HashSet::new();
        let mut messages: Vec<PubsubPartialMessage<T::EthSpec>> = match &header_or_bid {
            PartialHeaderOrBid::PartialHeader(header) => {
                self.chain
                    .data_availability_checker
                    .partial_assembler()
                    .map(|assembler| {
                        assembler.get_columns_and_mark_as_local_fetched(block_root, header)
                    })
                    .unwrap_or_default()
                    .into_iter()
                    .filter_map(|column| {
                        let column = match column {
                            AssemblyColumn::Incomplete(partial) => partial.into_inner(),
                            AssemblyColumn::Complete(full) => {
                                match full.as_data_column().to_partial() {
                                    Ok(PartialDataColumn::Fulu(fulu)) => Arc::new(fulu),
                                    // The Fulu assembler never holds Gloas columns.
                                    Ok(PartialDataColumn::Gloas(_)) => {
                                        crit!("Found gloas column in Fulu partial assembler");
                                        return None;
                                    }
                                    // Unreachable: DataColumn and CellBitmap share a bound.
                                    Err(err) => {
                                        crit!(?err, "Failed to convert full column to partial");
                                        return None;
                                    }
                                }
                            }
                        };
                        present_indices.insert(column.index);
                        let mut request_cells = column.sidecar.cells_present_bitmap.clone_zeroed();
                        request_cells.not_inplace();
                        Some(PubsubPartialMessage::DataColumnFulu {
                            column,
                            request_cells,
                            header: header.clone(),
                        })
                    })
                    .collect()
            }
            PartialHeaderOrBid::Bid(bid) => self
                .chain
                .pending_payload_cache
                .get_partials_and_mark_as_local_fetched(block_root, bid)
                .into_iter()
                .map(|partial| {
                    present_indices.insert(partial.index());
                    let column = partial.into_inner();
                    let mut request_cells = column.sidecar.cells_present_bitmap.clone_zeroed();
                    request_cells.not_inplace();
                    PubsubPartialMessage::DataColumnGloas {
                        column,
                        request_cells,
                    }
                })
                .collect(),
        };

        // For each custody column without any local partial, send an empty placeholder
        // that requests all cells.
        let num_cells = header_or_bid.kzg_commitments().len();
        for col_idx in custody_columns {
            if present_indices.contains(col_idx) {
                continue;
            }
            // `kzg_commitments.len()` is bounded by `MaxBlobCommitmentsPerBlock`, so the
            // bitmap constructor is infallible.
            let Ok(cells_present_bitmap) = CellBitmap::<T::EthSpec>::with_capacity(num_cells)
            else {
                crit!(
                    %block_root,
                    num_cells,
                    column_index = %col_idx,
                    "CellBitmap construction failed despite being bounded by MaxBlobCommitmentsPerBlock"
                );
                continue;
            };
            let request_cells = cells_present_bitmap.not();
            let message = match &header_or_bid {
                PartialHeaderOrBid::PartialHeader(header) => PubsubPartialMessage::DataColumnFulu {
                    column: Arc::new(PartialDataColumnFulu {
                        block_root,
                        index: *col_idx,
                        sidecar: PartialDataColumnSidecarFulu {
                            cells_present_bitmap,
                            column: VariableList::empty(),
                            kzg_proofs: VariableList::empty(),
                            header: None.into(),
                        },
                    }),
                    request_cells,
                    header: header.clone(),
                },
                PartialHeaderOrBid::Bid(_) => PubsubPartialMessage::DataColumnGloas {
                    column: Arc::new(PartialDataColumnGloas {
                        block_root,
                        slot: header_or_bid.slot(),
                        index: *col_idx,
                        sidecar: PartialDataColumnSidecarGloas {
                            cells_present_bitmap,
                            column: ProgressiveVariableList::empty(),
                            kzg_proofs: ProgressiveVariableList::empty(),
                        },
                    }),
                    request_cells,
                },
            };
            messages.push(message);
        }

        if !messages.is_empty() {
            debug!(
                block = %block_root,
                count = messages.len(),
                "Publishing all partials"
            );
            self.send_network_message(NetworkMessage::PublishPartialColumns { messages });
        } else {
            // This should not happen, as any custody columns will have at least an empty
            // partial published.
            warn!(block = %block_root, "No partials to publish");
        }
    }

    /// Attempts to reconstruct all data columns if the conditions checked in
    /// [`DataAvailabilityCheckerInner::check_and_set_reconstruction_started`] are satisfied.
    #[instrument(level = "debug", skip_all, fields(?block_root))]
    async fn attempt_data_column_reconstruction(self: &Arc<Self>, slot: Slot, block_root: Hash256) {
        let result = self.chain.reconstruct_data_columns(slot, block_root).await;

        match result {
            Ok(Some((availability_processing_status, data_columns_to_publish))) => {
                self.publish_data_columns_gradually(data_columns_to_publish, block_root);
                match &availability_processing_status {
                    AvailabilityProcessingStatus::Imported(_, hash) => {
                        debug!(
                            result = "imported block and custody columns",
                            block_hash = %hash,
                            "Block components available via reconstruction"
                        );
                        self.chain.recompute_head_at_current_slot().await;
                    }
                    AvailabilityProcessingStatus::MissingComponents(_, _) => {
                        debug!(
                            result = "imported all custody columns",
                            %block_root,
                            "Block components still missing block after reconstruction"
                        );
                    }
                }
            }
            Ok(None) => {
                // reason is tracked via the `KZG_DATA_COLUMN_RECONSTRUCTION_INCOMPLETE_TOTAL` metric
                trace!(
                    %block_root,
                    "Reconstruction not required for block"
                );
            }
            Err(BlockError::DuplicateFullyImported(_)) => {
                debug!("Block already imported in parallel with reconstruction");
            }
            Err(e) => {
                error!(
                    %block_root,
                    error = ?e,
                    "Error during data column reconstruction"
                );
            }
        }
    }

    /// This function gradually publishes data columns to the network in randomised batches.
    ///
    /// This is an optimisation to reduce outbound bandwidth and ensures each column is published
    /// by some nodes on the network as soon as possible. Our hope is that some columns arrive from
    /// other nodes in the meantime, obviating the need for us to publish them. If no other
    /// publisher exists for a column, it will eventually get published here.
    #[instrument(level="debug", skip_all, fields(?block_root, data_column_count=data_columns_to_publish.len()))]
    fn publish_data_columns_gradually(
        self: &Arc<Self>,
        mut data_columns_to_publish: DataColumnSidecarList<T::EthSpec>,
        block_root: Hash256,
    ) {
        let self_clone = self.clone();

        self.executor.spawn(
            async move {
                let chain = self_clone.chain.clone();
                let publish_fn = |columns: DataColumnSidecarList<T::EthSpec>| {
                    self_clone.send_network_message(NetworkMessage::Publish {
                        messages: columns
                            .into_iter()
                            .map(|d| {
                                let subnet =
                                    DataColumnSubnetId::from_column_index(*d.index(), &chain.spec);
                                PubsubMessage::DataColumnSidecar(Box::new((subnet, d)))
                            })
                            .collect(),
                    });
                };

                // Permute the columns and split them into batches.
                // The hope is that we won't need to publish some columns because we will receive them
                // on gossip from other nodes.
                data_columns_to_publish.shuffle(&mut rand::rng());

                let blob_publication_batch_interval = chain.config.blob_publication_batch_interval;
                let blob_publication_batches = chain.config.blob_publication_batches;
                let number_of_columns = T::EthSpec::number_of_columns();
                let batch_size = number_of_columns / blob_publication_batches;
                let mut publish_count = 0usize;

                for batch in data_columns_to_publish.chunks(batch_size) {
                    let publishable = batch
                        .iter()
                        .filter_map(|col| match observe_gossip_data_column(col, &chain) {
                            Ok(()) => Some(col.clone()),
                            Err(GossipDataColumnError::PriorKnown { .. }) => None,
                            Err(e) => {
                                warn!(
                                    error = ?e,
                                    "Previously verified data column is invalid"
                                );
                                None
                            }
                        })
                        .collect::<Vec<_>>();

                    if !publishable.is_empty() {
                        debug!(
                            publish_count = publishable.len(),
                            ?block_root,
                            "Publishing data column batch"
                        );
                        publish_count += publishable.len();
                        publish_fn(publishable);
                    }

                    tokio::time::sleep(blob_publication_batch_interval).await;
                }

                debug!(
                    batch_size,
                    batch_interval = blob_publication_batch_interval.as_millis(),
                    data_columns_to_publish_count = data_columns_to_publish.len(),
                    publish_count,
                    ?block_root,
                    "Batch data column publishing complete"
                )
            },
            "gradual_data_column_publication",
        );
    }
}

pub(crate) type TestBeaconChainType<E> = Witness<ManualSlotClock, E, MemoryStore, MemoryStore>;

impl<E: EthSpec> NetworkBeaconProcessor<TestBeaconChainType<E>> {
    // Instantiates a mostly non-functional version of `Self` and returns the
    // event receiver that would normally go to the beacon processor. This is
    // useful for testing that messages are actually being sent to the beacon
    // processor (but not much else).
    pub fn null_for_testing(
        network_globals: Arc<NetworkGlobals<E>>,
        sync_tx: UnboundedSender<SyncMessage<E>>,
        chain: Arc<BeaconChain<TestBeaconChainType<E>>>,
        executor: TaskExecutor,
    ) -> (Self, mpsc::Receiver<BeaconWorkEvent<E>>) {
        let (processor, beacon_processor_rx, _network_rx) =
            Self::null_for_testing_with_network_receiver(network_globals, sync_tx, chain, executor);

        (processor, beacon_processor_rx)
    }

    fn null_for_testing_with_network_receiver(
        network_globals: Arc<NetworkGlobals<E>>,
        sync_tx: UnboundedSender<SyncMessage<E>>,
        chain: Arc<BeaconChain<TestBeaconChainType<E>>>,
        executor: TaskExecutor,
    ) -> (
        Self,
        mpsc::Receiver<BeaconWorkEvent<E>>,
        mpsc::UnboundedReceiver<NetworkMessage<E>>,
    ) {
        let BeaconProcessorChannels {
            beacon_processor_tx,
            beacon_processor_rx,
        } = <_>::default();

        let (network_tx, network_rx) = mpsc::unbounded_channel();

        let network_beacon_processor = Self {
            beacon_processor_send: beacon_processor_tx,
            duplicate_cache: DuplicateCache::default(),
            chain,
            network_tx,
            sync_tx,
            network_globals,
            invalid_block_storage: InvalidBlockStorage::Disabled,
            executor,
        };

        (network_beacon_processor, beacon_processor_rx, network_rx)
    }

    /// Constructs a mostly non-functional `NetworkBeaconProcessor` from a test harness,
    /// suitable for directly calling gossip processing methods in tests.
    pub fn null_from_harness(harness: &BeaconChainHarness<EphemeralHarnessType<E>>) -> Self {
        Self::null_from_harness_with_network_receiver(harness).0
    }

    /// Constructs a mostly non-functional `NetworkBeaconProcessor` and returns its network event
    /// receiver so tests can observe messages sent to the network service.
    pub fn null_from_harness_with_network_receiver(
        harness: &BeaconChainHarness<EphemeralHarnessType<E>>,
    ) -> (Self, mpsc::UnboundedReceiver<NetworkMessage<E>>) {
        let network_globals = NetworkGlobals::new_test_globals(
            vec![],
            Arc::new(NetworkConfig::default()),
            harness.spec.clone(),
        );

        let (processor, _beacon_processor_rx, network_rx) =
            Self::null_for_testing_with_network_receiver(
                Arc::new(network_globals),
                mpsc::unbounded_channel().0,
                harness.chain.clone(),
                harness.runtime.task_executor.clone(),
            );

        (processor, network_rx)
    }
}
