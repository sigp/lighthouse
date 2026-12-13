use crate::{
    metrics::{self, register_process_result_metrics},
    network_beacon_processor::{InvalidBlockStorage, NetworkBeaconProcessor},
    service::NetworkMessage,
    sync::SyncMessage,
};
use beacon_chain::block_verification_types::AsBlock;
use beacon_chain::data_column_verification::{
    GossipDataColumnError, GossipPartialDataColumnError, GossipVerifiedDataColumn,
    GossipVerifiedPartialDataColumn, PartialColumnVerificationResult,
};
use beacon_chain::execution_proof_verification::{Error as ExecutionProofError, ProofSource};
use beacon_chain::fetch_blobs::PartialHeaderOrBid;
use beacon_chain::inclusion_list_store::InsertOutcome;
use beacon_chain::inclusion_list_verification::InclusionListVerificationError;
use beacon_chain::kzg_utils::min_columns_for_reconstruction;
use beacon_chain::partial_data_column_assembler::UpdatedPartials;
use beacon_chain::payload_bid_verification::PayloadBidError;
use beacon_chain::payload_envelope_verification::{
    EnvelopeError, EnvelopeSource, gossip_verified_envelope::GossipVerifiedEnvelope,
};
use beacon_chain::proposer_preferences_verification::ProposerPreferencesError;
use beacon_chain::store::Error;
use beacon_chain::{
    AvailabilityProcessingStatus, BeaconChainError, BeaconChainTypes, BlockError, ExitInvalid,
    ExitValidationError, ForkChoiceError, GossipVerifiedBlock, NotifyExecutionLayer, PqGossipKind,
    PqValidationOutcome,
    attestation_verification::{
        self, Error as AttnError, VerifiedAggregatedAttestation, VerifiedAttestation,
    },
    data_availability_checker::AvailabilityCheckErrorCategory,
    light_client_finality_update_verification::Error as LightClientFinalityUpdateError,
    light_client_optimistic_update_verification::Error as LightClientOptimisticUpdateError,
    observed_operations::ObservationOutcome,
    payload_attestation_verification::{
        Error as PayloadAttestationError, VerifiedPayloadAttestationMessage,
    },
    sync_committee_verification::{self, Error as SyncCommitteeError},
    validator_monitor::{get_block_delay_ms, get_slot_delay_ms},
};
use beacon_processor::{Work, WorkEvent};
use lighthouse_network::{
    Client, GossipTopic, MessageAcceptance, MessageId, PeerAction, PeerId, PubsubMessage,
    PubsubPartialMessage, ReportSource,
};
use logging::crit;
use operation_pool::ReceivedPreCapella;
use pq_measurement::bandwidth::protocol::{Alias, gossipsub_capture};
use pq_prover::Statement;
use slot_clock::SlotClock;
use ssz::Encode;
use std::fs;
use std::io::Write;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use store::hot_cold_store::HotColdDBError;
use tokio::sync::oneshot;
use tracing::{Span, debug, error, info, instrument, trace, warn};
use types::{
    AggregateId, Attestation, AttestationData, AttestationRef, AttesterSlashing, ColumnIndex,
    DataColumnSidecar, DataColumnSubnetId, EthSpec, Hash256, IndexedAttestation,
    LightClientFinalityUpdate, LightClientOptimisticUpdate, PartialDataColumn,
    PayloadAttestationMessageGloas, ProposerSlashingBase, SignedAggregateAndProof,
    SignedAggregateHeader, SignedBeaconBlock, SignedBlsToExecutionChange,
    SignedContributionAndProof, SignedExecutionPayloadBid, SignedExecutionPayloadEnvelopeGloas,
    SignedInclusionList, SignedProposerPreferencesGloas, SignedVoluntaryExit, SingleAttestation,
    Slot, SubnetId, SyncCommitteeMessage, SyncSubnetId, block::BlockImportSource, data::CellBitmap,
    execution::SignedExecutionProofEnvelope,
};

use beacon_processor::work_reprocessing_queue::QueuedColumnReconstruction;
use beacon_processor::{
    DuplicateCache, GossipAggregatePackage, GossipAttestationBatch,
    work_reprocessing_queue::{
        QueuedAggregate, QueuedGossipBlock, QueuedGossipDataColumn, QueuedGossipEnvelope,
        QueuedLightClientUpdate, QueuedPayloadAttestation, QueuedUnaggregate,
        ReprocessQueueMessage,
    },
};

/// Set to `true` to introduce stricter penalties for peers who send some types of late consensus
/// messages.
const STRICT_LATE_MESSAGE_PENALTIES: bool = false;

/// Tracks which kinds of attestation re-processing are still permitted for a gossip attestation
/// or aggregate.
///
/// A new attestation may be re-queued for an unknown block, then (post-Gloas) for an unknown
/// payload envelope, and finally not at all. Each re-queue narrows the allowance to the next
/// variant.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReprocessAllowance {
    /// Re-queue for either an unknown block or an unknown payload envelope.
    BlockAndPayload,
    /// Re-queue only for an unknown block
    BlockOnly,
    /// Re-queue only for an unknown payload envelope (already re-queued once for the block).
    PayloadOnly,
    /// Do not re-queue again.
    None,
}

impl ReprocessAllowance {
    /// Whether the attestation may be re-queued for an unknown block.
    fn allows_block(self) -> bool {
        matches!(
            self,
            ReprocessAllowance::BlockAndPayload | ReprocessAllowance::BlockOnly
        )
    }

    /// Whether the attestation may be re-queued for an unknown payload envelope.
    fn allows_payload(self) -> bool {
        matches!(
            self,
            ReprocessAllowance::BlockAndPayload | ReprocessAllowance::PayloadOnly
        )
    }

    /// Re-queuing always narrows the allowance so a message can't loop indefinitely.
    fn next_requeue(self) -> Self {
        match self {
            ReprocessAllowance::BlockAndPayload => ReprocessAllowance::PayloadOnly,
            ReprocessAllowance::BlockOnly
            | ReprocessAllowance::PayloadOnly
            | ReprocessAllowance::None => ReprocessAllowance::None,
        }
    }
}

/// What the validation of the header of an aggregate found, as received over waggle with a chunk
/// of its proof (EIP-8529).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AggregateHeaderVerdict {
    /// The header is valid: the chunks of the proof can be verified against it.
    Valid,
    /// The same verification, with the native ordered committee for the WAP experiment.
    ValidWithAssignment(types::Hash256),
    /// A [REJECT] check failed: the header is dropped, and its sender is to be penalized.
    Rejected,
    /// The header could not be verified: it is dropped, and its sender is not penalized.
    Ignored,
}

/// What became of an aggregate whose proof was reassembled from the chunks received over waggle
/// (EIP-8529).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WaggleAggregateOutcome {
    /// The aggregate passed the gossip validation, and was imported.
    Valid,
    /// The aggregate is of no use, e.g. as a valid aggregate with all of its attesters is known.
    Ignored,
    /// A [REJECT] check failed, e.g. as the proof is invalid.
    Invalid,
}

/// An attestation that has been validated by the `BeaconChain`.
///
/// Since this struct implements `beacon_chain::VerifiedAttestation`, it would be a logic error to
/// construct this from components which have not passed `BeaconChain` validation.
struct VerifiedUnaggregate<T: BeaconChainTypes> {
    attestation: Box<Attestation<T::EthSpec>>,
    indexed_attestation: IndexedAttestation<T::EthSpec>,
}

/// This implementation allows `Self` to be imported to fork choice and other functions on the
/// `BeaconChain`.
impl<T: BeaconChainTypes> VerifiedAttestation<T> for VerifiedUnaggregate<T> {
    fn attestation(&self) -> AttestationRef<'_, T::EthSpec> {
        self.attestation.to_ref()
    }

    fn indexed_attestation(&self) -> &IndexedAttestation<T::EthSpec> {
        &self.indexed_attestation
    }

    fn into_attestation_and_indices(self) -> (Attestation<T::EthSpec>, Vec<u64>) {
        let attestation = *self.attestation;
        let attesting_indices = self.indexed_attestation.attesting_indices_to_vec();
        (attestation, attesting_indices)
    }
}

/// An attestation that failed validation by the `BeaconChain`.
struct RejectedUnaggregate {
    attestation: Box<SingleAttestation>,
    error: AttnError,
}

/// An aggregate that has been validated by the `BeaconChain`.
///
/// Since this struct implements `beacon_chain::VerifiedAttestation`, it would be a logic error to
/// construct this from components which have not passed `BeaconChain` validation.
struct VerifiedAggregate<T: BeaconChainTypes> {
    signed_aggregate: Box<SignedAggregateAndProof<T::EthSpec>>,
    indexed_attestation: IndexedAttestation<T::EthSpec>,
    pq_statement: Option<Statement>,
}

/// This implementation allows `Self` to be imported to fork choice and other functions on the
/// `BeaconChain`.
impl<T: BeaconChainTypes> VerifiedAttestation<T> for VerifiedAggregate<T> {
    fn attestation(&self) -> AttestationRef<'_, T::EthSpec> {
        self.signed_aggregate.message().aggregate()
    }

    fn indexed_attestation(&self) -> &IndexedAttestation<T::EthSpec> {
        &self.indexed_attestation
    }

    fn pq_statement(&self) -> Option<&Statement> {
        self.pq_statement.as_ref()
    }

    /// Efficient clone-free implementation that moves out of the `Box`.
    fn into_attestation_and_indices(self) -> (Attestation<T::EthSpec>, Vec<u64>) {
        let attestation = self.signed_aggregate.into_attestation();
        let attesting_indices = self.indexed_attestation.attesting_indices_to_vec();
        (attestation, attesting_indices)
    }
}

/// An attestation that failed validation by the `BeaconChain`.
struct RejectedAggregate<E: EthSpec> {
    signed_aggregate: Box<SignedAggregateAndProof<E>>,
    error: AttnError,
}

/// Data for an aggregated or unaggregated attestation that failed verification.
enum FailedAtt<E: EthSpec> {
    Unaggregate {
        attestation: Box<SingleAttestation>,
        subnet_id: SubnetId,
        should_import: bool,
        seen_timestamp: Duration,
        received_at: Option<Instant>,
    },
    Aggregate {
        attestation: Box<SignedAggregateAndProof<E>>,
        seen_timestamp: Duration,
        received_at: Option<Instant>,
    },
}

impl<E: EthSpec> FailedAtt<E> {
    pub fn beacon_block_root(&self) -> &Hash256 {
        &self.attestation_data().beacon_block_root
    }

    pub fn kind(&self) -> &'static str {
        match self {
            FailedAtt::Unaggregate { .. } => "unaggregated",
            FailedAtt::Aggregate { .. } => "aggregated",
        }
    }

    pub fn attestation_data(&self) -> &AttestationData {
        match self {
            FailedAtt::Unaggregate { attestation, .. } => attestation.data(),
            FailedAtt::Aggregate { attestation, .. } => attestation.message().aggregate().data(),
        }
    }
}

fn validation_stamp() -> (Instant, u64) {
    let instant = Instant::now();
    let wall = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    (instant, u64::try_from(wall.as_nanos()).unwrap_or(u64::MAX))
}

fn pq_validation_outcome(
    error: Option<&AttnError>,
    allowance: ReprocessAllowance,
) -> PqValidationOutcome {
    match error {
        None => PqValidationOutcome::Accepted,
        Some(
            AttnError::AggregatorAlreadyKnown(_)
            | AttnError::PriorAttestationKnown { .. }
            | AttnError::AttestationSupersetKnown(_),
        ) => PqValidationOutcome::Duplicate,
        Some(AttnError::UnknownHeadBlock { .. }) if allowance.allows_block() => {
            PqValidationOutcome::Deferred
        }
        Some(AttnError::UnknownPayloadEnvelope { .. }) if allowance.allows_payload() => {
            PqValidationOutcome::Deferred
        }
        Some(AttnError::UnknownHeadBlock { .. } | AttnError::UnknownPayloadEnvelope { .. }) => {
            PqValidationOutcome::Ignored
        }
        Some(_) => PqValidationOutcome::Rejected,
    }
}

impl<T: BeaconChainTypes> NetworkBeaconProcessor<T> {
    /* Auxiliary functions */

    /// Penalizes a peer for misbehaviour.
    fn gossip_penalize_peer(&self, peer_id: PeerId, action: PeerAction, msg: &'static str) {
        self.send_network_message(NetworkMessage::ReportPeer {
            peer_id,
            action,
            source: ReportSource::Gossipsub,
            msg,
        })
    }

    /// Send a message on `message_tx` that the `message_id` sent by `peer_id` should be propagated on
    /// the gossip network.
    ///
    /// Creates a log if there is an internal error.
    /// Propagates the result of the validation for the given message to the network. If the result
    /// is valid the message gets forwarded to other peers.
    pub(crate) fn propagate_validation_result(
        &self,
        message_id: MessageId,
        propagation_source: PeerId,
        validation_result: MessageAcceptance,
    ) {
        let (outcome, reason) = match validation_result {
            MessageAcceptance::Accept => ("accepted", "none"),
            MessageAcceptance::Reject => ("rejected", "invalid"),
            MessageAcceptance::Ignore => ("ignored", "other"),
        };
        pq_measurement::cl::verdict(&message_id.0, outcome, reason);
        self.send_validation_result(message_id, propagation_source, validation_result);
    }

    fn send_validation_result(
        &self,
        message_id: MessageId,
        propagation_source: PeerId,
        validation_result: MessageAcceptance,
    ) {
        self.send_network_message(NetworkMessage::ValidationResult {
            propagation_source,
            message_id,
            validation_result,
        })
    }

    /// Send a message on `message_tx` that `peer_id` has sent an invalid partial message and should
    /// be penalized.
    pub(crate) fn propagate_partial_validation_failure(
        &self,
        propagation_source: PeerId,
        gossip_topic: GossipTopic,
    ) {
        self.send_network_message(NetworkMessage::PartialValidationFailure {
            propagation_source,
            gossip_topic,
        })
    }

    /* Processing functions */

    /// Process the unaggregated attestation received from the gossip network and:
    ///
    /// - If it passes gossip propagation criteria, tell the network thread to forward it.
    /// - Attempt to apply it to fork choice.
    /// - Attempt to add it to the naive aggregation pool.
    ///
    /// Raises a log if there are errors.
    #[allow(clippy::too_many_arguments)]
    pub fn process_gossip_attestation(
        self: Arc<Self>,
        message_id: MessageId,
        peer_id: PeerId,
        attestation: Box<SingleAttestation>,
        subnet_id: SubnetId,
        should_import: bool,
        reprocess_allowance: ReprocessAllowance,
        seen_timestamp: Duration,
        received_at: Option<Instant>,
    ) {
        let verified = self
            .chain
            .verify_unaggregated_attestation_for_gossip(&attestation, Some(subnet_id));
        if matches!(attestation.as_ref(), SingleAttestation::Pq(_)) {
            let (completed, wall) = validation_stamp();
            self.chain.record_pq_gossip_validation(
                PqGossipKind::Individual,
                || message_id.to_string(),
                attestation.data().slot,
                received_at,
                completed,
                wall,
                pq_validation_outcome(verified.as_ref().err(), reprocess_allowance),
            );
        }
        let result = match verified {
            Ok(verified_attestation) => {
                verified_attestation.observe_pq_network_signature(&self.chain);
                let attestation =
                    Box::new(verified_attestation.attestation().clone_as_attestation());
                Ok(VerifiedUnaggregate {
                    indexed_attestation: verified_attestation.into_indexed_attestation(),
                    attestation,
                })
            }
            Err(error) => Err(RejectedUnaggregate { attestation, error }),
        };

        self.process_gossip_attestation_result(
            result,
            message_id,
            peer_id,
            subnet_id,
            reprocess_allowance,
            should_import,
            seen_timestamp,
            received_at,
        );
    }

    pub fn process_gossip_attestation_batch(
        self: Arc<Self>,
        packages: GossipAttestationBatch,
        reprocess_allowance: ReprocessAllowance,
    ) {
        let attestations_and_subnets = packages
            .iter()
            .map(|package| (package.attestation.as_ref(), Some(package.subnet_id)));

        let mut stamps = Vec::new();
        let results = match self
            .chain
            .batch_verify_unaggregated_attestations_for_gossip_observed(
                attestations_and_subnets,
                |index, result| {
                    stamps.push((index, validation_stamp()));
                    if let Ok(verified) = result {
                        verified.observe_pq_network_signature(&self.chain);
                    }
                },
            ) {
            Ok(results) => results,
            Err(e) => {
                error!(
                    error = ?e,
                    "Batch unagg. attn verification failed"
                );
                return;
            }
        };

        // Sanity check.
        if results.len() != packages.len() {
            // The log is `crit` since in this scenario we might be penalizing/rewarding the wrong
            // peer.
            crit!(
                results = results.len(),
                packages = packages.len(),
                "Batch attestation result mismatch"
            );
        }

        for ((index, (completed, wall)), (result, package)) in
            stamps.into_iter().zip(results.iter().zip(&packages))
        {
            debug_assert!(index < packages.len());
            if matches!(package.attestation.as_ref(), SingleAttestation::Pq(_)) {
                self.chain.record_pq_gossip_validation(
                    PqGossipKind::Individual,
                    || package.message_id.to_string(),
                    package.attestation.data().slot,
                    package.received_at,
                    completed,
                    wall,
                    pq_validation_outcome(result.as_ref().err(), reprocess_allowance),
                );
            }
        }

        // Map the results into a new `Vec` so that `results` no longer holds a reference to
        // `packages`.
        #[allow(clippy::needless_collect)] // The clippy suggestion fails the borrow checker.
        let results = results
            .into_iter()
            .map(|result| {
                result.map(|verified| {
                    let attestation = verified.attestation().clone_as_attestation();
                    (verified.into_indexed_attestation(), attestation)
                })
            })
            .collect::<Vec<_>>();

        for (result, package) in results.into_iter().zip(packages) {
            let result = match result {
                Ok((indexed_attestation, attestation)) => Ok(VerifiedUnaggregate {
                    indexed_attestation,
                    attestation: Box::new(attestation),
                }),
                Err(error) => Err(RejectedUnaggregate {
                    attestation: package.attestation,
                    error,
                }),
            };

            self.process_gossip_attestation_result(
                result,
                package.message_id,
                package.peer_id,
                package.subnet_id,
                reprocess_allowance,
                package.should_import,
                package.seen_timestamp,
                package.received_at,
            );
        }
    }

    // Clippy warning is is ignored since the arguments are all of a different type (i.e., they
    // cant' be mixed-up) and creating a struct would result in more complexity.
    #[allow(clippy::too_many_arguments)]
    fn process_gossip_attestation_result(
        self: &Arc<Self>,
        result: Result<VerifiedUnaggregate<T>, RejectedUnaggregate>,
        message_id: MessageId,
        peer_id: PeerId,
        subnet_id: SubnetId,
        reprocess_allowance: ReprocessAllowance,
        should_import: bool,
        seen_timestamp: Duration,
        received_at: Option<Instant>,
    ) {
        match result {
            Ok(verified_attestation) => {
                let indexed_attestation = &verified_attestation.indexed_attestation;
                let beacon_block_root = indexed_attestation.data().beacon_block_root;

                // Register the attestation with any monitored validators.
                self.chain
                    .validator_monitor
                    .read()
                    .register_gossip_unaggregated_attestation(
                        seen_timestamp,
                        indexed_attestation,
                        &self.chain.slot_clock,
                    );

                // If the attestation is still timely, propagate it.
                self.propagate_attestation_if_timely(
                    verified_attestation.attestation(),
                    message_id,
                    peer_id,
                );

                if !should_import {
                    return;
                }

                metrics::inc_counter(
                    &metrics::BEACON_PROCESSOR_UNAGGREGATED_ATTESTATION_VERIFIED_TOTAL,
                );

                if let Err(e) = self
                    .chain
                    .apply_attestation_to_fork_choice(&verified_attestation)
                {
                    match e {
                        BeaconChainError::ForkChoiceError(ForkChoiceError::InvalidAttestation(
                            e,
                        )) => {
                            debug!(
                                reason = ?e,
                                %peer_id,
                                ?beacon_block_root,
                                "Attestation invalid for fork choice"
                            )
                        }
                        e => error!(
                            reason = ?e,
                            %peer_id,
                            ?beacon_block_root,
                            "Error applying attestation to fork choice"
                        ),
                    }
                }

                if let Err(e) = self
                    .chain
                    .add_to_naive_aggregation_pool(&verified_attestation)
                {
                    debug!(
                        reason = ?e,
                        %peer_id,
                        ?beacon_block_root,
                        "Attestation invalid for agg pool"
                    )
                }

                metrics::inc_counter(
                    &metrics::BEACON_PROCESSOR_UNAGGREGATED_ATTESTATION_IMPORTED_TOTAL,
                );
            }
            Err(RejectedUnaggregate { attestation, error }) => {
                self.handle_attestation_verification_failure(
                    peer_id,
                    message_id,
                    FailedAtt::Unaggregate {
                        attestation,
                        subnet_id,
                        should_import,
                        seen_timestamp,
                        received_at,
                    },
                    reprocess_allowance,
                    error,
                    seen_timestamp,
                );
            }
        }
    }

    /// Process the aggregated attestation received from the gossip network and:
    ///
    /// - If it passes gossip propagation criteria, tell the network thread to forward it.
    /// - Attempt to apply it to fork choice.
    /// - Attempt to add it to the block inclusion pool.
    ///
    /// Raises a log if there are errors.
    pub fn process_gossip_aggregate(
        self: Arc<Self>,
        message_id: MessageId,
        peer_id: PeerId,
        aggregate: Box<SignedAggregateAndProof<T::EthSpec>>,
        reprocess_allowance: ReprocessAllowance,
        seen_timestamp: Duration,
        received_at: Option<Instant>,
    ) {
        let beacon_block_root = aggregate.message().aggregate().data().beacon_block_root;

        let measurement_id =
            pq_measurement::global().map(|_| format!("0x{}", hex::encode(&message_id.0)));
        let measurement_scope = measurement_id
            .as_deref()
            .and_then(pq_measurement::gossip::started);
        let verified = self
            .chain
            .verify_aggregated_attestation_for_gossip(&aggregate);
        if let Some(id) = &measurement_id {
            pq_measurement::gossip::finished(id);
        }
        drop(measurement_scope);
        if matches!(aggregate.as_ref(), SignedAggregateAndProof::Pq(_)) {
            let (completed, wall) = validation_stamp();
            self.chain.record_pq_gossip_validation(
                PqGossipKind::Aggregate,
                || message_id.to_string(),
                aggregate.message().aggregate().data().slot,
                received_at,
                completed,
                wall,
                pq_validation_outcome(verified.as_ref().err(), reprocess_allowance),
            );
        }
        let result = match verified {
            Ok(verified_aggregate) => {
                let (indexed_attestation, pq_statement) = verified_aggregate.into_verified_parts();
                Ok(VerifiedAggregate {
                    indexed_attestation,
                    pq_statement,
                    signed_aggregate: aggregate,
                })
            }
            Err(error) => Err(RejectedAggregate {
                signed_aggregate: aggregate,
                error,
            }),
        };

        self.process_gossip_aggregate_result(
            result,
            beacon_block_root,
            message_id,
            peer_id,
            reprocess_allowance,
            seen_timestamp,
            received_at,
        );
    }

    pub fn process_gossip_aggregate_batch(
        self: Arc<Self>,
        packages: Vec<GossipAggregatePackage<T::EthSpec>>,
        reprocess_allowance: ReprocessAllowance,
    ) {
        let aggregates = packages.iter().map(|package| package.aggregate.as_ref());

        let mut stamps = Vec::new();
        let mut measurement_scope = None;
        let results = match self
            .chain
            .batch_verify_aggregated_attestations_for_gossip_observed(
                aggregates,
                |index, starting| {
                    if let Some(package) = packages.get(index) {
                        if pq_measurement::global().is_some() {
                            let id = format!("0x{}", hex::encode(&package.message_id.0));
                            if starting {
                                measurement_scope = pq_measurement::gossip::started(&id);
                            } else {
                                pq_measurement::gossip::finished(&id);
                                measurement_scope.take();
                            }
                        }
                    }
                    if !starting {
                        stamps.push((index, validation_stamp()));
                    }
                },
            ) {
            Ok(results) => results,
            Err(e) => {
                error!(
                    error = ?e,
                    "Batch agg. attn verification failed"
                );
                return;
            }
        };

        // Sanity check.
        if results.len() != packages.len() {
            // The log is `crit` since in this scenario we might be penalizing/rewarding the wrong
            // peer.
            crit!(
                results = results.len(),
                packages = packages.len(),
                "Batch agg. attestation result mismatch"
            );
        }

        for ((index, (completed, wall)), (result, package)) in
            stamps.into_iter().zip(results.iter().zip(&packages))
        {
            debug_assert!(index < packages.len());
            if matches!(package.aggregate.as_ref(), SignedAggregateAndProof::Pq(_)) {
                self.chain.record_pq_gossip_validation(
                    PqGossipKind::Aggregate,
                    || package.message_id.to_string(),
                    package.aggregate.message().aggregate().data().slot,
                    package.received_at,
                    completed,
                    wall,
                    pq_validation_outcome(result.as_ref().err(), reprocess_allowance),
                );
            }
        }

        // Map the results into a new `Vec` so that `results` no longer holds a reference to
        // `packages`.
        #[allow(clippy::needless_collect)] // The clippy suggestion fails the borrow checker.
        let results = results
            .into_iter()
            .map(|result| {
                result.map(
                    attestation_verification::VerifiedAggregatedAttestation::into_verified_parts,
                )
            })
            .collect::<Vec<_>>();

        for (result, package) in results.into_iter().zip(packages) {
            let result = match result {
                Ok((indexed_attestation, pq_statement)) => Ok(VerifiedAggregate {
                    indexed_attestation,
                    pq_statement,
                    signed_aggregate: package.aggregate,
                }),
                Err(error) => Err(RejectedAggregate {
                    signed_aggregate: package.aggregate,
                    error,
                }),
            };

            self.process_gossip_aggregate_result(
                result,
                package.beacon_block_root,
                package.message_id,
                package.peer_id,
                reprocess_allowance,
                package.seen_timestamp,
                package.received_at,
            );
        }
    }

    fn process_gossip_aggregate_result(
        self: &Arc<Self>,
        result: Result<VerifiedAggregate<T>, RejectedAggregate<T::EthSpec>>,
        beacon_block_root: Hash256,
        message_id: MessageId,
        peer_id: PeerId,
        reprocess_allowance: ReprocessAllowance,
        seen_timestamp: Duration,
        received_at: Option<Instant>,
    ) {
        let measurement_id =
            pq_measurement::global().map(|_| format!("0x{}", hex::encode(&message_id.0)));
        match result {
            Ok(verified_aggregate) => {
                let pq_gossip_id = verified_aggregate
                    .pq_statement
                    .is_some()
                    .then(|| message_id.clone());

                // If the attestation is still timely, propagate it.
                self.propagate_attestation_if_timely(
                    verified_aggregate.attestation(),
                    message_id,
                    peer_id,
                );

                self.import_verified_aggregate(
                    verified_aggregate,
                    peer_id,
                    beacon_block_root,
                    seen_timestamp,
                    measurement_id.as_deref(),
                    || {
                        pq_gossip_id
                            .as_ref()
                            .map_or_else(String::new, ToString::to_string)
                    },
                );
            }
            Err(RejectedAggregate {
                signed_aggregate,
                error,
            }) => {
                if let Some(id) = &measurement_id {
                    let disposition = match pq_validation_outcome(Some(&error), reprocess_allowance)
                    {
                        PqValidationOutcome::Duplicate => Some(("ignored", "duplicate")),
                        PqValidationOutcome::Deferred => None,
                        PqValidationOutcome::Ignored => Some(("ignored", "missing_state")),
                        _ => Some(("rejected", "invalid")),
                    };
                    if let Some((outcome, reason)) = disposition {
                        pq_measurement::gossip::validation_failed(id, outcome, reason);
                    }
                }
                // Report the failure to gossipsub
                self.handle_attestation_verification_failure(
                    peer_id,
                    message_id,
                    FailedAtt::Aggregate {
                        attestation: signed_aggregate,
                        seen_timestamp,
                        received_at,
                    },
                    reprocess_allowance,
                    error,
                    seen_timestamp,
                );
            }
        }
    }

    /// Imports an aggregate that passed the gossip validation: registers it with the validator
    /// monitor, applies it to fork choice, and adds it to the block inclusion pool.
    ///
    /// `peer_id` is the peer the aggregate was received from, for the logs. `gossip_id` names
    /// the aggregate to the measurement of the block inclusion pool.
    fn import_verified_aggregate(
        self: &Arc<Self>,
        verified_aggregate: VerifiedAggregate<T>,
        peer_id: PeerId,
        beacon_block_root: Hash256,
        seen_timestamp: Duration,
        measurement_id: Option<&str>,
        gossip_id: impl Fn() -> String,
    ) {
        // Register the attestation with any monitored validators.
        self.chain
            .validator_monitor
            .read()
            .register_gossip_aggregated_attestation(
                seen_timestamp,
                &verified_aggregate.signed_aggregate,
                &verified_aggregate.indexed_attestation,
                &self.chain.slot_clock,
                &self.chain.spec,
            );

        metrics::inc_counter(&metrics::BEACON_PROCESSOR_AGGREGATED_ATTESTATION_VERIFIED_TOTAL);

        if let Err(e) = self
            .chain
            .apply_attestation_to_fork_choice(&verified_aggregate)
        {
            match e {
                BeaconChainError::ForkChoiceError(ForkChoiceError::InvalidAttestation(e)) => {
                    debug!(
                        reason = ?e,
                        %peer_id,
                        ?beacon_block_root,
                        "Aggregate invalid for fork choice"
                    )
                }
                e => error!(
                    reason = ?e,
                    %peer_id,
                    ?beacon_block_root,
                    "Error applying aggregate to fork choice"
                ),
            }
        }

        if let Err(e) = self.chain.add_gossip_to_block_inclusion_pool(
            verified_aggregate,
            gossip_id,
            measurement_id,
        ) {
            if let Some(id) = measurement_id {
                pq_measurement::gossip::pool_error(id);
            }
            debug!(
                reason = ?e,
                %peer_id,
                ?beacon_block_root,
                "Attestation invalid for op pool"
            )
        }

        metrics::inc_counter(&metrics::BEACON_PROCESSOR_AGGREGATED_ATTESTATION_IMPORTED_TOTAL);
    }

    /// Verifies the header of an aggregate, as received over waggle with a chunk of its proof
    /// (EIP-8529).
    ///
    /// These are the checks of the gossip validation of an aggregate that its header is enough
    /// for. The rest of them are made by `Self::process_waggle_aggregate`, once the proof is
    /// complete.
    pub fn process_waggle_aggregate_header(
        self: &Arc<Self>,
        signed_header: &SignedAggregateHeader<T::EthSpec>,
    ) -> AggregateHeaderVerdict {
        let error = match self
            .chain
            .verify_aggregate_header_with_assignment(signed_header)
        {
            Ok(Some(assignment)) => return AggregateHeaderVerdict::ValidWithAssignment(assignment),
            Ok(None) => return AggregateHeaderVerdict::Valid,
            Err(error) => error,
        };
        let verdict = match &error {
            // What the header is checked for, each of which is a [REJECT] check.
            AttnError::InvalidSignature
            | AttnError::NotExactlyOneCommitteeBitSet(_)
            | AttnError::CommitteeIndexInvalid
            | AttnError::InvalidTargetEpoch { .. }
            | AttnError::EmptyAggregationBitfield
            | AttnError::NoCommitteeForSlotAndIndex { .. }
            | AttnError::Invalid(_)
            | AttnError::AggregatorNotInCommittee { .. }
            | AttnError::AggregatorPubkeyUnknown(_) => AggregateHeaderVerdict::Rejected,
            // We could not tell, e.g. as the state the header is checked against is unavailable.
            _ => AggregateHeaderVerdict::Ignored,
        };
        debug!(
            ?error,
            ?verdict,
            slot = %signed_header.message.aggregate.data.slot,
            aggregator_index = signed_header.message.aggregator_index,
            "Aggregate header failed validation"
        );
        verdict
    }

    /// Processes an aggregate whose proof was reassembled from the chunks received over waggle
    /// (EIP-8529), like an aggregate received on the `beacon_aggregate_and_proof` gossipsub topic
    /// of the PQ fork:
    ///
    /// - Verify it as that topic's gossip validation did. This is where the proof is verified.
    /// - Attempt to apply it to fork choice.
    /// - Attempt to add it to the block inclusion pool.
    ///
    /// There is nothing to propagate: the chunks are served by the aggregate dissemination
    /// service. No peer is penalized for an invalid aggregate either: each of them only sent
    /// chunks that the aggregator committed to. `peer_id` is a peer that holds the aggregate, to
    /// look up the attested block from if it is unknown.
    ///
    /// The outcome is reported on `outcome_tx`, which is dropped if there is none: the aggregate
    /// waited for its block in vain.
    pub fn process_waggle_aggregate(
        self: Arc<Self>,
        aggregate_id: AggregateId,
        peer_id: PeerId,
        aggregate: Box<SignedAggregateAndProof<T::EthSpec>>,
        reprocess_allowance: ReprocessAllowance,
        seen_timestamp: Duration,
        measurement: Option<pq_measurement::gossip::WaggleReceipt>,
        outcome_tx: oneshot::Sender<WaggleAggregateOutcome>,
    ) {
        let beacon_block_root = aggregate.message().aggregate().data().beacon_block_root;

        let measurement_id = measurement.as_ref().map(|receipt| receipt.key());
        let observe_wap = measurement_id.is_some() && pq_measurement::wap::enabled();
        let scope = if observe_wap {
            measurement_id.and_then(pq_measurement::gossip::started_waggle)
        } else {
            measurement_id.and_then(pq_measurement::gossip::started)
        };
        let mut ready = None;
        let mut capture_ready = || ready = pq_measurement::wap::CachePoint::now();
        let wap = (observe_wap && scope.is_some()).then_some(
            attestation_verification::WapVerification::Received(&mut capture_ready),
        );
        let verified = self
            .chain
            .verify_aggregated_attestation_observed(&aggregate, wap);
        if observe_wap {
            if let Some(scope) = &scope {
                scope.finish_waggle(ready);
            }
        } else if let Some(id) = measurement_id {
            pq_measurement::gossip::finished(id);
        }
        drop(scope);

        let error = match verified.map(VerifiedAggregatedAttestation::into_verified_parts) {
            Ok((indexed_attestation, pq_statement)) => {
                let verified_aggregate = VerifiedAggregate {
                    signed_aggregate: aggregate,
                    indexed_attestation,
                    pq_statement,
                };
                self.import_verified_aggregate(
                    verified_aggregate,
                    peer_id,
                    beacon_block_root,
                    seen_timestamp,
                    measurement_id,
                    || hex::encode(aggregate_id.as_ssz_bytes()),
                );
                // Nothing to do on error: the dissemination service stopped.
                let _ = outcome_tx.send(WaggleAggregateOutcome::Valid);
                return;
            }
            Err(error) => error,
        };

        metrics::register_attestation_error(&error);
        // Each queue wakes the aggregate up once the block, or its payload envelope, is imported.
        type Requeue = fn(QueuedAggregate) -> ReprocessQueueMessage;
        let requeue: Option<(Hash256, SyncMessage<T::EthSpec>, Requeue)> = match &error {
            AttnError::UnknownHeadBlock { beacon_block_root }
                if reprocess_allowance.allows_block() =>
            {
                Some((
                    *beacon_block_root,
                    SyncMessage::UnknownBlockHashFromAttestation(peer_id, *beacon_block_root),
                    ReprocessQueueMessage::UnknownBlockAggregate,
                ))
            }
            AttnError::UnknownPayloadEnvelope { beacon_block_root }
                if reprocess_allowance.allows_payload() =>
            {
                Some((
                    *beacon_block_root,
                    SyncMessage::UnknownPayloadEnvelopeFromAttestation(peer_id, *beacon_block_root),
                    ReprocessQueueMessage::UnknownPayloadAggregate,
                ))
            }
            _ => None,
        };
        if let Some((beacon_block_root, sync_message, requeue)) = requeue {
            trace!(
                ?error,
                ?aggregate_id,
                "Reassembled aggregate waits for its block"
            );
            self.send_sync_message(sync_message);
            metrics::inc_counter(&metrics::BEACON_PROCESSOR_AGGREGATED_ATTESTATION_REQUEUED_TOTAL);
            let processor = self.clone();
            let message = requeue(QueuedAggregate {
                beacon_block_root,
                measurement: measurement_id
                    .and_then(|id| pq_measurement::gossip::Deferred::new(id.to_owned())),
                process_fn: Box::new(move || {
                    processor.process_waggle_aggregate(
                        aggregate_id,
                        peer_id,
                        aggregate,
                        reprocess_allowance.next_requeue(),
                        seen_timestamp,
                        measurement,
                        outcome_tx,
                    )
                }),
            });
            if !self.submit_reprocess(message) {
                error!("Failed to send reassembled aggregate for re-processing")
            }
            return;
        }

        let outcome = match &error {
            // The [REJECT] checks of the gossip validation. A proof that is invalid, or that is
            // not the one the header commits to, is an invalid signature.
            AttnError::InvalidSignature
            | AttnError::EmptyAggregationBitfield
            | AttnError::AggregatorPubkeyUnknown(_)
            | AttnError::AggregatorNotInCommittee { .. }
            | AttnError::ValidatorIndexTooHigh(_)
            | AttnError::CommitteeIndexNonZero(_)
            | AttnError::CommitteeIndexInvalid
            | AttnError::UnknownTargetRoot(_)
            | AttnError::BadTargetEpoch
            | AttnError::NoCommitteeForSlotAndIndex { .. }
            | AttnError::NotExactlyOneCommitteeBitSet(_)
            | AttnError::AttestsToFutureBlock { .. }
            | AttnError::Invalid(_)
            | AttnError::InvalidTargetEpoch { .. }
            | AttnError::InvalidTargetRoot { .. }
            | AttnError::TooManySkippedSlots { .. } => WaggleAggregateOutcome::Invalid,
            _ => WaggleAggregateOutcome::Ignored,
        };
        debug!(
            ?error,
            ?outcome,
            ?aggregate_id,
            ?beacon_block_root,
            "Reassembled aggregate failed validation"
        );
        if let Some(id) = measurement_id {
            let (outcome, reason) = match outcome {
                WaggleAggregateOutcome::Invalid => ("rejected", "invalid"),
                WaggleAggregateOutcome::Ignored => {
                    match pq_validation_outcome(Some(&error), reprocess_allowance) {
                        PqValidationOutcome::Duplicate => ("ignored", "duplicate"),
                        _ => ("ignored", "missing_state"),
                    }
                }
                WaggleAggregateOutcome::Valid => ("accepted", "none"),
            };
            pq_measurement::gossip::validation_failed(id, outcome, reason);
        }
        // Nothing to do on error: the dissemination service stopped.
        let _ = outcome_tx.send(outcome);
    }

    #[instrument(
        name = "lh_process_gossip_data_column",
        parent = None,
        level = "debug",
        skip_all,
        fields(slot = %column_sidecar.slot(), block_root = ?column_sidecar.block_root(), index = column_sidecar.index()),
    )]
    pub async fn process_gossip_data_column_sidecar(
        self: &Arc<Self>,
        message_id: MessageId,
        peer_id: PeerId,
        subnet_id: DataColumnSubnetId,
        column_sidecar: Arc<DataColumnSidecar<T::EthSpec>>,
        seen_duration: Duration,
        allow_reprocess: bool,
        object_key: Option<Box<pq_measurement::bandwidth::protocol::Key>>,
    ) {
        let slot = column_sidecar.slot();
        let block_root = column_sidecar.block_root();
        let index = *column_sidecar.index();
        let delay = get_slot_delay_ms(seen_duration, slot, &self.chain.slot_clock);
        // Log metrics to track delay from other nodes on the network.
        metrics::observe_duration(
            &metrics::BEACON_DATA_COLUMN_GOSSIP_SLOT_START_DELAY_TIME,
            delay,
        );
        let verification = self
            .chain
            .verify_data_column_sidecar_for_gossip(column_sidecar.clone(), subnet_id)
            .await;
        let mut object_key = object_key;
        if let Some(capture) = gossipsub_capture()
            && object_key.is_some()
            && let Some(alias) = verified_full_column_alias(&verification)
            && let Some(key) = object_key.take()
        {
            capture.alias(*key, alias);
        }

        match verification {
            Ok(gossip_verified_data_column) => {
                metrics::inc_counter(
                    &metrics::BEACON_PROCESSOR_GOSSIP_DATA_COLUMN_SIDECAR_VERIFIED_TOTAL,
                );

                debug!(
                    %slot,
                    %block_root,
                    %index,
                    "Successfully verified gossip data column sidecar"
                );

                self.propagate_validation_result(message_id, peer_id, MessageAcceptance::Accept);

                // Log metrics to keep track of propagation delay times.
                if let Some(duration) = SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .ok()
                    .and_then(|now| now.checked_sub(seen_duration))
                {
                    metrics::observe_duration(
                        &metrics::BEACON_DATA_COLUMN_GOSSIP_PROPAGATION_VERIFICATION_DELAY_TIME,
                        duration,
                    );
                }

                self.process_gossip_verified_data_column(
                    peer_id,
                    gossip_verified_data_column,
                    seen_duration,
                )
                .await
            }
            Err(err) => {
                match err {
                    GossipDataColumnError::PriorKnownUnpublished => {
                        debug!(
                            %slot,
                            %block_root,
                            %index,
                            "Gossip data column already processed via the EL. Accepting the column sidecar without re-processing."
                        );
                        self.propagate_validation_result(
                            message_id,
                            peer_id,
                            MessageAcceptance::Accept,
                        );
                    }
                    GossipDataColumnError::ParentUnknown { parent_root, slot } => {
                        debug!(
                            action = "requesting parent",
                            %block_root,
                            %parent_root,
                            "Unknown parent hash for column"
                        );
                        self.send_sync_message(SyncMessage::UnknownParentSidecarHeader {
                            peer_id,
                            block_root,
                            parent_root,
                            slot,
                        });
                    }
                    GossipDataColumnError::BlockRootUnknown {
                        block_root: unknown_block_root,
                        ..
                    } => {
                        debug!(
                            action = "queuing for reprocessing",
                            %unknown_block_root,
                            "Unknown block root for column"
                        );
                        // Data columns are only propagated once the block has been seen for both Fulu
                        // and Gloas. `UnknownBlockHashFromAttestation` declares that `peer_id` has
                        // imported `unknown_block_root`.
                        self.send_sync_message(SyncMessage::UnknownBlockHashFromAttestation(
                            peer_id,
                            unknown_block_root,
                        ));
                        self.propagate_validation_result(
                            message_id.clone(),
                            peer_id,
                            MessageAcceptance::Ignore,
                        );

                        if allow_reprocess {
                            // Queue the column for reprocessing when the block arrives.
                            let processor = self.clone();
                            let reprocess_msg = ReprocessQueueMessage::UnknownBlockDataColumn(
                                QueuedGossipDataColumn {
                                    beacon_block_root: unknown_block_root,
                                    process_fn: Box::new(move || {
                                        let _ = processor.send_gossip_data_column_sidecar(
                                            message_id,
                                            peer_id,
                                            subnet_id,
                                            column_sidecar,
                                            seen_duration,
                                            false, // Do not reprocess this message again.
                                            object_key,
                                        );
                                    }),
                                },
                            );
                            if self
                                .beacon_processor_send
                                .try_send(WorkEvent {
                                    drop_during_sync: false,
                                    work: Work::Reprocess(reprocess_msg),
                                })
                                .is_err()
                            {
                                debug!(
                                    %unknown_block_root,
                                    "Failed to queue data column for reprocessing"
                                );
                            }
                        }
                    }
                    GossipDataColumnError::InvalidVariant
                    | GossipDataColumnError::PubkeyCacheTimeout
                    | GossipDataColumnError::BeaconChainError(_) => {
                        crit!(
                            error = ?err,
                            "Internal error when verifying column sidecar"
                        );
                    }
                    GossipDataColumnError::ProposalSignatureInvalid
                    | GossipDataColumnError::UnknownValidator(_)
                    | GossipDataColumnError::ProposerIndexMismatch { .. }
                    | GossipDataColumnError::IsNotLaterThanParent { .. }
                    | GossipDataColumnError::BlockSlotMismatch { .. }
                    | GossipDataColumnError::InvalidSubnetId { .. }
                    | GossipDataColumnError::InvalidInclusionProof
                    | GossipDataColumnError::InvalidKzgProof { .. }
                    | GossipDataColumnError::MismatchesCachedColumn
                    | GossipDataColumnError::UnexpectedDataColumn
                    | GossipDataColumnError::InvalidColumnIndex(_)
                    | GossipDataColumnError::MaxBlobsPerBlockExceeded { .. }
                    | GossipDataColumnError::InconsistentCommitmentsLength { .. }
                    | GossipDataColumnError::InconsistentProofsLength { .. }
                    | GossipDataColumnError::NotFinalizedDescendant { .. } => {
                        debug!(
                            error = ?err,
                            %slot,
                            %block_root,
                            %index,
                            "Could not verify column sidecar for gossip. Rejecting the column sidecar"
                        );
                        // Prevent recurring behaviour by penalizing the peer slightly.
                        self.gossip_penalize_peer(
                            peer_id,
                            PeerAction::LowToleranceError,
                            "gossip_data_column_low",
                        );
                        self.propagate_validation_result(
                            message_id,
                            peer_id,
                            MessageAcceptance::Reject,
                        );
                    }
                    GossipDataColumnError::PriorKnown { .. } => {
                        // Data column is available via either the EL or reconstruction.
                        // Do not penalise the peer.
                        // Gossip filter should filter any duplicates received after this.
                        self.propagate_validation_result(
                            message_id,
                            peer_id,
                            MessageAcceptance::Ignore,
                        );
                    }
                    GossipDataColumnError::FutureSlot { .. }
                    | GossipDataColumnError::PastFinalizedSlot { .. } => {
                        debug!(
                            error = ?err,
                            %slot,
                            %block_root,
                            %index,
                            "Could not verify column sidecar for gossip. Ignoring the column sidecar"
                        );
                        // Prevent recurring behaviour by penalizing the peer slightly.
                        self.gossip_penalize_peer(
                            peer_id,
                            PeerAction::HighToleranceError,
                            "gossip_data_column_high",
                        );
                        self.propagate_validation_result(
                            message_id,
                            peer_id,
                            MessageAcceptance::Ignore,
                        );
                    }
                    GossipDataColumnError::InternalError(err) => {
                        error!(
                            error = ?err,
                            %block_root,
                            %index,
                            "Internal error while processing data columns"
                        );
                        self.propagate_validation_result(
                            message_id,
                            peer_id,
                            MessageAcceptance::Ignore,
                        );
                    }
                }
            }
        }
    }

    /// Process a gossip-verified full data column (not partial).
    /// Partials are handled by process_gossip_verified_partial_data_column.
    async fn process_gossip_verified_data_column(
        self: &Arc<Self>,
        peer_id: PeerId,
        verified_data_column: GossipVerifiedDataColumn<T>,
        // This value is not used presently, but it might come in handy for debugging.
        _seen_duration: Duration,
    ) {
        let processing_start_time = Instant::now();
        let block_root = verified_data_column.block_root();
        let data_column_slot = verified_data_column.slot();
        let data_column_index = verified_data_column.index();

        let data_col = verified_data_column.as_data_column();
        // Republish the full column as a partial if partial columns are enabled, and the store
        // tracking partials for its fork (Fulu: assembler, Gloas: pending payload cache) does not
        // hold it complete yet. The assembler only exists if partial columns are enabled.
        let republish_as_partial = match data_col {
            DataColumnSidecar::Fulu(_) => self
                .chain
                .data_availability_checker
                .partial_assembler()
                .is_some_and(|a| !a.is_complete(block_root, data_column_index)),
            DataColumnSidecar::Gloas(_) => {
                self.chain.config.enable_partial_columns
                    && !self
                        .chain
                        .pending_payload_cache
                        .is_column_complete(&block_root, data_column_index)
            }
        };
        if republish_as_partial {
            metrics::inc_counter_vec(
                &metrics::BEACON_USEFUL_FULL_COLUMNS_RECEIVED_TOTAL,
                &[&data_column_index.to_string()],
            );

            let message = match data_col.to_partial() {
                Ok(PartialDataColumn::Fulu(mut fulu)) => {
                    let request_cells = fulu.sidecar.cells_present_bitmap.clone();
                    if let Some(header) = fulu.sidecar.header.take() {
                        Some(PubsubPartialMessage::DataColumnFulu {
                            column: Arc::new(fulu),
                            request_cells,
                            header: Arc::new(header),
                        })
                    } else {
                        crit!("Converting from full to partial yielded headerless partial");
                        None
                    }
                }
                Ok(PartialDataColumn::Gloas(gloas)) => {
                    let request_cells = gloas.sidecar.cells_present_bitmap.clone();
                    Some(PubsubPartialMessage::DataColumnGloas {
                        column: Arc::new(gloas),
                        request_cells,
                    })
                }
                Err(err) => {
                    crit!(?err, "Could not convert from full to partial");
                    None
                }
            };
            if let Some(message) = message {
                self.send_network_message(NetworkMessage::PublishPartialColumns {
                    messages: vec![message],
                });
            }
        }

        let result = self
            .chain
            .process_gossip_data_columns(vec![verified_data_column], || Ok(()))
            .await;
        register_process_result_metrics(&result, metrics::BlockSource::Gossip, "data_column");

        match result {
            Ok(availability) => match availability {
                AvailabilityProcessingStatus::Imported(slot, block_root) => {
                    debug!(
                        %block_root,
                        "Gossipsub data column processed, imported fully available block"
                    );
                    self.chain.recompute_head_at_current_slot().await;
                    self.notify_import_after_column(slot, block_root, EnvelopeSource::Gossip);

                    metrics::set_gauge(
                        &metrics::BEACON_BLOB_DELAY_FULL_VERIFICATION,
                        processing_start_time.elapsed().as_millis() as i64,
                    );
                }
                AvailabilityProcessingStatus::MissingComponents(slot, block_root) => {
                    trace!(
                        %slot,
                        %data_column_index,
                        %block_root,
                        "Processed data column, waiting for other components"
                    );

                    self.check_reconstruction_trigger(slot, &block_root).await;
                }
            },
            Err(BlockError::DuplicateFullyImported(_)) => {
                debug!(
                    ?block_root,
                    data_column_index, "Ignoring gossip column already imported"
                );
            }
            Err(err) => {
                debug!(
                    outcome = ?err,
                    ?block_root,
                    block_slot =  %data_column_slot,
                    data_column_index,
                    "Invalid gossip data column"
                );
                self.gossip_penalize_peer(
                    peer_id,
                    PeerAction::MidToleranceError,
                    "bad_gossip_data_column_ssz",
                );
            }
        }
    }

    pub async fn process_gossip_partial_data_column_sidecar(
        self: &Arc<Self>,
        peer_id: PeerId,
        column: Box<PartialDataColumn<T::EthSpec>>,
        seen_duration: Duration,
        topic: GossipTopic,
        object_key: Option<Box<pq_measurement::bandwidth::protocol::Key>>,
    ) {
        let block_root = *column.block_root();
        let index = *column.index();

        let result = self
            .chain
            .verify_partial_data_column_sidecar_for_gossip(column, seen_duration)
            .await;

        if let Some(key) = object_key
            && let Some(capture) = gossipsub_capture()
            && let Some(alias) = verified_partial_column_alias(&result, &self.chain.spec)
        {
            capture.alias(*key, alias);
        }

        // Tracks the slot + (optional) Fulu header so we can:
        //   - run delay metrics after error handling
        //   - trigger `getBlobs` if we just learned about a Fulu header
        // For Gloas the bid is gossip-validated on its own path (and triggers `getBlobs` there),
        // so a partial column never needs to re-trigger it.
        let post_processing = match result {
            PartialColumnVerificationResult::Ok(column) => {
                let slot = column.slot();
                metrics::inc_counter(
                    &metrics::BEACON_PROCESSOR_GOSSIP_PARTIAL_DATA_COLUMN_SIDECAR_VERIFIED_TOTAL,
                );

                debug!(
                    %slot,
                    %block_root,
                    %index,
                    "Successfully verified gossip partial data column sidecar"
                );

                // Log metrics to keep track of propagation delay times.
                if let Some(duration) = UNIX_EPOCH
                    .elapsed()
                    .ok()
                    .and_then(|now| now.checked_sub(seen_duration))
                {
                    metrics::observe_duration(
                        &metrics::BEACON_PARTIAL_DATA_COLUMN_GOSSIP_PROPAGATION_VERIFICATION_DELAY_TIME,
                        duration,
                    );
                }

                let verified_header = column.header().cloned();
                self.process_gossip_verified_partial_data_column(peer_id, column)
                    .await;
                Some((slot, verified_header))
            }
            PartialColumnVerificationResult::ErrWithValidHeader { header, err } => {
                let slot = header.as_header().slot();
                self.handle_partial_verification_error(peer_id, err, block_root, index, topic);
                Some((slot, Some(header)))
            }
            PartialColumnVerificationResult::Err(err) => {
                self.handle_partial_verification_error(peer_id, err, block_root, index, topic);
                None
            }
        };

        if let Some((slot, verified_header)) = post_processing {
            let delay = get_slot_delay_ms(seen_duration, slot, &self.chain.slot_clock);
            // Log metrics to track delay from other nodes on the network.
            metrics::observe_duration(
                &metrics::BEACON_PARTIAL_DATA_COLUMN_GOSSIP_SLOT_START_DELAY_TIME,
                delay,
            );

            if let Some(header) = verified_header
                && !header.was_cached()
            {
                debug!(block = %block_root, "Triggering getBlobs after receiving partial header");
                // We want to publish immediately when this finishes
                let publish_blobs = true;
                let header = PartialHeaderOrBid::PartialHeader(header.into_header());
                self.fetch_engine_blobs_and_publish_full(
                    header.clone(),
                    block_root,
                    publish_blobs,
                    EnvelopeSource::Gossip,
                )
                .await;
                self.publish_partial_data_columns(header, block_root).await;
            }
        }
    }

    fn handle_partial_verification_error(
        self: &Arc<Self>,
        peer_id: PeerId,
        err: GossipPartialDataColumnError,
        block_root: Hash256,
        index: ColumnIndex,
        topic: GossipTopic,
    ) {
        match err {
            GossipPartialDataColumnError::GossipDataColumnError(err) => match err {
                GossipDataColumnError::PriorKnownUnpublished => {
                    debug!(
                        %block_root,
                        %index,
                        "Gossip partial data column already processed via the EL."
                    );
                }
                GossipDataColumnError::ParentUnknown { parent_root, slot } => {
                    debug!(
                        action = "requesting parent",
                        %block_root,
                        %parent_root,
                        "Unknown parent hash for partial column"
                    );
                    self.send_sync_message(SyncMessage::UnknownParentSidecarHeader {
                        peer_id,
                        block_root,
                        parent_root,
                        slot,
                    });
                }
                GossipDataColumnError::BlockRootUnknown {
                    block_root: unknown_block_root,
                    ..
                } => {
                    debug!(
                        action = "requesting block",
                        %unknown_block_root,
                        "Unknown block root for partial column"
                    );
                    // Data columns are only propagated once the block has been seen for both Fulu
                    // and Gloas. `UnknownBlockHashFromAttestation` declares that `peer_id` has
                    // imported `unknown_block_root`.
                    self.send_sync_message(SyncMessage::UnknownBlockHashFromAttestation(
                        peer_id,
                        unknown_block_root,
                    ));
                }
                GossipDataColumnError::PubkeyCacheTimeout
                | GossipDataColumnError::BeaconChainError(_) => {
                    crit!(
                        error = ?err,
                        "Internal error when verifying partial column sidecar"
                    );
                }
                GossipDataColumnError::InvalidVariant
                | GossipDataColumnError::ProposalSignatureInvalid
                | GossipDataColumnError::UnknownValidator(_)
                | GossipDataColumnError::ProposerIndexMismatch { .. }
                | GossipDataColumnError::IsNotLaterThanParent { .. }
                | GossipDataColumnError::BlockSlotMismatch { .. }
                | GossipDataColumnError::InvalidSubnetId { .. }
                | GossipDataColumnError::InvalidInclusionProof
                | GossipDataColumnError::InvalidKzgProof { .. }
                | GossipDataColumnError::MismatchesCachedColumn
                | GossipDataColumnError::UnexpectedDataColumn
                | GossipDataColumnError::InvalidColumnIndex(_)
                | GossipDataColumnError::MaxBlobsPerBlockExceeded { .. }
                | GossipDataColumnError::InconsistentCommitmentsLength { .. }
                | GossipDataColumnError::InconsistentProofsLength { .. }
                | GossipDataColumnError::NotFinalizedDescendant { .. } => {
                    debug!(
                        error = ?err,
                        %block_root,
                        %index,
                        "Could not verify partial column for gossip. Rejecting the column sidecar"
                    );
                    self.gossip_penalize_peer(
                        peer_id,
                        PeerAction::LowToleranceError,
                        "gossip_partial_data_column_low",
                    );
                    self.propagate_partial_validation_failure(peer_id, topic);
                }
                GossipDataColumnError::PriorKnown { .. } => {
                    debug!(
                        %block_root,
                        %index,
                        "Received already available column sidecar. Ignoring the partial column sidecar"
                    )
                }
                GossipDataColumnError::FutureSlot { .. }
                | GossipDataColumnError::PastFinalizedSlot { .. } => {
                    debug!(
                        error = ?err,
                        %block_root,
                        %index,
                        "Could not verify column sidecar for gossip. Ignoring the partial column sidecar"
                    );
                    self.gossip_penalize_peer(
                        peer_id,
                        PeerAction::HighToleranceError,
                        "gossip_partial_data_column_high",
                    );
                }
                GossipDataColumnError::InternalError(err) => {
                    error!(
                        error = ?err,
                        %block_root,
                        %index,
                        "Internal error while handling partial data column verification"
                    );
                }
            },
            GossipPartialDataColumnError::MissingHeader => {
                metrics::inc_counter(
                    &metrics::BEACON_PROCESSOR_GOSSIP_PARTIAL_DATA_COLUMN_SIDECAR_MISSING_HEADER_TOTAL,
                );
                debug!(
                    error = ?err,
                    %block_root,
                    %index,
                    "Received partial column while not having header stored"
                );
                self.gossip_penalize_peer(
                    peer_id,
                    PeerAction::HighToleranceError,
                    "gossip_partial_data_column_high",
                );
            }
            GossipPartialDataColumnError::HeaderMismatches
            | GossipPartialDataColumnError::HeaderIncorrectRoot { .. } => {
                debug!(
                    error = ?err,
                    %block_root,
                    %index,
                    "Could not verify partial column header"
                );
                self.gossip_penalize_peer(
                    peer_id,
                    PeerAction::LowToleranceError,
                    "gossip_partial_data_column_low",
                );
            }
            GossipPartialDataColumnError::EmptyMessage
            | GossipPartialDataColumnError::InconsistentPresentCount { .. }
            | GossipPartialDataColumnError::InconsistentCommitmentsLength { .. }
            | GossipPartialDataColumnError::IncorrectSlot { .. } => {
                debug!(
                    error = ?err,
                    %block_root,
                    %index,
                    "Could not verify partial column"
                );
                self.gossip_penalize_peer(
                    peer_id,
                    PeerAction::LowToleranceError,
                    "gossip_partial_data_column_low",
                );
            }
            GossipPartialDataColumnError::PartialColumnsDisabled => {
                error!(
                    error = ?err,
                    %block_root,
                    %index,
                    "Received partial column while disabled"
                );
                self.gossip_penalize_peer(
                    peer_id,
                    PeerAction::LowToleranceError,
                    "gossip_partial_data_column_low",
                );
            }
            GossipPartialDataColumnError::InternalError(err) => {
                error!(
                    error = ?err,
                    %block_root,
                    %index,
                    "Internal error while processing partial column"
                );
            }
        }
    }

    /// Process a gossip-verified partial data column by merging it into the right per-fork store
    /// (the Fulu assembler or the Gloas pending payload cache) via `process_gossip_partial_data_column`.
    async fn process_gossip_verified_partial_data_column(
        self: &Arc<Self>,
        _peer_id: PeerId,
        verified_partial: GossipVerifiedPartialDataColumn<T::EthSpec>,
    ) {
        let processing_start_time = Instant::now();
        let slot = verified_partial.slot();
        let column = verified_partial.as_partial_column();
        let block_root = *column.block_root();
        let data_column_index = *column.index();
        let verified_header = verified_partial.header().cloned();

        let result = self
            .chain
            .process_gossip_partial_data_column(verified_partial)
            .await;

        // First, handle merge results (if any)
        let result = match result {
            Ok(Some((avail, merge_result))) => {
                if !merge_result.full_columns.is_empty() {
                    debug!(
                        %block_root,
                        index = data_column_index,
                        "Partial data column completed to full column"
                    );

                    self.send_network_message(NetworkMessage::Publish {
                        messages: merge_result
                            .full_columns
                            .into_iter()
                            .map(|col| {
                                let subnet = DataColumnSubnetId::from_column_index(
                                    col.index(),
                                    &self.chain.spec,
                                );
                                PubsubMessage::DataColumnSidecar(Box::new((
                                    subnet,
                                    col.into_inner(),
                                )))
                            })
                            .collect(),
                    });
                }

                // While the local getBlobs fetch is still pending, don't request cells we may get
                // for free from the EL; once local blobs are known, request everything we lack.
                let request_cells = |present_cells: &CellBitmap<T::EthSpec>| {
                    if merge_result.local_fetch_settled {
                        // Request all cells that are not available locally.
                        let mut all_one = present_cells.clone_zeroed();
                        all_one.not_inplace();
                        all_one
                    } else {
                        // Do not request cells if we don't know the local blobs yet.
                        present_cells.clone_zeroed()
                    }
                };

                if !merge_result.updated_partials.is_empty() {
                    match merge_result.updated_partials {
                        // Fulu partials are always published with a header, and `verified_header`
                        // is `Some` for every Fulu partial that reached this point.
                        UpdatedPartials::Fulu(updated_partials) => {
                            if let Some(verified_header) = verified_header {
                                let header = verified_header.into_header();
                                let messages = updated_partials
                                    .into_iter()
                                    .map(|partial| {
                                        let column = partial.into_inner();
                                        let request_cells =
                                            request_cells(&column.sidecar.cells_present_bitmap);
                                        PubsubPartialMessage::DataColumnFulu {
                                            column,
                                            request_cells,
                                            header: header.clone(),
                                        }
                                    })
                                    .collect();
                                self.send_network_message(NetworkMessage::PublishPartialColumns {
                                    messages,
                                });
                            }
                        }
                        UpdatedPartials::Gloas(updated_partials) => {
                            let messages = updated_partials
                                .into_iter()
                                .map(|column| {
                                    let request_cells =
                                        request_cells(&column.sidecar.cells_present_bitmap);
                                    PubsubPartialMessage::DataColumnGloas {
                                        column: Arc::new(column),
                                        request_cells,
                                    }
                                })
                                .collect();
                            self.send_network_message(NetworkMessage::PublishPartialColumns {
                                messages,
                            });
                        }
                    }
                }
                Ok(avail)
            }
            Ok(None) => {
                // Column was not merged because it is not a custody column.
                return;
            }
            Err(err) => Err(err),
        };

        register_process_result_metrics(
            &result,
            metrics::BlockSource::Gossip,
            "partial_data_column",
        );

        match &result {
            Ok(availability) => match availability {
                AvailabilityProcessingStatus::Imported(slot, block_root) => {
                    debug!(
                        %block_root,
                        "Data column from partial processed, imported fully available block"
                    );
                    self.chain.recompute_head_at_current_slot().await;
                    self.notify_import_after_column(*slot, *block_root, EnvelopeSource::Gossip);

                    metrics::set_gauge(
                        &metrics::BEACON_BLOB_DELAY_FULL_VERIFICATION,
                        processing_start_time.elapsed().as_millis() as i64,
                    );
                }
                AvailabilityProcessingStatus::MissingComponents(slot, block_root) => {
                    trace!(
                        %slot,
                        %data_column_index,
                        %block_root,
                        "Processed data column from partial, waiting for other components"
                    );

                    self.check_reconstruction_trigger(*slot, block_root).await;
                }
            },
            Err(BlockError::DuplicateFullyImported(_)) => {
                debug!(
                    ?block_root,
                    data_column_index, "Ignoring completed gossip column already imported"
                );
            }
            Err(err) => {
                debug!(
                    outcome = ?err,
                    ?block_root,
                    block_slot =  %slot,
                    data_column_index,
                    "Invalid completed gossip data column"
                );
                // We can't really penalize here, as the error might be the fault of another peer
                // contributing to the partial.
            }
        }
    }

    async fn check_reconstruction_trigger(self: &Arc<Self>, slot: Slot, block_root: &Hash256) {
        let epoch = slot.epoch(T::EthSpec::slots_per_epoch());
        if self
            .chain
            .custody_context
            .should_attempt_reconstruction(epoch)
        {
            // Only request reconstruction once enough columns are cached for it. The reprocess
            // queue dispatches a single attempt per block root, so an attempt requested with too
            // few columns would be declined and no later column would schedule another one.
            let cached_column_count = self
                .chain
                .cached_data_column_indexes(block_root, epoch)
                .map_or(0, |indexes| indexes.len());
            if cached_column_count < min_columns_for_reconstruction::<T::EthSpec>() {
                return;
            }

            // Instead of triggering reconstruction immediately, schedule it to be run. If
            // another column arrives, it either completes availability or pushes
            // reconstruction back a bit.
            let cloned_self = Arc::clone(self);
            let block_root = *block_root;

            if self
                .beacon_processor_send
                .try_send(WorkEvent {
                    drop_during_sync: false,
                    work: Work::Reprocess(ReprocessQueueMessage::DelayColumnReconstruction(
                        QueuedColumnReconstruction {
                            block_root,
                            slot,
                            process_fn: Box::pin(async move {
                                cloned_self
                                    .attempt_data_column_reconstruction(slot, block_root)
                                    .await;
                            }),
                        },
                    )),
                })
                .is_err()
            {
                warn!("Unable to send reconstruction to reprocessing");
            }
        }
    }

    /// Process the beacon block received from the gossip network and:
    ///
    /// - If it passes gossip propagation criteria, tell the network thread to forward it.
    /// - Attempt to add it to the beacon chain, informing the sync thread if more blocks need to
    ///   be downloaded.
    ///
    /// Raises a log if there are errors.
    #[allow(clippy::too_many_arguments)]
    #[instrument(
        name = "lh_process_gossip_block",
        parent = None,
        level = "debug",
        skip_all,
        fields(block_root = tracing::field::Empty),
    )]
    pub async fn process_gossip_block(
        self: Arc<Self>,
        message_id: MessageId,
        peer_id: PeerId,
        peer_client: Client,
        block: Arc<SignedBeaconBlock<T::EthSpec>>,
        duplicate_cache: DuplicateCache,
        invalid_block_storage: InvalidBlockStorage,
        seen_duration: Duration,
    ) {
        if let Some(gossip_verified_block) = self
            .process_gossip_unverified_block(
                message_id,
                peer_id,
                peer_client,
                block.clone(),
                seen_duration,
            )
            .await
        {
            let block_root = gossip_verified_block.block_root;
            Span::current().record("block_root", block_root.to_string());

            if let Some(handle) = duplicate_cache.check_and_insert(block_root) {
                self.process_gossip_verified_block(
                    peer_id,
                    gossip_verified_block,
                    invalid_block_storage,
                    seen_duration,
                )
                .await;
                // Drop the handle to remove the entry from the cache
                drop(handle);
            } else {
                debug!(
                    %block_root,
                    "RPC block is being imported"
                );
            }
        }
    }

    /// Process the beacon block received from the gossip network and
    /// if it passes gossip propagation criteria, tell the network thread to forward it.
    ///
    /// Returns the `GossipVerifiedBlock` if verification passes and raises a log if there are errors.
    async fn process_gossip_unverified_block(
        self: &Arc<Self>,
        message_id: MessageId,
        peer_id: PeerId,
        peer_client: Client,
        block: Arc<SignedBeaconBlock<T::EthSpec>>,
        seen_duration: Duration,
    ) -> Option<GossipVerifiedBlock<T>> {
        let block_delay =
            get_block_delay_ms(seen_duration, block.message(), &self.chain.slot_clock);
        // Log metrics to track delay from other nodes on the network.

        let cl_id =
            pq_measurement::cl_global().map(|_| format!("0x{}", hex::encode(&message_id.0)));
        if let Some(id) = &cl_id {
            pq_measurement::cl::validation_started(id);
        }
        let verification_result = self
            .chain
            .clone()
            .verify_block_for_gossip(block.clone())
            .await;
        if let Some(id) = &cl_id {
            pq_measurement::cl::validation_finished(id);
            let (outcome, reason) = match &verification_result {
                Ok(verified) => {
                    pq_measurement::cl::block_root(id, format!("{:#x}", verified.block_root));
                    ("accepted", "none")
                }
                Err(error) => {
                    if let Some(root) = error.block_root {
                        pq_measurement::cl::block_root(id, format!("{root:#x}"));
                    }
                    match error.error.as_ref() {
                        BlockError::ParentUnknown { .. } => ("deferred", "unknown_parent"),
                        BlockError::DuplicateFullyImported(_)
                        | BlockError::DuplicateImportStatusUnknown(..) => ("ignored", "duplicate"),
                        BlockError::BeaconChainError(_) => ("error", "other"),
                        BlockError::FutureSlot { .. } | BlockError::Slashable => {
                            ("ignored", "other")
                        }
                        _ => ("rejected", "invalid"),
                    }
                }
            };
            if outcome == "deferred" {
                pq_measurement::cl::finish(id, outcome, reason);
            } else {
                pq_measurement::cl::verifier_result(id, outcome, reason);
            }
        }

        let block_root = match &verification_result {
            Ok(verified_block) => {
                metrics::set_gauge(
                    &metrics::BEACON_BLOCK_DELAY_GOSSIP,
                    block_delay.as_millis() as i64,
                );
                // Write the time the block was observed into delay cache only for gossip
                // valid blocks.
                self.chain.block_times_cache.write().set_time_observed(
                    verified_block.block_root,
                    block.slot(),
                    seen_duration,
                    Some(peer_id.to_string()),
                    Some(peer_client.to_string()),
                );
                verified_block.block_root
            }
            Err(error) => match error.block_root {
                Some(block_root) => block_root,
                None => {
                    debug!(
                        error = ?error.error,
                        "Gossip block beacon chain error"
                    );
                    self.propagate_validation_result(
                        message_id,
                        peer_id,
                        MessageAcceptance::Ignore,
                    );
                    return None;
                }
            },
        };

        let verification_result = verification_result.map_err(|error| *error.error);

        let verified_block = match verification_result {
            Ok(verified_block) => {
                if block_delay
                    >= self
                        .chain
                        .spec
                        .get_attestation_due::<T::EthSpec>(block.slot())
                {
                    metrics::inc_counter(&metrics::BEACON_BLOCK_DELAY_GOSSIP_ARRIVED_LATE_TOTAL);
                    debug!(
                        block_root = ?verified_block.block_root,
                        proposer_index = verified_block.block.message().proposer_index(),
                        slot = ?verified_block.block.slot(),
                        ?block_delay,
                        "Gossip block arrived late"
                    );
                }

                info!(
                    slot = %verified_block.block.slot(),
                    root = ?verified_block.block_root,
                    "New block received"
                );
                self.propagate_validation_result(message_id, peer_id, MessageAcceptance::Accept);

                // Log metrics to keep track of propagation delay times.
                if let Some(duration) = SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .ok()
                    .and_then(|now| now.checked_sub(seen_duration))
                {
                    metrics::set_gauge(
                        &metrics::BEACON_BLOCK_DELAY_GOSSIP_VERIFICATION,
                        duration.as_millis() as i64,
                    );
                }

                verified_block
            }
            Err(e @ BlockError::Slashable) => {
                warn!(
                    error = ?e,
                    "Received equivocating block from peer"
                );
                /* punish peer for submitting an equivocation, but not too harshly as honest peers may conceivably forward equivocating blocks to us from time to time */
                self.gossip_penalize_peer(
                    peer_id,
                    PeerAction::MidToleranceError,
                    "gossip_block_mid",
                );
                self.propagate_validation_result(message_id, peer_id, MessageAcceptance::Ignore);
                return None;
            }
            Err(BlockError::ParentUnknown { .. }) => {
                debug!(?block_root, "Unknown parent for gossip block");
                self.send_sync_message(SyncMessage::UnknownParentBlock(peer_id, block, block_root));
                self.propagate_validation_result(message_id, peer_id, MessageAcceptance::Ignore);
                return None;
            }
            Err(e @ BlockError::BeaconChainError(_)) => {
                debug!(
                    error = ?e,
                    "Gossip block beacon chain error"
                );
                self.propagate_validation_result(message_id, peer_id, MessageAcceptance::Ignore);
                return None;
            }
            Err(
                BlockError::DuplicateFullyImported(_)
                | BlockError::DuplicateImportStatusUnknown(..),
            ) => {
                debug!(
                    %block_root,
                    "Gossip block is already known"
                );
                self.propagate_validation_result(message_id, peer_id, MessageAcceptance::Ignore);
                return None;
            }
            Err(e @ BlockError::FutureSlot { .. }) => {
                debug!(
                    error = %e,
                    "Could not verify block for gossip. Ignoring the block"
                );
                // Prevent recurring behaviour by penalizing the peer slightly.
                self.gossip_penalize_peer(
                    peer_id,
                    PeerAction::HighToleranceError,
                    "gossip_block_high",
                );
                self.propagate_validation_result(message_id, peer_id, MessageAcceptance::Ignore);
                return None;
            }
            Err(e @ BlockError::WouldRevertFinalizedSlot { .. }) => {
                debug!(
                    error = %e,
                    "Could not verify block for gossip. Ignoring the block"
                );
                // The spec says we must IGNORE these blocks, but there is no reason for an honest
                // and non-buggy client to gossip blocks from finalized slots. Old versions of
                // Erigon/Caplin are known to do this, and we isolate them to encourage an update.
                self.gossip_penalize_peer(
                    peer_id,
                    PeerAction::LowToleranceError,
                    "gossip_block_low",
                );
                self.propagate_validation_result(message_id, peer_id, MessageAcceptance::Ignore);
                return None;
            }
            Err(e @ BlockError::NotFinalizedDescendant { .. }) => {
                warn!(error = %e, "Could not verify block for gossip. Rejecting the block");
                self.gossip_penalize_peer(
                    peer_id,
                    PeerAction::LowToleranceError,
                    "gossip_block_low",
                );
                self.propagate_validation_result(message_id, peer_id, MessageAcceptance::Reject);
                return None;
            }
            Err(ref e @ BlockError::ExecutionPayloadError(ref epe)) if !epe.penalize_peer() => {
                debug!(error = %e, "Could not verify block for gossip. Ignoring the block");
                self.propagate_validation_result(message_id, peer_id, MessageAcceptance::Ignore);
                return None;
            }
            Err(e @ BlockError::ParentExecutionPayloadInvalid { .. }) => {
                debug!(error = %e, "Could not verify block for gossip. Ignoring the block");
                self.propagate_validation_result(message_id, peer_id, MessageAcceptance::Ignore);
                return None;
            }
            Err(e @ BlockError::StateRootMismatch { .. })
            | Err(e @ BlockError::IncorrectBlockProposer { .. })
            | Err(e @ BlockError::BlockSlotLimitReached)
            | Err(e @ BlockError::NonLinearSlots)
            | Err(e @ BlockError::UnknownValidator(_))
            | Err(e @ BlockError::PerBlockProcessingError(_))
            | Err(e @ BlockError::NonLinearParentRoots)
            | Err(e @ BlockError::BlockIsNotLaterThanParent { .. })
            | Err(e @ BlockError::InvalidSignature(_))
            | Err(e @ BlockError::WeakSubjectivityConflict)
            | Err(e @ BlockError::InconsistentFork(_))
            | Err(e @ BlockError::ExecutionPayloadError(_))
            | Err(e @ BlockError::KnownInvalidExecutionPayload(_))
            | Err(e @ BlockError::GenesisBlock)
            | Err(e @ BlockError::InvalidBlobCount { .. })
            | Err(e @ BlockError::BidParentRootMismatch { .. })
            | Err(e @ BlockError::EmptyParentPayloadHashMismatch { .. }) => {
                warn!(error = %e, "Could not verify block for gossip. Rejecting the block");
                self.propagate_validation_result(message_id, peer_id, MessageAcceptance::Reject);
                self.gossip_penalize_peer(
                    peer_id,
                    PeerAction::LowToleranceError,
                    "gossip_block_low",
                );
                return None;
            }
            // Note: This error variant cannot be reached when doing gossip validation
            // as we do not do availability checks here.
            Err(e @ BlockError::AvailabilityCheck(_)) => {
                crit!(error = %e, "Internal block gossip validation error. Availability check during gossip validation");
                return None;
            }
            // This error variant cannot be reached when doing gossip block validation: a block has
            // no envelope to verify, and `BlockError::EnvelopeError` is only ever produced by the
            // envelope import pipeline.
            Err(e @ BlockError::EnvelopeError(_)) => {
                crit!(error = %e, "Internal block gossip validation error. Envelope error during gossip validation");
                return None;
            }
            // This error variant cannot be reached when doing gossip block validation: it is only
            // produced by `process_rpc_custody_columns`.
            Err(e @ BlockError::DataColumnSlotMismatch { .. }) => {
                crit!(error = %e, "Internal block gossip validation error. Data column slot mismatch during gossip validation");
                return None;
            }
            Err(e @ BlockError::InternalError(_)) => {
                error!(error = %e, "Internal block gossip validation error");
                return None;
            }
        };

        metrics::inc_counter(&metrics::BEACON_PROCESSOR_GOSSIP_BLOCK_VERIFIED_TOTAL);

        // Register the block with any monitored validators.
        //
        // Run this event *prior* to importing the block, where the block is only partially
        // verified.
        self.chain.validator_monitor.read().register_gossip_block(
            seen_duration,
            verified_block.block.message(),
            verified_block.block_root,
            &self.chain.slot_clock,
        );

        let block_slot = verified_block.block.slot();
        let block_root = verified_block.block_root;

        // Try read the current slot to determine if this block should be imported now or after some
        // delay.
        match self.chain.slot() {
            // We only need to do a simple check about the block slot and the current slot since the
            // `verify_block_for_gossip` function already ensures that the block is within the
            // tolerance for block imports.
            Ok(current_slot) if block_slot > current_slot => {
                warn!(
                    %block_slot,
                    ?block_root,
                    msg = "if this happens consistently, check system clock",
                    "Block arrived early"
                );

                // Take note of how early this block arrived.
                if let Some(duration) = self
                    .chain
                    .slot_clock
                    .start_of(block_slot)
                    .and_then(|start| start.checked_sub(seen_duration))
                {
                    metrics::observe_duration(
                        &metrics::BEACON_PROCESSOR_GOSSIP_BLOCK_EARLY_SECONDS,
                        duration,
                    );
                }

                metrics::inc_counter(&metrics::BEACON_PROCESSOR_GOSSIP_BLOCK_REQUEUED_TOTAL);

                let inner_self = self.clone();
                let process_fn = Box::pin(async move {
                    let invalid_block_storage = inner_self.invalid_block_storage.clone();
                    inner_self
                        .process_gossip_verified_block(
                            peer_id,
                            verified_block,
                            invalid_block_storage,
                            seen_duration,
                        )
                        .await;
                });
                if self
                    .beacon_processor_send
                    .try_send(WorkEvent {
                        drop_during_sync: false,
                        work: Work::Reprocess(ReprocessQueueMessage::EarlyBlock(
                            QueuedGossipBlock {
                                beacon_block_slot: block_slot,
                                beacon_block_root: block_root,
                                process_fn,
                            },
                        )),
                    })
                    .is_err()
                {
                    error!(
                        %block_slot,
                        ?block_root,
                        location = "block gossip",
                        "Failed to defer block import"
                    )
                }
                None
            }
            Ok(_) => Some(verified_block),
            Err(e) => {
                error!(
                    error = ?e,
                    %block_slot,
                    ?block_root,
                    location = "block gossip",
                    "Failed to defer block import"
                );
                None
            }
        }
    }

    /// Process the beacon block that has already passed gossip verification.
    ///
    /// Raises a log if there are errors.
    #[instrument(skip_all)]
    async fn process_gossip_verified_block(
        self: Arc<Self>,
        peer_id: PeerId,
        verified_block: GossipVerifiedBlock<T>,
        invalid_block_storage: InvalidBlockStorage,
        _seen_duration: Duration,
    ) {
        let processing_start_time = Instant::now();
        let block = verified_block.block.block_cloned();
        let block_root = verified_block.block_root;

        // Insert Gloas blocks before publishing columns so peers can fetch them by root.
        if block.fork_name_unchecked().gloas_enabled() {
            self.chain.pending_payload_cache.insert_block(
                block_root,
                block.clone(),
                BlockImportSource::Gossip,
            );
        }

        // Block is gossip valid. Attempt to fetch blobs from the EL using versioned hashes derived
        // from kzg commitments, without having to wait for all blobs to be sent from the peers.
        self.spawn_fetch_block_columns(
            block_root,
            block.clone(),
            EnvelopeSource::Gossip,
            Span::current(),
        );

        let result = self
            .chain
            .process_block(
                block_root,
                verified_block,
                NotifyExecutionLayer::Yes,
                BlockImportSource::Gossip,
                || Ok(()),
            )
            .await;
        register_process_result_metrics(&result, metrics::BlockSource::Gossip, "block");

        match &result {
            Ok(AvailabilityProcessingStatus::Imported(_, block_root)) => {
                self.notify_block_imported(*block_root, EnvelopeSource::Gossip);

                debug!(
                    ?block_root,
                    %peer_id,
                    "Gossipsub block processed"
                );

                self.chain.recompute_head_at_current_slot().await;

                metrics::set_gauge(
                    &metrics::BEACON_BLOCK_DELAY_FULL_VERIFICATION,
                    processing_start_time.elapsed().as_millis() as i64,
                );
            }
            Ok(AvailabilityProcessingStatus::MissingComponents(slot, block_root)) => {
                trace!(
                    %slot,
                    %block_root,
                    "Processed block, waiting for other components"
                );
            }
            Err(BlockError::ParentUnknown { .. }) => {
                // This should not occur. It should be checked by `should_forward_block`.
                // Do not send sync message UnknownParentBlock to prevent conflicts with the
                // BlockComponentProcessed message below. If this error ever happens, lookup sync
                // can recover by receiving another block / blob / attestation referencing the
                // chain that includes this block.
                error!(
                    %block_root,
                    %peer_id,
                    "Block with unknown parent attempted to be processed"
                );
            }
            Err(e @ BlockError::ExecutionPayloadError(epe)) if !epe.penalize_peer() => {
                debug!(
                    error = %e,
                    "Failed to verify execution payload"
                );
            }
            Err(BlockError::AvailabilityCheck(err)) => {
                match err.category() {
                    AvailabilityCheckErrorCategory::Internal => {
                        warn!(
                            error = ?err,
                            "Internal availability check error"
                        );
                    }
                    AvailabilityCheckErrorCategory::Malicious => {
                        // Note: we cannot penalize the peer that sent us the block
                        // over gossip here because these errors imply either an issue
                        // with:
                        // 1. Blobs we have received over non-gossip sources
                        //    (from potentially other peers)
                        // 2. The proposer being malicious and sending inconsistent
                        //    blocks and blobs.
                        warn!(
                            error = ?err,
                            "Received invalid blob or malicious proposer"
                        );
                    }
                }
            }
            other => {
                debug!(
                    outcome = ?other,
                    ?block_root,
                    block_slot = %block.slot(),
                    "Invalid gossip beacon block"
                );
                self.gossip_penalize_peer(
                    peer_id,
                    PeerAction::MidToleranceError,
                    "bad_gossip_block_ssz",
                );
                trace!(
                    ssz = format_args!("0x{}", hex::encode(block.as_ssz_bytes())),
                    "Invalid gossip beacon block ssz"
                );
            }
        };

        if let Err(e) = &result {
            self.maybe_store_invalid_block(&invalid_block_storage, block_root, &block, e);
        }
    }

    pub fn process_gossip_voluntary_exit(
        self: &Arc<Self>,
        message_id: MessageId,
        peer_id: PeerId,
        voluntary_exit: SignedVoluntaryExit,
    ) {
        let validator_index = voluntary_exit.message.validator_index;

        let exit = match self.chain.verify_voluntary_exit_for_gossip(voluntary_exit) {
            Ok(ObservationOutcome::New(exit)) => exit,
            Ok(ObservationOutcome::AlreadyKnown) => {
                self.propagate_validation_result(message_id, peer_id, MessageAcceptance::Ignore);
                debug!(
                    validator_index,
                    peer = %peer_id,
                    "Dropping exit for already exiting validator"
                );
                return;
            }
            Err(e) => {
                debug!(
                    validator_index,
                    %peer_id,
                    error = ?e,
                    "Dropping invalid exit"
                );
                let validation_result = match e {
                    BeaconChainError::ExitValidationError(ExitValidationError::Invalid(
                        ExitInvalid::FutureEpoch { .. } | ExitInvalid::AlreadyExited(_),
                    )) => MessageAcceptance::Ignore,
                    BeaconChainError::ExitValidationError(ExitValidationError::Invalid(_)) => {
                        self.gossip_penalize_peer(
                            peer_id,
                            PeerAction::HighToleranceError,
                            "invalid_gossip_exit",
                        );
                        MessageAcceptance::Reject
                    }
                    // Other errors do not prove that the peer sent an invalid message.
                    _ => MessageAcceptance::Ignore,
                };
                self.propagate_validation_result(message_id, peer_id, validation_result);
                return;
            }
        };

        metrics::inc_counter(&metrics::BEACON_PROCESSOR_EXIT_VERIFIED_TOTAL);

        self.propagate_validation_result(message_id, peer_id, MessageAcceptance::Accept);

        // Register the exit with any monitored validators.
        self.chain
            .validator_monitor
            .read()
            .register_gossip_voluntary_exit(&exit.as_inner().message);

        self.chain.import_voluntary_exit(exit);

        debug!("Successfully imported voluntary exit");

        metrics::inc_counter(&metrics::BEACON_PROCESSOR_EXIT_IMPORTED_TOTAL);
    }

    pub fn process_gossip_pq_proposer_slashing(
        &self,
        message_id: MessageId,
        peer_id: PeerId,
        slashing: types::ProposerSlashingPq,
    ) {
        let verdict = match self.chain.verify_and_import_pq_proposer_slashing(slashing) {
            Ok(true) => {
                metrics::inc_counter(&metrics::BEACON_PROCESSOR_PROPOSER_SLASHING_VERIFIED_TOTAL);
                metrics::inc_counter(&metrics::BEACON_PROCESSOR_PROPOSER_SLASHING_IMPORTED_TOTAL);
                MessageAcceptance::Accept
            }
            Ok(false) => MessageAcceptance::Ignore,
            Err(error) => {
                debug!(?error, %peer_id, "PQ proposer slashing failed gossip validation");
                match error {
                    BeaconChainError::ProposerSlashingValidationError(_) => {
                        MessageAcceptance::Reject
                    }
                    _ => MessageAcceptance::Ignore,
                }
            }
        };
        self.propagate_validation_result(message_id, peer_id, verdict);
    }

    pub fn process_gossip_proposer_slashing(
        self: &Arc<Self>,
        message_id: MessageId,
        peer_id: PeerId,
        proposer_slashing: ProposerSlashingBase,
    ) -> MessageAcceptance {
        let validator_index = proposer_slashing.signed_header_1.message.proposer_index;

        let (validation_result, verified_slashing_opt) = match self
            .chain
            .verify_proposer_slashing_for_gossip(proposer_slashing)
        {
            Ok(ObservationOutcome::New(slashing)) => (MessageAcceptance::Accept, Some(slashing)),
            Ok(ObservationOutcome::AlreadyKnown) => {
                debug!(
                    reason = "Already seen a proposer slashing for that validator",
                    validator_index,
                    peer = %peer_id,
                    "Dropping proposer slashing"
                );
                (MessageAcceptance::Ignore, None)
            }
            Err(e) => {
                debug!(
                    validator_index,
                    %peer_id,
                    error = ?e,
                    "Dropping proposer slashing due to an error"
                );

                if matches!(e, BeaconChainError::ProposerSlashingValidationError(_)) {
                    // Penalize peer slightly for invalids.
                    self.gossip_penalize_peer(
                        peer_id,
                        PeerAction::HighToleranceError,
                        "invalid_gossip_proposer_slashing",
                    );
                    (MessageAcceptance::Reject, None)
                } else {
                    // This is likely a fault with the beacon chain and not necessarily a
                    // malicious message from the peer.
                    (MessageAcceptance::Ignore, None)
                }
            }
        };

        self.propagate_validation_result(message_id, peer_id, validation_result);

        if let Some(slashing) = verified_slashing_opt {
            metrics::inc_counter(&metrics::BEACON_PROCESSOR_PROPOSER_SLASHING_VERIFIED_TOTAL);

            // Register the slashing with any monitored validators.
            self.chain
                .validator_monitor
                .read()
                .register_gossip_proposer_slashing(slashing.as_inner());

            self.chain.import_proposer_slashing(slashing);
            debug!("Successfully imported proposer slashing");

            metrics::inc_counter(&metrics::BEACON_PROCESSOR_PROPOSER_SLASHING_IMPORTED_TOTAL);
        }

        validation_result
    }

    pub fn process_gossip_attester_slashing(
        self: &Arc<Self>,
        message_id: MessageId,
        peer_id: PeerId,
        attester_slashing: AttesterSlashing<T::EthSpec>,
    ) -> MessageAcceptance {
        let (validation_result, verified_slashing_opt) = match self
            .chain
            .verify_attester_slashing_for_gossip(attester_slashing)
        {
            Ok(ObservationOutcome::New(slashing)) => (MessageAcceptance::Accept, Some(slashing)),
            Ok(ObservationOutcome::AlreadyKnown) => {
                debug!(
                    reason = "Slashings already known for all slashed validators",
                    peer = %peer_id,
                    "Dropping attester slashing"
                );
                (MessageAcceptance::Ignore, None)
            }
            Err(e) => {
                debug!(
                    %peer_id,
                    error = ?e,
                    "Dropping attester slashing due to an error"
                );

                if matches!(e, BeaconChainError::AttesterSlashingValidationError(_)) {
                    // Penalize peer slightly for invalids.
                    self.gossip_penalize_peer(
                        peer_id,
                        PeerAction::HighToleranceError,
                        "invalid_gossip_attester_slashing",
                    );
                    (MessageAcceptance::Reject, None)
                } else {
                    // This is likely a fault with the beacon chain and not necessarily a
                    // malicious message from the peer.
                    (MessageAcceptance::Ignore, None)
                }
            }
        };

        self.propagate_validation_result(message_id, peer_id, validation_result);

        if let Some(slashing) = verified_slashing_opt {
            metrics::inc_counter(&metrics::BEACON_PROCESSOR_ATTESTER_SLASHING_VERIFIED_TOTAL);

            // Register the slashing with any monitored validators.
            self.chain
                .validator_monitor
                .read()
                .register_gossip_attester_slashing(slashing.as_inner().to_ref());

            self.chain.import_attester_slashing(slashing);
            debug!("Successfully imported attester slashing");
            metrics::inc_counter(&metrics::BEACON_PROCESSOR_ATTESTER_SLASHING_IMPORTED_TOTAL);
        }

        validation_result
    }

    pub fn process_gossip_bls_to_execution_change(
        self: &Arc<Self>,
        message_id: MessageId,
        peer_id: PeerId,
        bls_to_execution_change: SignedBlsToExecutionChange,
    ) {
        let validator_index = bls_to_execution_change.message.validator_index;
        let address = bls_to_execution_change.message.to_execution_address;

        let change = match self
            .chain
            .verify_bls_to_execution_change_for_gossip(bls_to_execution_change)
        {
            Ok(ObservationOutcome::New(change)) => change,
            Ok(ObservationOutcome::AlreadyKnown) => {
                self.propagate_validation_result(message_id, peer_id, MessageAcceptance::Ignore);
                debug!(
                    validator_index,
                    peer = %peer_id,
                    "Dropping BLS to execution change"
                );
                return;
            }
            Err(e) => {
                debug!(
                    validator_index,
                    %peer_id,
                    error = ?e,
                    "Dropping invalid BLS to execution change"
                );
                // We ignore pre-capella messages without penalizing peers.
                if matches!(e, BeaconChainError::BlsToExecutionPriorToCapella) {
                    self.propagate_validation_result(
                        message_id,
                        peer_id,
                        MessageAcceptance::Ignore,
                    );
                } else {
                    // We penalize the peer slightly to prevent overuse of invalids.
                    self.propagate_validation_result(
                        message_id,
                        peer_id,
                        MessageAcceptance::Reject,
                    );
                    self.gossip_penalize_peer(
                        peer_id,
                        PeerAction::HighToleranceError,
                        "invalid_bls_to_execution_change",
                    );
                }
                return;
            }
        };

        metrics::inc_counter(&metrics::BEACON_PROCESSOR_BLS_TO_EXECUTION_CHANGE_VERIFIED_TOTAL);

        self.propagate_validation_result(message_id, peer_id, MessageAcceptance::Accept);

        // Address change messages from gossip are only processed *after* the
        // Capella fork epoch.
        let received_pre_capella = ReceivedPreCapella::No;

        self.chain
            .import_bls_to_execution_change(change, received_pre_capella);

        debug!(
            validator_index,
            ?address,
            "Successfully imported BLS to execution change"
        );

        metrics::inc_counter(&metrics::BEACON_PROCESSOR_BLS_TO_EXECUTION_CHANGE_IMPORTED_TOTAL);
    }

    /// Process the sync committee signature received from the gossip network and:
    ///
    /// - If it passes gossip propagation criteria, tell the network thread to forward it.
    /// - Attempt to add it to the naive aggregation pool.
    ///
    /// Raises a log if there are errors.
    pub fn process_gossip_sync_committee_signature(
        self: &Arc<Self>,
        message_id: MessageId,
        peer_id: PeerId,
        sync_signature: SyncCommitteeMessage,
        subnet_id: SyncSubnetId,
        seen_timestamp: Duration,
    ) {
        let message_slot = sync_signature.slot;
        let sync_signature = match self
            .chain
            .verify_sync_committee_message_for_gossip(sync_signature, subnet_id)
        {
            Ok(sync_signature) => sync_signature,
            Err(e) => {
                self.handle_sync_committee_message_failure(
                    peer_id,
                    message_id,
                    "sync_signature",
                    e,
                    message_slot,
                    seen_timestamp,
                );
                return;
            }
        };

        // If the message is still timely, propagate it.
        self.propagate_sync_message_if_timely(message_slot, message_id, peer_id);

        // Register the sync signature with any monitored validators.
        self.chain
            .validator_monitor
            .read()
            .register_gossip_sync_committee_message(
                seen_timestamp,
                sync_signature.sync_message(),
                &self.chain.slot_clock,
                &self.chain.spec,
            );

        metrics::inc_counter(&metrics::BEACON_PROCESSOR_SYNC_MESSAGE_VERIFIED_TOTAL);

        if let Err(e) = self
            .chain
            .add_to_naive_sync_aggregation_pool(sync_signature)
        {
            debug!(
                reason = ?e,
                %peer_id,
                "Sync committee signature invalid for agg pool"
            )
        }

        metrics::inc_counter(&metrics::BEACON_PROCESSOR_SYNC_MESSAGE_IMPORTED_TOTAL);
    }

    /// Process the sync committee contribution received from the gossip network and:
    ///
    /// - If it passes gossip propagation criteria, tell the network thread to forward it.
    /// - Attempt to add it to the block inclusion pool.
    ///
    /// Raises a log if there are errors.
    pub fn process_sync_committee_contribution(
        self: &Arc<Self>,
        message_id: MessageId,
        peer_id: PeerId,
        sync_contribution: SignedContributionAndProof<T::EthSpec>,
        seen_timestamp: Duration,
    ) {
        let contribution_slot = sync_contribution.message.contribution.slot;
        let sync_contribution = match self
            .chain
            .verify_sync_contribution_for_gossip(sync_contribution)
        {
            Ok(sync_contribution) => sync_contribution,
            Err(e) => {
                // Report the failure to gossipsub
                self.handle_sync_committee_message_failure(
                    peer_id,
                    message_id,
                    "sync_contribution",
                    e,
                    contribution_slot,
                    seen_timestamp,
                );
                return;
            }
        };

        // If the message is still timely, propagate it.
        self.propagate_sync_message_if_timely(contribution_slot, message_id, peer_id);

        self.chain
            .validator_monitor
            .read()
            .register_gossip_sync_committee_contribution(
                seen_timestamp,
                sync_contribution.aggregate(),
                sync_contribution.participant_pubkeys(),
                &self.chain.slot_clock,
                &self.chain.spec,
            );
        metrics::inc_counter(&metrics::BEACON_PROCESSOR_SYNC_CONTRIBUTION_VERIFIED_TOTAL);

        if let Err(e) = self
            .chain
            .add_contribution_to_block_inclusion_pool(sync_contribution)
        {
            debug!(
                reason = ?e,
                %peer_id,
                "Sync contribution invalid for op pool"
            )
        }
        metrics::inc_counter(&metrics::BEACON_PROCESSOR_SYNC_CONTRIBUTION_IMPORTED_TOTAL);
    }

    pub fn process_gossip_finality_update(
        self: &Arc<Self>,
        message_id: MessageId,
        peer_id: PeerId,
        light_client_finality_update: LightClientFinalityUpdate<T::EthSpec>,
        seen_timestamp: Duration,
    ) {
        match self
            .chain
            .verify_finality_update_for_gossip(light_client_finality_update, seen_timestamp)
        {
            Ok(_verified_light_client_finality_update) => {
                self.propagate_validation_result(message_id, peer_id, MessageAcceptance::Accept);
            }
            Err(e) => {
                metrics::register_finality_update_error(&e);
                match e {
                    LightClientFinalityUpdateError::MismatchedSignatureSlot { .. }
                    | LightClientFinalityUpdateError::MismatchedAttestedHeader { .. }
                    | LightClientFinalityUpdateError::MismatchedFinalizedHeader { .. }
                    | LightClientFinalityUpdateError::MismatchedProofOrSyncAggregate { .. } => {
                        debug!(
                            %peer_id,
                            error = ?e,
                            "Light client invalid finality update"
                        );

                        self.gossip_penalize_peer(
                            peer_id,
                            PeerAction::HighToleranceError,
                            "light_client_gossip_error",
                        );
                    }
                    LightClientFinalityUpdateError::TooEarly => {
                        debug!(
                            %peer_id,
                            error = ?e,
                            "Light client finality update too early"
                        );

                        self.gossip_penalize_peer(
                            peer_id,
                            PeerAction::HighToleranceError,
                            "light_client_gossip_error",
                        );
                    }
                    LightClientFinalityUpdateError::SigSlotStartIsNone
                    | LightClientFinalityUpdateError::FailedConstructingUpdate => debug!(
                        %peer_id,
                        error = ?e,
                        "Light client error constructing finality update"
                    ),
                    LightClientFinalityUpdateError::Ignore => {}
                }
                self.propagate_validation_result(message_id, peer_id, MessageAcceptance::Ignore);
            }
        };
    }

    pub fn process_gossip_optimistic_update(
        self: &Arc<Self>,
        message_id: MessageId,
        peer_id: PeerId,
        light_client_optimistic_update: LightClientOptimisticUpdate<T::EthSpec>,
        allow_reprocess: bool,
        seen_timestamp: Duration,
    ) {
        match self.chain.verify_optimistic_update_for_gossip(
            light_client_optimistic_update.clone(),
            seen_timestamp,
        ) {
            Ok(verified_light_client_optimistic_update) => {
                debug!(
                    %peer_id,
                    parent_root = %verified_light_client_optimistic_update.parent_root,
                    "Light client successful optimistic update"
                );

                self.propagate_validation_result(message_id, peer_id, MessageAcceptance::Accept);
            }
            Err(e) => {
                match e {
                    LightClientOptimisticUpdateError::UnknownBlockParentRoot(parent_root) => {
                        metrics::inc_counter(
                            &metrics::BEACON_PROCESSOR_REPROCESSING_QUEUE_SENT_OPTIMISTIC_UPDATES,
                        );
                        debug!(
                            %peer_id,
                            ?parent_root,
                            "Optimistic update for unknown block"
                        );

                        if allow_reprocess {
                            let processor = self.clone();
                            let msg = ReprocessQueueMessage::UnknownLightClientOptimisticUpdate(
                                QueuedLightClientUpdate {
                                    parent_root,
                                    process_fn: Box::new(move || {
                                        processor.process_gossip_optimistic_update(
                                            message_id,
                                            peer_id,
                                            light_client_optimistic_update,
                                            false, // Do not reprocess this message again.
                                            seen_timestamp,
                                        )
                                    }),
                                },
                            );

                            if self
                                .beacon_processor_send
                                .try_send(WorkEvent {
                                    drop_during_sync: true,
                                    work: Work::Reprocess(msg),
                                })
                                .is_err()
                            {
                                error!("Failed to send optimistic update for re-processing")
                            }
                        } else {
                            debug!(
                                %peer_id,
                                ?parent_root,
                                "Not sending light client update because it had been reprocessed"
                            );

                            self.propagate_validation_result(
                                message_id,
                                peer_id,
                                MessageAcceptance::Ignore,
                            );
                        }
                        return;
                    }
                    LightClientOptimisticUpdateError::MismatchedSignatureSlot { .. }
                    | LightClientOptimisticUpdateError::MismatchedAttestedHeader { .. }
                    | LightClientOptimisticUpdateError::MismatchedSyncAggregate { .. } => {
                        metrics::register_optimistic_update_error(&e);

                        debug!(
                            %peer_id,
                            error = ?e,
                            "Light client invalid optimistic update"
                        );

                        self.gossip_penalize_peer(
                            peer_id,
                            PeerAction::HighToleranceError,
                            "light_client_gossip_error",
                        )
                    }
                    LightClientOptimisticUpdateError::TooEarly => {
                        metrics::register_optimistic_update_error(&e);
                        debug!(
                            %peer_id,
                            error = ?e,
                            "Light client optimistic update too early"
                        );

                        self.gossip_penalize_peer(
                            peer_id,
                            PeerAction::HighToleranceError,
                            "light_client_gossip_error",
                        );
                    }
                    LightClientOptimisticUpdateError::SigSlotStartIsNone
                    | LightClientOptimisticUpdateError::FailedConstructingUpdate => {
                        metrics::register_optimistic_update_error(&e);

                        debug!(
                            %peer_id,
                            error = ?e,
                            "Light client error constructing optimistic update"
                        )
                    }
                    LightClientOptimisticUpdateError::Ignore => {}
                }
                self.propagate_validation_result(message_id, peer_id, MessageAcceptance::Ignore);
            }
        };
    }

    /// Handle an error whilst verifying an `Attestation` or `SignedAggregateAndProof` from the
    /// network.
    fn handle_attestation_verification_failure(
        self: &Arc<Self>,
        peer_id: PeerId,
        message_id: MessageId,
        failed_att: FailedAtt<T::EthSpec>,
        reprocess_allowance: ReprocessAllowance,
        error: AttnError,
        seen_timestamp: Duration,
    ) {
        let beacon_block_root = failed_att.beacon_block_root();
        let attestation_type = failed_att.kind();
        metrics::register_attestation_error(&error);
        match &error {
            AttnError::FutureSlot { .. } => {
                /*
                 * These errors can be triggered by a mismatch between our slot and the peer.
                 *
                 *
                 * The peer has published an invalid consensus message, _only_ if we trust our own clock.
                 */
                trace!(
                    %peer_id,
                    block = ?beacon_block_root,
                    ?attestation_type,
                    "Attestation is not within the last ATTESTATION_PROPAGATION_SLOT_RANGE slots"
                );

                // Peers that are slow or not to spec can spam us with these messages draining our
                // bandwidth. We therefore penalize these peers when they do this.
                self.gossip_penalize_peer(
                    peer_id,
                    PeerAction::LowToleranceError,
                    "attn_future_slot",
                );

                // Do not propagate these messages.
                self.propagate_validation_result(message_id, peer_id, MessageAcceptance::Ignore);
            }
            AttnError::PastSlot { .. } => {
                // Produce a slot clock frozen at the time we received the message from the
                // network.
                let seen_clock = &self.chain.slot_clock.freeze_at(seen_timestamp);
                let hindsight_verification =
                    attestation_verification::verify_propagation_slot_range::<_, T::EthSpec>(
                        seen_clock,
                        failed_att.attestation_data(),
                        &self.chain.spec,
                    );

                // Only penalize the peer if it would have been invalid at the moment we received
                // it.
                if STRICT_LATE_MESSAGE_PENALTIES && hindsight_verification.is_err() {
                    self.gossip_penalize_peer(
                        peer_id,
                        PeerAction::LowToleranceError,
                        "attn_past_slot",
                    );
                }

                self.propagate_validation_result(message_id, peer_id, MessageAcceptance::Ignore);
            }
            AttnError::InvalidSelectionProof { .. } | AttnError::InvalidSignature => {
                /*
                 * These errors are caused by invalid signatures.
                 *
                 * The peer has published an invalid consensus message.
                 */
                self.propagate_validation_result(message_id, peer_id, MessageAcceptance::Reject);
                self.gossip_penalize_peer(
                    peer_id,
                    PeerAction::LowToleranceError,
                    "attn_selection_proof",
                );
            }
            AttnError::EmptyAggregationBitfield => {
                /*
                 * The aggregate had no signatures and is therefore worthless.
                 *
                 * This is forbidden by the p2p spec. Reject the message.
                 *
                 */
                self.propagate_validation_result(message_id, peer_id, MessageAcceptance::Reject);
                self.gossip_penalize_peer(
                    peer_id,
                    PeerAction::LowToleranceError,
                    "attn_empty_agg_bitfield",
                );
            }
            AttnError::AggregatorPubkeyUnknown(_) => {
                /*
                 * The aggregator index was higher than any known validator index. This is
                 * possible in two cases:
                 *
                 * 1. The attestation is malformed
                 * 2. The attestation attests to a beacon_block_root that we do not know.
                 *
                 * It should be impossible to reach (2) without triggering
                 * `AttnError::UnknownHeadBlock`, so we can safely assume the peer is
                 * faulty.
                 *
                 * The peer has published an invalid consensus message.
                 */
                self.propagate_validation_result(message_id, peer_id, MessageAcceptance::Reject);
                self.gossip_penalize_peer(
                    peer_id,
                    PeerAction::LowToleranceError,
                    "attn_agg_pubkey",
                );
            }
            AttnError::AggregatorNotInCommittee { .. } => {
                /*
                 * The aggregator index was higher than any known validator index. This is
                 * possible in two cases:
                 *
                 * 1. The attestation is malformed
                 * 2. The attestation attests to a beacon_block_root that we do not know.
                 *
                 * It should be impossible to reach (2) without triggering
                 * `AttnError::UnknownHeadBlock`, so we can safely assume the peer is
                 * faulty.
                 *
                 * The peer has published an invalid consensus message.
                 */
                self.propagate_validation_result(message_id, peer_id, MessageAcceptance::Reject);
                self.gossip_penalize_peer(
                    peer_id,
                    PeerAction::LowToleranceError,
                    "attn_agg_not_in_committee",
                );
            }
            AttnError::AttesterNotInCommittee { .. } => {
                /*
                 * `SingleAttestation` from a validator is invalid because the `attester_index` is
                 * not in the claimed committee. There is no reason a non-faulty validator would
                 * send this message.
                 */
                self.propagate_validation_result(message_id, peer_id, MessageAcceptance::Reject);
                self.gossip_penalize_peer(
                    peer_id,
                    PeerAction::LowToleranceError,
                    "attn_single_not_in_committee",
                );
            }
            AttnError::AttestationSupersetKnown { .. } => {
                /*
                 * The aggregate attestation has already been observed on the network or in
                 * a block.
                 *
                 * The peer is not necessarily faulty.
                 */
                trace!(
                    %peer_id,
                    block = ?beacon_block_root,
                    ?attestation_type,
                    "Attestation already known"
                );
                self.propagate_validation_result(message_id, peer_id, MessageAcceptance::Ignore);
                return;
            }
            AttnError::AggregatorAlreadyKnown(_) => {
                /*
                 * There has already been an aggregate attestation seen from this
                 * aggregator index.
                 *
                 * The peer is not necessarily faulty.
                 */
                trace!(
                    %peer_id,
                    block = ?beacon_block_root,
                    ?attestation_type,
                    "Aggregator already known"
                );
                // This is an allowed behaviour.
                self.propagate_validation_result(message_id, peer_id, MessageAcceptance::Ignore);

                return;
            }
            AttnError::PriorAttestationKnown {
                validator_index,
                epoch,
            } => {
                /*
                 * We have already seen an attestation from this validator for this epoch.
                 *
                 * The peer is not necessarily faulty.
                 */
                debug!(
                    %peer_id,
                    block = ?beacon_block_root,
                    %epoch,
                    validator_index,
                    ?attestation_type,
                    "Prior attestation known"
                );

                self.propagate_validation_result(message_id, peer_id, MessageAcceptance::Ignore);

                return;
            }
            AttnError::ValidatorIndexTooHigh(_) => {
                /*
                 * The aggregator index (or similar field) was higher than the maximum
                 * possible number of validators.
                 *
                 * The peer has published an invalid consensus message.
                 */
                debug!(
                    %peer_id,
                    block = ?beacon_block_root,
                    ?attestation_type,
                    "Validation Index too high"
                );
                self.propagate_validation_result(message_id, peer_id, MessageAcceptance::Reject);
                self.gossip_penalize_peer(
                    peer_id,
                    PeerAction::LowToleranceError,
                    "attn_val_index_too_high",
                );
            }
            AttnError::CommitteeIndexNonZero(index) => {
                /*
                 * The validator index is not set to zero after Electra.
                 *
                 * The peer has published an invalid consensus message.
                 */
                debug!(
                    %peer_id,
                    block = ?beacon_block_root,
                    ?attestation_type,
                    committee_index = index,
                    "Committee index non zero"
                );
                self.propagate_validation_result(message_id, peer_id, MessageAcceptance::Reject);
                self.gossip_penalize_peer(
                    peer_id,
                    PeerAction::LowToleranceError,
                    "attn_comm_index_non_zero",
                );
            }
            AttnError::CommitteeIndexInvalid => {
                /*
                 * The committee index is invalid after Gloas.
                 *
                 * The peer has published an invalid consensus message.
                 */
                debug!(
                    %peer_id,
                    block = ?beacon_block_root,
                    ?attestation_type,
                    "Committee index invalid"
                );
                self.propagate_validation_result(message_id, peer_id, MessageAcceptance::Reject);
                self.gossip_penalize_peer(
                    peer_id,
                    PeerAction::LowToleranceError,
                    "attn_comm_index_invalid",
                );
            }
            AttnError::UnknownHeadBlock { beacon_block_root } => {
                trace!(
                    %peer_id,
                    block = ?beacon_block_root,
                    "Attestation for unknown block"
                );
                if reprocess_allowance.allows_block() {
                    // We don't know the block, get the sync manager to handle the block lookup, and
                    // send the attestation to be scheduled for re-processing.
                    self.send_sync_message(SyncMessage::UnknownBlockHashFromAttestation(
                        peer_id,
                        *beacon_block_root,
                    ));
                    let msg = match failed_att {
                        FailedAtt::Aggregate {
                            attestation,
                            seen_timestamp,
                            received_at,
                        } => {
                            metrics::inc_counter(
                                &metrics::BEACON_PROCESSOR_AGGREGATED_ATTESTATION_REQUEUED_TOTAL,
                            );
                            let processor = self.clone();
                            let measurement = pq_measurement::global().and_then(|_| {
                                pq_measurement::gossip::Deferred::new(format!(
                                    "0x{}",
                                    hex::encode(&message_id.0)
                                ))
                            });
                            ReprocessQueueMessage::UnknownBlockAggregate(QueuedAggregate {
                                beacon_block_root: *beacon_block_root,
                                measurement,
                                process_fn: Box::new(move || {
                                    processor.process_gossip_aggregate(
                                        message_id,
                                        peer_id,
                                        attestation,
                                        reprocess_allowance.next_requeue(),
                                        seen_timestamp,
                                        received_at,
                                    )
                                }),
                            })
                        }
                        FailedAtt::Unaggregate {
                            attestation,
                            subnet_id,
                            should_import,
                            seen_timestamp,
                            received_at,
                        } => {
                            metrics::inc_counter(
                                &metrics::BEACON_PROCESSOR_UNAGGREGATED_ATTESTATION_REQUEUED_TOTAL,
                            );
                            let processor = self.clone();
                            ReprocessQueueMessage::UnknownBlockUnaggregate(QueuedUnaggregate {
                                beacon_block_root: *beacon_block_root,
                                process_fn: Box::new(move || {
                                    processor.process_gossip_attestation(
                                        message_id,
                                        peer_id,
                                        attestation,
                                        subnet_id,
                                        should_import,
                                        reprocess_allowance.next_requeue(),
                                        seen_timestamp,
                                        received_at,
                                    )
                                }),
                            })
                        }
                    };

                    if !self.submit_reprocess(msg) {
                        error!("Failed to send attestation for re-processing")
                    }
                } else {
                    // We shouldn't make any further attempts to process this attestation.
                    //
                    // Don't downscore the peer since it's not clear if we requested this head
                    // block from them or not.
                    self.propagate_validation_result(
                        message_id,
                        peer_id,
                        MessageAcceptance::Ignore,
                    );
                }

                return;
            }
            AttnError::UnknownPayloadEnvelope { beacon_block_root } => {
                trace!(
                    %peer_id,
                    block = ?beacon_block_root,
                    "Payload-present attestation for block with unseen payload envelope"
                );
                if reprocess_allowance.allows_payload() {
                    // We haven't seen the block's payload envelope yet. Ask the sync manager to
                    // retrieve it, and schedule the attestation for re-processing once it arrives.
                    self.send_sync_message(SyncMessage::UnknownPayloadEnvelopeFromAttestation(
                        peer_id,
                        *beacon_block_root,
                    ));
                    let msg = match failed_att {
                        FailedAtt::Aggregate {
                            attestation,
                            seen_timestamp,
                            received_at,
                        } => {
                            metrics::inc_counter(
                                &metrics::BEACON_PROCESSOR_AGGREGATED_ATTESTATION_REQUEUED_TOTAL,
                            );
                            let processor = self.clone();
                            let measurement = pq_measurement::global().and_then(|_| {
                                pq_measurement::gossip::Deferred::new(format!(
                                    "0x{}",
                                    hex::encode(&message_id.0)
                                ))
                            });
                            ReprocessQueueMessage::UnknownPayloadAggregate(QueuedAggregate {
                                beacon_block_root: *beacon_block_root,
                                measurement,
                                process_fn: Box::new(move || {
                                    processor.process_gossip_aggregate(
                                        message_id,
                                        peer_id,
                                        attestation,
                                        reprocess_allowance.next_requeue(),
                                        seen_timestamp,
                                        received_at,
                                    )
                                }),
                            })
                        }
                        FailedAtt::Unaggregate {
                            attestation,
                            subnet_id,
                            should_import,
                            seen_timestamp,
                            received_at,
                        } => {
                            metrics::inc_counter(
                                &metrics::BEACON_PROCESSOR_UNAGGREGATED_ATTESTATION_REQUEUED_TOTAL,
                            );
                            let processor = self.clone();
                            ReprocessQueueMessage::UnknownPayloadUnaggregate(QueuedUnaggregate {
                                beacon_block_root: *beacon_block_root,
                                process_fn: Box::new(move || {
                                    processor.process_gossip_attestation(
                                        message_id,
                                        peer_id,
                                        attestation,
                                        subnet_id,
                                        should_import,
                                        reprocess_allowance.next_requeue(),
                                        seen_timestamp,
                                        received_at,
                                    )
                                }),
                            })
                        }
                    };

                    if !self.submit_reprocess(msg) {
                        error!("Failed to send attestation for re-processing")
                    }
                } else {
                    // We shouldn't make any further attempts to process this attestation.
                    self.propagate_validation_result(
                        message_id,
                        peer_id,
                        MessageAcceptance::Ignore,
                    );
                }

                return;
            }
            AttnError::UnknownTargetRoot(_) => {
                /*
                 * The block indicated by the target root is not known to us.
                 *
                 * We should always get `AttnError::UnknownHeadBlock` before we get this
                 * error, so this means we can get this error if:
                 *
                 * 1. The target root does not represent a valid block.
                 * 2. We do not have the target root in our DB.
                 *
                 * For (2), we should only be processing attestations when we should have
                 * all the available information. Note: if we do a weak-subjectivity sync
                 * it's possible that this situation could occur, but I think it's
                 * unlikely. For now, we will declare this to be an invalid message.
                 *
                 * The peer has published an invalid consensus message.
                 */
                self.propagate_validation_result(message_id, peer_id, MessageAcceptance::Reject);
                self.gossip_penalize_peer(
                    peer_id,
                    PeerAction::LowToleranceError,
                    "attn_unknown_target",
                );
            }
            AttnError::BadTargetEpoch => {
                /*
                 * The aggregator index (or similar field) was higher than the maximum
                 * possible number of validators.
                 *
                 * The peer has published an invalid consensus message.
                 */
                self.propagate_validation_result(message_id, peer_id, MessageAcceptance::Reject);
                self.gossip_penalize_peer(
                    peer_id,
                    PeerAction::LowToleranceError,
                    "attn_bad_target",
                );
            }
            AttnError::NoCommitteeForSlotAndIndex { .. } => {
                /*
                 * It is not possible to attest this the given committee in the given slot.
                 *
                 * The peer has published an invalid consensus message.
                 */
                self.propagate_validation_result(message_id, peer_id, MessageAcceptance::Reject);
                self.gossip_penalize_peer(
                    peer_id,
                    PeerAction::LowToleranceError,
                    "attn_no_committee",
                );
            }
            AttnError::NotExactlyOneCommitteeBitSet(_) => {
                /*
                 * The attestation doesn't have only one committee bit set.
                 *
                 * The peer has published an invalid consensus message.
                 */
                self.propagate_validation_result(message_id, peer_id, MessageAcceptance::Reject);
                self.gossip_penalize_peer(
                    peer_id,
                    PeerAction::LowToleranceError,
                    "attn_too_many_comm_bits",
                );
            }
            AttnError::AttestsToFutureBlock { .. } => {
                /*
                 * The beacon_block_root is from a higher slot than the attestation.
                 *
                 * The peer has published an invalid consensus message.
                 */
                self.propagate_validation_result(message_id, peer_id, MessageAcceptance::Reject);
                self.gossip_penalize_peer(
                    peer_id,
                    PeerAction::LowToleranceError,
                    "attn_future_block",
                );
            }
            AttnError::InvalidSubnetId { received, expected } => {
                /*
                 * The attestation was received on an incorrect subnet id.
                 */
                debug!(
                    ?expected,
                    ?received,
                    "Received attestation on incorrect subnet"
                );
                self.propagate_validation_result(message_id, peer_id, MessageAcceptance::Reject);
                self.gossip_penalize_peer(
                    peer_id,
                    PeerAction::LowToleranceError,
                    "attn_invalid_subnet_id",
                );
            }
            AttnError::Invalid(_) => {
                /*
                 * The attestation failed the state_processing verification.
                 *
                 * The peer has published an invalid consensus message.
                 */
                self.propagate_validation_result(message_id, peer_id, MessageAcceptance::Reject);
                self.gossip_penalize_peer(
                    peer_id,
                    PeerAction::LowToleranceError,
                    "attn_invalid_state_processing",
                );
            }
            AttnError::InvalidTargetEpoch { .. } => {
                /*
                 * The attestation is malformed.
                 *
                 * The peer has published an invalid consensus message.
                 */
                self.propagate_validation_result(message_id, peer_id, MessageAcceptance::Reject);
                self.gossip_penalize_peer(
                    peer_id,
                    PeerAction::LowToleranceError,
                    "attn_invalid_target_epoch",
                );
            }
            AttnError::InvalidTargetRoot { .. } => {
                /*
                 * The attestation is malformed.
                 *
                 * The peer has published an invalid consensus message.
                 */
                self.propagate_validation_result(message_id, peer_id, MessageAcceptance::Reject);
                self.gossip_penalize_peer(
                    peer_id,
                    PeerAction::LowToleranceError,
                    "attn_invalid_target_root",
                );
            }
            AttnError::TooManySkippedSlots {
                head_block_slot,
                attestation_slot,
            } => {
                /*
                 * The attestation references a head block that is too far behind the attestation slot.
                 *
                 * The message is not necessarily invalid, but we choose to ignore it.
                 */
                debug!(
                    %head_block_slot,
                    %attestation_slot,
                    "Rejected long skip slot attestation"
                );
                // In this case we wish to penalize gossipsub peers that do this to avoid future
                // attestations that have too many skip slots.
                self.propagate_validation_result(message_id, peer_id, MessageAcceptance::Reject);
                self.gossip_penalize_peer(
                    peer_id,
                    PeerAction::MidToleranceError,
                    "attn_too_many_skipped_slots",
                );
            }
            AttnError::HeadBlockFinalized { beacon_block_root } => {
                debug!(
                    block_root = ?beacon_block_root,
                    attestation_slot = %failed_att.attestation_data().slot,
                    "Ignored attestation to finalized block"
                );

                self.propagate_validation_result(message_id, peer_id, MessageAcceptance::Ignore);

                // The peer that sent us this could be a lagger, or a spammer, or this failure could
                // be due to us processing attestations extremely slowly. Don't be too harsh.
                self.gossip_penalize_peer(
                    peer_id,
                    PeerAction::HighToleranceError,
                    "attn_to_finalized_block",
                );
            }
            AttnError::BeaconChainError(e) => {
                match e.as_ref() {
                    BeaconChainError::DBError(Error::HotColdDBError(
                        HotColdDBError::FinalizedStateNotInHotDatabase { .. },
                    )) => {
                        debug!(%peer_id, "Attestation for finalized state");
                        self.propagate_validation_result(
                            message_id,
                            peer_id,
                            MessageAcceptance::Ignore,
                        );
                    }
                    BeaconChainError::MaxCommitteePromises(e) => {
                        debug!(
                            target_root = ?failed_att.attestation_data().target.root,
                            ?beacon_block_root,
                            slot = ?failed_att.attestation_data().slot,
                            ?attestation_type,
                            error = ?e,
                            %peer_id,
                            "Dropping attestation"
                        );
                        self.propagate_validation_result(
                            message_id,
                            peer_id,
                            MessageAcceptance::Ignore,
                        );
                    }
                    BeaconChainError::AttestationValidationError(e) => {
                        // Failures from `get_attesting_indices` end up here.
                        debug!(
                            %peer_id,
                            block_root = ?beacon_block_root,
                            attestation_slot = %failed_att.attestation_data().slot,
                            error = ?e,
                            "Rejecting attestation that failed validation"
                        );
                        self.propagate_validation_result(
                            message_id,
                            peer_id,
                            MessageAcceptance::Reject,
                        );
                        self.gossip_penalize_peer(
                            peer_id,
                            PeerAction::MidToleranceError,
                            "attn_validation_error",
                        );
                    }
                    _ => {
                        /*
                         * Lighthouse hit an unexpected error whilst processing the attestation. It
                         * should be impossible to trigger a `BeaconChainError` from the network,
                         * so we have a bug.
                         *
                         * It's not clear if the message is invalid/malicious.
                         */
                        error!(
                            ?beacon_block_root,
                            slot = ?failed_att.attestation_data().slot,
                            ?attestation_type,
                            %peer_id,
                            error = ?e,
                            "Unable to validate attestation"
                        );
                        self.propagate_validation_result(
                            message_id,
                            peer_id,
                            MessageAcceptance::Ignore,
                        );
                    }
                }
            }
            AttnError::SszTypesError(_) => {
                error!(
                    %peer_id,
                    block = ?beacon_block_root,
                    ?attestation_type,
                    "Rejecting attestation due to a critical SSZ types error"
                );
                self.propagate_validation_result(message_id, peer_id, MessageAcceptance::Reject);
                self.gossip_penalize_peer(
                    peer_id,
                    PeerAction::MidToleranceError,
                    "attn_ssz_types_error",
                );
            }
        }

        debug!(
            reason = ?error,
            block = ?beacon_block_root,
            %peer_id,
            ?attestation_type,
            "Invalid attestation from network"
        );
    }

    /// Handle an error whilst verifying a `SyncCommitteeMessage` or `SignedContributionAndProof` from the
    /// network.
    pub fn handle_sync_committee_message_failure(
        &self,
        peer_id: PeerId,
        message_id: MessageId,
        message_type: &str,
        error: SyncCommitteeError,
        sync_committee_message_slot: Slot,
        seen_timestamp: Duration,
    ) {
        metrics::register_sync_committee_error(&error);

        match &error {
            SyncCommitteeError::FutureSlot { .. } => {
                /*
                 * This error can be triggered by a mismatch between our slot and the peer.
                 *
                 *
                 * The peer has published an invalid consensus message, _only_ if we trust our own clock.
                 */
                trace!(
                    %peer_id,
                    ?message_type,
                    "Sync committee message is not within the last MAXIMUM_GOSSIP_CLOCK_DISPARITY slots"
                );

                // Unlike attestations, we have a zero slot buffer in case of sync committee messages,
                // so we don't penalize heavily.
                self.gossip_penalize_peer(
                    peer_id,
                    PeerAction::HighToleranceError,
                    "sync_future_slot",
                );

                // Do not propagate these messages.
                self.propagate_validation_result(message_id, peer_id, MessageAcceptance::Ignore);
            }
            SyncCommitteeError::PastSlot { .. } => {
                /*
                 * This error can be triggered by a mismatch between our slot and the peer.
                 *
                 *
                 * The peer has published an invalid consensus message, _only_ if we trust our own clock.
                 */
                trace!(
                    %peer_id,
                    ?message_type,
                    "Sync committee message is not within the last MAXIMUM_GOSSIP_CLOCK_DISPARITY slots"
                );

                // Compute the slot when we received the message.
                let received_slot = self
                    .chain
                    .slot_clock
                    .slot_of(seen_timestamp)
                    .unwrap_or_else(|| self.chain.slot_clock.genesis_slot());

                // The message is "excessively" late if it was more than one slot late.
                let excessively_late = received_slot > sync_committee_message_slot + 1;

                // This closure will lazily produce a slot clock frozen at the time we received the
                // message from the network and return a bool indicating if the message was invalid
                // at the time of receipt too.
                let invalid_in_hindsight = || {
                    let seen_clock = &self.chain.slot_clock.freeze_at(seen_timestamp);
                    let hindsight_verification =
                        sync_committee_verification::verify_propagation_slot_range(
                            seen_clock,
                            &sync_committee_message_slot,
                            &self.chain.spec,
                        );
                    hindsight_verification.is_err()
                };

                // Penalize the peer if the message was more than one slot late
                if STRICT_LATE_MESSAGE_PENALTIES && excessively_late && invalid_in_hindsight() {
                    self.gossip_penalize_peer(
                        peer_id,
                        PeerAction::HighToleranceError,
                        "sync_past_slot",
                    );
                }

                self.propagate_validation_result(message_id, peer_id, MessageAcceptance::Ignore);
            }
            SyncCommitteeError::EmptyAggregationBitfield => {
                /*
                 * The aggregate had no signatures and is therefore worthless.
                 *
                 * This is forbidden by the p2p spec. Reject the message.
                 *
                 */
                self.propagate_validation_result(message_id, peer_id, MessageAcceptance::Reject);
                self.gossip_penalize_peer(
                    peer_id,
                    PeerAction::LowToleranceError,
                    "sync_empty_agg_bitfield",
                );
            }
            SyncCommitteeError::InvalidSelectionProof { .. }
            | SyncCommitteeError::InvalidSignature => {
                /*
                 * These errors are caused by invalid signatures.
                 *
                 * The peer has published an invalid consensus message.
                 */
                self.propagate_validation_result(message_id, peer_id, MessageAcceptance::Reject);
                self.gossip_penalize_peer(
                    peer_id,
                    PeerAction::LowToleranceError,
                    "sync_invalid_proof_or_sig",
                );
            }
            SyncCommitteeError::AggregatorNotInCommittee { .. }
            | SyncCommitteeError::AggregatorPubkeyUnknown(_) => {
                /*
                * The aggregator is not in the committee for the given `ContributionAndSync` OR
                  The aggregator index was higher than any known validator index
                *
                * The peer has published an invalid consensus message.
                */
                self.propagate_validation_result(message_id, peer_id, MessageAcceptance::Reject);
                self.gossip_penalize_peer(
                    peer_id,
                    PeerAction::LowToleranceError,
                    "sync_bad_aggregator",
                );
            }
            SyncCommitteeError::SyncContributionSupersetKnown(_)
            | SyncCommitteeError::AggregatorAlreadyKnown(_) => {
                /*
                 * The sync committee message already been observed on the network or in
                 * a block.
                 *
                 * The peer is not necessarily faulty.
                 */
                trace!(
                    %peer_id,
                    ?message_type,
                    "Sync committee message is already known"
                );
                self.propagate_validation_result(message_id, peer_id, MessageAcceptance::Ignore);
                return;
            }
            SyncCommitteeError::UnknownValidatorIndex(_) => {
                /*
                 * The aggregator index (or similar field) was higher than the maximum
                 * possible number of validators.
                 *
                 * The peer has published an invalid consensus message.
                 */
                debug!(
                    %peer_id,
                    ?message_type,
                    "Validation Index too high"
                );
                self.propagate_validation_result(message_id, peer_id, MessageAcceptance::Reject);
                self.gossip_penalize_peer(
                    peer_id,
                    PeerAction::LowToleranceError,
                    "sync_unknown_validator",
                );
            }
            SyncCommitteeError::UnknownValidatorPubkey(_) => {
                debug!(
                    %peer_id,
                    ?message_type,
                    "Validator pubkey is unknown"
                );
                self.propagate_validation_result(message_id, peer_id, MessageAcceptance::Reject);
                self.gossip_penalize_peer(
                    peer_id,
                    PeerAction::LowToleranceError,
                    "sync_unknown_validator_pubkey",
                );
            }
            SyncCommitteeError::InvalidSubnetId { received, expected } => {
                /*
                 * The sync committee message was received on an incorrect subnet id.
                 */
                debug!(
                    ?expected,
                    ?received,
                    "Received sync committee message on incorrect subnet"
                );
                self.propagate_validation_result(message_id, peer_id, MessageAcceptance::Reject);
                self.gossip_penalize_peer(
                    peer_id,
                    PeerAction::LowToleranceError,
                    "sync_invalid_subnet_id",
                );
            }
            SyncCommitteeError::Invalid(_) => {
                /*
                 * The sync committee message failed the state_processing verification.
                 *
                 * The peer has published an invalid consensus message.
                 */
                self.propagate_validation_result(message_id, peer_id, MessageAcceptance::Reject);
                self.gossip_penalize_peer(
                    peer_id,
                    PeerAction::LowToleranceError,
                    "sync_invalid_state_processing",
                );
            }
            SyncCommitteeError::PriorSyncCommitteeMessageKnown { .. } => {
                /*
                 * We have already seen a sync committee message from this validator for this epoch.
                 *
                 * The peer is not necessarily faulty.
                 */
                debug!(
                    %peer_id,
                    ?message_type,
                    "Prior sync committee message known"
                );

                // Do not penalize the peer.

                self.propagate_validation_result(message_id, peer_id, MessageAcceptance::Ignore);

                return;
            }
            SyncCommitteeError::PriorSyncContributionMessageKnown { .. } => {
                /*
                 * We have already seen a sync contribution message from this validator for this epoch.
                 *
                 * The peer is not necessarily faulty.
                 */
                debug!(
                    %peer_id,
                    ?message_type,
                    "Prior sync contribution message known"
                );
                // We still penalize the peer slightly. We don't want this to be a recurring
                // behaviour.
                self.gossip_penalize_peer(
                    peer_id,
                    PeerAction::HighToleranceError,
                    "sync_prior_known",
                );

                self.propagate_validation_result(message_id, peer_id, MessageAcceptance::Ignore);

                return;
            }
            SyncCommitteeError::BeaconChainError(e) => {
                /*
                 * Lighthouse hit an unexpected error whilst processing the sync committee message. It
                 * should be impossible to trigger a `BeaconChainError` from the network,
                 * so we have a bug.
                 *
                 * It's not clear if the message is invalid/malicious.
                 */
                error!(
                    %peer_id,
                    error = ?e,
                    "Unable to validate sync committee message"
                );
                self.propagate_validation_result(message_id, peer_id, MessageAcceptance::Ignore);
            }
            SyncCommitteeError::BeaconStateError(e) => {
                /*
                 * Lighthouse hit an unexpected error whilst processing the sync committee message. It
                 * should be impossible to trigger a `BeaconStateError` from the network,
                 * so we have a bug.
                 *
                 * It's not clear if the message is invalid/malicious.
                 */
                error!(
                    %peer_id,
                    error = ?e,
                    "Unable to validate sync committee message"
                );
                self.propagate_validation_result(message_id, peer_id, MessageAcceptance::Ignore);
                // Penalize the peer slightly
                self.gossip_penalize_peer(
                    peer_id,
                    PeerAction::HighToleranceError,
                    "sync_beacon_state_error",
                );
            }
            SyncCommitteeError::ContributionError(e) => {
                error!(
                    %peer_id,
                    error = ?e,
                    "Error while processing sync contribution"
                );
                self.propagate_validation_result(message_id, peer_id, MessageAcceptance::Ignore);
                // Penalize the peer slightly
                self.gossip_penalize_peer(
                    peer_id,
                    PeerAction::HighToleranceError,
                    "sync_contribution_error",
                );
            }
            SyncCommitteeError::SyncCommitteeError(e) => {
                error!(
                    %peer_id,
                    error = ?e,
                    "Error while processing sync committee message"
                );
                self.propagate_validation_result(message_id, peer_id, MessageAcceptance::Ignore);
                // Penalize the peer slightly
                self.gossip_penalize_peer(
                    peer_id,
                    PeerAction::HighToleranceError,
                    "sync_committee_error",
                );
            }
            SyncCommitteeError::ArithError(e) => {
                /*
                This would most likely imply incompatible configs or an invalid message.
                */
                error!(
                    %peer_id,
                    error = ?e,
                    "Arithematic error while processing sync committee message"
                );
                self.propagate_validation_result(message_id, peer_id, MessageAcceptance::Ignore);
                self.gossip_penalize_peer(
                    peer_id,
                    PeerAction::LowToleranceError,
                    "sync_arith_error",
                );
            }
            SyncCommitteeError::InvalidSubcommittee { .. } => {
                /*
                The subcommittee index is higher than `SYNC_COMMITTEE_SUBNET_COUNT`. This would imply
                an invalid message.
                */
                self.propagate_validation_result(message_id, peer_id, MessageAcceptance::Reject);
                self.gossip_penalize_peer(
                    peer_id,
                    PeerAction::LowToleranceError,
                    "sync_invalid_subcommittee",
                );
            }
        }
        debug!(
            reason = ?error,
            %peer_id,
            ?message_type,
            "Invalid sync committee message from network"
        );
    }

    /// Propagate (accept) if `is_timely == true`, otherwise ignore.
    fn propagate_if_timely(&self, is_timely: bool, message_id: MessageId, peer_id: PeerId) {
        if is_timely {
            // The message is still relevant, propagate.
            self.propagate_validation_result(message_id, peer_id, MessageAcceptance::Accept);
        } else {
            // The message is not relevant, ignore. It might be that this message became irrelevant
            // during the time it took to process it, or it was received invalid.
            self.propagate_validation_result(message_id, peer_id, MessageAcceptance::Ignore);
        }
    }

    /// If an attestation (agg. or unagg.) is still valid with respect to the current time (i.e.,
    /// timely), propagate it on gossip. Otherwise, ignore it.
    fn propagate_attestation_if_timely(
        &self,
        attestation: AttestationRef<T::EthSpec>,
        message_id: MessageId,
        peer_id: PeerId,
    ) {
        let is_timely = attestation_verification::verify_propagation_slot_range::<_, T::EthSpec>(
            &self.chain.slot_clock,
            attestation.data(),
            &self.chain.spec,
        )
        .is_ok();

        self.propagate_if_timely(is_timely, message_id, peer_id)
    }

    /// If a payload envelope is still valid with respect to the current time (i.e., its slot
    /// matches the current slot), propagate it on gossip. Otherwise, ignore it.
    fn propagate_envelope_if_timely(
        &self,
        envelope_slot: Slot,
        message_id: MessageId,
        peer_id: PeerId,
    ) {
        let is_timely = self
            .chain
            .slot_clock
            .now()
            .is_some_and(|current_slot| envelope_slot == current_slot);

        self.propagate_if_timely(is_timely, message_id, peer_id)
    }

    /// If a sync committee signature or sync committee contribution is still valid with respect to
    /// the current time (i.e., timely), propagate it on gossip. Otherwise, ignore it.
    fn propagate_sync_message_if_timely(
        &self,
        sync_message_slot: Slot,
        message_id: MessageId,
        peer_id: PeerId,
    ) {
        let is_timely = self
            .chain
            .slot_clock
            .now()
            .is_some_and(|current_slot| sync_message_slot == current_slot);

        self.propagate_if_timely(is_timely, message_id, peer_id)
    }

    /// Stores a block as a SSZ file, if and where `invalid_block_storage` dictates.
    fn maybe_store_invalid_block(
        &self,
        invalid_block_storage: &InvalidBlockStorage,
        block_root: Hash256,
        block: &SignedBeaconBlock<T::EthSpec>,
        error: &BlockError,
    ) {
        if let InvalidBlockStorage::Enabled(base_dir) = invalid_block_storage {
            let block_path = base_dir.join(format!("{}_{:?}.ssz", block.slot(), block_root));
            let error_path = base_dir.join(format!("{}_{:?}.error", block.slot(), block_root));

            let write_file = |path: PathBuf, bytes: &[u8]| {
                // No need to write the same file twice. For the error file,
                // this means that we'll remember the first error message but
                // forget the rest.
                if path.exists() {
                    return;
                }

                // Write to the file.
                let write_result = fs::OpenOptions::new()
                    // Only succeed if the file doesn't already exist. We should
                    // have checked for this earlier.
                    .create_new(true)
                    .write(true)
                    .open(&path)
                    .map_err(|e| format!("Failed to open file: {:?}", e))
                    .map(|mut file| {
                        file.write_all(bytes)
                            .map_err(|e| format!("Failed to write file: {:?}", e))
                    });
                if let Err(e) = write_result {
                    error!(
                        error = e,
                        ?path,
                        ?block_root,
                        slot = %block.slot(),
                        "Failed to store invalid block/error"
                    )
                } else {
                    info!(
                        ?path,
                        ?block_root,
                        slot = %block.slot(),
                        "Stored invalid block/error"
                    )
                }
            };

            write_file(block_path, &block.as_ssz_bytes());
            write_file(error_path, error.to_string().as_bytes());
        }
    }

    #[allow(clippy::too_many_arguments)]
    #[instrument(
        name = "lh_process_execution_payload_envelope",
        parent = None,
        level = "debug",
        skip_all,
        fields(beacon_block_root = tracing::field::Empty),
    )]
    pub async fn process_gossip_execution_payload_envelope(
        self: Arc<Self>,
        message_id: MessageId,
        peer_id: PeerId,
        envelope: Arc<SignedExecutionPayloadEnvelopeGloas<T::EthSpec>>,
        seen_timestamp: Duration,
        cl_guard: Option<pq_measurement::cl::Attempt>,
    ) {
        if let Some(gossip_verified_envelope) = self
            .process_gossip_unverified_execution_payload_envelope(
                message_id,
                peer_id,
                envelope.clone(),
                seen_timestamp,
                cl_guard,
            )
            .await
        {
            let beacon_block_root = gossip_verified_envelope.signed_envelope.beacon_block_root();

            Span::current().record("beacon_block_root", beacon_block_root.to_string());

            // TODO(gloas) in process_gossip_block here we check_and_insert on the duplicate cache
            // before calling gossip_verified_block. We need this to ensure we dont try to execute the
            // payload multiple times.

            self.process_gossip_verified_execution_payload_envelope(
                peer_id,
                gossip_verified_envelope,
            )
            .await;
        }
    }

    pub async fn process_gossip_execution_payload_pq(
        self: Arc<Self>,
        message_id: MessageId,
        peer_id: PeerId,
        envelope: Arc<types::SignedExecutionPayloadEnvelopePq<T::EthSpec>>,
        cl_guard: Option<pq_measurement::cl::Attempt>,
    ) {
        let cl_id =
            pq_measurement::cl_global().map(|_| format!("0x{}", hex::encode(&message_id.0)));
        if let Some(id) = &cl_id {
            pq_measurement::cl::validation_started(id);
        }
        let verification_result = self
            .chain
            .verify_pq_envelope_for_gossip(envelope.clone())
            .await;
        cl_envelope_result(
            cl_id.as_deref(),
            verification_result.as_ref().map(|_| ()),
            true,
        );
        match verification_result {
            Ok(verified) => {
                self.propagate_validation_result(message_id, peer_id, MessageAcceptance::Accept);
                if let Err(error) = self.chain.process_verified_pq_envelope(verified).await {
                    debug!(?error, "Unable to import PQ execution payload");
                }
            }
            Err(EnvelopeError::BlockRootUnknown { block_root }) => {
                self.send_validation_result(message_id.clone(), peer_id, MessageAcceptance::Ignore);
                let slot = envelope.message.payload.slot_number;
                let processor = Arc::clone(&self);
                let measurement = cl_guard.and_then(|attempt| attempt.defer(cl_id.as_deref()?));
                let process_fn = Box::pin(async move {
                    if let Some(id) = &cl_id {
                        pq_measurement::cl::validation_started(id);
                    }
                    let result = processor
                        .chain
                        .verify_pq_envelope_for_gossip(envelope)
                        .await;
                    cl_envelope_result(cl_id.as_deref(), result.as_ref().map(|_| ()), false);
                    if let Ok(verified) = result {
                        processor.propagate_envelope_if_timely(slot, message_id, peer_id);
                        if let Err(error) =
                            processor.chain.process_verified_pq_envelope(verified).await
                        {
                            debug!(?error, "Unable to import deferred PQ execution payload");
                        }
                    }
                });
                if !self.submit_reprocess(ReprocessQueueMessage::UnknownBlockForEnvelope(
                    QueuedGossipEnvelope {
                        beacon_block_slot: slot,
                        beacon_block_root: block_root,
                        process_fn,
                        measurement,
                    },
                )) {
                    debug!(?block_root, "Unable to defer PQ execution payload");
                }
            }
            Err(error) => {
                let verdict = match error {
                    EnvelopeError::EnvelopeAlreadySeen { .. }
                    | EnvelopeError::PriorToFinalization { .. }
                    | EnvelopeError::BeaconChainError(_) => MessageAcceptance::Ignore,
                    _ => MessageAcceptance::Reject,
                };
                self.propagate_validation_result(message_id, peer_id, verdict);
                debug!(?error, "PQ execution payload failed gossip validation");
            }
        }
    }

    pub fn process_gossip_payload_attestation_pq(
        &self,
        message_id: MessageId,
        peer_id: PeerId,
        message: &types::PayloadAttestationMessagePq,
    ) {
        let verdict = match self.chain.verify_pq_payload_attestation(message) {
            Ok((indexed, ptc)) => {
                if let Err(error) = self
                    .chain
                    .apply_payload_attestation_to_fork_choice(&indexed, &ptc)
                {
                    debug!(
                        ?error,
                        "Unable to apply PQ payload attestation to fork choice"
                    );
                }
                MessageAcceptance::Accept
            }
            Err(
                PayloadAttestationError::InvalidSignature
                | PayloadAttestationError::NotInPTC { .. }
                | PayloadAttestationError::UnknownValidatorIndex(_),
            ) => MessageAcceptance::Reject,
            Err(_) => MessageAcceptance::Ignore,
        };
        self.propagate_validation_result(message_id, peer_id, verdict);
    }

    pub fn process_gossip_proposer_preferences_pq(
        &self,
        message_id: MessageId,
        peer_id: PeerId,
        preferences: Arc<types::SignedProposerPreferencesPq>,
    ) {
        let verdict = match self
            .chain
            .verify_pq_proposer_preferences_for_gossip(preferences)
        {
            Ok(()) => MessageAcceptance::Accept,
            Err(
                ProposerPreferencesError::BadSignature
                | ProposerPreferencesError::InvalidProposalSlot { .. }
                | ProposerPreferencesError::DependentRootTooRecent { .. },
            ) => MessageAcceptance::Reject,
            Err(_) => MessageAcceptance::Ignore,
        };
        self.propagate_validation_result(message_id, peer_id, verdict);
    }

    async fn process_gossip_unverified_execution_payload_envelope(
        self: &Arc<Self>,
        message_id: MessageId,
        peer_id: PeerId,
        envelope: Arc<SignedExecutionPayloadEnvelopeGloas<T::EthSpec>>,
        seen_duration: Duration,
        cl_guard: Option<pq_measurement::cl::Attempt>,
    ) -> Option<GossipVerifiedEnvelope<T>> {
        let envelope_delay =
            get_slot_delay_ms(seen_duration, envelope.slot(), &self.chain.slot_clock);

        let cl_id =
            pq_measurement::cl_global().map(|_| format!("0x{}", hex::encode(&message_id.0)));
        if let Some(id) = &cl_id {
            pq_measurement::cl::validation_started(id);
        }
        let verification_result = self
            .chain
            .clone()
            .verify_envelope_for_gossip(envelope.clone(), EnvelopeSource::Gossip)
            .await;
        cl_envelope_result(
            cl_id.as_deref(),
            verification_result.as_ref().map(|_| ()),
            true,
        );

        let verified_envelope = match verification_result {
            Ok(verified_envelope) => {
                metrics::set_gauge(
                    &metrics::ENVELOPE_DELAY_GOSSIP,
                    envelope_delay.as_millis() as i64,
                );

                // Write the time the envelope was observed into the delay cache.
                self.chain.envelope_times_cache.write().set_time_observed(
                    verified_envelope.signed_envelope.beacon_block_root(),
                    envelope.slot(),
                    seen_duration,
                    Some(peer_id.to_string()),
                );

                info!(
                    slot = %verified_envelope.signed_envelope.slot(),
                    root = ?verified_envelope.signed_envelope.beacon_block_root(),
                    "New envelope received"
                );

                self.propagate_validation_result(message_id, peer_id, MessageAcceptance::Accept);

                verified_envelope
            }
            Err(e) => {
                match e {
                    EnvelopeError::ExecutionPayloadError(ref epe) if !epe.penalize_peer() => {
                        self.propagate_validation_result(
                            message_id,
                            peer_id,
                            MessageAcceptance::Ignore,
                        );
                    }

                    EnvelopeError::BadSignature
                    | EnvelopeError::BuilderIndexMismatch { .. }
                    | EnvelopeError::SlotMismatch { .. }
                    | EnvelopeError::BlockHashMismatch { .. }
                    | EnvelopeError::ParentBeaconBlockRootMismatch { .. }
                    | EnvelopeError::InvalidPayloadHash(_)
                    | EnvelopeError::ExecutionRequestsRootMismatch { .. }
                    | EnvelopeError::UnknownValidator { .. }
                    | EnvelopeError::IncorrectBlockProposer { .. }
                    | EnvelopeError::ExecutionPayloadError(_)
                    | EnvelopeError::InvalidPqExecutionRequests(_)
                    | EnvelopeError::OperationListTooLong { .. }
                    | EnvelopeError::EnvelopeProcessingError(_) => {
                        self.propagate_validation_result(
                            message_id,
                            peer_id,
                            MessageAcceptance::Reject,
                        );
                        self.gossip_penalize_peer(
                            peer_id,
                            PeerAction::LowToleranceError,
                            "gossip_envelope_low",
                        );
                    }

                    EnvelopeError::BlockRootUnknown { block_root } => {
                        let envelope_slot = envelope.slot();

                        debug!(
                            ?block_root,
                            %envelope_slot,
                            "Envelope references unknown block, deferring to reprocess queue"
                        );

                        self.send_validation_result(
                            message_id.clone(),
                            peer_id,
                            MessageAcceptance::Ignore,
                        );

                        let inner_self = self.clone();
                        let chain = self.chain.clone();
                        let measurement = cl_guard.and_then(|attempt| attempt.defer(cl_id.as_deref()?));
                        let process_fn = Box::pin(async move {
                            if let Some(id) = &cl_id {
                                pq_measurement::cl::validation_started(id);
                            }
                            let result = chain
                                .verify_envelope_for_gossip(envelope, EnvelopeSource::Gossip)
                                .await;
                            cl_envelope_result(cl_id.as_deref(), result.as_ref().map(|_| ()), false);

                            match result {
                                Ok(verified_envelope) => {
                                    let envelope_slot = verified_envelope.signed_envelope.slot();
                                    inner_self.propagate_envelope_if_timely(
                                        envelope_slot,
                                        message_id,
                                        peer_id,
                                    );
                                    inner_self
                                        .process_gossip_verified_execution_payload_envelope(
                                            peer_id,
                                            verified_envelope,
                                        )
                                        .await;
                                }
                                Err(e) => {
                                    debug!(
                                        error = ?e,
                                        "Deferred envelope failed verification"
                                    );
                                }
                            }
                        });

                        if !self.submit_reprocess(ReprocessQueueMessage::UnknownBlockForEnvelope(
                            QueuedGossipEnvelope {
                                beacon_block_slot: envelope_slot,
                                beacon_block_root: block_root,
                                process_fn,
                                measurement,
                            },
                        )) {
                            error!(
                                %envelope_slot,
                                ?block_root,
                                "Failed to defer envelope import"
                            );
                        }
                    }

                    EnvelopeError::PriorToFinalization { .. }
                    | EnvelopeError::EnvelopeAlreadySeen { .. }
                    | EnvelopeError::BeaconChainError(_)
                    | EnvelopeError::BeaconStateError(_)
                    // The following variants are produced during envelope import, not gossip
                    // verification, so they cannot be reached here. Ignore them to be safe.
                    | EnvelopeError::BlockRootNotInForkChoice(_)
                    | EnvelopeError::InternalError(_) => {
                        self.propagate_validation_result(
                            message_id,
                            peer_id,
                            MessageAcceptance::Ignore,
                        );
                    }
                }
                return None;
            }
        };

        let envelope_slot = verified_envelope.signed_envelope.slot();
        let beacon_block_root = verified_envelope.signed_envelope.beacon_block_root();
        match self.chain.slot() {
            // We only need to do a simple check about the envelope slot vs the current slot because
            // `verify_envelope_for_gossip` already ensures that the envelope slot is within tolerance
            // for envelope imports.
            Ok(current_slot) if envelope_slot > current_slot => {
                warn!(
                    ?envelope_slot,
                    ?beacon_block_root,
                    msg = "if this happens consistently, check system clock",
                    "envelope arrived early"
                );

                // Take note of how early this envelope arrived.
                if let Some(duration) = self
                    .chain
                    .slot_clock
                    .start_of(envelope_slot)
                    .and_then(|start| start.checked_sub(seen_duration))
                {
                    metrics::observe_duration(
                        &metrics::BEACON_PROCESSOR_GOSSIP_PAYLOAD_ENVELOPE_EARLY_SECONDS,
                        duration,
                    );
                }

                metrics::inc_counter(
                    &metrics::BEACON_PROCESSOR_GOSSIP_PAYLOAD_ENVELOPE_REQUEUED_TOTAL,
                );

                let inner_self = self.clone();
                let process_fn = Box::pin(async move {
                    inner_self
                        .process_gossip_verified_execution_payload_envelope(
                            peer_id,
                            verified_envelope,
                        )
                        .await;
                });
                if self
                    .beacon_processor_send
                    .try_send(WorkEvent {
                        drop_during_sync: false,
                        work: Work::Reprocess(ReprocessQueueMessage::EarlyEnvelope(
                            QueuedGossipEnvelope {
                                beacon_block_slot: envelope_slot,
                                beacon_block_root,
                                process_fn,
                                measurement: None,
                            },
                        )),
                    })
                    .is_err()
                {
                    error!(
                        %envelope_slot,
                        ?beacon_block_root,
                        location = "envelope gossip",
                        "Failed to defer envelope import"
                    )
                }
                None
            }
            Ok(_) => Some(verified_envelope),
            Err(e) => {
                error!(
                    error = ?e,
                    %envelope_slot,
                    ?beacon_block_root,
                    location = "envelope gossip",
                    "Failed to defer envelope import"
                );
                None
            }
        }
    }

    async fn process_gossip_verified_execution_payload_envelope(
        self: Arc<Self>,
        peer_id: PeerId,
        verified_envelope: GossipVerifiedEnvelope<T>,
    ) {
        let _processing_start_time = Instant::now();
        let beacon_block_root = verified_envelope.signed_envelope.beacon_block_root();

        #[allow(clippy::result_large_err)]
        let result = self
            .chain
            .process_execution_payload_envelope(
                beacon_block_root,
                verified_envelope,
                NotifyExecutionLayer::Yes,
                BlockImportSource::Gossip,
                || Ok(()),
            )
            .await;

        // TODO(gloas) metrics
        // register_process_result_metrics(&result, metrics::BlockSource::Gossip, "envelope");

        match &result {
            Ok(AvailabilityProcessingStatus::Imported(_, block_root)) => {
                self.chain.recompute_head_at_current_slot().await;
                // The payload envelope is imported (`is_payload_received` is now true); release any
                // attestations awaiting this block's payload so they can be re-processed.
                self.notify_payload_envelope_imported(*block_root, EnvelopeSource::Gossip);
            }
            Ok(_) => {}
            Err(e) => {
                debug!(
                    ?beacon_block_root,
                    %peer_id,
                    error = ?e,
                    "Execution payload envelope processing failed"
                );
            }
        }
    }

    /// Inform the reprocess queue that a fully available block (or its payload envelope, post-gloas)
    /// has been imported, so any attestations waiting on it can be released.
    /// `source` identifies the import path for logging.
    pub(super) fn notify_import_after_column(
        &self,
        slot: Slot,
        block_root: Hash256,
        source: EnvelopeSource,
    ) {
        if self
            .chain
            .spec
            .fork_name_at_slot::<T::EthSpec>(slot)
            .gloas_enabled()
        {
            self.notify_payload_envelope_imported(block_root, source);
        } else {
            self.notify_block_imported(block_root, source);
        }
    }

    /// Inform the reprocess queue that `block_root` has been imported as a full block.
    /// `source` identifies the import path for logging.
    fn notify_block_imported(&self, block_root: Hash256, source: EnvelopeSource) {
        if self
            .beacon_processor_send
            .try_send(WorkEvent {
                drop_during_sync: false,
                work: Work::Reprocess(ReprocessQueueMessage::BlockImported { block_root }),
            })
            .is_err()
        {
            error!(
                source = source.as_ref(),
                ?block_root,
                "Failed to inform block import"
            )
        };
    }

    /// Inform the reprocess queue that `block_root`'s payload envelope has been imported, releasing
    /// any attestations awaiting the payload. `source` identifies the import path for logging.
    pub(crate) fn notify_payload_envelope_imported(
        &self,
        block_root: Hash256,
        source: EnvelopeSource,
    ) {
        if self
            .beacon_processor_send
            .try_send(WorkEvent {
                drop_during_sync: false,
                work: Work::Reprocess(ReprocessQueueMessage::PayloadEnvelopeImported {
                    block_root,
                }),
            })
            .is_err()
        {
            error!(
                source = source.as_ref(),
                ?block_root,
                "Failed to inform payload envelope import"
            )
        };
    }

    /// Process an EIP-8025 execution proof received over gossip.
    pub async fn process_gossip_execution_proof(
        self: Arc<Self>,
        message_id: MessageId,
        peer_id: PeerId,
        execution_proof: Arc<SignedExecutionProofEnvelope>,
    ) {
        let beacon_block_root = execution_proof.beacon_block_root();
        let proof_type = execution_proof.proof_type();

        match self
            .chain
            .verify_execution_proof_for_gossip(execution_proof, ProofSource::Gossip)
            .await
        {
            Ok(verified) => {
                debug!(
                    %beacon_block_root,
                    proof_type,
                    block_slot = %verified.block_slot,
                    "Verified execution proof from gossip"
                );
                self.propagate_validation_result(message_id, peer_id, MessageAcceptance::Accept);

                // This may be the proof the block's payload was waiting on.
                if let Err(error) = self
                    .chain
                    .promote_payload_if_proven(verified.proof.beacon_block_root())
                    .await
                {
                    debug!(
                        %beacon_block_root,
                        proof_type,
                        ?error,
                        "Could not validate payload after execution proof"
                    );
                }
            }
            Err(error) => {
                debug!(%beacon_block_root, proof_type, ?error, "Could not verify execution proof");
                let (acceptance, peer_action) = match &error {
                    // IGNORE: duplicates, unknown or finalized blocks.
                    ExecutionProofError::ProofAlreadySeen
                    | ExecutionProofError::ValidProofAlreadyKnown
                    | ExecutionProofError::DuplicateFromValidator { .. }
                    | ExecutionProofError::UnknownBlockRoot { .. }
                    | ExecutionProofError::PastFinalizedSlot { .. }
                    | ExecutionProofError::PayloadUnavailable { .. } => {
                        (MessageAcceptance::Ignore, None)
                    }
                    // REJECT: the proof is invalid.
                    ExecutionProofError::EmptyProofData
                    | ExecutionProofError::UnknownValidatorIndex(_)
                    | ExecutionProofError::ValidatorNotActive { .. }
                    | ExecutionProofError::InvalidSignature
                    | ExecutionProofError::InvalidProof => (
                        MessageAcceptance::Reject,
                        Some(PeerAction::LowToleranceError),
                    ),
                    // IGNORE without penalty: local faults (proof engine missing or
                    // unreachable).
                    ExecutionProofError::ProofEngineMissing
                    | ExecutionProofError::ProofEngine(_)
                    | ExecutionProofError::BeaconChainError(_) => (MessageAcceptance::Ignore, None),
                };
                if let Some(action) = peer_action {
                    self.gossip_penalize_peer(peer_id, action, "invalid execution proof");
                }
                self.propagate_validation_result(message_id, peer_id, acceptance);
            }
        }
    }

    #[instrument(
        name = "lh_process_execution_payload_bid",
        parent = None,
        level = "debug",
        skip_all,
        fields(parent_block_hash = ?bid.message().parent_block_hash(), parent_block_root = ?bid.message().parent_block_root()),
    )]
    pub fn process_gossip_execution_payload_bid(
        self: &Arc<Self>,
        message_id: MessageId,
        peer_id: PeerId,
        bid: Arc<SignedExecutionPayloadBid<T::EthSpec>>,
    ) {
        let verification_result = self.chain.verify_payload_bid_for_gossip(bid.clone());

        match verification_result {
            Ok(_) => {
                self.propagate_validation_result(message_id, peer_id, MessageAcceptance::Accept);
            }
            Err(
                PayloadBidError::BadSignature
                | PayloadBidError::InvalidBuilder { .. }
                | PayloadBidError::InvalidBuilderVersion { .. }
                | PayloadBidError::ExecutionPaymentNonZero { .. }
                | PayloadBidError::BlockHashEqualsParentBlockHash { .. }
                | PayloadBidError::InvalidBlobKzgCommitments { .. }
                | PayloadBidError::BidNotDescendantOfParent { .. }
                | PayloadBidError::InvalidPrevRandao { .. }
                | PayloadBidError::InconsistentFork(_),
            ) => {
                self.propagate_validation_result(message_id, peer_id, MessageAcceptance::Reject);
                self.gossip_penalize_peer(
                    peer_id,
                    PeerAction::LowToleranceError,
                    "invalid_gossip_payload_bid",
                );
            }
            Err(
                PayloadBidError::NoProposerPreferences { .. }
                | PayloadBidError::InvalidFeeRecipient
                | PayloadBidError::BuilderAlreadySeen { .. }
                | PayloadBidError::BidValueBelowCached { .. }
                | PayloadBidError::ParentBlockRootUnknown { .. }
                | PayloadBidError::ParentExecutionPayloadUnknown { .. }
                | PayloadBidError::BidNotCompatibleWithHead { .. }
                | PayloadBidError::BuilderCantCoverBid { .. }
                | PayloadBidError::BuilderExitPending { .. }
                | PayloadBidError::InvalidGasLimit
                | PayloadBidError::BeaconStateError(_)
                | PayloadBidError::InternalError(_)
                | PayloadBidError::InvalidBidSlot { .. }
                | PayloadBidError::UnableToReadSlot,
            ) => {
                self.propagate_validation_result(message_id, peer_id, MessageAcceptance::Ignore);
            }
            // These variants are direct-only (see their docs) and are matched here only because
            // `PayloadBidError` is shared. Reaching this arm is a wiring bug: log it, and ignore
            // rather than penalize the peer.
            Err(
                PayloadBidError::InvalidParentBlockHash { .. }
                | PayloadBidError::InvalidParentBlockRoot { .. }
                | PayloadBidError::UnexpectedBuilder { .. },
            ) => {
                error!("Direct-bid validation error from gossip payload bid verification");
                self.propagate_validation_result(message_id, peer_id, MessageAcceptance::Ignore);
            }
        }
    }

    #[instrument(
        name = "lh_process_proposer_preferences",
        parent = None,
        level = "debug",
        skip_all,
        fields(validator_index = ?proposer_preferences.message.validator_index, proposal_slot = ?proposer_preferences.message.proposal_slot),
    )]
    pub fn process_gossip_proposer_preferences(
        self: &Arc<Self>,
        message_id: MessageId,
        peer_id: PeerId,
        proposer_preferences: Arc<SignedProposerPreferencesGloas>,
    ) {
        let verification_result = self
            .chain
            .verify_proposer_preferences_for_gossip(proposer_preferences);

        match verification_result {
            Ok(_) => {
                self.propagate_validation_result(message_id, peer_id, MessageAcceptance::Accept);
            }
            Err(
                ProposerPreferencesError::AlreadySeen { .. }
                | ProposerPreferencesError::InvalidProposalEpoch { .. }
                | ProposerPreferencesError::ProposalEpochPreGloas { .. }
                | ProposerPreferencesError::ProposalSlotAlreadyPassed { .. }
                | ProposerPreferencesError::BeaconChainError(_)
                | ProposerPreferencesError::BeaconStateError(_)
                | ProposerPreferencesError::UnableToReadSlot
                | ProposerPreferencesError::DependentRootUnknown { .. }
                | ProposerPreferencesError::InvalidDependentRoot { .. },
            ) => {
                self.propagate_validation_result(message_id, peer_id, MessageAcceptance::Ignore);
            }
            Err(
                ProposerPreferencesError::InvalidProposalSlot { .. }
                | ProposerPreferencesError::BadSignature
                | ProposerPreferencesError::DependentRootTooRecent { .. },
            ) => {
                self.propagate_validation_result(message_id, peer_id, MessageAcceptance::Reject);
                self.gossip_penalize_peer(
                    peer_id,
                    PeerAction::LowToleranceError,
                    "invalid_gossip_proposer_preferences",
                );
            }
        }
    }

    #[instrument(
        level = "trace",
        skip_all,
        fields(
            peer_id = %peer_id,
            slot = %inclusion_list.message.slot,
            validator_index = inclusion_list.message.validator_index,
        )
    )]
    pub fn process_gossip_inclusion_list(
        self: &Arc<Self>,
        message_id: MessageId,
        peer_id: PeerId,
        inclusion_list: Box<SignedInclusionList>,
        seen_timestamp: Duration,
    ) {
        let verification_result = self
            .chain
            .verify_inclusion_list_for_gossip(*inclusion_list, seen_timestamp);
        if let Err(error) = &verification_result {
            metrics::register_inclusion_list_error(error);
        }

        match verification_result {
            Ok(verified_inclusion_list) => {
                // Concurrent workers can all pass the first-or-second check before any of them
                // imports, so only propagate based on the import outcome.
                let outcome = self.chain.import_inclusion_list(verified_inclusion_list);
                debug!(?outcome, "Imported gossip inclusion list");
                let acceptance = match outcome {
                    InsertOutcome::New | InsertOutcome::Equivocating => MessageAcceptance::Accept,
                    InsertOutcome::Seen
                    | InsertOutcome::SubsequentEquivocation
                    | InsertOutcome::Old => MessageAcceptance::Ignore,
                };
                self.propagate_validation_result(message_id, peer_id, acceptance);
            }
            Err(
                InclusionListVerificationError::AlreadySeenTwice { .. }
                | InclusionListVerificationError::FutureSlot { .. }
                | InclusionListVerificationError::PastSlot { .. }
                | InclusionListVerificationError::EmptyTransactions
                | InclusionListVerificationError::DependentRootUnknown { .. }
                | InclusionListVerificationError::InvalidDependentRoot { .. }
                | InclusionListVerificationError::UnableToReadSlot
                | InclusionListVerificationError::BeaconChainError(_)
                | InclusionListVerificationError::BeaconStateError(_),
            ) => {
                self.propagate_validation_result(message_id, peer_id, MessageAcceptance::Ignore);
            }
            Err(
                InclusionListVerificationError::InvalidTransactions(_)
                | InclusionListVerificationError::DependentRootTooRecent { .. }
                | InclusionListVerificationError::NotInCommittee { .. }
                | InclusionListVerificationError::UnknownValidatorIndex(_)
                | InclusionListVerificationError::InvalidSignature,
            ) => {
                self.propagate_validation_result(message_id, peer_id, MessageAcceptance::Reject);
                self.gossip_penalize_peer(
                    peer_id,
                    PeerAction::LowToleranceError,
                    "invalid_gossip_inclusion_list",
                );
            }
        }
    }

    #[instrument(
        level = "trace",
        skip_all,
        fields(
            peer_id = %peer_id,
            slot = %payload_attestation_message.data.slot,
            validator_index = payload_attestation_message.validator_index,
        )
    )]
    pub fn process_gossip_payload_attestation(
        self: &Arc<Self>,
        message_id: MessageId,
        peer_id: PeerId,
        payload_attestation_message: Box<PayloadAttestationMessageGloas>,
        reprocess_allowance: ReprocessAllowance,
    ) {
        // Clone the message for verification, retaining the original so that it can be
        // re-queued if it references a block we haven't seen yet.
        let result = self.chain.verify_payload_attestation_message_for_gossip(
            payload_attestation_message.as_ref().clone(),
        );

        self.process_gossip_payload_attestation_result(
            result,
            message_id,
            peer_id,
            payload_attestation_message,
            reprocess_allowance,
        );
    }

    fn process_gossip_payload_attestation_result(
        self: &Arc<Self>,
        result: Result<VerifiedPayloadAttestationMessage<T>, PayloadAttestationError>,
        message_id: MessageId,
        peer_id: PeerId,
        payload_attestation_message: Box<PayloadAttestationMessageGloas>,
        reprocess_allowance: ReprocessAllowance,
    ) {
        match result {
            Ok(verified) => {
                self.propagate_validation_result(message_id, peer_id, MessageAcceptance::Accept);

                if let Err(e) = self.chain.apply_payload_attestation_to_fork_choice(
                    verified.indexed_payload_attestation(),
                    verified.ptc(),
                ) {
                    match e {
                        BeaconChainError::ForkChoiceError(
                            ForkChoiceError::InvalidPayloadAttestation(e),
                        ) => {
                            debug!(
                                reason = ?e,
                                %peer_id,
                                "Payload attestation invalid for fork choice"
                            )
                        }
                        e => error!(
                            reason = ?e,
                            %peer_id,
                            "Error applying payload attestation to fork choice"
                        ),
                    }
                }

                if let Err(e) = self.chain.add_payload_attestation_to_pool(&verified) {
                    warn!(
                        reason = ?e,
                        %peer_id,
                        "Failed to add payload attestation to pool"
                    );
                }
            }
            Err(error) => {
                self.handle_payload_attestation_verification_failure(
                    peer_id,
                    message_id,
                    error,
                    payload_attestation_message,
                    reprocess_allowance,
                );
            }
        }
    }

    fn handle_payload_attestation_verification_failure(
        self: &Arc<Self>,
        peer_id: PeerId,
        message_id: MessageId,
        error: PayloadAttestationError,
        payload_attestation_message: Box<PayloadAttestationMessageGloas>,
        reprocess_allowance: ReprocessAllowance,
    ) {
        let message_slot = payload_attestation_message.data.slot;
        match &error {
            PayloadAttestationError::FutureSlot { .. } => {
                self.gossip_penalize_peer(
                    peer_id,
                    PeerAction::HighToleranceError,
                    "payload_attn_future_slot",
                );
                self.propagate_validation_result(message_id, peer_id, MessageAcceptance::Ignore);
            }
            PayloadAttestationError::PastSlot { .. }
            | PayloadAttestationError::PriorPayloadAttestationMessageKnown { .. } => {
                self.propagate_validation_result(message_id, peer_id, MessageAcceptance::Ignore);
            }
            PayloadAttestationError::UnknownHeadBlock { beacon_block_root } => {
                debug!(
                    %peer_id,
                    %message_slot,
                    "Payload attestation references unknown block"
                );
                if reprocess_allowance.allows_block() {
                    // We don't know the block yet, get the sync manager to handle the block lookup
                    self.send_sync_message(SyncMessage::UnknownBlockHashFromAttestation(
                        peer_id,
                        *beacon_block_root,
                    ));

                    // Queue the payload attestation for re-processing
                    metrics::inc_counter(
                        &metrics::BEACON_PROCESSOR_PAYLOAD_ATTESTATION_REQUEUED_TOTAL,
                    );
                    let processor = self.clone();
                    let msg = ReprocessQueueMessage::UnknownBlockPayloadAttestation(
                        QueuedPayloadAttestation {
                            beacon_block_root: *beacon_block_root,
                            process_fn: Box::new(move || {
                                processor.process_gossip_payload_attestation(
                                    message_id,
                                    peer_id,
                                    payload_attestation_message,
                                    reprocess_allowance.next_requeue(),
                                )
                            }),
                        },
                    );

                    if let Err(e) = self.beacon_processor_send.try_send(WorkEvent {
                        drop_during_sync: false,
                        work: Work::Reprocess(msg),
                    }) {
                        error!(
                            error = %e,
                            ?beacon_block_root,
                            %message_slot,
                            "Failed to send payload attestation for re-processing"
                        )
                    }
                } else {
                    self.propagate_validation_result(
                        message_id,
                        peer_id,
                        MessageAcceptance::Ignore,
                    );
                }
            }
            PayloadAttestationError::BlockNotAtSlot { .. } => {
                debug!(
                    %peer_id,
                    %message_slot,
                    "Payload attestation references block at wrong slot"
                );
                self.propagate_validation_result(message_id, peer_id, MessageAcceptance::Ignore);
            }
            PayloadAttestationError::PreGloasSlot { .. }
            | PayloadAttestationError::NotInPTC { .. } => {
                self.propagate_validation_result(message_id, peer_id, MessageAcceptance::Reject);
                self.gossip_penalize_peer(
                    peer_id,
                    PeerAction::LowToleranceError,
                    "payload_attn_not_in_ptc",
                );
            }
            PayloadAttestationError::UnknownValidatorIndex(_) => {
                self.propagate_validation_result(message_id, peer_id, MessageAcceptance::Reject);
                self.gossip_penalize_peer(
                    peer_id,
                    PeerAction::LowToleranceError,
                    "payload_attn_unknown_validator",
                );
            }
            PayloadAttestationError::InvalidSignature => {
                self.propagate_validation_result(message_id, peer_id, MessageAcceptance::Reject);
                self.gossip_penalize_peer(
                    peer_id,
                    PeerAction::LowToleranceError,
                    "payload_attn_invalid_sig",
                );
            }
            PayloadAttestationError::BeaconChainError(_) => {
                debug!(
                    %peer_id,
                    %message_slot,
                    ?error,
                    "Internal error verifying payload attestation"
                );
                self.propagate_validation_result(message_id, peer_id, MessageAcceptance::Ignore);
            }
        }
    }
}

/// The public chain verifier is the CL validation boundary; import/EL work is separate.
fn cl_envelope_result(id: Option<&str>, result: Result<(), &EnvelopeError>, can_defer: bool) {
    let Some(id) = id else { return };
    pq_measurement::cl::validation_finished(id);
    let (outcome, reason) = match result {
        Ok(()) => ("accepted", "none"),
        Err(EnvelopeError::BlockRootUnknown { .. }) if can_defer => return,
        Err(EnvelopeError::BlockRootUnknown { .. }) => ("ignored", "unknown_parent"),
        Err(EnvelopeError::EnvelopeAlreadySeen { .. }) => ("ignored", "duplicate"),
        Err(EnvelopeError::PriorToFinalization { .. }) => ("ignored", "other"),
        Err(
            EnvelopeError::BeaconChainError(_)
            | EnvelopeError::BeaconStateError(_)
            | EnvelopeError::InternalError(_),
        ) => ("error", "other"),
        Err(_) => ("rejected", "invalid"),
    };
    pq_measurement::cl::verifier_result(id, outcome, reason);
}

fn verified_full_column_alias<T: BeaconChainTypes>(
    verification: &Result<GossipVerifiedDataColumn<T>, GossipDataColumnError>,
) -> Option<Alias> {
    let verified = verification.as_ref().ok()?;
    Some(Alias {
        rule: "da-column-v1",
        commitment: verified.block_root().0,
        slot: verified.slot().as_u64(),
        column_index: Some(verified.index()),
        provenance: "gossip-verified full sidecar with original MessageId",
        native_binding: false,
    })
}

fn verified_partial_column_alias<E: EthSpec>(
    verification: &PartialColumnVerificationResult<E>,
    spec: &types::ChainSpec,
) -> Option<Alias> {
    let PartialColumnVerificationResult::Ok(verified) = verification else {
        return None;
    };
    let partial = verified.as_partial_column();
    // Decode uses the subnet as its column candidate. Require the one-column
    // mapping and actual KZG-verified cells before binding that candidate.
    if usize::try_from(spec.data_column_sidecar_subnet_count).ok() != Some(E::number_of_columns())
        || partial.sidecar().column().is_empty()
    {
        return None;
    }
    Some(Alias {
        rule: "da-column-v1",
        commitment: partial.block_root().0,
        slot: verified.slot().as_u64(),
        column_index: Some(*partial.index()),
        provenance: "gossip-verified partial sidecar with original group, checked preset and KZG-verified cells",
        native_binding: true,
    })
}

#[cfg(test)]
mod tests {
    use super::ReprocessAllowance::{BlockAndPayload, BlockOnly, None, PayloadOnly};

    #[tokio::test]
    #[cfg_attr(
        debug_assertions,
        ignore = "builds PQ genesis keys and real KZG columns"
    )]
    async fn data_column_aliases_require_actual_gossip_verification() {
        use super::{verified_full_column_alias, verified_partial_column_alias};
        use beacon_chain::{
            ChainConfig, kzg_utils::blobs_to_data_column_sidecars_gloas,
            test_utils::BeaconChainHarness,
        };
        use execution_layer::test_utils::generate_blobs;
        use lighthouse_network::types::{GossipEncoding, GossipKind, GossipTopic, decode_partial};
        use ssz::Encode;
        use std::{sync::Arc, time::Duration};
        use types::{
            CellBitmap, DataColumnSubnetId, EthSpec, ForkContext, ForkName, Hash256,
            MinimalEthSpec, PartialDataColumn, PartialDataColumnGroupId, Slot,
        };

        type E = MinimalEthSpec;
        let fork = ForkName::Pq;
        let spec = Arc::new(fork.make_genesis_spec(E::default_spec()));
        let harness = BeaconChainHarness::builder(E::default())
            .spec(spec.clone())
            .deterministic_keypairs(E::slots_per_epoch() as usize)
            .fresh_ephemeral_store()
            .mock_execution_layer()
            .chain_config(ChainConfig {
                enable_partial_columns: true,
                pq_prover: Some(beacon_chain::chain_config::PqProverConfig::Reference),
                verify_envelope_payload_hash_on_cl: false,
                ..Default::default()
            })
            .build();
        let slot = Slot::new(1);
        harness.set_current_slot(slot);
        let bundle = generate_blobs::<E>(1, fork).unwrap().0;
        let (contents, _) = harness
            .make_pq_block_with_bid(
                harness.get_current_state(),
                slot,
                &[],
                Option::None,
                bundle.commitments.to_vec().try_into().unwrap(),
            )
            .await;
        let root = contents.0.canonical_root();
        harness.process_block(slot, root, contents).await.unwrap();
        let forks = ForkContext::new::<E>(slot, Hash256::ZERO, &spec);
        let columns = blobs_to_data_column_sidecars_gloas(
            &bundle.blobs.iter().collect::<Vec<_>>(),
            root,
            slot,
            &harness.chain.kzg,
            &spec,
        )
        .unwrap();
        assert!(columns.len() > 1);
        let mut indices = Vec::new();

        for full in columns.into_iter().take(2) {
            let index = *full.index();
            let subnet = DataColumnSubnetId::from_column_index(index, &spec);
            let wrong_subnet =
                DataColumnSubnetId::from_column_index(index.saturating_add(1), &spec);
            let failed_full = harness
                .chain
                .verify_data_column_sidecar_for_gossip(full.clone(), wrong_subnet)
                .await;
            assert!(matches!(
                failed_full,
                Err(super::GossipDataColumnError::InvalidSubnetId { .. })
            ));
            assert!(verified_full_column_alias(&failed_full).is_none());
            let verified_full = harness
                .chain
                .verify_data_column_sidecar_for_gossip(full.clone(), subnet)
                .await;
            let full_alias = verified_full_column_alias(&verified_full).unwrap_or_else(|| {
                panic!("full DA verification failed: {:?}", verified_full.err())
            });

            let PartialDataColumn::Gloas(partial) = full.to_partial().unwrap() else {
                panic!("post-Gloas fixture")
            };
            let topic = GossipTopic::new(
                GossipKind::DataColumnSidecar(subnet),
                GossipEncoding::default(),
                forks.current_fork_digest(),
            );
            let mut group = vec![1]; // Post-Gloas native group version.
            group.extend(
                PartialDataColumnGroupId {
                    beacon_block_root: root,
                    slot,
                }
                .as_ssz_bytes(),
            );
            let decoded =
                decode_partial::<E>(&topic, &group, &partial.sidecar.as_ssz_bytes(), &forks)
                    .unwrap();
            let verified_partial = harness
                .chain
                .verify_partial_data_column_sidecar_for_gossip(Box::new(decoded), Duration::ZERO)
                .await;
            let partial_alias = verified_partial_column_alias(&verified_partial, &spec)
                .expect("valid partial with cells");
            assert_eq!(full_alias.commitment, root.0);
            assert_eq!(full_alias.commitment, partial_alias.commitment);
            assert_eq!(full_alias.slot, slot.as_u64());
            assert_eq!(full_alias.slot, partial_alias.slot);
            assert_eq!(full_alias.column_index, Some(index));
            assert_eq!(full_alias.column_index, partial_alias.column_index);
            assert!(!full_alias.native_binding);
            assert!(partial_alias.native_binding);
            indices.push(index);

            let mut wrong_preset = (*spec).clone();
            wrong_preset.data_column_sidecar_subnet_count = wrong_preset
                .data_column_sidecar_subnet_count
                .saturating_sub(1);
            assert!(verified_partial_column_alias(&verified_partial, &wrong_preset).is_none());

            let mut bad_cell = partial.clone();
            bad_cell.sidecar.kzg_proofs = vec![types::KzgProof::empty()].try_into().unwrap();
            let failed_partial = harness
                .chain
                .verify_partial_data_column_sidecar_for_gossip(
                    Box::new(bad_cell.into()),
                    Duration::ZERO,
                )
                .await;
            assert!(matches!(
                failed_partial,
                super::PartialColumnVerificationResult::Err(
                    super::GossipPartialDataColumnError::GossipDataColumnError(
                        super::GossipDataColumnError::InvalidKzgProof(_)
                    )
                )
            ));
            assert!(verified_partial_column_alias(&failed_partial, &spec).is_none());

            let mut empty = partial;
            empty.sidecar.cells_present_bitmap =
                CellBitmap::<E>::with_capacity(empty.sidecar.column.len()).unwrap();
            empty.sidecar.column = Default::default();
            empty.sidecar.kzg_proofs = Default::default();
            let no_cells = harness
                .chain
                .verify_partial_data_column_sidecar_for_gossip(
                    Box::new(empty.into()),
                    Duration::ZERO,
                )
                .await;
            assert!(matches!(
                no_cells,
                super::PartialColumnVerificationResult::Err(
                    super::GossipPartialDataColumnError::EmptyMessage
                )
            ));
            assert!(verified_partial_column_alias(&no_cells, &spec).is_none());
        }
        assert_eq!(indices, [0, 1]);
    }

    #[test]
    fn reprocess_allowance_gates() {
        // A block re-queue is only permitted for a freshly received attestation.
        assert!(BlockAndPayload.allows_block());
        assert!(BlockOnly.allows_block());
        assert!(!PayloadOnly.allows_block());
        assert!(!None.allows_block());

        // A payload-envelope re-queue is permitted until we've already re-queued for it.
        assert!(BlockAndPayload.allows_payload());
        assert!(PayloadOnly.allows_payload());
        assert!(!BlockOnly.allows_payload());
        assert!(!None.allows_payload());
    }

    #[test]
    fn reprocess_allowance_progression() {
        // Each re-queue narrows the allowance to the next variant in the progression.
        assert_eq!(BlockAndPayload.next_requeue(), PayloadOnly);
        assert_eq!(BlockOnly.next_requeue(), None);
        assert_eq!(PayloadOnly.next_requeue(), None);
        assert_eq!(None.next_requeue(), None);
    }

    #[test]
    fn reprocess_allowance_is_bounded() {
        // Safety property: from any starting state, re-queuing twice reaches the terminal `None`,
        // so an attestation can never loop indefinitely.
        for start in [BlockAndPayload, BlockOnly, PayloadOnly, None] {
            assert_eq!(
                start.next_requeue().next_requeue(),
                None,
                "re-queuing twice from {start:?} should be terminal"
            );
        }
    }
}
