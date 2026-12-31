use std::collections::HashMap;
use std::marker::PhantomData;
use std::sync::Arc;
use std::time::Instant;

use proto_array::PayloadStatus;

use bls::Signature;
use execution_layer::{BlockProposalContentsGloas, PayloadAttributes, PayloadParameters};
use futures::future::OptionFuture;
use operation_pool::CompactAttestationRef;
use ssz::{Encode, ProgressiveBitList, TryFromIter};
use ssz_types::ProgressiveVariableList;
use state_processing::common::{get_attesting_indices_from_state, get_indexed_payload_attestation};
use state_processing::envelope_processing::verify_execution_payload_envelope;
use state_processing::epoch_cache::initialize_epoch_cache;
use state_processing::per_block_processing::is_valid_indexed_payload_attestation;
use state_processing::per_block_processing::{
    apply_parent_execution_payload, compute_timestamp_at_slot, get_expected_withdrawals,
};
use state_processing::state_advance::complete_state_advance;
use state_processing::{
    BlockSignatureStrategy, ConsensusContext, VerifyBlockRoot, VerifySignatures,
};
use task_executor::JoinHandle;
use tracing::{Instrument, debug, debug_span, error, info, instrument, trace, warn};
use tree_hash::TreeHash;
use types::consts::gloas::BUILDER_INDEX_SELF_BUILD;
use types::{
    Address, Attestation, AttestationGloas, AttesterSlashing, AttesterSlashingGloas, BeaconBlock,
    BeaconBlockBodyGloas, BeaconBlockBodyHeze, BeaconBlockBodyIzar, BeaconBlockGloas,
    BeaconBlockHeze, BeaconBlockIzar, BeaconState, BeaconStateError, BlobsList, BuilderExitRequest,
    BuilderIndex, Deposit, Eth1Data, EthSpec, ExecutionBlockHash, ExecutionPayloadBid,
    ExecutionPayloadEnvelope, ExecutionRequests, ExecutionRequestsRef, FullPayload, Graffiti,
    Hash256, IndexedAttestation, KzgProofs, PayloadAttestation, ProposerPreferences,
    ProposerSlashing, RelativeEpoch, SignedBeaconBlock, SignedBlsToExecutionChange,
    SignedExecutionPayloadBid, SignedExecutionPayloadBidBase, SignedExecutionPayloadEnvelope,
    SignedExecutionPayloadEnvelopeSummary, SignedVoluntaryExit, Slot, SyncAggregate, Uint256,
    Withdrawal, Withdrawals, xmss_ext::VrfProof,
};

use builder_client::BidRequestContext;
use eth2::types::BuilderConfig;
use sensitive_url::SensitiveUrl;
use slot_clock::SlotClock;

use crate::block_production::bid_selection::{self, BidCandidate, BidSource, ExecutionPayloadData};
use crate::payload_bid_verification::PayloadBidError;
use crate::payload_bid_verification::direct_verified_bid::verify_direct_bid;
use crate::payload_bid_verification::gossip_verified_bid::{
    builder_exit_requested, verify_bid_state_conditions,
};
use crate::payload_bid_verification::payload_bid_cache::BidParent;
use crate::pending_payload_envelopes::PendingEnvelopeData;
use crate::{
    BeaconChain, BeaconChainError, BeaconChainTypes, BlockProductionError,
    ProduceBlockVerification, block_production::BlockProductionState,
    graffiti_calculator::GraffitiSettings, metrics,
};

pub const BID_VALUE_SELF_BUILD: u64 = 0;
pub const EXECUTION_PAYMENT_TRUSTLESS_BUILD: u64 = 0;

type ConsensusBlockValue = u64;

pub type PayloadEnvelopeContents<E> = (
    Arc<ExecutionPayloadEnvelope<E>>,
    KzgProofs<E>,
    Arc<BlobsList<E>>,
);

/// Execution payload value in wei: the local payload's EL value when self-building, or the
/// bid value when committing to a builder bid.
type ExecutionPayloadValue = Uint256;

type BlockProductionResult<E> = (
    BeaconBlock<E>,
    BeaconState<E>,
    ConsensusBlockValue,
    ExecutionPayloadValue,
    Option<PayloadEnvelopeContents<E>>,
    // The winning builder's URL when a direct builder won, for the `Eth-Builder-Url` response header.
    // Kept as a `SensitiveUrl` (redacted in logs); stringified only at the header boundary.
    Option<SensitiveUrl>,
);

pub type PreparePayloadResult<E> = Result<BlockProposalContentsGloas<E>, BlockProductionError>;
pub type PreparePayloadHandle<E> = JoinHandle<Option<PreparePayloadResult<E>>>;

pub struct PartialBeaconBlock<E: EthSpec> {
    slot: Slot,
    proposer_index: u64,
    parent_root: Hash256,
    randao_reveal: Signature,
    eth1_data: Option<Eth1Data>,
    graffiti: Graffiti,
    proposer_slashings: Vec<ProposerSlashing>,
    attester_slashings: Vec<AttesterSlashingGloas<E>>,
    attestations: Vec<AttestationGloas<E>>,
    payload_attestations: Vec<PayloadAttestation<E>>,
    deposits: Vec<Deposit>,
    voluntary_exits: Vec<SignedVoluntaryExit>,
    sync_aggregate: SyncAggregate<E>,
    bls_to_execution_changes: Vec<SignedBlsToExecutionChange>,
}

/// The result of a local payload build, used to decide whether to include a builder bid
/// from the gossip cache or fall back to self-build.
///
/// [`ExecutionPayloadData`] and the selection types ([`BidCandidate`], [`BidSource`]) live in the
/// fork-agnostic [`bid_selection`](super::bid_selection) module.
pub struct LocalBuildResult<E: EthSpec> {
    pub payload_data: ExecutionPayloadData<E>,
    /// EL block value (in wei) of the locally-built payload.
    pub payload_value: types::Uint256,
    /// `true` if the EL signaled `engine_getPayload`'s `shouldOverrideBuilder` flag.
    pub should_override_builder: bool,
}

impl<T: BeaconChainTypes> BeaconChain<T> {
    pub async fn produce_block_with_verification_gloas(
        self: &Arc<Self>,
        randao_reveal: Signature,
        slot: Slot,
        graffiti_settings: GraffitiSettings,
        verification: ProduceBlockVerification,
        builder_config: BuilderConfig,
    ) -> Result<BlockProductionResult<T::EthSpec>, BlockProductionError> {
        metrics::inc_counter(&metrics::BLOCK_PRODUCTION_REQUESTS);
        let _complete_timer = metrics::start_timer(&metrics::BLOCK_PRODUCTION_TIMES);
        // Part 1/2 (blocking)
        //
        // Load the parent state from disk.
        let chain = self.clone();
        let block_production_state = self
            .task_executor
            .spawn_blocking_handle(
                move || chain.load_state_for_block_production(slot),
                "load_state_for_block_production",
            )
            .ok_or(BlockProductionError::ShuttingDown)?
            .await
            .map_err(BlockProductionError::TokioJoin)??;
        let BlockProductionState {
            state,
            state_root: state_root_opt,
            parent_root,
            parent_payload_status,
            parent_envelope,
        } = block_production_state;

        // Part 2/2 (async, with some blocking components)
        //
        // Produce the block upon the state
        self.produce_block_on_state_gloas(
            state,
            state_root_opt,
            parent_root,
            parent_payload_status,
            parent_envelope,
            slot,
            randao_reveal,
            graffiti_settings,
            verification,
            builder_config,
        )
        .await
    }

    pub async fn produce_izar_block(
        self: &Arc<Self>,
        slot: Slot,
        randao_reveal: VrfProof,
        graffiti_settings: GraffitiSettings,
        builder_config: BuilderConfig,
    ) -> Result<BlockProductionResult<T::EthSpec>, BlockProductionError> {
        let chain = self.clone();
        let loaded = self
            .task_executor
            .spawn_blocking_handle(
                move || chain.load_state_for_block_production(slot),
                "load_izar_production_state",
            )
            .ok_or(BlockProductionError::ShuttingDown)?
            .await
            .map_err(BlockProductionError::TokioJoin)??;
        let guard = eth_telemetry::orbit::ProposalGuard(eth_telemetry::orbit::Proposal::start(
            slot.as_u64(),
            || format!("{:#x}", loaded.parent_root),
        ));
        let result = self
            .build_izar_block(
                slot,
                randao_reveal,
                graffiti_settings,
                builder_config,
                loaded,
                guard.0.clone(),
            )
            .await;
        guard.finish(result.is_ok());
        result
    }

    async fn build_izar_block(
        self: &Arc<Self>,
        slot: Slot,
        randao_reveal: VrfProof,
        graffiti_settings: GraffitiSettings,
        builder_config: BuilderConfig,
        loaded: BlockProductionState<T::EthSpec>,
        observation: Option<Arc<eth_telemetry::orbit::Proposal>>,
    ) -> Result<BlockProductionResult<T::EthSpec>, BlockProductionError> {
        use typenum::Unsigned;
        let BlockProductionState {
            mut state,
            state_root,
            parent_root,
            parent_payload_status,
            parent_envelope,
        } = loaded;
        let should_build_on_full = self
            .canonical_head
            .fork_choice_read_lock()
            .should_build_on_full(&parent_root, parent_payload_status, slot, &self.spec)
            .map_err(|error| {
                BlockProductionError::BeaconChain(Box::new(BeaconChainError::ForkChoiceError(
                    error,
                )))
            })?;
        let parent_envelope = if should_build_on_full {
            parent_envelope
        } else {
            None
        };
        let requests = if should_build_on_full {
            parent_envelope
                .as_ref()
                .ok_or(BlockProductionError::MissingParentExecutionPayload)?
                .execution_requests()
                .cloned()
        } else {
            ExecutionRequests::empty(types::ForkName::Izar)
                .map_err(BlockProductionError::InconsistentFork)?
        };

        let chain = self.clone();
        let parent_requests = requests.clone();
        let (state, ops_state, proposer_index) = self
            .task_executor
            .spawn_blocking_handle(
                move || {
                    complete_state_advance(
                        &mut state,
                        state_root,
                        slot,
                        chain.builder_onboarding_cache.as_deref(),
                        &chain.spec,
                    )?;
                    if !matches!(state, BeaconState::Izar(_)) {
                        return Err(BlockProductionError::InvalidBlockVariant(
                            "Izar production needs Izar state".into(),
                        ));
                    }
                    state.build_committee_cache(RelativeEpoch::Current, &chain.spec)?;
                    state.build_committee_cache(RelativeEpoch::Previous, &chain.spec)?;
                    let proposer_index = state.get_beacon_proposer_index(slot, &chain.spec)? as u64;

                    let mut ops_state = state.clone();
                    if should_build_on_full {
                        apply_parent_execution_payload(
                            &mut ops_state,
                            parent_requests.to_ref(),
                            &chain.spec,
                        )?;
                    }
                    ops_state.apply_pending_mutations()?;
                    Ok((state, ops_state, proposer_index))
                },
                "prepare_izar_block_state",
            )
            .ok_or(BlockProductionError::ShuttingDown)?
            .await
            .map_err(BlockProductionError::TokioJoin)??;

        let parent_bid = state.latest_execution_payload_bid()?;
        let executed_ancestor_hash = if should_build_on_full {
            parent_bid.block_hash
        } else {
            parent_bid.parent_block_hash
        };
        let proposal_epoch = slot.epoch(T::EthSpec::slots_per_epoch());
        let dependent_root = state.proposer_shuffling_decision_root_at_epoch(
            proposal_epoch,
            parent_root,
            &self.spec,
        )?;
        let public_preferences = self
            .gossip_verified_proposer_preferences_cache
            .get_preference_message(&slot, dependent_root);
        let direct_preferences = if public_preferences.is_none()
            && self.spec.izar_fork_epoch == Some(proposal_epoch)
            && !builder_config.builders.is_empty()
        {
            let fee_recipient = match &self.execution_layer {
                Some(el) => el.get_suggested_fee_recipient(proposer_index).await,
                None => Address::ZERO,
            };
            Some(ProposerPreferences {
                dependent_root,
                proposal_slot: slot,
                validator_index: proposer_index,
                fee_recipient,
                target_gas_limit: self.spec.default_gas_limit(proposal_epoch),
            })
        } else {
            None
        };
        let preferences = public_preferences.as_ref().or(direct_preferences.as_ref());
        let ctx = BidRequestContext {
            slot,
            executed_ancestor_hash,
            parent_root,
            proposer_pubkey: state
                .get_validator_record(proposer_index as usize)?
                .pubkey(),
            fork_name: types::ForkName::Izar,
        };
        let chain = self.clone();
        let local = chain.produce_execution_payload_bid(
            &state,
            parent_envelope,
            slot,
            BID_VALUE_SELF_BUILD,
            BUILDER_INDEX_SELF_BUILD,
            executed_ancestor_hash,
            preferences,
        );
        let external = self.acquire_external_bid_candidates(
            ctx,
            &builder_config,
            preferences,
            &ops_state,
            requests.builder_exits()?,
        );
        let (mut candidates, local_bid) = tokio::join!(external, local);
        candidates.retain(|candidate| {
            matches!(
                candidate.signed_bid.as_ref(),
                SignedExecutionPayloadBid::Izar(_)
            ) && verify_bid_state_conditions(candidate.signed_bid.message(), &ops_state, &self.spec)
                .is_ok()
        });
        match local_bid {
            Ok((bid, local)) => candidates.push(BidCandidate::local(
                bid,
                local.payload_data,
                local.payload_value,
                local.should_override_builder,
            )),
            Err(error) if candidates.is_empty() => return Err(error),
            Err(error) => debug!(?error, "Izar local build failed"),
        }
        let winning = bid_selection::rank_payload_bids(candidates)
            .into_iter()
            .next()
            .ok_or(BlockProductionError::NoViablePayloadBid)?;
        let payload_value = winning.payload_value();
        let builder_url = winning.builder_url().cloned();
        let payload_data = match winning.source {
            BidSource::Local { payload_data, .. } => Some(*payload_data),
            BidSource::Gossip | BidSource::Direct { .. } => None,
        };
        let graffiti = self
            .graffiti_calculator
            .get_graffiti(graffiti_settings)
            .await;
        let chain = self.clone();
        self.task_executor
            .spawn_blocking_handle(
                move || {
                    let parent_execution_requests = match requests {
                        ExecutionRequests::Heze(requests) => requests
                            .try_into()
                            .map_err(BlockProductionError::SszTypesError)?,
                        ExecutionRequests::Izar(requests) => requests,
                        _ => {
                            return Err(BlockProductionError::InvalidBlockVariant(
                                "unexpected Izar parent request variant".into(),
                            ));
                        }
                    };
                    let (proposer_slashings, attester_slashings, _) =
                        chain.op_pool.select_slashings_and_exits(
                            &ops_state,
                            &chain.spec,
                            !chain.config.attester_slashings_disabled(
                                ops_state.current_epoch(),
                                &chain.spec,
                            ),
                        );
                    let proposer_slashings = ProgressiveVariableList::try_from_iter(
                        proposer_slashings
                            .iter()
                            .filter_map(|slashing| slashing.as_izar().ok().cloned()),
                    )
                    .map_err(BlockProductionError::SszTypesError)?;
                    let attester_slashings = ProgressiveVariableList::try_from_iter(
                        attester_slashings
                            .iter()
                            .filter_map(|slashing| slashing.as_izar().ok().cloned()),
                    )
                    .map_err(BlockProductionError::SszTypesError)?;
                    if let Some(observation) = &observation {
                        let _ = observation.proposer.set(proposer_index);
                        let selected: usize = attester_slashings.iter().map(|s: &types::AttesterSlashingIzar<T::EthSpec>| s.attestation_1.signature.len() + s.attestation_2.signature.len()).sum();
                        let _ = observation.packing.budget.set((selected, <<T::EthSpec as EthSpec>::MaxAttestationSignaturesPerBlock as Unsigned>::to_usize()));
                    }
                    let attestations = chain
                        .op_pool
                        .get_izar_attestations_observed(&ops_state, &chain.spec, observation.as_deref())?
                        .try_into()
                        .map_err(BlockProductionError::SszTypesError)?;
                    let block = BeaconBlock::Izar(BeaconBlockIzar {
                        slot,
                        proposer_index,
                        parent_root,
                        state_root: Hash256::ZERO,
                        body: BeaconBlockBodyIzar {
                            randao_reveal,
                            graffiti,
                            proposer_slashings,
                            attester_slashings,
                            attestations,
                            signed_execution_payload_bid: winning.signed_bid.as_izar()?.clone(),
                            parent_execution_requests,
                            _phantom: PhantomData,
                        },
                    });
                    let result = chain.complete_gloas_block(
                        block,
                        state,
                        ProduceBlockVerification::VerifyRandao,
                        payload_data,
                        payload_value,
                        builder_url,
                    )?;
                    if let (Some(observation), Some((envelope, _, _))) = (&observation, &result.4) {
                        let _ = observation.candidate.set(format!("{:#x}", envelope.beacon_block_root()));
                    }
                    Ok(result)
                },
                "complete_izar_block",
            )
            .ok_or(BlockProductionError::ShuttingDown)?
            .await
            .map_err(BlockProductionError::TokioJoin)?
    }

    #[instrument(level = "debug", skip_all)]
    #[allow(clippy::too_many_arguments)]
    pub async fn produce_block_on_state_gloas(
        self: &Arc<Self>,
        state: BeaconState<T::EthSpec>,
        state_root_opt: Option<Hash256>,
        parent_root: Hash256,
        parent_payload_status: PayloadStatus,
        parent_envelope: Option<Arc<SignedExecutionPayloadEnvelopeSummary<T::EthSpec>>>,
        produce_at_slot: Slot,
        randao_reveal: Signature,
        graffiti_settings: GraffitiSettings,
        verification: ProduceBlockVerification,
        builder_config: BuilderConfig,
    ) -> Result<BlockProductionResult<T::EthSpec>, BlockProductionError> {
        debug!(
            slot = %produce_at_slot,
            direct_builders = builder_config.builders.len(),
            "Producing Gloas block"
        );

        let should_build_on_full = self
            .canonical_head
            .fork_choice_read_lock()
            .should_build_on_full(
                &parent_root,
                parent_payload_status,
                produce_at_slot,
                &self.spec,
            )
            .map_err(|e| {
                BlockProductionError::BeaconChain(Box::new(BeaconChainError::ForkChoiceError(e)))
            })?;

        // The parent's execution requests (if building on full), in the type of the parent's fork.
        let fork_name = self.spec.fork_name_at_slot::<T::EthSpec>(produce_at_slot);
        let parent_execution_requests = if should_build_on_full {
            let summary = parent_envelope
                .as_ref()
                .ok_or(BlockProductionError::MissingParentExecutionPayload)?;
            summary.execution_requests().cloned()
        } else {
            ExecutionRequests::empty(fork_name).map_err(BlockProductionError::InconsistentFork)?
        };

        // Part 1/3 (blocking)
        //
        // Perform the state advance and block-packing functions.
        let chain = self.clone();
        let graffiti = self
            .graffiti_calculator
            .get_graffiti(graffiti_settings)
            .await;
        let parent_execution_requests_ref = parent_execution_requests.clone();
        let (partial_beacon_block, state) = self
            .task_executor
            .spawn_blocking_handle(
                move || {
                    chain.produce_partial_beacon_block_gloas(
                        state,
                        state_root_opt,
                        parent_root,
                        produce_at_slot,
                        randao_reveal,
                        graffiti,
                        parent_execution_requests_ref.to_ref(),
                        should_build_on_full,
                    )
                },
                "produce_partial_beacon_block_gloas",
            )
            .ok_or(BlockProductionError::ShuttingDown)?
            .await
            .map_err(BlockProductionError::TokioJoin)??;

        // Part 2/3 (async)
        //
        // Resolve the FULL/EMPTY parent execution hash, acquire the external candidates (direct
        // builder bids + the highest gossip bid), produce the local execution payload bid, and
        // select the most profitable eligible payload bid.

        // The FULL/EMPTY parent execution hash the payload builds on.
        let parent_bid = state.latest_execution_payload_bid()?;
        let parent_is_pre_gloas = !self
            .spec
            .fork_name_at_slot::<T::EthSpec>(state.latest_block_header().slot)
            .gloas_enabled();
        // The payload-chain parent: the latest *executed* ancestor's payload hash — the parent
        // block's own payload when building on FULL, otherwise the payload the parent built on.
        // Distinct from the beacon-chain parent (`parent_root`); on the wire this becomes the
        // bid's `parent_block_hash` and the builder request's `parent_hash` path parameter.
        let executed_ancestor_hash = if should_build_on_full || parent_is_pre_gloas {
            parent_bid.block_hash
        } else {
            parent_bid.parent_block_hash
        };

        // The per-proposal context addressing each `getExecutionPayloadBid`.
        let proposer_pubkey = state
            .get_validator_record(partial_beacon_block.proposer_index as usize)?
            .pubkey();
        let ctx = BidRequestContext {
            slot: produce_at_slot,
            executed_ancestor_hash,
            parent_root,
            proposer_pubkey,
            fork_name: self.spec.fork_name_at_slot::<T::EthSpec>(produce_at_slot),
        };

        // The proposer's gossip-verified preferences for this slot, needed to validate direct bids.
        // Absent (the proposer never submitted any) => direct bids are skipped.
        let proposal_epoch = produce_at_slot.epoch(T::EthSpec::slots_per_epoch());
        let dependent_root = state.proposer_shuffling_decision_root_at_epoch(
            proposal_epoch,
            parent_root,
            &self.spec,
        )?;
        let proposer_preferences = self
            .gossip_verified_proposer_preferences_cache
            .get_preference_message(&produce_at_slot, dependent_root);

        // Fire the direct builder fan-out concurrently with the local EL payload build: both only
        // read `state`, so they race without contention. A local EL failure is not fatal — we fall
        // back to an external bid when one is available; only a total absence of viable bids fails
        // production.
        let acquire_fut = self.acquire_external_bid_candidates(
            ctx,
            &builder_config,
            proposer_preferences.as_ref(),
            &state,
            parent_execution_requests.builder_exits()?,
        );
        let local_fut: OptionFuture<_> = self
            .execution_layer
            .is_some()
            .then(|| {
                self.clone().produce_execution_payload_bid(
                    &state,
                    parent_envelope,
                    produce_at_slot,
                    BID_VALUE_SELF_BUILD,
                    BUILDER_INDEX_SELF_BUILD,
                    executed_ancestor_hash,
                    proposer_preferences.as_ref(),
                )
            })
            .into();
        let (mut candidates, local_result) = tokio::join!(acquire_fut, local_fut);

        match local_result {
            None => {}
            Some(Ok((local_signed_bid, local_build))) => {
                let LocalBuildResult {
                    payload_data,
                    payload_value,
                    should_override_builder,
                } = local_build;
                candidates.push(BidCandidate::local(
                    local_signed_bid,
                    payload_data,
                    payload_value,
                    should_override_builder,
                ));
            }
            Some(Err(e)) => {
                if candidates.is_empty() {
                    error!(
                        error = ?e,
                        slot = %produce_at_slot,
                        "Local execution payload build failed and no external bids are available; \
                         block production will fail"
                    );
                } else {
                    error!(
                        error = ?e,
                        slot = %produce_at_slot,
                        "Local execution payload build failed; falling back to an external bid"
                    );
                }
            }
        }

        for candidate in &candidates {
            let execution_payload_bid = candidate.signed_bid.message();
            debug!(
                slot = %produce_at_slot,
                source = %candidate.source,
                builder_index = execution_payload_bid.builder_index,
                bid_value_gwei = execution_payload_bid.value,
                execution_payment_gwei = execution_payload_bid.execution_payment,
                payload_value_wei = %candidate.payload_value(),
                "Execution payload bid candidate"
            );
        }

        let mut ranked_candidates = bid_selection::rank_payload_bids(candidates).into_iter();
        let winning_bid = ranked_candidates
            .next()
            .ok_or(BlockProductionError::NoViablePayloadBid)?;
        let runner_up_bid = ranked_candidates.next();

        let execution_payload_bid = winning_bid.signed_bid.message();
        info!(
            slot = %produce_at_slot,
            source = %winning_bid.source,
            builder_index = execution_payload_bid.builder_index,
            bid_value_gwei = execution_payload_bid.value,
            execution_payment_gwei = execution_payload_bid.execution_payment,
            payload_value_wei = %winning_bid.payload_value(),
            runner_up_source = runner_up_bid.as_ref().map(|bid| bid.source.to_string()),
            runner_up_payload_value_wei = runner_up_bid.as_ref().map(|bid| bid.payload_value().to_string()),
            "Winning execution payload bid"
        );

        // Part 3/3 (blocking)
        //
        // Complete the block with the execution payload bid.
        let chain = self.clone();
        self.task_executor
            .spawn_blocking_handle(
                move || {
                    chain.complete_partial_beacon_block_gloas(
                        partial_beacon_block,
                        winning_bid,
                        parent_execution_requests,
                        state,
                        verification,
                    )
                },
                "complete_partial_beacon_block_gloas",
            )
            .ok_or(BlockProductionError::ShuttingDown)?
            .await
            .map_err(BlockProductionError::TokioJoin)?
    }

    #[allow(clippy::too_many_arguments)]
    #[allow(clippy::type_complexity)]
    #[instrument(skip_all, level = "debug")]
    fn produce_partial_beacon_block_gloas(
        self: &Arc<Self>,
        mut state: BeaconState<T::EthSpec>,
        state_root_opt: Option<Hash256>,
        parent_root: Hash256,
        produce_at_slot: Slot,
        randao_reveal: Signature,
        graffiti: Graffiti,
        parent_execution_requests: ExecutionRequestsRef<'_, T::EthSpec>,
        should_build_on_full: bool,
    ) -> Result<(PartialBeaconBlock<T::EthSpec>, BeaconState<T::EthSpec>), BlockProductionError>
    {
        // It is invalid to try to produce a block using a state from a future slot.
        if state.slot() > produce_at_slot {
            return Err(BlockProductionError::StateSlotTooHigh {
                produce_at_slot,
                state_slot: state.slot(),
            });
        }

        let slot_timer = metrics::start_timer(&metrics::BLOCK_PRODUCTION_SLOT_PROCESS_TIMES);

        // Ensure the state has performed a complete transition into the required slot.
        complete_state_advance(
            &mut state,
            state_root_opt,
            produce_at_slot,
            self.builder_onboarding_cache.as_deref(),
            &self.spec,
        )?;

        drop(slot_timer);

        state.build_committee_cache(RelativeEpoch::Current, &self.spec)?;
        state.apply_pending_mutations()?;

        // Epoch cache and total balance cache are required for op pool packing.
        state.build_total_active_balance_cache(&self.spec)?;
        initialize_epoch_cache(&mut state, &self.spec)?;

        // Block processing applies the parent payload before operations, so check ops against
        // `ops_state`, which has the payload applied. The returned `state` must not have the
        // payload applied, or block processing would apply it twice.
        let mut ops_state = state.clone();
        if should_build_on_full {
            apply_parent_execution_payload(&mut ops_state, parent_execution_requests, &self.spec)?;
        }

        let proposer_index = state.get_beacon_proposer_index(state.slot(), &self.spec)? as u64;

        let slashings_and_exits_span = debug_span!("get_slashings_and_exits").entered();
        let (mut proposer_slashings, mut attester_slashings, mut voluntary_exits) =
            self.op_pool.select_slashings_and_exits(
                &ops_state,
                &self.spec,
                !self
                    .config
                    .attester_slashings_disabled(ops_state.current_epoch(), &self.spec),
            );
        drop(slashings_and_exits_span);

        let eth1_data = state.eth1_data().ok().cloned();

        let deposits = vec![];

        let bls_changes_span = debug_span!("get_bls_to_execution_changes").entered();
        let mut bls_to_execution_changes = self
            .op_pool
            .get_bls_to_execution_changes(&ops_state, &self.spec);
        drop(bls_changes_span);

        // Iterate through the naive aggregation pool and ensure all the attestations from there
        // are included in the operation pool.
        {
            let _guard = debug_span!("import_naive_aggregation_pool").entered();
            let _unagg_import_timer =
                metrics::start_timer(&metrics::BLOCK_PRODUCTION_UNAGGREGATED_TIMES);
            for attestation in self.naive_aggregation_pool.read().iter() {
                let import = |attestation: &Attestation<T::EthSpec>| {
                    let attesting_indices =
                        get_attesting_indices_from_state(&ops_state, attestation.to_ref())?;
                    self.op_pool
                        .insert_attestation(attestation.clone(), attesting_indices)
                };
                if let Err(e) = import(attestation) {
                    // Don't stop block production if there's an error, just create a log.
                    error!(
                        reason = ?e,
                        "Attestation did not transfer to op pool"
                    );
                }
            }
        };

        let mut attestations = {
            let _guard = debug_span!("pack_attestations").entered();
            let _attestation_packing_timer =
                metrics::start_timer(&metrics::BLOCK_PRODUCTION_ATTESTATION_TIMES);

            let mut prev_filter_cache = HashMap::new();
            let prev_attestation_filter = |att: &CompactAttestationRef<T::EthSpec>| {
                self.filter_op_pool_attestation(&mut prev_filter_cache, att, &ops_state)
            };
            let mut curr_filter_cache = HashMap::new();
            let curr_attestation_filter = |att: &CompactAttestationRef<T::EthSpec>| {
                self.filter_op_pool_attestation(&mut curr_filter_cache, att, &ops_state)
            };

            self.op_pool
                .get_attestations(
                    &ops_state,
                    prev_attestation_filter,
                    curr_attestation_filter,
                    &self.spec,
                )
                .map_err(BlockProductionError::OpPoolError)?
        };

        let mut payload_attestations = self
            .op_pool
            .get_payload_attestations(&ops_state, parent_root);

        self.filter_invalid_block_operations(
            &ops_state,
            &mut attestations,
            &mut proposer_slashings,
            &mut attester_slashings,
            &mut voluntary_exits,
            &mut bls_to_execution_changes,
        );

        self.filter_invalid_payload_attestations(&ops_state, &mut payload_attestations);

        let attester_slashings = attester_slashings
            .into_iter()
            .map(|a| {
                Ok(match a {
                    // Convert pre-Gloas slashings into the Gloas type. The SSZ bytes are the same,
                    // only the hash tree root differs.
                    AttesterSlashing::Base(a) => AttesterSlashingGloas {
                        attestation_1: IndexedAttestation::Base(a.attestation_1).to_gloas()?,
                        attestation_2: IndexedAttestation::Base(a.attestation_2).to_gloas()?,
                    },
                    AttesterSlashing::Electra(a) => AttesterSlashingGloas {
                        attestation_1: IndexedAttestation::Electra(a.attestation_1).to_gloas()?,
                        attestation_2: IndexedAttestation::Electra(a.attestation_2).to_gloas()?,
                    },
                    AttesterSlashing::Gloas(a) => a,
                    AttesterSlashing::Izar(a) => AttesterSlashingGloas {
                        attestation_1: IndexedAttestation::Izar(a.attestation_1).to_gloas()?,
                        attestation_2: IndexedAttestation::Izar(a.attestation_2).to_gloas()?,
                    },
                })
            })
            .collect::<Result<Vec<_>, ssz_types::Error>>()
            .map_err(BlockProductionError::SszTypesError)?;

        let attestations = attestations
            .into_iter()
            .filter_map(|a| match a {
                Attestation::Base(_) => None,
                Attestation::Izar(_) => Some(Err(BlockProductionError::InvalidBlockVariant(
                    "Izar attestation in a Gloas block".to_owned(),
                ))),
                // Convert Electra attestations left over from before the fork into the Gloas
                // type. The SSZ bytes are the same, only the hash tree root differs.
                // TODO(post-gloas): remove this conversion once mainnet has forked to Gloas.
                Attestation::Electra(a) => Some(Ok(AttestationGloas {
                    aggregation_bits: ProgressiveBitList::from_bytes(
                        a.aggregation_bits.into_bytes(),
                    )
                    .inspect_err(
                        |e| warn!(error = ?e, "Dropping attestation with invalid aggregation bits"),
                    )
                    .ok()?,
                    data: a.data,
                    signature: a.signature,
                    committee_bits: a.committee_bits,
                })),
                Attestation::Gloas(a) => Some(Ok(a)),
            })
            .collect::<Result<Vec<_>, _>>()?;

        let slot = state.slot();

        let sync_aggregate = self
            .op_pool
            .get_sync_aggregate(&ops_state)
            .map_err(BlockProductionError::OpPoolError)?
            .unwrap_or_else(|| {
                warn!(
                    slot = %state.slot(),
                    "Producing block with no sync contributions"
                );
                SyncAggregate::new()
            });

        Ok((
            PartialBeaconBlock {
                slot,
                proposer_index,
                parent_root,
                randao_reveal,
                eth1_data,
                graffiti,
                proposer_slashings,
                attester_slashings,
                attestations,
                deposits,
                voluntary_exits,
                sync_aggregate,
                payload_attestations,
                bls_to_execution_changes,
            },
            state,
        ))
    }

    /// Drop op pool payload attestations that are invalid on top of `state`.
    #[instrument(skip_all, level = "debug")]
    fn filter_invalid_payload_attestations(
        &self,
        state: &BeaconState<T::EthSpec>,
        payload_attestations: &mut Vec<PayloadAttestation<T::EthSpec>>,
    ) {
        let verify_signatures = if self.config.paranoid_block_proposal {
            VerifySignatures::True
        } else {
            VerifySignatures::False
        };
        payload_attestations.retain(|att| {
            match get_indexed_payload_attestation(state, att, &self.spec) {
                Ok(indexed) => is_valid_indexed_payload_attestation(
                    state,
                    &indexed,
                    verify_signatures,
                    &self.spec,
                )
                .map_err(|e| {
                    warn!(
                        err = ?e,
                        block_slot = %state.slot(),
                        ?att,
                        "Attempted to include an invalid payload attestation"
                    );
                })
                .is_ok(),
                Err(e) => {
                    warn!(
                        err = ?e,
                        block_slot = %state.slot(),
                        ?att,
                        "Failed to index payload attestation for verification"
                    );
                    false
                }
            }
        });
    }

    /// Complete a block by computing its state root, and
    ///
    /// Return `(block, post_block_state, consensus_block_value, execution_payload_value,
    /// payload_contents, builder_url)` where:
    ///
    /// - `post_block_state` is the state post block application
    /// - `consensus_block_value` is the consensus-layer rewards for `block`
    /// - `execution_payload_value` is the wei value of the winning payload bid
    /// - `payload_contents` is the locally-built envelope, KZG proofs and blobs (`None` when
    ///   committing to a builder bid)
    /// - `builder_url` is the winning direct builder's URL (`None` for a self-build or p2p bid)
    #[instrument(skip_all, level = "debug")]
    fn complete_partial_beacon_block_gloas(
        &self,
        partial_beacon_block: PartialBeaconBlock<T::EthSpec>,
        winning_bid: BidCandidate<T::EthSpec>,
        parent_execution_requests: ExecutionRequests<T::EthSpec>,
        state: BeaconState<T::EthSpec>,
        verification: ProduceBlockVerification,
    ) -> Result<BlockProductionResult<T::EthSpec>, BlockProductionError> {
        // Read the reported value and `builder_url` (`Some` only for a direct bid, becoming the
        // `Eth-Builder-Url` header) before destructuring the candidate.
        let execution_payload_value = winning_bid.payload_value();
        let builder_url = winning_bid.builder_url().cloned();
        let BidCandidate {
            signed_bid, source, ..
        } = winning_bid;
        let signed_execution_payload_bid = signed_bid.as_base()?.clone();
        // `payload_data` (`Some` only for a local build) drives envelope construction below.
        let payload_data = match source {
            BidSource::Local { payload_data, .. } => Some(*payload_data),
            BidSource::Gossip | BidSource::Direct { .. } => None,
        };

        let PartialBeaconBlock {
            slot,
            proposer_index,
            parent_root,
            randao_reveal,
            eth1_data,
            graffiti,
            proposer_slashings,
            attester_slashings,
            attestations,
            deposits,
            voluntary_exits,
            sync_aggregate,
            payload_attestations,
            bls_to_execution_changes,
        } = partial_beacon_block;

        let proposer_slashings = proposer_slashings
            .into_iter()
            .map(|slashing| slashing.as_base().cloned())
            .collect::<Result<Vec<_>, _>>()?;

        let beacon_block = match &state {
            BeaconState::Base(_)
            | BeaconState::Altair(_)
            | BeaconState::Bellatrix(_)
            | BeaconState::Capella(_)
            | BeaconState::Deneb(_)
            | BeaconState::Electra(_)
            | BeaconState::Fulu(_) => {
                return Err(BlockProductionError::InvalidBlockVariant(
                    "Cannot construct a block pre-Gloas".to_owned(),
                ));
            }
            BeaconState::Gloas(_) => BeaconBlock::Gloas(BeaconBlockGloas {
                slot,
                proposer_index,
                parent_root,
                state_root: Hash256::ZERO,
                body: BeaconBlockBodyGloas {
                    randao_reveal,
                    eth1_data: eth1_data.ok_or_else(|| {
                        BlockProductionError::InvalidBlockVariant(
                            "Gloas block production requires Eth1 data".to_string(),
                        )
                    })?,
                    graffiti,
                    // The operation list lengths are bounded by the op pool packing limits above.
                    proposer_slashings: ProgressiveVariableList::try_from_iter(proposer_slashings)
                        .map_err(BlockProductionError::SszTypesError)?,
                    attester_slashings: ProgressiveVariableList::try_from_iter(attester_slashings)
                        .map_err(BlockProductionError::SszTypesError)?,
                    attestations: ProgressiveVariableList::try_from_iter(attestations)
                        .map_err(BlockProductionError::SszTypesError)?,
                    deposits: ProgressiveVariableList::try_from_iter(deposits)
                        .map_err(BlockProductionError::SszTypesError)?,
                    voluntary_exits: ProgressiveVariableList::try_from_iter(voluntary_exits)
                        .map_err(BlockProductionError::SszTypesError)?,
                    sync_aggregate,
                    bls_to_execution_changes: ProgressiveVariableList::try_from_iter(
                        bls_to_execution_changes,
                    )
                    .map_err(BlockProductionError::SszTypesError)?,
                    parent_execution_requests: match parent_execution_requests {
                        ExecutionRequests::Gloas(requests) => requests,
                        ExecutionRequests::Electra(_)
                        | ExecutionRequests::Heze(_)
                        | ExecutionRequests::Izar(_) => {
                            return Err(BlockProductionError::InvalidBlockVariant(
                                "Gloas block with parent requests of another fork".to_owned(),
                            ));
                        }
                    },
                    signed_execution_payload_bid,
                    payload_attestations: ProgressiveVariableList::try_from_iter(
                        payload_attestations,
                    )
                    .map_err(BlockProductionError::SszTypesError)?,
                    _phantom: PhantomData::<FullPayload<T::EthSpec>>,
                },
            }),
            BeaconState::Heze(_) => BeaconBlock::Heze(BeaconBlockHeze {
                slot,
                proposer_index,
                parent_root,
                state_root: Hash256::ZERO,
                body: BeaconBlockBodyHeze {
                    randao_reveal,
                    graffiti,
                    // The operation list lengths are bounded by the op pool packing limits above.
                    proposer_slashings: ProgressiveVariableList::try_from_iter(proposer_slashings)
                        .map_err(BlockProductionError::SszTypesError)?,
                    attester_slashings: ProgressiveVariableList::try_from_iter(attester_slashings)
                        .map_err(BlockProductionError::SszTypesError)?,
                    attestations: ProgressiveVariableList::try_from_iter(attestations)
                        .map_err(BlockProductionError::SszTypesError)?,
                    voluntary_exits: ProgressiveVariableList::try_from_iter(voluntary_exits)
                        .map_err(BlockProductionError::SszTypesError)?,
                    sync_aggregate,
                    bls_to_execution_changes: ProgressiveVariableList::try_from_iter(
                        bls_to_execution_changes,
                    )
                    .map_err(BlockProductionError::SszTypesError)?,
                    parent_execution_requests: match parent_execution_requests {
                        ExecutionRequests::Gloas(requests) => requests.into(),
                        ExecutionRequests::Heze(requests) => requests,
                        ExecutionRequests::Electra(_) | ExecutionRequests::Izar(_) => {
                            return Err(BlockProductionError::InvalidBlockVariant(
                                "Heze block with parent requests of another fork".to_owned(),
                            ));
                        }
                    },
                    signed_execution_payload_bid,
                    payload_attestations: ProgressiveVariableList::try_from_iter(
                        payload_attestations,
                    )
                    .map_err(BlockProductionError::SszTypesError)?,
                    _phantom: PhantomData::<FullPayload<T::EthSpec>>,
                },
            }),
            BeaconState::Izar(_) => {
                return Err(BlockProductionError::IzarNotImplemented(
                    "Izar block production is not implemented".into(),
                ));
            }
        };

        self.complete_gloas_block(
            beacon_block,
            state,
            verification,
            payload_data,
            execution_payload_value,
            builder_url,
        )
    }

    fn complete_gloas_block(
        &self,
        beacon_block: BeaconBlock<T::EthSpec>,
        mut state: BeaconState<T::EthSpec>,
        verification: ProduceBlockVerification,
        payload_data: Option<ExecutionPayloadData<T::EthSpec>>,
        execution_payload_value: Uint256,
        builder_url: Option<SensitiveUrl>,
    ) -> Result<BlockProductionResult<T::EthSpec>, BlockProductionError> {
        // The block is not signed here, that is the task of a validator client.
        let signed_beacon_block = SignedBeaconBlock::with_empty_signature(beacon_block);

        let block_size = signed_beacon_block.ssz_bytes_len();
        debug!(%block_size, "Produced block on state");

        metrics::observe(&metrics::BLOCK_SIZE, block_size as f64);

        if block_size > self.config.max_network_size {
            return Err(BlockProductionError::BlockTooLarge(block_size));
        }

        let process_timer = metrics::start_timer(&metrics::BLOCK_PRODUCTION_PROCESS_TIMES);
        let signature_strategy = match verification {
            ProduceBlockVerification::VerifyRandao => BlockSignatureStrategy::VerifyRandao,
            ProduceBlockVerification::NoVerification => BlockSignatureStrategy::NoVerification,
        };

        // Use a context without block root or proposer index so that both are checked.
        let mut ctxt = ConsensusContext::new(signed_beacon_block.slot());

        let consensus_block_value = self
            .compute_beacon_block_reward(signed_beacon_block.message(), &mut state)
            .map(|reward| reward.total)
            .unwrap_or(0);

        state_processing::per_block_processing(
            &mut state,
            &signed_beacon_block,
            signature_strategy,
            VerifyBlockRoot::True,
            &mut ctxt,
            &self.spec,
        )?;
        drop(process_timer);

        let state_root_timer = metrics::start_timer(&metrics::BLOCK_PRODUCTION_STATE_ROOT_TIMES);

        let state_root = state.update_tree_hash_cache()?;

        drop(state_root_timer);

        let (mut block, _) = signed_beacon_block.deconstruct();
        *block.state_root_mut() = state_root;

        // Construct and cache the ExecutionPayloadEnvelope if we have payload data.
        // For local building, we always have payload data.
        // For trustless building, the builder will provide the envelope separately.
        let payload_contents = if let Some(payload_data) = payload_data {
            let beacon_block_root = block.tree_hash_root();
            let parent_beacon_block_root = block.parent_root();
            let execution_payload_envelope = ExecutionPayloadEnvelope::new(
                block.to_ref().fork_name_unchecked(),
                payload_data.payload,
                payload_data.execution_requests,
                payload_data.builder_index,
                beacon_block_root,
                parent_beacon_block_root,
            )
            .map_err(BlockProductionError::InconsistentFork)?;

            let signed_envelope =
                SignedExecutionPayloadEnvelope::with_empty_signature(execution_payload_envelope);

            // Verify the envelope against the state. This performs no state mutation.
            verify_execution_payload_envelope(
                &state,
                &signed_envelope,
                VerifySignatures::False,
                state_root,
                &self.spec,
            )
            .map_err(BlockProductionError::EnvelopeProcessingError)?;

            // Cache the envelope for later retrieval by the validator for signing and publishing.
            let envelope_slot = payload_data.slot;
            let (blobs, kzg_proofs) = payload_data.blobs_and_proofs;
            let (envelope, _) = signed_envelope.deconstruct();
            let envelope = Arc::new(envelope);
            let blobs = Arc::new(blobs);
            self.pending_payload_envelopes
                .write()
                .insert(PendingEnvelopeData {
                    envelope: envelope.clone(),
                    blobs_and_proofs: Some((blobs.clone(), kzg_proofs.clone())),
                });

            debug!(
                %beacon_block_root,
                slot = %envelope_slot,
                "Cached pending execution payload envelope"
            );
            Some((envelope, kzg_proofs, blobs))
        } else {
            None
        };

        metrics::inc_counter(&metrics::BLOCK_PRODUCTION_SUCCESSES);

        trace!(
            parent = ?block.parent_root(),
            attestations = block.body().attestations_len(),
            slot = %block.slot(),
            "Produced beacon block"
        );

        Ok((
            block,
            state,
            consensus_block_value,
            execution_payload_value,
            payload_contents,
            builder_url,
        ))
    }

    /// Produce a self-build `ExecutionPayloadBid` for some `slot` upon the given `state`, building
    /// on `parent_block_hash` (the FULL/EMPTY parent execution hash the caller selected). This
    /// function assumes we've already advanced `state`.
    ///
    /// Borrows `state` (rather than consuming it) so the caller retains it if the local build fails
    /// and it needs to fall back to an external bid. Returns the signed bid and a `LocalBuildResult`
    /// carrying the payload data needed to construct the `ExecutionPayloadEnvelope` after the beacon
    /// block is created, plus the EL block value and `should_override_builder` flag used by the
    /// caller to compare against external builder bids.
    #[allow(clippy::type_complexity, clippy::too_many_arguments)]
    #[instrument(level = "debug", skip_all)]
    pub async fn produce_execution_payload_bid(
        self: Arc<Self>,
        state: &BeaconState<T::EthSpec>,
        parent_envelope: Option<Arc<SignedExecutionPayloadEnvelopeSummary<T::EthSpec>>>,
        produce_at_slot: Slot,
        bid_value: u64,
        builder_index: BuilderIndex,
        executed_ancestor_hash: ExecutionBlockHash,
        proposer_preferences: Option<&ProposerPreferences>,
    ) -> Result<
        (
            SignedExecutionPayloadBid<T::EthSpec>,
            LocalBuildResult<T::EthSpec>,
        ),
        BlockProductionError,
    > {
        // TODO(gloas) For non local building, add sanity check on value
        // The builder MUST have enough excess balance to fulfill this bid (i.e. `value`) and all pending payments.

        // TODO(gloas) add metrics for execution payload bid production

        let parent_root = if state.slot() > 0 {
            *state
                .get_block_root(state.slot() - 1)
                .map_err(|_| BlockProductionError::UnableToGetBlockRootFromState)?
        } else {
            state.latest_block_header().canonical_root()
        };

        let proposer_index = state.get_beacon_proposer_index(state.slot(), &self.spec)? as u64;

        let preferred_gas_limit =
            proposer_preferences.map(|preferences| preferences.target_gas_limit);
        let preferred_fee_recipient =
            proposer_preferences.map(|preferences| preferences.fee_recipient);

        let prepare_payload_handle = get_execution_payload_gloas(
            self.clone(),
            state,
            parent_root,
            executed_ancestor_hash,
            parent_envelope,
            proposer_index,
            state.slot(),
            preferred_gas_limit,
            preferred_fee_recipient,
        )?;

        let block_proposal_contents = prepare_payload_handle
            .await
            .map_err(BlockProductionError::TokioJoin)?
            .ok_or(BlockProductionError::ShuttingDown)??;

        let BlockProposalContentsGloas {
            payload,
            payload_value,
            execution_requests,
            blob_kzg_commitments,
            blobs_and_proofs,
            should_override_builder,
        } = block_proposal_contents;

        let bid = ExecutionPayloadBid::<T::EthSpec> {
            parent_block_hash: executed_ancestor_hash,
            parent_block_root: parent_root,
            block_hash: payload.block_hash,
            prev_randao: payload.prev_randao,
            fee_recipient: Address::ZERO,
            gas_limit: payload.gas_limit,
            builder_index,
            slot: produce_at_slot,
            value: bid_value,
            execution_payment: EXECUTION_PAYMENT_TRUSTLESS_BUILD,
            blob_kzg_commitments,
            execution_requests_root: execution_requests.tree_hash_root(),
        };

        // Store payload data for envelope construction after block is created
        let payload_data = ExecutionPayloadData {
            payload,
            execution_requests,
            builder_index,
            slot: produce_at_slot,
            blobs_and_proofs,
        };

        let signed_bid = if state.fork_name_unchecked().izar_enabled() {
            SignedExecutionPayloadBid::self_build_izar(bid)
        } else {
            SignedExecutionPayloadBidBase {
                message: bid,
                signature: Signature::infinity().map_err(BlockProductionError::BlsError)?,
            }
            .into()
        };
        Ok((
            signed_bid,
            LocalBuildResult {
                payload_data,
                payload_value,
                should_override_builder,
            },
        ))
    }

    /// Acquire the external payload-bid candidates for this proposal.
    ///
    /// Fans `getExecutionPayloadBid` out to every configured direct builder (validating each
    /// returned bid against `state` via [`verify_direct_bid`]), then reads the highest direct bid
    /// and the highest gossip-verified bid from their caches and returns them as external
    /// [`BidCandidate`]s for [`bid_selection::rank_payload_bids`](super::bid_selection) to rank
    /// against the local build.
    ///
    /// Direct bids are requested only when there are configured builders to contact and the proposer
    /// submitted preferences to validate against (`proposer_preferences`, needed for a direct bid's
    /// gas limit and fee recipient). Acquisition is best-effort: any direct failure — including a
    /// missing builder service — is logged and skipped, never aborting block production, which can
    /// still proceed on the local build and gossip bids.
    async fn acquire_external_bid_candidates(
        self: &Arc<Self>,
        ctx: BidRequestContext,
        builder_config: &BuilderConfig,
        proposer_preferences: Option<&ProposerPreferences>,
        state: &BeaconState<T::EthSpec>,
        parent_builder_exits: &[BuilderExitRequest],
    ) -> Vec<BidCandidate<T::EthSpec>> {
        // Post-Gloas circuit breaker: if too many recent payloads never landed on this chain,
        // prefer the local build. External bids are still collected but compete demoted below the
        // local build, so a failed local build can fall back to one instead of missing the slot.
        //
        // The parent's attestations are not on chain yet, so fork choice says whether it reached
        // the builder payment quorum. The breaker only applies this to a parent in the previous
        // slot.
        let parent_reached_quorum = !self.circuit_breaker.disable_checks()
            && self.fork_choice_weight_reaches_builder_payment_quorum(&ctx.parent_root);
        let breaker_tripped = match self.circuit_breaker.evaluate_skips_for_state(
            state,
            ctx.slot,
            parent_reached_quorum,
            &self.spec,
        ) {
            Ok(Some(condition)) => {
                metrics::inc_counter_vec(
                    &metrics::BUILDER_CIRCUIT_BREAKER_TRIPS,
                    &[condition.as_str()],
                );
                info!(
                    info = "this helps protect the network. the --builder-fallback flags can adjust \
                            the expected health conditions.",
                    failed_condition = ?condition,
                    slot = %ctx.slot,
                    "Chain is unhealthy, preferring the local build over external payload bids"
                );
                true
            }
            Ok(None) => false,
            Err(e) => {
                warn!(
                    error = ?e,
                    slot = %ctx.slot,
                    "Failed to evaluate circuit breaker skip rules; preferring the local build"
                );
                true
            }
        };

        let mut externals = Vec::new();

        // Direct bids: only when there are builders to contact and the proposer submitted
        // preferences to validate against.
        if !builder_config.builders.is_empty() {
            if let Some(proposer_preferences) = proposer_preferences {
                externals.extend(
                    self.acquire_direct_bid_candidates(
                        &ctx,
                        builder_config,
                        proposer_preferences,
                        state,
                    )
                    .await,
                );
            } else {
                // Direct bids can't be validated without the proposer's fee recipient / gas-limit
                // target, so builders configured with no available preferences are skipped.
                warn!(
                    "Builders are configured but no proposer preferences are available; skipping \
                     direct builder bids for this proposal"
                );
                self.close_builder_bid_streams(&ctx);
            }
        } else {
            self.close_builder_bid_streams(&ctx);
        }

        if let Some(gossip_bid) = self.gossip_verified_payload_bid_cache.get_highest_bid(
            ctx.slot,
            BidParent {
                parent_block_hash: ctx.executed_ancestor_hash,
                parent_block_root: ctx.parent_root,
            },
        ) {
            // The gossip bid was validated against the head state at gossip time; its builder's
            // eligibility or coverage can go stale before production. Re-check against the production
            // state and drop it if it would now fail `per_block_processing`, so a stale gossip bid
            // can't outrank a viable candidate and sink the whole proposal.
            match verify_bid_state_conditions(gossip_bid.message(), state, &self.spec) {
                Ok(_) => {
                    externals.push(BidCandidate::gossip(
                        gossip_bid,
                        builder_config.builder_boost_factor,
                        builder_config.min_bid,
                    ));
                }
                Err(error) => {
                    warn!(
                        ?error,
                        "Skipping gossip bid that no longer passes state validation"
                    );
                }
            }
        }

        // Drop bids that would fail `process_execution_payload_bid` or that the circuit breaker
        // refuses. Only external candidates pass through here: the local self-build is pushed by
        // the caller afterwards and is never filtered.
        externals.retain(|candidate| {
            let builder_index = candidate.signed_bid.message().builder_index;
            let Ok(builder) = state.get_builder_record(builder_index) else {
                warn!(
                    builder_index,
                    "Skipping bid from unknown builder (not in state)"
                );
                return false;
            };

            // The parent's exit requests apply to the state before this block's bid is processed,
            // so a bid from a builder the parent payload exits fails `process_execution_payload_bid`.
            let exit_requested = builder_exit_requested(builder, parent_builder_exits);
            if exit_requested {
                warn!(
                    builder_index,
                    "Skipping bid from a builder the parent payload exits"
                );
            }

            // A builder banned for a missed reveal on the chain this proposal extends.
            let banned = self
                .circuit_breaker
                .is_banned(&builder.pubkey(), state, ctx.slot);
            if banned {
                metrics::inc_counter(&metrics::BUILDER_CIRCUIT_BREAKER_FILTERED_BIDS);
                warn!(
                    builder_index,
                    "Skipping bid from a builder banned for a missed payload reveal"
                );
            }

            !exit_requested && !banned
        });

        // A tripped circuit breaker demotes what survives below the local build. Builders banned on
        // this chain were already dropped above, so they can never be the fallback.
        if breaker_tripped {
            for candidate in &mut externals {
                candidate.demote_for_circuit_breaker();
            }
        }

        externals
    }

    /// Close the proposal's builder bid streams when block production skips direct bids, so they
    /// do not run to the end of the slot.
    fn close_builder_bid_streams(&self, ctx: &BidRequestContext) {
        if let Some(bid_streams) = self.builder_bid_streams() {
            if let Some(&pubkey) = ctx.proposer_pubkey.as_bls() {
                bid_streams.close_streams(ctx.slot, pubkey);
            }
        }
    }

    /// The instant by which every builder bid request for `slot` must have ended: the bid deadline
    /// into `slot`. `None`, meaning no deadline, when the slot clock cannot read the time or the
    /// deadline overflows; the bid timeout still bounds each request.
    fn builder_bid_deadline_instant(&self, slot: Slot) -> Option<Instant> {
        let deadline = self
            .slot_clock
            .start_of(slot)?
            .checked_add(self.spec.get_builder_bid_deadline())?;
        let now = self.slot_clock.now_duration()?;
        Instant::now().checked_add(deadline.saturating_sub(now))
    }

    /// Get direct bids from the configured builders, from a bid stream or a request, and return
    /// each valid one as a selection candidate.
    ///
    /// Best-effort and never fatal: the builder service is constructed whenever the Gloas fork is
    /// scheduled, so in a correctly-built node it is always present on this (Gloas) path — a missing
    /// service is an unexpected construction bug. Either way it is logged and skipped rather than
    /// aborting block production. Per-builder request/validation failures are handled inside
    /// [`request_and_validate_bids`](builder_client::Builders::request_and_validate_bids).
    async fn acquire_direct_bid_candidates(
        self: &Arc<Self>,
        ctx: &BidRequestContext,
        builder_config: &BuilderConfig,
        proposer_preferences: &ProposerPreferences,
        state: &BeaconState<T::EthSpec>,
    ) -> Vec<BidCandidate<T::EthSpec>> {
        let Some(builders) = self.builders.as_ref() else {
            error!(
                "Builder service unexpectedly absent during Gloas block production (it is built \
                 whenever the Gloas fork is scheduled); skipping direct bids for this proposal"
            );
            return Vec::new();
        };

        let slot = ctx.slot;
        let executed_ancestor_hash = ctx.executed_ancestor_hash;
        let parent_root = ctx.parent_root;

        // Clone the production state once and share it across the concurrent per-builder
        // verifications via `Arc`. The clone converts the `&BeaconState` borrow into an owned value
        // the blocking tasks can hold (they must be `'static`, so they can't borrow this scope);
        // it's a milhouse structural share (refcount bumps, not a copy of the validator set), so it's
        // cheap. Each builder's task then just clones these `Arc`s.
        let state = Arc::new(state.clone());
        let spec = self.spec.clone();
        let proposer_preferences = Arc::new(proposer_preferences.clone());
        let executor = self.task_executor.clone();
        // The gas limit a direct bid must adjust from is that of the execution payload at the
        // selected parent, which is the right baseline under either a FULL or EMPTY parent view.
        // Unknown means we can't validate any direct bid for this parent; each is then skipped.
        let executed_ancestor_gas_limit = self
            .observed_execution_payloads
            .get_gas_limit(executed_ancestor_hash);
        let bid_deadline = self.builder_bid_deadline_instant(slot);

        // Fan `getExecutionPayloadBid` out to the configured builders, validating each returned bid
        // against the production state, then turn each valid bid into a `Direct` selection candidate.
        builders
            .request_and_validate_bids(
                ctx,
                &builder_config.builders,
                bid_deadline,
                move |signed_bid, expected_builder_pubkeys| {
                    let state = state.clone();
                    let spec = spec.clone();
                    let proposer_preferences = proposer_preferences.clone();
                    let executor = executor.clone();
                    async move {
                        // The bid's BLS signature check is CPU-bound; run the whole verification on a
                        // blocking thread so it doesn't stall the async executor during the proposal
                        // path. Runtime-shutdown / join failures are surfaced as `InternalError`,
                        // which `request_and_validate_bids` logs and skips like any other bid failure.
                        executor
                            .spawn_blocking_handle(
                                move || {
                                    let Some(executed_ancestor_gas_limit) =
                                        executed_ancestor_gas_limit
                                    else {
                                        return Err(
                                            PayloadBidError::ParentExecutionPayloadUnknown {
                                                parent_block_hash: executed_ancestor_hash,
                                            },
                                        );
                                    };
                                    verify_direct_bid(
                                        &signed_bid,
                                        slot,
                                        executed_ancestor_hash,
                                        parent_root,
                                        executed_ancestor_gas_limit,
                                        &expected_builder_pubkeys,
                                        &proposer_preferences,
                                        &state,
                                        &spec,
                                    )
                                },
                                "verify_direct_bid",
                            )
                            .ok_or_else(|| {
                                PayloadBidError::InternalError("runtime shutting down".to_string())
                            })?
                            .await
                            .map_err(|e| {
                                PayloadBidError::InternalError(format!(
                                    "verify_direct_bid task failed: {e}"
                                ))
                            })?
                    }
                },
            )
            .await
            .into_iter()
            .map(|direct| {
                BidCandidate::direct(
                    direct.signed_bid,
                    direct.builder_boost_factor,
                    direct.max_execution_payment,
                    direct.min_bid,
                    direct.builder_url,
                )
            })
            .collect()
    }
}

/// Gets an execution payload for inclusion in a block.
///
/// ## Errors
///
/// Will return an error when using a pre-Gloas `state`. Ensure to only run this function
/// after the Gloas fork.
#[allow(clippy::too_many_arguments)]
fn get_execution_payload_gloas<T: BeaconChainTypes>(
    chain: Arc<BeaconChain<T>>,
    state: &BeaconState<T::EthSpec>,
    parent_beacon_block_root: Hash256,
    parent_block_hash: ExecutionBlockHash,
    parent_envelope: Option<Arc<SignedExecutionPayloadEnvelopeSummary<T::EthSpec>>>,
    proposer_index: u64,
    slot: Slot,
    preferred_gas_limit: Option<u64>,
    preferred_fee_recipient: Option<Address>,
) -> Result<PreparePayloadHandle<T::EthSpec>, BlockProductionError> {
    // Compute all required values from the `state` now to avoid needing to pass it into a spawned
    // task.
    let spec = &chain.spec;
    let current_epoch = state.current_epoch();
    let timestamp =
        compute_timestamp_at_slot(state, state.slot(), spec).map_err(BeaconStateError::from)?;
    let random = *state.get_randao_mix(current_epoch)?;

    let parent_bid = state.latest_execution_payload_bid()?;
    let is_parent_block_full = parent_block_hash == parent_bid.block_hash;
    let target_gas_limit =
        preferred_gas_limit.unwrap_or_else(|| spec.default_gas_limit(current_epoch));

    let withdrawals = if is_parent_block_full {
        if let Some(envelope) = parent_envelope {
            let mut withdrawals_state = state.clone();
            apply_parent_execution_payload(
                &mut withdrawals_state,
                envelope.execution_requests(),
                spec,
            )?;
            Withdrawals::<T::EthSpec>::from(get_expected_withdrawals(&withdrawals_state, spec)?)
                .into()
        } else {
            // No envelope available (e.g. genesis). The parent had no execution requests,
            // so compute withdrawals directly from the current state.
            Withdrawals::<T::EthSpec>::from(get_expected_withdrawals(state, spec)?).into()
        }
    } else {
        // If the previous payload was missed, carry forward the withdrawals from the state.
        state.payload_expected_withdrawals()?.to_vec()
    };

    // Spawn a task to obtain the execution payload from the EL via a series of async calls. The
    // `join_handle` can be used to await the result of the function.
    let join_handle = chain
        .task_executor
        .clone()
        .spawn_handle(
            async move {
                prepare_execution_payload::<T>(
                    &chain,
                    timestamp,
                    random,
                    proposer_index,
                    parent_block_hash,
                    slot,
                    target_gas_limit,
                    preferred_fee_recipient,
                    withdrawals,
                    parent_beacon_block_root,
                )
                .await
            }
            .instrument(debug_span!("prepare_execution_payload")),
            "prepare_execution_payload",
        )
        .ok_or(BlockProductionError::ShuttingDown)?;

    Ok(join_handle)
}

/// Prepares an execution payload for inclusion in a block.
///
/// ## Errors
///
/// Will return an error when using a pre-Gloas fork `state`. Ensure to only run this function
/// after the Gloas fork.
#[allow(clippy::too_many_arguments)]
async fn prepare_execution_payload<T>(
    chain: &Arc<BeaconChain<T>>,
    timestamp: u64,
    random: Hash256,
    proposer_index: u64,
    parent_block_hash: ExecutionBlockHash,
    slot: Slot,
    target_gas_limit: u64,
    preferred_fee_recipient: Option<Address>,
    withdrawals: Vec<Withdrawal>,
    parent_beacon_block_root: Hash256,
) -> Result<BlockProposalContentsGloas<T::EthSpec>, BlockProductionError>
where
    T: BeaconChainTypes,
{
    let spec = &chain.spec;
    let fork = spec.fork_name_at_slot::<T::EthSpec>(slot);
    let execution_layer = chain
        .execution_layer
        .as_ref()
        .ok_or(BlockProductionError::ExecutionLayerMissing)?;

    // Try to obtain the fork choice update parameters from the cached head.
    //
    // Use a blocking task to interact with the `canonical_head` lock otherwise we risk blocking the
    // core `tokio` executor.
    let inner_chain = chain.clone();
    let forkchoice_update_params = chain
        .spawn_blocking_handle(
            move || {
                inner_chain
                    .canonical_head
                    .cached_head()
                    .forkchoice_update_parameters()
            },
            "prepare_execution_payload_forkchoice_update_params",
        )
        .instrument(debug_span!("forkchoice_update_params"))
        .await
        .map_err(|e| BlockProductionError::BeaconChain(Box::new(e)))?;

    let suggested_fee_recipient = match preferred_fee_recipient {
        Some(fee_recipient) => fee_recipient,
        None => {
            execution_layer
                .get_suggested_fee_recipient(proposer_index)
                .await
        }
    };

    let payload_attributes = PayloadAttributes::new(
        timestamp,
        random,
        suggested_fee_recipient,
        Some(withdrawals),
        Some(parent_beacon_block_root),
        Some(slot.as_u64()),
        Some(target_gas_limit),
    );
    let payload_parameters = PayloadParameters {
        parent_hash: parent_block_hash,
        parent_gas_limit: None,
        proposer_gas_limit: Some(target_gas_limit),
        payload_attributes: &payload_attributes,
        forkchoice_update_params: &forkchoice_update_params,
        current_fork: fork,
    };

    let block_contents = execution_layer
        .get_payload_gloas(payload_parameters)
        .await
        .map_err(BlockProductionError::GetPayloadFailed)?;

    Ok(block_contents)
}
