//! Block production at the Izar fork (consensus-specs `specs/izar/validator.md`).
//!
//! An Izar block differs from a Gloas one in the types of its body: the RANDAO reveal is the VRF
//! proof of the proposer for the slot, the bid carries an XMSS signature, the operations carry
//! XMSS signatures, and the parent execution requests are those of Izar. The block has no
//! deposits, voluntary exits, sync aggregate, BLS to execution changes or payload attestations.
//!
//! Only the locally built payload is offered: bids of builders, which are signed with XMSS keys
//! at Izar, are not requested or read from the bid caches.

use std::marker::PhantomData;
use std::sync::Arc;

use proto_array::PayloadStatus;
use ssz::{Encode, TryFromIter};
use ssz_types::ProgressiveVariableList;
use state_processing::envelope_processing::verify_execution_payload_envelope;
use state_processing::per_block_processing::izar::verify_proposer_slashing_izar;
use state_processing::per_block_processing::verify_attester_slashing_izar_serially;
use state_processing::state_advance::complete_state_advance;
use state_processing::{
    BlockSignatureStrategy, ConsensusContext, VerifyBlockRoot, VerifySignatures,
};
use tracing::{debug, instrument, trace, warn};
use tree_hash::TreeHash;
use types::consts::gloas::BUILDER_INDEX_SELF_BUILD;
use types::{
    AttestationIzar, AttesterSlashingIzar, BeaconBlock, BeaconBlockBodyIzar, BeaconBlockIzar,
    BeaconState, EthSpec, ExecutionPayloadEnvelope, ExecutionPayloadEnvelopeIzar,
    ExecutionRequestsIzar, FullPayload, Graffiti, Hash256, ProposerSlashingIzar, RelativeEpoch,
    SignedBeaconBlock, SignedExecutionPayloadBidIzar, SignedExecutionPayloadEnvelope,
    SignedExecutionPayloadEnvelopeIzar, SignedExecutionPayloadEnvelopeSummary, Slot, VrfProof,
    XmssSignature,
};

use super::gloas::{BID_VALUE_SELF_BUILD, BlockProductionResult, LocalBuildResult};
use super::izar_attestations::compute_block_attestations;
use crate::pending_payload_envelopes::PendingEnvelopeData;
use crate::{
    BeaconChain, BeaconChainError, BeaconChainTypes, BlockProductionError,
    ProduceBlockVerification, graffiti_calculator::GraffitiSettings, metrics,
};

/// The operations of an Izar block: those that carry XMSS signatures.
#[derive(Default)]
pub struct IzarBlockOperations<E: EthSpec> {
    pub proposer_slashings: Vec<ProposerSlashingIzar>,
    pub attester_slashings: Vec<AttesterSlashingIzar<E>>,
    pub attestations: Vec<AttestationIzar<E>>,
}

/// An Izar block without its payload bid and state root.
struct PartialBeaconBlockIzar<E: EthSpec> {
    slot: Slot,
    proposer_index: u64,
    parent_root: Hash256,
    randao_reveal: VrfProof,
    graffiti: Graffiti,
    operations: IzarBlockOperations<E>,
}

impl<T: BeaconChainTypes> BeaconChain<T> {
    /// Produces an Izar block at `produce_at_slot` on `state`, with a locally built payload.
    ///
    /// `randao_reveal` is the VRF proof of the proposer for the slot.
    #[instrument(level = "debug", skip_all)]
    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn produce_block_on_state_izar(
        self: &Arc<Self>,
        state: BeaconState<T::EthSpec>,
        state_root_opt: Option<Hash256>,
        parent_root: Hash256,
        parent_payload_status: PayloadStatus,
        parent_envelope: Option<Arc<SignedExecutionPayloadEnvelopeSummary<T::EthSpec>>>,
        produce_at_slot: Slot,
        randao_reveal: VrfProof,
        graffiti_settings: GraffitiSettings,
        verification: ProduceBlockVerification,
    ) -> Result<BlockProductionResult<T::EthSpec>, BlockProductionError> {
        debug!(slot = %produce_at_slot, "Producing Izar block");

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

        // The execution requests of the parent's payload, if the block builds on it.
        let parent_execution_requests = if should_build_on_full {
            match parent_envelope.as_deref() {
                Some(SignedExecutionPayloadEnvelopeSummary::Izar(summary)) => {
                    summary.execution_requests.clone()
                }
                // The bid of a parent from before the upgrade commits to another type of
                // execution requests. Izar is supported from genesis only.
                Some(SignedExecutionPayloadEnvelopeSummary::Gloas(_)) => {
                    return Err(BlockProductionError::InvalidBlockVariant(
                        "Izar block on a parent payload from before the Izar fork".to_owned(),
                    ));
                }
                // Genesis has a bid but no separately published execution envelope.
                None if state.latest_block_header().slot == Slot::new(0) => {
                    ExecutionRequestsIzar::default()
                }
                None => return Err(BlockProductionError::MissingParentExecutionPayload),
            }
        } else {
            ExecutionRequestsIzar::default()
        };

        // Part 1/3 (blocking)
        //
        // Perform the state advance and gather the operations of the block.
        let chain = self.clone();
        let graffiti = self
            .graffiti_calculator
            .get_graffiti(graffiti_settings)
            .await;
        let (partial_beacon_block, state) = self
            .task_executor
            .spawn_blocking_handle(
                move || {
                    chain.produce_partial_beacon_block_izar(
                        state,
                        state_root_opt,
                        parent_root,
                        produce_at_slot,
                        randao_reveal,
                        graffiti,
                    )
                },
                "produce_partial_beacon_block_izar",
            )
            .ok_or(BlockProductionError::ShuttingDown)?
            .await
            .map_err(BlockProductionError::TokioJoin)??;

        // Part 2/3 (async)
        //
        // Build the execution payload locally, on the payload that the parent executed or on
        // the one it built on.
        let parent_bid = state.latest_execution_payload_bid()?;
        let executed_ancestor_hash = if should_build_on_full {
            parent_bid.block_hash
        } else {
            parent_bid.parent_block_hash
        };
        let (local_signed_bid, local_build) = self
            .clone()
            .produce_execution_payload_bid(
                &state,
                parent_envelope,
                produce_at_slot,
                BID_VALUE_SELF_BUILD,
                BUILDER_INDEX_SELF_BUILD,
                executed_ancestor_hash,
                None,
            )
            .await?;

        // Part 3/3 (blocking)
        //
        // Complete the block with the execution payload bid.
        let chain = self.clone();
        self.task_executor
            .spawn_blocking_handle(
                move || {
                    chain.complete_partial_beacon_block_izar(
                        partial_beacon_block,
                        local_signed_bid.message,
                        local_build,
                        parent_execution_requests,
                        state,
                        verification,
                    )
                },
                "complete_partial_beacon_block_izar",
            )
            .ok_or(BlockProductionError::ShuttingDown)?
            .await
            .map_err(BlockProductionError::TokioJoin)?
    }

    /// Advances `state` to `produce_at_slot` and gathers what the block holds besides its
    /// payload bid.
    #[allow(clippy::type_complexity)]
    #[instrument(skip_all, level = "debug")]
    fn produce_partial_beacon_block_izar(
        self: &Arc<Self>,
        mut state: BeaconState<T::EthSpec>,
        state_root_opt: Option<Hash256>,
        parent_root: Hash256,
        produce_at_slot: Slot,
        randao_reveal: VrfProof,
        graffiti: Graffiti,
    ) -> Result<(PartialBeaconBlockIzar<T::EthSpec>, BeaconState<T::EthSpec>), BlockProductionError>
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

        state.build_committee_cache(RelativeEpoch::Previous, &self.spec)?;
        state.build_committee_cache(RelativeEpoch::Current, &self.spec)?;
        state.apply_pending_mutations()?;

        let proposer_index = state.get_beacon_proposer_index(state.slot(), &self.spec)? as u64;
        let operations = self.get_izar_block_operations(&state)?;

        Ok((
            PartialBeaconBlockIzar {
                slot: state.slot(),
                proposer_index,
                parent_root,
                randao_reveal,
                graffiti,
                operations,
            },
            state,
        ))
    }

    /// The slashings and the attestations to include in an Izar block on `state`, the state at the
    /// slot of the block.
    ///
    /// The slashings come from the operation pool, which trims each attester slashing to the
    /// validators that it still slashes in `state`. The attestations are built from the single
    /// attestations that this node verified. The attester slashings are included first, with up
    /// to `MAX_ATTESTER_SLASHING_SIGNATURES_PER_BLOCK` of the `MAX_ATTESTATION_SIGNATURES_PER_BLOCK`
    /// attestation signatures that the block may carry, and the attestations get what is left.
    fn get_izar_block_operations(
        &self,
        state: &BeaconState<T::EthSpec>,
    ) -> Result<IzarBlockOperations<T::EthSpec>, BlockProductionError> {
        let max_signatures = self.spec.max_attestation_signatures_per_block as usize;

        let (mut proposer_slashings, mut attester_slashings) =
            self.op_pool.get_slashings_izar(state, &self.spec);

        // The block must not be lost to a slashing that the state transition refuses. Gossip
        // checked the signatures against another state, which another branch can give other
        // public keys, and a trimmed attester slashing is not the object that gossip checked.
        proposer_slashings.retain(|slashing| {
            verify_proposer_slashing_izar(slashing, state, VerifySignatures::True, &self.spec)
                .map_err(|e| {
                    warn!(
                        err = ?e,
                        block_slot = %state.slot(),
                        proposer_index = slashing.proposer_index(),
                        "Attempted to include an invalid proposer slashing"
                    );
                })
                .is_ok()
        });
        attester_slashings.retain(|slashing| {
            verify_attester_slashing_izar_serially(state, slashing, &self.spec)
                .map_err(|e| {
                    warn!(
                        err = ?e,
                        block_slot = %state.slot(),
                        "Attempted to include an invalid attester slashing"
                    );
                })
                .is_ok()
        });

        let attester_slashing_signatures = attester_slashings
            .iter()
            .map(|slashing| {
                slashing
                    .attestation_1
                    .attesting_indices
                    .len()
                    .saturating_add(slashing.attestation_2.attesting_indices.len())
            })
            .fold(0usize, usize::saturating_add);

        let attestation_packing_timer =
            metrics::start_timer(&metrics::BLOCK_PRODUCTION_ATTESTATION_TIMES);
        let attestations = compute_block_attestations(
            state,
            &self.single_attestation_pool.read(),
            max_signatures.saturating_sub(attester_slashing_signatures),
            &self.spec,
        )?;
        drop(attestation_packing_timer);

        Ok(IzarBlockOperations {
            proposer_slashings,
            attester_slashings,
            attestations,
        })
    }

    /// Completes an Izar block with the self-build `bid` and computes its state root, then builds
    /// and caches the payload envelope of the block.
    #[instrument(skip_all, level = "debug")]
    fn complete_partial_beacon_block_izar(
        &self,
        partial_beacon_block: PartialBeaconBlockIzar<T::EthSpec>,
        bid: types::ExecutionPayloadBid<T::EthSpec>,
        local_build: LocalBuildResult<T::EthSpec>,
        parent_execution_requests: ExecutionRequestsIzar<T::EthSpec>,
        mut state: BeaconState<T::EthSpec>,
        verification: ProduceBlockVerification,
    ) -> Result<BlockProductionResult<T::EthSpec>, BlockProductionError> {
        let LocalBuildResult {
            payload_data,
            payload_value,
            ..
        } = local_build;

        let types::ExecutionRequests::Izar(execution_requests) = payload_data.execution_requests
        else {
            return Err(BlockProductionError::InvalidBlockVariant(
                "expected Izar requests from getPayloadV6".to_owned(),
            ));
        };

        let PartialBeaconBlockIzar {
            slot,
            proposer_index,
            parent_root,
            randao_reveal,
            graffiti,
            operations,
        } = partial_beacon_block;

        let beacon_block = BeaconBlock::Izar(BeaconBlockIzar {
            slot,
            proposer_index,
            parent_root,
            state_root: Hash256::ZERO,
            body: BeaconBlockBodyIzar {
                randao_reveal,
                graffiti,
                proposer_slashings: ProgressiveVariableList::try_from_iter(
                    operations.proposer_slashings,
                )
                .map_err(BlockProductionError::SszTypesError)?,
                attester_slashings: ProgressiveVariableList::try_from_iter(
                    operations.attester_slashings,
                )
                .map_err(BlockProductionError::SszTypesError)?,
                attestations: ProgressiveVariableList::try_from_iter(operations.attestations)
                    .map_err(BlockProductionError::SszTypesError)?,
                // A self-build carries the empty signature.
                signed_execution_payload_bid: SignedExecutionPayloadBidIzar {
                    message: bid,
                    signature: XmssSignature::empty(),
                },
                parent_execution_requests,
                _phantom: PhantomData::<FullPayload<T::EthSpec>>,
            },
        });

        let signed_beacon_block = SignedBeaconBlock::from_block_izar(
            beacon_block,
            // The block is not signed here, that is the task of a validator client.
            XmssSignature::empty(),
        )?;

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

        let mut block = signed_beacon_block.into_message();
        *block.state_root_mut() = state_root;

        // Construct and cache the envelope of the locally built payload.
        let beacon_block_root = block.tree_hash_root();
        let signed_envelope =
            SignedExecutionPayloadEnvelope::Izar(SignedExecutionPayloadEnvelopeIzar {
                message: ExecutionPayloadEnvelopeIzar {
                    payload: payload_data.payload,
                    execution_requests,
                    builder_index: payload_data.builder_index,
                    beacon_block_root,
                    parent_beacon_block_root: block.parent_root(),
                },
                signature: XmssSignature::empty(),
            });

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
        let (blobs, kzg_proofs) = payload_data.blobs_and_proofs;
        let envelope: Arc<ExecutionPayloadEnvelope<T::EthSpec>> =
            Arc::new(signed_envelope.into_message());
        let blobs = Arc::new(blobs);
        self.pending_payload_envelopes
            .write()
            .insert(PendingEnvelopeData {
                envelope: envelope.clone(),
                blobs_and_proofs: Some((blobs.clone(), kzg_proofs.clone())),
            });

        debug!(
            %beacon_block_root,
            slot = %payload_data.slot,
            "Cached pending execution payload envelope"
        );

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
            payload_value,
            Some((envelope, kzg_proofs, blobs)),
            None,
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_utils::{BeaconChainHarness, EphemeralHarnessType, HARNESS_GENESIS_TIME};
    use state_processing::per_epoch_processing::izar::initialize_attesting_sets;
    use types::{
        Domain, ForkName, MinimalEthSpec, SignedRoot, compute_vrf_proof_root,
        test_utils::izar::empty_izar_state_bytes, xmss_sign,
    };
    type E = MinimalEthSpec;
    type H = BeaconChainHarness<EphemeralHarnessType<E>>;

    fn genesis_harness() -> (H, Vec<xmss::XmssSecretKey>) {
        let mut spec = ForkName::Izar.make_genesis_spec(E::default_spec());
        spec.core_size = 16;
        spec.orbit_size = 16;
        let mut state = BeaconState::<E>::from_ssz_bytes(&empty_izar_state_bytes(), &spec).unwrap();
        let slot = Slot::new(1);
        let proof = VrfProof::default();
        let root = compute_vrf_proof_root(&proof, slot).unwrap();
        let keys = (1..=32)
            .map(|seed| xmss::XmssSecretKey::from_seed_pruned(&[seed; 32], 0..=2).unwrap())
            .collect::<Vec<_>>();
        for key in &keys {
            let index = state
                .add_izar_validator_to_registry(
                    &key.public_key(),
                    root,
                    Hash256::ZERO,
                    32_000_000_000,
                    &spec,
                )
                .unwrap();
            let validator = state.get_validator_mut(index).unwrap();
            validator.activation_epoch = E::genesis_epoch();
            validator.activation_eligibility_epoch = E::genesis_epoch();
        }
        *state.fork_mut() = spec.fork_at_epoch(E::genesis_epoch());
        *state.genesis_time_mut() = HARNESS_GENESIS_TIME;
        *state.genesis_validators_root_mut() = state.update_validators_tree_hash_cache().unwrap();
        initialize_attesting_sets(&mut state, &spec).unwrap();
        let hash = execution_layer::test_utils::generate_genesis_block(Default::default(), 0)
            .unwrap()
            .block_hash;
        *state.latest_block_hash_mut().unwrap() = hash;
        let bid = state.latest_execution_payload_bid_mut().unwrap();
        bid.parent_block_hash = hash;
        // Use the v1.7.3 ssz_nil vector as an independent commitment for the first proposal.
        bid.execution_requests_root =
            "0x0b80410cfa53bcf5287d3c0fe0a5aed81982300c242b365a7bb2ee5af2a5c661"
                .parse()
                .unwrap();
        state.latest_block_header_mut().body_root =
            state_processing::genesis::genesis_block(&state, &spec)
                .unwrap()
                .body_root();
        let harness = H::builder(E::default())
            .spec(spec.clone().into())
            .deterministic_keypairs(keys.len())
            .genesis_state_ephemeral_store(state)
            .mock_execution_layer()
            .build();
        harness.advance_slot();
        (harness, keys)
    }

    #[tokio::test]
    async fn proposer_preferences_gossip() {
        use crate::proposer_preferences_verification::ProposerPreferencesError;
        use types::{ProposerPreferences, SignedProposerPreferencesIzar};
        let (harness, keys) = genesis_harness();
        let chain = &harness.chain;
        let state = harness.get_current_state();
        let domain = chain.spec.get_domain(
            state.current_epoch(),
            Domain::ProposerPreferences,
            &state.fork(),
            state.genesis_validators_root(),
        );
        let proposal_slot = Slot::new(2);
        let index = state
            .get_beacon_proposer_index(proposal_slot, &chain.spec)
            .unwrap();
        let dependent_root = chain.canonical_head.cached_head().head_block_root();
        let message = ProposerPreferences {
            proposal_slot,
            validator_index: index as u64,
            dependent_root,
            fee_recipient: Default::default(),
            target_gas_limit: 30_000_000,
        };
        let mut signed = SignedProposerPreferencesIzar {
            message,
            signature: XmssSignature::empty(),
        };
        assert!(matches!(
            chain.verify_proposer_preferences_izar_for_gossip(Arc::new(signed.clone())),
            Err(ProposerPreferencesError::BadSignature)
        ));
        signed.signature = xmss_sign(&keys[index], signed.message.signing_root(domain), 0).unwrap();
        chain
            .verify_proposer_preferences_izar_for_gossip(Arc::new(signed.clone()))
            .unwrap();
        assert!(matches!(
            chain.verify_proposer_preferences_izar_for_gossip(Arc::new(signed)),
            Err(ProposerPreferencesError::AlreadySeen { .. })
        ));
    }

    #[tokio::test]
    async fn proposer_slashing_gossip() {
        use crate::observed_operations::ObservationOutcome;
        use types::{BeaconBlockHeader, SignedBeaconBlockHeaderIzar};
        let (harness, keys) = genesis_harness();
        let chain = &harness.chain;
        let state = harness.get_current_state();
        let domain = chain.spec.get_domain(
            state.current_epoch(),
            Domain::BeaconProposer,
            &state.fork(),
            state.genesis_validators_root(),
        );
        let make_header = |leaf: u64| {
            let message = BeaconBlockHeader {
                slot: Slot::new(1),
                proposer_index: 0,
                parent_root: Hash256::ZERO,
                state_root: Hash256::ZERO,
                body_root: Hash256::repeat_byte(leaf as u8),
            };
            let signature = xmss_sign(&keys[0], message.signing_root(domain), leaf as _).unwrap();
            SignedBeaconBlockHeaderIzar { message, signature }
        };
        let slashing = ProposerSlashingIzar {
            signed_header_1: make_header(0),
            signed_header_2: make_header(1),
        };
        let mut forged = slashing.clone();
        forged.signed_header_2.signature = XmssSignature::empty();
        assert!(
            chain
                .verify_proposer_slashing_izar_for_gossip(forged)
                .is_err()
        );
        let ObservationOutcome::New(verified) = chain
            .verify_proposer_slashing_izar_for_gossip(slashing.clone())
            .unwrap()
        else {
            panic!("expected new slashing")
        };
        chain.import_proposer_slashing_izar(verified);
        assert_eq!(
            chain.op_pool.get_all_proposer_slashings_izar(),
            vec![slashing.clone()]
        );
        assert!(matches!(
            chain.verify_proposer_slashing_izar_for_gossip(slashing),
            Ok(ObservationOutcome::AlreadyKnown)
        ));
    }

    #[tokio::test]
    async fn single_attestation_gossip() {
        use crate::attestation_verification::Error;
        use types::{AttestationData, Checkpoint, SingleAttestationIzar, SubnetId};
        let (harness, keys) = genesis_harness();
        let chain = &harness.chain;
        let slot = Slot::new(1);
        let head = chain.canonical_head.cached_head();
        let root = head.head_block_root();
        let state = &head.snapshot.beacon_state;
        let committee = state.get_beacon_committee(slot, 0).unwrap();
        let i = committee.committee[0];
        let data = AttestationData {
            slot,
            beacon_block_root: root,
            target: Checkpoint {
                root,
                epoch: E::genesis_epoch(),
            },
            ..Default::default()
        };
        let domain = chain.spec.get_domain(
            data.target.epoch,
            Domain::BeaconAttester,
            &state.fork(),
            state.genesis_validators_root(),
        );
        let signature = xmss_sign(&keys[i], data.signing_root(domain), 0).unwrap();
        let mut vote = SingleAttestationIzar {
            committee_index: 0,
            attester_index: i as u64,
            data,
            signature: XmssSignature::empty(),
        };
        assert!(matches!(
            chain.verify_single_attestation_izar_for_gossip(&vote, None),
            Err(Error::InvalidSignature)
        ));
        vote.signature = signature;
        assert!(matches!(
            chain.verify_single_attestation_izar_for_gossip(&vote, Some(SubnetId::from(u64::MAX))),
            Err(Error::InvalidSubnetId { .. })
        ));
        let verified = chain
            .verify_single_attestation_izar_for_gossip(&vote, None)
            .unwrap();
        chain.apply_attestation_to_fork_choice(&verified).unwrap();
        chain.add_to_single_attestation_pool(&verified);
        assert_eq!(chain.single_attestation_pool.read().num_signatures(), 1);
        assert!(matches!(
            chain.verify_single_attestation_izar_for_gossip(&vote, None),
            Err(Error::PriorAttestationKnown { .. })
        ));
    }

    #[tokio::test]
    async fn reimport_local_block_and_envelope() {
        let (harness, keys) = genesis_harness();
        let spec = harness.spec.clone();
        let slot = Slot::new(1);
        let proof = VrfProof::default();
        let mut pre = harness.get_current_state();
        complete_state_advance(&mut pre, None, slot, None, &spec).unwrap();
        pre.build_caches(&spec).unwrap();
        let parent_root = *pre.get_block_root(Slot::new(0)).unwrap();
        let status = harness
            .chain
            .canonical_head
            .cached_head()
            .head_payload_status();
        let (block, _, _, _, Some((envelope, _, _)), _) = harness
            .chain
            .produce_block_on_state_gloas(
                pre.clone(),
                None,
                parent_root,
                status,
                None,
                slot,
                proof,
                GraffitiSettings::new(None, None),
                ProduceBlockVerification::VerifyRandao,
                eth2::types::BuilderConfig::empty(),
            )
            .await
            .unwrap()
        else {
            panic!("missing local envelope")
        };
        let key = &keys[block.to_ref().proposer_index() as usize];
        let domain = spec.get_domain(
            pre.current_epoch(),
            Domain::BeaconProposer,
            &pre.fork(),
            pre.genesis_validators_root(),
        );
        let signature = xmss_sign(key, block.signing_root(domain), 0).unwrap();
        let signed = SignedBeaconBlock::from_block_izar(block, signature).unwrap();
        state_processing::per_block_processing(
            &mut pre,
            &signed,
            BlockSignatureStrategy::VerifyBulk,
            VerifyBlockRoot::True,
            &mut ConsensusContext::new(slot),
            &spec,
        )
        .unwrap();
        assert_eq!(pre.update_tree_hash_cache().unwrap(), signed.state_root());
        let ExecutionPayloadEnvelope::Izar(message) = Arc::unwrap_or_clone(envelope) else {
            panic!("wrong fork")
        };
        let domain = spec.get_domain(
            pre.current_epoch(),
            Domain::BeaconBuilder,
            &pre.fork(),
            pre.genesis_validators_root(),
        );
        let signature = xmss_sign(key, message.signing_root(domain), 1).unwrap();
        let signed_envelope =
            SignedExecutionPayloadEnvelope::Izar(SignedExecutionPayloadEnvelopeIzar {
                message,
                signature,
            });
        verify_execution_payload_envelope(
            &pre,
            &signed_envelope,
            VerifySignatures::True,
            signed.state_root(),
            &spec,
        )
        .unwrap();

        use crate::{
            AvailabilityProcessingStatus, BlockError, InvalidSignature, NotifyExecutionLayer,
            payload_envelope_verification::EnvelopeSource,
        };
        use types::BlockImportSource;

        let mut forged = signed.clone();
        let SignedBeaconBlock::Izar(block) = &mut forged else {
            unreachable!()
        };
        block.signature = XmssSignature::empty();
        let error = harness
            .chain
            .verify_block_for_gossip(Arc::new(forged))
            .await
            .expect_err("empty XMSS signature");
        assert!(matches!(
            *error.error,
            BlockError::InvalidSignature(InvalidSignature::ProposerSignature)
        ));

        let block = Arc::new(signed);
        let root = block.canonical_root();
        let verified = harness
            .chain
            .verify_block_for_gossip(block.clone())
            .await
            .unwrap();
        harness
            .chain
            .process_block(
                root,
                verified,
                NotifyExecutionLayer::Yes,
                BlockImportSource::Gossip,
                || Ok(()),
            )
            .await
            .unwrap();
        harness.process_gossip_columns(&block, None).await;
        let verified = harness
            .chain
            .verify_envelope_for_gossip(Arc::new(signed_envelope), EnvelopeSource::Gossip)
            .await
            .unwrap();
        let status = harness
            .chain
            .process_execution_payload_envelope(
                root,
                verified,
                NotifyExecutionLayer::Yes,
                BlockImportSource::Gossip,
                || Ok(()),
            )
            .await
            .unwrap();
        assert!(matches!(status,AvailabilityProcessingStatus::Imported(_, r) if r==root));
        harness.chain.recompute_head_at_current_slot().await;
        assert_eq!(
            harness.chain.canonical_head.cached_head().head_block_root(),
            root
        );

        use crate::payload_attestation_verification::Error;
        use types::{PayloadAttestationData, PayloadAttestationMessageIzar};
        let voter = pre.get_ptc(slot, &spec).unwrap().0[0];
        let data = PayloadAttestationData {
            slot,
            beacon_block_root: root,
            payload_present: true,
            blob_data_available: true,
        };
        let domain = spec.get_domain(
            pre.current_epoch(),
            Domain::PTCAttester,
            &pre.fork(),
            pre.genesis_validators_root(),
        );
        let mut vote = PayloadAttestationMessageIzar {
            data,
            validator_index: voter as u64,
            signature: XmssSignature::empty(),
        };
        let chain = &harness.chain;
        assert!(matches!(
            chain.verify_payload_attestation_message_izar_for_gossip(vote.clone()),
            Err(Error::InvalidSignature)
        ));
        vote.signature = xmss_sign(&keys[voter], vote.data.signing_root(domain), 2).unwrap();
        let verified = chain
            .verify_payload_attestation_message_izar_for_gossip(vote.clone())
            .unwrap();
        chain
            .apply_payload_attestation_message_izar_to_fork_choice(&verified)
            .unwrap();
        assert!(matches!(
            chain.verify_payload_attestation_message_izar_for_gossip(vote),
            Err(Error::PriorPayloadAttestationMessageKnown { .. })
        ));
    }
}
