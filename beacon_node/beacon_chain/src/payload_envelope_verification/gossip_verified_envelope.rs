use std::sync::Arc;

use educe::Educe;
use eth2::types::{EventKind, SseExecutionPayloadGossip};
use parking_lot::{Mutex, RwLock};
use safe_arith::SafeArith;
use slot_clock::SlotClock;
use store::DatabaseBlock;
use tracing::debug;
use tree_hash::TreeHash;
use types::{
    BeaconState, ChainSpec, EthSpec, ExecPayload, ExecutionBlockHash, ExecutionPayloadBid,
    ExecutionPayloadEnvelopeRef, Hash256, SignedBeaconBlock, SignedExecutionPayloadEnvelope, Slot,
    consts::gloas::BUILDER_INDEX_SELF_BUILD,
};

use crate::payload_envelope_verification::observed_payload_envelopes::ObservedPayloadEnvelopes;
use crate::{
    BeaconChain, BeaconChainError, BeaconChainTypes, BeaconStore, ServerSentEventHandler,
    beacon_proposer_cache::{self, BeaconProposerCache},
    canonical_head::CanonicalHead,
    observed_execution_payloads::ObservedExecutionPayloads,
    payload_envelope_verification::{
        EnvelopeError, EnvelopeProcessingSnapshot, EnvelopeSource, build_new_payload_request,
        load_snapshot_from_state_root,
    },
    validator_pubkey_cache::{HeadPubkeys, ValidatorPubkeyCache},
};
use state_processing::builder_deposits_cache::OnboardBuildersCache;
use state_processing::per_block_processing::{
    signature_sets::Error as SignatureSetError,
    xmss_signature_sets::execution_payload_envelope_xmss_signature_set,
};

/// Bundles only the dependencies needed for gossip verification of execution payload envelopes,
/// decoupling `GossipVerifiedEnvelope::new` from the full `BeaconChain`.
pub struct GossipVerificationContext<'a, T: BeaconChainTypes> {
    pub source: EnvelopeSource,
    pub canonical_head: &'a CanonicalHead<T>,
    pub store: &'a BeaconStore<T>,
    pub spec: &'a ChainSpec,
    pub slot_clock: &'a T::SlotClock,
    pub beacon_proposer_cache: &'a Mutex<BeaconProposerCache>,
    pub validator_pubkey_cache: &'a RwLock<ValidatorPubkeyCache<T>>,
    pub builder_onboarding_cache: Option<&'a OnboardBuildersCache>,
    pub observed_payload_envelopes: &'a ObservedPayloadEnvelopes,
    pub genesis_validators_root: Hash256,
    pub genesis_time: u64,
    pub event_handler: &'a Option<ServerSentEventHandler<T::EthSpec>>,
    pub observed_execution_payloads: &'a ObservedExecutionPayloads,
}

/// Verify that an execution payload envelope is consistent with its beacon block
/// and execution bid.
pub(crate) fn verify_envelope_consistency<E: EthSpec>(
    envelope: ExecutionPayloadEnvelopeRef<'_, E>,
    block: &SignedBeaconBlock<E>,
    execution_bid: &ExecutionPayloadBid<E>,
    latest_finalized_slot: Slot,
) -> Result<(), EnvelopeError> {
    let payload = envelope.payload();

    // Check that the envelope's slot isn't from a slot prior
    // to the latest finalized slot.
    if envelope.slot() < latest_finalized_slot {
        return Err(EnvelopeError::PriorToFinalization {
            payload_slot: envelope.slot(),
            latest_finalized_slot,
        });
    }

    // Check that the slot of the envelope matches the slot of the block.
    if envelope.slot() != block.slot() {
        return Err(EnvelopeError::SlotMismatch {
            block: block.slot(),
            envelope: envelope.slot(),
        });
    }

    if envelope.parent_beacon_block_root() != block.parent_root() {
        return Err(EnvelopeError::ParentBeaconBlockRootMismatch {
            block: block.parent_root(),
            envelope: envelope.parent_beacon_block_root(),
        });
    }

    // Builder index matches committed bid.
    if envelope.builder_index() != execution_bid.builder_index {
        return Err(EnvelopeError::BuilderIndexMismatch {
            committed_bid: execution_bid.builder_index,
            envelope: envelope.builder_index(),
        });
    }

    if payload.prev_randao != execution_bid.prev_randao {
        return Err(EnvelopeError::PrevRandaoMismatch {
            committed_bid: execution_bid.prev_randao,
            envelope: payload.prev_randao,
        });
    }

    if payload.gas_limit != execution_bid.gas_limit {
        return Err(EnvelopeError::GasLimitMismatch {
            committed_bid: execution_bid.gas_limit,
            envelope: payload.gas_limit,
        });
    }

    // The block hash should match the block hash of the execution bid.
    if payload.block_hash != execution_bid.block_hash {
        return Err(EnvelopeError::BlockHashMismatch {
            committed_bid: execution_bid.block_hash,
            envelope: payload.block_hash,
        });
    }

    for (kind, length, max) in execution_request_list_bounds(envelope) {
        if length > max {
            return Err(EnvelopeError::OperationListTooLong { kind, length, max });
        }
    }
    if payload.withdrawals.len() > E::max_withdrawals_per_payload() {
        return Err(EnvelopeError::OperationListTooLong {
            kind: "withdrawals",
            length: payload.withdrawals.len(),
            max: E::max_withdrawals_per_payload(),
        });
    }

    // For a valid block, `bid.parent_block_hash` equals the state's `latest_block_hash`.
    if payload.parent_hash != execution_bid.parent_block_hash {
        return Err(EnvelopeError::ParentHashMismatch {
            committed_bid: execution_bid.parent_block_hash,
            envelope: payload.parent_hash,
        });
    }

    if let Some(index) = payload
        .transactions
        .iter()
        .position(|transaction| transaction.is_empty())
    {
        return Err(EnvelopeError::EmptyTransaction { index });
    }

    // The SSZ root of the envelope's execution requests must match the committed bid, per
    // `verify_execution_payload_envelope` in the spec.
    let execution_requests_root = envelope.execution_requests_root();
    if execution_requests_root != execution_bid.execution_requests_root {
        return Err(EnvelopeError::ExecutionRequestsRootMismatch {
            committed_bid: execution_bid.execution_requests_root,
            envelope: execution_requests_root,
        });
    }

    Ok(())
}

/// The kind, length and maximum length of each bounded list of the envelope's execution requests.
fn execution_request_list_bounds<E: EthSpec>(
    envelope: ExecutionPayloadEnvelopeRef<'_, E>,
) -> Vec<(&'static str, usize, usize)> {
    match envelope {
        ExecutionPayloadEnvelopeRef::Gloas(envelope) => {
            let requests = &envelope.execution_requests;
            vec![
                (
                    "withdrawal_requests",
                    requests.withdrawals.len(),
                    E::max_withdrawal_requests_per_payload(),
                ),
                (
                    "consolidation_requests",
                    requests.consolidations.len(),
                    E::max_consolidation_requests_per_payload(),
                ),
                (
                    "builder_deposit_requests",
                    requests.builder_deposits.len(),
                    E::max_builder_deposit_requests_per_payload(),
                ),
                (
                    "builder_exit_requests",
                    requests.builder_exits.len(),
                    E::max_builder_exit_requests_per_payload(),
                ),
            ]
        }
        ExecutionPayloadEnvelopeRef::Izar(envelope) => {
            let requests = &envelope.execution_requests;
            vec![
                (
                    "withdrawal_requests",
                    requests.withdrawals.len(),
                    E::max_withdrawal_requests_per_payload(),
                ),
                (
                    "consolidation_requests",
                    requests.consolidations.len(),
                    E::max_consolidation_requests_per_payload(),
                ),
                (
                    "builder_deposit_requests",
                    requests.builder_deposits.len(),
                    E::max_builder_deposit_requests_per_payload(),
                ),
                (
                    "builder_exit_requests",
                    requests.builder_exits.len(),
                    E::max_builder_exit_requests_per_payload(),
                ),
                (
                    "validator_pq_registration_requests",
                    requests.validator_pq_registrations.len(),
                    E::max_validator_pq_registration_requests_per_payload(),
                ),
                (
                    "builder_pq_registration_requests",
                    requests.builder_pq_registrations.len(),
                    E::max_builder_pq_registration_requests_per_payload(),
                ),
            ]
        }
    }
}

/// Spec: the transaction count bound of `validate_execution_payload_envelope_gossip`.
fn verify_payload_transaction_count<T: BeaconChainTypes>(
    envelope: ExecutionPayloadEnvelopeRef<'_, T::EthSpec>,
    block: &SignedBeaconBlock<T::EthSpec>,
    execution_bid: &ExecutionPayloadBid<T::EthSpec>,
    ctx: &GossipVerificationContext<'_, T>,
) -> Result<(), EnvelopeError> {
    let max_gas_limit = get_max_payload_gas_limit(block, execution_bid, ctx)?;
    let max = max_gas_limit
        .checked_div(ctx.spec.min_transaction_gas)
        .ok_or_else(|| EnvelopeError::InternalError("min_transaction_gas is zero".into()))?;
    let count = envelope.payload().transactions.len();
    if count as u64 > max {
        return Err(EnvelopeError::TooManyTransactions { count, max });
    }
    Ok(())
}

/// Spec: `get_max_payload_gas_limit`.
///
/// Uses the parent payload's gas limit from the cache, or from the store on a cache miss. If the
/// parent payload is unknown, or is the Gloas genesis parent, uses the bid's gas limit.
fn get_max_payload_gas_limit<T: BeaconChainTypes>(
    block: &SignedBeaconBlock<T::EthSpec>,
    execution_bid: &ExecutionPayloadBid<T::EthSpec>,
    ctx: &GossipVerificationContext<'_, T>,
) -> Result<u64, EnvelopeError> {
    let parent_block_hash = execution_bid.parent_block_hash;
    if ctx
        .observed_execution_payloads
        .is_gloas_genesis_parent(parent_block_hash)
    {
        return Ok(execution_bid.gas_limit);
    }
    let parent_gas_limit = match ctx
        .observed_execution_payloads
        .get_gas_limit(parent_block_hash)
    {
        Some(gas_limit) => Some(gas_limit),
        None => load_parent_payload_gas_limit(block.parent_root(), parent_block_hash, ctx)?,
    };
    Ok(match parent_gas_limit {
        Some(gas_limit) => gas_limit.saturating_add((gas_limit / 1024).saturating_sub(1)),
        None => execution_bid.gas_limit,
    })
}

/// Walks fork choice from `parent_root` to the block whose payload has `parent_block_hash`, then
/// reads that payload's gas limit from the store.
fn load_parent_payload_gas_limit<T: BeaconChainTypes>(
    parent_root: Hash256,
    parent_block_hash: ExecutionBlockHash,
    ctx: &GossipVerificationContext<'_, T>,
) -> Result<Option<u64>, EnvelopeError> {
    let ancestor = {
        let fork_choice = ctx.canonical_head.fork_choice_read_lock();
        let mut next_root = Some(parent_root);
        let mut ancestor = None;
        while let Some(block) = next_root.and_then(|root| fork_choice.get_block(&root)) {
            match block.execution_payload_block_hash {
                None => {
                    ancestor = Some((block.root, false));
                    break;
                }
                Some(block_hash) if block_hash == parent_block_hash => {
                    ancestor = Some((block.root, true));
                    break;
                }
                Some(_) => next_root = block.parent_root,
            }
        }
        ancestor
    };

    match ancestor {
        Some((block_root, true)) => Ok(ctx
            .store
            .get_payload_envelope_summary(&block_root)?
            .map(|summary| summary.payload_header().gas_limit)),
        Some((block_root, false)) => {
            Ok(ctx.store.get_blinded_block(&block_root)?.and_then(|block| {
                block
                    .message()
                    .body()
                    .execution_payload()
                    .ok()
                    .filter(|payload| payload.block_hash() == parent_block_hash)
                    .map(|payload| payload.gas_limit())
            }))
        }
        None => Ok(None),
    }
}

/// Spec: `payload.timestamp == compute_time_at_slot(state.genesis_time, block.slot)`.
fn verify_payload_timestamp<T: BeaconChainTypes>(
    envelope: ExecutionPayloadEnvelopeRef<'_, T::EthSpec>,
    block_slot: Slot,
    ctx: &GossipVerificationContext<'_, T>,
) -> Result<(), EnvelopeError> {
    let slot_duration_ms = ctx.spec.get_slot_duration().as_millis() as u64;
    let expected = block_slot
        .as_u64()
        .safe_sub(ctx.spec.genesis_slot.as_u64())
        .and_then(|slots| slots.safe_mul(slot_duration_ms))
        .and_then(|ms| ms.safe_div(1000))
        .and_then(|secs| ctx.genesis_time.safe_add(secs))
        .map_err(|e| EnvelopeError::InternalError(format!("timestamp overflow: {e:?}")))?;
    if envelope.payload().timestamp != expected {
        return Err(EnvelopeError::IncorrectTimestamp {
            expected,
            envelope: envelope.payload().timestamp,
        });
    }
    Ok(())
}

/// Spec: the payload's withdrawals match `payload_expected_withdrawals` of the block's post-state.
fn verify_payload_withdrawals<E: EthSpec>(
    envelope: ExecutionPayloadEnvelopeRef<'_, E>,
    snapshot: &EnvelopeProcessingSnapshot<E>,
) -> Result<(), EnvelopeError> {
    let expected_withdrawals = snapshot.pre_state.payload_expected_withdrawals()?;
    let withdrawals = &envelope.payload().withdrawals;
    if withdrawals.len() != expected_withdrawals.len()
        || !withdrawals.iter().eq(expected_withdrawals.iter())
    {
        return Err(EnvelopeError::WithdrawalsMismatch {
            expected: expected_withdrawals.tree_hash_root(),
            envelope: withdrawals.tree_hash_root(),
        });
    }
    Ok(())
}

/// Checks a gossip envelope for an unknown block before it is queued.
fn verify_unknown_block_envelope<T: BeaconChainTypes>(
    signed_envelope: &SignedExecutionPayloadEnvelope<T::EthSpec>,
    ctx: &GossipVerificationContext<'_, T>,
) -> Result<(), EnvelopeError> {
    let block_root = signed_envelope.beacon_block_root();
    let rejected = |reason| EnvelopeError::UnknownBlockEnvelopeRejected { block_root, reason };
    let slot = signed_envelope.slot();

    let current_time = ctx
        .slot_clock
        .now_duration()
        .ok_or_else(|| rejected("unable to read slot clock"))?;
    let disparity = ctx.spec.maximum_gossip_clock_disparity();
    let (Some(slot_start), Some(slot_end)) = (
        ctx.slot_clock.start_of(slot),
        ctx.slot_clock.start_of(slot.saturating_add(1u64)),
    ) else {
        return Err(rejected("unable to read slot clock"));
    };
    if current_time < slot_start.saturating_sub(disparity)
        || current_time > slot_end.saturating_add(disparity)
    {
        return Err(rejected("not current slot"));
    }

    let fork = ctx
        .spec
        .fork_at_epoch(slot.epoch(T::EthSpec::slots_per_epoch()));
    let builder_index = signed_envelope.builder_index();
    let head = ctx.canonical_head.cached_head().snapshot;
    let is_valid = match signed_envelope {
        SignedExecutionPayloadEnvelope::Gloas(envelope) => {
            let pubkey = if builder_index == BUILDER_INDEX_SELF_BUILD {
                let proposer_index = proposer_from_lookahead(&head.beacon_state, slot)
                    .ok_or_else(|| rejected("proposer not in head lookahead"))?;
                let pubkeys = HeadPubkeys::new(ctx.canonical_head, ctx.validator_pubkey_cache);
                pubkeys
                    .get(proposer_index)
                    .ok_or_else(|| rejected("proposer not in head state"))?
                    .into_owned()
            } else {
                head.beacon_state
                    .get_builder(builder_index)
                    .ok()
                    .and_then(|builder| builder.pubkey.decompress().ok())
                    .ok_or_else(|| rejected("builder not in head state"))?
            };
            envelope.verify_signature(&pubkey, &fork, ctx.genesis_validators_root, ctx.spec)
        }
        SignedExecutionPayloadEnvelope::Izar(envelope) => {
            let pubkey = if builder_index == BUILDER_INDEX_SELF_BUILD {
                let proposer_index = proposer_from_lookahead(&head.beacon_state, slot)
                    .ok_or_else(|| rejected("proposer not in head lookahead"))?;
                head.beacon_state.get_validator_xmss_pubkey(proposer_index)
            } else {
                head.beacon_state.get_builder_xmss_pubkey(builder_index)
            }
            .map_err(|_| rejected("XMSS key not in head state"))?;
            envelope.verify_signature(&pubkey, &fork, ctx.genesis_validators_root, ctx.spec)
        }
    };
    if !is_valid {
        return Err(rejected("invalid signature against head state"));
    }
    Ok(())
}

/// The proposer of `slot` from `state`'s proposer lookahead, which covers its current and next
/// epoch.
fn proposer_from_lookahead<E: EthSpec>(state: &BeaconState<E>, slot: Slot) -> Option<usize> {
    let slots_per_epoch = E::slots_per_epoch();
    let lookahead_start = state.current_epoch().start_slot(slots_per_epoch);
    let index = slot.as_u64().checked_sub(lookahead_start.as_u64())?;
    state
        .proposer_lookahead()
        .ok()?
        .get(index as usize)
        .map(|proposer| *proposer as usize)
}

/// A wrapper around a `SignedExecutionPayloadEnvelope` that indicates it has been approved for re-gossiping on
/// the p2p network.
#[derive(Educe)]
#[educe(Debug(bound = "T: BeaconChainTypes"))]
pub struct GossipVerifiedEnvelope<T: BeaconChainTypes> {
    pub signed_envelope: Arc<SignedExecutionPayloadEnvelope<T::EthSpec>>,
    pub block: Arc<SignedBeaconBlock<T::EthSpec>>,
    pub snapshot: Option<Box<EnvelopeProcessingSnapshot<T::EthSpec>>>,
}

impl<T: BeaconChainTypes> GossipVerifiedEnvelope<T> {
    pub fn new(
        signed_envelope: Arc<SignedExecutionPayloadEnvelope<T::EthSpec>>,
        ctx: &GossipVerificationContext<'_, T>,
    ) -> Result<Self, EnvelopeError> {
        let envelope = signed_envelope.message();
        let beacon_block_root = envelope.beacon_block_root();
        let builder_index = envelope.builder_index();

        // Check that we've seen the beacon block for this envelope and that it passes validation.
        // TODO(EIP-7732): We might need some type of status table in order to differentiate between:
        // If we have a block_processing_table, we could have a Processed(Bid, bool) state that is only
        // entered post adding to fork choice. That way, we could potentially need only a single call to make
        // sure the block is valid and to do all consequent checks with the bid
        //
        // 1. Blocks we haven't seen (IGNORE), and
        // 2. Blocks we've seen that are invalid (REJECT).
        //
        // Presently these two cases are conflated.
        let fork_choice_read_lock = ctx.canonical_head.fork_choice_read_lock();
        let Some(proto_block) = fork_choice_read_lock.get_block(&beacon_block_root) else {
            drop(fork_choice_read_lock);
            if ctx.source == EnvelopeSource::Gossip {
                verify_unknown_block_envelope(&signed_envelope, ctx)?;
            }
            return Err(EnvelopeError::BlockRootUnknown {
                block_root: beacon_block_root,
            });
        };
        let payload_received = fork_choice_read_lock.is_payload_received(&beacon_block_root);

        drop(fork_choice_read_lock);

        let block_slot = proto_block.slot;
        if ctx.source == EnvelopeSource::Gossip
            && (payload_received
                || ctx.observed_payload_envelopes.envelope_has_been_observed(
                    block_slot,
                    beacon_block_root,
                    builder_index,
                ))
        {
            // If we've already seen a valid envelope for this beacon block from this
            // builder, ignore the duplicate
            return Err(EnvelopeError::EnvelopeAlreadySeen {
                block_root: beacon_block_root,
                builder_index,
            });
        }

        let latest_finalized_slot = ctx
            .canonical_head
            .cached_head()
            .finalized_checkpoint()
            .epoch
            .start_slot(T::EthSpec::slots_per_epoch());

        let block = match ctx.store.try_get_full_block(&beacon_block_root)? {
            Some(DatabaseBlock::Full(block)) => Arc::new(block),
            Some(DatabaseBlock::Blinded(_)) | None => {
                return Err(EnvelopeError::from(BeaconChainError::MissingBeaconBlock(
                    beacon_block_root,
                )));
            }
        };
        let execution_bid = block
            .message()
            .body()
            .execution_payload_bid()
            .map_err(|_| EnvelopeError::ForkMismatch)?;
        if matches!(
            signed_envelope.as_ref(),
            SignedExecutionPayloadEnvelope::Izar(_)
        ) != block.fork_name_unchecked().izar_enabled()
        {
            return Err(EnvelopeError::ForkMismatch);
        }
        verify_envelope_consistency(envelope, &block, execution_bid, latest_finalized_slot)?;
        verify_payload_timestamp(envelope, block_slot, ctx)?;
        verify_payload_transaction_count(envelope, &block, execution_bid, ctx)?;
        build_new_payload_request(&signed_envelope, &block)?
            .verify_payload_block_hash()
            .map_err(|e| EnvelopeError::InvalidPayloadHash(format!("{e:?}")))?;

        // Verify the envelope signature.
        //
        // For self-built envelopes, we can use the proposer cache for the fork and the
        // validator pubkey cache for the proposer's pubkey, avoiding a state load from disk.
        // For external builder envelopes, we must load the state to access the builder registry.
        let envelope_epoch = block_slot.epoch(T::EthSpec::slots_per_epoch());
        // Since the payload's block is already guaranteed to be imported, the associated `proto_block.current_epoch_shuffling_id`
        // already carries the correct `shuffling_decision_block`.
        let proposer_shuffling_decision_block = proto_block
            .current_epoch_shuffling_id
            .shuffling_decision_block;

        let (signature_is_valid, opt_snapshot) = if builder_index == BUILDER_INDEX_SELF_BUILD {
            // Fast path: self-built envelopes can be verified without loading the state.
            let mut opt_snapshot = None;
            let proposer = beacon_proposer_cache::with_proposer_cache(
                ctx.beacon_proposer_cache,
                proposer_shuffling_decision_block,
                envelope_epoch,
                |proposers| proposers.get_slot::<T::EthSpec>(block_slot),
                || {
                    debug!(
                        %beacon_block_root,
                        "Proposer shuffling cache miss for envelope verification"
                    );
                    let snapshot = load_snapshot_from_state_root::<T>(
                        beacon_block_root,
                        proto_block.state_root,
                        ctx.store,
                    )?;
                    opt_snapshot = Some(Box::new(snapshot.clone()));
                    Ok::<_, EnvelopeError>((snapshot.state_root, snapshot.pre_state))
                },
                ctx.builder_onboarding_cache,
                ctx.spec,
            )?;
            let expected_proposer = proposer.index;
            let fork = proposer.fork;

            if block.message().proposer_index() != expected_proposer as u64 {
                return Err(EnvelopeError::IncorrectBlockProposer {
                    proposer_index: block.message().proposer_index(),
                    local_shuffling: expected_proposer as u64,
                });
            }

            let proposer_index = block.message().proposer_index();
            let is_valid = match signed_envelope.as_ref() {
                SignedExecutionPayloadEnvelope::Gloas(signed_envelope) => {
                    let pubkeys = HeadPubkeys::new(ctx.canonical_head, ctx.validator_pubkey_cache);
                    let pubkey = pubkeys
                        .get(proposer_index as usize)
                        .ok_or(EnvelopeError::UnknownValidator { proposer_index })?;
                    signed_envelope.verify_signature(
                        &pubkey,
                        &fork,
                        ctx.genesis_validators_root,
                        ctx.spec,
                    )
                }
                // [Modified in Izar] The envelope carries the XMSS signature of the proposer,
                // checked against the key that it registered, as the head state has it.
                SignedExecutionPayloadEnvelope::Izar(signed_envelope) => {
                    let head = ctx.canonical_head.cached_head();
                    let head_state = &head.snapshot.beacon_state;
                    if proposer_index as usize >= head_state.validators().len() {
                        return Err(EnvelopeError::UnknownValidator { proposer_index });
                    }
                    let pubkey = head_state.get_validator_xmss_pubkey(proposer_index as usize)?;
                    signed_envelope.verify_signature(
                        &pubkey,
                        &fork,
                        ctx.genesis_validators_root,
                        ctx.spec,
                    )
                }
            };
            (is_valid, opt_snapshot)
        } else {
            // TODO(gloas) if we implement a builder pubkey cache, we'll need to use it here.
            // External builder: must load the state to get the builder pubkey.
            let snapshot = load_snapshot_from_state_root::<T>(
                beacon_block_root,
                proto_block.state_root,
                ctx.store,
            )?;
            let is_valid = match signed_envelope.as_ref() {
                SignedExecutionPayloadEnvelope::Gloas(signed_envelope) => {
                    signed_envelope.verify_signature_with_state(&snapshot.pre_state, ctx.spec)?
                }
                // [Modified in Izar] The XMSS signature of the builder, checked against the key
                // that it registered. A builder that did not register has the zero key.
                SignedExecutionPayloadEnvelope::Izar(signed_envelope) => {
                    match execution_payload_envelope_xmss_signature_set(
                        &snapshot.pre_state,
                        signed_envelope,
                        ctx.spec,
                    ) {
                        Ok(signature_set) => signature_set.verify(),
                        Err(SignatureSetError::BeaconStateError(e)) => return Err(e.into()),
                        Err(_) => false,
                    }
                }
            };
            (is_valid, Some(Box::new(snapshot)))
        };

        if !signature_is_valid {
            return Err(EnvelopeError::BadSignature);
        }

        // Check after the signature, so that invalid envelopes cannot force a state load.
        let snapshot = match opt_snapshot {
            Some(snapshot) => snapshot,
            None => Box::new(load_snapshot_from_state_root::<T>(
                beacon_block_root,
                proto_block.state_root,
                ctx.store,
            )?),
        };
        verify_payload_withdrawals(envelope, &snapshot)?;
        let opt_snapshot = Some(snapshot);

        let gossip_verified_envelope = Self {
            signed_envelope,
            block,
            snapshot: opt_snapshot,
        };

        // Mark the envelope as seen regardless of its source, so that gossip deduplicates
        // against envelopes we already hold, whichever path they arrived through.
        // The operation is atomic, so if a concurrent verification marked the same
        // `(block_root, builder_index)` pair first, this envelope is considered a duplicate.
        let envelope_already_seen = !ctx
            .observed_payload_envelopes
            .observe_envelope(&gossip_verified_envelope);

        if envelope_already_seen && ctx.source == EnvelopeSource::Gossip {
            return Err(EnvelopeError::EnvelopeAlreadySeen {
                block_root: beacon_block_root,
                builder_index,
            });
        }

        if !envelope_already_seen {
            let payload = gossip_verified_envelope.signed_envelope.payload();
            ctx.observed_execution_payloads
                .insert(payload.block_hash, payload.gas_limit);

            // Emit the SSE event once for the first observation from any source.
            if let Some(event_handler) = ctx.event_handler.as_ref()
                && event_handler.has_execution_payload_gossip_subscribers()
            {
                event_handler.register(EventKind::ExecutionPayloadGossip(
                    SseExecutionPayloadGossip {
                        slot: block_slot,
                        builder_index,
                        block_hash: payload.block_hash,
                        block_root: beacon_block_root,
                    },
                ));
            }
        }

        Ok(gossip_verified_envelope)
    }

    pub fn envelope_cloned(&self) -> Arc<SignedExecutionPayloadEnvelope<T::EthSpec>> {
        self.signed_envelope.clone()
    }
}

impl<T: BeaconChainTypes> BeaconChain<T> {
    /// Build a `GossipVerificationContext` from this `BeaconChain` for `GossipVerifiedEnvelope`.
    pub fn payload_envelope_gossip_verification_context(
        &self,
        source: EnvelopeSource,
    ) -> GossipVerificationContext<'_, T> {
        GossipVerificationContext {
            source,
            canonical_head: &self.canonical_head,
            store: &self.store,
            spec: &self.spec,
            slot_clock: &self.slot_clock,
            beacon_proposer_cache: &self.beacon_proposer_cache,
            validator_pubkey_cache: &self.validator_pubkey_cache,
            builder_onboarding_cache: self.builder_onboarding_cache.as_deref(),
            observed_payload_envelopes: &self.observed_payload_envelopes,
            genesis_validators_root: self.genesis_validators_root,
            genesis_time: self.genesis_time,
            event_handler: &self.event_handler,
            observed_execution_payloads: &self.observed_execution_payloads,
        }
    }

    /// Returns `Ok(GossipVerifiedEnvelope)` if the supplied `envelope` should be forwarded onto the
    /// gossip network. The envelope is not imported into the chain, it is just partially verified.
    ///
    /// `source` is the path the envelope arrived through. An envelope for an already seen
    /// `(block_root, builder_index)` pair errors with `EnvelopeError::EnvelopeAlreadySeen`
    /// only on the gossip path.
    ///
    /// The returned `GossipVerifiedEnvelope` should be provided to `Self::process_execution_payload_envelope` immediately
    /// after it is returned, unless some other circumstance decides it should not be imported at
    /// all.
    ///
    /// ## Errors
    ///
    /// Returns an `Err` if the given envelope was invalid, or an error was encountered during verification.
    pub async fn verify_envelope_for_gossip(
        self: &Arc<Self>,
        envelope: Arc<SignedExecutionPayloadEnvelope<T::EthSpec>>,
        source: EnvelopeSource,
    ) -> Result<GossipVerifiedEnvelope<T>, EnvelopeError> {
        let chain = self.clone();
        self.task_executor
            .clone()
            .spawn_blocking_handle(
                move || {
                    let slot = envelope.slot();
                    let beacon_block_root = envelope.beacon_block_root();

                    let ctx = chain.payload_envelope_gossip_verification_context(source);
                    match GossipVerifiedEnvelope::new(envelope, &ctx) {
                        Ok(verified) => {
                            debug!(
                                %slot,
                                ?beacon_block_root,
                                "Successfully verified gossip envelope"
                            );

                            Ok(verified)
                        }
                        Err(e) => {
                            debug!(
                                error = e.to_string(),
                                ?beacon_block_root,
                                %slot,
                                "Rejected gossip envelope"
                            );

                            Err(e)
                        }
                    }
                },
                "gossip_envelope_verification_handle",
            )
            .ok_or(BeaconChainError::RuntimeShutdown)?
            .await
            .map_err(BeaconChainError::TokioJoin)?
    }
}

#[cfg(test)]
mod tests {
    use std::marker::PhantomData;

    use bls::{PublicKeyBytes, Signature, SignatureBytes};
    use ssz_types::ProgressiveVariableList;
    use types::{
        Address, BeaconBlock, BeaconBlockBodyGloas, BeaconBlockGloas, BuilderDepositRequest,
        BuilderExitRequest, ConsolidationRequest, Eth1Data, EthSpec, ExecutionBlockHash,
        ExecutionPayloadBid, ExecutionPayloadEnvelopeGloas, ExecutionPayloadGloas,
        ExecutionRequestsGloas, Graffiti, Hash256, SignedBeaconBlock, SignedExecutionPayloadBid,
        Slot, Spec, SyncAggregate, Withdrawal, WithdrawalRequest,
    };

    use super::verify_envelope_consistency;
    use crate::payload_envelope_verification::EnvelopeError;
    use tree_hash::TreeHash;

    type E = Spec;

    fn make_envelope(
        slot: Slot,
        builder_index: u64,
        block_hash: ExecutionBlockHash,
    ) -> ExecutionPayloadEnvelopeGloas<E> {
        ExecutionPayloadEnvelopeGloas {
            payload: ExecutionPayloadGloas {
                block_hash,
                slot_number: slot,
                ..ExecutionPayloadGloas::default()
            },
            execution_requests: ExecutionRequestsGloas::default(),
            builder_index,
            beacon_block_root: Hash256::ZERO,
            parent_beacon_block_root: Hash256::ZERO,
        }
    }

    fn make_block(slot: Slot) -> SignedBeaconBlock<E> {
        let block = BeaconBlock::Gloas(BeaconBlockGloas {
            slot,
            proposer_index: 0,
            parent_root: Hash256::ZERO,
            state_root: Hash256::ZERO,
            body: BeaconBlockBodyGloas {
                randao_reveal: Signature::empty(),
                eth1_data: Eth1Data {
                    deposit_root: Hash256::ZERO,
                    block_hash: Hash256::ZERO,
                    deposit_count: 0,
                },
                graffiti: Graffiti::default(),
                proposer_slashings: ProgressiveVariableList::empty(),
                attester_slashings: ProgressiveVariableList::empty(),
                attestations: ProgressiveVariableList::empty(),
                deposits: ProgressiveVariableList::empty(),
                voluntary_exits: ProgressiveVariableList::empty(),
                sync_aggregate: SyncAggregate::empty(),
                bls_to_execution_changes: ProgressiveVariableList::empty(),
                parent_execution_requests: ExecutionRequestsGloas::default(),
                signed_execution_payload_bid: SignedExecutionPayloadBid::empty(),
                payload_attestations: ProgressiveVariableList::empty(),
                _phantom: PhantomData,
            },
        });
        SignedBeaconBlock::from_block(block, Signature::empty()).unwrap()
    }

    fn make_bid(builder_index: u64, block_hash: ExecutionBlockHash) -> ExecutionPayloadBid<E> {
        ExecutionPayloadBid {
            builder_index,
            block_hash,
            // Commit to the (default) execution requests carried by `make_envelope`.
            execution_requests_root: ExecutionRequestsGloas::<E>::default().tree_hash_root(),
            ..ExecutionPayloadBid::default()
        }
    }

    #[test]
    fn test_valid_envelope() {
        let slot = Slot::new(10);
        let builder_index = 5;
        let block_hash = ExecutionBlockHash::repeat_byte(0xaa);

        let envelope = make_envelope(slot, builder_index, block_hash);
        let block = make_block(slot);
        let bid = make_bid(builder_index, block_hash);

        assert!(
            verify_envelope_consistency::<E>((&envelope).into(), &block, &bid, Slot::new(0))
                .is_ok()
        );
    }

    #[test]
    fn test_prior_to_finalization() {
        let slot = Slot::new(5);
        let builder_index = 1;
        let block_hash = ExecutionBlockHash::repeat_byte(0xbb);

        let envelope = make_envelope(slot, builder_index, block_hash);
        let block = make_block(slot);
        let bid = make_bid(builder_index, block_hash);
        let latest_finalized_slot = Slot::new(10);

        let result = verify_envelope_consistency::<E>(
            (&envelope).into(),
            &block,
            &bid,
            latest_finalized_slot,
        );
        assert!(matches!(
            result,
            Err(EnvelopeError::PriorToFinalization { .. })
        ));
    }

    #[test]
    fn test_slot_mismatch() {
        let builder_index = 1;
        let block_hash = ExecutionBlockHash::repeat_byte(0xcc);

        let envelope = make_envelope(Slot::new(10), builder_index, block_hash);
        let block = make_block(Slot::new(20));
        let bid = make_bid(builder_index, block_hash);

        let result =
            verify_envelope_consistency::<E>((&envelope).into(), &block, &bid, Slot::new(0));
        assert!(matches!(result, Err(EnvelopeError::SlotMismatch { .. })));
    }

    #[test]
    fn test_builder_index_mismatch() {
        let slot = Slot::new(10);
        let block_hash = ExecutionBlockHash::repeat_byte(0xdd);

        let envelope = make_envelope(slot, 1, block_hash);
        let block = make_block(slot);
        let bid = make_bid(2, block_hash);

        let result =
            verify_envelope_consistency::<E>((&envelope).into(), &block, &bid, Slot::new(0));
        assert!(matches!(
            result,
            Err(EnvelopeError::BuilderIndexMismatch { .. })
        ));
    }

    #[test]
    fn test_parent_beacon_block_root_mismatch() {
        let slot = Slot::new(10);
        let builder_index = 1;
        let block_hash = ExecutionBlockHash::repeat_byte(0xab);

        let mut envelope = make_envelope(slot, builder_index, block_hash);
        // The block's parent root is `Hash256::ZERO`; claim a different parent beacon
        // block root in the envelope.
        envelope.parent_beacon_block_root = Hash256::repeat_byte(0x11);
        let block = make_block(slot);
        let bid = make_bid(builder_index, block_hash);

        let result =
            verify_envelope_consistency::<E>((&envelope).into(), &block, &bid, Slot::new(0));
        assert!(matches!(
            result,
            Err(EnvelopeError::ParentBeaconBlockRootMismatch { .. })
        ));
    }

    #[test]
    fn test_block_hash_mismatch() {
        let slot = Slot::new(10);
        let builder_index = 1;

        let envelope = make_envelope(slot, builder_index, ExecutionBlockHash::repeat_byte(0xee));
        let block = make_block(slot);
        let bid = make_bid(builder_index, ExecutionBlockHash::repeat_byte(0xff));

        let result =
            verify_envelope_consistency::<E>((&envelope).into(), &block, &bid, Slot::new(0));
        assert!(matches!(
            result,
            Err(EnvelopeError::BlockHashMismatch { .. })
        ));
    }

    #[test]
    fn test_payload_withdrawals_over_limit() {
        let slot = Slot::new(10);
        let builder_index = 1;
        let block_hash = ExecutionBlockHash::repeat_byte(0xaa);

        let mut envelope = make_envelope(slot, builder_index, block_hash);
        let block = make_block(slot);
        let bid = make_bid(builder_index, block_hash);

        let withdrawal = Withdrawal {
            index: 0,
            validator_index: 0,
            address: Address::ZERO,
            amount: 0,
        };
        let max = E::max_withdrawals_per_payload();
        envelope.payload.withdrawals =
            ProgressiveVariableList::new(vec![withdrawal.clone(); max]).unwrap();
        assert!(
            verify_envelope_consistency::<E>((&envelope).into(), &block, &bid, Slot::new(0))
                .is_ok()
        );

        assert!(
            ProgressiveVariableList::<Withdrawal, <E as EthSpec>::MaxWithdrawalsPerPayload>::new(
                vec![withdrawal; max + 1]
            )
            .is_err()
        );
    }

    fn assert_requests_list_bound(
        kind: &'static str,
        max: usize,
        set_len: impl Fn(&mut ExecutionRequestsGloas<E>, usize) -> Result<(), ssz_types::Error>,
    ) {
        let slot = Slot::new(10);
        let builder_index = 1;
        let block_hash = ExecutionBlockHash::repeat_byte(0xaa);

        let mut envelope = make_envelope(slot, builder_index, block_hash);
        let block = make_block(slot);

        set_len(&mut envelope.execution_requests, max).unwrap();
        let bid = ExecutionPayloadBid {
            builder_index,
            block_hash,
            execution_requests_root: envelope.execution_requests.tree_hash_root(),
            ..ExecutionPayloadBid::default()
        };
        assert!(
            verify_envelope_consistency::<E>((&envelope).into(), &block, &bid, Slot::new(0))
                .is_ok(),
            "{kind} at max should be accepted"
        );

        assert!(
            set_len(&mut envelope.execution_requests, max + 1).is_err(),
            "{kind} over max should be rejected during construction"
        );
    }

    #[test]
    fn test_execution_requests_over_limit() {
        assert_requests_list_bound(
            "withdrawal_requests",
            E::max_withdrawal_requests_per_payload(),
            |requests, len| {
                let withdrawal_request = WithdrawalRequest {
                    source_address: Address::ZERO,
                    validator_pubkey: PublicKeyBytes::empty(),
                    amount: 0,
                };
                requests.withdrawals = ProgressiveVariableList::new(vec![withdrawal_request; len])?;
                Ok(())
            },
        );

        assert_requests_list_bound(
            "consolidation_requests",
            E::max_consolidation_requests_per_payload(),
            |requests, len| {
                let consolidation_request = ConsolidationRequest {
                    source_address: Address::ZERO,
                    source_pubkey: PublicKeyBytes::empty(),
                    target_pubkey: PublicKeyBytes::empty(),
                };
                requests.consolidations =
                    ProgressiveVariableList::new(vec![consolidation_request; len])?;
                Ok(())
            },
        );

        assert_requests_list_bound(
            "builder_deposit_requests",
            E::max_builder_deposit_requests_per_payload(),
            |requests, len| {
                let builder_deposit_request = BuilderDepositRequest {
                    pubkey: PublicKeyBytes::empty(),
                    withdrawal_credentials: Hash256::ZERO,
                    amount: 0,
                    signature: SignatureBytes::empty(),
                };
                requests.builder_deposits =
                    ProgressiveVariableList::new(vec![builder_deposit_request; len])?;
                Ok(())
            },
        );

        assert_requests_list_bound(
            "builder_exit_requests",
            E::max_builder_exit_requests_per_payload(),
            |requests, len| {
                let builder_exit_request = BuilderExitRequest {
                    source_address: Address::ZERO,
                    pubkey: PublicKeyBytes::empty(),
                };
                requests.builder_exits =
                    ProgressiveVariableList::new(vec![builder_exit_request; len])?;
                Ok(())
            },
        );
    }
}
