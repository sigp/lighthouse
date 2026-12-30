use std::sync::Arc;

use crate::{
    BeaconChain, BeaconChainTypes, BeaconStore, CachedHead, CanonicalHead,
    canonical_head::ForkChoiceReadGuard,
    observed_execution_payloads::ObservedExecutionPayloads,
    payload_bid_verification::{
        PayloadBidError,
        payload_bid_cache::{BidParent, GossipVerifiedPayloadBidCache},
    },
    proposer_preferences_verification::proposer_preference_cache::GossipVerifiedProposerPreferenceCache,
};
use educe::Educe;
use eth2::types::{EventKind, ForkVersionedResponse};
use proto_array::{Block as ProtoBlock, PayloadBlockHash};
use slot_clock::SlotClock;
use state_processing::per_epoch_processing::builder_projection::project_builder_to_next_epoch;
use state_processing::signature_sets::{
    execution_payload_bid_signature_set, get_builder_pubkey_from_state,
};
use tracing::debug;
use types::{
    BeaconState, Builder, ChainSpec, Epoch, EthSpec, ExecutionPayloadBid, ExecutionRequestsGloas,
    SignedExecutionPayloadBid, SignedProposerPreferences, Slot,
    consts::gloas::PAYLOAD_BUILDER_VERSION,
};

pub(crate) fn verify_bid_slot(bid_slot: Slot, current_slot: Slot) -> Result<(), PayloadBidError> {
    if bid_slot == current_slot || bid_slot == current_slot.saturating_add(1u64) {
        Ok(())
    } else {
        Err(PayloadBidError::InvalidBidSlot { bid_slot })
    }
}

fn verify_bid_slot_range<S: SlotClock>(
    slot_clock: &S,
    bid_slot: Slot,
    spec: &ChainSpec,
) -> Result<(), PayloadBidError> {
    let current_time = slot_clock
        .now_duration()
        .ok_or(PayloadBidError::UnableToReadSlot)?;
    let earliest_permissible_time = slot_clock
        .start_of(bid_slot.saturating_sub(1u64))
        .ok_or(PayloadBidError::UnableToReadSlot)?
        .saturating_sub(spec.maximum_gossip_clock_disparity());
    let latest_permissible_time = slot_clock
        .start_of(bid_slot.saturating_add(1u64))
        .ok_or(PayloadBidError::UnableToReadSlot)?
        .saturating_add(spec.maximum_gossip_clock_disparity());

    if current_time < earliest_permissible_time || current_time > latest_permissible_time {
        return Err(PayloadBidError::InvalidBidSlot { bid_slot });
    }

    Ok(())
}

/// Spec: the bid is received after the payload attestation deadline of the previous slot.
fn verify_bid_after_payload_attestation_due<S: SlotClock>(
    slot_clock: &S,
    bid_slot: Slot,
    spec: &ChainSpec,
) -> Result<(), PayloadBidError> {
    let current_time = slot_clock
        .now_duration()
        .ok_or(PayloadBidError::UnableToReadSlot)?;
    let payload_attestation_due_time = slot_clock
        .start_of(bid_slot.saturating_sub(1u64))
        .ok_or(PayloadBidError::UnableToReadSlot)?
        .saturating_add(spec.get_payload_attestation_due());

    if current_time < payload_attestation_due_time {
        return Err(PayloadBidError::BeforePayloadAttestationDue { bid_slot });
    }

    Ok(())
}

fn verify_bid_payment_and_blobs<E: EthSpec>(
    bid: &ExecutionPayloadBid<E>,
    spec: &ChainSpec,
) -> Result<(), PayloadBidError> {
    // Execution payments are used by off protocol builders. In protocol bids
    // should always have this value set to zero.
    if bid.execution_payment != 0 {
        return Err(PayloadBidError::ExecutionPaymentNonZero {
            execution_payment: bid.execution_payment,
        });
    }

    verify_bid_block_hash_not_parent(bid)?;

    verify_bid_blobs(bid, spec)
}

/// Reject a bid whose `block_hash` equals its `parent_block_hash`.
///
/// `process_execution_payload_bid` enforces this in `per_block_processing`, so every bid intake —
/// gossip *and* direct (builder-API) — must front-run it: a bid that fails only at block
/// processing has already won selection and costs the proposer the slot.
pub(crate) fn verify_bid_block_hash_not_parent<E: EthSpec>(
    bid: &ExecutionPayloadBid<E>,
) -> Result<(), PayloadBidError> {
    if bid.block_hash == bid.parent_block_hash {
        return Err(PayloadBidError::BlockHashEqualsParentBlockHash {
            slot: bid.slot,
            block_hash: bid.block_hash,
        });
    }
    Ok(())
}

fn verify_bid_blobs<E: EthSpec>(
    bid: &ExecutionPayloadBid<E>,
    spec: &ChainSpec,
) -> Result<(), PayloadBidError> {
    let max_blobs_per_block =
        spec.max_blobs_per_block(bid.slot.epoch(E::slots_per_epoch())) as usize;

    if bid.blob_kzg_commitments.len() > max_blobs_per_block {
        return Err(PayloadBidError::InvalidBlobKzgCommitments {
            max_blobs_per_block,
            blob_kzg_commitments_len: bid.blob_kzg_commitments.len(),
        });
    }

    Ok(())
}

/// Verify that a direct (builder-API) bid is consistent with the current chain state
/// and proposer preferences: the direct path's bundle of the shared bid checks.
///
/// The individual checks are shared with gossip, but this bundle's only caller is
/// [`verify_direct_bid`](crate::payload_bid_verification::direct_verified_bid::verify_direct_bid):
/// the gossip verifier applies the same helpers (`verify_bid_blobs`,
/// `verify_bid_block_hash_not_parent`, `verify_bid_state_conditions`) piecewise, in gossip-spec
/// order, interleaved with gossip-only work (cache checks, the preferences lookup, fork-choice
/// rules). A check that must cover both intakes belongs in one of those shared helpers — adding
/// it only here leaves gossip uncovered. The slot check is the exception: gossip uses
/// `verify_bid_slot_range`, which adds the spec's `MAXIMUM_GOSSIP_CLOCK_DISPARITY` allowance.
pub(crate) fn verify_direct_bid_consistency<E: EthSpec>(
    bid: &ExecutionPayloadBid<E>,
    current_slot: Slot,
    proposer_preferences: &SignedProposerPreferences,
    head_state: &BeaconState<E>,
    spec: &ChainSpec,
) -> Result<(), PayloadBidError> {
    verify_bid_slot(bid.slot, current_slot)?;

    if bid.fee_recipient != proposer_preferences.message.fee_recipient {
        return Err(PayloadBidError::InvalidFeeRecipient);
    }

    // Mirrors the consensus assert in `process_execution_payload_bid`. The gossip path applies
    // this earlier (via `verify_bid_payment_and_blobs`); repeating it here keeps the direct path
    // covered without depending on the gossip caller's composition.
    verify_bid_block_hash_not_parent(bid)?;

    verify_bid_blobs(bid, spec)?;

    verify_bid_state_conditions(bid, head_state, spec)
}

/// Verify the bid conditions that depend on the beacon `state`: the builder is a payload builder,
/// is active, and can cover the bid. These are exactly the state-dependent checks
/// `process_execution_payload_bid` re-applies in `per_block_processing`, and the only bid conditions
/// that can go stale between gossip verification and block production (e.g. the builder's balance
/// dropping). Re-running them against the production state lets bid selection drop a gossip bid that
/// has since become invalid, rather than committing to it and failing the whole block.
pub(crate) fn verify_bid_state_conditions<E: EthSpec>(
    bid: &ExecutionPayloadBid<E>,
    head_state: &BeaconState<E>,
    spec: &ChainSpec,
) -> Result<(), PayloadBidError> {
    verify_builder_eligibility(bid.builder_index, head_state, spec)?;
    verify_builder_can_cover_bid(bid, head_state, spec)
}

/// Verify that the bid's builder is a payload builder and is active in `head_state`.
pub(crate) fn verify_builder_eligibility<E: EthSpec>(
    builder_index: u64,
    head_state: &BeaconState<E>,
    spec: &ChainSpec,
) -> Result<(), PayloadBidError> {
    let builder_version = head_state
        .get_builder(builder_index)
        .map_err(|_| PayloadBidError::InvalidBuilder { builder_index })?
        .version;

    if builder_version != PAYLOAD_BUILDER_VERSION {
        return Err(PayloadBidError::InvalidBuilderVersion {
            builder_index,
            version: builder_version,
        });
    }

    let is_active_builder = head_state
        .is_active_builder(builder_index, spec)
        .map_err(|_| PayloadBidError::InvalidBuilder { builder_index })?;
    if !is_active_builder {
        return Err(PayloadBidError::InvalidBuilder { builder_index });
    }

    Ok(())
}

/// Verify that the bid's builder can cover the bid value in `head_state`.
pub(crate) fn verify_builder_can_cover_bid<E: EthSpec>(
    bid: &ExecutionPayloadBid<E>,
    head_state: &BeaconState<E>,
    spec: &ChainSpec,
) -> Result<(), PayloadBidError> {
    let builder_index = bid.builder_index;
    if !head_state.can_builder_cover_bid(builder_index, bid.value, spec)? {
        return Err(PayloadBidError::BuilderCantCoverBid {
            builder_index,
            builder_bid: bid.value,
        });
    }

    Ok(())
}

fn verify_gossip_bid_limit<T: BeaconChainTypes>(
    bid: &ExecutionPayloadBid<T::EthSpec>,
    bid_limit: u64,
    ctx: &GossipVerificationContext<'_, T>,
) -> Result<(), PayloadBidError> {
    let builder_index = bid.builder_index;
    if ctx.gossip_verified_payload_bid_cache.builder_bid_count(
        &bid.slot,
        BidParent::from_bid(bid),
        builder_index,
    ) >= bid_limit
    {
        return Err(PayloadBidError::BuilderBidLimitReached {
            builder_index,
            slot: bid.slot,
            limit: bid_limit,
        });
    }
    Ok(())
}

fn verify_gossip_builder_balances<T: BeaconChainTypes>(
    bid: &ExecutionPayloadBid<T::EthSpec>,
    state: &BeaconState<T::EthSpec>,
    ctx: &GossipVerificationContext<'_, T>,
) -> Result<(), PayloadBidError> {
    let bid_limit = state.get_builder_bid_limit(bid.builder_index)?;
    verify_gossip_bid_limit(bid, bid_limit, ctx)?;
    verify_builder_can_cover_bid(bid, state, ctx.spec)
}

fn verify_gossip_builder_in_state<T: BeaconChainTypes>(
    bid: &ExecutionPayloadBid<T::EthSpec>,
    state: &BeaconState<T::EthSpec>,
    ctx: &GossipVerificationContext<'_, T>,
) -> Result<(), PayloadBidError> {
    verify_builder_eligibility(bid.builder_index, state, ctx.spec)?;
    verify_gossip_builder_balances(bid, state, ctx)
}

/// Returns `Ok(false)` if the projection is unavailable, so the caller can try another state.
fn verify_projected_gossip_builder<T: BeaconChainTypes>(
    bid: &ExecutionPayloadBid<T::EthSpec>,
    state: &BeaconState<T::EthSpec>,
    ctx: &GossipVerificationContext<'_, T>,
) -> Result<bool, PayloadBidError> {
    let builder_index = bid.builder_index;
    let projection = match project_builder_to_next_epoch(state, builder_index, ctx.spec) {
        Ok(projection) => projection,
        Err(e) => {
            debug!(
                ?e,
                builder_index,
                slot = %bid.slot,
                "Unable to project builder state for payload bid"
            );
            return Ok(false);
        }
    };

    let builder = state
        .get_builder(builder_index)
        .map_err(|_| PayloadBidError::InvalidBuilder { builder_index })?;
    if !(builder.deposit_epoch < projection.finalized_epoch
        && builder.withdrawable_epoch == ctx.spec.far_future_epoch)
    {
        return Err(PayloadBidError::InvalidBuilder { builder_index });
    }
    let bid_limit = state
        .get_builder_bid_limit_with_pending_balance(builder_index, projection.pending_balance)?;
    verify_gossip_bid_limit(bid, bid_limit, ctx)?;
    if !state.can_builder_cover_bid_with_pending_balance(
        builder_index,
        bid.value,
        projection.pending_balance,
        ctx.spec,
    )? {
        return Err(PayloadBidError::BuilderCantCoverBid {
            builder_index,
            builder_bid: bid.value,
        });
    }
    Ok(true)
}

/// Verify the builder's eligibility, bid limit and balance.
///
/// The gossip spec applies these checks after advancing the state to `bid.slot`. Builder activity
/// and pending payments can change during epoch transitions.
fn verify_gossip_builder<T: BeaconChainTypes>(
    bid: &ExecutionPayloadBid<T::EthSpec>,
    head_state: &BeaconState<T::EthSpec>,
    cached_head: &CachedHead<T::EthSpec>,
    ctx: &GossipVerificationContext<'_, T>,
) -> Result<(), PayloadBidError> {
    let builder_index = bid.builder_index;
    let bid_epoch = bid.slot.epoch(T::EthSpec::slots_per_epoch());
    if bid_epoch <= head_state.current_epoch() {
        return verify_gossip_builder_in_state(bid, head_state, ctx);
    }

    let builder = head_state
        .get_builder(builder_index)
        .map_err(|_| PayloadBidError::InvalidBuilder { builder_index })?;
    if builder.version != PAYLOAD_BUILDER_VERSION {
        return Err(PayloadBidError::InvalidBuilderVersion {
            builder_index,
            version: builder.version,
        });
    }

    if head_state.next_epoch()? == bid_epoch
        && verify_projected_gossip_builder(bid, head_state, ctx)?
    {
        return Ok(());
    }

    if let Some((_, advanced_state)) = ctx
        .store
        .get_advanced_hot_state_from_cache(cached_head.head_block_root(), bid.slot)
    {
        if advanced_state.current_epoch() == bid_epoch {
            return verify_gossip_builder_in_state(bid, &advanced_state, ctx);
        }
        if advanced_state.current_epoch() > head_state.current_epoch()
            && advanced_state.next_epoch()? == bid_epoch
            && verify_projected_gossip_builder(bid, &advanced_state, ctx)?
        {
            return Ok(());
        }
    }

    if !head_state
        .is_active_builder(builder_index, ctx.spec)
        .map_err(|_| PayloadBidError::InvalidBuilder { builder_index })?
    {
        // The finalized epoch is at most `bid_epoch - 2`. An exited builder cannot become active
        // again.
        let max_finalized_epoch = Epoch::new(bid_epoch.as_u64().saturating_sub(2));
        if builder.withdrawable_epoch != ctx.spec.far_future_epoch
            || builder.deposit_epoch >= max_finalized_epoch
        {
            return Err(PayloadBidError::InvalidBuilder { builder_index });
        }
        // The builder may have become active at an epoch transition, so ignore the bid without
        // penalizing the peer.
        return Err(PayloadBidError::BuilderStateUnavailable { builder_index });
    }

    verify_gossip_builder_balances(bid, head_state, ctx)
}

/// Returns `true` if the bid builds on the parent's full payload and that payload carries an exit
/// request for the bid's builder.
pub(crate) fn parent_payload_exits_builder<T: BeaconChainTypes>(
    bid: &ExecutionPayloadBid<T::EthSpec>,
    parent_block: &ProtoBlock,
    head_state: &BeaconState<T::EthSpec>,
    store: &BeaconStore<T>,
) -> Result<bool, PayloadBidError> {
    if parent_block.execution_payload_block_hash != Some(bid.parent_block_hash) {
        return Ok(false);
    }

    let builder = head_state.get_builder(bid.builder_index)?;
    // Only the execution requests are needed, and the summary survives payload body pruning.
    let parent_summary = store
        .get_payload_envelope_summary(&bid.parent_block_root)
        .map_err(|e| {
            PayloadBidError::InternalError(format!("failed to load parent payload summary: {e:?}"))
        })?
        .ok_or(PayloadBidError::ParentExecutionPayloadUnknown {
            parent_block_hash: bid.parent_block_hash,
        })?;

    Ok(builder_exit_requested(
        builder,
        &parent_summary.execution_requests,
    ))
}

pub(crate) fn builder_exit_requested<E: EthSpec>(
    builder: &Builder,
    execution_requests: &ExecutionRequestsGloas<E>,
) -> bool {
    execution_requests.builder_exits.iter().any(|request| {
        request.pubkey == builder.pubkey && request.source_address == builder.execution_address
    })
}

/// Checks if `bid` is compatible with the head branch
pub(crate) fn is_bid_compatible_with_head<T: BeaconChainTypes>(
    cached_head: &CachedHead<T::EthSpec>,
    fork_choice_read: &ForkChoiceReadGuard<'_, T>,
    bid: &ExecutionPayloadBid<T::EthSpec>,
    spec: &ChainSpec,
) -> Result<bool, PayloadBidError> {
    let head_block_root = cached_head.head_block_root();

    let head_block = fork_choice_read
        .get_block(&head_block_root)
        .ok_or_else(|| {
            PayloadBidError::InternalError(format!(
                "head block {head_block_root:?} not found in fork choice"
            ))
        })?;

    // TODO(post-gloas) this can be removed after the gloas fork
    let head_is_pre_gloas = !spec
        .fork_name_at_slot::<T::EthSpec>(head_block.slot)
        .gloas_enabled();

    let builds_on_parent_block = Some(bid.parent_block_root) == head_block.parent_root;
    let builds_on_parent_payload = if head_is_pre_gloas {
        head_block
            .parent_root
            .and_then(|parent_root| fork_choice_read.get_block(&parent_root))
            .is_some_and(|parent| {
                parent.block_hash() == PayloadBlockHash::Hash(bid.parent_block_hash)
            })
    } else {
        head_block.execution_payload_parent_hash == Some(bid.parent_block_hash)
    };

    if builds_on_parent_block && builds_on_parent_payload {
        // A proposer only builds on the head's parent to re-org the head.
        if head_block.slot.saturating_add(1u64) != bid.slot {
            return Ok(false);
        }
        let proto_array = fork_choice_read.proto_array().core_proto_array();
        let Some(head_node) = proto_array
            .indices
            .get(&head_block_root)
            .and_then(|index| proto_array.nodes.get(*index))
        else {
            return Ok(false);
        };
        let Ok(proposer_index) = head_node.proposer_index() else {
            return Ok(true);
        };
        let head_late = !head_node
            .block_timeliness_attestation_threshold()
            .unwrap_or(true);
        let proposer_equivocation = proto_array
            .nodes
            .iter()
            .filter(|node| {
                node.slot() == head_block.slot && node.proposer_index() == Ok(proposer_index)
            })
            .nth(1)
            .is_some();
        return Ok(head_late || proposer_equivocation);
    }

    if bid.parent_block_root != head_block.root {
        return Ok(false);
    }

    let builds_on_head_payload =
        head_block.block_hash() == PayloadBlockHash::Hash(bid.parent_block_hash);

    if head_is_pre_gloas {
        return Ok(builds_on_head_payload);
    }

    if fork_choice_read
        .should_build_on_full(
            &head_block_root,
            cached_head.head_payload_status(),
            bid.slot,
        )
        .map_err(|e| {
            PayloadBidError::InternalError(format!("should_build_on_full failed: {e:?}"))
        })?
    {
        return Ok(builds_on_head_payload);
    }

    Ok(builds_on_parent_payload)
}

pub struct GossipVerificationContext<'a, T: BeaconChainTypes> {
    pub canonical_head: &'a CanonicalHead<T>,
    pub observed_execution_payloads: &'a ObservedExecutionPayloads,
    pub gossip_verified_payload_bid_cache: &'a GossipVerifiedPayloadBidCache<T::EthSpec>,
    pub gossip_verified_proposer_preferences_cache: &'a GossipVerifiedProposerPreferenceCache,
    pub slot_clock: &'a T::SlotClock,
    pub spec: &'a ChainSpec,
    pub store: &'a BeaconStore<T>,
}

/// A wrapper around a `SignedExecutionPayloadBid` that indicates it has been approved for re-gossiping on
/// the p2p network.
#[derive(Educe)]
#[educe(Debug(bound = "E: EthSpec"), Clone(bound = "E: EthSpec"))]
pub struct GossipVerifiedPayloadBid<E: EthSpec> {
    pub signed_bid: Arc<SignedExecutionPayloadBid<E>>,
}

impl<E: EthSpec> GossipVerifiedPayloadBid<E> {
    pub fn new<T>(
        signed_bid: Arc<SignedExecutionPayloadBid<T::EthSpec>>,
        ctx: &GossipVerificationContext<'_, T>,
    ) -> Result<Self, PayloadBidError>
    where
        T: BeaconChainTypes<EthSpec = E>,
    {
        let bid_slot = signed_bid.message.slot;
        let bid_parent = BidParent::from_bid(&signed_bid.message);
        let bid_parent_block_root = signed_bid.message.parent_block_root;
        let bid_value = signed_bid.message.value;
        verify_bid_slot_range(ctx.slot_clock, bid_slot, ctx.spec)?;
        verify_bid_after_payload_attestation_due(ctx.slot_clock, bid_slot, ctx.spec)?;

        // TODO(gloas): Extract into `bid_value_over_threshold` on the bid cache and potentially
        // make this more sophisticated than just a <= check.
        if let Some(cached_bid) = ctx
            .gossip_verified_payload_bid_cache
            .get_highest_bid(bid_slot, bid_parent)
            && bid_value <= cached_bid.message.value
        {
            return Err(PayloadBidError::BidValueBelowCached {
                cached_value: cached_bid.message.value,
                incoming_value: bid_value,
            });
        }

        let cached_head = ctx.canonical_head.cached_head();

        // Check the descendant rule before the bid fields that follow it in the gossip spec. Delay
        // reporting an unknown parent until after those fields have been checked.
        let fork_choice = ctx.canonical_head.fork_choice_read_lock();
        let parent_block = fork_choice.get_block(&bid_parent_block_root);
        if let Some(parent_block) = parent_block.as_ref()
            && bid_slot <= parent_block.slot
        {
            return Err(PayloadBidError::BidNotDescendantOfParent {
                bid_slot,
                parent_slot: parent_block.slot,
            });
        }

        verify_bid_payment_and_blobs(&signed_bid.message, ctx.spec)?;

        let parent_block = parent_block.ok_or(PayloadBidError::ParentBlockRootUnknown {
            parent_block_root: bid_parent_block_root,
        })?;
        drop(fork_choice);

        let snapshot_state = &cached_head.snapshot.beacon_state;

        // At the Gloas fork boundary the head snapshot is still a pre-Gloas state, so we must
        // use the advanced state instead.
        // TODO(post-gloas) this can be removed after the gloas fork
        let advanced_state;
        let head_state = if ctx
            .spec
            .fork_name_at_slot::<T::EthSpec>(bid_slot)
            .gloas_enabled()
            && !snapshot_state.fork_name_unchecked().gloas_enabled()
        {
            let (_, state) = ctx
                .store
                .get_advanced_hot_state(
                    cached_head.head_block_root(),
                    bid_slot,
                    cached_head.head_state_root(),
                )
                .map_err(|e| {
                    PayloadBidError::InternalError(format!(
                        "failed to load advanced head state: {e:?}"
                    ))
                })?
                .ok_or_else(|| {
                    PayloadBidError::InternalError("advanced head state unavailable".to_string())
                })?;
            if !state.fork_name_unchecked().gloas_enabled() {
                return Err(PayloadBidError::InternalError(
                    "head state not yet advanced to Gloas".to_string(),
                ));
            }
            advanced_state = state;
            &advanced_state
        } else {
            snapshot_state
        };

        // Look up the preferences keyed by the dependent root that is canonical from our head's
        // perspective, so we don't pick up preferences cached for a competing branch's proposer.
        let proposal_epoch = bid_slot.epoch(T::EthSpec::slots_per_epoch());
        let dependent_root = head_state.proposer_shuffling_decision_root_at_epoch(
            proposal_epoch,
            cached_head.head_block_root(),
            ctx.spec,
        )?;

        let Some(proposer_preferences) = ctx
            .gossip_verified_proposer_preferences_cache
            .get_preferences(&bid_slot, dependent_root)
        else {
            return Err(PayloadBidError::NoProposerPreferences { slot: bid_slot });
        };

        if signed_bid.message.fee_recipient != proposer_preferences.message.fee_recipient {
            return Err(PayloadBidError::InvalidFeeRecipient);
        }

        let parent_gas_limit = ctx
            .observed_execution_payloads
            .get_gas_limit(signed_bid.message.parent_block_hash)
            .ok_or(PayloadBidError::ParentExecutionPayloadUnknown {
                parent_block_hash: signed_bid.message.parent_block_hash,
            })?;
        if !is_gas_limit_target_compatible(
            parent_gas_limit,
            signed_bid.message.gas_limit,
            proposer_preferences.message.target_gas_limit,
        )? {
            return Err(PayloadBidError::InvalidGasLimit);
        }

        let fork_choice = ctx.canonical_head.fork_choice_read_lock();

        // TODO(gloas) should we reprocess a dropped bid when the head changes to its parent?
        if !is_bid_compatible_with_head(&cached_head, &fork_choice, &signed_bid.message, ctx.spec)?
        {
            return Err(PayloadBidError::BidNotCompatibleWithHead {
                parent_block_root: bid_parent_block_root,
            });
        }

        drop(fork_choice);

        // [REJECT] `bid.prev_randao` is the correct RANDAO mix -- i.e. validate that
        // `bid.prev_randao == get_randao_mix(parent_state, get_current_epoch(parent_state))`
        let expected_randao = if bid_parent_block_root == cached_head.head_block_root() {
            cached_head.head_random()?
        } else {
            // Head compatibility also permits a bid on the head's parent.
            cached_head.parent_random()?
        };
        if signed_bid.message.prev_randao != expected_randao {
            return Err(PayloadBidError::InvalidPrevRandao { slot: bid_slot });
        }

        verify_gossip_builder(&signed_bid.message, head_state, &cached_head, ctx)?;

        if parent_payload_exits_builder::<T>(
            &signed_bid.message,
            &parent_block,
            head_state,
            ctx.store,
        )? {
            return Err(PayloadBidError::BuilderExitPending {
                builder_index: signed_bid.message.builder_index,
            });
        }

        execution_payload_bid_signature_set(
            head_state,
            |i| get_builder_pubkey_from_state(head_state, i),
            &signed_bid,
            ctx.spec,
        )
        .map_err(|_| PayloadBidError::BadSignature)?
        .ok_or(PayloadBidError::BadSignature)?
        .verify()
        .then_some(())
        .ok_or(PayloadBidError::BadSignature)?;

        let gossip_verified_bid = GossipVerifiedPayloadBid { signed_bid };

        ctx.gossip_verified_payload_bid_cache
            .observe_bid(gossip_verified_bid.clone());

        Ok(gossip_verified_bid)
    }
}

impl<T: BeaconChainTypes> BeaconChain<T> {
    /// Build a `GossipVerificationContext` from this `BeaconChain` for `GossipVerifiedPayloadBid`.
    pub fn payload_bid_gossip_verification_context(&self) -> GossipVerificationContext<'_, T> {
        GossipVerificationContext {
            canonical_head: &self.canonical_head,
            observed_execution_payloads: &self.observed_execution_payloads,
            gossip_verified_payload_bid_cache: &self.gossip_verified_payload_bid_cache,
            gossip_verified_proposer_preferences_cache: &self
                .gossip_verified_proposer_preferences_cache,
            slot_clock: &self.slot_clock,
            spec: &self.spec,
            store: &self.store,
        }
    }

    /// Returns `Ok(GossipVerifiedPayloadBid)` if the supplied `bid` should be forwarded onto the
    /// gossip network and cached.
    ///
    /// ## Errors
    ///
    /// Returns an `Err` if the given bid was invalid, or an error was encountered during verification.
    pub fn verify_payload_bid_for_gossip(
        &self,
        bid: Arc<SignedExecutionPayloadBid<T::EthSpec>>,
    ) -> Result<GossipVerifiedPayloadBid<T::EthSpec>, PayloadBidError> {
        let slot = bid.message.slot;
        let parent_block_root = bid.message.parent_block_root;
        let parent_block_hash = bid.message.parent_block_hash;

        let ctx = self.payload_bid_gossip_verification_context();
        match GossipVerifiedPayloadBid::new(bid, &ctx) {
            Ok(verified) => {
                debug!(
                    %slot,
                    %parent_block_hash,
                    %parent_block_root,
                    "Successfully verified gossip payload bid"
                );

                if let Some(event_handler) = self.event_handler.as_ref()
                    && event_handler.has_execution_payload_bid_subscribers()
                {
                    event_handler.register(EventKind::ExecutionPayloadBid(Box::new(
                        ForkVersionedResponse {
                            version: self.spec.fork_name_at_slot::<T::EthSpec>(slot),
                            metadata: Default::default(),
                            data: (*verified.signed_bid).clone(),
                        },
                    )));
                }

                Ok(verified)
            }
            Err(e) => {
                debug!(
                    error = e.to_string(),
                    %slot,
                    %parent_block_hash,
                    %parent_block_root,
                    "Rejected gossip payload bid"
                );
                Err(e)
            }
        }
    }
}

/// Check if `gas_limit` is compatible with `target_gas_limit` under the
/// EIP-1559 transition rule from `parent_gas_limit`.
pub fn is_gas_limit_target_compatible(
    parent_gas_limit: u64,
    gas_limit: u64,
    target_gas_limit: u64,
) -> Result<bool, PayloadBidError> {
    let max_gas_limit_difference = (parent_gas_limit / 1024)
        .max(1)
        .checked_sub(1)
        .ok_or(PayloadBidError::InvalidGasLimit)?;
    let min_gas_limit = parent_gas_limit
        .checked_sub(max_gas_limit_difference)
        .ok_or(PayloadBidError::InvalidGasLimit)?;
    let max_gas_limit = parent_gas_limit
        .checked_add(max_gas_limit_difference)
        .ok_or(PayloadBidError::InvalidGasLimit)?;

    if target_gas_limit >= min_gas_limit && target_gas_limit <= max_gas_limit {
        Ok(gas_limit == target_gas_limit)
    } else if target_gas_limit > max_gas_limit {
        Ok(gas_limit == max_gas_limit)
    } else {
        Ok(gas_limit == min_gas_limit)
    }
}

#[cfg(test)]
mod tests {
    use super::{is_gas_limit_target_compatible, verify_bid_slot, verify_bid_slot_range};
    use std::time::Duration;
    use types::{EthSpec, Slot};

    use crate::payload_bid_verification::PayloadBidError;
    use crate::slot_clock::{SlotClock, TestingSlotClock};

    #[test]
    fn test_bid_slot_upper_disparity_boundary() {
        let spec = types::MinimalEthSpec::default_spec();
        let slot_clock =
            TestingSlotClock::new(Slot::new(0), Duration::ZERO, spec.get_slot_duration());
        let bid_slot = Slot::new(100);
        let upper_boundary = slot_clock
            .start_of(bid_slot.saturating_add(1u64))
            .unwrap()
            .saturating_add(spec.maximum_gossip_clock_disparity());

        slot_clock.set_current_time(upper_boundary);
        assert!(verify_bid_slot_range(&slot_clock, bid_slot, &spec).is_ok());

        slot_clock.set_current_time(upper_boundary.saturating_add(Duration::from_millis(1)));
        assert!(matches!(
            verify_bid_slot_range(&slot_clock, bid_slot, &spec),
            Err(PayloadBidError::InvalidBidSlot { .. })
        ));
    }

    #[test]
    fn test_invalid_bid_slot_too_old() {
        let current_slot = Slot::new(10);

        let result = verify_bid_slot(Slot::new(5), current_slot);
        assert!(matches!(
            result,
            Err(PayloadBidError::InvalidBidSlot { .. })
        ));
    }

    #[test]
    fn test_invalid_bid_slot_too_far_ahead() {
        let current_slot = Slot::new(10);

        let result = verify_bid_slot(Slot::new(12), current_slot);
        assert!(matches!(
            result,
            Err(PayloadBidError::InvalidBidSlot { .. })
        ));
    }

    #[test]
    fn test_is_gas_limit_target_compatible_increase_within_limit() {
        assert!(is_gas_limit_target_compatible(60_000_000, 60_000_100, 60_000_100).unwrap());
    }

    #[test]
    fn test_is_gas_limit_target_compatible_increase_exceeding_limit() {
        // max_diff = 60_000_000 / 1024 - 1 = 58_592
        // max_gas_limit = 60_000_000 + 58_592 = 60_058_592
        assert!(is_gas_limit_target_compatible(60_000_000, 60_058_592, 100_000_000).unwrap());
    }

    #[test]
    fn test_is_gas_limit_target_compatible_increase_exceeding_off_by_one() {
        assert!(!is_gas_limit_target_compatible(60_000_000, 60_058_593, 100_000_000).unwrap());
    }

    #[test]
    fn test_is_gas_limit_target_compatible_decrease_within_limit() {
        assert!(is_gas_limit_target_compatible(60_000_000, 59_999_990, 59_999_990).unwrap());
    }

    #[test]
    fn test_is_gas_limit_target_compatible_decrease_exceeding_limit() {
        // min_gas_limit = 60_000_000 - 58_592 = 59_941_408
        assert!(is_gas_limit_target_compatible(60_000_000, 59_941_408, 30_000_000).unwrap());
    }

    #[test]
    fn test_is_gas_limit_target_compatible_target_equals_parent() {
        assert!(is_gas_limit_target_compatible(60_000_000, 60_000_000, 60_000_000).unwrap());
    }

    #[test]
    fn test_is_gas_limit_target_compatible_parent_underflows() {
        // parent=1023: max(1023/1024, 1) - 1 = max(0, 1) - 1 = 0, no change allowed
        assert!(is_gas_limit_target_compatible(1023, 1023, 60_000_000).unwrap());
    }
}
