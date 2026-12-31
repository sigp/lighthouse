//! Contains the handler for the `POST validator/duties/ptc/{epoch}` endpoint.

use crate::state_id::StateId;
use beacon_chain::canonical_head::CachedHead;
use beacon_chain::shuffling_cache::with_cached_shuffling_id;
use beacon_chain::{BeaconChain, BeaconChainError, BeaconChainTypes};
use eth2::types::{self as api_types, PtcDuty};
use slot_clock::SlotClock;
use state_processing::builder_deposits_cache::OnboardBuildersCache;
use state_processing::state_advance::partial_state_advance;
use types::{AttestationShufflingId, BeaconState, ChainSpec, Epoch, EthSpec, Hash256};

type ApiDuties = api_types::DutiesResponse<Vec<PtcDuty<types::ValidatorPubkey>>>;

pub fn ptc_duties<T: BeaconChainTypes>(
    request_epoch: Epoch,
    request_indices: &[u64],
    chain: &BeaconChain<T>,
) -> Result<ApiDuties, warp::reject::Rejection> {
    let current_epoch = chain
        .slot_clock
        .now_or_genesis()
        .map(|slot| slot.epoch(T::EthSpec::slots_per_epoch()))
        .ok_or(BeaconChainError::UnableToReadSlot)
        .map_err(warp_utils::reject::unhandled_error)?;

    let tolerant_current_epoch = if chain.slot_clock.is_prior_to_genesis().unwrap_or(true) {
        current_epoch
    } else {
        chain
            .slot_clock
            .now_with_future_tolerance(chain.spec.maximum_gossip_clock_disparity())
            .ok_or_else(|| {
                warp_utils::reject::custom_server_error("unable to read slot clock".into())
            })?
            .epoch(T::EthSpec::slots_per_epoch())
    };

    if !chain.spec.fork_name_at_epoch(request_epoch).gloas_enabled() {
        return Err(warp_utils::reject::custom_bad_request(format!(
            "PTC duties are not available before the Gloas fork, request epoch {}",
            request_epoch
        )));
    }

    if chain.spec.gloas_fork_epoch == Some(request_epoch) && tolerant_current_epoch < request_epoch
    {
        return Err(warp_utils::reject::custom_bad_request(format!(
            "PTC duties for the Gloas fork epoch {} are not available until the fork",
            request_epoch
        )));
    }

    let is_within_clock_tolerance = request_epoch == current_epoch
        || request_epoch == current_epoch + 1
        || request_epoch == tolerant_current_epoch + 1;

    if chain.spec.fork_name_at_epoch(request_epoch).izar_enabled()
        && (is_within_clock_tolerance || request_epoch < current_epoch)
    {
        let duties = crate::izar_duties::duty_state(chain, request_epoch)?;
        let relative_epoch = duties.relative_epoch(request_epoch)?;
        let root = duties
            .state
            .attester_shuffling_decision_root(duties.block_root, relative_epoch)
            .map_err(warp_utils::reject::beacon_state_error)?;
        let requests = request_indices
            .iter()
            .copied()
            .collect::<std::collections::HashSet<_>>();
        let mut data = Vec::new();
        for slot in request_epoch.slot_iter(T::EthSpec::slots_per_epoch()) {
            let ptc = duties
                .state
                .get_ptc(slot, &chain.spec)
                .map_err(warp_utils::reject::beacon_state_error)?;
            let mut added = std::collections::HashSet::new();
            for index in ptc.0 {
                if requests.contains(&(index as u64)) && added.insert(index) {
                    let pubkey = duties
                        .state
                        .get_validator_record(index)
                        .map_err(warp_utils::reject::beacon_state_error)?
                        .pubkey();
                    data.push(PtcDuty {
                        pubkey,
                        validator_index: index as u64,
                        slot,
                    });
                }
            }
        }
        return Ok(duties.response(root, data));
    }

    if is_within_clock_tolerance {
        let (cached_head, execution_status) = chain
            .canonical_head
            .head_and_execution_status()
            .map_err(warp_utils::reject::unhandled_error)?;
        let execution_optimistic = execution_status.is_optimistic_or_invalid();
        let head_state = &cached_head.snapshot.beacon_state;
        let head_epoch = head_state.current_epoch();

        let head_can_serve_request = head_state.fork_name_unchecked().gloas_enabled()
            && (request_epoch == head_epoch || request_epoch == head_epoch + 1);

        if head_can_serve_request {
            compute_ptc_duties_from_cached_head(
                request_epoch,
                request_indices,
                &cached_head,
                execution_optimistic,
                chain,
            )
        } else if !head_state.fork_name_unchecked().gloas_enabled() {
            compute_ptc_duties_from_shuffling_cache(
                request_epoch,
                request_indices,
                &cached_head,
                execution_optimistic,
                chain,
            )
        } else {
            compute_ptc_duties_from_state(request_epoch, request_indices, chain)
        }
    } else if request_epoch > current_epoch + 1 {
        Err(warp_utils::reject::custom_bad_request(format!(
            "request epoch {} is more than one epoch past the current epoch {}",
            request_epoch, current_epoch
        )))
    } else {
        compute_ptc_duties_from_state(request_epoch, request_indices, chain)
    }
}

fn compute_ptc_duties_from_cached_head<T: BeaconChainTypes>(
    request_epoch: Epoch,
    request_indices: &[u64],
    cached_head: &CachedHead<T::EthSpec>,
    execution_optimistic: bool,
    chain: &BeaconChain<T>,
) -> Result<ApiDuties, warp::reject::Rejection> {
    let state = &cached_head.snapshot.beacon_state;
    let head_block_root = cached_head.head_block_root();

    let (duties, dependent_root) = chain
        .compute_ptc_duties(state, request_epoch, request_indices, head_block_root)
        .map_err(warp_utils::reject::unhandled_error)?;

    convert_to_api_response(duties, dependent_root, execution_optimistic)
}

/// If the head is pre-Gloas we need to run the fork upgrade to get the PTCs. Use the shuffling
/// cache so we only do this once instead of once per request.
fn compute_ptc_duties_from_shuffling_cache<T: BeaconChainTypes>(
    request_epoch: Epoch,
    request_indices: &[u64],
    cached_head: &CachedHead<T::EthSpec>,
    execution_optimistic: bool,
    chain: &BeaconChain<T>,
) -> Result<ApiDuties, warp::reject::Rejection> {
    let head_block_root = cached_head.head_block_root();

    let head_block = chain
        .canonical_head
        .fork_choice_read_lock()
        .get_block(&head_block_root)
        .ok_or(BeaconChainError::MissingBeaconBlock(head_block_root))
        .map_err(warp_utils::reject::unhandled_error)?;

    // The fork epoch PTCs depend on the last pre-fork block, so key them by the head instead of the
    // attester shuffling decision root.
    let shuffling_id = AttestationShufflingId::from_components(request_epoch, head_block_root);
    let ptcs = with_cached_shuffling_id(
        &chain.canonical_head,
        &chain.shuffling_cache,
        &chain.store,
        chain.builder_onboarding_cache.as_deref(),
        &chain.spec,
        head_block,
        shuffling_id,
        |cached_shuffling, _| {
            request_epoch
                .slot_iter(T::EthSpec::slots_per_epoch())
                .map(|slot| Ok((slot, cached_shuffling.ptc_for_slot(slot)?)))
                .collect::<Result<Vec<_>, BeaconChainError>>()
        },
    )
    .map_err(warp_utils::reject::unhandled_error)?;

    let pubkeys = chain.head_pubkeys();
    let duties = request_indices
        .iter()
        .map(|&validator_index| {
            let pubkey = pubkeys.get_pubkey_bytes(validator_index as usize)?;
            let (slot, _) = ptcs
                .iter()
                .find(|(_, ptc)| ptc.0.contains(&(validator_index as usize)))?;
            Some(PtcDuty {
                validator_index,
                slot: *slot,
                pubkey,
            })
        })
        .collect();

    // The head is pre-Gloas, so it's always the dependent root.
    convert_to_api_response(duties, head_block_root, execution_optimistic)
}

fn compute_ptc_duties_from_state<T: BeaconChainTypes>(
    request_epoch: Epoch,
    request_indices: &[u64],
    chain: &BeaconChain<T>,
) -> Result<ApiDuties, warp::reject::Rejection> {
    let state_opt = {
        let (cached_head, execution_status) = chain
            .canonical_head
            .head_and_execution_status()
            .map_err(warp_utils::reject::unhandled_error)?;
        let head = &cached_head.snapshot;

        if head.beacon_state.current_epoch() <= request_epoch {
            Some((
                head.beacon_block_root,
                head.beacon_state_root(),
                head.beacon_state.slot(),
                execution_status.is_optimistic_or_invalid(),
            ))
        } else {
            None
        }
    };

    let (state, dependent_block_root, execution_optimistic) =
        if let Some((block_root, state_root, head_slot, execution_optimistic)) = state_opt {
            let max_slot = std::cmp::max(
                head_slot,
                request_epoch.start_slot(T::EthSpec::slots_per_epoch()),
            );
            let (state_root, mut state) = chain
                .store
                .get_advanced_hot_state(block_root, max_slot, state_root)
                .map_err(BeaconChainError::DBError)
                .map_err(warp_utils::reject::unhandled_error)?
                .ok_or(BeaconChainError::MissingBeaconState(state_root))
                .map_err(warp_utils::reject::unhandled_error)?;
            ensure_state_knows_ptc_duties_for_epoch(
                &mut state,
                state_root,
                request_epoch,
                chain.builder_onboarding_cache.as_deref(),
                &chain.spec,
            )?;
            (state, block_root, execution_optimistic)
        } else {
            let (state, execution_optimistic, _finalized) =
                StateId::from_slot(request_epoch.start_slot(T::EthSpec::slots_per_epoch()))
                    .state(chain)?;
            (state, chain.genesis_block_root, execution_optimistic)
        };

    if !(state.current_epoch() == request_epoch || state.current_epoch() + 1 == request_epoch) {
        return Err(warp_utils::reject::custom_server_error(format!(
            "state epoch {} not suitable for request epoch {}",
            state.current_epoch(),
            request_epoch
        )));
    }

    let (duties, dependent_root) = chain
        .compute_ptc_duties(&state, request_epoch, request_indices, dependent_block_root)
        .map_err(warp_utils::reject::unhandled_error)?;

    convert_to_api_response(duties, dependent_root, execution_optimistic)
}

fn ensure_state_knows_ptc_duties_for_epoch<E: EthSpec>(
    state: &mut BeaconState<E>,
    state_root: Hash256,
    target_epoch: Epoch,
    builder_onboarding_cache: Option<&OnboardBuildersCache>,
    spec: &ChainSpec,
) -> Result<(), warp::reject::Rejection> {
    if state.current_epoch() > target_epoch {
        return Err(warp_utils::reject::custom_server_error(format!(
            "state epoch {} is later than target epoch {}",
            state.current_epoch(),
            target_epoch
        )));
    } else if !state.fork_name_unchecked().gloas_enabled() {
        let fork_epoch = spec.gloas_fork_epoch.unwrap_or(target_epoch);
        let target_slot = std::cmp::max(fork_epoch, target_epoch.saturating_sub(1_u64))
            .start_slot(E::slots_per_epoch());

        partial_state_advance(
            state,
            Some(state_root),
            target_slot,
            builder_onboarding_cache,
            spec,
        )
        .map_err(BeaconChainError::from)
        .map_err(warp_utils::reject::unhandled_error)?;
    } else if state.current_epoch() + 1 < target_epoch {
        let target_slot = target_epoch
            .saturating_sub(1_u64)
            .start_slot(E::slots_per_epoch());

        partial_state_advance(
            state,
            Some(state_root),
            target_slot,
            builder_onboarding_cache,
            spec,
        )
        .map_err(BeaconChainError::from)
        .map_err(warp_utils::reject::unhandled_error)?;
    }

    Ok(())
}

fn convert_to_api_response(
    duties: Vec<Option<PtcDuty>>,
    dependent_root: Hash256,
    execution_optimistic: bool,
) -> Result<ApiDuties, warp::reject::Rejection> {
    Ok(api_types::DutiesResponse {
        dependent_root,
        execution_optimistic: Some(execution_optimistic),
        data: duties
            .into_iter()
            .flatten()
            .map(|duty| PtcDuty {
                pubkey: duty.pubkey.into(),
                validator_index: duty.validator_index,
                slot: duty.slot,
            })
            .collect(),
    })
}
