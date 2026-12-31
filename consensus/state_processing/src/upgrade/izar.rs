use super::izar_registry::{legacy_xmss_pubkey, upgrade_builders, upgrade_validators};
use crate::{
    per_block_processing::builder::queue_legacy_deposit_refund,
    per_epoch_processing::izar_attesting_set::initialize_attesting_sets,
};
use milhouse::{ProgressiveList, Vector};
use safe_arith::{SafeArith, SafeArithIter};
use ssz_types::FixedVector;
use std::collections::{HashMap, HashSet};
use typenum::Unsigned;
use types::{
    BeaconState, BeaconStateError as Error, BeaconStateHeze, BeaconStateIzar,
    BuilderPendingPayment, ChainSpec, EthSpec, Fork,
};

/// Transform a `Heze` state into an `Izar` state.
pub fn upgrade_to_izar<E: EthSpec>(
    pre_state: &mut BeaconState<E>,
    spec: &ChainSpec,
) -> Result<(), Error> {
    let post = upgrade_state_to_izar(pre_state, spec)?;

    *pre_state = post;

    Ok(())
}

pub fn upgrade_state_to_izar<E: EthSpec>(
    pre_state: &mut BeaconState<E>,
    spec: &ChainSpec,
) -> Result<BeaconState<E>, Error> {
    let epoch = pre_state.current_epoch();
    let pre = pre_state.as_heze()?;
    // The post-state shares backing trees with the pre-state until mutations are applied.
    let mut post = BeaconState::Izar(BeaconStateIzar {
        // Versioning
        genesis_time: pre.genesis_time,
        genesis_validators_root: pre.genesis_validators_root,
        slot: pre.slot,
        fork: Fork {
            previous_version: pre.fork.current_version,
            current_version: spec.izar_fork_version,
            epoch,
        },
        // History
        latest_block_header: pre.latest_block_header.clone(),
        block_roots: pre.block_roots.clone(),
        state_roots: pre.state_roots.clone(),
        historical_roots: pre.historical_roots.clone(),
        // Registry
        validators: upgrade_validators(pre, spec)?,
        balances: pre.balances.clone(),
        // Randomness
        randao_mixes: pre.randao_mixes.clone(),
        // Slashings
        slashings: pre.slashings.clone(),
        // Participation
        previous_epoch_participation: pre.previous_epoch_participation.clone(),
        current_epoch_participation: pre.current_epoch_participation.clone(),
        // Finality
        justification_bits: pre.justification_bits.clone(),
        previous_justified_checkpoint: pre.previous_justified_checkpoint,
        current_justified_checkpoint: pre.current_justified_checkpoint,
        finalized_checkpoint: pre.finalized_checkpoint,
        // Inactivity
        inactivity_scores: pre.inactivity_scores.clone(),
        // Execution Bid
        latest_execution_payload_bid: pre.latest_execution_payload_bid.clone(),
        // Capella
        next_withdrawal_index: pre.next_withdrawal_index,
        next_withdrawal_validator_index: pre.next_withdrawal_validator_index,
        historical_summaries: pre.historical_summaries.clone(),
        // Electra
        deposit_balance_to_consume: 0,
        exit_balance_to_consume: pre.exit_balance_to_consume,
        earliest_exit_epoch: pre.earliest_exit_epoch,
        consolidation_balance_to_consume: pre.consolidation_balance_to_consume,
        earliest_consolidation_epoch: pre.earliest_consolidation_epoch,
        pending_partial_withdrawals: Default::default(),
        pending_consolidations: Default::default(),
        proposer_lookahead: Default::default(),
        // Gloas
        builders: upgrade_builders(pre, spec)?,
        next_withdrawal_builder_index: pre.next_withdrawal_builder_index,
        execution_payload_availability: pre.execution_payload_availability.clone(),
        builder_pending_payments: Default::default(),
        builder_pending_withdrawals: pre.builder_pending_withdrawals.clone(),
        latest_block_hash: pre.latest_block_hash,
        payload_expected_withdrawals: pre.payload_expected_withdrawals.clone(),
        ptc_window: Default::default(),
        attesting_sets: Default::default(),
        core_entry_balance: 0,
        pending_validator_deposits: Default::default(),
        // Izar removes `validator_pq_registrations` and `builder_pq_registrations` (EIP-8530)
        // Caches
        total_active_balance: Default::default(),
        progressive_balances_cache: Default::default(),
        committee_caches: Default::default(),
        pubkey_cache: Default::default(),
        exit_cache: Default::default(),
        slashings_cache: Default::default(),
        epoch_cache: Default::default(),
    });

    let legacy = pre
        .validators
        .iter()
        .zip(post.validators_izar()?.iter())
        .map(|(pre, post)| legacy_xmss_pubkey(&pre.pubkey) == post.pubkey)
        .collect::<Vec<_>>();

    migrate_consolidations(pre, &mut post, &legacy, spec)?;
    migrate_legacy_withdrawals(pre, &mut post, &legacy, spec)?;
    migrate_builder_payments(pre, &mut post, spec)?;
    migrate_pending_deposits(pre, &mut post, spec)?;
    update_effective_balances(&mut post, spec)?;
    initialize_attesting_sets(&mut post, spec)?;
    post.recompute_izar_proposer_lookahead(spec)?;
    initialize_ptc_window(pre, &mut post, spec)?;
    post.apply_pending_mutations()?;

    Ok(post)
}

fn migrate_consolidations<E: EthSpec>(
    pre: &BeaconStateHeze<E>,
    post: &mut BeaconState<E>,
    legacy: &[bool],
    spec: &ChainSpec,
) -> Result<(), Error> {
    let finalized_slot = pre
        .finalized_checkpoint
        .epoch
        .start_slot(E::slots_per_epoch());
    let mut partial_amounts = HashMap::new();
    for withdrawal in pre.pending_partial_withdrawals.iter() {
        partial_amounts
            .entry(withdrawal.validator_index)
            .or_insert(0u64)
            .safe_add_assign(withdrawal.amount)?;
    }
    let mut consolidations = pre
        .pending_consolidations
        .iter()
        .map(|entry| (entry.source_index, entry.target_index))
        .collect::<Vec<_>>();
    for registration in pre.validator_pq_registrations.iter() {
        let source = registration.validator_index;
        if registration.slot <= finalized_slot
            && source != registration.target_index
            && pre
                .validators
                .get(source as usize)
                .ok_or(Error::UnknownValidator(source as usize))?
                .exit_epoch
                == spec.far_future_epoch
        {
            consolidations.push((source, registration.target_index));
        }
    }

    let current_epoch = post.current_epoch();
    for (source, target) in consolidations {
        let source = source as usize;
        let target = target as usize;
        let source_validator = post.get_validator_record(source)?;
        let target_validator = post.get_validator_record(target)?;
        if source_validator.activation_epoch() > current_epoch
            || source_validator.slashed()
            || target_validator.exit_epoch() != spec.far_future_epoch
            || *legacy.get(target).ok_or(Error::UnknownValidator(target))?
        {
            continue;
        }
        let capacity = target_validator
            .get_max_effective_balance(spec, types::ForkName::Izar)
            .saturating_sub(post.get_balance(target)?);
        let locked = partial_amounts
            .get(&(source as u64))
            .copied()
            .unwrap_or_default();
        let amount = post
            .get_balance(source)?
            .saturating_sub(locked)
            .min(capacity);
        *post.get_balance_mut(source)? = post.get_balance(source)?.safe_sub(amount)?;
        *post.get_balance_mut(target)? = post.get_balance(target)?.safe_add(amount)?;
    }
    Ok(())
}

fn migrate_legacy_withdrawals<E: EthSpec>(
    pre: &BeaconStateHeze<E>,
    post: &mut BeaconState<E>,
    legacy: &[bool],
    spec: &ChainSpec,
) -> Result<(), Error> {
    let epoch = post.current_epoch();
    let withdrawal_epoch = epoch.safe_add(spec.unregistered_validator_withdrawability_delay)?;
    let post = post.as_izar_mut()?;
    for (index, &legacy) in legacy.iter().enumerate() {
        let validator = pre
            .validators
            .get(index)
            .ok_or(Error::UnknownValidator(index))?;
        if legacy && !validator.slashed && validator.withdrawable_epoch >= epoch {
            let post = post
                .validators
                .get_mut(index)
                .ok_or(Error::UnknownValidator(index))?;
            post.exit_epoch = validator.exit_epoch.min(epoch);
            post.withdrawable_epoch = if validator.exit_epoch == spec.far_future_epoch {
                withdrawal_epoch
            } else {
                validator.withdrawable_epoch.max(withdrawal_epoch)
            };
        }
    }
    let mut pending_partial_withdrawals = ProgressiveList::default();
    for withdrawal in pre.pending_partial_withdrawals.iter() {
        let index = withdrawal.validator_index as usize;
        if !*legacy.get(index).ok_or(Error::UnknownValidator(index))? {
            pending_partial_withdrawals.push(withdrawal.clone())?;
        }
    }
    post.pending_partial_withdrawals = pending_partial_withdrawals;
    Ok(())
}

fn migrate_builder_payments<E: EthSpec>(
    pre: &BeaconStateHeze<E>,
    post: &mut BeaconState<E>,
    spec: &ChainSpec,
) -> Result<(), Error> {
    let pre_epoch = pre.slot.epoch(E::slots_per_epoch());
    let total_active = pre
        .validators
        .iter()
        .filter(|validator| validator.is_active_at(pre_epoch))
        .map(|validator| validator.effective_balance)
        .safe_sum()?
        .max(spec.effective_balance_increment);
    let quorum = total_active
        .safe_div(E::slots_per_epoch())?
        .safe_mul(spec.builder_payment_threshold_numerator)?
        .safe_div(spec.builder_payment_threshold_denominator)?;
    let reg = pre
        .builder_pq_registrations
        .iter()
        .map(|entry| entry.builder_pubkey)
        .collect::<HashSet<_>>();
    let mut payments = pre.builder_pending_payments.clone();
    for (index, payment) in pre.builder_pending_payments.iter().enumerate() {
        if payment.withdrawal.amount == 0 {
            continue;
        }
        let builder_index = payment.withdrawal.builder_index;
        let builder = pre
            .builders
            .get(builder_index as usize)
            .ok_or(Error::UnknownBuilder(builder_index))?;
        if builder.withdrawable_epoch != spec.far_future_epoch || !reg.contains(&builder.pubkey) {
            if payment.weight >= quorum {
                post.builder_pending_withdrawals_mut()?
                    .push(payment.withdrawal.clone())?;
            }
            *payments.get_mut(index).ok_or(Error::SlotOutOfBounds)? =
                BuilderPendingPayment::default();
        }
    }
    *post.builder_pending_payments_mut()? = payments;
    Ok(())
}

fn migrate_pending_deposits<E: EthSpec>(
    pre: &BeaconStateHeze<E>,
    post: &mut BeaconState<E>,
    spec: &ChainSpec,
) -> Result<(), Error> {
    let credentials = pre
        .validators
        .iter()
        .filter(|validator| validator.has_execution_withdrawal_credential(spec))
        .map(|validator| (validator.pubkey, validator.withdrawal_credentials))
        .collect::<HashMap<_, _>>();
    for deposit in pre.pending_deposits.iter() {
        let credentials = credentials
            .get(&deposit.pubkey)
            .copied()
            .unwrap_or(deposit.withdrawal_credentials);
        queue_legacy_deposit_refund(post, credentials, deposit.amount, spec)?;
    }
    Ok(())
}

fn update_effective_balances<E: EthSpec>(
    state: &mut BeaconState<E>,
    spec: &ChainSpec,
) -> Result<(), Error> {
    let increment = spec
        .effective_balance_increment
        .safe_div(spec.hysteresis_quotient)?;
    let downward = increment.safe_mul(spec.hysteresis_downward_multiplier)?;
    let upward = increment.safe_mul(spec.hysteresis_upward_multiplier)?;
    let state = state.as_izar_mut()?;
    let mut validators = state.validators.iter_cow();
    while let Some((index, validator)) = validators.next_cow() {
        let balance = *state
            .balances
            .get(index)
            .ok_or(Error::BalancesOutOfBounds(index))?;
        if balance.safe_add(downward)? < validator.effective_balance
            || validator.effective_balance.safe_add(upward)? < balance
        {
            let validator = validator.into_mut()?;
            validator.effective_balance = balance
                .safe_sub(balance.safe_rem(spec.effective_balance_increment)?)?
                .min(validator.max_effective_balance);
        }
    }
    Ok(())
}

fn initialize_ptc_window<E: EthSpec>(
    pre: &BeaconStateHeze<E>,
    post: &mut BeaconState<E>,
    spec: &ChainSpec,
) -> Result<(), Error> {
    let slots_per_epoch = E::slots_per_epoch() as usize;
    let current_epoch = post.current_epoch();
    let mut window = Vec::with_capacity(E::PtcWindowLength::to_usize());
    for ptc in pre.ptc_window.iter().take(slots_per_epoch) {
        window.push(FixedVector::new(
            ptc.iter()
                .take(E::PtcSizeIzar::to_usize())
                .copied()
                .collect(),
        )?);
    }

    let effective_balances = post
        .validators()
        .iter()
        .map(|validator| validator.effective_balance())
        .collect::<Vec<_>>();
    for offset in 0..=spec.min_seed_lookahead.as_u64() {
        let epoch = current_epoch.safe_add(offset)?;
        let cache = post.initialize_committee_cache_for_lookahead(epoch, spec)?;
        for slot in epoch.slot_iter(E::slots_per_epoch()) {
            let ptc = post.compute_ptc_with_cache(slot, &cache, &effective_balances, spec)?;
            window.push(FixedVector::new(
                ptc.into_iter().map(|index| index as u64).collect(),
            )?);
        }
    }
    *post.ptc_window_izar_mut()? = Vector::new(window)?;
    Ok(())
}
