use safe_arith::SafeArith;
use typenum::Unsigned;
use types::{
    BeaconState, BeaconStateError, ChainSpec, EthSpec, PendingValidatorDeposit, ValidatorIzar,
    ValidatorPubkey, consts::izar::PQ_VALIDATOR_VERSION,
};

/// Consume finalized PQ validator deposits in queue order, carrying activation churn only when
/// the next deposit is too large for this epoch.
pub fn process_pending_validator_deposits<E: EthSpec>(
    state: &mut BeaconState<E>,
    spec: &ChainSpec,
) -> Result<(), BeaconStateError> {
    state.update_pubkey_cache()?;
    let finalized_slot = state
        .finalized_checkpoint()
        .epoch
        .start_slot(E::slots_per_epoch());
    let next_epoch = state.next_epoch()?;
    let available = state
        .deposit_balance_to_consume()?
        .safe_add(state.get_activation_exit_churn_limit(spec)?)?;
    let mut consumed = 0u64;
    let mut count = 0;
    let mut postponed = Vec::new();
    let mut churn_reached = false;
    let queue = state.pending_validator_deposits()?.clone();
    for deposit in queue
        .iter()
        .take(E::MaxPendingDepositsPerEpochIzar::to_usize())
    {
        if deposit.slot > finalized_slot {
            break;
        }
        let index = state.pubkey_cache().get_xmss(&deposit.pubkey);
        if let Some(index) = index {
            let validator = state.get_validator_record(index)?;
            if validator.withdrawable_epoch() < next_epoch {
                state
                    .get_balance_mut(index)?
                    .safe_add_assign(deposit.amount)?;
                count += 1;
                continue;
            }
            if validator.exit_epoch() < spec.far_future_epoch {
                postponed.push(deposit.clone());
                count += 1;
                continue;
            }
        }

        let updated = consumed.safe_add(deposit.amount)?;
        if updated > available {
            churn_reached = true;
            break;
        }
        consumed = updated;
        match index {
            Some(index) => state
                .get_balance_mut(index)?
                .safe_add_assign(deposit.amount)?,
            None => add_validator(state, deposit, spec)?,
        }
        count += 1;
    }

    let pending = state.pending_validator_deposits_mut()?;
    pending.pop_front(count)?;
    for deposit in postponed {
        pending.push(deposit)?;
    }
    *state.deposit_balance_to_consume_mut()? = if churn_reached {
        available.safe_sub(consumed)?
    } else {
        0
    };
    Ok(())
}

fn add_validator<E: EthSpec>(
    state: &mut BeaconState<E>,
    deposit: &PendingValidatorDeposit,
    spec: &ChainSpec,
) -> Result<(), BeaconStateError> {
    let increment = spec.effective_balance_increment;
    let max_effective_balance = if (spec.min_activation_balance..=E::MAX_EFFECTIVE_BALANCE_IZAR)
        .contains(&deposit.max_effective_balance)
    {
        deposit
            .max_effective_balance
            .safe_sub(deposit.max_effective_balance.safe_rem(increment)?)?
    } else {
        E::MAX_EFFECTIVE_BALANCE_IZAR
    };
    let effective_balance = deposit
        .amount
        .safe_sub(deposit.amount.safe_rem(increment)?)?
        .min(max_effective_balance);
    let state = state.as_izar_mut()?;
    let index = state.validators.len();
    state.validators.push(ValidatorIzar {
        version: PQ_VALIDATOR_VERSION,
        pubkey: deposit.pubkey,
        vrf_root: deposit.vrf_root,
        execution_address: deposit.execution_address,
        max_effective_balance,
        effective_balance,
        slashed: false,
        activation_eligibility_epoch: spec.far_future_epoch,
        activation_epoch: spec.far_future_epoch,
        exit_epoch: spec.far_future_epoch,
        withdrawable_epoch: spec.far_future_epoch,
    })?;
    state.balances.push(deposit.amount)?;
    state
        .previous_epoch_participation
        .push(Default::default())?;
    state.current_epoch_participation.push(Default::default())?;
    state.inactivity_scores.push(0)?;
    if !state
        .pubkey_cache
        .insert(ValidatorPubkey::Xmss(deposit.pubkey), index)
    {
        return Err(BeaconStateError::PubkeyCacheInconsistent);
    }
    Ok(())
}
