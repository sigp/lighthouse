use crate::per_epoch_processing::Error;
use crate::per_epoch_processing::{
    JustificationAndFinalizationState, weigh_justification_and_finalization,
};
use safe_arith::SafeArith;
use types::{BeaconState, ChainSpec, Epoch, EthSpec, consts::altair::TIMELY_TARGET_FLAG_INDEX};

/// Process justification and finalization using the progressive balances cache.
pub fn process_justification_and_finalization<E: EthSpec>(
    state: &BeaconState<E>,
    spec: &ChainSpec,
) -> Result<JustificationAndFinalizationState<E>, Error> {
    let justification_and_finalization_state = JustificationAndFinalizationState::new(state);
    if state.current_epoch() <= E::genesis_epoch().safe_add(1)? {
        return Ok(justification_and_finalization_state);
    }

    if state.fork_name_unchecked().izar_enabled() {
        return weigh_justification_and_finalization(
            justification_and_finalization_state,
            state.get_total_core_balance(spec)?,
            core_target_balance(state, state.previous_epoch(), spec)?,
            core_target_balance(state, state.current_epoch(), spec)?,
        );
    }

    // Load cached balances
    let progressive_balances_cache = state.progressive_balances_cache();
    let previous_target_balance =
        progressive_balances_cache.previous_epoch_target_attesting_balance()?;
    let current_target_balance =
        progressive_balances_cache.current_epoch_target_attesting_balance()?;
    let total_active_balance = state.get_total_active_balance()?;

    weigh_justification_and_finalization(
        justification_and_finalization_state,
        total_active_balance,
        previous_target_balance,
        current_target_balance,
    )
}

fn core_target_balance<E: EthSpec>(
    state: &BeaconState<E>,
    epoch: Epoch,
    spec: &ChainSpec,
) -> Result<u64, Error> {
    let core = &state.get_attesting_set(epoch)?.core;
    let participation = if epoch == state.current_epoch() {
        state.current_epoch_participation()?
    } else {
        state.previous_epoch_participation()?
    };
    let mut balance = 0u64;
    for &index in core.iter() {
        let validator = state.get_validator_record(index as usize)?;
        let flags = participation.get(index as usize).ok_or(
            types::BeaconStateError::ParticipationOutOfBounds(index as usize),
        )?;
        if !validator.slashed() && flags.has_flag(TIMELY_TARGET_FLAG_INDEX)? {
            balance.safe_add_assign(validator.effective_balance())?;
        }
    }
    Ok(balance.max(spec.effective_balance_increment))
}
