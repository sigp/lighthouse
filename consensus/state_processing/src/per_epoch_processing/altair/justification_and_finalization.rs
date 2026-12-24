use crate::per_epoch_processing::Error;
use crate::per_epoch_processing::{
    JustificationAndFinalizationState, weigh_justification_and_finalization,
};
use safe_arith::SafeArith;
use types::{BeaconState, ChainSpec, EthSpec};

/// Process justification and finalization using the progressive balances cache.
///
/// From Izar on only the target votes of the core count, against the stake of the core of the
/// current epoch.
pub fn process_justification_and_finalization<E: EthSpec>(
    state: &BeaconState<E>,
    spec: &ChainSpec,
) -> Result<JustificationAndFinalizationState<E>, Error> {
    let justification_and_finalization_state = JustificationAndFinalizationState::new(state);
    if state.current_epoch() <= E::genesis_epoch().safe_add(1)? {
        return Ok(justification_and_finalization_state);
    }

    // Load cached balances
    let progressive_balances_cache = state.progressive_balances_cache();
    let (total_balance, previous_target_balance, current_target_balance) =
        if state.fork_name_unchecked().izar_enabled() {
            (
                state.get_total_core_balance(spec)?,
                progressive_balances_cache.previous_epoch_core_target_attesting_balance()?,
                progressive_balances_cache.current_epoch_core_target_attesting_balance()?,
            )
        } else {
            (
                state.get_total_active_balance()?,
                progressive_balances_cache.previous_epoch_target_attesting_balance()?,
                progressive_balances_cache.current_epoch_target_attesting_balance()?,
            )
        };

    weigh_justification_and_finalization(
        justification_and_finalization_state,
        total_balance,
        previous_target_balance,
        current_target_balance,
    )
}
