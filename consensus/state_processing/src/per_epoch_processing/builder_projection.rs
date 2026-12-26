use safe_arith::SafeArith;
use typenum::Unsigned;
use types::{BeaconState, BeaconStateError, ChainSpec, Epoch, EthSpec};

use super::{Error, altair::process_justification_and_finalization, single_pass};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BuilderEpochProjection {
    pub finalized_epoch: Epoch,
    pub pending_balance: u64,
}

/// Compute the finalized epoch and the builder's pending balance after the next epoch transition.
///
/// This avoids running full epoch processing during gossip verification, which checks the builder
/// before verifying the bid signature. Requires a Gloas or later state whose progressive balances
/// cache is built for the current epoch.
pub fn project_builder_to_next_epoch<E: EthSpec>(
    state: &BeaconState<E>,
    builder_index: u64,
    spec: &ChainSpec,
) -> Result<BuilderEpochProjection, Error> {
    if !state.fork_name_unchecked().gloas_enabled() {
        return Err(BeaconStateError::IncorrectStateVariant.into());
    }
    state.get_builder(builder_index)?;

    let progressive_balances = state.progressive_balances_cache();
    if !progressive_balances.is_initialized() {
        return Err(BeaconStateError::ProgressiveBalancesCacheNotInitialized.into());
    }
    if !progressive_balances.is_initialized_at(state.current_epoch()) {
        return Err(BeaconStateError::ProgressiveBalancesCacheInconsistent.into());
    }

    let finalized_epoch = process_justification_and_finalization(state)?
        .finalized_checkpoint()
        .epoch;

    let quorum = single_pass::builder_payment_quorum_threshold::<E>(
        state.get_total_active_balance()?,
        spec,
    )?;
    let previous_epoch_payments = E::SlotsPerEpoch::to_usize();

    let mut pending_balance = 0_u64;
    for withdrawal in state.builder_pending_withdrawals()?.iter() {
        if withdrawal.builder_index == builder_index {
            pending_balance.safe_add_assign(withdrawal.amount)?;
        }
    }
    for (index, payment) in state.builder_pending_payments()?.iter().enumerate() {
        if payment.withdrawal.builder_index == builder_index {
            // The epoch transition discards payments from the first half that are below quorum.
            let discarded = index < previous_epoch_payments && payment.weight < quorum;
            if !discarded {
                pending_balance.safe_add_assign(payment.withdrawal.amount)?;
            }
        }
    }

    Ok(BuilderEpochProjection {
        finalized_epoch,
        pending_balance,
    })
}
