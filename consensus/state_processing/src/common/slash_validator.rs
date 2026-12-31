use crate::common::update_progressive_balances_cache::update_progressive_balances_on_slashing;
use crate::{
    ConsensusContext,
    common::{decrease_balance, increase_balance, initiate_validator_exit},
    per_block_processing::errors::BlockProcessingError,
};
use safe_arith::SafeArith;
use std::cmp;
use typenum::Unsigned;
use types::{
    consts::altair::{PROPOSER_WEIGHT, WEIGHT_DENOMINATOR},
    *,
};

/// Slash the validator with index `slashed_index`.
pub fn slash_validator<E: EthSpec>(
    state: &mut BeaconState<E>,
    slashed_index: usize,
    opt_whistleblower_index: Option<usize>,
    ctxt: &mut ConsensusContext<E>,
    spec: &ChainSpec,
) -> Result<(), BlockProcessingError> {
    let epoch = state.current_epoch();
    let latest_block_slot = state.latest_block_header().slot;

    initiate_validator_exit(state, slashed_index, spec)?;

    let validator = state.get_validator_record(slashed_index)?;
    let withdrawable_epoch = cmp::max(
        validator.withdrawable_epoch(),
        epoch.safe_add(E::EpochsPerSlashingsVector::to_u64())?,
    );
    let validator_effective_balance = validator.effective_balance();
    let mut validator = state.get_validator_record_mut(slashed_index)?;
    validator.mark_slashed(withdrawable_epoch);
    state.set_slashings(
        epoch,
        state
            .get_slashings(epoch)?
            .safe_add(validator_effective_balance)?,
    )?;

    decrease_balance(
        state,
        slashed_index,
        validator_effective_balance.safe_div(state.get_min_slashing_penalty_quotient(spec))?,
    )?;

    update_progressive_balances_on_slashing(state, slashed_index, validator_effective_balance)?;
    state
        .slashings_cache_mut()
        .record_validator_slashing(latest_block_slot, slashed_index)?;

    // Apply proposer and whistleblower rewards
    let proposer_index = ctxt.get_proposer_index(state, spec)? as usize;
    let whistleblower_index = opt_whistleblower_index.unwrap_or(proposer_index);
    let whistleblower_reward =
        validator_effective_balance.safe_div(state.get_whistleblower_reward_quotient(spec))?;
    let proposer_reward = if state.fork_name_unchecked().altair_enabled() {
        whistleblower_reward
            .safe_mul(PROPOSER_WEIGHT)?
            .safe_div(WEIGHT_DENOMINATOR)?
    } else {
        whistleblower_reward.safe_div(spec.proposer_reward_quotient)?
    };

    // Ensure the whistleblower index is in the validator registry.
    if state.validators().get(whistleblower_index).is_none() {
        return Err(BeaconStateError::UnknownValidator(whistleblower_index).into());
    }

    increase_balance(state, proposer_index, proposer_reward)?;
    increase_balance(
        state,
        whistleblower_index,
        whistleblower_reward.safe_sub(proposer_reward)?,
    )?;

    // Remove pending builder payments for all blocks proposed by the slashed validator.
    if state.fork_name_unchecked().gloas_enabled() {
        let mut payments = state.builder_pending_payments_mut()?.iter_cow();
        while let Some((_, mut payment)) = payments.next_cow() {
            if payment.proposer_index == slashed_index as u64 {
                *payment.make_mut()? = BuilderPendingPayment::default();
            }
        }
    }

    Ok(())
}
