//! Epoch processing of the Pq fork (consensus-specs `specs/_features/pq`): the steps of
//! `process_epoch` that are new in Pq, and the Pq forms of those that `single_pass` does not
//! do in its loop over the validators.
//!
//! `single_pass::process_epoch_single_pass` calls them in the order of the spec.

use crate::per_block_processing::pq::retain_validator_preregistrations;
use crate::per_epoch_processing::Error;
use safe_arith::SafeArith;
use types::{
    AttestingSet, AttestingSetIndices, BeaconState, BeaconStateError, ChainSpec, EthSpec,
    PendingDeposit, compute_deposit_pubkey, compute_deposit_vrf_root, is_legacy_pubkey,
    xmss_deposit_pubkey,
};

/// Applies a pending deposit for a public key that names no validator (the second half of the
/// spec's `apply_pending_deposit`). Returns the index of the validator, if one is created.
///
/// No validator with BLS withdrawal credentials is created (EIP-8365). The validator gets the
/// XMSS public key that the deposit names and the VRF root in its signature field; no deposit
/// signature is verified. A deposit that names a BLS public key creates a validator with the
/// legacy key and VRF root of that key, which is exited at once without consuming exit churn.
pub fn apply_new_validator_deposit_pq<E: EthSpec>(
    state: &mut BeaconState<E>,
    deposit: &PendingDeposit,
    spec: &ChainSpec,
) -> Result<Option<usize>, Error> {
    if deposit.withdrawal_credentials.as_slice().first() == Some(&spec.bls_withdrawal_prefix_byte) {
        return Ok(None);
    }

    let xmss_pubkey = compute_deposit_pubkey(&deposit.pubkey);
    let vrf_root = compute_deposit_vrf_root(&deposit.pubkey, &deposit.signature);
    let validator_index = state.add_validator_to_registry(
        xmss_deposit_pubkey(&xmss_pubkey),
        deposit.withdrawal_credentials,
        deposit.amount,
        spec,
    )?;

    let current_epoch = state.current_epoch();
    let validator = state.get_validator_mut(validator_index)?;
    validator.vrf_root = vrf_root;
    if is_legacy_pubkey(&deposit.pubkey) {
        validator.exit_epoch = current_epoch;
        validator.withdrawable_epoch =
            current_epoch.safe_add(spec.min_validator_withdrawability_delay)?;
    }

    Ok(Some(validator_index))
}

/// Fixes the attesting set of the epoch after the next one, in place of that of the previous
/// epoch: the core of the set of the next epoch without the validators that are no longer
/// attesting candidates, and an empty orbit.
///
/// This keeps a state advancing with the validators it has. Unlike the spec's
/// `process_attesting_set_update`, no validator enters the core, `core_entry_balance` does
/// not change, and no orbit is drawn.
pub fn process_attesting_set_update<E: EthSpec>(
    state: &mut BeaconState<E>,
    spec: &ChainSpec,
) -> Result<(), Error> {
    let next_epoch = state.next_epoch()?;
    let epoch = state
        .current_epoch()
        .safe_add(spec.min_seed_lookahead)?
        .safe_add(1)?;
    let candidates = state.get_attesting_candidates(epoch);
    let core = state
        .get_attesting_set(next_epoch)?
        .core
        .iter()
        .copied()
        .filter(|validator_index| {
            candidates
                .binary_search(&(*validator_index as usize))
                .is_ok()
        })
        .collect::<Vec<_>>();
    state.set_attesting_set(AttestingSet {
        epoch,
        core: AttestingSetIndices::<E>::new(core).map_err(BeaconStateError::SszTypesError)?,
        orbit: AttestingSetIndices::<E>::default(),
        orbit_candidate_count: 0,
    })?;
    Ok(())
}

/// The spec's `process_preregistration_expiry` (EIP-8205): removes the validator
/// preregistrations that have expired.
///
/// Expiry is evaluated against the epoch of the latest payload, since its execution requests
/// are not applied until the next block.
pub fn process_preregistration_expiry<E: EthSpec>(state: &mut BeaconState<E>) -> Result<(), Error> {
    let latest_payload_epoch = state
        .latest_execution_payload_bid()?
        .slot
        .epoch(E::slots_per_epoch());
    retain_validator_preregistrations(state, |preregistration| {
        latest_payload_epoch < preregistration.expiry_epoch
    })?;
    Ok(())
}

/// The combined effective balance of the validators that are active at the current epoch
/// outside of its attesting set. With the total active balance, which is that of the attesting
/// set, it is the stake of every active validator (the spec's `get_total_active_stake`).
pub fn get_total_non_attesting_balance<E: EthSpec>(
    state: &BeaconState<E>,
) -> Result<u64, BeaconStateError> {
    let current_epoch = state.current_epoch();
    let attesting_validators = state.attesting_validators(current_epoch)?;
    let mut total = 0u64;
    for (validator_index, validator) in state.validators().iter().enumerate() {
        if validator.is_active_at(current_epoch)
            && !attesting_validators.contains(validator_index, validator)
        {
            total.safe_add_assign(validator.effective_balance)?;
        }
    }
    Ok(total)
}
