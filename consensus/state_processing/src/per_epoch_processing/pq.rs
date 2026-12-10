//! Epoch processing of the Pq fork (consensus-specs `specs/_features/pq`): the steps of
//! `process_epoch` that are new in Pq, and the Pq forms of those that `single_pass` cannot fuse
//! into its loop over the validators because they depend on the seats of the attesting set.
//!
//! `single_pass::process_epoch_single_pass` calls them in the order of the spec.

use crate::epoch_cache::PreEpochCache;
use crate::per_block_processing::is_valid_deposit_signature;
use crate::per_block_processing::pq::retain_validator_preregistrations;
use crate::per_epoch_processing::Error;
use safe_arith::SafeArith;
use std::cmp::{Reverse, min};
use std::collections::{HashMap, HashSet};
use types::{
    AttesterRecord, AttesterRecordMap, BeaconState, BeaconStateError, ChainSpec, DepositData,
    Epoch, EthSpec, PendingDeposit, Validator, ValidatorPqData, deposit_xmss_pubkey,
};

/// Whether `validator` can be activated: its eligibility epoch is finalized and it was never
/// activated (the spec's `is_eligible_for_activation`).
fn is_eligible_for_activation(
    validator: &Validator,
    finalized_epoch: Epoch,
    spec: &ChainSpec,
) -> bool {
    validator.activation_eligibility_epoch <= finalized_epoch
        && validator.activation_epoch == spec.far_future_epoch
}

/// Applies a pending deposit for a public key that names no validator (the second half of the
/// spec's `apply_pending_deposit`). Returns the index of the validator, if one is created.
///
/// No validator with BLS withdrawal credentials is created (EIP-8365). A deposit that names
/// `XMSS_DEPOSIT_PREFIX` followed by an XMSS public key carries no signature: its validator is
/// registered with that key, and with the first 32 bytes of the signature field as its VRF
/// root, if the key is not registered yet and the validator holds at least
/// `MIN_ACTIVATION_BALANCE`. Every other new validator is not registered, so it never takes a
/// seat and `exit_unseated_entrants` exits it.
pub fn apply_new_validator_deposit_pq<E: EthSpec>(
    state: &mut BeaconState<E>,
    deposit: &PendingDeposit,
    spec: &ChainSpec,
) -> Result<Option<usize>, Error> {
    if deposit.withdrawal_credentials.as_slice().first() == Some(&spec.bls_withdrawal_prefix_byte) {
        return Ok(None);
    }

    let xmss_pubkey = deposit_xmss_pubkey(&deposit.pubkey);
    if xmss_pubkey.is_none() {
        // Verify the deposit signature (proof of possession), which the deposit contract does
        // not check.
        let deposit_data = DepositData {
            pubkey: deposit.pubkey,
            withdrawal_credentials: deposit.withdrawal_credentials,
            amount: deposit.amount,
            signature: deposit.signature.clone(),
        };
        if is_valid_deposit_signature(&deposit_data, spec).is_err() {
            return Ok(None);
        }
    }

    let validator_index = state.add_validator_to_registry(
        deposit.pubkey,
        deposit.withdrawal_credentials,
        deposit.amount,
        spec,
    )?;

    if let Some(xmss_pubkey) = xmss_pubkey {
        state.update_pq_registration_cache()?;
        let is_key_registered = state
            .pq_registration_cache_checked()?
            .validator_index(&xmss_pubkey)
            .is_some();
        if !is_key_registered
            && state.get_validator(validator_index)?.effective_balance
                >= spec.min_activation_balance
        {
            let signature = deposit.signature.serialize();
            let vrf_root = signature
                .get(..32)
                .ok_or(BeaconStateError::PqRegistrationCacheInconsistent)?;
            let mut pq_data = xmss_pubkey.as_bytes().to_vec();
            pq_data.extend_from_slice(vrf_root);
            state.add_validator_pq_registration(
                validator_index,
                ValidatorPqData::new(pq_data).map_err(BeaconStateError::SszTypesError)?,
            )?;
        }
    }

    Ok(Some(validator_index))
}

/// The spec's `increase_frozen_effective_balance`: raises the effective balance of the
/// validator at `validator_index` by `amount`, in whole increments, if it is in the reserve
/// without a seat, when it cannot rise otherwise.
///
/// `attester_records` are those of `state`.
pub fn increase_frozen_effective_balance<E: EthSpec>(
    state: &mut BeaconState<E>,
    validator_index: usize,
    amount: u64,
    attester_records: &AttesterRecordMap,
    spec: &ChainSpec,
) -> Result<(), Error> {
    let current_epoch = state.current_epoch();
    let fork_name = state.fork_name_unchecked();
    let validator = state.get_validator(validator_index)?;
    let index = validator_index as u64;
    if !attester_records.is_reserve_validator(index, validator, current_epoch)
        || attester_records.has_seat(index, validator, current_epoch)
    {
        return Ok(());
    }
    let amount_increments = amount.safe_sub(amount.safe_rem(spec.effective_balance_increment)?)?;
    let effective_balance = min(
        validator.effective_balance.safe_add(amount_increments)?,
        validator.get_max_effective_balance(spec, fork_name),
    );
    if effective_balance != validator.effective_balance {
        state.get_validator_mut(validator_index)?.effective_balance = effective_balance;
    }
    Ok(())
}

/// The spec's `prune_attester_records`: removes the attester records that do not attest at the
/// previous epoch or later, keeping the order of the others.
pub fn prune_attester_records<E: EthSpec>(state: &mut BeaconState<E>) -> Result<(), Error> {
    let previous_epoch = state.previous_epoch();
    let mut kept = Vec::with_capacity(state.attester_records()?.len());
    for record in state.attester_records()?.iter() {
        let validator = state.get_validator(record.validator_index as usize)?;
        if previous_epoch < record.attester_exit_epoch && previous_epoch < validator.exit_epoch {
            kept.push(*record);
        }
    }
    if kept.len() != state.attester_records()?.len() {
        *state.attester_records_mut()? = milhouse::ProgressiveList::try_from_iter(kept)?;
    }
    Ok(())
}

/// The spec's `process_seat_updates`: gives the seats of the attesting set to the top seat
/// candidates.
///
/// Each newcomer in the top set takes a seat, in rank order: first the free seats, then those
/// of the attesting holders outside the top set that are not exiting, smallest first. Each
/// entry is booked on consolidation churn. Nothing happens while consolidations stop.
///
/// Requires the Pq registration cache and the total active balance cache.
pub fn process_seat_updates<E: EthSpec>(
    state: &mut BeaconState<E>,
    spec: &ChainSpec,
) -> Result<(), Error> {
    if state.get_consolidation_churn_limit(spec)? <= spec.min_activation_balance {
        return Ok(());
    }
    let current_epoch = state.current_epoch();
    let finalized_epoch = state.finalized_checkpoint().epoch;
    let max_active_validators = spec.max_active_validators as usize;

    let attester_records = state.attester_record_map()?;
    let registrations = state.pq_registration_cache_checked()?;

    // The validators that hold a seat, in the order of their records (`get_seat_holders`).
    let mut holders = Vec::new();
    let mut holder_set = HashSet::new();
    for record in state.attester_records()?.iter() {
        let validator = state.get_validator(record.validator_index as usize)?;
        if attester_records.has_seat(record.validator_index, validator, current_epoch)
            && holder_set.insert(record.validator_index)
        {
            holders.push(record.validator_index);
        }
    }

    // The seat candidates that win the seats not held by exiting validators, best first
    // (`get_top_seat_candidates`).
    let mut exiting_holders = 0usize;
    for &holder in &holders {
        if state.get_validator(holder as usize)?.exit_epoch != spec.far_future_epoch {
            exiting_holders.safe_add_assign(1)?;
        }
    }
    let seats = max_active_validators.saturating_sub(exiting_holders);

    let mut candidates = Vec::new();
    for (validator_index, validator) in state.validators().iter().enumerate() {
        let index = validator_index as u64;
        // `is_seat_candidate`
        if validator.exit_epoch != spec.far_future_epoch {
            continue;
        }
        let seat_effective_balance = state.get_seat_effective_balance(validator_index, spec)?;
        if seat_effective_balance < spec.min_activation_balance {
            continue;
        }
        let is_holder = holder_set.contains(&index);
        let is_registered = registrations.is_registered_validator(index);
        let is_refill_candidate = is_registered
            && !attester_records.contains(index)
            && validator.activation_eligibility_epoch <= finalized_epoch
            && validator.is_active_at(current_epoch);
        if is_holder
            || is_refill_candidate
            || (is_registered && is_eligible_for_activation(validator, finalized_epoch, spec))
        {
            candidates.push((Reverse(seat_effective_balance), !is_holder, index));
        }
    }
    candidates.sort_unstable();
    candidates.truncate(seats);

    let top: HashSet<u64> = candidates.iter().map(|(_, _, index)| *index).collect();
    let newcomers: Vec<(u64, u64)> = candidates
        .iter()
        .filter(|(_, is_newcomer, _)| *is_newcomer)
        .map(|(Reverse(seat_effective_balance), _, index)| (*index, *seat_effective_balance))
        .collect();
    let free_seats = max_active_validators.saturating_sub(holders.len());

    // Attesting, non-exiting holders outside the top set, smallest first and, on a tie, highest
    // index first.
    let mut displaced = Vec::new();
    for &holder in &holders {
        let validator = state.get_validator(holder as usize)?;
        if !top.contains(&holder)
            && validator.exit_epoch == spec.far_future_epoch
            && attester_records.is_attesting_validator(holder, validator, current_epoch)
        {
            displaced.push((validator.effective_balance, Reverse(holder)));
        }
    }
    displaced.sort_unstable();

    // The positions of the records in the state, for those that hand their seat over.
    let mut record_positions: HashMap<u64, usize> = HashMap::new();
    for (position, record) in state.attester_records()?.iter().enumerate() {
        record_positions
            .entry(record.validator_index)
            .or_insert(position);
    }

    let (taking_free_seats, replacing) = newcomers.split_at(min(free_seats, newcomers.len()));

    // Newcomers take the free seats first, in rank order
    for &(index, seat_effective_balance) in taking_free_seats {
        move_to_attesting_set(state, index, seat_effective_balance, spec)?;
    }
    // Each remaining newcomer replaces the next displaced holder
    for (&(index, seat_effective_balance), &(_, Reverse(replaced))) in
        replacing.iter().zip(displaced.iter())
    {
        let epoch = move_to_attesting_set(state, index, seat_effective_balance, spec)?;
        let position = *record_positions
            .get(&replaced)
            .ok_or(BeaconStateError::UnknownValidator(replaced as usize))?;
        state
            .attester_records_mut()?
            .get_mut(position)
            .ok_or(BeaconStateError::UnknownValidator(replaced as usize))?
            .attester_exit_epoch = epoch;
    }

    Ok(())
}

/// The spec's `move_to_attesting_set`: schedules the validator at `validator_index`, which has
/// no attester record, to join the attesting set, booked on consolidation churn for
/// `effective_balance`. A validator that entered by deposit is activated as it joins.
///
/// Returns the epoch at which it joins.
fn move_to_attesting_set<E: EthSpec>(
    state: &mut BeaconState<E>,
    validator_index: u64,
    effective_balance: u64,
    spec: &ChainSpec,
) -> Result<Epoch, Error> {
    let epoch = state.compute_consolidation_epoch_and_update_churn(effective_balance, spec)?;
    state.attester_records_mut()?.push(AttesterRecord {
        validator_index,
        attester_activation_epoch: epoch,
        attester_exit_epoch: spec.far_future_epoch,
    })?;
    let validator = state.get_validator_mut(validator_index as usize)?;
    if validator.activation_epoch == spec.far_future_epoch {
        validator.activation_epoch = epoch;
    }
    Ok(epoch)
}

/// The spec's `exit_unseated_entrants`: exits the finalized entrants that won no seat, and the
/// entrants that did not register, without consuming exit churn since they were never active,
/// so that the validator sweep refunds them.
///
/// Requires the Pq registration cache.
pub fn exit_unseated_entrants<E: EthSpec>(
    state: &mut BeaconState<E>,
    spec: &ChainSpec,
) -> Result<(), Error> {
    let current_epoch = state.current_epoch();
    let finalized_epoch = state.finalized_checkpoint().epoch;
    let withdrawable_epoch = current_epoch.safe_add(spec.min_validator_withdrawability_delay)?;

    let registrations = state.pq_registration_cache_checked()?;
    let mut exiting = Vec::new();
    for (validator_index, validator) in state.validators().iter().enumerate() {
        if validator.exit_epoch != spec.far_future_epoch {
            continue;
        }
        let is_unregistered_entrant = validator.activation_epoch == spec.far_future_epoch
            && !registrations.is_registered_validator(validator_index as u64);
        if is_unregistered_entrant || is_eligible_for_activation(validator, finalized_epoch, spec) {
            exiting.push(validator_index);
        }
    }

    for validator_index in exiting {
        let validator = state.get_validator_mut(validator_index)?;
        validator.exit_epoch = current_epoch;
        validator.withdrawable_epoch = withdrawable_epoch;
    }

    Ok(())
}

/// The spec's `process_effective_balance_updates` of Pq: updates the effective balances with
/// hysteresis, up to the effective balance cap of each validator. The effective balance of an
/// active validator without a seat can fall but not rise.
///
/// The effective balances and the totals of the next epoch are recorded in `next_epoch_cache`,
/// which must not hold any validator yet. The balance of the attesting set of the next epoch
/// is its total active balance, and that of the reserve is added for the base reward.
pub fn process_effective_balance_updates_pq<E: EthSpec>(
    state: &mut BeaconState<E>,
    next_epoch_cache: &mut PreEpochCache,
    spec: &ChainSpec,
) -> Result<(), Error> {
    let current_epoch = state.current_epoch();
    let next_epoch = state.next_epoch()?;
    let fork_name = state.fork_name_unchecked();
    let attester_records = state.attester_record_map()?;

    let hysteresis_increment = spec
        .effective_balance_increment
        .safe_div(spec.hysteresis_quotient)?;
    let downward_threshold = hysteresis_increment.safe_mul(spec.hysteresis_downward_multiplier)?;
    let upward_threshold = hysteresis_increment.safe_mul(spec.hysteresis_upward_multiplier)?;

    let (mut validators, balances, _, current_epoch_participation, _, progressive_balances, _, _) =
        state.mutable_validator_fields()?;

    let num_validators = validators.len();
    let mut validators_iter = validators.iter_cow();
    for validator_index in 0..num_validators {
        let (_, mut validator) = validators_iter
            .next_cow()
            .ok_or(BeaconStateError::UnknownValidator(validator_index))?;
        let balance = *balances
            .get(validator_index)
            .ok_or(BeaconStateError::UnknownValidator(validator_index))?;
        let participation = *current_epoch_participation
            .get(validator_index)
            .ok_or(BeaconStateError::UnknownValidator(validator_index))?;
        let index = validator_index as u64;

        // `get_effective_balance_cap`
        let effective_balance_cap = if validator.is_active_at(current_epoch)
            && !attester_records.has_seat(index, &validator, current_epoch)
        {
            validator.effective_balance
        } else {
            validator.get_max_effective_balance(spec, fork_name)
        };

        let old_effective_balance = validator.effective_balance;
        let new_effective_balance = if balance.safe_add(downward_threshold)? < old_effective_balance
            || old_effective_balance.safe_add(upward_threshold)? < balance
        {
            min(
                balance.safe_sub(balance.safe_rem(spec.effective_balance_increment)?)?,
                effective_balance_cap,
            )
        } else {
            old_effective_balance
        };

        if new_effective_balance != old_effective_balance {
            validator.make_mut()?.effective_balance = new_effective_balance;
            // The current epoch becomes the previous one once the epoch transition completes.
            progressive_balances.on_effective_balance_change(
                validator.slashed,
                participation,
                old_effective_balance,
                new_effective_balance,
            )?;
        }

        let is_attesting_next_epoch =
            attester_records.is_attesting_validator(index, &validator, next_epoch);
        next_epoch_cache.update_effective_balance(
            validator_index,
            new_effective_balance,
            is_attesting_next_epoch,
        )?;
        if !is_attesting_next_epoch && validator.is_active_at(next_epoch) {
            next_epoch_cache.add_reserve_balance(new_effective_balance)?;
        }
    }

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

/// The combined effective balance of the validators in the reserve at the current epoch (the
/// spec's `get_total_reserve_balance`): those that are active outside of the attesting set.
pub fn get_total_reserve_balance<E: EthSpec>(
    state: &BeaconState<E>,
) -> Result<u64, BeaconStateError> {
    let current_epoch = state.current_epoch();
    let attester_records = state.attester_record_map()?;
    let mut total = 0u64;
    for (validator_index, validator) in state.validators().iter().enumerate() {
        if attester_records.is_reserve_validator(validator_index as u64, validator, current_epoch) {
            total.safe_add_assign(validator.effective_balance)?;
        }
    }
    Ok(total)
}
