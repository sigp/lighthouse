//! Epoch processing of the Pq fork (consensus-specs `specs/_features/pq`): the steps of
//! `process_epoch` that are new in Pq, and the Pq forms of those that `single_pass` does not
//! do in its loop over the validators.
//!
//! `single_pass::process_epoch_single_pass` calls them in the order of the spec.

use crate::per_block_processing::pq::{
    retain_builder_preregistrations, retain_validator_preregistrations,
};
use crate::per_epoch_processing::Error;
use ethereum_hashing::hash_fixed;
use int_to_bytes::int_to_bytes8;
use safe_arith::SafeArith;
use types::{
    AttestingSet, BeaconState, BeaconStateError, ChainSpec, Domain, Epoch, EthSpec, Hash256,
    PendingDeposit, compute_deposit_pubkey, compute_deposit_vrf_root, is_legacy_pubkey,
    xmss_deposit_pubkey,
};

/// The spec's `apply_pending_deposit` of Pq (EIP-8530). Returns the index of the validator, if
/// one is created.
///
/// A deposit names its validator by an XMSS public key: the one after `XMSS_DEPOSIT_PREFIX`,
/// or the legacy key of the BLS public key that it carries. A deposit for a validator of the
/// registry tops it up. Any other creates the validator, with the VRF root of the deposit's
/// signature field or the legacy one, unless it has BLS withdrawal credentials (EIP-8365); a
/// validator that a BLS public key names is exited at once without consuming exit churn. No
/// deposit signature is verified.
pub fn apply_pending_deposit_pq<E: EthSpec>(
    state: &mut BeaconState<E>,
    deposit: &PendingDeposit,
    spec: &ChainSpec,
) -> Result<Option<usize>, Error> {
    let xmss_pubkey = compute_deposit_pubkey(&deposit.pubkey);
    if let Some(validator_index) = state.get_validator_index(&xmss_deposit_pubkey(&xmss_pubkey))? {
        state
            .get_balance_mut(validator_index)?
            .safe_add_assign(deposit.amount)?;
        return Ok(None);
    }

    if deposit.withdrawal_credentials.as_slice().first() == Some(&spec.bls_withdrawal_prefix_byte) {
        return Ok(None);
    }

    let validator_index = state.add_pq_validator_to_registry(
        &xmss_pubkey,
        compute_deposit_vrf_root(&deposit.pubkey, &deposit.signature),
        deposit.withdrawal_credentials,
        deposit.amount,
        spec,
    )?;

    if is_legacy_pubkey(&deposit.pubkey) {
        let current_epoch = state.current_epoch();
        let validator = state.get_validator_mut(validator_index)?;
        validator.exit_epoch = current_epoch;
        validator.withdrawable_epoch =
            current_epoch.safe_add(spec.min_validator_withdrawability_delay)?;
    }

    Ok(Some(validator_index))
}

/// The rank of a validator for the core of an epoch, lowest first (the spec's `get_core_rank`):
/// the largest effective balance first, ties by a hash of the epoch's seed and the validator
/// index, then by the index.
pub type CoreRank = (u64, u64, u64);

/// The spec's `get_core_rank` for the validator at `validator_index`, with `seed` the
/// `DOMAIN_ORBIT` seed of the epoch that the core is for.
pub fn get_core_rank<E: EthSpec>(
    state: &BeaconState<E>,
    seed: Hash256,
    validator_index: u64,
    spec: &ChainSpec,
) -> Result<CoreRank, BeaconStateError> {
    let effective_balance = state.get_effective_balance(validator_index as usize)?;
    let mut preimage = seed.as_slice().to_vec();
    preimage.extend_from_slice(&int_to_bytes8(validator_index));
    let [b0, b1, b2, b3, b4, b5, b6, b7, ..] = hash_fixed(&preimage);
    Ok((
        spec.max_effective_balance_pq.safe_sub(effective_balance)?,
        u64::from_le_bytes([b0, b1, b2, b3, b4, b5, b6, b7]),
        validator_index,
    ))
}

/// The validators at `validator_indices` with their ranks for the core of the epoch of `seed`,
/// best rank first.
fn sort_by_core_rank<E: EthSpec>(
    state: &BeaconState<E>,
    seed: Hash256,
    validator_indices: impl Iterator<Item = u64>,
    spec: &ChainSpec,
) -> Result<Vec<(CoreRank, u64)>, BeaconStateError> {
    let mut ranked = validator_indices
        .map(|validator_index| {
            Ok((
                get_core_rank(state, seed, validator_index, spec)?,
                validator_index,
            ))
        })
        .collect::<Result<Vec<_>, BeaconStateError>>()?;
    ranked.sort_unstable();
    Ok(ranked)
}

/// The validators at `validator_indices` that are not exiting.
fn retain_non_exiting<E: EthSpec>(
    state: &BeaconState<E>,
    validator_indices: impl Iterator<Item = u64>,
    spec: &ChainSpec,
) -> Result<Vec<u64>, BeaconStateError> {
    let mut non_exiting = Vec::new();
    for validator_index in validator_indices {
        if state.get_validator(validator_index as usize)?.exit_epoch == spec.far_future_epoch {
            non_exiting.push(validator_index);
        }
    }
    Ok(non_exiting)
}

/// The spec's `get_core_entry_churn_limit`: half of the consolidation churn limit of the
/// current epoch.
///
/// The total active balance is that of the attesting set of the current epoch with the
/// effective balances that the state has now, which the total active balance cache does not
/// hold once the effective balances have been updated.
fn get_core_entry_churn_limit<E: EthSpec>(
    state: &BeaconState<E>,
    spec: &ChainSpec,
) -> Result<u64, BeaconStateError> {
    let attesting_set = state.get_attesting_set(state.current_epoch())?;
    let mut total_active_balance = 0u64;
    for validator_index in attesting_set
        .core()
        .iter()
        .chain(attesting_set.orbit().iter())
    {
        total_active_balance
            .safe_add_assign(state.get_effective_balance(*validator_index as usize)?)?;
    }
    let total_active_balance =
        std::cmp::max(total_active_balance, spec.effective_balance_increment);
    let consolidation_churn_limit =
        total_active_balance.safe_div(spec.consolidation_churn_limit_quotient)?;
    let consolidation_churn_limit = consolidation_churn_limit
        .safe_sub(consolidation_churn_limit.safe_rem(spec.effective_balance_increment)?)?;
    Ok(consolidation_churn_limit.safe_div(2)?)
}

/// The spec's `compute_core_indices_and_update_churn`: sets `state.core_entry_balance` and
/// returns the core of `epoch`, in core rank order, best first.
///
/// The core of the epoch before `epoch` loses the validators that are no longer attesting
/// candidates. The target core is the best `CORE_SIZE`, by rank, of what is left of the core
/// and of the candidates that are not exiting. Its validators outside the core enter in rank
/// order while the entry budget covers their effective balances, each into a free seat or in
/// place of the worst ranked validator of the core.
///
/// The budget is the balance carried from the epoch before, the entry churn limit and the
/// effective balance of the validators that left the core. What is left of it is carried only
/// if an entrant is waiting for it. During an inactivity leak no validator enters a core that
/// still has validators: the core keeps its order, and the carried balance grows only by the
/// departures, up to `MAX_EFFECTIVE_BALANCE_PQ`.
pub fn compute_core_indices_and_update_churn<E: EthSpec>(
    state: &mut BeaconState<E>,
    epoch: Epoch,
    spec: &ChainSpec,
) -> Result<Vec<u64>, BeaconStateError> {
    // In the order of the validator indices.
    let candidates = state.get_attesting_candidates(epoch);
    let is_candidate = |validator_index: &u64| {
        candidates
            .binary_search(&(*validator_index as usize))
            .is_ok()
    };
    let previous_core = state.get_attesting_set(epoch.safe_sub(1)?)?.core().to_vec();

    // Core validators that are no longer candidates leave.
    let mut departed_balance = 0u64;
    let mut core = Vec::with_capacity(previous_core.len());
    for validator_index in previous_core {
        if is_candidate(&validator_index) {
            core.push(validator_index);
        } else {
            departed_balance
                .safe_add_assign(state.get_effective_balance(validator_index as usize)?)?;
        }
    }
    let core_entry_balance = state.core_entry_balance()?;

    // During an inactivity leak no validator enters a non-empty core.
    if state.is_in_inactivity_leak(state.previous_epoch(), spec)? && !core.is_empty() {
        *state.core_entry_balance_mut()? = std::cmp::min(
            core_entry_balance.safe_add(departed_balance)?,
            spec.max_effective_balance_pq,
        );
        return Ok(core);
    }
    let mut budget = core_entry_balance
        .safe_add(get_core_entry_churn_limit(state, spec)?)?
        .safe_add(departed_balance)?;

    // The target core is the top of the core and the non-exiting candidates.
    let mut sorted_core = core.clone();
    sorted_core.sort_unstable();
    let in_core = |validator_index: &u64| sorted_core.binary_search(validator_index).is_ok();
    let outsiders = retain_non_exiting(
        state,
        candidates
            .iter()
            .map(|validator_index| *validator_index as u64)
            .filter(|validator_index| !in_core(validator_index)),
        spec,
    )?;
    let seed = state.get_seed(epoch, Domain::Orbit, spec)?;
    let mut ranked_core = sort_by_core_rank(state, seed, core.iter().copied(), spec)?;
    let ranked_outsiders = sort_by_core_rank(state, seed, outsiders.into_iter(), spec)?;
    let core_size = spec.core_size as usize;
    let mut target = ranked_core
        .iter()
        .chain(ranked_outsiders.iter())
        .copied()
        .collect::<Vec<_>>();
    target.sort_unstable();
    target.truncate(core_size);

    // Target validators outside the core enter in rank order while the budget lasts.
    let entrants = target
        .into_iter()
        .filter(|(_, validator_index)| !in_core(validator_index))
        .collect::<Vec<_>>();
    let mut admitted = Vec::new();
    for (rank, validator_index) in entrants.iter().copied() {
        let effective_balance = state.get_effective_balance(validator_index as usize)?;
        if effective_balance > budget {
            break;
        }
        admitted.push((rank, validator_index));
        budget.safe_sub_assign(effective_balance)?;
    }

    // The leftover budget is kept only while an entrant waits.
    *state.core_entry_balance_mut()? = if admitted.len() < entrants.len() {
        budget
    } else {
        0
    };

    // Each entrant takes a free seat or displaces the lowest-ranked core validator.
    ranked_core.extend(admitted);
    ranked_core.sort_unstable();
    ranked_core.truncate(core_size);
    Ok(ranked_core
        .into_iter()
        .map(|(_, validator_index)| validator_index)
        .collect())
}

/// The spec's `process_attesting_set_update`: fixes the attesting set of the epoch after the
/// next one, in place of that of the previous epoch.
///
/// It reads the effective balances and the finality of the epoch that is ending, so it runs
/// after the effective balance updates, and before `process_ptc_window`, which reads the
/// committees of the set that it stores.
pub fn process_attesting_set_update<E: EthSpec>(
    state: &mut BeaconState<E>,
    spec: &ChainSpec,
) -> Result<(), Error> {
    let epoch = state
        .current_epoch()
        .safe_add(spec.min_seed_lookahead)?
        .safe_add(1)?;
    let core = compute_core_indices_and_update_churn(state, epoch, spec)?;
    let attesting_set = state.compute_attesting_set(epoch, core, spec)?;
    state.set_attesting_set(attesting_set)?;
    Ok(())
}

/// The spec's `initialize_attesting_sets` (`fork.md`): stores the first attesting sets of a
/// Pq state, those of its current epoch and of the next one, and an empty set for the previous
/// epoch if there is one.
///
/// The core of the current epoch is the best `CORE_SIZE`, by rank, of its candidates that are
/// not exiting. The next epoch keeps that core. Each epoch has its own orbit.
pub fn initialize_attesting_sets<E: EthSpec>(
    state: &mut BeaconState<E>,
    spec: &ChainSpec,
) -> Result<(), BeaconStateError> {
    let current_epoch = state.current_epoch();
    if current_epoch > E::genesis_epoch() {
        let mut previous_attesting_set = AttestingSet::default();
        previous_attesting_set.epoch = current_epoch.safe_sub(1)?;
        state.set_attesting_set(previous_attesting_set)?;
    }

    let eligible = retain_non_exiting(
        state,
        state
            .get_attesting_candidates(current_epoch)
            .into_iter()
            .map(|validator_index| validator_index as u64),
        spec,
    )?;
    let seed = state.get_seed(current_epoch, Domain::Orbit, spec)?;
    let mut ranked = sort_by_core_rank(state, seed, eligible.into_iter(), spec)?;
    ranked.truncate(spec.core_size as usize);
    let core = ranked
        .into_iter()
        .map(|(_, validator_index)| validator_index)
        .collect::<Vec<_>>();

    for epoch in [current_epoch, current_epoch.safe_add(1)?] {
        let attesting_set = state.compute_attesting_set(epoch, core.clone(), spec)?;
        state.set_attesting_set(attesting_set)?;
    }
    Ok(())
}

/// The spec's `process_preregistration_expiry` (EIP-8205): removes the validator and builder
/// preregistrations that have expired.
///
/// Expiry is evaluated against the epoch of the latest payload bid, since the execution
/// requests of that payload are not applied until the next block.
pub fn process_preregistration_expiry<E: EthSpec>(state: &mut BeaconState<E>) -> Result<(), Error> {
    let latest_payload_epoch = state
        .latest_execution_payload_bid()?
        .slot
        .epoch(E::slots_per_epoch());
    retain_validator_preregistrations(state, |preregistration| {
        latest_payload_epoch < preregistration.expiry_epoch
    })?;
    retain_builder_preregistrations(state, |preregistration| {
        latest_payload_epoch < preregistration.expiry_epoch
    })?;
    Ok(())
}
