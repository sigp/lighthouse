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

/// The spec's `get_core_entrants`: the validators of `candidates` outside of `core` that are
/// not exiting, with their ranks for the core of the epoch of `seed`, best rank first.
///
/// `core` is in the order of the validator indices.
pub fn get_core_entrants<E: EthSpec>(
    state: &BeaconState<E>,
    seed: Hash256,
    core: &[u64],
    candidates: &[usize],
    spec: &ChainSpec,
) -> Result<Vec<(CoreRank, u64)>, BeaconStateError> {
    let mut entrants = Vec::new();
    for validator_index in candidates {
        if core.binary_search(&(*validator_index as u64)).is_ok() {
            continue;
        }
        if state.get_validator(*validator_index)?.exit_epoch != spec.far_future_epoch {
            continue;
        }
        entrants.push(*validator_index as u64);
    }
    sort_by_core_rank(state, seed, entrants.into_iter(), spec)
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
    for validator_index in attesting_set.core.iter().chain(attesting_set.orbit.iter()) {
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

/// The spec's `is_core_entry_frozen`: during an inactivity leak no validator enters a core
/// that still has validators.
fn is_core_entry_frozen<E: EthSpec>(
    state: &BeaconState<E>,
    staying_core: &[u64],
    spec: &ChainSpec,
) -> Result<bool, BeaconStateError> {
    Ok(state.is_in_inactivity_leak(state.previous_epoch(), spec)? && !staying_core.is_empty())
}

/// The spec's `get_core_entry_budget`: the effective balance that can enter the core. It is
/// the balance carried from the epoch before, that of the validators that left the core, and,
/// unless entry is frozen, the entry churn limit. A frozen budget is capped at
/// `MAX_EFFECTIVE_BALANCE_PQ`.
///
/// `previous_core` and `staying_core` are in the order of the validator indices.
fn get_core_entry_budget<E: EthSpec>(
    state: &BeaconState<E>,
    previous_core: &[u64],
    staying_core: &[u64],
    is_frozen: bool,
    spec: &ChainSpec,
) -> Result<u64, BeaconStateError> {
    let mut departed_balance = 0u64;
    for validator_index in previous_core {
        if staying_core.binary_search(validator_index).is_err() {
            departed_balance
                .safe_add_assign(state.get_effective_balance(*validator_index as usize)?)?;
        }
    }
    let core_entry_balance = state.core_entry_balance()?;
    if is_frozen {
        return Ok(std::cmp::min(
            core_entry_balance.safe_add(departed_balance)?,
            spec.max_effective_balance_pq,
        ));
    }
    Ok(core_entry_balance
        .safe_add(get_core_entry_churn_limit(state, spec)?)?
        .safe_add(departed_balance)?)
}

/// The spec's `get_qualified_core_entrants`: the entrants that fill the free seats of the
/// core, and those that outrank a validator staying in it, best rank first.
///
/// `entrants` is ordered by rank, best first, and `staying_by_rank` worst first.
fn get_qualified_core_entrants(
    staying_by_rank: &[(CoreRank, u64)],
    entrants: &[(CoreRank, u64)],
    spec: &ChainSpec,
) -> Vec<u64> {
    let free_seats = (spec.core_size as usize).saturating_sub(staying_by_rank.len());
    let mut entrants = entrants.iter();
    let mut qualified = entrants
        .by_ref()
        .take(free_seats)
        .map(|(_, validator_index)| *validator_index)
        .collect::<Vec<_>>();
    for ((entrant_rank, entrant), (incumbent_rank, _)) in entrants.zip(staying_by_rank) {
        if entrant_rank >= incumbent_rank {
            break;
        }
        qualified.push(*entrant);
    }
    qualified
}

/// The spec's `compute_funded_core_entrants`: the first of `qualified_entrants` that `budget`
/// covers, and the budget carried to the next epoch.
///
/// Budget is carried only if an entrant is left waiting for it; what is left once every
/// qualified entrant is in is dropped.
fn compute_funded_core_entrants<E: EthSpec>(
    state: &BeaconState<E>,
    qualified_entrants: &[u64],
    budget: u64,
) -> Result<(Vec<u64>, u64), BeaconStateError> {
    let mut accepted = Vec::new();
    let mut remaining_budget = budget;
    let mut carried_budget = 0;
    for validator_index in qualified_entrants {
        let effective_balance = state.get_effective_balance(*validator_index as usize)?;
        if effective_balance > remaining_budget {
            carried_budget = remaining_budget;
            break;
        }
        accepted.push(*validator_index);
        remaining_budget.safe_sub_assign(effective_balance)?;
    }
    Ok((accepted, carried_budget))
}

/// The spec's `update_core`: sets `state.core_entry_balance` and returns the core of `epoch`,
/// in the order of the validator indices.
///
/// The core of the epoch before `epoch` loses the validators that are no longer in
/// `candidates`. Unless entry is frozen, the best ranked candidates outside of it enter as far
/// as the entry budget covers their effective balances: into its free seats first, then in
/// place of the worst ranked validators that they outrank.
///
/// `candidates` is in the order of the validator indices.
pub fn update_core<E: EthSpec>(
    state: &mut BeaconState<E>,
    epoch: Epoch,
    candidates: &[usize],
    spec: &ChainSpec,
) -> Result<Vec<u64>, BeaconStateError> {
    let previous_core = state.get_attesting_set(epoch.safe_sub(1)?)?.core.to_vec();
    let staying_core = previous_core
        .iter()
        .copied()
        .filter(|validator_index| {
            candidates
                .binary_search(&(*validator_index as usize))
                .is_ok()
        })
        .collect::<Vec<_>>();

    let is_frozen = is_core_entry_frozen(state, &staying_core, spec)?;
    let budget = get_core_entry_budget(state, &previous_core, &staying_core, is_frozen, spec)?;

    let seed = state.get_seed(epoch, Domain::Orbit, spec)?;
    let mut staying_by_rank = sort_by_core_rank(state, seed, staying_core.iter().copied(), spec)?;
    staying_by_rank.reverse();

    let (entrants, carried_budget) = if is_frozen {
        (Vec::new(), budget)
    } else {
        let ranked_entrants = get_core_entrants(state, seed, &staying_core, candidates, spec)?;
        let qualified_entrants =
            get_qualified_core_entrants(&staying_by_rank, &ranked_entrants, spec);
        compute_funded_core_entrants(state, &qualified_entrants, budget)?
    };

    // `get_displaced_core_validators`: the entrants beyond the free seats take the seats of the
    // worst ranked validators of the core.
    let free_seats = (spec.core_size as usize).saturating_sub(staying_core.len());
    let displaced_count = entrants.len().saturating_sub(free_seats);
    let mut displaced = staying_by_rank
        .iter()
        .take(displaced_count)
        .map(|(_, validator_index)| *validator_index)
        .collect::<Vec<_>>();
    displaced.sort_unstable();

    *state.core_entry_balance_mut()? = carried_budget;

    // `compute_updated_core`
    let mut core = staying_core
        .into_iter()
        .filter(|validator_index| displaced.binary_search(validator_index).is_err())
        .chain(entrants)
        .collect::<Vec<_>>();
    core.sort_unstable();
    Ok(core)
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
    let candidates = state.get_attesting_candidates(epoch);
    let core = update_core(state, epoch, &candidates, spec)?;
    let attesting_set = state.compute_attesting_set(epoch, core, &candidates, spec)?;
    state.set_attesting_set(attesting_set)?;
    Ok(())
}

/// The spec's `initialize_attesting_sets` (`fork.md`): stores the first attesting sets of a
/// Pq state, those of its current epoch and of the next one, and an empty set for the previous
/// epoch if there is one.
///
/// The core of the current epoch is the first `CORE_SIZE` of its candidates that are not
/// exiting, by rank. That of the next epoch is the same without the validators that are not
/// candidates then. Each epoch has its own orbit.
pub fn initialize_attesting_sets<E: EthSpec>(
    state: &mut BeaconState<E>,
    spec: &ChainSpec,
) -> Result<(), BeaconStateError> {
    let current_epoch = state.current_epoch();
    if current_epoch > E::genesis_epoch() {
        state.set_attesting_set(AttestingSet {
            epoch: current_epoch.safe_sub(1)?,
            ..AttestingSet::default()
        })?;
    }

    let seed = state.get_seed(current_epoch, Domain::Orbit, spec)?;
    let current_candidates = state.get_attesting_candidates(current_epoch);
    let mut current_core = get_core_entrants(state, seed, &[], &current_candidates, spec)?;
    current_core.truncate(spec.core_size as usize);

    for epoch in [current_epoch, current_epoch.safe_add(1)?] {
        let candidates = state.get_attesting_candidates(epoch);
        let mut core = current_core
            .iter()
            .map(|(_, validator_index)| *validator_index)
            .filter(|validator_index| {
                candidates
                    .binary_search(&(*validator_index as usize))
                    .is_ok()
            })
            .collect::<Vec<_>>();
        core.sort_unstable();
        let attesting_set = state.compute_attesting_set(epoch, core, &candidates, spec)?;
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
