//! Izar epoch processing for deposits and the attesting set.

use crate::per_epoch_processing::Error;
use ethereum_hashing::hash_fixed;
use int_to_bytes::int_to_bytes8;
use safe_arith::SafeArith;
use types::{
    AttestingSet, BeaconState, BeaconStateError, ChainSpec, Domain, Epoch, EthSpec, Hash256,
    PendingDeposit, compute_deposit_pubkey, compute_deposit_vrf_root, is_legacy_pubkey,
    xmss_deposit_pubkey,
};

/// The spec's `apply_pending_deposit` of Izar (EIP-8530). Returns the index of the validator, if
/// one is created.
///
/// A deposit names its validator by an XMSS public key: the one after `XMSS_DEPOSIT_PREFIX`,
/// or the key derived from the BLS public key that it carries and its withdrawal credentials.
/// A deposit for a validator of the registry tops it up. Any other creates the validator, with
/// the VRF root of the deposit's signature field or the legacy one, unless it has BLS
/// withdrawal credentials (EIP-8365); a validator that a BLS public key names is exited at once
/// without consuming exit churn. No deposit signature is verified.
pub fn apply_pending_deposit_izar<E: EthSpec>(
    state: &mut BeaconState<E>,
    deposit: &PendingDeposit,
    spec: &ChainSpec,
) -> Result<Option<usize>, Error> {
    let xmss_pubkey = compute_deposit_pubkey(&deposit.pubkey, &deposit.withdrawal_credentials);
    if let Some(validator_index) = state.get_validator_index(&xmss_deposit_pubkey(&xmss_pubkey))? {
        state
            .get_balance_mut(validator_index)?
            .safe_add_assign(deposit.amount)?;
        return Ok(None);
    }

    if deposit.withdrawal_credentials.as_slice().first() == Some(&spec.bls_withdrawal_prefix_byte) {
        return Ok(None);
    }

    let validator_index = state.add_izar_validator_to_registry(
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
    let mut preimage = [0u8; 40];
    preimage[..32].copy_from_slice(seed.as_slice());
    preimage[32..].copy_from_slice(&int_to_bytes8(validator_index));
    let [b0, b1, b2, b3, b4, b5, b6, b7, ..] = hash_fixed(&preimage);
    Ok((
        spec.max_effective_balance_izar
            .safe_sub(effective_balance)?,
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

/// The spec's `get_core_entry_churn_limit`: the exit churn limit of the current epoch, in units
/// of quorum drift, where the effective balance of an entrant counts once and that of a
/// displaced core validator twice.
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
    let exit_churn_limit = std::cmp::max(
        spec.min_per_epoch_churn_limit_electra,
        total_active_balance.safe_div(spec.churn_limit_quotient_gloas)?,
    );
    Ok(exit_churn_limit.safe_sub(exit_churn_limit.safe_rem(spec.effective_balance_increment)?)?)
}

/// The spec's `compute_core_indices_and_update_churn`: sets `state.core_entry_balance` and
/// returns the core of `epoch`, in core rank order, best first.
///
/// The validators of the core of the epoch before `epoch` stay while they are active, slashed
/// ones until their exit epoch, so a departure frees a seat and adds no entry budget. The
/// target core is the best `CORE_SIZE`, by rank, of the core and of the candidates that are not
/// exiting. Its validators outside the core enter in rank order while the entry budget covers
/// their cost, each into a free seat or in place of the worst ranked validator of the core. An
/// entrant costs its effective balance, and twice that of the validator it displaces on top,
/// since a validator that leaves moves the quorum twice as much as one that enters.
///
/// The budget is the balance carried from the epoch before and the entry churn limit. What is
/// left of it is carried only if an entrant is waiting for it, so it stays below
/// `3 * MAX_EFFECTIVE_BALANCE_IZAR`. During an inactivity leak no validator enters a core
/// that still has validators: the core keeps its order, and the carried balance is not changed.
pub fn compute_core_indices_and_update_churn<E: EthSpec>(
    state: &mut BeaconState<E>,
    epoch: Epoch,
    spec: &ChainSpec,
) -> Result<Vec<u64>, BeaconStateError> {
    let previous_core = state.get_attesting_set(epoch.safe_sub(1)?)?.core().to_vec();

    // Core validators stay while active, slashed ones until their exit epoch.
    let mut core = Vec::with_capacity(previous_core.len());
    for validator_index in previous_core {
        if state
            .get_validator(validator_index as usize)?
            .is_active_at(epoch)
        {
            core.push(validator_index);
        }
    }

    // During an inactivity leak no validator enters a non-empty core.
    if state.is_in_inactivity_leak(state.previous_epoch(), spec)? && !core.is_empty() {
        return Ok(core);
    }
    let mut budget = state
        .core_entry_balance()?
        .safe_add(get_core_entry_churn_limit(state, spec)?)?;

    // The target core is the top of the core and the non-exiting candidates.
    let mut sorted_core = core.clone();
    sorted_core.sort_unstable();
    let in_core = |validator_index: &u64| sorted_core.binary_search(validator_index).is_ok();
    let outsiders = retain_non_exiting(
        state,
        state
            .get_attesting_candidates(epoch)
            .into_iter()
            .map(|validator_index| validator_index as u64)
            .filter(|validator_index| !in_core(validator_index)),
        spec,
    )?;
    let seed = state.get_seed(epoch, Domain::Orbit, spec)?;
    let mut staying = sort_by_core_rank(state, seed, core.iter().copied(), spec)?;
    let ranked_outsiders = sort_by_core_rank(state, seed, outsiders.into_iter(), spec)?;
    let core_size = spec.core_size as usize;
    let mut target = staying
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
        // Each entrant takes a free seat or displaces the lowest-ranked core validator, which
        // counts twice.
        let mut cost = state.get_effective_balance(validator_index as usize)?;
        let displaced = if staying.len().safe_add(admitted.len())? >= core_size {
            staying.last().map(|(_, displaced_index)| *displaced_index)
        } else {
            None
        };
        if let Some(displaced_index) = displaced {
            cost.safe_add_assign(
                state
                    .get_effective_balance(displaced_index as usize)?
                    .safe_mul(2)?,
            )?;
        }
        if cost > budget {
            break;
        }
        if displaced.is_some() {
            staying.pop();
        }
        admitted.push((rank, validator_index));
        budget.safe_sub_assign(cost)?;
    }

    // The leftover budget is kept only while an entrant waits.
    *state.core_entry_balance_mut()? = if admitted.len() < entrants.len() {
        budget
    } else {
        0
    };

    staying.extend(admitted);
    staying.sort_unstable();
    Ok(staying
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
/// Izar state, those of its current epoch and of the next one, and an empty set for the previous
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

#[cfg(test)]
mod tests {
    use super::*;
    use types::{ForkName, MinimalEthSpec, Validator, test_utils::izar::empty_izar_state_bytes};

    type E = MinimalEthSpec;
    const ETH: u64 = 1_000_000_000;

    fn fixture(balances: impl Iterator<Item = u64>) -> (BeaconState<E>, ChainSpec) {
        let spec = ForkName::Izar.make_genesis_spec(E::default_spec());
        let mut state = BeaconState::<E>::from_ssz_bytes(&empty_izar_state_bytes(), &spec).unwrap();
        *state.core_entry_balance_mut().unwrap() = 0;
        for balance in balances {
            state
                .validators_mut()
                .push(Validator {
                    effective_balance: balance * ETH,
                    activation_epoch: E::genesis_epoch(),
                    max_effective_balance: spec.max_effective_balance_izar,
                    ..Validator::default()
                })
                .unwrap();
        }
        (state, spec)
    }

    #[test]
    fn deposit_creates_once_and_top_up_preserves_address_threshold_and_vrf_root() {
        use types::{Address, Slot, XmssPublicKey};
        let (mut state, spec) = fixture(std::iter::empty());
        let mut deposit = PendingDeposit {
            pubkey: xmss_deposit_pubkey(&XmssPublicKey::from([3; 40])),
            withdrawal_credentials: Hash256::ZERO,
            signature: bls::SignatureBytes::deserialize(&[9; 96]).unwrap(),
            amount: 40 * ETH,
            slot: Slot::new(0),
        };
        assert!(
            apply_pending_deposit_izar(&mut state, &deposit, &spec)
                .unwrap()
                .is_none()
        );
        deposit.withdrawal_credentials[0] = 2;
        deposit.withdrawal_credentials[1] = 64;
        deposit.withdrawal_credentials[12..].fill(4);
        assert_eq!(
            apply_pending_deposit_izar(&mut state, &deposit, &spec).unwrap(),
            Some(0)
        );
        deposit.signature = bls::SignatureBytes::empty();
        deposit.withdrawal_credentials = Hash256::ZERO;
        assert!(
            apply_pending_deposit_izar(&mut state, &deposit, &spec)
                .unwrap()
                .is_none()
        );
        let v = state.get_validator(0).unwrap();
        assert_eq!(state.validators().len(), 1);
        assert_eq!(state.get_balance(0).unwrap(), 80 * ETH);
        assert_eq!(v.execution_address, Address::repeat_byte(4));
        assert_eq!(v.max_effective_balance, 64 * ETH);
        assert_eq!(v.vrf_root, types::VrfRoot::repeat_byte(9));
    }

    #[test]
    fn first_two_sets_match_independent_shuffle() {
        let (mut state, spec) = fixture(std::iter::repeat_n(32, 16_000));
        initialize_attesting_sets(&mut state, &spec).unwrap();
        // SHA256 of the little-endian indices, core followed by orbit, computed from
        // the v1.7.2 Python algorithm with a zero RANDAO mix and minimal shuffle rounds.
        let expected = [
            [
                233, 71, 137, 13, 153, 8, 165, 248, 134, 116, 155, 49, 249, 221, 161, 170, 78, 184,
                94, 41, 203, 107, 9, 200, 171, 78, 139, 241, 216, 190, 85, 49,
            ],
            [
                202, 32, 203, 220, 25, 82, 181, 101, 117, 53, 174, 79, 57, 151, 49, 239, 77, 68,
                247, 169, 216, 142, 94, 8, 141, 230, 180, 178, 117, 151, 177, 49,
            ],
        ];
        for (epoch, digest) in expected.into_iter().enumerate() {
            let set = state.get_attesting_set(Epoch::new(epoch as u64)).unwrap();
            assert_eq!(set.core().len(), 7168);
            assert_eq!(set.orbit().len(), 1024);
            assert_eq!(set.orbit_candidate_count, 8832);
            assert!(set.orbit().iter().all(|i| !set.is_core(*i)));
            let bytes = set
                .core()
                .iter()
                .chain(set.orbit().iter())
                .flat_map(|i| i.to_le_bytes())
                .collect::<Vec<_>>();
            assert_eq!(hash_fixed(&bytes), digest);
        }
    }

    #[test]
    fn no_entrant_during_leak_and_displacement_costs_twice_the_incumbent() {
        let (mut state, mut spec) = fixture([32, 8192, 4096].into_iter());
        spec.core_size = 1;
        spec.min_per_epoch_churn_limit_electra = 64 * ETH;
        spec.churn_limit_quotient_gloas = 1 << 40;
        state.get_validator_mut(1).unwrap().activation_epoch = Epoch::new(2);
        state.get_validator_mut(2).unwrap().slashed = true;
        initialize_attesting_sets(&mut state, &spec).unwrap();
        let epoch = Epoch::new(2);
        let compute = |s: &mut BeaconState<E>| {
            compute_core_indices_and_update_churn(s, epoch, &spec).unwrap()
        };
        let carry = 8192 * ETH - 1;
        *state.core_entry_balance_mut().unwrap() = carry;
        *state.slot_mut() =
            Epoch::new(spec.min_epochs_to_inactivity_penalty + 2).start_slot(E::slots_per_epoch());
        assert_eq!(compute(&mut state), vec![0]);
        assert_eq!(state.core_entry_balance().unwrap(), carry);
        *state.slot_mut() = spec.genesis_slot;
        assert_eq!(compute(&mut state), vec![0]);
        assert_eq!(state.core_entry_balance().unwrap(), carry + 64 * ETH);
        *state.core_entry_balance_mut().unwrap() = carry + 1;
        assert_eq!(compute(&mut state), vec![1]);
        assert_eq!(state.core_entry_balance().unwrap(), 0);
    }
    #[test]
    fn first_two_duty_schedules_match_independent_selection() {
        let (mut state, mut spec) = fixture(
            [8192, 4096, 3072, 2048, 512, 256, 128, 32]
                .into_iter()
                .cycle()
                .take(64),
        );
        spec.core_size = 16;
        spec.orbit_size = 8;
        for i in [3, 27] {
            state.get_validator_mut(i).unwrap().slashed = true;
        }
        initialize_attesting_sets(&mut state, &spec).unwrap();
        let balances = state
            .validators()
            .iter()
            .map(|v| v.effective_balance)
            .collect::<Vec<_>>();
        // SHA256 of all proposer indices, shuffled committee indices and PTC members,
        // in slot order as little-endian uint64s, from the Python selection algorithm.
        let expected = [
            [
                127, 94, 35, 11, 237, 165, 209, 123, 11, 95, 222, 194, 47, 214, 229, 70, 225, 117,
                23, 86, 172, 224, 126, 197, 150, 199, 167, 9, 136, 178, 119, 217,
            ],
            [
                179, 199, 250, 217, 192, 240, 192, 135, 20, 120, 96, 202, 213, 27, 15, 119, 116,
                51, 163, 184, 103, 1, 44, 47, 140, 223, 191, 202, 184, 85, 227, 61,
            ],
        ];
        for (i, digest) in expected.into_iter().enumerate() {
            let epoch = Epoch::new(i as u64);
            let cache = types::CommitteeCache::initialized(&state, epoch, &spec).unwrap();
            let mut indices = state.compute_beacon_proposer_indices(epoch, &spec).unwrap();
            if i == 0 {
                // Proposers may be active validators outside both the core and orbit.
                assert!(indices.iter().any(|p| !cache.shuffling().contains(p)));
            }
            indices.extend_from_slice(cache.shuffling());
            for slot in epoch.slot_iter(E::slots_per_epoch()) {
                let ptc = state
                    .compute_ptc_with_cache(slot, &cache, &balances, &spec)
                    .unwrap();
                assert_eq!(ptc.0.len(), E::ptc_size_izar());
                indices.extend(ptc);
            }
            let bytes = indices
                .iter()
                .flat_map(|i| (*i as u64).to_le_bytes())
                .collect::<Vec<_>>();
            assert_eq!(hash_fixed(&bytes), digest);
        }
    }
    #[test]
    fn recompute_balances_after_attestations_slashing_and_missed_slots() {
        use crate::common::update_progressive_balances_cache::{
            initialize_progressive_balances_cache, update_progressive_balances_on_attestation,
            update_progressive_balances_on_epoch_transition,
            update_progressive_balances_on_slashing,
        };
        use types::consts::altair::TIMELY_TARGET_FLAG_INDEX;
        let (mut state, mut spec) = fixture(std::iter::repeat_n(32, 8));
        spec.core_size = 3;
        spec.orbit_size = 2;
        initialize_attesting_sets(&mut state, &spec).unwrap();
        let epoch = E::genesis_epoch();
        let set = state.get_attesting_set(epoch).unwrap().clone();
        assert_eq!(state.get_total_active_stake(&spec).unwrap(), 256 * ETH);
        assert_eq!(
            state.compute_total_active_balance_slow(&spec).unwrap(),
            160 * ETH
        );
        assert_eq!(set.scale_orbit_amount(3).unwrap(), 7);
        // Allocate zeroed participation for both epochs.
        state.rotate_participation_flags().unwrap();
        state.rotate_participation_flags().unwrap();
        let check = |state: &BeaconState<E>| {
            let mut rebuilt = state.clone();
            *rebuilt.progressive_balances_cache_mut() = Default::default();
            initialize_progressive_balances_cache(&mut rebuilt, &spec).unwrap();
            assert_eq!(
                state.progressive_balances_cache(),
                rebuilt.progressive_balances_cache()
            );
        };
        initialize_progressive_balances_cache(&mut state, &spec).unwrap();
        for i in set.validator_indices() {
            state
                .current_epoch_participation_mut()
                .unwrap()
                .get_mut(i)
                .unwrap()
                .add_flag(TIMELY_TARGET_FLAG_INDEX)
                .unwrap();
            update_progressive_balances_on_attestation(
                &mut state,
                epoch,
                TIMELY_TARGET_FLAG_INDEX,
                32 * ETH,
                false,
                set.is_core(i as u64),
            )
            .unwrap();
        }
        check(&state);
        assert_eq!(
            state
                .progressive_balances_cache()
                .current_epoch_core_target_attesting_balance()
                .unwrap(),
            96 * ETH
        );
        for i in [set.core().first().unwrap(), set.orbit().first().unwrap()] {
            state.get_validator_mut(*i as usize).unwrap().slashed = true;
            update_progressive_balances_on_slashing(&mut state, *i as usize, 32 * ETH).unwrap();
            check(&state);
        }
        for e in [1, 2] {
            update_progressive_balances_on_epoch_transition(&mut state, &spec).unwrap();
            state.rotate_participation_flags().unwrap();
            *state.slot_mut() = Epoch::new(e).start_slot(E::slots_per_epoch());
            check(&state);
        }
    }

    #[test]
    fn orbit_cannot_replace_a_missing_core_vote() {
        use crate::common::update_progressive_balances_cache::initialize_progressive_balances_cache;
        use crate::per_epoch_processing::altair::process_justification_and_finalization;
        use types::consts::altair::TIMELY_TARGET_FLAG_INDEX;
        let (mut state, mut spec) = fixture(std::iter::repeat_n(32, 9));
        spec.core_size = 3;
        spec.orbit_size = 6;
        let epoch = Epoch::new(2);
        *state.slot_mut() = epoch.end_slot(E::slots_per_epoch());
        initialize_attesting_sets(&mut state, &spec).unwrap();
        state.rotate_participation_flags().unwrap();
        state.rotate_participation_flags().unwrap();
        let set = state.get_attesting_set(epoch).unwrap().clone();
        let vote = |state: &mut BeaconState<E>, i: u64| {
            state
                .current_epoch_participation_mut()
                .unwrap()
                .get_mut(i as usize)
                .unwrap()
                .add_flag(TIMELY_TARGET_FLAG_INDEX)
                .unwrap();
        };
        for i in set.orbit().iter() {
            vote(&mut state, *i);
        }
        vote(&mut state, *set.core().first().unwrap());
        initialize_progressive_balances_cache(&mut state, &spec).unwrap();
        let result = process_justification_and_finalization(&state, &spec).unwrap();
        assert_eq!(
            result.current_justified_checkpoint().epoch,
            E::genesis_epoch()
        );
        vote(&mut state, *set.core().get(1).unwrap());
        *state.progressive_balances_cache_mut() = Default::default();
        initialize_progressive_balances_cache(&mut state, &spec).unwrap();
        let result = process_justification_and_finalization(&state, &spec).unwrap();
        assert_eq!(result.current_justified_checkpoint().epoch, epoch);
    }
}
