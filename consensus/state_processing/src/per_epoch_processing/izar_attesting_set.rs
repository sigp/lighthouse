use ethereum_hashing::hash;
use milhouse::ProgressiveList;
use safe_arith::SafeArith;
use std::{cmp::Reverse, collections::HashSet};
use swap_or_not_shuffle::compute_shuffled_index;
use typenum::Unsigned;
use types::{
    AttestingSet, AttestingSetIndices, BeaconState, BeaconStateError, ChainSpec, Domain, Epoch,
    EthSpec, Hash256, ValidatorIzar,
};

/// Balance limits for entering and exiting the active and consensus-weighted sets.
pub struct IzarChurnLimits {
    pub activation: u64,
    pub exit: u64,
    pub consolidation: u64,
    pub core_entry: u64,
}

impl IzarChurnLimits {
    pub fn from_core_balance(
        core_balance: u64,
        spec: &ChainSpec,
    ) -> Result<Self, BeaconStateError> {
        let minimum = spec.min_per_epoch_churn_limit_electra;
        let increment = spec.effective_balance_increment;
        let round_down = |balance: u64| balance.safe_sub(balance.safe_rem(increment)?);
        Ok(Self {
            activation: round_down(
                core_balance
                    .safe_div(spec.activation_churn_limit_quotient_izar)?
                    .max(minimum),
            )?,
            exit: round_down(
                core_balance
                    .safe_div(spec.churn_limit_quotient_gloas)?
                    .max(minimum),
            )?,
            consolidation: round_down(
                core_balance.safe_div(spec.consolidation_churn_limit_quotient)?,
            )?,
            core_entry: round_down(
                core_balance
                    .safe_div(spec.core_entry_churn_limit_quotient)?
                    .max(minimum),
            )?,
        })
    }
}

#[derive(Debug, PartialEq, Eq)]
pub struct CoreUpdate {
    pub indices: Vec<u64>,
    pub entry_balance: u64,
}

/// Compute the next core and its unspent entry balance. The seed is the next epoch's orbit seed.
pub fn update_core<U: milhouse::UpdateMap<ValidatorIzar>>(
    validators: &ProgressiveList<ValidatorIzar, U>,
    previous_core: &[u64],
    epoch: Epoch,
    orbit_seed: Hash256,
    entry_balance: u64,
    limits: &IzarChurnLimits,
    inactivity_leak: bool,
    spec: &ChainSpec,
) -> Result<CoreUpdate, BeaconStateError> {
    let lookup = |index: u64| {
        validators
            .get(index as usize)
            .ok_or(BeaconStateError::UnknownValidator(index as usize))
    };
    let active = |validator: &ValidatorIzar| {
        validator.activation_epoch <= epoch && epoch < validator.exit_epoch
    };
    let mut incumbents = HashSet::with_capacity(previous_core.len());
    for &index in previous_core {
        if active(lookup(index)?) {
            incumbents.insert(index);
        }
    }
    if inactivity_leak && !incumbents.is_empty() {
        let mut indices = incumbents.into_iter().collect::<Vec<_>>();
        indices.sort_unstable();
        return Ok(CoreUpdate {
            indices,
            entry_balance,
        });
    }

    let core_size = spec.core_size as usize;
    let mut budget = entry_balance.safe_add(limits.core_entry)?;
    let mut ranked = Vec::new();
    for (index, validator) in validators.iter().enumerate() {
        let index = index as u64;
        if incumbents.contains(&index)
            || (active(validator)
                && !validator.slashed
                && validator.exit_epoch == spec.far_future_epoch)
        {
            ranked.push(rank(validator.effective_balance, index, orbit_seed)?);
        }
    }
    ranked.sort_unstable();

    let mut staying = ranked
        .iter()
        .filter_map(|&(_, _, index)| incumbents.contains(&index).then_some(index))
        .collect::<Vec<_>>();
    let mut admitted = Vec::new();
    let mut entrant_waiting = false;
    for &(_, _, index) in ranked.iter().take(core_size) {
        if incumbents.contains(&index) {
            continue;
        }
        let mut cost = lookup(index)?.effective_balance;
        let displaces = staying.len().safe_add(admitted.len())? >= core_size;
        if displaces {
            let displaced = *staying
                .last()
                .ok_or(BeaconStateError::IncorrectStateVariant)?;
            cost = cost.safe_add(lookup(displaced)?.effective_balance.safe_mul(2)?)?;
        }
        if cost > budget {
            entrant_waiting = true;
            break;
        }
        if displaces {
            staying.pop();
        }
        admitted.push(index);
        budget = budget.safe_sub(cost)?;
    }

    staying.extend(admitted);
    staying.sort_unstable();
    Ok(CoreUpdate {
        indices: staying,
        entry_balance: if entrant_waiting { budget } else { 0 },
    })
}

fn rank(
    effective_balance: u64,
    index: u64,
    seed: Hash256,
) -> Result<(Reverse<u64>, u64, u64), BeaconStateError> {
    let mut preimage = [0; 40];
    let (seed_bytes, index_bytes) = preimage.split_at_mut(32);
    seed_bytes.copy_from_slice(seed.as_slice());
    index_bytes.copy_from_slice(&index.to_le_bytes());
    let digest = hash(&preimage);
    let tie_breaker = digest
        .get(..8)
        .and_then(|bytes| bytes.try_into().ok())
        .map(u64::from_le_bytes)
        .ok_or(BeaconStateError::IncorrectStateVariant)?;
    Ok((Reverse(effective_balance), tie_breaker, index))
}

fn ranked_core<E: EthSpec>(
    state: &BeaconState<E>,
    epoch: Epoch,
    spec: &ChainSpec,
) -> Result<Vec<u64>, BeaconStateError> {
    let seed = state.get_seed(epoch, Domain::Orbit, spec)?;
    let mut ranked = Vec::new();
    for index in state.get_attesting_candidates(epoch) {
        let validator = state.get_validator_record(index)?;
        if validator.exit_epoch() == spec.far_future_epoch {
            ranked.push(rank(validator.effective_balance(), index as u64, seed)?);
        }
    }
    ranked.sort_unstable();
    let mut core = ranked
        .into_iter()
        .take(spec.core_size_at_epoch::<E>(epoch)? as usize)
        .map(|(_, _, index)| index)
        .collect::<Vec<_>>();
    core.sort_unstable();
    Ok(core)
}

pub fn initialize_attesting_sets<E: EthSpec>(
    state: &mut BeaconState<E>,
    spec: &ChainSpec,
) -> Result<(), BeaconStateError> {
    let epoch = state.current_epoch();
    let mut core = ranked_core(state, epoch, spec)?;

    if epoch > E::genesis_epoch() {
        set_attesting_set(
            state,
            AttestingSet {
                epoch: epoch.safe_sub(1)?,
                ..AttestingSet::default()
            },
        )?;
    }

    let set = compute_attesting_set(state, epoch, core.clone(), spec)?;
    set_attesting_set(state, set)?;

    let next_epoch = epoch.safe_add(1)?;
    if spec.core_size_cycle_epochs > 1
        && next_epoch.as_u64().safe_rem(spec.core_size_hold_epochs)? == 0
    {
        core = ranked_core(state, next_epoch, spec)?;
    }
    let set = compute_attesting_set(state, next_epoch, core, spec)?;
    set_attesting_set(state, set)
}

pub fn process_attesting_set_update<E: EthSpec>(
    state: &mut BeaconState<E>,
    spec: &ChainSpec,
) -> Result<(), BeaconStateError> {
    let current_epoch = state.current_epoch();
    let epoch = current_epoch
        .safe_add(spec.min_seed_lookahead)?
        .safe_add(1)?;
    let (core, new_entry_balance) = if spec.core_size_cycle_epochs == 1 {
        let previous_core = &state.get_attesting_set(epoch.safe_sub(1)?)?.core;
        let seed = state.get_seed(epoch, Domain::Orbit, spec)?;
        let limits = IzarChurnLimits::from_core_balance(state.get_total_core_balance(spec)?, spec)?;
        let update = update_core(
            state.validators_izar()?,
            previous_core.as_slice(),
            epoch,
            seed,
            state.core_entry_balance()?,
            &limits,
            state.is_in_inactivity_leak(state.previous_epoch(), spec)?,
            spec,
        )?;
        (update.indices, Some(update.entry_balance))
    } else if epoch.as_u64().safe_rem(spec.core_size_hold_epochs)? == 0 {
        (ranked_core(state, epoch, spec)?, None)
    } else {
        let previous_core = &state.get_attesting_set(epoch.safe_sub(1)?)?.core;
        (previous_core.as_slice().to_vec(), None)
    };
    let set = compute_attesting_set(state, epoch, core, spec)?;
    set_attesting_set(state, set)?;
    if let Some(entry_balance) = new_entry_balance {
        *state.core_entry_balance_mut()? = entry_balance;
    }
    Ok(())
}

fn compute_attesting_set<E: EthSpec>(
    state: &BeaconState<E>,
    epoch: Epoch,
    core: Vec<u64>,
    spec: &ChainSpec,
) -> Result<AttestingSet<E>, BeaconStateError> {
    let candidates = state
        .get_attesting_candidates(epoch)
        .into_iter()
        .map(|index| index as u64)
        .filter(|index| core.binary_search(index).is_err())
        .collect::<Vec<_>>();
    let seed = state.get_seed(epoch, Domain::Orbit, spec)?;
    let orbit = sample_orbit(&candidates, seed, spec)?;
    Ok(AttestingSet {
        epoch,
        core: AttestingSetIndices::<E>::new(core)?,
        orbit: AttestingSetIndices::<E>::new(orbit)?,
        orbit_candidate_count: candidates.len() as u64,
    })
}

fn set_attesting_set<E: EthSpec>(
    state: &mut BeaconState<E>,
    set: AttestingSet<E>,
) -> Result<(), BeaconStateError> {
    let index = set
        .epoch
        .as_usize()
        .safe_rem(E::AttestingSetEpochs::to_usize())?;
    *state
        .attesting_sets_mut()?
        .get_mut(index)
        .ok_or(BeaconStateError::EpochOutOfBounds)? = set;
    Ok(())
}

/// Select orbit members without replacement from the ordered candidates outside the core.
pub fn sample_orbit(
    candidates: &[u64],
    orbit_seed: Hash256,
    spec: &ChainSpec,
) -> Result<Vec<u64>, BeaconStateError> {
    let size = (spec.orbit_size as usize).min(candidates.len());
    let mut orbit = Vec::with_capacity(size);
    for index in 0..size {
        let shuffled = compute_shuffled_index(
            index,
            candidates.len(),
            orbit_seed.as_slice(),
            spec.shuffle_round_count,
        )
        .ok_or(BeaconStateError::UnableToShuffle)?;
        orbit.push(
            *candidates
                .get(shuffled)
                .ok_or(BeaconStateError::ShuffleIndexOutOfBounds(shuffled))?,
        );
    }
    orbit.sort_unstable();
    Ok(orbit)
}

#[cfg(test)]
mod tests {
    use super::*;
    use types::{Address, Bytes40};

    fn validator(balance: u64) -> ValidatorIzar {
        ValidatorIzar {
            version: 3,
            pubkey: xmss::XmssPublicKey::empty(),
            vrf_root: Bytes40::ZERO,
            execution_address: Address::ZERO,
            max_effective_balance: 32_000_000_000,
            effective_balance: balance,
            slashed: false,
            activation_eligibility_epoch: Epoch::new(0),
            activation_epoch: Epoch::new(0),
            exit_epoch: Epoch::new(u64::MAX),
            withdrawable_epoch: Epoch::new(u64::MAX),
        }
    }

    #[test]
    fn core_entry_charges_departures_and_carries_budget_for_waiting_entrants() {
        let validators: ProgressiveList<ValidatorIzar> =
            ProgressiveList::new(vec![validator(5), validator(7), validator(2)]).unwrap();
        let limits = IzarChurnLimits {
            activation: 0,
            exit: 0,
            consolidation: 0,
            core_entry: 6,
        };
        let mut spec = ChainSpec::minimal();
        spec.core_size = 1;
        let run = |previous: &[u64], carry, leak| {
            update_core(
                &validators,
                previous,
                Epoch::new(1),
                Hash256::ZERO,
                carry,
                &limits,
                leak,
                &spec,
            )
            .unwrap()
        };

        assert_eq!(
            run(&[0], 10, false),
            CoreUpdate {
                indices: vec![0],
                entry_balance: 16
            }
        );
        assert_eq!(
            run(&[0], 11, false),
            CoreUpdate {
                indices: vec![1],
                entry_balance: 0
            }
        );
        assert_eq!(
            run(&[], 1, false),
            CoreUpdate {
                indices: vec![1],
                entry_balance: 0
            }
        );
        assert_eq!(
            run(&[0], 99, true),
            CoreUpdate {
                indices: vec![0],
                entry_balance: 99
            }
        );
        assert_eq!(
            run(&[1], 99, false),
            CoreUpdate {
                indices: vec![1],
                entry_balance: 0
            }
        );
    }

    #[test]
    fn orbit_samples_without_replacement_and_handles_small_candidate_sets() {
        let mut spec = ChainSpec::minimal();
        spec.orbit_size = 3;
        let seed = Hash256::repeat_byte(5);
        assert_eq!(sample_orbit(&[2, 5], seed, &spec).unwrap(), vec![2, 5]);
        assert!(sample_orbit(&[], seed, &spec).unwrap().is_empty());
        let orbit = sample_orbit(&[2, 3, 5, 7, 11], seed, &spec).unwrap();
        assert_eq!(orbit.len(), 3);
        assert!(orbit.windows(2).all(|pair| pair[0] < pair[1]));
        assert_eq!(orbit, sample_orbit(&[2, 3, 5, 7, 11], seed, &spec).unwrap());
    }
}
