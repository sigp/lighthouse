#[cfg(feature = "arbitrary")]
use arbitrary::Arbitrary;
use safe_arith::SafeArith;

use crate::{
    attestation::ParticipationFlags,
    core::consts::altair::{
        NUM_FLAG_INDICES, TIMELY_HEAD_FLAG_INDEX, TIMELY_SOURCE_FLAG_INDEX,
        TIMELY_TARGET_FLAG_INDEX,
    },
    core::{ChainSpec, Epoch, EthSpec},
    state::{Balance, BeaconState, BeaconStateError},
};

/// This cache keeps track of the accumulated target attestation balance for the current & previous
/// epochs. The cached values can be utilised by fork choice to calculate unrealized justification
/// and finalization instead of converting epoch participation arrays to balances for each block we
/// process.
#[cfg_attr(feature = "arbitrary", derive(Arbitrary))]
#[derive(Default, Debug, PartialEq, Clone)]
pub struct ProgressiveBalancesCache {
    inner: Option<Inner>,
}

#[cfg_attr(feature = "arbitrary", derive(Arbitrary))]
#[derive(Debug, PartialEq, Clone)]
struct Inner {
    pub current_epoch: Epoch,
    pub previous_epoch_cache: EpochTotalBalances,
    pub current_epoch_cache: EpochTotalBalances,
}

/// The participation of a validator at an epoch as the totals of the epoch count it.
///
/// Before Izar the flags are those of the validator, and its target vote justifies. From Izar on a
/// validator outside the attesting set of the epoch counts with no flag, whatever the state
/// holds for it, and only the target votes of the core justify. See
/// `BeaconState::counted_participation`.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct CountedParticipation {
    pub flags: ParticipationFlags,
    pub is_core: bool,
}

/// Caches the participation values for one epoch (either the previous or current).
#[cfg_attr(feature = "arbitrary", derive(Arbitrary))]
#[derive(PartialEq, Debug, Clone)]
pub struct EpochTotalBalances {
    /// Stores the sum of the balances for all validators in `self.unslashed_participating_indices`
    /// for all flags in `NUM_FLAG_INDICES`.
    ///
    /// A flag balance is only incremented if a validator is in that flag set.
    pub total_flag_balances: [Balance; NUM_FLAG_INDICES],
    /// The part of the timely target balance that justification counts: the balance of the
    /// unslashed validators with the timely target flag whose target votes justify. From Izar on
    /// these are the validators of the core of the epoch (the spec's
    /// `process_justification_and_finalization`); before Izar every attesting validator.
    pub core_target_balance: Balance,
}

impl EpochTotalBalances {
    pub fn new(spec: &ChainSpec) -> Self {
        let zero_balance = Balance::zero(spec.effective_balance_increment);

        Self {
            total_flag_balances: [zero_balance; NUM_FLAG_INDICES],
            core_target_balance: zero_balance,
        }
    }

    /// Returns the total balance of attesters who have `flag_index` set.
    pub fn total_flag_balance(&self, flag_index: usize) -> Result<u64, BeaconStateError> {
        self.total_flag_balances
            .get(flag_index)
            .map(Balance::get)
            .ok_or(BeaconStateError::InvalidFlagIndex(flag_index))
    }

    /// Returns the raw total balance of attesters who have `flag_index` set.
    pub fn total_flag_balance_raw(&self, flag_index: usize) -> Result<Balance, BeaconStateError> {
        self.total_flag_balances
            .get(flag_index)
            .copied()
            .ok_or(BeaconStateError::InvalidFlagIndex(flag_index))
    }

    /// Counts the flag at `flag_index` of an attesting validator. `is_core` says whether the
    /// target votes of the validator justify at the epoch of these totals.
    pub fn on_new_attestation(
        &mut self,
        is_slashed: bool,
        is_core: bool,
        flag_index: usize,
        validator_effective_balance: u64,
    ) -> Result<(), BeaconStateError> {
        if is_slashed {
            return Ok(());
        }
        let balance = self
            .total_flag_balances
            .get_mut(flag_index)
            .ok_or(BeaconStateError::InvalidFlagIndex(flag_index))?;
        balance.safe_add_assign(validator_effective_balance)?;
        if is_core && flag_index == TIMELY_TARGET_FLAG_INDEX {
            self.core_target_balance
                .safe_add_assign(validator_effective_balance)?;
        }
        Ok(())
    }

    /// Removes a validator with `participation_flags` from the totals. The flags are those that
    /// the totals count: none for a validator that does not attest at the epoch of these
    /// totals. `is_core` says whether its target votes justify at that epoch.
    pub fn on_slashing(
        &mut self,
        participation_flags: ParticipationFlags,
        is_core: bool,
        validator_effective_balance: u64,
    ) -> Result<(), BeaconStateError> {
        for flag_index in 0..NUM_FLAG_INDICES {
            if participation_flags.has_flag(flag_index)? {
                self.total_flag_balances
                    .get_mut(flag_index)
                    .ok_or(BeaconStateError::InvalidFlagIndex(flag_index))?
                    .safe_sub_assign(validator_effective_balance)?;
                if is_core && flag_index == TIMELY_TARGET_FLAG_INDEX {
                    self.core_target_balance
                        .safe_sub_assign(validator_effective_balance)?;
                }
            }
        }
        Ok(())
    }

    /// Adjusts the totals for a change of the effective balance of a validator with
    /// `current_epoch_participation_flags`. The flags are those that the totals count: none for
    /// a validator that does not attest at the epoch of these totals. `is_core` says whether
    /// its target votes justify at that epoch.
    pub fn on_effective_balance_change(
        &mut self,
        is_slashed: bool,
        is_core: bool,
        current_epoch_participation_flags: ParticipationFlags,
        old_effective_balance: u64,
        new_effective_balance: u64,
    ) -> Result<(), BeaconStateError> {
        // If the validator is slashed then we should not update the effective balance, because this
        // validator's effective balance has already been removed from the totals.
        if is_slashed {
            return Ok(());
        }
        for flag_index in 0..NUM_FLAG_INDICES {
            if current_epoch_participation_flags.has_flag(flag_index)? {
                let total = self
                    .total_flag_balances
                    .get_mut(flag_index)
                    .ok_or(BeaconStateError::InvalidFlagIndex(flag_index))?;
                let core_target_balance = (is_core && flag_index == TIMELY_TARGET_FLAG_INDEX)
                    .then_some(&mut self.core_target_balance);
                for total in std::iter::once(total).chain(core_target_balance) {
                    if new_effective_balance > old_effective_balance {
                        total.safe_add_assign(
                            new_effective_balance.safe_sub(old_effective_balance)?,
                        )?;
                    } else {
                        total.safe_sub_assign(
                            old_effective_balance.safe_sub(new_effective_balance)?,
                        )?;
                    }
                }
            }
        }
        Ok(())
    }
}

impl ProgressiveBalancesCache {
    pub fn initialize(
        &mut self,
        current_epoch: Epoch,
        previous_epoch_cache: EpochTotalBalances,
        current_epoch_cache: EpochTotalBalances,
    ) {
        self.inner = Some(Inner {
            current_epoch,
            previous_epoch_cache,
            current_epoch_cache,
        });
    }

    pub fn is_initialized(&self) -> bool {
        self.inner.is_some()
    }

    pub fn is_initialized_at(&self, epoch: Epoch) -> bool {
        self.inner
            .as_ref()
            .is_some_and(|inner| inner.current_epoch == epoch)
    }

    /// When a new target attestation has been processed, we update the cached
    /// `current_epoch_target_attesting_balance` to include the validator effective balance.
    /// If the epoch is neither the current epoch nor the previous epoch, an error is returned.
    ///
    /// `is_core` says whether the target votes of the validator justify at `epoch`: whether it
    /// is in the core of `epoch` from Izar on, `true` before.
    pub fn on_new_attestation(
        &mut self,
        epoch: Epoch,
        is_slashed: bool,
        is_core: bool,
        flag_index: usize,
        validator_effective_balance: u64,
    ) -> Result<(), BeaconStateError> {
        let cache = self.get_inner_mut()?;

        if epoch == cache.current_epoch {
            cache.current_epoch_cache.on_new_attestation(
                is_slashed,
                is_core,
                flag_index,
                validator_effective_balance,
            )?;
        } else if epoch.safe_add(1)? == cache.current_epoch {
            cache.previous_epoch_cache.on_new_attestation(
                is_slashed,
                is_core,
                flag_index,
                validator_effective_balance,
            )?;
        } else {
            return Err(BeaconStateError::ProgressiveBalancesCacheInconsistent);
        }

        Ok(())
    }

    /// When a validator is slashed, we reduce the `current_epoch_target_attesting_balance` by the
    /// validator's effective balance to exclude the validator weight.
    ///
    /// The participation of an epoch is that which the totals of the epoch count, see
    /// [`CountedParticipation`].
    pub fn on_slashing(
        &mut self,
        previous_epoch_participation: CountedParticipation,
        current_epoch_participation: CountedParticipation,
        effective_balance: u64,
    ) -> Result<(), BeaconStateError> {
        let cache = self.get_inner_mut()?;
        cache.previous_epoch_cache.on_slashing(
            previous_epoch_participation.flags,
            previous_epoch_participation.is_core,
            effective_balance,
        )?;
        cache.current_epoch_cache.on_slashing(
            current_epoch_participation.flags,
            current_epoch_participation.is_core,
            effective_balance,
        )?;
        Ok(())
    }

    /// When a current epoch target attester has its effective balance changed, we adjust the
    /// its share of the target attesting balance in the cache.
    ///
    /// The participation is that which the totals of the current epoch count, see
    /// [`CountedParticipation`].
    pub fn on_effective_balance_change(
        &mut self,
        is_slashed: bool,
        current_epoch_participation: CountedParticipation,
        old_effective_balance: u64,
        new_effective_balance: u64,
    ) -> Result<(), BeaconStateError> {
        let cache = self.get_inner_mut()?;
        cache.current_epoch_cache.on_effective_balance_change(
            is_slashed,
            current_epoch_participation.is_core,
            current_epoch_participation.flags,
            old_effective_balance,
            new_effective_balance,
        )?;
        Ok(())
    }

    /// On epoch transition, the balance from current epoch is shifted to previous epoch, and the
    /// current epoch balance is reset to 0.
    pub fn on_epoch_transition(&mut self, spec: &ChainSpec) -> Result<(), BeaconStateError> {
        let cache = self.get_inner_mut()?;
        cache.current_epoch.safe_add_assign(1)?;
        cache.previous_epoch_cache = std::mem::replace(
            &mut cache.current_epoch_cache,
            EpochTotalBalances::new(spec),
        );
        Ok(())
    }

    pub fn previous_epoch_flag_attesting_balance(
        &self,
        flag_index: usize,
    ) -> Result<u64, BeaconStateError> {
        self.get_inner()?
            .previous_epoch_cache
            .total_flag_balance(flag_index)
    }

    pub fn current_epoch_flag_attesting_balance(
        &self,
        flag_index: usize,
    ) -> Result<u64, BeaconStateError> {
        self.get_inner()?
            .current_epoch_cache
            .total_flag_balance(flag_index)
    }

    pub fn previous_epoch_source_attesting_balance(&self) -> Result<u64, BeaconStateError> {
        self.previous_epoch_flag_attesting_balance(TIMELY_SOURCE_FLAG_INDEX)
    }

    pub fn previous_epoch_target_attesting_balance(&self) -> Result<u64, BeaconStateError> {
        self.previous_epoch_flag_attesting_balance(TIMELY_TARGET_FLAG_INDEX)
    }

    pub fn previous_epoch_head_attesting_balance(&self) -> Result<u64, BeaconStateError> {
        self.previous_epoch_flag_attesting_balance(TIMELY_HEAD_FLAG_INDEX)
    }

    pub fn current_epoch_source_attesting_balance(&self) -> Result<u64, BeaconStateError> {
        self.current_epoch_flag_attesting_balance(TIMELY_SOURCE_FLAG_INDEX)
    }

    pub fn current_epoch_target_attesting_balance(&self) -> Result<u64, BeaconStateError> {
        self.current_epoch_flag_attesting_balance(TIMELY_TARGET_FLAG_INDEX)
    }

    pub fn current_epoch_head_attesting_balance(&self) -> Result<u64, BeaconStateError> {
        self.current_epoch_flag_attesting_balance(TIMELY_HEAD_FLAG_INDEX)
    }

    /// The balance of the unslashed validators with the timely target flag of the previous
    /// epoch whose target votes justify: from Izar on those of the core of that epoch.
    pub fn previous_epoch_core_target_attesting_balance(&self) -> Result<u64, BeaconStateError> {
        Ok(self
            .get_inner()?
            .previous_epoch_cache
            .core_target_balance
            .get())
    }

    /// The balance of the unslashed validators with the timely target flag of the current
    /// epoch whose target votes justify: from Izar on those of the core of that epoch.
    pub fn current_epoch_core_target_attesting_balance(&self) -> Result<u64, BeaconStateError> {
        Ok(self
            .get_inner()?
            .current_epoch_cache
            .core_target_balance
            .get())
    }

    fn get_inner_mut(&mut self) -> Result<&mut Inner, BeaconStateError> {
        self.inner
            .as_mut()
            .ok_or(BeaconStateError::ProgressiveBalancesCacheNotInitialized)
    }

    fn get_inner(&self) -> Result<&Inner, BeaconStateError> {
        self.inner
            .as_ref()
            .ok_or(BeaconStateError::ProgressiveBalancesCacheNotInitialized)
    }
}

/// `ProgressiveBalancesCache` is only enabled from `Altair` as it uses Altair-specific logic.
pub fn is_progressive_balances_enabled<E: EthSpec>(state: &BeaconState<E>) -> bool {
    state.fork_name_unchecked().altair_enabled()
}
