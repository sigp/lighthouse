use bls::PublicKeyBytes;
use context_deserialize::context_deserialize;
use fixed_bytes::FixedBytesExtended;
use serde::{Deserialize, Serialize};
use ssz_derive::{Decode, Encode};
use superstruct::superstruct;
use tree_hash_derive::TreeHash;
use xmss::XmssPublicKey;

use crate::{
    BeaconStateError, ValidatorPubkey,
    attestation::Checkpoint,
    core::{Address, Bytes40, ChainSpec, Epoch, EthSpec, Hash256},
    fork::ForkName,
    state::BeaconState,
};

/// A validator record stored in a beacon state, selected by its fork.
#[superstruct(
    variants(Base, Izar),
    variant_attributes(
        derive(
            Debug,
            Clone,
            PartialEq,
            Eq,
            Serialize,
            Deserialize,
            Encode,
            Decode,
            TreeHash
        ),
        context_deserialize(ForkName),
        cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary)),
    ),
    specific_variant_attributes(Izar(tree_hash(
        struct_behaviour = "progressive_container",
        active_fields(1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1)
    ))),
    ref_attributes(derive(Debug, PartialEq, Eq)),
    cast_error(
        ty = "BeaconStateError",
        expr = "BeaconStateError::IncorrectStateVariant"
    ),
    partial_getter_error(
        ty = "BeaconStateError",
        expr = "BeaconStateError::IncorrectStateVariant"
    )
)]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Encode, TreeHash)]
#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
#[serde(untagged)]
#[ssz(enum_behaviour = "transparent")]
#[tree_hash(enum_behaviour = "transparent")]
pub struct ValidatorRecord {
    #[superstruct(only(Izar), partial_getter(copy))]
    #[serde(with = "serde_utils::quoted_u8")]
    pub version: u8,
    #[superstruct(only(Base), partial_getter(rename = "pubkey_bls"))]
    pub pubkey: PublicKeyBytes,
    #[superstruct(only(Izar), partial_getter(rename = "pubkey_xmss"))]
    pub pubkey: XmssPublicKey,
    #[superstruct(only(Base))]
    pub withdrawal_credentials: Hash256,
    #[superstruct(only(Izar), partial_getter(copy))]
    pub vrf_root: Bytes40,
    #[superstruct(only(Izar), partial_getter(copy))]
    #[serde(with = "serde_utils::address_hex")]
    pub execution_address: Address,
    #[superstruct(only(Izar), partial_getter(copy))]
    #[serde(with = "serde_utils::quoted_u64")]
    pub max_effective_balance: u64,
    #[superstruct(getter(copy))]
    #[serde(with = "serde_utils::quoted_u64")]
    pub effective_balance: u64,
    #[superstruct(getter(copy))]
    pub slashed: bool,
    #[superstruct(getter(copy))]
    pub activation_eligibility_epoch: Epoch,
    #[superstruct(getter(copy))]
    pub activation_epoch: Epoch,
    #[superstruct(getter(copy))]
    pub exit_epoch: Epoch,
    #[superstruct(getter(copy))]
    pub withdrawable_epoch: Epoch,
}

pub type Validator = ValidatorRecordBase;
pub type ValidatorIzar = ValidatorRecordIzar;

impl ValidatorRecordRef<'_> {
    pub fn cloned(self) -> ValidatorRecord {
        match self {
            Self::Base(v) => ValidatorRecord::Base(v.clone()),
            Self::Izar(v) => ValidatorRecord::Izar(v.clone()),
        }
    }

    pub fn pubkey(self) -> ValidatorPubkey {
        match self {
            Self::Base(v) => ValidatorPubkey::Bls(v.pubkey),
            Self::Izar(v) => ValidatorPubkey::Xmss(v.pubkey),
        }
    }

    pub fn is_active_at(self, epoch: Epoch) -> bool {
        self.activation_epoch() <= epoch && epoch < self.exit_epoch()
    }

    pub fn is_slashable_at(self, epoch: Epoch) -> bool {
        !self.slashed() && self.activation_epoch() <= epoch && epoch < self.withdrawable_epoch()
    }

    pub fn is_exited_at(self, epoch: Epoch) -> bool {
        self.exit_epoch() <= epoch
    }

    pub fn is_withdrawable_at(self, epoch: Epoch) -> bool {
        epoch >= self.withdrawable_epoch()
    }

    pub fn is_eligible_for_activation_queue(self, spec: &ChainSpec, fork: ForkName) -> bool {
        match self {
            Self::Base(v) => v.is_eligible_for_activation_queue(spec, fork),
            Self::Izar(v) => {
                v.activation_eligibility_epoch == spec.far_future_epoch
                    && v.effective_balance >= spec.min_activation_balance
            }
        }
    }

    pub fn is_eligible_for_activation<E: EthSpec>(
        self,
        state: &BeaconState<E>,
        spec: &ChainSpec,
    ) -> bool {
        self.is_eligible_for_activation_with_finalized_checkpoint(
            &state.finalized_checkpoint(),
            spec,
        )
    }

    pub fn is_eligible_for_activation_with_finalized_checkpoint(
        self,
        finalized_checkpoint: &Checkpoint,
        spec: &ChainSpec,
    ) -> bool {
        self.activation_eligibility_epoch() <= finalized_checkpoint.epoch
            && self.activation_epoch() == spec.far_future_epoch
    }

    pub fn could_be_eligible_for_activation_at(self, epoch: Epoch, spec: &ChainSpec) -> bool {
        self.activation_epoch() == spec.far_future_epoch
            && self.activation_eligibility_epoch() < epoch
    }

    pub fn has_compounding_withdrawal_credential(self, spec: &ChainSpec) -> bool {
        match self {
            Self::Base(v) => v.has_compounding_withdrawal_credential(spec),
            Self::Izar(v) => v.version == spec.compounding_withdrawal_prefix_byte,
        }
    }

    pub fn get_execution_withdrawal_address(self, spec: &ChainSpec) -> Option<Address> {
        match self {
            Self::Base(v) => v.get_execution_withdrawal_address(spec),
            Self::Izar(v) => (v.execution_address != Address::ZERO).then_some(v.execution_address),
        }
    }

    pub fn has_execution_withdrawal_credential(self, spec: &ChainSpec) -> bool {
        self.get_execution_withdrawal_address(spec).is_some()
    }

    pub fn get_max_effective_balance(self, spec: &ChainSpec, fork: ForkName) -> u64 {
        match self {
            Self::Base(v) => v.get_max_effective_balance(spec, fork),
            Self::Izar(v) => v.max_effective_balance,
        }
    }

    pub fn is_fully_withdrawable_validator(
        self,
        balance: u64,
        epoch: Epoch,
        spec: &ChainSpec,
        fork: ForkName,
    ) -> bool {
        match self {
            Self::Base(v) => v.is_fully_withdrawable_validator(balance, epoch, spec, fork),
            Self::Izar(v) => {
                v.execution_address != Address::ZERO && v.withdrawable_epoch <= epoch && balance > 0
            }
        }
    }

    pub fn is_partially_withdrawable_validator(
        self,
        balance: u64,
        spec: &ChainSpec,
        fork: ForkName,
    ) -> bool {
        match self {
            Self::Base(v) => v.is_partially_withdrawable_validator(balance, spec, fork),
            Self::Izar(v) => {
                v.execution_address != Address::ZERO
                    && v.effective_balance == v.max_effective_balance
                    && balance > v.max_effective_balance
            }
        }
    }
}

impl ValidatorRecordRefMut<'_> {
    pub fn mark_slashed(&mut self, withdrawable_epoch: Epoch) {
        match self {
            Self::Base(validator) => {
                validator.slashed = true;
                validator.withdrawable_epoch = withdrawable_epoch;
            }
            Self::Izar(validator) => {
                validator.slashed = true;
                validator.withdrawable_epoch = withdrawable_epoch;
            }
        }
    }

    pub fn set_exit_epochs(&mut self, exit_epoch: Epoch, withdrawable_epoch: Epoch) {
        match self {
            Self::Base(v) => {
                v.exit_epoch = exit_epoch;
                v.withdrawable_epoch = withdrawable_epoch;
            }
            Self::Izar(v) => {
                v.exit_epoch = exit_epoch;
                v.withdrawable_epoch = withdrawable_epoch;
            }
        }
    }
}

impl Validator {
    #[allow(clippy::arithmetic_side_effects)]
    pub fn from_deposit(
        pubkey: PublicKeyBytes,
        withdrawal_credentials: Hash256,
        amount: u64,
        fork_name: ForkName,
        spec: &ChainSpec,
    ) -> Self {
        let mut validator = Validator {
            pubkey,
            withdrawal_credentials,
            activation_eligibility_epoch: spec.far_future_epoch,
            activation_epoch: spec.far_future_epoch,
            exit_epoch: spec.far_future_epoch,
            withdrawable_epoch: spec.far_future_epoch,
            effective_balance: 0,
            slashed: false,
        };

        let max_effective_balance = validator.get_max_effective_balance(spec, fork_name);
        // safe math is unnecessary here since the spec.effective_balance_increment is never <= 0
        validator.effective_balance = std::cmp::min(
            amount - (amount % spec.effective_balance_increment),
            max_effective_balance,
        );

        validator
    }

    /// Returns `true` if the validator is considered active at some epoch.
    pub fn is_active_at(&self, epoch: Epoch) -> bool {
        self.activation_epoch <= epoch && epoch < self.exit_epoch
    }

    /// Returns `true` if the validator is slashable at some epoch.
    pub fn is_slashable_at(&self, epoch: Epoch) -> bool {
        !self.slashed && self.activation_epoch <= epoch && epoch < self.withdrawable_epoch
    }

    /// Returns `true` if the validator is considered exited at some epoch.
    pub fn is_exited_at(&self, epoch: Epoch) -> bool {
        self.exit_epoch <= epoch
    }

    /// Returns `true` if the validator is able to withdraw at some epoch.
    pub fn is_withdrawable_at(&self, epoch: Epoch) -> bool {
        epoch >= self.withdrawable_epoch
    }

    /// Returns `true` if the validator is eligible to join the activation queue.
    ///
    /// Calls the correct function depending on the provided `fork_name`.
    pub fn is_eligible_for_activation_queue(
        &self,
        spec: &ChainSpec,
        current_fork: ForkName,
    ) -> bool {
        if current_fork.electra_enabled() {
            self.is_eligible_for_activation_queue_electra(spec)
        } else {
            self.is_eligible_for_activation_queue_base(spec)
        }
    }

    /// Returns `true` if the validator is eligible to join the activation queue.
    ///
    /// Spec v0.12.1
    fn is_eligible_for_activation_queue_base(&self, spec: &ChainSpec) -> bool {
        self.activation_eligibility_epoch == spec.far_future_epoch
            && self.effective_balance == spec.max_effective_balance
    }

    /// Returns `true` if the validator is eligible to join the activation queue.
    ///
    /// Modified in electra as part of EIP 7251.
    fn is_eligible_for_activation_queue_electra(&self, spec: &ChainSpec) -> bool {
        self.activation_eligibility_epoch == spec.far_future_epoch
            && self.effective_balance >= spec.min_activation_balance
    }

    /// Returns `true` if the validator is eligible to be activated.
    pub fn is_eligible_for_activation<E: EthSpec>(
        &self,
        state: &BeaconState<E>,
        spec: &ChainSpec,
    ) -> bool {
        self.is_eligible_for_activation_with_finalized_checkpoint(
            &state.finalized_checkpoint(),
            spec,
        )
    }

    /// Returns `true` if the validator is eligible to be activated.
    pub fn is_eligible_for_activation_with_finalized_checkpoint(
        &self,
        finalized_checkpoint: &Checkpoint,
        spec: &ChainSpec,
    ) -> bool {
        // Placement in queue is finalized
        self.activation_eligibility_epoch <= finalized_checkpoint.epoch
        // Has not yet been activated
        && self.activation_epoch == spec.far_future_epoch
    }

    /// Returns `true` if the validator *could* be eligible for activation at `epoch`.
    ///
    /// Eligibility depends on finalization, so we assume best-possible finalization. This function
    /// returning true is a necessary but *not sufficient* condition for a validator to activate in
    /// the epoch transition at the end of `epoch`.
    pub fn could_be_eligible_for_activation_at(&self, epoch: Epoch, spec: &ChainSpec) -> bool {
        // Has not yet been activated
        self.activation_epoch == spec.far_future_epoch
        // Placement in queue could be finalized.
        //
        // NOTE: the epoch distance is 1 rather than 2 because we consider the activations that
        // occur at the *end* of `epoch`, after `process_justification_and_finalization` has already
        // updated the state's checkpoint.
        && self.activation_eligibility_epoch < epoch
    }

    /// Returns `true` if the validator has eth1 withdrawal credential.
    pub fn has_eth1_withdrawal_credential(&self, spec: &ChainSpec) -> bool {
        self.withdrawal_credentials
            .as_slice()
            .first()
            .map(|byte| *byte == spec.eth1_address_withdrawal_prefix_byte)
            .unwrap_or(false)
    }

    /// Check if ``validator`` has an 0x02 prefixed "compounding" withdrawal credential.
    pub fn has_compounding_withdrawal_credential(&self, spec: &ChainSpec) -> bool {
        is_compounding_withdrawal_credential(self.withdrawal_credentials, spec)
    }

    /// Get the execution withdrawal address if this validator has one initialized.
    pub fn get_execution_withdrawal_address(&self, spec: &ChainSpec) -> Option<Address> {
        self.has_execution_withdrawal_credential(spec)
            .then(|| {
                self.withdrawal_credentials
                    .as_slice()
                    .get(12..)
                    .map(Address::from_slice)
            })
            .flatten()
    }

    /// Changes withdrawal credentials to  the provided eth1 execution address.
    ///
    /// WARNING: this function does NO VALIDATION - it just does it!
    pub fn change_withdrawal_credentials(&mut self, execution_address: &Address, spec: &ChainSpec) {
        let mut bytes = [0u8; 32];
        bytes[0] = spec.eth1_address_withdrawal_prefix_byte;
        bytes[12..].copy_from_slice(execution_address.as_slice());
        self.withdrawal_credentials = Hash256::from(bytes);
    }

    /// Returns `true` if the validator is fully withdrawable at some epoch.
    ///
    /// Calls the correct function depending on the provided `fork_name`.
    pub fn is_fully_withdrawable_validator(
        &self,
        balance: u64,
        epoch: Epoch,
        spec: &ChainSpec,
        current_fork: ForkName,
    ) -> bool {
        if current_fork.electra_enabled() {
            self.is_fully_withdrawable_validator_electra(balance, epoch, spec)
        } else {
            self.is_fully_withdrawable_validator_capella(balance, epoch, spec)
        }
    }

    /// Returns `true` if the validator is fully withdrawable at some epoch.
    fn is_fully_withdrawable_validator_capella(
        &self,
        balance: u64,
        epoch: Epoch,
        spec: &ChainSpec,
    ) -> bool {
        self.has_eth1_withdrawal_credential(spec) && self.withdrawable_epoch <= epoch && balance > 0
    }

    /// Returns `true` if the validator is fully withdrawable at some epoch.
    ///
    /// Modified in electra as part of EIP 7251.
    fn is_fully_withdrawable_validator_electra(
        &self,
        balance: u64,
        epoch: Epoch,
        spec: &ChainSpec,
    ) -> bool {
        self.has_execution_withdrawal_credential(spec)
            && self.withdrawable_epoch <= epoch
            && balance > 0
    }

    /// Returns `true` if the validator is partially withdrawable.
    ///
    /// Calls the correct function depending on the provided `fork_name`.
    pub fn is_partially_withdrawable_validator(
        &self,
        balance: u64,
        spec: &ChainSpec,
        current_fork: ForkName,
    ) -> bool {
        if current_fork.electra_enabled() {
            self.is_partially_withdrawable_validator_electra(balance, spec, current_fork)
        } else {
            self.is_partially_withdrawable_validator_capella(balance, spec)
        }
    }

    /// Returns `true` if the validator is partially withdrawable.
    fn is_partially_withdrawable_validator_capella(&self, balance: u64, spec: &ChainSpec) -> bool {
        self.has_eth1_withdrawal_credential(spec)
            && self.effective_balance == spec.max_effective_balance
            && balance > spec.max_effective_balance
    }

    /// Returns `true` if the validator is partially withdrawable.
    ///
    /// Modified in electra as part of EIP 7251.
    pub fn is_partially_withdrawable_validator_electra(
        &self,
        balance: u64,
        spec: &ChainSpec,
        current_fork: ForkName,
    ) -> bool {
        let max_effective_balance = self.get_max_effective_balance(spec, current_fork);
        let has_max_effective_balance = self.effective_balance == max_effective_balance;
        let has_excess_balance = balance > max_effective_balance;
        self.has_execution_withdrawal_credential(spec)
            && has_max_effective_balance
            && has_excess_balance
    }

    /// Returns `true` if the validator has a 0x01 or 0x02 prefixed withdrawal credential.
    pub fn has_execution_withdrawal_credential(&self, spec: &ChainSpec) -> bool {
        self.has_compounding_withdrawal_credential(spec)
            || self.has_eth1_withdrawal_credential(spec)
    }

    /// Returns the max effective balance for a validator in gwei.
    pub fn get_max_effective_balance(&self, spec: &ChainSpec, current_fork: ForkName) -> u64 {
        if current_fork >= ForkName::Electra {
            if self.has_compounding_withdrawal_credential(spec) {
                spec.max_effective_balance_electra
            } else {
                spec.min_activation_balance
            }
        } else {
            spec.max_effective_balance
        }
    }
}

impl Default for Validator {
    /// Yields a "default" `Validator`. Primarily used for testing.
    fn default() -> Self {
        Self {
            pubkey: PublicKeyBytes::empty(),
            withdrawal_credentials: Hash256::zero(),
            activation_eligibility_epoch: Epoch::from(u64::MAX),
            activation_epoch: Epoch::from(u64::MAX),
            exit_epoch: Epoch::from(u64::MAX),
            withdrawable_epoch: Epoch::from(u64::MAX),
            slashed: false,
            effective_balance: u64::MAX,
        }
    }
}

pub fn is_compounding_withdrawal_credential(
    withdrawal_credentials: Hash256,
    spec: &ChainSpec,
) -> bool {
    withdrawal_credentials
        .as_slice()
        .first()
        .map(|prefix_byte| *prefix_byte == spec.compounding_withdrawal_prefix_byte)
        .unwrap_or(false)
}

pub fn is_builder_withdrawal_credential(withdrawal_credentials: Hash256, spec: &ChainSpec) -> bool {
    withdrawal_credentials
        .as_slice()
        .first()
        .map(|prefix_byte| *prefix_byte == spec.builder_withdrawal_prefix_byte)
        .unwrap_or(false)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default() {
        let v = Validator::default();

        let epoch = Epoch::new(0);

        assert!(!v.is_active_at(epoch));
        assert!(!v.is_exited_at(epoch));
        assert!(!v.is_withdrawable_at(epoch));
        assert!(!v.slashed);
    }

    #[test]
    fn is_active_at() {
        let epoch = Epoch::new(10);

        let v = Validator {
            activation_epoch: epoch,
            ..Validator::default()
        };

        assert!(!v.is_active_at(epoch - 1));
        assert!(v.is_active_at(epoch));
        assert!(v.is_active_at(epoch + 1));
    }

    #[test]
    fn is_exited_at() {
        let epoch = Epoch::new(10);

        let v = Validator {
            exit_epoch: epoch,
            ..Validator::default()
        };

        assert!(!v.is_exited_at(epoch - 1));
        assert!(v.is_exited_at(epoch));
        assert!(v.is_exited_at(epoch + 1));
    }

    #[test]
    fn is_withdrawable_at() {
        let epoch = Epoch::new(10);

        let v = Validator {
            withdrawable_epoch: epoch,
            ..Validator::default()
        };

        assert!(!v.is_withdrawable_at(epoch - 1));
        assert!(v.is_withdrawable_at(epoch));
        assert!(v.is_withdrawable_at(epoch + 1));
    }

    ssz_and_tree_hash_tests!(Validator);
}
