use std::ops::{Deref, DerefMut};

use bls::PublicKeyBytes;
use context_deserialize::{ContextDeserialize, context_deserialize};
use fixed_bytes::FixedBytesExtended;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use ssz::{Decode, DecodeError, Encode};
use ssz_derive::{Decode, Encode};
use tree_hash::{Hash256 as TreeHashRoot, PackedEncoding, TreeHash, TreeHashType};
use tree_hash_derive::TreeHash;
use xmss::XmssPublicKey;

use crate::{
    attestation::Checkpoint,
    core::{Address, ChainSpec, Epoch, EthSpec, Hash256},
    fork::ForkName,
    pq::{VrfRoot, pubkey_xmss_bytes, xmss_deposit_pubkey},
    state::BeaconState,
};

/// Information about a `BeaconChain` validator.
///
/// This is the validator record of every fork in memory. Its own SSZ encoding, tree hash and
/// JSON are those of the forks before Izar, which have no `vrf_root`. The Izar state stores its
/// validators as [`ValidatorIzar`], which has the encodings of the Izar container.
///
/// From Izar on a validator has an XMSS public key instead of a BLS one. `pubkey` then holds
/// `XMSS_DEPOSIT_PREFIX` followed by the XMSS key: the 48 bytes that deposits and requests name
/// the validator by, see [`Validator::xmss_pubkey`].
#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Encode, Decode, TreeHash)]
#[context_deserialize(ForkName)]
pub struct Validator {
    pub pubkey: PublicKeyBytes,
    /// The root of the validator's VRF tree, which its RANDAO reveals are proofs against. Zero
    /// before Izar.
    #[serde(skip)]
    #[ssz(skip_serializing, skip_deserializing)]
    #[tree_hash(skip_hashing)]
    #[cfg_attr(feature = "arbitrary", arbitrary(default))]
    pub vrf_root: VrfRoot,
    #[serde(skip)]
    #[ssz(skip_serializing, skip_deserializing)]
    #[tree_hash(skip_hashing)]
    #[cfg_attr(feature = "arbitrary", arbitrary(default))]
    pub version: u8,
    #[serde(skip)]
    #[ssz(skip_serializing, skip_deserializing)]
    #[tree_hash(skip_hashing)]
    #[cfg_attr(feature = "arbitrary", arbitrary(default))]
    pub execution_address: Address,
    #[serde(skip)]
    #[ssz(skip_serializing, skip_deserializing)]
    #[tree_hash(skip_hashing)]
    #[cfg_attr(feature = "arbitrary", arbitrary(default))]
    pub max_effective_balance: u64,
    pub withdrawal_credentials: Hash256,
    #[serde(with = "serde_utils::quoted_u64")]
    pub effective_balance: u64,
    pub slashed: bool,
    pub activation_eligibility_epoch: Epoch,
    pub activation_epoch: Epoch,
    pub exit_epoch: Epoch,
    pub withdrawable_epoch: Epoch,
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
            vrf_root: VrfRoot::ZERO,
            version: 0,
            execution_address: Address::ZERO,
            max_effective_balance: 0,
            withdrawal_credentials,
            activation_eligibility_epoch: spec.far_future_epoch,
            activation_epoch: spec.far_future_epoch,
            exit_epoch: spec.far_future_epoch,
            withdrawable_epoch: spec.far_future_epoch,
            effective_balance: 0,
            slashed: false,
        };

        if fork_name.izar_enabled() {
            let [_, low, high, ..] = withdrawal_credentials.0;
            let increments = u16::from_le_bytes([low, high]);
            validator.max_effective_balance = u64::from(increments)
                .checked_mul(spec.effective_balance_increment)
                .filter(|threshold| {
                    (spec.min_activation_balance..=spec.max_effective_balance_izar)
                        .contains(threshold)
                })
                .unwrap_or(spec.max_effective_balance_izar);
            validator.execution_address = Address::from_word(withdrawal_credentials);
            validator.withdrawal_credentials = Hash256::ZERO;
        }
        let max_effective_balance = validator.get_max_effective_balance(spec, fork_name);
        // safe math is unnecessary here since the spec.effective_balance_increment is never <= 0
        validator.effective_balance = std::cmp::min(
            amount - (amount % spec.effective_balance_increment),
            max_effective_balance,
        );

        validator
    }

    /// The XMSS public key of the validator from Izar on: the 40 bytes of `pubkey` after
    /// `XMSS_DEPOSIT_PREFIX`.
    pub fn xmss_pubkey(&self) -> XmssPublicKey {
        pubkey_xmss_bytes(&self.pubkey)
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
        if current_fork.izar_enabled() {
            self.execution_address != Address::ZERO
                && self.withdrawable_epoch <= epoch
                && balance > 0
        } else if current_fork.electra_enabled() {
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
        if current_fork.izar_enabled() {
            self.execution_address != Address::ZERO
                && self.effective_balance == self.max_effective_balance
                && balance > self.max_effective_balance
        } else if current_fork.electra_enabled() {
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

    /// Izar stores the address directly instead of encoding it in withdrawal credentials.
    pub fn withdrawal_address_for_fork(&self, spec: &ChainSpec, fork: ForkName) -> Option<Address> {
        if fork.izar_enabled() {
            Some(self.execution_address)
        } else {
            self.get_execution_withdrawal_address(spec)
        }
    }

    /// Returns the max effective balance for a validator in gwei.
    pub fn get_max_effective_balance(&self, spec: &ChainSpec, current_fork: ForkName) -> u64 {
        if current_fork.izar_enabled() {
            self.max_effective_balance
        } else if current_fork >= ForkName::Electra {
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
            vrf_root: VrfRoot::ZERO,
            version: 0,
            execution_address: Address::ZERO,
            max_effective_balance: 0,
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

/// A validator as the Izar state stores it (the spec's `Validator` at Izar): [`Validator`] with the
/// SSZ encoding, tree hash and JSON of the Izar container, which has the 40-byte XMSS public key
/// in place of the BLS one, followed by `vrf_root`.
///
/// The encodings take the XMSS key from the last 40 bytes of `pubkey`, and decoding puts
/// `XMSS_DEPOSIT_PREFIX` back in front of it. A validator whose `pubkey` does not start with
/// the prefix therefore does not survive a round trip: the validators of an Izar state are named
/// by XMSS keys only.
///
/// It dereferences to the [`Validator`] that it wraps, so code that reads or changes validator
/// records does not depend on which of the two a state holds.
#[derive(Debug, Clone, PartialEq, Eq)]
#[repr(transparent)]
pub struct ValidatorIzar(Validator);

/// The SSZ encoding, tree hash and JSON of the Izar `Validator` container.
#[derive(Serialize, Deserialize, Encode, Decode, TreeHash)]
#[serde(rename = "Validator", deny_unknown_fields)]
#[tree_hash(
    struct_behaviour = "progressive_container",
    active_fields(1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1)
)]
struct ValidatorIzarContainer {
    #[serde(with = "serde_utils::quoted_u8")]
    version: u8,
    pubkey: XmssPublicKey,
    vrf_root: VrfRoot,
    #[serde(with = "serde_utils::address_hex")]
    execution_address: Address,
    #[serde(with = "serde_utils::quoted_u64")]
    max_effective_balance: u64,
    #[serde(with = "serde_utils::quoted_u64")]
    effective_balance: u64,
    slashed: bool,
    activation_eligibility_epoch: Epoch,
    activation_epoch: Epoch,
    exit_epoch: Epoch,
    withdrawable_epoch: Epoch,
}

impl ValidatorIzar {
    pub fn into_validator(self) -> Validator {
        self.0
    }

    fn to_container(&self) -> ValidatorIzarContainer {
        ValidatorIzarContainer {
            pubkey: self.xmss_pubkey(),
            vrf_root: self.vrf_root,
            version: self.version,
            execution_address: self.execution_address,
            max_effective_balance: self.max_effective_balance,
            effective_balance: self.effective_balance,
            slashed: self.slashed,
            activation_eligibility_epoch: self.activation_eligibility_epoch,
            activation_epoch: self.activation_epoch,
            exit_epoch: self.exit_epoch,
            withdrawable_epoch: self.withdrawable_epoch,
        }
    }
}

impl From<ValidatorIzarContainer> for ValidatorIzar {
    fn from(container: ValidatorIzarContainer) -> Self {
        Self(Validator {
            pubkey: xmss_deposit_pubkey(&container.pubkey),
            vrf_root: container.vrf_root,
            version: container.version,
            execution_address: container.execution_address,
            max_effective_balance: container.max_effective_balance,
            withdrawal_credentials: Hash256::ZERO,
            effective_balance: container.effective_balance,
            slashed: container.slashed,
            activation_eligibility_epoch: container.activation_eligibility_epoch,
            activation_epoch: container.activation_epoch,
            exit_epoch: container.exit_epoch,
            withdrawable_epoch: container.withdrawable_epoch,
        })
    }
}

impl From<Validator> for ValidatorIzar {
    fn from(validator: Validator) -> Self {
        Self(validator)
    }
}

impl From<ValidatorIzar> for Validator {
    fn from(validator: ValidatorIzar) -> Self {
        validator.0
    }
}

impl Deref for ValidatorIzar {
    type Target = Validator;

    fn deref(&self) -> &Validator {
        &self.0
    }
}

impl DerefMut for ValidatorIzar {
    fn deref_mut(&mut self) -> &mut Validator {
        &mut self.0
    }
}

impl Serialize for ValidatorIzar {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        self.to_container().serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for ValidatorIzar {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        ValidatorIzarContainer::deserialize(deserializer).map(Self::from)
    }
}

impl<'de> ContextDeserialize<'de, ForkName> for ValidatorIzar {
    fn context_deserialize<D: Deserializer<'de>>(
        deserializer: D,
        _context: ForkName,
    ) -> Result<Self, D::Error> {
        Self::deserialize(deserializer)
    }
}

impl Encode for ValidatorIzar {
    fn is_ssz_fixed_len() -> bool {
        <ValidatorIzarContainer as Encode>::is_ssz_fixed_len()
    }

    fn ssz_fixed_len() -> usize {
        <ValidatorIzarContainer as Encode>::ssz_fixed_len()
    }

    fn ssz_bytes_len(&self) -> usize {
        <ValidatorIzarContainer as Encode>::ssz_fixed_len()
    }

    fn ssz_append(&self, buf: &mut Vec<u8>) {
        self.to_container().ssz_append(buf)
    }
}

impl Decode for ValidatorIzar {
    fn is_ssz_fixed_len() -> bool {
        <ValidatorIzarContainer as Decode>::is_ssz_fixed_len()
    }

    fn ssz_fixed_len() -> usize {
        <ValidatorIzarContainer as Decode>::ssz_fixed_len()
    }

    fn from_ssz_bytes(bytes: &[u8]) -> Result<Self, DecodeError> {
        ValidatorIzarContainer::from_ssz_bytes(bytes).map(Self::from)
    }
}

impl TreeHash for ValidatorIzar {
    fn tree_hash_type() -> TreeHashType {
        <ValidatorIzarContainer as TreeHash>::tree_hash_type()
    }

    fn tree_hash_packed_encoding(&self) -> PackedEncoding {
        self.to_container().tree_hash_packed_encoding()
    }

    fn tree_hash_packing_factor() -> usize {
        <ValidatorIzarContainer as TreeHash>::tree_hash_packing_factor()
    }

    fn tree_hash_root(&self) -> TreeHashRoot {
        self.to_container().tree_hash_root()
    }
}

#[cfg(feature = "arbitrary")]
impl<'a> arbitrary::Arbitrary<'a> for ValidatorIzar {
    fn arbitrary(u: &mut arbitrary::Unstructured<'a>) -> arbitrary::Result<Self> {
        let mut validator = Validator::arbitrary(u)?;
        validator.pubkey = xmss_deposit_pubkey(&XmssPublicKey::arbitrary(u)?);
        validator.vrf_root = VrfRoot::arbitrary(u)?;
        validator.withdrawal_credentials = Hash256::ZERO;
        validator.version = u8::arbitrary(u)?;
        validator.execution_address = Address::arbitrary(u)?;
        validator.max_effective_balance = u64::arbitrary(u)?;
        Ok(Self(validator))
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

    mod validator_izar {
        use super::*;
        ssz_and_tree_hash_tests!(ValidatorIzar);
    }

    fn izar_validator() -> Validator {
        Validator {
            pubkey: xmss_deposit_pubkey(&XmssPublicKey::from([0x11; 40])),
            vrf_root: VrfRoot::repeat_byte(0x22),
            version: 2,
            withdrawal_credentials: Hash256::ZERO,
            execution_address: Address::repeat_byte(0x33),
            max_effective_balance: 51_000_000_000,
            effective_balance: 32_000_000_000,
            slashed: true,
            activation_eligibility_epoch: Epoch::new(1),
            activation_epoch: Epoch::new(2),
            exit_epoch: Epoch::new(3),
            withdrawable_epoch: Epoch::new(4),
        }
    }

    /// The encodings of `Validator` are those of the container of the forks before Izar: they
    /// have no `vrf_root`.
    #[test]
    fn encodings_before_izar_omit_izar_fields() {
        let validator = izar_validator();
        let without_izar_fields = Validator {
            vrf_root: VrfRoot::ZERO,
            version: 0,
            execution_address: Address::ZERO,
            max_effective_balance: 0,
            ..validator.clone()
        };
        assert_eq!(<Validator as Encode>::ssz_fixed_len(), 121);
        assert_eq!(validator.as_ssz_bytes().len(), 121);
        assert_eq!(validator.as_ssz_bytes(), without_izar_fields.as_ssz_bytes());
        assert_eq!(
            validator.tree_hash_root(),
            without_izar_fields.tree_hash_root()
        );
        assert_eq!(
            Validator::from_ssz_bytes(&validator.as_ssz_bytes()).unwrap(),
            without_izar_fields
        );

        let json = serde_json::to_value(&validator).unwrap();
        assert_eq!(
            json,
            serde_json::json!({
                "pubkey": format!("0x{}{}", "00".repeat(8), "11".repeat(40)),
                "withdrawal_credentials": format!("0x{}", "00".repeat(32)),
                "effective_balance": "32000000000",
                "slashed": true,
                "activation_eligibility_epoch": "1",
                "activation_epoch": "2",
                "exit_epoch": "3",
                "withdrawable_epoch": "4",
            })
        );
        assert_eq!(
            serde_json::from_value::<Validator>(json).unwrap(),
            without_izar_fields
        );
    }

    #[test]
    fn izar_ssz_is_that_of_the_spec_container() {
        let validator = ValidatorIzar::from(izar_validator());
        assert_eq!(<ValidatorIzar as Encode>::ssz_fixed_len(), 150);
        assert_eq!(<ValidatorIzar as Decode>::ssz_fixed_len(), 150);

        let mut expected = vec![2];
        expected.extend_from_slice(&[0x11; 40]);
        expected.extend_from_slice(&[0x22; 40]);
        expected.extend_from_slice(&[0x33; 20]);
        expected.extend_from_slice(&51_000_000_000_u64.to_le_bytes());
        expected.extend_from_slice(&32_000_000_000_u64.to_le_bytes());
        expected.push(1);
        for epoch in 1..=4_u64 {
            expected.extend_from_slice(&epoch.to_le_bytes());
        }
        assert_eq!(validator.as_ssz_bytes(), expected);
        assert_eq!(ValidatorIzar::from_ssz_bytes(&expected).unwrap(), validator);
        assert!(ValidatorIzar::from_ssz_bytes(&expected[1..]).is_err());
        expected.push(0);
        assert!(ValidatorIzar::from_ssz_bytes(&expected).is_err());

        // The validator is named by `XMSS_DEPOSIT_PREFIX` followed by its XMSS key.
        assert_eq!(validator.xmss_pubkey(), XmssPublicKey::from([0x11; 40]));
        assert_eq!(&validator.pubkey.serialize()[..8], &[0; 8]);
    }

    #[test]
    fn izar_validator_progressive_tree_hash_root() {
        use ethereum_hashing::hash32_concat;

        let validator = ValidatorIzar::from(izar_validator());
        let chunk = |bytes: &[u8]| {
            let mut chunk = [0; 32];
            chunk[..bytes.len()].copy_from_slice(bytes);
            chunk
        };
        let leaves = [
            chunk(&[2]),
            // A 40-byte vector is two chunks.
            hash32_concat(&[0x11; 32], &chunk(&[0x11; 8])),
            hash32_concat(&[0x22; 32], &chunk(&[0x22; 8])),
            chunk(&[0x33; 20]),
            chunk(&51_000_000_000_u64.to_le_bytes()),
            chunk(&32_000_000_000_u64.to_le_bytes()),
            chunk(&[1]),
            chunk(&1_u64.to_le_bytes()),
            chunk(&2_u64.to_le_bytes()),
            chunk(&3_u64.to_le_bytes()),
            chunk(&4_u64.to_le_bytes()),
        ];
        // The progressive tree has subtrees of 1, 4 and 16 leaves.
        let subtree = |mut layer: Vec<[u8; 32]>| {
            while layer.len() > 1 {
                layer = layer
                    .as_chunks::<2>()
                    .0
                    .iter()
                    .map(|[left, right]| hash32_concat(left, right))
                    .collect();
            }
            layer[0]
        };
        let mut tail = leaves[5..].to_vec();
        tail.resize(16, [0; 32]);
        let root = hash32_concat(&subtree(tail), &[0; 32]);
        let root = hash32_concat(&subtree(leaves[1..5].to_vec()), &root);
        let root = hash32_concat(&leaves[0], &root);
        assert_eq!(
            validator.tree_hash_root().0,
            hash32_concat(&root, &chunk(&[0xff, 7]))
        );
        assert_ne!(validator.tree_hash_root(), validator.0.tree_hash_root());
    }

    #[test]
    fn izar_json_is_that_of_the_spec_container() {
        let validator = ValidatorIzar::from(izar_validator());
        let json = serde_json::to_value(&validator).unwrap();
        assert_eq!(
            json,
            serde_json::json!({
                "pubkey": format!("0x{}", "11".repeat(40)),
                "vrf_root": format!("0x{}", "22".repeat(40)),
                "version": "2",
                "execution_address": format!("0x{}", "33".repeat(20)),
                "max_effective_balance": "51000000000",
                "effective_balance": "32000000000",
                "slashed": true,
                "activation_eligibility_epoch": "1",
                "activation_epoch": "2",
                "exit_epoch": "3",
                "withdrawable_epoch": "4",
            })
        );
        assert_eq!(
            serde_json::from_value::<ValidatorIzar>(json.clone()).unwrap(),
            validator
        );
        // A 48-byte public key is not that of an Izar validator.
        let mut with_bls_pubkey = json;
        with_bls_pubkey["pubkey"] = serde_json::json!(format!("0x{}", "11".repeat(48)));
        assert!(serde_json::from_value::<ValidatorIzar>(with_bls_pubkey).is_err());
    }

    #[test]
    fn izar_validator_dereferences_to_the_validator() {
        let mut validator = ValidatorIzar::from(izar_validator());
        assert!(validator.is_active_at(Epoch::new(2)));
        validator.effective_balance = 7;
        assert_eq!(validator.into_validator().effective_balance, 7);
    }
}
