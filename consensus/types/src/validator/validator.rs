use std::ops::{Deref, DerefMut};

use bls::PublicKeyBytes;
use context_deserialize::{ContextDeserialize, context_deserialize};
use fixed_bytes::FixedBytesExtended;
use safe_arith::{ArithError, SafeArith};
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
/// JSON are those of the forks before Pq, which have no `vrf_root`. The Pq state stores its
/// validators as [`ValidatorPq`], which has the encodings of the Pq container.
///
/// From Pq on a validator has an XMSS public key instead of a BLS one. `pubkey` then holds
/// `XMSS_DEPOSIT_PREFIX` followed by the XMSS key: the 48 bytes that deposits and requests name
/// the validator by, see [`Validator::xmss_pubkey`].
#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Encode, Decode, TreeHash)]
#[context_deserialize(ForkName)]
pub struct Validator {
    pub pubkey: PublicKeyBytes,
    /// The root of the validator's VRF tree, which its RANDAO reveals are proofs against. Zero
    /// before Pq.
    #[serde(skip)]
    #[ssz(skip_serializing, skip_deserializing)]
    #[tree_hash(skip_hashing)]
    #[cfg_attr(feature = "arbitrary", arbitrary(default))]
    pub vrf_root: VrfRoot,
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

    /// The XMSS public key of the validator from Pq on: the 36 bytes of `pubkey` after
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
    ///
    /// From Pq on, bytes 1 and 2 of compounding withdrawal credentials hold the maximum
    /// effective balance in ETH, little-endian. Zero, and any value outside of
    /// `[MAX_EFFECTIVE_BALANCE_ELECTRA, MAX_EFFECTIVE_BALANCE_PQ]`, mean
    /// `MAX_EFFECTIVE_BALANCE_ELECTRA`.
    pub fn get_max_effective_balance(&self, spec: &ChainSpec, current_fork: ForkName) -> u64 {
        if current_fork >= ForkName::Electra {
            if self.has_compounding_withdrawal_credential(spec) {
                if current_fork.pq_enabled()
                    && let Some(max_effective_balance) = self.max_effective_balance_bytes(spec)
                    && max_effective_balance >= spec.max_effective_balance_electra
                    && max_effective_balance <= spec.max_effective_balance_pq
                {
                    return max_effective_balance;
                }
                spec.max_effective_balance_electra
            } else {
                spec.min_activation_balance
            }
        } else {
            spec.max_effective_balance
        }
    }

    /// The amount in gwei that bytes 1 and 2 of the withdrawal credentials encode, as whole
    /// effective balance increments.
    fn max_effective_balance_bytes(&self, spec: &ChainSpec) -> Option<u64> {
        let bytes = self.withdrawal_credentials.as_slice().get(1..3)?;
        let increments = u16::from_le_bytes(bytes.try_into().ok()?);
        u64::from(increments).checked_mul(spec.effective_balance_increment)
    }

    /// Stores `max_effective_balance` in bytes 1 and 2 of the compounding withdrawal
    /// credentials (the spec's `set_max_effective_balance`).
    pub fn set_max_effective_balance(
        &mut self,
        max_effective_balance: u64,
        spec: &ChainSpec,
    ) -> Result<(), ArithError> {
        let increments = max_effective_balance.safe_div(spec.effective_balance_increment)?;
        let increments = u16::try_from(increments).map_err(|_| ArithError::Overflow)?;
        if let Some(bytes) =
            AsMut::<[u8; 32]>::as_mut(&mut self.withdrawal_credentials).get_mut(1..3)
        {
            bytes.copy_from_slice(&increments.to_le_bytes());
        }
        Ok(())
    }
}

impl Default for Validator {
    /// Yields a "default" `Validator`. Primarily used for testing.
    fn default() -> Self {
        Self {
            pubkey: PublicKeyBytes::empty(),
            vrf_root: VrfRoot::ZERO,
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

/// A validator as the Pq state stores it (the spec's `Validator` at Pq): [`Validator`] with the
/// SSZ encoding, tree hash and JSON of the Pq container, which has the 36-byte XMSS public key
/// in place of the BLS one, followed by `vrf_root`.
///
/// The encodings take the XMSS key from the last 36 bytes of `pubkey`, and decoding puts
/// `XMSS_DEPOSIT_PREFIX` back in front of it. A validator whose `pubkey` does not start with
/// the prefix therefore does not survive a round trip: the validators of a Pq state are named
/// by XMSS keys only.
///
/// It dereferences to the [`Validator`] that it wraps, so code that reads or changes validator
/// records does not depend on which of the two a state holds.
#[derive(Debug, Clone, PartialEq, Eq)]
#[repr(transparent)]
pub struct ValidatorPq(Validator);

/// The SSZ encoding, tree hash and JSON of the Pq `Validator` container.
#[derive(Serialize, Deserialize, Encode, Decode, TreeHash)]
#[serde(rename = "Validator", deny_unknown_fields)]
struct ValidatorPqContainer {
    pubkey: XmssPublicKey,
    vrf_root: VrfRoot,
    withdrawal_credentials: Hash256,
    #[serde(with = "serde_utils::quoted_u64")]
    effective_balance: u64,
    slashed: bool,
    activation_eligibility_epoch: Epoch,
    activation_epoch: Epoch,
    exit_epoch: Epoch,
    withdrawable_epoch: Epoch,
}

impl ValidatorPq {
    pub fn into_validator(self) -> Validator {
        self.0
    }

    fn to_container(&self) -> ValidatorPqContainer {
        ValidatorPqContainer {
            pubkey: self.xmss_pubkey(),
            vrf_root: self.vrf_root,
            withdrawal_credentials: self.withdrawal_credentials,
            effective_balance: self.effective_balance,
            slashed: self.slashed,
            activation_eligibility_epoch: self.activation_eligibility_epoch,
            activation_epoch: self.activation_epoch,
            exit_epoch: self.exit_epoch,
            withdrawable_epoch: self.withdrawable_epoch,
        }
    }
}

impl From<ValidatorPqContainer> for ValidatorPq {
    fn from(container: ValidatorPqContainer) -> Self {
        Self(Validator {
            pubkey: xmss_deposit_pubkey(&container.pubkey),
            vrf_root: container.vrf_root,
            withdrawal_credentials: container.withdrawal_credentials,
            effective_balance: container.effective_balance,
            slashed: container.slashed,
            activation_eligibility_epoch: container.activation_eligibility_epoch,
            activation_epoch: container.activation_epoch,
            exit_epoch: container.exit_epoch,
            withdrawable_epoch: container.withdrawable_epoch,
        })
    }
}

impl From<Validator> for ValidatorPq {
    fn from(validator: Validator) -> Self {
        Self(validator)
    }
}

impl From<ValidatorPq> for Validator {
    fn from(validator: ValidatorPq) -> Self {
        validator.0
    }
}

impl Deref for ValidatorPq {
    type Target = Validator;

    fn deref(&self) -> &Validator {
        &self.0
    }
}

impl DerefMut for ValidatorPq {
    fn deref_mut(&mut self) -> &mut Validator {
        &mut self.0
    }
}

impl Serialize for ValidatorPq {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        self.to_container().serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for ValidatorPq {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        ValidatorPqContainer::deserialize(deserializer).map(Self::from)
    }
}

impl<'de> ContextDeserialize<'de, ForkName> for ValidatorPq {
    fn context_deserialize<D: Deserializer<'de>>(
        deserializer: D,
        _context: ForkName,
    ) -> Result<Self, D::Error> {
        Self::deserialize(deserializer)
    }
}

impl Encode for ValidatorPq {
    fn is_ssz_fixed_len() -> bool {
        <ValidatorPqContainer as Encode>::is_ssz_fixed_len()
    }

    fn ssz_fixed_len() -> usize {
        <ValidatorPqContainer as Encode>::ssz_fixed_len()
    }

    fn ssz_bytes_len(&self) -> usize {
        <ValidatorPqContainer as Encode>::ssz_fixed_len()
    }

    fn ssz_append(&self, buf: &mut Vec<u8>) {
        self.to_container().ssz_append(buf)
    }
}

impl Decode for ValidatorPq {
    fn is_ssz_fixed_len() -> bool {
        <ValidatorPqContainer as Decode>::is_ssz_fixed_len()
    }

    fn ssz_fixed_len() -> usize {
        <ValidatorPqContainer as Decode>::ssz_fixed_len()
    }

    fn from_ssz_bytes(bytes: &[u8]) -> Result<Self, DecodeError> {
        ValidatorPqContainer::from_ssz_bytes(bytes).map(Self::from)
    }
}

impl TreeHash for ValidatorPq {
    fn tree_hash_type() -> TreeHashType {
        <ValidatorPqContainer as TreeHash>::tree_hash_type()
    }

    fn tree_hash_packed_encoding(&self) -> PackedEncoding {
        self.to_container().tree_hash_packed_encoding()
    }

    fn tree_hash_packing_factor() -> usize {
        <ValidatorPqContainer as TreeHash>::tree_hash_packing_factor()
    }

    fn tree_hash_root(&self) -> TreeHashRoot {
        self.to_container().tree_hash_root()
    }
}

#[cfg(feature = "arbitrary")]
impl<'a> arbitrary::Arbitrary<'a> for ValidatorPq {
    fn arbitrary(u: &mut arbitrary::Unstructured<'a>) -> arbitrary::Result<Self> {
        let mut validator = Validator::arbitrary(u)?;
        validator.pubkey = xmss_deposit_pubkey(&XmssPublicKey::arbitrary(u)?);
        validator.vrf_root = VrfRoot::arbitrary(u)?;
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

    mod validator_pq {
        use super::*;
        ssz_and_tree_hash_tests!(ValidatorPq);
    }

    fn pq_validator() -> Validator {
        Validator {
            pubkey: xmss_deposit_pubkey(&XmssPublicKey::from([0x11; 36])),
            vrf_root: VrfRoot::repeat_byte(0x22),
            withdrawal_credentials: Hash256::repeat_byte(0x33),
            effective_balance: 32_000_000_000,
            slashed: true,
            activation_eligibility_epoch: Epoch::new(1),
            activation_epoch: Epoch::new(2),
            exit_epoch: Epoch::new(3),
            withdrawable_epoch: Epoch::new(4),
        }
    }

    /// The encodings of `Validator` are those of the container of the forks before Pq: they
    /// have no `vrf_root`.
    #[test]
    fn encodings_before_pq_have_no_vrf_root() {
        let validator = pq_validator();
        let without_vrf_root = Validator {
            vrf_root: VrfRoot::ZERO,
            ..validator.clone()
        };
        assert_eq!(<Validator as Encode>::ssz_fixed_len(), 121);
        assert_eq!(validator.as_ssz_bytes().len(), 121);
        assert_eq!(validator.as_ssz_bytes(), without_vrf_root.as_ssz_bytes());
        assert_eq!(
            validator.tree_hash_root(),
            without_vrf_root.tree_hash_root()
        );
        assert_eq!(
            Validator::from_ssz_bytes(&validator.as_ssz_bytes()).unwrap(),
            without_vrf_root
        );

        let json = serde_json::to_value(&validator).unwrap();
        assert_eq!(
            json,
            serde_json::json!({
                "pubkey": format!("0x{}{}", "00".repeat(12), "11".repeat(36)),
                "withdrawal_credentials": format!("0x{}", "33".repeat(32)),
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
            without_vrf_root
        );
    }

    #[test]
    fn pq_ssz_is_that_of_the_spec_container() {
        let validator = ValidatorPq::from(pq_validator());
        assert_eq!(<ValidatorPq as Encode>::ssz_fixed_len(), 145);
        assert_eq!(<ValidatorPq as Decode>::ssz_fixed_len(), 145);

        let mut expected = vec![0x11; 36];
        expected.extend_from_slice(&[0x22; 36]);
        expected.extend_from_slice(&[0x33; 32]);
        expected.extend_from_slice(&32_000_000_000_u64.to_le_bytes());
        expected.push(1);
        for epoch in 1..=4_u64 {
            expected.extend_from_slice(&epoch.to_le_bytes());
        }
        assert_eq!(validator.as_ssz_bytes(), expected);
        assert_eq!(ValidatorPq::from_ssz_bytes(&expected).unwrap(), validator);
        assert!(ValidatorPq::from_ssz_bytes(&expected[1..]).is_err());
        expected.push(0);
        assert!(ValidatorPq::from_ssz_bytes(&expected).is_err());

        // The validator is named by `XMSS_DEPOSIT_PREFIX` followed by its XMSS key.
        assert_eq!(validator.xmss_pubkey(), XmssPublicKey::from([0x11; 36]));
        assert_eq!(&validator.pubkey.serialize()[..12], &[0; 12]);
    }

    #[test]
    fn pq_tree_hash_root_is_that_of_a_container_of_nine_fields() {
        use ethereum_hashing::hash32_concat;

        let validator = ValidatorPq::from(pq_validator());
        let chunk = |bytes: &[u8]| {
            let mut chunk = [0; 32];
            chunk[..bytes.len()].copy_from_slice(bytes);
            chunk
        };
        let leaves = [
            // A 36-byte vector is two chunks.
            hash32_concat(&[0x11; 32], &chunk(&[0x11; 4])),
            hash32_concat(&[0x22; 32], &chunk(&[0x22; 4])),
            [0x33; 32],
            chunk(&32_000_000_000_u64.to_le_bytes()),
            chunk(&[1]),
            chunk(&1_u64.to_le_bytes()),
            chunk(&2_u64.to_le_bytes()),
            chunk(&3_u64.to_le_bytes()),
            chunk(&4_u64.to_le_bytes()),
        ];
        // Nine leaves pad to sixteen.
        let mut layer = leaves.to_vec();
        layer.resize(16, [0; 32]);
        while layer.len() > 1 {
            layer = layer
                .chunks(2)
                .map(|pair| hash32_concat(&pair[0], &pair[1]))
                .collect();
        }
        assert_eq!(validator.tree_hash_root().0, layer[0]);
        assert_ne!(validator.tree_hash_root(), validator.0.tree_hash_root());
    }

    #[test]
    fn pq_json_is_that_of_the_spec_container() {
        let validator = ValidatorPq::from(pq_validator());
        let json = serde_json::to_value(&validator).unwrap();
        assert_eq!(
            json,
            serde_json::json!({
                "pubkey": format!("0x{}", "11".repeat(36)),
                "vrf_root": format!("0x{}", "22".repeat(36)),
                "withdrawal_credentials": format!("0x{}", "33".repeat(32)),
                "effective_balance": "32000000000",
                "slashed": true,
                "activation_eligibility_epoch": "1",
                "activation_epoch": "2",
                "exit_epoch": "3",
                "withdrawable_epoch": "4",
            })
        );
        assert_eq!(
            serde_json::from_value::<ValidatorPq>(json.clone()).unwrap(),
            validator
        );
        // A 48-byte public key is not that of a Pq validator.
        let mut with_bls_pubkey = json;
        with_bls_pubkey["pubkey"] = serde_json::json!(format!("0x{}", "11".repeat(48)));
        assert!(serde_json::from_value::<ValidatorPq>(with_bls_pubkey).is_err());
    }

    #[test]
    fn pq_validator_dereferences_to_the_validator() {
        let mut validator = ValidatorPq::from(pq_validator());
        assert!(validator.is_active_at(Epoch::new(2)));
        validator.effective_balance = 7;
        assert_eq!(validator.into_validator().effective_balance, 7);
    }
}
