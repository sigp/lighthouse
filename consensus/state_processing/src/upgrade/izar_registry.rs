use bls::PublicKeyBytes;
use milhouse::ProgressiveList;
use safe_arith::SafeArith;
use std::collections::HashMap;
use types::{
    Address, BeaconStateError, BeaconStateHeze, BuilderIzar, Bytes40, ChainSpec, EthSpec, ForkName,
    ValidatorIzar, ValidatorsIzar, consts::izar::PQ_VALIDATOR_VERSION,
};
use xmss::{XMSS_PUBLIC_KEY_BYTES_LEN, XmssPublicKey};

const BLS_VALIDATOR_VERSION: u8 = 0;
const ETH1_VALIDATOR_VERSION: u8 = 1;
const COMPOUNDING_VALIDATOR_VERSION: u8 = 2;

pub fn legacy_xmss_pubkey(pubkey: &PublicKeyBytes) -> XmssPublicKey {
    let mut legacy = [0; XMSS_PUBLIC_KEY_BYTES_LEN];
    for (byte, original) in legacy.iter_mut().zip(pubkey.as_serialized()) {
        *byte = *original;
    }
    legacy.into()
}

pub fn upgrade_validators<E: EthSpec>(
    pre: &BeaconStateHeze<E>,
    spec: &ChainSpec,
) -> Result<ValidatorsIzar, BeaconStateError> {
    let finalized_slot = pre
        .finalized_checkpoint
        .epoch
        .start_slot(E::slots_per_epoch());
    let mut validators = ProgressiveList::new(
        pre.validators
            .iter()
            .map(|validator| ValidatorIzar {
                version: if validator.has_compounding_withdrawal_credential(spec) {
                    COMPOUNDING_VALIDATOR_VERSION
                } else if validator.has_eth1_withdrawal_credential(spec) {
                    ETH1_VALIDATOR_VERSION
                } else {
                    BLS_VALIDATOR_VERSION
                },
                pubkey: legacy_xmss_pubkey(&validator.pubkey),
                vrf_root: Bytes40::ZERO,
                execution_address: validator
                    .get_execution_withdrawal_address(spec)
                    .unwrap_or(Address::ZERO),
                max_effective_balance: validator.get_max_effective_balance(spec, ForkName::Heze),
                effective_balance: validator.effective_balance,
                slashed: validator.slashed,
                activation_eligibility_epoch: validator.activation_eligibility_epoch,
                activation_epoch: validator.activation_epoch,
                exit_epoch: validator.exit_epoch,
                withdrawable_epoch: validator.withdrawable_epoch,
            })
            .collect(),
    )?;

    // The Heze registry contains only the latest write for each validator, including unfinalized
    // writes. A later ineligible write never falls back to a previous registration.
    for registration in pre.validator_pq_registrations.iter() {
        if registration.slot > finalized_slot
            || registration.validator_index != registration.target_index
        {
            continue;
        }
        let index = registration.validator_index as usize;
        let validator = validators
            .get_mut(index)
            .ok_or(BeaconStateError::UnknownValidator(index))?;
        let (pubkey, vrf_root) = registration.pq_data.0.split_at(XMSS_PUBLIC_KEY_BYTES_LEN);
        validator.version = PQ_VALIDATOR_VERSION;
        validator.pubkey = XmssPublicKey::from_bytes(pubkey)
            .map_err(|_| BeaconStateError::IncorrectStateVariant)?;
        validator.vrf_root =
            Bytes40::try_from(vrf_root).map_err(|_| BeaconStateError::IncorrectStateVariant)?;
        let threshold =
            u64::from(registration.sweep_threshold).safe_mul(spec.effective_balance_increment)?;
        if (spec.min_activation_balance..=E::MAX_EFFECTIVE_BALANCE_IZAR).contains(&threshold) {
            validator.max_effective_balance = threshold;
        }
        validator.max_effective_balance = validator
            .max_effective_balance
            .max(validator.effective_balance);
    }

    Ok(validators)
}

pub fn upgrade_builders<E: EthSpec>(
    pre: &BeaconStateHeze<E>,
    spec: &ChainSpec,
) -> Result<ProgressiveList<BuilderIzar>, BeaconStateError> {
    let epoch = pre.slot.epoch(E::slots_per_epoch());
    let registered: HashMap<_, _> = pre
        .builder_pq_registrations
        .iter()
        .map(|registration| {
            (
                registration.builder_pubkey,
                XmssPublicKey::from(registration.pq_data.0),
            )
        })
        .collect();

    Ok(ProgressiveList::new(
        pre.builders
            .iter()
            .map(|builder| {
                let registration = if builder.withdrawable_epoch == spec.far_future_epoch {
                    registered.get(&builder.pubkey).copied()
                } else {
                    None
                };
                let (pubkey, withdrawable_epoch) = registration.map_or_else(
                    || {
                        (
                            legacy_xmss_pubkey(&builder.pubkey),
                            builder.withdrawable_epoch.min(epoch),
                        )
                    },
                    |pubkey| (pubkey, builder.withdrawable_epoch),
                );
                BuilderIzar {
                    pubkey,
                    version: builder.version,
                    execution_address: builder.execution_address,
                    balance: builder.balance,
                    deposit_epoch: builder.deposit_epoch,
                    withdrawable_epoch,
                }
            })
            .collect(),
    )?)
}

#[cfg(test)]
mod tests {
    use super::*;
    use beacon_chain::test_utils::{BeaconChainHarness, EphemeralHarnessType};
    use types::{
        Builder, BuilderPqRegistration, Bytes80, Epoch, MinimalEthSpec, ValidatorPqRegistration,
    };

    type E = MinimalEthSpec;

    fn heze_state() -> (types::BeaconState<E>, ChainSpec) {
        let spec = ForkName::Heze.make_genesis_spec(E::default_spec());
        let harness = BeaconChainHarness::<EphemeralHarnessType<E>>::builder(E::default())
            .spec(spec.clone().into())
            .deterministic_keypairs(32)
            .fresh_ephemeral_store()
            .build();
        (harness.get_current_state(), spec)
    }

    #[tokio::test]
    async fn validator_registration_uses_finalized_self_write_even_after_exit() {
        let (mut state, spec) = heze_state();
        let pre = state.as_heze_mut().unwrap();
        pre.slot = Epoch::new(3).start_slot(E::slots_per_epoch());
        pre.finalized_checkpoint.epoch = Epoch::new(1);
        let cutoff = pre
            .finalized_checkpoint
            .epoch
            .start_slot(E::slots_per_epoch());
        let validator = pre.validators.get_mut(0).unwrap();
        validator.exit_epoch = Epoch::new(4);
        validator.effective_balance = 128_000_000_000;
        let legacy_pubkey = legacy_xmss_pubkey(&validator.pubkey);
        pre.validator_pq_registrations = ProgressiveList::new(vec![ValidatorPqRegistration {
            validator_index: 0,
            pq_data: Bytes80::repeat_byte(0x71),
            target_index: 0,
            sweep_threshold: 32,
            slot: cutoff,
        }])
        .unwrap();

        let registered = upgrade_validators(pre, &spec).unwrap();
        let registered = registered.get(0).unwrap();
        assert_eq!(registered.version, PQ_VALIDATOR_VERSION);
        assert_eq!(registered.pubkey, XmssPublicKey::from([0x71; 40]));
        assert_eq!(registered.vrf_root, Bytes40::repeat_byte(0x71));
        assert_eq!(registered.exit_epoch, Epoch::new(4));
        assert_eq!(registered.max_effective_balance, 128_000_000_000);

        pre.validator_pq_registrations.get_mut(0).unwrap().slot = cutoff.safe_add(1u64).unwrap();
        let unregistered = upgrade_validators(pre, &spec).unwrap();
        let unregistered = unregistered.get(0).unwrap();
        assert_eq!(unregistered.pubkey, legacy_pubkey);
        assert_eq!(unregistered.vrf_root, Bytes40::ZERO);
    }

    #[tokio::test]
    async fn builder_registration_follows_branch_and_excludes_exiting_builder() {
        let (mut state, spec) = heze_state();
        let pre = state.as_heze_mut().unwrap();
        pre.slot = Epoch::new(3).start_slot(E::slots_per_epoch());
        pre.finalized_checkpoint.epoch = Epoch::new(1);
        let public_key = pre.validators.get(0).unwrap().pubkey;
        pre.builders = ProgressiveList::new(vec![Builder {
            pubkey: public_key,
            version: 0,
            execution_address: Address::repeat_byte(3),
            balance: 32_000_000_000,
            deposit_epoch: Epoch::new(3),
            withdrawable_epoch: spec.far_future_epoch,
        }])
        .unwrap();
        pre.builder_pq_registrations = ProgressiveList::new(vec![BuilderPqRegistration {
            builder_pubkey: public_key,
            pq_data: Bytes40::repeat_byte(0x51),
            slot: Epoch::new(2).start_slot(E::slots_per_epoch()),
        }])
        .unwrap();

        let original = upgrade_builders(pre, &spec).unwrap();
        assert_eq!(
            original.get(0).unwrap().pubkey,
            XmssPublicKey::from([0x51; 40])
        );

        pre.builder_pq_registrations.get_mut(0).unwrap().pq_data = Bytes40::repeat_byte(0x52);
        let competing = upgrade_builders(pre, &spec).unwrap();
        assert_eq!(
            competing.get(0).unwrap().pubkey,
            XmssPublicKey::from([0x52; 40])
        );

        pre.builders.get_mut(0).unwrap().withdrawable_epoch = Epoch::new(4);
        let exited = upgrade_builders(pre, &spec).unwrap();
        assert_eq!(
            exited.get(0).unwrap().pubkey,
            legacy_xmss_pubkey(&public_key)
        );
        assert_eq!(exited.get(0).unwrap().withdrawable_epoch, Epoch::new(3));
    }
}
