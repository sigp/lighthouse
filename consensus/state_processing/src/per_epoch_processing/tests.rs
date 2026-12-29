// Too slow in debug builds.
#![cfg(all(test, not(debug_assertions)))]
use crate::per_epoch_processing::process_epoch;
use beacon_chain::test_utils::BeaconChainHarness;
use beacon_chain::types::{EthSpec, Spec};
use bls::SignatureBytes;
use std::sync::Arc;
use types::test_utils::generate_deterministic_keypair;
use types::{
    BeaconState, Bytes80, ChainSpec, DepositData, Epoch, ForkName, Hash256, PendingDeposit, Slot,
    ValidatorPqRegistration,
};

#[tokio::test]
async fn runs_without_error() {
    let harness = BeaconChainHarness::builder(Spec::default())
        .default_spec()
        .deterministic_keypairs(8)
        .fresh_ephemeral_store()
        .mock_execution_layer()
        .build();
    harness.advance_slot();

    let target_slot = (Spec::genesis_epoch() + 4).end_slot(Spec::slots_per_epoch());

    let state = harness.get_current_state();
    harness
        .add_attested_blocks_at_slots(
            state,
            (1..target_slot.as_u64())
                .map(Slot::new)
                .collect::<Vec<_>>()
                .as_slice(),
            (0..8).collect::<Vec<_>>().as_slice(),
        )
        .await;
    let mut new_head_state = harness.get_current_state();

    process_epoch(&mut new_head_state, &harness.spec).unwrap();
}

#[tokio::test]
async fn ejected_validator_keeps_pq_registration() {
    let spec = Arc::new(ForkName::Heze.make_genesis_spec(Spec::default_spec()));
    let harness = BeaconChainHarness::builder(Spec::default())
        .spec(spec.clone())
        .deterministic_keypairs(Spec::slots_per_epoch() as usize)
        .fresh_ephemeral_store()
        .mock_execution_layer()
        .build();
    harness
        .extend_to_slot(Spec::genesis_epoch().end_slot(Spec::slots_per_epoch()))
        .await;

    let mut state = harness.get_current_state();
    let registration = |validator_index| ValidatorPqRegistration {
        validator_index,
        pq_data: Bytes80::repeat_byte(validator_index as u8 + 1),
        target_index: validator_index,
        sweep_threshold: 0,
        slot: Slot::new(0),
    };
    for validator_index in 0..3 {
        state
            .validator_pq_registrations_mut()
            .unwrap()
            .push(registration(validator_index))
            .unwrap();
    }
    state.get_validator_mut(0).unwrap().effective_balance = spec.ejection_balance;

    process_epoch(&mut state, &spec).unwrap();
    assert_ne!(
        state.get_validator(0).unwrap().exit_epoch,
        spec.far_future_epoch
    );
    assert_eq!(
        state.validator_pq_registrations().unwrap().to_vec(),
        vec![registration(0), registration(1), registration(2)]
    );
}

/// A pending deposit for the deterministic key at `index`, signed by that key unless
/// `valid_signature` is false.
fn pending_deposit(
    index: usize,
    withdrawal_prefix: u8,
    valid_signature: bool,
    spec: &ChainSpec,
) -> PendingDeposit {
    let keypair = generate_deterministic_keypair(index);
    let mut withdrawal_credentials = Hash256::repeat_byte(0xaa);
    withdrawal_credentials.as_mut_slice()[0] = withdrawal_prefix;
    let mut deposit_data = DepositData {
        pubkey: keypair.pk.compress(),
        withdrawal_credentials,
        amount: spec.min_activation_balance,
        signature: SignatureBytes::empty(),
    };
    let signer = if valid_signature {
        keypair
    } else {
        generate_deterministic_keypair(index + 1)
    };
    deposit_data.signature = deposit_data.create_signature(&signer.sk, spec);
    PendingDeposit {
        pubkey: deposit_data.pubkey,
        withdrawal_credentials: deposit_data.withdrawal_credentials,
        amount: deposit_data.amount,
        signature: deposit_data.signature,
        slot: Slot::new(0),
    }
}

/// Queues `deposits` at the end of the Heze fork epoch, or of epoch 0 without Heze, and returns
/// the states before and after the epoch transition.
async fn process_pending_deposits(
    heze_fork_epoch: Option<Epoch>,
    deposits: &[PendingDeposit],
) -> (BeaconState<Spec>, BeaconState<Spec>) {
    let mut spec = ForkName::Gloas.make_genesis_spec(Spec::default_spec());
    spec.heze_fork_epoch = heze_fork_epoch;
    let spec = Arc::new(spec);
    let harness = BeaconChainHarness::builder(Spec::default())
        .spec(spec.clone())
        .deterministic_keypairs(Spec::slots_per_epoch() as usize)
        .fresh_ephemeral_store()
        .mock_execution_layer()
        .build();
    let epoch = heze_fork_epoch.unwrap_or_else(|| Epoch::new(0));
    harness
        .extend_to_slot(epoch.end_slot(Spec::slots_per_epoch()))
        .await;

    let mut state = harness.get_current_state();
    for deposit in deposits {
        state
            .pending_deposits_mut()
            .unwrap()
            .push(deposit.clone())
            .unwrap();
    }
    let pre_state = state.clone();
    process_epoch(&mut state, &spec).unwrap();
    (pre_state, state)
}

fn is_validator(state: &BeaconState<Spec>, deposit: &PendingDeposit) -> bool {
    state
        .validators()
        .iter()
        .any(|validator| validator.pubkey == deposit.pubkey)
}

#[tokio::test]
async fn new_bls_withdrawal_credentials_deposits_are_skipped_from_heze() {
    let spec = Spec::default_spec();
    let deposits = [
        pending_deposit(100, spec.bls_withdrawal_prefix_byte, true, &spec),
        pending_deposit(101, spec.bls_withdrawal_prefix_byte, false, &spec),
    ];

    let (_, state) = process_pending_deposits(None, &deposits).await;
    assert!(is_validator(&state, &deposits[0]));
    assert!(!is_validator(&state, &deposits[1]));

    let (_, state) = process_pending_deposits(Some(Epoch::new(0)), &deposits).await;
    assert!(!is_validator(&state, &deposits[0]));
    assert!(!is_validator(&state, &deposits[1]));
}

/// Mirrors `test_new_bls_withdrawal_credentials_by_deposit_slot` in consensus-specs.
#[tokio::test]
async fn new_bls_withdrawal_credentials_by_deposit_slot() {
    let fork_epoch = Epoch::new(1);
    let mut spec = ForkName::Gloas.make_genesis_spec(Spec::default_spec());
    spec.heze_fork_epoch = Some(fork_epoch);
    let spec = Arc::new(spec);
    let harness = BeaconChainHarness::builder(Spec::default())
        .spec(spec.clone())
        .deterministic_keypairs(Spec::slots_per_epoch() as usize)
        .fresh_ephemeral_store()
        .mock_execution_layer()
        .build();
    harness
        .extend_to_slot((fork_epoch + 1).end_slot(Spec::slots_per_epoch()))
        .await;

    let mut state = harness.get_current_state();
    state.finalized_checkpoint_mut().epoch = fork_epoch;
    let fork_slot = fork_epoch.start_slot(Spec::slots_per_epoch());
    let deposits = [(100, fork_slot - 1), (101, fork_slot)].map(|(index, slot)| {
        let mut deposit = pending_deposit(index, spec.bls_withdrawal_prefix_byte, true, &spec);
        deposit.slot = slot;
        deposit
    });
    for deposit in &deposits {
        state
            .pending_deposits_mut()
            .unwrap()
            .push(deposit.clone())
            .unwrap();
    }
    *state.deposit_balance_to_consume_mut().unwrap() = 2 * spec.min_activation_balance;
    let validator_count = state.validators().len();

    process_epoch(&mut state, &spec).unwrap();
    assert_eq!(state.validators().len(), validator_count + 1);
    assert_eq!(
        state.get_validator(validator_count).unwrap().pubkey,
        deposits[0].pubkey
    );
    assert_eq!(
        state.get_balance(validator_count).unwrap(),
        spec.min_activation_balance
    );
    assert!(state.pending_deposits().unwrap().is_empty());
}

#[tokio::test]
async fn top_up_to_bls_withdrawal_credentials_validator_is_applied_from_heze() {
    let spec = Spec::default_spec();
    let deposit = pending_deposit(0, spec.bls_withdrawal_prefix_byte, true, &spec);

    let (pre_state, state) =
        process_pending_deposits(Some(Epoch::new(0)), std::slice::from_ref(&deposit)).await;
    let validator = pre_state.get_validator(0).unwrap();
    assert_eq!(validator.pubkey, deposit.pubkey);
    assert_eq!(
        validator.withdrawal_credentials.as_slice()[0],
        spec.bls_withdrawal_prefix_byte
    );
    assert_eq!(
        state.get_balance(0).unwrap(),
        pre_state.get_balance(0).unwrap() + deposit.amount
    );
}

#[tokio::test]
async fn new_execution_withdrawal_credentials_deposits_are_applied_from_heze() {
    let spec = Spec::default_spec();
    let deposits = [
        pending_deposit(100, spec.eth1_address_withdrawal_prefix_byte, true, &spec),
        pending_deposit(101, spec.compounding_withdrawal_prefix_byte, true, &spec),
    ];

    for heze_fork_epoch in [None, Some(Epoch::new(0))] {
        let (_, state) = process_pending_deposits(heze_fork_epoch, &deposits).await;
        for deposit in &deposits {
            assert!(is_validator(&state, deposit));
        }
    }
}

#[tokio::test]
async fn bls_withdrawal_credentials_deposit_followed_by_execution_deposit_from_heze() {
    let spec = Spec::default_spec();
    let deposits = [
        pending_deposit(100, spec.bls_withdrawal_prefix_byte, true, &spec),
        pending_deposit(100, spec.eth1_address_withdrawal_prefix_byte, true, &spec),
    ];

    // Before Heze the second deposit tops up the validator created by the first. From Heze the
    // first is skipped and the second creates the validator.
    for (heze_fork_epoch, expected, expected_balance) in [
        (None, &deposits[0], deposits[0].amount + deposits[1].amount),
        (Some(Epoch::new(0)), &deposits[1], deposits[1].amount),
    ] {
        let (pre_state, mut state) = process_pending_deposits(heze_fork_epoch, &deposits).await;
        assert_eq!(state.validators().len(), pre_state.validators().len() + 1);
        let validator_index = state
            .get_validator_index(&expected.pubkey)
            .unwrap()
            .unwrap();
        assert_eq!(
            state
                .get_validator(validator_index)
                .unwrap()
                .withdrawal_credentials,
            expected.withdrawal_credentials
        );
        assert_eq!(
            state.get_balance(validator_index).unwrap(),
            expected_balance
        );
        assert!(state.pending_deposits().unwrap().is_empty());
    }
}

mod release_tests {
    use super::*;
    use crate::{
        EpochProcessingError, GloasVerificationContext, SlotProcessingError,
        per_slot_processing::per_slot_processing,
    };
    use beacon_chain::test_utils::{AttestationStrategy, BlockStrategy};
    use std::sync::Arc;
    use types::{Epoch, ForkName, InconsistentFork};

    #[tokio::test]
    async fn altair_state_on_base_fork() {
        let mut spec = Spec::default_spec();
        let slots_per_epoch = Spec::slots_per_epoch();
        // The Altair fork happens at epoch 1.
        spec.altair_fork_epoch = Some(Epoch::new(1));

        let altair_state = {
            let harness = BeaconChainHarness::builder(Spec::default())
                .spec(Arc::new(spec.clone()))
                .deterministic_keypairs(8)
                .fresh_ephemeral_store()
                .build();

            harness.advance_slot();

            harness
                .extend_chain(
                    // Build out enough blocks so we get an Altair block at the very end of an epoch.
                    (slots_per_epoch * 2 - 1) as usize,
                    BlockStrategy::OnCanonicalHead,
                    AttestationStrategy::AllValidators,
                )
                .await;

            harness.get_current_state()
        };

        // Pre-conditions for a valid test.
        assert_eq!(altair_state.fork_name(&spec).unwrap(), ForkName::Altair);
        assert_eq!(
            altair_state.slot(),
            altair_state.current_epoch().end_slot(slots_per_epoch)
        );

        // Check the state is valid before starting this test.
        process_epoch(&mut altair_state.clone(), &spec)
            .expect("state passes intial epoch processing");
        per_slot_processing(
            &mut altair_state.clone(),
            None,
            GloasVerificationContext::FullVerification,
            &spec,
        )
        .expect("state passes intial slot processing");

        // Modify the spec so altair never happens.
        spec.altair_fork_epoch = None;

        let expected_err = InconsistentFork {
            fork_at_slot: ForkName::Base,
            object_fork: ForkName::Altair,
        };

        assert_eq!(altair_state.fork_name(&spec), Err(expected_err));
        assert_eq!(
            process_epoch(&mut altair_state.clone(), &spec),
            Err(EpochProcessingError::InconsistentStateFork(expected_err))
        );
        assert_eq!(
            per_slot_processing(
                &mut altair_state.clone(),
                None,
                GloasVerificationContext::FullVerification,
                &spec
            ),
            Err(SlotProcessingError::InconsistentStateFork(expected_err))
        );
    }

    #[tokio::test]
    async fn base_state_on_altair_fork() {
        let mut spec = Spec::default_spec();
        let slots_per_epoch = Spec::slots_per_epoch();
        // The Altair fork never happens.
        spec.altair_fork_epoch = None;

        let base_state = {
            let harness = BeaconChainHarness::builder(Spec::default())
                .spec(Arc::new(spec.clone()))
                .deterministic_keypairs(8)
                .fresh_ephemeral_store()
                .build();

            harness.advance_slot();

            harness
                .extend_chain(
                    // Build out enough blocks so we get a block at the very end of an epoch.
                    (slots_per_epoch * 2 - 1) as usize,
                    BlockStrategy::OnCanonicalHead,
                    AttestationStrategy::AllValidators,
                )
                .await;

            harness.get_current_state()
        };

        // Pre-conditions for a valid test.
        assert_eq!(base_state.fork_name(&spec).unwrap(), ForkName::Base);
        assert_eq!(
            base_state.slot(),
            base_state.current_epoch().end_slot(slots_per_epoch)
        );

        // Check the state is valid before starting this test.
        process_epoch(&mut base_state.clone(), &spec)
            .expect("state passes intial epoch processing");
        per_slot_processing(
            &mut base_state.clone(),
            None,
            GloasVerificationContext::FullVerification,
            &spec,
        )
        .expect("state passes intial slot processing");

        // Modify the spec so Altair happens at the first epoch.
        spec.altair_fork_epoch = Some(Epoch::new(1));

        let expected_err = InconsistentFork {
            fork_at_slot: ForkName::Altair,
            object_fork: ForkName::Base,
        };

        assert_eq!(base_state.fork_name(&spec), Err(expected_err));
        assert_eq!(
            process_epoch(&mut base_state.clone(), &spec),
            Err(EpochProcessingError::InconsistentStateFork(expected_err))
        );
        assert_eq!(
            per_slot_processing(
                &mut base_state.clone(),
                None,
                GloasVerificationContext::FullVerification,
                &spec
            ),
            Err(SlotProcessingError::InconsistentStateFork(expected_err))
        );
    }
}
