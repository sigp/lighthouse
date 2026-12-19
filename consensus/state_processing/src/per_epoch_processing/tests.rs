// Too slow in debug builds.
#![cfg(all(test, not(debug_assertions)))]
use crate::per_epoch_processing::process_epoch;
use beacon_chain::test_utils::BeaconChainHarness;
use beacon_chain::types::{EthSpec, Spec};
use std::sync::Arc;
use types::{Bytes80, ForkName, Slot, ValidatorPqRegistration};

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
async fn ejected_validator_exit_moves_last_pq_registration() {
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
    // The ejected validator exits, so the last registration moves into the place of its own.
    assert_eq!(
        state.validator_pq_registrations().unwrap().to_vec(),
        vec![registration(2), registration(1)]
    );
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
