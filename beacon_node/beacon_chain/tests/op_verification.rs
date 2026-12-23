//! Tests for gossip verification of voluntary exits, propser slashings and attester slashings.

#![cfg(not(debug_assertions))]

use beacon_chain::{
    BeaconChainError, BlockError, ChainConfig, ChainSegmentResult, NotifyExecutionLayer,
    observed_operations::ObservationOutcome,
    test_utils::{
        AttestationStrategy, BeaconChainHarness, BlockStrategy, DiskHarnessType,
        EphemeralHarnessType, test_spec,
    },
};
use bls::Keypair;
use fork_choice::ForkChoiceStore;
use state_processing::VerifyOperation;
use state_processing::per_block_processing::errors::{
    AttesterSlashingInvalid, BlockOperationError, ExitInvalid, ProposerSlashingInvalid,
};
use std::collections::BTreeSet;
use std::sync::{Arc, LazyLock};
use store::StoreConfig;
use store::database::interface::BeaconNodeBackend;
use tempfile::{TempDir, tempdir};
use types::*;

pub const VALIDATOR_COUNT: usize = 24;

/// A cached set of keys.
static KEYPAIRS: LazyLock<Vec<Keypair>> =
    LazyLock::new(|| types::test_utils::generate_deterministic_keypairs(VALIDATOR_COUNT));

type E = Spec;
type TestHarness = BeaconChainHarness<DiskHarnessType<E>>;
type HotColdDB = store::HotColdDB<E, BeaconNodeBackend, BeaconNodeBackend>;

fn get_store(db_path: &TempDir) -> Arc<HotColdDB> {
    let spec = Arc::new(test_spec::<E>());
    let hot_path = db_path.path().join("hot_db");
    let cold_path = db_path.path().join("cold_db");
    let blobs_path = db_path.path().join("blobs_db");
    let config = StoreConfig::default();
    HotColdDB::open(
        &hot_path,
        &cold_path,
        &blobs_path,
        |_, _, _| Ok(()),
        config,
        spec,
    )
    .expect("disk store should initialize")
}

fn get_harness(store: Arc<HotColdDB>, validator_count: usize) -> TestHarness {
    let harness = BeaconChainHarness::builder(Spec::default())
        .default_spec()
        .keypairs(KEYPAIRS[0..validator_count].to_vec())
        .fresh_disk_store(store)
        .mock_execution_layer()
        .build();
    harness.advance_slot();
    harness
}

#[tokio::test]
async fn voluntary_exit() {
    let db_path = tempdir().unwrap();
    let store = get_store(&db_path);
    let harness = get_harness(store.clone(), VALIDATOR_COUNT);
    let spec = &harness.chain.spec.clone();

    harness
        .extend_chain(
            (E::slots_per_epoch() * (spec.shard_committee_period + 1)) as usize,
            BlockStrategy::OnCanonicalHead,
            AttestationStrategy::AllValidators,
        )
        .await;

    let validator_index1 = VALIDATOR_COUNT - 1;
    let validator_index2 = VALIDATOR_COUNT - 2;

    let exit1 = harness.make_voluntary_exit(
        validator_index1 as u64,
        Epoch::new(spec.shard_committee_period),
    );

    // First verification should show it to be fresh.
    assert!(matches!(
        harness
            .chain
            .verify_voluntary_exit_for_gossip(exit1.clone())
            .unwrap(),
        ObservationOutcome::New(_)
    ));

    // Second should not.
    assert!(matches!(
        harness
            .chain
            .verify_voluntary_exit_for_gossip(exit1.clone()),
        Ok(ObservationOutcome::AlreadyKnown)
    ));

    // A different exit for the same validator should also be detected as a duplicate.
    let exit2 = harness.make_voluntary_exit(
        validator_index1 as u64,
        Epoch::new(spec.shard_committee_period + 1),
    );
    assert!(matches!(
        harness.chain.verify_voluntary_exit_for_gossip(exit2),
        Ok(ObservationOutcome::AlreadyKnown)
    ));

    // Exit for a different validator should be fine.
    let exit3 = harness.make_voluntary_exit(
        validator_index2 as u64,
        Epoch::new(spec.shard_committee_period),
    );
    assert!(matches!(
        harness
            .chain
            .verify_voluntary_exit_for_gossip(exit3)
            .unwrap(),
        ObservationOutcome::New(_)
    ));
}

#[tokio::test]
async fn voluntary_exit_duplicate_in_state() {
    let db_path = tempdir().unwrap();
    let store = get_store(&db_path);
    let harness = get_harness(store.clone(), VALIDATOR_COUNT);
    let spec = &harness.chain.spec;

    harness
        .extend_chain(
            (E::slots_per_epoch() * (spec.shard_committee_period + 1)) as usize,
            BlockStrategy::OnCanonicalHead,
            AttestationStrategy::AllValidators,
        )
        .await;
    harness.advance_slot();

    // Exit a validator.
    let exited_validator = 0;
    let exit =
        harness.make_voluntary_exit(exited_validator, Epoch::new(spec.shard_committee_period));
    let ObservationOutcome::New(verified_exit) = harness
        .chain
        .verify_voluntary_exit_for_gossip(exit.clone())
        .unwrap()
    else {
        panic!("exit should verify");
    };
    harness.chain.import_voluntary_exit(verified_exit);

    // Make a new block to include the exit.
    harness
        .extend_chain(
            1,
            BlockStrategy::OnCanonicalHead,
            AttestationStrategy::AllValidators,
        )
        .await;

    // Verify validator is actually exited.
    assert_ne!(
        harness
            .get_current_state()
            .validators()
            .get(exited_validator as usize)
            .unwrap()
            .exit_epoch,
        spec.far_future_epoch
    );

    // Clear the in-memory gossip cache & try to verify the same exit on gossip.
    // It should still fail because gossip verification should check the validator's `exit_epoch`
    // field in the head state.
    harness
        .chain
        .observed_voluntary_exits
        .lock()
        .__reset_for_testing_only();

    assert!(matches!(
        harness
            .chain
            .verify_voluntary_exit_for_gossip(exit.clone())
            .unwrap_err(),
        BeaconChainError::ExitValidationError(BlockOperationError::Invalid(
            ExitInvalid::AlreadyExited(index)
        )) if index == exited_validator
    ));

    let state = harness.get_current_state();
    let exit_epoch = state
        .validators()
        .get(exited_validator as usize)
        .unwrap()
        .exit_epoch;
    let epochs_to_advance = (exit_epoch - state.current_epoch()).as_u64() + 1;
    harness.advance_slot();
    harness
        .extend_chain(
            (epochs_to_advance * E::slots_per_epoch()) as usize,
            BlockStrategy::OnCanonicalHead,
            AttestationStrategy::AllValidators,
        )
        .await;
    harness.advance_slot();
    harness
        .chain
        .observed_voluntary_exits
        .lock()
        .__reset_for_testing_only();

    assert!(matches!(
        harness
            .chain
            .verify_voluntary_exit_for_gossip(exit)
            .unwrap_err(),
        BeaconChainError::ExitValidationError(BlockOperationError::Invalid(
            ExitInvalid::AlreadyExited(index)
        )) if index == exited_validator
    ));

    let future_epoch = harness.get_current_state().current_epoch() + 1;
    let future_exit = harness.make_voluntary_exit(exited_validator, future_epoch);
    assert!(matches!(
        harness
            .chain
            .verify_voluntary_exit_for_gossip(future_exit)
            .unwrap_err(),
        BeaconChainError::ExitValidationError(BlockOperationError::Invalid(
            ExitInvalid::FutureEpoch { .. }
        ))
    ));
}

#[test]
fn proposer_slashing() {
    let db_path = tempdir().unwrap();
    let store = get_store(&db_path);
    let harness = get_harness(store.clone(), VALIDATOR_COUNT);

    let validator_index1 = VALIDATOR_COUNT - 1;
    let validator_index2 = VALIDATOR_COUNT - 2;

    let slashing1 = harness.make_proposer_slashing(validator_index1 as u64);

    // First slashing for this proposer should be allowed.
    assert!(matches!(
        harness
            .chain
            .verify_proposer_slashing_for_gossip(slashing1.clone())
            .unwrap(),
        ObservationOutcome::New(_)
    ));
    // Duplicate slashing should be detected.
    assert!(matches!(
        harness
            .chain
            .verify_proposer_slashing_for_gossip(slashing1.clone())
            .unwrap(),
        ObservationOutcome::AlreadyKnown
    ));

    // Different slashing for the same index should be rejected
    let slashing2 = ProposerSlashing {
        signed_header_1: slashing1.signed_header_2,
        signed_header_2: slashing1.signed_header_1,
    };
    assert!(matches!(
        harness
            .chain
            .verify_proposer_slashing_for_gossip(slashing2)
            .unwrap(),
        ObservationOutcome::AlreadyKnown
    ));

    // Proposer slashing for a different index should be accepted
    let slashing3 = harness.make_proposer_slashing(validator_index2 as u64);
    assert!(matches!(
        harness
            .chain
            .verify_proposer_slashing_for_gossip(slashing3)
            .unwrap(),
        ObservationOutcome::New(_)
    ));
}

#[tokio::test]
async fn proposer_slashing_duplicate_in_state() {
    let db_path = tempdir().unwrap();
    let store = get_store(&db_path);
    let harness = get_harness(store.clone(), VALIDATOR_COUNT);

    // Slash a validator.
    let slashed_validator = 0;
    let slashing = harness.make_proposer_slashing(slashed_validator);
    let ObservationOutcome::New(verified_slashing) = harness
        .chain
        .verify_proposer_slashing_for_gossip(slashing.clone())
        .unwrap()
    else {
        panic!("slashing should verify");
    };
    harness.chain.import_proposer_slashing(verified_slashing);

    // Make a new block to include the slashing.
    harness
        .extend_chain(
            1,
            BlockStrategy::OnCanonicalHead,
            AttestationStrategy::AllValidators,
        )
        .await;

    // Verify validator is actually slashed.
    assert!(
        harness
            .get_current_state()
            .validators()
            .get(slashed_validator as usize)
            .unwrap()
            .slashed
    );

    // Clear the in-memory gossip cache & try to verify the same slashing on gossip.
    // It should still fail because gossip verification should check the validator's `slashed` field
    // in the head state.
    harness
        .chain
        .observed_proposer_slashings
        .lock()
        .__reset_for_testing_only();

    assert!(matches!(
        harness
            .chain
            .verify_proposer_slashing_for_gossip(slashing)
            .unwrap_err(),
        BeaconChainError::ProposerSlashingValidationError(BlockOperationError::Invalid(
            ProposerSlashingInvalid::ProposerNotSlashable(index)
        )) if index == slashed_validator
    ));
}

#[tokio::test]
async fn slashings_cache_matches_state_after_block_import() {
    let db_path = tempdir().unwrap();
    let store = get_store(&db_path);
    let harness = get_harness(store.clone(), VALIDATOR_COUNT);

    // Slash a spread of validators by importing proposer slashings into the op pool, exactly as
    // they would arrive over gossip.
    let slashed_validators = [0u64, 7, VALIDATOR_COUNT as u64 - 1];
    for &validator_index in &slashed_validators {
        let slashing = harness.make_proposer_slashing(validator_index);
        let ObservationOutcome::New(verified_slashing) = harness
            .chain
            .verify_proposer_slashing_for_gossip(slashing)
            .unwrap()
        else {
            panic!("slashing should verify");
        };
        harness.chain.import_proposer_slashing(verified_slashing);
    }

    // Produce and import a block that includes the slashings. This drives the production flow:
    // `per_block_processing` -> `slash_validator` -> `SlashingsCache::record_validator_slashing`.
    harness
        .extend_chain(
            1,
            BlockStrategy::OnCanonicalHead,
            AttestationStrategy::AllValidators,
        )
        .await;

    let state = harness.get_current_state();

    // The block processing above should have left the slashings cache initialized for the head.
    assert!(
        state.slashings_cache_is_initialized(),
        "slashings cache should be initialized after block import"
    );

    // The targeted validators must actually be slashed in the state (i.e. the slashings were
    // included and applied, not silently dropped).
    for &validator_index in &slashed_validators {
        assert!(
            state
                .get_validator(validator_index as usize)
                .unwrap()
                .slashed,
            "validator {validator_index} should be slashed in the state"
        );
    }

    // The cache must agree with the `slashed` flag of *every* validator in the state.
    for index in 0..state.validators().len() {
        assert_eq!(
            state.slashings_cache().is_slashed(index),
            state.get_validator(index).unwrap().slashed,
            "slashings cache disagrees with state at validator {index}"
        );
    }
}

#[test]
fn attester_slashing() {
    let harness = get_fork_harness(ForkName::Fulu);

    // First third of the validators
    let first_third = (0..VALIDATOR_COUNT as u64 / 3).collect::<Vec<_>>();
    // First half of the validators
    let first_half = (0..VALIDATOR_COUNT as u64 / 2).collect::<Vec<_>>();
    // Last third of the validators
    let last_third = (2 * VALIDATOR_COUNT as u64 / 3..VALIDATOR_COUNT as u64).collect::<Vec<_>>();
    // Last half of the validators
    let second_half = (VALIDATOR_COUNT as u64 / 2..VALIDATOR_COUNT as u64).collect::<Vec<_>>();

    // Slashing for first third of validators should be accepted.
    let slashing1 = harness.make_attester_slashing(first_third);
    assert!(matches!(
        harness
            .chain
            .verify_attester_slashing_for_gossip(slashing1.clone())
            .unwrap(),
        ObservationOutcome::New(_)
    ));

    // Overlapping slashing for first half of validators should also be accepted.
    let slashing2 = harness.make_attester_slashing(first_half);
    assert!(matches!(
        harness
            .chain
            .verify_attester_slashing_for_gossip(slashing2.clone())
            .unwrap(),
        ObservationOutcome::New(_)
    ));

    // Repeating slashing1 or slashing2 should be rejected
    assert!(matches!(
        harness
            .chain
            .verify_attester_slashing_for_gossip(slashing1.clone())
            .unwrap(),
        ObservationOutcome::AlreadyKnown
    ));
    assert!(matches!(
        harness
            .chain
            .verify_attester_slashing_for_gossip(slashing2.clone())
            .unwrap(),
        ObservationOutcome::AlreadyKnown
    ));

    // Slashing for last half of validators should be accepted (distinct from all existing)
    let slashing3 = harness.make_attester_slashing(second_half);
    assert!(matches!(
        harness
            .chain
            .verify_attester_slashing_for_gossip(slashing3)
            .unwrap(),
        ObservationOutcome::New(_)
    ));
    // Slashing for last third (contained in last half) should be rejected.
    let slashing4 = harness.make_attester_slashing(last_third);
    assert!(matches!(
        harness
            .chain
            .verify_attester_slashing_for_gossip(slashing4)
            .unwrap(),
        ObservationOutcome::AlreadyKnown
    ));
}

#[tokio::test]
async fn attester_slashing_duplicate_in_state() {
    let harness = get_fork_harness(ForkName::Fulu);

    // Slash a validator.
    let slashed_validator = 0;
    let slashing = harness.make_attester_slashing(vec![slashed_validator]);
    let ObservationOutcome::New(verified_slashing) = harness
        .chain
        .verify_attester_slashing_for_gossip(slashing.clone())
        .unwrap()
    else {
        panic!("slashing should verify");
    };
    harness.chain.import_attester_slashing(verified_slashing);

    // Make a new block to include the slashing.
    harness
        .extend_chain(
            1,
            BlockStrategy::OnCanonicalHead,
            AttestationStrategy::AllValidators,
        )
        .await;

    // Verify validator is actually slashed.
    assert!(
        harness
            .get_current_state()
            .validators()
            .get(slashed_validator as usize)
            .unwrap()
            .slashed
    );

    // Clear the in-memory gossip cache & try to verify the same slashing on gossip.
    // It should still fail because gossip verification should check the validator's `slashed` field
    // in the head state.
    harness
        .chain
        .observed_attester_slashings
        .lock()
        .__reset_for_testing_only();

    assert!(matches!(
        harness
            .chain
            .verify_attester_slashing_for_gossip(slashing)
            .unwrap_err(),
        BeaconChainError::AttesterSlashingValidationError(BlockOperationError::Invalid(
            AttesterSlashingInvalid::NoSlashableIndices
        ))
    ));
}

fn get_fork_harness(fork_name: ForkName) -> BeaconChainHarness<EphemeralHarnessType<E>> {
    slashing_harness(
        fork_name.make_genesis_spec(E::default_spec()),
        Epoch::max_value(),
    )
}

fn slashing_harness(
    mut spec: ChainSpec,
    attester_slashings_disabled_epoch: Epoch,
) -> BeaconChainHarness<EphemeralHarnessType<E>> {
    spec.attester_slashings_disabled_epoch = attester_slashings_disabled_epoch;
    let spec = Arc::new(spec);
    let harness = BeaconChainHarness::builder(Spec::default())
        .spec(spec)
        .chain_config(ChainConfig {
            verify_envelope_payload_hash_on_cl: false,
            ..Default::default()
        })
        .keypairs(KEYPAIRS.to_vec())
        .fresh_ephemeral_store()
        .mock_execution_layer()
        .build();
    harness.advance_slot();
    harness
}

fn equivocating_indices(harness: &BeaconChainHarness<EphemeralHarnessType<E>>) -> BTreeSet<u64> {
    harness
        .chain
        .canonical_head
        .fork_choice_read_lock()
        .fc_store()
        .equivocating_indices()
        .clone()
}

#[tokio::test]
async fn eip_8560_ignores_standalone_slashings() {
    for fork in [ForkName::Gloas, ForkName::Heze] {
        let harness = slashing_harness(fork.make_genesis_spec(E::default_spec()), Epoch::new(0));
        for indices in [vec![0], vec![0, 1]] {
            assert!(matches!(
                harness
                    .chain
                    .verify_attester_slashing_for_gossip(harness.make_attester_slashing(indices)),
                Err(BeaconChainError::AttesterSlashingsDisabled)
            ));
        }
        assert!(equivocating_indices(&harness).is_empty());

        // A slashing from our own slasher goes to the op pool, not to fork choice.
        let verified = harness
            .make_attester_slashing(vec![0])
            .validate(&harness.get_current_state(), &harness.spec)
            .unwrap();
        harness.chain.import_attester_slashing(verified);
        assert!(equivocating_indices(&harness).is_empty());
        assert_eq!(harness.chain.op_pool.num_attester_slashings(), 1);
    }
}

#[tokio::test]
async fn eip_8560_block_import_gossip_and_production() {
    let spec = ForkName::Gloas.make_genesis_spec(E::default_spec());
    let unrestricted = slashing_harness(spec.clone(), Epoch::max_value());
    let enforcing = slashing_harness(spec, Epoch::new(0));
    unrestricted.add_attester_slashing(vec![0]).unwrap();
    let (contents, _, _) = unrestricted
        .make_block_with_envelope(
            unrestricted.get_current_state(),
            unrestricted.get_current_slot(),
        )
        .await;
    assert_eq!(contents.0.message().body().attester_slashings_len(), 1);

    assert!(matches!(
        enforcing
            .chain
            .verify_block_for_gossip(contents.0.clone())
            .await
            .unwrap_err()
            .into_block_error(),
        BlockError::AttesterSlashingsDisabled
    ));
    assert!(matches!(
        enforcing.process_block_result(contents.clone()).await,
        Err(BlockError::AttesterSlashingsDisabled)
    ));
    let range_block = enforcing
        .build_range_sync_block_from_blobs(contents.0.clone(), contents.1.clone())
        .unwrap();
    assert!(matches!(
        enforcing
            .chain
            .process_chain_segment(vec![range_block], NotifyExecutionLayer::Yes)
            .await,
        ChainSegmentResult::Failed {
            error: BlockError::AttesterSlashingsDisabled,
            ..
        }
    ));
    assert!(equivocating_indices(&enforcing).is_empty());

    // Even evidence retained from before activation cannot enter a proposal.
    let retained = enforcing
        .make_attester_slashing(vec![0])
        .validate(&enforcing.get_current_state(), &enforcing.spec)
        .unwrap();
    enforcing.chain.op_pool.insert_attester_slashing(retained);
    enforcing.add_proposer_slashing(2).unwrap();
    let ((block, _), _, _) = enforcing
        .make_block_with_envelope(enforcing.get_current_state(), enforcing.get_current_slot())
        .await;
    assert_eq!(block.message().body().attester_slashings_len(), 0);
    assert_eq!(block.message().body().proposer_slashings().len(), 1);

    // Restart the rejecting node with enforcement disabled. Its saved pool and the
    // previously rejected block must both be usable under the new policy.
    enforcing.chain.persist_op_pool().unwrap();
    let store = enforcing.chain.store.clone();
    let clock = enforcing.chain.slot_clock.clone();
    let config = ChainConfig {
        attester_slashings_disabled_epoch: Some(types::Epoch::max_value()),
        ..enforcing.chain.config.clone()
    };
    drop(enforcing);
    let resumed = BeaconChainHarness::builder(E::default())
        .spec(unrestricted.spec.clone())
        .chain_config(config)
        .keypairs(KEYPAIRS.to_vec())
        .resumed_ephemeral_store(store)
        .testing_slot_clock(clock)
        .mock_execution_layer()
        .build();
    let (_, slashings, _) = resumed
        .chain
        .op_pool
        .get_slashings_and_exits(&resumed.get_current_state(), &resumed.spec);
    assert_eq!(slashings, vec![resumed.make_attester_slashing(vec![0])]);
    resumed.process_block_result(contents).await.unwrap();
}

#[tokio::test]
async fn eip_8560_rejected_gossip_block_does_not_mark_proposer_seen() {
    let spec = ForkName::Gloas.make_genesis_spec(E::default_spec());
    let unrestricted = slashing_harness(spec.clone(), Epoch::max_value());
    let enforcing = slashing_harness(spec, Epoch::new(0));
    let slot = enforcing.get_current_slot();

    unrestricted.add_attester_slashing(vec![0]).unwrap();
    let ((rejected, _), _, _) = unrestricted
        .make_block_with_envelope(unrestricted.get_current_state(), slot)
        .await;
    let ((valid, _), _, _) = enforcing
        .make_block_with_envelope(enforcing.get_current_state(), slot)
        .await;
    let proposer = rejected.message().proposer_index();
    assert_eq!(valid.message().proposer_index(), proposer);

    assert!(matches!(
        enforcing
            .chain
            .verify_block_for_gossip(rejected)
            .await
            .unwrap_err()
            .into_block_error(),
        BlockError::AttesterSlashingsDisabled
    ));
    enforcing
        .chain
        .verify_block_for_gossip(valid)
        .await
        .unwrap();
    assert!(
        enforcing
            .chain
            .observed_slashable
            .read()
            .has_equivocation(slot, proposer)
    );
}

#[tokio::test]
async fn eip_8560_activation_before_gloas() {
    let mut spec = ForkName::Fulu.make_genesis_spec(E::default_spec());
    spec.gloas_fork_epoch = Some(Epoch::new(2));
    let unrestricted = slashing_harness(spec.clone(), Epoch::max_value());
    let enforcing = slashing_harness(spec, Epoch::new(0));

    assert!(matches!(
        enforcing
            .chain
            .verify_attester_slashing_for_gossip(enforcing.make_attester_slashing(vec![0])),
        Err(BeaconChainError::AttesterSlashingsDisabled)
    ));

    // A Fulu block with an attester slashing is invalid.
    unrestricted.add_attester_slashing(vec![0]).unwrap();
    let (contents, _, _) = unrestricted
        .make_block_with_envelope(
            unrestricted.get_current_state(),
            unrestricted.get_current_slot(),
        )
        .await;
    assert_eq!(contents.0.fork_name_unchecked(), ForkName::Fulu);
    assert_eq!(contents.0.message().body().attester_slashings_len(), 1);
    assert!(matches!(
        enforcing
            .chain
            .verify_block_for_gossip(contents.0.clone())
            .await
            .unwrap_err()
            .into_block_error(),
        BlockError::AttesterSlashingsDisabled
    ));
    assert!(matches!(
        enforcing.process_block_result(contents).await,
        Err(BlockError::AttesterSlashingsDisabled)
    ));
    assert!(equivocating_indices(&enforcing).is_empty());

    // Fulu block production leaves out attester slashings.
    let retained = enforcing
        .make_attester_slashing(vec![0])
        .validate(&enforcing.get_current_state(), &enforcing.spec)
        .unwrap();
    enforcing.chain.op_pool.insert_attester_slashing(retained);
    let ((block, _), _, _) = enforcing
        .make_block_with_envelope(enforcing.get_current_state(), enforcing.get_current_slot())
        .await;
    assert_eq!(block.fork_name_unchecked(), ForkName::Fulu);
    assert_eq!(block.message().body().attester_slashings_len(), 0);
}

#[tokio::test]
async fn eip_8560_uses_store_epoch_for_gossip_and_block_epoch_for_import() {
    let mut spec = ForkName::Fulu.make_genesis_spec(E::default_spec());
    spec.gloas_fork_epoch = Some(Epoch::new(1));
    let harness = slashing_harness(spec, Epoch::new(1));
    let slashing = harness.make_attester_slashing(vec![0, 1]);
    let ObservationOutcome::New(verified) = harness
        .chain
        .verify_attester_slashing_for_gossip(slashing.clone())
        .unwrap()
    else {
        panic!("expected a new pre-Gloas slashing");
    };
    harness
        .chain
        .op_pool
        .insert_attester_slashing(verified.clone());
    let (contents, _, _) = harness
        .make_block_with_envelope(harness.get_current_state(), harness.get_current_slot())
        .await;
    assert_eq!(contents.0.message().body().attester_slashings_len(), 1);

    let activation_slot = Epoch::new(1).start_slot(E::slots_per_epoch());
    harness.set_current_slot(activation_slot);
    harness
        .chain
        .canonical_head
        .fork_choice_write_lock()
        .update_time(activation_slot)
        .unwrap();
    assert!(matches!(
        harness.chain.verify_attester_slashing_for_gossip(slashing),
        Err(BeaconChainError::AttesterSlashingsDisabled)
    ));
    harness.chain.import_attester_slashing(verified);
    assert!(equivocating_indices(&harness).is_empty());

    // The same proof still applies when importing its pre-Gloas block.
    harness.process_block_result(contents).await.unwrap();
    assert_eq!(equivocating_indices(&harness), BTreeSet::from([0, 1]));
}

#[tokio::test]
async fn base_attester_slashing_included_in_electra_block() {
    let harness = get_fork_harness(ForkName::Electra);

    let slashed_validator = 0;
    let AttesterSlashing::Electra(slashing) =
        harness.make_attester_slashing(vec![slashed_validator])
    else {
        panic!("expected Electra slashing variant");
    };
    // Re-type the slashing as Base. The signatures cover the `AttestationData`, so they
    // remain valid.
    let slashing_base = AttesterSlashing::<E>::Base(AttesterSlashingBase {
        attestation_1: IndexedAttestationBase {
            attesting_indices: ssz_types::VariableList::new(
                slashing.attestation_1.attesting_indices.to_vec(),
            )
            .unwrap(),
            data: slashing.attestation_1.data,
            signature: slashing.attestation_1.signature,
        },
        attestation_2: IndexedAttestationBase {
            attesting_indices: ssz_types::VariableList::new(
                slashing.attestation_2.attesting_indices.to_vec(),
            )
            .unwrap(),
            data: slashing.attestation_2.data,
            signature: slashing.attestation_2.signature,
        },
    });

    let ObservationOutcome::New(verified_slashing) = harness
        .chain
        .verify_attester_slashing_for_gossip(slashing_base)
        .unwrap()
    else {
        panic!("slashing should verify");
    };
    harness.chain.import_attester_slashing(verified_slashing);

    harness
        .extend_chain(
            1,
            BlockStrategy::OnCanonicalHead,
            AttestationStrategy::AllValidators,
        )
        .await;

    assert!(
        harness
            .get_current_state()
            .validators()
            .get(slashed_validator as usize)
            .unwrap()
            .slashed
    );
}

#[tokio::test]
async fn gloas_attester_slashing_included_in_electra_block() {
    let harness = get_fork_harness(ForkName::Electra);

    let slashed_validator = 0;
    let AttesterSlashing::Electra(slashing) =
        harness.make_attester_slashing(vec![slashed_validator])
    else {
        panic!("expected Electra slashing variant");
    };
    let slashing_gloas = AttesterSlashing::<E>::Gloas(AttesterSlashingGloas {
        attestation_1: IndexedAttestation::Electra(slashing.attestation_1)
            .to_gloas()
            .unwrap(),
        attestation_2: IndexedAttestation::Electra(slashing.attestation_2)
            .to_gloas()
            .unwrap(),
    });

    let ObservationOutcome::New(verified_slashing) = harness
        .chain
        .verify_attester_slashing_for_gossip(slashing_gloas)
        .unwrap()
    else {
        panic!("slashing should verify");
    };
    harness.chain.import_attester_slashing(verified_slashing);

    harness
        .extend_chain(
            1,
            BlockStrategy::OnCanonicalHead,
            AttestationStrategy::AllValidators,
        )
        .await;

    assert!(
        harness
            .get_current_state()
            .validators()
            .get(slashed_validator as usize)
            .unwrap()
            .slashed
    );
}

#[tokio::test]
async fn base_attester_slashing_included_in_gloas_block() {
    let harness = get_fork_harness(ForkName::Gloas);

    let slashed_validator = 0;
    let AttesterSlashing::Gloas(slashing) = harness.make_attester_slashing(vec![slashed_validator])
    else {
        panic!("expected Gloas slashing variant");
    };
    // Re-type the slashing as Base. The signatures cover the `AttestationData`, so they
    // remain valid.
    let slashing_base = AttesterSlashing::<E>::Base(AttesterSlashingBase {
        attestation_1: IndexedAttestationBase {
            attesting_indices: ssz_types::VariableList::new(
                slashing.attestation_1.attesting_indices.to_vec(),
            )
            .unwrap(),
            data: slashing.attestation_1.data,
            signature: slashing.attestation_1.signature,
        },
        attestation_2: IndexedAttestationBase {
            attesting_indices: ssz_types::VariableList::new(
                slashing.attestation_2.attesting_indices.to_vec(),
            )
            .unwrap(),
            data: slashing.attestation_2.data,
            signature: slashing.attestation_2.signature,
        },
    });

    let ObservationOutcome::New(verified_slashing) = harness
        .chain
        .verify_attester_slashing_for_gossip(slashing_base)
        .unwrap()
    else {
        panic!("slashing should verify");
    };
    harness.chain.import_attester_slashing(verified_slashing);

    harness
        .extend_chain(
            1,
            BlockStrategy::OnCanonicalHead,
            AttestationStrategy::AllValidators,
        )
        .await;

    assert!(
        harness
            .get_current_state()
            .validators()
            .get(slashed_validator as usize)
            .unwrap()
            .slashed
    );
}

#[tokio::test]
async fn electra_attester_slashing_included_in_gloas_block() {
    let harness = get_fork_harness(ForkName::Gloas);

    let slashed_validator = 0;
    let AttesterSlashing::Gloas(slashing) = harness.make_attester_slashing(vec![slashed_validator])
    else {
        panic!("expected Gloas slashing variant");
    };
    let slashing_electra = AttesterSlashing::<E>::Electra(AttesterSlashingElectra {
        attestation_1: IndexedAttestation::Gloas(slashing.attestation_1)
            .to_electra()
            .unwrap(),
        attestation_2: IndexedAttestation::Gloas(slashing.attestation_2)
            .to_electra()
            .unwrap(),
    });

    let ObservationOutcome::New(verified_slashing) = harness
        .chain
        .verify_attester_slashing_for_gossip(slashing_electra)
        .unwrap()
    else {
        panic!("slashing should verify");
    };
    harness.chain.import_attester_slashing(verified_slashing);

    harness
        .extend_chain(
            1,
            BlockStrategy::OnCanonicalHead,
            AttestationStrategy::AllValidators,
        )
        .await;

    assert!(
        harness
            .get_current_state()
            .validators()
            .get(slashed_validator as usize)
            .unwrap()
            .slashed
    );
}
