#![cfg(not(debug_assertions))]

//! Regression tests for fork choice checkpoint handling.
//!
//! Unrealized justified/finalized checkpoints are recomputed on a child block, since slashings can
//! invalidate the parent's checkpoints. Additional tests import a block that justifies an epoch
//! whose start slot has left `state.state_roots`.

use beacon_chain::{
    StateSkipConfig,
    test_utils::{
        AttestationStrategy, BeaconChainHarness, BlockStrategy, EphemeralHarnessType, test_spec,
    },
};
use fork_choice::PayloadStatus;
use state_processing::per_epoch_processing::{self, base::ValidatorStatuses};
use std::sync::Arc;
use types::{
    BeaconState, ChainSpec, Checkpoint, Epoch, EthSpec, Hash256, Slot, Spec,
    consts::altair::TIMELY_TARGET_FLAG_INDEX,
};

type E = Spec;

// Proposer slashings are limited to MaxProposerSlashings (16) per block. With 32 validators,
// dropping below the 2/3 justification threshold requires only ~11 slashes, which fits.
const VALIDATOR_COUNT: usize = 32;

fn ceil_two_thirds(value: u64) -> u64 {
    (2 * value).div_ceil(3)
}

struct SameEpochSlashingChild {
    harness: BeaconChainHarness<EphemeralHarnessType<E>>,
    parent_root: Hash256,
    stored_parent_justified: Checkpoint,
    stored_parent_finalized: Checkpoint,
    stored_child_justified: Checkpoint,
    stored_child_finalized: Checkpoint,
    expected_child_justified: Checkpoint,
    expected_child_finalized: Checkpoint,
    parent_epoch: Epoch,
}

/// Basic test checking that the child has correct unrealized justified/finalized checkpoints in the
/// case where the slashings are attester slashings.
#[tokio::test]
async fn child_unrealized_checkpoints_recomputed_after_same_epoch_slashing() {
    let scenario = same_epoch_attester_slashing_child().await;

    assert_eq!(
        scenario.stored_child_justified, scenario.expected_child_justified,
        "child unrealized justified checkpoint should be recomputed from the child state"
    );
    assert_eq!(
        scenario.stored_child_finalized, scenario.expected_child_finalized,
        "child unrealized finalized checkpoint should be recomputed from the child state"
    );
}

/// Variation on the attester slashing test, checking that the inferior justification of the child
/// results in fork choice correctly reverting to the justified checkpoint once the child block is
/// no longer considered viable.
#[tokio::test]
async fn child_with_stale_voting_source_not_head_at_epoch_plus_two() {
    let scenario = same_epoch_attester_slashing_child().await;
    let slots_per_epoch = E::slots_per_epoch();
    let divergence_slot = scenario
        .parent_epoch
        .saturating_add(2u64)
        .start_slot(slots_per_epoch);

    assert_eq!(
        scenario.stored_child_justified, scenario.expected_child_justified,
        "child unrealized justified checkpoint should be recomputed from the child state"
    );
    assert_eq!(
        scenario.stored_child_finalized, scenario.expected_child_finalized,
        "child unrealized finalized checkpoint should be recomputed from the child state"
    );
    assert!(
        scenario.expected_child_justified.epoch.saturating_add(2u64)
            < divergence_slot.epoch(slots_per_epoch),
        "with the spec-computed checkpoint the child is outside the viability window at epoch N + 2"
    );

    while scenario.harness.get_current_slot() < divergence_slot {
        scenario.harness.advance_slot();
    }

    let mut fork_choice = scenario
        .harness
        .chain
        .canonical_head
        .fork_choice_write_lock();
    let head_result = fork_choice.get_head(divergence_slot, &scenario.harness.chain.spec);

    assert_eq!(
        fork_choice.justified_checkpoint(),
        scenario.stored_parent_justified,
        "the store should realize the parent's unrealized justification at the epoch boundary"
    );
    assert_eq!(
        fork_choice.finalized_checkpoint(),
        scenario.stored_parent_finalized,
        "the store should realize the parent's unrealized finalization at the epoch boundary"
    );

    // No epoch N + 1 blocks were produced after the slashing child. Under the spec-computed child
    // checkpoint, the child is outside the viability window.
    let head = head_result.unwrap();
    if scenario
        .harness
        .chain
        .spec
        .fork_name_at_slot::<E>(divergence_slot)
        .gloas_enabled()
    {
        // The child is on the parent's `FULL` branch. The parent's `EMPTY` node has no children and
        // is a viable leaf, so it is the head.
        assert_eq!(head.as_pair(), (scenario.parent_root, PayloadStatus::Empty));
    } else {
        // The child is the only leaf below the justified root, so the justified root is the head.
        assert_eq!(head.root(), fork_choice.justified_checkpoint().root);
    }
}

/// Basic test checking child checkpoints but with proposer slashings instead of attester slashings.
#[tokio::test]
async fn child_unrealized_checkpoints_recomputed_after_same_epoch_proposer_slashing() {
    let scenario = same_epoch_proposer_slashing_child().await;

    assert_eq!(
        scenario.stored_child_justified, scenario.expected_child_justified,
        "child unrealized justified checkpoint should be recomputed from the child state"
    );
    assert_eq!(
        scenario.stored_child_finalized, scenario.expected_child_finalized,
        "child unrealized finalized checkpoint should be recomputed from the child state"
    );
}

async fn same_epoch_attester_slashing_child() -> SameEpochSlashingChild {
    same_epoch_slashing_child(VALIDATOR_COUNT, |harness, slash_indices| {
        harness
            .add_attester_slashing(slash_indices.to_vec())
            .expect("should add attester slashing to operation pool");
    })
    .await
}

async fn same_epoch_proposer_slashing_child() -> SameEpochSlashingChild {
    same_epoch_slashing_child(VALIDATOR_COUNT, |harness, slash_indices| {
        for &index in slash_indices {
            harness
                .add_proposer_slashing(index)
                .expect("should add proposer slashing to operation pool");
        }
    })
    .await
}

/// Generic scenario builder with `inject_slashings` capable of injecting attester or proposer
/// slashings.
async fn same_epoch_slashing_child<F>(
    validator_count: usize,
    inject_slashings: F,
) -> SameEpochSlashingChild
where
    F: FnOnce(&BeaconChainHarness<EphemeralHarnessType<E>>, &[u64]),
{
    let spec = test_spec::<E>();

    let harness: BeaconChainHarness<EphemeralHarnessType<E>> =
        BeaconChainHarness::builder(E::default())
            .spec(Arc::new(spec))
            // This regression fixture uses a single block to slash more than a third of the stake.
            .chain_config(beacon_chain::ChainConfig {
                attester_slashings_disabled_epoch: Some(types::Epoch::max_value()),
                verify_envelope_payload_hash_on_cl: false,
                ..Default::default()
            })
            .deterministic_keypairs(validator_count)
            .fresh_ephemeral_store()
            .mock_execution_layer()
            .build();

    let slots_per_epoch = E::slots_per_epoch();

    // Minimum warm-up for the parent to reach FFG steady state (justified == epoch, finalized ==
    // epoch - 1); 2 epochs is too few.
    let warmup_epochs: u64 = 3;
    harness.advance_slot();
    harness
        .extend_chain(
            slots_per_epoch as usize * warmup_epochs as usize,
            BlockStrategy::OnCanonicalHead,
            AttestationStrategy::AllValidators,
        )
        .await;

    let parent_epoch = Epoch::new(warmup_epochs);
    // ceil(Minimal::slots_per_epoch() * 2/3) = 6
    let parent_slot = parent_epoch.start_slot(slots_per_epoch) + 6;
    let parent_root = harness.extend_to_slot(parent_slot).await;

    let mut parent_state = harness
        .chain
        .state_at_slot(parent_slot, StateSkipConfig::WithStateRoots)
        .expect("should load parent state");
    parent_state
        .build_caches(&harness.chain.spec)
        .expect("should build parent state caches");

    let total_active_balance = parent_state
        .get_total_active_balance()
        .expect("should get parent total active balance");
    let required_balance = ceil_two_thirds(total_active_balance);
    let effective_balance = parent_state
        .validators()
        .get(0)
        .expect("validator 0 should exist")
        .effective_balance;
    let slash_count_needed = total_active_balance
        .checked_sub(required_balance)
        .expect("total active balance should be at least the required balance")
        / effective_balance
        + 1;

    let child_slot = parent_slot + 1;
    let child_proposer = parent_state
        .get_beacon_proposer_index(child_slot, &harness.chain.spec)
        .expect("should get child proposer") as u64;

    // Slash this epoch's timely-target voters (they count toward the current-epoch target balance),
    // excluding the child proposer, to drop target balance below the 2/3 justification threshold.
    let slash_indices = current_epoch_target_attesters(&parent_state, &harness.chain.spec)
        .into_iter()
        .filter(|index| *index != child_proposer)
        .take(slash_count_needed as usize)
        .collect::<Vec<_>>();

    assert_eq!(
        slash_indices.len(),
        slash_count_needed as usize,
        "should have enough current target attesters to slash"
    );

    inject_slashings(&harness, &slash_indices);

    harness.advance_slot();
    let child_root = harness
        .extend_chain(
            1,
            BlockStrategy::OnCanonicalHead,
            AttestationStrategy::AllValidators,
        )
        .await;

    let (
        stored_parent_justified,
        stored_parent_finalized,
        stored_child_justified,
        stored_child_finalized,
        child_slot,
    ) = {
        let fork_choice = harness.chain.canonical_head.fork_choice_read_lock();
        let parent_block = fork_choice
            .get_block(&parent_root)
            .expect("parent should be in fork choice");
        let child_block = fork_choice
            .get_block(&child_root)
            .expect("child should be in fork choice");

        let parent_justified = parent_block
            .unrealized_justified_checkpoint
            .expect("parent should have unrealized justified checkpoint");
        let parent_finalized = parent_block
            .unrealized_finalized_checkpoint
            .expect("parent should have unrealized finalized checkpoint");

        assert_eq!(parent_block.slot, parent_slot);
        assert_eq!(parent_justified.epoch, parent_epoch);
        assert_eq!(parent_finalized.epoch.saturating_add(1u64), parent_epoch);
        assert_eq!(child_block.slot, parent_slot + 1);
        assert_eq!(child_block.slot.epoch(slots_per_epoch), parent_epoch);

        (
            parent_justified,
            parent_finalized,
            child_block
                .unrealized_justified_checkpoint
                .expect("child should have unrealized justified checkpoint"),
            child_block
                .unrealized_finalized_checkpoint
                .expect("child should have unrealized finalized checkpoint"),
            child_block.slot,
        )
    };

    let mut child_state = harness
        .chain
        .state_at_slot(child_slot, StateSkipConfig::WithStateRoots)
        .expect("should load child state");
    child_state
        .build_caches(&harness.chain.spec)
        .expect("should build child state caches");

    let slashed = child_state
        .validators()
        .iter()
        .enumerate()
        .filter_map(|(index, validator)| validator.slashed.then_some(index as u64))
        .collect::<Vec<_>>();
    let child_total_active_balance = child_state
        .get_total_active_balance()
        .expect("should get child total active balance");
    let (child_current_target_balance, child_justification_and_finalization) =
        if child_state.fork_name_unchecked().altair_enabled() {
            let current_target_balance = child_state
                .progressive_balances_cache()
                .current_epoch_target_attesting_balance()
                .expect("should get child current target balance");
            let justification_and_finalization =
                per_epoch_processing::altair::process_justification_and_finalization(&child_state)
                    .expect("should recompute child justification and finalization");
            (current_target_balance, justification_and_finalization)
        } else {
            let validator_statuses = base_validator_statuses(&child_state, &harness.chain.spec);
            let current_target_balance = validator_statuses
                .total_balances
                .current_epoch_target_attesters();
            let justification_and_finalization =
                per_epoch_processing::base::process_justification_and_finalization(
                    &child_state,
                    &validator_statuses.total_balances,
                    &harness.chain.spec,
                )
                .expect("should recompute child justification and finalization");
            (current_target_balance, justification_and_finalization)
        };
    let expected_child_justified =
        child_justification_and_finalization.current_justified_checkpoint();
    let expected_child_finalized = child_justification_and_finalization.finalized_checkpoint();

    assert_eq!(slashed, slash_indices);
    assert!(
        child_current_target_balance < ceil_two_thirds(child_total_active_balance),
        "slashings should reduce current target balance below the justification threshold"
    );
    assert_ne!(
        expected_child_justified, stored_parent_justified,
        "test setup should make the child justified checkpoint differ from the parent's"
    );
    assert_ne!(
        expected_child_finalized, stored_parent_finalized,
        "test setup should make the child finalized checkpoint differ from the parent's"
    );

    SameEpochSlashingChild {
        harness,
        parent_root,
        stored_parent_justified,
        stored_parent_finalized,
        stored_child_justified,
        stored_child_finalized,
        expected_child_justified,
        expected_child_finalized,
        parent_epoch,
    }
}

/// Builds the Phase0 `ValidatorStatuses` for `state`, mirroring the fork choice `on_block` logic
/// used to compute unrealized checkpoints for pre-Altair blocks.
fn base_validator_statuses(state: &BeaconState<E>, spec: &ChainSpec) -> ValidatorStatuses {
    let mut validator_statuses =
        ValidatorStatuses::new(state, spec).expect("should initialize Phase0 validator statuses");
    validator_statuses
        .process_attestations(state)
        .expect("should process Phase0 attestations");
    validator_statuses
}

/// Builds a chain into epoch 1, then advances the slot clock so a block at the returned slot is
/// more than `SLOTS_PER_HISTORICAL_ROOT` after epoch 1's start.
///
/// Justification is skipped while `current_epoch <= GENESIS_EPOCH + 1`, so epoch 1 is first
/// justified when that late block processes the end of epoch 2.
async fn harness_with_epoch_one_justification_deferred_past_state_roots()
-> (BeaconChainHarness<EphemeralHarnessType<E>>, Slot) {
    let spec = test_spec::<E>();
    let slots_per_epoch = E::slots_per_epoch();
    let slots_per_historical_root = E::slots_per_historical_root() as u64;

    let harness: BeaconChainHarness<EphemeralHarnessType<E>> =
        BeaconChainHarness::builder(E::default())
            .spec(Arc::new(spec))
            .deterministic_keypairs(VALIDATOR_COUNT)
            .fresh_ephemeral_store()
            .mock_execution_layer()
            .build();

    harness.advance_slot();
    harness
        .extend_chain(
            (slots_per_epoch * 2 - 2) as usize,
            BlockStrategy::OnCanonicalHead,
            AttestationStrategy::AllValidators,
        )
        .await;

    assert_eq!(
        harness
            .chain
            .canonical_head
            .fork_choice_read_lock()
            .justified_checkpoint()
            .epoch,
        Epoch::new(0),
    );

    let target_slot = Epoch::new(1).start_slot(slots_per_epoch) + slots_per_historical_root + 1;
    while harness.get_current_slot() < target_slot {
        harness.advance_slot();
    }

    (harness, target_slot)
}

/// A current-slot block that justifies epoch 1 after that epoch's start has left
/// `state.state_roots` must import.
#[tokio::test]
async fn import_block_justifying_epoch_older_than_state_roots_window() {
    let (harness, target_slot) =
        harness_with_epoch_one_justification_deferred_past_state_roots().await;

    let head = harness.chain.canonical_head.cached_head();
    let (block_contents, _) = harness
        .make_block(head.snapshot.beacon_state.clone(), target_slot)
        .await;
    let res = harness.process_block_result(block_contents).await;

    assert!(
        res.is_ok(),
        "valid block justifying epoch 1 past SLOTS_PER_HISTORICAL_ROOT should import: {res:?}"
    );
    assert_eq!(
        harness
            .chain
            .canonical_head
            .fork_choice_read_lock()
            .justified_checkpoint()
            .epoch,
        Epoch::new(1),
    );
}

/// A past-epoch block that justifies epoch 1 after that epoch's start has left
/// `state.state_roots` must import.
#[tokio::test]
async fn import_past_epoch_block_justifying_epoch_older_than_state_roots_window() {
    let (harness, target_slot) =
        harness_with_epoch_one_justification_deferred_past_state_roots().await;

    let head = harness.chain.canonical_head.cached_head();
    let (block_contents, _) = harness
        .make_block(head.snapshot.beacon_state.clone(), target_slot)
        .await;

    let later_epoch = target_slot.epoch(E::slots_per_epoch()).saturating_add(1u64);
    let import_slot = later_epoch.start_slot(E::slots_per_epoch());
    while harness.get_current_slot() < import_slot {
        harness.advance_slot();
    }

    let res = harness.process_block_result(block_contents).await;

    assert!(
        res.is_ok(),
        "valid past-epoch block justifying epoch 1 past SLOTS_PER_HISTORICAL_ROOT should import: {res:?}"
    );
    assert_eq!(
        harness
            .chain
            .canonical_head
            .fork_choice_read_lock()
            .justified_checkpoint()
            .epoch,
        Epoch::new(1),
    );
}

fn current_epoch_target_attesters(state: &BeaconState<E>, spec: &ChainSpec) -> Vec<u64> {
    if state.fork_name_unchecked().altair_enabled() {
        state
            .current_epoch_participation()
            .expect("Altair state should have participation flags")
            .iter()
            .enumerate()
            .filter_map(|(index, flags)| {
                flags
                    .has_flag(TIMELY_TARGET_FLAG_INDEX)
                    .ok()
                    .and_then(|has_flag| has_flag.then_some(index as u64))
            })
            .collect()
    } else {
        let validator_statuses = base_validator_statuses(state, spec);
        validator_statuses
            .statuses
            .iter()
            .enumerate()
            .filter_map(|(index, status)| {
                status
                    .is_current_epoch_target_attester
                    .then_some(index as u64)
            })
            .collect()
    }
}
