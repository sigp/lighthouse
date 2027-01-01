use super::*;

fn gloas_spec() -> ChainSpec {
    let mut spec = Spec::default_spec();
    spec.proposer_score_boost = 50;
    spec.gloas_fork_epoch = Some(Epoch::new(0));
    spec
}

pub fn get_gloas_chain_following_test_definition() -> ForkChoiceTestDefinition {
    let ops = vec![
        // Build two branches off genesis where one child extends parent's payload chain (Full)
        // and the other does not (Empty).
        Operation::ProcessBlock {
            slot: Slot::new(1),
            root: get_root(1),
            parent_root: get_root(0),
            justified_checkpoint: get_checkpoint(0),
            finalized_checkpoint: get_checkpoint(0),
            execution_payload_parent_hash: Some(get_hash(0)),
            execution_payload_block_hash: Some(get_hash(1)),
        },
        Operation::ProcessBlock {
            slot: Slot::new(1),
            root: get_root(2),
            parent_root: get_root(0),
            justified_checkpoint: get_checkpoint(0),
            finalized_checkpoint: get_checkpoint(0),
            execution_payload_parent_hash: Some(get_hash(99)),
            execution_payload_block_hash: Some(get_hash(2)),
        },
        // Extend both branches to verify that head selection follows the selected chain.
        Operation::ProcessBlock {
            slot: Slot::new(2),
            root: get_root(3),
            parent_root: get_root(1),
            justified_checkpoint: get_checkpoint(0),
            finalized_checkpoint: get_checkpoint(0),
            execution_payload_parent_hash: Some(get_hash(1)),
            execution_payload_block_hash: Some(get_hash(3)),
        },
        Operation::ProcessBlock {
            slot: Slot::new(2),
            root: get_root(4),
            parent_root: get_root(2),
            justified_checkpoint: get_checkpoint(0),
            finalized_checkpoint: get_checkpoint(0),
            execution_payload_parent_hash: Some(get_hash(100)),
            execution_payload_block_hash: Some(get_hash(4)),
        },
        // Mark root_1 as having received its execution payload so that
        // its FULL virtual node exists in the Gloas fork choice tree.
        Operation::ProcessExecutionPayloadEnvelope {
            block_root: get_root(1),
        },
        Operation::AssertParentPayloadStatus {
            block_root: get_root(1),
            expected_status: ParentPayloadStatus::Full,
        },
        Operation::AssertParentPayloadStatus {
            block_root: get_root(2),
            expected_status: ParentPayloadStatus::Empty,
        },
        // With equal full/empty parent weights, tiebreak decides which chain to follow.
        Operation::SetPayloadTiebreak {
            block_root: get_root(0),
            is_timely: true,
            is_data_available: true,
        },
        Operation::FindHead {
            justified_checkpoint: get_checkpoint(0),
            finalized_checkpoint: get_checkpoint(0),
            justified_state_balances: vec![1],
            expected_head: get_root(3),
            current_slot: Slot::new(0),
            expected_payload_status: None,
        },
        // Cross-slot attestation with payload_present=true to Full branch (root 3, slot 2).
        // vote_slot=3 differs from block_slot=2 and payload_present=true, so it counts as Full weight.
        Operation::ProcessGloasAttestation {
            validator_index: 0,
            block_root: get_root(3),
            attestation_slot: Slot::new(3),
            payload_present: true,
        },
        Operation::FindHead {
            justified_checkpoint: get_checkpoint(0),
            finalized_checkpoint: get_checkpoint(0),
            justified_state_balances: vec![1],
            expected_head: get_root(3),
            current_slot: Slot::new(0),
            expected_payload_status: None,
        },
        // Full weight propagated up: root 0 and root 1 should show Full.
        Operation::AssertPayloadStatusByWeight {
            block_root: get_root(0),
            expected_status: PayloadStatus::Full,
            current_slot: None,
            proposer_boost_root: None,
        },
        Operation::AssertPayloadStatusByWeight {
            block_root: get_root(1),
            expected_status: PayloadStatus::Full,
            current_slot: None,
            proposer_boost_root: None,
        },
        // Root 2 has no payload received, so it's always Empty.
        Operation::AssertPayloadStatusByWeight {
            block_root: get_root(2),
            expected_status: PayloadStatus::Empty,
            current_slot: None,
            proposer_boost_root: None,
        },
        // Cross-slot attestations with payload_present=false to Empty branch (root 4, slot 2).
        // Two validators so Empty branch outweighs Full branch.
        Operation::ProcessGloasAttestation {
            validator_index: 1,
            block_root: get_root(4),
            attestation_slot: Slot::new(3),
            payload_present: false,
        },
        Operation::ProcessGloasAttestation {
            validator_index: 2,
            block_root: get_root(4),
            attestation_slot: Slot::new(3),
            payload_present: false,
        },
        Operation::FindHead {
            justified_checkpoint: get_checkpoint(0),
            finalized_checkpoint: get_checkpoint(0),
            justified_state_balances: vec![1, 1, 1],
            expected_head: get_root(4),
            current_slot: Slot::new(0),
            expected_payload_status: None,
        },
        // Empty weight now dominates, so root 0 flips to Empty.
        Operation::AssertPayloadStatusByWeight {
            block_root: get_root(0),
            expected_status: PayloadStatus::Empty,
            current_slot: None,
            proposer_boost_root: None,
        },
        Operation::AssertPayloadStatusByWeight {
            block_root: get_root(2),
            expected_status: PayloadStatus::Empty,
            current_slot: None,
            proposer_boost_root: None,
        },
        // Root 1 (Full branch) still has 1 Full vote and 0 Empty, so it stays Full.
        Operation::AssertPayloadStatusByWeight {
            block_root: get_root(1),
            expected_status: PayloadStatus::Full,
            current_slot: None,
            proposer_boost_root: None,
        },
    ];

    ForkChoiceTestDefinition {
        finalized_block_slot: Slot::new(0),
        justified_checkpoint: get_checkpoint(0),
        finalized_checkpoint: get_checkpoint(0),
        operations: ops,
        execution_payload_parent_hash: Some(get_hash(42)),
        execution_payload_block_hash: Some(get_hash(0)),
        spec: Some(gloas_spec()),
    }
}

pub fn get_gloas_payload_probe_test_definition() -> ForkChoiceTestDefinition {
    let ops = vec![
        // Block 1 at slot 1: child of genesis. Genesis has execution_payload_block_hash=zero
        // (no execution payload at genesis), so all children have parent_payload_status=Empty.
        Operation::ProcessBlock {
            slot: Slot::new(1),
            root: get_root(1),
            parent_root: get_root(0),
            justified_checkpoint: get_checkpoint(0),
            finalized_checkpoint: get_checkpoint(0),
            execution_payload_parent_hash: Some(get_hash(0)),
            execution_payload_block_hash: Some(get_hash(1)),
        },
        // One Full and one Empty vote for the same head block: tie probes via runtime tiebreak,
        // which defaults to Empty unless timely+data-available evidence is set.
        Operation::ProcessPayloadAttestation {
            validator_index: 0,
            block_root: get_root(1),
            attestation_slot: Slot::new(2),
            payload_present: true,
            blob_data_available: false,
        },
        Operation::ProcessPayloadAttestation {
            validator_index: 1,
            block_root: get_root(1),
            attestation_slot: Slot::new(2),
            payload_present: false,
            blob_data_available: false,
        },
        Operation::FindHead {
            justified_checkpoint: get_checkpoint(0),
            finalized_checkpoint: get_checkpoint(0),
            justified_state_balances: vec![1, 1],
            expected_head: get_root(1),
            current_slot: Slot::new(0),
            // 1 bit set is below the PTC_SIZE / 2 threshold, so not timely: Empty.
            expected_payload_status: Some(PayloadStatus::Empty),
        },
        // PTC votes write to bitfields only, not to full/empty weight.
        // Weight is 0 because no CL attestations target this block.
        Operation::AssertPayloadWeights {
            block_root: get_root(1),
            expected_full_weight: 0,
            expected_empty_weight: 0,
        },
        // Flip validator 0 to Empty; both bits now clear.
        Operation::ProcessPayloadAttestation {
            validator_index: 0,
            block_root: get_root(1),
            attestation_slot: Slot::new(3),
            payload_present: false,
            blob_data_available: false,
        },
        Operation::FindHead {
            justified_checkpoint: get_checkpoint(0),
            finalized_checkpoint: get_checkpoint(0),
            justified_state_balances: vec![1, 1],
            expected_head: get_root(1),
            current_slot: Slot::new(0),
            expected_payload_status: Some(PayloadStatus::Empty),
        },
        Operation::AssertPayloadWeights {
            block_root: get_root(1),
            expected_full_weight: 0,
            expected_empty_weight: 0,
        },
        // Same-slot attestation to a new head candidate should be Pending (no payload bucket change).
        // Root 5 is an Empty child of root_1 (parent_hash doesn't match root_1's block_hash),
        // so it's reachable through root_1's Empty direction (root_1 has no payload_received).
        Operation::ProcessBlock {
            slot: Slot::new(3),
            root: get_root(5),
            parent_root: get_root(1),
            justified_checkpoint: get_checkpoint(0),
            finalized_checkpoint: get_checkpoint(0),
            execution_payload_parent_hash: Some(get_hash(101)),
            execution_payload_block_hash: Some(get_hash(5)),
        },
        Operation::ProcessPayloadAttestation {
            validator_index: 2,
            block_root: get_root(5),
            attestation_slot: Slot::new(3),
            payload_present: true,
            blob_data_available: false,
        },
        Operation::FindHead {
            justified_checkpoint: get_checkpoint(0),
            finalized_checkpoint: get_checkpoint(0),
            justified_state_balances: vec![1, 1, 1],
            expected_head: get_root(5),
            current_slot: Slot::new(0),
            expected_payload_status: Some(PayloadStatus::Empty),
        },
        Operation::AssertPayloadWeights {
            block_root: get_root(5),
            expected_full_weight: 0,
            expected_empty_weight: 0,
        },
    ];

    ForkChoiceTestDefinition {
        finalized_block_slot: Slot::new(0),
        justified_checkpoint: get_checkpoint(0),
        finalized_checkpoint: get_checkpoint(0),
        operations: ops,
        // Genesis has zero execution block hash (no payload at genesis), which
        // ensures all children get parent_payload_status=Empty.
        execution_payload_parent_hash: Some(ExecutionBlockHash::zero()),
        execution_payload_block_hash: Some(ExecutionBlockHash::zero()),
        spec: Some(gloas_spec()),
    }
}

/// Test that CL attestation weight can flip the head between Full/Empty branches,
/// overriding the tiebreaker.
pub fn get_gloas_find_head_vote_transition_test_definition() -> ForkChoiceTestDefinition {
    let ops = vec![
        // Competing branches with distinct payload ancestry (Full vs Empty from genesis).
        Operation::ProcessBlock {
            slot: Slot::new(1),
            root: get_root(1),
            parent_root: get_root(0),
            justified_checkpoint: get_checkpoint(0),
            finalized_checkpoint: get_checkpoint(0),
            execution_payload_parent_hash: Some(get_hash(0)),
            execution_payload_block_hash: Some(get_hash(1)),
        },
        Operation::ProcessBlock {
            slot: Slot::new(1),
            root: get_root(2),
            parent_root: get_root(0),
            justified_checkpoint: get_checkpoint(0),
            finalized_checkpoint: get_checkpoint(0),
            execution_payload_parent_hash: Some(get_hash(99)),
            execution_payload_block_hash: Some(get_hash(2)),
        },
        Operation::ProcessBlock {
            slot: Slot::new(2),
            root: get_root(3),
            parent_root: get_root(1),
            justified_checkpoint: get_checkpoint(0),
            finalized_checkpoint: get_checkpoint(0),
            execution_payload_parent_hash: Some(get_hash(1)),
            execution_payload_block_hash: Some(get_hash(3)),
        },
        Operation::ProcessBlock {
            slot: Slot::new(2),
            root: get_root(4),
            parent_root: get_root(2),
            justified_checkpoint: get_checkpoint(0),
            finalized_checkpoint: get_checkpoint(0),
            execution_payload_parent_hash: Some(get_hash(100)),
            execution_payload_block_hash: Some(get_hash(4)),
        },
        // Mark root_1 as having received its execution payload so that
        // its FULL virtual node exists in the Gloas fork choice tree.
        Operation::ProcessExecutionPayloadEnvelope {
            block_root: get_root(1),
        },
        // Equal branch weights: tiebreak FULL picks branch rooted at 3.
        Operation::SetPayloadTiebreak {
            block_root: get_root(0),
            is_timely: true,
            is_data_available: true,
        },
        Operation::FindHead {
            justified_checkpoint: get_checkpoint(0),
            finalized_checkpoint: get_checkpoint(0),
            justified_state_balances: vec![1],
            expected_head: get_root(3),
            current_slot: Slot::new(0),
            expected_payload_status: None,
        },
        // CL attestation to Empty branch (root 4) from validator 0 flips the head to 4.
        Operation::ProcessAttestation {
            validator_index: 0,
            block_root: get_root(4),
            attestation_slot: Slot::new(3),
        },
        Operation::FindHead {
            justified_checkpoint: get_checkpoint(0),
            finalized_checkpoint: get_checkpoint(0),
            justified_state_balances: vec![1],
            expected_head: get_root(4),
            current_slot: Slot::new(0),
            expected_payload_status: None,
        },
        // CL attestation back to Full branch (root 3) returns the head to 3.
        Operation::ProcessAttestation {
            validator_index: 0,
            block_root: get_root(3),
            attestation_slot: Slot::new(4),
        },
        Operation::FindHead {
            justified_checkpoint: get_checkpoint(0),
            finalized_checkpoint: get_checkpoint(0),
            justified_state_balances: vec![1],
            expected_head: get_root(3),
            current_slot: Slot::new(0),
            expected_payload_status: None,
        },
    ];

    ForkChoiceTestDefinition {
        finalized_block_slot: Slot::new(0),
        justified_checkpoint: get_checkpoint(0),
        finalized_checkpoint: get_checkpoint(0),
        operations: ops,
        execution_payload_parent_hash: Some(get_hash(42)),
        execution_payload_block_hash: Some(get_hash(0)),
        spec: Some(gloas_spec()),
    }
}

/// CL attestation weight overrides payload preference tiebreaker.
pub fn get_gloas_weight_priority_over_payload_preference_test_definition()
-> ForkChoiceTestDefinition {
    let ops = vec![
        // Build two branches where one child extends payload (Full) and the other doesn't (Empty).
        Operation::ProcessBlock {
            slot: Slot::new(1),
            root: get_root(1),
            parent_root: get_root(0),
            justified_checkpoint: get_checkpoint(0),
            finalized_checkpoint: get_checkpoint(0),
            execution_payload_parent_hash: Some(get_hash(0)),
            execution_payload_block_hash: Some(get_hash(1)),
        },
        Operation::ProcessBlock {
            slot: Slot::new(1),
            root: get_root(2),
            parent_root: get_root(0),
            justified_checkpoint: get_checkpoint(0),
            finalized_checkpoint: get_checkpoint(0),
            execution_payload_parent_hash: Some(get_hash(99)),
            execution_payload_block_hash: Some(get_hash(2)),
        },
        Operation::ProcessBlock {
            slot: Slot::new(2),
            root: get_root(3),
            parent_root: get_root(1),
            justified_checkpoint: get_checkpoint(0),
            finalized_checkpoint: get_checkpoint(0),
            execution_payload_parent_hash: Some(get_hash(1)),
            execution_payload_block_hash: Some(get_hash(3)),
        },
        Operation::ProcessBlock {
            slot: Slot::new(2),
            root: get_root(4),
            parent_root: get_root(2),
            justified_checkpoint: get_checkpoint(0),
            finalized_checkpoint: get_checkpoint(0),
            execution_payload_parent_hash: Some(get_hash(100)),
            execution_payload_block_hash: Some(get_hash(4)),
        },
        // Mark root_1 as having received its execution payload so that
        // its FULL virtual node exists in the Gloas fork choice tree.
        Operation::ProcessExecutionPayloadEnvelope {
            block_root: get_root(1),
        },
        // Parent prefers Full on equal branch weights (tiebreaker).
        Operation::SetPayloadTiebreak {
            block_root: get_root(0),
            is_timely: true,
            is_data_available: true,
        },
        Operation::FindHead {
            justified_checkpoint: get_checkpoint(0),
            finalized_checkpoint: get_checkpoint(0),
            justified_state_balances: vec![1],
            expected_head: get_root(3),
            current_slot: Slot::new(0),
            expected_payload_status: None,
        },
        // Two CL attestations to the Empty branch make it strictly heavier,
        // overriding the Full tiebreaker.
        Operation::ProcessAttestation {
            validator_index: 0,
            block_root: get_root(4),
            attestation_slot: Slot::new(3),
        },
        Operation::ProcessAttestation {
            validator_index: 1,
            block_root: get_root(4),
            attestation_slot: Slot::new(3),
        },
        Operation::FindHead {
            justified_checkpoint: get_checkpoint(0),
            finalized_checkpoint: get_checkpoint(0),
            justified_state_balances: vec![1, 1],
            expected_head: get_root(4),
            current_slot: Slot::new(0),
            expected_payload_status: None,
        },
    ];

    ForkChoiceTestDefinition {
        finalized_block_slot: Slot::new(0),
        justified_checkpoint: get_checkpoint(0),
        finalized_checkpoint: get_checkpoint(0),
        operations: ops,
        execution_payload_parent_hash: Some(get_hash(42)),
        execution_payload_block_hash: Some(get_hash(0)),
        spec: Some(gloas_spec()),
    }
}

pub fn get_gloas_parent_empty_when_child_points_to_grandparent_test_definition()
-> ForkChoiceTestDefinition {
    let ops = vec![
        // Build a three-block chain A -> B -> C (CL parent links).
        // A: EL parent = genesis hash(0), EL hash = hash(1).
        Operation::ProcessBlock {
            slot: Slot::new(1),
            root: get_root(1),
            parent_root: get_root(0),
            justified_checkpoint: get_checkpoint(0),
            finalized_checkpoint: get_checkpoint(0),
            execution_payload_parent_hash: Some(get_hash(0)),
            execution_payload_block_hash: Some(get_hash(1)),
        },
        // B: EL parent = hash(1), EL hash = hash(2).
        Operation::ProcessBlock {
            slot: Slot::new(2),
            root: get_root(2),
            parent_root: get_root(1),
            justified_checkpoint: get_checkpoint(0),
            finalized_checkpoint: get_checkpoint(0),
            execution_payload_parent_hash: Some(get_hash(1)),
            execution_payload_block_hash: Some(get_hash(2)),
        },
        // C: CL parent is B, but EL parent points to A (hash 1), not B (hash 2).
        // This models B's payload not arriving in time, so C records parent status as Empty.
        Operation::ProcessBlock {
            slot: Slot::new(3),
            root: get_root(3),
            parent_root: get_root(2),
            justified_checkpoint: get_checkpoint(0),
            finalized_checkpoint: get_checkpoint(0),
            execution_payload_parent_hash: Some(get_hash(1)),
            execution_payload_block_hash: Some(get_hash(3)),
        },
        Operation::AssertParentPayloadStatus {
            block_root: get_root(3),
            expected_status: ParentPayloadStatus::Empty,
        },
    ];

    ForkChoiceTestDefinition {
        finalized_block_slot: Slot::new(0),
        justified_checkpoint: get_checkpoint(0),
        finalized_checkpoint: get_checkpoint(0),
        operations: ops,
        execution_payload_parent_hash: Some(get_hash(42)),
        execution_payload_block_hash: Some(get_hash(0)),
        spec: Some(gloas_spec()),
    }
}

/// Test interleaving of blocks, regular attestations, and tiebreaker.
///
/// genesis → block 1 (Full) → block 3
///         → block 2 (Empty) → block 4
///
/// With equal CL weight, tiebreaker determines which branch wins.
/// An extra CL attestation can override the tiebreaker.
pub fn get_gloas_interleaved_attestations_test_definition() -> ForkChoiceTestDefinition {
    let ops = vec![
        // Step 1: Two competing blocks at slot 1.
        Operation::ProcessBlock {
            slot: Slot::new(1),
            root: get_root(1),
            parent_root: get_root(0),
            justified_checkpoint: get_checkpoint(0),
            finalized_checkpoint: get_checkpoint(0),
            execution_payload_parent_hash: Some(get_hash(0)),
            execution_payload_block_hash: Some(get_hash(1)),
        },
        Operation::ProcessBlock {
            slot: Slot::new(1),
            root: get_root(2),
            parent_root: get_root(0),
            justified_checkpoint: get_checkpoint(0),
            finalized_checkpoint: get_checkpoint(0),
            execution_payload_parent_hash: Some(get_hash(99)),
            execution_payload_block_hash: Some(get_hash(2)),
        },
        // Step 2: Regular attestations arrive, one per branch (equal CL weight).
        Operation::ProcessAttestation {
            validator_index: 0,
            block_root: get_root(1),
            attestation_slot: Slot::new(1),
        },
        Operation::ProcessAttestation {
            validator_index: 1,
            block_root: get_root(2),
            attestation_slot: Slot::new(1),
        },
        // Step 3: Child blocks at slot 2.
        Operation::ProcessBlock {
            slot: Slot::new(2),
            root: get_root(3),
            parent_root: get_root(1),
            justified_checkpoint: get_checkpoint(0),
            finalized_checkpoint: get_checkpoint(0),
            execution_payload_parent_hash: Some(get_hash(1)),
            execution_payload_block_hash: Some(get_hash(3)),
        },
        Operation::ProcessBlock {
            slot: Slot::new(2),
            root: get_root(4),
            parent_root: get_root(2),
            justified_checkpoint: get_checkpoint(0),
            finalized_checkpoint: get_checkpoint(0),
            execution_payload_parent_hash: Some(get_hash(100)),
            execution_payload_block_hash: Some(get_hash(4)),
        },
        // Mark root_1 as having received its execution payload so that
        // its FULL virtual node exists in the Gloas fork choice tree.
        Operation::ProcessExecutionPayloadEnvelope {
            block_root: get_root(1),
        },
        // Step 4: Set tiebreaker to Empty on genesis so the Empty branch wins.
        Operation::SetPayloadTiebreak {
            block_root: get_root(0),
            is_timely: false,
            is_data_available: false,
        },
        Operation::FindHead {
            justified_checkpoint: get_checkpoint(0),
            finalized_checkpoint: get_checkpoint(0),
            justified_state_balances: vec![1, 1],
            expected_head: get_root(4),
            current_slot: Slot::new(1),
            expected_payload_status: None,
        },
        // Weights are tied (1 vote each branch), tiebreaker is Empty.
        Operation::AssertPayloadStatusByWeight {
            block_root: get_root(0),
            expected_status: PayloadStatus::Empty,
            current_slot: None,
            proposer_boost_root: None,
        },
        // Step 5: Flip tiebreaker to Full so the Full branch wins.
        Operation::SetPayloadTiebreak {
            block_root: get_root(0),
            is_timely: true,
            is_data_available: true,
        },
        Operation::FindHead {
            justified_checkpoint: get_checkpoint(0),
            finalized_checkpoint: get_checkpoint(0),
            justified_state_balances: vec![1, 1],
            expected_head: get_root(3),
            current_slot: Slot::new(100),
            expected_payload_status: None,
        },
        // Weights still tied, tiebreaker flipped to Full.
        Operation::AssertPayloadStatusByWeight {
            block_root: get_root(0),
            expected_status: PayloadStatus::Full,
            current_slot: None,
            proposer_boost_root: None,
        },
        // Step 6: Add extra CL weight to the Empty branch; this overrides the Full tiebreaker.
        Operation::ProcessAttestation {
            validator_index: 2,
            block_root: get_root(4),
            attestation_slot: Slot::new(3),
        },
        Operation::FindHead {
            justified_checkpoint: get_checkpoint(0),
            finalized_checkpoint: get_checkpoint(0),
            justified_state_balances: vec![1, 1, 1],
            expected_head: get_root(4),
            current_slot: Slot::new(100),
            expected_payload_status: None,
        },
    ];

    ForkChoiceTestDefinition {
        finalized_block_slot: Slot::new(0),
        justified_checkpoint: get_checkpoint(0),
        finalized_checkpoint: get_checkpoint(0),
        operations: ops,
        execution_payload_parent_hash: Some(get_hash(42)),
        execution_payload_block_hash: Some(get_hash(0)),
        spec: Some(gloas_spec()),
    }
}

/// Test interleaving of blocks, payload validation, and attestations.
///
/// Scenario (branching at block 1 since genesis has no payload):
///   - Genesis block (slot 0) with zero execution block hash
///   - Block 1 (slot 1) child of genesis (Empty parent status since genesis hash=zero)
///   - Block 2 (slot 2) extends block 1 Full chain (parent_hash matches block 1's block_hash)
///   - Block 3 (slot 2) extends block 1 Empty chain (parent_hash doesn't match)
///   - Before payload arrives: payload_received is false for block 1, only Empty reachable
///   - Process execution payload for block 1 → payload_received becomes true
///   - Both Full and Empty directions from block 1 become available
///   - With equal weight, tiebreaker prefers Full → Block 2 wins
pub fn get_gloas_payload_received_interleaving_test_definition() -> ForkChoiceTestDefinition {
    let ops = vec![
        // Block 1 at slot 1: child of genesis. Genesis has zero block hash, so
        // parent_payload_status = Empty regardless of block 1's execution_payload_parent_hash.
        Operation::ProcessBlock {
            slot: Slot::new(1),
            root: get_root(1),
            parent_root: get_root(0),
            justified_checkpoint: get_checkpoint(0),
            finalized_checkpoint: get_checkpoint(0),
            execution_payload_parent_hash: Some(get_hash(0)),
            execution_payload_block_hash: Some(get_hash(1)),
        },
        // Block 2 at slot 2: Full child of block 1 (parent_hash matches block 1's block_hash).
        Operation::ProcessBlock {
            slot: Slot::new(2),
            root: get_root(2),
            parent_root: get_root(1),
            justified_checkpoint: get_checkpoint(0),
            finalized_checkpoint: get_checkpoint(0),
            execution_payload_parent_hash: Some(get_hash(1)),
            execution_payload_block_hash: Some(get_hash(2)),
        },
        // Block 3 at slot 2: Empty child of block 1 (parent_hash doesn't match block 1's block_hash).
        Operation::ProcessBlock {
            slot: Slot::new(2),
            root: get_root(3),
            parent_root: get_root(1),
            justified_checkpoint: get_checkpoint(0),
            finalized_checkpoint: get_checkpoint(0),
            execution_payload_parent_hash: Some(get_hash(99)),
            execution_payload_block_hash: Some(get_hash(3)),
        },
        // Verify parent_payload_status is set correctly.
        Operation::AssertParentPayloadStatus {
            block_root: get_root(1),
            expected_status: ParentPayloadStatus::Empty,
        },
        Operation::AssertParentPayloadStatus {
            block_root: get_root(2),
            expected_status: ParentPayloadStatus::Full,
        },
        Operation::AssertParentPayloadStatus {
            block_root: get_root(3),
            expected_status: ParentPayloadStatus::Empty,
        },
        // Genesis does NOT have payload_received (no payload at genesis).
        Operation::AssertPayloadReceived {
            block_root: get_root(0),
            expected: false,
        },
        // Block 1 does not have payload_received yet.
        Operation::AssertPayloadReceived {
            block_root: get_root(1),
            expected: false,
        },
        // Give one vote to each competing child so they have equal weight.
        Operation::ProcessAttestation {
            validator_index: 0,
            block_root: get_root(2),
            attestation_slot: Slot::new(2),
        },
        Operation::ProcessAttestation {
            validator_index: 1,
            block_root: get_root(3),
            attestation_slot: Slot::new(2),
        },
        // Before payload_received on block 1: only Empty direction available.
        // Block 3 (Empty child) is reachable, Block 2 (Full child) is not.
        Operation::FindHead {
            justified_checkpoint: get_checkpoint(0),
            finalized_checkpoint: get_checkpoint(0),
            justified_state_balances: vec![1, 1],
            expected_head: get_root(3),
            current_slot: Slot::new(100),
            expected_payload_status: None,
        },
        // Process execution payload envelope for block 1 → payload_received becomes true.
        Operation::ProcessExecutionPayloadEnvelope {
            block_root: get_root(1),
        },
        Operation::AssertPayloadReceived {
            block_root: get_root(1),
            expected: true,
        },
        // After payload_received on block 1: both Full and Empty directions available.
        // Equal weight, tiebreaker prefers Full → Block 2 (Full child) wins.
        Operation::FindHead {
            justified_checkpoint: get_checkpoint(0),
            finalized_checkpoint: get_checkpoint(0),
            justified_state_balances: vec![1, 1],
            expected_head: get_root(2),
            current_slot: Slot::new(100),
            expected_payload_status: None,
        },
    ];

    ForkChoiceTestDefinition {
        finalized_block_slot: Slot::new(0),
        justified_checkpoint: get_checkpoint(0),
        finalized_checkpoint: get_checkpoint(0),
        operations: ops,
        // Genesis has zero execution block hash (no payload at genesis).
        execution_payload_parent_hash: Some(ExecutionBlockHash::zero()),
        execution_payload_block_hash: Some(ExecutionBlockHash::zero()),
        spec: Some(gloas_spec()),
    }
}

/// Block 2 builds on the `FULL` variant of block 1. Block 1's payload is invalidated while block
/// 2's envelope awaits import, so the envelope is rejected and does not set `payload_received`.
pub fn get_gloas_envelope_on_invalid_payload_test_definition() -> ForkChoiceTestDefinition {
    let ops = vec![
        Operation::ProcessBlock {
            slot: Slot::new(1),
            root: get_root(1),
            parent_root: get_root(0),
            justified_checkpoint: get_checkpoint(0),
            finalized_checkpoint: get_checkpoint(0),
            execution_payload_parent_hash: Some(get_hash(0)),
            execution_payload_block_hash: Some(get_hash(1)),
        },
        Operation::ProcessBlock {
            slot: Slot::new(2),
            root: get_root(2),
            parent_root: get_root(1),
            justified_checkpoint: get_checkpoint(0),
            finalized_checkpoint: get_checkpoint(0),
            execution_payload_parent_hash: Some(get_hash(1)),
            execution_payload_block_hash: Some(get_hash(2)),
        },
        Operation::AssertParentPayloadStatus {
            block_root: get_root(2),
            expected_status: ParentPayloadStatus::Full,
        },
        // Block 1's payload must be revealed before the EL can invalidate it.
        Operation::ProcessOptimisticExecutionPayloadEnvelope {
            block_root: get_root(1),
        },
        Operation::InvalidatePayload {
            head_hash: get_hash(1),
            latest_valid_ancestor: None,
        },
        Operation::InvalidProcessExecutionPayloadEnvelope {
            block_root: get_root(2),
        },
        Operation::AssertPayloadReceived {
            block_root: get_root(2),
            expected: false,
        },
    ];

    ForkChoiceTestDefinition {
        finalized_block_slot: Slot::new(0),
        justified_checkpoint: get_checkpoint(0),
        finalized_checkpoint: get_checkpoint(0),
        operations: ops,
        execution_payload_parent_hash: Some(ExecutionBlockHash::zero()),
        execution_payload_block_hash: Some(ExecutionBlockHash::zero()),
        spec: Some(gloas_spec()),
    }
}

/// When `current_slot == node.slot + 1`, spec `get_weight` zeroes out Full and Empty
/// weights so the tiebreaker decides. Tests that the zero-out is applied and
/// doesn't just compare raw payload weights.
pub fn get_gloas_previous_slot_tiebreaker_test_definition() -> ForkChoiceTestDefinition {
    let ops = vec![
        // Block 1 at slot 1 with its payload received.
        // Genesis has zero block hash so all its children are Empty (genesis never has
        // payload_received). Block 1's parent_hash doesn't match zero → Empty child.
        Operation::ProcessBlock {
            slot: Slot::new(1),
            root: get_root(1),
            parent_root: get_root(0),
            justified_checkpoint: get_checkpoint(0),
            finalized_checkpoint: get_checkpoint(0),
            execution_payload_parent_hash: Some(get_hash(0)),
            execution_payload_block_hash: Some(get_hash(1)),
        },
        Operation::ProcessExecutionPayloadEnvelope {
            block_root: get_root(1),
        },
        // Block 2 at slot 2 with a mismatched EL parent hash, giving it an Empty parent payload status.
        Operation::ProcessBlock {
            slot: Slot::new(2),
            root: get_root(2),
            parent_root: get_root(1),
            justified_checkpoint: get_checkpoint(0),
            finalized_checkpoint: get_checkpoint(0),
            execution_payload_parent_hash: Some(get_hash(99)),
            execution_payload_block_hash: Some(get_hash(2)),
        },
        // More Full weight than Empty on block 1.
        Operation::ProcessGloasAttestation {
            validator_index: 0,
            block_root: get_root(1),
            attestation_slot: Slot::new(2),
            payload_present: true,
        },
        // Materialize the attestation into `full_payload_weight`.
        Operation::FindHead {
            justified_checkpoint: get_checkpoint(0),
            finalized_checkpoint: get_checkpoint(0),
            justified_state_balances: vec![1],
            expected_head: get_root(1),
            current_slot: Slot::new(1),
            expected_payload_status: Some(PayloadStatus::Full),
        },
        // Before zero-out (current_slot == block 1's slot), raw weights decide payload status (Full)
        Operation::AssertPayloadStatusByWeight {
            block_root: get_root(1),
            expected_status: PayloadStatus::Full,
            current_slot: Some(Slot::new(1)),
            proposer_boost_root: None,
        },
        // At current_slot == block 1's slot + 1, both weights zero out and the
        // tiebreaker picks Empty (block 2 extends block 1 with an Empty parent
        // payload status).
        Operation::AssertPayloadStatusByWeight {
            block_root: get_root(1),
            expected_status: PayloadStatus::Empty,
            current_slot: Some(Slot::new(2)),
            proposer_boost_root: Some(get_root(2)),
        },
    ];

    ForkChoiceTestDefinition {
        finalized_block_slot: Slot::new(0),
        justified_checkpoint: get_checkpoint(0),
        finalized_checkpoint: get_checkpoint(0),
        operations: ops,
        execution_payload_parent_hash: Some(ExecutionBlockHash::zero()),
        execution_payload_block_hash: Some(ExecutionBlockHash::zero()),
        spec: Some(gloas_spec()),
    }
}

/// Proposer boost on a descendant can flip an ancestor's canonical payload status.
/// Boost supports the ancestor's Full variant (via the descendant's Full parent
/// payload status) but not Empty, so a large enough boost overrides raw Empty weight.
pub fn get_gloas_proposer_boost_flips_ancestor_test_definition() -> ForkChoiceTestDefinition {
    let ops = vec![
        // Block 1 at slot 1 with payload received.
        Operation::ProcessBlock {
            slot: Slot::new(1),
            root: get_root(1),
            parent_root: get_root(0),
            justified_checkpoint: get_checkpoint(0),
            finalized_checkpoint: get_checkpoint(0),
            execution_payload_parent_hash: Some(get_hash(0)),
            execution_payload_block_hash: Some(get_hash(1)),
        },
        Operation::ProcessExecutionPayloadEnvelope {
            block_root: get_root(1),
        },
        // Block 2 at slot 3 with a Full parent payload status (skip slot 2 so
        // block 1's previous-slot zero-out doesn't fire at current_slot 3).
        Operation::ProcessBlock {
            slot: Slot::new(3),
            root: get_root(2),
            parent_root: get_root(1),
            justified_checkpoint: get_checkpoint(0),
            finalized_checkpoint: get_checkpoint(0),
            execution_payload_parent_hash: Some(get_hash(1)),
            execution_payload_block_hash: Some(get_hash(2)),
        },
        // One Empty vote on block 1. Balance totals are chosen so the proposer
        // boost score exceeds the single Empty voter's balance.
        Operation::ProcessGloasAttestation {
            validator_index: 0,
            block_root: get_root(1),
            attestation_slot: Slot::new(2),
            payload_present: false,
        },
        Operation::FindHead {
            justified_checkpoint: get_checkpoint(0),
            finalized_checkpoint: get_checkpoint(0),
            justified_state_balances: vec![100, 10000],
            expected_head: get_root(1),
            current_slot: Slot::new(3),
            expected_payload_status: Some(PayloadStatus::Empty),
        },
        // Without boost the raw weights decide and Empty wins.
        Operation::AssertPayloadStatusByWeight {
            block_root: get_root(1),
            expected_status: PayloadStatus::Empty,
            current_slot: Some(Slot::new(3)),
            proposer_boost_root: None,
        },
        // With boost on block 2 the boost supports block 1's Full variant, so Full wins.
        Operation::AssertPayloadStatusByWeight {
            block_root: get_root(1),
            expected_status: PayloadStatus::Full,
            current_slot: Some(Slot::new(3)),
            proposer_boost_root: Some(get_root(2)),
        },
    ];

    ForkChoiceTestDefinition {
        finalized_block_slot: Slot::new(0),
        justified_checkpoint: get_checkpoint(0),
        finalized_checkpoint: get_checkpoint(0),
        operations: ops,
        execution_payload_parent_hash: Some(ExecutionBlockHash::zero()),
        execution_payload_block_hash: Some(ExecutionBlockHash::zero()),
        spec: Some(gloas_spec()),
    }
}

/// Tests the slot check in `should_build_on_full`. When the parent is from an earlier slot the
/// function returns `true` and ignores PTC data-availability votes. It only checks those votes
/// when the parent is from the immediately preceding slot.
pub fn get_gloas_should_build_on_full_test_definition() -> ForkChoiceTestDefinition {
    let ops = vec![
        // Block 1 at slot 1, child of genesis.
        Operation::ProcessBlock {
            slot: Slot::new(1),
            root: get_root(1),
            parent_root: get_root(0),
            justified_checkpoint: get_checkpoint(0),
            finalized_checkpoint: get_checkpoint(0),
            execution_payload_parent_hash: Some(get_hash(0)),
            execution_payload_block_hash: Some(get_hash(1)),
        },
        // PTC has voted the payload data unavailable. `is_timely` sets `payload_received` so the votes
        // are consulted, and clearing the data-availability bits gives the "false" votes a majority.
        Operation::SetPayloadTiebreak {
            block_root: get_root(1),
            is_timely: true,
            is_data_available: false,
        },
        // When the parent is `Empty` `should_build_on_full` returns `false`. This check runs before
        // the slot check, so the result is `false` for both the previous-slot case (block slot 1, proposal slot 2)
        // and an earlier-slot case (proposal slot 3).
        Operation::AssertShouldBuildOnFull {
            block_root: get_root(1),
            parent_payload_status: PayloadStatus::Empty,
            proposal_slot: Slot::new(2),
            expected: false,
        },
        Operation::AssertShouldBuildOnFull {
            block_root: get_root(1),
            parent_payload_status: PayloadStatus::Empty,
            proposal_slot: Slot::new(3),
            expected: false,
        },
        // `Full` parent from the immediately preceding slot (block slot 1, proposal slot 2). The PTC
        // votes are consulted, and since data is unavailable the proposer does not build on full.
        Operation::AssertShouldBuildOnFull {
            block_root: get_root(1),
            parent_payload_status: PayloadStatus::Full,
            proposal_slot: Slot::new(2),
            expected: false,
        },
        // `Full` parent from an *earlier* slot (block slot 1, proposal slot 3). The slot check
        // short-circuits to `true` without consulting the (unavailable) PTC votes.
        Operation::AssertShouldBuildOnFull {
            block_root: get_root(1),
            parent_payload_status: PayloadStatus::Full,
            proposal_slot: Slot::new(3),
            expected: true,
        },
        // Flip the PTC view to *available* and re-check the previous-slot case. The votes now permit
        // building on full.
        Operation::SetPayloadTiebreak {
            block_root: get_root(1),
            is_timely: true,
            is_data_available: true,
        },
        Operation::AssertShouldBuildOnFull {
            block_root: get_root(1),
            parent_payload_status: PayloadStatus::Full,
            proposal_slot: Slot::new(2),
            expected: true,
        },
    ];

    ForkChoiceTestDefinition {
        finalized_block_slot: Slot::new(0),
        justified_checkpoint: get_checkpoint(0),
        finalized_checkpoint: get_checkpoint(0),
        operations: ops,
        execution_payload_parent_hash: Some(get_hash(42)),
        execution_payload_block_hash: Some(get_hash(0)),
        spec: Some(gloas_spec()),
    }
}

/// When the justified checkpoint has no viable descendants, `get_head` must still
/// resolve the PENDING seed to EMPTY or FULL.
pub fn get_pending_head_resolves_when_justified_subtree_non_viable_test_definition()
-> ForkChoiceTestDefinition {
    let slots_per_epoch = Spec::slots_per_epoch();
    let ops = vec![
        // Justified block at the first slot of epoch 1.
        Operation::ProcessBlock {
            slot: Slot::new(slots_per_epoch),
            root: get_root(2),
            parent_root: get_root(0),
            justified_checkpoint: get_checkpoint(0),
            finalized_checkpoint: get_checkpoint(0),
            execution_payload_parent_hash: Some(get_hash(0)),
            execution_payload_block_hash: Some(get_hash(2)),
        },
        // Child with stale voting source (below viability horizon).
        Operation::ProcessBlock {
            slot: Slot::new(2 * slots_per_epoch),
            root: get_root(3),
            parent_root: get_root(2),
            justified_checkpoint: get_checkpoint(0),
            finalized_checkpoint: get_checkpoint(0),
            execution_payload_parent_hash: Some(get_hash(99)),
            execution_payload_block_hash: Some(get_hash(3)),
        },
        Operation::FindHead {
            justified_checkpoint: Checkpoint {
                epoch: Epoch::new(1),
                root: get_root(2),
            },
            finalized_checkpoint: get_checkpoint(0),
            justified_state_balances: vec![1],
            expected_head: get_root(2),
            current_slot: Slot::new(4 * slots_per_epoch),
            expected_payload_status: Some(PayloadStatus::Empty),
        },
        Operation::AssertShouldBuildOnFull {
            block_root: get_root(2),
            parent_payload_status: PayloadStatus::Empty,
            proposal_slot: Slot::new(4 * slots_per_epoch + 1),
            expected: false,
        },
    ];

    ForkChoiceTestDefinition {
        finalized_block_slot: Slot::new(0),
        justified_checkpoint: get_checkpoint(0),
        finalized_checkpoint: get_checkpoint(0),
        operations: ops,
        execution_payload_parent_hash: Some(get_hash(42)),
        execution_payload_block_hash: Some(get_hash(0)),
        spec: Some(gloas_spec()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn gloas_fork_boundary_spec() -> ChainSpec {
        let mut spec = Spec::default_spec();
        spec.proposer_score_boost = 50;
        spec.gloas_fork_epoch = Some(Epoch::new(1));
        spec
    }

    /// Gloas fork boundary: a chain starting pre-Gloas (V17 nodes) that crosses into
    /// Gloas (V29 nodes). The head should advance through the fork boundary.
    ///
    /// Parameters:
    /// - `skip_first_gloas_slot`: if true, there is no block at the first Gloas slot (slot 32);
    ///   the first V29 block appears at slot 33.
    /// - `first_gloas_block_full`: if true, the first V29 block extends the parent V17 node's
    ///   EL chain (Full parent payload status). If false, it doesn't (Empty).
    fn get_gloas_fork_boundary_test_definition(
        skip_first_gloas_slot: bool,
        first_gloas_block_full: bool,
    ) -> ForkChoiceTestDefinition {
        let mut ops = vec![];

        // Block at slot 31 — last pre-Gloas slot. Created as a V17 node because
        // gloas_fork_epoch = 1 means Gloas starts at slot 32.
        //
        // The test harness sets execution_status = Optimistic(ExecutionBlockHash::from_root(root)),
        // so this V17 node's EL block hash = ExecutionBlockHash::from_root(get_root(1)).
        ops.push(Operation::ProcessBlock {
            slot: Slot::new(Spec::slots_per_epoch() - 1),
            root: get_root(1),
            parent_root: get_root(0),
            justified_checkpoint: get_checkpoint(0),
            finalized_checkpoint: get_checkpoint(0),
            execution_payload_parent_hash: None,
            execution_payload_block_hash: None,
        });

        // First Gloas block (V29 node).
        let gloas_slot = if skip_first_gloas_slot {
            Spec::slots_per_epoch() + 1
        } else {
            Spec::slots_per_epoch()
        };

        // The first Gloas block should always have the pre-Gloas block as its execution parent,
        // although this is currently not checked anywhere (the spec doesn't mention this).
        ops.push(Operation::ProcessBlock {
            slot: Slot::new(gloas_slot),
            root: get_root(2),
            parent_root: get_root(1),
            justified_checkpoint: get_checkpoint(0),
            finalized_checkpoint: get_checkpoint(0),
            execution_payload_parent_hash: Some(get_hash(1)),
            execution_payload_block_hash: Some(get_hash(2)),
        });

        // Parent payload status of the fork boundary block: its parent is pre-Gloas.
        ops.push(Operation::AssertParentPayloadStatus {
            block_root: get_root(2),
            expected_status: ParentPayloadStatus::PreGloas,
        });

        // Mark root 2's execution payload as received so the Full virtual child exists.
        if first_gloas_block_full {
            ops.push(Operation::ProcessExecutionPayloadEnvelope {
                block_root: get_root(2),
            });
        }

        // Extend the chain with another V29 block (Full child of root 2).
        ops.push(Operation::ProcessBlock {
            slot: Slot::new(gloas_slot + 1),
            root: get_root(3),
            parent_root: get_root(2),
            justified_checkpoint: get_checkpoint(0),
            finalized_checkpoint: get_checkpoint(0),
            execution_payload_parent_hash: if first_gloas_block_full {
                Some(get_hash(2))
            } else {
                Some(get_hash(1))
            },
            execution_payload_block_hash: Some(get_hash(3)),
        });

        // Head should advance to the tip of the chain through the fork boundary.
        ops.push(Operation::FindHead {
            justified_checkpoint: get_checkpoint(0),
            finalized_checkpoint: get_checkpoint(0),
            justified_state_balances: vec![1],
            expected_head: get_root(3),
            current_slot: Slot::new(gloas_slot + 1),
            expected_payload_status: None,
        });

        ops.push(Operation::AssertParentPayloadStatus {
            block_root: get_root(3),
            expected_status: if first_gloas_block_full {
                ParentPayloadStatus::Full
            } else {
                ParentPayloadStatus::Empty
            },
        });

        ForkChoiceTestDefinition {
            finalized_block_slot: Slot::new(0),
            justified_checkpoint: get_checkpoint(0),
            finalized_checkpoint: get_checkpoint(0),
            operations: ops,
            // Genesis is V17 (slot 0 < Gloas fork slot), these are unused for V17.
            execution_payload_parent_hash: None,
            execution_payload_block_hash: None,
            spec: Some(gloas_fork_boundary_spec()),
        }
    }

    #[test]
    fn fork_boundary_no_skip_full() {
        get_gloas_fork_boundary_test_definition(false, true).run();
    }

    #[test]
    fn fork_boundary_no_skip_empty() {
        get_gloas_fork_boundary_test_definition(false, false).run();
    }

    #[test]
    fn fork_boundary_skip_first_gloas_slot_full() {
        get_gloas_fork_boundary_test_definition(true, true).run();
    }

    #[test]
    fn fork_boundary_skip_first_gloas_slot_empty() {
        get_gloas_fork_boundary_test_definition(true, false).run();
    }

    #[test]
    fn chain_following() {
        let test = get_gloas_chain_following_test_definition();
        test.run();
    }

    #[test]
    fn payload_probe() {
        let test = get_gloas_payload_probe_test_definition();
        test.run();
    }

    #[test]
    fn find_head_vote_transition() {
        let test = get_gloas_find_head_vote_transition_test_definition();
        test.run();
    }

    #[test]
    fn weight_priority_over_payload_preference() {
        let test = get_gloas_weight_priority_over_payload_preference_test_definition();
        test.run();
    }

    #[test]
    fn parent_empty_when_child_points_to_grandparent() {
        let test = get_gloas_parent_empty_when_child_points_to_grandparent_test_definition();
        test.run();
    }

    #[test]
    fn interleaved_attestations() {
        let test = get_gloas_interleaved_attestations_test_definition();
        test.run();
    }

    #[test]
    fn envelope_on_invalid_payload() {
        let test = get_gloas_envelope_on_invalid_payload_test_definition();
        test.run();
    }

    #[test]
    fn payload_received_interleaving() {
        let test = get_gloas_payload_received_interleaving_test_definition();
        test.run();
    }

    #[test]
    fn previous_slot_tiebreaker() {
        let test = get_gloas_previous_slot_tiebreaker_test_definition();
        test.run();
    }

    #[test]
    fn proposer_boost_flips_ancestor() {
        let test = get_gloas_proposer_boost_flips_ancestor_test_definition();
        test.run();
    }

    #[test]
    fn should_build_on_full_slot_check() {
        let test = get_gloas_should_build_on_full_test_definition();
        test.run();
    }

    #[test]
    fn pending_head_resolves_when_justified_subtree_non_viable() {
        get_pending_head_resolves_when_justified_subtree_non_viable_test_definition().run();
    }

    /// Test that execution payload invalidation propagates across the V17→V29 fork
    /// boundary: after invalidating a V17 parent, head must not select any descendant.
    ///
    ///   genesis(V17) -> block_1(V17, slot 31) -> block_2(V29, slot 32)
    #[test]
    fn mixed_v17_v29_invalidation() {
        let balances = vec![1];
        let mut ops = vec![];

        // V17 block at slot 31 (pre-Gloas).
        ops.push(Operation::ProcessBlock {
            slot: Slot::new(Spec::slots_per_epoch() - 1),
            root: get_root(1),
            parent_root: get_root(0),
            justified_checkpoint: get_checkpoint(0),
            finalized_checkpoint: get_checkpoint(0),
            execution_payload_parent_hash: None,
            execution_payload_block_hash: None,
        });

        // V29 block at slot 32 (first Gloas slot), child of block 1.
        ops.push(Operation::ProcessBlock {
            slot: Slot::new(Spec::slots_per_epoch()),
            root: get_root(2),
            parent_root: get_root(1),
            justified_checkpoint: get_checkpoint(0),
            finalized_checkpoint: get_checkpoint(0),
            execution_payload_parent_hash: Some(get_hash(1)),
            execution_payload_block_hash: Some(get_hash(2)),
        });

        // Vote for block 2 (V29) so both blocks have weight.
        ops.push(Operation::ProcessAttestation {
            validator_index: 0,
            block_root: get_root(2),
            attestation_slot: Slot::new(Spec::slots_per_epoch()),
        });

        // FindHead triggers apply_score_changes which materializes the vote.
        ops.push(Operation::FindHead {
            justified_checkpoint: get_checkpoint(0),
            finalized_checkpoint: get_checkpoint(0),
            justified_state_balances: balances.clone(),
            expected_head: get_root(2),
            current_slot: Slot::new(Spec::slots_per_epoch()),
            expected_payload_status: None,
        });

        // Invalidate block 1 (V17). filter_node_tree excludes the entire branch.
        ops.push(Operation::InvalidatePayload {
            head_hash: get_hash(1),
            latest_valid_ancestor: Some(get_hash(0)),
        });

        // Head falls back to genesis — the invalid branch is no longer selectable.
        ops.push(Operation::FindHead {
            justified_checkpoint: get_checkpoint(0),
            finalized_checkpoint: get_checkpoint(0),
            justified_state_balances: balances.clone(),
            expected_head: get_root(0),
            current_slot: Slot::new(Spec::slots_per_epoch()),
            expected_payload_status: None,
        });

        ForkChoiceTestDefinition {
            finalized_block_slot: Slot::new(0),
            justified_checkpoint: get_checkpoint(0),
            finalized_checkpoint: get_checkpoint(0),
            operations: ops,
            execution_payload_parent_hash: None,
            execution_payload_block_hash: None,
            spec: Some(gloas_fork_boundary_spec()),
        }
        .run();
    }

    fn gloas_test_definition(operations: Vec<Operation>) -> ForkChoiceTestDefinition {
        ForkChoiceTestDefinition {
            finalized_block_slot: Slot::new(0),
            justified_checkpoint: get_checkpoint(0),
            finalized_checkpoint: get_checkpoint(0),
            operations,
            execution_payload_parent_hash: Some(get_hash(42)),
            execution_payload_block_hash: Some(get_hash(0)),
            spec: Some(gloas_spec()),
        }
    }

    /// Two blocks commit to the payload `get_hash(3)`. A reveals it, B never does.
    ///
    ///   genesis -> P (revealed) =FULL=> B (bid get_hash(3), never revealed)
    ///   genesis -> A (revealed get_hash(3))
    fn unrevealed_bid_ops() -> Vec<Operation> {
        vec![
            Operation::ProcessBlock {
                slot: Slot::new(1),
                root: get_root(1),
                parent_root: get_root(0),
                justified_checkpoint: get_checkpoint(0),
                finalized_checkpoint: get_checkpoint(0),
                execution_payload_parent_hash: Some(get_hash(42)),
                execution_payload_block_hash: Some(get_hash(1)),
            },
            Operation::ProcessOptimisticExecutionPayloadEnvelope {
                block_root: get_root(1),
            },
            Operation::ProcessBlock {
                slot: Slot::new(2),
                root: get_root(2),
                parent_root: get_root(1),
                justified_checkpoint: get_checkpoint(0),
                finalized_checkpoint: get_checkpoint(0),
                execution_payload_parent_hash: Some(get_hash(1)),
                execution_payload_block_hash: Some(get_hash(3)),
            },
            Operation::ProcessBlock {
                slot: Slot::new(3),
                root: get_root(3),
                parent_root: get_root(0),
                justified_checkpoint: get_checkpoint(0),
                finalized_checkpoint: get_checkpoint(0),
                execution_payload_parent_hash: Some(get_hash(42)),
                execution_payload_block_hash: Some(get_hash(3)),
            },
            Operation::ProcessOptimisticExecutionPayloadEnvelope {
                block_root: get_root(3),
            },
        ]
    }

    /// VALID for A's payload must not validate B's branch through B's unrevealed bid.
    #[test]
    fn valid_payload_skips_unrevealed_bid() {
        let mut ops = unrevealed_bid_ops();

        ops.push(Operation::ValidatePayload {
            block_hash: get_hash(3),
        });
        ops.push(Operation::InvalidatePayload {
            head_hash: get_hash(1),
            latest_valid_ancestor: None,
        });

        ops.push(Operation::AssertExecutionStatus {
            block_root: get_root(1),
            expected: ExecutionStatus::Invalid(get_hash(1)),
        });
        ops.push(Operation::AssertExecutionStatus {
            block_root: get_root(2),
            expected: ExecutionStatus::Invalid(get_hash(3)),
        });
        ops.push(Operation::AssertExecutionStatus {
            block_root: get_root(3),
            expected: ExecutionStatus::Valid(get_hash(3)),
        });

        gloas_test_definition(ops).run();
    }

    /// An invalid B must not make A's payload invalid, so A keeps its `FULL` children.
    #[test]
    fn invalid_unrevealed_bid_keeps_revealed_payload_valid() {
        let mut ops = unrevealed_bid_ops();

        ops.push(Operation::InvalidatePayload {
            head_hash: get_hash(1),
            latest_valid_ancestor: None,
        });
        ops.push(Operation::AssertExecutionStatus {
            block_root: get_root(2),
            expected: ExecutionStatus::Invalid(get_hash(3)),
        });
        ops.push(Operation::AssertPayloadInvalid {
            block_hash: get_hash(3),
            expected: false,
        });

        // C builds on A's payload.
        ops.push(Operation::ProcessBlock {
            slot: Slot::new(4),
            root: get_root(4),
            parent_root: get_root(3),
            justified_checkpoint: get_checkpoint(0),
            finalized_checkpoint: get_checkpoint(0),
            execution_payload_parent_hash: Some(get_hash(3)),
            execution_payload_block_hash: Some(get_hash(4)),
        });
        ops.push(Operation::ProcessAttestation {
            validator_index: 0,
            block_root: get_root(4),
            attestation_slot: Slot::new(4),
        });
        ops.push(Operation::FindHead {
            justified_checkpoint: get_checkpoint(0),
            finalized_checkpoint: get_checkpoint(0),
            justified_state_balances: vec![1],
            expected_head: get_root(4),
            current_slot: Slot::new(4),
            expected_payload_status: None,
        });

        gloas_test_definition(ops).run();
    }

    /// `latest_valid_ancestor` resolves to the block that revealed the payload, not a newer
    /// block that only bid on it.
    ///
    ///   genesis -> A (get_hash(1)) =FULL=> A2 =FULL=> A3
    ///   genesis -> B (bid get_hash(1), never revealed)
    #[test]
    fn latest_valid_ancestor_skips_unrevealed_bid() {
        let ops = vec![
            Operation::ProcessBlock {
                slot: Slot::new(1),
                root: get_root(1),
                parent_root: get_root(0),
                justified_checkpoint: get_checkpoint(0),
                finalized_checkpoint: get_checkpoint(0),
                execution_payload_parent_hash: Some(get_hash(42)),
                execution_payload_block_hash: Some(get_hash(1)),
            },
            Operation::ProcessOptimisticExecutionPayloadEnvelope {
                block_root: get_root(1),
            },
            Operation::ProcessBlock {
                slot: Slot::new(2),
                root: get_root(2),
                parent_root: get_root(1),
                justified_checkpoint: get_checkpoint(0),
                finalized_checkpoint: get_checkpoint(0),
                execution_payload_parent_hash: Some(get_hash(1)),
                execution_payload_block_hash: Some(get_hash(2)),
            },
            Operation::ProcessOptimisticExecutionPayloadEnvelope {
                block_root: get_root(2),
            },
            Operation::ProcessBlock {
                slot: Slot::new(3),
                root: get_root(3),
                parent_root: get_root(2),
                justified_checkpoint: get_checkpoint(0),
                finalized_checkpoint: get_checkpoint(0),
                execution_payload_parent_hash: Some(get_hash(2)),
                execution_payload_block_hash: Some(get_hash(3)),
            },
            Operation::ProcessOptimisticExecutionPayloadEnvelope {
                block_root: get_root(3),
            },
            // Imported last, so a newest-first lookup of `get_hash(1)` finds B before A.
            Operation::ProcessBlock {
                slot: Slot::new(4),
                root: get_root(4),
                parent_root: get_root(0),
                justified_checkpoint: get_checkpoint(0),
                finalized_checkpoint: get_checkpoint(0),
                execution_payload_parent_hash: Some(get_hash(42)),
                execution_payload_block_hash: Some(get_hash(1)),
            },
            // With B taken as the ancestor, only A3 is invalidated.
            Operation::InvalidatePayload {
                head_hash: get_hash(3),
                latest_valid_ancestor: Some(get_hash(1)),
            },
            Operation::AssertExecutionStatus {
                block_root: get_root(1),
                expected: ExecutionStatus::Optimistic(get_hash(1)),
            },
            Operation::AssertExecutionStatus {
                block_root: get_root(2),
                expected: ExecutionStatus::Invalid(get_hash(2)),
            },
            Operation::AssertExecutionStatus {
                block_root: get_root(3),
                expected: ExecutionStatus::Invalid(get_hash(3)),
            },
        ];

        gloas_test_definition(ops).run();
    }
}
