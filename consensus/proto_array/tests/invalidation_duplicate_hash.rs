//! An equivocating sibling that commits to the latest valid execution block hash must not stop
//! the invalid branch from being invalidated.
//!
//! ```text
//!   genesis -> A(hash hA) -> B -> C   (optimistic)
//!   genesis -> A'(hash hA)            (equivocation, imported after A)
//! ```

use fixed_bytes::FixedBytesExtended;
use proto_array::{
    Block, ExecutionStatus, InvalidationOperation, JustifiedBalances, ProtoArrayForkChoice,
};
use std::collections::BTreeSet;
use std::time::Duration;
use types::{
    AttestationShufflingId, ChainSpec, Checkpoint, Epoch, EthSpec, ExecutionBlockHash, Hash256,
    MainnetEthSpec, Slot,
};

fn root(i: u64) -> Hash256 {
    Hash256::from_low_u64_be(i + 1)
}

fn hash(i: u64) -> ExecutionBlockHash {
    ExecutionBlockHash::from_root(root(i))
}

fn checkpoint() -> Checkpoint {
    Checkpoint {
        epoch: Epoch::new(0),
        root: root(0),
    }
}

fn spec() -> ChainSpec {
    let mut spec = MainnetEthSpec::default_spec();
    spec.gloas_fork_epoch = None;
    spec
}

fn shuffling_id() -> AttestationShufflingId {
    AttestationShufflingId::from_components(Epoch::new(0), Hash256::zero())
}

fn add_block(
    fc: &mut ProtoArrayForkChoice,
    slot: u64,
    block_root: u64,
    parent: u64,
    block_hash: ExecutionBlockHash,
) {
    let block = Block {
        slot: Slot::new(slot),
        root: root(block_root),
        parent_root: Some(root(parent)),
        state_root: Hash256::zero(),
        target_root: Hash256::zero(),
        current_epoch_shuffling_id: shuffling_id(),
        next_epoch_shuffling_id: shuffling_id(),
        justified_checkpoint: checkpoint(),
        finalized_checkpoint: checkpoint(),
        execution_status: ExecutionStatus::Optimistic(block_hash),
        unrealized_justified_checkpoint: None,
        unrealized_finalized_checkpoint: None,
        execution_payload_parent_hash: None,
        execution_payload_block_hash: None,
        proposer_index: Some(0),
        payload_received: false,
    };
    fc.process_block::<MainnetEthSpec>(block, Slot::new(slot), &spec(), Duration::ZERO)
        .unwrap();
}

fn find_head(fc: &mut ProtoArrayForkChoice) -> Hash256 {
    let balances = JustifiedBalances::from_effective_balances(vec![1]).unwrap();
    fc.find_head::<MainnetEthSpec>(
        checkpoint(),
        checkpoint(),
        &balances,
        Hash256::zero(),
        &BTreeSet::new(),
        Slot::new(4),
        &spec(),
    )
    .unwrap()
    .as_pair()
    .0
}

fn is_invalid(fc: &ProtoArrayForkChoice, block_root: u64) -> bool {
    matches!(
        fc.get_block(&root(block_root)).unwrap().execution_status,
        ExecutionStatus::Invalid(_)
    )
}

/// Build the tree, vote for B, and run `op`.
fn run(op: InvalidationOperation) -> ProtoArrayForkChoice {
    let mut fc = ProtoArrayForkChoice::new::<MainnetEthSpec>(
        Slot::new(0),
        Slot::new(0),
        Hash256::zero(),
        checkpoint(),
        checkpoint(),
        shuffling_id(),
        shuffling_id(),
        ExecutionStatus::Optimistic(ExecutionBlockHash::zero()),
        None,
        None,
        0,
        &spec(),
    )
    .unwrap();
    // A, B, C, then the equivocating A' with A's execution block hash.
    add_block(&mut fc, 1, 1, 0, hash(1));
    add_block(&mut fc, 2, 2, 1, hash(2));
    add_block(&mut fc, 3, 3, 2, hash(3));
    add_block(&mut fc, 1, 4, 0, hash(1));
    fc.process_attestation(0, root(2), Slot::new(3), false)
        .unwrap();
    assert_eq!(find_head(&mut fc), root(3));

    fc.process_execution_payload_invalidation::<MainnetEthSpec>(&op, checkpoint())
        .unwrap();
    fc
}

#[test]
fn fcu_invalidates_whole_branch() {
    let mut fc = run(InvalidationOperation::InvalidateMany {
        head_hash: hash(3),
        always_invalidate_head: true,
        latest_valid_ancestor: hash(1),
    });
    assert!(is_invalid(&fc, 2), "B must be invalid");
    assert!(is_invalid(&fc, 3), "C must be invalid");
    assert!(!is_invalid(&fc, 1));
    assert!(!is_invalid(&fc, 4));
    assert_ne!(find_head(&mut fc), root(2));
}

#[test]
fn new_payload_invalidates_whole_branch() {
    // `newPayload` for a child of C names C's hash as the parent that is not valid.
    let fc = run(InvalidationOperation::InvalidateMany {
        head_hash: hash(3),
        always_invalidate_head: false,
        latest_valid_ancestor: hash(1),
    });
    assert!(is_invalid(&fc, 2), "B must be invalid");
    assert!(is_invalid(&fc, 3), "C must be invalid");
    assert!(!is_invalid(&fc, 1));
    assert!(!is_invalid(&fc, 4));
}
