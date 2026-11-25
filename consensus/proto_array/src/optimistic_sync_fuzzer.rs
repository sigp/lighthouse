//! Property tests for optimistic sync across the Gloas boundary.
//! Run longer searches with `PROPTEST_CASES=10000 cargo test -p proto_array optimistic_sync_fuzzer`.

use crate::core::ProtoNode;
use crate::{
    Block, ExecutionStatus, InvalidationOperation, JustifiedBalances, PayloadBlockHash,
    PayloadStatus, ProtoArrayForkChoice,
};
use fixed_bytes::FixedBytesExtended;
use proptest::prelude::*;
use std::time::Duration;
use types::{
    AttestationShufflingId, ChainSpec, Checkpoint, Epoch, EthSpec, ExecutionBlockHash, ForkName,
    Hash256, MinimalEthSpec, Slot,
};

const VALIDATORS: usize = 8;

#[derive(Clone, Debug)]
enum OptSyncOperation {
    AddBlock {
        parent: u8,
        slot_gap: u64,
        build_on_full: bool,
        commitment: Commitment,
    },
    Reveal {
        block: u8,
        verified: bool,
    },
    Validate {
        block: u8,
    },
    /// Execution proofs vouch for the payload a block's bid names, which may not have arrived.
    Prove {
        block: u8,
    },
    Invalidate {
        block: u8,
        latest_valid: LatestValid,
    },
    Vote {
        block: u8,
        validator: usize,
        slot: VoteSlot,
        payload_present: bool,
    },
    /// A PTC member's vote on a Gloas block. Members may lie about the envelope.
    PayloadAttestation {
        block: u8,
        ptc_index: u8,
        payload_present: bool,
        blob_data_available: bool,
    },
    /// A proposer equivocation: a sibling of `block` at the same slot whose bid names the same
    /// payload. One envelope payload satisfies both, so the hash is legitimately shared.
    Equivocate {
        block: u8,
    },
    /// Persist fork choice and load it back, as a restart does.
    Restart,
    /// Advance the clock without a block.
    Tick {
        slots: u64,
    },
    /// Give proposer boost to `block`, if it arrived in the current slot.
    Boost {
        block: u8,
    },
}

/// The payload hash a block's bid commits to.
#[derive(Clone, Debug)]
enum Commitment {
    /// A real payload, delivered by envelope. `valid` is the EL's hidden verdict on the payload
    /// itself; ancestry is accounted for separately.
    Genuine { valid: bool },
    /// A hash no payload matches.
    Fake(u8),
    /// The hash of a payload already in fork choice. The builder or proposer chose the bid hash,
    /// and no envelope for this block can ever satisfy it. Generated only by `optimistic_sync`:
    /// it reproduces a known bug that would mask everything else.
    Collide(u8),
}

/// Where the finalized anchor sits relative to the Gloas fork.
#[derive(Clone, Copy, Debug)]
enum Anchor {
    /// The epoch before the fork: a pre-Gloas anchor with a valid payload. With a genesis fork
    /// there is no such epoch, so this falls back to `ForkEpoch`.
    PreFork,
    /// The fork epoch itself.
    ForkEpoch,
    /// This many epochs after the fork.
    PostFork(u8),
}

#[derive(Clone, Debug)]
enum LatestValid {
    HeadOnly,
    KnownAncestor { always_invalidate_head: bool },
    Unknown { always_invalidate_head: bool },
}

#[derive(Clone, Debug)]
enum VoteSlot {
    Same,
    Next,
    Absolute(u64),
}

fn operations(collisions: bool) -> impl Strategy<Value = Vec<OptSyncOperation>> {
    use OptSyncOperation::*;

    // Zero selects the newest block. Bias towards it to grow chains as well as forks.
    let block = || prop_oneof![2 => Just(0u8), 3 => any::<u8>()];
    let commitment = prop_oneof![
        5 => Just(Commitment::Genuine { valid: true }),
        2 => Just(Commitment::Genuine { valid: false }),
        1 => any::<u8>().prop_map(Commitment::Fake),
        if collisions { 2 } else { 0 } => block().prop_map(Commitment::Collide),
    ];
    let latest_valid = prop_oneof![
        Just(LatestValid::HeadOnly),
        any::<bool>().prop_map(|always_invalidate_head| LatestValid::KnownAncestor {
            always_invalidate_head
        }),
        any::<bool>().prop_map(|always_invalidate_head| LatestValid::Unknown {
            always_invalidate_head
        }),
    ];
    let vote_slot = prop_oneof![
        Just(VoteSlot::Same),
        Just(VoteSlot::Next),
        any::<u64>().prop_map(VoteSlot::Absolute),
    ];
    let step = prop_oneof![
        5 => (block(), 1..=5u64, any::<bool>(), commitment).prop_map(
            |(parent, slot_gap, build_on_full, commitment)| AddBlock {
                parent, slot_gap, build_on_full, commitment
            }),
        3 => (block(), any::<bool>()).prop_map(|(block, verified)| Reveal { block, verified }),
        1 => block().prop_map(|block| Validate { block }),
        1 => block().prop_map(|block| Prove { block }),
        2 => (block(), latest_valid).prop_map(|(block, latest_valid)| Invalidate { block, latest_valid }),
        2 => (block(), 0..VALIDATORS, vote_slot, any::<bool>()).prop_map(
            |(block, validator, slot, payload_present)| Vote { block, validator, slot, payload_present }),
        2 => (block(), any::<u8>(), any::<bool>(), any::<bool>()).prop_map(
            |(block, ptc_index, payload_present, blob_data_available)| PayloadAttestation {
                block, ptc_index, payload_present, blob_data_available
            }),
        1 => block().prop_map(|block| Equivocate { block }),
        1 => Just(Restart),
        1 => (1..=3u64).prop_map(|slots| Tick { slots }),
        1 => block().prop_map(|block| Boost { block }),
    ];
    proptest::collection::vec(step, 1..=64)
}

struct Scenario {
    fc: ProtoArrayForkChoice,
    // The execution parent specified by each input block. These links skip EMPTY payloads.
    // Indices are stable because the scenario never prunes the finalized anchor.
    execution_parents: Vec<Option<usize>>,
    // The EL's hidden verdict on each block's own payload. `false` for commitments no envelope
    // can satisfy.
    payload_valid: Vec<bool>,
    // The block whose genuine payload this block's bid names: itself, or the block it equivocates
    // with. `None` for commitments no envelope can satisfy.
    payload_owner: Vec<Option<usize>>,
    balances: JustifiedBalances,
    spec: ChainSpec,
    checkpoint: Checkpoint,
    current_slot: Slot,
    // Cleared whenever the clock moves past the boosted block's slot.
    proposer_boost_root: Hash256,
}

fn block_hash(node: &ProtoNode) -> ExecutionBlockHash {
    match node.block_hash() {
        PayloadBlockHash::Hash(hash) => hash,
        PayloadBlockHash::PreMerge => {
            panic!("generated block {:?} lost its payload hash", node.root())
        }
    }
}

impl Scenario {
    fn new(fork_epoch: Epoch, anchor: Anchor) -> Result<Self, String> {
        let mut spec = ForkName::Fulu.make_genesis_spec(MinimalEthSpec::default_spec());
        spec.gloas_fork_epoch = Some(fork_epoch);
        let anchor_epoch = match anchor {
            Anchor::PreFork => fork_epoch.saturating_sub(1u64),
            Anchor::ForkEpoch => fork_epoch,
            Anchor::PostFork(epochs) => fork_epoch.saturating_add(u64::from(epochs)),
        };
        let checkpoint = Checkpoint {
            epoch: anchor_epoch,
            root: Hash256::from_low_u64_be(1),
        };
        let slots_per_epoch = MinimalEthSpec::slots_per_epoch();
        let anchor_slot = checkpoint.epoch.start_slot(slots_per_epoch);
        let shuffling_id =
            AttestationShufflingId::from_components(checkpoint.epoch, checkpoint.root);
        let hash = ExecutionBlockHash::from_root(checkpoint.root);
        // Like checkpoint sync: a Gloas anchor's payload is not revealed until its envelope is
        // fetched, which the `Reveal` operation models.
        let gloas_anchor = checkpoint.epoch >= fork_epoch;
        let fc = ProtoArrayForkChoice::new::<MinimalEthSpec>(
            anchor_slot,
            anchor_slot,
            Hash256::zero(),
            checkpoint,
            checkpoint,
            shuffling_id.clone(),
            shuffling_id,
            if gloas_anchor {
                ExecutionStatus::NotYetRevealed(hash)
            } else {
                ExecutionStatus::Valid(hash)
            },
            gloas_anchor.then(ExecutionBlockHash::zero),
            gloas_anchor.then_some(hash),
            0,
            &spec,
        )?;
        Ok(Self {
            fc,
            execution_parents: vec![None],
            payload_valid: vec![true],
            payload_owner: vec![Some(0)],
            balances: JustifiedBalances::from_effective_balances(vec![32_000_000_000; VALIDATORS])
                .map_err(|e| format!("{e:?}"))?,
            spec,
            checkpoint,
            // Start close enough to the fork that even short traces can cross it.
            current_slot: fork_epoch
                .start_slot(slots_per_epoch)
                .saturating_sub(3u64)
                .max(anchor_slot),
            proposer_boost_root: Hash256::zero(),
        })
    }

    /// Whether the EL would judge block `i`'s payload VALID: its own payload and every payload
    /// on its execution ancestry are valid.
    fn truly_valid(&self, i: usize) -> bool {
        std::iter::successors(Some(i), |&j| self.execution_parents[j])
            .all(|j| self.payload_valid[j])
    }

    /// Whether the EL can have seen block `i`'s payload: it is genuine, and was imported inside
    /// a pre-Gloas block or by envelope. A Gloas anchor counts only once its envelope arrives.
    fn revealed(&self, i: usize) -> bool {
        let node = &self.fc.proto_array.nodes[i];
        self.payload_owner[i].is_some()
            && (!node.is_gloas() || self.fc.is_payload_received(&node.root()))
    }

    /// Like `select`, but only among blocks satisfying `eligible`, newest first. Choosing from
    /// eligible blocks keeps EL verdicts from being wasted on blocks they cannot apply to.
    fn select_where(&self, selector: u8, eligible: impl Fn(usize) -> bool) -> Option<usize> {
        let candidates: Vec<usize> = (0..self.fc.proto_array.nodes.len())
            .rev()
            .filter(|&i| eligible(i))
            .collect();
        candidates
            .get(usize::from(selector) % candidates.len().max(1))
            .copied()
    }

    fn select(&self, selector: u8) -> usize {
        let len = self.fc.proto_array.nodes.len();
        len.saturating_sub(1)
            .saturating_sub(usize::from(selector) % len)
    }

    fn add_block(
        &mut self,
        parent: usize,
        slot_gap: u64,
        build_on_full: bool,
        commitment: Commitment,
    ) -> Result<(), String> {
        let collide_with = match commitment {
            Commitment::Collide(selector) => Some(self.select(selector)),
            Commitment::Genuine { .. } | Commitment::Fake(_) => None,
        };
        let nodes = &self.fc.proto_array.nodes;
        let parent_node = &nodes[parent];
        let execution_parent = if parent_node.is_gloas()
            && !(build_on_full && self.fc.is_payload_received(&parent_node.root()))
        {
            self.execution_parents[parent]
        } else {
            Some(parent)
        };
        // Block import rejects a child of an invalid block before it reaches fork choice.
        if parent_node.is_invalid() || execution_parent.is_some_and(|i| nodes[i].is_invalid()) {
            return Ok(());
        }
        let parent_hash =
            execution_parent.map_or_else(ExecutionBlockHash::zero, |i| block_hash(&nodes[i]));
        let slot = self
            .current_slot
            .max(parent_node.slot().saturating_add(slot_gap));
        let gloas = self
            .spec
            .fork_name_at_slot::<MinimalEthSpec>(slot)
            .gloas_enabled();
        let root = Hash256::from_low_u64_be((nodes.len() as u64).saturating_add(1));
        // A pre-Gloas block carries its payload, so only a Gloas bid can lie about it.
        let commitment = if gloas {
            commitment
        } else {
            match commitment {
                Commitment::Genuine { valid } => Commitment::Genuine { valid },
                Commitment::Fake(_) | Commitment::Collide(_) => Commitment::Genuine { valid: true },
            }
        };
        let index = nodes.len();
        let (hash, payload_owner, payload_valid) = match commitment {
            Commitment::Genuine { valid } => {
                (ExecutionBlockHash::from_root(root), Some(index), valid)
            }
            // Fake commitments use a separate hash space.
            Commitment::Fake(byte) => (
                ExecutionBlockHash::from_root(Hash256::from_low_u64_be(
                    u64::MAX.saturating_sub(u64::from(byte)),
                )),
                None,
                false,
            ),
            Commitment::Collide(_) => (
                block_hash(&nodes[collide_with.ok_or("collision target")?]),
                None,
                false,
            ),
        };
        self.import(
            Block {
                slot,
                root,
                parent_root: Some(parent_node.root()),
                state_root: Hash256::zero(),
                target_root: self.checkpoint.root,
                current_epoch_shuffling_id: self.shuffling_id(),
                next_epoch_shuffling_id: self.shuffling_id(),
                justified_checkpoint: self.checkpoint,
                finalized_checkpoint: self.checkpoint,
                unrealized_justified_checkpoint: Some(self.checkpoint),
                unrealized_finalized_checkpoint: Some(self.checkpoint),
                execution_status: if gloas {
                    ExecutionStatus::irrelevant()
                } else {
                    ExecutionStatus::Optimistic(hash)
                },
                execution_payload_parent_hash: gloas.then_some(parent_hash),
                execution_payload_block_hash: gloas.then_some(hash),
                proposer_index: Some(0),
                payload_received: false,
            },
            execution_parent,
            payload_owner,
            payload_valid,
        )
    }

    fn set_slot(&mut self, slot: Slot) {
        if slot != self.current_slot {
            self.proposer_boost_root = Hash256::zero();
        }
        self.current_slot = slot;
    }

    fn shuffling_id(&self) -> AttestationShufflingId {
        AttestationShufflingId::from_components(self.checkpoint.epoch, self.checkpoint.root)
    }

    /// Import `block`, recording its model state.
    fn import(
        &mut self,
        block: Block,
        execution_parent: Option<usize>,
        payload_owner: Option<usize>,
        payload_valid: bool,
    ) -> Result<(), String> {
        let slot = block.slot;
        let current_slot = self.current_slot.max(slot);
        // Fault B at import: a block whose execution ancestry is valid must be accepted.
        let valid_ancestry = execution_parent.is_none_or(|i| self.truly_valid(i));
        // Block import rejects a Gloas block whose bid builds on a payload known to be invalid,
        // possibly through an equivocating sibling that commits to the same payload.
        if !valid_ancestry
            && block
                .execution_payload_parent_hash
                .is_some_and(|hash| self.fc.proto_array.is_payload_invalid(&hash))
        {
            return Ok(());
        }
        self.fc
            .process_block::<MinimalEthSpec>(block, current_slot, &self.spec, Duration::ZERO)
            .map_err(|e| {
                if valid_ancestry {
                    format!("block on valid execution ancestry rejected: {e}")
                } else {
                    e
                }
            })?;
        self.execution_parents.push(execution_parent);
        self.payload_valid.push(payload_valid);
        self.payload_owner.push(payload_owner);
        self.set_slot(current_slot);
        Ok(())
    }

    fn apply(&mut self, op: &OptSyncOperation) -> Result<(), String> {
        match *op {
            OptSyncOperation::AddBlock {
                parent,
                slot_gap,
                build_on_full,
                ref commitment,
            } => {
                self.add_block(
                    self.select(parent),
                    slot_gap,
                    build_on_full,
                    commitment.clone(),
                )?;
            }
            OptSyncOperation::Reveal { block, verified } => {
                let Some(i) = self.select_where(block, |i| {
                    let node = &self.fc.proto_array.nodes[i];
                    self.payload_owner[i].is_some()
                        && node.is_gloas()
                        && !self.fc.is_payload_received(&node.root())
                }) else {
                    return Ok(());
                };
                let node = &self.fc.proto_array.nodes[i];
                let hash = block_hash(node);
                // The EL only answers VALID for a valid payload; an invalid one may still be
                // imported optimistically while the EL is SYNCING.
                let verified = verified && self.truly_valid(i);
                // Includes a Gloas anchor, whose envelope checkpoint sync fetches late.
                if self.payload_owner[i].is_some()
                    && node.is_gloas()
                    && !self.fc.is_payload_received(&node.root())
                    && !(verified && node.is_invalid())
                {
                    let status = if verified {
                        ExecutionStatus::Valid(hash)
                    } else {
                        ExecutionStatus::Optimistic(hash)
                    };
                    // A late optimistic envelope can arrive after an ancestor was invalidated.
                    let previous = node.execution_status();
                    let root = node.root();
                    self.fc.on_payload_envelope_received(root, status)?;
                    assert!(self.fc.is_payload_received(&root));
                    if matches!(previous, ExecutionStatus::NotYetRevealed(_)) {
                        assert_eq!(self.fc.proto_array.nodes[i].execution_status(), status);
                    }
                }
            }
            OptSyncOperation::Validate { block } => {
                let Some(i) = self.select_where(block, |i| self.revealed(i) && self.truly_valid(i))
                else {
                    return Ok(());
                };
                let node = &self.fc.proto_array.nodes[i];
                // The EL answers VALID for any payload it imported that is valid, whatever fork
                // choice currently believes.
                if self.revealed(i)
                    && self.truly_valid(i)
                    && node.execution_status().is_execution_enabled()
                {
                    let hash = block_hash(node);
                    self.fc.process_execution_payload_validation(hash)?;
                    assert_eq!(
                        self.fc.proto_array.nodes[i].execution_status(),
                        ExecutionStatus::Valid(hash)
                    );
                }
            }
            OptSyncOperation::Prove { block } => {
                // Proofs exist only for a genuine payload, and only a valid one can be proven.
                let Some(i) = self.select_where(block, |i| {
                    self.payload_owner[i].is_some()
                        && self.truly_valid(i)
                        && self.fc.proto_array.nodes[i]
                            .execution_status()
                            .is_execution_enabled()
                }) else {
                    return Ok(());
                };
                let root = self.fc.proto_array.nodes[i].root();
                self.fc
                    .process_execution_payload_validation_by_block_root(root)?;
                assert!(matches!(
                    self.fc.proto_array.nodes[i].execution_status(),
                    ExecutionStatus::Valid(_)
                ));
            }
            OptSyncOperation::Invalidate {
                block,
                ref latest_valid,
            } => {
                // The EL answers INVALID for any payload it imported on an invalid ancestry,
                // including one fork choice wrongly holds as `Valid`.
                let Some(i) = self.select_where(block, |i| {
                    i != 0 && self.revealed(i) && !self.truly_valid(i)
                }) else {
                    return Ok(());
                };
                let nodes = &self.fc.proto_array.nodes;
                let head_hash = block_hash(&nodes[i]);
                let op = match latest_valid {
                    LatestValid::HeadOnly => InvalidationOperation::InvalidateOne { head_hash },
                    LatestValid::Unknown {
                        always_invalidate_head,
                    } => InvalidationOperation::InvalidateMany {
                        head_hash,
                        always_invalidate_head: *always_invalidate_head,
                        // Outside the hash spaces used by genuine payloads and fake commitments.
                        latest_valid_ancestor: ExecutionBlockHash::from_root(Hash256::repeat_byte(
                            0x42,
                        )),
                    },
                    LatestValid::KnownAncestor {
                        always_invalidate_head,
                    } => {
                        // The EL's latest valid hash: the closest truly valid execution ancestor.
                        let mut ancestors =
                            std::iter::successors(self.execution_parents[i], |&j| {
                                self.execution_parents[j]
                            });
                        let Some(ancestor) = ancestors.find(|&j| self.truly_valid(j)) else {
                            return Ok(());
                        };
                        InvalidationOperation::InvalidateMany {
                            head_hash,
                            always_invalidate_head: *always_invalidate_head,
                            latest_valid_ancestor: block_hash(&nodes[ancestor]),
                        }
                    }
                };
                self.fc
                    .process_execution_payload_invalidation::<MinimalEthSpec>(
                        &op,
                        self.checkpoint,
                    )?;
                if op.invalidate_head() {
                    assert_eq!(
                        self.fc.proto_array.nodes[i].execution_status(),
                        ExecutionStatus::Invalid(head_hash)
                    );
                }
                // With a usable latest valid hash the whole range above it is condemned: every
                // payload on the head's execution chain down to the latest valid one.
                if let Some(latest_valid) = op.latest_valid_ancestor() {
                    let proto_array = &self.fc.proto_array;
                    let head_root = proto_array.nodes[i].root();
                    let usable = proto_array
                        .execution_block_hash_to_beacon_block_root(&latest_valid)
                        .is_some_and(|root| proto_array.is_descendant(root, head_root));
                    if usable {
                        for j in std::iter::successors(Some(i), |&j| self.execution_parents[j])
                            .take_while(|&j| block_hash(&proto_array.nodes[j]) != latest_valid)
                        {
                            assert!(
                                proto_array.nodes[j].is_invalid(),
                                "block {j} between invalid head {i} and latest valid {latest_valid:?} is {}",
                                proto_array.nodes[j].execution_status()
                            );
                        }
                    }
                }
            }
            OptSyncOperation::Vote {
                block,
                validator,
                ref slot,
                payload_present,
            } => {
                let node = &self.fc.proto_array.nodes[self.select(block)];
                let slot = match slot {
                    VoteSlot::Same => node.slot(),
                    VoteSlot::Next => node.slot().saturating_add(1u64),
                    VoteSlot::Absolute(slot) => Slot::new(*slot),
                };
                self.fc
                    .process_attestation(validator, node.root(), slot, payload_present)?;
            }
            OptSyncOperation::PayloadAttestation {
                block,
                ptc_index,
                payload_present,
                blob_data_available,
            } => {
                let node = &self.fc.proto_array.nodes[self.select(block)];
                if node.is_gloas() {
                    self.fc.process_payload_attestation(
                        node.root(),
                        usize::from(ptc_index) % MinimalEthSpec::ptc_size(),
                        payload_present,
                        blob_data_available,
                    )?;
                }
            }
            OptSyncOperation::Equivocate { block } => {
                let i = self.select(block);
                let node = &self.fc.proto_array.nodes[i];
                let Some(parent) = node.parent() else {
                    return Ok(());
                };
                let nodes = &self.fc.proto_array.nodes;
                // Block import rejects a child of an invalid block before it reaches fork choice.
                if node.is_invalid()
                    || nodes[parent].is_invalid()
                    || self.execution_parents[i].is_some_and(|j| nodes[j].is_invalid())
                {
                    return Ok(());
                }
                let mut block = self
                    .fc
                    .get_block(&node.root())
                    .ok_or("equivocation target")?;
                let index = self.fc.proto_array.nodes.len();
                block.root = Hash256::from_low_u64_be((index as u64).saturating_add(1));
                // The sibling starts from scratch: its own copy of the payload is unjudged.
                block.payload_received = false;
                block.proposer_index = Some(0);
                if block.execution_payload_block_hash.is_some() {
                    block.execution_status = ExecutionStatus::irrelevant();
                } else if let PayloadBlockHash::Hash(hash) = block.block_hash() {
                    block.execution_status = ExecutionStatus::Optimistic(hash);
                }
                let (execution_parent, payload_owner, payload_valid) = (
                    self.execution_parents[i],
                    self.payload_owner[i],
                    self.payload_valid[i],
                );
                self.import(block, execution_parent, payload_owner, payload_valid)?;
            }
            OptSyncOperation::Tick { slots } => {
                self.set_slot(self.current_slot.saturating_add(slots));
            }
            OptSyncOperation::Boost { block } => {
                let i = self.select(block);
                let node = &self.fc.proto_array.nodes[i];
                if i != 0 && node.slot() == self.current_slot {
                    self.proposer_boost_root = node.root();
                }
            }
            OptSyncOperation::Restart => {
                let bytes = self.fc.as_bytes();
                let restored = ProtoArrayForkChoice::from_bytes(&bytes, self.fc.balances.clone())?;
                assert!(restored == self.fc, "fork choice changed across a restart");
                self.fc = restored;
            }
        }
        Ok(())
    }
}

fn run(fork_epoch: Epoch, anchor: Anchor, steps: Vec<OptSyncOperation>) -> Result<(), String> {
    let mut scenario = Scenario::new(fork_epoch, anchor)?;
    let balances = scenario.balances.clone();
    for (step, op) in steps.iter().enumerate() {
        let before: Vec<_> = scenario
            .fc
            .proto_array
            .nodes
            .iter()
            .map(ProtoNode::execution_status)
            .collect();
        scenario
            .apply(op)
            .map_err(|e| format!("step {step} {op:?}: {e}"))?;
        let head = scenario.fc.find_head::<MinimalEthSpec>(
            scenario.checkpoint,
            scenario.checkpoint,
            &balances,
            scenario.proposer_boost_root,
            &Default::default(),
            scenario.current_slot,
            &scenario.spec,
        )?;
        assert!(
            !scenario
                .fc
                .get_node_execution_status(head)
                .map_err(|e| format!("{e:?}"))?
                .is_invalid(),
            "invalid head {head:?} after step {step} {op:?}"
        );
        // The head's FULL node runs its payload, so the payload must have arrived.
        if head.payload_status() == PayloadStatus::Full {
            assert!(
                scenario.fc.is_payload_received(&head.root()),
                "head {head:?} is FULL without its envelope after step {step} {op:?}"
            );
        }
        // A proposer may only build on a payload it has and that is not known to be invalid.
        let head_node = scenario
            .fc
            .proto_array
            .nodes
            .get(
                *scenario
                    .fc
                    .proto_array
                    .indices
                    .get(&head.root())
                    .ok_or("head index")?,
            )
            .ok_or("head node")?;
        if head_node.is_gloas()
            && head.payload_status() != PayloadStatus::Pending
            && scenario.fc.should_build_on_full::<MinimalEthSpec>(
                &head.root(),
                head.payload_status(),
                scenario.current_slot.saturating_add(1u64),
            )?
        {
            assert!(
                scenario.fc.is_payload_received(&head.root()) && !head_node.is_invalid(),
                "proposer told to build on the payload of {head:?} ({}) after step {step} {op:?}",
                head_node.execution_status()
            );
        }

        let nodes = &scenario.fc.proto_array.nodes;
        assert_eq!(nodes.len(), scenario.execution_parents.len());
        for (i, node) in nodes.iter().enumerate() {
            let Some(owner) = scenario.payload_owner[i] else {
                continue;
            };
            let hash = block_hash(node);
            let truly_valid = scenario.truly_valid(i);
            // Fault A: a VALID verdict must never reach a payload the EL holds invalid.
            if matches!(node.execution_status(), ExecutionStatus::Valid(_)) {
                assert!(
                    truly_valid,
                    "invalid payload of block {i} recorded as {} after step {step} {op:?}",
                    node.execution_status()
                );
            }
            if scenario.revealed(i) {
                // Fault B: a valid imported payload must not be reported invalid at import or gossip.
                if truly_valid {
                    assert!(
                        !scenario.fc.proto_array.is_payload_invalid(&hash),
                        "valid payload of block {i} reported invalid after step {step} {op:?}"
                    );
                }
                // latestValidHash must resolve to a block whose bid names this genuine payload.
                let resolved = scenario
                    .fc
                    .proto_array
                    .execution_block_hash_to_beacon_block_root(&hash)
                    .and_then(|root| scenario.fc.proto_array.indices.get(&root).copied());
                assert!(
                    resolved.is_some_and(|j| scenario.payload_owner[j] == Some(owner)),
                    "payload hash of block {i} resolves to {resolved:?} after step {step} {op:?}"
                );
            }
        }
        for (i, node) in nodes.iter().enumerate() {
            let status = node.execution_status();
            if let Some(previous @ (ExecutionStatus::Valid(_) | ExecutionStatus::Invalid(_))) =
                before.get(i)
            {
                assert_eq!(
                    status, *previous,
                    "settled block {i} changed after step {step} {op:?}"
                );
            }
            if let Some(parent) = scenario.execution_parents[i] {
                let parent_status = nodes[parent].execution_status();
                // Checking every execution edge covers the full ancestry, including gaps.
                if matches!(status, ExecutionStatus::Valid(_)) {
                    assert!(
                        matches!(parent_status, ExecutionStatus::Valid(_)),
                        "valid block {i} has {parent_status} parent {parent} after step {step} {op:?}"
                    );
                }
                if parent_status.is_invalid() {
                    assert!(
                        status.is_invalid(),
                        "invalid parent {parent} has {status} child {i} after step {step} {op:?}"
                    );
                }
            }
        }
    }
    Ok(())
}

fn anchors() -> impl Strategy<Value = Anchor> {
    prop_oneof![
        Just(Anchor::PreFork),
        Just(Anchor::ForkEpoch),
        (1..=3u8).prop_map(Anchor::PostFork),
    ]
}

proptest! {
    #[test]
    fn optimistic_sync(
        fork_epoch in prop_oneof![Just(0u32), any::<u32>()],
        anchor in anchors(),
        steps in operations(true),
    ) {
        run(Epoch::new(u64::from(fork_epoch)), anchor, steps).map_err(TestCaseError::fail)?;
    }
}
