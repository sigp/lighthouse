use crate::proto_array_fork_choice::IndexedForkChoiceNode;
use crate::{
    Block, ExecutionStatus, ExecutionVerdict, JustifiedBalances, LatestMessage, PayloadBlockHash,
    PayloadStatus, error::Error,
};
use fixed_bytes::FixedBytesExtended;
use serde::{Deserialize, Serialize};
use ssz::BitVector;
use ssz::Encode;
use ssz::four_byte_option_impl;
use ssz_derive::{Decode, Encode};
use std::collections::{HashMap, HashSet};
use std::time::Duration;
use superstruct::superstruct;
use typenum::U512;
use types::{
    AttestationShufflingId, ChainSpec, Checkpoint, Epoch, EthSpec, ExecutionBlockHash, Hash256,
    Slot,
};

/// The payload is timely if more than `1 / PAYLOAD_TIMELY_THRESHOLD_DENOMINATOR` of the payload
/// timeliness committee votes so.
pub const PAYLOAD_TIMELY_THRESHOLD_DENOMINATOR: usize = 2;
/// The blob data is available if more than `1 / DATA_AVAILABILITY_THRESHOLD_DENOMINATOR` of the
/// payload timeliness committee votes so.
pub const DATA_AVAILABILITY_THRESHOLD_DENOMINATOR: usize = 2;

// Define a "legacy" implementation of `Option<usize>` which uses four bytes for encoding the union
// selector.
four_byte_option_impl!(four_byte_option_usize, usize);
four_byte_option_impl!(four_byte_option_checkpoint, Checkpoint);

/// Defines an operation which may invalidate the `execution_status` of some nodes.
///
/// The EL judges payloads, so an operation names payloads by their execution block hash. Fork
/// choice applies it to every block that commits to the named payload.
#[derive(Clone, Debug)]
pub enum InvalidationOperation {
    /// Invalidate only the payload `head_hash` and its descendants. Don't invalidate any
    /// ancestors.
    InvalidateOne { head_hash: ExecutionBlockHash },
    /// Invalidate payloads between `head_hash` and `latest_valid_ancestor`.
    ///
    /// If the `latest_valid_ancestor` is known to fork choice, invalidate all payloads between
    /// `head_hash` and `latest_valid_ancestor`. The `head_hash` will be invalidated, whilst the
    /// `latest_valid_ancestor` will not.
    ///
    /// If `latest_valid_ancestor` is *not* known to fork choice, only invalidate the `head_hash`
    /// if `always_invalidate_head == true`.
    InvalidateMany {
        head_hash: ExecutionBlockHash,
        always_invalidate_head: bool,
        latest_valid_ancestor: ExecutionBlockHash,
    },
}

impl InvalidationOperation {
    pub fn head_hash(&self) -> ExecutionBlockHash {
        match self {
            InvalidationOperation::InvalidateOne { head_hash } => *head_hash,
            InvalidationOperation::InvalidateMany { head_hash, .. } => *head_hash,
        }
    }

    pub fn latest_valid_ancestor(&self) -> Option<ExecutionBlockHash> {
        match self {
            InvalidationOperation::InvalidateOne { .. } => None,
            InvalidationOperation::InvalidateMany {
                latest_valid_ancestor,
                ..
            } => Some(*latest_valid_ancestor),
        }
    }

    pub fn invalidate_head(&self) -> bool {
        match self {
            InvalidationOperation::InvalidateOne { .. } => true,
            InvalidationOperation::InvalidateMany {
                always_invalidate_head,
                ..
            } => *always_invalidate_head,
        }
    }
}

#[superstruct(
    variants(V17, V29),
    variant_attributes(derive(Clone, PartialEq, Debug, Encode, Decode, Serialize, Deserialize))
)]
#[derive(PartialEq, Debug, Encode, Decode, Serialize, Deserialize, Clone)]
#[ssz(enum_behaviour = "union")]
pub struct ProtoNode {
    /// The `slot` is not necessary for `ProtoArray`, it just exists so external components can
    /// easily query the block slot. This is useful for upstream fork choice logic.
    #[superstruct(getter(copy))]
    pub slot: Slot,
    /// The `state_root` is not necessary for `ProtoArray` either, it also just exists for upstream
    /// components (namely attestation verification).
    #[superstruct(getter(copy))]
    pub state_root: Hash256,
    /// The root that would be used for the `attestation.data.target.root` if a LMD vote was cast
    /// for this block.
    ///
    /// The `target_root` is not necessary for `ProtoArray` either, it also just exists for upstream
    /// components (namely fork choice attestation verification).
    #[superstruct(getter(copy))]
    pub target_root: Hash256,
    pub current_epoch_shuffling_id: AttestationShufflingId,
    pub next_epoch_shuffling_id: AttestationShufflingId,
    #[superstruct(getter(copy))]
    pub root: Hash256,
    #[superstruct(getter(copy))]
    #[ssz(with = "four_byte_option_usize")]
    pub parent: Option<usize>,
    #[superstruct(only(V17, V29), partial_getter(copy))]
    pub justified_checkpoint: Checkpoint,
    #[superstruct(only(V17, V29), partial_getter(copy))]
    pub finalized_checkpoint: Checkpoint,
    #[superstruct(getter(copy))]
    pub weight: u64,
    #[superstruct(only(V17), partial_getter(copy))]
    #[ssz(with = "four_byte_option_usize")]
    pub best_child: Option<usize>,
    #[superstruct(only(V17), partial_getter(copy))]
    #[ssz(with = "four_byte_option_usize")]
    pub best_descendant: Option<usize>,
    /// Validity of the payload that this block reveals, and its execution block hash. On a Gloas
    /// node the status is `NotYetRevealed` until an envelope reveals the payload.
    ///
    /// This is the status of one payload, not of the block. A head on `(root, EMPTY)` ran the
    /// payload of an ancestor. Use `ProtoArrayForkChoice::get_node_execution_status` when the
    /// node is not known.
    #[superstruct(getter(copy))]
    pub execution_status: ExecutionStatus,
    #[superstruct(getter(copy))]
    #[ssz(with = "four_byte_option_checkpoint")]
    pub unrealized_justified_checkpoint: Option<Checkpoint>,
    #[superstruct(getter(copy))]
    #[ssz(with = "four_byte_option_checkpoint")]
    pub unrealized_finalized_checkpoint: Option<Checkpoint>,

    /// We track the parent payload status from which the current node was extended.
    #[superstruct(only(V29), partial_getter(copy))]
    pub parent_payload_status: ParentPayloadStatus,
    #[superstruct(only(V29), partial_getter(copy))]
    pub empty_payload_weight: u64,
    #[superstruct(only(V29), partial_getter(copy))]
    pub full_payload_weight: u64,
    #[superstruct(only(V29), partial_getter(copy))]
    pub execution_payload_block_hash: ExecutionBlockHash,
    #[superstruct(only(V29), partial_getter(copy))]
    pub execution_payload_parent_hash: ExecutionBlockHash,
    /// Equivalent to spec's `block_timeliness[root][ATTESTATION_TIMELINESS_INDEX]`.
    #[superstruct(only(V29), partial_getter(copy))]
    pub block_timeliness_attestation_threshold: bool,
    /// Equivalent to spec's `block_timeliness[root][PTC_TIMELINESS_INDEX]`.
    #[superstruct(only(V29), partial_getter(copy))]
    pub block_timeliness_ptc_threshold: bool,
    /// Equivalent to spec's `store.payload_timeliness_vote[root]`.
    /// PTC timeliness vote bitfield, indexed by PTC committee position.
    /// Bit i set means PTC member i voted `payload_present = true`.
    /// Tiebreak derived as: `num_set_bits() > ptc_size / 2`.
    #[superstruct(only(V29))]
    pub payload_timeliness_votes: BitVector<U512>,
    /// Equivalent to spec's `store.payload_data_availability_vote[root]`.
    /// PTC data availability vote bitfield, indexed by PTC committee position.
    /// Bit i set means PTC member i voted `blob_data_available = true`.
    /// Tiebreak derived as: `num_set_bits() > ptc_size / 2`.
    #[superstruct(only(V29))]
    pub payload_data_availability_votes: BitVector<U512>,
    /// Tracks which PTC members have cast a vote.
    /// Bit i set means PTC member i has submitted a payload attestation.
    #[superstruct(only(V29))]
    pub ptc_participation: BitVector<U512>,
    /// Whether the execution payload for this block has been received and validated locally.
    /// Maps to `root in store.payload_states` in the spec.
    #[superstruct(only(V29), partial_getter(copy))]
    pub payload_received: bool,
    /// The proposer index for this block, used by `should_apply_proposer_boost`
    /// to detect equivocations at the parent's slot.
    #[superstruct(only(V29), partial_getter(copy))]
    pub proposer_index: u64,
    /// Weight from equivocating validators that voted for this block.
    /// Used by `is_head_weak` to match the spec's monotonicity guarantee:
    /// more attestations can only increase head weight, never decrease it.
    #[superstruct(only(V29), partial_getter(copy))]
    pub equivocating_attestation_score: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Encode, Decode, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[ssz(enum_behaviour = "tag")]
#[repr(u8)]
pub enum ParentPayloadStatus {
    Empty = 0,
    Full = 1,
    PreGloas = 2,
}

impl ProtoNode {
    pub fn is_gloas(&self) -> bool {
        self.as_v29().is_ok()
    }

    /// Generic version of spec's `parent_payload_status`. A pre-Gloas node has no parent payload
    /// node to point at, so it reports `PreGloas` rather than defaulting to `Empty`.
    pub fn get_parent_payload_status(&self) -> ParentPayloadStatus {
        self.parent_payload_status()
            .unwrap_or(ParentPayloadStatus::PreGloas)
    }

    pub fn is_parent_node_full(&self) -> bool {
        self.get_parent_payload_status() == ParentPayloadStatus::Full
    }

    /// The `FULL` node only exists if the payload has been received and not found invalid.
    pub fn has_full_node(&self) -> bool {
        self.payload_received().is_ok_and(|received| received) && !self.is_invalid()
    }

    pub fn attestation_score(&self, payload_status: PayloadStatus) -> u64 {
        match payload_status {
            PayloadStatus::Pending => self.weight(),
            // Pre-Gloas (V17) nodes have no payload separation — all weight
            // is in `weight()`. Post-Gloas (V29) nodes track per-status weights.
            PayloadStatus::Empty => self
                .empty_payload_weight()
                .unwrap_or_else(|_| self.weight()),
            PayloadStatus::Full => self.full_payload_weight().unwrap_or_else(|_| self.weight()),
        }
    }

    /// Whether the execution payload this node commits to was found invalid.
    ///
    /// Do not use outside of this crate: callers ask `ForkChoice::is_invalid` by payload hash.
    pub(crate) fn is_invalid(&self) -> bool {
        match self.execution_status() {
            ExecutionStatus::Invalid(_) => true,
            ExecutionStatus::Valid(_)
            | ExecutionStatus::Optimistic(_)
            | ExecutionStatus::Irrelevant(_)
            | ExecutionStatus::NotYetRevealed(_) => false,
        }
    }

    /// The execution block this node commits to.
    pub fn block_hash(&self) -> PayloadBlockHash {
        match self {
            ProtoNode::V17(node) => match node.execution_status {
                ExecutionStatus::Valid(hash)
                | ExecutionStatus::Invalid(hash)
                | ExecutionStatus::Optimistic(hash) => PayloadBlockHash::Hash(hash),
                ExecutionStatus::Irrelevant(_) => PayloadBlockHash::PreMerge,
                ExecutionStatus::NotYetRevealed(hash) => PayloadBlockHash::Hash(hash),
            },
            ProtoNode::V29(node) => PayloadBlockHash::Hash(node.execution_payload_block_hash),
        }
    }

    /// The execution block this node is known to carry, for lookups by payload hash.
    ///
    /// A Gloas bid's `block_hash` is only a claim until an envelope reveals a payload with that
    /// hash, so an unrevealed Gloas node answers `None`.
    pub(crate) fn revealed_block_hash(&self) -> Option<ExecutionBlockHash> {
        match self {
            ProtoNode::V17(_) => match self.block_hash() {
                PayloadBlockHash::Hash(hash) => Some(hash),
                PayloadBlockHash::PreMerge => None,
            },
            ProtoNode::V29(node) => node
                .payload_received
                .then_some(node.execution_payload_block_hash),
        }
    }

    /// Checks if `timely` matches our view of payload timeliness.
    /// Returns whether the execution payload for the node is considered `timely`
    /// (or not `timely` when `timely` is `false`), taking into consideration local
    /// availability and PTC votes.
    pub fn payload_timeliness<E: EthSpec>(
        &self,
        timely: bool,
        spec: &ChainSpec,
    ) -> Result<bool, Error> {
        let Ok(node) = self.as_v29() else {
            return Err(Error::InvalidNodeVariant {
                block_root: self.root(),
            });
        };

        // Equivalent to `if not is_payload_verified(store, root)` in the spec.
        if !node.payload_received {
            return Ok(!timely);
        }

        self.ptc_votes_timeliness::<E>(timely, spec)
    }

    /// The number of members of the payload timeliness committee of the node's slot, which is
    /// the number of votes the node can receive: `PTC_SIZE_IZAR` from Izar on.
    pub fn ptc_size<E: EthSpec>(&self, spec: &ChainSpec) -> usize {
        if spec.fork_name_at_slot::<E>(self.slot()).izar_enabled() {
            E::ptc_size_izar()
        } else {
            E::ptc_size()
        }
    }

    /// Whether the votes in favor among `votes` exceed those against by more than
    /// `PROPOSER_SCORE_BOOST` percent of the votes the node can receive (the spec's
    /// `has_payload_vote_margin`).
    fn has_payload_vote_margin<E: EthSpec>(
        &self,
        votes: &BitVector<U512>,
        spec: &ChainSpec,
    ) -> Result<bool, Error> {
        let Ok(node) = self.as_v29() else {
            return Err(Error::InvalidNodeVariant {
                block_root: self.root(),
            });
        };
        let votes_in_favor = votes.num_set_bits() as u64;
        let votes_against =
            (node.ptc_participation.num_set_bits() as u64).saturating_sub(votes_in_favor);
        let margin = (self.ptc_size::<E>(spec) as u64)
            .saturating_mul(spec.proposer_score_boost)
            .saturating_div(100);
        Ok(votes_in_favor > votes_against.saturating_add(margin))
    }

    /// [New in Izar] Whether the payload timeliness votes of the node have the margin that
    /// `should_extend_payload` requires on top of a majority.
    pub fn has_payload_timeliness_vote_margin<E: EthSpec>(
        &self,
        spec: &ChainSpec,
    ) -> Result<bool, Error> {
        let Ok(node) = self.as_v29() else {
            return Err(Error::InvalidNodeVariant {
                block_root: self.root(),
            });
        };
        self.has_payload_vote_margin::<E>(&node.payload_timeliness_votes, spec)
    }

    /// [New in Izar] Whether the data availability votes of the node have the margin that
    /// `should_extend_payload` requires on top of a majority.
    pub fn has_payload_data_availability_vote_margin<E: EthSpec>(
        &self,
        spec: &ChainSpec,
    ) -> Result<bool, Error> {
        let Ok(node) = self.as_v29() else {
            return Err(Error::InvalidNodeVariant {
                block_root: self.root(),
            });
        };
        self.has_payload_vote_margin::<E>(&node.payload_data_availability_votes, spec)
    }

    /// The PTC's verdict on payload timeliness, from votes alone.
    ///
    /// Unlike [`Self::payload_timeliness`] this does NOT consult local payload availability, so it
    /// can answer "did the PTC see the payload?" even when this node never received it. Returns
    /// whether more than `PAYLOAD_TIMELY_THRESHOLD` PTC members voted `timely`.
    ///
    /// [Modified in Izar] The threshold is taken from the number of votes the block can receive,
    /// the size of its payload timeliness committee.
    pub fn ptc_votes_timeliness<E: EthSpec>(
        &self,
        timely: bool,
        spec: &ChainSpec,
    ) -> Result<bool, Error> {
        let Ok(node) = self.as_v29() else {
            return Err(Error::InvalidNodeVariant {
                block_root: self.root(),
            });
        };

        let matching_votes = if timely {
            node.payload_timeliness_votes.num_set_bits()
        } else {
            // We take into consideration only participating ptc votes. An unset bit
            // in `payload_timeliness_votes` could be an absent vote or a no vote.
            node.ptc_participation
                .num_set_bits()
                .saturating_sub(node.payload_timeliness_votes.num_set_bits())
        };
        Ok(matching_votes > self.ptc_size::<E>(spec) / PAYLOAD_TIMELY_THRESHOLD_DENOMINATOR)
    }

    /// Checks if `available` matches our view of payload data availability.
    /// Return whether the blob data for the node is considered `available`
    /// (or not, when `available` is `False`), taking into consideration local
    /// availability and PTC votes.
    pub fn payload_data_availability<E: EthSpec>(
        &self,
        available: bool,
        spec: &ChainSpec,
    ) -> Result<bool, Error> {
        let Ok(node) = self.as_v29() else {
            return Err(Error::InvalidNodeVariant {
                block_root: self.root(),
            });
        };

        // Equivalent to `if not is_payload_verified(store, root)` in the spec.
        if !node.payload_received {
            return Ok(!available);
        }

        self.ptc_votes_data_availability::<E>(available, spec)
    }

    /// The PTC's verdict on blob data availability, from votes alone.
    ///
    /// Unlike [`Self::payload_data_availability`] this does NOT consult local payload
    /// availability, so it can answer "did the PTC see the data?" even when this node never
    /// received the payload. Returns whether more than `DATA_AVAILABILITY_TIMELY_THRESHOLD`
    /// PTC members voted `available`.
    pub fn ptc_votes_data_availability<E: EthSpec>(
        &self,
        available: bool,
        spec: &ChainSpec,
    ) -> Result<bool, Error> {
        let Ok(node) = self.as_v29() else {
            return Err(Error::InvalidNodeVariant {
                block_root: self.root(),
            });
        };

        let matching_votes = if available {
            node.payload_data_availability_votes.num_set_bits()
        } else {
            // We take into consideration only participating ptc votes. An unset bit
            // in `payload_data_availability_votes` could be an absent vote or a no vote.
            node.ptc_participation
                .num_set_bits()
                .saturating_sub(node.payload_data_availability_votes.num_set_bits())
        };
        Ok(matching_votes > self.ptc_size::<E>(spec) / DATA_AVAILABILITY_THRESHOLD_DENOMINATOR)
    }
}

#[derive(PartialEq, Debug, Encode, Decode, Serialize, Deserialize, Copy, Clone)]
pub struct ProposerBoost {
    pub root: Hash256,
    pub score: u64,
}

impl Default for ProposerBoost {
    fn default() -> Self {
        Self {
            root: Hash256::zero(),
            score: 0,
        }
    }
}

/// Accumulated score changes for a single proto-array node during a `find_head` pass.
///
/// `delta` tracks the ordinary LMD-GHOST balance change applied to the concrete block node.
/// This is the same notion of weight that pre-gloas fork choice used.
///
///
/// Under gloas we also need to track how votes contribute to the parent's virtual payload
/// branches:
///
/// - `empty_delta` is the balance change attributable to votes that support the `Empty` payload
///   interpretation of the node
/// - `full_delta` is the balance change attributable to votes that support the `Full` payload
///   interpretation of the node
///
/// Votes in `Pending` state only affect `delta`; they do not contribute to either payload bucket.
/// During score application these payload deltas are propagated independently up the tree so that
/// ancestors can compare children using payload-aware tie breaking.
#[derive(Clone, PartialEq, Debug, Copy)]
pub struct NodeDelta {
    /// Total weight change for the node. All votes contribute regardless of payload status.
    pub delta: i64,
    /// Weight change from `PayloadStatus::Empty` votes.
    pub empty_delta: i64,
    /// Weight change from `PayloadStatus::Full` votes.
    pub full_delta: i64,
    /// Weight from equivocating validators that voted for this node.
    pub equivocating_attestation_delta: u64,
}

impl NodeDelta {
    /// Add `balance` to the payload bucket selected by `status`.
    ///
    /// `Pending` votes do not affect payload buckets, so this becomes a no-op for that case.
    pub fn add_payload_delta(
        &mut self,
        status: PayloadStatus,
        balance: u64,
        index: usize,
    ) -> Result<(), Error> {
        let field = match status {
            PayloadStatus::Full => &mut self.full_delta,
            PayloadStatus::Empty => &mut self.empty_delta,
            PayloadStatus::Pending => return Ok(()),
        };
        *field = field
            .checked_add(balance as i64)
            .ok_or(Error::DeltaOverflow(index))?;
        Ok(())
    }

    /// Create a delta that only affects the aggregate block weight.
    ///
    /// This is useful for callers or tests that only care about ordinary LMD-GHOST weight changes
    /// and do not need payload-aware accounting.
    pub fn from_delta(delta: i64) -> Self {
        Self {
            delta,
            empty_delta: 0,
            full_delta: 0,
            equivocating_attestation_delta: 0,
        }
    }

    /// Subtract `balance` from the payload bucket selected by `status`.
    ///
    /// `Pending` votes do not affect payload buckets, so this becomes a no-op for that case.
    pub fn sub_payload_delta(
        &mut self,
        status: PayloadStatus,
        balance: u64,
        index: usize,
    ) -> Result<(), Error> {
        let field = match status {
            PayloadStatus::Full => &mut self.full_delta,
            PayloadStatus::Empty => &mut self.empty_delta,
            PayloadStatus::Pending => return Ok(()),
        };
        *field = field
            .checked_sub(balance as i64)
            .ok_or(Error::DeltaOverflow(index))?;
        Ok(())
    }
}

/// Compare NodeDelta with i64 by comparing the aggregate `delta` field.
/// This is used by tests that only care about the total weight delta.
impl PartialEq<i64> for NodeDelta {
    fn eq(&self, other: &i64) -> bool {
        self.delta == *other
    }
}

#[derive(PartialEq, Debug, Serialize, Deserialize, Clone)]
pub struct ProtoArray {
    /// Do not attempt to prune the tree unless it has at least this many nodes. Small prunes
    /// simply waste time.
    pub prune_threshold: usize,
    pub nodes: Vec<ProtoNode>,
    pub indices: HashMap<Hash256, usize>,
    /// Cached parent→children index. `children[i]` holds the node indices of all children of
    /// node `i`. Maintained incrementally by `on_block` and `maybe_prune`.
    #[serde(skip)]
    pub children: Vec<Vec<usize>>,
}

impl ProtoArray {
    /// Iterate backwards through the array, touching all nodes and their parents and potentially
    /// the best-child of each parent.
    ///
    /// The structure of the `self.nodes` array ensures that the child of each node is always
    /// touched before its parent.
    ///
    /// For each node, the following is done:
    ///
    /// - Update the node's weight with the corresponding delta.
    /// - Back-propagate each node's delta to its parents delta.
    /// - Compare the current node with the parents best-child, updating it if the current node
    ///   should become the best child.
    /// - If required, update the parents best-descendant with the current node or its best-descendant.
    #[allow(clippy::too_many_arguments)]
    pub fn apply_score_changes<E: EthSpec>(
        &mut self,
        mut deltas: Vec<NodeDelta>,
    ) -> Result<(), Error> {
        if deltas.len() != self.indices.len() {
            return Err(Error::InvalidDeltaLen {
                deltas: deltas.len(),
                indices: self.indices.len(),
            });
        }

        // Iterate backwards through all indices in `self.nodes`.
        for node_index in (0..self.nodes.len()).rev() {
            let node = self
                .nodes
                .get_mut(node_index)
                .ok_or(Error::InvalidNodeIndex(node_index))?;

            // There is no need to adjust the balances or manage parent of the zero hash since it
            // is an alias to the genesis block. The weight applied to the genesis block is
            // irrelevant as we _always_ choose it and it's impossible for it to have a parent.
            if node.root() == Hash256::zero() {
                continue;
            }

            let execution_status_is_invalid = node.execution_status().is_invalid();

            let node_delta = deltas
                .get(node_index)
                .copied()
                .ok_or(Error::InvalidNodeDelta(node_index))?;

            // Proposer boost is NOT applied here. It is computed on-the-fly
            // during the virtual tree walk in `get_weight`, matching the spec's
            // `get_weight` which adds boost separately from `get_attestation_score`.

            // Apply this round's delta and return the mass to back-propagate. An invalid node's
            // dead weight was removed when it was invalidated, so move only its viable mass;
            // deltas aimed at the dead part are absorbed (they'd otherwise underflow it).
            let backprop_delta = match node {
                ProtoNode::V17(node) => {
                    if execution_status_is_invalid {
                        // Whole node is dead: pin to zero, absorb the delta.
                        let removed = node.weight;
                        node.weight = 0;
                        0i64.checked_sub(removed as i64)
                            .ok_or(Error::InvalidExecutionDeltaOverflow(node_index))?
                    } else {
                        node.weight = apply_delta(node.weight, node_delta.delta, node_index)?;
                        node_delta.delta
                    }
                }
                ProtoNode::V29(node) => {
                    // The empty side and equivocation score stay live whatever the verdict.
                    node.equivocating_attestation_score = node
                        .equivocating_attestation_score
                        .saturating_add(node_delta.equivocating_attestation_delta);
                    node.empty_payload_weight = apply_delta(
                        node.empty_payload_weight,
                        node_delta.empty_delta,
                        node_index,
                    )?;

                    if execution_status_is_invalid {
                        // Only the full side is dead: move the viable `delta - full_delta`, zero
                        // the full bucket, and drop its accumulated mass.
                        let full_removed = node.full_payload_weight;
                        node.full_payload_weight = 0;
                        let viable_delta = node_delta
                            .delta
                            .checked_sub(node_delta.full_delta)
                            .ok_or(Error::InvalidExecutionDeltaOverflow(node_index))?;
                        node.weight = apply_delta(node.weight, viable_delta, node_index)?
                            .saturating_sub(full_removed);
                        viable_delta
                            .checked_sub(full_removed as i64)
                            .ok_or(Error::InvalidExecutionDeltaOverflow(node_index))?
                    } else {
                        node.weight = apply_delta(node.weight, node_delta.delta, node_index)?;
                        node.full_payload_weight = apply_delta(
                            node.full_payload_weight,
                            node_delta.full_delta,
                            node_index,
                        )?;
                        node_delta.delta
                    }
                }
            };

            // Update the parent delta (if any).
            if let Some(parent_index) = node.parent() {
                let parent_delta = deltas
                    .get_mut(parent_index)
                    .ok_or(Error::InvalidParentDelta(parent_index))?;

                // Back-propagate the node's delta to its parent.
                parent_delta.delta = parent_delta
                    .delta
                    .checked_add(backprop_delta)
                    .ok_or(Error::DeltaOverflow(parent_index))?;

                // Route ALL child weight into the parent's FULL or EMPTY bucket
                // based on the child's `parent_payload_status` (the ancestor path
                // direction). If this child is on the FULL path from the parent,
                // all weight supports the parent's FULL virtual node, and vice versa.
                if let Ok(child_v29) = node.as_v29() {
                    match child_v29.parent_payload_status {
                        ParentPayloadStatus::Full => {
                            parent_delta.full_delta = parent_delta
                                .full_delta
                                .checked_add(backprop_delta)
                                .ok_or(Error::DeltaOverflow(parent_index))?;
                        }
                        ParentPayloadStatus::Empty => {
                            parent_delta.empty_delta = parent_delta
                                .empty_delta
                                .checked_add(backprop_delta)
                                .ok_or(Error::DeltaOverflow(parent_index))?;
                        }
                        // A pre-Gloas parent has no payload buckets.
                        ParentPayloadStatus::PreGloas => {}
                    }
                } else {
                    // This is a v17 node with a v17 parent.
                    // There is no empty or full weight for v17 nodes, so nothing to propagate.
                    // In the tree walk, the v17 nodes have an empty child with 0 weight, which
                    // wins by default (it is the only child).
                }
            }
        }

        Ok(())
    }

    /// Register a block with the fork choice.
    ///
    /// It is only sane to supply a `None` parent for the genesis block.
    pub fn on_block<E: EthSpec>(
        &mut self,
        block: Block,
        current_slot: Slot,
        spec: &ChainSpec,
        time_into_slot: Duration,
    ) -> Result<(), Error> {
        // If the block is already known, simply ignore it.
        if self.indices.contains_key(&block.root) {
            return Ok(());
        }

        // We do not allow `proposer_index=None` for calls to `on_block`, it is only non-optional
        // for backwards-compatibility with pre-Gloas V17 proto nodes.
        let Some(proposer_index) = block.proposer_index else {
            return Err(Error::OnBlockRequiresProposerIndex);
        };

        let node_index = self.nodes.len();

        let parent_index = block
            .parent_root
            .and_then(|parent| self.indices.get(&parent).copied());

        let node = if !spec.fork_name_at_slot::<E>(block.slot).gloas_enabled() {
            ProtoNode::V17(ProtoNodeV17 {
                slot: block.slot,
                root: block.root,
                target_root: block.target_root,
                current_epoch_shuffling_id: block.current_epoch_shuffling_id,
                next_epoch_shuffling_id: block.next_epoch_shuffling_id,
                state_root: block.state_root,
                parent: parent_index,
                justified_checkpoint: block.justified_checkpoint,
                finalized_checkpoint: block.finalized_checkpoint,
                weight: 0,
                best_child: None,
                best_descendant: None,
                execution_status: block.execution_status,
                unrealized_justified_checkpoint: block.unrealized_justified_checkpoint,
                unrealized_finalized_checkpoint: block.unrealized_finalized_checkpoint,
            })
        } else {
            let is_current_slot = current_slot == block.slot;

            let execution_payload_block_hash =
                block
                    .execution_payload_block_hash
                    .ok_or(Error::BrokenBlock {
                        block_root: block.root,
                    })?;

            let execution_payload_parent_hash =
                block
                    .execution_payload_parent_hash
                    .ok_or(Error::BrokenBlock {
                        block_root: block.root,
                    })?;

            let parent_payload_status: ParentPayloadStatus =
                if let Some(parent_node) = parent_index.and_then(|idx| self.nodes.get(idx)) {
                    match parent_node {
                        ProtoNode::V29(v29) => {
                            // Both parent and child are Gloas blocks. The parent is full if the
                            // block hash in the parent node matches the parent block hash in the
                            // child bid.
                            if execution_payload_parent_hash == v29.execution_payload_block_hash {
                                ParentPayloadStatus::Full
                            } else {
                                ParentPayloadStatus::Empty
                            }
                        }
                        ProtoNode::V17(_) => {
                            // Parent is pre-Gloas: its payload rides inside the block, so there is
                            // no node to pick. Reached during the fork transition.
                            ParentPayloadStatus::PreGloas
                        }
                    }
                } else {
                    // Parent is missing (genesis or pruned due to finalization). This code path
                    // should only be hit at Gloas genesis. Default to empty, the genesis block
                    // has no payload enevelope.
                    ParentPayloadStatus::Empty
                };

            // The spec does something slightly strange where it initialises the payload timeliness
            // votes and payload data availability votes for the anchor block to all true, but never
            // adds the anchor to `store.payloads`, so it is never considered full.
            let is_anchor = parent_index.is_none();

            ProtoNode::V29(ProtoNodeV29 {
                slot: block.slot,
                root: block.root,
                target_root: block.target_root,
                current_epoch_shuffling_id: block.current_epoch_shuffling_id,
                next_epoch_shuffling_id: block.next_epoch_shuffling_id,
                state_root: block.state_root,
                parent: parent_index,
                justified_checkpoint: block.justified_checkpoint,
                finalized_checkpoint: block.finalized_checkpoint,
                weight: 0,
                unrealized_justified_checkpoint: block.unrealized_justified_checkpoint,
                unrealized_finalized_checkpoint: block.unrealized_finalized_checkpoint,
                parent_payload_status,
                empty_payload_weight: 0,
                full_payload_weight: 0,
                execution_payload_block_hash,
                execution_payload_parent_hash,
                execution_status: ExecutionStatus::NotYetRevealed(execution_payload_block_hash),
                payload_timeliness_votes: BitVector::default(),
                payload_data_availability_votes: BitVector::default(),
                ptc_participation: BitVector::default(),
                payload_received: false,
                proposer_index,
                // Spec: `record_block_timeliness` + `get_forkchoice_store`.
                // Anchor gets [True, True]. Others computed from time_into_slot.
                block_timeliness_attestation_threshold: is_anchor
                    || (is_current_slot
                        && time_into_slot < spec.get_attestation_due::<E>(current_slot)),
                block_timeliness_ptc_threshold: is_anchor
                    || (is_current_slot && time_into_slot < spec.get_payload_attestation_due()),
                equivocating_attestation_score: 0,
            })
        };

        // If the block builds on an invalid payload, return an error before adding it to `self`.
        if let Some(parent_index) = node.parent() {
            let parent = self
                .nodes
                .get(parent_index)
                .ok_or(Error::InvalidNodeIndex(parent_index))?;

            // A pre-Gloas parent carries its payload inside itself.
            if let Ok(v17) = parent.as_v17()
                && v17.execution_status.is_invalid()
            {
                return Err(Error::ParentExecutionStatusIsInvalid {
                    block_root: block.root,
                    parent_root: parent.root(),
                });
            }

            // A Gloas block builds on the payload its bid names: its parent's own on a `FULL`
            // edge, an older one on an `EMPTY` edge.
            if let Ok(gloas_node) = node.as_v29()
                && self.is_payload_invalid(&gloas_node.execution_payload_parent_hash)
            {
                return Err(Error::ParentExecutionStatusIsInvalid {
                    block_root: block.root,
                    parent_root: parent.root(),
                });
            }
        }

        self.indices.insert(node.root(), node_index);
        self.nodes.push(node.clone());

        // Maintain cached children index. `parent_index` is already bounds-checked above
        // against `self.nodes`, and `self.children` is kept in lockstep with `self.nodes`.
        self.children.push(Vec::new());
        if let Some(parent_index) = node.parent() {
            self.children
                .get_mut(parent_index)
                .ok_or(Error::InvalidNodeIndex(parent_index))?
                .push(node_index);
        }

        if let Some(parent_index) = node.parent()
            && matches!(block.execution_status, ExecutionStatus::Valid(_))
        {
            self.propagate_execution_payload_validation_from(
                parent_index,
                node.get_parent_payload_status(),
            )?;
        }

        Ok(())
    }

    /// Spec: `is_head_weak`.
    // TODO(gloas): the spec adds weight from equivocating validators in the
    // head slot's *committees*, regardless of who they voted for. We approximate
    // with `equivocating_attestation_score` which only tracks equivocating
    // validators whose vote pointed at this block. This under-counts when an
    // equivocating validator is in the committee but voted for a different fork,
    // which could allow a re-org the spec wouldn't. In practice the deviation
    // is small — it requires equivocating validators voting for competing forks
    // AND the head weight to be exactly at the reorg threshold boundary.
    // Fixing this properly requires committee computation from BeaconState,
    // which is not available in proto_array. The fix would be to pass
    // pre-computed equivocating committee weight from the beacon_chain caller.
    fn is_head_weak<E: EthSpec>(
        &self,
        head_node: &ProtoNode,
        justified_balances: &JustifiedBalances,
        spec: &ChainSpec,
    ) -> bool {
        let reorg_threshold =
            calculate_committee_fraction::<E>(justified_balances, spec.reorg_head_weight_threshold)
                .unwrap_or(0);

        let head_weight = head_node
            .attestation_score(PayloadStatus::Pending)
            .saturating_add(head_node.equivocating_attestation_score().unwrap_or(0));

        head_weight < reorg_threshold
    }

    /// Spec's `should_apply_proposer_boost` for Gloas.
    ///
    /// Returns `true` if the proposer boost should be kept. Returns `false` if the
    /// boost should be subtracted (invalidated) because the parent is weak and there
    /// are no equivocating blocks at the parent's slot.
    fn should_apply_proposer_boost<E: EthSpec>(
        &self,
        proposer_boost_root: Hash256,
        justified_balances: &JustifiedBalances,
        spec: &ChainSpec,
    ) -> Result<bool, Error> {
        if proposer_boost_root.is_zero() {
            return Ok(false);
        }

        let block_index = *self
            .indices
            .get(&proposer_boost_root)
            .ok_or(Error::NodeUnknown(proposer_boost_root))?;
        let block = self
            .nodes
            .get(block_index)
            .ok_or(Error::InvalidNodeIndex(block_index))?;
        let parent_index = block
            .parent()
            .ok_or(Error::NodeUnknown(proposer_boost_root))?;
        let parent = self
            .nodes
            .get(parent_index)
            .ok_or(Error::InvalidNodeIndex(parent_index))?;
        let slot = block.slot();

        // Apply proposer boost if `parent` is not from the previous slot
        if parent.slot().saturating_add(1_u64) < slot {
            return Ok(true);
        }

        // Apply proposer boost if `parent` is not weak
        if !self.is_head_weak::<E>(parent, justified_balances, spec) {
            return Ok(true);
        }

        // Parent is weak. Apply boost unless there's an equivocating block at
        // the parent's slot from the same proposer.
        let parent_slot = parent.slot();
        let parent_root = parent.root();
        let parent_proposer = parent.proposer_index();

        let has_equivocation = self.nodes.iter().any(|node| {
            if let Ok(timeliness) = node.block_timeliness_ptc_threshold()
                && let Ok(proposer_index) = node.proposer_index()
            {
                timeliness
                    && Ok(proposer_index) == parent_proposer
                    && node.slot() == parent_slot
                    && node.root() != parent_root
            } else {
                // Pre-Gloas.
                false
            }
        });

        Ok(!has_equivocation)
    }

    /// Record the execution layer's verdict for a Gloas block's payload envelope.
    ///
    /// Sets `payload_received` to true whatever the verdict.
    pub fn on_payload_envelope_received(
        &mut self,
        block_root: Hash256,
        execution_status: ExecutionStatus,
    ) -> Result<(), Error> {
        let index = *self
            .indices
            .get(&block_root)
            .ok_or(Error::NodeUnknown(block_root))?;
        let node = self
            .nodes
            .get_mut(index)
            .ok_or(Error::InvalidNodeIndex(index))?;
        let v29 = node
            .as_v29_mut()
            .map_err(|_| Error::InvalidNodeVariant { block_root })?;
        // The envelope arrived: record it so sync stops fetching, whatever the verdict.
        v29.payload_received = true;

        // A settled verdict is never revisited: a duplicate `Valid`, or an `Invalid` the
        // invalidation sweep already set from this payload's condemned ancestry.
        match v29.execution_status {
            ExecutionStatus::NotYetRevealed(_) | ExecutionStatus::Optimistic(_) => {}
            ExecutionStatus::Valid(_) | ExecutionStatus::Invalid(_) => return Ok(()),
            ExecutionStatus::Irrelevant(_) => {
                return Err(Error::Unexpected(format!(
                    "pre-merge status on a Gloas node: {block_root:?}"
                )));
            }
        }

        // Store the EL's verdict; only `Valid` also validates the branch this payload executed.
        match execution_status {
            ExecutionStatus::Optimistic(_) => {
                v29.execution_status = execution_status;
                Ok(())
            }
            ExecutionStatus::Valid(_) => {
                // The walk validates this node on its own `FULL` side and every payload above it that
                // its branch executed.
                self.propagate_execution_payload_validation_from(index, ParentPayloadStatus::Full)
            }
            // The fork choice wrapper only maps envelope verdicts to `Valid` or `Optimistic`.
            ExecutionStatus::Invalid(_)
            | ExecutionStatus::Irrelevant(_)
            | ExecutionStatus::NotYetRevealed(_) => Err(Error::Unexpected(format!(
                "envelope carries no EL verdict: {execution_status:?}"
            ))),
        }
    }

    /// Promotes the payload of `block_root` and every payload its branch executed to `Valid`.
    ///
    /// Assumes `FULL`.
    pub fn propagate_execution_payload_validation_by_block_root(
        &mut self,
        block_root: Hash256,
    ) -> Result<(), Error> {
        let index = *self
            .indices
            .get(&block_root)
            .ok_or(Error::NodeUnknown(block_root))?;
        self.propagate_execution_payload_validation_from(index, ParentPayloadStatus::Full)
    }

    /// The EL judged the payload `block_hash` VALID. Promotes every block that commits to it, and
    /// every payload their branches executed.
    ///
    /// For a Gloas head on its `EMPTY` node the forkchoiceUpdated head hash is an ancestor's
    /// payload, so that ancestor is promoted, not the head.
    ///
    /// Returns an error if any of the to-be-validated payloads are already invalid.
    pub fn propagate_execution_payload_validation(
        &mut self,
        block_hash: ExecutionBlockHash,
    ) -> Result<(), Error> {
        for index in self.execution_block_hash_to_node_indices(&block_hash) {
            // The block's own payload is the validated one: a pre-Gloas block carries it inside
            // itself, a Gloas block runs it on its `FULL` node.
            let start_status = match self
                .nodes
                .get(index)
                .ok_or(Error::InvalidNodeIndex(index))?
            {
                ProtoNode::V17(_) => ParentPayloadStatus::PreGloas,
                ProtoNode::V29(_) => ParentPayloadStatus::Full,
            };
            self.propagate_execution_payload_validation_from(index, start_status)?;
        }
        Ok(())
    }

    /// Promotes `start_index` and every payload that its branch executed to `Valid`.
    ///
    /// `start_status` is the node that the walk starts on. An `EMPTY` edge is a gap in the
    /// execution chain, not the end of it. The walk steps over that node and continues.
    ///
    /// Returns an error if:
    ///
    /// - The `start_index` is unknown.
    /// - Any of the to-be-validated payloads are already invalid.
    fn propagate_execution_payload_validation_from(
        &mut self,
        start_index: usize,
        start_status: ParentPayloadStatus,
    ) -> Result<(), Error> {
        let mut index = start_index;
        let mut status = start_status;
        loop {
            let node = self
                .nodes
                .get_mut(index)
                .ok_or(Error::InvalidNodeIndex(index))?;

            // Only a `FULL` node has a payload of its own in the execution ancestry of this
            // branch. A pre-Gloas block carries its payload inside itself, so it is executed.
            let executed = match status {
                ParentPayloadStatus::Full | ParentPayloadStatus::PreGloas => true,
                ParentPayloadStatus::Empty => false,
            };
            if executed {
                match node.execution_status() {
                    // We have reached a node that we already know is valid. No need to iterate further
                    // since we assume an ancestors have already been set to valid.
                    ExecutionStatus::Valid(_) => return Ok(()),
                    // We have reached an irrelevant node, this node is prior to a terminal execution
                    // block. There's no need to iterate further, it's impossible for this block to have
                    // any relevant ancestors.
                    ExecutionStatus::Irrelevant(_) => return Ok(()),
                    // The block has an unknown status, set it to valid since any ancestor of a valid
                    // payload can be considered valid.
                    ExecutionStatus::Optimistic(hash) | ExecutionStatus::NotYetRevealed(hash) => {
                        *node.execution_status_mut() = ExecutionStatus::Valid(hash);
                    }
                    // An ancestor of the valid payload was invalid. This is a serious error which
                    // indicates a consensus failure in the execution node. This is unrecoverable.
                    ExecutionStatus::Invalid(ancestor_payload_block_hash) => {
                        return Err(Error::InvalidAncestorOfValidPayload {
                            ancestor_block_root: node.root(),
                            ancestor_payload_block_hash,
                        });
                    }
                }
            }

            let Some(parent_index) = node.parent() else {
                // We have reached the root block, iteration complete.
                return Ok(());
            };
            // Which of the two nodes of the parent this block extends.
            status = node.get_parent_payload_status();
            index = parent_index;
        }
    }

    /// Invalidate zero or more blocks, as specified by the `InvalidationOperation`.
    ///
    /// See `find_deepest_node_to_invalidate` for the model, and the documentation of
    /// `InvalidationOperation` for usage.
    pub fn propagate_execution_payload_invalidation<E: EthSpec>(
        &mut self,
        op: &InvalidationOperation,
        best_finalized_checkpoint: Checkpoint,
    ) -> Result<(), Error> {
        // Find `Pn`, the deepest node to invalidate, from every block that commits to the head
        // payload.
        let head_indices = self.execution_block_hash_to_node_indices(&op.head_hash());
        // The head payload must be tracked, as the old `NodeUnknown` guard required. Only
        // `notify_new_payload` (invalidate_head == false) may name a pre-merge parent with no node.
        if head_indices.is_empty() && op.invalidate_head() {
            return Err(Error::PayloadHashUnknown(op.head_hash()));
        }
        for head_index in head_indices {
            if let Some(deepest_executed_index) = self.find_deepest_node_to_invalidate::<E>(
                head_index,
                op,
                best_finalized_checkpoint,
            )? {
                self.invalidate_node_and_descendants(deepest_executed_index)?;
            }
        }

        Ok(())
    }

    /// Find `Pn`, the deepest node an `InvalidationOperation` condemns.
    ///
    /// Spec — `H`: EL hash, `B`: beacon block root, `P`: proto node entry:
    ///
    /// On INVALID the EL invalidates a range of EL hashes `H0..=Hn`, head first: `Hn` is the
    /// deepest and its parent is the latest valid hash. Assuming no equivocations the mapping
    /// `H-B-P` is exactly one-to-one, so the range maps to proto nodes `P0..=Pn`, independent
    /// of payload status. If `Hn` is INVALID, all children of `Hn` are INVALID, so all proto
    /// node children of `Pn` must be marked INVALID regardless of payload status.
    ///
    /// The condemned set `Sb` is the path `P0..=Pn` extended past gaps down to the deepest
    /// executed node. Marking `Pn` and sweeping descendants condemns all of it: the node above
    /// `Pn` is a `FULL`-edge child of `Pn` (that is what makes `Pn` the deepest executed
    /// node), so only `Pn` needs returning.
    ///
    /// The latest-valid-ancestor rules pick one of three outcomes: the range from the head down to
    /// the vouched latest valid block (exclusive), the head alone when only the head itself was
    /// judged, or nothing.
    ///
    /// `head_index` is a block that commits to the operation's head payload.
    fn find_deepest_node_to_invalidate<E: EthSpec>(
        &self,
        head_index: usize,
        op: &InvalidationOperation,
        best_finalized_checkpoint: Checkpoint,
    ) -> Result<Option<usize>, Error> {
        let head_block_root = self
            .nodes
            .get(head_index)
            .ok_or(Error::InvalidNodeIndex(head_index))?
            .root();

        // Map the latest valid ancestor *hash* to a beacon block *root*, keeping it only if it
        // is an ancestor of the head, at or above finalization.
        let latest_valid_ancestor_root = op
            .latest_valid_ancestor()
            .and_then(|hash| self.execution_block_hash_to_beacon_block_root(&hash))
            .filter(|&root| {
                self.is_descendant(root, head_block_root)
                    && self
                        .is_finalized_checkpoint_or_descendant::<E>(root, best_finalized_checkpoint)
            });

        match latest_valid_ancestor_root {
            // The chain down to the latest valid block is condemned.
            Some(root) => {
                let latest_valid_index =
                    *self.indices.get(&root).ok_or(Error::NodeUnknown(root))?;
                self.find_deepest_executed_node(head_index, latest_valid_index)
            }
            // The head was judged directly but the latest valid hash is unusable (junk or
            // pre-finalization): condemn the head alone. Guessing at ancestors could reach the
            // justified checkpoint and shut the client down.
            None if op.invalidate_head() => Ok(Some(head_index)),
            // The head was never judged and the latest valid hash is unusable: condemn nothing.
            None => Ok(None),
        }
    }

    /// Walk from `head_index` up to `latest_valid_index` (exclusive) and return the deepest node
    /// whose payload this branch executed, or `None` when the range is empty.
    fn find_deepest_executed_node(
        &self,
        head_index: usize,
        latest_valid_index: usize,
    ) -> Result<Option<usize>, Error> {
        // Collect every node in the range, recording whether this branch executed its
        // payload. The head is executed by definition; every other node takes it from its
        // child's edge.
        let mut path: Vec<(usize, bool)> = Vec::new();
        let mut payload_executed = true;
        let mut index = head_index;
        loop {
            if index == latest_valid_index {
                break;
            }
            let node = self
                .nodes
                .get(index)
                .ok_or(Error::InvalidNodeIndex(index))?;

            path.push((index, payload_executed));

            let Some(parent_index) = node.parent() else {
                break;
            };
            // A `PreGloas` payload rides inside its block, so that edge is executed too.
            payload_executed = match node.get_parent_payload_status() {
                ParentPayloadStatus::Full | ParentPayloadStatus::PreGloas => true,
                ParentPayloadStatus::Empty => false,
            };
            index = parent_index;
        }

        // `Pn` is the deepest executed entry; the gap tail below it sits on valid state.
        Ok(path
            .iter()
            .rev()
            .find(|&&(_, payload_executed)| payload_executed)
            .map(|&(index, _)| index))
    }

    /// Invalidate `Pn` and all its descendants, walking the children index. The only exception:
    /// descendants on `Pn`'s `EMPTY` edge stay viable — `Pn` is the one node invalid without an
    /// invalid payload in its own state lineage. Every deeper parent poisons its descendants
    /// whichever edge they took, and a `PreGloas` edge never escapes: that parent carries its
    /// payload inside the block.
    fn invalidate_node_and_descendants(
        &mut self,
        deepest_executed_index: usize,
    ) -> Result<(), Error> {
        // Each node has one parent, so it sits in exactly one children list: the walk visits
        // every condemned node exactly once with no bookkeeping.
        let mut to_invalidate: Vec<usize> = vec![deepest_executed_index];
        while let Some(index) = to_invalidate.pop() {
            let node = self
                .nodes
                .get_mut(index)
                .ok_or(Error::InvalidNodeIndex(index))?;
            match node.execution_status() {
                // It's illegal for an execution client to declare that some previously-valid
                // block is now invalid. This is a consensus failure on their behalf.
                ExecutionStatus::Valid(hash) => {
                    return Err(Error::ValidExecutionStatusBecameInvalid {
                        block_root: node.root(),
                        payload_block_hash: hash,
                    });
                }
                // A `NotYetRevealed` payload never arrived, but the block committed to the
                // invalid ancestry: no reveal can rescue a payload whose parent chain is
                // condemned.
                ExecutionStatus::Optimistic(hash)
                | ExecutionStatus::Invalid(hash)
                | ExecutionStatus::NotYetRevealed(hash) => {
                    *node.execution_status_mut() = ExecutionStatus::Invalid(hash);
                }
                // A pre-merge descendant of an executed block is a contradiction.
                ExecutionStatus::Irrelevant(_) => {
                    return Err(Error::IrrelevantDescendant {
                        block_root: node.root(),
                    });
                }
            }

            for &child_index in self
                .children
                .get(index)
                .ok_or(Error::InvalidNodeIndex(index))?
            {
                let child = self
                    .nodes
                    .get(child_index)
                    .ok_or(Error::InvalidNodeIndex(child_index))?;

                // deepest_executed_index is the oldest ancestor INVALID. We know
                // parent(deepest_executed_index) is VALID. So EMPTY childs of
                // deepest_executed_index are descendant of the VALID parent.
                if index == deepest_executed_index {
                    match child.get_parent_payload_status() {
                        ParentPayloadStatus::Empty => continue,
                        // `Full` executed the invalid payload; a `PreGloas` edge carries the
                        // parent's payload inside the block.
                        ParentPayloadStatus::Full | ParentPayloadStatus::PreGloas => {}
                    }
                }
                to_invalidate.push(child_index);
            }
        }

        Ok(())
    }

    /// Follows the best-descendant links to find the best-block (i.e., head-block).
    ///
    /// ## Notes
    ///
    /// The result of this function is not guaranteed to be accurate if `Self::on_new_block` has
    /// been called without a subsequent `Self::apply_score_changes` call. This is because
    /// `on_new_block` does not attempt to walk backwards through the tree and update the
    /// best-child/best-descendant links.
    #[allow(clippy::too_many_arguments)]
    pub fn find_head<E: EthSpec>(
        &self,
        justified_root: &Hash256,
        current_slot: Slot,
        best_justified_checkpoint: Checkpoint,
        best_finalized_checkpoint: Checkpoint,
        proposer_boost_root: Hash256,
        justified_balances: &JustifiedBalances,
        spec: &ChainSpec,
    ) -> Result<(Hash256, PayloadStatus), Error> {
        let justified_index = self
            .indices
            .get(justified_root)
            .copied()
            .ok_or(Error::JustifiedNodeUnknown(*justified_root))?;

        let best_fc_node = self.find_head_walk::<E>(
            justified_index,
            current_slot,
            best_justified_checkpoint,
            best_finalized_checkpoint,
            proposer_boost_root,
            justified_balances,
            spec,
        )?;

        Ok((best_fc_node.root, best_fc_node.payload_status))
    }

    /// Rebuild the cached `self.children` index from `self.nodes`. Called once after
    /// deserialization to populate the transient field.
    pub fn rebuild_children_index(&mut self) -> Result<(), Error> {
        let mut children = vec![Vec::new(); self.nodes.len()];
        for (i, node) in self.nodes.iter().enumerate() {
            if let Some(parent_idx) = node.parent() {
                children
                    .get_mut(parent_idx)
                    .ok_or(Error::InvalidNodeIndex(parent_idx))?
                    .push(i);
            }
        }
        self.children = children;
        Ok(())
    }

    /// Spec: `get_filtered_node_tree`.
    ///
    /// Returns the set of `(node index, payload status)` pairs on viable branches — those with at
    /// least one leaf descendant with correct justified/finalized checkpoints.
    fn get_filtered_node_tree<E: EthSpec>(
        &self,
        start_index: usize,
        current_slot: Slot,
        best_justified_checkpoint: Checkpoint,
        best_finalized_checkpoint: Checkpoint,
    ) -> Result<HashSet<(usize, PayloadStatus)>, Error> {
        let mut viable = HashSet::new();
        self.filter_node_tree::<E>(
            start_index,
            current_slot,
            best_justified_checkpoint,
            best_finalized_checkpoint,
            &mut viable,
        )?;
        Ok(viable)
    }

    /// Spec: `filter_node_tree`.
    ///
    /// Proto_array stores nodes in insertion order — children always have higher
    /// indices than their parents. A single reverse pass therefore processes every
    /// child before its parent, matching the spec's recursive post-order semantics
    /// without recursion (required to survive 500k+ blocks of non-finality).
    ///
    /// The spec removes execution-invalid blocks (and their entire subtrees) from
    /// `store.blocks` before running. We replicate that here with a forward pass
    /// propagating `excluded` from parent to child.
    ///
    /// A Gloas block whose own payload is invalid stays: only its `FULL` node is dead, and
    /// `get_node_children` drops it.
    fn filter_node_tree<E: EthSpec>(
        &self,
        start_index: usize,
        current_slot: Slot,
        best_justified_checkpoint: Checkpoint,
        best_finalized_checkpoint: Checkpoint,
        viable: &mut HashSet<(usize, PayloadStatus)>,
    ) -> Result<(), Error> {
        // Forward pass: a node is "excluded" if its latest payload (or that of any ancestor down
        // to `start_index`) is invalid.
        let invalid_payloads: HashSet<ExecutionBlockHash> = self
            .nodes
            .iter()
            .filter(|node| node.is_invalid())
            .filter_map(ProtoNode::revealed_block_hash)
            .collect();
        let mut excluded = vec![false; self.nodes.len()];
        for i in (start_index + 1)..self.nodes.len() {
            let node = self.nodes.get(i).ok_or(Error::InvalidNodeIndex(i))?;
            let parent_excluded = match node.parent() {
                Some(p) => *excluded.get(p).ok_or(Error::InvalidNodeIndex(p))?,
                None => false,
            };
            // The payload the block's state ends on (`latest_block_hash`): pre-Gloas its own,
            // post-Gloas the one its bid names.
            let latest_payload_invalid = match node {
                ProtoNode::V17(_) => node.is_invalid(),
                ProtoNode::V29(gloas_node) => {
                    invalid_payloads.contains(&gloas_node.execution_payload_parent_hash)
                }
            };
            excluded[i] = parent_excluded || latest_payload_invalid;
        }

        for node_index in (start_index..self.nodes.len()).rev() {
            // Spec: invalid subtree removed from `store.blocks` — skip entirely.
            if *excluded
                .get(node_index)
                .ok_or(Error::InvalidNodeIndex(node_index))?
            {
                continue;
            }
            let node = self
                .nodes
                .get(node_index)
                .ok_or(Error::InvalidNodeIndex(node_index))?;

            // Spec: `get_node_children` of the `EMPTY` and `FULL` nodes.
            let mut empty_children = vec![];
            let mut full_children = vec![];
            for &child_index in self
                .children
                .get(node_index)
                .ok_or(Error::InvalidNodeIndex(node_index))?
            {
                if *excluded
                    .get(child_index)
                    .ok_or(Error::InvalidNodeIndex(child_index))?
                {
                    continue;
                }
                let child = self
                    .nodes
                    .get(child_index)
                    .ok_or(Error::InvalidNodeIndex(child_index))?;
                match child.get_parent_payload_status() {
                    ParentPayloadStatus::Full => full_children.push(child_index),
                    ParentPayloadStatus::Empty | ParentPayloadStatus::PreGloas => {
                        empty_children.push(child_index)
                    }
                }
            }

            let is_viable = |children: &[usize]| {
                if children.is_empty() {
                    // Spec: leaf — check correct_justified and correct_finalized
                    self.node_is_viable_for_head::<E>(
                        node,
                        current_slot,
                        best_justified_checkpoint,
                        best_finalized_checkpoint,
                    )
                } else {
                    children
                        .iter()
                        .any(|&i| viable.contains(&(i, PayloadStatus::Pending)))
                }
            };

            let empty_viable = is_viable(&empty_children);
            let full_viable = node.has_full_node() && is_viable(&full_children);

            if empty_viable {
                viable.insert((node_index, PayloadStatus::Empty));
            }
            if full_viable {
                viable.insert((node_index, PayloadStatus::Full));
            }
            // A `PENDING` node always has an `EMPTY` child, so it is never a leaf.
            if empty_viable || full_viable {
                viable.insert((node_index, PayloadStatus::Pending));
            }
        }
        Ok(())
    }

    /// Spec: `get_head`.
    #[allow(clippy::too_many_arguments)]
    fn find_head_walk<E: EthSpec>(
        &self,
        start_index: usize,
        current_slot: Slot,
        best_justified_checkpoint: Checkpoint,
        best_finalized_checkpoint: Checkpoint,
        proposer_boost_root: Hash256,
        justified_balances: &JustifiedBalances,
        spec: &ChainSpec,
    ) -> Result<IndexedForkChoiceNode, Error> {
        let mut head = IndexedForkChoiceNode {
            root: best_justified_checkpoint.root,
            proto_node_index: start_index,
            payload_status: PayloadStatus::Pending,
        };

        // Spec: `get_filtered_node_tree`.
        let viable_nodes = self.get_filtered_node_tree::<E>(
            start_index,
            current_slot,
            best_justified_checkpoint,
            best_finalized_checkpoint,
        )?;

        // `viable_nodes` also holds nodes outside the justified subtree.
        if !viable_nodes.contains(&(start_index, PayloadStatus::Pending)) {
            return Ok(head.with_status(PayloadStatus::Empty));
        }

        // Compute once rather than per-child per-level.
        let apply_proposer_boost =
            self.should_apply_proposer_boost::<E>(proposer_boost_root, justified_balances, spec)?;

        loop {
            let children: Vec<_> = self
                .get_node_children(&head)?
                .into_iter()
                .filter(|(child, _)| {
                    viable_nodes.contains(&(child.proto_node_index, child.payload_status))
                })
                .collect();

            if children.is_empty() {
                return Ok(head);
            }

            head = children
                .into_iter()
                .map(|(child, ref proto_node)| -> Result<_, Error> {
                    let weight = self.get_weight::<E>(
                        &child,
                        proto_node,
                        apply_proposer_boost,
                        proposer_boost_root,
                        current_slot,
                        justified_balances,
                        spec,
                    )?;
                    let payload_status_tiebreaker = self.get_payload_status_tiebreaker::<E>(
                        &child,
                        proto_node,
                        current_slot,
                        proposer_boost_root,
                        spec,
                    )?;
                    Ok((child, weight, payload_status_tiebreaker))
                })
                .collect::<Result<Vec<_>, Error>>()?
                .into_iter()
                .max_by_key(|(child, weight, payload_status_tiebreaker)| {
                    (*weight, child.root, *payload_status_tiebreaker)
                })
                .map(|(child, _, _)| child)
                .ok_or(Error::NoViableChildren)?;
        }
    }

    /// Returns every leaf node in the filtered node tree, along with its fork-choice weight.
    ///
    /// This is similar to `find_head_walk`, except it walks every viable branch instead of taking
    /// the maximum child at each step. Only used in fork choice compliance tests.
    #[allow(clippy::too_many_arguments)]
    pub fn filtered_node_tree_leaves_and_weights<E: EthSpec>(
        &self,
        justified_root: &Hash256,
        current_slot: Slot,
        justified_checkpoint: Checkpoint,
        finalized_checkpoint: Checkpoint,
        proposer_boost_root: Hash256,
        justified_balances: &JustifiedBalances,
        spec: &ChainSpec,
    ) -> Result<Vec<(Hash256, PayloadStatus, u64)>, Error> {
        let start_index = self
            .indices
            .get(justified_root)
            .copied()
            .ok_or(Error::NodeUnknown(*justified_root))?;

        let viable_nodes = self.get_filtered_node_tree::<E>(
            start_index,
            current_slot,
            justified_checkpoint,
            finalized_checkpoint,
        )?;

        let apply_proposer_boost =
            self.should_apply_proposer_boost::<E>(proposer_boost_root, justified_balances, spec)?;

        let mut leaves = Vec::new();
        let mut stack = vec![IndexedForkChoiceNode {
            root: *justified_root,
            proto_node_index: start_index,
            payload_status: PayloadStatus::Pending,
        }];

        while let Some(fc_node) = stack.pop() {
            let proto_node = self
                .nodes
                .get(fc_node.proto_node_index)
                .ok_or(Error::InvalidNodeIndex(fc_node.proto_node_index))?;

            let children: Vec<_> = self
                .get_node_children(&fc_node)?
                .into_iter()
                .filter(|(child, _)| {
                    viable_nodes.contains(&(child.proto_node_index, child.payload_status))
                })
                .collect();

            if children.is_empty() {
                let leaf_node = if proto_node.payload_received().is_err() {
                    fc_node.with_status(PayloadStatus::Pending)
                } else {
                    fc_node
                };
                let weight = self.get_weight::<E>(
                    &leaf_node,
                    proto_node,
                    apply_proposer_boost,
                    proposer_boost_root,
                    current_slot,
                    justified_balances,
                    spec,
                )?;
                leaves.push((leaf_node.root, leaf_node.payload_status, weight));
            } else {
                stack.extend(children.into_iter().map(|(child, _)| child));
            }
        }

        Ok(leaves)
    }

    /// Resolve the execution verdict of a fork choice node (a block root plus a payload status).
    ///
    /// A `FULL` node ran its own payload. An `EMPTY` (or same-slot `PENDING`) node ran no payload
    /// of its own, so it inherits the verdict of the nearest ancestor whose payload it did run.
    pub(crate) fn node_execution_status(
        &self,
        root: Hash256,
        payload_status: PayloadStatus,
    ) -> Result<ExecutionVerdict, Error> {
        match payload_status {
            PayloadStatus::Full => {
                let node = self.get_block(root).ok_or(Error::NodeUnknown(root))?;
                match node.execution_status() {
                    ExecutionStatus::Valid(_) | ExecutionStatus::Irrelevant(_) => {
                        Ok(ExecutionVerdict::Valid)
                    }
                    ExecutionStatus::Invalid(_) => Ok(ExecutionVerdict::Invalid),
                    ExecutionStatus::Optimistic(_) => Ok(ExecutionVerdict::Optimistic),
                    // No payload has been revealed for this node, so it has no verdict of its own.
                    // Resolve the verdict of the payload its branch actually executed.
                    ExecutionStatus::NotYetRevealed(_) => self.inherited_execution_status(root),
                }
            }
            PayloadStatus::Empty | PayloadStatus::Pending => self.inherited_execution_status(root),
        }
    }

    /// Walk up from an `EMPTY` node to the nearest ancestor whose payload the branch ran, and
    /// report that ancestor's verdict.
    pub fn inherited_execution_status(
        &self,
        block_root: Hash256,
    ) -> Result<ExecutionVerdict, Error> {
        let mut node = self
            .get_block(block_root)
            .ok_or(Error::NodeUnknown(block_root))?;

        let executed_node = loop {
            // A pre-Gloas (V17) block carries its payload inside the block, so a V17 node ran its
            // own payload — it is the executed node.
            let ProtoNode::V29(gloas_node) = node else {
                break node;
            };

            // Reached the array root (the finalized block or an ancestor): VALID by definition.
            let Some(parent_index) = gloas_node.parent else {
                return Ok(ExecutionVerdict::Valid);
            };
            let parent = self
                .nodes
                .get(parent_index)
                .ok_or(Error::InvalidNodeIndex(parent_index))?;

            match gloas_node.parent_payload_status {
                // The parent's own payload is in this branch (a `Full` edge, or a pre-Gloas parent
                // that ran its payload in-block): the parent is the executed node.
                ParentPayloadStatus::Full | ParentPayloadStatus::PreGloas => break parent,
                // An EMPTY edge is a gap in the chain, not the end of it.
                ParentPayloadStatus::Empty => node = parent,
            }
        };

        match executed_node.execution_status() {
            ExecutionStatus::Valid(_) | ExecutionStatus::Irrelevant(_) => {
                Ok(ExecutionVerdict::Valid)
            }
            ExecutionStatus::Invalid(_) => Ok(ExecutionVerdict::Invalid),
            ExecutionStatus::Optimistic(_) => Ok(ExecutionVerdict::Optimistic),
            // The walk only stops on a node whose payload its branch executed; an unrevealed
            // payload was never executed, so reaching one is a bug, not an `Optimistic` verdict.
            ExecutionStatus::NotYetRevealed(_) => Err(Error::Unexpected(format!(
                "inherited execution walk reached an unrevealed payload: {:?}",
                executed_node.root()
            ))),
        }
    }

    /// Returns the canonical payload status of a block, matching the decision
    /// `get_head` would make between `(root, FULL)` and `(root, EMPTY)`.
    pub(crate) fn get_canonical_payload_status<E: EthSpec>(
        &self,
        root: Hash256,
        current_slot: Slot,
        proposer_boost_root: Hash256,
        justified_balances: &JustifiedBalances,
        spec: &ChainSpec,
    ) -> Result<PayloadStatus, Error> {
        let proto_node_index = *self.indices.get(&root).ok_or(Error::NodeUnknown(root))?;
        let proto_node = self
            .nodes
            .get(proto_node_index)
            .ok_or(Error::InvalidNodeIndex(proto_node_index))?;

        // As in `get_node_children`, an invalid payload has no FULL node.
        if !proto_node
            .payload_received()
            .map_err(|_| Error::InvalidNodeVariant { block_root: root })?
            || proto_node.is_invalid()
        {
            return Ok(PayloadStatus::Empty);
        }

        let full_fc = IndexedForkChoiceNode {
            root,
            proto_node_index,
            payload_status: PayloadStatus::Full,
        };
        let empty_fc = IndexedForkChoiceNode {
            root,
            proto_node_index,
            payload_status: PayloadStatus::Empty,
        };

        // Matches the hoisting optimization in `find_head`: `get_weight`'s spec-level
        // `should_apply_proposer_boost` check is precomputed once.
        let apply_proposer_boost =
            self.should_apply_proposer_boost::<E>(proposer_boost_root, justified_balances, spec)?;

        let full_weight = self.get_weight::<E>(
            &full_fc,
            proto_node,
            apply_proposer_boost,
            proposer_boost_root,
            current_slot,
            justified_balances,
            spec,
        )?;

        let empty_weight = self.get_weight::<E>(
            &empty_fc,
            proto_node,
            apply_proposer_boost,
            proposer_boost_root,
            current_slot,
            justified_balances,
            spec,
        )?;

        match full_weight.cmp(&empty_weight) {
            std::cmp::Ordering::Greater => Ok(PayloadStatus::Full),
            std::cmp::Ordering::Less => Ok(PayloadStatus::Empty),
            std::cmp::Ordering::Equal => {
                let full_tb = self.get_payload_status_tiebreaker::<E>(
                    &full_fc,
                    proto_node,
                    current_slot,
                    proposer_boost_root,
                    spec,
                )?;
                let empty_tb = self.get_payload_status_tiebreaker::<E>(
                    &empty_fc,
                    proto_node,
                    current_slot,
                    proposer_boost_root,
                    spec,
                )?;
                if full_tb >= empty_tb {
                    Ok(PayloadStatus::Full)
                } else {
                    Ok(PayloadStatus::Empty)
                }
            }
        }
    }

    /// Spec: `get_weight`.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn get_weight<E: EthSpec>(
        &self,
        fc_node: &IndexedForkChoiceNode,
        proto_node: &ProtoNode,
        apply_proposer_boost: bool,
        proposer_boost_root: Hash256,
        current_slot: Slot,
        justified_balances: &JustifiedBalances,
        spec: &ChainSpec,
    ) -> Result<u64, Error> {
        if fc_node.payload_status == PayloadStatus::Pending
            || proto_node.slot().saturating_add(1_u64) != current_slot
        {
            let attestation_score = proto_node.attestation_score(fc_node.payload_status);

            if !apply_proposer_boost {
                return Ok(attestation_score);
            }

            // Spec: proposer boost is treated as a synthetic vote.
            let message = LatestMessage {
                slot: current_slot,
                root: proposer_boost_root,
                payload_present: false,
            };
            let proposer_score = if self.is_supporting_vote(fc_node, &message)? {
                get_proposer_score::<E>(justified_balances, spec)?
            } else {
                0
            };

            Ok(attestation_score.saturating_add(proposer_score))
        } else {
            Ok(0)
        }
    }

    /// Spec: `is_supporting_vote`.
    fn is_supporting_vote(
        &self,
        node: &IndexedForkChoiceNode,
        message: &LatestMessage,
    ) -> Result<bool, Error> {
        let block = self
            .nodes
            .get(node.proto_node_index)
            .ok_or(Error::InvalidNodeIndex(node.proto_node_index))?;

        if node.root == message.root {
            if node.payload_status == PayloadStatus::Pending {
                return Ok(true);
            }
            // For the proposer boost case: message.slot == current_slot == block.slot,
            // so this returns false — boost does not support EMPTY/FULL of the
            // boosted block itself, only its ancestors.
            if message.slot <= block.slot() {
                return Ok(false);
            }
            if message.payload_present {
                Ok(node.payload_status == PayloadStatus::Full)
            } else {
                Ok(node.payload_status == PayloadStatus::Empty)
            }
        } else {
            let ancestor = self.get_ancestor_node(message.root, block.slot())?;
            Ok(node.root == ancestor.root
                && (node.payload_status == PayloadStatus::Pending
                    || node.payload_status == ancestor.payload_status))
        }
    }

    /// Spec: `get_ancestor` (modified to return ForkChoiceNode with payload_status).
    fn get_ancestor_node(&self, root: Hash256, slot: Slot) -> Result<IndexedForkChoiceNode, Error> {
        let index = *self.indices.get(&root).ok_or(Error::NodeUnknown(root))?;
        let block = self
            .nodes
            .get(index)
            .ok_or(Error::InvalidNodeIndex(index))?;

        if block.slot() <= slot {
            return Ok(IndexedForkChoiceNode {
                root,
                proto_node_index: index,
                payload_status: PayloadStatus::Pending,
            });
        }

        // Walk up until we find the ancestor at `slot`.
        let mut child_index = index;
        let mut current_index = block.parent().ok_or(Error::NodeUnknown(block.root()))?;

        loop {
            let current = self
                .nodes
                .get(current_index)
                .ok_or(Error::InvalidNodeIndex(current_index))?;

            if current.slot() <= slot {
                let child = self
                    .nodes
                    .get(child_index)
                    .ok_or(Error::InvalidNodeIndex(child_index))?;
                return Ok(IndexedForkChoiceNode {
                    root: current.root(),
                    proto_node_index: current_index,
                    payload_status: match child.get_parent_payload_status() {
                        ParentPayloadStatus::Full => PayloadStatus::Full,
                        // A pre-Gloas parent has a single virtual node, conventionally `EMPTY`.
                        ParentPayloadStatus::Empty | ParentPayloadStatus::PreGloas => {
                            PayloadStatus::Empty
                        }
                    },
                });
            }

            child_index = current_index;
            current_index = current.parent().ok_or(Error::NodeUnknown(current.root()))?;
        }
    }

    /// Spec: `get_node_children`.
    fn get_node_children(
        &self,
        node: &IndexedForkChoiceNode,
    ) -> Result<Vec<(IndexedForkChoiceNode, ProtoNode)>, Error> {
        if node.payload_status == PayloadStatus::Pending {
            let proto_node = self
                .nodes
                .get(node.proto_node_index)
                .ok_or(Error::InvalidNodeIndex(node.proto_node_index))?;
            let mut children = vec![(node.with_status(PayloadStatus::Empty), proto_node.clone())];
            if proto_node.has_full_node() {
                children.push((node.with_status(PayloadStatus::Full), proto_node.clone()));
            }
            Ok(children)
        } else {
            // Spec: [root for root in blocks.keys() if blocks[root].parent_root == node.root ...]
            // (cached `self.children[i]` is the same set as the spec's filtered scan).
            let indices = self
                .children
                .get(node.proto_node_index)
                .ok_or(Error::InvalidNodeIndex(node.proto_node_index))?;
            indices
                .iter()
                .copied()
                .filter_map(|i| {
                    self.nodes
                        .get(i)
                        .ok_or(Error::InvalidNodeIndex(i))
                        .map(|child| {
                            // Spec: node.payload_status == get_parent_payload_status(store, blocks[root])
                            let child_side = match child.get_parent_payload_status() {
                                ParentPayloadStatus::Full => PayloadStatus::Full,
                                ParentPayloadStatus::Empty => PayloadStatus::Empty,
                                // A pre-Gloas parent has a single virtual node - set to EMPTY to
                                // match the unconditional children push at the top of this function
                                ParentPayloadStatus::PreGloas => PayloadStatus::Empty,
                            };
                            (child_side == node.payload_status).then(|| {
                                (
                                    IndexedForkChoiceNode {
                                        root: child.root(),
                                        proto_node_index: i,
                                        payload_status: PayloadStatus::Pending,
                                    },
                                    child.clone(),
                                )
                            })
                        })
                        .transpose()
                })
                .collect()
        }
    }

    pub(crate) fn get_payload_status_tiebreaker<E: EthSpec>(
        &self,
        fc_node: &IndexedForkChoiceNode,
        proto_node: &ProtoNode,
        current_slot: Slot,
        proposer_boost_root: Hash256,
        spec: &ChainSpec,
    ) -> Result<u8, Error> {
        if fc_node.payload_status == PayloadStatus::Pending
            || proto_node.slot().saturating_add(1_u64) != current_slot
        {
            Ok(fc_node.payload_status as u8)
        } else if fc_node.payload_status == PayloadStatus::Empty {
            Ok(1)
        } else if self.should_extend_payload::<E>(
            fc_node,
            proto_node,
            current_slot,
            proposer_boost_root,
            spec,
        )? {
            Ok(2)
        } else {
            Ok(0)
        }
    }

    /// Called by the proposer to decide whether to build on the full or empty
    /// parent pending node. Returns false if the PTC has voted the data as unavailable.
    /// For a parent from an earlier slot the `Empty` or `Full` node has already been resolved
    /// by attestation weight in `get_head`.
    pub fn should_build_on_full<E: EthSpec>(
        &self,
        fc_node: &IndexedForkChoiceNode,
        proto_node: &ProtoNode,
        current_slot: Slot,
        spec: &ChainSpec,
    ) -> Result<bool, Error> {
        if fc_node.payload_status == PayloadStatus::Pending {
            return Err(Error::InvalidPayloadStatus {
                block_root: proto_node.root(),
                payload_status: fc_node.payload_status,
            });
        }

        if fc_node.payload_status == PayloadStatus::Empty {
            return Ok(false);
        }

        if proto_node.slot().saturating_add(1u64) != current_slot {
            return Ok(true);
        }

        // Check that false votes have not achieved an absolute majority. This allows the payload to be
        // considered available when either a majority have voted true or not enough votes have
        // been cast either way.
        if proto_node.payload_data_availability::<E>(false, spec)? {
            return Ok(false);
        }

        if proto_node.payload_timeliness::<E>(false, spec)? {
            return Ok(false);
        }

        Ok(true)
    }

    pub fn should_extend_payload<E: EthSpec>(
        &self,
        fc_node: &IndexedForkChoiceNode,
        proto_node: &ProtoNode,
        current_slot: Slot,
        proposer_boost_root: Hash256,
        spec: &ChainSpec,
    ) -> Result<bool, Error> {
        if proto_node.slot().saturating_add(1u64) != current_slot {
            return Err(Error::ShouldExtendPayloadInvalidSlot {
                block_root: fc_node.root,
                block_slot: proto_node.slot(),
                current_slot,
            });
        }

        let Ok(node) = proto_node.as_v29() else {
            return Err(Error::InvalidNodeVariant {
                block_root: fc_node.root,
            });
        };

        // Spec equivalent to `if not is_payload_verified(store, root): return False`
        if !node.payload_received {
            return Ok(false);
        }

        // Per spec: `proposer_root == Root()` is one of the `or` conditions that
        // makes `should_extend_payload` return True.
        if proposer_boost_root.is_zero() {
            return Ok(true);
        }

        let proposer_boost_node_index = *self
            .indices
            .get(&proposer_boost_root)
            .ok_or(Error::NodeUnknown(proposer_boost_root))?;
        let proposer_boost_node = self
            .nodes
            .get(proposer_boost_node_index)
            .ok_or(Error::InvalidNodeIndex(proposer_boost_node_index))?;

        let parent_index = proposer_boost_node
            .parent()
            .ok_or(Error::NodeUnknown(proposer_boost_root))?;
        let proposer_boost_parent_root = self
            .nodes
            .get(parent_index)
            .ok_or(Error::InvalidNodeIndex(parent_index))?
            .root();

        // [New in Izar] Blocks no longer carry PTC votes, so a member that votes "no" to the next
        // proposer and "yes" to the others could make attesters overrule a proposer that built on
        // the empty payload. The PTC view overrules the proposer boost block only if, on top of a
        // majority, the votes in favor exceed those against by a margin.
        let requires_vote_margin = spec
            .fork_name_at_slot::<E>(proto_node.slot())
            .izar_enabled();
        let payload_is_timely = proto_node.payload_timeliness::<E>(true, spec)?
            && (!requires_vote_margin
                || proto_node.has_payload_timeliness_vote_margin::<E>(spec)?);
        let payload_data_is_available = proto_node.payload_data_availability::<E>(true, spec)?
            && (!requires_vote_margin
                || proto_node.has_payload_data_availability_vote_margin::<E>(spec)?);

        Ok((payload_is_timely && payload_data_is_available)
            || proposer_boost_parent_root != fc_node.root
            || proposer_boost_node.is_parent_node_full())
    }

    /// Update the tree with new finalization information. The tree is only actually pruned if both
    /// of the two following criteria are met:
    ///
    /// - The supplied finalized epoch and root are different to the current values.
    /// - The number of nodes in `self` is at least `self.prune_threshold`.
    ///
    /// # Errors
    ///
    /// Returns errors if:
    ///
    /// - The finalized epoch is less than the current one.
    /// - The finalized epoch is equal to the current one, but the finalized root is different.
    /// - There is some internal error relating to invalid indices inside `self`.
    pub fn maybe_prune(&mut self, finalized_root: Hash256) -> Result<(), Error> {
        let finalized_index = *self
            .indices
            .get(&finalized_root)
            .ok_or(Error::FinalizedNodeUnknown(finalized_root))?;

        if finalized_index < self.prune_threshold {
            // Pruning at small numbers incurs more cost than benefit.
            return Ok(());
        }

        // Remove the `self.indices` key/values for all the to-be-deleted nodes.
        for node_index in 0..finalized_index {
            let root = &self
                .nodes
                .get(node_index)
                .ok_or(Error::InvalidNodeIndex(node_index))?
                .root();
            self.indices.remove(root);
        }

        // Drop all the nodes prior to finalization.
        self.nodes = self.nodes.split_off(finalized_index);

        // Drop pruned entries from children index and shift all remaining indices down.
        // Invariant: child_index > parent_index, and all parents we kept have
        // index >= finalized_index, so every remaining child_index is also
        // >= finalized_index.
        self.children = self.children.split_off(finalized_index);
        for children in self.children.iter_mut() {
            for child_index in children.iter_mut() {
                *child_index = child_index
                    .checked_sub(finalized_index)
                    .ok_or(Error::IndexOverflow("children"))?;
            }
        }

        // Adjust the indices map.
        for index in self.indices.values_mut() {
            *index = index
                .checked_sub(finalized_index)
                .ok_or(Error::IndexOverflow("indices"))?;
        }

        // Iterate through all the existing nodes and adjust their indices to match the new layout
        // of `self.nodes`.
        for node in self.nodes.iter_mut() {
            if let Some(parent) = node.parent() {
                // If `node.parent` is less than `finalized_index`, set it to `None`.
                *node.parent_mut() = parent.checked_sub(finalized_index);
            }
        }

        Ok(())
    }

    /// This is the leaf check in the `filter_node_tree` function in the spec:
    ///
    /// https://github.com/ethereum/consensus-specs/blob/v1.7.0-beta.3/specs/phase0/fork-choice.md#filter_node_tree
    ///
    /// Any node that has a different finalized or justified epoch should not be viable for the
    /// head.
    fn node_is_viable_for_head<E: EthSpec>(
        &self,
        node: &ProtoNode,
        current_slot: Slot,
        best_justified_checkpoint: Checkpoint,
        best_finalized_checkpoint: Checkpoint,
    ) -> bool {
        if let Ok(proto_node) = node.as_v17()
            && proto_node.execution_status.is_invalid()
        {
            return false;
        }

        let genesis_epoch = Epoch::new(0);
        let current_epoch = current_slot.epoch(E::slots_per_epoch());
        let node_epoch = node.slot().epoch(E::slots_per_epoch());
        let node_justified_checkpoint = node.justified_checkpoint();

        let voting_source = if current_epoch > node_epoch {
            // The block is from a prior epoch, the voting source will be pulled-up.
            node.unrealized_justified_checkpoint()
                // Sometimes we don't track the unrealized justification. In
                // that case, just use the fully-realized justified checkpoint.
                .unwrap_or(*node_justified_checkpoint)
        } else {
            // The block is not from a prior epoch, therefore the voting source
            // is not pulled up.
            *node_justified_checkpoint
        };

        let correct_justified = best_justified_checkpoint.epoch == genesis_epoch
            || voting_source.epoch == best_justified_checkpoint.epoch
            || voting_source.epoch + 2 >= current_epoch;

        let correct_finalized = best_finalized_checkpoint.epoch == genesis_epoch
            || self
                .is_finalized_checkpoint_or_descendant::<E>(node.root(), best_finalized_checkpoint);

        correct_justified && correct_finalized
    }

    /// Return a reverse iterator over the nodes which comprise the chain ending at `block_root`.
    pub fn iter_nodes<'a>(&'a self, block_root: &Hash256) -> Iter<'a> {
        let next_node_index = self.indices.get(block_root).copied();
        Iter {
            next_node_index,
            proto_array: self,
        }
    }

    /// Return a reverse iterator over the block roots of the chain ending at `block_root`.
    ///
    /// Note that unlike many other iterators, this one WILL NOT yield anything at skipped slots.
    pub fn iter_block_roots<'a>(
        &'a self,
        block_root: &Hash256,
    ) -> impl Iterator<Item = (Hash256, Slot)> + 'a {
        self.iter_nodes(block_root)
            .map(|node| (node.root(), node.slot()))
    }

    /// Returns `true` if the `descendant_root` has an ancestor with `ancestor_root`. Always
    /// returns `false` if either input root is unknown.
    ///
    /// ## Notes
    ///
    /// Still returns `true` if `ancestor_root` is known and `ancestor_root == descendant_root`.
    ///
    /// ## Warning
    ///
    /// Do not use this function to check if a block is a descendant of the
    /// finalized checkpoint. Use `Self::is_finalized_checkpoint_or_descendant`
    /// instead.
    pub fn is_descendant(&self, ancestor_root: Hash256, descendant_root: Hash256) -> bool {
        self.indices
            .get(&ancestor_root)
            .and_then(|ancestor_index| self.nodes.get(*ancestor_index))
            .and_then(|ancestor| {
                self.iter_block_roots(&descendant_root)
                    .take_while(|(_root, slot)| *slot >= ancestor.slot())
                    .find(|(_root, slot)| *slot == ancestor.slot())
                    .map(|(root, _slot)| root == ancestor_root)
            })
            .unwrap_or(false)
    }

    /// Slot at which the chains of `block_root` and `other_root` last agree. `None` if either
    /// root is unknown.
    pub fn common_ancestor_slot(&self, block_root: Hash256, other_root: Hash256) -> Option<Slot> {
        let mut chain = self.iter_nodes(&block_root).peekable();
        let mut other = self.iter_nodes(&other_root).peekable();
        loop {
            let (node, other_node) = (chain.peek()?, other.peek()?);
            if node.root() == other_node.root() {
                return Some(node.slot());
            } else if node.slot() >= other_node.slot() {
                chain.next();
            } else {
                other.next();
            }
        }
    }

    pub fn get_block(&self, root: Hash256) -> Option<&ProtoNode> {
        self.indices.get(&root).and_then(|&idx| self.nodes.get(idx))
    }

    pub fn get_parent(&self, node: &ProtoNode) -> Option<&ProtoNode> {
        self.nodes.get(node.parent()?)
    }

    /// Returns `true` if `root` is equal to or a descendant of
    /// `self.finalized_checkpoint`.
    ///
    /// Notably, this function is checking ancestory of the finalized
    /// *checkpoint* not the finalized *block*.
    pub fn is_finalized_checkpoint_or_descendant<E: EthSpec>(
        &self,
        root: Hash256,
        best_finalized_checkpoint: Checkpoint,
    ) -> bool {
        let finalized_root = best_finalized_checkpoint.root;
        let finalized_slot = best_finalized_checkpoint
            .epoch
            .start_slot(E::slots_per_epoch());

        let Some(mut node) = self
            .indices
            .get(&root)
            .and_then(|index| self.nodes.get(*index))
        else {
            // An unknown root is not a finalized descendant. This line can only
            // be reached if the user supplies a root that is not known to fork
            // choice.
            return false;
        };

        // The finalized and justified checkpoints represent a list of known
        // ancestors of `node` that are likely to coincide with the store's
        // finalized checkpoint.
        //
        // Run this check once, outside of the loop rather than inside the loop.
        // If the conditions don't match for this node then they're unlikely to
        // start matching for its ancestors.
        for checkpoint in &[node.finalized_checkpoint(), node.justified_checkpoint()] {
            if **checkpoint == best_finalized_checkpoint {
                return true;
            }
        }

        for checkpoint in &[
            node.unrealized_finalized_checkpoint(),
            node.unrealized_justified_checkpoint(),
        ] {
            if checkpoint.is_some_and(|cp| cp == best_finalized_checkpoint) {
                return true;
            }
        }

        loop {
            // If `node` is less than or equal to the finalized slot then `node`
            // must be the finalized block.
            if node.slot() <= finalized_slot {
                return node.root() == finalized_root;
            }

            // Since `node` is from a higher slot that the finalized checkpoint,
            // replace `node` with the parent of `node`.
            if let Some(parent) = node.parent().and_then(|index| self.nodes.get(index)) {
                node = parent
            } else {
                // If `node` is not the finalized block and its parent does not
                // exist in fork choice, then the parent must have been pruned.
                // Proto-array only prunes blocks prior to the finalized block,
                // so this means the parent conflicts with finality.
                return false;
            };
        }
    }

    /// Returns the indices of all nodes known to carry the execution payload `block_hash`. More
    /// than one block can carry the same payload, e.g. an equivocation.
    ///
    /// A Gloas node whose bid claims `block_hash` but whose payload is unrevealed is left out:
    /// see `ProtoNode::revealed_block_hash`.
    pub fn execution_block_hash_to_node_indices(
        &self,
        block_hash: &ExecutionBlockHash,
    ) -> Vec<usize> {
        self.nodes
            .iter()
            .enumerate()
            .filter(|(_, node)| node.revealed_block_hash() == Some(*block_hash))
            .map(|(index, _)| index)
            .collect()
    }

    /// Returns `true` if fork choice has marked the execution payload `block_hash` invalid.
    pub fn is_payload_invalid(&self, block_hash: &ExecutionBlockHash) -> bool {
        self.execution_block_hash_to_node_indices(block_hash)
            .into_iter()
            .filter_map(|index| self.nodes.get(index))
            .any(|node| match node.execution_status() {
                ExecutionStatus::Invalid(_) => true,
                ExecutionStatus::Valid(_)
                | ExecutionStatus::Optimistic(_)
                | ExecutionStatus::Irrelevant(_)
                | ExecutionStatus::NotYetRevealed(_) => false,
            })
    }

    /// Returns the newest *beacon block root* known to carry the execution payload `block_hash`,
    /// if any.
    pub fn execution_block_hash_to_beacon_block_root(
        &self,
        block_hash: &ExecutionBlockHash,
    ) -> Option<Hash256> {
        self.nodes
            .iter()
            .rev()
            .find(|node| node.revealed_block_hash() == Some(*block_hash))
            .map(|node| node.root())
    }

    /// Returns all nodes that have zero children and are descended from the finalized checkpoint.
    ///
    /// For informational purposes like the beacon HTTP API, we use this as the list of known heads,
    /// even though some of them might not be viable. We do this to maintain consistency between the
    /// definition of "head" used by pruning (which does not consider viability) and fork choice.
    pub fn heads_descended_from_finalization<E: EthSpec>(
        &self,
        best_finalized_checkpoint: Checkpoint,
    ) -> Vec<&ProtoNode> {
        self.nodes
            .iter()
            .enumerate()
            .filter(|(i, node)| {
                // TODO(gloas): we unoptimized this for Gloas fork choice, could re-optimize.
                let num_children = self.nodes.iter().filter(|n| n.parent() == Some(*i)).count();
                num_children == 0
                    && self.is_finalized_checkpoint_or_descendant::<E>(
                        node.root(),
                        best_finalized_checkpoint,
                    )
            })
            .map(|(_, node)| node)
            .collect()
    }
}

/// A helper method to calculate the proposer boost based on the given `justified_balances`.
///
/// https://github.com/ethereum/consensus-specs/blob/dev/specs/phase0/fork-choice.md#get_latest_attesting_balance
pub fn calculate_committee_fraction<E: EthSpec>(
    justified_balances: &JustifiedBalances,
    proposer_score_boost: u64,
) -> Option<u64> {
    let committee_weight = justified_balances
        .total_effective_balance
        .checked_div(E::slots_per_epoch())?;
    committee_weight
        .checked_mul(proposer_score_boost)?
        .checked_div(100)
}

/// Spec: `get_proposer_score`.
fn get_proposer_score<E: EthSpec>(
    justified_balances: &JustifiedBalances,
    spec: &ChainSpec,
) -> Result<u64, Error> {
    calculate_committee_fraction::<E>(justified_balances, spec.proposer_score_boost)
        .ok_or(Error::ProposerBoostOverflow(0))
}

/// Apply a signed delta to an unsigned weight, returning an error on overflow.
fn apply_delta(weight: u64, delta: i64, index: usize) -> Result<u64, Error> {
    if delta < 0 {
        weight
            .checked_sub(delta.unsigned_abs())
            .ok_or(Error::DeltaOverflow(index))
    } else {
        weight
            .checked_add(delta as u64)
            .ok_or(Error::DeltaOverflow(index))
    }
}

/// Reverse iterator over one path through a `ProtoArray`.
pub struct Iter<'a> {
    next_node_index: Option<usize>,
    proto_array: &'a ProtoArray,
}

impl<'a> Iterator for Iter<'a> {
    type Item = &'a ProtoNode;

    fn next(&mut self) -> Option<Self::Item> {
        let next_node_index = self.next_node_index?;
        let node = self.proto_array.nodes.get(next_node_index)?;
        self.next_node_index = node.parent();
        Some(node)
    }
}

#[test]
fn izar_payload_margin_is_strict_and_counts_only_participants() {
    use crate::ProtoArrayForkChoice;
    use types::{ForkName, MinimalEthSpec};
    type E = MinimalEthSpec;
    let mut spec = ForkName::Izar.make_genesis_spec(E::default_spec());
    spec.proposer_score_boost = 40;
    let id = AttestationShufflingId::from_components(Epoch::new(0), Hash256::ZERO);
    let checkpoint = Checkpoint {
        epoch: Epoch::new(0),
        root: Hash256::repeat_byte(1),
    };
    let mut choice = ProtoArrayForkChoice::new::<E>(
        Slot::new(0),
        Slot::new(0),
        Hash256::ZERO,
        checkpoint,
        checkpoint,
        id.clone(),
        id,
        ExecutionStatus::Optimistic(ExecutionBlockHash::zero()),
        Some(ExecutionBlockHash::zero()),
        Some(ExecutionBlockHash::zero()),
        0,
        &spec,
    )
    .unwrap();
    // Both have a majority. Timeliness leads by exactly floor(8 * 40 / 100)
    // and availability by more. The eighth member has not voted yet.
    for position in 0..7 {
        choice
            .process_payload_attestation(checkpoint.root, position, position < 5, position < 6)
            .unwrap();
    }
    let node = &choice.core_proto_array().nodes[0];
    assert_eq!(node.ptc_size::<E>(&spec), 8);
    assert!(node.ptc_votes_timeliness::<E>(true, &spec).unwrap());
    assert!(!node.has_payload_timeliness_vote_margin::<E>(&spec).unwrap());
    assert!(
        node.has_payload_data_availability_vote_margin::<E>(&spec)
            .unwrap()
    );
    choice
        .process_payload_attestation(checkpoint.root, 7, true, false)
        .unwrap();
    let node = &choice.core_proto_array().nodes[0];
    assert!(node.has_payload_timeliness_vote_margin::<E>(&spec).unwrap());
    assert!(
        node.has_payload_data_availability_vote_margin::<E>(&spec)
            .unwrap()
    );
}
