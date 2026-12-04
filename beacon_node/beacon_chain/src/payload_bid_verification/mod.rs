//! Gossip verification for execution payload bids.
//!
//! A `SignedExecutionPayloadBid` is verified and wrapped as a `GossipVerifiedPayloadBid`,
//! which is then inserted into the `GossipVerifiedPayloadBidCache`.
//!
//! ```ignore
//!    SignedExecutionPayloadBid
//!              |
//!              ▼
//!    GossipVerifiedPayloadBid -------> Insert into GossipVerifiedPayloadBidCache
//! ```

use types::{BeaconStateError, ExecutionBlockHash, Hash256, InconsistentFork, Slot};

pub mod direct_verified_bid;
pub mod gossip_verified_bid;
pub mod payload_bid_cache;

#[cfg(test)]
mod tests;

#[derive(Debug)]
pub enum PayloadBidError {
    /// The bid's parent block root is unknown.
    ParentBlockRootUnknown { parent_block_root: Hash256 },
    /// The bid's parent execution payload is unknown.
    ParentExecutionPayloadUnknown {
        parent_block_hash: ExecutionBlockHash,
    },
    /// The bid does not build on the head block or on the head block's parent.
    BidNotCompatibleWithHead { parent_block_root: Hash256 },
    /// The bid's parent block hash does not match the parent selected for the block being produced
    /// (an equality check against the producer's choice). Produced only by direct
    /// (block-production) verification, never by gossip, which does parent fork-choice
    /// *membership* checks instead.
    InvalidParentBlockHash {
        bid: ExecutionBlockHash,
        expected: ExecutionBlockHash,
    },
    /// The bid's parent block root does not match the parent selected for the block being produced
    /// (an equality check against the producer's choice). Produced only by direct
    /// (block-production) verification, never by gossip, which does parent fork-choice
    /// *membership* checks instead.
    InvalidParentBlockRoot { bid: Hash256, expected: Hash256 },
    /// The signature is invalid.
    BadSignature,
    /// The builder has reached its bid limit for this slot and parent.
    BuilderBidLimitReached {
        builder_index: u64,
        slot: Slot,
        limit: u64,
    },
    /// The bid arrived before the payload attestation deadline of the previous slot.
    BeforePayloadAttestationDue { bid_slot: Slot },
    /// Builder is not valid/active for the given epoch
    InvalidBuilder { builder_index: u64 },
    /// The bid was signed by a builder not in the requesting entry's `builder_pubkeys` (the
    /// response filter from beacon-APIs #630). Produced only by direct (block-production)
    /// verification, never by gossip, which has no requesting entry.
    UnexpectedBuilder { builder_index: u64 },
    /// The builder's version is not `PAYLOAD_BUILDER_VERSION`.
    InvalidBuilderVersion { builder_index: u64, version: u8 },
    /// The bid value is lower than the currently cached bid.
    BidValueBelowCached {
        cached_value: u64,
        incoming_value: u64,
    },
    /// The bids slot is not the current slot or the next slot.
    InvalidBidSlot { bid_slot: Slot },
    /// The bid's slot is not greater than the slot of its parent block.
    BidNotDescendantOfParent { bid_slot: Slot, parent_slot: Slot },
    /// The slot clock cannot be read.
    UnableToReadSlot,
    /// No proposer preferences for the current slot.
    NoProposerPreferences { slot: Slot },
    /// The builder doesn't have enough deposited funds to cover the bid.
    BuilderCantCoverBid {
        builder_index: u64,
        builder_bid: u64,
    },
    /// The parent's payload contains an exit request for this builder.
    BuilderExitPending { builder_index: u64 },
    /// The bids fee recipient doesn't match the proposer preferences fee recipient.
    InvalidFeeRecipient,
    /// The bid's gas limit is not compatible with the proposer's target gas limit.
    InvalidGasLimit,
    /// The bids execution payment is non-zero
    ExecutionPaymentNonZero { execution_payment: u64 },
    /// The bids block hash equals its parent block hash
    BlockHashEqualsParentBlockHash {
        slot: Slot,
        block_hash: ExecutionBlockHash,
    },
    /// The number of blob KZG commitments exceeds the maximum allowed.
    InvalidBlobKzgCommitments {
        max_blobs_per_block: usize,
        blob_kzg_commitments_len: usize,
    },
    /// The bids prev randao value is invalid
    InvalidPrevRandao { slot: Slot },
    /// The bid's `inclusion_list_bits` do not cover every timely inclusion list
    /// the node holds for `slot - 1`
    InclusionListBitsNotInclusive { slot: Slot },
    /// Some Beacon State error
    BeaconStateError(BeaconStateError),
    /// The bid's variant does not match the fork at its slot.
    InconsistentFork(InconsistentFork),
    /// Internal error
    InternalError(String),
}

impl std::fmt::Display for PayloadBidError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{:?}", self)
    }
}

impl From<BeaconStateError> for PayloadBidError {
    fn from(e: BeaconStateError) -> Self {
        PayloadBidError::BeaconStateError(e)
    }
}
