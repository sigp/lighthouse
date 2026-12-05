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

use state_processing::pq;
use state_processing::signature_sets::{
    execution_payload_bid_signature_set, get_bls_builder_pubkey_from_state,
};
use types::{
    BeaconState, BeaconStateError, ChainSpec, Domain, EthSpec, ExecutionBlockHash, Hash256,
    InconsistentFork, SignedExecutionPayloadBid, SignedRoot, Slot,
    consts::gloas::BUILDER_INDEX_SELF_BUILD,
};

pub mod direct_verified_bid;
pub mod gossip_verified_bid;
pub mod payload_bid_cache;

#[cfg(test)]
mod tests;

/// Verify the builder's signature of a bid, under the domain of the bid's epoch.
///
/// A PQ bid is signed with leanXMSS at one of the leaves reserved for bids.
/// Bids of other forks are verified as a BLS signature set.
pub(crate) fn verify_bid_signature<E: EthSpec>(
    state: &BeaconState<E>,
    signed_bid: &SignedExecutionPayloadBid<E>,
    spec: &ChainSpec,
) -> Result<(), PayloadBidError> {
    // Before PQ, the bid carries a BLS signature.
    let SignedExecutionPayloadBid::Pq(pq_bid) = signed_bid else {
        return execution_payload_bid_signature_set(
            state,
            |i| get_bls_builder_pubkey_from_state(state, i),
            signed_bid.to_ref(),
            spec,
        )
        .map_err(|_| PayloadBidError::BadSignature)?
        .ok_or(PayloadBidError::BadSignature)?
        .verify()
        .then_some(())
        .ok_or(PayloadBidError::BadSignature);
    };
    let bid = signed_bid.message();
    // A self-build has no builder key to verify against, so it is rejected as the BLS path does.
    if bid.builder_index() == BUILDER_INDEX_SELF_BUILD {
        return Err(PayloadBidError::BadSignature);
    }
    // An unknown builder index cannot carry a valid signature.
    let builder = state
        .get_builder(bid.builder_index())
        .map_err(|_| PayloadBidError::BadSignature)?;
    // The domain follows the fork of the bid's slot, not of the head state.
    let bid_epoch = bid.slot().epoch(E::slots_per_epoch());
    let domain = spec.get_domain(
        bid_epoch,
        Domain::BeaconBuilder,
        &spec.fork_at_epoch(bid_epoch),
        state.genesis_validators_root(),
    );
    // The leaf travels inside the signature.
    let leaf = u64::from(pq_bid.signature.leaf_index());
    // Invariant: a bid signed at a leaf outside the bid range would reuse a leaf kept for
    // attestations or blocks, which exposes the one-time key.
    (pq::is_builder_bid_leaf_index(leaf)
        && pq::verify_signature(
            &builder.pubkey,
            leaf,
            bid.signing_root(domain),
            &pq_bid.signature,
        ))
    .then_some(())
    .ok_or(PayloadBidError::BadSignature)
}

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
    /// A bid for this builder at this slot has already been seen.
    BuilderAlreadySeen { builder_index: u64, slot: Slot },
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
