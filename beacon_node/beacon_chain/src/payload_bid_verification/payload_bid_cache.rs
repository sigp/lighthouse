use crate::payload_bid_verification::gossip_verified_bid::GossipVerifiedPayloadBid;
use educe::Educe;
use parking_lot::RwLock;
use std::{
    collections::hash_map,
    collections::{BTreeMap, HashMap},
    sync::Arc,
};
use types::{
    BuilderIndex, EthSpec, ExecutionBlockHash, ExecutionPayloadBid, Hash256,
    SignedExecutionPayloadBid, Slot,
};

/// The parent a bid builds on: which beacon block, and which payload state of it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct BidParent {
    pub parent_block_hash: ExecutionBlockHash,
    pub parent_block_root: Hash256,
}

impl BidParent {
    pub fn from_bid<E: EthSpec>(bid: &ExecutionPayloadBid<E>) -> Self {
        Self {
            parent_block_hash: bid.parent_block_hash,
            parent_block_root: bid.parent_block_root,
        }
    }
}

/// The highest-value bid seen per `(slot, BidParent)`.
///
/// Keyed first by `Slot` (in a `BTreeMap` so that stale slots can be pruned cheaply via
/// `split_off`), then by the [`BidParent`] the bid builds on.
type HighestBidMap<E> = BTreeMap<Slot, HashMap<BidParent, GossipVerifiedPayloadBid<E>>>;

/// The mutable state guarded by the cache's lock.
#[derive(Educe)]
#[educe(Default(bound = "E: EthSpec"))]
pub struct GossipBidCacheInner<E: EthSpec> {
    /// The current best bid for each `(slot, BidParent)`.
    highest_bid: HighestBidMap<E>,
    /// Izar bids only participate in gossip. Keep values, never propose an external bid.
    izar_values: BTreeMap<Slot, HashMap<BidParent, u64>>,
    /// The number of gossip-verified bids accepted for each `(BidParent, BuilderIndex)`, per slot.
    ///
    /// Used to enforce the builder bid limit for each parent and slot.
    builder_bid_counts: BTreeMap<Slot, HashMap<(BidParent, BuilderIndex), u64>>,
}

/// A cache of gossip-verified payload bids.
///
/// Tracks, per slot, the highest-value bid observed for each parent a bid may build on and the
/// number of bids from each `(parent, builder)` pair, so that lower-value gossip bids and bids
/// past the builder bid limit can be rejected. Stale entries are removed via [`prune`](Self::prune) as the chain
/// advances.
#[derive(Educe)]
#[educe(Default(bound = "E: EthSpec"))]
pub struct GossipVerifiedPayloadBidCache<E: EthSpec> {
    inner: RwLock<GossipBidCacheInner<E>>,
}

impl<E: EthSpec> GossipVerifiedPayloadBidCache<E> {
    /// Create a new, empty cache.
    pub fn new() -> Self {
        Self {
            inner: RwLock::new(GossipBidCacheInner::default()),
        }
    }

    pub(super) fn izar_value(&self, slot: Slot, parent: BidParent) -> Option<u64> {
        self.inner
            .read()
            .izar_values
            .get(&slot)?
            .get(&parent)
            .copied()
    }

    /// Recheck the per-builder and highest-bid limits atomically after signature verification.
    pub(super) fn observe_izar(
        &self,
        bid: &ExecutionPayloadBid<E>,
        limit: u64,
    ) -> Result<(), super::PayloadBidError> {
        let slot = bid.slot;
        let parent = BidParent::from_bid(bid);
        let builder_index = bid.builder_index;
        let mut inner = self.inner.write();
        if let Some(&cached_value) = inner
            .izar_values
            .get(&slot)
            .and_then(|values| values.get(&parent))
            && cached_value >= bid.value
        {
            return Err(super::PayloadBidError::BidValueBelowCached {
                cached_value,
                incoming_value: bid.value,
            });
        }
        let count = inner
            .builder_bid_counts
            .entry(slot)
            .or_default()
            .entry((parent, builder_index))
            .or_default();
        if *count >= limit {
            return Err(super::PayloadBidError::BuilderBidLimitReached {
                builder_index,
                slot,
                limit,
            });
        }
        *count = count.saturating_add(1);
        inner
            .izar_values
            .entry(slot)
            .or_default()
            .insert(parent, bid.value);
        Ok(())
    }

    /// Get the highest-value cached bid for `(slot, bid_parent)`, if one exists.
    pub fn get_highest_bid(
        &self,
        slot: Slot,
        bid_parent: BidParent,
    ) -> Option<Arc<SignedExecutionPayloadBid<E>>> {
        self.inner
            .read()
            .highest_bid
            .get(&slot)
            .and_then(|map| map.get(&bid_parent).map(|b| b.signed_bid.clone()))
    }

    /// Record a gossip-verified `bid` in the cache.
    ///
    /// This always counts the bid for its `(parent, builder)` pair and slot (see
    /// [`builder_bid_count`](Self::builder_bid_count)). Additionally, if the
    /// bid has a strictly higher value than the currently cached bid for its `(slot, BidParent)`
    /// (or no bid is cached yet), it replaces the cached bid.
    ///
    /// Returns `true` if the bid became the new highest bid for its parent, or `false` if an
    /// existing cached bid had an equal or greater value and was therefore retained.
    pub fn observe_bid(&self, bid: GossipVerifiedPayloadBid<E>) -> bool {
        let slot = bid.signed_bid.message.slot;
        let key = BidParent::from_bid(&bid.signed_bid.message);
        let mut inner = self.inner.write();
        let count = inner
            .builder_bid_counts
            .entry(slot)
            .or_default()
            .entry((key, bid.signed_bid.message.builder_index))
            .or_default();
        *count = count.saturating_add(1);

        match inner.highest_bid.entry(slot).or_default().entry(key) {
            hash_map::Entry::Vacant(entry) => {
                entry.insert(bid);
                true
            }
            hash_map::Entry::Occupied(mut entry) => {
                if entry.get().signed_bid.message.value >= bid.signed_bid.message.value {
                    return false;
                }
                entry.insert(bid);
                true
            }
        }
    }

    /// Returns the number of gossip-verified bids from `builder_index` for `(slot, bid_parent)`.
    pub fn builder_bid_count(
        &self,
        slot: &Slot,
        bid_parent: BidParent,
        builder_index: BuilderIndex,
    ) -> u64 {
        self.inner
            .read()
            .builder_bid_counts
            .get(slot)
            .and_then(|bid_counts| bid_counts.get(&(bid_parent, builder_index)))
            .copied()
            .unwrap_or(0)
    }

    /// Removes all cached bids and bid counts for slots older than `current_slot`.
    ///
    /// Entries for `current_slot` and later are retained.
    pub fn prune(&self, current_slot: Slot) {
        let mut inner = self.inner.write();
        inner.highest_bid = inner.highest_bid.split_off(&current_slot);
        inner.izar_values = inner.izar_values.split_off(&current_slot);
        inner.builder_bid_counts = inner.builder_bid_counts.split_off(&current_slot);
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use bls::Signature;
    use types::{
        ExecutionBlockHash, ExecutionPayloadBid, Hash256, SignedExecutionPayloadBid, Slot, Spec,
    };

    use super::{BidParent, GossipVerifiedPayloadBidCache};
    use crate::payload_bid_verification::gossip_verified_bid::GossipVerifiedPayloadBid;

    type E = Spec;

    #[test]
    fn izar_rechecks_limits_and_keeps_gossip_out_of_local_production() {
        let cache = GossipVerifiedPayloadBidCache::<E>::new();
        let mut bid = ExecutionPayloadBid::<E> {
            value: 1,
            slot: Slot::new(2),
            ..Default::default()
        };
        let key = BidParent::from_bid(&bid);
        cache.observe_izar(&bid, 1).unwrap();
        assert!(cache.observe_izar(&bid, 1).is_err());
        bid.value = 2;
        assert!(cache.observe_izar(&bid, 1).is_err());
        bid.builder_index = 1;
        cache.observe_izar(&bid, 1).unwrap();
        assert_eq!(cache.izar_value(bid.slot, key), Some(2));
        assert!(cache.get_highest_bid(bid.slot, key).is_none());
        cache.prune(bid.slot + 1);
        assert!(cache.izar_value(bid.slot, key).is_none());
        assert_eq!(cache.builder_bid_count(&bid.slot, key, 1), 0);
    }

    fn make_gossip_verified(
        slot: Slot,
        builder_index: u64,
        parent_block_hash: ExecutionBlockHash,
        parent_block_root: Hash256,
        value: u64,
    ) -> GossipVerifiedPayloadBid<E> {
        GossipVerifiedPayloadBid {
            signed_bid: Arc::new(SignedExecutionPayloadBid {
                message: ExecutionPayloadBid {
                    slot,
                    builder_index,
                    parent_block_hash,
                    parent_block_root,
                    value,
                    ..ExecutionPayloadBid::default()
                },
                signature: Signature::empty(),
            }),
        }
    }

    #[test]
    fn builder_bid_count_for_parent() {
        let cache = GossipVerifiedPayloadBidCache::<E>::default();
        let slot = Slot::new(1);
        let parent_a = BidParent {
            parent_block_hash: ExecutionBlockHash::zero(),
            parent_block_root: Hash256::ZERO,
        };
        let parent_b = BidParent {
            parent_block_hash: ExecutionBlockHash::from_root(Hash256::repeat_byte(0x01)),
            parent_block_root: Hash256::repeat_byte(0x02),
        };

        let verified = make_gossip_verified(
            slot,
            0,
            parent_a.parent_block_hash,
            parent_a.parent_block_root,
            100,
        );
        cache.observe_bid(verified);

        // Seen only for the exact (slot, parent tuple, builder) combination.
        assert_eq!(cache.builder_bid_count(&slot, parent_a, 0), 1);
        assert_eq!(cache.builder_bid_count(&slot, parent_b, 0), 0);
        assert_eq!(cache.builder_bid_count(&slot, parent_a, 1), 0);
        assert_eq!(cache.builder_bid_count(&Slot::new(2), parent_a, 0), 0);

        // Each observed bid adds to the count for its (slot, parent tuple, builder).
        assert_eq!(cache.builder_bid_count(&slot, parent_a, 0), 1);
        cache.observe_bid(make_gossip_verified(
            slot,
            0,
            parent_a.parent_block_hash,
            parent_a.parent_block_root,
            200,
        ));
        assert_eq!(cache.builder_bid_count(&slot, parent_a, 0), 2);
        assert_eq!(cache.builder_bid_count(&slot, parent_b, 0), 0);
    }

    #[test]
    fn highest_bid_for_parent() {
        let cache = GossipVerifiedPayloadBidCache::<E>::default();
        let slot = Slot::new(1);
        let hash_a = ExecutionBlockHash::zero();
        let root_a = Hash256::ZERO;
        let hash_b = ExecutionBlockHash::from_root(Hash256::repeat_byte(0x01));
        let root_b = Hash256::repeat_byte(0x02);
        let parent_a = BidParent {
            parent_block_hash: hash_a,
            parent_block_root: root_a,
        };
        let parent_b = BidParent {
            parent_block_hash: hash_b,
            parent_block_root: root_b,
        };

        assert!(cache.observe_bid(make_gossip_verified(slot, 0, hash_a, root_a, 100)));
        assert!(cache.observe_bid(make_gossip_verified(slot, 1, hash_b, root_b, 50)));

        // Each parent tuple keeps its own highest bid.
        assert_eq!(
            cache.get_highest_bid(slot, parent_a).unwrap().message.value,
            100
        );
        assert_eq!(
            cache.get_highest_bid(slot, parent_b).unwrap().message.value,
            50
        );

        // A lower bid does not replace the cached bid for its tuple, and does
        // not touch the other tuple.
        assert!(!cache.observe_bid(make_gossip_verified(slot, 2, hash_a, root_a, 60)));
        assert_eq!(
            cache.get_highest_bid(slot, parent_a).unwrap().message.value,
            100
        );
        assert_eq!(
            cache.get_highest_bid(slot, parent_b).unwrap().message.value,
            50
        );

        // A higher bid replaces the cached bid for its tuple.
        assert!(cache.observe_bid(make_gossip_verified(slot, 3, hash_b, root_b, 70)));
        let highest_b = cache.get_highest_bid(slot, parent_b).unwrap();
        assert_eq!(highest_b.message.value, 70);
        assert_eq!(highest_b.message.builder_index, 3);
    }

    #[test]
    fn prune_removes_old_retains_current() {
        let cache = GossipVerifiedPayloadBidCache::<E>::default();
        let hash = ExecutionBlockHash::zero();
        let root = Hash256::ZERO;
        let bid_parent = BidParent {
            parent_block_hash: hash,
            parent_block_root: root,
        };

        for slot in [1, 2, 3, 7, 8, 9, 10] {
            let verified = make_gossip_verified(Slot::new(slot), slot, hash, root, slot * 100);
            cache.observe_bid(verified);
        }

        cache.prune(Slot::new(8));

        // Slots 1-7 pruned from both maps.
        for slot in [1, 2, 3, 7] {
            assert!(cache.get_highest_bid(Slot::new(slot), bid_parent).is_none());
            assert_eq!(
                cache.builder_bid_count(&Slot::new(slot), bid_parent, slot),
                0
            );
        }
        // Slots 8-10 retained in both maps.
        for slot in [8, 9, 10] {
            assert!(cache.get_highest_bid(Slot::new(slot), bid_parent).is_some());
            assert_eq!(
                cache.builder_bid_count(&Slot::new(slot), bid_parent, slot),
                1
            );
        }
    }
}
