//! Allocates XMSS leaves, with the counter in the slashing protection DB.

use crate::{NotSafe, SlashingDatabase};
use parking_lot::Mutex;
use std::collections::HashMap;
use std::num::NonZeroU64;
use xmss::XmssPublicKey;
use xmss_leaf_counter::{Batch, KeyLeaves, LeafIndex, empty_batch, load_batch, next_leaf};

/// The batch of each XMSS key, in memory.
///
/// One lock covers every key. A sign that needs a new batch holds it while the DB commits the
/// new counter, so no other sign can get a leaf from a batch that isn't on disk.
///
/// Use one `XmssLeaves` per DB. Two of them hand out the same leaves after a restore or import.
/// Never call it inside a DB transaction: the pool has one connection, so it deadlocks.
pub struct XmssLeaves {
    batches: Mutex<HashMap<XmssPublicKey, Batch>>,
    batch_size: NonZeroU64,
}

impl XmssLeaves {
    pub fn new(batch_size: NonZeroU64) -> Self {
        Self {
            batches: Mutex::new(HashMap::new()),
            batch_size,
        }
    }

    /// Allocates the next leaf of `key`, or `None` if the key is out of leaves. Reserves a new
    /// batch when the current one runs out.
    pub fn next_leaf(
        &self,
        db: &SlashingDatabase,
        key: &XmssPublicKey,
        leaves: KeyLeaves,
    ) -> Result<Option<LeafIndex>, NotSafe> {
        let mut batches = self.batches.lock();
        if let Some(leaf) = batches.get_mut(key).and_then(next_leaf) {
            return Ok(Some(leaf));
        }

        let (counter, reservation) = db.with_transaction(|txn| {
            db.reserve_xmss_leaves_in_txn(txn, key, self.batch_size.get(), leaves)
        })?;
        let Some(reservation) = reservation else {
            return Ok(None);
        };
        // The new counter is on disk, so the batch is safe to load.
        let batch = batches.entry(*key).or_insert_with(|| empty_batch(counter));
        *batch = load_batch(batch, counter, reservation);
        // The batch is only empty if the DB is behind memory, e.g. it was swapped while running.
        next_leaf(batch).map(Some).ok_or(NotSafe::ConsistencyError)
    }

    /// Moves the counter of `key` up to `floor` on restore or import, and drops its batch.
    /// `floor` must be past any used leaves.
    pub fn raise_counter(
        &self,
        db: &SlashingDatabase,
        key: &XmssPublicKey,
        floor: u64,
    ) -> Result<(), NotSafe> {
        let mut batches = self.batches.lock();
        let counter =
            db.with_transaction(|txn| db.raise_xmss_leaf_counter_in_txn(txn, key, floor))?;
        batches.insert(*key, empty_batch(counter));
        Ok(())
    }
}
