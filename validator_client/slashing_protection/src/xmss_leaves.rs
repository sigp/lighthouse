//! Allocates XMSS leaves, with the counter in the slashing protection DB.

use crate::{NotSafe, SlashingDatabase};
use parking_lot::Mutex;
use std::collections::HashMap;
use std::num::NonZeroU64;
use std::sync::Arc;
use xmss::XmssPublicKey;
use xmss_leaf_counter::{Batch, KeyLeaves, LeafIndex, empty_batch, load_batch, next_leaf};

/// The batch of each XMSS key, in memory. Clones of a `SlashingDatabase` share it.
///
/// One lock covers every key. A call that changes a counter holds it while the DB commits, so no
/// sign can get a leaf from a batch that isn't on disk. Take this lock before the connection.
#[derive(Debug, Clone, Default)]
pub(crate) struct XmssBatches(Arc<Mutex<HashMap<XmssPublicKey, Batch>>>);

impl SlashingDatabase {
    /// Allocates the next leaf of `key`, or `None` if the key is out of leaves. Reserves a new
    /// batch of `batch_size` leaves when the current one runs out.
    ///
    /// Never call this inside a transaction: the pool has one connection, so it deadlocks.
    pub fn next_xmss_leaf(
        &self,
        key: &XmssPublicKey,
        leaves: KeyLeaves,
        batch_size: NonZeroU64,
    ) -> Result<Option<LeafIndex>, NotSafe> {
        let mut batches = self.xmss_batches.0.lock();
        if let Some(leaf) = batches.get_mut(key).and_then(next_leaf) {
            return Ok(Some(leaf));
        }

        let (counter, reservation) = self.with_transaction(|txn| {
            self.reserve_xmss_leaves_in_txn(txn, key, batch_size.get(), leaves)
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

    /// Registers `key` with its counter at `floor`, and returns the counter. A new key starts at
    /// 1, because leaf 0 signs the registration. An imported key starts past any used leaves.
    /// If `key` is already registered, this only raises its counter and drops its batch.
    pub fn register_xmss_key(&self, key: &XmssPublicKey, floor: u64) -> Result<u64, NotSafe> {
        let mut batches = self.xmss_batches.0.lock();
        let counter =
            self.with_transaction(|txn| self.register_xmss_key_in_txn(txn, key, floor))?;
        batches.remove(key);
        Ok(counter)
    }

    /// Moves the counter of `key` up to `floor` on restore or import, drops its batch, and
    /// returns the counter. `floor` must be past any used leaves.
    pub fn raise_xmss_leaf_counter(&self, key: &XmssPublicKey, floor: u64) -> Result<u64, NotSafe> {
        let mut batches = self.xmss_batches.0.lock();
        let counter =
            self.with_transaction(|txn| self.raise_xmss_leaf_counter_in_txn(txn, key, floor))?;
        batches.remove(key);
        Ok(counter)
    }
}
