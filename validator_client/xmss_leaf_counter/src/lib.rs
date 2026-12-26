//! Allocates XMSS leaves.
//!
//! Each XMSS leaf is a one-time key. If a leaf signs two different messages, anyone can
//! forge signatures with it.
//!
//! The counter tracks the next unreserved leaf and is stored on disk. We reserve leaves in
//! batches: write the new counter to disk first, then allocate the batch's leaves from
//! memory. A crash loses the rest of the batch, but those leaves are never reused.
//!
//! When the batch runs out, call [`reserve_batch`], write the new counter to disk, then call
//! [`load_batch`]. On restore or import, call [`raise_counter`] to move the
//! counter past any used leaves.
//!
//! Written in a subset of Rust that Aeneas supports.

#![forbid(unsafe_code)]

pub type LeafIndex = u32;

/// Number of leaves in a full key.
const LEAVES: u64 = 1 << 32;

/// Leaves `first..limit` this key can use.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Window {
    pub first: u64,
    pub limit: u64,
}

/// Reserved leaves `next..end` that haven't been allocated yet.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Batch {
    next: u64,
    end: u64,
}

/// The new counter from [`reserve_batch`].
#[derive(Debug, PartialEq, Eq)]
pub struct Reservation(u64);

impl Reservation {
    pub fn counter(&self) -> u64 {
        self.0
    }
}

fn max(a: u64, b: u64) -> u64 {
    if a < b { b } else { a }
}

fn min(a: u64, b: u64) -> u64 {
    if a < b { a } else { b }
}

/// An empty batch, used on startup.
pub fn empty_batch(counter: u64) -> Batch {
    Batch {
        next: counter,
        end: counter,
    }
}

/// Reserves the next `size` leaves and returns the new counter, or `None` if the key is out
/// of leaves. Stops at `window.limit` or 2^32.
pub fn reserve_batch(counter: u64, size: u64, window: &Window) -> Option<Reservation> {
    let limit = min(window.limit, LEAVES);
    let from = max(counter, window.first);
    if from >= limit {
        return None;
    }
    let room = limit - from;
    if size <= room {
        Some(Reservation(from + size))
    } else {
        Some(Reservation(limit))
    }
}

/// Loads the batch from [`reserve_batch`]. Only call this after `reservation` is written to disk.
// TODO: enforce the disk write before load_batch in the type system (e.g. a `Committed` type).
pub fn load_batch(batch: &Batch, counter: u64, reservation: Reservation, window: &Window) -> Batch {
    let next = max(max(batch.next, counter), window.first);
    let end = max(reservation.0, next);
    Batch { next, end }
}

/// Allocates the next leaf, or `None` if the batch is empty.
pub fn next_leaf(batch: &mut Batch) -> Option<LeafIndex> {
    if batch.next < batch.end && batch.next <= LeafIndex::MAX as u64 {
        let leaf = batch.next as LeafIndex;
        batch.next += 1;
        return Some(leaf);
    }
    None
}

/// Moves the counter up to `floor` on restore or import. `floor` must be past any used leaves.
pub fn raise_counter(counter: u64, floor: u64) -> u64 {
    max(counter, floor)
}

#[cfg(test)]
mod tests;
