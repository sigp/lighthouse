//! Allocates XMSS leaves.
//!
//! Each XMSS leaf is a one-time key. If a leaf signs two different messages, anyone can
//! forge signatures with it.
//!
//! The counter is the next unused leaf and is stored on disk. To sign, call [`reserve_leaf`]
//! and write the new counter in the same transaction as the slashing protection record. Only
//! sign after the transaction commits. A refused sign rolls back and uses no leaf. A crash or
//! failed sign after the commit wastes the leaf, but never reuses it.
//!
//! On restore or import, call [`raise_counter`] to move the counter past any used leaves.
//!
//! Written in a subset of Rust that Aeneas supports.

#![forbid(unsafe_code)]

use std::cmp::{max, min};

pub type LeafIndex = u32;

/// Number of leaves in a full key.
const LEAVES: u64 = 1 << 32;

/// Number of leaves in this key.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KeyLeaves(pub u64);

/// A leaf to sign with, and the new counter, from [`reserve_leaf`].
#[derive(Debug, PartialEq, Eq)]
pub struct Reservation {
    leaf: LeafIndex,
    counter: u64,
}

impl Reservation {
    pub fn leaf(&self) -> LeafIndex {
        self.leaf
    }

    pub fn counter(&self) -> u64 {
        self.counter
    }
}

/// Reserves the leaf at `counter`, or returns `None` if the key is out of leaves. Stops at the
/// key's last leaf or 2^32.
pub fn reserve_leaf(counter: u64, leaves: KeyLeaves) -> Option<Reservation> {
    let limit = min(leaves.0, LEAVES);
    if counter >= limit {
        return None;
    }
    Some(Reservation {
        leaf: counter as LeafIndex,
        counter: counter + 1,
    })
}

/// Moves the counter up to `floor` on restore or import. `floor` must be past any used leaves.
pub fn raise_counter(counter: u64, floor: u64) -> u64 {
    max(counter, floor)
}

#[cfg(test)]
mod tests;
