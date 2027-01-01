//! Allocates XMSS leaves.
//!
//! Each XMSS leaf is a one-time key. If a leaf signs two different messages, anyone can
//! forge signatures with it.
//!
//! Each key has a [`KeyState`] on disk: the counter, which is the next unused leaf, and whether
//! this machine may sign with the key. These functions compute the new state. The slashing
//! protection DB reads the state, calls one of them and writes the result in one transaction.
//!
//! - To sign, call [`reserve_leaf`] in the same transaction as the slashing protection record.
//!   Only sign after the transaction commits. A refused sign uses no leaf. A crash or failed
//!   sign after the commit wastes the leaf, but never reuses it.
//! - To move a key to another machine, call [`disable_key`] here and pass its counter to
//!   [`register_key`] there.
//! - On restore, call [`raise_counter`] to move the counter past any used leaves.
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

/// What the slashing protection DB stores for a key.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KeyState {
    /// The next unused leaf.
    pub counter: u64,
    /// Whether this machine may sign with the key.
    pub enabled: bool,
}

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

/// Why [`reserve_leaf`] gave no leaf.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReserveError {
    /// The key is disabled on this machine.
    Disabled,
    /// The counter is at or past the key's leaf count, or 2^32.
    OutOfLeaves,
}

/// Why [`register_key`] refused a floor.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FloorTooLow {
    /// The counter of the disabled key on this machine.
    pub counter: u64,
}

/// Reserves the leaf at the key's counter. Fails if the key is disabled or out of leaves.
pub fn reserve_leaf(key: KeyState, leaves: KeyLeaves) -> Result<Reservation, ReserveError> {
    if !key.enabled {
        return Err(ReserveError::Disabled);
    }
    let limit = min(leaves.0, LEAVES);
    if key.counter >= limit {
        return Err(ReserveError::OutOfLeaves);
    }
    Ok(Reservation {
        leaf: key.counter as LeafIndex,
        counter: key.counter + 1,
    })
}

/// Enables the key on import, with its counter at least `floor`. `key` is the state on this
/// machine, or `None` if this machine has never had the key.
///
/// `floor` must be past every leaf the key used, including the one that signed its
/// registration. When the key moves, use the counter from [`disable_key`] on the machine it
/// comes from. A disabled key refuses a floor at or below its own counter: that floor can be
/// this machine's own export, and the key may have signed elsewhere since.
pub fn register_key(key: Option<KeyState>, floor: u64) -> Result<KeyState, FloorTooLow> {
    match key {
        None => Ok(KeyState {
            counter: floor,
            enabled: true,
        }),
        Some(key) => {
            if !key.enabled && floor <= key.counter {
                return Err(FloorTooLow {
                    counter: key.counter,
                });
            }
            Ok(KeyState {
                counter: max(key.counter, floor),
                enabled: true,
            })
        }
    }
}

/// Disables the key before it moves. Its counter is the floor for [`register_key`] on the next
/// machine.
///
/// Skips a leaf. A key that goes to another machine and comes back without signing then has a
/// floor above this machine's counter. At `u64::MAX` the counter stays: the key is out of leaves
/// long before that.
pub fn disable_key(key: KeyState) -> KeyState {
    if !key.enabled {
        return key;
    }
    let counter = if key.counter < u64::MAX {
        key.counter + 1
    } else {
        key.counter
    };
    KeyState {
        counter,
        enabled: false,
    }
}

/// Moves the counter up to `floor` on restore. `floor` must be past any used leaves. Keeps
/// whether the key is enabled.
pub fn raise_counter(key: KeyState, floor: u64) -> KeyState {
    KeyState {
        counter: max(key.counter, floor),
        enabled: key.enabled,
    }
}

#[cfg(test)]
mod tests;
