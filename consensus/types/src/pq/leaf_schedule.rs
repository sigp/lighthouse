//! The leaves at which a validator's XMSS key signs the messages that the beacon chain verifies.
//!
//! An XMSS key must never sign two different messages at one leaf. The beacon chain accepts a
//! signature at any leaf from `XMSS_RESERVED_LEAVES` on, so which leaf a message is signed at is
//! the signer's choice. This schedule derives the leaf from the epoch or the slot of the message,
//! so that every message a validator signs has a leaf of its own and the signer keeps no counter:
//!
//! | Leaves                                              | Message                              |
//! | --------------------------------------------------- | ------------------------------------ |
//! | `[0, XMSS_RESERVED_LEAVES)`                         | reserved, see `XMSS_RESERVED_LEAVES` |
//! | `XMSS_RESERVED_LEAVES + epoch`                      | the attestation with target `epoch`  |
//! | `XMSS_SLOT_LEAVES_START + 8 * slot + offset`        | an `XmssSlotLeaf` message of `slot`  |
//!
//! The schedule is not a consensus rule. The signer still records every leaf before it releases
//! a signature: a second, different message for the same duty takes the same leaf.

use xmss::LeafIndex;

use crate::core::{Epoch, Slot, consts::pq::XMSS_RESERVED_LEAVES};

/// The number of leaves for attestations, one for each target epoch.
pub const XMSS_ATTESTATION_LEAVES: u64 = 1 << 29;

/// The number of leaves for the messages of one slot.
pub const XMSS_LEAVES_PER_SLOT: u64 = 8;

/// The first leaf of slot 0. The leaves of the slots follow those of the attestations.
pub const XMSS_SLOT_LEAVES_START: u64 = XMSS_RESERVED_LEAVES + XMSS_ATTESTATION_LEAVES;

/// A message that a validator signs at most once in a slot, at a leaf of that slot. The
/// discriminant is the position of the leaf among the `XMSS_LEAVES_PER_SLOT` leaves of the
/// slot. Offset 1 and the offsets from 5 on are not used.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum XmssSlotLeaf {
    /// The beacon block that the validator proposes in the slot.
    BlockProposal = 0,
    /// The validator's payload timeliness vote for the slot.
    PayloadAttestation = 2,
    /// The validator's proposer preferences for its proposal in the slot.
    ProposerPreferences = 3,
    /// The envelope of the payload that the validator built for its own block of the slot.
    PayloadEnvelope = 4,
}

impl XmssSlotLeaf {
    /// The position of the leaf among the leaves of its slot.
    pub const fn offset(self) -> u64 {
        self as u64
    }
}

/// A message whose epoch or slot is beyond the leaves of an XMSS key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum XmssLeafIndexError {
    /// The epoch is not below `XMSS_ATTESTATION_LEAVES`, so it has no attestation leaf.
    EpochOutOfRange(Epoch),
    /// The leaves of the slot are beyond the last leaf of a key.
    SlotOutOfRange(Slot),
}

/// The leaf at which a validator signs its attestation with target `epoch`.
pub fn xmss_attestation_leaf_index(epoch: Epoch) -> Result<LeafIndex, XmssLeafIndexError> {
    let error = XmssLeafIndexError::EpochOutOfRange(epoch);
    if epoch.as_u64() >= XMSS_ATTESTATION_LEAVES {
        return Err(error);
    }
    let leaf_index = XMSS_RESERVED_LEAVES
        .checked_add(epoch.as_u64())
        .ok_or(error)?;
    LeafIndex::try_from(leaf_index).map_err(|_| error)
}

/// The leaf at which a validator signs its `leaf` message of `slot`.
pub fn xmss_slot_leaf_index(
    slot: Slot,
    leaf: XmssSlotLeaf,
) -> Result<LeafIndex, XmssLeafIndexError> {
    let error = XmssLeafIndexError::SlotOutOfRange(slot);
    let leaf_index = slot
        .as_u64()
        .checked_mul(XMSS_LEAVES_PER_SLOT)
        .and_then(|slot_leaves| slot_leaves.checked_add(XMSS_SLOT_LEAVES_START))
        .and_then(|first_leaf| first_leaf.checked_add(leaf.offset()))
        .ok_or(error)?;
    LeafIndex::try_from(leaf_index).map_err(|_| error)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    const SLOT_LEAVES: [XmssSlotLeaf; 4] = [
        XmssSlotLeaf::BlockProposal,
        XmssSlotLeaf::PayloadAttestation,
        XmssSlotLeaf::ProposerPreferences,
        XmssSlotLeaf::PayloadEnvelope,
    ];

    /// The last slot whose leaves a key has.
    const LAST_SLOT: u64 =
        (LeafIndex::MAX as u64 + 1 - XMSS_SLOT_LEAVES_START) / XMSS_LEAVES_PER_SLOT - 1;

    #[test]
    fn schedule_values() {
        assert_eq!(xmss_attestation_leaf_index(Epoch::new(0)), Ok(32_768));
        assert_eq!(xmss_attestation_leaf_index(Epoch::new(7)), Ok(32_775));
        assert_eq!(XMSS_SLOT_LEAVES_START, 536_903_680);
        assert_eq!(
            xmss_slot_leaf_index(Slot::new(0), XmssSlotLeaf::BlockProposal),
            Ok(536_903_680)
        );
        assert_eq!(
            xmss_slot_leaf_index(Slot::new(0), XmssSlotLeaf::PayloadAttestation),
            Ok(536_903_682)
        );
        assert_eq!(
            xmss_slot_leaf_index(Slot::new(0), XmssSlotLeaf::ProposerPreferences),
            Ok(536_903_683)
        );
        assert_eq!(
            xmss_slot_leaf_index(Slot::new(0), XmssSlotLeaf::PayloadEnvelope),
            Ok(536_903_684)
        );
        assert_eq!(
            xmss_slot_leaf_index(Slot::new(5), XmssSlotLeaf::BlockProposal),
            Ok(536_903_720)
        );
    }

    #[test]
    fn slot_offsets_are_distinct_and_within_a_slot() {
        let offsets: HashSet<u64> = SLOT_LEAVES.iter().map(|leaf| leaf.offset()).collect();
        assert_eq!(offsets.len(), SLOT_LEAVES.len());
        assert!(offsets.iter().all(|offset| *offset < XMSS_LEAVES_PER_SLOT));
        assert!(!offsets.contains(&1));
    }

    #[test]
    fn no_leaf_is_reserved_or_shared() {
        let mut leaves = HashSet::new();
        for epoch in [0, 1, 2, XMSS_ATTESTATION_LEAVES - 1] {
            let leaf = xmss_attestation_leaf_index(Epoch::new(epoch)).unwrap();
            assert!(u64::from(leaf) >= XMSS_RESERVED_LEAVES);
            assert!(u64::from(leaf) < XMSS_SLOT_LEAVES_START);
            assert!(leaves.insert(leaf));
        }
        for slot in [0, 1, 2, LAST_SLOT - 1, LAST_SLOT] {
            for slot_leaf in SLOT_LEAVES {
                let leaf = xmss_slot_leaf_index(Slot::new(slot), slot_leaf).unwrap();
                assert!(u64::from(leaf) >= XMSS_SLOT_LEAVES_START);
                assert!(leaves.insert(leaf), "slot {slot} {slot_leaf:?}");
            }
        }
        // The last leaf of a slot is below the first leaf of the next one.
        assert!(
            xmss_slot_leaf_index(Slot::new(0), XmssSlotLeaf::PayloadEnvelope).unwrap()
                < xmss_slot_leaf_index(Slot::new(1), XmssSlotLeaf::BlockProposal).unwrap()
        );
    }

    #[test]
    fn epochs_and_slots_beyond_the_leaves_are_errors() {
        let last_epoch = Epoch::new(XMSS_ATTESTATION_LEAVES - 1);
        assert_eq!(
            xmss_attestation_leaf_index(last_epoch),
            Ok((XMSS_SLOT_LEAVES_START - 1) as LeafIndex)
        );
        for epoch in [XMSS_ATTESTATION_LEAVES, u64::MAX] {
            let epoch = Epoch::new(epoch);
            assert_eq!(
                xmss_attestation_leaf_index(epoch),
                Err(XmssLeafIndexError::EpochOutOfRange(epoch))
            );
        }

        assert_eq!(LAST_SLOT, 469_757_951);
        for slot_leaf in SLOT_LEAVES {
            assert!(xmss_slot_leaf_index(Slot::new(LAST_SLOT), slot_leaf).is_ok());
            for slot in [LAST_SLOT + 1, u64::MAX / XMSS_LEAVES_PER_SLOT, u64::MAX] {
                let slot = Slot::new(slot);
                assert_eq!(
                    xmss_slot_leaf_index(slot, slot_leaf),
                    Err(XmssLeafIndexError::SlotOutOfRange(slot))
                );
            }
        }
        // The last leaf of a key belongs to the last slot, at an offset that is not used.
        assert_eq!(
            xmss_slot_leaf_index(Slot::new(LAST_SLOT), XmssSlotLeaf::PayloadEnvelope),
            Ok(LeafIndex::MAX - 3)
        );
    }
}
