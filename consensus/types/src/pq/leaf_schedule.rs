//! The leaves at which a validator's XMSS key signs the messages that the beacon chain verifies.
//!
//! An XMSS key must never sign two different messages at one leaf. The beacon chain accepts a
//! signature at any leaf, so which leaf a message is signed at is the signer's choice. This
//! schedule derives the leaf from the epoch or the slot of the message, so that every message a
//! validator signs has a leaf of its own and the signer keeps no counter. From
//! `XMSS_SCHEDULE_LEAVES_START` on, each number `n` has `XMSS_LEAVES_PER_SLOT` leaves:
//!
//! | Leaf                                               | Message                              |
//! | -------------------------------------------------- | ------------------------------------ |
//! | `[0, XMSS_SCHEDULE_LEAVES_START)`                  | not scheduled                        |
//! | `XMSS_SCHEDULE_LEAVES_START + 8 * n + 1`           | the attestation with target epoch `n`|
//! | `XMSS_SCHEDULE_LEAVES_START + 8 * n + offset`      | an `XmssSlotLeaf` message of slot `n`|
//!
//! The attestation of an epoch takes a leaf among those of the slot with the number of the
//! epoch, at an offset that no message of a slot uses.
//!
//! A key is generated over a range of leaves and signs only inside it. The schedule has no
//! gap, so the key over [`xmss_schedule_leaves`] of `slots` signs every message of the slots,
//! and of the epochs, below `slots`.
//!
//! The leaves that are not scheduled are for the messages that system contracts verify: the
//! proof of possession of a registration at leaf 0, and the voluntary exits and
//! preregistrations after it.
//!
//! The schedule is not a consensus rule. The signer still records every leaf before it releases
//! a signature: a second, different message for the same duty takes the same leaf.

use std::ops::RangeInclusive;

use xmss::LeafIndex;

use crate::core::{Epoch, Slot};

/// The first scheduled leaf. The leaves before it are not scheduled.
pub const XMSS_SCHEDULE_LEAVES_START: u64 = 1 << 15;

/// The number of leaves for the messages of one slot, and for the attestation of the epoch
/// with the number of that slot.
pub const XMSS_LEAVES_PER_SLOT: u64 = 8;

/// The position of the leaf of an attestation among the `XMSS_LEAVES_PER_SLOT` leaves that the
/// number of its target epoch has. No `XmssSlotLeaf` has this offset.
const XMSS_ATTESTATION_LEAF_OFFSET: u64 = 1;

/// A message that a validator signs at most once in a slot, at a leaf of that slot. The
/// discriminant is the position of the leaf among the `XMSS_LEAVES_PER_SLOT` leaves of the
/// slot. Offset 1 is that of attestations, and the offsets from 5 on are not used.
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

/// A message whose epoch or slot is beyond the leaves of an XMSS key that signs at every leaf.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum XmssLeafIndexError {
    /// The leaf of the attestation of the epoch is beyond the last leaf of a key.
    EpochOutOfRange(Epoch),
    /// The leaves of the slot are beyond the last leaf of a key.
    SlotOutOfRange(Slot),
}

/// The leaf at `offset` among the leaves of `number`, a slot or an epoch.
fn scheduled_leaf_index(number: u64, offset: u64) -> Option<LeafIndex> {
    let leaf_index = number
        .checked_mul(XMSS_LEAVES_PER_SLOT)?
        .checked_add(XMSS_SCHEDULE_LEAVES_START)?
        .checked_add(offset)?;
    LeafIndex::try_from(leaf_index).ok()
}

/// The leaf at which a validator signs its attestation with target `epoch`.
pub fn xmss_attestation_leaf_index(epoch: Epoch) -> Result<LeafIndex, XmssLeafIndexError> {
    scheduled_leaf_index(epoch.as_u64(), XMSS_ATTESTATION_LEAF_OFFSET)
        .ok_or(XmssLeafIndexError::EpochOutOfRange(epoch))
}

/// The leaf at which a validator signs its `leaf` message of `slot`.
pub fn xmss_slot_leaf_index(
    slot: Slot,
    leaf: XmssSlotLeaf,
) -> Result<LeafIndex, XmssLeafIndexError> {
    scheduled_leaf_index(slot.as_u64(), leaf.offset())
        .ok_or(XmssLeafIndexError::SlotOutOfRange(slot))
}

/// The leaves of the schedule for the slots, and the epochs, below `slots`: the range of
/// leaves of a key that signs along the schedule that far.
///
/// Returns `None` if `slots` is zero or the leaves are beyond the last leaf of a key.
pub fn xmss_schedule_leaves(slots: u64) -> Option<RangeInclusive<LeafIndex>> {
    let first_leaf = scheduled_leaf_index(0, 0)?;
    let last_leaf =
        scheduled_leaf_index(slots.checked_sub(1)?, XMSS_LEAVES_PER_SLOT.checked_sub(1)?)?;
    Some(first_leaf..=last_leaf)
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

    /// The last slot, and the last epoch, whose leaves a key that signs at every leaf has.
    const LAST_SLOT: u64 =
        (LeafIndex::MAX as u64 + 1 - XMSS_SCHEDULE_LEAVES_START) / XMSS_LEAVES_PER_SLOT - 1;

    #[test]
    fn schedule_values() {
        assert_eq!(xmss_attestation_leaf_index(Epoch::new(0)), Ok(32_769));
        assert_eq!(xmss_attestation_leaf_index(Epoch::new(7)), Ok(32_825));
        assert_eq!(
            xmss_slot_leaf_index(Slot::new(0), XmssSlotLeaf::BlockProposal),
            Ok(32_768)
        );
        assert_eq!(
            xmss_slot_leaf_index(Slot::new(0), XmssSlotLeaf::PayloadAttestation),
            Ok(32_770)
        );
        assert_eq!(
            xmss_slot_leaf_index(Slot::new(0), XmssSlotLeaf::ProposerPreferences),
            Ok(32_771)
        );
        assert_eq!(
            xmss_slot_leaf_index(Slot::new(0), XmssSlotLeaf::PayloadEnvelope),
            Ok(32_772)
        );
        assert_eq!(
            xmss_slot_leaf_index(Slot::new(5), XmssSlotLeaf::BlockProposal),
            Ok(32_808)
        );
    }

    #[test]
    fn slot_offsets_are_distinct_and_within_a_slot() {
        let offsets: HashSet<u64> = SLOT_LEAVES.iter().map(|leaf| leaf.offset()).collect();
        assert_eq!(offsets.len(), SLOT_LEAVES.len());
        assert!(offsets.iter().all(|offset| *offset < XMSS_LEAVES_PER_SLOT));
        assert!(!offsets.contains(&XMSS_ATTESTATION_LEAF_OFFSET));
        const { assert!(XMSS_ATTESTATION_LEAF_OFFSET < XMSS_LEAVES_PER_SLOT) };
    }

    #[test]
    fn no_leaf_is_shared() {
        let mut leaves = HashSet::new();
        // The epochs and the slots with the same numbers take leaves next to each other.
        for number in [0, 1, 2, 31, 32, LAST_SLOT - 1, LAST_SLOT] {
            let leaf = xmss_attestation_leaf_index(Epoch::new(number)).unwrap();
            assert!(u64::from(leaf) >= XMSS_SCHEDULE_LEAVES_START);
            assert!(leaves.insert(leaf), "epoch {number}");
            for slot_leaf in SLOT_LEAVES {
                let leaf = xmss_slot_leaf_index(Slot::new(number), slot_leaf).unwrap();
                assert!(u64::from(leaf) >= XMSS_SCHEDULE_LEAVES_START);
                assert!(leaves.insert(leaf), "slot {number} {slot_leaf:?}");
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
        assert_eq!(LAST_SLOT, 536_866_815);
        assert!(xmss_attestation_leaf_index(Epoch::new(LAST_SLOT)).is_ok());
        for epoch in [LAST_SLOT + 1, u64::MAX / XMSS_LEAVES_PER_SLOT, u64::MAX] {
            let epoch = Epoch::new(epoch);
            assert_eq!(
                xmss_attestation_leaf_index(epoch),
                Err(XmssLeafIndexError::EpochOutOfRange(epoch))
            );
        }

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

    #[test]
    fn schedule_leaves_cover_the_slots_and_epochs_below_the_bound() {
        assert_eq!(xmss_schedule_leaves(0), None);
        assert_eq!(xmss_schedule_leaves(1), Some(32_768..=32_775));
        assert_eq!(
            xmss_schedule_leaves(LAST_SLOT + 1),
            Some(32_768..=LeafIndex::MAX)
        );
        assert_eq!(xmss_schedule_leaves(LAST_SLOT + 2), None);

        let slots = 64;
        let leaves = xmss_schedule_leaves(slots).unwrap();
        assert_eq!(leaves.clone().count() as u64, slots * XMSS_LEAVES_PER_SLOT);
        for number in 0..slots {
            assert!(leaves.contains(&xmss_attestation_leaf_index(Epoch::new(number)).unwrap()));
            for slot_leaf in SLOT_LEAVES {
                let leaf = xmss_slot_leaf_index(Slot::new(number), slot_leaf).unwrap();
                assert!(leaves.contains(&leaf));
            }
        }
        assert!(!leaves.contains(&xmss_slot_leaf_index(Slot::new(slots), SLOT_LEAVES[0]).unwrap()));
    }
}
