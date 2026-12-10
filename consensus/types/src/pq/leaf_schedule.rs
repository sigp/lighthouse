//! The XMSS leaf at which a validator signs each of its messages.
//!
//! An XMSS key must never sign two different messages at the same leaf. The spec leaves the
//! choice of leaves to the signer, as long as they are not reserved. This schedule gives every
//! message a validator signs in its duties a leaf of its own, as a function of the epoch or
//! slot of the message, so that a signer needs no counter and two instances of a validator
//! that sign the same message use the same leaf:
//!
//! - leaves `0..XMSS_RESERVED_LEAVES` are reserved for the messages that system contracts
//!   verify,
//! - the attestation of `epoch` is signed at `XMSS_RESERVED_LEAVES + epoch`, in a range of
//!   `XMSS_ATTESTATION_LEAVES` leaves: an attester signs one attestation in an epoch,
//! - the messages of `slot` are signed at `XMSS_SLOT_LEAVES_START + slot * XMSS_LEAVES_PER_SLOT`
//!   plus the offset of the kind of message.
//!
//! A signer must still record every leaf it uses before it releases a signature: a second,
//! different message for the same duty, as after a reorg, takes the same leaf.

use safe_arith::{ArithError, SafeArith};

use crate::core::{Epoch, Slot, consts::pq::XMSS_RESERVED_LEAVES};

/// The number of leaves set aside for attestations, one for each epoch.
pub const XMSS_ATTESTATION_LEAVES: u64 = 1 << 29;
/// The first leaf of the messages that are signed once in a slot.
pub const XMSS_SLOT_LEAVES_START: u64 = XMSS_RESERVED_LEAVES + XMSS_ATTESTATION_LEAVES;
/// The number of leaves set aside for each slot.
pub const XMSS_LEAVES_PER_SLOT: u64 = 8;

/// A message that a validator signs at most once in a slot, and the offset of its leaf among
/// the leaves of the slot.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum XmssSlotLeaf {
    /// The beacon block of the slot.
    BlockProposal = 0,
    /// The payload attestation message of the slot.
    PayloadAttestation = 2,
    /// The proposer preferences for the slot.
    ProposerPreferences = 3,
    /// The execution payload envelope of a self-built block of the slot.
    PayloadEnvelope = 4,
}

/// The leaf at which the attestation with target `epoch` is signed.
pub fn xmss_attestation_leaf_index(epoch: Epoch) -> Result<u64, ArithError> {
    if epoch.as_u64() >= XMSS_ATTESTATION_LEAVES {
        return Err(ArithError::Overflow);
    }
    XMSS_RESERVED_LEAVES.safe_add(epoch.as_u64())
}

/// The leaf at which the message of kind `leaf` for `slot` is signed.
pub fn xmss_slot_leaf_index(slot: Slot, leaf: XmssSlotLeaf) -> Result<u64, ArithError> {
    XMSS_SLOT_LEAVES_START
        .safe_add(slot.as_u64().safe_mul(XMSS_LEAVES_PER_SLOT)?)?
        .safe_add(leaf as u64)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn leaves_are_not_reserved_and_do_not_collide() {
        assert_eq!(
            xmss_attestation_leaf_index(Epoch::new(0)).unwrap(),
            XMSS_RESERVED_LEAVES
        );
        let last_attestation_leaf =
            xmss_attestation_leaf_index(Epoch::new(XMSS_ATTESTATION_LEAVES - 1)).unwrap();
        assert!(xmss_attestation_leaf_index(Epoch::new(XMSS_ATTESTATION_LEAVES)).is_err());

        let first_slot_leaf =
            xmss_slot_leaf_index(Slot::new(0), XmssSlotLeaf::BlockProposal).unwrap();
        assert_eq!(first_slot_leaf, last_attestation_leaf + 1);

        let kinds = [
            XmssSlotLeaf::BlockProposal,
            XmssSlotLeaf::PayloadAttestation,
            XmssSlotLeaf::ProposerPreferences,
            XmssSlotLeaf::PayloadEnvelope,
        ];
        let mut leaves = std::collections::HashSet::new();
        for slot in 0..3 {
            for kind in kinds {
                assert!((kind as u64) < XMSS_LEAVES_PER_SLOT);
                assert!(leaves.insert(xmss_slot_leaf_index(Slot::new(slot), kind).unwrap()));
            }
        }

        // The leaves of the first 2^28 slots, more than a century of 12 s slots, fit in the
        // 2^32 leaves of a key.
        assert!(
            xmss_slot_leaf_index(Slot::new(1 << 28), XmssSlotLeaf::PayloadEnvelope).unwrap()
                < 1 << 32
        );
    }
}
