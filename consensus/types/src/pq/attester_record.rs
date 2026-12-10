use context_deserialize::context_deserialize;
use serde::{Deserialize, Serialize};
use ssz_derive::{Decode, Encode};
use tree_hash_derive::TreeHash;

use crate::{core::Epoch, fork::ForkName};

/// The epochs between which a validator is in the attesting set.
///
/// A validator attests from `attester_activation_epoch` until `attester_exit_epoch`, while it
/// is active. These are separate from the validator's own `activation_epoch` and `exit_epoch`.
/// A record whose `attester_exit_epoch` is the far future epoch holds a seat; one with an
/// earlier `attester_exit_epoch` hands its seat over at that epoch.
#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
#[derive(
    Debug, PartialEq, Eq, Hash, Clone, Copy, Serialize, Deserialize, Encode, Decode, TreeHash,
)]
#[context_deserialize(ForkName)]
pub struct AttesterRecord {
    #[serde(with = "serde_utils::quoted_u64")]
    pub validator_index: u64,
    pub attester_activation_epoch: Epoch,
    pub attester_exit_epoch: Epoch,
}

impl AttesterRecord {
    /// Whether the record covers `epoch`. The validator attests at `epoch` if it is also
    /// active then.
    pub fn is_attesting_at(&self, epoch: Epoch) -> bool {
        self.attester_activation_epoch <= epoch && epoch < self.attester_exit_epoch
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    ssz_and_tree_hash_tests!(AttesterRecord);

    #[test]
    fn attests_from_activation_until_exit() {
        let record = AttesterRecord {
            validator_index: 0,
            attester_activation_epoch: Epoch::new(3),
            attester_exit_epoch: Epoch::new(5),
        };
        assert!(!record.is_attesting_at(Epoch::new(2)));
        assert!(record.is_attesting_at(Epoch::new(3)));
        assert!(record.is_attesting_at(Epoch::new(4)));
        assert!(!record.is_attesting_at(Epoch::new(5)));
    }
}
