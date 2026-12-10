use context_deserialize::context_deserialize;
use serde::{Deserialize, Serialize};
use ssz_derive::{Decode, Encode};
use tree_hash_derive::TreeHash;

use std::collections::HashMap;

use crate::{core::Epoch, fork::ForkName, validator::Validator};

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

    /// Whether the record is not handing its seat over: its `attester_exit_epoch` is the far
    /// future epoch. The validator holds the seat until its own exit epoch.
    pub fn holds_seat(&self) -> bool {
        self.attester_exit_epoch == Epoch::max_value()
    }
}

/// The attester records of a state by validator index (the spec's `get_attester_indices` and
/// `get_attester_record`).
///
/// A validator has at most one record. Should it have more, the first one is kept, as the
/// spec's `get_attester_record` returns it.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct AttesterRecordMap {
    records: HashMap<u64, AttesterRecord>,
}

impl AttesterRecordMap {
    pub fn new<'a>(records: impl IntoIterator<Item = &'a AttesterRecord>) -> Self {
        let mut map = HashMap::new();
        for record in records {
            map.entry(record.validator_index).or_insert(*record);
        }
        Self { records: map }
    }

    /// The record of the validator at `validator_index`, if it has one.
    pub fn get(&self, validator_index: u64) -> Option<&AttesterRecord> {
        self.records.get(&validator_index)
    }

    /// Whether the validator at `validator_index` has a record.
    pub fn contains(&self, validator_index: u64) -> bool {
        self.records.contains_key(&validator_index)
    }

    /// Whether `validator`, the validator at `validator_index`, is in the attesting set at
    /// `epoch` (the spec's `is_attesting_validator`).
    pub fn is_attesting_validator(
        &self,
        validator_index: u64,
        validator: &Validator,
        epoch: Epoch,
    ) -> bool {
        self.get(validator_index)
            .is_some_and(|record| validator.is_active_at(epoch) && record.is_attesting_at(epoch))
    }

    /// Whether `validator`, the validator at `validator_index`, is in the reserve at `epoch`
    /// (the spec's `is_reserve_validator`).
    pub fn is_reserve_validator(
        &self,
        validator_index: u64,
        validator: &Validator,
        epoch: Epoch,
    ) -> bool {
        validator.is_active_at(epoch)
            && !self.is_attesting_validator(validator_index, validator, epoch)
    }

    /// Whether `validator`, the validator at `validator_index`, holds a seat in the attesting
    /// set of a state at `current_epoch` (the spec's `has_seat`).
    pub fn has_seat(
        &self,
        validator_index: u64,
        validator: &Validator,
        current_epoch: Epoch,
    ) -> bool {
        self.get(validator_index)
            .is_some_and(|record| record.holds_seat() && current_epoch < validator.exit_epoch)
    }
}

/// The validators that committees and every total of active stake count at an epoch (the
/// spec's `get_active_validator_indices`), as a test on a validator.
///
/// Before Pq these are the active validators. From Pq on they are those of the attesting set,
/// and an active validator outside of it is in the reserve. See `BeaconState::attesting_set`.
#[derive(Debug, Clone, PartialEq)]
pub enum AttestingSet {
    /// Before Pq: every active validator.
    Active,
    /// From Pq on: the active validators whose attester record covers the epoch.
    Records(AttesterRecordMap),
}

impl AttestingSet {
    /// Whether `validator`, the validator at `validator_index`, is counted at `epoch`.
    pub fn contains(&self, validator_index: usize, validator: &Validator, epoch: Epoch) -> bool {
        match self {
            Self::Active => validator.is_active_at(epoch),
            Self::Records(attester_records) => {
                attester_records.is_attesting_validator(validator_index as u64, validator, epoch)
            }
        }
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
