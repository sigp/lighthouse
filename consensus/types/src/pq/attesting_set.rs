use std::sync::{Arc, OnceLock};

use context_deserialize::context_deserialize;
use educe::Educe;
use safe_arith::{ArithError, SafeArith};
use serde::{Deserialize, Serialize};
use ssz_derive::{Decode, Encode};
use ssz_types::ProgressiveVariableList;
use tree_hash_derive::TreeHash;

use crate::{
    attestation::ParticipationFlags,
    core::{Epoch, EthSpec},
    fork::ForkName,
    state::CountedParticipation,
    validator::Validator,
};

/// The validator indices of a core or an orbit (the spec's `AttestingSetIndices`).
pub type AttestingSetIndices<E> = ProgressiveVariableList<u64, <E as EthSpec>::AttestingSetLimit>;

/// The validators that attest at one epoch (the spec's `AttestingSet`): those of the core and
/// those of the orbit.
///
/// The core holds the validators with the largest effective balances and changes little from
/// one epoch to the next. Only its target votes justify, and only its votes count in fork
/// choice. The orbit is drawn anew for each epoch from the other candidates, of which there
/// were `orbit_candidate_count`. Both attest and sit in committees.
///
/// `core` is in core rank order, best first, as of the last update that ranked it. `orbit` is
/// sorted by validator index. The two have no validator in common.
///
/// The lists cannot be changed once the set is built: membership in the core is looked up in
/// a sorted copy of it that is made on first use.
#[cfg_attr(
    feature = "arbitrary",
    derive(arbitrary::Arbitrary),
    arbitrary(bound = "E: EthSpec")
)]
#[derive(Debug, Educe, Clone, Serialize, Deserialize, Encode, Decode, TreeHash)]
#[educe(PartialEq, Eq, Hash, Default)]
#[serde(bound = "E: EthSpec")]
#[context_deserialize(ForkName)]
pub struct AttestingSet<E: EthSpec> {
    pub epoch: Epoch,
    #[serde(with = "ssz_types::serde_utils::quoted_u64_var_list")]
    core: AttestingSetIndices<E>,
    #[serde(with = "ssz_types::serde_utils::quoted_u64_var_list")]
    orbit: AttestingSetIndices<E>,
    #[serde(with = "serde_utils::quoted_u64")]
    pub orbit_candidate_count: u64,
    /// The validators of `core` sorted by index. Not part of the container.
    #[serde(skip)]
    #[ssz(skip_serializing, skip_deserializing)]
    #[tree_hash(skip_hashing)]
    #[educe(PartialEq(ignore), Hash(ignore))]
    #[cfg_attr(feature = "arbitrary", arbitrary(default))]
    sorted_core: OnceLock<Arc<[u64]>>,
}

impl<E: EthSpec> AttestingSet<E> {
    /// The attesting set of `epoch`: `core` in core rank order, and `orbit`, sorted by
    /// validator index, which was drawn from `orbit_candidate_count` candidates.
    pub fn new(
        epoch: Epoch,
        core: AttestingSetIndices<E>,
        orbit: AttestingSetIndices<E>,
        orbit_candidate_count: u64,
    ) -> Self {
        Self {
            epoch,
            core,
            orbit,
            orbit_candidate_count,
            sorted_core: OnceLock::new(),
        }
    }

    /// The validators of the core, in core rank order, best first.
    pub fn core(&self) -> &AttestingSetIndices<E> {
        &self.core
    }

    /// The validators of the orbit, sorted by validator index.
    pub fn orbit(&self) -> &AttestingSetIndices<E> {
        &self.orbit
    }

    /// The validators of the core, sorted by validator index.
    pub fn sorted_core(&self) -> &[u64] {
        self.sorted_core.get_or_init(|| {
            let mut sorted_core = self.core.to_vec();
            sorted_core.sort_unstable();
            sorted_core.into()
        })
    }

    /// Whether the validator at `validator_index` is in the core.
    pub fn is_core(&self, validator_index: u64) -> bool {
        self.sorted_core().binary_search(&validator_index).is_ok()
    }

    /// Whether the validator at `validator_index` is in the orbit.
    pub fn is_orbit(&self, validator_index: u64) -> bool {
        self.orbit.binary_search(&validator_index).is_ok()
    }

    /// Whether the validator at `validator_index` attests at the epoch of this set: it is in
    /// the core or in the orbit.
    pub fn contains(&self, validator_index: u64) -> bool {
        self.is_core(validator_index) || self.is_orbit(validator_index)
    }

    /// The participation `flags` of the validator at `validator_index` at the epoch of this
    /// set, as the totals of the epoch count them: no flag for a validator outside the set,
    /// and only the target votes of the core justify.
    pub fn counted_participation(
        &self,
        validator_index: u64,
        flags: ParticipationFlags,
    ) -> CountedParticipation {
        if self.is_core(validator_index) {
            CountedParticipation {
                flags,
                is_core: true,
            }
        } else if self.is_orbit(validator_index) {
            CountedParticipation {
                flags,
                is_core: false,
            }
        } else {
            CountedParticipation {
                flags: ParticipationFlags::default(),
                is_core: false,
            }
        }
    }

    /// The amount used for proposer rewards for a single attester at this epoch.
    pub fn attester_base_reward(
        &self,
        validator_index: u64,
        base_reward: u64,
    ) -> Result<u64, ArithError> {
        if self.is_orbit(validator_index) {
            self.scale_orbit_amount(base_reward)
        } else {
            Ok(base_reward)
        }
    }

    /// Multiplies `amount`, a reward or a penalty of a validator of the orbit, by the number
    /// of orbit candidates for each validator of the orbit: `orbit_candidate_count /
    /// len(orbit)`, rounding down. Fails for an empty orbit.
    pub fn scale_orbit_amount(&self, amount: u64) -> Result<u64, ArithError> {
        amount
            .safe_mul(self.orbit_candidate_count)?
            .safe_div(self.orbit.len() as u64)
    }

    /// The number of validators in the core and the orbit.
    pub fn len(&self) -> usize {
        self.core.len().saturating_add(self.orbit.len())
    }

    /// Whether neither the core nor the orbit has a validator.
    pub fn is_empty(&self) -> bool {
        self.core.is_empty() && self.orbit.is_empty()
    }

    /// The validators of the core and the orbit, in the order of their indices (the spec's
    /// `get_active_validator_indices` for the epoch of this set).
    pub fn validator_indices(&self) -> Vec<usize> {
        let mut indices = Vec::with_capacity(self.len());
        let mut orbit = self.orbit.iter().peekable();
        for core_index in self.sorted_core() {
            while let Some(orbit_index) = orbit.next_if(|orbit_index| *orbit_index < core_index) {
                indices.push(*orbit_index as usize);
            }
            indices.push(*core_index as usize);
        }
        indices.extend(orbit.map(|orbit_index| *orbit_index as usize));
        indices
    }
}

/// The validators that attest at one epoch, as a test on a validator: the spec's
/// `get_active_validator_indices`, which committees and totals of attesting stake are built on.
///
/// Before Izar these are the validators that are active at the epoch. From Izar on they are those
/// of the epoch's `AttestingSet`; a validator can be active without attesting. See
/// `BeaconState::attesting_validators`.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum AttestingValidators<'a, E: EthSpec> {
    /// Before Izar: every validator that is active at the epoch.
    Active(Epoch),
    /// From Izar on: the validators of the core and the orbit of the attesting set of the epoch.
    Set(&'a AttestingSet<E>),
}

impl<E: EthSpec> AttestingValidators<'_, E> {
    /// The epoch that this is the test for.
    pub fn epoch(&self) -> Epoch {
        match self {
            Self::Active(epoch) => *epoch,
            Self::Set(attesting_set) => attesting_set.epoch,
        }
    }

    /// Whether `validator`, the validator at `validator_index`, attests at the epoch.
    pub fn contains(&self, validator_index: usize, validator: &Validator) -> bool {
        match self {
            Self::Active(epoch) => validator.is_active_at(*epoch),
            Self::Set(attesting_set) => attesting_set.contains(validator_index as u64),
        }
    }

    /// Whether `validator`, the validator at `validator_index`, is one of those whose target
    /// votes justify and whose votes fork choice counts at the epoch: every attesting
    /// validator before Izar, the core from Izar on.
    pub fn is_core(&self, validator_index: usize, validator: &Validator) -> bool {
        match self {
            Self::Active(epoch) => validator.is_active_at(*epoch),
            Self::Set(attesting_set) => attesting_set.is_core(validator_index as u64),
        }
    }

    /// Whether the validator at `validator_index` is in the orbit at the epoch. Always `false`
    /// before Izar.
    pub fn is_orbit(&self, validator_index: usize) -> bool {
        match self {
            Self::Active(_) => false,
            Self::Set(attesting_set) => attesting_set.is_orbit(validator_index as u64),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::MainnetEthSpec;

    type E = MainnetEthSpec;

    ssz_and_tree_hash_tests!(AttestingSet<E>);

    fn attesting_set(core: Vec<u64>, orbit: Vec<u64>) -> AttestingSet<E> {
        AttestingSet::new(
            Epoch::new(5),
            AttestingSetIndices::<E>::new(core).unwrap(),
            AttestingSetIndices::<E>::new(orbit).unwrap(),
            9,
        )
    }

    #[test]
    fn membership_and_merged_indices() {
        // The core is in rank order, not in the order of the indices.
        let set = attesting_set(vec![5, 1, 9, 4], vec![0, 3, 7, 12, 13]);
        assert_eq!(set.len(), 9);
        assert_eq!(set.core().to_vec(), [5, 1, 9, 4]);
        assert_eq!(set.sorted_core(), [1, 4, 5, 9]);
        assert_eq!(set.validator_indices(), [0, 1, 3, 4, 5, 7, 9, 12, 13]);
        for index in [1, 4, 5, 9] {
            assert!(set.is_core(index) && !set.is_orbit(index) && set.contains(index));
        }
        for index in [0, 3, 7, 12, 13] {
            assert!(!set.is_core(index) && set.is_orbit(index) && set.contains(index));
        }
        for index in [2, 6, 8, 10, 11, 14] {
            assert!(!set.contains(index));
        }

        let core_only = attesting_set(vec![2, 3], vec![]);
        assert_eq!(core_only.validator_indices(), [2, 3]);
        let orbit_only = attesting_set(vec![], vec![2, 3]);
        assert_eq!(orbit_only.validator_indices(), [2, 3]);
        let empty = attesting_set(vec![], vec![]);
        assert!(empty.is_empty());
        assert!(empty.validator_indices().is_empty());
        assert_eq!(AttestingSet::<E>::default(), {
            let mut default = empty.clone();
            default.epoch = Epoch::new(0);
            default.orbit_candidate_count = 0;
            default
        });
    }

    #[test]
    fn attesting_validators_before_and_from_izar() {
        let epoch = Epoch::new(5);
        let active = Validator {
            activation_epoch: Epoch::new(0),
            ..Validator::default()
        };
        let inactive = Validator::default();

        let before_izar = AttestingValidators::<E>::Active(epoch);
        assert_eq!(before_izar.epoch(), epoch);
        assert!(before_izar.contains(7, &active) && before_izar.is_core(7, &active));
        assert!(!before_izar.contains(7, &inactive) && !before_izar.is_core(7, &inactive));
        assert!(!before_izar.is_orbit(7));

        // From Izar on, membership is that of the set, whatever the validator record says.
        let set = attesting_set(vec![1], vec![7]);
        let from_izar = AttestingValidators::Set(&set);
        assert_eq!(from_izar.epoch(), epoch);
        assert!(from_izar.contains(1, &active) && from_izar.is_core(1, &active));
        assert!(from_izar.contains(7, &active) && !from_izar.is_core(7, &active));
        assert!(from_izar.is_orbit(7) && !from_izar.is_orbit(1));
        assert!(!from_izar.contains(2, &active));
    }

    #[test]
    fn json_is_that_of_the_spec_container() {
        let set = attesting_set(vec![4, 1], vec![3]);
        // The sorted copy of the core is not part of the container.
        assert!(set.is_core(1));
        let json = serde_json::to_value(&set).unwrap();
        assert_eq!(
            json,
            serde_json::json!({
                "epoch": "5",
                "core": ["4", "1"],
                "orbit": ["3"],
                "orbit_candidate_count": "9",
            })
        );
        assert_eq!(
            serde_json::from_value::<AttestingSet<E>>(json).unwrap(),
            set
        );
    }
}
