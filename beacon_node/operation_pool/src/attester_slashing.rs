use crate::max_cover::MaxCover;
use ssz_types::{ProgressiveVariableList, VariableList};
use state_processing::per_block_processing::get_slashable_indices_modular;
use std::collections::{HashMap, HashSet};
use types::consts::pq::XMSS_SIGNATURE_SIZE;
use types::{
    AttesterSlashing, AttesterSlashingPq, AttesterSlashingRef, BeaconState, EthSpec,
    IndexedAttestationPq,
};

/// Why a Pq attester slashing could not be trimmed to a set of validator indices.
#[derive(Debug, PartialEq)]
pub enum TrimAttesterSlashingError {
    /// An attestation of the slashing does not carry exactly one signature for each of its
    /// attesting indices.
    SignatureCountMismatch,
    /// An attestation of the slashing does not hold each of the indices to keep exactly once.
    IndexNotShared,
    /// The trimmed indices or signatures do not fit their list.
    SszTypes(ssz_types::Error),
}

impl From<ssz_types::Error> for TrimAttesterSlashingError {
    fn from(e: ssz_types::Error) -> Self {
        Self::SszTypes(e)
    }
}

/// The validator indices that both attestations of `slashing` hold and that `keep` accepts, in
/// the order of the first attestation, split into groups of at most `max_indices_per_slashing`
/// (consensus-specs `specs/_features/pq/validator.md`, "Attester slashings").
///
/// Each attesting index of a Pq attestation has a signature of its own, so each group, with the
/// signatures of its indices from each attestation, makes an attester slashing of its own, see
/// `trim_attester_slashing_pq`. An index that only one of the attestations holds slashes no one
/// and is in no group.
pub fn split_shared_indices<E: EthSpec>(
    slashing: &AttesterSlashingPq<E>,
    max_indices_per_slashing: usize,
    mut keep: impl FnMut(u64) -> bool,
) -> Vec<Vec<u64>> {
    if max_indices_per_slashing == 0 {
        return vec![];
    }
    let indices_2 = slashing
        .attestation_2
        .attesting_indices
        .iter()
        .copied()
        .collect::<HashSet<_>>();
    let shared_indices = slashing
        .attestation_1
        .attesting_indices
        .iter()
        .copied()
        .filter(|index| indices_2.contains(index) && keep(*index))
        .collect::<Vec<_>>();

    shared_indices
        .chunks(max_indices_per_slashing)
        .map(<[u64]>::to_vec)
        .collect()
}

/// The attester slashing that `slashing` makes for the validators `indices` alone: each of its
/// attestations keeps `indices` and their signatures, in the order it holds them.
///
/// Both attestations of `slashing` must hold each of `indices`, which must be distinct, as the
/// groups of `split_shared_indices` are.
pub fn trim_attester_slashing_pq<E: EthSpec>(
    slashing: &AttesterSlashingPq<E>,
    indices: &[u64],
) -> Result<AttesterSlashingPq<E>, TrimAttesterSlashingError> {
    let indices = indices.iter().copied().collect::<HashSet<_>>();

    Ok(AttesterSlashingPq {
        attestation_1: trim_indexed_attestation_pq(&slashing.attestation_1, &indices)?,
        attestation_2: trim_indexed_attestation_pq(&slashing.attestation_2, &indices)?,
    })
}

/// `attestation` with the attesting indices that are in `indices`, and their signatures.
fn trim_indexed_attestation_pq<E: EthSpec>(
    attestation: &IndexedAttestationPq<E>,
    indices: &HashSet<u64>,
) -> Result<IndexedAttestationPq<E>, TrimAttesterSlashingError> {
    let (signatures, []) = attestation.signature.as_chunks::<XMSS_SIGNATURE_SIZE>() else {
        return Err(TrimAttesterSlashingError::SignatureCountMismatch);
    };
    if signatures.len() != attestation.attesting_indices.len() {
        return Err(TrimAttesterSlashingError::SignatureCountMismatch);
    }

    let mut kept_indices = Vec::with_capacity(indices.len());
    let mut kept_signatures = Vec::with_capacity(indices.len().saturating_mul(XMSS_SIGNATURE_SIZE));
    for (index, signature) in attestation.attesting_indices.iter().zip(signatures) {
        if indices.contains(index) {
            kept_indices.push(*index);
            kept_signatures.extend_from_slice(signature);
        }
    }
    if kept_indices.len() != indices.len() {
        return Err(TrimAttesterSlashingError::IndexNotShared);
    }

    Ok(IndexedAttestationPq {
        attesting_indices: ProgressiveVariableList::new(kept_indices)?,
        data: attestation.data.clone(),
        signature: VariableList::new(kept_signatures)?,
    })
}

#[derive(Debug, Clone)]
pub struct AttesterSlashingMaxCover<'a, E: EthSpec> {
    slashing: AttesterSlashingRef<'a, E>,
    effective_balances: HashMap<u64, u64>,
}

impl<'a, E: EthSpec> AttesterSlashingMaxCover<'a, E> {
    pub fn new(
        slashing: AttesterSlashingRef<'a, E>,
        proposer_slashing_indices: &HashSet<u64>,
        state: &BeaconState<E>,
    ) -> Option<Self> {
        let mut effective_balances: HashMap<u64, u64> = HashMap::new();
        let epoch = state.current_epoch();

        let slashable_validators =
            get_slashable_indices_modular(state, slashing, |index, validator| {
                validator.is_slashable_at(epoch) && !proposer_slashing_indices.contains(&index)
            })
            .ok()?;

        for vd in slashable_validators {
            let eff_balance = state.get_effective_balance(vd as usize).ok()?;
            effective_balances.insert(vd, eff_balance);
        }

        Some(Self {
            slashing,
            effective_balances,
        })
    }
}

impl<'a, E: EthSpec> MaxCover for AttesterSlashingMaxCover<'a, E> {
    /// The result type, of which we would eventually like a collection of maximal quality.
    type Object = AttesterSlashing<E>;
    type Intermediate = AttesterSlashingRef<'a, E>;
    /// The type used to represent sets.
    type Set = HashMap<u64, u64>;

    fn intermediate(&self) -> &AttesterSlashingRef<'a, E> {
        &self.slashing
    }

    fn convert_to_object(slashing: &AttesterSlashingRef<'a, E>) -> AttesterSlashing<E> {
        slashing.clone_as_attester_slashing()
    }

    /// Get the set of elements covered.
    fn covering_set(&self) -> &HashMap<u64, u64> {
        &self.effective_balances
    }
    /// Update the set of items covered, for the inclusion of some object in the solution.
    fn update_covering_set(
        &mut self,
        _best_slashing: &AttesterSlashingRef<'a, E>,
        covered_validator_indices: &HashMap<u64, u64>,
    ) {
        self.effective_balances
            .retain(|k, _| !covered_validator_indices.contains_key(k));
    }

    /// The quality of this item's covering set, usually its cardinality.
    fn score(&self) -> usize {
        self.effective_balances.values().sum::<u64>() as usize
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use types::{AttestationData, Hash256, MainnetEthSpec};

    type E = MainnetEthSpec;

    /// A stand-in for the signature of the validator at `index` in the attestation numbered
    /// `attestation`: the trimming moves signatures and never reads them.
    fn signature(attestation: u8, index: u64) -> [u8; XMSS_SIGNATURE_SIZE] {
        let mut signature = [attestation; XMSS_SIGNATURE_SIZE];
        signature[..8].copy_from_slice(&index.to_le_bytes());
        signature
    }

    fn indexed_attestation(attestation: u8, indices: &[u64]) -> IndexedAttestationPq<E> {
        IndexedAttestationPq {
            attesting_indices: ProgressiveVariableList::new(indices.to_vec()).unwrap(),
            data: AttestationData {
                // The two attestations of a double vote differ in their data.
                beacon_block_root: Hash256::repeat_byte(attestation),
                ..AttestationData::default()
            },
            signature: VariableList::new(
                indices
                    .iter()
                    .flat_map(|&index| signature(attestation, index))
                    .collect(),
            )
            .unwrap(),
        }
    }

    fn slashing(indices_1: &[u64], indices_2: &[u64]) -> AttesterSlashingPq<E> {
        AttesterSlashingPq {
            attestation_1: indexed_attestation(1, indices_1),
            attestation_2: indexed_attestation(2, indices_2),
        }
    }

    /// The slashings that `slashing` is trimmed and split into.
    fn trim_and_split(
        slashing: &AttesterSlashingPq<E>,
        max_indices_per_slashing: usize,
        keep: impl FnMut(u64) -> bool,
    ) -> Vec<AttesterSlashingPq<E>> {
        split_shared_indices(slashing, max_indices_per_slashing, keep)
            .iter()
            .map(|indices| trim_attester_slashing_pq(slashing, indices).unwrap())
            .collect()
    }

    /// Asserts that `trimmed` is `original` for exactly `indices`: both attestations hold them
    /// in order, each with the signature that its attestation of `original` has for the index.
    fn assert_trimmed_to(
        trimmed: &AttesterSlashingPq<E>,
        original: &AttesterSlashingPq<E>,
        indices: &[u64],
    ) {
        for (number, trimmed_attestation, original_attestation) in [
            (1, &trimmed.attestation_1, &original.attestation_1),
            (2, &trimmed.attestation_2, &original.attestation_2),
        ] {
            assert_eq!(trimmed_attestation.attesting_indices.to_vec(), indices);
            assert_eq!(trimmed_attestation.data, original_attestation.data);
            let signatures = trimmed_attestation
                .signatures()
                .expect("a whole number of signatures")
                .collect::<Vec<_>>();
            assert_eq!(signatures.len(), indices.len());
            for (trimmed_signature, &index) in signatures.iter().zip(indices) {
                assert_eq!(trimmed_signature.as_bytes(), &signature(number, index));
            }
        }
    }

    #[test]
    fn trimming_keeps_the_shared_indices_and_their_signatures() {
        let original = slashing(&[1, 2, 3, 5, 8, 13], &[0, 2, 3, 4, 8, 9, 13, 21]);

        // One slashing holds every shared index if it has room for them.
        let trimmed = trim_and_split(&original, 512, |_| true);
        assert_eq!(trimmed.len(), 1);
        assert_trimmed_to(&trimmed[0], &original, &[2, 3, 8, 13]);

        // A slashing whose attestations hold the same indices is left as it is.
        let shared_only = slashing(&[2, 3, 8, 13], &[2, 3, 8, 13]);
        assert_eq!(trim_and_split(&shared_only, 512, |_| true), [shared_only]);
    }

    #[test]
    fn splitting_bounds_the_indices_of_each_slashing() {
        let original = slashing(&[1, 2, 3, 5, 8, 13], &[0, 2, 3, 4, 8, 9, 13, 21]);

        assert_eq!(
            split_shared_indices(&original, 3, |_| true),
            [vec![2, 3, 8], vec![13]]
        );
        let parts = trim_and_split(&original, 3, |_| true);
        assert_eq!(parts.len(), 2);
        assert_trimmed_to(&parts[0], &original, &[2, 3, 8]);
        assert_trimmed_to(&parts[1], &original, &[13]);

        // The shared indices fill whole slashings exactly.
        assert_eq!(
            split_shared_indices(&original, 2, |_| true),
            [vec![2, 3], vec![8, 13]]
        );
        assert_eq!(
            split_shared_indices(&original, 1, |_| true),
            [vec![2], vec![3], vec![8], vec![13]]
        );
        // No slashing is made without room for an index.
        assert!(split_shared_indices(&original, 0, |_| true).is_empty());
    }

    /// A slashing with more shared indices than a block has room for is split into slashings
    /// of at most `MAX_ATTESTATION_SIGNATURES_PER_BLOCK // 2` indices, each of which a block
    /// can carry, and which together slash every shared validator once.
    #[test]
    fn splitting_a_slashing_larger_than_a_block() {
        let max_signatures_per_block = E::default_spec().max_attestation_signatures_per_block;
        let max_indices = max_signatures_per_block as usize / 2;
        assert_eq!(max_indices, 512);

        // The 1,300 even indices are shared. Of the odd ones, each attestation holds some that
        // the other does not.
        let shared = (0..2_600).step_by(2).collect::<Vec<u64>>();
        let indices_1 = (0..2_600).filter(|index| index % 2 == 0 || index % 6 == 1);
        let indices_2 = (0..2_600).filter(|index| index % 2 == 0 || index % 6 == 3);
        let original = slashing(
            &indices_1.collect::<Vec<_>>(),
            &indices_2.collect::<Vec<_>>(),
        );

        let parts = trim_and_split(&original, max_indices, |_| true);
        assert_eq!(
            parts
                .iter()
                .map(|part| part.attestation_1.attesting_indices.len())
                .collect::<Vec<_>>(),
            [512, 512, 276]
        );
        for (part, indices) in parts.iter().zip(shared.chunks(max_indices)) {
            assert_trimmed_to(part, &original, indices);
            let signature_count = part.attestation_1.attesting_indices.len()
                + part.attestation_2.attesting_indices.len();
            assert!(signature_count as u64 <= max_signatures_per_block);
        }
    }

    #[test]
    fn splitting_leaves_out_the_indices_that_are_not_kept() {
        let original = slashing(&[1, 2, 3, 5, 8, 13], &[0, 2, 3, 4, 8, 9, 13, 21]);

        // As for validators that are slashed already, or to be slashed earlier in the block.
        let parts = trim_and_split(&original, 512, |index| index != 3 && index != 13);
        assert_eq!(parts.len(), 1);
        assert_trimmed_to(&parts[0], &original, &[2, 8]);

        // The filter only sees shared indices.
        let mut seen = vec![];
        split_shared_indices(&original, 512, |index| {
            seen.push(index);
            true
        });
        assert_eq!(seen, [2, 3, 8, 13]);

        assert!(trim_and_split(&original, 512, |_| false).is_empty());
        // Attestations without a shared index slash no one.
        assert!(trim_and_split(&slashing(&[1, 2], &[3, 4]), 512, |_| true).is_empty());
    }

    #[test]
    fn trimming_rejects_indices_and_signatures_that_do_not_match() {
        let original = slashing(&[1, 2, 3], &[2, 3, 4]);

        // An index that only one attestation holds, or none.
        assert_eq!(
            trim_attester_slashing_pq(&original, &[1, 2]),
            Err(TrimAttesterSlashingError::IndexNotShared)
        );
        assert_eq!(
            trim_attester_slashing_pq(&original, &[2, 4]),
            Err(TrimAttesterSlashingError::IndexNotShared)
        );
        assert_eq!(
            trim_attester_slashing_pq(&original, &[2, 7]),
            Err(TrimAttesterSlashingError::IndexNotShared)
        );

        // An attestation without one whole signature for each index.
        let mut missing_signature = original.clone();
        missing_signature.attestation_2.signature =
            VariableList::new(signature(2, 2).to_vec()).unwrap();
        assert_eq!(
            trim_attester_slashing_pq(&missing_signature, &[2]),
            Err(TrimAttesterSlashingError::SignatureCountMismatch)
        );
        let mut partial_signature = original.clone();
        let mut bytes = partial_signature.attestation_1.signature.to_vec();
        bytes.pop();
        partial_signature.attestation_1.signature = VariableList::new(bytes).unwrap();
        assert_eq!(
            trim_attester_slashing_pq(&partial_signature, &[2]),
            Err(TrimAttesterSlashingError::SignatureCountMismatch)
        );
    }
}
