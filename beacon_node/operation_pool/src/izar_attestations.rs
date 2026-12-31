use crate::OperationPool;
use ssz::ProgressiveBitList;
use state_processing::{
    ConsensusContext, VerifySignatures,
    per_block_processing::verify_attestation_for_block_inclusion,
};
use std::collections::{BTreeMap, HashMap, HashSet};
use typenum::Unsigned;
use types::{
    Attestation, AttestationData, AttestationIzar, BeaconState, BeaconStateError, ChainSpec, Epoch,
    EthSpec, SingleAttestationIzar, Slot,
};

#[derive(Debug, Default, PartialEq)]
pub(crate) struct IzarAttestationPool {
    by_slot: BTreeMap<Slot, Vec<SingleAttestationIzar>>,
}

impl IzarAttestationPool {
    pub(crate) fn insert(&mut self, attestation: SingleAttestationIzar) {
        self.by_slot
            .entry(attestation.data.slot)
            .or_default()
            .push(attestation);
    }

    pub(crate) fn iter(&self) -> impl Iterator<Item = &SingleAttestationIzar> {
        self.by_slot.values().rev().flatten()
    }

    pub(crate) fn prune<E: EthSpec>(&mut self, epoch: Epoch) {
        let earliest_slot = epoch.saturating_sub(1_u64).start_slot(E::slots_per_epoch());
        self.by_slot = self.by_slot.split_off(&earliest_slot);
    }
}

impl<E: EthSpec> OperationPool<E> {
    pub fn insert_izar_attestation(&self, attestation: SingleAttestationIzar) {
        self.izar_attestations.write().insert(attestation);
    }

    /// Pack verified Izar singles in newest-slot-first order, preserving arrival order within a slot.
    pub fn get_izar_attestations(
        &self,
        state: &BeaconState<E>,
        spec: &ChainSpec,
    ) -> Result<Vec<AttestationIzar<E>>, BeaconStateError> {
        self.get_izar_attestations_observed(state, spec, None)
    }

    pub fn get_izar_attestations_observed(
        &self,
        state: &BeaconState<E>,
        spec: &ChainSpec,
        proposal: Option<&eth_telemetry::orbit::Proposal>,
    ) -> Result<Vec<AttestationIzar<E>>, BeaconStateError> {
        if let Some(proposal) = proposal {
            let _ = proposal.packing.started.set(proposal.recorder.point());
        }
        let pool = self.izar_attestations.read();
        if let Some(proposal) = proposal {
            let _ = proposal.packing.cut.set(proposal.recorder.point());
        }
        let mut counts = proposal.map(|_| eth_telemetry::orbit::PackingCounts::default());
        let outcome = Self::pack_izar_singles(&pool, state, spec, counts.as_mut());
        drop(pool);
        if let (Some(proposal), Some(counts)) = (proposal, counts) {
            let _ =
                proposal
                    .packing
                    .finished
                    .set((proposal.recorder.point(), outcome.is_ok(), counts));
        }
        outcome
    }

    fn pack_izar_singles(
        pool: &IzarAttestationPool,
        state: &BeaconState<E>,
        spec: &ChainSpec,
        mut counts: Option<&mut eth_telemetry::orbit::PackingCounts>,
    ) -> Result<Vec<AttestationIzar<E>>, BeaconStateError> {
        if let Some(counts) = counts.as_deref_mut() {
            counts.eligibility_reached = true;
        }
        let mut groups = Vec::<Vec<&SingleAttestationIzar>>::new();
        let mut group_indices = HashMap::<&AttestationData, usize>::new();
        let mut participants = HashSet::new();
        let mut orbit_signatures = 0;
        let mut signatures = 0;

        for single in pool.iter() {
            if signatures == E::MaxAttestationSignaturesPerBlock::to_usize() {
                if let Some(counts) = counts.as_deref_mut() {
                    counts.examined_subset = true;
                }
                break;
            }
            let data = &single.data;
            let Some(fork_epoch) = spec.izar_fork_epoch else {
                continue;
            };
            if data.target.epoch < fork_epoch
                || data.target.epoch < state.previous_epoch()
                || data.target.epoch > state.current_epoch()
                || data.slot >= state.slot()
                || participants.contains(&(data, single.attester_index))
            {
                continue;
            }
            if groups.len() == E::MaxAttestationsIzar::to_usize()
                && !group_indices.contains_key(data)
            {
                if let Some(counts) = counts.as_deref_mut() {
                    counts.examined_subset = true;
                }
                continue;
            }

            if data.index != 0 && state.is_attestation_same_slot(data)? {
                continue;
            }
            let set = state.get_attesting_set(data.target.epoch)?;
            let is_orbit = set.orbit.contains(&single.attester_index);
            if is_orbit && orbit_signatures == E::MaxOrbitAttestationSignaturesPerBlock::to_usize()
            {
                if let Some(counts) = counts.as_deref_mut() {
                    counts.examined_subset = true;
                }
                continue;
            }
            let Ok(candidate) = pack_group(state, std::iter::once(single)) else {
                continue;
            };
            let candidate = Attestation::Izar(candidate);
            let mut context = ConsensusContext::new(state.slot());
            // A reorg can assign this index to a different XMSS key than the gossip branch.
            if verify_attestation_for_block_inclusion(
                state,
                candidate.to_ref(),
                &mut context,
                VerifySignatures::True,
                spec,
            )
            .is_err()
            {
                continue;
            }

            let group = *group_indices.entry(data).or_insert_with(|| {
                groups.push(Vec::new());
                groups.len() - 1
            });
            participants.insert((data, single.attester_index));
            groups[group].push(single);
            orbit_signatures += usize::from(is_orbit);
            signatures += 1;
        }

        if let Some(counts) = counts {
            counts.eligibility_finished = true;
            counts.eligible_orbit = orbit_signatures;
            counts.selected_orbit = orbit_signatures;
            counts.eligible_core = signatures - orbit_signatures;
            counts.selected_core = counts.eligible_core;
        }

        groups
            .into_iter()
            .map(|group| pack_group(state, group.into_iter()))
            .collect()
    }
}

fn pack_group<'a, E: EthSpec>(
    state: &BeaconState<E>,
    group: impl Iterator<Item = &'a SingleAttestationIzar>,
) -> Result<AttestationIzar<E>, BeaconStateError> {
    let mut singles = group.collect::<Vec<_>>();
    singles.sort_unstable_by_key(|single| single.attester_index);
    let data = singles
        .first()
        .ok_or(BeaconStateError::IncorrectStateVariant)?
        .data
        .clone();
    let mut committees = BTreeMap::new();
    for single in &singles {
        committees.insert(
            single.committee_index,
            state
                .get_beacon_committee(data.slot, single.committee_index)?
                .committee,
        );
    }

    let mut committee_bits = ssz::BitVector::<E::MaxCommitteesPerSlot>::default();
    let mut aggregation_bits = ProgressiveBitList::with_capacity(
        committees.values().map(|committee| committee.len()).sum(),
    )
    .map_err(|_| BeaconStateError::InvalidBitfield)?;
    let mut offset = 0;
    for (index, committee) in committees {
        committee_bits
            .set(index as usize, true)
            .map_err(|_| BeaconStateError::InvalidBitfield)?;
        for (position, &attester) in committee.iter().enumerate() {
            if singles
                .binary_search_by_key(&(attester as u64), |single| single.attester_index)
                .is_ok()
            {
                aggregation_bits
                    .set(offset + position, true)
                    .map_err(|_| BeaconStateError::InvalidBitfield)?;
            }
        }
        offset += committee.len();
    }

    Ok(AttestationIzar {
        data,
        committee_bits,
        aggregation_bits,
        signature: singles
            .into_iter()
            .map(|single| single.signature.clone())
            .collect::<Vec<_>>()
            .try_into()?,
    })
}
