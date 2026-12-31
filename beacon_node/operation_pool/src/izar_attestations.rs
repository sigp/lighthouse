use crate::OperationPool;
use hashlink::LinkedHashMap;
use ssz::ProgressiveBitList;
use state_processing::{
    ConsensusContext, VerifySignatures, common::get_attestation_participation_flag_indices,
    per_block_processing::verify_attestation_for_block_inclusion,
};
use std::collections::{BTreeMap, HashMap};
use typenum::Unsigned;
use types::{
    Attestation, AttestationData, AttestationIzar, BeaconState, BeaconStateError, ChainSpec, Epoch,
    EthSpec, ParticipationFlags, SingleAttestationIzar, Slot,
};

#[derive(Debug, Default, PartialEq)]
pub(crate) struct IzarAttestationPool {
    by_slot: BTreeMap<Slot, LinkedHashMap<AttestationData, Vec<SingleAttestationIzar>>>,
}

impl IzarAttestationPool {
    pub(crate) fn insert(&mut self, attestation: SingleAttestationIzar) {
        let groups = self.by_slot.entry(attestation.data.slot).or_default();
        if let Some(singles) = groups.get_mut(&attestation.data) {
            singles.push(attestation);
        } else {
            groups.insert(attestation.data.clone(), vec![attestation]);
        }
    }

    pub(crate) fn iter(&self) -> impl Iterator<Item = &SingleAttestationIzar> {
        self.by_slot
            .values()
            .rev()
            .flat_map(|groups| groups.values())
            .flatten()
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

    /// Pack reward-earning Izar singles newest slot first, in first-seen data-group order.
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
        let mut attestations = Vec::new();
        let mut selected_flags = HashMap::new();
        let mut orbit_signatures = 0;
        let mut signatures = 0;

        // Use the same group order for flag accounting and for the final block.
        for (data, singles) in pool.by_slot.values().rev().flatten() {
            if signatures == E::MaxAttestationSignaturesPerBlock::to_usize()
                || attestations.len() == E::MaxAttestationsIzar::to_usize()
            {
                if let Some(counts) = counts.as_deref_mut() {
                    counts.examined_subset = true;
                }
                break;
            }
            let epoch = data.target.epoch;
            if spec.izar_fork_epoch.is_none_or(|fork| epoch < fork)
                || epoch < state.previous_epoch()
                || epoch > state.current_epoch()
                || epoch != data.slot.epoch(E::slots_per_epoch())
                || data.slot >= state.slot()
            {
                continue;
            }
            let flags = reward_flags(state, data, spec)?;
            if flags == 0 {
                continue;
            }
            let participation = if epoch == state.current_epoch() {
                state.current_epoch_participation()?
            } else {
                state.previous_epoch_participation()?
            };
            let set = state.get_attesting_set(epoch)?;
            let mut group = Vec::new();
            for single in singles {
                if signatures == E::MaxAttestationSignaturesPerBlock::to_usize() {
                    if let Some(counts) = counts.as_deref_mut() {
                        counts.examined_subset = true;
                    }
                    break;
                }
                let index = single.attester_index;
                let Some(parent_flags) = participation.get(index as usize) else {
                    continue;
                };
                let key = (epoch, index);
                let known = selected_flags
                    .get(&key)
                    .copied()
                    .unwrap_or(parent_flags.into_u8());
                if flags & !known == 0 {
                    continue;
                }
                let is_orbit = set.orbit.contains(&index);
                if is_orbit
                    && orbit_signatures == E::MaxOrbitAttestationSignaturesPerBlock::to_usize()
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
                selected_flags.insert(key, known | flags);
                group.push(single);
                orbit_signatures += usize::from(is_orbit);
                signatures += 1;
            }
            if !group.is_empty() {
                attestations.push(pack_group(state, group.into_iter())?);
            }
        }

        if let Some(counts) = counts {
            counts.eligibility_finished = true;
            counts.eligible_orbit = orbit_signatures;
            counts.selected_orbit = orbit_signatures;
            counts.eligible_core = signatures - orbit_signatures;
            counts.selected_core = counts.eligible_core;
        }

        Ok(attestations)
    }
}

/// Flags this vote's data can earn at the proposal slot, before looking up its attesters.
fn reward_flags<E: EthSpec>(
    state: &BeaconState<E>,
    data: &AttestationData,
    spec: &ChainSpec,
) -> Result<u8, BeaconStateError> {
    let indices = match get_attestation_participation_flag_indices(
        state,
        data,
        Some(state.latest_execution_payload_bid()?.slot),
        (state.slot() - data.slot).as_u64(),
        spec,
    ) {
        Ok(indices) => indices,
        // A vote from another head can have a stale source or payload vote on this parent.
        Err(
            BeaconStateError::IncorrectAttestationSource
            | BeaconStateError::BadOverloadedDataIndex(_),
        ) => return Ok(0),
        Err(error) => return Err(error),
    };
    let mut flags = ParticipationFlags::default();
    for index in indices {
        flags.add_flag(index)?;
    }
    Ok(flags.into_u8())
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
