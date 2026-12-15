//! The attestations of a Pq block (consensus-specs `specs/_features/pq/validator.md`,
//! "Attestations").
//!
//! Attestations are not aggregated on the network. The proposer builds one `AttestationPq` for
//! each `AttestationData` from the single attestations in the `SingleAttestationPool`, with a
//! bit for each attester in committee order and their signatures in the order of their
//! validator indices.
//!
//! A block holds at most `MAX_ATTESTATIONS_PQ` attestations and
//! `MAX_ATTESTATION_SIGNATURES_PER_BLOCK` signatures, less those of its attester slashings, of
//! which at most `MAX_ORBIT_ATTESTATION_SIGNATURES_PER_BLOCK` are attestation signatures of the
//! orbit, so that after missed slots the rest is left to the core, whose votes justify. A
//! signature costs the same block space whatever it earns. So the single attestations are taken
//! in order of the reward they bring:
//!
//! 1. Only those of attesters that the state does not yet credit, for the target epoch, with
//!    every flag the attestation earns. The others earn nothing and are left out.
//! 2. The previous slot's first, since only they earn the head flag; then those still timely
//!    for the source flag; then the rest, with a target in the previous epoch first.
//! 3. Within a slot, data with more attesters first.

use crate::BlockProductionError;
use crate::single_attestation_pool::{PooledSignature, SingleAttestationPool};
use eth_telemetry::orbit::PackingCounts;
use ssz::ProgressiveBitList;
use ssz_types::BitVector;
use state_processing::common::get_attestation_participation_flag_indices;
use state_processing::per_block_processing::verify_attestation_for_block_inclusion;
use state_processing::{ConsensusContext, VerifySignatures};
use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use tree_hash::TreeHash;
use typenum::Unsigned;
use types::consts::altair::TIMELY_SOURCE_FLAG_INDEX;
use types::{
    Attestation, AttestationData, AttestationPq, BeaconState, BeaconStateError, ChainSpec, Domain,
    EthSpec, Hash256, SignedRoot, Slot, XmssSignature, XmssSignatures, xmss_verify,
};

/// One single attestation of the pool that earns a reward in the block.
struct Candidate<'a> {
    data: &'a AttestationData,
    data_root: Hash256,
    attester_index: u64,
    pooled: &'a PooledSignature,
}

/// The attesters taken for one `AttestationData`, with their committees and signatures.
struct Group<'a> {
    data: &'a AttestationData,
    signatures: BTreeMap<u64, (u64, &'a XmssSignature)>,
    selected_orbit: usize,
}

/// The key that orders the `AttestationData` of the pool: (priority, slot, more attesters first,
/// data root). The slot comes before the number of attesters, which only orders the data of one
/// slot.
type DataRank = (u8, Slot, Reverse<usize>, Hash256);

/// Returns the attestations to include in a block on `state`, built from the single
/// attestations of `pool`, with at most `max_signatures` signatures in all.
///
/// `max_signatures` is what the attester slashings of the block leave of its
/// `MAX_ATTESTATION_SIGNATURES_PER_BLOCK` attestation signatures.
///
/// `state` is the state at the slot of the block, before the block is applied. Its committee
/// caches of the previous and the current epoch must be built.
pub fn compute_block_attestations<E: EthSpec>(
    state: &BeaconState<E>,
    pool: &SingleAttestationPool,
    max_signatures: usize,
    spec: &ChainSpec,
    mut counts: Option<&mut PackingCounts>,
) -> Result<Vec<AttestationPq<E>>, BlockProductionError> {
    if let Some(counts) = counts.as_deref_mut() {
        counts.eligibility_reached = true;
    }
    let candidates = rewarded_single_attestations(state, pool, spec)?;

    let max_attestations = E::MaxAttestationsPq::to_usize();

    // The spec's `compute_block_attestations`: keep the first single attestation of each
    // attester for each data, skip one whose attester is not in its committee in `state` or
    // whose signature does not verify against its key in `state`, skip those of the orbit once
    // the block has all the orbit signatures it can carry, and stop at the limits.
    let max_orbit_signatures = spec.max_orbit_attestation_signatures_per_block as usize;
    let mut groups: Vec<Group<'_>> = Vec::new();
    let mut group_positions: HashMap<Hash256, usize> = HashMap::new();
    let mut signature_count = 0usize;
    let mut orbit_signature_count = 0usize;
    for candidate in &candidates {
        if signature_count >= max_signatures {
            if let Some(counts) = counts.as_deref_mut() {
                counts.examined_subset = true;
            }
            break;
        }
        let data = candidate.data;
        let committee_index = candidate.pooled.committee_index;
        let attester_index = candidate.attester_index;

        let committee_count = state.get_committee_count_at_slot(data.slot)?;
        if committee_index >= committee_count {
            continue;
        }
        if !state
            .get_beacon_committee(data.slot, committee_index)?
            .committee
            .contains(&(attester_index as usize))
        {
            continue;
        }
        if !is_signature_valid_in_state(state, candidate, spec)? {
            continue;
        }
        let is_orbit = state
            .get_attesting_set(data.target.epoch)?
            .is_orbit(attester_index);
        // The pool already deduplicates (vote data, attester) before this scan.
        if let Some(counts) = counts.as_deref_mut() {
            let count = if is_orbit {
                &mut counts.eligible_orbit
            } else {
                &mut counts.eligible_core
            };
            *count = count.saturating_add(1);
        }
        if is_orbit && orbit_signature_count >= max_orbit_signatures {
            continue;
        }

        let position = match group_positions.get(&candidate.data_root) {
            Some(position) => *position,
            None => {
                if groups.len() >= max_attestations {
                    continue;
                }
                groups.push(Group {
                    data,
                    signatures: BTreeMap::new(),
                    selected_orbit: 0,
                });
                let position = groups.len().saturating_sub(1);
                group_positions.insert(candidate.data_root, position);
                position
            }
        };
        let Some(group) = groups.get_mut(position) else {
            continue;
        };
        if let std::collections::btree_map::Entry::Vacant(entry) =
            group.signatures.entry(attester_index)
        {
            entry.insert((committee_index, &candidate.pooled.signature));
            signature_count = signature_count.saturating_add(1);
            if is_orbit {
                orbit_signature_count = orbit_signature_count.saturating_add(1);
                if counts.is_some() {
                    group.selected_orbit = group.selected_orbit.saturating_add(1);
                }
            }
        }
    }

    if let Some(counts) = counts.as_deref_mut() {
        counts.eligibility_finished = true;
    }
    let mut attestations = Vec::with_capacity(groups.len());
    for group in groups {
        let attestation = build_attestation(state, &group)?;
        // The block must not be lost to an attestation that the state transition refuses.
        let mut ctxt = ConsensusContext::new(state.slot());
        let is_valid = verify_attestation_for_block_inclusion(
            state,
            Attestation::Pq(attestation.clone()).to_ref(),
            &mut ctxt,
            VerifySignatures::False,
            spec,
        )
        .is_ok();
        if let Some(counts) = counts.as_deref_mut() {
            let orbit = group.selected_orbit;
            let core = group.signatures.len().saturating_sub(orbit);
            if is_valid {
                counts.selected_orbit = counts.selected_orbit.saturating_add(orbit);
                counts.selected_core = counts.selected_core.saturating_add(core);
            } else {
                // These assessed positions failed the normal final group check.
                counts.eligible_orbit = counts.eligible_orbit.saturating_sub(orbit);
                counts.eligible_core = counts.eligible_core.saturating_sub(core);
            }
        }
        if is_valid {
            attestations.push(attestation);
        }
    }
    Ok(attestations)
}

/// The single attestations of `pool` that a block on `state` can include and that earn a
/// reward, most rewarding first.
fn rewarded_single_attestations<'a, E: EthSpec>(
    state: &BeaconState<E>,
    pool: &'a SingleAttestationPool,
    spec: &ChainSpec,
) -> Result<Vec<Candidate<'a>>, BlockProductionError> {
    let block_slot = state.slot();
    let current_epoch = state.current_epoch();
    let previous_epoch = state.previous_epoch();
    // The slot of the parent block, which the head flag of an attestation depends on.
    let parent_slot = state.latest_execution_payload_bid()?.slot;

    let mut ranked: Vec<(DataRank, Vec<Candidate<'a>>)> = Vec::new();

    for pooled_attestation in pool.iter() {
        let data = &pooled_attestation.data;
        let target_epoch = data.target.epoch;

        // The conditions of `process_attestation` on the data.
        let Some(inclusion_delay) = block_slot.as_u64().checked_sub(data.slot.as_u64()) else {
            continue;
        };
        if inclusion_delay < spec.min_attestation_inclusion_delay
            || target_epoch != data.slot.epoch(E::slots_per_epoch())
            || data.index >= 2
        {
            continue;
        }
        let (justified_checkpoint, epoch_participation) = if target_epoch == current_epoch {
            (
                state.current_justified_checkpoint(),
                state.current_epoch_participation()?,
            )
        } else if target_epoch == previous_epoch {
            (
                state.previous_justified_checkpoint(),
                state.previous_epoch_participation()?,
            )
        } else {
            continue;
        };
        if data.source != justified_checkpoint {
            continue;
        }
        // The flags that the attestation earns. An attestation whose payload status index does
        // not fit a vote for the block of its own slot is not valid in a block.
        let Ok(flag_indices) = get_attestation_participation_flag_indices(
            state,
            data,
            Some(parent_slot),
            inclusion_delay,
            spec,
        ) else {
            continue;
        };

        // The attesters that are not yet credited with every flag the attestation earns.
        let mut candidates = Vec::new();
        let data_root = data.tree_hash_root();
        for (&attester_index, pooled) in &pooled_attestation.signatures {
            let Some(participation) = epoch_participation.get(attester_index as usize) else {
                continue;
            };
            let earns_a_flag = flag_indices
                .iter()
                .any(|&flag_index| !participation.has_flag(flag_index).unwrap_or(true));
            if earns_a_flag {
                candidates.push(Candidate {
                    data,
                    data_root,
                    attester_index,
                    pooled,
                });
            }
        }
        if candidates.is_empty() {
            continue;
        }

        let priority = if inclusion_delay == spec.min_attestation_inclusion_delay {
            // Only these earn the head flag.
            0
        } else if flag_indices.contains(&TIMELY_SOURCE_FLAG_INDEX) {
            1
        } else if target_epoch == previous_epoch {
            // These leave the includable range at the next epoch boundary.
            2
        } else {
            3
        };
        ranked.push((
            (priority, data.slot, Reverse(candidates.len()), data_root),
            candidates,
        ));
    }

    ranked.sort_unstable_by_key(|(key, _)| *key);
    Ok(ranked
        .into_iter()
        .flat_map(|(_, candidates)| candidates)
        .collect())
}

/// Whether the signature of `candidate` is valid for the key that its attester has in `state`.
///
/// Gossip verified the signature against the head state of that time. Another branch can give
/// the attester another key, so the signature is verified again unless the key and the signing
/// root are the ones it was verified for.
fn is_signature_valid_in_state<E: EthSpec>(
    state: &BeaconState<E>,
    candidate: &Candidate<'_>,
    spec: &ChainSpec,
) -> Result<bool, BeaconStateError> {
    let xmss_pubkey = state.get_validator_xmss_pubkey(candidate.attester_index as usize)?;
    let domain = spec.get_domain(
        candidate.data.target.epoch,
        Domain::BeaconAttester,
        &state.fork(),
        state.genesis_validators_root(),
    );
    let signing_root = candidate.data.signing_root(domain);
    if xmss_pubkey == candidate.pooled.xmss_pubkey && signing_root == candidate.pooled.signing_root
    {
        return Ok(true);
    }
    Ok(xmss_verify(
        &xmss_pubkey,
        signing_root,
        &candidate.pooled.signature,
    ))
}

/// The attestation of the attesters of `group`: a bit for each of them in the order of their
/// committees, and their signatures in the order of their validator indices.
fn build_attestation<E: EthSpec>(
    state: &BeaconState<E>,
    group: &Group<'_>,
) -> Result<AttestationPq<E>, BlockProductionError> {
    let data = group.data;
    let committee_indices: BTreeSet<u64> = group
        .signatures
        .values()
        .map(|(committee_index, _)| *committee_index)
        .collect();

    let mut committee_bits: BitVector<E::MaxCommitteesPerSlot> = BitVector::default();
    let mut attester_bits = Vec::new();
    for &committee_index in &committee_indices {
        committee_bits.set(committee_index as usize, true)?;
        let committee = state.get_beacon_committee(data.slot, committee_index)?;
        attester_bits.extend(
            committee
                .committee
                .iter()
                .map(|validator_index| group.signatures.contains_key(&(*validator_index as u64))),
        );
    }
    let mut aggregation_bits = ProgressiveBitList::with_capacity(attester_bits.len());
    for (position, is_attester) in attester_bits.into_iter().enumerate() {
        if is_attester {
            aggregation_bits.set(position, true)?;
        }
    }

    // In the order of the validator indices, which is that of the keys.
    let signatures = group
        .signatures
        .values()
        .map(|(_, signature)| (*signature).clone())
        .collect();

    Ok(AttestationPq {
        aggregation_bits,
        data: data.clone(),
        signature: XmssSignatures::<E>::new(signatures)
            .map_err(BlockProductionError::SszTypesError)?,
        committee_bits,
    })
}
