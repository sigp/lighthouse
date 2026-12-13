use super::{
    Error, IndexedAggregatedAttestation, IndexedUnaggregatedAttestation,
    VerifiedAggregatedAttestation, VerifiedUnaggregatedAttestation, WapVerification,
    verify_committee_index,
};
use crate::{
    BeaconChain, BeaconChainError, BeaconChainTypes, metrics,
    observed_aggregates::{ObserveOutcome, ObservedAggregateAttestations, ObservedAttestationKey},
};
use pq_prover::Proof;
use state_processing::{per_block_processing::errors::AttestationInvalid, pq};
use tree_hash::TreeHash;
use types::{
    AggregateHeader, AttestationPq, AttestationRef, BeaconState, Domain, Epoch, EthSpec, ForkName,
    Hash256, IndexedAttestation, IndexedAttestationPq, SignedAggregateAndProof,
    SignedAggregateAndProofPq, SignedAggregateHeader, SignedRoot, SingleAttestation,
    SingleAttestationPq, Slot, SubnetId, XmssSignature,
};

impl<'a, T: BeaconChainTypes> VerifiedUnaggregatedAttestation<'a, T> {
    pub(super) fn verify_pq(
        single_attestation: &'a SingleAttestation,
        attestation: &SingleAttestationPq,
        subnet_id: Option<SubnetId>,
        chain: &BeaconChain<T>,
    ) -> Result<Self, Error> {
        if chain
            .spec
            .fork_name_at_slot::<T::EthSpec>(attestation.data.slot)
            != ForkName::Pq
        {
            return Err(Error::InvalidSignature);
        }
        IndexedUnaggregatedAttestation::verify_early_checks(single_attestation, chain)?;
        let index =
            IndexedUnaggregatedAttestation::verify_middle_checks(single_attestation, chain)?;
        let head = chain.head_snapshot();
        let state = &head.beacon_state;
        let validator = state
            .validators()
            .get(index as usize)
            .ok_or(Error::ValidatorIndexTooHigh(index as usize))?;
        let domain = chain.spec.get_domain(
            attestation.data.target.epoch,
            Domain::BeaconAttester,
            &state.fork(),
            state.genesis_validators_root(),
        );
        let leaf = pq::attestation_leaf_index(attestation.data.target.epoch)
            .map_err(BeaconChainError::from)?;
        {
            let _timer = metrics::start_timer(&metrics::PQ_XMSS_VERIFY_SECONDS);
            if !pq::verify_signature(
                &validator.pubkey,
                leaf,
                attestation.data.signing_root(domain),
                &attestation.signature,
            ) {
                return Err(Error::InvalidSignature);
            }
        }
        let (aggregate, subnet_id) =
            Self::verify_late_checks(single_attestation, index, subnet_id, chain)?;
        if let AttestationRef::Pq(aggregate) = aggregate.to_ref() {
            chain.insert_pq_signature(attestation, &aggregate.aggregation_bits);
        }
        Ok(Self {
            attestation: aggregate,
            single_attestation,
            indexed_attestation: IndexedAttestation::Pq(IndexedAttestationPq {
                attesting_indices: vec![index].try_into()?,
                data: attestation.data.clone(),
                // Fork choice consumes the authenticated indices only.
                proof: Default::default(),
            }),
            subnet_id,
        })
    }
}

impl<'a, T: BeaconChainTypes> VerifiedAggregatedAttestation<'a, T> {
    pub(super) fn verify_pq(
        signed_aggregate: &'a SignedAggregateAndProof<T::EthSpec>,
        aggregate: &SignedAggregateAndProofPq<T::EthSpec>,
        chain: &BeaconChain<T>,
        mut wap: Option<WapVerification<'_>>,
    ) -> Result<Self, Error> {
        let attestation = &aggregate.message.aggregate;
        let data = &attestation.data;
        if chain.spec.fork_name_at_slot::<T::EthSpec>(data.slot) != ForkName::Pq {
            return Err(Error::InvalidSignature);
        }
        verify_committee_index(AttestationRef::Pq(attestation), ForkName::Pq)?;
        let key = IndexedAggregatedAttestation::verify_early_checks(
            signed_aggregate,
            chain,
            wap.as_mut(),
        )?;
        let aggregator_index = aggregate.message.aggregator_index;
        let state = pq_aggregate_state(chain, data.target.epoch)?;
        // [Modified in EIP-8529] The aggregator signs the `AggregateHeader`, which commits to the
        // chunks of the proof. Computing the header from the proof also checks that the proof is
        // the one the signed `proof_chunks_root` commits to.
        let header_root =
            AggregateHeader::from_aggregate_and_proof(&aggregate.message).tree_hash_root();
        let indices = verify_pq_aggregator(
            chain,
            &state,
            attestation,
            aggregator_index,
            header_root,
            &aggregate.signature,
        )?;
        let statement = pq::attestation_statement(&state, data, &indices, &chain.spec)
            .map_err(BeaconChainError::from)?;
        let backend = &chain
            .pq_provers
            .as_ref()
            .ok_or(BeaconChainError::MissingPqProver)?
            .aggregate;
        {
            let _timer = metrics::start_timer(&metrics::PQ_AGGREGATE_VERIFY_SECONDS);
            if !backend
                .verify(
                    std::slice::from_ref(&statement),
                    &Proof::from_bytes(aggregate.message.proof.to_vec()),
                )
                .map_err(BeaconChainError::PqProverError)?
            {
                return Err(Error::InvalidSignature);
            }
        }
        // Register the aggregator before touching the aggregate cache. In
        // particular a concurrent duplicate must not add an otherwise unseen
        // aggregate to the cache and prevent another validator publishing it.
        if chain
            .observed_aggregators
            .write()
            .observe_validator(data.target.epoch, aggregator_index as usize)
            .map_err(BeaconChainError::from)?
        {
            return Err(Error::AggregatorAlreadyKnown(aggregator_index));
        }
        {
            let mut cache = chain.observed_attestations.write();
            if observe_verified_coverage(&mut cache, attestation, key, wap)?
                == ObserveOutcome::Subset
            {
                return Err(Error::AttestationSupersetKnown(key));
            }
        }
        let mut indices = indices;
        indices.sort_unstable();
        Ok(Self {
            pq_statement: Some(statement),
            signed_aggregate,
            indexed_attestation: IndexedAttestation::Pq(IndexedAttestationPq {
                attesting_indices: indices.try_into()?,
                data: data.clone(),
                proof: aggregate.message.proof.clone(),
            }),
        })
    }
}

/// The caller holds the observed-attestations write guard until the resulting observation
/// is captured. This is independent of subsequent fork-choice and pool outcomes.
fn observe_verified_coverage<E: EthSpec>(
    cache: &mut ObservedAggregateAttestations<E>,
    attestation: &AttestationPq<E>,
    key: Hash256,
    wap: Option<WapVerification<'_>>,
) -> Result<ObserveOutcome, Error> {
    use pq_measurement::wap::Decision;

    let outcome = cache
        .observe_item(AttestationRef::Pq(attestation), Some(key))
        .map_err(BeaconChainError::from)?;
    match (wap, &outcome) {
        (Some(WapVerification::LocalPublication(checked)), ObserveOutcome::Subset) => {
            checked(Decision::Suppress);
        }
        (Some(WapVerification::LocalPublication(checked)), ObserveOutcome::New) => {
            checked(Decision::Proceed);
        }
        (Some(WapVerification::Received(ready)), ObserveOutcome::New) => ready(),
        _ => {}
    }
    Ok(outcome)
}

/// Returns the state that the aggregates of `target_epoch` are validated against: the state of
/// the head block, advanced to the start of `target_epoch` if that epoch is beyond its lookahead.
/// Its committee caches are built.
fn pq_aggregate_state<T: BeaconChainTypes>(
    chain: &BeaconChain<T>,
    target_epoch: Epoch,
) -> Result<BeaconState<T::EthSpec>, Error> {
    let mut state = chain.head_beacon_state_cloned();
    if target_epoch
        > state
            .current_epoch()
            .saturating_add(chain.spec.min_seed_lookahead.as_u64())
    {
        state = chain.state_at_slot(
            target_epoch.start_slot(T::EthSpec::slots_per_epoch()),
            crate::StateSkipConfig::WithoutStateRoots,
        )?;
    }
    state
        .build_all_committee_caches(&chain.spec)
        .map_err(BeaconChainError::from)?;
    Ok(state)
}

/// The checks of an aggregate that need its committee, and that its header is enough for: the
/// committee index is in range, the number of aggregation bits matches the committee size, the
/// validator is one of the committee's aggregators, and its signature is valid, with the
/// `AggregateHeader` whose root is `header_root` as the signed message (EIP-8529).
///
/// `attestation` must have exactly one committee bit set, and `state` must be the one from
/// `pq_aggregate_state`. Returns the attesters, in committee order.
fn verify_pq_aggregator<T: BeaconChainTypes>(
    chain: &BeaconChain<T>,
    state: &BeaconState<T::EthSpec>,
    attestation: &AttestationPq<T::EthSpec>,
    aggregator_index: u64,
    header_root: Hash256,
    signature: &XmssSignature,
) -> Result<Vec<u64>, Error> {
    let data = &attestation.data;
    let index = attestation
        .committee_index()
        .ok_or(Error::NotExactlyOneCommitteeBitSet(0))?;
    let committee = state.get_beacon_committee(data.slot, index).map_err(|_| {
        Error::NoCommitteeForSlotAndIndex {
            slot: data.slot,
            index,
        }
    })?;
    // Use the committee this verifier actually consulted, before length/crypto checks
    // can reject it. Its exact state root is not exposed by the cloned/skipped state.
    pq_measurement::gossip::committee_members(committee.committee.len());
    if committee.committee.len() != attestation.aggregation_bits.len() {
        return Err(Error::Invalid(
            state_processing::per_block_processing::errors::BlockOperationError::Invalid(
                AttestationInvalid::BadAggregationBitfieldLength {
                    committee_len: committee.committee.len(),
                    bitfield_len: attestation.aggregation_bits.len(),
                },
            ),
        ));
    }
    if !pq::is_aggregator(state, data.slot, index, aggregator_index)
        .map_err(BeaconChainError::from)?
    {
        return Err(Error::AggregatorNotInCommittee { aggregator_index });
    }
    let validator = state
        .validators()
        .get(aggregator_index as usize)
        .ok_or(Error::AggregatorPubkeyUnknown(aggregator_index))?;
    let domain = chain.spec.get_domain(
        data.target.epoch,
        Domain::AggregateAndProof,
        &state.fork(),
        state.genesis_validators_root(),
    );
    let leaf = pq::slot_leaf_index(data.slot, pq::LEAF_OFFSET_AGGREGATE_AND_PROOF)
        .map_err(BeaconChainError::from)?;
    {
        let _timer = metrics::start_timer(&metrics::PQ_XMSS_VERIFY_SECONDS);
        if !pq::verify_signature(
            &validator.pubkey,
            leaf,
            header_root.signing_root(domain),
            signature,
        ) {
            return Err(Error::InvalidSignature);
        }
    }
    Ok(committee
        .committee
        .iter()
        .zip(attestation.aggregation_bits.iter())
        .filter_map(|(index, bit)| bit.then_some(*index as u64))
        .collect())
}

impl<T: BeaconChainTypes> BeaconChain<T> {
    /// Whether `aggregator_index` is in the aggregation committee of one of the committees of
    /// `slot`, which is what a node checks of an aggregate before it holds its header
    /// (EIP-8529).
    ///
    /// Returns `None` if the state of the head block doesn't tell: `slot` is beyond its
    /// lookahead, or before its previous epoch.
    pub fn is_pq_aggregator_at_slot(&self, slot: Slot, aggregator_index: u64) -> Option<bool> {
        let head = self.head_snapshot();
        pq::is_aggregator_at_slot(&head.beacon_state, slot, aggregator_index).ok()
    }

    /// The aggregator's unique committee according to the current head. The signed
    /// header resolves candidates that were ambiguous or unavailable at tracker creation.
    pub fn pq_aggregation_committee_at_slot(&self, slot: Slot, aggregator: u64) -> Option<u64> {
        let head = self.try_head_snapshot()?;
        let mut matches = pq::aggregation_committees_at_slot(&head.beacon_state, slot)
            .ok()?
            .iter()
            .enumerate()
            .filter_map(|(index, committee)| committee.contains(&aggregator).then_some(index));
        let first = matches.next()?;
        matches.next().is_none().then_some(first as u64)
    }

    /// Whether a valid aggregate with the attestation data and committee of `attestation` is known
    /// whose attesters include all attesters of `attestation`.
    ///
    /// The gossip validation ignores an aggregate with such an attestation, so a node may stop
    /// requesting the chunks of its proof (EIP-8529).
    pub fn is_pq_aggregate_superset_known(&self, attestation: &AttestationPq<T::EthSpec>) -> bool {
        let Some(committee_index) = attestation.committee_index() else {
            return false;
        };
        let key = ObservedAttestationKey {
            committee_index,
            attestation_data: attestation.data.clone(),
        }
        .tree_hash_root();
        // Errors for the slots that are no longer or not yet observed, of which nothing is known.
        self.observed_attestations
            .write()
            .is_known_subset(AttestationRef::Pq(attestation), key)
            .unwrap_or(false)
    }

    /// Verifies the header of an aggregate, as received with a chunk of its proof (EIP-8529).
    ///
    /// These are the checks of the PQ `beacon_aggregate_and_proof` gossip validation that the
    /// header is enough for: the data index is 0 or 1, exactly one committee is specified, the
    /// epoch matches the target, the committee index is in range, the number of aggregation bits
    /// matches the committee size, the aggregate has participants, the validator is one of the
    /// committee's aggregators, and the aggregator signature is valid. The rest of that
    /// validation, the proof in particular, is checked once the proof is complete, by
    /// `Self::verify_aggregated_attestation_for_gossip`.
    ///
    /// Nothing is observed: a valid header says nothing about its proof.
    pub fn verify_aggregate_header_for_gossip(
        &self,
        signed_header: &SignedAggregateHeader<T::EthSpec>,
    ) -> Result<(), Error> {
        self.verify_aggregate_header_with_assignment(signed_header)
            .map(|_| ())
    }

    /// Carry the committee fingerprint from the actual verifying state. A head
    /// snapshot taken later by the network service could have another ordering.
    pub fn verify_aggregate_header_with_assignment(
        &self,
        signed_header: &SignedAggregateHeader<T::EthSpec>,
    ) -> Result<Option<Hash256>, Error> {
        let header = &signed_header.message;
        let attestation = &header.aggregate;
        let data = &attestation.data;
        if self.spec.fork_name_at_slot::<T::EthSpec>(data.slot) != ForkName::Pq {
            return Err(Error::InvalidSignature);
        }
        verify_committee_index(AttestationRef::Pq(attestation), ForkName::Pq)?;
        if data.slot.epoch(T::EthSpec::slots_per_epoch()) != data.target.epoch {
            return Err(Error::InvalidTargetEpoch {
                slot: data.slot,
                epoch: data.target.epoch,
            });
        }
        if AttestationRef::Pq(attestation).is_aggregation_bits_zero() {
            return Err(Error::EmptyAggregationBitfield);
        }
        let state = pq_aggregate_state(self, data.target.epoch)?;
        verify_pq_aggregator(
            self,
            &state,
            attestation,
            header.aggregator_index,
            header.tree_hash_root(),
            &signed_header.signature,
        )?;
        if !crate::pq::covering_enabled::<T::EthSpec>(&self.spec) {
            return Ok(None);
        }
        Ok(attestation.committee_index().and_then(|index| {
            let committee = state.get_beacon_committee(data.slot, index).ok()?;
            Some(crate::pq::assignment_hash(committee.committee))
        }))
    }
}

#[cfg(test)]
mod wap_tests {
    use super::*;
    use crate::attestation_verification::observed_subset;
    use pq_measurement::wap::Decision;
    use types::{AttestationData, Checkpoint, CommitteeBitsPq, MainnetEthSpec};

    fn candidate(signers: &[usize]) -> AttestationPq<MainnetEthSpec> {
        let mut committee_bits = CommitteeBitsPq::<MainnetEthSpec>::default();
        committee_bits.set(0, true).unwrap();
        let mut aggregation_bits = ssz::ProgressiveBitList::with_capacity(4);
        for &index in signers {
            aggregation_bits.set(index, true).unwrap();
        }
        AttestationPq {
            data: AttestationData {
                slot: Slot::new(1),
                index: 0,
                beacon_block_root: Hash256::ZERO,
                source: Checkpoint::default(),
                target: Checkpoint::default(),
            },
            committee_bits,
            aggregation_bits,
        }
    }

    #[test]
    fn cache_update_is_readiness_and_duplicate_adds_no_visibility() {
        let mut cache = ObservedAggregateAttestations::default();
        let attestation = candidate(&[0]);
        let cover = candidate(&[0, 1]);
        let key = Hash256::ZERO;
        let calls = std::cell::Cell::new(0);
        let mut ready = || calls.set(calls.get() + 1);
        assert!(!observed_subset(&mut cache, AttestationRef::Pq(&attestation), key, None).unwrap());

        // First insertion and a replacement are observable directly in the real cache.
        for update in [&attestation, &cover] {
            assert_eq!(
                observe_verified_coverage(
                    &mut cache,
                    update,
                    key,
                    Some(WapVerification::Received(&mut ready))
                )
                .unwrap(),
                ObserveOutcome::New,
            );
        }
        assert!(observed_subset(&mut cache, AttestationRef::Pq(&attestation), key, None).unwrap());
        assert_eq!(calls.get(), 2);
        assert_eq!(
            observe_verified_coverage(
                &mut cache,
                &attestation,
                key,
                Some(WapVerification::Received(&mut ready))
            )
            .unwrap(),
            ObserveOutcome::Subset,
        );
        assert_eq!(calls.get(), 2);
    }

    #[test]
    fn local_check_records_early_hit_or_final_cache_outcome() {
        let mut cache = ObservedAggregateAttestations::default();
        let attestation = candidate(&[0]);
        let cover = candidate(&[0, 1]);
        let key = Hash256::ZERO;
        let decision = std::cell::Cell::new(None);
        let mut observe = |result| decision.set(Some(result));

        // An early negative is provisional. While proof verification runs, another
        // attempt can put verified coverage in the cache.
        assert!(
            !observed_subset(
                &mut cache,
                AttestationRef::Pq(&attestation),
                key,
                Some(&mut WapVerification::LocalPublication(&mut observe)),
            )
            .unwrap()
        );
        assert_eq!(decision.get(), None);
        observe_verified_coverage(&mut cache, &cover, key, None).unwrap();
        observe_verified_coverage(
            &mut cache,
            &attestation,
            key,
            Some(WapVerification::LocalPublication(&mut observe)),
        )
        .unwrap();
        assert_eq!(decision.get(), Some(Decision::Suppress));

        decision.set(None);
        assert!(
            observed_subset(
                &mut cache,
                AttestationRef::Pq(&attestation),
                key,
                Some(&mut WapVerification::LocalPublication(&mut observe)),
            )
            .unwrap()
        );
        assert_eq!(decision.get(), Some(Decision::Suppress));

        decision.set(None);
        let mut new_cache = ObservedAggregateAttestations::default();
        observe_verified_coverage(
            &mut new_cache,
            &attestation,
            key,
            Some(WapVerification::LocalPublication(&mut observe)),
        )
        .unwrap();
        assert_eq!(decision.get(), Some(Decision::Proceed));
    }
}
