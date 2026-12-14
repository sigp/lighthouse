use milhouse::{ProgressiveList, Vector};
use ssz_types::FixedVector;
use std::mem;
use types::{
    AttestingSet, BeaconState, BeaconStateError as Error, BeaconStatePq, Builder, BuilderPq,
    ChainSpec, EthSpec, Fork, PubkeyCache, Validator, ValidatorPq, compute_legacy_vrf_root,
    compute_legacy_xmss_pubkey, xmss_deposit_pubkey,
};

/// Transform a `Heze` state into a `Pq` state.
///
/// This gives the state the layout of Pq and nothing else. Every validator and builder gets
/// the legacy XMSS key of its BLS key, as one that did not register a key, because the Heze
/// state here holds no registrations. The other steps of the spec's `upgrade_to_pq` are not
/// taken: Pq is only supported from genesis.
pub fn upgrade_to_pq<E: EthSpec>(
    pre_state: &mut BeaconState<E>,
    spec: &ChainSpec,
) -> Result<(), Error> {
    let post = upgrade_state_to_pq(pre_state, spec)?;

    *pre_state = post;

    Ok(())
}

pub fn upgrade_state_to_pq<E: EthSpec>(
    pre_state: &mut BeaconState<E>,
    spec: &ChainSpec,
) -> Result<BeaconState<E>, Error> {
    let epoch = pre_state.current_epoch();
    let pre = pre_state.as_heze_mut()?;

    let validators = ProgressiveList::try_from_iter(pre.validators.iter().map(|validator| {
        ValidatorPq::from(Validator {
            pubkey: xmss_deposit_pubkey(&compute_legacy_xmss_pubkey(&validator.pubkey)),
            vrf_root: compute_legacy_vrf_root(&validator.pubkey),
            ..validator.clone()
        })
    }))?;
    let builders = ProgressiveList::try_from_iter(pre.builders.iter().map(|builder| {
        BuilderPq::from(Builder {
            pubkey: xmss_deposit_pubkey(&compute_legacy_xmss_pubkey(&builder.pubkey)),
            ..builder.clone()
        })
    }))?;

    // Each committee of the PTC window keeps only its first `PTC_SIZE_PQ` members, which are
    // the members that `compute_ptc` selects for the smaller committee.
    let ptc_window = Vector::new(
        pre.ptc_window
            .iter()
            .map(|ptc| FixedVector::new(ptc.iter().copied().take(E::ptc_size_pq()).collect()))
            .collect::<Result<Vec<_>, _>>()?,
    )?;

    // Where possible, use something like `mem::take` to move fields from behind the &mut
    // reference. For other fields that don't have a good default value, use `clone`.
    //
    // Fixed size vectors get cloned because replacing them would require the same size
    // allocation as cloning.
    let post = BeaconState::Pq(BeaconStatePq {
        // Versioning
        genesis_time: pre.genesis_time,
        genesis_validators_root: pre.genesis_validators_root,
        slot: pre.slot,
        fork: Fork {
            previous_version: pre.fork.current_version,
            current_version: spec.pq_fork_version,
            epoch,
        },
        // History
        latest_block_header: pre.latest_block_header.clone(),
        block_roots: pre.block_roots.clone(),
        state_roots: pre.state_roots.clone(),
        historical_roots: mem::take(&mut pre.historical_roots),
        // Registry
        validators,
        balances: mem::take(&mut pre.balances),
        // Randomness
        randao_mixes: pre.randao_mixes.clone(),
        // Slashings
        slashings: pre.slashings.clone(),
        // Participation
        previous_epoch_participation: mem::take(&mut pre.previous_epoch_participation),
        current_epoch_participation: mem::take(&mut pre.current_epoch_participation),
        // Finality
        justification_bits: pre.justification_bits.clone(),
        previous_justified_checkpoint: pre.previous_justified_checkpoint,
        current_justified_checkpoint: pre.current_justified_checkpoint,
        finalized_checkpoint: pre.finalized_checkpoint,
        // Inactivity
        inactivity_scores: mem::take(&mut pre.inactivity_scores),
        // Execution Bid
        latest_execution_payload_bid: pre.latest_execution_payload_bid.clone(),
        // Capella
        next_withdrawal_index: pre.next_withdrawal_index,
        next_withdrawal_validator_index: pre.next_withdrawal_validator_index,
        historical_summaries: pre.historical_summaries.clone(),
        // Electra
        deposit_balance_to_consume: pre.deposit_balance_to_consume,
        exit_balance_to_consume: pre.exit_balance_to_consume,
        earliest_exit_epoch: pre.earliest_exit_epoch,
        consolidation_balance_to_consume: pre.consolidation_balance_to_consume,
        earliest_consolidation_epoch: pre.earliest_consolidation_epoch,
        pending_deposits: pre.pending_deposits.clone(),
        pending_partial_withdrawals: pre.pending_partial_withdrawals.clone(),
        pending_consolidations: pre.pending_consolidations.clone(),
        proposer_lookahead: mem::take(&mut pre.proposer_lookahead),
        // Gloas
        builders,
        next_withdrawal_builder_index: pre.next_withdrawal_builder_index,
        execution_payload_availability: pre.execution_payload_availability.clone(),
        builder_pending_payments: pre.builder_pending_payments.clone(),
        builder_pending_withdrawals: mem::take(&mut pre.builder_pending_withdrawals),
        latest_block_hash: pre.latest_block_hash,
        payload_expected_withdrawals: mem::take(&mut pre.payload_expected_withdrawals),
        ptc_window,
        // Pq
        validator_preregistrations: ProgressiveList::default(),
        builder_preregistrations: ProgressiveList::default(),
        attesting_sets: Vector::from_elem(AttestingSet::default())?,
        core_entry_balance: 0,
        // Caches
        total_active_balance: pre.total_active_balance,
        progressive_balances_cache: mem::take(&mut pre.progressive_balances_cache),
        committee_caches: mem::take(&mut pre.committee_caches),
        // The validators have other names than before the fork.
        pubkey_cache: PubkeyCache::default(),
        exit_cache: mem::take(&mut pre.exit_cache),
        slashings_cache: mem::take(&mut pre.slashings_cache),
        epoch_cache: mem::take(&mut pre.epoch_cache),
    });

    Ok(post)
}
