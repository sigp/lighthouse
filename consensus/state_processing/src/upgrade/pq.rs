use milhouse::{ProgressiveList, Vector};
use std::collections::HashSet;
use std::mem;
use types::{
    AggregationCommittees, BeaconState, BeaconStateError as Error, BeaconStatePq, ChainSpec,
    EthSpec, Fork, PendingDeposit, ValidatorsGloas, XmssPublicKey, compute_deposit_pubkey,
    encode_deposit_pubkey, is_legacy_deposit_pubkey,
};

/// Transform a `Gloas` state into a `Pq` state.
///
/// The caller supplies the PQ registries. Local PQ genesis uses this transition after
/// constructing its already-keyed validator registry.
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
    let pre = pre_state.as_gloas_mut()?;
    let pending_deposits = compute_pending_deposits(&pre.pending_deposits, &pre.validators)?;
    // Where possible, use something like `mem::take` to move fields from behind the &mut
    // reference. For other fields that don't have a good default value, use `clone`.
    //
    // Fixed size vectors get cloned because replacing them would require the same size
    // allocation as cloning.
    let mut post = BeaconState::Pq(BeaconStatePq {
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
        // Eth1
        eth1_data: pre.eth1_data.clone(),
        eth1_data_votes: mem::take(&mut pre.eth1_data_votes),
        eth1_deposit_index: pre.eth1_deposit_index,
        // Registry
        validators: mem::take(&mut pre.validators),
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
        // [Modified in Pq] The sync committees are removed.
        // Execution Bid
        latest_execution_payload_bid: pre.latest_execution_payload_bid.clone(),
        // Capella
        next_withdrawal_index: pre.next_withdrawal_index,
        next_withdrawal_validator_index: pre.next_withdrawal_validator_index,
        historical_summaries: pre.historical_summaries.clone(),
        // Electra
        deposit_requests_start_index: pre.deposit_requests_start_index,
        deposit_balance_to_consume: pre.deposit_balance_to_consume,
        exit_balance_to_consume: pre.exit_balance_to_consume,
        earliest_exit_epoch: pre.earliest_exit_epoch,
        consolidation_balance_to_consume: pre.consolidation_balance_to_consume,
        earliest_consolidation_epoch: pre.earliest_consolidation_epoch,
        pending_deposits,
        pending_partial_withdrawals: pre.pending_partial_withdrawals.clone(),
        pending_consolidations: pre.pending_consolidations.clone(),
        proposer_lookahead: mem::take(&mut pre.proposer_lookahead),
        // Gloas
        builders: mem::take(&mut pre.builders),
        next_withdrawal_builder_index: pre.next_withdrawal_builder_index,
        execution_payload_availability: pre.execution_payload_availability.clone(),
        builder_pending_payments: pre.builder_pending_payments.clone(),
        builder_pending_withdrawals: mem::take(&mut pre.builder_pending_withdrawals),
        latest_block_hash: pre.latest_block_hash,
        payload_expected_withdrawals: mem::take(&mut pre.payload_expected_withdrawals),
        ptc_window: pre.ptc_window.clone(),
        // Pq
        validator_preregistrations: ProgressiveList::empty(),
        builder_preregistrations: ProgressiveList::empty(),
        // Every slot of the window holds an empty list of aggregation committees. The spec fills
        // the window with `compute_aggregation_committees` for each epoch it covers.
        aggregation_committee_window: Vector::from_elem(AggregationCommittees::default())?,
        // Caches
        total_active_balance: pre.total_active_balance,
        progressive_balances_cache: mem::take(&mut pre.progressive_balances_cache),
        committee_caches: mem::take(&mut pre.committee_caches),
        pubkey_cache: mem::take(&mut pre.pubkey_cache),
        exit_cache: mem::take(&mut pre.exit_cache),
        slashings_cache: mem::take(&mut pre.slashings_cache),
        epoch_cache: mem::take(&mut pre.epoch_cache),
    });

    for epoch in [
        types::RelativeEpoch::Previous,
        types::RelativeEpoch::Current,
        types::RelativeEpoch::Next,
    ] {
        post.drop_committee_cache(epoch)?;
    }
    if !post.validators().is_empty() {
        crate::pq::initialize_aggregation_committee_window(&mut post, spec)?;
        super::gloas::initialize_ptc_window(&mut post, spec)?;
    }
    Ok(post)
}

/// The pending deposits after the fork.
///
/// - A deposit that tops up an existing validator names that validator's key in request form.
/// - A deposit whose key starts with 16 zero bytes names no BLS key and is dropped.
/// - Any other deposit is kept as a legacy deposit for a new validator.
fn compute_pending_deposits(
    pending_deposits: &ProgressiveList<PendingDeposit>,
    validators: &ValidatorsGloas,
) -> Result<ProgressiveList<PendingDeposit>, Error> {
    // Before the fork the registry holds the key derived from each BLS key.
    // A pending top-up finds its validator through that derived key.
    let validator_keys: HashSet<XmssPublicKey> = validators
        .iter()
        .map(|validator| validator.pubkey)
        .collect();
    let deposits = pending_deposits
        .iter()
        // A compressed BLS key never starts with 16 zero bytes.
        // No signature verifies for such a key, so the pre-fork rules would drop the deposit.
        // Kept, it would read as a deposit for the XMSS key in its last 32 bytes.
        // That deposit would create a validator with no preregistration that is not exited.
        .filter(|deposit| is_legacy_deposit_pubkey(&deposit.pubkey))
        .map(|deposit| {
            let key = compute_deposit_pubkey(&deposit.pubkey);
            // A deposit for a new validator keeps its BLS key, so it stays a legacy deposit.
            if !validator_keys.contains(&key) {
                return Ok(deposit.clone());
            }
            // A top-up takes the request form of its validator's key.
            // After the fork it is an ordinary top-up, not a legacy deposit.
            Ok(PendingDeposit {
                pubkey: encode_deposit_pubkey(key)?,
                ..deposit.clone()
            })
        })
        .collect::<Result<Vec<_>, Error>>()?;
    Ok(ProgressiveList::new(deposits)?)
}

#[cfg(test)]
mod tests {
    use super::*;
    use bls::{PublicKeyBytes, SignatureBytes};
    use types::{ForkName, Hash256, MinimalEthSpec, Slot};

    fn pending_deposit(pubkey: PublicKeyBytes) -> PendingDeposit {
        PendingDeposit {
            pubkey,
            withdrawal_credentials: Hash256::repeat_byte(0x01),
            amount: 32_000_000_000,
            signature: SignatureBytes::empty(),
            slot: Slot::new(0),
        }
    }

    #[test]
    fn pending_deposits_drop_the_xmss_prefix_and_rename_top_ups() {
        let spec = ForkName::Gloas.make_genesis_spec(MinimalEthSpec::default_spec());

        // Fixture state: one validator, registered under the key derived from a BLS key.
        let existing = PublicKeyBytes::deserialize(&[0x90; 48]).unwrap();
        let existing_key = compute_deposit_pubkey(&existing);
        let validators = ProgressiveList::new(vec![types::Validator::from_deposit(
            existing_key,
            Hash256::ZERO,
            Hash256::repeat_byte(0x01),
            32_000_000_000,
            ForkName::Gloas,
            &spec,
        )])
        .unwrap();

        // Pending deposits, in queue order:
        //
        //     top-up of the validator : BLS key        -> request form of its key
        //     16 zero bytes ++ K      : no BLS key     -> dropped
        //     new validator           : BLS key        -> kept as is
        let xmss_prefixed = encode_deposit_pubkey(XmssPublicKey::from([0x55; 32])).unwrap();
        let new_validator = PublicKeyBytes::deserialize(&[0x91; 48]).unwrap();
        let pending = ProgressiveList::new(vec![
            pending_deposit(existing),
            pending_deposit(xmss_prefixed),
            pending_deposit(new_validator),
        ])
        .unwrap();

        let post = compute_pending_deposits(&pending, &validators).unwrap();
        let keys: Vec<_> = post.iter().map(|deposit| deposit.pubkey).collect();
        assert_eq!(
            keys,
            vec![encode_deposit_pubkey(existing_key).unwrap(), new_validator]
        );
    }
}
