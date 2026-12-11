use super::per_block_processing::{
    errors::BlockProcessingError, process_operations::apply_deposit,
};
use crate::GloasVerificationContext;
use crate::common::DepositDataTree;
use crate::upgrade::electra::upgrade_state_to_electra;
use crate::upgrade::{
    upgrade_to_altair, upgrade_to_bellatrix, upgrade_to_capella, upgrade_to_deneb, upgrade_to_fulu,
    upgrade_to_gloas, upgrade_to_heze, upgrade_to_pq,
};
use fixed_bytes::FixedBytesExtended;
use safe_arith::{ArithError, SafeArith};
use ssz_types::FixedVector;
use std::cmp::Reverse;
use std::sync::Arc;
use tree_hash::TreeHash;
use types::*;

/// Initialize a `BeaconState` from genesis data.
///
/// A genesis state at the Pq fork needs the XMSS keys and VRF roots of its validators, see
/// [`initialize_beacon_state_from_eth1_with_pq_data`]. Without them it has no attesting set,
/// and this function returns an error.
pub fn initialize_beacon_state_from_eth1<E: EthSpec>(
    eth1_block_hash: Hash256,
    eth1_timestamp: u64,
    deposits: Vec<Deposit>,
    execution_payload_header: Option<ExecutionPayloadHeader<E>>,
    spec: &ChainSpec,
) -> Result<BeaconState<E>, BlockProcessingError> {
    initialize_beacon_state_from_eth1_with_pq_data(
        eth1_block_hash,
        eth1_timestamp,
        deposits,
        execution_payload_header,
        &[],
        spec,
    )
}

/// Initialize a `BeaconState` from genesis data, as `initialize_beacon_state_from_eth1`.
///
/// If Pq is active from genesis, the validator at index `i` gets the keys of `pq_data[i]`: its
/// XMSS public key followed by its VRF root. `pq_data` is ignored otherwise.
pub fn initialize_beacon_state_from_eth1_with_pq_data<E: EthSpec>(
    eth1_block_hash: Hash256,
    eth1_timestamp: u64,
    deposits: Vec<Deposit>,
    execution_payload_header: Option<ExecutionPayloadHeader<E>>,
    pq_data: &[ValidatorPqData],
    spec: &ChainSpec,
) -> Result<BeaconState<E>, BlockProcessingError> {
    let genesis_time = eth2_genesis_time(eth1_timestamp, spec)?;
    let eth1_data = Eth1Data {
        // Temporary deposit root
        deposit_root: Hash256::zero(),
        deposit_count: deposits.len() as u64,
        block_hash: eth1_block_hash,
    };
    let mut state = BeaconState::new(genesis_time, eth1_data, spec);

    // Seed RANDAO with Eth1 entropy
    state.fill_randao_mixes_with(eth1_block_hash)?;

    let mut deposit_tree = DepositDataTree::create(&[], 0, DEPOSIT_TREE_DEPTH);

    for deposit in deposits.into_iter() {
        deposit_tree
            .push_leaf(deposit.data.tree_hash_root())
            .map_err(BlockProcessingError::MerkleTreeError)?;
        state.eth1_data_mut()?.deposit_root = deposit_tree.root();
        let Deposit { proof, data } = deposit;
        apply_deposit(&mut state, data, Some(proof), true, spec)?;
    }

    process_activations(&mut state, spec)?;

    // To support testnets with Altair enabled from genesis, perform a possible state upgrade here.
    // This must happen *after* deposits and activations are processed or the calculation of sync
    // committees during the upgrade will fail. It's a bit cheeky to do this instead of having
    // separate Altair genesis initialization logic, but it turns out that our
    // use of `BeaconBlock::empty` in `BeaconState::new` is sufficient to correctly initialise
    // the `latest_block_header` as per:
    // https://github.com/ethereum/eth2.0-specs/pull/2323
    if spec
        .altair_fork_epoch
        .is_some_and(|fork_epoch| fork_epoch == E::genesis_epoch())
    {
        upgrade_to_altair(&mut state, spec)?;

        state.fork_mut().previous_version = spec.altair_fork_version;
    }

    // Similarly, perform an upgrade to the merge if configured from genesis.
    if spec
        .bellatrix_fork_epoch
        .is_some_and(|fork_epoch| fork_epoch == E::genesis_epoch())
    {
        // this will set state.latest_execution_payload_header = ExecutionPayloadHeaderBellatrix::default()
        upgrade_to_bellatrix(&mut state, spec)?;

        // Remove intermediate Altair fork from `state.fork`.
        state.fork_mut().previous_version = spec.bellatrix_fork_version;

        // Override latest execution payload header.
        // See https://github.com/ethereum/consensus-specs/blob/v1.1.0/specs/bellatrix/beacon-chain.md#testing
        if let Some(ExecutionPayloadHeader::Bellatrix(ref header)) = execution_payload_header {
            *state.latest_execution_payload_header_bellatrix_mut()? = header.clone();
        }
    }

    // Upgrade to capella if configured from genesis
    if spec
        .capella_fork_epoch
        .is_some_and(|fork_epoch| fork_epoch == E::genesis_epoch())
    {
        upgrade_to_capella(&mut state, spec)?;

        // Remove intermediate Bellatrix fork from `state.fork`.
        state.fork_mut().previous_version = spec.capella_fork_version;

        // Override latest execution payload header.
        // See https://github.com/ethereum/consensus-specs/blob/dev/specs/capella/beacon-chain.md#testing
        if let Some(ExecutionPayloadHeader::Capella(ref header)) = execution_payload_header {
            *state.latest_execution_payload_header_capella_mut()? = header.clone();
        }
    }

    // Upgrade to deneb if configured from genesis
    if spec
        .deneb_fork_epoch
        .is_some_and(|fork_epoch| fork_epoch == E::genesis_epoch())
    {
        upgrade_to_deneb(&mut state, spec)?;

        // Remove intermediate Capella fork from `state.fork`.
        state.fork_mut().previous_version = spec.deneb_fork_version;

        // Override latest execution payload header.
        // See https://github.com/ethereum/consensus-specs/blob/dev/specs/deneb/beacon-chain.md#testing
        if let Some(ExecutionPayloadHeader::Deneb(ref header)) = execution_payload_header {
            *state.latest_execution_payload_header_deneb_mut()? = header.clone();
        }
    }

    // Upgrade to electra if configured from genesis.
    if spec
        .electra_fork_epoch
        .is_some_and(|fork_epoch| fork_epoch == E::genesis_epoch())
    {
        let post = upgrade_state_to_electra(&mut state, Epoch::new(0), Epoch::new(0), spec)?;
        state = post;

        // Remove intermediate Deneb fork from `state.fork`.
        state.fork_mut().previous_version = spec.electra_fork_version;

        // The spec tests will expect that the sync committees are
        // calculated using the electra value for MAX_EFFECTIVE_BALANCE when
        // calling `initialize_beacon_state_from_eth1()`. But the sync committees
        // are actually calcuated back in `upgrade_to_altair()`. We need to
        // re-calculate the sync committees here now that the state is `Electra`
        let sync_committee = Arc::new(state.get_next_sync_committee(spec)?);
        *state.current_sync_committee_mut()? = sync_committee.clone();
        *state.next_sync_committee_mut()? = sync_committee;

        // Override latest execution payload header.
        // See https://github.com/ethereum/consensus-specs/blob/dev/specs/capella/beacon-chain.md#testing
        if let Some(ExecutionPayloadHeader::Electra(ref header)) = execution_payload_header {
            *state.latest_execution_payload_header_electra_mut()? = header.clone();
        }
    }

    // Upgrade to fulu if configured from genesis.
    if spec
        .fulu_fork_epoch
        .is_some_and(|fork_epoch| fork_epoch == E::genesis_epoch())
    {
        upgrade_to_fulu(&mut state, spec)?;

        // Remove intermediate Electra fork from `state.fork`.
        state.fork_mut().previous_version = spec.fulu_fork_version;

        // Override latest execution payload header.
        if let Some(ExecutionPayloadHeader::Fulu(ref header)) = execution_payload_header {
            *state.latest_execution_payload_header_fulu_mut()? = header.clone();
        }
    }

    // Upgrade to gloas if configured from genesis.
    if spec
        .gloas_fork_epoch
        .is_some_and(|fork_epoch| fork_epoch == E::genesis_epoch())
    {
        upgrade_to_gloas(&mut state, GloasVerificationContext::FullVerification, spec)?;

        // Remove intermediate Fulu fork from `state.fork`.
        state.fork_mut().previous_version = spec.gloas_fork_version;

        // The genesis block's bid must have block_hash = 0x00 per spec (empty payload).
        // Retain the EL genesis hash in latest_block_hash and parent_block_hash so the
        // first post-genesis proposer can build on the correct EL head. This runs on the
        // Gloas genesis state; a later Heze upgrade carries these fields forward.
        let bid = state.latest_execution_payload_bid_mut()?;
        let el_genesis_hash = bid.block_hash;
        bid.parent_block_hash = el_genesis_hash;
        bid.block_hash = ExecutionBlockHash::default();
    }

    // Upgrade to heze if configured from genesis.
    if spec
        .heze_fork_epoch
        .is_some_and(|fork_epoch| fork_epoch == E::genesis_epoch())
    {
        upgrade_to_heze(&mut state, spec)?;

        // Remove intermediate Gloas fork from `state.fork`.
        state.fork_mut().previous_version = spec.heze_fork_version;
    }

    // Upgrade to pq if configured from genesis.
    if spec
        .pq_fork_epoch
        .is_some_and(|fork_epoch| fork_epoch == E::genesis_epoch())
    {
        upgrade_to_pq(&mut state, spec)?;

        // Remove intermediate Heze fork from `state.fork`.
        state.fork_mut().previous_version = spec.pq_fork_version;

        initialize_pq_genesis(&mut state, pq_data, spec)?;
    }

    // From Gloas onwards the genesis block body embeds `state.latest_execution_payload_bid`
    // (see `genesis_block`), so `latest_block_header.body_root` must be computed against the
    // final genesis fork, after every upgrade has run
    if state.fork_name_unchecked().gloas_enabled() {
        let genesis_body_root = genesis_block(&state, spec)?.body_root();
        state.latest_block_header_mut().body_root = genesis_body_root;
    }

    // Now that we have our validators, initialize the caches (including the committees)
    state.build_caches(spec)?;

    // Set genesis validators root for domain separation and chain versioning
    *state.genesis_validators_root_mut() = state.update_validators_tree_hash_cache()?;

    Ok(state)
}

/// Completes a genesis state at the Pq fork.
///
/// - The validator at index `i` gets the XMSS public key and the VRF root of `pq_data[i]`, an
///   XMSS public key followed by a VRF root.
/// - The attesting sets of the genesis epoch and of the one after it have the same core and no
///   orbit: the validators that are active and not slashed, up to `CORE_SIZE`, largest
///   effective balance first and ties by lowest index.
/// - The PTC window and the proposer lookahead are computed again: committees are drawn from
///   the attesting set, the payload timeliness committees have `PTC_SIZE_PQ` members, and
///   proposers are drawn from every validator that is active and not slashed.
pub fn initialize_pq_genesis<E: EthSpec>(
    state: &mut BeaconState<E>,
    pq_data: &[ValidatorPqData],
    spec: &ChainSpec,
) -> Result<(), BlockProcessingError> {
    let current_epoch = state.current_epoch();
    let validator_count = state.validators().len();

    for (validator_index, pq_data) in pq_data.iter().take(validator_count).enumerate() {
        let xmss_pubkey = pq_data_xmss_pubkey(pq_data).ok_or(
            BeaconStateError::InvalidValidatorPubkey(ssz::DecodeError::InvalidByteLength {
                len: pq_data.len(),
                expected: xmss::XMSS_PUBLIC_KEY_BYTES_LEN,
            }),
        )?;
        let vrf_root = pq_data_vrf_root(pq_data).unwrap_or_default();
        let validator = state.get_validator_mut(validator_index)?;
        validator.pubkey = xmss_deposit_pubkey(&xmss_pubkey);
        validator.vrf_root = vrf_root;
    }

    let mut ranked = state
        .get_attesting_candidates(current_epoch)
        .into_iter()
        .map(|validator_index| {
            Ok((
                Reverse(state.get_effective_balance(validator_index)?),
                validator_index as u64,
            ))
        })
        .collect::<Result<Vec<_>, BeaconStateError>>()?;
    ranked.sort_unstable();
    ranked.truncate(spec.core_size as usize);
    let mut core = ranked
        .into_iter()
        .map(|(_, validator_index)| validator_index)
        .collect::<Vec<_>>();
    core.sort_unstable();
    let core = AttestingSetIndices::<E>::new(core).map_err(BeaconStateError::SszTypesError)?;
    for epoch in [current_epoch, current_epoch.safe_add(1)?] {
        state.set_attesting_set(AttestingSet {
            epoch,
            core: core.clone(),
            orbit: AttestingSetIndices::<E>::default(),
            orbit_candidate_count: 0,
        })?;
    }

    // The caches built so far count every active validator.
    state.drop_all_caches()?;
    state.build_caches(spec)?;

    // One epoch of empty committees for the previous epoch, then those of the current epoch
    // through the lookahead.
    let slots_per_epoch = E::slots_per_epoch() as usize;
    let mut ptc_window = vec![FixedVector::<u64, E::PtcSizePq>::from_elem(0); slots_per_epoch];
    let mut proposer_lookahead = Vec::with_capacity(E::proposer_lookahead_slots());
    for i in 0..=spec.min_seed_lookahead.as_u64() {
        let epoch = current_epoch.safe_add(i)?;
        let committee_cache = state.initialize_committee_cache_for_lookahead(epoch, spec)?;
        for slot in epoch.slot_iter(E::slots_per_epoch()) {
            let ptc = state.compute_ptc_with_cache(slot, &committee_cache, spec)?;
            ptc_window.push(FixedVector::new(
                ptc.into_iter().map(|index| index as u64).collect(),
            )?);
        }
        proposer_lookahead.extend(
            state
                .compute_beacon_proposer_indices(epoch, spec)?
                .into_iter()
                .map(|index| index as u64),
        );
    }
    *state.ptc_window_pq_mut()? = milhouse::Vector::new(ptc_window)?;
    *state.proposer_lookahead_mut()? = milhouse::Vector::new(proposer_lookahead)?;

    Ok(())
}

/// Create an unsigned genesis `BeaconBlock`.
///
/// Per spec, the genesis block body is empty (all default fields) except from Gloas
/// onwards, where `body.signed_execution_payload_bid.message` is initialised from
/// `state.latest_execution_payload_bid` so that the first post-genesis proposer can
/// build on the correct execution layer head.
///
/// `state.latest_block_header.body_root` is set from this same block's body, so the
/// two must stay in sync.
pub fn genesis_block<E: EthSpec>(
    state: &BeaconState<E>,
    spec: &ChainSpec,
) -> Result<BeaconBlock<E>, BeaconStateError> {
    let mut block = BeaconBlock::empty(spec);
    if let Ok(bid) = block.body_mut().execution_payload_bid_mut() {
        *bid = state.latest_execution_payload_bid()?.clone();
    }
    Ok(block)
}

/// Determine whether a candidate genesis state is suitable for starting the chain.
pub fn is_valid_genesis_state<E: EthSpec>(state: &BeaconState<E>, spec: &ChainSpec) -> bool {
    state
        .get_active_validator_indices(E::genesis_epoch(), spec)
        .is_ok_and(|active_validators| {
            state.genesis_time() >= spec.min_genesis_time
                && active_validators.len() as u64 >= spec.min_genesis_active_validator_count
        })
}

/// Activate genesis validators, if their balance is acceptable.
pub fn process_activations<E: EthSpec>(
    state: &mut BeaconState<E>,
    spec: &ChainSpec,
) -> Result<(), BeaconStateError> {
    let (mut validators, balances, _) =
        state.validators_and_balances_and_progressive_balances_mut();
    let mut validators_iter = validators.iter_cow();
    while let Some((index, validator)) = validators_iter.next_cow() {
        let validator = validator.into_mut()?;
        let balance = balances
            .get(index)
            .copied()
            .ok_or(BeaconStateError::BalancesOutOfBounds(index))?;
        validator.effective_balance = std::cmp::min(
            balance.safe_sub(balance.safe_rem(spec.effective_balance_increment)?)?,
            spec.max_effective_balance,
        );
        if validator.effective_balance == spec.max_effective_balance {
            validator.activation_eligibility_epoch = E::genesis_epoch();
            validator.activation_epoch = E::genesis_epoch();
        }
    }
    Ok(())
}

/// Returns the `state.genesis_time` for the corresponding `eth1_timestamp`.
///
/// Does _not_ ensure that the time is greater than `MIN_GENESIS_TIME`.
///
/// Spec v0.12.1
pub fn eth2_genesis_time(eth1_timestamp: u64, spec: &ChainSpec) -> Result<u64, ArithError> {
    eth1_timestamp.safe_add(spec.genesis_delay)
}
