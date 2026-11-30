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
use std::sync::Arc;
use tree_hash::TreeHash;
use types::*;

/// Initialize a `BeaconState` from genesis data.
pub fn initialize_beacon_state_from_eth1<E: EthSpec>(
    eth1_block_hash: Hash256,
    eth1_timestamp: u64,
    deposits: Vec<Deposit>,
    execution_payload_header: Option<ExecutionPayloadHeader<E>>,
    spec: &ChainSpec,
) -> Result<BeaconState<E>, BlockProcessingError> {
    if spec.fork_name_at_slot::<E>(spec.genesis_slot) == ForkName::Pq {
        return Err(BeaconStateError::PqUnsupported("initialize_beacon_state_from_eth1").into());
    }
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
        state.eth1_data_mut().deposit_root = deposit_tree.root();
        let Deposit { proof, data } = deposit;
        apply_deposit(&mut state, data, Some(proof), true, spec)?;
    }

    complete_genesis_upgrades(state, execution_payload_header, spec)
}

/// A funded validator whose keys are supplied directly by the PQ genesis builder.
pub struct PqGenesisValidator {
    pub pubkey: XmssPublicKey,
    pub vrf_root: Hash256,
    pub withdrawal_credentials: Hash256,
    pub balance: u64,
}

/// Build PQ genesis with an already-keyed registry and an empty deposit contract.
pub fn initialize_pq_genesis<E: EthSpec>(
    eth1_block_hash: Hash256,
    genesis_time: u64,
    validators: Vec<PqGenesisValidator>,
    execution_payload_header: Option<ExecutionPayloadHeader<E>>,
    spec: &ChainSpec,
) -> Result<BeaconState<E>, BlockProcessingError> {
    if spec.fork_name_at_slot::<E>(spec.genesis_slot) != ForkName::Pq {
        return Err(BeaconStateError::IncorrectStateVariant.into());
    }
    let el_hash = execution_payload_header
        .as_ref()
        .map_or(eth1_block_hash, |header| header.block_hash().0);
    let eth1_data = Eth1Data {
        deposit_root: DepositDataTree::create(&[], 0, DEPOSIT_TREE_DEPTH).root(),
        deposit_count: 0,
        block_hash: el_hash,
    };
    let mut state = BeaconState::new(genesis_time, eth1_data, spec);
    state.fill_randao_mixes_with(el_hash)?;
    for validator in validators {
        state.add_validator_to_registry(
            validator.pubkey,
            validator.vrf_root,
            validator.withdrawal_credentials,
            validator.balance,
            spec,
        )?;
    }
    complete_genesis_upgrades(state, execution_payload_header, spec)
}

fn complete_genesis_upgrades<E: EthSpec>(
    mut state: BeaconState<E>,
    execution_payload_header: Option<ExecutionPayloadHeader<E>>,
    spec: &ChainSpec,
) -> Result<BeaconState<E>, BlockProcessingError> {
    process_activations(&mut state, spec)?;
    let active = state
        .get_active_validator_indices(E::genesis_epoch(), spec)?
        .len();
    spec.validate_pq_committee_genesis::<E>(active)
        .map_err(BeaconStateError::InvalidPqCommitteeConfig)?;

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
        if spec.fork_name_at_slot::<E>(spec.genesis_slot) != ForkName::Pq {
            let sync_committee = Arc::new(state.get_next_sync_committee(spec)?);
            *state.current_sync_committee_mut()? = sync_committee.clone();
            *state.next_sync_committee_mut()? = sync_committee;
        }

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
        // Gloas genesis state; a later Pq or Heze upgrade carries these fields forward.
        let bid = state.latest_execution_payload_bid_gloas_mut()?;
        let el_genesis_hash = bid.block_hash;
        bid.parent_block_hash = el_genesis_hash;
        bid.block_hash = ExecutionBlockHash::default();
    }

    // Upgrade to pq if configured from genesis. Heze builds on Gloas, not on Pq: when both are
    // configured from genesis the state goes from Gloas to Heze directly.
    if spec
        .pq_fork_epoch
        .is_some_and(|fork_epoch| fork_epoch == E::genesis_epoch())
        && spec
            .heze_fork_epoch
            .is_none_or(|fork_epoch| fork_epoch != E::genesis_epoch())
    {
        upgrade_to_pq(&mut state, spec)?;

        // PQ genesis uses the Gloas version as its previous version.
        let el_genesis_hash = ExecutionBlockHash::from_root(state.eth1_data().block_hash);
        *state.latest_block_hash_mut()? = el_genesis_hash;
        let bid = state.latest_execution_payload_bid_gloas_mut()?;
        bid.parent_block_hash = el_genesis_hash;
        bid.execution_requests_root = ExecutionRequestsPq::<E>::default().tree_hash_root();
        *state.deposit_requests_start_index_mut()? = 0;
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
    match &mut block {
        BeaconBlock::Base(_)
        | BeaconBlock::Altair(_)
        | BeaconBlock::Bellatrix(_)
        | BeaconBlock::Capella(_)
        | BeaconBlock::Deneb(_)
        | BeaconBlock::Electra(_)
        | BeaconBlock::Fulu(_) => {}
        BeaconBlock::Gloas(gloas_block) => {
            gloas_block.body.signed_execution_payload_bid.message =
                state.latest_execution_payload_bid_gloas()?.clone();
        }
        BeaconBlock::Pq(pq_block) => {
            pq_block.body.signed_execution_payload_bid.message =
                state.latest_execution_payload_bid_gloas()?.clone();
        }
        BeaconBlock::Heze(heze_block) => {
            heze_block.body.signed_execution_payload_bid.message =
                state.latest_execution_payload_bid_heze()?.clone();
        }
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

/// Validate an externally generated experiment genesis, including its geometry-dependent window.
/// This is setup-only: later changes to the active set must not alter the configured schedule.
pub fn validate_pq_rotation_genesis<E: EthSpec>(
    state: &BeaconState<E>,
    spec: &ChainSpec,
) -> Result<(), String> {
    spec.validate_pq_committee_config::<E>()?;
    if spec.x_committee_counts.is_empty() {
        return Ok(());
    }
    if state.slot() != spec.genesis_slot || state.fork_name_unchecked() != ForkName::Pq {
        return Err("Committee rotation requires a PQ genesis state".into());
    }
    let active = state
        .get_active_validator_indices(E::genesis_epoch(), spec)
        .map_err(|e| format!("Invalid genesis active set: {e:?}"))?
        .len();
    spec.validate_pq_committee_genesis::<E>(active)?;
    let mut expected = state.clone();
    expected
        .drop_all_caches()
        .map_err(|e| format!("Cannot reset genesis caches: {e:?}"))?;
    crate::pq::initialize_aggregation_committee_window(&mut expected, spec)
        .map_err(|e| format!("Cannot compute experiment genesis aggregation window: {e:?}"))?;
    if expected
        .as_pq()
        .map_err(|e| format!("{e:?}"))?
        .aggregation_committee_window
        != state
            .as_pq()
            .map_err(|e| format!("{e:?}"))?
            .aggregation_committee_window
    {
        return Err(
            "Genesis aggregation committee window does not match X_COMMITTEE_COUNTS".into(),
        );
    }
    Ok(())
}
