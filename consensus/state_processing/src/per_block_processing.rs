use crate::consensus_context::ConsensusContext;
use errors::{
    BlockOperationError, BlockProcessingError, ExecutionPayloadBidInvalid, HeaderInvalid,
};
use rayon::prelude::*;
use safe_arith::{ArithError, SafeArith};
use signature_sets::{
    block_proposal_signature_set, execution_payload_bid_signature_set,
    get_builder_pubkey_from_state, get_pubkey_from_state, randao_signature_set,
};
use ssz_types::ProgressiveVariableList;
use std::borrow::Cow;
use tree_hash::TreeHash;
use typenum::Unsigned;
use types::{
    consts::gloas::{BUILDER_INDEX_SELF_BUILD, PAYLOAD_BUILDER_VERSION},
    *,
};

pub use self::verify_attester_slashing::{
    get_slashable_indices, get_slashable_indices_modular, verify_attester_slashing,
};
pub use self::verify_proposer_slashing::verify_proposer_slashing;
pub use altair::sync_committee::process_sync_aggregate;
pub use block_signature_verifier::{BlockSignatureVerifier, ParallelSignatureSets};
pub use is_valid_indexed_attestation::is_valid_indexed_attestation;
pub use is_valid_indexed_payload_attestation::is_valid_indexed_payload_attestation;
pub use process_operations::process_operations;
pub use verify_attestation::{
    verify_attestation_for_block_inclusion, verify_attestation_for_state,
};
pub use verify_bls_to_execution_change::verify_bls_to_execution_change;
pub use verify_deposit::{
    get_existing_validator_index, is_valid_deposit_signature, is_valid_deposit_signature_batch,
    verify_deposit_merkle_proof,
};
pub use verify_exit::verify_exit;
pub use withdrawals::get_expected_withdrawals;

pub mod altair;
pub mod block_signature_verifier;
pub mod builder;
pub mod deneb;
pub mod errors;
mod is_valid_indexed_attestation;
mod is_valid_indexed_payload_attestation;
pub mod process_operations;
pub mod signature_sets;
pub mod tests;
mod verify_attestation;
mod verify_attester_slashing;
mod verify_bls_to_execution_change;
mod verify_deposit;
mod verify_exit;
mod verify_payload_attestation;
mod verify_proposer_slashing;
pub mod withdrawals;

use crate::common::update_progressive_balances_cache::{
    initialize_progressive_balances_cache, update_progressive_balances_metrics,
};
use crate::epoch_cache::initialize_epoch_cache;
#[cfg(feature = "arbitrary")]
use arbitrary::Arbitrary;
use tracing::instrument;

/// The strategy to be used when validating the block's signatures.
#[cfg_attr(feature = "arbitrary", derive(Arbitrary))]
#[derive(PartialEq, Clone, Copy, Debug)]
pub enum BlockSignatureStrategy {
    /// Do not validate any signature. Use with caution.
    NoVerification,
    /// Validate each signature individually, as its object is being processed.
    VerifyIndividual,
    /// Validate only the randao reveal signature.
    VerifyRandao,
    /// Verify all signatures in bulk at the beginning of block processing.
    VerifyBulk,
}

/// The strategy to be used when validating the block's signatures.
#[cfg_attr(feature = "arbitrary", derive(Arbitrary))]
#[derive(PartialEq, Clone, Copy)]
pub enum VerifySignatures {
    /// Validate all signatures encountered.
    True,
    /// Do not validate any signature. Use with caution.
    False,
}

impl VerifySignatures {
    pub fn is_true(self) -> bool {
        self == VerifySignatures::True
    }
}

/// Control verification of the latest block header.
#[cfg_attr(feature = "arbitrary", derive(Arbitrary))]
#[derive(PartialEq, Clone, Copy)]
pub enum VerifyBlockRoot {
    True,
    False,
}

/// Updates the state for a new block, whilst validating that the block is valid, optionally
/// checking the block proposer signature.
///
/// Returns `Ok(())` if the block is valid and the state was successfully updated. Otherwise
/// returns an error describing why the block was invalid or how the function failed to execute.
///
/// If `block_root` is `Some`, this root is used for verification of the proposer's signature. If it
/// is `None` the signing root is computed from scratch. This parameter only exists to avoid
/// re-calculating the root when it is already known. Note `block_root` should be equal to the
/// tree hash root of the block, NOT the signing root of the block. This function takes
/// care of mixing in the domain.
#[instrument(skip_all)]
pub fn per_block_processing<E: EthSpec, Payload: AbstractExecPayload<E>>(
    state: &mut BeaconState<E>,
    signed_block: &SignedBeaconBlock<E, Payload>,
    block_signature_strategy: BlockSignatureStrategy,
    verify_block_root: VerifyBlockRoot,
    ctxt: &mut ConsensusContext<E>,
    spec: &ChainSpec,
) -> Result<(), BlockProcessingError> {
    let block = signed_block.message();

    // Verify that the `SignedBeaconBlock` instantiation matches the fork at `signed_block.slot()`.
    let fork_name = signed_block
        .fork_name(spec)
        .map_err(BlockProcessingError::InconsistentBlockFork)?;

    // Verify that the `BeaconState` instantiation matches the fork at `state.slot()`.
    state
        .fork_name(spec)
        .map_err(BlockProcessingError::InconsistentStateFork)?;

    if fork_name.izar_enabled() {
        process_operations::validate_izar_attestation_counts(block.body())?;
    }

    // Process deferred execution requests from the parent's envelope.
    if fork_name.gloas_enabled() {
        process_parent_execution_payload(state, block, spec)?;
    }

    // Build epoch cache if it hasn't already been built, or if it is no longer valid
    initialize_epoch_cache(state, spec)?;
    initialize_progressive_balances_cache(state, spec)?;
    state.build_slashings_cache()?;

    let verify_signatures = match block_signature_strategy {
        BlockSignatureStrategy::VerifyBulk if fork_name.izar_enabled() => VerifySignatures::True,
        BlockSignatureStrategy::VerifyBulk => {
            // Verify all signatures in the block at once.
            block_verify!(
                BlockSignatureVerifier::verify_entire_block(
                    state,
                    |i| get_pubkey_from_state(state, i),
                    |pk_bytes| pk_bytes.decompress().ok().map(Cow::Owned),
                    signed_block,
                    ctxt,
                    spec
                )
                .is_ok(),
                BlockProcessingError::BulkSignatureVerificationFailed
            );
            VerifySignatures::False
        }
        BlockSignatureStrategy::VerifyIndividual => VerifySignatures::True,
        BlockSignatureStrategy::NoVerification => VerifySignatures::False,
        BlockSignatureStrategy::VerifyRandao => VerifySignatures::False,
    };

    let proposer_index = process_block_header(
        state,
        block.temporary_block_header(),
        verify_block_root,
        ctxt,
        spec,
    )?;

    if verify_signatures.is_true() {
        verify_block_signature(state, signed_block, ctxt, spec)?;
    }

    let verify_randao = if let BlockSignatureStrategy::VerifyRandao = block_signature_strategy {
        VerifySignatures::True
    } else {
        verify_signatures
    };
    // Ensure the current and previous epoch committee caches are built.
    state.build_committee_cache(RelativeEpoch::Previous, spec)?;
    state.build_committee_cache(RelativeEpoch::Current, spec)?;

    let mut parent_slot = None;
    // The call to the `process_execution_payload` must happen before the call to the
    // `process_randao` as the former depends on the `randao_mix` computed with the reveal of the
    // previous block.
    if is_execution_enabled(state, block.body()) {
        let body = block.body();
        if state.fork_name_unchecked().gloas_enabled() {
            withdrawals::gloas::process_withdrawals::<E>(state, spec)?;
            let signed_bid = block.body().signed_execution_payload_bid()?;
            parent_slot = Some(state.latest_execution_payload_bid()?.slot);
            process_execution_payload_bid(state, signed_bid, verify_signatures, spec)?;
        } else {
            if state.fork_name_unchecked().capella_enabled() {
                withdrawals::capella_electra::process_withdrawals::<E, Payload>(
                    state,
                    body.execution_payload()?,
                    spec,
                )?;
            }
            process_execution_payload::<E, Payload>(state, body, spec)?;
        }
    }

    process_randao(state, block, verify_randao, ctxt, spec)?;
    if !state.fork_name_unchecked().heze_enabled() {
        process_eth1_data(state, block.body().eth1_data()?)?;
    }
    process_operations(
        state,
        block.body(),
        verify_signatures,
        parent_slot,
        ctxt,
        spec,
    )?;

    if let Ok(sync_aggregate) = block.body().sync_aggregate() {
        process_sync_aggregate(
            state,
            sync_aggregate,
            proposer_index,
            verify_signatures,
            spec,
        )?;
    }

    if is_progressive_balances_enabled(state) {
        update_progressive_balances_metrics(state.progressive_balances_cache())?;
    }

    Ok(())
}

/// Processes the block header, returning the proposer index.
pub fn process_block_header<E: EthSpec>(
    state: &mut BeaconState<E>,
    block_header: BeaconBlockHeader,
    verify_block_root: VerifyBlockRoot,
    ctxt: &mut ConsensusContext<E>,
    spec: &ChainSpec,
) -> Result<u64, BlockOperationError<HeaderInvalid>> {
    // Verify that the slots match
    verify!(
        block_header.slot == state.slot(),
        HeaderInvalid::StateSlotMismatch
    );

    // Verify that the block is newer than the latest block header
    verify!(
        block_header.slot > state.latest_block_header().slot,
        HeaderInvalid::OlderThanLatestBlockHeader {
            block_slot: block_header.slot,
            latest_block_header_slot: state.latest_block_header().slot,
        }
    );

    // Verify that proposer index is the correct index
    let proposer_index = block_header.proposer_index;
    let state_proposer_index = ctxt.get_proposer_index(state, spec)?;
    verify!(
        proposer_index == state_proposer_index,
        HeaderInvalid::ProposerIndexMismatch {
            block_proposer_index: proposer_index,
            state_proposer_index,
        }
    );

    if verify_block_root == VerifyBlockRoot::True {
        let expected_previous_block_root = state.latest_block_header().tree_hash_root();
        verify!(
            block_header.parent_root == expected_previous_block_root,
            HeaderInvalid::ParentBlockRootMismatch {
                state: expected_previous_block_root,
                block: block_header.parent_root,
            }
        );
    }

    state
        .slashings_cache_mut()
        .update_latest_block_slot(block_header.slot);
    *state.latest_block_header_mut() = block_header;

    // Verify proposer is not slashed
    verify!(
        !state
            .get_validator_record(proposer_index as usize)?
            .slashed(),
        HeaderInvalid::ProposerSlashed(proposer_index)
    );

    Ok(proposer_index)
}

/// Verifies the signature of a block.
///
/// Spec v0.12.1
pub fn verify_block_signature<E: EthSpec, Payload: AbstractExecPayload<E>>(
    state: &BeaconState<E>,
    block: &SignedBeaconBlock<E, Payload>,
    ctxt: &mut ConsensusContext<E>,
    spec: &ChainSpec,
) -> Result<(), BlockOperationError<HeaderInvalid>> {
    let block_root = Some(ctxt.get_current_block_root(block)?);
    let index = ctxt.get_proposer_index(state, spec)?;
    if state.fork_name_unchecked().izar_enabled() {
        let proposer = state.get_validator_record(index as usize)?;
        verify!(
            block.verify_signature(
                block_root,
                proposer.pubkey_xmss()?,
                &state.fork(),
                state.genesis_validators_root(),
                spec
            )?,
            HeaderInvalid::ProposalSignatureInvalid
        );
        return Ok(());
    }
    let proposer_index = Some(index);
    verify!(
        block_proposal_signature_set(
            state,
            |i| get_pubkey_from_state(state, i),
            block,
            block_root,
            proposer_index,
            spec
        )?
        .verify(),
        HeaderInvalid::ProposalSignatureInvalid
    );

    Ok(())
}

/// Verifies the `randao_reveal` against the block's proposer pubkey and updates
/// `state.latest_randao_mixes`.
pub fn process_randao<E: EthSpec, Payload: AbstractExecPayload<E>>(
    state: &mut BeaconState<E>,
    block: BeaconBlockRef<'_, E, Payload>,
    verify_signatures: VerifySignatures,
    ctxt: &mut ConsensusContext<E>,
    spec: &ChainSpec,
) -> Result<(), BlockProcessingError> {
    if state.fork_name_unchecked().izar_enabled() {
        return process_izar_randao(state, block.body().randao_reveal_izar()?, spec);
    }

    if verify_signatures.is_true() {
        // Verify RANDAO reveal signature.
        let proposer_index = ctxt.get_proposer_index(state, spec)?;
        block_verify!(
            randao_signature_set(
                state,
                |i| get_pubkey_from_state(state, i),
                block,
                Some(proposer_index),
                spec
            )?
            .verify(),
            BlockProcessingError::RandaoSignatureInvalid
        );
    }

    // Update the current epoch RANDAO mix.
    state.update_randao_mix(state.current_epoch(), block.body().randao_reveal()?)?;

    Ok(())
}

/// Verify the Izar proposer reveal for the state slot and mix its secret into the epoch RANDAO.
pub fn process_izar_randao<E: EthSpec>(
    state: &mut BeaconState<E>,
    proof: &types::xmss_ext::VrfProof,
    spec: &ChainSpec,
) -> Result<(), BlockProcessingError> {
    let slot = state.slot();
    let proposer = state.get_beacon_proposer_index(slot, spec)?;
    verify_izar_vrf(state, proposer, slot, proof)?;

    let epoch = state.current_epoch();
    let previous_mix = state.get_randao_mix(epoch)?;
    let mut input = [0; 76];
    let (mix, remainder) = input.split_at_mut(32);
    let (secret, domain) = remainder.split_at_mut(40);
    mix.copy_from_slice(previous_mix.as_slice());
    secret.copy_from_slice(proof[0].as_slice());
    domain.copy_from_slice(&spec.get_domain_constant(Domain::Randao).to_le_bytes());
    let updated_mix = Hash256::from_slice(&ethereum_hashing::hash(&input));
    state.set_randao_mix(epoch, updated_mix)?;
    Ok(())
}

fn verify_izar_vrf<E: EthSpec>(
    state: &BeaconState<E>,
    proposer: usize,
    slot: Slot,
    proof: &types::xmss_ext::VrfProof,
) -> Result<(), BlockProcessingError> {
    let root = state.get_validator_record(proposer)?.vrf_root()?;
    let proof: lean_vrf::VrfProof = std::array::from_fn(|index| proof[index].0);
    block_verify!(
        lean_vrf::verify_vrf_proof(&root.0, slot.as_u64(), &proof),
        BlockProcessingError::RandaoSignatureInvalid
    );
    Ok(())
}

/// Update the `state.eth1_data_votes` based upon the `eth1_data` provided.
pub fn process_eth1_data<E: EthSpec>(
    state: &mut BeaconState<E>,
    eth1_data: &Eth1Data,
) -> Result<(), BeaconStateError> {
    if let Some(new_eth1_data) = get_new_eth1_data(state, eth1_data)? {
        *state.eth1_data_mut()? = new_eth1_data;
    }

    state.eth1_data_votes_mut()?.push(eth1_data.clone())?;

    Ok(())
}

/// Returns `Ok(Some(eth1_data))` if adding the given `eth1_data` to `state.eth1_data_votes` would
/// result in a change to `state.eth1_data`.
pub fn get_new_eth1_data<E: EthSpec>(
    state: &BeaconState<E>,
    eth1_data: &Eth1Data,
) -> Result<Option<Eth1Data>, BeaconStateError> {
    let num_votes = state
        .eth1_data_votes()?
        .iter()
        .filter(|vote| *vote == eth1_data)
        .count();

    // The +1 is to account for the `eth1_data` supplied to the function.
    if num_votes.safe_add(1)?.safe_mul(2)? > E::SlotsPerEth1VotingPeriod::to_usize() {
        Ok(Some(eth1_data.clone()))
    } else {
        Ok(None)
    }
}

/// Performs *partial* verification of the `payload`.
///
/// The verification is partial, since the execution payload is not verified against an execution
/// engine. That is expected to be performed by an upstream function.
///
/// ## Specification
///
/// Contains a partial set of checks from the `process_execution_payload` function:
///
/// https://github.com/ethereum/consensus-specs/blob/v1.1.5/specs/merge/beacon-chain.md#process_execution_payload
pub fn partially_verify_execution_payload<E: EthSpec, Payload: AbstractExecPayload<E>>(
    state: &BeaconState<E>,
    block_slot: Slot,
    body: BeaconBlockBodyRef<E, Payload>,
    spec: &ChainSpec,
) -> Result<(), BlockProcessingError> {
    let payload = body.execution_payload()?;
    if is_merge_transition_complete(state) {
        block_verify!(
            payload.parent_hash() == state.latest_execution_payload_header()?.block_hash(),
            BlockProcessingError::ExecutionHashChainIncontiguous {
                expected: state.latest_execution_payload_header()?.block_hash(),
                found: payload.parent_hash(),
            }
        );
    }
    block_verify!(
        payload.prev_randao() == *state.get_randao_mix(state.current_epoch())?,
        BlockProcessingError::ExecutionRandaoMismatch {
            expected: *state.get_randao_mix(state.current_epoch())?,
            found: payload.prev_randao(),
        }
    );

    let timestamp = compute_timestamp_at_slot(state, block_slot, spec)?;
    block_verify!(
        payload.timestamp() == timestamp,
        BlockProcessingError::ExecutionInvalidTimestamp {
            expected: timestamp,
            found: payload.timestamp(),
        }
    );

    if let Ok(blob_commitments) = body.blob_kzg_commitments() {
        // Verify commitments are under the limit.
        let max_blobs_per_block =
            spec.max_blobs_per_block(block_slot.epoch(E::slots_per_epoch())) as usize;
        block_verify!(
            blob_commitments.len() <= max_blobs_per_block,
            BlockProcessingError::ExecutionInvalidBlobsLen {
                max: max_blobs_per_block,
                actual: blob_commitments.len(),
            }
        );
    }

    Ok(())
}

/// Calls `partially_verify_execution_payload` and then updates the payload header in the `state`.
///
/// ## Specification
///
/// Partially equivalent to the `process_execution_payload` function:
///
/// https://github.com/ethereum/consensus-specs/blob/v1.1.5/specs/merge/beacon-chain.md#process_execution_payload
pub fn process_execution_payload<E: EthSpec, Payload: AbstractExecPayload<E>>(
    state: &mut BeaconState<E>,
    body: BeaconBlockBodyRef<E, Payload>,
    spec: &ChainSpec,
) -> Result<(), BlockProcessingError> {
    partially_verify_execution_payload::<E, Payload>(state, state.slot(), body, spec)?;
    let payload = body.execution_payload()?;
    match state.latest_execution_payload_header_mut()? {
        ExecutionPayloadHeaderRefMut::Bellatrix(header_mut) => {
            match payload.to_execution_payload_header() {
                ExecutionPayloadHeader::Bellatrix(header) => *header_mut = header,
                _ => return Err(BlockProcessingError::IncorrectStateType),
            }
        }
        ExecutionPayloadHeaderRefMut::Capella(header_mut) => {
            match payload.to_execution_payload_header() {
                ExecutionPayloadHeader::Capella(header) => *header_mut = header,
                _ => return Err(BlockProcessingError::IncorrectStateType),
            }
        }
        ExecutionPayloadHeaderRefMut::Deneb(header_mut) => {
            match payload.to_execution_payload_header() {
                ExecutionPayloadHeader::Deneb(header) => *header_mut = header,
                _ => return Err(BlockProcessingError::IncorrectStateType),
            }
        }
        ExecutionPayloadHeaderRefMut::Electra(header_mut) => {
            match payload.to_execution_payload_header() {
                ExecutionPayloadHeader::Electra(header) => *header_mut = header,
                _ => return Err(BlockProcessingError::IncorrectStateType),
            }
        }
        ExecutionPayloadHeaderRefMut::Fulu(header_mut) => {
            match payload.to_execution_payload_header() {
                ExecutionPayloadHeader::Fulu(header) => *header_mut = header,
                _ => return Err(BlockProcessingError::IncorrectStateType),
            }
        }
    }

    Ok(())
}

/// These functions will definitely be called before the merge. Their entire purpose is to check if
/// the merge has happened or if we're on the transition block. Thus we don't want to propagate
/// errors from the `BeaconState` being an earlier variant than `BeaconStateBellatrix` as we'd have to
/// repeatedly write code to treat these errors as false.
/// https://github.com/ethereum/consensus-specs/blob/dev/specs/bellatrix/beacon-chain.md#is_merge_transition_complete
pub fn is_merge_transition_complete<E: EthSpec>(state: &BeaconState<E>) -> bool {
    // TODO(EIP7732): check this cause potuz modified this function for god knows what reason
    if state.fork_name_unchecked().capella_enabled() {
        true
    } else if state.fork_name_unchecked().bellatrix_enabled() {
        // We must check defaultness against the payload header with 0x0 roots, as that's what's meant
        // by `ExecutionPayloadHeader()` in the spec.
        state
            .latest_execution_payload_header()
            .map(|header| !header.is_default_with_zero_roots())
            .unwrap_or(false)
    } else {
        false
    }
}
/// https://github.com/ethereum/consensus-specs/blob/dev/specs/bellatrix/beacon-chain.md#is_merge_transition_block
pub fn is_merge_transition_block<E: EthSpec, Payload: AbstractExecPayload<E>>(
    state: &BeaconState<E>,
    body: BeaconBlockBodyRef<E, Payload>,
) -> bool {
    // For execution payloads in blocks (which may be headers) we must check defaultness against
    // the payload with `transactions_root` equal to the tree hash of the empty list.
    body.execution_payload()
        .map(|payload| {
            !is_merge_transition_complete(state) && !payload.is_default_with_empty_roots()
        })
        .unwrap_or(false)
}
/// https://github.com/ethereum/consensus-specs/blob/dev/specs/bellatrix/beacon-chain.md#is_execution_enabled
pub fn is_execution_enabled<E: EthSpec, Payload: AbstractExecPayload<E>>(
    state: &BeaconState<E>,
    body: BeaconBlockBodyRef<E, Payload>,
) -> bool {
    is_merge_transition_block(state, body) || is_merge_transition_complete(state)
}

/// https://github.com/ethereum/consensus-specs/blob/dev/specs/bellatrix/beacon-chain.md#compute_timestamp_at_slot
pub fn compute_timestamp_at_slot<E: EthSpec>(
    state: &BeaconState<E>,
    block_slot: Slot,
    spec: &ChainSpec,
) -> Result<u64, ArithError> {
    let slots_since_genesis = block_slot.as_u64().safe_sub(spec.genesis_slot.as_u64())?;
    slots_since_genesis
        .safe_mul(spec.get_slot_duration().as_secs())
        .and_then(|since_genesis| state.genesis_time().safe_add(since_genesis))
}

/// Process the parent block's deferred execution payload effects.
///
/// This implements the spec's `process_parent_execution_payload` function, which validates
/// the parent execution requests and delegates to `apply_parent_execution_payload` if the
/// parent block was full. This is called at the beginning of block processing, before
/// `process_block_header`.
///
/// `process_parent_execution_payload` must be called before `process_execution_payload_bid`
/// (which overwrites `state.latest_execution_payload_bid`).
pub fn process_parent_execution_payload<E: EthSpec, Payload: AbstractExecPayload<E>>(
    state: &mut BeaconState<E>,
    block: BeaconBlockRef<'_, E, Payload>,
    spec: &ChainSpec,
) -> Result<(), BlockProcessingError> {
    let bid_parent_block_hash = block.body().execution_payload_bid()?.parent_block_hash;
    let parent_bid = state.latest_execution_payload_bid()?;
    let requests = block.body().parent_execution_requests()?;

    if bid_parent_block_hash != parent_bid.block_hash {
        // Parent was EMPTY -- no execution requests expected
        let empty_requests = ExecutionRequests::empty(requests.fork_name_unchecked())
            .map_err(BlockProcessingError::InconsistentStateFork)?;
        block_verify!(
            requests == empty_requests.to_ref(),
            BlockProcessingError::NonEmptyParentExecutionRequests
        );
        return Ok(());
    }

    let parent_fork = spec.fork_name_at_slot::<E>(parent_bid.slot);
    let requests_root = parent_execution_requests_root(requests, parent_fork)?;

    // Parent was FULL -- verify the bid commitment and apply the payload.
    block_verify!(
        requests_root == parent_bid.execution_requests_root,
        BlockProcessingError::ExecutionRequestsRootMismatch {
            expected: parent_bid.execution_requests_root,
            found: requests_root,
        }
    );

    apply_parent_execution_payload(state, requests, spec)
}

fn parent_execution_requests_root<E: EthSpec>(
    requests: ExecutionRequestsRef<'_, E>,
    parent_fork: ForkName,
) -> Result<Hash256, BlockProcessingError> {
    let root = match requests {
        // [New in Heze:EIP8483]
        ExecutionRequestsRef::Heze(requests) if !parent_fork.heze_enabled() => {
            // Parent was FULL before the fork -- its bid commits to the Gloas type
            block_verify!(
                requests.validator_pq_registrations.is_empty()
                    && requests.builder_pq_registrations.is_empty(),
                BlockProcessingError::PreForkParentPqRegistrationRequests
            );
            ExecutionRequestsGloas::<E> {
                deposits: requests.deposits.clone(),
                withdrawals: requests.withdrawals.clone(),
                consolidations: requests.consolidations.clone(),
                builder_deposits: requests.builder_deposits.clone(),
                builder_exits: requests.builder_exits.clone(),
            }
            .tree_hash_root()
        }
        // A full pre-Izar parent commits to the same request bytes in the Heze container.
        ExecutionRequestsRef::Izar(requests) if !parent_fork.izar_enabled() => {
            block_verify!(
                requests.validator_deposits.is_empty() && requests.builder_deposits.is_empty(),
                BlockProcessingError::PreForkParentPqDepositRequests
            );
            ExecutionRequestsHeze::<E> {
                deposits: requests.deposits.clone(),
                withdrawals: requests.withdrawals.clone(),
                consolidations: requests.consolidations.clone(),
                builder_deposits: ProgressiveVariableList::new(
                    requests.legacy_builder_deposits.to_vec(),
                )?,
                builder_exits: requests.builder_exits.clone(),
                validator_pq_registrations: requests.validator_pq_registrations.clone(),
                builder_pq_registrations: requests.builder_pq_registrations.clone(),
            }
            .tree_hash_root()
        }
        ExecutionRequestsRef::Electra(_)
        | ExecutionRequestsRef::Gloas(_)
        | ExecutionRequestsRef::Heze(_)
        | ExecutionRequestsRef::Izar(_) => requests.tree_hash_root(),
    };
    Ok(root)
}

#[cfg(test)]
mod parent_requests_root_tests {
    use super::*;

    #[test]
    fn izar_child_commits_to_its_parent_request_schema() {
        let heze = ExecutionRequestsHeze::<Spec> {
            builder_deposits: ProgressiveVariableList::new(vec![BuilderDepositRequest {
                pubkey: bls::PublicKeyBytes::empty(),
                withdrawal_credentials: Hash256::repeat_byte(1),
                amount: 32_000_000_000,
                signature: bls::SignatureBytes::empty(),
            }])
            .unwrap(),
            ..Default::default()
        };
        let heze_root = heze.tree_hash_root();
        let mut izar = ExecutionRequestsIzar::<Spec>::try_from(heze).unwrap();
        assert_eq!(
            parent_execution_requests_root(ExecutionRequestsRef::Izar(&izar), ForkName::Heze),
            Ok(heze_root)
        );
        assert_ne!(izar.tree_hash_root(), heze_root);

        izar.validator_deposits = ProgressiveVariableList::new(vec![ValidatorDepositRequest {
            pubkey: xmss::XmssPublicKey::empty(),
            vrf_root: Bytes40::ZERO,
            execution_address: Address::ZERO,
            max_effective_balance: 32_000_000_000,
            amount: 32_000_000_000,
        }])
        .unwrap();
        assert_eq!(
            parent_execution_requests_root(ExecutionRequestsRef::Izar(&izar), ForkName::Heze),
            Err(BlockProcessingError::PreForkParentPqDepositRequests)
        );
        assert_eq!(
            parent_execution_requests_root(ExecutionRequestsRef::Izar(&izar), ForkName::Izar),
            Ok(izar.tree_hash_root())
        );
    }
}

/// Apply the parent execution payload's deferred effects to the state.
///
/// This implements the spec's `apply_parent_execution_payload` function:
/// 1. Queues the builder pending payment from the parent's committed bid
/// 2. Processes deposits, withdrawals, and consolidations from execution requests
/// 3. Updates `execution_payload_availability` and `latest_block_hash`
pub fn apply_parent_execution_payload<E: EthSpec>(
    state: &mut BeaconState<E>,
    requests: ExecutionRequestsRef<'_, E>,
    spec: &ChainSpec,
) -> Result<(), BlockProcessingError> {
    let parent_bid = state.latest_execution_payload_bid()?;
    let parent_slot = parent_bid.slot;
    let parent_value = parent_bid.value;
    let parent_fee_recipient = parent_bid.fee_recipient;
    let parent_builder_index = parent_bid.builder_index;
    let parent_block_hash = parent_bid.block_hash;
    let parent_epoch = parent_slot.epoch(E::slots_per_epoch());

    // The requests have the type of the state's fork, or of the fork before it if the parent is from
    // before the fork.
    let state_fork = state.fork_name_unchecked();
    let requests_fork = requests.fork_name_unchecked();
    if requests_fork != state_fork && Some(requests_fork) != state_fork.previous_fork() {
        return Err(BlockProcessingError::InconsistentStateFork(
            InconsistentFork {
                fork_at_slot: state_fork,
                object_fork: requests_fork,
            },
        ));
    }

    verify_execution_request_list_lengths(requests)?;

    // Settle the builder payment before the requests so a builder exit is rejected while the
    // payment is pending
    if parent_epoch == state.current_epoch() {
        let payment_index = E::slots_per_epoch()
            .safe_add(parent_slot.as_u64().safe_rem(E::slots_per_epoch())?)?
            as usize;
        settle_builder_payment(state, payment_index)?;
    } else if parent_epoch == state.previous_epoch() {
        let payment_index = parent_slot.as_u64().safe_rem(E::slots_per_epoch())? as usize;
        settle_builder_payment(state, payment_index)?;
    } else if parent_value > 0 {
        // Parent is older than previous epoch -- payment entry has already been
        // settled or evicted by process_builder_pending_payments at epoch boundaries.
        // Append the withdrawal directly from the bid.
        state
            .builder_pending_withdrawals_mut()?
            .push(BuilderPendingWithdrawal {
                fee_recipient: parent_fee_recipient,
                amount: parent_value,
                builder_index: parent_builder_index,
            })
            .map_err(|e| BlockProcessingError::BeaconStateError(e.into()))?;
    }

    // The requests use these caches, which are not built yet if the state was loaded from disk.
    state.update_pubkey_cache()?;
    state.build_total_active_balance_cache(spec)?;

    // Process execution requests from the parent's payload in protocol order.
    if state_fork.izar_enabled() {
        for deposit in requests.deposits_gloas()? {
            builder::queue_legacy_deposit_refund(
                state,
                deposit.withdrawal_credentials,
                deposit.amount,
                spec,
            )?;
        }
        process_operations::process_withdrawal_requests(
            state,
            requests.withdrawals_gloas()?,
            spec,
        )?;
        process_operations::process_consolidation_requests(
            state,
            requests.consolidations_gloas()?,
            spec,
        )?;
        let legacy_builder_deposits: &[BuilderDepositRequest] = match requests {
            ExecutionRequestsRef::Izar(requests) => &requests.legacy_builder_deposits,
            _ => requests.legacy_builder_deposits_pre_izar()?,
        };
        for deposit in legacy_builder_deposits {
            builder::queue_legacy_deposit_refund(
                state,
                deposit.withdrawal_credentials,
                deposit.amount,
                spec,
            )?;
        }
        process_operations::process_builder_exit_requests(state, requests.builder_exits()?, spec)?;
        if let ExecutionRequestsRef::Izar(requests) = requests {
            for request in &requests.validator_deposits {
                process_operations::process_izar_validator_deposit_request(state, request)?;
            }
            for request in &requests.builder_deposits {
                process_operations::process_izar_builder_deposit_request(state, request, spec)?;
            }
        }
    } else {
        process_operations::process_deposit_requests(state, requests.deposits_gloas()?, spec)?;
        process_operations::process_withdrawal_requests(
            state,
            requests.withdrawals_gloas()?,
            spec,
        )?;
        process_operations::process_consolidation_requests(
            state,
            requests.consolidations_gloas()?,
            spec,
        )?;
        process_operations::process_builder_deposit_requests(
            state,
            requests.legacy_builder_deposits_pre_izar()?,
            spec,
        )?;
        process_operations::process_builder_exit_requests(state, requests.builder_exits()?, spec)?;
    }
    // [New in Heze:EIP8483] [Removed in Izar:EIP8530]
    if let (ForkName::Heze, ExecutionRequestsRef::Heze(requests)) = (state_fork, requests) {
        process_operations::process_validator_pq_registration_requests(
            state,
            &requests.validator_pq_registrations,
            spec,
        )?;
        process_operations::process_builder_pq_registration_requests(
            state,
            &requests.builder_pq_registrations,
            spec,
        )?;
    }

    // Update execution payload availability for the parent slot
    let availability_index = parent_slot
        .as_usize()
        .safe_rem(E::slots_per_historical_root())?;
    state
        .execution_payload_availability_mut()?
        .set(availability_index, true)
        .map_err(BlockProcessingError::BitfieldError)?;

    // Update latest_block_hash to the parent bid's block_hash
    *state.latest_block_hash_mut()? = parent_block_hash;

    Ok(())
}

pub fn verify_execution_request_list_lengths<E: EthSpec>(
    requests: ExecutionRequestsRef<'_, E>,
) -> Result<(), BlockProcessingError> {
    if let Some((kind, length, max)) = request_list_over_limit(requests)? {
        return Err(BlockProcessingError::OperationListTooLong { kind, length, max });
    }
    Ok(())
}

/// Returns the name, length and limit of the first request list that is too long.
///
/// Deposit requests are deliberately unbounded (see the `deposit_requests_greater_than_electra_max`
/// spec test).
pub fn request_list_over_limit<E: EthSpec>(
    requests: ExecutionRequestsRef<'_, E>,
) -> Result<Option<(&'static str, usize, usize)>, BeaconStateError> {
    let mut checks = vec![
        (
            "withdrawal_requests",
            requests.withdrawals_gloas()?.len(),
            E::MaxWithdrawalRequestsPerPayload::to_usize(),
        ),
        (
            "consolidation_requests",
            requests.consolidations_gloas()?.len(),
            E::MaxConsolidationRequestsPerPayload::to_usize(),
        ),
        (
            "builder_exit_requests",
            requests.builder_exits()?.len(),
            E::MaxBuilderExitRequestsPerPayload::to_usize(),
        ),
    ];
    if let ExecutionRequestsRef::Izar(requests) = requests {
        checks.extend([
            (
                "legacy_builder_deposit_requests",
                requests.legacy_builder_deposits.len(),
                E::MaxLegacyBuilderDepositRequestsPerPayload::to_usize(),
            ),
            (
                "validator_deposit_requests",
                requests.validator_deposits.len(),
                E::MaxValidatorDepositRequestsPerPayload::to_usize(),
            ),
            (
                "builder_deposit_requests",
                requests.builder_deposits.len(),
                E::MaxBuilderDepositRequestsPerPayload::to_usize(),
            ),
        ]);
    } else {
        checks.push((
            "builder_deposit_requests",
            requests.legacy_builder_deposits_pre_izar()?.len(),
            E::MaxBuilderDepositRequestsPerPayload::to_usize(),
        ));
    }
    // [New in Heze:EIP8483]
    match requests {
        ExecutionRequestsRef::Electra(_) | ExecutionRequestsRef::Gloas(_) => {}
        ExecutionRequestsRef::Heze(_) | ExecutionRequestsRef::Izar(_) => {
            checks.push((
                "validator_pq_registration_requests",
                requests.validator_pq_registrations()?.len(),
                E::MaxValidatorPqRegistrationRequestsPerPayload::to_usize(),
            ));
            checks.push((
                "builder_pq_registration_requests",
                requests.builder_pq_registrations()?.len(),
                E::MaxBuilderPqRegistrationRequestsPerPayload::to_usize(),
            ));
        }
    }
    Ok(checks.into_iter().find(|(_, length, max)| length > max))
}

/// Spec: `settle_builder_payment`.
///
/// Moves a pending payment from `builder_pending_payments[payment_index]` into
/// `builder_pending_withdrawals`, then clears the slot.
pub fn settle_builder_payment<E: EthSpec>(
    state: &mut BeaconState<E>,
    payment_index: usize,
) -> Result<(), BlockProcessingError> {
    let payment_mut = state
        .builder_pending_payments_mut()?
        .get_mut(payment_index)
        .ok_or(BlockProcessingError::BuilderPaymentIndexOutOfBounds(
            payment_index,
        ))?;

    let withdrawal = payment_mut.withdrawal.clone();
    *payment_mut = BuilderPendingPayment::default();

    if withdrawal.amount > 0 {
        state
            .builder_pending_withdrawals_mut()?
            .push(withdrawal)
            .map_err(|e| BlockProcessingError::BeaconStateError(e.into()))?;
    }

    Ok(())
}

pub fn verify_izar_bid_signature<E: EthSpec>(
    state: &BeaconState<E>,
    signed_bid: SignedExecutionPayloadBidRef<'_, E>,
    spec: &ChainSpec,
) -> Result<(), BlockProcessingError> {
    let bid = signed_bid.message();
    if bid.builder_index == BUILDER_INDEX_SELF_BUILD {
        block_verify!(
            signed_bid.has_self_build_signature(),
            ExecutionPayloadBidInvalid::BadSignature.into()
        );
        return Ok(());
    }

    let builder = state.get_builder_record(bid.builder_index)?;
    let (BuilderRecordRef::Izar(builder), BlockSignatureRef::Xmss(signature)) =
        (builder, signed_bid.signature())
    else {
        return Err(ExecutionPayloadBidInvalid::BadSignature.into());
    };
    let domain = spec.get_domain(
        bid.epoch(),
        Domain::BeaconBuilder,
        &state.fork(),
        state.genesis_validators_root(),
    );
    let message = types::xmss_ext::xmss_message(bid.signing_root(domain));
    block_verify!(
        xmss::verify(&builder.pubkey, &message, signature),
        ExecutionPayloadBidInvalid::BadSignature.into()
    );
    Ok(())
}

pub fn process_execution_payload_bid<E: EthSpec>(
    state: &mut BeaconState<E>,
    signed_bid: SignedExecutionPayloadBidRef<'_, E>,
    verify_signatures: VerifySignatures,
    spec: &ChainSpec,
) -> Result<(), BlockProcessingError> {
    // Verify the bid signature
    let bid = signed_bid.message();
    let amount = bid.value;
    let builder_index = bid.builder_index;

    // For self-builds, amount must be zero regardless of withdrawal credential prefix
    if builder_index == BUILDER_INDEX_SELF_BUILD {
        block_verify!(
            amount == 0,
            ExecutionPayloadBidInvalid::SelfBuildNonZeroAmount.into()
        );
        block_verify!(
            signed_bid.has_self_build_signature(),
            ExecutionPayloadBidInvalid::BadSignature.into()
        );
    } else {
        let builder = state.get_builder_record(builder_index)?;

        // Verify that the builder is active
        block_verify!(
            state.is_active_builder(builder_index, spec)?,
            ExecutionPayloadBidInvalid::BuilderNotActive(builder_index).into()
        );

        // Verify that the builder is a payload builder
        block_verify!(
            builder.version() == PAYLOAD_BUILDER_VERSION,
            ExecutionPayloadBidInvalid::InvalidBuilderVersion {
                builder_index,
                version: builder.version(),
            }
            .into()
        );

        // Verify that the builder has funds to cover the bid
        block_verify!(
            state.can_builder_cover_bid(builder_index, amount, spec)?,
            ExecutionPayloadBidInvalid::InsufficientBalance {
                builder_index,
                builder_balance: builder.balance(),
                bid_value: amount,
            }
            .into()
        );

        if verify_signatures.is_true() && state.fork_name_unchecked().izar_enabled() {
            verify_izar_bid_signature(state, signed_bid, spec)?;
        } else if verify_signatures.is_true() {
            block_verify!(
                // We know this is NOT a self-build, so there MUST be a signature set (func does not
                // return None).
                execution_payload_bid_signature_set(
                    state,
                    |i| get_builder_pubkey_from_state(state, i),
                    signed_bid,
                    spec
                )?
                .ok_or(ExecutionPayloadBidInvalid::BadSignature)?
                .verify(),
                ExecutionPayloadBidInvalid::BadSignature.into()
            );
        }
    }

    // Verify commitments are under limit
    let max_blobs_per_block = spec.max_blobs_per_block(state.current_epoch()) as usize;
    block_verify!(
        bid.blob_kzg_commitments.len() <= max_blobs_per_block,
        ExecutionPayloadBidInvalid::ExcessBlobCommitments {
            max: max_blobs_per_block,
            bid: bid.blob_kzg_commitments.len(),
        }
        .into()
    );

    // Verify that the bid is for the current slot
    block_verify!(
        bid.slot == state.slot(),
        ExecutionPayloadBidInvalid::SlotMismatch {
            bid_slot: bid.slot,
            state_slot: state.slot(),
        }
        .into()
    );

    // Verify that the bid is for the right parent block
    let latest_block_hash = state.latest_block_hash()?;
    block_verify!(
        bid.parent_block_hash == *latest_block_hash,
        ExecutionPayloadBidInvalid::ParentBlockHashMismatch {
            state_block_hash: *latest_block_hash,
            bid_parent_hash: bid.parent_block_hash,
        }
        .into()
    );

    // Verify that the bid's block hash differs from its parent block hash
    block_verify!(
        bid.block_hash != bid.parent_block_hash,
        ExecutionPayloadBidInvalid::BlockHashEqualsParentBlockHash {
            block_hash: bid.block_hash,
        }
        .into()
    );

    let expected_parent_root = *state.get_block_root(state.slot().safe_sub(1)?)?;
    block_verify!(
        bid.parent_block_root == expected_parent_root,
        ExecutionPayloadBidInvalid::ParentBlockRootMismatch {
            block_parent_root: expected_parent_root,
            bid_parent_root: bid.parent_block_root,
        }
        .into()
    );

    let expected_randao = *state.get_randao_mix(state.current_epoch())?;
    block_verify!(
        bid.prev_randao == expected_randao,
        ExecutionPayloadBidInvalid::PrevRandaoMismatch {
            expected: expected_randao,
            bid: bid.prev_randao,
        }
        .into()
    );

    // Record the pending payment if there is some payment
    if amount > 0 {
        let proposer_index = state.get_beacon_proposer_index(state.slot(), spec)? as u64;
        let pending_payment = BuilderPendingPayment {
            weight: 0,
            withdrawal: BuilderPendingWithdrawal {
                fee_recipient: bid.fee_recipient,
                amount,
                builder_index,
            },
            proposer_index,
        };

        let payment_index = E::SlotsPerEpoch::to_usize()
            .safe_add(bid.slot.as_usize().safe_rem(E::SlotsPerEpoch::to_usize())?)?;

        *state
            .builder_pending_payments_mut()?
            .get_mut(payment_index)
            .ok_or(BlockProcessingError::BeaconStateError(
                BeaconStateError::InvalidBuilderPendingPaymentsIndex(payment_index),
            ))? = pending_payment;
    }

    // Cache the execution bid
    *state.latest_execution_payload_bid_mut()? = bid.clone();

    Ok(())
}
