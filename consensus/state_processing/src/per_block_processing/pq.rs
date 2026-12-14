//! Block processing of the Pq fork (consensus-specs `specs/_features/pq`): the parts of
//! `process_block` that differ from Gloas because signatures are XMSS signatures, the RANDAO
//! reveal is a VRF proof, and the execution requests carry preregistrations and voluntary
//! exits.
//!
//! The XMSS keys and the VRF roots are those of the validator and builder records of the
//! state.

use super::errors::{
    BlockOperationError, BlockProcessingError, ExecutionPayloadBidInvalid, IntoWithIndex,
    ProposerSlashingInvalid,
};
use super::process_operations::{
    initiate_builder_exit, process_attestations, process_attester_slashings,
    process_builder_exit_requests, process_consolidation_requests, process_withdrawal_requests,
    verify_operation_list_lengths,
};
use super::verify_proposer_slashing::verify_slashable_headers;
use super::xmss_signature_sets::{
    execution_payload_bid_xmss_signature_set, proposer_slashing_xmss_signature_sets,
};
use super::{
    ParentBidFields, apply_execution_payload_bid, finish_parent_execution_payload,
    settle_parent_builder_payment, verify_bid_builder,
};
use crate::common::{initiate_validator_exit, slash_validator};
use crate::{ConsensusContext, VerifySignatures};
use ethereum_hashing::hash;
use int_to_bytes::int_to_bytes4;
use safe_arith::{ArithError, SafeArith, SafeArithIter};
use tree_hash::TreeHash;
use typenum::Unsigned;
use types::{
    AbstractExecPayload, BeaconBlockBodyRef, BeaconBlockRef, BeaconState, BeaconStateError,
    BuilderDepositRequest, BuilderPreregistration, BuilderPreregistrationRequest, ChainSpec,
    DepositRequest, Domain, Epoch, EthSpec, ExecutionRequestsPq, Hash256, PendingDeposit,
    ProposerSlashingPq, SignedExecutionPayloadBidPq, Slot, ValidatorPreregistration,
    ValidatorPreregistrationRequest, VoluntaryExitRequest, VrfProof, XmssPublicKey, XmssSignature,
    compute_deposit_pubkey, compute_validator_deposit_pubkey,
    consts::gloas::{BUILDER_INDEX_SELF_BUILD, PAYLOAD_BUILDER_VERSION},
    is_builder_withdrawal_credential, is_legacy_pubkey, is_valid_vrf_proof, xmss_deposit_pubkey,
};

/// The number of attestation signatures that `body` carries, in its attestations and its
/// attester slashings (the spec's `get_attestation_signature_count`).
pub fn get_attestation_signature_count<E: EthSpec, Payload: AbstractExecPayload<E>>(
    body: BeaconBlockBodyRef<E, Payload>,
) -> Result<usize, ArithError> {
    let attestation_signatures = body
        .attestations()
        .map(|attestation| attestation.num_set_aggregation_bits())
        .safe_sum()?;
    attestation_signatures.safe_add(get_attester_slashing_signature_count(body)?)
}

/// The number of signatures that the attester slashings of `body` carry, in both indexed
/// attestations of each (the spec's `get_attester_slashing_signature_count`).
pub fn get_attester_slashing_signature_count<E: EthSpec, Payload: AbstractExecPayload<E>>(
    body: BeaconBlockBodyRef<E, Payload>,
) -> Result<usize, ArithError> {
    body.attester_slashings()
        .map(|attester_slashing| {
            attester_slashing
                .attestation_1()
                .attesting_indices_len()
                .safe_add(attester_slashing.attestation_2().attesting_indices_len())
        })
        .collect::<Result<Vec<_>, _>>()?
        .into_iter()
        .safe_sum()
}

/// The number of signatures of orbit validators that the attestations of `body` carry (the
/// spec's `get_orbit_attestation_signature_count`). An attester is in the orbit or not by the
/// attesting set of the target epoch of its attestation.
pub fn get_orbit_attestation_signature_count<E: EthSpec, Payload: AbstractExecPayload<E>>(
    state: &BeaconState<E>,
    body: BeaconBlockBodyRef<E, Payload>,
    ctxt: &mut ConsensusContext<E>,
) -> Result<usize, BlockProcessingError> {
    let mut count = 0usize;
    for (i, attestation) in body.attestations().enumerate() {
        let attesting_set = state.get_attesting_set(attestation.data().target.epoch)?;
        let indexed_attestation = ctxt
            .get_indexed_attestation(state, attestation)
            .map_err(|e| e.into_with_index(i))?;
        let orbit_attesters = indexed_attestation
            .attesting_indices_iter()
            .filter(|validator_index| attesting_set.is_orbit(**validator_index))
            .count();
        count.safe_add_assign(orbit_attesters)?;
    }
    Ok(count)
}

/// Checks that `body` carries no more attestation signatures, and no more attester slashing
/// signatures, than a block can (the spec's `has_valid_signature_counts`).
///
/// No SSZ type bounds the signatures of a block, so block processing and the gossip
/// verification of a block both check them with this function.
pub fn verify_signature_counts<E: EthSpec, Payload: AbstractExecPayload<E>>(
    body: BeaconBlockBodyRef<E, Payload>,
    spec: &ChainSpec,
) -> Result<(), BlockProcessingError> {
    let count = get_attestation_signature_count(body)?;
    block_verify!(
        count as u64 <= spec.max_attestation_signatures_per_block,
        BlockProcessingError::AttestationSignaturesLimitExceeded {
            count,
            max: spec.max_attestation_signatures_per_block,
        }
    );
    let count = get_attester_slashing_signature_count(body)?;
    block_verify!(
        count as u64 <= spec.max_attester_slashing_signatures_per_block,
        BlockProcessingError::AttesterSlashingSignaturesLimitExceeded {
            count,
            max: spec.max_attester_slashing_signatures_per_block,
        }
    );
    Ok(())
}

/// What block processing counts for an attester of an attestation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Attester {
    /// The base reward that the proposer reward counts for the attester (the spec's
    /// `get_attester_base_reward`): its base reward, multiplied for a validator of the orbit as
    /// its flag rewards are.
    pub base_reward: u64,
    /// Whether the attester is in the core of the target epoch, so its target vote justifies.
    pub is_core: bool,
}

/// The attesters at `attesting_indices` of an attestation with the target epoch `epoch`, in
/// the order of the indices.
///
/// Requires the epoch cache, and the attesting set of `epoch`, which the state holds for its
/// previous and current epochs.
pub fn get_attesters<E: EthSpec>(
    state: &BeaconState<E>,
    epoch: Epoch,
    attesting_indices: impl Iterator<Item = u64>,
) -> Result<Vec<Attester>, BlockProcessingError> {
    let attesting_set = state.get_attesting_set(epoch)?;
    attesting_indices
        .map(|validator_index| {
            let base_reward = state.get_base_reward(validator_index as usize)?;
            let base_reward = if attesting_set.is_orbit(validator_index) {
                attesting_set.scale_orbit_amount(base_reward)?
            } else {
                base_reward
            };
            Ok(Attester {
                base_reward,
                is_core: attesting_set.is_core(validator_index),
            })
        })
        .collect()
}

/// The spec's `process_operations` of Pq.
///
/// A Pq block has no deposits, voluntary exits, BLS to execution changes or payload
/// attestations, and carries at most `MAX_ATTESTATION_SIGNATURES_PER_BLOCK` attestation
/// signatures, counting those of its attester slashings, of which there are at most
/// `MAX_ATTESTER_SLASHING_SIGNATURES_PER_BLOCK`. At most
/// `MAX_ORBIT_ATTESTATION_SIGNATURES_PER_BLOCK` of the signatures of its attestations are those
/// of orbit validators.
pub fn process_operations_pq<E: EthSpec, Payload: AbstractExecPayload<E>>(
    state: &mut BeaconState<E>,
    block_body: BeaconBlockBodyRef<E, Payload>,
    verify_signatures: VerifySignatures,
    parent_slot: Option<Slot>,
    ctxt: &mut ConsensusContext<E>,
    spec: &ChainSpec,
) -> Result<(), BlockProcessingError> {
    verify_operation_list_lengths(block_body)?;

    verify_signature_counts(block_body, spec)?;

    process_proposer_slashings_pq(
        state,
        block_body.proposer_slashings_pq()?,
        verify_signatures,
        ctxt,
        spec,
    )?;
    process_attester_slashings(
        state,
        block_body.attester_slashings(),
        verify_signatures,
        ctxt,
        spec,
    )?;
    process_attestations(
        state,
        block_body,
        verify_signatures,
        parent_slot,
        ctxt,
        spec,
    )?;
    let count = get_orbit_attestation_signature_count(state, block_body, ctxt)?;
    block_verify!(
        count as u64 <= spec.max_orbit_attestation_signatures_per_block,
        BlockProcessingError::OrbitAttestationSignaturesLimitExceeded {
            count,
            max: spec.max_orbit_attestation_signatures_per_block,
        }
    );

    Ok(())
}

/// Whether the Pq `proposer_slashing` can be included in a block in the current epoch of
/// `state` (the checks of the spec's `process_proposer_slashing`).
pub fn verify_proposer_slashing_pq<E: EthSpec>(
    proposer_slashing: &ProposerSlashingPq,
    state: &BeaconState<E>,
    verify_signatures: VerifySignatures,
    spec: &ChainSpec,
) -> Result<(), BlockOperationError<ProposerSlashingInvalid>> {
    verify_slashable_headers(
        &proposer_slashing.signed_header_1.message,
        &proposer_slashing.signed_header_2.message,
        state,
    )?;

    if verify_signatures.is_true() {
        let (signature_set_1, signature_set_2) =
            proposer_slashing_xmss_signature_sets(state, proposer_slashing, spec)?;
        verify!(
            signature_set_1.verify(),
            ProposerSlashingInvalid::BadProposal1Signature
        );
        verify!(
            signature_set_2.verify(),
            ProposerSlashingInvalid::BadProposal2Signature
        );
    }

    Ok(())
}

/// Validates each Pq `ProposerSlashing` and updates the state, short-circuiting on an invalid
/// object.
pub fn process_proposer_slashings_pq<E: EthSpec>(
    state: &mut BeaconState<E>,
    proposer_slashings: &[ProposerSlashingPq],
    verify_signatures: VerifySignatures,
    ctxt: &mut ConsensusContext<E>,
    spec: &ChainSpec,
) -> Result<(), BlockProcessingError> {
    state.build_slashings_cache()?;

    // Verify and apply in series: a block may slash the same validator twice, which the second
    // verification must see.
    proposer_slashings
        .iter()
        .enumerate()
        .try_for_each(|(i, proposer_slashing)| {
            verify_proposer_slashing_pq(proposer_slashing, state, verify_signatures, spec)
                .map_err(|e| e.into_with_index(i))?;

            slash_validator(
                state,
                proposer_slashing.proposer_index() as usize,
                None,
                ctxt,
                spec,
            )?;

            Ok(())
        })
}

/// The spec's `process_randao` of Pq: the reveal is the proposer's VRF proof for the slot, and
/// the secret it reveals is mixed in.
///
/// The proof is checked against the VRF root of the proposer if `verify_randao` is set.
pub fn process_randao_pq<E: EthSpec>(
    state: &mut BeaconState<E>,
    randao_reveal: &VrfProof,
    verify_randao: VerifySignatures,
    ctxt: &mut ConsensusContext<E>,
    spec: &ChainSpec,
) -> Result<(), BlockProcessingError> {
    if verify_randao.is_true() {
        let proposer_index = ctxt.get_proposer_index(state, spec)?;
        block_verify!(
            is_valid_randao_reveal_pq(state, proposer_index, state.slot(), randao_reveal)?,
            BlockProcessingError::RandaoSignatureInvalid
        );
    }

    let secret = randao_reveal
        .first()
        .ok_or(BlockProcessingError::RandaoSignatureInvalid)?;
    let epoch = state.current_epoch();
    let mut preimage = state.get_randao_mix(epoch)?.as_slice().to_vec();
    preimage.extend_from_slice(secret.as_slice());
    preimage.extend_from_slice(&int_to_bytes4(spec.get_domain_constant(Domain::Randao)));
    state.set_randao_mix(epoch, Hash256::from_slice(&hash(&preimage)))?;

    Ok(())
}

/// Whether `randao_reveal` is the VRF proof of the validator at `proposer_index` for `slot`,
/// against the VRF root that `state` holds for it (the spec's `is_valid_vrf_proof`).
///
/// `slot` is that of the block, which `state` need not have been advanced to.
pub fn is_valid_randao_reveal_pq<E: EthSpec>(
    state: &BeaconState<E>,
    proposer_index: u64,
    slot: Slot,
    randao_reveal: &VrfProof,
) -> Result<bool, BeaconStateError> {
    let vrf_root = state.get_validator_vrf_root(proposer_index as usize)?;
    Ok(is_valid_vrf_proof(randao_reveal, slot, vrf_root))
}

/// The spec's `process_execution_payload_bid` of Pq.
///
/// A self-build carries the empty XMSS signature. The bid of a builder is verified against
/// the XMSS key that the builder registered.
pub fn process_execution_payload_bid_pq<E: EthSpec>(
    state: &mut BeaconState<E>,
    signed_bid: &SignedExecutionPayloadBidPq<E>,
    verify_signatures: VerifySignatures,
    spec: &ChainSpec,
) -> Result<(), BlockProcessingError> {
    let bid = &signed_bid.message;

    if bid.builder_index == BUILDER_INDEX_SELF_BUILD {
        block_verify!(
            bid.value == 0,
            ExecutionPayloadBidInvalid::SelfBuildNonZeroAmount.into()
        );
        block_verify!(
            signed_bid.signature == XmssSignature::empty(),
            ExecutionPayloadBidInvalid::BadSignature.into()
        );
    } else {
        verify_bid_builder(state, bid, spec)?;

        if verify_signatures.is_true() {
            block_verify!(
                execution_payload_bid_xmss_signature_set(state, signed_bid, spec)?
                    .ok_or(ExecutionPayloadBidInvalid::BadSignature)?
                    .verify(),
                ExecutionPayloadBidInvalid::BadSignature.into()
            );
        }
    }

    apply_execution_payload_bid(state, bid, spec)
}

/// The spec's `process_parent_execution_payload` of Pq.
pub fn process_parent_execution_payload_pq<E: EthSpec, Payload: AbstractExecPayload<E>>(
    state: &mut BeaconState<E>,
    block: BeaconBlockRef<'_, E, Payload>,
    spec: &ChainSpec,
) -> Result<(), BlockProcessingError> {
    let bid_parent_block_hash = block.body().execution_payload_bid()?.parent_block_hash;
    let parent_bid = state.latest_execution_payload_bid()?;
    let requests = block.body().parent_execution_requests_pq()?;

    if bid_parent_block_hash != parent_bid.block_hash {
        // Parent was EMPTY -- no execution requests expected
        block_verify!(
            *requests == ExecutionRequestsPq::default(),
            BlockProcessingError::NonEmptyParentExecutionRequests
        );
        return Ok(());
    }

    let parent_epoch = parent_bid.slot.epoch(E::slots_per_epoch());
    let requests_root = if spec
        .pq_fork_epoch
        .is_some_and(|pq_fork_epoch| parent_epoch < pq_fork_epoch)
    {
        // Parent was FULL before the upgrade -- its bid commits to the Heze type
        block_verify!(
            requests.validator_preregistrations.is_empty()
                && requests.builder_preregistrations.is_empty()
                && requests.voluntary_exits.is_empty(),
            BlockProcessingError::InvalidPreForkParentExecutionRequests
        );
        requests.tree_hash_root_as_heze()
    } else {
        requests.tree_hash_root()
    };

    // Parent was FULL -- verify the bid commitment and apply the payload
    block_verify!(
        requests_root == parent_bid.execution_requests_root,
        BlockProcessingError::ExecutionRequestsRootMismatch {
            expected: parent_bid.execution_requests_root,
            found: requests_root,
        }
    );

    apply_parent_execution_payload_pq(state, requests, spec)
}

/// The spec's `apply_parent_execution_payload` of Pq: settles the builder payment of the
/// parent, processes the execution requests of its payload, and marks the payload available.
///
/// The PQ registration requests of validators and builders are not processed. The requests
/// that name a validator or a builder do so by `XMSS_DEPOSIT_PREFIX` and its XMSS public key,
/// which is what the `pubkey` of its record holds, see `process_operations`.
pub fn apply_parent_execution_payload_pq<E: EthSpec>(
    state: &mut BeaconState<E>,
    requests: &ExecutionRequestsPq<E>,
    spec: &ChainSpec,
) -> Result<(), BlockProcessingError> {
    let parent_bid = ParentBidFields::from_state(state)?;

    verify_execution_request_list_lengths_pq(requests)?;

    // Settle the builder payment before the requests so a builder exit is rejected while the
    // payment is pending
    settle_parent_builder_payment(state, &parent_bid)?;

    state.update_pubkey_cache()?;

    for deposit_request in requests.deposits.iter() {
        process_deposit_request_pq(state, deposit_request)?;
    }
    process_withdrawal_requests(state, &requests.withdrawals, spec)?;
    process_consolidation_requests(state, &requests.consolidations, spec)?;
    for request in requests.builder_deposits.iter() {
        process_builder_deposit_request_pq(state, request, spec)?;
    }
    process_builder_exit_requests(state, &requests.builder_exits, spec)?;
    for request in requests.validator_preregistrations.iter() {
        process_validator_preregistration_request(state, request, spec)?;
    }
    for request in requests.builder_preregistrations.iter() {
        process_builder_preregistration_request(state, request, spec)?;
    }
    for request in requests.voluntary_exits.iter() {
        process_voluntary_exit_request(state, request, spec)?;
    }

    finish_parent_execution_payload(state, &parent_bid)
}

/// Deposit requests are deliberately unbounded, as in Gloas.
pub fn verify_execution_request_list_lengths_pq<E: EthSpec>(
    requests: &ExecutionRequestsPq<E>,
) -> Result<(), BlockProcessingError> {
    let checks = [
        (
            "withdrawal_requests",
            requests.withdrawals.len(),
            E::MaxWithdrawalRequestsPerPayload::to_usize(),
        ),
        (
            "consolidation_requests",
            requests.consolidations.len(),
            E::MaxConsolidationRequestsPerPayload::to_usize(),
        ),
        (
            "builder_deposit_requests",
            requests.builder_deposits.len(),
            E::MaxBuilderDepositRequestsPerPayload::to_usize(),
        ),
        (
            "builder_exit_requests",
            requests.builder_exits.len(),
            E::MaxBuilderExitRequestsPerPayload::to_usize(),
        ),
        (
            "validator_pq_registration_requests",
            requests.validator_pq_registrations.len(),
            E::max_validator_pq_registration_requests_per_payload(),
        ),
        (
            "builder_pq_registration_requests",
            requests.builder_pq_registrations.len(),
            E::max_builder_pq_registration_requests_per_payload(),
        ),
        (
            "voluntary_exit_requests",
            requests.voluntary_exits.len(),
            E::max_voluntary_exit_requests_per_payload(),
        ),
        (
            "validator_preregistration_requests",
            requests.validator_preregistrations.len(),
            E::max_validator_preregistration_requests_per_payload(),
        ),
        (
            "builder_preregistration_requests",
            requests.builder_preregistrations.len(),
            E::max_builder_preregistration_requests_per_payload(),
        ),
    ];
    for (kind, length, max) in checks {
        block_verify!(
            length <= max,
            BlockProcessingError::OperationListTooLong { kind, length, max }
        );
    }
    Ok(())
}

/// The preregistration of `pubkey` in `state`, if any (the spec's
/// `get_validator_preregistration`).
pub fn get_validator_preregistration<'a, E: EthSpec>(
    state: &'a BeaconState<E>,
    pubkey: &XmssPublicKey,
) -> Result<Option<&'a ValidatorPreregistration>, BeaconStateError> {
    Ok(state
        .validator_preregistrations()?
        .iter()
        .find(|preregistration| preregistration.pubkey == *pubkey))
}

/// The builder preregistration of `pubkey` in `state`, if any (the spec's
/// `get_builder_preregistration`).
pub fn get_builder_preregistration<'a, E: EthSpec>(
    state: &'a BeaconState<E>,
    pubkey: &XmssPublicKey,
) -> Result<Option<&'a BuilderPreregistration>, BeaconStateError> {
    Ok(state
        .builder_preregistrations()?
        .iter()
        .find(|preregistration| preregistration.pubkey == *pubkey))
}

/// Keeps the validator preregistrations of `state` that `keep` accepts, in their order.
pub fn retain_validator_preregistrations<E: EthSpec>(
    state: &mut BeaconState<E>,
    keep: impl Fn(&ValidatorPreregistration) -> bool,
) -> Result<(), BeaconStateError> {
    let preregistrations = state.validator_preregistrations()?;
    if preregistrations.iter().all(&keep) {
        return Ok(());
    }
    let kept = preregistrations
        .iter()
        .filter(|preregistration| keep(preregistration))
        .cloned()
        .collect::<Vec<_>>();
    *state.validator_preregistrations_mut()? = milhouse::ProgressiveList::try_from_iter(kept)?;
    Ok(())
}

/// Keeps the builder preregistrations of `state` that `keep` accepts, in their order.
pub fn retain_builder_preregistrations<E: EthSpec>(
    state: &mut BeaconState<E>,
    keep: impl Fn(&BuilderPreregistration) -> bool,
) -> Result<(), BeaconStateError> {
    let preregistrations = state.builder_preregistrations()?;
    if preregistrations.iter().all(&keep) {
        return Ok(());
    }
    let kept = preregistrations
        .iter()
        .filter(|preregistration| keep(preregistration))
        .cloned()
        .collect::<Vec<_>>();
    *state.builder_preregistrations_mut()? = milhouse::ProgressiveList::try_from_iter(kept)?;
    Ok(())
}

/// Whether a pending deposit of `state` is for the validator with the XMSS public key
/// `xmss_pubkey` (the spec's `is_pending_validator` of Pq). No deposit signature is verified.
fn is_pending_validator<E: EthSpec>(
    state: &BeaconState<E>,
    xmss_pubkey: &XmssPublicKey,
) -> Result<bool, BeaconStateError> {
    Ok(state.pending_deposits()?.iter().any(|deposit| {
        compute_validator_deposit_pubkey(&deposit.pubkey, &deposit.withdrawal_credentials)
            == *xmss_pubkey
    }))
}

/// The spec's `process_deposit_request` of Pq (EIP-8205): while a preregistration binds the
/// XMSS key of a deposit, the deposit is discarded unless it matches the binding, and the
/// deposit that matches consumes it.
///
/// A deposit request that names a BLS public key is ignored, and its amount is not credited:
/// only the deposits that were pending at the upgrade can name one.
pub fn process_deposit_request_pq<E: EthSpec>(
    state: &mut BeaconState<E>,
    deposit_request: &DepositRequest,
) -> Result<(), BlockProcessingError> {
    if is_legacy_pubkey(&deposit_request.pubkey) {
        return Ok(());
    }
    let xmss_pubkey = compute_validator_deposit_pubkey(
        &deposit_request.pubkey,
        &deposit_request.withdrawal_credentials,
    );
    if let Some(preregistration) = get_validator_preregistration(state, &xmss_pubkey)? {
        if deposit_request.withdrawal_credentials != preregistration.withdrawal_credentials {
            return Ok(());
        }
        let signature = deposit_request.signature.serialize();
        if signature.get(..preregistration.vrf_root.len())
            != Some(preregistration.vrf_root.as_slice())
        {
            return Ok(());
        }
        retain_validator_preregistrations(state, |preregistration| {
            preregistration.pubkey != xmss_pubkey
        })?;
    }

    let slot = state.slot();
    state.pending_deposits_mut()?.push(PendingDeposit {
        pubkey: deposit_request.pubkey,
        withdrawal_credentials: deposit_request.withdrawal_credentials,
        amount: deposit_request.amount,
        signature: deposit_request.signature.clone(),
        slot,
    })?;

    Ok(())
}

/// The spec's `process_builder_deposit_request` of Pq (EIP-8205, EIP-8530).
///
/// A deposit names its builder by an XMSS public key, and no deposit signature is verified.
/// While a preregistration binds the key, the deposit is discarded unless its withdrawal
/// credentials are those of the binding, and the deposit that matches consumes it. A new
/// builder that a BLS public key names gets the legacy key of that key and exits at once.
pub fn process_builder_deposit_request_pq<E: EthSpec>(
    state: &mut BeaconState<E>,
    request: &BuilderDepositRequest,
    spec: &ChainSpec,
) -> Result<(), BlockProcessingError> {
    if !is_builder_withdrawal_credential(request.withdrawal_credentials, spec) {
        return Ok(());
    }

    let xmss_pubkey = compute_deposit_pubkey(&request.pubkey);
    if let Some(preregistration) = get_builder_preregistration(state, &xmss_pubkey)? {
        if request.withdrawal_credentials != preregistration.withdrawal_credentials {
            return Ok(());
        }
        retain_builder_preregistrations(state, |preregistration| {
            preregistration.pubkey != xmss_pubkey
        })?;
    }

    let builder_pubkey = xmss_deposit_pubkey(&xmss_pubkey);
    let builder_index = state
        .builders()?
        .iter()
        .position(|builder| builder.pubkey == builder_pubkey);

    match builder_index {
        None => {
            let slot = state.slot();
            let builder_index = state.add_builder_to_registry(
                builder_pubkey,
                PAYLOAD_BUILDER_VERSION,
                request.withdrawal_credentials,
                request.amount,
                slot,
                spec,
            )?;
            if is_legacy_pubkey(&request.pubkey) {
                initiate_builder_exit(state, builder_index, spec)?;
            }
        }
        Some(builder_index) => {
            let current_epoch = state.current_epoch();
            let builder = state
                .builders_mut()?
                .into_get_mut(builder_index)
                .ok_or(BeaconStateError::UnknownBuilder(builder_index as u64))?;

            if builder.withdrawable_epoch != spec.far_future_epoch && builder.balance == 0 {
                builder.withdrawable_epoch =
                    current_epoch.safe_add(spec.min_builder_withdrawability_delay)?;
            }

            builder.balance.safe_add_assign(request.amount)?;
        }
    }

    Ok(())
}

/// The spec's `process_validator_preregistration_request` (EIP-8205): binds an XMSS key to
/// withdrawal credentials and a VRF root, unless the preregistrations are full or the key is
/// already preregistered, that of a validator, or in a pending deposit.
pub fn process_validator_preregistration_request<E: EthSpec>(
    state: &mut BeaconState<E>,
    request: &ValidatorPreregistrationRequest,
    spec: &ChainSpec,
) -> Result<(), BlockProcessingError> {
    if state.validator_preregistrations()?.len() as u64 >= spec.preregistrations_limit
        || get_validator_preregistration(state, &request.pubkey)?.is_some()
        || state
            .get_validator_index(&xmss_deposit_pubkey(&request.pubkey))?
            .is_some()
        || is_pending_validator(state, &request.pubkey)?
    {
        return Ok(());
    }

    let expiry_epoch = state
        .current_epoch()
        .safe_add(spec.preregistration_expiry_epochs)?;
    state
        .validator_preregistrations_mut()?
        .push(ValidatorPreregistration {
            pubkey: request.pubkey,
            withdrawal_credentials: request.withdrawal_credentials,
            vrf_root: request.vrf_root,
            expiry_epoch,
        })?;

    Ok(())
}

/// The spec's `process_builder_preregistration_request` (EIP-8205): binds an XMSS key to
/// builder withdrawal credentials, unless the preregistrations are full or the key is already
/// preregistered or that of a builder.
pub fn process_builder_preregistration_request<E: EthSpec>(
    state: &mut BeaconState<E>,
    request: &BuilderPreregistrationRequest,
    spec: &ChainSpec,
) -> Result<(), BlockProcessingError> {
    let builder_pubkey = xmss_deposit_pubkey(&request.pubkey);
    if state.builder_preregistrations()?.len() as u64 >= spec.preregistrations_limit
        || get_builder_preregistration(state, &request.pubkey)?.is_some()
        || state
            .builders()?
            .iter()
            .any(|builder| builder.pubkey == builder_pubkey)
    {
        return Ok(());
    }

    let expiry_epoch = state
        .current_epoch()
        .safe_add(spec.preregistration_expiry_epochs)?;
    state
        .builder_preregistrations_mut()?
        .push(BuilderPreregistration {
            pubkey: request.pubkey,
            withdrawal_credentials: request.withdrawal_credentials,
            expiry_epoch,
        })?;

    Ok(())
}

/// The spec's `process_voluntary_exit_request`: initiates the exit of the validator with the
/// XMSS key of the request, if it can exit. The system contract verified the signature of the
/// exit.
pub fn process_voluntary_exit_request<E: EthSpec>(
    state: &mut BeaconState<E>,
    request: &VoluntaryExitRequest,
    spec: &ChainSpec,
) -> Result<(), BlockProcessingError> {
    let Some(validator_index) = state.get_validator_index(&xmss_deposit_pubkey(&request.pubkey))?
    else {
        return Ok(());
    };
    let current_epoch = state.current_epoch();
    let validator = state.get_validator(validator_index)?;

    if !validator.is_active_at(current_epoch)
        || validator.exit_epoch != spec.far_future_epoch
        || current_epoch
            < validator
                .activation_epoch
                .safe_add(spec.shard_committee_period)?
        || state.get_pending_balance_to_withdraw(validator_index)? != 0
    {
        return Ok(());
    }

    initiate_validator_exit(state, validator_index, spec)?;

    Ok(())
}
