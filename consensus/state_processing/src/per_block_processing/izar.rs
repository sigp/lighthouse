//! Izar operations. Registration requests are only handled before Izar.
use super::{
    ParentBidFields, finish_parent_execution_payload,
    process_operations::{
        process_builder_exit_requests, process_consolidation_requests, process_withdrawal_requests,
    },
    settle_parent_builder_payment,
};
use super::{
    apply_execution_payload_bid, errors::ExecutionPayloadBidInvalid, verify_bid_builder,
    xmss_signature_sets::execution_payload_bid_xmss_signature_set,
};
use super::{errors::BlockProcessingError, process_operations::initiate_builder_exit};
use super::{
    errors::{BlockOperationError, IntoWithIndex, ProposerSlashingInvalid},
    process_operations::{
        process_attestations, process_attester_slashings, verify_operation_list_lengths,
    },
    verify_proposer_slashing::verify_slashable_headers,
    xmss_signature_sets::proposer_slashing_xmss_signature_sets,
};
use crate::{ConsensusContext, VerifySignatures, common::slash_validator};
use ethereum_hashing::hash;
use int_to_bytes::int_to_bytes4;
use safe_arith::SafeArith;
use safe_arith::{ArithError, SafeArithIter};
use tree_hash::TreeHash;
use typenum::Unsigned;
use types::{AbstractExecPayload, BeaconBlockRef, ExecutionRequestsIzar};
use types::{
    BeaconBlockBodyRef, Domain, Hash256, ProposerSlashingIzar, Slot, VrfProof, is_valid_vrf_proof,
};
use types::{
    BeaconState, BeaconStateError, BuilderDepositRequest, ChainSpec, DepositRequest, EthSpec,
    PendingDeposit, compute_deposit_pubkey, consts::gloas::PAYLOAD_BUILDER_VERSION,
    is_builder_withdrawal_credential, is_legacy_pubkey, xmss_deposit_pubkey,
};
use types::{
    SignedExecutionPayloadBidIzar, XmssSignature, consts::gloas::BUILDER_INDEX_SELF_BUILD,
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

/// The block budgets count participants. Before looking up the gossip parent, also
/// reject missing or surplus signatures in each list, even if the totals match.
pub fn verify_gossip_signature_lengths<E: EthSpec, Payload: AbstractExecPayload<E>>(
    body: BeaconBlockBodyRef<E, Payload>,
) -> Result<(), BlockProcessingError> {
    let check = |signatures: usize, participants: usize| {
        if signatures == participants {
            Ok(())
        } else {
            Err(BlockProcessingError::IzarSignatureCountMismatch {
                signatures,
                participants,
            })
        }
    };
    for vote in body.attestations_izar()? {
        check(vote.signature.len(), vote.aggregation_bits.num_set_bits())?;
    }
    for slashing in body.attester_slashings_izar()? {
        for vote in [&slashing.attestation_1, &slashing.attestation_2] {
            check(vote.signature.len(), vote.attesting_indices.len())?;
        }
    }
    Ok(())
}

/// The spec's `process_operations` of Izar.
///
/// An Izar block has no deposits, voluntary exits, BLS to execution changes or payload
/// attestations, and carries at most `MAX_ATTESTATION_SIGNATURES_PER_BLOCK` attestation
/// signatures, counting those of its attester slashings, of which there are at most
/// `MAX_ATTESTER_SLASHING_SIGNATURES_PER_BLOCK`. At most
/// `MAX_ORBIT_ATTESTATION_SIGNATURES_PER_BLOCK` of the signatures of its attestations are those
/// of orbit validators.
pub fn process_operations_izar<E: EthSpec, Payload: AbstractExecPayload<E>>(
    state: &mut BeaconState<E>,
    block_body: BeaconBlockBodyRef<E, Payload>,
    verify_signatures: VerifySignatures,
    parent_slot: Option<Slot>,
    ctxt: &mut ConsensusContext<E>,
    spec: &ChainSpec,
) -> Result<(), BlockProcessingError> {
    verify_operation_list_lengths(block_body)?;

    verify_signature_counts(block_body, spec)?;

    process_proposer_slashings_izar(
        state,
        block_body.proposer_slashings_izar()?,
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

/// Whether the Izar `proposer_slashing` can be included in a block in the current epoch of
/// `state` (the checks of the spec's `process_proposer_slashing`).
pub fn verify_proposer_slashing_izar<E: EthSpec>(
    proposer_slashing: &ProposerSlashingIzar,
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

/// Validates each Izar `ProposerSlashing` and updates the state, short-circuiting on an invalid
/// object.
pub fn process_proposer_slashings_izar<E: EthSpec>(
    state: &mut BeaconState<E>,
    proposer_slashings: &[ProposerSlashingIzar],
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
            verify_proposer_slashing_izar(proposer_slashing, state, verify_signatures, spec)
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

/// The spec's `process_randao` of Izar: the reveal is the proposer's VRF proof for the slot, and
/// the secret it reveals is mixed in.
///
/// The proof is checked against the VRF root of the proposer if `verify_randao` is set.
pub fn process_randao_izar<E: EthSpec>(
    state: &mut BeaconState<E>,
    randao_reveal: &VrfProof,
    verify_randao: VerifySignatures,
    ctxt: &mut ConsensusContext<E>,
    spec: &ChainSpec,
) -> Result<(), BlockProcessingError> {
    if verify_randao.is_true() {
        let proposer_index = ctxt.get_proposer_index(state, spec)?;
        block_verify!(
            is_valid_randao_reveal_izar(state, proposer_index, state.slot(), randao_reveal)?,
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
pub fn is_valid_randao_reveal_izar<E: EthSpec>(
    state: &BeaconState<E>,
    proposer_index: u64,
    slot: Slot,
    randao_reveal: &VrfProof,
) -> Result<bool, BeaconStateError> {
    let vrf_root = state.get_validator_vrf_root(proposer_index as usize)?;
    Ok(is_valid_vrf_proof(randao_reveal, slot, vrf_root))
}

/// Legacy keys are ignored on the request path. Already-pending deposits can still use them.
pub fn process_deposit_request_izar<E: EthSpec>(
    state: &mut BeaconState<E>,
    deposit_request: &DepositRequest,
) -> Result<(), BlockProcessingError> {
    if is_legacy_pubkey(&deposit_request.pubkey) {
        return Ok(());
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

/// Builder deposits credit an XMSS identity. Newly created legacy builders exit immediately.
pub fn process_builder_deposit_request_izar<E: EthSpec>(
    state: &mut BeaconState<E>,
    request: &BuilderDepositRequest,
    spec: &ChainSpec,
) -> Result<(), BlockProcessingError> {
    if !is_builder_withdrawal_credential(request.withdrawal_credentials, spec) {
        return Ok(());
    }

    let xmss_pubkey = compute_deposit_pubkey(&request.pubkey, &request.withdrawal_credentials);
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

            if is_legacy_pubkey(&request.pubkey)
                && builder.execution_address
                    != types::Address::from_word(request.withdrawal_credentials)
            {
                return Ok(());
            }
            if builder.withdrawable_epoch != spec.far_future_epoch && builder.balance == 0 {
                builder.withdrawable_epoch =
                    current_epoch.safe_add(spec.min_builder_withdrawability_delay)?;
            }

            builder.balance.safe_add_assign(request.amount)?;
        }
    }

    Ok(())
}
/// The spec's `process_execution_payload_bid` of Izar.
///
/// A self-build carries the empty XMSS signature. The bid of a builder is verified against
/// the XMSS key that the builder registered.
pub fn process_execution_payload_bid_izar<E: EthSpec>(
    state: &mut BeaconState<E>,
    signed_bid: &SignedExecutionPayloadBidIzar<E>,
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

/// The spec's `process_parent_execution_payload` of Izar.
pub fn process_parent_execution_payload_izar<E: EthSpec, Payload: AbstractExecPayload<E>>(
    state: &mut BeaconState<E>,
    block: BeaconBlockRef<'_, E, Payload>,
    spec: &ChainSpec,
) -> Result<(), BlockProcessingError> {
    let bid_parent_block_hash = block.body().execution_payload_bid()?.parent_block_hash;
    let parent_bid = state.latest_execution_payload_bid()?;
    let requests = block.body().parent_execution_requests_izar()?;

    if bid_parent_block_hash != parent_bid.block_hash {
        // Parent was EMPTY -- no execution requests expected
        block_verify!(
            *requests == ExecutionRequestsIzar::default(),
            BlockProcessingError::NonEmptyParentExecutionRequests
        );
        return Ok(());
    }

    let requests_root = requests.tree_hash_root();

    // Parent was FULL -- verify the bid commitment and apply the payload
    block_verify!(
        requests_root == parent_bid.execution_requests_root,
        BlockProcessingError::ExecutionRequestsRootMismatch {
            expected: parent_bid.execution_requests_root,
            found: requests_root,
        }
    );

    apply_parent_execution_payload_izar(state, requests, spec)
}

/// The spec's `apply_parent_execution_payload` of Izar: settles the builder payment of the
/// parent, processes the execution requests of its payload, and marks the payload available.
///
/// The PQ registration requests of validators and builders are not processed. The requests
/// that name a validator or a builder do so by `XMSS_DEPOSIT_PREFIX` and its XMSS public key,
/// which is what the `pubkey` of its record holds, see `process_operations`.
pub fn apply_parent_execution_payload_izar<E: EthSpec>(
    state: &mut BeaconState<E>,
    requests: &ExecutionRequestsIzar<E>,
    spec: &ChainSpec,
) -> Result<(), BlockProcessingError> {
    let mut parent_bid = ParentBidFields::from_state(state)?;
    parent_bid.slot = state.latest_block_header().slot;

    verify_execution_request_list_lengths_izar(requests)?;

    // Settle the builder payment before the requests so a builder exit is rejected while the
    // payment is pending
    settle_parent_builder_payment(state, &parent_bid)?;

    state.update_pubkey_cache()?;

    for deposit_request in requests.deposits.iter() {
        process_deposit_request_izar(state, deposit_request)?;
    }
    process_withdrawal_requests(state, &requests.withdrawals, spec)?;
    process_consolidation_requests(state, &requests.consolidations, spec)?;
    for request in requests.builder_deposits.iter() {
        process_builder_deposit_request_izar(state, request, spec)?;
    }
    process_builder_exit_requests(state, &requests.builder_exits, spec)?;
    finish_parent_execution_payload(state, &parent_bid)
}

/// Deposit requests are deliberately unbounded, as in Gloas.
pub fn verify_execution_request_list_lengths_izar<E: EthSpec>(
    requests: &ExecutionRequestsIzar<E>,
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
    ];
    for (kind, length, max) in checks {
        block_verify!(
            length <= max,
            BlockProcessingError::OperationListTooLong { kind, length, max }
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use types::{
        Address, ForkName, Hash256, MinimalEthSpec, VrfRoot, XmssPublicKey,
        test_utils::izar::empty_izar_state_bytes,
    };
    const ETH: u64 = 1_000_000_000;
    type E = MinimalEthSpec;

    fn single_index() -> types::IndexedAttestationIzar<E> {
        let mut att = types::IndexedAttestationIzar {
            data: Default::default(),
            attesting_indices: Default::default(),
            signature: Default::default(),
        };
        att.attesting_indices.push(0).unwrap();
        att
    }

    #[test]
    fn count_mismatch_is_invalid_even_after_batch_verification() {
        let spec = ForkName::Izar.make_genesis_spec(E::default_spec());
        let state = BeaconState::<E>::from_ssz_bytes(&empty_izar_state_bytes(), &spec).unwrap();
        let att = single_index();
        let error = super::super::is_valid_indexed_attestation::is_valid_indexed_attestation(
            &state,
            types::IndexedAttestationRef::Izar(&att),
            VerifySignatures::False,
            &spec,
        )
        .unwrap_err();
        assert_eq!(
            error,
            BlockOperationError::invalid(
                super::super::errors::IndexedAttestationInvalid::SignatureCountMismatch {
                    signatures: 0,
                    indices: 1
                }
            )
        );
    }

    #[test]
    fn gossip_checks_each_signature_list_independently() {
        let spec = ForkName::Izar.make_genesis_spec(E::default_spec());
        let mut block = types::BeaconBlock::<E>::empty(&spec);
        let types::BeaconBlock::Izar(msg) = &mut block else {
            unreachable!()
        };
        let mut att = types::AttestationIzar::<E> {
            aggregation_bits: ssz::ProgressiveBitList::with_capacity(2),
            committee_bits: Default::default(),
            data: Default::default(),
            signature: Default::default(),
        };
        att.aggregation_bits.set(1, true).unwrap();
        msg.body.attestations.push(att).unwrap();
        let body = &mut msg.body;
        let check = |body: &types::BeaconBlockBodyIzar<E>| {
            verify_gossip_signature_lengths(BeaconBlockBodyRef::Izar(body))
        };
        assert!(matches!(
            check(body),
            Err(BlockProcessingError::IzarSignatureCountMismatch {
                signatures: 0,
                participants: 1
            })
        ));
        body.attestations[0]
            .signature
            .push(XmssSignature::empty())
            .unwrap();
        check(body).unwrap();
        body.attester_slashings
            .push(types::AttesterSlashingIzar {
                attestation_1: single_index(),
                attestation_2: single_index(),
            })
            .unwrap();
        body.attester_slashings[0]
            .attestation_1
            .signature
            .push(XmssSignature::empty())
            .unwrap();
        assert!(check(body).is_err());
        body.attester_slashings[0]
            .attestation_2
            .signature
            .push(XmssSignature::empty())
            .unwrap();
        check(body).unwrap();
        body.attester_slashings[0]
            .attestation_1
            .signature
            .push(XmssSignature::empty())
            .unwrap();
        body.attester_slashings[0].attestation_2.signature = Default::default();
        assert!(matches!(
            check(body),
            Err(BlockProcessingError::IzarSignatureCountMismatch {
                signatures: 2,
                participants: 1
            })
        ));
    }

    #[test]
    fn slashing_votes_consume_both_signature_budgets() {
        let mut spec = ForkName::Izar.make_genesis_spec(E::default_spec());
        let mut block = types::BeaconBlock::<E>::empty(&spec);
        let types::BeaconBlock::Izar(msg) = &mut block else {
            unreachable!()
        };
        msg.body
            .attester_slashings
            .push(types::AttesterSlashingIzar {
                attestation_1: single_index(),
                attestation_2: single_index(),
            })
            .unwrap();
        spec.max_attestation_signatures_per_block = 2;
        spec.max_attester_slashing_signatures_per_block = 2;
        verify_signature_counts(block.body(), &spec).unwrap();
        spec.max_attester_slashing_signatures_per_block = 1;
        assert!(matches!(
            verify_signature_counts(block.body(), &spec),
            Err(BlockProcessingError::AttesterSlashingSignaturesLimitExceeded { count: 2, .. })
        ));
        spec.max_attestation_signatures_per_block = 1;
        assert!(matches!(
            verify_signature_counts(block.body(), &spec),
            Err(BlockProcessingError::AttestationSignaturesLimitExceeded { count: 2, .. })
        ));
    }

    #[test]
    fn initial_threshold_caps_effective_balance_and_sweeps_excess() {
        let spec = ForkName::Izar.make_genesis_spec(E::default_spec());
        let mut state = BeaconState::<E>::from_ssz_bytes(&empty_izar_state_bytes(), &spec).unwrap();
        for (increments, expected) in [
            (0u16, 8192),
            (31, 8192),
            (32, 32),
            (2049, 2049),
            (8192, 8192),
            (8193, 8192),
        ] {
            let mut credentials = Hash256::repeat_byte(1);
            credentials[1..3].copy_from_slice(&increments.to_le_bytes());
            let mut key = [0; 40];
            key[..2].copy_from_slice(&increments.to_le_bytes());
            let index = state
                .add_izar_validator_to_registry(
                    &XmssPublicKey::from(key),
                    VrfRoot::ZERO,
                    credentials,
                    9000 * ETH,
                    &spec,
                )
                .unwrap();
            let v = state.get_validator(index).unwrap();
            assert_eq!(v.execution_address, Address::repeat_byte(1));
            assert_eq!(v.withdrawal_credentials, Hash256::ZERO);
            assert_eq!(v.max_effective_balance, expected * ETH);
            assert_eq!(v.effective_balance, expected * ETH);
            assert!(v.is_partially_withdrawable_validator(9000 * ETH, &spec, ForkName::Izar));
        }
    }

    fn active_pair(epoch: u64) -> (BeaconState<E>, ChainSpec) {
        let mut spec = ForkName::Izar.make_genesis_spec(E::default_spec());
        spec.shard_committee_period = 256;
        spec.consolidation_churn_limit_quotient = 1;
        let mut state = BeaconState::<E>::from_ssz_bytes(&empty_izar_state_bytes(), &spec).unwrap();
        for i in [1, 2] {
            let mut credentials = Hash256::ZERO;
            credentials[1] = 64;
            credentials[12..].fill(i);
            let index = state
                .add_izar_validator_to_registry(
                    &XmssPublicKey::from([i; 40]),
                    VrfRoot::ZERO,
                    credentials,
                    32 * ETH,
                    &spec,
                )
                .unwrap();
            state.get_validator_mut(index).unwrap().activation_epoch = types::Epoch::new(0);
        }
        *state.slot_mut() = types::Epoch::new(epoch).start_slot(E::slots_per_epoch());
        state.set_total_active_balance(state.current_epoch(), 64 * ETH, &spec);
        (state, spec)
    }

    #[test]
    fn full_withdrawal_requires_authorization_and_a_full_committee_period() {
        for epoch in [255, 256] {
            let (mut state, spec) = active_pair(epoch);
            let mut request = types::WithdrawalRequest {
                source_address: Address::repeat_byte(2),
                validator_pubkey: state.get_validator(0).unwrap().pubkey,
                amount: spec.full_exit_request_amount,
            };
            process_withdrawal_requests(&mut state, std::slice::from_ref(&request), &spec).unwrap();
            assert_eq!(
                state.get_validator(0).unwrap().exit_epoch,
                spec.far_future_epoch
            );
            request.source_address = Address::repeat_byte(1);
            process_withdrawal_requests(&mut state, &[request], &spec).unwrap();
            assert_eq!(
                state.get_validator(0).unwrap().exit_epoch != spec.far_future_epoch,
                epoch == 256
            );
        }
    }

    #[test]
    fn consolidation_accepts_exactly_one_increment_in_excess() {
        use crate::per_block_processing::process_operations::process_consolidation_request;
        for extra in [ETH, ETH + 1] {
            let (mut state, spec) = active_pair(256);
            *state.get_balance_mut(0).unwrap() += extra;
            let mut request = types::ConsolidationRequest {
                source_address: Address::repeat_byte(2),
                source_pubkey: state.get_validator(0).unwrap().pubkey,
                target_pubkey: state.get_validator(1).unwrap().pubkey,
            };
            process_consolidation_request(&mut state, &request, &spec).unwrap();
            assert!(state.pending_consolidations().unwrap().is_empty());
            request.source_address = Address::repeat_byte(1);
            process_consolidation_request(&mut state, &request, &spec).unwrap();
            assert_eq!(
                !state.pending_consolidations().unwrap().is_empty(),
                extra == ETH
            );
        }
    }
}
