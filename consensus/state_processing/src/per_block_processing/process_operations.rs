use super::*;
use crate::VerifySignatures;
use crate::common::{
    get_attestation_participation_flag_indices, increase_balance, initiate_validator_exit,
    slash_validator,
};
use crate::per_block_processing::errors::{BlockProcessingError, ExitInvalid, IntoWithIndex};
use crate::per_block_processing::verify_payload_attestation::verify_payload_attestation;
use ssz_types::FixedVector;
use typenum::U33;
use types::consts::altair::{PARTICIPATION_FLAG_WEIGHTS, PROPOSER_WEIGHT, WEIGHT_DENOMINATOR};
use types::consts::gloas::PAYLOAD_BUILDER_VERSION;
use types::is_builder_withdrawal_credential;

pub fn process_operations<E: EthSpec, Payload: AbstractExecPayload<E>>(
    state: &mut BeaconState<E>,
    block_body: BeaconBlockBodyRef<E, Payload>,
    verify_signatures: VerifySignatures,
    parent_slot: Option<Slot>,
    ctxt: &mut ConsensusContext<E>,
    spec: &ChainSpec,
) -> Result<(), BlockProcessingError> {
    // [New in Gloas:EIP7688] Also enforce limits on lists constructed without decoding.
    if state.fork_name_unchecked().gloas_enabled() {
        verify_operation_list_lengths(block_body)?;
    }

    if let BeaconBlockBodyRef::Pq(body) = block_body {
        block_verify!(
            body.deposits.is_empty(),
            BlockProcessingError::DepositCountInvalid {
                expected: 0,
                found: body.deposits.len()
            }
        );
        for (index, slashing) in body.proposer_slashings.iter().enumerate() {
            super::verify_proposer_slashing::verify_proposer_slashing_pq(slashing, state, spec)
                .map_err(|err| err.into_with_index(index))?;
            slash_validator(
                state,
                slashing.signed_header_1.message.proposer_index as usize,
                None,
                ctxt,
                spec,
            )?;
        }
    } else {
        process_proposer_slashings(
            state,
            &block_body.proposer_slashings()?.to_cow_slice(),
            verify_signatures,
            ctxt,
            spec,
        )?;
    }
    process_attester_slashings(
        state,
        block_body.attester_slashings(),
        if matches!(block_body, BeaconBlockBodyRef::Pq(_)) {
            VerifySignatures::True
        } else {
            verify_signatures
        },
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
    if let BeaconBlockBodyRef::Pq(body) = block_body {
        // The network import pipeline checks the configured PQ proof before
        // invoking a transition without signature verification. Store replay
        // and locally produced blocks likewise use that trusted path.
        return if verify_signatures.is_true() {
            crate::pq::process_stark(state, body, spec)
        } else {
            Ok(())
        };
    }
    process_deposits(state, &block_body.deposits().to_cow_slice(), spec)?;
    process_exits(
        state,
        &block_body.voluntary_exits()?.to_cow_slice(),
        verify_signatures,
        spec,
    )?;

    if let Ok(bls_to_execution_changes) = block_body.bls_to_execution_changes() {
        process_bls_to_execution_changes(
            state,
            &bls_to_execution_changes.to_cow_slice(),
            verify_signatures,
            spec,
        )?;
    }

    if state.fork_name_unchecked().gloas_enabled() {
        process_payload_attestations(
            state,
            block_body.payload_attestations()?.iter(),
            verify_signatures,
            ctxt,
            spec,
        )?;
    } else if state.fork_name_unchecked().electra_enabled() {
        state.update_pubkey_cache()?;
        process_deposit_requests(state, &block_body.execution_requests()?.deposits, spec)?;
        process_withdrawal_requests(state, &block_body.execution_requests()?.withdrawals, spec)?;
        process_consolidation_requests(
            state,
            &block_body.execution_requests()?.consolidations,
            spec,
        )?;
    }

    Ok(())
}

/// Verify the lengths of the (progressive) operation lists against the spec's runtime limits.
///
/// Construction and mutation of progressive lists can exceed their decoder limits.
pub fn verify_operation_list_lengths<E: EthSpec, Payload: AbstractExecPayload<E>>(
    block_body: BeaconBlockBodyRef<E, Payload>,
) -> Result<(), BlockProcessingError> {
    let checks: [(&str, usize, usize); 6] = [
        (
            "proposer_slashings",
            block_body.proposer_slashings_len(),
            E::MaxProposerSlashings::to_usize(),
        ),
        (
            "attester_slashings",
            block_body.attester_slashings_len(),
            E::MaxAttesterSlashingsElectra::to_usize(),
        ),
        (
            "attestations",
            block_body.attestations_len(),
            // [Modified in Pq]
            if matches!(block_body, BeaconBlockBodyRef::Pq(_)) {
                E::MaxAttestationsPq::to_usize()
            } else {
                E::MaxAttestationsElectra::to_usize()
            },
        ),
        (
            "voluntary_exits",
            block_body
                .voluntary_exits()
                .map(|exits| exits.len())
                .unwrap_or(0),
            E::MaxVoluntaryExits::to_usize(),
        ),
        (
            "bls_to_execution_changes",
            block_body
                .bls_to_execution_changes()
                .map(|changes| changes.len())
                .unwrap_or(0),
            E::MaxBlsToExecutionChanges::to_usize(),
        ),
        (
            "payload_attestations",
            block_body
                .payload_attestations()
                .map(|atts| atts.len())
                .unwrap_or(0),
            E::MaxPayloadAttestations::to_usize(),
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

pub mod base {
    use super::*;

    /// Validates each `Attestation` and updates the state, short-circuiting on an invalid object.
    ///
    /// Returns `Ok(())` if the validation and state updates completed successfully, otherwise returns
    /// an `Err` describing the invalid object or cause of failure.
    pub fn process_attestations<'a, E: EthSpec, I>(
        state: &mut BeaconState<E>,
        attestations: I,
        verify_signatures: VerifySignatures,
        ctxt: &mut ConsensusContext<E>,
        spec: &ChainSpec,
    ) -> Result<(), BlockProcessingError>
    where
        I: Iterator<Item = AttestationRef<'a, E>>,
    {
        // Ensure required caches are all built. These should be no-ops during regular operation.
        state.build_committee_cache(RelativeEpoch::Current, spec)?;
        state.build_committee_cache(RelativeEpoch::Previous, spec)?;
        initialize_epoch_cache(state, spec)?;
        initialize_progressive_balances_cache(state, spec)?;
        state.build_slashings_cache()?;

        let proposer_index = ctxt.get_proposer_index(state, spec)?;

        // Verify and apply each attestation.
        for (i, attestation) in attestations.enumerate() {
            verify_attestation_for_block_inclusion(
                state,
                attestation,
                ctxt,
                verify_signatures,
                spec,
            )
            .map_err(|e| e.into_with_index(i))?;

            let AttestationRef::Base(attestation) = attestation else {
                // Pending attestations have been deprecated in a altair, this branch should
                // never happen
                return Err(BlockProcessingError::PendingAttestationInElectra);
            };

            let pending_attestation = PendingAttestation {
                aggregation_bits: attestation.aggregation_bits.clone(),
                data: attestation.data.clone(),
                inclusion_delay: state.slot().safe_sub(attestation.data.slot)?.as_u64(),
                proposer_index,
            };

            if attestation.data.target.epoch == state.current_epoch() {
                state
                    .as_base_mut()?
                    .current_epoch_attestations
                    .push(pending_attestation)?;
            } else {
                state
                    .as_base_mut()?
                    .previous_epoch_attestations
                    .push(pending_attestation)?;
            }
        }

        Ok(())
    }
}

pub mod altair_deneb {
    use super::*;
    use crate::common::update_progressive_balances_cache::update_progressive_balances_on_attestation;

    pub fn process_attestations<'a, E: EthSpec, I>(
        state: &mut BeaconState<E>,
        attestations: I,
        verify_signatures: VerifySignatures,
        ctxt: &mut ConsensusContext<E>,
        spec: &ChainSpec,
    ) -> Result<(), BlockProcessingError>
    where
        I: Iterator<Item = AttestationRef<'a, E>>,
    {
        attestations.enumerate().try_for_each(|(i, attestation)| {
            process_attestation(state, attestation, i, ctxt, verify_signatures, spec)
        })
    }

    pub fn process_attestation<E: EthSpec>(
        state: &mut BeaconState<E>,
        attestation: AttestationRef<E>,
        att_index: usize,
        ctxt: &mut ConsensusContext<E>,
        verify_signatures: VerifySignatures,
        spec: &ChainSpec,
    ) -> Result<(), BlockProcessingError> {
        let proposer_index = ctxt.get_proposer_index(state, spec)?;
        let previous_epoch = ctxt.previous_epoch;
        let current_epoch = ctxt.current_epoch;

        let indexed_att = verify_attestation_for_block_inclusion(
            state,
            attestation,
            ctxt,
            verify_signatures,
            spec,
        )
        .map_err(|e| e.into_with_index(att_index))?;

        // Matching roots, participation flag indices
        let data = attestation.data();
        let inclusion_delay = state.slot().safe_sub(data.slot)?.as_u64();
        let participation_flag_indices =
            get_attestation_participation_flag_indices(state, data, None, inclusion_delay, spec)?;

        // Update epoch participation flags.
        let mut proposer_reward_numerator = 0;
        for index in indexed_att.attesting_indices_iter() {
            let index = *index as usize;

            let validator_effective_balance = state.epoch_cache().get_effective_balance(index)?;
            let validator_slashed = state.slashings_cache().is_slashed(index);

            for (flag_index, &weight) in PARTICIPATION_FLAG_WEIGHTS.iter().enumerate() {
                let mut epoch_participation = state.get_epoch_participation_mut(
                    data.target.epoch,
                    previous_epoch,
                    current_epoch,
                )?;

                if participation_flag_indices.contains(&flag_index) {
                    let validator_participation = epoch_participation
                        .get_mut(index)
                        .ok_or(BeaconStateError::ParticipationOutOfBounds(index))?;

                    if !validator_participation.has_flag(flag_index)? {
                        validator_participation.add_flag(flag_index)?;
                        proposer_reward_numerator
                            .safe_add_assign(state.get_base_reward(index)?.safe_mul(weight)?)?;

                        update_progressive_balances_on_attestation(
                            state,
                            data.target.epoch,
                            flag_index,
                            validator_effective_balance,
                            validator_slashed,
                        )?;
                    }
                }
            }
        }

        let proposer_reward_denominator = WEIGHT_DENOMINATOR
            .safe_sub(PROPOSER_WEIGHT)?
            .safe_mul(WEIGHT_DENOMINATOR)?
            .safe_div(PROPOSER_WEIGHT)?;
        let proposer_reward = proposer_reward_numerator.safe_div(proposer_reward_denominator)?;
        increase_balance(state, proposer_index as usize, proposer_reward)?;
        Ok(())
    }
}

pub mod gloas {
    use super::*;
    use crate::common::update_progressive_balances_cache::update_progressive_balances_on_attestation;

    pub fn process_attestations<'a, E: EthSpec, I>(
        state: &mut BeaconState<E>,
        attestations: I,
        verify_signatures: VerifySignatures,
        parent_slot: Option<Slot>,
        ctxt: &mut ConsensusContext<E>,
        spec: &ChainSpec,
    ) -> Result<(), BlockProcessingError>
    where
        I: Iterator<Item = AttestationRef<'a, E>>,
    {
        attestations.enumerate().try_for_each(|(i, attestation)| {
            process_attestation(
                state,
                attestation,
                i,
                verify_signatures,
                parent_slot,
                ctxt,
                spec,
            )
        })
    }

    pub fn process_attestation<E: EthSpec>(
        state: &mut BeaconState<E>,
        attestation: AttestationRef<E>,
        att_index: usize,
        verify_signatures: VerifySignatures,
        parent_slot: Option<Slot>,
        ctxt: &mut ConsensusContext<E>,
        spec: &ChainSpec,
    ) -> Result<(), BlockProcessingError> {
        let proposer_index = ctxt.get_proposer_index(state, spec)?;
        let previous_epoch = ctxt.previous_epoch;
        let current_epoch = ctxt.current_epoch;

        let indexed_att = verify_attestation_for_block_inclusion(
            state,
            attestation,
            ctxt,
            verify_signatures,
            spec,
        )
        .map_err(|e| e.into_with_index(att_index))?;

        // Matching roots, participation flag indices
        let data = attestation.data();
        let inclusion_delay = state.slot().safe_sub(data.slot)?.as_u64();
        let participation_flag_indices = get_attestation_participation_flag_indices(
            state,
            data,
            parent_slot,
            inclusion_delay,
            spec,
        )?;

        // [New in EIP-7732]
        let current_epoch_target = data.target.epoch == state.current_epoch();
        let slot_mod = data
            .slot
            .as_usize()
            .safe_rem(E::slots_per_epoch() as usize)?;
        let payment_index = if current_epoch_target {
            (E::slots_per_epoch() as usize).safe_add(slot_mod)?
        } else {
            slot_mod
        };
        // Cached here to avoid repeat lookups. The withdrawal amount is immutable throughout
        // this whole function.
        let payment_withdrawal_amount = state
            .builder_pending_payments()?
            .get(payment_index)
            .ok_or(BlockProcessingError::BuilderPaymentIndexOutOfBounds(
                payment_index,
            ))?
            .withdrawal
            .amount;

        // Update epoch participation flags.
        let mut proposer_reward_numerator = 0;
        for index in indexed_att.attesting_indices_iter() {
            let index = *index as usize;

            let validator_effective_balance = state.epoch_cache().get_effective_balance(index)?;
            let validator_slashed = state.slashings_cache().is_slashed(index);

            // [New in Gloas:EIP7732]
            let had_no_participation = state
                .get_epoch_participation_mut(data.target.epoch, previous_epoch, current_epoch)?
                .get(index)
                .ok_or(BeaconStateError::ParticipationOutOfBounds(index))?
                .into_u8()
                == 0;

            // [New in Gloas:EIP7732]
            let mut will_set_new_flag = false;

            for (flag_index, &weight) in PARTICIPATION_FLAG_WEIGHTS.iter().enumerate() {
                let mut epoch_participation = state.get_epoch_participation_mut(
                    data.target.epoch,
                    previous_epoch,
                    current_epoch,
                )?;

                if participation_flag_indices.contains(&flag_index) {
                    let validator_participation = epoch_participation
                        .get_mut(index)
                        .ok_or(BeaconStateError::ParticipationOutOfBounds(index))?;

                    if !validator_participation.has_flag(flag_index)? {
                        validator_participation.add_flag(flag_index)?;
                        proposer_reward_numerator
                            .safe_add_assign(state.get_base_reward(index)?.safe_mul(weight)?)?;
                        will_set_new_flag = true;

                        update_progressive_balances_on_attestation(
                            state,
                            data.target.epoch,
                            flag_index,
                            validator_effective_balance,
                            validator_slashed,
                        )?;
                    }
                }
            }

            // [New in Gloas:EIP7732]
            if will_set_new_flag
                && had_no_participation
                && state.is_attestation_same_slot(data)?
                && payment_withdrawal_amount > 0
            {
                let builder_payments = state.builder_pending_payments_mut()?;
                let payment = builder_payments.get_mut(payment_index).ok_or(
                    BlockProcessingError::BuilderPaymentIndexOutOfBounds(payment_index),
                )?;
                payment
                    .weight
                    .safe_add_assign(validator_effective_balance)?;
            }
        }

        let proposer_reward_denominator = WEIGHT_DENOMINATOR
            .safe_sub(PROPOSER_WEIGHT)?
            .safe_mul(WEIGHT_DENOMINATOR)?
            .safe_div(PROPOSER_WEIGHT)?;
        let proposer_reward = proposer_reward_numerator.safe_div(proposer_reward_denominator)?;
        increase_balance(state, proposer_index as usize, proposer_reward)?;

        // [New in Gloas:EIP7732]
        // Update builder payment weight
        // No-op, this is done inline above.

        Ok(())
    }
}

/// Validates each `ProposerSlashingBase` and updates the state, short-circuiting on an invalid object.
///
/// Returns `Ok(())` if the validation and state updates completed successfully, otherwise returns
/// an `Err` describing the invalid object or cause of failure.
pub fn process_proposer_slashings<E: EthSpec>(
    state: &mut BeaconState<E>,
    proposer_slashings: &[ProposerSlashingBase],
    verify_signatures: VerifySignatures,
    ctxt: &mut ConsensusContext<E>,
    spec: &ChainSpec,
) -> Result<(), BlockProcessingError> {
    state.build_slashings_cache()?;

    // Verify and apply proposer slashings in series.
    // We have to verify in series because an invalid block may contain multiple slashings
    // for the same validator, and we need to correctly detect and reject that.
    proposer_slashings
        .iter()
        .enumerate()
        .try_for_each(|(i, proposer_slashing)| {
            verify_proposer_slashing(proposer_slashing, state, verify_signatures, spec)
                .map_err(|e| e.into_with_index(i))?;

            slash_validator(
                state,
                proposer_slashing.signed_header_1.message.proposer_index as usize,
                None,
                ctxt,
                spec,
            )?;

            Ok(())
        })
}

/// Validates each `AttesterSlashing` and updates the state, short-circuiting on an invalid object.
///
/// Returns `Ok(())` if the validation and state updates completed successfully, otherwise returns
/// an `Err` describing the invalid object or cause of failure.
pub fn process_attester_slashings<'a, E: EthSpec, I>(
    state: &mut BeaconState<E>,
    attester_slashings: I,
    verify_signatures: VerifySignatures,
    ctxt: &mut ConsensusContext<E>,
    spec: &ChainSpec,
) -> Result<(), BlockProcessingError>
where
    I: Iterator<Item = AttesterSlashingRef<'a, E>>,
{
    state.build_slashings_cache()?;

    for (i, attester_slashing) in attester_slashings.enumerate() {
        let slashable_indices =
            verify_attester_slashing(state, attester_slashing, verify_signatures, spec)
                .map_err(|e| e.into_with_index(i))?;

        for i in slashable_indices {
            slash_validator(state, i as usize, None, ctxt, spec)?;
        }
    }

    Ok(())
}

/// Wrapper function to handle calling the correct version of `process_attestations` based on
/// the fork.
pub fn process_attestations<E: EthSpec, Payload: AbstractExecPayload<E>>(
    state: &mut BeaconState<E>,
    block_body: BeaconBlockBodyRef<E, Payload>,
    verify_signatures: VerifySignatures,
    parent_slot: Option<Slot>,
    ctxt: &mut ConsensusContext<E>,
    spec: &ChainSpec,
) -> Result<(), BlockProcessingError> {
    if state.fork_name_unchecked().gloas_enabled() {
        gloas::process_attestations(
            state,
            block_body.attestations(),
            verify_signatures,
            parent_slot,
            ctxt,
            spec,
        )?;
    } else if state.fork_name_unchecked().altair_enabled() {
        altair_deneb::process_attestations(
            state,
            block_body.attestations(),
            verify_signatures,
            ctxt,
            spec,
        )?;
    } else {
        base::process_attestations(
            state,
            block_body.attestations(),
            verify_signatures,
            ctxt,
            spec,
        )?;
    }
    Ok(())
}

/// Validates each `Exit` and updates the state, short-circuiting on an invalid object.
///
/// Returns `Ok(())` if the validation and state updates completed successfully, otherwise returns
/// an `Err` describing the invalid object or cause of failure.
pub fn process_exits<E: EthSpec>(
    state: &mut BeaconState<E>,
    voluntary_exits: &[SignedVoluntaryExit],
    verify_signatures: VerifySignatures,
    spec: &ChainSpec,
) -> Result<(), BlockProcessingError> {
    // Verify and apply each exit in series. We iterate in series because higher-index exits may
    // become invalid due to the application of lower-index ones.
    for (i, exit) in voluntary_exits.iter().enumerate() {
        // Exits must specify an epoch when they become valid; they are not valid before then.
        let current_epoch = state.current_epoch();
        if current_epoch < exit.message.epoch {
            return Err(BlockOperationError::invalid(ExitInvalid::FutureEpoch {
                state: current_epoch,
                exit: exit.message.epoch,
            })
            .into_with_index(i));
        }

        verify_exit(state, Some(current_epoch), exit, verify_signatures, spec)
            .map_err(|e| e.into_with_index(i))?;

        initiate_validator_exit(state, exit.message.validator_index as usize, spec)?;
    }
    Ok(())
}

/// Initiate the exit of a builder. [New in Gloas:EIP7732]
fn initiate_builder_exit<E: EthSpec>(
    state: &mut BeaconState<E>,
    builder_index: u64,
    spec: &ChainSpec,
) -> Result<(), BeaconStateError> {
    let current_epoch = state.current_epoch();
    let builder = state
        .builders_mut()?
        .get_mut(builder_index as usize)
        .ok_or(BeaconStateError::UnknownBuilder(builder_index))?;

    // Return if builder already initiated exit
    if builder.withdrawable_epoch != spec.far_future_epoch {
        return Ok(());
    }

    // Set builder exit epoch
    builder.withdrawable_epoch = current_epoch.safe_add(spec.min_builder_withdrawability_delay)?;

    Ok(())
}

/// Validates each `bls_to_execution_change` and updates the state
///
/// Returns `Ok(())` if the validation and state updates completed successfully. Otherwise returns
/// an `Err` describing the invalid object or cause of failure.
pub fn process_bls_to_execution_changes<E: EthSpec>(
    state: &mut BeaconState<E>,
    bls_to_execution_changes: &[SignedBlsToExecutionChange],
    verify_signatures: VerifySignatures,
    spec: &ChainSpec,
) -> Result<(), BlockProcessingError> {
    for (i, signed_address_change) in bls_to_execution_changes.iter().enumerate() {
        verify_bls_to_execution_change(state, signed_address_change, verify_signatures, spec)
            .map_err(|e| e.into_with_index(i))?;

        state
            .get_validator_mut(signed_address_change.message.validator_index as usize)?
            .change_withdrawal_credentials(
                &signed_address_change.message.to_execution_address,
                spec,
            );
    }

    Ok(())
}

/// Validates each `Deposit` and updates the state, short-circuiting on an invalid object.
///
/// Returns `Ok(())` if the validation and state updates completed successfully, otherwise returns
/// an `Err` describing the invalid object or cause of failure.
pub fn process_deposits<E: EthSpec>(
    state: &mut BeaconState<E>,
    deposits: &[Deposit],
    spec: &ChainSpec,
) -> Result<(), BlockProcessingError> {
    // [Modified in Electra:EIP6110]
    // Disable former deposit mechanism once all prior deposits are processed
    let deposit_requests_start_index = state.deposit_requests_start_index().unwrap_or(u64::MAX);
    let eth1_deposit_index_limit = std::cmp::min(
        deposit_requests_start_index,
        state.eth1_data().deposit_count,
    );

    if state.eth1_deposit_index() < eth1_deposit_index_limit {
        let expected_deposit_len = std::cmp::min(
            E::MaxDeposits::to_u64(),
            eth1_deposit_index_limit.safe_sub(state.eth1_deposit_index())?,
        );
        block_verify!(
            deposits.len() as u64 == expected_deposit_len,
            BlockProcessingError::DepositCountInvalid {
                expected: expected_deposit_len as usize,
                found: deposits.len(),
            }
        );
    } else {
        block_verify!(
            deposits.len() as u64 == 0,
            BlockProcessingError::DepositCountInvalid {
                expected: 0,
                found: deposits.len(),
            }
        );
    }

    // Verify merkle proofs in parallel.
    deposits
        .par_iter()
        .enumerate()
        .try_for_each(|(i, deposit)| {
            verify_deposit_merkle_proof(
                state,
                deposit,
                state.eth1_deposit_index().safe_add(i as u64)?,
                spec,
            )
            .map_err(|e| e.into_with_index(i))
        })?;

    // Update the state in series.
    for deposit in deposits {
        apply_deposit(state, deposit.data.clone(), None, true, spec)?;
    }

    Ok(())
}

/// Process a single deposit, verifying its merkle proof if provided.
pub fn apply_deposit<E: EthSpec>(
    state: &mut BeaconState<E>,
    deposit_data: DepositData,
    proof: Option<FixedVector<Hash256, U33>>,
    increment_eth1_deposit_index: bool,
    spec: &ChainSpec,
) -> Result<(), BlockProcessingError> {
    let deposit_index = state.eth1_deposit_index() as usize;
    if let Some(proof) = proof {
        let deposit = Deposit {
            proof,
            data: deposit_data.clone(),
        };
        verify_deposit_merkle_proof(state, &deposit, state.eth1_deposit_index(), spec)
            .map_err(|e| e.into_with_index(deposit_index))?;
    }

    if increment_eth1_deposit_index {
        state.eth1_deposit_index_mut().safe_add_assign(1)?;
    }

    // Get an `Option<u64>` where `u64` is the validator index if this deposit public key
    // already exists in the beacon_state.
    let validator_index = get_existing_validator_index(state, &deposit_data.pubkey)
        .map_err(|e| e.into_with_index(deposit_index))?;

    let amount = deposit_data.amount;

    if let Some(index) = validator_index {
        // [Modified in Electra:EIP7251]
        if let Ok(mut pending_deposits) = state.pending_deposits_mut() {
            pending_deposits.push(PendingDeposit {
                pubkey: deposit_data.pubkey,
                withdrawal_credentials: deposit_data.withdrawal_credentials,
                amount,
                signature: deposit_data.signature,
                slot: spec.genesis_slot, // Use `genesis_slot` to distinguish from a pending deposit request
            })?;
        } else {
            // Update the existing validator balance.
            increase_balance(state, index as usize, amount)?;
        }
    }
    // New validator
    else {
        // The signature should be checked for new validators. Return early for a bad
        // signature.
        if is_valid_deposit_signature(&deposit_data, spec).is_err() {
            return Ok(());
        }

        state.add_validator_to_registry(
            compute_deposit_pubkey(&deposit_data.pubkey),
            compute_deposit_vrf_root(&deposit_data.pubkey, &deposit_data.signature),
            deposit_data.withdrawal_credentials,
            if state.fork_name_unchecked() >= ForkName::Electra {
                0
            } else {
                amount
            },
            spec,
        )?;

        // [New in Electra:EIP7251]
        if let Ok(mut pending_deposits) = state.pending_deposits_mut() {
            pending_deposits.push(PendingDeposit {
                pubkey: deposit_data.pubkey,
                withdrawal_credentials: deposit_data.withdrawal_credentials,
                amount,
                signature: deposit_data.signature,
                slot: spec.genesis_slot, // Use `genesis_slot` to distinguish from a pending deposit request
            })?;
        }
    }

    Ok(())
}

// Make sure to build the pubkey cache before calling this function
pub fn process_withdrawal_requests<E: EthSpec>(
    state: &mut BeaconState<E>,
    requests: &[WithdrawalRequest],
    spec: &ChainSpec,
) -> Result<(), BlockProcessingError> {
    for request in requests {
        if state.fork_name_unchecked() == ForkName::Pq
            && is_legacy_deposit_pubkey(&request.validator_pubkey)
        {
            continue;
        }
        let amount = request.amount;
        let is_full_exit_request = amount == spec.full_exit_request_amount;

        // If partial withdrawal queue is full, only full exits are processed
        if state.pending_partial_withdrawals()?.len() == E::pending_partial_withdrawals_limit()
            && !is_full_exit_request
        {
            continue;
        }

        // Verify pubkey exists
        let Some(validator_index) = state
            .pubkey_cache()
            .get(&compute_deposit_pubkey(&request.validator_pubkey))
        else {
            continue;
        };

        let validator = state.get_validator(validator_index)?;
        // Verify withdrawal credentials
        let has_correct_credential = validator.has_execution_withdrawal_credential(spec);
        let is_correct_source_address = validator
            .get_execution_withdrawal_address(spec)
            .map(|addr| addr == request.source_address)
            .unwrap_or(false);

        if !(has_correct_credential && is_correct_source_address) {
            continue;
        }

        // Verify the validator is active
        if !validator.is_active_at(state.current_epoch()) {
            continue;
        }

        // Verify exit has not been initiated
        if validator.exit_epoch != spec.far_future_epoch {
            continue;
        }

        // Verify the validator has been active long enough
        if state.current_epoch()
            < validator
                .activation_epoch
                .safe_add(spec.shard_committee_period)?
        {
            continue;
        }

        let pending_balance_to_withdraw = state.get_pending_balance_to_withdraw(validator_index)?;
        if is_full_exit_request {
            // Only exit validator if it has no pending withdrawals in the queue
            if pending_balance_to_withdraw == 0 {
                initiate_validator_exit(state, validator_index, spec)?
            }
            continue;
        }

        let balance = state.get_balance(validator_index)?;
        let has_sufficient_effective_balance =
            validator.effective_balance >= spec.min_activation_balance;
        let has_excess_balance = balance
            > spec
                .min_activation_balance
                .safe_add(pending_balance_to_withdraw)?;

        // Only allow partial withdrawals with compounding withdrawal credentials
        if validator.has_compounding_withdrawal_credential(spec)
            && has_sufficient_effective_balance
            && has_excess_balance
        {
            let to_withdraw = std::cmp::min(
                balance
                    .safe_sub(spec.min_activation_balance)?
                    .safe_sub(pending_balance_to_withdraw)?,
                amount,
            );
            let exit_queue_epoch = state.compute_exit_epoch_and_update_churn(to_withdraw, spec)?;
            let withdrawable_epoch =
                exit_queue_epoch.safe_add(spec.min_validator_withdrawability_delay)?;
            state
                .pending_partial_withdrawals_mut()?
                .push(PendingPartialWithdrawal {
                    validator_index: validator_index as u64,
                    amount: to_withdraw,
                    withdrawable_epoch,
                })?;
        }
    }
    Ok(())
}

pub fn process_deposit_requests<E: EthSpec>(
    state: &mut BeaconState<E>,
    deposit_requests: &[DepositRequest],
    spec: &ChainSpec,
) -> Result<(), BlockProcessingError> {
    for request in deposit_requests {
        if state.fork_name_unchecked() == ForkName::Pq {
            let pubkey = compute_deposit_pubkey(&request.pubkey);
            let pq_state = state.as_pq_mut()?;
            // The spec's `get_validator_preregistration` matches on the public key alone. A
            // stored record is live until the epoch sweep removes it, so no expiry comparison
            // belongs here.
            if let Some(binding) = pq_state
                .validator_preregistrations
                .iter()
                .find(|record| record.pubkey == pubkey)
            {
                if request.withdrawal_credentials != binding.withdrawal_credentials
                    || request.signature.serialize().first_chunk::<32>()
                        != Some(&binding.vrf_root.0)
                {
                    continue;
                }
                pq_state.validator_preregistrations = milhouse::ProgressiveList::new(
                    pq_state
                        .validator_preregistrations
                        .iter()
                        .filter(|record| record.pubkey != pubkey)
                        .cloned()
                        .collect(),
                )?;
            }
        }
        // Set deposit receipt start index if pre-Fulu.
        // Support for the former Eth1 bridge deposit mechanism was removed in Fulu.
        if !state.fork_name_unchecked().fulu_enabled()
            && state.deposit_requests_start_index()? == spec.unset_deposit_requests_start_index
        {
            *state.deposit_requests_start_index_mut()? = request.index
        }
        let slot = state.slot();

        // [New in Electra:EIP7251]
        if let Ok(mut pending_deposits) = state.pending_deposits_mut() {
            pending_deposits.push(PendingDeposit {
                pubkey: request.pubkey,
                withdrawal_credentials: request.withdrawal_credentials,
                amount: request.amount,
                signature: request.signature.clone(),
                slot,
            })?;
        }
    }

    Ok(())
}

/// The spec's `process_validator_preregistration_request`, for each request in order.
///
/// The caller must have brought the public key cache up to date.
pub fn process_validator_preregistration_requests<E: EthSpec>(
    state: &mut BeaconState<E>,
    requests: &[ValidatorPreregistrationRequest],
    spec: &ChainSpec,
) -> Result<(), BlockProcessingError> {
    for request in requests {
        let expiry_epoch = state
            .current_epoch()
            .safe_add(spec.preregistration_expiry_epochs)?;
        if state.as_pq()?.validator_preregistrations.len() as u64 >= spec.preregistrations_limit
            || state
                .as_pq()?
                .validator_preregistrations
                .iter()
                .any(|record| record.pubkey == request.pubkey)
            || state.pubkey_cache().get(&request.pubkey).is_some()
            || state
                .pending_deposits()?
                .iter()
                .any(|deposit| compute_deposit_pubkey(&deposit.pubkey) == request.pubkey)
        {
            continue;
        }
        state
            .as_pq_mut()?
            .validator_preregistrations
            .push(ValidatorPreregistration {
                pubkey: request.pubkey,
                withdrawal_credentials: request.withdrawal_credentials,
                vrf_root: request.vrf_root,
                expiry_epoch,
            })?;
    }
    Ok(())
}

/// The spec's `process_builder_preregistration_request`, for each request in order.
pub fn process_builder_preregistration_requests<E: EthSpec>(
    state: &mut BeaconState<E>,
    requests: &[BuilderPreregistrationRequest],
    spec: &ChainSpec,
) -> Result<(), BlockProcessingError> {
    for request in requests {
        let expiry_epoch = state
            .current_epoch()
            .safe_add(spec.preregistration_expiry_epochs)?;
        if state.as_pq()?.builder_preregistrations.len() as u64 >= spec.preregistrations_limit
            || state
                .as_pq()?
                .builder_preregistrations
                .iter()
                .any(|record| record.pubkey == request.pubkey)
            || state
                .builders()?
                .iter()
                .any(|builder| builder.pubkey == request.pubkey)
        {
            continue;
        }
        state
            .as_pq_mut()?
            .builder_preregistrations
            .push(BuilderPreregistration {
                pubkey: request.pubkey,
                withdrawal_credentials: request.withdrawal_credentials,
                expiry_epoch,
            })?;
    }
    Ok(())
}

/// The spec's `process_voluntary_exit_request`, for each request in order.
///
/// The system contract verifies the exit's signature, so the request carries none. The caller
/// must have brought the public key cache up to date.
pub fn process_voluntary_exit_requests<E: EthSpec>(
    state: &mut BeaconState<E>,
    requests: &[VoluntaryExitRequest],
    spec: &ChainSpec,
) -> Result<(), BlockProcessingError> {
    for request in requests {
        let Some(index) = state.pubkey_cache().get(&request.pubkey) else {
            continue;
        };
        let current_epoch = state.current_epoch();
        let validator = state.get_validator(index)?;
        if !validator.is_active_at(current_epoch)
            || validator.exit_epoch != spec.far_future_epoch
            || current_epoch
                < validator
                    .activation_epoch
                    .safe_add(spec.shard_committee_period)?
            || state.get_pending_balance_to_withdraw(index)? != 0
        {
            continue;
        }
        initiate_validator_exit(state, index, spec)?;
    }
    Ok(())
}

pub fn process_builder_deposit_requests<E: EthSpec>(
    state: &mut BeaconState<E>,
    builder_deposit_requests: &[BuilderDepositRequest],
    spec: &ChainSpec,
) -> Result<(), BlockProcessingError> {
    for builder_deposit_request in builder_deposit_requests {
        process_builder_deposit_request(state, builder_deposit_request, spec)?;
    }

    Ok(())
}

fn process_builder_deposit_request<E: EthSpec>(
    state: &mut BeaconState<E>,
    builder_deposit_request: &BuilderDepositRequest,
    spec: &ChainSpec,
) -> Result<(), BlockProcessingError> {
    if !is_builder_withdrawal_credential(builder_deposit_request.withdrawal_credentials, spec) {
        return Ok(());
    }

    let pubkey = compute_deposit_pubkey(&builder_deposit_request.pubkey);
    let is_pq = state.fork_name_unchecked() == ForkName::Pq;
    if is_pq {
        let pq_state = state.as_pq_mut()?;
        // As for validators, the spec's `get_builder_preregistration` matches on the public key
        // alone.
        if let Some(binding) = pq_state
            .builder_preregistrations
            .iter()
            .find(|record| record.pubkey == pubkey)
        {
            if builder_deposit_request.withdrawal_credentials != binding.withdrawal_credentials {
                return Ok(());
            }
            pq_state.builder_preregistrations = milhouse::ProgressiveList::new(
                pq_state
                    .builder_preregistrations
                    .iter()
                    .filter(|record| record.pubkey != pubkey)
                    .cloned()
                    .collect(),
            )?;
        }
    }
    let builder_index = state
        .builders()?
        .iter()
        .position(|builder| builder.pubkey == pubkey);

    match builder_index {
        None => {
            if is_pq || builder_deposit_request.is_valid_builder_deposit_signature(spec) {
                let slot = state.slot();
                let index = state.add_builder_to_registry(
                    pubkey,
                    PAYLOAD_BUILDER_VERSION,
                    builder_deposit_request.withdrawal_credentials,
                    builder_deposit_request.amount,
                    slot,
                    spec,
                )?;
                if is_pq && is_legacy_deposit_pubkey(&builder_deposit_request.pubkey) {
                    initiate_builder_exit(state, index, spec)?;
                }
            }
        }
        Some(builder_index) => {
            let current_epoch = state.current_epoch();
            let builder = state
                .builders_mut()?
                .get_mut(builder_index)
                .ok_or(BeaconStateError::UnknownBuilder(builder_index as u64))?;

            // Anyone can make a regular deposit for the key derived from a BLS key.
            // So a legacy deposit tops up only a builder with the same execution address.
            if is_pq
                && is_legacy_deposit_pubkey(&builder_deposit_request.pubkey)
                && builder_deposit_request
                    .withdrawal_credentials
                    .as_slice()
                    .get(12..)
                    != Some(builder.execution_address.as_slice())
            {
                return Ok(());
            }

            if builder.withdrawable_epoch != spec.far_future_epoch && builder.balance == 0 {
                builder.withdrawable_epoch =
                    current_epoch.safe_add(spec.min_builder_withdrawability_delay)?;
            }

            builder
                .balance
                .safe_add_assign(builder_deposit_request.amount)?;
        }
    }

    Ok(())
}

pub fn process_builder_exit_requests<E: EthSpec>(
    state: &mut BeaconState<E>,
    builder_exit_requests: &[BuilderExitRequest],
    spec: &ChainSpec,
) -> Result<(), BlockProcessingError> {
    for builder_exit_request in builder_exit_requests {
        process_builder_exit_request(state, builder_exit_request, spec)?;
    }

    Ok(())
}

fn process_builder_exit_request<E: EthSpec>(
    state: &mut BeaconState<E>,
    builder_exit_request: &BuilderExitRequest,
    spec: &ChainSpec,
) -> Result<(), BlockProcessingError> {
    let pubkey = if state.fork_name_unchecked() == ForkName::Pq {
        // The builder exit request names the suffix regardless of its prefix.
        let (_, key) = builder_exit_request
            .pubkey
            .as_serialized()
            .split_last_chunk::<32>()
            .ok_or(BeaconStateError::IncorrectStateVariant)?;
        XmssPublicKey::from(*key)
    } else {
        compute_deposit_pubkey(&builder_exit_request.pubkey)
    };
    let Some(builder_index) = state
        .builders()?
        .iter()
        .position(|builder| builder.pubkey == pubkey)
        .map(|i| i as u64)
    else {
        return Ok(());
    };

    if !state.is_active_builder(builder_index, spec)? {
        return Ok(());
    }

    if state.get_builder(builder_index)?.execution_address != builder_exit_request.source_address {
        return Ok(());
    }

    if state.get_pending_balance_to_withdraw_for_builder(builder_index)? != 0 {
        return Ok(());
    }

    initiate_builder_exit(state, builder_index, spec)?;

    Ok(())
}

// Make sure to build the pubkey cache before calling this function
pub fn process_consolidation_requests<E: EthSpec>(
    state: &mut BeaconState<E>,
    consolidation_requests: &[ConsolidationRequest],
    spec: &ChainSpec,
) -> Result<(), BlockProcessingError> {
    for request in consolidation_requests {
        process_consolidation_request(state, request, spec)?;
    }

    Ok(())
}

fn is_valid_switch_to_compounding_request<E: EthSpec>(
    state: &BeaconState<E>,
    consolidation_request: &ConsolidationRequest,
    spec: &ChainSpec,
) -> Result<bool, BlockProcessingError> {
    // Switch to compounding requires source and target be equal
    if consolidation_request.source_pubkey != consolidation_request.target_pubkey {
        return Ok(false);
    }

    // Verify pubkey exists
    let Some(source_index) = state.pubkey_cache().get(&compute_deposit_pubkey(
        &consolidation_request.source_pubkey,
    )) else {
        // source validator doesn't exist
        return Ok(false);
    };

    let source_validator = state.get_validator(source_index)?;
    // Verify the source withdrawal credentials
    // Note: We need to specifically check for eth1 withdrawal credentials here
    // If the validator is already compounding, the compounding request is not valid.
    if let Some(withdrawal_address) = source_validator
        .has_eth1_withdrawal_credential(spec)
        .then(|| {
            source_validator
                .withdrawal_credentials
                .as_slice()
                .get(12..)
                .map(Address::from_slice)
        })
        .flatten()
    {
        if withdrawal_address != consolidation_request.source_address {
            return Ok(false);
        }
    } else {
        // Source doesn't have eth1 withdrawal credentials
        return Ok(false);
    }

    // Verify the source is active
    let current_epoch = state.current_epoch();
    if !source_validator.is_active_at(current_epoch) {
        return Ok(false);
    }
    // Verify exits for source has not been initiated
    if source_validator.exit_epoch != spec.far_future_epoch {
        return Ok(false);
    }

    Ok(true)
}

pub fn process_consolidation_request<E: EthSpec>(
    state: &mut BeaconState<E>,
    consolidation_request: &ConsolidationRequest,
    spec: &ChainSpec,
) -> Result<(), BlockProcessingError> {
    if state.fork_name_unchecked() == ForkName::Pq
        && (is_legacy_deposit_pubkey(&consolidation_request.source_pubkey)
            || is_legacy_deposit_pubkey(&consolidation_request.target_pubkey))
    {
        return Ok(());
    }
    if is_valid_switch_to_compounding_request(state, consolidation_request, spec)? {
        let Some(source_index) = state.pubkey_cache().get(&compute_deposit_pubkey(
            &consolidation_request.source_pubkey,
        )) else {
            // source validator doesn't exist. This is unreachable as `is_valid_switch_to_compounding_request`
            // will return false in that case.
            return Ok(());
        };
        state.switch_to_compounding_validator(source_index, spec)?;
        return Ok(());
    }

    // Verify that source != target, so a consolidation cannot be used as an exit.
    if consolidation_request.source_pubkey == consolidation_request.target_pubkey {
        return Ok(());
    }

    // If the pending consolidations queue is full, consolidation requests are ignored
    if state.pending_consolidations()?.len() == E::PendingConsolidationsLimit::to_usize() {
        return Ok(());
    }
    // If there is too little available consolidation churn limit, consolidation requests are ignored
    if state.get_consolidation_churn_limit(spec)? <= spec.min_activation_balance {
        return Ok(());
    }

    let Some(source_index) = state.pubkey_cache().get(&compute_deposit_pubkey(
        &consolidation_request.source_pubkey,
    )) else {
        // source validator doesn't exist
        return Ok(());
    };
    let Some(target_index) = state.pubkey_cache().get(&compute_deposit_pubkey(
        &consolidation_request.target_pubkey,
    )) else {
        // target validator doesn't exist
        return Ok(());
    };

    let source_validator = state.get_validator(source_index)?;
    // Verify the source withdrawal credentials
    if let Some(withdrawal_address) = source_validator.get_execution_withdrawal_address(spec) {
        if withdrawal_address != consolidation_request.source_address {
            return Ok(());
        }
    } else {
        // Source doen't have execution withdrawal credentials
        return Ok(());
    }

    let target_validator = state.get_validator(target_index)?;
    // Verify the target has compounding withdrawal credentials
    if !target_validator.has_compounding_withdrawal_credential(spec) {
        return Ok(());
    }

    // Verify the source and target are active
    let current_epoch = state.current_epoch();
    if !source_validator.is_active_at(current_epoch)
        || !target_validator.is_active_at(current_epoch)
    {
        return Ok(());
    }
    // Verify exits for source and target have not been initiated
    if source_validator.exit_epoch != spec.far_future_epoch
        || target_validator.exit_epoch != spec.far_future_epoch
    {
        return Ok(());
    }
    // Verify the source has been active long enough
    if current_epoch
        < source_validator
            .activation_epoch
            .safe_add(spec.shard_committee_period)?
    {
        return Ok(());
    }
    // Verify the source has no pending withdrawals in the queue
    if state.get_pending_balance_to_withdraw(source_index)? > 0 {
        return Ok(());
    }

    // Initiate source validator exit and append pending consolidation
    let source_exit_epoch = state
        .compute_consolidation_epoch_and_update_churn(source_validator.effective_balance, spec)?;
    let source_validator = state.get_validator_mut(source_index)?;
    source_validator.exit_epoch = source_exit_epoch;
    source_validator.withdrawable_epoch =
        source_exit_epoch.safe_add(spec.min_validator_withdrawability_delay)?;
    state
        .pending_consolidations_mut()?
        .push(PendingConsolidation {
            source_index: source_index as u64,
            target_index: target_index as u64,
        })?;

    Ok(())
}

pub fn process_payload_attestation<E: EthSpec>(
    state: &mut BeaconState<E>,
    payload_attestation: &PayloadAttestation<E>,
    att_index: usize,
    verify_signatures: VerifySignatures,
    ctxt: &mut ConsensusContext<E>,
    spec: &ChainSpec,
) -> Result<(), BlockProcessingError> {
    verify_payload_attestation(state, payload_attestation, ctxt, verify_signatures, spec)
        .map_err(|e| e.into_with_index(att_index))
}

pub fn process_payload_attestations<'a, E: EthSpec, I>(
    state: &mut BeaconState<E>,
    payload_attestations: I,
    verify_signatures: VerifySignatures,
    ctxt: &mut ConsensusContext<E>,
    spec: &ChainSpec,
) -> Result<(), BlockProcessingError>
where
    I: Iterator<Item = &'a PayloadAttestation<E>>,
{
    // Presently the PTC cache requires the committee cache for `state.slot() - 1` which is either
    // in the current or previous epoch.
    // TODO(gloas): These requirements may change if we introduce a PTC cache.
    state.build_committee_cache(RelativeEpoch::Current, spec)?;
    state.build_committee_cache(RelativeEpoch::Previous, spec)?;

    payload_attestations
        .enumerate()
        .try_for_each(|(i, payload_attestation)| {
            process_payload_attestation(
                state,
                payload_attestation,
                i,
                verify_signatures,
                ctxt,
                spec,
            )
        })
}
