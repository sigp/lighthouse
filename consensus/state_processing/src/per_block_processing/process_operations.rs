use super::*;
use crate::VerifySignatures;
use crate::common::{
    get_attestation_participation_flag_indices, increase_balance, initiate_validator_exit,
    slash_validator,
};
use crate::per_block_processing::errors::{BlockProcessingError, ExitInvalid, IntoWithIndex};
use crate::per_block_processing::verify_payload_attestation::verify_payload_attestation;
use bls::PublicKeyBytes;
use ssz_types::FixedVector;
use std::collections::HashMap;
use typenum::U33;
use types::consts::altair::{PARTICIPATION_FLAG_WEIGHTS, PROPOSER_WEIGHT, WEIGHT_DENOMINATOR};
use types::consts::gloas::PAYLOAD_BUILDER_VERSION;
use types::is_builder_withdrawal_credential;
use xmss::XmssPublicKey;

pub fn process_operations<E: EthSpec, Payload: AbstractExecPayload<E>>(
    state: &mut BeaconState<E>,
    block_body: BeaconBlockBodyRef<E, Payload>,
    verify_signatures: VerifySignatures,
    parent_slot: Option<Slot>,
    ctxt: &mut ConsensusContext<E>,
    spec: &ChainSpec,
) -> Result<(), BlockProcessingError> {
    // [New in Gloas:EIP7688] The spec asserts the operation list lengths explicitly.
    if state.fork_name_unchecked().gloas_enabled() {
        verify_operation_list_lengths(block_body)?;
    }

    let izar = state.fork_name_unchecked().izar_enabled();
    if izar {
        validate_izar_attestation_counts(block_body)?;
    }

    process_proposer_slashings(
        state,
        block_body.proposer_slashings(),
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
    if izar {
        let mut orbit_signature_count = 0;
        for attestation in block_body.attestations() {
            let epoch = attestation.data().target.epoch;
            let orbit = &state.get_attesting_set(epoch)?.orbit;
            let indexed = ctxt
                .get_indexed_attestation(state, attestation)
                .map_err(|error| error.into_with_index(0))?;
            orbit_signature_count += indexed
                .attesting_indices_iter()
                .filter(|index| orbit.binary_search(index).is_ok())
                .count();
        }
        let max = E::MaxOrbitAttestationSignaturesPerBlock::to_usize();
        block_verify!(
            orbit_signature_count <= max,
            BlockProcessingError::OperationListTooLong {
                kind: "orbit_attestation_signatures",
                length: orbit_signature_count,
                max,
            }
        );
        return Ok(());
    }
    if !state.fork_name_unchecked().heze_enabled() {
        process_deposits(state, block_body.deposits(), spec)?;
    }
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

/// Verify the lengths of the (progressive) operation lists, mirroring the length asserts in the
/// Gloas spec's `process_operations`.
///
/// The progressive list types enforce the same limits on decoding, construction and mutation, so
/// these checks are redundant with the types and are not expected to fail.
pub fn verify_operation_list_lengths<E: EthSpec, Payload: AbstractExecPayload<E>>(
    block_body: BeaconBlockBodyRef<E, Payload>,
) -> Result<(), BlockProcessingError> {
    let izar = block_body.fork_name().izar_enabled();
    let max_attestations = if izar {
        E::MaxAttestationsIzar::to_usize()
    } else {
        E::MaxAttestationsElectra::to_usize()
    };
    let checks: [(&str, usize, usize); 7] = [
        (
            "proposer_slashings",
            block_body.proposer_slashings().len(),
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
            max_attestations,
        ),
        // Legacy deposits are no longer processed: `assert len(body.deposits) == 0`.
        ("deposits", block_body.deposits().len(), 0),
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

/// Check Izar attestation signature counts before doing shuffle or signature work.
pub fn validate_izar_attestation_counts<E: EthSpec, Payload: AbstractExecPayload<E>>(
    body: BeaconBlockBodyRef<'_, E, Payload>,
) -> Result<usize, BlockProcessingError> {
    let mut count = 0;
    for (index, attestation) in body.attestations().enumerate() {
        let participants = attestation.num_set_aggregation_bits();
        let AttestationSignatureRef::Xmss(signatures) = attestation.signature() else {
            return Err(BlockProcessingError::IncorrectStateType);
        };
        block_verify!(
            signatures.len() == participants,
            BlockProcessingError::IndexedAttestationInvalid {
                index,
                reason: super::errors::IndexedAttestationInvalid::SignatureCountMismatch {
                    indices: participants,
                    signatures: signatures.len(),
                },
            }
        );
        count += participants;
    }
    let max = E::MaxAttestationSignaturesPerBlock::to_usize();
    block_verify!(
        count <= max,
        BlockProcessingError::OperationListTooLong {
            kind: "attestation_signatures",
            length: count,
            max,
        }
    );
    Ok(count)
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
        let izar = state.fork_name_unchecked().izar_enabled();
        let weights = if izar {
            types::consts::izar::PARTICIPATION_FLAG_WEIGHTS_IZAR
        } else {
            PARTICIPATION_FLAG_WEIGHTS
        };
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
            let mut base_reward = state.get_base_reward(index)?;
            if izar {
                let set = state.get_attesting_set(data.target.epoch)?;
                if set.orbit.binary_search(&(index as u64)).is_ok() {
                    base_reward = base_reward
                        .safe_mul(set.orbit_candidate_count)?
                        .safe_div(set.orbit.len() as u64)?;
                }
            }

            // [New in Gloas:EIP7732]
            let had_no_participation = state
                .get_epoch_participation_mut(data.target.epoch, previous_epoch, current_epoch)?
                .get(index)
                .ok_or(BeaconStateError::ParticipationOutOfBounds(index))?
                .into_u8()
                == 0;

            // [New in Gloas:EIP7732]
            let mut will_set_new_flag = false;

            for (flag_index, &weight) in weights.iter().enumerate() {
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
                        proposer_reward_numerator.safe_add_assign(base_reward.safe_mul(weight)?)?;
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

/// Validates each `ProposerSlashing` and updates the state, short-circuiting on an invalid object.
///
/// Returns `Ok(())` if the validation and state updates completed successfully, otherwise returns
/// an `Err` describing the invalid object or cause of failure.
pub fn process_proposer_slashings<'a, E: EthSpec>(
    state: &mut BeaconState<E>,
    proposer_slashings: impl IntoIterator<Item: Into<ProposerSlashingRef<'a>>>,
    verify_signatures: VerifySignatures,
    ctxt: &mut ConsensusContext<E>,
    spec: &ChainSpec,
) -> Result<(), BlockProcessingError> {
    state.build_slashings_cache()?;

    // Verify and apply proposer slashings in series.
    // We have to verify in series because an invalid block may contain multiple slashings
    // for the same validator, and we need to correctly detect and reject that.
    proposer_slashings
        .into_iter()
        .enumerate()
        .try_for_each(|(i, proposer_slashing)| {
            let proposer_slashing = proposer_slashing.into();
            verify_proposer_slashing(proposer_slashing, state, verify_signatures, spec)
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

/// Initiate the exit of a builder.
fn initiate_builder_exit<E: EthSpec>(
    state: &mut BeaconState<E>,
    builder_index: u64,
    spec: &ChainSpec,
) -> Result<(), BeaconStateError> {
    if state
        .get_builder_record(builder_index)?
        .withdrawable_epoch()
        == spec.far_future_epoch
    {
        let exit_epoch = state
            .current_epoch()
            .safe_add(spec.min_builder_withdrawability_delay)?;
        if state.fork_name_unchecked().izar_enabled() {
            let builder = state
                .builders_izar_mut()?
                .get_mut(builder_index as usize)
                .ok_or(BeaconStateError::UnknownBuilder(builder_index))?;
            builder.withdrawable_epoch = exit_epoch;
        } else {
            let builder = state
                .builders_mut()?
                .get_mut(builder_index as usize)
                .ok_or(BeaconStateError::UnknownBuilder(builder_index))?;
            builder.withdrawable_epoch = exit_epoch;
        }
    }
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
        state.eth1_data()?.deposit_count,
    );

    if state.eth1_deposit_index()? < eth1_deposit_index_limit {
        let expected_deposit_len = std::cmp::min(
            E::MaxDeposits::to_u64(),
            eth1_deposit_index_limit.safe_sub(state.eth1_deposit_index()?)?,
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
                state.eth1_deposit_index()?.safe_add(i as u64)?,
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
    let deposit_index = state.eth1_deposit_index()? as usize;
    if let Some(proof) = proof {
        let deposit = Deposit {
            proof,
            data: deposit_data.clone(),
        };
        verify_deposit_merkle_proof(state, &deposit, state.eth1_deposit_index()?, spec)
            .map_err(|e| e.into_with_index(deposit_index))?;
    }

    if increment_eth1_deposit_index {
        state.eth1_deposit_index_mut()?.safe_add_assign(1)?;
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
            deposit_data.pubkey,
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

fn request_xmss_pubkey(pubkey: &PublicKeyBytes) -> Option<XmssPublicKey> {
    let bytes = pubkey.as_serialized();
    let (prefix, key) = bytes.split_at(8);
    if prefix != [0; 8] {
        return None;
    }
    XmssPublicKey::from_bytes(key).ok()
}

fn get_request_validator_index<E: EthSpec>(
    state: &BeaconState<E>,
    pubkey: &PublicKeyBytes,
) -> Option<usize> {
    if state.fork_name_unchecked().izar_enabled() {
        state.pubkey_cache().get_xmss(&request_xmss_pubkey(pubkey)?)
    } else {
        state.pubkey_cache().get(pubkey)
    }
}

fn request_matches_source(
    validator: ValidatorRecordRef<'_>,
    source_address: Address,
    spec: &ChainSpec,
) -> bool {
    match validator {
        ValidatorRecordRef::Base(validator) => {
            validator.get_execution_withdrawal_address(spec) == Some(source_address)
        }
        ValidatorRecordRef::Izar(validator) => validator.execution_address == source_address,
    }
}

// Make sure to build the pubkey cache before calling this function
pub fn process_withdrawal_requests<E: EthSpec>(
    state: &mut BeaconState<E>,
    requests: &[WithdrawalRequest],
    spec: &ChainSpec,
) -> Result<(), BlockProcessingError> {
    for request in requests {
        let amount = request.amount;
        let is_full_exit_request = amount == spec.full_exit_request_amount;

        // If partial withdrawal queue is full, only full exits are processed
        if state.pending_partial_withdrawals()?.len() == E::pending_partial_withdrawals_limit()
            && !is_full_exit_request
        {
            continue;
        }

        // Verify pubkey exists
        let Some(validator_index) = get_request_validator_index(state, &request.validator_pubkey)
        else {
            continue;
        };

        let validator = state.get_validator_record(validator_index)?;
        if !request_matches_source(validator, request.source_address, spec) {
            continue;
        }

        // Verify the validator is active
        if !validator.is_active_at(state.current_epoch()) {
            continue;
        }

        // Verify exit has not been initiated
        if validator.exit_epoch() != spec.far_future_epoch {
            continue;
        }

        // Verify the validator has been active long enough
        if state.current_epoch()
            < validator
                .activation_epoch()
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
            validator.effective_balance() >= spec.min_activation_balance;
        let has_excess_balance = balance
            > spec
                .min_activation_balance
                .safe_add(pending_balance_to_withdraw)?;

        let partials_allowed = state.fork_name_unchecked().izar_enabled()
            || validator.has_compounding_withdrawal_credential(spec);
        if partials_allowed && has_sufficient_effective_balance && has_excess_balance {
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

    let builder_index = state
        .builders()?
        .iter()
        .position(|builder| builder.pubkey == builder_deposit_request.pubkey);

    match builder_index {
        None => {
            if builder_deposit_request.is_valid_builder_deposit_signature(spec) {
                let slot = state.slot();
                state.add_builder_to_registry(
                    builder_deposit_request.pubkey,
                    PAYLOAD_BUILDER_VERSION,
                    builder_deposit_request.withdrawal_credentials,
                    builder_deposit_request.amount,
                    slot,
                    spec,
                )?;
            }
        }
        Some(builder_index) => {
            let current_epoch = state.current_epoch();
            let builder = state
                .builders_mut()?
                .get_mut(builder_index)
                .ok_or(BeaconStateError::UnknownBuilder(builder_index as u64))?;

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

pub fn process_izar_validator_deposit_request<E: EthSpec>(
    state: &mut BeaconState<E>,
    request: &ValidatorDepositRequest,
) -> Result<(), BlockProcessingError> {
    let deposit = PendingValidatorDeposit::from_request(request, state.slot());
    state.pending_validator_deposits_mut()?.push(deposit)?;
    Ok(())
}

pub fn process_izar_builder_deposit_request<E: EthSpec>(
    state: &mut BeaconState<E>,
    request: &BuilderDepositRequestIzar,
    spec: &ChainSpec,
) -> Result<(), BlockProcessingError> {
    let epoch = state.current_epoch();
    let builders = state.builders_izar_mut()?;
    let known_builder = builders
        .iter()
        .position(|builder| builder.pubkey == request.pubkey);
    if let Some(index) = known_builder {
        let builder = builders
            .get_mut(index)
            .ok_or(BeaconStateError::UnknownBuilder(index as u64))?;
        if builder.withdrawable_epoch != spec.far_future_epoch && builder.balance == 0 {
            builder.withdrawable_epoch = epoch.safe_add(spec.min_builder_withdrawability_delay)?;
        }
        builder.balance.safe_add_assign(request.amount)?;
    } else {
        let index = builders
            .iter()
            .position(|builder| builder.withdrawable_epoch <= epoch && builder.balance == 0);
        let builder = BuilderIzar {
            pubkey: request.pubkey,
            version: PAYLOAD_BUILDER_VERSION,
            execution_address: request.execution_address,
            balance: request.amount,
            deposit_epoch: epoch,
            withdrawable_epoch: spec.far_future_epoch,
        };
        if let Some(index) = index {
            *builders
                .get_mut(index)
                .ok_or(BeaconStateError::UnknownBuilder(index as u64))? = builder;
        } else {
            builders.push(builder)?;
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
    let builder_index = if state.fork_name_unchecked().izar_enabled() {
        let Some(pubkey) = request_xmss_pubkey(&builder_exit_request.pubkey) else {
            return Ok(());
        };
        state
            .builders_izar()?
            .iter()
            .position(|builder| builder.pubkey == pubkey)
    } else {
        state
            .builders()?
            .iter()
            .position(|builder| builder.pubkey == builder_exit_request.pubkey)
    };
    let Some(builder_index) = builder_index.map(|index| index as u64) else {
        return Ok(());
    };

    if !state.is_active_builder(builder_index, spec)? {
        return Ok(());
    }

    if state.get_builder_record(builder_index)?.execution_address()
        != builder_exit_request.source_address
    {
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
    let Some(source_index) = state
        .pubkey_cache()
        .get(&consolidation_request.source_pubkey)
    else {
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
    let izar = state.fork_name_unchecked().izar_enabled();
    if !izar && is_valid_switch_to_compounding_request(state, consolidation_request, spec)? {
        let Some(source_index) = state
            .pubkey_cache()
            .get(&consolidation_request.source_pubkey)
        else {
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

    let Some(source_index) =
        get_request_validator_index(state, &consolidation_request.source_pubkey)
    else {
        // source validator doesn't exist
        return Ok(());
    };
    let Some(target_index) =
        get_request_validator_index(state, &consolidation_request.target_pubkey)
    else {
        // target validator doesn't exist
        return Ok(());
    };

    let source_validator = state.get_validator_record(source_index)?;
    if !request_matches_source(source_validator, consolidation_request.source_address, spec) {
        return Ok(());
    }
    let target_validator = state.get_validator_record(target_index)?;
    if !izar && !target_validator.has_compounding_withdrawal_credential(spec) {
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
    if source_validator.exit_epoch() != spec.far_future_epoch
        || target_validator.exit_epoch() != spec.far_future_epoch
    {
        return Ok(());
    }
    // Verify the source has been active long enough
    if current_epoch
        < source_validator
            .activation_epoch()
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
        .compute_consolidation_epoch_and_update_churn(source_validator.effective_balance(), spec)?;
    state
        .get_validator_record_mut(source_index)?
        .set_exit_epochs(
            source_exit_epoch,
            source_exit_epoch.safe_add(spec.min_validator_withdrawability_delay)?,
        );
    state
        .pending_consolidations_mut()?
        .push(PendingConsolidation {
            source_index: source_index as u64,
            target_index: target_index as u64,
        })?;

    Ok(())
}

/// Length of the part of a validator's PQ data that must be unique among registrations.
const PQ_KEY_LEN: usize = 40;

/// The existing registrations that a payload's validator PQ registration requests refer to.
///
/// There can be a registration for every validator and 1,024 requests in a payload. This is built
/// with a single pass over the registrations, so that each request does not have to scan them.
struct ValidatorPqRegistrationIndex<'a> {
    /// The position of the registration of each validator in the requests, if it has one.
    positions: HashMap<u64, Option<usize>>,
    /// The validator that has registered each PQ key in the requests, if any.
    key_owners: HashMap<&'a [u8], Option<u64>>,
}

impl<'a> ValidatorPqRegistrationIndex<'a> {
    fn new<E: EthSpec>(
        state: &BeaconState<E>,
        requests: &'a [ValidatorPqRegistrationRequest],
    ) -> Result<Self, BlockProcessingError> {
        let mut positions = HashMap::new();
        let mut key_owners = HashMap::new();
        for request in requests {
            let target_pubkey = pq_consolidation_target(&request.pq_data);
            for pubkey in std::iter::once(request.validator_pubkey).chain(target_pubkey) {
                if let Some(validator_index) = state.pubkey_cache().get(&pubkey) {
                    positions.insert(validator_index as u64, None);
                }
            }
            if let Some(pq_key) = request.pq_data.get(..PQ_KEY_LEN) {
                key_owners.insert(pq_key, None);
            }
        }

        for (i, registration) in state.validator_pq_registrations()?.iter().enumerate() {
            if let Some(position) = positions.get_mut(&registration.validator_index) {
                *position = Some(i);
            }
            if let Some(owner) = registration
                .pq_data
                .get(..PQ_KEY_LEN)
                .and_then(|pq_key| key_owners.get_mut(pq_key))
            {
                *owner = Some(registration.validator_index);
            }
        }

        Ok(Self {
            positions,
            key_owners,
        })
    }

    fn position(&self, validator_index: u64) -> Option<usize> {
        self.positions.get(&validator_index).copied().flatten()
    }

    fn key_owner(&self, pq_data: &Bytes80) -> Option<u64> {
        let pq_key = pq_data.get(..PQ_KEY_LEN)?;
        self.key_owners.get(pq_key).copied().flatten()
    }

    /// Set the owner of the PQ key in `pq_data`. Keys that are not in the requests are not tracked.
    fn set_key_owner(&mut self, pq_data: &Bytes80, new_owner: Option<u64>) {
        if let Some(owner) = pq_data
            .get(..PQ_KEY_LEN)
            .and_then(|pq_key| self.key_owners.get_mut(pq_key))
        {
            *owner = new_owner;
        }
    }
}

/// Whether the PQ data of a request is for a consolidation, i.e. starts with 32 zero bytes.
fn is_pq_consolidation(pq_data: &Bytes80) -> bool {
    pq_data
        .get(..32)
        .is_some_and(|prefix| prefix.iter().all(|byte| *byte == 0))
}

/// The public key of the consolidation target, which is the last 48 bytes of the PQ data.
///
/// Returns `None` if the PQ data is not for a consolidation.
fn pq_consolidation_target(pq_data: &Bytes80) -> Option<PublicKeyBytes> {
    if !is_pq_consolidation(pq_data) {
        return None;
    }
    pq_data
        .get(32..)
        .and_then(|bytes| PublicKeyBytes::deserialize(bytes).ok())
}

pub fn process_validator_pq_registration_requests<E: EthSpec>(
    state: &mut BeaconState<E>,
    requests: &[ValidatorPqRegistrationRequest],
    spec: &ChainSpec,
) -> Result<(), BlockProcessingError> {
    if requests.is_empty() {
        return Ok(());
    }

    state.update_pubkey_cache()?;
    let mut index = ValidatorPqRegistrationIndex::new(state, requests)?;
    for request in requests {
        process_validator_pq_registration_request(state, request, &mut index, spec)?;
    }
    Ok(())
}

/// Spec: `process_validator_pq_registration_request`.
///
/// Invalid requests are ignored. A request whose PQ data starts with 32 zero bytes is a
/// consolidation into the validator whose public key is the last 48 bytes of the PQ data.
fn process_validator_pq_registration_request<E: EthSpec>(
    state: &mut BeaconState<E>,
    request: &ValidatorPqRegistrationRequest,
    index: &mut ValidatorPqRegistrationIndex,
    spec: &ChainSpec,
) -> Result<(), BlockProcessingError> {
    let Some(validator_index) = state.pubkey_cache().get(&request.validator_pubkey) else {
        return Ok(());
    };
    let validator = state.get_validator(validator_index)?;

    // Verify the validator has not initiated an exit
    if validator.exit_epoch != spec.far_future_epoch {
        return Ok(());
    }
    // Verify the validator has execution withdrawal credentials
    if !validator.has_execution_withdrawal_credential(spec) {
        return Ok(());
    }
    // Verify the request comes from the validator's withdrawal address
    if validator.get_execution_withdrawal_address(spec) != Some(request.source_address) {
        return Ok(());
    }

    let validator_index = validator_index as u64;
    let (target_index, pq_data) = if !is_pq_consolidation(&request.pq_data) {
        // Verify the first 40 bytes of the PQ data are not already registered by another
        // validator
        if index
            .key_owner(&request.pq_data)
            .is_some_and(|owner| owner != validator_index)
        {
            return Ok(());
        }
        (validator_index, request.pq_data)
    } else {
        let Some(target_index) = pq_consolidation_target(&request.pq_data)
            .and_then(|target_pubkey| state.pubkey_cache().get(&target_pubkey))
        else {
            return Ok(());
        };
        let target_validator = state.get_validator(target_index)?;
        let target_index = target_index as u64;

        // Verify the target is another validator
        if target_index == validator_index {
            return Ok(());
        }
        // Verify the sweep threshold is zero
        if request.sweep_threshold != 0 {
            return Ok(());
        }
        // Verify the target is active and has not initiated an exit
        if !target_validator.is_active_at(state.current_epoch())
            || target_validator.exit_epoch != spec.far_future_epoch
        {
            return Ok(());
        }
        // Verify the target has registered for itself
        let Some(target_position) = index.position(target_index) else {
            return Ok(());
        };
        let target_registration = state
            .validator_pq_registrations()?
            .get(target_position)
            .ok_or(BeaconStateError::PqRegistrationOutOfBounds(target_position))?;
        if target_registration.target_index != target_index {
            return Ok(());
        }
        (target_index, Bytes80::ZERO)
    };

    let new_registration = ValidatorPqRegistration {
        validator_index,
        pq_data,
        target_index,
        sweep_threshold: request.sweep_threshold,
        slot: state.slot(),
    };
    let registrations = state.validator_pq_registrations_mut()?;

    // Overwrite an existing registration for the validator, which gives up its PQ key
    if let Some(i) = index.position(validator_index) {
        let registration = registrations
            .get_mut(i)
            .ok_or(BeaconStateError::PqRegistrationOutOfBounds(i))?;
        index.set_key_owner(&registration.pq_data, None);
        *registration = new_registration;
    } else {
        index
            .positions
            .insert(validator_index, Some(registrations.len()));
        registrations.push(new_registration)?;
    }
    index.set_key_owner(&pq_data, Some(validator_index));

    Ok(())
}

/// The existing builders and registrations that a payload's builder PQ registration requests refer
/// to. See `ValidatorPqRegistrationIndex`.
struct BuilderPqRegistrationIndex {
    /// The index of the builder with each public key in the requests, if it exists.
    builder_indices: HashMap<PublicKeyBytes, Option<BuilderIndex>>,
    /// The position of the registration of each builder in the requests, if it has one.
    positions: HashMap<PublicKeyBytes, Option<usize>>,
    /// Whether each PQ data in the requests is registered.
    registered: HashMap<Bytes40, bool>,
}

impl BuilderPqRegistrationIndex {
    fn new<E: EthSpec>(
        state: &BeaconState<E>,
        requests: &[BuilderPqRegistrationRequest],
    ) -> Result<Self, BlockProcessingError> {
        let mut builder_indices = HashMap::new();
        let mut positions = HashMap::new();
        let mut registered = HashMap::new();
        for request in requests {
            builder_indices.insert(request.builder_pubkey, None);
            positions.insert(request.builder_pubkey, None);
            registered.insert(request.pq_data, false);
        }

        for (i, builder) in state.builders()?.iter().enumerate() {
            if let Some(builder_index) = builder_indices.get_mut(&builder.pubkey) {
                // Use the first builder with the public key, as the spec does
                builder_index.get_or_insert(i as u64);
            }
        }
        for (i, registration) in state.builder_pq_registrations()?.iter().enumerate() {
            if let Some(position) = positions.get_mut(&registration.builder_pubkey) {
                *position = Some(i);
            }
            if let Some(is_registered) = registered.get_mut(&registration.pq_data) {
                *is_registered = true;
            }
        }

        Ok(Self {
            builder_indices,
            positions,
            registered,
        })
    }
}

pub fn process_builder_pq_registration_requests<E: EthSpec>(
    state: &mut BeaconState<E>,
    requests: &[BuilderPqRegistrationRequest],
    spec: &ChainSpec,
) -> Result<(), BlockProcessingError> {
    if requests.is_empty() {
        return Ok(());
    }

    let mut index = BuilderPqRegistrationIndex::new(state, requests)?;
    for request in requests {
        process_builder_pq_registration_request(state, request, &mut index, spec)?;
    }
    Ok(())
}

/// Spec: `process_builder_pq_registration_request`.
///
/// Invalid requests are ignored.
fn process_builder_pq_registration_request<E: EthSpec>(
    state: &mut BeaconState<E>,
    request: &BuilderPqRegistrationRequest,
    index: &mut BuilderPqRegistrationIndex,
    spec: &ChainSpec,
) -> Result<(), BlockProcessingError> {
    let Some(builder_index) = index
        .builder_indices
        .get(&request.builder_pubkey)
        .copied()
        .flatten()
    else {
        return Ok(());
    };
    let builder = state.get_builder(builder_index)?;

    // Verify the builder has not initiated an exit
    if builder.withdrawable_epoch != spec.far_future_epoch {
        return Ok(());
    }
    // Verify the request comes from the builder's execution address
    if builder.execution_address != request.source_address {
        return Ok(());
    }
    // Verify the PQ data is not already registered
    if index.registered.get(&request.pq_data) == Some(&true) {
        return Ok(());
    }

    let new_registration = BuilderPqRegistration {
        builder_pubkey: request.builder_pubkey,
        pq_data: request.pq_data,
        slot: state.slot(),
    };
    let registrations = state.builder_pq_registrations_mut()?;

    // Overwrite an existing registration for this builder, which gives up its PQ data
    let position = index
        .positions
        .get(&request.builder_pubkey)
        .copied()
        .flatten();
    if let Some(i) = position {
        let registration = registrations
            .get_mut(i)
            .ok_or(BeaconStateError::PqRegistrationOutOfBounds(i))?;
        if let Some(is_registered) = index.registered.get_mut(&registration.pq_data) {
            *is_registered = false;
        }
        *registration = new_registration;
    } else {
        index
            .positions
            .insert(request.builder_pubkey, Some(registrations.len()));
        registrations.push(new_registration)?;
    }
    index.registered.insert(request.pq_data, true);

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
