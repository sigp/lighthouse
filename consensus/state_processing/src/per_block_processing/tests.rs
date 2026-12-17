#![cfg(all(test, not(feature = "fake_crypto"), not(debug_assertions)))]

use crate::common::initiate_validator_exit;
use crate::per_block_processing::errors::{
    AttestationInvalid, AttesterSlashingInvalid, BlockOperationError, BlockProcessingError,
    DepositInvalid, HeaderInvalid, IndexedAttestationInvalid, IntoWithIndex,
    ProposerSlashingInvalid,
};
use crate::{BlockReplayError, BlockReplayer, per_block_processing};
use crate::{
    BlockSignatureStrategy, ConsensusContext, VerifyBlockRoot, VerifySignatures,
    per_block_processing::process_operations,
};
use beacon_chain::test_utils::{BeaconChainHarness, EphemeralHarnessType};
use bls::{AggregateSignature, Keypair, PublicKeyBytes, Signature, SignatureBytes};
use ssz_types::BitList;
use ssz_types::VariableList;
use std::sync::{Arc, LazyLock};
use test_utils::generate_deterministic_keypairs;
use types::*;

pub const MAX_VALIDATOR_COUNT: usize = 97;
pub const NUM_DEPOSITS: u64 = 1;
pub const VALIDATOR_COUNT: usize = 64;
pub const EPOCH_OFFSET: u64 = 4;
pub const NUM_ATTESTATIONS: u64 = 1;

// When set to true, cache any states fetched from the db.
pub const CACHE_STATE_IN_TESTS: bool = true;

/// A cached set of keys.
static KEYPAIRS: LazyLock<Vec<Keypair>> =
    LazyLock::new(|| generate_deterministic_keypairs(MAX_VALIDATOR_COUNT));

async fn get_harness<E: EthSpec>(
    epoch_offset: u64,
    num_validators: usize,
) -> BeaconChainHarness<EphemeralHarnessType<E>> {
    // Set the state and block to be in the last slot of the `epoch_offset`th epoch.
    let last_slot_of_epoch = (E::genesis_epoch() + epoch_offset).end_slot(E::slots_per_epoch());
    // Use Electra spec to ensure blocks are created at the same fork as the state
    let spec = Arc::new(ForkName::Electra.make_genesis_spec(E::default_spec()));
    let harness = BeaconChainHarness::<EphemeralHarnessType<E>>::builder(E::default())
        .spec(spec.clone())
        .keypairs(KEYPAIRS[0..num_validators].to_vec())
        .fresh_ephemeral_store()
        .mock_execution_layer()
        .build();
    let state = harness.get_current_state();
    if last_slot_of_epoch > Slot::new(0) {
        harness
            .add_attested_blocks_at_slots(
                state,
                (1..last_slot_of_epoch.as_u64())
                    .map(Slot::new)
                    .collect::<Vec<_>>()
                    .as_slice(),
                (0..num_validators).collect::<Vec<_>>().as_slice(),
            )
            .await;
    }
    harness
}

#[tokio::test]
async fn valid_block_ok() {
    let harness = get_harness::<Spec>(EPOCH_OFFSET, VALIDATOR_COUNT).await;
    let spec = harness.spec.clone();
    let state = harness.get_current_state();

    let slot = state.slot();
    let ((block, _), mut state) = harness
        .make_block_return_pre_state(state, slot + Slot::new(1))
        .await;

    let mut ctxt = ConsensusContext::new(block.slot());
    let result = per_block_processing(
        &mut state,
        &block,
        BlockSignatureStrategy::VerifyIndividual,
        VerifyBlockRoot::True,
        &mut ctxt,
        &spec,
    );

    assert!(result.is_ok());
}

#[tokio::test]
async fn invalid_block_header_state_slot() {
    let harness = get_harness::<Spec>(EPOCH_OFFSET, VALIDATOR_COUNT).await;
    let spec = harness.spec.clone();

    let state = harness.get_current_state();
    let slot = state.slot() + Slot::new(1);

    let ((signed_block, _), mut state) = harness.make_block_return_pre_state(state, slot).await;
    let (mut block, signature) = (*signed_block).clone().deconstruct();
    *block.slot_mut() = slot + Slot::new(1);

    let mut ctxt = ConsensusContext::new(block.slot());
    let result = per_block_processing(
        &mut state,
        &SignedBeaconBlock::from_block(block, signature),
        BlockSignatureStrategy::VerifyIndividual,
        VerifyBlockRoot::True,
        &mut ctxt,
        &spec,
    );

    assert!(matches!(
        result,
        Err(BlockProcessingError::HeaderInvalid {
            reason: HeaderInvalid::StateSlotMismatch,
        })
    ));
}

#[tokio::test]
async fn invalid_parent_block_root() {
    let harness = get_harness::<Spec>(EPOCH_OFFSET, VALIDATOR_COUNT).await;
    let spec = harness.spec.clone();

    let state = harness.get_current_state();
    let slot = state.slot();

    let ((signed_block, _), mut state) = harness
        .make_block_return_pre_state(state, slot + Slot::new(1))
        .await;
    let (mut block, signature) = (*signed_block).clone().deconstruct();
    *block.parent_root_mut() = Hash256::from([0xAA; 32]);

    let mut ctxt = ConsensusContext::new(block.slot());
    let result = per_block_processing(
        &mut state,
        &SignedBeaconBlock::from_block(block, signature),
        BlockSignatureStrategy::VerifyIndividual,
        VerifyBlockRoot::True,
        &mut ctxt,
        &spec,
    );

    assert!(matches!(
        result,
        Err(BlockProcessingError::HeaderInvalid {
            reason: HeaderInvalid::ParentBlockRootMismatch { .. },
        })
    ));
}

#[tokio::test]
async fn invalid_block_signature() {
    let harness = get_harness::<Spec>(EPOCH_OFFSET, VALIDATOR_COUNT).await;
    let spec = harness.spec.clone();

    let state = harness.get_current_state();
    let slot = state.slot();
    let ((signed_block, _), mut state) = harness
        .make_block_return_pre_state(state, slot + Slot::new(1))
        .await;
    let (block, _) = (*signed_block).clone().deconstruct();

    let mut ctxt = ConsensusContext::new(block.slot());
    let result = per_block_processing(
        &mut state,
        &SignedBeaconBlock::from_block(block, Signature::empty()),
        BlockSignatureStrategy::VerifyIndividual,
        VerifyBlockRoot::True,
        &mut ctxt,
        &spec,
    );

    assert!(matches!(
        result,
        Err(BlockProcessingError::HeaderInvalid {
            reason: HeaderInvalid::ProposalSignatureInvalid,
        })
    ));
}

#[tokio::test]
async fn invalid_randao_reveal_signature() {
    let harness = get_harness::<Spec>(EPOCH_OFFSET, VALIDATOR_COUNT).await;
    let spec = harness.spec.clone();

    let state = harness.get_current_state();
    let slot = state.slot();

    let ((signed_block, _), mut state) = harness
        .make_block_with_modifier(state, slot + 1, |block| {
            *block.body_mut().randao_reveal_mut() = Signature::empty();
        })
        .await;

    let mut ctxt = ConsensusContext::new(signed_block.slot());
    let result = per_block_processing(
        &mut state,
        &signed_block,
        BlockSignatureStrategy::VerifyIndividual,
        VerifyBlockRoot::True,
        &mut ctxt,
        &spec,
    );

    // should get a BadRandaoSignature error
    assert_eq!(result, Err(BlockProcessingError::RandaoSignatureInvalid));
}

#[tokio::test]
async fn valid_4_deposits() {
    let harness = get_harness::<Spec>(EPOCH_OFFSET, VALIDATOR_COUNT).await;
    let spec = harness.spec.clone();
    let mut state = harness.get_current_state();

    let (deposits, state) = harness.make_deposits(&mut state, 4, None, None);

    let mut head_block = harness
        .chain
        .head_beacon_block()
        .as_ref()
        .clone()
        .deconstruct()
        .0;
    head_block
        .to_mut()
        .body_mut()
        .set_deposits_from_iter(deposits)
        .unwrap();

    let result = process_operations::process_deposits(state, head_block.body().deposits(), &spec);

    // Expecting Ok because these are valid deposits.
    assert_eq!(result, Ok(()));
}

#[tokio::test]
async fn invalid_deposit_deposit_count_too_big() {
    let harness = get_harness::<Spec>(EPOCH_OFFSET, VALIDATOR_COUNT).await;
    let spec = harness.spec.clone();
    let mut state = harness.get_current_state();

    let (deposits, state) = harness.make_deposits(&mut state, 1, None, None);

    let mut head_block = harness
        .chain
        .head_beacon_block()
        .as_ref()
        .clone()
        .deconstruct()
        .0;
    head_block
        .to_mut()
        .body_mut()
        .set_deposits_from_iter(deposits)
        .unwrap();

    let big_deposit_count = NUM_DEPOSITS + 1;
    state.eth1_data_mut().unwrap().deposit_count = big_deposit_count;
    let result = process_operations::process_deposits(state, head_block.body().deposits(), &spec);

    // Expecting DepositCountInvalid because we incremented the deposit_count
    assert_eq!(
        result,
        Err(BlockProcessingError::DepositCountInvalid {
            expected: big_deposit_count as usize,
            found: 1
        })
    );
}

#[tokio::test]
async fn invalid_deposit_count_too_small() {
    let harness = get_harness::<Spec>(EPOCH_OFFSET, VALIDATOR_COUNT).await;
    let spec = harness.spec.clone();
    let mut state = harness.get_current_state();

    let (deposits, state) = harness.make_deposits(&mut state, 1, None, None);

    let mut head_block = harness
        .chain
        .head_beacon_block()
        .as_ref()
        .clone()
        .deconstruct()
        .0;
    head_block
        .to_mut()
        .body_mut()
        .set_deposits_from_iter(deposits)
        .unwrap();

    let small_deposit_count = NUM_DEPOSITS - 1;
    state.eth1_data_mut().unwrap().deposit_count = small_deposit_count;
    let result = process_operations::process_deposits(state, head_block.body().deposits(), &spec);

    // Expecting DepositCountInvalid because we decremented the deposit_count
    assert_eq!(
        result,
        Err(BlockProcessingError::DepositCountInvalid {
            expected: small_deposit_count as usize,
            found: 1
        })
    );
}

#[tokio::test]
async fn invalid_deposit_bad_merkle_proof() {
    let harness = get_harness::<Spec>(EPOCH_OFFSET, VALIDATOR_COUNT).await;
    let spec = harness.spec.clone();
    let mut state = harness.get_current_state();

    let (deposits, state) = harness.make_deposits(&mut state, 1, None, None);

    let mut head_block = harness
        .chain
        .head_beacon_block()
        .as_ref()
        .clone()
        .deconstruct()
        .0;
    head_block
        .to_mut()
        .body_mut()
        .set_deposits_from_iter(deposits)
        .unwrap();
    let bad_index = state.eth1_deposit_index().unwrap() as usize;

    // Manually offsetting deposit count and index to trigger bad merkle proof
    state.eth1_data_mut().unwrap().deposit_count += 1;
    *state.eth1_deposit_index_mut().unwrap() += 1;
    let result = process_operations::process_deposits(state, head_block.body().deposits(), &spec);

    // Expecting BadMerkleProof because the proofs were created with different indices
    assert_eq!(
        result,
        Err(BlockProcessingError::DepositInvalid {
            index: bad_index,
            reason: DepositInvalid::BadMerkleProof
        })
    );
}

#[tokio::test]
async fn invalid_deposit_wrong_sig() {
    let harness = get_harness::<Spec>(EPOCH_OFFSET, VALIDATOR_COUNT).await;
    let spec = harness.spec.clone();
    let mut state = harness.get_current_state();

    let (deposits, state) =
        harness.make_deposits(&mut state, 1, None, Some(SignatureBytes::empty()));

    let mut head_block = harness
        .chain
        .head_beacon_block()
        .as_ref()
        .clone()
        .deconstruct()
        .0;
    head_block
        .to_mut()
        .body_mut()
        .set_deposits_from_iter(deposits)
        .unwrap();

    let result = process_operations::process_deposits(state, head_block.body().deposits(), &spec);
    // Expecting Ok(()) even though the block signature does not correspond to the correct public key
    assert_eq!(result, Ok(()));
}

#[tokio::test]
async fn invalid_deposit_invalid_pub_key() {
    let harness = get_harness::<Spec>(EPOCH_OFFSET, VALIDATOR_COUNT).await;
    let spec = harness.spec.clone();
    let mut state = harness.get_current_state();

    let (deposits, state) =
        harness.make_deposits(&mut state, 1, Some(PublicKeyBytes::empty()), None);

    let mut head_block = harness
        .chain
        .head_beacon_block()
        .as_ref()
        .clone()
        .deconstruct()
        .0;
    head_block
        .to_mut()
        .body_mut()
        .set_deposits_from_iter(deposits)
        .unwrap();

    let result = process_operations::process_deposits(state, head_block.body().deposits(), &spec);

    // Expecting Ok(()) even though we passed in invalid publickeybytes in the public key field of the deposit data.
    assert_eq!(result, Ok(()));
}

#[tokio::test]
async fn invalid_attestation_no_committee_for_index() {
    let harness = get_harness::<Spec>(EPOCH_OFFSET, VALIDATOR_COUNT).await;
    let spec = harness.spec.clone();

    let mut state = harness.get_current_state();
    let mut head_block = harness
        .chain
        .head_beacon_block()
        .as_ref()
        .clone()
        .deconstruct()
        .0;
    head_block
        .to_mut()
        .body_mut()
        .attestations_mut()
        .next()
        .unwrap()
        .into_data_mut()
        .index += 1;
    let mut ctxt = ConsensusContext::new(state.slot());
    let parent_slot = state
        .latest_execution_payload_bid()
        .ok()
        .map(|bid| bid.slot);
    let result = process_operations::process_attestations(
        &mut state,
        head_block.body(),
        VerifySignatures::True,
        parent_slot,
        &mut ctxt,
        &spec,
    );

    // Expecting NoCommittee because we manually set the attestation's index to be invalid
    assert_eq!(
        result,
        Err(BlockProcessingError::AttestationInvalid {
            index: 0,
            reason: AttestationInvalid::BadCommitteeIndex
        })
    );
}

#[tokio::test]
async fn invalid_attestation_wrong_justified_checkpoint() {
    let harness = get_harness::<Spec>(EPOCH_OFFSET, VALIDATOR_COUNT).await;
    let spec = harness.spec.clone();

    let mut state = harness.get_current_state();
    let mut head_block = harness
        .chain
        .head_beacon_block()
        .as_ref()
        .clone()
        .deconstruct()
        .0;
    let old_justified_checkpoint = head_block
        .body()
        .attestations()
        .next()
        .unwrap()
        .data()
        .source;
    let mut new_justified_checkpoint = old_justified_checkpoint;
    new_justified_checkpoint.epoch += Epoch::new(1);
    head_block
        .to_mut()
        .body_mut()
        .attestations_mut()
        .next()
        .unwrap()
        .into_data_mut()
        .source = new_justified_checkpoint;

    let mut ctxt = ConsensusContext::new(state.slot());
    let parent_slot = state
        .latest_execution_payload_bid()
        .ok()
        .map(|bid| bid.slot);
    let result = process_operations::process_attestations(
        &mut state,
        head_block.body(),
        VerifySignatures::True,
        parent_slot,
        &mut ctxt,
        &spec,
    );

    // Expecting WrongJustifiedCheckpoint because we manually set the
    // source field of the AttestationData object to be invalid
    assert_eq!(
        result,
        Err(BlockProcessingError::AttestationInvalid {
            index: 0,
            reason: AttestationInvalid::WrongJustifiedCheckpoint {
                state: Box::new(old_justified_checkpoint),
                attestation: Box::new(new_justified_checkpoint),
                is_current: true,
            }
        })
    );
}

#[tokio::test]
async fn invalid_attestation_bad_aggregation_bitfield_len() {
    let harness = get_harness::<Spec>(EPOCH_OFFSET, VALIDATOR_COUNT).await;
    let spec = harness.spec.clone();

    let mut state = harness.get_current_state();
    let mut head_block = harness
        .chain
        .head_beacon_block()
        .as_ref()
        .clone()
        .deconstruct()
        .0;
    // Use Electra method since harness runs at Electra fork
    if let AttestationRefMut::Electra(att) = head_block
        .to_mut()
        .body_mut()
        .attestations_mut()
        .next()
        .unwrap()
    {
        att.aggregation_bits = BitList::<<Spec as EthSpec>::MaxValidatorsPerSlot>::with_capacity(
            spec.target_committee_size,
        )
        .unwrap();
    } else {
        panic!("harness should produce Electra attestations");
    }

    let mut ctxt = ConsensusContext::new(state.slot());
    let parent_slot = state
        .latest_execution_payload_bid()
        .ok()
        .map(|bid| bid.slot);
    let result = process_operations::process_attestations(
        &mut state,
        head_block.body(),
        VerifySignatures::True,
        parent_slot,
        &mut ctxt,
        &spec,
    );

    // In Electra, setting wrong aggregation_bits capacity causes EmptyCommittee error
    // (validation order changed - committee check happens before bitfield check)
    assert_eq!(
        result,
        Err(BlockProcessingError::BeaconStateError(
            BeaconStateError::EmptyCommittee
        ))
    );
}

#[tokio::test]
async fn invalid_attestation_bad_signature() {
    let harness = get_harness::<Spec>(EPOCH_OFFSET, 97).await; // minimal number of required validators for this test
    let spec = harness.spec.clone();

    let mut state = harness.get_current_state();
    let mut head_block = harness
        .chain
        .head_beacon_block()
        .as_ref()
        .clone()
        .deconstruct()
        .0;
    *head_block
        .to_mut()
        .body_mut()
        .attestations_mut()
        .next()
        .unwrap()
        .into_signature_mut() = AggregateSignature::empty();

    let mut ctxt = ConsensusContext::new(state.slot());
    let parent_slot = state
        .latest_execution_payload_bid()
        .ok()
        .map(|bid| bid.slot);
    let result = process_operations::process_attestations(
        &mut state,
        head_block.body(),
        VerifySignatures::True,
        parent_slot,
        &mut ctxt,
        &spec,
    );
    // Expecting BadSignature because we're signing with invalid secret_keys
    assert_eq!(
        result,
        Err(BlockProcessingError::AttestationInvalid {
            index: 0,
            reason: AttestationInvalid::BadIndexedAttestation(
                IndexedAttestationInvalid::BadSignature
            )
        })
    );
}

#[tokio::test]
async fn invalid_attestation_included_too_early() {
    let harness = get_harness::<Spec>(EPOCH_OFFSET, VALIDATOR_COUNT).await;
    let spec = harness.spec.clone();

    let mut state = harness.get_current_state();
    let mut head_block = harness
        .chain
        .head_beacon_block()
        .as_ref()
        .clone()
        .deconstruct()
        .0;
    let new_attesation_slot = head_block.body().attestations().next().unwrap().data().slot
        + Slot::new(Spec::slots_per_epoch());
    head_block
        .to_mut()
        .body_mut()
        .attestations_mut()
        .next()
        .unwrap()
        .into_data_mut()
        .slot = new_attesation_slot;

    let mut ctxt = ConsensusContext::new(state.slot());
    let parent_slot = state
        .latest_execution_payload_bid()
        .ok()
        .map(|bid| bid.slot);
    let result = process_operations::process_attestations(
        &mut state,
        head_block.body(),
        VerifySignatures::True,
        parent_slot,
        &mut ctxt,
        &spec,
    );

    // Expecting IncludedTooEarly because the shard included in the crosslink is bigger than expected
    assert_eq!(
        result,
        Err(BlockProcessingError::AttestationInvalid {
            index: 0,
            reason: AttestationInvalid::IncludedTooEarly {
                state: state.slot(),
                delay: spec.min_attestation_inclusion_delay,
                attestation: new_attesation_slot,
            }
        })
    );
}

// Note: `invalid_attestation_included_too_late` test removed.
// The `IncludedTooLate` check was removed in Deneb (EIP7045), so this test is no longer
// applicable when running with Electra spec (which the harness uses by default).

#[tokio::test]
async fn invalid_attestation_target_epoch_slot_mismatch() {
    // note to maintainer: might need to increase validator count if we get NoCommittee
    let harness = get_harness::<Spec>(EPOCH_OFFSET, VALIDATOR_COUNT).await;
    let spec = harness.spec.clone();

    let mut state = harness.get_current_state();
    let mut head_block = harness
        .chain
        .head_beacon_block()
        .as_ref()
        .clone()
        .deconstruct()
        .0;
    head_block
        .to_mut()
        .body_mut()
        .attestations_mut()
        .next()
        .unwrap()
        .into_data_mut()
        .target
        .epoch += Epoch::new(1);

    let mut ctxt = ConsensusContext::new(state.slot());
    let parent_slot = state
        .latest_execution_payload_bid()
        .ok()
        .map(|bid| bid.slot);
    let result = process_operations::process_attestations(
        &mut state,
        head_block.body(),
        VerifySignatures::True,
        parent_slot,
        &mut ctxt,
        &spec,
    );
    assert_eq!(
        result,
        Err(BlockProcessingError::AttestationInvalid {
            index: 0,
            reason: AttestationInvalid::TargetEpochSlotMismatch {
                target_epoch: Epoch::new(EPOCH_OFFSET + 1),
                slot_epoch: Epoch::new(EPOCH_OFFSET),
            }
        })
    );
}

#[tokio::test]
async fn valid_insert_attester_slashing() {
    let harness = get_harness::<Spec>(EPOCH_OFFSET, VALIDATOR_COUNT).await;
    let spec = harness.spec.clone();

    let attester_slashing = harness.make_attester_slashing(vec![1, 2]);

    let mut state = harness.get_current_state();
    let mut ctxt = ConsensusContext::new(state.slot());
    let result = process_operations::process_attester_slashings(
        &mut state,
        [attester_slashing.to_ref()].into_iter(),
        VerifySignatures::True,
        &mut ctxt,
        &spec,
    );

    // Expecting Ok(()) because attester slashing is valid
    assert_eq!(result, Ok(()));
}

#[tokio::test]
async fn invalid_attester_slashing_not_slashable() {
    let harness = get_harness::<Spec>(EPOCH_OFFSET, VALIDATOR_COUNT).await;
    let spec = harness.spec.clone();

    let mut attester_slashing = harness.make_attester_slashing(vec![1, 2]);
    match &mut attester_slashing {
        AttesterSlashing::Base(attester_slashing) => {
            attester_slashing.attestation_1 = attester_slashing.attestation_2.clone();
        }
        AttesterSlashing::Electra(attester_slashing) => {
            attester_slashing.attestation_1 = attester_slashing.attestation_2.clone();
        }
        AttesterSlashing::Gloas(attester_slashing) => {
            attester_slashing.attestation_1 = attester_slashing.attestation_2.clone();
        }
    }

    let mut state = harness.get_current_state();
    let mut ctxt = ConsensusContext::new(state.slot());
    let result = process_operations::process_attester_slashings(
        &mut state,
        [attester_slashing.to_ref()].into_iter(),
        VerifySignatures::True,
        &mut ctxt,
        &spec,
    );

    // Expecting NotSlashable because the two attestations are the same
    assert_eq!(
        result,
        Err(BlockProcessingError::AttesterSlashingInvalid {
            index: 0,
            reason: AttesterSlashingInvalid::NotSlashable
        })
    );
}

#[tokio::test]
async fn invalid_attester_slashing_1_invalid() {
    let harness = get_harness::<Spec>(EPOCH_OFFSET, VALIDATOR_COUNT).await;
    let spec = harness.spec.clone();

    let mut attester_slashing = harness.make_attester_slashing(vec![1, 2]);
    match &mut attester_slashing {
        AttesterSlashing::Base(attester_slashing) => {
            attester_slashing.attestation_1.attesting_indices =
                VariableList::try_from(vec![2, 1]).unwrap();
        }
        AttesterSlashing::Electra(attester_slashing) => {
            attester_slashing.attestation_1.attesting_indices =
                VariableList::try_from(vec![2, 1]).unwrap();
        }
        AttesterSlashing::Gloas(attester_slashing) => {
            attester_slashing.attestation_1.attesting_indices =
                ssz_types::ProgressiveVariableList::new(vec![2, 1]).unwrap();
        }
    }

    let mut state = harness.get_current_state();
    let mut ctxt = ConsensusContext::new(state.slot());
    let result = process_operations::process_attester_slashings(
        &mut state,
        [attester_slashing.to_ref()].into_iter(),
        VerifySignatures::True,
        &mut ctxt,
        &spec,
    );

    assert_eq!(
        result,
        Err(
            BlockOperationError::Invalid(AttesterSlashingInvalid::IndexedAttestation1Invalid(
                BlockOperationError::Invalid(
                    IndexedAttestationInvalid::BadValidatorIndicesOrdering(0)
                )
            ))
            .into_with_index(0)
        )
    );
}

#[tokio::test]
async fn invalid_attester_slashing_2_invalid() {
    let harness = get_harness::<Spec>(EPOCH_OFFSET, VALIDATOR_COUNT).await;
    let spec = harness.spec.clone();

    let mut attester_slashing = harness.make_attester_slashing(vec![1, 2]);
    match &mut attester_slashing {
        AttesterSlashing::Base(attester_slashing) => {
            attester_slashing.attestation_2.attesting_indices =
                VariableList::try_from(vec![2, 1]).unwrap();
        }
        AttesterSlashing::Electra(attester_slashing) => {
            attester_slashing.attestation_2.attesting_indices =
                VariableList::try_from(vec![2, 1]).unwrap();
        }
        AttesterSlashing::Gloas(attester_slashing) => {
            attester_slashing.attestation_2.attesting_indices =
                ssz_types::ProgressiveVariableList::new(vec![2, 1]).unwrap();
        }
    }

    let mut state = harness.get_current_state();
    let mut ctxt = ConsensusContext::new(state.slot());
    let result = process_operations::process_attester_slashings(
        &mut state,
        [attester_slashing.to_ref()].into_iter(),
        VerifySignatures::True,
        &mut ctxt,
        &spec,
    );

    assert_eq!(
        result,
        Err(
            BlockOperationError::Invalid(AttesterSlashingInvalid::IndexedAttestation2Invalid(
                BlockOperationError::Invalid(
                    IndexedAttestationInvalid::BadValidatorIndicesOrdering(0)
                )
            ))
            .into_with_index(0)
        )
    );
}

#[tokio::test]
async fn valid_insert_proposer_slashing() {
    let harness = get_harness::<Spec>(EPOCH_OFFSET, VALIDATOR_COUNT).await;
    let spec = harness.spec.clone();
    let proposer_slashing = harness.make_proposer_slashing(1);
    let mut state = harness.get_current_state();
    let mut ctxt = ConsensusContext::new(state.slot());
    let result = process_operations::process_proposer_slashings(
        &mut state,
        &[proposer_slashing],
        VerifySignatures::True,
        &mut ctxt,
        &spec,
    );
    // Expecting Ok(_) because we inserted a valid proposer slashing
    assert!(result.is_ok());
}

#[tokio::test]
async fn invalid_proposer_slashing_proposals_identical() {
    let harness = get_harness::<Spec>(EPOCH_OFFSET, VALIDATOR_COUNT).await;
    let spec = harness.spec.clone();

    let mut proposer_slashing = harness.make_proposer_slashing(1);
    proposer_slashing.signed_header_1.message = proposer_slashing.signed_header_2.message.clone();

    let mut state = harness.get_current_state();
    let mut ctxt = ConsensusContext::new(state.slot());
    let result = process_operations::process_proposer_slashings(
        &mut state,
        &[proposer_slashing],
        VerifySignatures::True,
        &mut ctxt,
        &spec,
    );

    // Expecting ProposalsIdentical because we the two headers are identical
    assert_eq!(
        result,
        Err(BlockProcessingError::ProposerSlashingInvalid {
            index: 0,
            reason: ProposerSlashingInvalid::ProposalsIdentical
        })
    );
}

#[tokio::test]
async fn invalid_proposer_slashing_proposer_unknown() {
    let harness = get_harness::<Spec>(EPOCH_OFFSET, VALIDATOR_COUNT).await;
    let spec = harness.spec.clone();

    let mut proposer_slashing = harness.make_proposer_slashing(1);
    proposer_slashing.signed_header_1.message.proposer_index = 3_141_592;
    proposer_slashing.signed_header_2.message.proposer_index = 3_141_592;

    let mut state = harness.get_current_state();
    let mut ctxt = ConsensusContext::new(state.slot());
    let result = process_operations::process_proposer_slashings(
        &mut state,
        &[proposer_slashing],
        VerifySignatures::True,
        &mut ctxt,
        &spec,
    );

    // Expecting ProposerUnknown because validator_index is unknown
    assert_eq!(
        result,
        Err(BlockProcessingError::ProposerSlashingInvalid {
            index: 0,
            reason: ProposerSlashingInvalid::ProposerUnknown(3_141_592)
        })
    );
}

#[tokio::test]
async fn invalid_proposer_slashing_duplicate_slashing() {
    let harness = get_harness::<Spec>(EPOCH_OFFSET, VALIDATOR_COUNT).await;
    let spec = harness.spec.clone();

    let proposer_slashing = harness.make_proposer_slashing(1);
    let mut state = harness.get_current_state();
    let mut ctxt = ConsensusContext::new(state.slot());
    let result_1 = process_operations::process_proposer_slashings(
        &mut state,
        std::slice::from_ref(&proposer_slashing),
        VerifySignatures::False,
        &mut ctxt,
        &spec,
    );
    assert!(result_1.is_ok());

    let result_2 = process_operations::process_proposer_slashings(
        &mut state,
        std::slice::from_ref(&proposer_slashing),
        VerifySignatures::False,
        &mut ctxt,
        &spec,
    );
    // Expecting ProposerNotSlashable because we've already slashed the validator
    assert_eq!(
        result_2,
        Err(BlockProcessingError::ProposerSlashingInvalid {
            index: 0,
            reason: ProposerSlashingInvalid::ProposerNotSlashable(1)
        })
    );
}

#[tokio::test]
async fn invalid_bad_proposal_1_signature() {
    let harness = get_harness::<Spec>(EPOCH_OFFSET, VALIDATOR_COUNT).await;
    let spec = harness.spec.clone();
    let mut proposer_slashing = harness.make_proposer_slashing(1);
    proposer_slashing.signed_header_1.signature = Signature::empty();
    let mut state = harness.get_current_state();
    let mut ctxt = ConsensusContext::new(state.slot());
    let result = process_operations::process_proposer_slashings(
        &mut state,
        &[proposer_slashing],
        VerifySignatures::True,
        &mut ctxt,
        &spec,
    );

    // Expecting BadProposal1Signature because signature of proposal 1 is invalid
    assert_eq!(
        result,
        Err(BlockProcessingError::ProposerSlashingInvalid {
            index: 0,
            reason: ProposerSlashingInvalid::BadProposal1Signature
        })
    );
}

#[tokio::test]
async fn invalid_bad_proposal_2_signature() {
    let harness = get_harness::<Spec>(EPOCH_OFFSET, VALIDATOR_COUNT).await;
    let spec = harness.spec.clone();
    let mut proposer_slashing = harness.make_proposer_slashing(1);
    proposer_slashing.signed_header_2.signature = Signature::empty();
    let mut state = harness.get_current_state();
    let mut ctxt = ConsensusContext::new(state.slot());
    let result = process_operations::process_proposer_slashings(
        &mut state,
        &[proposer_slashing],
        VerifySignatures::True,
        &mut ctxt,
        &spec,
    );

    // Expecting BadProposal2Signature because signature of proposal 2 is invalid
    assert_eq!(
        result,
        Err(BlockProcessingError::ProposerSlashingInvalid {
            index: 0,
            reason: ProposerSlashingInvalid::BadProposal2Signature
        })
    );
}

#[tokio::test]
async fn invalid_proposer_slashing_proposal_epoch_mismatch() {
    let harness = get_harness::<Spec>(EPOCH_OFFSET, VALIDATOR_COUNT).await;
    let spec = harness.spec.clone();
    let mut proposer_slashing = harness.make_proposer_slashing(1);
    proposer_slashing.signed_header_1.message.slot = Slot::new(0);
    proposer_slashing.signed_header_2.message.slot = Slot::new(128);
    let mut state = harness.get_current_state();
    let mut ctxt = ConsensusContext::new(state.slot());
    let result = process_operations::process_proposer_slashings(
        &mut state,
        &[proposer_slashing],
        VerifySignatures::False,
        &mut ctxt,
        &spec,
    );

    // Expecting ProposalEpochMismatch because the two epochs are different
    assert_eq!(
        result,
        Err(BlockProcessingError::ProposerSlashingInvalid {
            index: 0,
            reason: ProposerSlashingInvalid::ProposalSlotMismatch(
                Slot::from(0_u64),
                Slot::from(128_u64)
            )
        })
    );
}

/// Check that the block replayer does not consume state roots unnecessarily.
#[tokio::test]
async fn block_replayer_peeking_state_roots() {
    let harness = get_harness::<Spec>(EPOCH_OFFSET, VALIDATOR_COUNT).await;

    let target_state = harness.get_current_state();
    let target_block_root = harness.head_block_root();
    let target_block = harness
        .chain
        .get_blinded_block(&target_block_root)
        .unwrap()
        .unwrap();

    let parent_block_root = target_block.parent_root();
    let parent_block = harness
        .chain
        .get_blinded_block(&parent_block_root)
        .unwrap()
        .unwrap();
    // Cache the state to make CI go brr.
    let parent_state = harness
        .chain
        .get_state(&parent_block.state_root(), Some(parent_block.slot()), true)
        .unwrap()
        .unwrap();

    // Omit the state root for `target_state` but provide a dummy state root at the *next* slot.
    // If the block replayer is peeking at the state roots rather than consuming them, then the
    // dummy state should still be there after block replay completes.
    let dummy_state_root = Hash256::repeat_byte(0xff);
    let dummy_slot = target_state.slot() + 1;
    let state_root_iter = vec![Ok::<_, BlockReplayError>((dummy_state_root, dummy_slot))];
    let block_replayer = BlockReplayer::new(parent_state, &harness.chain.spec)
        .state_root_iter(state_root_iter.into_iter())
        .no_signature_verification()
        .apply_blocks(vec![target_block], None)
        .unwrap();

    assert_eq!(
        block_replayer
            .state_root_iter
            .unwrap()
            .next()
            .unwrap()
            .unwrap(),
        (dummy_state_root, dummy_slot)
    );
}

async fn get_heze_state() -> (BeaconState<Spec>, Arc<ChainSpec>) {
    let spec = Arc::new(ForkName::Heze.make_genesis_spec(Spec::default_spec()));
    let harness = BeaconChainHarness::<EphemeralHarnessType<Spec>>::builder(Spec::default())
        .spec(spec.clone())
        .keypairs(KEYPAIRS[0..VALIDATOR_COUNT].to_vec())
        .fresh_ephemeral_store()
        .mock_execution_layer()
        .build();
    let mut state = harness.get_current_state();
    state.update_pubkey_cache().unwrap();
    (state, spec)
}

/// Give the validator at `index` withdrawal credentials with `prefix` for `address`.
fn set_withdrawal_address(
    state: &mut BeaconState<Spec>,
    index: usize,
    prefix: u8,
    address: Address,
) {
    let mut withdrawal_credentials = Hash256::ZERO;
    withdrawal_credentials.as_mut_slice()[0] = prefix;
    withdrawal_credentials.as_mut_slice()[12..].copy_from_slice(address.as_slice());
    state
        .get_validator_mut(index)
        .unwrap()
        .withdrawal_credentials = withdrawal_credentials;
}

fn validator_pq_registration_request(
    state: &BeaconState<Spec>,
    index: usize,
    address: Address,
    pq_data: Bytes80,
) -> ValidatorPqRegistrationRequest {
    ValidatorPqRegistrationRequest {
        source_address: address,
        validator_pubkey: state.get_validator(index).unwrap().pubkey,
        pq_data,
        sweep_threshold: 0,
    }
}

/// PQ data whose first and second 40 bytes are filled with `first` and `second`.
fn pq_data(first: u8, second: u8) -> Bytes80 {
    let mut pq_data = Bytes80::ZERO;
    pq_data.as_mut_slice()[..40].fill(first);
    pq_data.as_mut_slice()[40..].fill(second);
    pq_data
}

/// PQ data of a consolidation into the validator with `target_pubkey`: 32 zero bytes followed by
/// the public key.
fn consolidation_pq_data(target_pubkey: PublicKeyBytes) -> Bytes80 {
    let mut pq_data = Bytes80::ZERO;
    pq_data.as_mut_slice()[32..].copy_from_slice(target_pubkey.as_serialized());
    pq_data
}

fn validator_pq_registrations(state: &BeaconState<Spec>) -> Vec<ValidatorPqRegistration> {
    state.validator_pq_registrations().unwrap().to_vec()
}

#[tokio::test]
async fn validator_pq_registration_requests() {
    let (mut state, spec) = get_heze_state().await;
    let address = Address::repeat_byte(0x42);
    set_withdrawal_address(
        &mut state,
        0,
        spec.compounding_withdrawal_prefix_byte,
        address,
    );
    set_withdrawal_address(
        &mut state,
        1,
        spec.eth1_address_withdrawal_prefix_byte,
        address,
    );
    set_withdrawal_address(&mut state, 2, spec.bls_withdrawal_prefix_byte, address);
    set_withdrawal_address(
        &mut state,
        3,
        spec.compounding_withdrawal_prefix_byte,
        address,
    );

    // Requests from the wrong address and for a validator with BLS credentials are ignored.
    let requests = [
        validator_pq_registration_request(&state, 0, Address::repeat_byte(0x43), pq_data(1, 1)),
        validator_pq_registration_request(&state, 2, address, pq_data(1, 1)),
    ];
    process_operations::process_validator_pq_registration_requests(&mut state, &requests, &spec)
        .unwrap();
    assert!(validator_pq_registrations(&state).is_empty());

    // A second validator cannot register the same first 40 bytes, even with a different second
    // half.
    let requests = [
        validator_pq_registration_request(&state, 0, address, pq_data(1, 1)),
        validator_pq_registration_request(&state, 1, address, pq_data(1, 2)),
        validator_pq_registration_request(&state, 1, address, pq_data(2, 2)),
    ];
    process_operations::process_validator_pq_registration_requests(&mut state, &requests, &spec)
        .unwrap();
    assert_eq!(
        validator_pq_registrations(&state),
        vec![
            ValidatorPqRegistration {
                validator_index: 0,
                pq_data: pq_data(1, 1),
                target_index: 0,
                sweep_threshold: 0,
                slot: Slot::new(0),
            },
            ValidatorPqRegistration {
                validator_index: 1,
                pq_data: pq_data(2, 2),
                target_index: 1,
                sweep_threshold: 0,
                slot: Slot::new(0),
            },
        ]
    );

    // A validator can update the second half of its own registration, and the first 40 bytes it
    // gives up can then be registered by another validator. Each write records its slot.
    *state.slot_mut() = Slot::new(1);
    let requests = [
        validator_pq_registration_request(&state, 0, address, pq_data(1, 3)),
        validator_pq_registration_request(&state, 1, address, pq_data(3, 3)),
        validator_pq_registration_request(&state, 0, address, pq_data(2, 2)),
    ];
    process_operations::process_validator_pq_registration_requests(&mut state, &requests, &spec)
        .unwrap();
    assert_eq!(
        validator_pq_registrations(&state),
        vec![
            ValidatorPqRegistration {
                validator_index: 0,
                pq_data: pq_data(2, 2),
                target_index: 0,
                sweep_threshold: 0,
                slot: Slot::new(1),
            },
            ValidatorPqRegistration {
                validator_index: 1,
                pq_data: pq_data(3, 3),
                target_index: 1,
                sweep_threshold: 0,
                slot: Slot::new(1),
            },
        ]
    );

    // PQ data that matches another registration in its first 32 bytes but not its first 40 is
    // accepted. The registration that is not rewritten keeps its slot.
    *state.slot_mut() = Slot::new(2);
    let mut matching_first_32_bytes = pq_data(2, 4);
    matching_first_32_bytes.as_mut_slice()[32..40].fill(4);
    let requests = [validator_pq_registration_request(
        &state,
        1,
        address,
        matching_first_32_bytes,
    )];
    process_operations::process_validator_pq_registration_requests(&mut state, &requests, &spec)
        .unwrap();
    assert_eq!(
        validator_pq_registrations(&state),
        vec![
            ValidatorPqRegistration {
                validator_index: 0,
                pq_data: pq_data(2, 2),
                target_index: 0,
                sweep_threshold: 0,
                slot: Slot::new(1),
            },
            ValidatorPqRegistration {
                validator_index: 1,
                pq_data: matching_first_32_bytes,
                target_index: 1,
                sweep_threshold: 0,
                slot: Slot::new(2),
            },
        ]
    );

    // An exit moves the last registration into the position of the removed one, and an exited
    // validator cannot register again.
    let requests = [validator_pq_registration_request(
        &state,
        3,
        address,
        pq_data(5, 5),
    )];
    process_operations::process_validator_pq_registration_requests(&mut state, &requests, &spec)
        .unwrap();
    initiate_validator_exit(&mut state, 0, &spec).unwrap();
    assert_eq!(
        validator_pq_registrations(&state),
        vec![
            ValidatorPqRegistration {
                validator_index: 3,
                pq_data: pq_data(5, 5),
                target_index: 3,
                sweep_threshold: 0,
                slot: Slot::new(2),
            },
            ValidatorPqRegistration {
                validator_index: 1,
                pq_data: matching_first_32_bytes,
                target_index: 1,
                sweep_threshold: 0,
                slot: Slot::new(2),
            },
        ]
    );
    let requests = [validator_pq_registration_request(
        &state,
        0,
        address,
        pq_data(4, 4),
    )];
    process_operations::process_validator_pq_registration_requests(&mut state, &requests, &spec)
        .unwrap();
    assert_eq!(validator_pq_registrations(&state).len(), 2);
}

#[tokio::test]
async fn validator_pq_consolidation_requests() {
    let (mut state, spec) = get_heze_state().await;
    let address = Address::repeat_byte(0x42);
    for index in [0, 2, 3, 4] {
        set_withdrawal_address(
            &mut state,
            index,
            spec.compounding_withdrawal_prefix_byte,
            address,
        );
    }
    set_withdrawal_address(
        &mut state,
        1,
        spec.eth1_address_withdrawal_prefix_byte,
        address,
    );
    // Validator 3 becomes active in the next epoch.
    let next_epoch = state.current_epoch() + 1;
    state.get_validator_mut(3).unwrap().activation_epoch = next_epoch;
    let target_pubkey = state.get_validator(0).unwrap().pubkey;
    let consolidating_pubkey = state.get_validator(1).unwrap().pubkey;
    let own_pubkey = state.get_validator(2).unwrap().pubkey;
    let activating_pubkey = state.get_validator(3).unwrap().pubkey;
    let unregistered_pubkey = state.get_validator(4).unwrap().pubkey;
    let unknown_pubkey = KEYPAIRS[VALIDATOR_COUNT].pk.compress();
    let with_sweep_threshold = |request: ValidatorPqRegistrationRequest, sweep_threshold: u16| {
        ValidatorPqRegistrationRequest {
            sweep_threshold,
            ..request
        }
    };

    // A validator can consolidate into a validator that registered for itself earlier in the
    // same payload. The consolidation records zero PQ data and a zero sweep threshold.
    // Validators 2 and 3 register for themselves; validator 3 is not active yet.
    *state.slot_mut() = Slot::new(1);
    let requests = [
        with_sweep_threshold(
            validator_pq_registration_request(&state, 0, address, pq_data(1, 1)),
            32,
        ),
        validator_pq_registration_request(&state, 1, address, consolidation_pq_data(target_pubkey)),
        validator_pq_registration_request(&state, 2, address, pq_data(2, 2)),
        validator_pq_registration_request(&state, 3, address, pq_data(3, 3)),
    ];
    process_operations::process_validator_pq_registration_requests(&mut state, &requests, &spec)
        .unwrap();
    assert_eq!(
        validator_pq_registrations(&state),
        vec![
            ValidatorPqRegistration {
                validator_index: 0,
                pq_data: pq_data(1, 1),
                target_index: 0,
                sweep_threshold: 32,
                slot: Slot::new(1),
            },
            ValidatorPqRegistration {
                validator_index: 1,
                pq_data: Bytes80::ZERO,
                target_index: 0,
                sweep_threshold: 0,
                slot: Slot::new(1),
            },
            ValidatorPqRegistration {
                validator_index: 2,
                pq_data: pq_data(2, 2),
                target_index: 2,
                sweep_threshold: 0,
                slot: Slot::new(1),
            },
            ValidatorPqRegistration {
                validator_index: 3,
                pq_data: pq_data(3, 3),
                target_index: 3,
                sweep_threshold: 0,
                slot: Slot::new(1),
            },
        ]
    );

    // A consolidation is ignored if its target is unknown (including the zero public key of
    // all-zero PQ data), is the validator itself, has a non-zero sweep threshold, is not active,
    // has not registered for itself, or has registered a consolidation. Validator 2 keeps its
    // registration and its slot.
    *state.slot_mut() = Slot::new(2);
    let registrations = validator_pq_registrations(&state);
    let requests = [
        validator_pq_registration_request(
            &state,
            2,
            address,
            consolidation_pq_data(unknown_pubkey),
        ),
        validator_pq_registration_request(&state, 2, address, Bytes80::ZERO),
        validator_pq_registration_request(&state, 2, address, consolidation_pq_data(own_pubkey)),
        with_sweep_threshold(
            validator_pq_registration_request(
                &state,
                2,
                address,
                consolidation_pq_data(target_pubkey),
            ),
            64,
        ),
        validator_pq_registration_request(
            &state,
            2,
            address,
            consolidation_pq_data(activating_pubkey),
        ),
        validator_pq_registration_request(
            &state,
            2,
            address,
            consolidation_pq_data(unregistered_pubkey),
        ),
        validator_pq_registration_request(
            &state,
            2,
            address,
            consolidation_pq_data(consolidating_pubkey),
        ),
    ];
    process_operations::process_validator_pq_registration_requests(&mut state, &requests, &spec)
        .unwrap();
    assert_eq!(validator_pq_registrations(&state), registrations);

    // A registration can be overwritten by a consolidation, and a consolidation by a
    // registration; both keep their position. Validator 2 consolidates into validator 0 while
    // validator 1 still does: consolidations into the same target are not deduplicated.
    *state.slot_mut() = Slot::new(3);
    let requests = [
        validator_pq_registration_request(&state, 2, address, consolidation_pq_data(target_pubkey)),
        with_sweep_threshold(
            validator_pq_registration_request(&state, 1, address, pq_data(4, 4)),
            32,
        ),
    ];
    process_operations::process_validator_pq_registration_requests(&mut state, &requests, &spec)
        .unwrap();
    assert_eq!(
        validator_pq_registrations(&state),
        vec![
            ValidatorPqRegistration {
                validator_index: 0,
                pq_data: pq_data(1, 1),
                target_index: 0,
                sweep_threshold: 32,
                slot: Slot::new(1),
            },
            ValidatorPqRegistration {
                validator_index: 1,
                pq_data: pq_data(4, 4),
                target_index: 1,
                sweep_threshold: 32,
                slot: Slot::new(3),
            },
            ValidatorPqRegistration {
                validator_index: 2,
                pq_data: Bytes80::ZERO,
                target_index: 0,
                sweep_threshold: 0,
                slot: Slot::new(3),
            },
            ValidatorPqRegistration {
                validator_index: 3,
                pq_data: pq_data(3, 3),
                target_index: 3,
                sweep_threshold: 0,
                slot: Slot::new(1),
            },
        ]
    );

    // An exit removes only the validator's own registration, moving the last registration into
    // its position; the consolidation into it is kept. A new consolidation into it is ignored,
    // since it is no longer registered for itself.
    initiate_validator_exit(&mut state, 0, &spec).unwrap();
    assert_eq!(
        validator_pq_registrations(&state),
        vec![
            ValidatorPqRegistration {
                validator_index: 3,
                pq_data: pq_data(3, 3),
                target_index: 3,
                sweep_threshold: 0,
                slot: Slot::new(1),
            },
            ValidatorPqRegistration {
                validator_index: 1,
                pq_data: pq_data(4, 4),
                target_index: 1,
                sweep_threshold: 32,
                slot: Slot::new(3),
            },
            ValidatorPqRegistration {
                validator_index: 2,
                pq_data: Bytes80::ZERO,
                target_index: 0,
                sweep_threshold: 0,
                slot: Slot::new(3),
            },
        ]
    );
    let registrations = validator_pq_registrations(&state);
    let requests = [validator_pq_registration_request(
        &state,
        4,
        address,
        consolidation_pq_data(target_pubkey),
    )];
    process_operations::process_validator_pq_registration_requests(&mut state, &requests, &spec)
        .unwrap();
    assert_eq!(validator_pq_registrations(&state), registrations);
}

#[tokio::test]
async fn builder_pq_registration_requests() {
    let (mut state, spec) = get_heze_state().await;
    let address = Address::repeat_byte(0x42);
    for i in 0..3 {
        state
            .builders_mut()
            .unwrap()
            .push(Builder {
                pubkey: KEYPAIRS[VALIDATOR_COUNT + i].pk.compress(),
                version: 0,
                execution_address: address,
                balance: spec.min_deposit_amount,
                deposit_epoch: Epoch::new(0),
                withdrawable_epoch: spec.far_future_epoch,
            })
            .unwrap();
    }
    let request = |builder_pubkey, source_address, pq_data| BuilderPqRegistrationRequest {
        source_address,
        builder_pubkey,
        pq_data,
    };
    let builder_0 = KEYPAIRS[VALIDATOR_COUNT].pk.compress();
    let builder_1 = KEYPAIRS[VALIDATOR_COUNT + 1].pk.compress();
    let builder_2 = KEYPAIRS[VALIDATOR_COUNT + 2].pk.compress();

    // The second builder cannot register PQ data already registered by the first, or register
    // from the wrong address. Once the first builder overwrites its registration, the second can
    // register the PQ data it gave up.
    let requests = [
        request(builder_0, address, Bytes40::repeat_byte(1)),
        request(builder_1, address, Bytes40::repeat_byte(1)),
        request(
            builder_1,
            Address::repeat_byte(0x43),
            Bytes40::repeat_byte(2),
        ),
        request(builder_0, address, Bytes40::repeat_byte(3)),
        request(builder_1, address, Bytes40::repeat_byte(1)),
    ];
    process_operations::process_builder_pq_registration_requests(&mut state, &requests, &spec)
        .unwrap();
    assert_eq!(
        state.builder_pq_registrations().unwrap().to_vec(),
        vec![
            BuilderPqRegistration {
                builder_pubkey: builder_0,
                pq_data: Bytes40::repeat_byte(3),
                slot: Slot::new(0),
            },
            BuilderPqRegistration {
                builder_pubkey: builder_1,
                pq_data: Bytes40::repeat_byte(1),
                slot: Slot::new(0),
            },
        ]
    );

    // A builder overwriting its registration records the slot of the write, and a builder exit
    // moves the last registration into the position of the removed one. The builders must be
    // active to exit.
    *state.slot_mut() = Slot::new(1);
    let requests = [
        request(builder_2, address, Bytes40::repeat_byte(4)),
        request(builder_1, address, Bytes40::repeat_byte(5)),
    ];
    process_operations::process_builder_pq_registration_requests(&mut state, &requests, &spec)
        .unwrap();
    *state.finalized_checkpoint_mut() = Checkpoint {
        epoch: Epoch::new(1),
        root: Hash256::ZERO,
    };
    let exit_requests = [BuilderExitRequest {
        source_address: address,
        pubkey: builder_0,
    }];
    process_operations::process_builder_exit_requests(&mut state, &exit_requests, &spec).unwrap();
    assert_eq!(
        state.builder_pq_registrations().unwrap().to_vec(),
        vec![
            BuilderPqRegistration {
                builder_pubkey: builder_2,
                pq_data: Bytes40::repeat_byte(4),
                slot: Slot::new(1),
            },
            BuilderPqRegistration {
                builder_pubkey: builder_1,
                pq_data: Bytes40::repeat_byte(5),
                slot: Slot::new(1),
            },
        ]
    );
}
