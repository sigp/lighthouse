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
    per_block_processing::{apply_parent_execution_payload, process_operations},
};
use beacon_chain::test_utils::{BeaconChainHarness, EphemeralHarnessType};
use bls::{AggregateSignature, Keypair, PublicKeyBytes, Signature, SignatureBytes};
use rand::{Rng, SeedableRng, rngs::StdRng};
use ssz_types::BitList;
use ssz_types::VariableList;
use std::sync::{Arc, LazyLock};
use test_utils::generate_deterministic_keypairs;
use tree_hash::TreeHash;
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
    sweep_threshold: u16,
) -> ValidatorPqRegistrationRequest {
    ValidatorPqRegistrationRequest {
        source_address: address,
        validator_pubkey: state.get_validator(index).unwrap().pubkey,
        pq_data,
        sweep_threshold,
    }
}

/// PQ data whose first and last 40 bytes are filled with `first` and `second`.
fn pq_data(first: u8, second: u8) -> Bytes80 {
    let mut pq_data = Bytes80::ZERO;
    pq_data.as_mut_slice()[..40].fill(first);
    pq_data.as_mut_slice()[40..].fill(second);
    pq_data
}

/// PQ data for a consolidation into the validator at `target`.
fn consolidation_pq_data(state: &BeaconState<Spec>, target: usize) -> Bytes80 {
    let mut pq_data = Bytes80::ZERO;
    pq_data.as_mut_slice()[32..]
        .copy_from_slice(state.get_validator(target).unwrap().pubkey.as_serialized());
    pq_data
}

fn validator_pq_registration(
    validator_index: u64,
    pq_data: Bytes80,
    target_index: u64,
    sweep_threshold: u16,
    slot: u64,
) -> ValidatorPqRegistration {
    ValidatorPqRegistration {
        validator_index,
        pq_data,
        target_index,
        sweep_threshold,
        slot: Slot::new(slot),
    }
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

    // Requests from the wrong address and for a validator with BLS credentials are ignored.
    let requests = [
        validator_pq_registration_request(&state, 0, Address::repeat_byte(0x43), pq_data(1, 1), 0),
        validator_pq_registration_request(&state, 2, address, pq_data(1, 1), 0),
    ];
    process_operations::process_validator_pq_registration_requests(&mut state, &requests, &spec)
        .unwrap();
    assert!(validator_pq_registrations(&state).is_empty());

    // A second validator cannot register the same first 40 bytes, even with different last bytes.
    let requests = [
        validator_pq_registration_request(&state, 0, address, pq_data(1, 1), 5),
        validator_pq_registration_request(&state, 1, address, pq_data(1, 2), 0),
        validator_pq_registration_request(&state, 1, address, pq_data(2, 2), 0),
    ];
    process_operations::process_validator_pq_registration_requests(&mut state, &requests, &spec)
        .unwrap();
    assert_eq!(
        validator_pq_registrations(&state),
        vec![
            validator_pq_registration(0, pq_data(1, 1), 0, 5, 0),
            validator_pq_registration(1, pq_data(2, 2), 1, 0, 0),
        ]
    );

    // A validator can update the last bytes of its own registration, and the first 40 bytes it
    // gives up can then be registered by another validator. An update records its slot.
    *state.slot_mut() = Slot::new(3);
    let requests = [
        validator_pq_registration_request(&state, 0, address, pq_data(1, 3), 5),
        validator_pq_registration_request(&state, 1, address, pq_data(3, 3), 0),
        validator_pq_registration_request(&state, 0, address, pq_data(2, 2), 7),
    ];
    process_operations::process_validator_pq_registration_requests(&mut state, &requests, &spec)
        .unwrap();
    assert_eq!(
        validator_pq_registrations(&state),
        vec![
            validator_pq_registration(0, pq_data(2, 2), 0, 7, 3),
            validator_pq_registration(1, pq_data(3, 3), 1, 0, 3),
        ]
    );

    // An exit keeps the registration, but an exiting validator cannot update it.
    let registrations = validator_pq_registrations(&state);
    initiate_validator_exit(&mut state, 0, &spec).unwrap();
    assert_eq!(validator_pq_registrations(&state), registrations);
    let requests = [validator_pq_registration_request(
        &state,
        0,
        address,
        pq_data(4, 4),
        0,
    )];
    process_operations::process_validator_pq_registration_requests(&mut state, &requests, &spec)
        .unwrap();
    assert_eq!(validator_pq_registrations(&state), registrations);

    // The PQ key of an exiting validator stays reserved.
    let requests = [validator_pq_registration_request(
        &state,
        1,
        address,
        pq_data(2, 9),
        0,
    )];
    process_operations::process_validator_pq_registration_requests(&mut state, &requests, &spec)
        .unwrap();
    assert_eq!(validator_pq_registrations(&state), registrations);
}

#[tokio::test]
async fn validator_pq_consolidation_requests() {
    let (mut state, spec) = get_heze_state().await;
    let address = Address::repeat_byte(0x42);
    for index in 0..5 {
        set_withdrawal_address(
            &mut state,
            index,
            spec.compounding_withdrawal_prefix_byte,
            address,
        );
    }

    // Validator 0 registers for itself, so validator 1 can consolidate into it. Validator 2
    // cannot consolidate into validator 3, which has not registered, or into validator 1, which
    // has registered a consolidation. Consolidations must have a zero sweep threshold and target
    // another validator.
    let requests = [
        validator_pq_registration_request(&state, 0, address, pq_data(1, 1), 0),
        validator_pq_registration_request(&state, 1, address, consolidation_pq_data(&state, 0), 0),
        validator_pq_registration_request(&state, 2, address, consolidation_pq_data(&state, 3), 0),
        validator_pq_registration_request(&state, 2, address, consolidation_pq_data(&state, 1), 0),
        validator_pq_registration_request(&state, 2, address, consolidation_pq_data(&state, 0), 1),
        validator_pq_registration_request(&state, 2, address, consolidation_pq_data(&state, 2), 0),
    ];
    process_operations::process_validator_pq_registration_requests(&mut state, &requests, &spec)
        .unwrap();
    assert_eq!(
        validator_pq_registrations(&state),
        vec![
            validator_pq_registration(0, pq_data(1, 1), 0, 0, 0),
            validator_pq_registration(1, Bytes80::ZERO, 0, 0, 0),
        ]
    );

    // Consolidations have zero PQ data, so several validators can consolidate into the same
    // target. A validator can replace its consolidation with its own registration.
    let requests = [
        validator_pq_registration_request(&state, 2, address, consolidation_pq_data(&state, 0), 0),
        validator_pq_registration_request(&state, 1, address, pq_data(2, 2), 3),
    ];
    process_operations::process_validator_pq_registration_requests(&mut state, &requests, &spec)
        .unwrap();
    assert_eq!(
        validator_pq_registrations(&state),
        vec![
            validator_pq_registration(0, pq_data(1, 1), 0, 0, 0),
            validator_pq_registration(1, pq_data(2, 2), 1, 3, 0),
            validator_pq_registration(2, Bytes80::ZERO, 0, 0, 0),
        ]
    );

    // A validator cannot consolidate into a target that is not active.
    state.get_validator_mut(1).unwrap().activation_epoch = spec.far_future_epoch;
    let requests = [validator_pq_registration_request(
        &state,
        3,
        address,
        consolidation_pq_data(&state, 1),
        0,
    )];
    process_operations::process_validator_pq_registration_requests(&mut state, &requests, &spec)
        .unwrap();
    assert_eq!(validator_pq_registrations(&state).len(), 3);

    // A validator cannot consolidate into a target that is active but has initiated an exit, even
    // though the target keeps its registration.
    initiate_validator_exit(&mut state, 0, &spec).unwrap();
    assert!(
        state
            .get_validator(0)
            .unwrap()
            .is_active_at(state.current_epoch())
    );
    let requests = [validator_pq_registration_request(
        &state,
        3,
        address,
        consolidation_pq_data(&state, 0),
        0,
    )];
    process_operations::process_validator_pq_registration_requests(&mut state, &requests, &spec)
        .unwrap();
    assert_eq!(validator_pq_registrations(&state).len(), 3);
}

#[tokio::test]
async fn consolidation_source_keeps_pq_registration() {
    let (mut state, spec) = get_heze_state().await;
    // Allow enough consolidation churn for a small validator set.
    let mut spec = spec.as_ref().clone();
    spec.consolidation_churn_limit_quotient = 1;
    spec.shard_committee_period = 0;

    let address = Address::repeat_byte(0x42);
    for index in 0..2 {
        set_withdrawal_address(
            &mut state,
            index,
            spec.compounding_withdrawal_prefix_byte,
            address,
        );
    }
    let requests = [
        validator_pq_registration_request(&state, 0, address, pq_data(1, 1), 0),
        validator_pq_registration_request(&state, 1, address, pq_data(2, 2), 0),
    ];
    process_operations::process_validator_pq_registration_requests(&mut state, &requests, &spec)
        .unwrap();
    let registrations = validator_pq_registrations(&state);
    assert_eq!(registrations.len(), 2);

    let request = ConsolidationRequest {
        source_address: address,
        source_pubkey: state.get_validator(0).unwrap().pubkey,
        target_pubkey: state.get_validator(1).unwrap().pubkey,
    };
    process_operations::process_consolidation_requests(&mut state, &[request], &spec).unwrap();
    assert_eq!(state.pending_consolidations().unwrap().len(), 1);
    assert_eq!(validator_pq_registrations(&state), registrations);
}

#[tokio::test]
async fn builder_pq_registration_requests() {
    let (mut state, spec) = get_heze_state().await;
    let address = Address::repeat_byte(0x42);
    for i in 0..2 {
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
    let registration = |builder_pubkey, pq_data, slot| BuilderPqRegistration {
        builder_pubkey,
        pq_data,
        slot: Slot::new(slot),
    };
    let builder_0 = KEYPAIRS[VALIDATOR_COUNT].pk.compress();
    let builder_1 = KEYPAIRS[VALIDATOR_COUNT + 1].pk.compress();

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
    ];
    process_operations::process_builder_pq_registration_requests(&mut state, &requests, &spec)
        .unwrap();
    *state.slot_mut() = Slot::new(3);
    let requests = [
        request(builder_0, address, Bytes40::repeat_byte(3)),
        request(builder_1, address, Bytes40::repeat_byte(1)),
    ];
    process_operations::process_builder_pq_registration_requests(&mut state, &requests, &spec)
        .unwrap();
    assert_eq!(
        state.builder_pq_registrations().unwrap().to_vec(),
        vec![
            registration(builder_0, Bytes40::repeat_byte(3), 3),
            registration(builder_1, Bytes40::repeat_byte(1), 3),
        ]
    );

    // A builder exit keeps the registration. The builders must be active to exit.
    *state.finalized_checkpoint_mut() = Checkpoint {
        epoch: Epoch::new(1),
        root: Hash256::ZERO,
    };
    let exit_requests = [BuilderExitRequest {
        source_address: address,
        pubkey: builder_0,
    }];
    process_operations::process_builder_exit_requests(&mut state, &exit_requests, &spec).unwrap();
    assert_ne!(
        state.get_builder(0).unwrap().withdrawable_epoch,
        spec.far_future_epoch
    );
    let registrations = vec![
        registration(builder_0, Bytes40::repeat_byte(3), 3),
        registration(builder_1, Bytes40::repeat_byte(1), 3),
    ];
    assert_eq!(
        state.builder_pq_registrations().unwrap().to_vec(),
        registrations
    );

    // An exiting builder cannot update its registration.
    let requests = [request(builder_0, address, Bytes40::repeat_byte(4))];
    process_operations::process_builder_pq_registration_requests(&mut state, &requests, &spec)
        .unwrap();
    assert_eq!(
        state.builder_pq_registrations().unwrap().to_vec(),
        registrations
    );
}

/// Batches of requests give the same result as applying the spec to one request at a time, with a
/// scan of all registrations for each request.
#[tokio::test]
async fn pq_registration_requests_match_spec_scan() {
    let (mut state, spec) = get_heze_state().await;
    let address = Address::repeat_byte(0x42);
    let validator_count = 6;
    for index in 0..validator_count {
        set_withdrawal_address(
            &mut state,
            index,
            spec.compounding_withdrawal_prefix_byte,
            address,
        );
        let pubkey = KEYPAIRS[VALIDATOR_COUNT + index].pk.compress();
        let builder = Builder {
            pubkey,
            version: 0,
            execution_address: address,
            balance: spec.min_deposit_amount,
            deposit_epoch: Epoch::new(0),
            withdrawable_epoch: spec.far_future_epoch,
        };
        state.builders_mut().unwrap().push(builder).unwrap();
    }

    let mut rng = StdRng::seed_from_u64(42);
    let mut expected_validators: Vec<ValidatorPqRegistration> = vec![];
    let mut expected_builders: Vec<BuilderPqRegistration> = vec![];
    for slot in 0..200 {
        *state.slot_mut() = Slot::new(slot % Spec::slots_per_epoch());
        let slot = state.slot();

        // Few validators and keys, so that requests often conflict with others in their batch.
        let mut requests = vec![];
        for _ in 0..8 {
            let index = rng.random_range(0..validator_count);
            let target = rng.random_range(0..validator_count);
            let consolidation = rng.random_bool(0.3);
            let data = if consolidation {
                consolidation_pq_data(&state, target)
            } else {
                pq_data(rng.random_range(1..8), rng.random_range(1..3))
            };
            requests.push(validator_pq_registration_request(
                &state, index, address, data, 0,
            ));

            let (index, target) = (index as u64, target as u64);
            let registration = if consolidation {
                let target_registered = expected_validators
                    .iter()
                    .any(|r| r.validator_index == target && r.target_index == target);
                if target == index || !target_registered {
                    continue;
                }
                validator_pq_registration(index, Bytes80::ZERO, target, 0, slot.as_u64())
            } else {
                let key_taken = expected_validators
                    .iter()
                    .any(|r| r.validator_index != index && r.pq_data[..40] == data[..40]);
                if key_taken {
                    continue;
                }
                validator_pq_registration(index, data, index, 0, slot.as_u64())
            };
            match expected_validators
                .iter_mut()
                .find(|r| r.validator_index == index)
            {
                Some(existing) => *existing = registration,
                None => expected_validators.push(registration),
            }
        }
        process_operations::process_validator_pq_registration_requests(
            &mut state, &requests, &spec,
        )
        .unwrap();
        assert_eq!(validator_pq_registrations(&state), expected_validators);

        let mut requests = vec![];
        for _ in 0..8 {
            let builder_index = rng.random_range(0..validator_count);
            let builder_pubkey = KEYPAIRS[VALIDATOR_COUNT + builder_index].pk.compress();
            let pq_data = Bytes40::repeat_byte(rng.random_range(1..8));
            requests.push(BuilderPqRegistrationRequest {
                source_address: address,
                builder_pubkey,
                pq_data,
            });
            if expected_builders.iter().any(|r| r.pq_data == pq_data) {
                continue;
            }
            let registration = BuilderPqRegistration {
                builder_pubkey,
                pq_data,
                slot,
            };
            match expected_builders
                .iter_mut()
                .find(|r| r.builder_pubkey == builder_pubkey)
            {
                Some(existing) => *existing = registration,
                None => expected_builders.push(registration),
            }
        }
        process_operations::process_builder_pq_registration_requests(&mut state, &requests, &spec)
            .unwrap();
        assert_eq!(
            state.builder_pq_registrations().unwrap().to_vec(),
            expected_builders
        );
    }
}

fn parent_block_hash() -> ExecutionBlockHash {
    ExecutionBlockHash::repeat_byte(0x11)
}

/// Puts the parent bid at the last slot of the previous epoch and the state at the first slot of
/// the next one. With `heze_fork_epoch` 1, the parent is from before the fork.
fn set_parent_bid(state: &mut BeaconState<Spec>, execution_requests_root: Hash256) {
    let slot = Slot::new(Spec::slots_per_epoch());
    *state.slot_mut() = slot;
    let parent_bid = state.latest_execution_payload_bid_mut().unwrap();
    parent_bid.slot = slot - 1;
    parent_bid.block_hash = parent_block_hash();
    parent_bid.value = 0;
    parent_bid.execution_requests_root = execution_requests_root;
}

/// A Heze block on the full parent payload if `full`, or on the empty one if not.
fn heze_block_on_parent(
    full: bool,
    requests: ExecutionRequestsHeze<Spec>,
    spec: &ChainSpec,
) -> BeaconBlockHeze<Spec, FullPayload<Spec>> {
    let mut block = BeaconBlockHeze::<Spec, FullPayload<Spec>>::empty(spec);
    block
        .body
        .signed_execution_payload_bid
        .message
        .parent_block_hash = if full {
        parent_block_hash()
    } else {
        ExecutionBlockHash::repeat_byte(0x22)
    };
    block.body.parent_execution_requests = requests;
    block
}

fn process_parent(
    state: &mut BeaconState<Spec>,
    block: &BeaconBlockHeze<Spec, FullPayload<Spec>>,
    spec: &ChainSpec,
) -> Result<(), BlockProcessingError> {
    crate::per_block_processing::process_parent_execution_payload(
        state,
        BeaconBlockRef::Heze(block),
        spec,
    )
}

fn process_full_parent_in_izar(
    state: &mut BeaconState<Spec>,
    requests: ExecutionRequestsIzar<Spec>,
    spec: &ChainSpec,
) -> Result<(), BlockProcessingError> {
    let mut block = BeaconBlockIzar::<Spec, FullPayload<Spec>>::empty(spec);
    block
        .body
        .signed_execution_payload_bid
        .message
        .parent_block_hash = parent_block_hash();
    block.body.parent_execution_requests = requests;
    crate::per_block_processing::process_parent_execution_payload(
        state,
        BeaconBlockRef::Izar(&block),
        spec,
    )
}

/// Non-empty Gloas requests. The deposit request is always queued, so it shows the requests ran.
fn gloas_requests_with_builder_exit() -> ExecutionRequestsGloas<Spec> {
    let mut requests = ExecutionRequestsGloas::<Spec>::default();
    requests
        .deposits
        .push(DepositRequest {
            pubkey: PublicKeyBytes::empty(),
            withdrawal_credentials: Hash256::ZERO,
            amount: 1,
            signature: SignatureBytes::empty(),
            index: 0,
        })
        .unwrap();
    requests
        .builder_exits
        .push(BuilderExitRequest {
            source_address: Address::repeat_byte(0x42),
            pubkey: PublicKeyBytes::empty(),
        })
        .unwrap();
    requests
}

/// A spec where Heze starts at epoch 1, so the parent bid of `set_parent_bid` is from Gloas.
fn spec_with_heze_at_epoch_1(spec: &ChainSpec) -> ChainSpec {
    let mut spec = spec.clone();
    spec.heze_fork_epoch = Some(Epoch::new(1));
    spec
}

#[tokio::test]
async fn parent_execution_requests_must_be_empty_on_empty_parent() {
    let (mut state, spec) = get_heze_state().await;
    set_parent_bid(&mut state, Hash256::ZERO);
    let requests = ExecutionRequestsHeze::from(gloas_requests_with_builder_exit());
    let block = heze_block_on_parent(false, requests, &spec);

    assert!(matches!(
        process_parent(&mut state, &block, &spec),
        Err(BlockProcessingError::NonEmptyParentExecutionRequests)
    ));
}

#[tokio::test]
async fn pre_fork_full_parent_requests_commit_to_the_gloas_root() {
    let (mut state, spec) = get_heze_state().await;
    let spec = spec_with_heze_at_epoch_1(&spec);
    let gloas_requests = gloas_requests_with_builder_exit();
    let heze_requests = ExecutionRequestsHeze::from(gloas_requests.clone());
    let block = heze_block_on_parent(true, heze_requests.clone(), &spec);

    // The parent bid commits to the Gloas root. The Heze root of the same requests differs.
    let gloas_root = gloas_requests.tree_hash_root();
    let heze_root = heze_requests.tree_hash_root();
    assert_ne!(gloas_root, heze_root);

    let mut heze_root_state = state.clone();
    set_parent_bid(&mut heze_root_state, heze_root);
    assert!(matches!(
        process_parent(&mut heze_root_state, &block, &spec),
        Err(BlockProcessingError::ExecutionRequestsRootMismatch { expected, found })
            if expected == heze_root && found == gloas_root
    ));

    set_parent_bid(&mut state, gloas_root);
    let pending_deposits = state.pending_deposits().unwrap().len();
    process_parent(&mut state, &block, &spec).unwrap();
    assert_eq!(*state.latest_block_hash().unwrap(), parent_block_hash());
    assert_eq!(
        state.pending_deposits().unwrap().len(),
        pending_deposits + 1
    );
}

#[tokio::test]
async fn pre_fork_full_parent_rejects_pq_registration_requests() {
    let (mut state, spec) = get_heze_state().await;
    let spec = spec_with_heze_at_epoch_1(&spec);
    let mut requests = ExecutionRequestsHeze::<Spec>::default();
    requests
        .validator_pq_registrations
        .push(validator_pq_registration_request(
            &state,
            0,
            Address::repeat_byte(0x42),
            pq_data(1, 1),
            0,
        ))
        .unwrap();
    set_parent_bid(&mut state, requests.tree_hash_root());
    let block = heze_block_on_parent(true, requests, &spec);

    assert!(matches!(
        process_parent(&mut state, &block, &spec),
        Err(BlockProcessingError::PreForkParentPqRegistrationRequests)
    ));
}

#[tokio::test]
async fn post_fork_full_parent_requests_commit_to_the_heze_root() {
    let (mut state, spec) = get_heze_state().await;
    let gloas_requests = gloas_requests_with_builder_exit();
    let heze_requests = ExecutionRequestsHeze::from(gloas_requests.clone());
    let block = heze_block_on_parent(true, heze_requests.clone(), &spec);
    let gloas_root = gloas_requests.tree_hash_root();
    let heze_root = heze_requests.tree_hash_root();

    // A parent from Heze commits to the Heze root, so the Gloas root does not match.
    let mut gloas_root_state = state.clone();
    set_parent_bid(&mut gloas_root_state, gloas_root);
    assert!(matches!(
        process_parent(&mut gloas_root_state, &block, &spec),
        Err(BlockProcessingError::ExecutionRequestsRootMismatch { expected, found })
            if expected == gloas_root && found == heze_root
    ));

    set_parent_bid(&mut state, heze_root);
    let pending_deposits = state.pending_deposits().unwrap().len();
    process_parent(&mut state, &block, &spec).unwrap();
    assert_eq!(*state.latest_block_hash().unwrap(), parent_block_hash());
    assert_eq!(
        state.pending_deposits().unwrap().len(),
        pending_deposits + 1
    );
}

/// The Izar state has no PQ registration lists, so the first Izar block ignores the registrations of
/// a full Heze parent.
#[tokio::test]
async fn izar_block_on_full_heze_parent_with_pq_registration() {
    let (mut state, spec) = get_heze_state().await;
    let address = Address::repeat_byte(0x42);
    set_withdrawal_address(
        &mut state,
        0,
        spec.compounding_withdrawal_prefix_byte,
        address,
    );
    let mut requests = ExecutionRequestsHeze::<Spec>::default();
    requests
        .validator_pq_registrations
        .push(validator_pq_registration_request(
            &state,
            0,
            address,
            pq_data(1, 1),
            0,
        ))
        .unwrap();
    set_parent_bid(&mut state, requests.tree_hash_root());

    // The same requests register the validator in Heze.
    let mut heze_state = state.clone();
    let block = heze_block_on_parent(true, requests.clone(), &spec);
    process_parent(&mut heze_state, &block, &spec).unwrap();
    assert_eq!(validator_pq_registrations(&heze_state).len(), 1);

    let mut spec = (*spec).clone();
    spec.izar_fork_epoch = Some(Epoch::new(1));
    crate::upgrade::upgrade_to_izar(&mut state, &spec).unwrap();
    let mut izar_state = state.clone();
    process_full_parent_in_izar(&mut izar_state, requests.clone().into(), &spec).unwrap();
    assert_eq!(
        *izar_state.latest_block_hash().unwrap(),
        parent_block_hash()
    );

    // Block production applies the requests in the type of the parent.
    apply_parent_execution_payload(&mut state, ExecutionRequestsRef::Heze(&requests), &spec)
        .unwrap();
    assert_eq!(state, izar_state);
}

/// Izar always hashes the requests with its own type, even if the parent bid is from Gloas.
#[tokio::test]
async fn izar_block_on_full_gloas_parent_commits_to_the_izar_root() {
    let (mut state, spec) = get_heze_state().await;
    let mut spec = spec_with_heze_at_epoch_1(&spec);
    spec.izar_fork_epoch = Some(Epoch::new(1));
    crate::upgrade::upgrade_to_izar(&mut state, &spec).unwrap();
    let gloas_requests = gloas_requests_with_builder_exit();
    let requests = ExecutionRequestsIzar::from(ExecutionRequestsHeze::from(gloas_requests.clone()));
    let gloas_root = gloas_requests.tree_hash_root();
    let izar_root = requests.tree_hash_root();

    let mut gloas_root_state = state.clone();
    set_parent_bid(&mut gloas_root_state, gloas_root);
    assert!(matches!(
        process_full_parent_in_izar(&mut gloas_root_state, requests.clone(), &spec),
        Err(BlockProcessingError::ExecutionRequestsRootMismatch { expected, found })
            if expected == gloas_root && found == izar_root
    ));

    set_parent_bid(&mut state, izar_root);
    let pending_deposits = state.pending_deposits().unwrap().len();
    process_full_parent_in_izar(&mut state, requests, &spec).unwrap();
    assert_eq!(*state.latest_block_hash().unwrap(), parent_block_hash());
    assert_eq!(
        state.pending_deposits().unwrap().len(),
        pending_deposits + 1
    );
}

/// Block production applies the requests of a full Gloas parent to a Heze state without conversion.
#[tokio::test]
async fn apply_gloas_requests_to_heze_state() {
    let (mut state, spec) = get_heze_state().await;
    let address = Address::repeat_byte(0x42);
    set_withdrawal_address(
        &mut state,
        0,
        spec.eth1_address_withdrawal_prefix_byte,
        address,
    );
    let pubkey = state.get_validator(0).unwrap().pubkey;
    let mut requests = gloas_requests_with_builder_exit();
    requests
        .consolidations
        .push(ConsolidationRequest {
            source_address: address,
            source_pubkey: pubkey,
            target_pubkey: pubkey,
        })
        .unwrap();
    set_parent_bid(&mut state, Hash256::ZERO);

    let mut converted_state = state.clone();
    apply_parent_execution_payload(&mut state, ExecutionRequestsRef::Gloas(&requests), &spec)
        .unwrap();
    assert!(
        state
            .get_validator(0)
            .unwrap()
            .has_compounding_withdrawal_credential(&spec),
        "the consolidation request should be processed"
    );
    apply_parent_execution_payload(
        &mut converted_state,
        ExecutionRequestsRef::Heze(&requests.into()),
        &spec,
    )
    .unwrap();
    assert_eq!(state, converted_state);
}

#[tokio::test]
async fn apply_parent_execution_payload_rejects_requests_of_another_fork() {
    let (mut state, spec) = get_heze_state().await;
    set_parent_bid(&mut state, Hash256::ZERO);

    assert!(matches!(
        apply_parent_execution_payload(
            &mut state,
            ExecutionRequestsRef::Izar(&ExecutionRequestsIzar::default()),
            &spec,
        ),
        Err(BlockProcessingError::InconsistentStateFork(
            InconsistentFork {
                fork_at_slot: ForkName::Heze,
                object_fork: ForkName::Izar,
            }
        ))
    ));
}
