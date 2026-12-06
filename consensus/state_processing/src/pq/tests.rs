use super::*;
use crate::{
    genesis::{PqGenesisValidator, initialize_pq_genesis},
    per_block_processing::{
        apply_parent_execution_payload_pq,
        errors::BlockProcessingError,
        process_operations::{process_builder_deposit_requests, process_deposit_requests},
        process_parent_execution_payload,
    },
    per_epoch_processing::{
        process_epoch,
        single_pass::{SinglePassConfig, process_epoch_single_pass},
    },
    per_slot_processing,
};
use bls::{PublicKeyBytes, SignatureBytes};
use tree_hash::TreeHash;

type E = MinimalEthSpec;

fn genesis(validator_count: usize) -> (BeaconState<E>, ChainSpec) {
    genesis_with(validator_count, |_| {})
}

/// Builds a PQ genesis state after `edit` has changed the validators.
fn genesis_with(
    validator_count: usize,
    edit: impl FnOnce(&mut [PqGenesisValidator]),
) -> (BeaconState<E>, ChainSpec) {
    let spec = ForkName::Pq.make_genesis_spec(E::default_spec());
    let mut validators: Vec<_> = (0..validator_count)
        .map(|index| {
            let mut pubkey = [0; 32];
            pubkey[..8].copy_from_slice(&(index as u64).to_le_bytes());
            PqGenesisValidator {
                pubkey: pubkey.into(),
                vrf_root: Hash256::ZERO,
                withdrawal_credentials: Hash256::ZERO,
                balance: spec.max_effective_balance,
            }
        })
        .collect();
    edit(&mut validators);
    let state =
        initialize_pq_genesis::<E>(Hash256::repeat_byte(0x42), 1234, validators, None, &spec)
            .expect("PQ genesis");
    (state, spec)
}

/// Advances `state` to the last slot of its first epoch and runs epoch processing.
fn process_first_epoch(state: &mut BeaconState<E>, spec: &ChainSpec) {
    crate::state_advance::complete_state_advance(
        state,
        None,
        Slot::new(E::slots_per_epoch() - 1),
        None,
        spec,
    )
    .unwrap();
    process_epoch(state, spec).unwrap();
}

/// Execution-address withdrawal credentials with the given prefix byte and address byte.
fn address_credentials(prefix: u8, address_byte: u8) -> Hash256 {
    let mut credentials = Hash256::ZERO;
    credentials.0[0] = prefix;
    credentials.0[12..].fill(address_byte);
    credentials
}

fn deposit(pubkey: PublicKeyBytes, amount: u64) -> DepositRequest {
    DepositRequest {
        pubkey,
        amount,
        withdrawal_credentials: Hash256::repeat_byte(0x01),
        signature: SignatureBytes::deserialize(&[0xf0; 96]).unwrap(),
        index: 42,
    }
}

#[test]
fn pq_pending_deposits_consume_churn_and_legacy_exits_immediately() {
    let (mut state, spec) = genesis(8);
    let normal_key = XmssPublicKey::from([0xd1; 32]);
    let normal_pubkey = encode_deposit_pubkey(normal_key).unwrap();
    let legacy_pubkey = PublicKeyBytes::deserialize(&[0x90; 48]).unwrap();
    let legacy_key = compute_deposit_pubkey(&legacy_pubkey);
    let top_up_key = state.get_validator(0).unwrap().pubkey;
    let top_up = deposit(
        encode_deposit_pubkey(top_up_key).unwrap(),
        spec.effective_balance_increment,
    );
    let normal = deposit(normal_pubkey, spec.min_activation_balance);
    // A legacy deposit consumes churn like any other deposit.
    let legacy = deposit(legacy_pubkey, spec.min_activation_balance / 2);
    let encoded_legacy = deposit(
        encode_deposit_pubkey(legacy_key).unwrap(),
        spec.effective_balance_increment,
    );
    let too_large = deposit(
        encode_deposit_pubkey([0x77; 32].into()).unwrap(),
        spec.min_activation_balance * 12,
    );

    process_deposit_requests(
        &mut state,
        &[top_up, normal, legacy, encoded_legacy, too_large],
        &spec,
    )
    .unwrap();
    let churn = state.get_activation_exit_churn_limit(&spec).unwrap();
    let validator_count = state.validators().len();
    crate::state_advance::complete_state_advance(
        &mut state,
        None,
        Slot::new(E::slots_per_epoch() - 1),
        None,
        &spec,
    )
    .unwrap();
    process_epoch(&mut state, &spec).unwrap();

    assert_eq!(state.validators().len(), validator_count + 2);
    assert_eq!(
        state.get_validator_index(&normal_key).unwrap(),
        Some(validator_count)
    );
    assert_eq!(
        state.get_validator_index(&legacy_key).unwrap(),
        Some(validator_count + 1)
    );
    let normal = state.get_validator(validator_count).unwrap();
    assert_eq!(normal.vrf_root, Hash256::repeat_byte(0xf0));
    assert_eq!(normal.exit_epoch, spec.far_future_epoch);
    let legacy = state.get_validator(validator_count + 1).unwrap();
    assert_eq!(legacy.exit_epoch, state.current_epoch());
    assert_eq!(
        legacy.withdrawable_epoch,
        spec.min_validator_withdrawability_delay
    );
    assert_eq!(
        legacy.vrf_root,
        compute_deposit_vrf_root(&legacy_pubkey, &SignatureBytes::empty())
    );
    assert_eq!(
        state.get_balance(0).unwrap(),
        spec.max_effective_balance + spec.effective_balance_increment
    );
    assert_eq!(
        state.deposit_balance_to_consume().unwrap(),
        churn
            - spec.min_activation_balance
            - spec.min_activation_balance / 2
            - spec.effective_balance_increment
    );
    let queued = state.pending_deposits().unwrap();
    assert_eq!(queued.len(), 2);
    assert_eq!(
        queued.get(1).unwrap().pubkey,
        encode_deposit_pubkey(legacy_key).unwrap()
    );
    assert_eq!(state.deposit_requests_start_index().unwrap(), 0);
}

#[test]
fn pq_legacy_deposit_does_not_top_up_validator_with_other_credentials() {
    // Invariant: a legacy deposit tops up only a validator with its withdrawal credentials.
    //
    // Fixture state, both deposits queued in the same epoch:
    //
    //     regular: XMSS key derived from the BLS key, credentials 0x01 ++ 0x00 * 11 ++ 0x77 * 20
    //     legacy : the BLS key itself, credentials 0x01 * 32
    //
    // The regular deposit creates the validator.
    // The legacy deposit then names other credentials, so it is discarded.
    let (mut state, spec) = genesis(8);
    let legacy_pubkey = PublicKeyBytes::deserialize(&[0x90; 48]).unwrap();
    let legacy_key = compute_deposit_pubkey(&legacy_pubkey);
    let mut regular = deposit(
        encode_deposit_pubkey(legacy_key).unwrap(),
        spec.effective_balance_increment,
    );
    regular.withdrawal_credentials = address_credentials(0x01, 0x77);
    let legacy = deposit(legacy_pubkey, spec.min_activation_balance);
    assert_ne!(
        legacy.withdrawal_credentials,
        regular.withdrawal_credentials
    );

    // Queue both deposits, then run the epoch that applies them.
    process_deposit_requests(&mut state, &[regular.clone(), legacy], &spec).unwrap();
    let validator_count = state.validators().len();
    process_first_epoch(&mut state, &spec);

    // One new validator, with the regular deposit's credentials and balance only.

    assert_eq!(state.validators().len(), validator_count + 1);
    assert_eq!(
        state.get_validator_index(&legacy_key).unwrap(),
        Some(validator_count)
    );
    let validator = state.get_validator(validator_count).unwrap();
    assert_eq!(
        validator.withdrawal_credentials,
        regular.withdrawal_credentials
    );
    assert_eq!(state.get_balance(validator_count).unwrap(), regular.amount);
    assert!(state.pending_deposits().unwrap().is_empty());
}

#[test]
fn pq_legacy_deposit_tops_up_existing_validator_only_with_same_credentials() {
    // Invariant: a legacy deposit tops up only a validator with its withdrawal credentials.
    //
    // Fixture state: validator 0 already holds the key derived from the BLS key.
    //
    //     other: 32 ETH, credentials 0x01 * 32           -> consumes churn, discarded
    //     same :  1 ETH, validator 0's credentials       -> consumes churn, tops up
    let legacy_pubkey = PublicKeyBytes::deserialize(&[0x90; 48]).unwrap();
    let legacy_key = compute_deposit_pubkey(&legacy_pubkey);
    let credentials = address_credentials(0x01, 0x77);
    let (mut state, spec) = genesis_with(8, |validators| {
        validators[0].pubkey = legacy_key;
        validators[0].withdrawal_credentials = credentials;
    });
    let mut same = deposit(legacy_pubkey, spec.effective_balance_increment);
    same.withdrawal_credentials = credentials;
    let other = deposit(legacy_pubkey, spec.min_activation_balance);
    assert_ne!(other.withdrawal_credentials, credentials);

    // Queue both deposits, then run the epoch that applies them.
    process_deposit_requests(&mut state, &[other, same], &spec).unwrap();
    let churn = state.get_activation_exit_churn_limit(&spec).unwrap();
    process_first_epoch(&mut state, &spec);

    // Only the 1 ETH deposit reaches the balance, and both leave the queue within the churn.

    assert_eq!(
        state.get_balance(0).unwrap(),
        spec.max_effective_balance + spec.effective_balance_increment
    );
    assert_eq!(
        state.get_validator(0).unwrap().withdrawal_credentials,
        credentials
    );
    assert!(state.pending_deposits().unwrap().is_empty());
    assert_eq!(state.deposit_balance_to_consume().unwrap(), 0);
    assert!(spec.min_activation_balance + spec.effective_balance_increment <= churn);
}

#[test]
fn pq_deposits_enforce_live_preregistration_and_finalization() {
    let (mut state, spec) = genesis(8);
    let key = XmssPublicKey::from([0xa0; 32]);
    let requests = ExecutionRequestsPq::<E> {
        deposits: ssz_types::ProgressiveVariableList::new(vec![deposit(
            encode_deposit_pubkey(key).unwrap(),
            spec.min_activation_balance,
        )])
        .unwrap(),
        ..Default::default()
    };
    let binding = ValidatorPreregistration {
        pubkey: key,
        withdrawal_credentials: Hash256::repeat_byte(0x02),
        vrf_root: Hash256::repeat_byte(0xf0),
        expiry_epoch: Epoch::new(8),
    };
    state
        .as_pq_mut()
        .unwrap()
        .validator_preregistrations
        .push(binding)
        .unwrap();
    *state.slot_mut() = Slot::new(1);
    let parent_hash = ExecutionBlockHash::from_root(Hash256::repeat_byte(0x6f));
    let parent_bid = state.latest_execution_payload_bid_gloas_mut().unwrap();
    parent_bid.block_hash = parent_hash;
    parent_bid.execution_requests_root = requests.tree_hash_root();
    let mut child = BeaconBlockPq::<E, FullPayload<E>>::empty(&spec);
    child.body.parent_execution_requests = requests.clone();

    let block = BeaconBlock::Pq(child.clone());
    assert_eq!(
        process_parent_execution_payload(&mut state, block.to_ref(), &spec),
        Err(BlockProcessingError::NonEmptyParentExecutionRequests),
    );

    child
        .body
        .signed_execution_payload_bid
        .message
        .parent_block_hash = parent_hash;
    let block = BeaconBlock::Pq(child);
    process_parent_execution_payload(&mut state, block.to_ref(), &spec).unwrap();
    assert!(state.pending_deposits().unwrap().is_empty());
    let binding = state
        .as_pq_mut()
        .unwrap()
        .validator_preregistrations
        .get_mut(0)
        .unwrap();
    binding.withdrawal_credentials = Hash256::repeat_byte(0x01);
    binding.vrf_root = Hash256::repeat_byte(0xf1);
    apply_parent_execution_payload_pq(&mut state, &requests, &spec).unwrap();
    assert!(state.pending_deposits().unwrap().is_empty());
    state
        .as_pq_mut()
        .unwrap()
        .validator_preregistrations
        .get_mut(0)
        .unwrap()
        .vrf_root = Hash256::repeat_byte(0xf0);
    apply_parent_execution_payload_pq(&mut state, &requests, &spec).unwrap();
    assert!(state.as_pq().unwrap().validator_preregistrations.is_empty());
    assert_eq!(
        state.pending_deposits().unwrap().get(0).unwrap().slot,
        Slot::new(1)
    );
    process_epoch_single_pass(
        &mut state,
        &spec,
        SinglePassConfig {
            pending_deposits: true,
            ..SinglePassConfig::disable_all()
        },
    )
    .unwrap();
    assert_eq!(state.pending_deposits().unwrap().len(), 1);
    assert_eq!(state.get_validator_index(&key).unwrap(), None);
}

/// Nonempty preregistration and voluntary-exit request lists are applied as the spec defines.
/// A stored record takes its deadline from the current epoch plus the preset.
#[test]
fn pq_parent_payload_applies_preregistration_and_voluntary_exit_requests() {
    let (mut state, mut spec) = genesis(8);
    spec.shard_committee_period = 0;
    *state.slot_mut() = Slot::new(1);
    let new_key = XmssPublicKey::from([0xc1; 32]);
    let builder_key = XmssPublicKey::from([0xc2; 32]);
    let registered_key = state.validators().get(2).unwrap().pubkey;
    let exiting_key = state.validators().get(5).unwrap().pubkey;
    let request = |pubkey| ValidatorPreregistrationRequest {
        pubkey,
        withdrawal_credentials: Hash256::repeat_byte(0x01),
        vrf_root: Hash256::repeat_byte(0xf0),
    };
    let requests = ExecutionRequestsPq::<E> {
        validator_preregistrations: ssz_types::ProgressiveVariableList::new(vec![
            request(new_key),
            // Duplicate of the record just stored, and a key already in the registry.
            request(new_key),
            request(registered_key),
        ])
        .unwrap(),
        builder_preregistrations: ssz_types::ProgressiveVariableList::new(vec![
            BuilderPreregistrationRequest {
                pubkey: builder_key,
                withdrawal_credentials: Hash256::repeat_byte(0x03),
            },
            BuilderPreregistrationRequest {
                pubkey: builder_key,
                withdrawal_credentials: Hash256::repeat_byte(0x04),
            },
        ])
        .unwrap(),
        voluntary_exits: ssz_types::ProgressiveVariableList::new(vec![
            VoluntaryExitRequest {
                pubkey: exiting_key,
            },
            VoluntaryExitRequest { pubkey: new_key },
        ])
        .unwrap(),
        ..Default::default()
    };
    apply_parent_execution_payload_pq(&mut state, &requests, &spec).unwrap();

    let expiry_epoch = state.current_epoch() + spec.preregistration_expiry_epochs;
    assert_eq!(expiry_epoch, Epoch::new(8));
    let pq_state = state.as_pq().unwrap();
    assert_eq!(pq_state.validator_preregistrations.len(), 1);
    assert_eq!(
        *pq_state.validator_preregistrations.get(0).unwrap(),
        ValidatorPreregistration {
            pubkey: new_key,
            withdrawal_credentials: Hash256::repeat_byte(0x01),
            vrf_root: Hash256::repeat_byte(0xf0),
            expiry_epoch,
        }
    );
    assert_eq!(pq_state.builder_preregistrations.len(), 1);
    assert_eq!(
        *pq_state.builder_preregistrations.get(0).unwrap(),
        BuilderPreregistration {
            pubkey: builder_key,
            withdrawal_credentials: Hash256::repeat_byte(0x03),
            expiry_epoch,
        }
    );
    assert_ne!(
        state.validators().get(5).unwrap().exit_epoch,
        spec.far_future_epoch
    );
    assert_eq!(
        state.validators().get(2).unwrap().exit_epoch,
        spec.far_future_epoch
    );
}

#[test]
fn pq_builder_deposits_reuse_swept_index_and_exit_legacy_creations() {
    let (mut state, spec) = genesis(8);
    let key = [0xd2; 32].into();
    let mut credentials = Hash256::ZERO;
    credentials.0[0] = spec.builder_withdrawal_prefix_byte;
    let empty_builder = state
        .add_builder_to_registry(
            key,
            consts::gloas::PAYLOAD_BUILDER_VERSION,
            credentials,
            0,
            Slot::new(0),
            &spec,
        )
        .unwrap();
    state
        .builders_mut()
        .unwrap()
        .get_mut(empty_builder as usize)
        .unwrap()
        .withdrawable_epoch = Epoch::new(0);
    let legacy_pubkey = PublicKeyBytes::deserialize(&[0x88; 48]).unwrap();
    let request = BuilderDepositRequest {
        pubkey: legacy_pubkey,
        withdrawal_credentials: credentials,
        amount: spec.min_activation_balance,
        signature: SignatureBytes::empty(),
    };
    process_builder_deposit_requests(&mut state, &[request], &spec).unwrap();
    assert_eq!(state.builders().unwrap().len(), 1);
    let builder = state.get_builder(empty_builder).unwrap();
    assert_eq!(builder.pubkey, compute_deposit_pubkey(&legacy_pubkey));
    assert_eq!(
        builder.withdrawable_epoch,
        spec.min_builder_withdrawability_delay
    );
}

#[test]
fn pq_legacy_builder_deposit_does_not_top_up_builder_with_other_address() {
    // Invariant: a legacy deposit tops up only a builder with its execution address.
    //
    //     regular: XMSS key derived from the BLS key, address 0x77 * 20 -> creates the builder
    //     other  : the BLS key itself, address 0x66 * 20                 -> discarded
    //     same   : the BLS key itself, address 0x77 * 20                 -> tops up
    let (mut state, spec) = genesis(8);
    let legacy_pubkey = PublicKeyBytes::deserialize(&[0x88; 48]).unwrap();
    let legacy_key = compute_deposit_pubkey(&legacy_pubkey);
    let prefix = spec.builder_withdrawal_prefix_byte;
    let regular = BuilderDepositRequest {
        pubkey: encode_deposit_pubkey(legacy_key).unwrap(),
        withdrawal_credentials: address_credentials(prefix, 0x77),
        amount: spec.min_deposit_amount,
        signature: SignatureBytes::empty(),
    };
    let other = BuilderDepositRequest {
        pubkey: legacy_pubkey,
        withdrawal_credentials: address_credentials(prefix, 0x66),
        amount: spec.min_activation_balance,
        signature: SignatureBytes::empty(),
    };
    let same = BuilderDepositRequest {
        withdrawal_credentials: regular.withdrawal_credentials,
        ..other.clone()
    };

    // The regular deposit creates the builder, and the legacy one with address 0x66 is dropped.
    process_builder_deposit_requests(&mut state, &[regular.clone(), other], &spec).unwrap();
    assert_eq!(state.builders().unwrap().len(), 1);
    let builder = state.get_builder(0).unwrap();
    assert_eq!(builder.pubkey, legacy_key);
    assert_eq!(builder.execution_address, Address::repeat_byte(0x77));
    assert_eq!(builder.balance, regular.amount);

    // A legacy deposit naming the builder's address still tops it up.
    process_builder_deposit_requests(&mut state, std::slice::from_ref(&same), &spec).unwrap();
    assert_eq!(state.builders().unwrap().len(), 1);
    assert_eq!(
        state.get_builder(0).unwrap().balance,
        regular.amount + same.amount
    );
}

#[test]
fn pq_caps_committees_and_rotates_aggregation_window() {
    let (mut state, spec) = genesis(8);
    let state_pq = state.as_pq().unwrap();
    let width = E::slots_per_epoch() as usize;
    let genesis_window = state_pq.aggregation_committee_window.clone();
    assert!(
        genesis_window
            .iter()
            .take(width)
            .all(|committees| committees.is_empty())
    );
    assert!(
        genesis_window
            .iter()
            .skip(width)
            .all(|committees| !committees.is_empty())
    );

    for _ in 0..width {
        per_slot_processing::per_slot_processing(
            &mut state,
            None,
            crate::GloasVerificationContext::FullVerification,
            &spec,
        )
        .unwrap();
    }
    let state_pq = state.as_pq().unwrap();
    for (actual, expected) in state_pq
        .aggregation_committee_window
        .iter()
        .zip(genesis_window.iter().skip(width))
    {
        assert_eq!(actual, expected);
    }

    let (mut state, mut spec) = genesis(192);
    spec.target_committee_size = 1;
    state.drop_committee_cache(RelativeEpoch::Current).unwrap();
    state
        .build_committee_cache(RelativeEpoch::Current, &spec)
        .unwrap();
    let committees = state.get_beacon_committees_at_slot(Slot::new(0)).unwrap();
    assert_eq!(committees.len(), E::max_committees_per_slot_pq());
    let cache = state.committee_cache(RelativeEpoch::Current).unwrap();
    let aggregate = state
        .compute_aggregation_committees(Slot::new(0), cache, &spec)
        .unwrap();
    for (committee, aggregators) in committees.iter().zip(aggregate.iter()) {
        assert_eq!(aggregators.len(), 4);
        assert_eq!(
            aggregators
                .iter()
                .copied()
                .collect::<std::collections::HashSet<_>>()
                .len(),
            aggregators.len()
        );
        assert!(
            aggregators
                .iter()
                .all(|index| committee.committee.contains(&(*index as usize)))
        );
    }
}

#[test]
fn pq_head_flag_uses_attested_ancestor_across_skipped_slots() {
    use crate::common::{get_attestation_participation_flag_indices, get_latest_block_slot};
    use types::consts::altair::TIMELY_HEAD_FLAG_INDEX;

    let (mut state, spec) = genesis(8);
    *state.slot_mut() = Slot::new(7);
    let attested_root = Hash256::repeat_byte(0xa4);
    for slot in (3..=5).map(Slot::new) {
        state.set_block_root(slot, attested_root).unwrap();
    }
    let parent_slot = Slot::new(6);
    let vote_slot = Slot::new(5);
    state
        .execution_payload_availability_mut()
        .unwrap()
        .set(6, false)
        .unwrap();
    assert_eq!(
        get_latest_block_slot(&state, vote_slot, parent_slot).unwrap(),
        Slot::new(3)
    );
    let data = AttestationData {
        slot: vote_slot,
        index: 1,
        beacon_block_root: attested_root,
        source: state.current_justified_checkpoint(),
        target: Checkpoint {
            epoch: state.current_epoch(),
            root: *state
                .get_block_root_at_epoch(state.current_epoch())
                .unwrap(),
        },
    };
    let flags =
        get_attestation_participation_flag_indices(&state, &data, Some(parent_slot), 2, &spec)
            .unwrap();
    assert!(flags.contains(&TIMELY_HEAD_FLAG_INDEX));
}

#[test]
fn vrf_secret_commitment_vectors_and_slot_binding() {
    // Independent PyCryptodome Keccak-256 vectors for spec b5d422b2.
    let secret = compute_vrf_secret(&[42; 32], 7);
    assert_eq!(
        secret,
        "0xcef6f41253dbe815bd5ddac6d1dc658f03f8e18757e784ffaf43019d3cb40f43"
            .parse::<Hash256>()
            .unwrap()
    );
    let leaf = compute_vrf_leaf(&secret.0, 7);
    assert_eq!(
        leaf,
        "0x17d6a0b463d01c3994bdca6123d71dd681a100da7cf604cbfd3dbb17ef06e13d"
            .parse::<Hash256>()
            .unwrap()
    );
    assert_ne!(leaf, compute_vrf_leaf(&secret.0, 6));
    let branch = vec![Hash256::repeat_byte(0x55); VRF_TREE_DEPTH];
    let root = branch
        .iter()
        .enumerate()
        .fold(leaf, |value, (height, sibling)| {
            if (7 >> height) & 1 == 1 {
                hash_vrf_node(*sibling, value)
            } else {
                hash_vrf_node(value, *sibling)
            }
        });
    let mut proof = VrfProof::new([vec![secret], branch].concat()).unwrap();
    assert!(is_valid_vrf_proof(&proof, Slot::new(7), root));
    assert!(!is_valid_vrf_proof(&proof, Slot::new(6), root));
    // A neighboring branch commitment cannot be used as the revealed secret.
    proof[0] = proof[1];
    assert!(!is_valid_vrf_proof(&proof, Slot::new(7), root));
}

#[test]
fn pq_rotating_geometry_genesis_window_and_epoch_boundaries() {
    let (mut state, mut spec) = genesis(128);
    spec.x_committee_counts = vec![4, 2, 1];
    // Stage zero agrees with ordinary minimal geometry, so existing genesis is valid.
    crate::genesis::validate_pq_rotation_genesis(&state, &spec).unwrap();
    let mut wrong_spec = spec.clone();
    wrong_spec.x_committee_counts = vec![2, 1];
    assert!(crate::genesis::validate_pq_rotation_genesis(&state, &wrong_spec).is_err());

    for (epoch, expected, previous, lookahead) in [
        (7, 4, 4, 2),
        (8, 2, 4, 2),
        (15, 2, 2, 1),
        (16, 1, 2, 1),
        (23, 1, 1, 4),
        (24, 4, 1, 4),
    ] {
        crate::state_advance::complete_state_advance(
            &mut state,
            None,
            Epoch::new(epoch).start_slot(E::slots_per_epoch()),
            None,
            &spec,
        )
        .unwrap();
        state.build_all_committee_caches(&spec).unwrap();
        let current_slot = state.slot();
        let committees = state.get_beacon_committees_at_slot(current_slot).unwrap();
        assert_eq!(committees.len(), expected);
        assert!(
            committees
                .iter()
                .all(|c| c.committee.len() == 128 / (8 * expected))
        );
        let old = state
            .get_beacon_committees_at_slot(current_slot - E::slots_per_epoch())
            .unwrap();
        assert_eq!(old.len(), previous);
        // Old and current geometry can appear together in one block's statement list.
        let mut mixed_statements = Vec::new();
        for (slot, count) in [(current_slot - 1, previous), (current_slot, expected)] {
            let committees = state.get_beacon_committees_at_slot(slot).unwrap();
            let mut committee_bits = CommitteeBitsPq::<E>::default();
            for index in 0..count {
                committee_bits.set(index, true).unwrap();
            }
            let bit_count = committees.iter().map(|c| c.committee.len()).sum();
            let mut aggregation_bits = ssz::ProgressiveBitList::with_capacity(bit_count);
            for index in 0..bit_count {
                aggregation_bits.set(index, true).unwrap();
            }
            let attestation = AttestationPq::<E> {
                aggregation_bits,
                committee_bits,
                data: AttestationData {
                    slot,
                    index: 0,
                    beacon_block_root: Hash256::ZERO,
                    source: Checkpoint::default(),
                    target: Checkpoint {
                        epoch: slot.epoch(E::slots_per_epoch()),
                        root: Hash256::ZERO,
                    },
                },
            };
            let statements = attestation_statements(&state, &attestation, &spec).unwrap();
            assert_eq!(statements.len(), count);
            assert_eq!(
                statements.iter().map(|s| s.pubkeys.len()).sum::<usize>(),
                16
            );
            mixed_statements.extend(statements);
        }
        assert_eq!(mixed_statements.len(), previous + expected);
        for index in 0..128 {
            let duty = state
                .get_attestation_duties(index, RelativeEpoch::Current)
                .unwrap()
                .unwrap();
            assert_eq!(duty.committees_at_slot, expected as u64);
            let subnet = SubnetId::compute_subnet::<E>(
                duty.slot,
                duty.index,
                duty.committees_at_slot,
                &spec,
            )
            .unwrap();
            let expected_subnet = ((duty.slot.as_u64() % E::slots_per_epoch()) * expected as u64
                + duty.index)
                % spec.attestation_subnet_count_pq;
            assert_eq!(subnet, SubnetId::new(expected_subnet));
        }
        // Epoch-wide assignment is a permutation: no extra validator duties.
        let mut indices = Vec::new();
        for slot in Epoch::new(epoch).slot_iter(E::slots_per_epoch()) {
            for committee in state.get_beacon_committees_at_slot(slot).unwrap() {
                indices.extend_from_slice(committee.committee);
            }
        }
        indices.sort_unstable();
        assert_eq!(indices, (0..128).collect::<Vec<_>>());
        let window = &state.as_pq().unwrap().aggregation_committee_window;
        let width = E::slots_per_epoch() as usize;
        assert!(window.iter().take(width).all(|c| c.len() == previous));
        assert!(
            window
                .iter()
                .skip(width)
                .take(width)
                .all(|c| c.len() == expected)
        );
        assert!(window.iter().skip(width * 2).all(|c| c.len() == lookahead));
    }
}

#[test]
fn pq_rotating_geometry_builds_nondefault_genesis_and_rejects_bad_setup() {
    let (original, mut spec) = genesis(128);
    spec.x_committee_counts = vec![2, 1];
    let balance = spec.max_effective_balance;
    let validators = || {
        original
            .validators()
            .iter()
            .map(|validator| PqGenesisValidator {
                pubkey: validator.pubkey,
                vrf_root: validator.vrf_root,
                withdrawal_credentials: validator.withdrawal_credentials,
                balance,
            })
            .collect::<Vec<_>>()
    };
    let state =
        initialize_pq_genesis::<E>(Hash256::repeat_byte(0x42), 1234, validators(), None, &spec)
            .unwrap();
    crate::genesis::validate_pq_rotation_genesis(&state, &spec).unwrap();
    assert!(
        state
            .as_pq()
            .unwrap()
            .aggregation_committee_window
            .iter()
            .skip(E::slots_per_epoch() as usize)
            .all(|committees| committees.len() == 2)
    );
    spec.x_committee_counts = vec![8];
    assert!(
        initialize_pq_genesis::<E>(Hash256::repeat_byte(0x42), 1234, validators(), None, &spec)
            .is_err()
    );
}

fn validator_binding(key: XmssPublicKey, expiry_epoch: u64) -> ValidatorPreregistration {
    ValidatorPreregistration {
        pubkey: key,
        withdrawal_credentials: Hash256::repeat_byte(0x01),
        vrf_root: Hash256::repeat_byte(0xf0),
        expiry_epoch: Epoch::new(expiry_epoch),
    }
}

fn builder_binding(
    key: XmssPublicKey,
    withdrawal_credentials: Hash256,
    expiry_epoch: u64,
) -> BuilderPreregistration {
    BuilderPreregistration {
        pubkey: key,
        withdrawal_credentials,
        expiry_epoch: Epoch::new(expiry_epoch),
    }
}

fn set_latest_payload_slot(state: &mut BeaconState<E>, slot: Slot) {
    state.latest_execution_payload_bid_gloas_mut().unwrap().slot = slot;
}

fn preregistration_counts(state: &BeaconState<E>) -> (usize, usize) {
    let state = state.as_pq().unwrap();
    (
        state.validator_preregistrations.len(),
        state.builder_preregistrations.len(),
    )
}

/// The deadline is an epoch compared with the epoch of the latest committed payload bid. A record
/// survives every slot of the epoch before `expiry_epoch` and is removed at equality. A slot
/// number equal to the stored value must not expire it, which a `Slot` reading of the same
/// eight SSZ bytes would do.
#[test]
fn pq_preregistration_expiry_is_an_epoch_and_removes_at_equality() {
    let (mut state, _) = genesis(8);
    let slots_per_epoch = E::slots_per_epoch();
    let expiry_epoch = 3;
    let mut credentials = Hash256::ZERO;
    credentials.0[0] = 0x03;
    let pq_state = state.as_pq_mut().unwrap();
    pq_state
        .validator_preregistrations
        .push(validator_binding([0xa1; 32].into(), expiry_epoch))
        .unwrap();
    pq_state
        .validator_preregistrations
        .push(validator_binding([0xa2; 32].into(), expiry_epoch + 1))
        .unwrap();
    pq_state
        .builder_preregistrations
        .push(builder_binding(
            [0xb1; 32].into(),
            credentials,
            expiry_epoch,
        ))
        .unwrap();
    pq_state
        .builder_preregistrations
        .push(builder_binding(
            [0xb2; 32].into(),
            credentials,
            expiry_epoch + 1,
        ))
        .unwrap();

    // A payload slot numerically at and beyond the stored value, still in an earlier epoch.
    for slot in [
        expiry_epoch,
        expiry_epoch + 1,
        expiry_epoch * slots_per_epoch - 1,
    ] {
        set_latest_payload_slot(&mut state, Slot::new(slot));
        expire_preregistrations(&mut state).unwrap();
        assert_eq!(preregistration_counts(&state), (2, 2), "slot {slot}");
    }

    // First slot of the expiry epoch: equality removes the record.
    set_latest_payload_slot(&mut state, Slot::new(expiry_epoch * slots_per_epoch));
    expire_preregistrations(&mut state).unwrap();
    assert_eq!(preregistration_counts(&state), (1, 1));
    let pq_state = state.as_pq().unwrap();
    assert_eq!(
        pq_state.validator_preregistrations.get(0).unwrap().pubkey,
        XmssPublicKey::from([0xa2; 32])
    );
    assert_eq!(
        pq_state.builder_preregistrations.get(0).unwrap().pubkey,
        XmssPublicKey::from([0xb2; 32])
    );

    // A payload several epochs later removes everything that is due.
    set_latest_payload_slot(&mut state, Slot::new((expiry_epoch + 5) * slots_per_epoch));
    expire_preregistrations(&mut state).unwrap();
    assert_eq!(preregistration_counts(&state), (0, 0));
}

/// Empty epochs do not expire a record: the sweep follows the latest payload, not the clock. A
/// parent payload committed before the deadline and applied by a child several epochs later still
/// finds and consumes its record, for validators and builders alike.
#[test]
fn pq_preregistration_survives_skipped_epochs_until_delayed_parent_payload_applies() {
    let (mut state, spec) = genesis(8);
    let slots_per_epoch = E::slots_per_epoch();
    let expiry_epoch = 2;
    let validator_key = XmssPublicKey::from([0xa3; 32]);
    let builder_key = XmssPublicKey::from([0xb3; 32]);
    let other_key = XmssPublicKey::from([0xa4; 32]);
    let mut builder_credentials = Hash256::ZERO;
    builder_credentials.0[0] = spec.builder_withdrawal_prefix_byte;

    let pq_state = state.as_pq_mut().unwrap();
    pq_state
        .validator_preregistrations
        .push(validator_binding(validator_key, expiry_epoch))
        .unwrap();
    pq_state
        .validator_preregistrations
        .push(validator_binding(other_key, expiry_epoch))
        .unwrap();
    pq_state
        .builder_preregistrations
        .push(builder_binding(
            builder_key,
            builder_credentials,
            expiry_epoch,
        ))
        .unwrap();

    // The last payload was committed in the final slot before the deadline. No payload follows
    // while the state crosses the deadline and three further epoch boundaries.
    let parent_slot = Slot::new(expiry_epoch * slots_per_epoch - 1);
    set_latest_payload_slot(&mut state, parent_slot);
    state.latest_block_header_mut().slot = parent_slot;
    for epoch in expiry_epoch..expiry_epoch + 4 {
        *state.slot_mut() = Slot::new((epoch + 1) * slots_per_epoch - 1);
        expire_preregistrations(&mut state).unwrap();
        assert_eq!(preregistration_counts(&state), (2, 1), "epoch {epoch}");
    }
    let child_slot = Slot::new((expiry_epoch + 4) * slots_per_epoch + 1);
    *state.slot_mut() = child_slot;
    assert!(state.current_epoch() > Epoch::new(expiry_epoch));

    // A deposit that contradicts the surviving record is still dropped.
    let mut wrong = deposit(
        encode_deposit_pubkey(validator_key).unwrap(),
        spec.min_activation_balance,
    );
    wrong.withdrawal_credentials = Hash256::repeat_byte(0x02);
    process_deposit_requests(&mut state, &[wrong], &spec).unwrap();
    assert!(state.pending_deposits().unwrap().is_empty());
    assert_eq!(preregistration_counts(&state), (2, 1));

    // The delayed parent payload's matching requests consume their records.
    let requests = ExecutionRequestsPq::<E> {
        deposits: ssz_types::ProgressiveVariableList::new(vec![deposit(
            encode_deposit_pubkey(validator_key).unwrap(),
            spec.min_activation_balance,
        )])
        .unwrap(),
        builder_deposits: ssz_types::ProgressiveVariableList::new(vec![BuilderDepositRequest {
            pubkey: encode_deposit_pubkey(builder_key).unwrap(),
            withdrawal_credentials: builder_credentials,
            amount: spec.min_activation_balance,
            signature: SignatureBytes::empty(),
        }])
        .unwrap(),
        ..Default::default()
    };
    apply_parent_execution_payload_pq(&mut state, &requests, &spec).unwrap();
    assert_eq!(preregistration_counts(&state), (1, 0));
    let queued = state.pending_deposits().unwrap();
    assert_eq!(queued.len(), 1);
    assert_eq!(queued.get(0).unwrap().slot, child_slot);
    assert!(
        state
            .builders()
            .unwrap()
            .iter()
            .any(|builder| builder.pubkey == builder_key)
    );
    assert_eq!(
        state
            .as_pq()
            .unwrap()
            .validator_preregistrations
            .get(0)
            .unwrap()
            .pubkey,
        other_key
    );

    // The child's own bid moves the latest payload past the deadline. The next sweep removes
    // the unconsumed record.
    set_latest_payload_slot(&mut state, child_slot);
    expire_preregistrations(&mut state).unwrap();
    assert_eq!(preregistration_counts(&state), (0, 0));
}

#[test]
fn pq_preregistration_expiry_presets_match_the_pinned_spec() {
    assert_eq!(
        MainnetEthSpec::default_spec().preregistration_expiry_epochs,
        Epoch::new(8_192)
    );
    assert_eq!(
        MinimalEthSpec::default_spec().preregistration_expiry_epochs,
        Epoch::new(8)
    );
}
