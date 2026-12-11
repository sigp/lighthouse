use beacon_chain::ChainConfig;
use beacon_chain::custody_context::NodeCustodyType;
use beacon_chain::test_utils::{
    AttestationStrategy, BlockStrategy, LightClientStrategy, SyncCommitteeStrategy, test_spec,
};
use bls::{AggregateSignature, Signature, SignatureBytes};
use eth2::types::{
    BlockId, BlockSignatureBytes, BuilderConfig, PublishBlockRequest, RandaoRevealQuery, StateId,
};
use http_api::test_utils::InteractiveTester;
use reqwest::StatusCode;
use std::sync::Arc;
use tree_hash::TreeHash;
use types::{
    AttesterSlashing, BeaconBlock, BeaconBlockHeader, Domain, Epoch, EthSpec,
    ExecutionPayloadEnvelope, ForkName, Hash256, PayloadAttestationMessage, ProposerSlashing,
    SignedBeaconBlockHeader, SignedExecutionPayloadEnvelope, SignedExecutionPayloadEnvelopePq,
    SignedRoot, SignedVoluntaryExit, SingleAttestation, SingleAttestationPq, Slot, Spec, Uint256,
    VoluntaryExit, XmssSlotLeaf,
};

type E = Spec;

/// The endpoints that a validator client uses at Pq, end to end with the XMSS keys and the VRF
/// trees of the harness: a block is produced with the VRF proof of its proposer as RANDAO
/// reveal, signed and published, then its envelope, the single attestations of the slot and the
/// votes of its payload timeliness committee. The endpoints of what Pq removes are refused, and
/// the pool endpoints take and return the slashings with XMSS signatures.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn pq_validator_endpoints() {
    let validator_count = 16;
    // The attesting set is a core that is smaller than the validator set, and no orbit: the
    // other validators propose and do not attest.
    let attesting_validator_count = 12;
    let mut spec = ForkName::Pq.make_genesis_spec(E::default_spec());
    spec.core_size = attesting_validator_count as u64;
    spec.orbit_size = 0;
    let tester = InteractiveTester::<E>::new(Some(spec.clone()), validator_count).await;
    let client = &tester.client;
    let harness = &tester.harness;
    harness
        .mock_execution_layer
        .as_ref()
        .unwrap()
        .server
        .all_payloads_valid();
    let genesis_validators_root = harness.chain.genesis_validators_root;
    let all_validators = (0..validator_count as u64).collect::<Vec<_>>();

    let slot_count = 3;
    // What block production says the head block is worth to its proposer.
    let mut head_consensus_block_value = Uint256::ZERO;
    for _ in 0..slot_count {
        harness.advance_slot();
        let slot = harness.chain.slot().unwrap();
        let epoch = slot.epoch(E::slots_per_epoch());
        let fork = spec.fork_at_epoch(epoch);

        // The proposer of the slot.
        let proposer_index = client
            .get_validator_duties_proposer(epoch)
            .await
            .unwrap()
            .data
            .into_iter()
            .find(|duty| duty.slot == slot)
            .unwrap()
            .validator_index as usize;

        // A block cannot be produced with a BLS signature as RANDAO reveal.
        let error = client
            .post_validator_blocks_v4::<E>(
                slot,
                &SignatureBytes::empty(),
                None,
                false,
                &BuilderConfig::empty(),
                None,
                ForkName::Pq,
            )
            .await
            .unwrap_err();
        assert_eq!(error.status(), Some(StatusCode::BAD_REQUEST));

        // It is produced with the VRF proof of the proposer for the slot.
        let vrf_proof = harness.pq_keys(proposer_index).vrf.proof(slot).unwrap();
        let randao_reveal = RandaoRevealQuery::from(&vrf_proof);
        assert_eq!(
            randao_reveal.to_string().parse::<RandaoRevealQuery>(),
            Ok(randao_reveal.clone())
        );
        let (response, metadata) = client
            .post_validator_blocks_v4::<E>(
                slot,
                randao_reveal,
                None,
                false,
                &BuilderConfig::empty(),
                None,
                ForkName::Pq,
            )
            .await
            .unwrap();
        assert_eq!(metadata.consensus_version, ForkName::Pq);
        head_consensus_block_value = metadata.consensus_block_value;
        let block = response.into_block();
        assert!(matches!(block, BeaconBlock::Pq(_)));
        assert_eq!(block.slot(), slot);
        assert_eq!(block.proposer_index(), proposer_index as u64);
        assert_eq!(block.body().randao_reveal_pq().unwrap(), &vrf_proof);
        let block_root = block.tree_hash_root();

        // The envelope of the payload that the node built for the block.
        let envelope = client
            .get_validator_execution_payload_envelopes::<E>(slot, block_root)
            .await
            .unwrap()
            .data;
        let ExecutionPayloadEnvelope::Pq(envelope) = envelope else {
            panic!("the envelope of a Pq block is a Pq envelope");
        };

        // The block is published with the XMSS signature of its proposer.
        let head_state = harness.chain.head_beacon_state_cloned();
        let signed_block = Arc::new(harness.sign_beacon_block(block, &head_state));
        assert!(signed_block.signature_pq().is_ok());
        client
            .post_beacon_blocks_v2(
                &PublishBlockRequest::try_from(signed_block.clone()).unwrap(),
                None,
            )
            .await
            .unwrap();
        assert_eq!(harness.chain.head_beacon_block(), signed_block);

        // The headers endpoint serves the XMSS signature of the block.
        let header = client
            .get_beacon_headers_block_id(BlockId::Root(block_root))
            .await
            .unwrap()
            .unwrap()
            .data;
        assert_eq!(header.root, block_root);
        assert_eq!(
            header.header.signature,
            BlockSignatureBytes::Xmss(Box::new(signed_block.signature_pq().unwrap().clone()))
        );

        // The envelope is published with the XMSS signature of the proposer, which built the
        // payload itself.
        let builder_domain =
            spec.get_domain(epoch, Domain::BeaconBuilder, &fork, genesis_validators_root);
        let signed_envelope =
            SignedExecutionPayloadEnvelope::<E>::Pq(SignedExecutionPayloadEnvelopePq {
                signature: harness.sign_xmss_at_slot(
                    proposer_index,
                    envelope.signing_root(builder_domain),
                    slot,
                    XmssSlotLeaf::PayloadEnvelope,
                ),
                message: envelope,
            });
        client
            .post_beacon_execution_payload_envelopes(&signed_envelope, ForkName::Pq, None)
            .await
            .unwrap();

        // The attesters of the slot. Each validator of the attesting set has one duty in the
        // epoch, and a validator of the reserve has none.
        let attester_duties = client
            .post_validator_duties_attester(epoch, &all_validators)
            .await
            .unwrap()
            .data;
        let attesting_validators = head_state
            .get_active_validator_indices_unchecked(epoch)
            .unwrap()
            .into_iter()
            .map(|validator_index| validator_index as u64)
            .collect::<Vec<_>>();
        assert_eq!(attesting_validators.len(), attesting_validator_count);
        let mut validators_with_duties = attester_duties
            .iter()
            .map(|duty| duty.validator_index)
            .collect::<Vec<_>>();
        validators_with_duties.sort_unstable();
        assert_eq!(validators_with_duties, attesting_validators);
        let attester_domain = spec.get_domain(
            epoch,
            Domain::BeaconAttester,
            &fork,
            genesis_validators_root,
        );
        let mut attestations = vec![];
        for duty in attester_duties.iter().filter(|duty| duty.slot == slot) {
            let data = client
                .get_validator_attestation_data(slot, duty.committee_index)
                .await
                .unwrap()
                .data;
            assert_eq!(data.beacon_block_root, block_root);
            attestations.push(SingleAttestationPq {
                committee_index: duty.committee_index,
                attester_index: duty.validator_index,
                signature: harness.sign_xmss_attestation(
                    duty.validator_index as usize,
                    data.signing_root(attester_domain),
                    data.target.epoch,
                ),
                data,
            });
        }
        assert!(!attestations.is_empty());

        // An attestation of the slot with a BLS signature is refused.
        let bls_attestation = SingleAttestation {
            committee_index: attestations[0].committee_index,
            attester_index: attestations[0].attester_index,
            data: attestations[0].data.clone(),
            signature: AggregateSignature::infinity(),
        };
        let error = client
            .post_beacon_pool_attestations_v2::<E>(vec![bls_attestation], ForkName::Pq)
            .await
            .unwrap_err();
        assert_eq!(error.status(), Some(StatusCode::BAD_REQUEST));

        client
            .post_beacon_pool_attestations_pq(&attestations, ForkName::Pq)
            .await
            .unwrap();
        // The same attestations again are already known, which is no error.
        client
            .post_beacon_pool_attestations_pq(&attestations, ForkName::Pq)
            .await
            .unwrap();

        // The votes of the payload timeliness committee of the slot.
        let ptc_duties = client
            .post_validator_duties_ptc(epoch, &all_validators)
            .await
            .unwrap()
            .data;
        let payload_attestation_data = client
            .get_validator_payload_attestation_data(slot)
            .await
            .unwrap()
            .unwrap()
            .into_data();
        assert_eq!(payload_attestation_data.beacon_block_root, block_root);
        assert!(payload_attestation_data.payload_present);
        let payload_attestation_messages = ptc_duties
            .iter()
            .filter(|duty| duty.slot == slot)
            .map(|duty| {
                harness.make_payload_attestation_message_pq(
                    duty.validator_index as usize,
                    payload_attestation_data.clone(),
                )
            })
            .collect::<Vec<_>>();
        assert!(!payload_attestation_messages.is_empty());

        // A vote with a BLS signature is refused.
        let bls_message = PayloadAttestationMessage {
            validator_index: payload_attestation_messages[0].validator_index,
            data: payload_attestation_data.clone(),
            signature: Signature::empty(),
        };
        let error = client
            .post_beacon_pool_payload_attestations(&[bls_message], ForkName::Pq)
            .await
            .unwrap_err();
        assert_eq!(error.status(), Some(StatusCode::BAD_REQUEST));

        let (json_messages, ssz_messages) =
            payload_attestation_messages.split_at(payload_attestation_messages.len() / 2);
        client
            .post_beacon_pool_payload_attestations_pq(json_messages, ForkName::Pq)
            .await
            .unwrap();
        client
            .post_beacon_pool_payload_attestations_pq_ssz(ssz_messages, ForkName::Pq)
            .await
            .unwrap();
        assert!(
            harness
                .chain
                .canonical_head
                .fork_choice_read_lock()
                .ptc_votes_payload_timely(&block_root, &spec)
        );

        // From the second block on, a block carries the attestations of the slot before it,
        // which reached the node through the pool endpoint.
        if slot > 1 {
            let attestation_count = signed_block
                .message()
                .body()
                .attestations()
                .map(|attestation| {
                    assert_eq!(attestation.data().slot, slot - 1);
                    attestation.num_set_aggregation_bits()
                })
                .sum::<usize>();
            assert!(attestation_count > 0);
        }
    }
    assert_eq!(
        harness.chain.head_snapshot().beacon_block.slot(),
        slot_count
    );

    // What Pq removes is refused with a bad request.
    let slot = harness.chain.slot().unwrap();
    let epoch = slot.epoch(E::slots_per_epoch());
    let bad_request = Some(StatusCode::BAD_REQUEST);
    assert_eq!(
        client
            .get_validator_aggregate_attestation_v2::<E>(slot, Hash256::ZERO, 0)
            .await
            .unwrap_err()
            .status(),
        bad_request
    );
    assert_eq!(
        client
            .post_validator_duties_sync(epoch, &all_validators)
            .await
            .unwrap_err()
            .status(),
        bad_request
    );
    assert_eq!(
        client
            .post_beacon_pool_voluntary_exits(&SignedVoluntaryExit {
                message: VoluntaryExit {
                    epoch,
                    validator_index: 0,
                },
                signature: Signature::empty(),
            })
            .await
            .unwrap_err()
            .status(),
        bad_request
    );
    assert_eq!(
        client
            .post_beacon_pool_bls_to_execution_changes(&[])
            .await
            .unwrap_err()
            .status(),
        bad_request
    );
    assert_eq!(
        client
            .get_beacon_states_sync_committees(StateId::Head, None)
            .await
            .unwrap_err()
            .status(),
        bad_request
    );

    // There are no blinded blocks, and no block without the VRF proof of its proposer.
    assert_eq!(
        client
            .get_validator_blinded_blocks::<E>(slot + 1, &SignatureBytes::empty(), None)
            .await
            .unwrap_err()
            .status(),
        bad_request
    );
    assert_eq!(
        client
            .get_validator_blocks_v3::<E>(slot + 1, &SignatureBytes::empty(), None, None, None)
            .await
            .unwrap_err()
            .status(),
        bad_request
    );

    // A slashing with BLS signatures is not one of the Pq fork.
    let signed_header = SignedBeaconBlockHeader {
        message: BeaconBlockHeader::empty(),
        signature: Signature::empty(),
    };
    assert_eq!(
        client
            .post_beacon_pool_proposer_slashings(&ProposerSlashing {
                signed_header_1: signed_header.clone(),
                signed_header_2: signed_header,
            })
            .await
            .unwrap_err()
            .status(),
        bad_request
    );
    assert_eq!(
        client
            .post_beacon_pool_attester_slashings_v2(
                &harness.make_attester_slashing(vec![0, 1]),
                ForkName::Gloas
            )
            .await
            .unwrap_err()
            .status(),
        bad_request
    );

    // The proposer of the head block signs a second header for its slot. The slashing is
    // taken once, and the pool returns it.
    let head_block = harness.chain.head_beacon_block();
    let proposer_slashing =
        harness.make_proposer_slashing_pq(head_block.signed_block_header_pq().unwrap());
    let mut headers_of_another_proposer = proposer_slashing.clone();
    for signed_header in [
        &mut headers_of_another_proposer.signed_header_1,
        &mut headers_of_another_proposer.signed_header_2,
    ] {
        signed_header.message.proposer_index =
            (signed_header.message.proposer_index + 1) % validator_count as u64;
    }
    assert_eq!(
        client
            .post_beacon_pool_proposer_slashings_pq(&headers_of_another_proposer)
            .await
            .unwrap_err()
            .status(),
        bad_request
    );
    assert!(
        client
            .get_beacon_pool_proposer_slashings_pq()
            .await
            .unwrap()
            .data
            .is_empty()
    );
    for _ in 0..2 {
        client
            .post_beacon_pool_proposer_slashings_pq(&proposer_slashing)
            .await
            .unwrap();
    }
    assert_eq!(
        client
            .get_beacon_pool_proposer_slashings_pq()
            .await
            .unwrap()
            .data,
        vec![proposer_slashing]
    );

    // Two validators vote twice with a target epoch for which none of them attested above.
    // The first attestation carries a third signature.
    let attester_slashing = harness.make_attester_slashing_pq(&[0, 1, 2], &[0, 1], epoch + 1);
    let mut without_a_signature = attester_slashing.clone();
    without_a_signature.attestation_2.signature = <_>::default();
    assert_eq!(
        client
            .post_beacon_pool_attester_slashings_v2(
                &AttesterSlashing::<E>::Pq(without_a_signature),
                ForkName::Pq
            )
            .await
            .unwrap_err()
            .status(),
        bad_request
    );
    let attester_slashing = AttesterSlashing::<E>::Pq(attester_slashing);
    for _ in 0..2 {
        client
            .post_beacon_pool_attester_slashings_v2(&attester_slashing, ForkName::Pq)
            .await
            .unwrap();
    }
    let pooled_attester_slashings = client
        .get_beacon_pool_attester_slashings_v2::<E>()
        .await
        .unwrap();
    assert_eq!(pooled_attester_slashings.version(), Some(ForkName::Pq));
    assert_eq!(
        pooled_attester_slashings.into_data(),
        vec![attester_slashing]
    );

    // The head block is rewarded for the attestations that it carries, which is the value
    // that block production gave for it, in Wei.
    let block_reward = client
        .get_beacon_rewards_blocks(BlockId::Head)
        .await
        .unwrap()
        .data;
    assert_eq!(
        block_reward.proposer_index,
        head_block.message().proposer_index()
    );
    assert!(block_reward.attestations > 0);
    assert_eq!(block_reward.total, block_reward.attestations);
    assert_eq!(block_reward.sync_aggregate, 0);
    assert_eq!(
        head_consensus_block_value,
        Uint256::from(block_reward.total) * Uint256::from(1_000_000_000u64)
    );

    // The endpoints of the messages that the beacon chain does not verify at Pq say that they
    // are not implemented.
    let not_implemented = Some(StatusCode::NOT_IMPLEMENTED);
    assert_eq!(
        client
            .post_validator_proposer_preferences(&[], ForkName::Pq)
            .await
            .unwrap_err()
            .status(),
        not_implemented
    );
}

// Test that state lookups by root function correctly for states that are finalized but still
// present in the hot database, and have had their block pruned from fork choice.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn state_by_root_pruned_from_fork_choice() {
    let validator_count = 24;
    // The latest fork with block production: Pq block production is not implemented yet.
    let spec = ForkName::Heze.make_genesis_spec(E::default_spec());

    let tester = InteractiveTester::<E>::new_with_initializer_and_mutator(
        Some(spec.clone()),
        validator_count,
        Some(Box::new(move |builder| {
            builder
                .mock_execution_layer()
                .deterministic_keypairs(validator_count)
                .fresh_ephemeral_store()
                .chain_config(ChainConfig {
                    epochs_per_migration: 1024,
                    ..ChainConfig::default()
                })
        })),
        None,
        Default::default(),
        false,
        NodeCustodyType::Fullnode,
    )
    .await;

    let client = &tester.client;
    let harness = &tester.harness;

    // Create some chain depth and finalize beyond fork choice's pruning depth.
    let num_epochs = 8_u64;
    let num_initial = num_epochs * E::slots_per_epoch();
    harness.advance_slot();
    harness
        .extend_chain_with_sync(
            num_initial as usize,
            BlockStrategy::OnCanonicalHead,
            AttestationStrategy::AllValidators,
            SyncCommitteeStrategy::NoValidators,
            LightClientStrategy::Disabled,
        )
        .await;

    // Should now be finalized.
    let finalized_epoch = harness.finalized_checkpoint().epoch;
    assert_eq!(finalized_epoch, num_epochs - 2);

    // The split slot should still be at 0.
    assert_eq!(harness.chain.store.get_split_slot(), 0);

    // States that are between the split and the finalized slot should be able to be looked up by
    // state root.
    for slot in 0..finalized_epoch.start_slot(E::slots_per_epoch()).as_u64() {
        let state_root = harness
            .chain
            .state_root_at_slot(Slot::new(slot))
            .unwrap()
            .unwrap();
        let response = client
            .get_debug_beacon_states::<E>(StateId::Root(state_root))
            .await
            .unwrap()
            .unwrap();

        assert!(response.metadata().finalized.unwrap());
        assert!(!response.metadata().execution_optimistic.unwrap());

        let mut state = response.into_data();
        assert_eq!(state.update_tree_hash_cache().unwrap(), state_root);
    }
}

// Test that post-Fulu, v1 and v2 proposer duties return different dependent roots.
// Post-Fulu, the true dependent root shifts to the block root at the end of epoch N-2 (due to
// `min_seed_lookahead`), while the legacy v1 root remains at the end of epoch N-1.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn proposer_duties_v2_post_fulu_dependent_root() {
    let spec = test_spec::<E>();

    if !spec.is_fulu_scheduled() {
        return;
    }

    let validator_count = 24;
    let slots_per_epoch = E::slots_per_epoch();

    let tester = InteractiveTester::<E>::new(Some(spec.clone()), validator_count).await;
    let harness = &tester.harness;
    let client = &tester.client;
    let mock_el = harness.mock_execution_layer.as_ref().unwrap();
    mock_el.server.all_payloads_valid();

    // Build 3 full epochs of chain so we're in epoch 3.
    let num_slots = 3 * slots_per_epoch;
    harness.advance_slot();
    harness
        .extend_chain_with_sync(
            num_slots as usize,
            BlockStrategy::OnCanonicalHead,
            AttestationStrategy::AllValidators,
            SyncCommitteeStrategy::AllValidators,
            LightClientStrategy::Disabled,
        )
        .await;

    let current_epoch = harness.chain.epoch().unwrap();
    assert_eq!(current_epoch, Epoch::new(3));

    // For epoch 3 with min_seed_lookahead=1:
    //   Post-Fulu decision slot: end of epoch N-2 = end of epoch 1 = slot 15
    //   Legacy decision slot:    end of epoch N-1 = end of epoch 2 = slot 23
    let true_decision_slot = Epoch::new(1).end_slot(slots_per_epoch);
    let legacy_decision_slot = Epoch::new(2).end_slot(slots_per_epoch);
    assert_eq!(true_decision_slot, Slot::new(15));
    assert_eq!(legacy_decision_slot, Slot::new(23));

    // Fetch the block roots at these slots to compute expected dependent roots.
    let expected_v2_root = harness
        .chain
        .block_root_at_slot(true_decision_slot, beacon_chain::WhenSlotSkipped::Prev)
        .unwrap()
        .unwrap();
    let expected_v1_root = harness
        .chain
        .block_root_at_slot(legacy_decision_slot, beacon_chain::WhenSlotSkipped::Prev)
        .unwrap()
        .unwrap();

    // Sanity check: the two roots should be different since they refer to different blocks.
    assert_ne!(
        expected_v1_root, expected_v2_root,
        "legacy and true decision roots should differ post-Fulu"
    );

    // Query v1 and v2 proposer duties for the current epoch.
    let v1_result = client
        .get_validator_duties_proposer(current_epoch)
        .await
        .unwrap();
    let v2_result = client
        .get_validator_duties_proposer_v2(current_epoch)
        .await
        .unwrap();

    // The proposer assignments (data) must be identical.
    assert_eq!(v1_result.data, v2_result.data);

    // The dependent roots must differ.
    assert_ne!(
        v1_result.dependent_root, v2_result.dependent_root,
        "v1 and v2 dependent roots should differ post-Fulu"
    );

    // Verify each root matches the expected value.
    assert_eq!(
        v1_result.dependent_root, expected_v1_root,
        "v1 dependent root should be block root at end of epoch N-1"
    );
    assert_eq!(
        v2_result.dependent_root, expected_v2_root,
        "v2 dependent root should be block root at end of epoch N-2"
    );

    // Also verify the next-epoch path (epoch 4).
    let next_epoch = current_epoch + 1;
    let v1_next = client
        .get_validator_duties_proposer(next_epoch)
        .await
        .unwrap();
    let v2_next = client
        .get_validator_duties_proposer_v2(next_epoch)
        .await
        .unwrap();

    assert_eq!(v1_next.data, v2_next.data);
    assert_ne!(
        v1_next.dependent_root, v2_next.dependent_root,
        "v1 and v2 next-epoch dependent roots should differ post-Fulu"
    );

    // For epoch 4: true decision is end of epoch 2 (slot 23), legacy is end of epoch 3 (slot 31).
    let expected_v2_next_root = harness
        .chain
        .block_root_at_slot(
            Epoch::new(2).end_slot(slots_per_epoch),
            beacon_chain::WhenSlotSkipped::Prev,
        )
        .unwrap()
        .unwrap();
    let expected_v1_next_root = harness
        .chain
        .block_root_at_slot(
            Epoch::new(3).end_slot(slots_per_epoch),
            beacon_chain::WhenSlotSkipped::Prev,
        )
        .unwrap()
        .unwrap_or(harness.head_block_root());
    assert_eq!(v1_next.dependent_root, expected_v1_next_root);
    assert_eq!(v2_next.dependent_root, expected_v2_next_root);
    assert_ne!(expected_v2_next_root, harness.head_block_root());
}
