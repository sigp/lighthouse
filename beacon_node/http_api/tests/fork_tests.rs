//! Tests for API behaviour across fork boundaries.
use beacon_chain::custody_context::NodeCustodyType;
use beacon_chain::{
    StateSkipConfig,
    test_utils::{
        BeaconChainHarness, DEFAULT_ETH1_BLOCK_HASH, EphemeralHarnessType, HARNESS_GENESIS_TIME,
        RelativeSyncCommittee,
    },
};
use bls::PublicKey;
use eth2::{
    mixin::{RequestAccept, ResponseForkName},
    types::{Accept, IndexedErrorMessage, PtcDuty, StateId, SyncSubcommittee},
};
use execution_layer::test_utils::generate_genesis_header;
use fixed_bytes::FixedBytesExtended;
use genesis::{InteropGenesisBuilder, bls_withdrawal_credentials};
use http_api::test_utils::*;
use state_processing::state_advance::complete_state_advance;
use std::collections::HashSet;
use types::{
    Address, BeaconState, ChainSpec, Epoch, EthSpec, ForkName, Hash256, LightClientFinalityUpdate,
    Slot, Spec,
    test_utils::{generate_deterministic_keypair, generate_deterministic_keypairs},
};

type E = Spec;

fn altair_spec(altair_fork_epoch: Epoch) -> ChainSpec {
    let mut spec = E::default_spec();
    spec.altair_fork_epoch = Some(altair_fork_epoch);
    spec
}

fn capella_spec(capella_fork_epoch: Epoch) -> ChainSpec {
    let mut spec = E::default_spec();
    spec.altair_fork_epoch = Some(Epoch::new(0));
    spec.bellatrix_fork_epoch = Some(Epoch::new(0));
    spec.capella_fork_epoch = Some(capella_fork_epoch);
    spec
}

fn gloas_spec(gloas_fork_epoch: Epoch) -> ChainSpec {
    let mut spec = ForkName::Fulu.make_genesis_spec(E::default_spec());
    spec.gloas_fork_epoch = Some(gloas_fork_epoch);
    spec
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn sync_committee_duties_across_fork() {
    let validator_count = E::sync_committee_size();
    let fork_epoch = Epoch::new(8);
    let spec = altair_spec(fork_epoch);
    let tester = InteractiveTester::<E>::new(Some(spec.clone()), validator_count).await;
    let harness = &tester.harness;
    let client = &tester.client;

    let all_validators = harness.get_all_validators();
    let all_validators_u64 = all_validators.iter().map(|x| *x as u64).collect::<Vec<_>>();

    assert_eq!(harness.get_current_slot(), 0);

    // Prior to the fork the endpoint should return an empty vec.
    let early_duties = client
        .post_validator_duties_sync(fork_epoch - 1, &all_validators_u64)
        .await
        .unwrap()
        .data;
    assert!(early_duties.is_empty());

    // If there's a skip slot at the fork slot, the endpoint should return duties, even
    // though the head state hasn't transitioned yet.
    let fork_slot = fork_epoch.start_slot(E::slots_per_epoch());
    let genesis_state = harness.get_current_state();
    let (_, state) = harness
        .add_attested_block_at_slot(fork_slot - 1, genesis_state, &all_validators)
        .await
        .unwrap();

    harness.advance_slot();
    assert_eq!(harness.get_current_slot(), fork_slot);

    let sync_duties = client
        .post_validator_duties_sync(fork_epoch, &all_validators_u64)
        .await
        .unwrap()
        .data;
    assert_eq!(sync_duties.len(), E::sync_committee_size());

    // After applying a block at the fork slot the duties should remain unchanged.
    harness
        .add_attested_block_at_slot(fork_slot, state, &all_validators)
        .await
        .unwrap();

    assert_eq!(
        client
            .post_validator_duties_sync(fork_epoch, &all_validators_u64)
            .await
            .unwrap()
            .data,
        sync_duties
    );

    // Sync duties should also be available for the next period.
    let current_period = fork_epoch.sync_committee_period(&spec).unwrap();
    let next_period_epoch = spec.epochs_per_sync_committee_period * (current_period + 1);

    let next_period_duties = client
        .post_validator_duties_sync(next_period_epoch, &all_validators_u64)
        .await
        .unwrap()
        .data;
    assert_eq!(next_period_duties.len(), E::sync_committee_size());

    // Sync duties should *not* be available for the period after the next period.
    // We expect a 400 (bad request) response.
    let next_next_period_epoch = spec.epochs_per_sync_committee_period * (current_period + 2);
    assert_eq!(
        client
            .post_validator_duties_sync(next_next_period_epoch, &all_validators_u64)
            .await
            .unwrap_err()
            .status()
            .unwrap(),
        400
    );
}

fn ptc_duty_slots(duties: &[PtcDuty]) -> Vec<(u64, Slot)> {
    let mut slots = duties
        .iter()
        .map(|duty| (duty.validator_index, duty.slot))
        .collect::<Vec<_>>();
    slots.sort();
    slots
}

fn expected_ptc_duty_slots(
    mut state: BeaconState<E>,
    epoch: Epoch,
    validators: &[u64],
    spec: &ChainSpec,
) -> Vec<(u64, Slot)> {
    complete_state_advance(
        &mut state,
        None,
        epoch.start_slot(E::slots_per_epoch()),
        None,
        spec,
    )
    .unwrap();
    let mut slots = validators
        .iter()
        .filter_map(|&validator_index| {
            state
                .get_ptc_assignment(validator_index as usize, epoch, spec)
                .unwrap()
                .map(|slot| (validator_index, slot))
        })
        .collect::<Vec<_>>();
    slots.sort();
    slots
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ptc_duties_across_fork() {
    let validator_count = E::sync_committee_size();
    let fork_epoch = Epoch::new(2);
    let spec = gloas_spec(fork_epoch);
    let tester = InteractiveTester::<E>::new(Some(spec.clone()), validator_count).await;
    let harness = &tester.harness;
    let client = &tester.client;

    let all_validators = harness.get_all_validators();
    let all_validators_u64 = all_validators.iter().map(|x| *x as u64).collect::<Vec<_>>();

    assert_eq!(harness.get_current_slot(), 0);

    for epoch in [Epoch::new(0), fork_epoch - 1] {
        assert_eq!(
            client
                .post_validator_duties_ptc(epoch, &all_validators_u64)
                .await
                .unwrap_err()
                .status()
                .unwrap(),
            400
        );
    }

    let fork_slot = fork_epoch.start_slot(E::slots_per_epoch());
    let genesis_state = harness.get_current_state();
    let (pre_fork_block_root, pre_fork_state) = harness
        .add_attested_block_at_slot(fork_slot - 1, genesis_state, &all_validators)
        .await
        .unwrap();
    let pre_fork_block_root = Hash256::from(pre_fork_block_root);
    assert_eq!(harness.get_current_slot(), fork_slot - 1);

    let expected_duties = expected_ptc_duty_slots(
        pre_fork_state.clone(),
        fork_epoch,
        &all_validators_u64,
        &spec,
    );
    assert!(!expected_duties.is_empty());

    for epoch in [fork_epoch - 1, fork_epoch] {
        assert_eq!(
            client
                .post_validator_duties_ptc(epoch, &all_validators_u64)
                .await
                .unwrap_err()
                .status()
                .unwrap(),
            400
        );
    }

    harness.advance_slot();
    assert_eq!(harness.get_current_slot(), fork_slot);

    let fork_slot_response = client
        .post_validator_duties_ptc(fork_epoch, &all_validators_u64)
        .await
        .unwrap();
    assert_eq!(fork_slot_response.dependent_root, pre_fork_block_root);
    assert_eq!(ptc_duty_slots(&fork_slot_response.data), expected_duties);

    let next_epoch_response = client
        .post_validator_duties_ptc(fork_epoch + 1, &all_validators_u64)
        .await
        .unwrap();
    assert_eq!(next_epoch_response.dependent_root, pre_fork_block_root);
    assert_eq!(
        ptc_duty_slots(&next_epoch_response.data),
        expected_ptc_duty_slots(
            pre_fork_state.clone(),
            fork_epoch + 1,
            &all_validators_u64,
            &spec,
        )
    );

    harness
        .add_attested_block_at_slot(fork_slot, pre_fork_state, &all_validators)
        .await
        .unwrap();

    let post_fork_response = client
        .post_validator_duties_ptc(fork_epoch, &all_validators_u64)
        .await
        .unwrap();
    assert_eq!(post_fork_response.dependent_root, pre_fork_block_root);
    assert_eq!(ptc_duty_slots(&post_fork_response.data), expected_duties);
}

/// The fork epoch PTCs depend on the balances at the fork, so duties must not come from a shuffling
/// that was cached before the last pre-fork blocks.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ptc_duties_at_fork_ignore_earlier_shuffling() {
    let validator_count = E::sync_committee_size();
    let fork_epoch = Epoch::new(2);
    let mut spec = gloas_spec(fork_epoch);
    // Slashed validators lose their whole balance, so they can't be in the PTC.
    spec.min_slashing_penalty_quotient_electra = 1;
    let tester = InteractiveTester::<E>::new(Some(spec.clone()), validator_count).await;
    let harness = &tester.harness;
    let client = &tester.client;

    let all_validators = harness.get_all_validators();
    let all_validators_u64 = all_validators.iter().map(|x| *x as u64).collect::<Vec<_>>();
    let fork_slot = fork_epoch.start_slot(E::slots_per_epoch());
    let genesis_state = harness.get_current_state();

    // Attester duties cache the shuffling for the fork epoch.
    harness.set_current_slot(fork_slot - 1);
    client
        .post_validator_duties_attester(fork_epoch, &all_validators_u64)
        .await
        .unwrap();

    // The last pre-fork block changes the balances.
    harness.add_attester_slashing(vec![0, 1, 2, 3]).unwrap();
    let (pre_fork_block_root, pre_fork_state) = harness
        .add_attested_block_at_slot(fork_slot - 1, genesis_state.clone(), &all_validators)
        .await
        .unwrap();

    let expected_duties =
        expected_ptc_duty_slots(pre_fork_state, fork_epoch, &all_validators_u64, &spec);
    assert_ne!(
        expected_duties,
        expected_ptc_duty_slots(genesis_state, fork_epoch, &all_validators_u64, &spec)
    );

    harness.advance_slot();
    let response = client
        .post_validator_duties_ptc(fork_epoch, &all_validators_u64)
        .await
        .unwrap();
    assert_eq!(response.dependent_root, Hash256::from(pre_fork_block_root));
    assert_eq!(ptc_duty_slots(&response.data), expected_duties);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ptc_state_endpoint_bad_requests_across_fork() {
    let validator_count = E::sync_committee_size();
    let fork_epoch = Epoch::new(2);
    let spec = gloas_spec(fork_epoch);
    let tester = InteractiveTester::<E>::new(Some(spec.clone()), validator_count).await;
    let harness = &tester.harness;
    let client = &tester.client;

    let all_validators = harness.get_all_validators();
    let fork_slot = fork_epoch.start_slot(E::slots_per_epoch());

    // Pre-Gloas head state: rejected for its own slot and for a post-fork slot.
    let genesis_state = harness.get_current_state();
    let (_, pre_fork_state) = harness
        .add_attested_block_at_slot(fork_slot - 1, genesis_state, &all_validators)
        .await
        .unwrap();
    assert_eq!(
        client
            .get_beacon_states_ptc::<E>(StateId::Head, None)
            .await
            .unwrap_err()
            .status()
            .unwrap(),
        400
    );
    assert_eq!(
        client
            .get_beacon_states_ptc::<E>(StateId::Head, Some(fork_slot))
            .await
            .unwrap_err()
            .status()
            .unwrap(),
        400
    );

    // Head state at the first Gloas slot: its PTC window starts in the pre-Gloas epoch.
    let (_, mut state) = harness
        .add_attested_block_at_slot(fork_slot, pre_fork_state, &all_validators)
        .await
        .unwrap();
    assert!(
        client
            .get_beacon_states_ptc::<E>(StateId::Head, Some(fork_slot))
            .await
            .unwrap()
            .is_some()
    );
    // Pre-Gloas slot within the window range of a Gloas state.
    assert_eq!(
        client
            .get_beacon_states_ptc::<E>(StateId::Head, Some(fork_slot - 1))
            .await
            .unwrap_err()
            .status()
            .unwrap(),
        400
    );

    // Advance the head to epoch `fork_epoch + 2` so that the fork epoch falls below the window.
    let head_epoch = fork_epoch + 2;
    for slot in (fork_slot.as_u64() + 1..=head_epoch.start_slot(E::slots_per_epoch()).as_u64())
        .map(Slot::new)
    {
        (_, state) = harness
            .add_attested_block_at_slot(slot, state, &all_validators)
            .await
            .unwrap();
    }

    // Post-Gloas slot below the window: epoch `current_epoch - 2`.
    assert_eq!(
        client
            .get_beacon_states_ptc::<E>(StateId::Head, Some(fork_slot))
            .await
            .unwrap_err()
            .status()
            .unwrap(),
        400
    );

    // Slot above the window: epoch `current_epoch + MIN_SEED_LOOKAHEAD + 1`.
    let above_window_slot =
        (head_epoch + spec.min_seed_lookahead + 1).start_slot(E::slots_per_epoch());
    assert_eq!(
        client
            .get_beacon_states_ptc::<E>(StateId::Head, Some(above_window_slot))
            .await
            .unwrap_err()
            .status()
            .unwrap(),
        400
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn attestations_across_fork_with_skip_slots() {
    let validator_count = E::sync_committee_size();
    let fork_epoch = Epoch::new(8);
    let spec = altair_spec(fork_epoch);
    let tester = InteractiveTester::<E>::new(Some(spec.clone()), validator_count).await;
    let harness = &tester.harness;
    let client = &tester.client;

    let all_validators = harness.get_all_validators();

    let fork_slot = fork_epoch.start_slot(E::slots_per_epoch());
    let mut fork_state = harness
        .chain
        .state_at_slot(fork_slot, StateSkipConfig::WithStateRoots)
        .unwrap();
    let fork_state_root = fork_state.update_tree_hash_cache().unwrap();

    harness.set_current_slot(fork_slot);

    let attestations = harness.make_attestations(
        &all_validators,
        &fork_state,
        fork_state_root,
        (*fork_state.get_block_root(fork_slot - 1).unwrap()).into(),
        fork_slot,
    );

    let unaggregated_attestations = attestations
        .iter()
        .flat_map(|(atts, _)| atts.iter().map(|(att, _)| att.clone()))
        .collect::<Vec<_>>();

    let unaggregated_attestations = unaggregated_attestations
        .into_iter()
        .map(|attn| {
            let aggregation_bits = attn.get_aggregation_bits();

            if aggregation_bits.len() != 1 {
                panic!("Must be an unaggregated attestation")
            }

            let aggregation_bit = *aggregation_bits.first().unwrap();

            let committee = fork_state
                .get_beacon_committee(attn.data().slot, attn.committee_index().unwrap())
                .unwrap();

            let attester_index = committee
                .committee
                .iter()
                .enumerate()
                .find_map(|(i, &index)| {
                    if aggregation_bit as usize == i {
                        return Some(index);
                    }
                    None
                })
                .unwrap();
            attn.to_single_attestation_with_attester_index(attester_index as u64)
                .unwrap()
        })
        .collect::<Vec<_>>();

    assert!(!unaggregated_attestations.is_empty());
    let fork_name = harness.spec.fork_name_at_slot::<E>(fork_slot);
    client
        .post_beacon_pool_attestations_v2::<E>(unaggregated_attestations, fork_name)
        .await
        .unwrap();

    let signed_aggregates = attestations
        .into_iter()
        .filter_map(|(_, op_aggregate)| op_aggregate)
        .collect::<Vec<_>>();
    assert!(!signed_aggregates.is_empty());

    client
        .post_validator_aggregate_and_proof_v1(&signed_aggregates)
        .await
        .unwrap();
    client
        .post_validator_aggregate_and_proof_v2(&signed_aggregates, fork_name)
        .await
        .unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn sync_contributions_across_fork_with_skip_slots() {
    let validator_count = E::sync_committee_size();
    let fork_epoch = Epoch::new(8);
    let spec = altair_spec(fork_epoch);
    let tester = InteractiveTester::<E>::new(Some(spec.clone()), validator_count).await;
    let harness = &tester.harness;
    let client = &tester.client;

    let fork_slot = fork_epoch.start_slot(E::slots_per_epoch());
    let fork_state = harness
        .chain
        .state_at_slot(fork_slot, StateSkipConfig::WithStateRoots)
        .unwrap();

    harness.set_current_slot(fork_slot);

    let sync_messages = harness.make_sync_contributions(
        &fork_state,
        *fork_state.get_block_root(fork_slot - 1).unwrap(),
        fork_slot,
        RelativeSyncCommittee::Current,
    );

    let sync_committee_messages = sync_messages
        .iter()
        .flat_map(|(messages, _)| messages.iter().map(|(message, _subnet)| message.clone()))
        .collect::<Vec<_>>();
    assert!(!sync_committee_messages.is_empty());

    client
        .post_beacon_pool_sync_committee_signatures(&sync_committee_messages)
        .await
        .unwrap();

    let signed_contributions = sync_messages
        .into_iter()
        .filter_map(|(_, op_aggregate)| op_aggregate)
        .collect::<Vec<_>>();
    assert!(!signed_contributions.is_empty());

    client
        .post_validator_contribution_and_proofs(&signed_contributions)
        .await
        .unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn sync_committee_indices_across_fork() {
    let validator_count = E::sync_committee_size();
    let fork_epoch = Epoch::new(8);
    let spec = altair_spec(fork_epoch);
    let tester = InteractiveTester::<E>::new(Some(spec.clone()), validator_count).await;
    let harness = &tester.harness;
    let client = &tester.client;

    let all_validators = harness.get_all_validators();

    // Flatten subcommittees into a single vec.
    let flatten = |subcommittees: &[SyncSubcommittee]| -> Vec<u64> {
        subcommittees
            .iter()
            .flat_map(|sub| sub.indices.iter().copied())
            .collect()
    };

    // Prior to the fork the `sync_committees` endpoint should return a 400 error.
    assert_eq!(
        client
            .get_beacon_states_sync_committees(StateId::Slot(Slot::new(0)), None)
            .await
            .unwrap_err()
            .status()
            .unwrap(),
        400
    );
    assert_eq!(
        client
            .get_beacon_states_sync_committees(StateId::Head, Some(Epoch::new(0)))
            .await
            .unwrap_err()
            .status()
            .unwrap(),
        400
    );

    // If there's a skip slot at the fork slot, the endpoint will return a 400 until a block is
    // applied.
    let fork_slot = fork_epoch.start_slot(E::slots_per_epoch());
    let genesis_state = harness.get_current_state();
    let (_, state) = harness
        .add_attested_block_at_slot(fork_slot - 1, genesis_state, &all_validators)
        .await
        .unwrap();

    harness.advance_slot();
    assert_eq!(harness.get_current_slot(), fork_slot);

    // Using the head state must fail.
    assert_eq!(
        client
            .get_beacon_states_sync_committees(StateId::Head, Some(fork_epoch))
            .await
            .unwrap_err()
            .status()
            .unwrap(),
        400
    );

    // In theory we could do a state advance and make this work, but to keep things simple I've
    // avoided doing that for now.
    assert_eq!(
        client
            .get_beacon_states_sync_committees(StateId::Slot(fork_slot), None)
            .await
            .unwrap_err()
            .status()
            .unwrap(),
        400
    );

    // Once the head is updated it should be useable for requests, including in the next sync
    // committee period.
    harness
        .add_attested_block_at_slot(fork_slot + 1, state, &all_validators)
        .await
        .unwrap();

    let current_period = fork_epoch.sync_committee_period(&spec).unwrap();
    let next_period_epoch = spec.epochs_per_sync_committee_period * (current_period + 1);
    assert!(next_period_epoch > fork_epoch);

    for epoch in [
        None,
        Some(fork_epoch),
        Some(fork_epoch + 1),
        Some(next_period_epoch),
        Some(next_period_epoch + 1),
    ] {
        let committee = client
            .get_beacon_states_sync_committees(StateId::Head, epoch)
            .await
            .unwrap()
            .data;
        assert_eq!(committee.validators.len(), E::sync_committee_size());

        assert_eq!(
            committee.validators,
            flatten(&committee.validator_aggregates)
        );
    }
}

/// Extend the chain by one block at `slot` and run the light client server on it, as block import
/// does in production: the new block signs its parent, which becomes the attested header.
async fn add_block_with_light_client_updates(
    harness: &BeaconChainHarness<EphemeralHarnessType<E>>,
    slot: Slot,
) {
    harness
        .add_attested_block_at_slot(
            slot,
            harness.get_current_state(),
            &harness.get_all_validators(),
        )
        .await
        .unwrap();

    let head = harness.chain.head_snapshot();
    let head_block = head.beacon_block.message();
    assert_eq!(head_block.slot(), slot);
    harness
        .chain
        .recompute_and_cache_light_client_updates((
            head_block.parent_root(),
            slot,
            head_block.body().sync_aggregate().unwrap().clone(),
        ))
        .unwrap();
}

/// Build a Fulu chain up to and including the first Gloas block. The light client updates produced
/// by that block attest to the last Fulu block, so they hold Fulu data with a Gloas signature slot.
///
/// Returns the tester and the fork slot.
async fn light_client_tester_at_gloas_fork() -> (InteractiveTester<E>, Slot) {
    // Late enough for a finalized block to exist, and not aligned to a sync committee period so
    // that the attested and signature slots are in the same period.
    let fork_epoch = Epoch::new(5);
    let spec = gloas_spec(fork_epoch);
    assert_ne!(fork_epoch % spec.epochs_per_sync_committee_period, 0);

    let tester = InteractiveTester::<E>::new(Some(spec), E::sync_committee_size()).await;
    let harness = &tester.harness;
    let fork_slot = fork_epoch.start_slot(E::slots_per_epoch());

    let pre_fork_slots = (1..fork_slot.as_u64()).map(Slot::new).collect::<Vec<_>>();
    harness
        .add_attested_blocks_at_slots(
            harness.get_current_state(),
            &pre_fork_slots,
            &harness.get_all_validators(),
        )
        .await;
    add_block_with_light_client_updates(harness, fork_slot).await;

    (tester, fork_slot)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn light_client_finality_update_version_across_fork() {
    let (tester, fork_slot) = light_client_tester_at_gloas_fork().await;
    let harness = &tester.harness;
    let client = &tester.client;
    let url = client
        .server()
        .expose_full()
        .join("eth/v1/beacon/light_client/finality_update")
        .unwrap();

    // The version follows the attested slot, so it only changes with the second Gloas block.
    for (signature_slot, expected_fork) in [
        (fork_slot, ForkName::Fulu),
        (fork_slot + 1, ForkName::Gloas),
    ] {
        if signature_slot > fork_slot {
            add_block_with_light_client_updates(harness, signature_slot).await;
        }

        let expected_update = harness
            .chain
            .light_client_server_cache
            .get_latest_finality_update()
            .unwrap();
        assert_eq!(expected_update.signature_slot(), signature_slot);
        assert_eq!(
            expected_update.get_attested_header_slot(),
            signature_slot - 1
        );
        assert_eq!(
            expected_update.map_with_fork_name(|fork_name| fork_name),
            expected_fork
        );

        // Both encodings must name the fork in the header, and the body must decode as that fork.
        let ssz_response = client
            .get_response(url.clone(), |b| b.accept(Accept::Ssz))
            .await
            .unwrap();
        let ssz_fork = ssz_response.fork_name_from_header().unwrap().unwrap();
        assert_eq!(ssz_fork, expected_fork, "SSZ version header");
        assert_eq!(
            LightClientFinalityUpdate::<E>::from_ssz_bytes(
                &ssz_response.bytes().await.unwrap(),
                ssz_fork
            )
            .unwrap(),
            expected_update
        );

        let json_response = client
            .get_response(url.clone(), |b| b.accept(Accept::Json))
            .await
            .unwrap();
        assert_eq!(
            json_response.fork_name_from_header().unwrap(),
            Some(expected_fork),
            "JSON version header"
        );

        // The client picks the type to deserialize from the JSON `version` field.
        let finality_update = client
            .get_beacon_light_client_finality_update::<E>()
            .await
            .unwrap()
            .unwrap();
        assert_eq!(finality_update.version(), Some(expected_fork));
        assert_eq!(finality_update.data(), &expected_update);

        // The optimistic update is built from the same attested block.
        let optimistic_update = client
            .get_beacon_light_client_optimistic_update::<E>()
            .await
            .unwrap()
            .unwrap();
        assert_eq!(optimistic_update.version(), Some(expected_fork));
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn light_client_updates_version_across_fork() {
    let (tester, fork_slot) = light_client_tester_at_gloas_fork().await;
    let chain = &tester.harness.chain;

    let sync_period = fork_slot
        .epoch(E::slots_per_epoch())
        .sync_committee_period(&chain.spec)
        .unwrap();
    let expected_updates = chain.get_light_client_updates(sync_period, 1).unwrap();
    assert_eq!(expected_updates.len(), 1);
    let expected_update = &expected_updates[0];
    assert_eq!(*expected_update.signature_slot(), fork_slot);
    assert_eq!(expected_update.attested_header_slot(), fork_slot - 1);

    // The client picks the type to deserialize from the `version` field of each entry.
    let updates = tester
        .client
        .get_beacon_light_client_updates::<E>(sync_period, 1)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(updates.len(), 1);
    assert_eq!(updates[0].version(), Some(ForkName::Fulu));
    assert_eq!(updates[0].data(), expected_update);
}

/// Assert that an HTTP API error has the given status code and indexed errors for the given indices.
fn assert_server_indexed_error(error: eth2::Error, status_code: u16, indices: Vec<usize>) {
    let eth2::Error::ServerIndexedMessage(IndexedErrorMessage { code, failures, .. }) = error
    else {
        panic!("wrong error, expected ServerIndexedMessage, got: {error:?}")
    };
    assert_eq!(code, status_code);
    assert_eq!(failures.len(), indices.len());
    for (index, failure) in indices.into_iter().zip(failures) {
        assert_eq!(failure.index, index as u64);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn bls_to_execution_changes_update_all_around_capella_fork() {
    const VALIDATOR_COUNT: usize = 128;
    let fork_epoch = Epoch::new(2);
    let spec = capella_spec(fork_epoch);
    let max_bls_to_execution_changes = E::max_bls_to_execution_changes();

    // Use a genesis state with entirely BLS withdrawal credentials.
    // Offset keypairs by `VALIDATOR_COUNT` to create keys distinct from the signing keys.
    let validator_keypairs = generate_deterministic_keypairs(VALIDATOR_COUNT);
    let withdrawal_keypairs = (0..VALIDATOR_COUNT)
        .map(|i| Some(generate_deterministic_keypair(i + VALIDATOR_COUNT)))
        .collect::<Vec<_>>();

    fn withdrawal_credentials_fn<'a>(
        index: usize,
        _: &'a PublicKey,
        spec: &'a ChainSpec,
    ) -> Hash256 {
        // It is a bit inefficient to regenerate the whole keypair here, but this is a workaround.
        // `InteropGenesisBuilder` requires the `withdrawal_credentials_fn` to have
        // a `'static` lifetime.
        let keypair = generate_deterministic_keypair(index + VALIDATOR_COUNT);
        bls_withdrawal_credentials(&keypair.pk, spec)
    }

    let header = generate_genesis_header(&spec);

    let genesis_state = InteropGenesisBuilder::new()
        .set_opt_execution_payload_header(header)
        .set_withdrawal_credentials_fn(Box::new(withdrawal_credentials_fn))
        .build_genesis_state(
            &validator_keypairs,
            HARNESS_GENESIS_TIME,
            Hash256::from_slice(DEFAULT_ETH1_BLOCK_HASH),
            &spec,
        )
        .unwrap();

    let tester = InteractiveTester::<E>::new_with_initializer_and_mutator(
        Some(spec.clone()),
        VALIDATOR_COUNT,
        Some(Box::new(|harness_builder| {
            harness_builder
                .mock_execution_layer()
                .keypairs(validator_keypairs)
                .withdrawal_keypairs(withdrawal_keypairs)
                .genesis_state_ephemeral_store(genesis_state)
        })),
        None,
        Default::default(),
        true,
        NodeCustodyType::Fullnode,
    )
    .await;
    let harness = &tester.harness;
    let client = &tester.client;

    let all_validators = harness.get_all_validators();
    let all_validators_u64 = all_validators.iter().map(|x| *x as u64).collect::<Vec<_>>();

    // Create a bunch of valid address changes.
    let valid_address_changes = all_validators_u64
        .iter()
        .map(|&validator_index| {
            harness.make_bls_to_execution_change(
                validator_index,
                Address::from_low_u64_be(validator_index),
            )
        })
        .collect::<Vec<_>>();

    // Address changes which conflict with `valid_address_changes` on the address chosen.
    let conflicting_address_changes = all_validators_u64
        .iter()
        .map(|&validator_index| {
            harness.make_bls_to_execution_change(
                validator_index,
                Address::from_low_u64_be(validator_index + 1),
            )
        })
        .collect::<Vec<_>>();

    // Address changes signed with the wrong key.
    let wrong_key_address_changes = all_validators_u64
        .iter()
        .map(|&validator_index| {
            // Use the correct pubkey.
            let pubkey = &harness.get_withdrawal_keypair(validator_index).pk;
            // And the wrong secret key.
            let secret_key = &harness
                .get_withdrawal_keypair((validator_index + 1) % VALIDATOR_COUNT as u64)
                .sk;
            harness.make_bls_to_execution_change_with_keys(
                validator_index,
                Address::from_low_u64_be(validator_index),
                pubkey,
                secret_key,
            )
        })
        .collect::<Vec<_>>();

    // Submit some changes before Capella. Just enough to fill two blocks.
    let num_pre_capella = VALIDATOR_COUNT / 4;
    let blocks_filled_pre_capella = 2;
    assert_eq!(
        num_pre_capella,
        blocks_filled_pre_capella * max_bls_to_execution_changes
    );

    client
        .post_beacon_pool_bls_to_execution_changes(&valid_address_changes[..num_pre_capella])
        .await
        .unwrap();

    let expected_received_pre_capella_messages = valid_address_changes[..num_pre_capella].to_vec();

    // Conflicting changes for the same validators should all fail.
    let error = client
        .post_beacon_pool_bls_to_execution_changes(&conflicting_address_changes[..num_pre_capella])
        .await
        .unwrap_err();
    assert_server_indexed_error(error, 400, (0..num_pre_capella).collect());

    // Re-submitting the same changes should be accepted.
    client
        .post_beacon_pool_bls_to_execution_changes(&valid_address_changes[..num_pre_capella])
        .await
        .unwrap();

    // Invalid changes signed with the wrong keys should all be rejected without affecting the seen
    // indices filters (apply ALL of them).
    let error = client
        .post_beacon_pool_bls_to_execution_changes(&wrong_key_address_changes)
        .await
        .unwrap_err();
    assert_server_indexed_error(error, 400, all_validators.clone());

    // Advance to right before Capella.
    let capella_slot = fork_epoch.start_slot(E::slots_per_epoch());
    harness.extend_to_slot(capella_slot - 1).await;
    assert_eq!(harness.head_slot(), capella_slot - 1);

    assert_eq!(
        harness
            .chain
            .op_pool
            .get_bls_to_execution_changes_received_pre_capella(
                &harness.chain.head_snapshot().beacon_state,
                &spec,
            )
            .into_iter()
            .collect::<HashSet<_>>(),
        HashSet::from_iter(expected_received_pre_capella_messages.into_iter()),
        "all pre-capella messages should be queued for capella broadcast"
    );

    // Add Capella blocks which should be full of BLS to execution changes.
    for i in 0..VALIDATOR_COUNT / max_bls_to_execution_changes {
        let head_block_root = harness.extend_slots(1).await;
        let head_block = harness
            .chain
            .get_block(&head_block_root)
            .await
            .unwrap()
            .unwrap();

        let bls_to_execution_changes = head_block
            .message()
            .body()
            .bls_to_execution_changes()
            .unwrap();

        // Block should be full.
        assert_eq!(
            bls_to_execution_changes.len(),
            max_bls_to_execution_changes,
            "block not full on iteration {i}"
        );

        // Included changes should be the ones from `valid_address_changes` in any order.
        for address_change in bls_to_execution_changes.iter() {
            assert!(valid_address_changes.contains(address_change));
        }

        // After the initial 2 blocks, add the rest of the changes using a large
        // request containing all the valid, all the conflicting and all the invalid.
        // Despite the invalid and duplicate messages, the new ones should still get picked up by
        // the pool.
        if i == blocks_filled_pre_capella - 1 {
            let all_address_changes: Vec<_> = [
                valid_address_changes.clone(),
                conflicting_address_changes.clone(),
                wrong_key_address_changes.clone(),
            ]
            .concat();

            let error = client
                .post_beacon_pool_bls_to_execution_changes(&all_address_changes)
                .await
                .unwrap_err();
            assert_server_indexed_error(
                error,
                400,
                (VALIDATOR_COUNT..3 * VALIDATOR_COUNT).collect(),
            );
        }
    }

    // Eventually all validators should have eth1 withdrawal credentials.
    let head_state = harness.get_current_state();
    for validator in head_state.validators() {
        assert!(validator.has_eth1_withdrawal_credential(&spec));
    }
}
