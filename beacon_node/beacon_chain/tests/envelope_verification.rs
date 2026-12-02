use beacon_chain::AvailabilityProcessingStatus::{Imported, MissingComponents};
use beacon_chain::NotifyExecutionLayer;
use beacon_chain::inclusion_list_verification::gossip_verified_inclusion_list::GossipVerifiedInclusionList;
use beacon_chain::payload_envelope_verification::{EnvelopeError, EnvelopeSource};
use beacon_chain::test_utils::{
    BeaconChainHarness, fork_name_from_env, generate_data_column_sidecars_from_block, test_spec,
};
use bls::{PublicKeyBytes, Signature};
use eth2::types::EventKind;
use execution_layer::http::ENGINE_NEW_PAYLOAD_V6;
use execution_layer::{PayloadStatusV1, PayloadStatusV1Status};
use parking_lot::Mutex;
use proto_array::ExecutionStatus;
use ssz_types::ProgressiveVariableList;
use std::sync::Arc;
use types::{
    Address, BlockImportSource, Epoch, EthSpec, ExecPayload, ForkName, Hash256, InclusionList,
    ProgressiveTransactions, SignedInclusionList, Slot, Spec, WithdrawalRequest,
};

type E = Spec;

#[tokio::test]
async fn pre_gloas_block_import_records_payload_gas_limit() {
    if fork_name_from_env() != Some(ForkName::Fulu) {
        return;
    }

    let mut spec = test_spec::<E>();
    spec.gloas_fork_epoch = Some(Epoch::new(1));
    let harness = BeaconChainHarness::builder(E::default())
        .spec(Arc::new(spec))
        .deterministic_keypairs(64)
        .fresh_ephemeral_store()
        .mock_execution_layer()
        .build();

    harness.extend_to_slot(Slot::new(1)).await;

    let head = harness.chain.head_beacon_block();
    let payload = head
        .message()
        .execution_payload()
        .expect("Fulu block should contain an execution payload");
    assert_eq!(
        harness
            .chain
            .observed_execution_payloads
            .get_gas_limit(payload.block_hash()),
        Some(payload.gas_limit())
    );
}

#[tokio::test]
async fn pre_gloas_block_import_skips_cache_without_scheduled_gloas() {
    if fork_name_from_env() != Some(ForkName::Fulu) {
        return;
    }

    let harness = BeaconChainHarness::builder(E::default())
        .default_spec()
        .deterministic_keypairs(64)
        .fresh_ephemeral_store()
        .mock_execution_layer()
        .build();

    harness.extend_to_slot(Slot::new(1)).await;

    let head = harness.chain.head_beacon_block();
    let payload = head
        .message()
        .execution_payload()
        .expect("Fulu block should contain an execution payload");
    assert_eq!(
        harness
            .chain
            .observed_execution_payloads
            .get_gas_limit(payload.block_hash()),
        None
    );
}

#[tokio::test]
async fn startup_seeds_gloas_genesis_parent_payload() {
    if !fork_name_from_env().is_some_and(|f| f.gloas_enabled()) {
        return;
    }

    let harness = BeaconChainHarness::builder(E::default())
        .default_spec()
        .deterministic_keypairs(64)
        .fresh_ephemeral_store()
        .mock_execution_layer()
        .build();

    let head = harness.chain.canonical_head.cached_head();
    let genesis_bid = head
        .snapshot
        .beacon_state
        .latest_execution_payload_bid()
        .expect("Gloas genesis should contain an execution payload bid");
    assert_eq!(
        harness
            .chain
            .observed_execution_payloads
            .get_gas_limit(genesis_bid.parent_block_hash()),
        Some(genesis_bid.gas_limit())
    );
}

#[tokio::test]
async fn lookup_imports_gloas_payload_after_restart() {
    if !fork_name_from_env().is_some_and(|fork| fork.gloas_enabled()) {
        return;
    }

    let spec = Arc::new(test_spec::<E>());
    let harness = BeaconChainHarness::builder(E::default())
        .spec(spec.clone())
        .deterministic_keypairs(64)
        .fresh_ephemeral_store()
        .mock_execution_layer()
        .build();
    harness.execution_block_generator().set_min_blob_count(1);

    harness.extend_to_slot(Slot::new(1)).await;

    let state = harness.get_current_state();
    let target_slot = Slot::new(2);
    harness.advance_slot();
    let (block_contents, envelope, _) = harness.make_block_with_envelope(state, target_slot).await;
    let block_root = block_contents.0.canonical_root();
    let custody_columns =
        generate_data_column_sidecars_from_block(&block_contents.0, &harness.chain.spec);
    assert!(
        !custody_columns.is_empty(),
        "test block should contain blobs"
    );

    harness
        .process_block(target_slot, block_root, block_contents)
        .await
        .expect("block should be processed");
    harness
        .chain
        .persist_fork_choice()
        .expect("fork choice should persist");

    let store = harness.chain.store.clone();
    let slot_clock = harness.chain.slot_clock.clone();
    drop(harness);
    let resumed = BeaconChainHarness::builder(E::default())
        .spec(spec)
        .deterministic_keypairs(64)
        .resumed_ephemeral_store(store)
        .mock_execution_layer()
        .mock_execution_layer_all_payloads_valid()
        .testing_slot_clock(slot_clock)
        .build();
    let chain = &resumed.chain;
    let cache = &chain.pending_payload_cache;
    let envelope = Arc::new(envelope.expect("Gloas block should produce an envelope"));

    assert!(
        cache.get_bid(&block_root).is_none(),
        "the pending bid cache should start empty after restart"
    );
    let column_status = chain
        .process_rpc_custody_columns(custody_columns.clone())
        .await
        .expect("custody columns should be accepted with an empty cache");
    assert!(matches!(column_status, MissingComponents(..)));
    assert!(cache.get_bid(&block_root).is_some());

    // Evict the columns too, so the envelope arrives first.
    cache.do_maintenance(Epoch::new(1)).unwrap();
    assert!(cache.get_bid(&block_root).is_none());
    let verified_envelope = chain
        .verify_envelope_for_gossip(envelope, EnvelopeSource::Rpc)
        .await
        .expect("envelope should verify");
    let envelope_status = chain
        .process_execution_payload_envelope(
            block_root,
            verified_envelope,
            NotifyExecutionLayer::Yes,
            BlockImportSource::Lookup,
            || Ok(()),
        )
        .await
        .expect("envelope should be accepted after restart");
    assert!(matches!(envelope_status, MissingComponents(..)));
    assert!(cache.get_bid(&block_root).is_some());
    let import_status = chain
        .process_rpc_custody_columns(custody_columns)
        .await
        .expect("custody columns should complete the payload import");
    assert!(matches!(import_status, Imported(..)));
}

/// An envelope whose `execution_requests` don't hash to the bid's committed
/// `execution_requests_root` must be rejected by the full gossip verification path.
#[tokio::test]
async fn gossip_rejects_execution_requests_root_mismatch() {
    if !fork_name_from_env().is_some_and(|f| f.gloas_enabled()) {
        return;
    }

    let harness = BeaconChainHarness::builder(E::default())
        .default_spec()
        .deterministic_keypairs(64)
        .fresh_ephemeral_store()
        .mock_execution_layer()
        .build();

    harness.extend_to_slot(Slot::new(1)).await;

    let state = harness.get_current_state();
    let target_slot = Slot::new(2);
    harness.advance_slot();
    let (block_contents, opt_envelope, _new_state) =
        harness.make_block_with_envelope(state, target_slot).await;

    let block_root = block_contents.0.canonical_root();
    harness
        .process_block(target_slot, block_root, block_contents)
        .await
        .expect("block should be processed");

    let mut signed_envelope = opt_envelope.expect("Gloas block should produce an envelope");
    let block_hash = signed_envelope.message.payload.block_hash;
    signed_envelope
        .message
        .execution_requests
        .withdrawals
        .push(WithdrawalRequest {
            source_address: Address::repeat_byte(0),
            validator_pubkey: PublicKeyBytes::empty(),
            amount: 0,
        })
        .unwrap();

    let result = harness
        .chain
        .verify_envelope_for_gossip(Arc::new(signed_envelope), EnvelopeSource::Gossip)
        .await;
    assert!(matches!(
        result,
        Err(EnvelopeError::ExecutionRequestsRootMismatch { .. })
    ));
    assert_eq!(
        harness
            .chain
            .observed_execution_payloads
            .get_gas_limit(block_hash),
        None
    );
}

#[tokio::test]
async fn gossip_verified_envelope_records_payload_gas_limit() {
    if !fork_name_from_env().is_some_and(|f| f.gloas_enabled()) {
        return;
    }

    let harness = BeaconChainHarness::builder(E::default())
        .default_spec()
        .deterministic_keypairs(64)
        .fresh_ephemeral_store()
        .mock_execution_layer()
        .build();

    harness.extend_to_slot(Slot::new(1)).await;

    let state = harness.get_current_state();
    let target_slot = Slot::new(2);
    harness.advance_slot();
    let (block_contents, opt_envelope, _new_state) =
        harness.make_block_with_envelope(state, target_slot).await;

    let block_root = block_contents.0.canonical_root();
    harness
        .process_block(target_slot, block_root, block_contents)
        .await
        .expect("block should be processed");

    let signed_envelope = opt_envelope.expect("Gloas block should produce an envelope");
    let block_hash = signed_envelope.message.payload.block_hash;
    let gas_limit = signed_envelope.message.payload.gas_limit;
    assert_eq!(
        harness
            .chain
            .observed_execution_payloads
            .get_gas_limit(block_hash),
        None
    );

    harness
        .chain
        .verify_envelope_for_gossip(Arc::new(signed_envelope), EnvelopeSource::Gossip)
        .await
        .expect("envelope should pass gossip verification");

    assert_eq!(
        harness
            .chain
            .observed_execution_payloads
            .get_gas_limit(block_hash),
        Some(gas_limit)
    );
}

#[tokio::test]
async fn gossip_ignores_subsequent_envelope_from_same_builder() {
    if !fork_name_from_env().is_some_and(|f| f.gloas_enabled()) {
        return;
    }

    let harness = BeaconChainHarness::builder(E::default())
        .default_spec()
        .deterministic_keypairs(64)
        .fresh_ephemeral_store()
        .mock_execution_layer()
        .build();

    harness.extend_to_slot(Slot::new(1)).await;

    let state = harness.get_current_state();
    let target_slot = Slot::new(2);
    harness.advance_slot();
    let (block_contents, opt_envelope, _new_state) =
        harness.make_block_with_envelope(state, target_slot).await;

    let block_root = block_contents.0.canonical_root();
    harness
        .process_block(target_slot, block_root, block_contents)
        .await
        .expect("block should be processed");

    let signed_envelope = opt_envelope.expect("Gloas block should produce an envelope");
    let envelope = Arc::new(signed_envelope);

    harness
        .chain
        .verify_envelope_for_gossip(envelope.clone(), EnvelopeSource::Gossip)
        .await
        .expect("first envelope should pass gossip verification");
    let second_result = harness
        .chain
        .verify_envelope_for_gossip(envelope, EnvelopeSource::Gossip)
        .await;

    assert!(matches!(
        second_result,
        Err(EnvelopeError::EnvelopeAlreadySeen { .. })
    ));
}

#[tokio::test]
async fn gossip_ignores_subsequent_envelope_with_modified_slot() {
    if !fork_name_from_env().is_some_and(|f| f.gloas_enabled()) {
        return;
    }

    let harness = BeaconChainHarness::builder(E::default())
        .default_spec()
        .deterministic_keypairs(64)
        .fresh_ephemeral_store()
        .mock_execution_layer()
        .build();

    harness.extend_to_slot(Slot::new(1)).await;

    let state = harness.get_current_state();
    let target_slot = Slot::new(2);
    harness.advance_slot();
    let (block_contents, opt_envelope, _new_state) =
        harness.make_block_with_envelope(state, target_slot).await;

    let block_root = block_contents.0.canonical_root();
    harness
        .process_block(target_slot, block_root, block_contents)
        .await
        .expect("block should be processed");

    let signed_envelope = opt_envelope.expect("Gloas block should produce an envelope");
    let envelope = Arc::new(signed_envelope);

    harness
        .chain
        .verify_envelope_for_gossip(envelope.clone(), EnvelopeSource::Gossip)
        .await
        .expect("first envelope should pass gossip verification");

    let mut replayed_envelope = (*envelope).clone();
    replayed_envelope.message.payload.slot_number += 1;

    let second_result = harness
        .chain
        .verify_envelope_for_gossip(Arc::new(replayed_envelope), EnvelopeSource::Gossip)
        .await;

    assert!(matches!(
        second_result,
        Err(EnvelopeError::EnvelopeAlreadySeen { .. })
    ));
}

#[tokio::test]
async fn http_envelope_bypasses_deduplication_but_marks_seen() {
    if !fork_name_from_env().is_some_and(|f| f.gloas_enabled()) {
        return;
    }

    let harness = BeaconChainHarness::builder(E::default())
        .default_spec()
        .deterministic_keypairs(64)
        .fresh_ephemeral_store()
        .mock_execution_layer()
        .build();

    harness.extend_to_slot(Slot::new(1)).await;

    let state = harness.get_current_state();
    let target_slot = Slot::new(2);
    harness.advance_slot();
    let (block_contents, opt_envelope, _new_state) =
        harness.make_block_with_envelope(state, target_slot).await;

    let block_root = block_contents.0.canonical_root();
    harness
        .process_block(target_slot, block_root, block_contents)
        .await
        .expect("block should be processed");

    let signed_envelope = opt_envelope.expect("Gloas block should produce an envelope");
    let envelope = Arc::new(signed_envelope);

    harness
        .chain
        .verify_envelope_for_gossip(envelope.clone(), EnvelopeSource::Http)
        .await
        .expect("first HTTP publish should verify");

    // Re-publishing the same envelope is not rejected as a duplicate
    harness
        .chain
        .verify_envelope_for_gossip(envelope.clone(), EnvelopeSource::Http)
        .await
        .expect("re-published envelope should verify");

    // If the envelope is later published on gossip, then the call should return an error
    let gossip_result = harness
        .chain
        .verify_envelope_for_gossip(envelope, EnvelopeSource::Gossip)
        .await;

    assert!(matches!(
        gossip_result,
        Err(EnvelopeError::EnvelopeAlreadySeen { .. })
    ));
}

#[tokio::test]
async fn rpc_envelope_bypasses_deduplication_but_marks_seen() {
    if !fork_name_from_env().is_some_and(|f| f.gloas_enabled()) {
        return;
    }

    let harness = BeaconChainHarness::builder(E::default())
        .default_spec()
        .deterministic_keypairs(64)
        .fresh_ephemeral_store()
        .mock_execution_layer()
        .build();

    harness.extend_to_slot(Slot::new(1)).await;

    let state = harness.get_current_state();
    let target_slot = Slot::new(2);
    harness.advance_slot();
    let (block_contents, opt_envelope, _new_state) =
        harness.make_block_with_envelope(state, target_slot).await;

    let block_root = block_contents.0.canonical_root();
    harness
        .process_block(target_slot, block_root, block_contents)
        .await
        .expect("block should be processed");

    let signed_envelope = opt_envelope.expect("Gloas block should produce an envelope");
    let envelope = Arc::new(signed_envelope);

    harness
        .chain
        .verify_envelope_for_gossip(envelope.clone(), EnvelopeSource::Rpc)
        .await
        .expect("first RPC envelope should verify");

    // Re-fetching the same envelope over RPC is not rejected as a duplicate
    harness
        .chain
        .verify_envelope_for_gossip(envelope.clone(), EnvelopeSource::Rpc)
        .await
        .expect("re-fetched envelope should verify");

    // If the envelope is later published on gossip, then the call should return an error
    let gossip_result = harness
        .chain
        .verify_envelope_for_gossip(envelope, EnvelopeSource::Gossip)
        .await;

    assert!(matches!(
        gossip_result,
        Err(EnvelopeError::EnvelopeAlreadySeen { .. })
    ));
}

#[tokio::test]
async fn gossip_seen_envelope_can_be_reverified_via_non_gossip() {
    if !fork_name_from_env().is_some_and(|f| f.gloas_enabled()) {
        return;
    }

    let harness = BeaconChainHarness::builder(E::default())
        .default_spec()
        .deterministic_keypairs(64)
        .fresh_ephemeral_store()
        .mock_execution_layer()
        .build();

    harness.extend_to_slot(Slot::new(1)).await;

    let state = harness.get_current_state();
    let target_slot = Slot::new(2);
    harness.advance_slot();
    let (block_contents, opt_envelope, _new_state) =
        harness.make_block_with_envelope(state, target_slot).await;

    let block_root = block_contents.0.canonical_root();
    harness
        .process_block(target_slot, block_root, block_contents)
        .await
        .expect("block should be processed");

    let signed_envelope = opt_envelope.expect("Gloas block should produce an envelope");
    let envelope = Arc::new(signed_envelope);
    let event_handler = harness.chain.event_handler.as_ref().unwrap();
    let mut gossip_receiver = event_handler.subscribe_execution_payload_gossip();

    harness
        .chain
        .verify_envelope_for_gossip(envelope.clone(), EnvelopeSource::Gossip)
        .await
        .expect("gossip envelope should verify and be marked as seen");

    // Check emitted SSE event
    let gossip_event = gossip_receiver
        .try_recv()
        .expect("first envelope observation should emit execution_payload_gossip");
    if let EventKind::ExecutionPayloadGossip(sse) = gossip_event {
        assert_eq!(sse.slot, target_slot);
        assert_eq!(sse.block_root, block_root);
    } else {
        panic!("expected ExecutionPayloadGossip event, got {gossip_event:?}");
    }

    harness
        .chain
        .verify_envelope_for_gossip(envelope.clone(), EnvelopeSource::Rpc)
        .await
        .expect("RPC lookup should re-verify an envelope already seen on gossip");

    assert!(
        gossip_receiver.try_recv().is_err(),
        "an envelope re-verified over RPC must not re-emit execution_payload_gossip"
    );

    harness
        .chain
        .verify_envelope_for_gossip(envelope, EnvelopeSource::Http)
        .await
        .expect("HTTP publish should re-verify an envelope already seen on gossip");

    assert!(
        gossip_receiver.try_recv().is_err(),
        "an envelope re-verified over HTTP must not re-emit execution_payload_gossip"
    );
}

/// Helper: build a Gloas harness with a mock execution layer.
fn gloas_harness() -> BeaconChainHarness<beacon_chain::test_utils::EphemeralHarnessType<E>> {
    BeaconChainHarness::builder(E::default())
        .default_spec()
        .deterministic_keypairs(64)
        .fresh_ephemeral_store()
        .mock_execution_layer()
        .build()
}

/// Helper: produce the block and envelope for `slot`, import both, and return the block root.
async fn import_block_and_envelope(
    harness: &BeaconChainHarness<beacon_chain::test_utils::EphemeralHarnessType<E>>,
    slot: Slot,
) -> Hash256 {
    let state = harness.get_current_state();
    harness.advance_slot();
    let (block_contents, opt_envelope, _) = harness.make_block_with_envelope(state, slot).await;
    let block_root = block_contents.0.canonical_root();

    let block = block_contents.0.clone();
    harness
        .process_block(slot, block_root, block_contents)
        .await
        .expect("block should be processed");

    // Without its custody columns the envelope never reaches fork choice.
    harness.process_gossip_columns(&block, None).await;

    let signed_envelope = opt_envelope.expect("Gloas block should produce an envelope");
    let gossip_verified = harness
        .chain
        .verify_envelope_for_gossip(Arc::new(signed_envelope), EnvelopeSource::Gossip)
        .await
        .expect("envelope gossip verification should succeed");

    let status = harness
        .chain
        .process_execution_payload_envelope(
            block_root,
            gossip_verified,
            beacon_chain::NotifyExecutionLayer::Yes,
            types::BlockImportSource::Gossip,
            #[allow(clippy::result_large_err)]
            || Ok(()),
        )
        .await
        .expect("envelope import should succeed even when the execution layer is syncing");

    match status {
        beacon_chain::AvailabilityProcessingStatus::Imported(..) => {}
        beacon_chain::AvailabilityProcessingStatus::MissingComponents(..) => {
            panic!("envelope for slot {slot} should import, got {status:?}")
        }
    }

    // The next block builds on the payload status of the head. If the head does not catch up
    // here, every block extends the `EMPTY` variant of its parent.
    harness.chain.recompute_head_at_current_slot().await;

    block_root
}

/// Helper: the execution status that fork choice holds for the payload of a block.
fn execution_status(
    harness: &BeaconChainHarness<beacon_chain::test_utils::EphemeralHarnessType<E>>,
    block_root: Hash256,
) -> ExecutionStatus {
    harness
        .chain
        .canonical_head
        .fork_choice_read_lock()
        .get_block(&block_root)
        .expect("block should be in fork choice")
        .execution_status
}

/// An execution layer that answers `SYNCING` must not stop the import of an envelope. The
/// node holds the payload as `Optimistic` rather than refusing it.
#[tokio::test]
async fn syncing_execution_layer_imports_payload_optimistically() {
    if !fork_name_from_env().is_some_and(|f| f.gloas_enabled()) {
        return;
    }

    let harness = gloas_harness();
    harness.extend_to_slot(Slot::new(1)).await;

    harness
        .mock_execution_layer
        .as_ref()
        .expect("mock execution layer")
        .server
        .all_payloads_syncing(true);

    let block_root = import_block_and_envelope(&harness, Slot::new(2)).await;

    assert!(
        is_optimistic(execution_status(&harness, block_root)),
        "a payload the execution layer could not validate must be held as optimistic",
    );
}

/// A later valid payload promotes every optimistic payload below it. The node does not fetch
/// an old payload again.
#[tokio::test]
async fn a_later_valid_payload_promotes_its_optimistic_ancestors() {
    if !fork_name_from_env().is_some_and(|f| f.gloas_enabled()) {
        return;
    }

    let harness = gloas_harness();
    harness.extend_to_slot(Slot::new(1)).await;

    let mock = harness
        .mock_execution_layer
        .as_ref()
        .expect("mock execution layer");

    // The node imports two slots while the execution layer answers `SYNCING`.
    mock.server.all_payloads_syncing(true);
    let first_root = import_block_and_envelope(&harness, Slot::new(2)).await;
    let second_root = import_block_and_envelope(&harness, Slot::new(3)).await;

    assert!(is_optimistic(execution_status(&harness, first_root)));
    assert!(is_optimistic(execution_status(&harness, second_root)));

    // The execution layer catches up and validates the next payload.
    mock.server.all_payloads_valid();
    let third_root = import_block_and_envelope(&harness, Slot::new(4)).await;

    assert!(
        is_valid_and_post_bellatrix(execution_status(&harness, third_root)),
        "the payload the execution layer validated must be valid",
    );
    assert!(
        is_valid_and_post_bellatrix(execution_status(&harness, second_root)),
        "its parent's payload is vouched for by the valid descendant",
    );
    assert!(
        is_valid_and_post_bellatrix(execution_status(&harness, first_root)),
        "promotion must walk the whole ancestry, not just one step",
    );
}

fn is_valid_and_post_bellatrix(status: ExecutionStatus) -> bool {
    matches!(status, ExecutionStatus::Valid(_))
}

fn is_optimistic(status: ExecutionStatus) -> bool {
    matches!(status, ExecutionStatus::Optimistic(_))
}

/// A Heze payload is sent over `engine_newPayloadV6` with the timely inclusion lists from the
/// previous slot, which is in the previous epoch here.
#[tokio::test]
async fn heze_payload_is_sent_with_the_timely_inclusion_lists() {
    let mut spec = test_spec::<E>();
    if !spec.fork_name_at_slot::<E>(Slot::new(0)).gloas_enabled() {
        return;
    }
    spec.heze_fork_epoch = Some(Epoch::new(1));
    let harness = BeaconChainHarness::builder(E::default())
        .spec(Arc::new(spec))
        .deterministic_keypairs(64)
        .fresh_ephemeral_store()
        .mock_execution_layer()
        .build();

    let slot = Epoch::new(2).start_slot(E::slots_per_epoch());
    let inclusion_list_slot = slot - 1;
    harness.extend_to_slot(inclusion_list_slot).await;

    let (committee, dependent_root) = harness
        .chain
        .inclusion_list_committee(harness.head_block_root(), inclusion_list_slot)
        .unwrap();
    let timely_submitter = committee[0];
    let late_submitter = *committee
        .iter()
        .find(|index| **index != timely_submitter)
        .unwrap();
    for (validator_index, tx_byte, is_timely) in [
        (timely_submitter, 0xaa, true),
        (late_submitter, 0xbb, false),
    ] {
        harness
            .chain
            .inclusion_list_store
            .write()
            .process_inclusion_list(GossipVerifiedInclusionList {
                signed_inclusion_list: SignedInclusionList {
                    message: InclusionList {
                        slot: inclusion_list_slot,
                        validator_index,
                        dependent_root,
                        transactions: ProgressiveTransactions::new(vec![
                            ProgressiveVariableList::new(vec![tx_byte]).unwrap(),
                        ])
                        .unwrap(),
                    },
                    signature: Signature::empty(),
                },
                is_timely,
            });
    }

    let new_payload_calls = Arc::new(Mutex::new(vec![]));
    let new_payload_calls_inner = new_payload_calls.clone();
    harness
        .mock_execution_layer
        .as_ref()
        .unwrap()
        .server
        .ctx
        .hook
        .lock()
        .set_new_payload_hook(Box::new(move |method, params| {
            new_payload_calls_inner
                .lock()
                .push((method.to_string(), params.clone()));
        }));

    import_block_and_envelope(&harness, slot).await;

    let new_payload_calls = new_payload_calls.lock();
    let [(method, params)] = new_payload_calls.as_slice() else {
        panic!("expected one newPayload call, got {new_payload_calls:?}");
    };
    assert_eq!(method, ENGINE_NEW_PAYLOAD_V6);
    // One inclusion list per committee member, in committee order. The untimely list is empty.
    let expected_inclusion_lists = committee
        .iter()
        .map(|validator_index| {
            if *validator_index == timely_submitter {
                serde_json::json!(["0xaa"])
            } else {
                serde_json::json!([])
            }
        })
        .collect::<Vec<_>>();
    assert_eq!(params[4], serde_json::json!(expected_inclusion_lists));
    // The mock EL builds payloads without omission claims.
    assert_eq!(params[5], serde_json::json!([]));
}

/// Imports a Heze block and envelope with the given `engine_newPayloadV6` verdict, then
/// recomputes the head in the next slot.
async fn import_heze_envelope_with_inclusion_list_verdict(
    inclusion_list_satisfied: bool,
) -> Option<(
    BeaconChainHarness<beacon_chain::test_utils::EphemeralHarnessType<E>>,
    Hash256,
)> {
    let mut spec = test_spec::<E>();
    if !spec.fork_name_at_slot::<E>(Slot::new(0)).gloas_enabled() {
        return None;
    }
    spec.heze_fork_epoch = Some(Epoch::new(1));
    let harness = BeaconChainHarness::builder(E::default())
        .spec(Arc::new(spec))
        .deterministic_keypairs(64)
        .fresh_ephemeral_store()
        .mock_execution_layer()
        .build();

    let slot = Epoch::new(1).start_slot(E::slots_per_epoch()) + 1;
    harness.extend_to_slot(slot - 1).await;

    let mock_el = harness.mock_execution_layer.as_ref().unwrap();
    mock_el
        .server
        .set_new_payload_inclusion_list_satisfied(inclusion_list_satisfied);
    let block_root = import_block_and_envelope(&harness, slot).await;
    mock_el
        .server
        .set_new_payload_inclusion_list_satisfied(true);

    harness.advance_slot();
    harness.chain.recompute_head_at_current_slot().await;

    Some((harness, block_root))
}

#[tokio::test]
async fn heze_payload_satisfying_inclusion_lists_is_extended() {
    let Some((harness, block_root)) = import_heze_envelope_with_inclusion_list_verdict(true).await
    else {
        return;
    };

    let fork_choice = harness.chain.canonical_head.fork_choice_read_lock();
    assert!(fork_choice.is_payload_received(&block_root));
    assert!(fork_choice.should_extend_payload(&block_root).unwrap());
    drop(fork_choice);

    let head = harness.chain.canonical_head.cached_head();
    assert_eq!(head.head_block_root(), block_root);
    assert_eq!(head.head_payload_status(), proto_array::PayloadStatus::Full);
}

#[tokio::test]
async fn heze_payload_not_satisfying_inclusion_lists_is_not_extended() {
    let Some((harness, block_root)) = import_heze_envelope_with_inclusion_list_verdict(false).await
    else {
        return;
    };

    let fork_choice = harness.chain.canonical_head.fork_choice_read_lock();
    assert!(fork_choice.is_payload_received(&block_root));
    assert!(!fork_choice.should_extend_payload(&block_root).unwrap());
    drop(fork_choice);

    let head = harness.chain.canonical_head.cached_head();
    assert_eq!(head.head_block_root(), block_root);
    assert_eq!(
        head.head_payload_status(),
        proto_array::PayloadStatus::Empty
    );
}

/// Helper: import the stored envelope of `block_root` again over RPC, as a lookup would, and
/// recompute the head.
async fn reimport_envelope_over_rpc(
    harness: &BeaconChainHarness<beacon_chain::test_utils::EphemeralHarnessType<E>>,
    block_root: Hash256,
) {
    let signed_envelope = harness
        .chain
        .get_payload_envelope(&block_root)
        .unwrap()
        .expect("envelope should be stored");
    let verified_envelope = harness
        .chain
        .verify_envelope_for_gossip(Arc::new(signed_envelope), EnvelopeSource::Rpc)
        .await
        .expect("RPC envelope should verify");
    let envelope_status = harness
        .chain
        .process_execution_payload_envelope(
            block_root,
            verified_envelope,
            NotifyExecutionLayer::Yes,
            BlockImportSource::Lookup,
            || Ok(()),
        )
        .await
        .expect("re-imported envelope should be processed");
    assert!(matches!(envelope_status, Imported(..)));
    harness.chain.recompute_head_at_current_slot().await;
}

#[tokio::test]
async fn heze_reimported_envelope_keeps_unsatisfied_verdict_when_valid() {
    let Some((harness, block_root)) = import_heze_envelope_with_inclusion_list_verdict(false).await
    else {
        return;
    };
    // The execution layer now answers that the payload satisfies the inclusion lists.
    reimport_envelope_over_rpc(&harness, block_root).await;

    let fork_choice = harness.chain.canonical_head.fork_choice_read_lock();
    assert!(!fork_choice.should_extend_payload(&block_root).unwrap());
}

#[tokio::test]
async fn heze_reimported_envelope_keeps_unsatisfied_verdict_when_syncing() {
    let Some((harness, block_root)) = import_heze_envelope_with_inclusion_list_verdict(false).await
    else {
        return;
    };
    harness
        .mock_execution_layer
        .as_ref()
        .unwrap()
        .server
        .all_payloads_syncing_on_new_payload(true);
    reimport_envelope_over_rpc(&harness, block_root).await;

    let fork_choice = harness.chain.canonical_head.fork_choice_read_lock();
    assert!(!fork_choice.should_extend_payload(&block_root).unwrap());
}

/// Imports a Heze block and envelope, then validates the payload with a forkchoiceUpdated in the
/// next slot that reports it as not satisfying the inclusion lists.
async fn validate_heze_payload_with_unsatisfied_fcu(
    optimistic: bool,
) -> Option<(
    BeaconChainHarness<beacon_chain::test_utils::EphemeralHarnessType<E>>,
    Hash256,
)> {
    let mut spec = test_spec::<E>();
    if !spec.fork_name_at_slot::<E>(Slot::new(0)).gloas_enabled() {
        return None;
    }
    spec.heze_fork_epoch = Some(Epoch::new(1));
    let harness = BeaconChainHarness::builder(E::default())
        .spec(Arc::new(spec))
        .deterministic_keypairs(64)
        .fresh_ephemeral_store()
        .mock_execution_layer()
        .build();

    let slot = Epoch::new(1).start_slot(E::slots_per_epoch()) + 1;
    harness.extend_to_slot(slot - 1).await;

    let mock_el = harness.mock_execution_layer.as_ref().unwrap();
    if optimistic {
        mock_el.server.all_payloads_syncing(true);
    }
    let block_root = import_block_and_envelope(&harness, slot).await;
    let block_hash = match execution_status(&harness, block_root) {
        ExecutionStatus::Optimistic(hash) if optimistic => hash,
        ExecutionStatus::Valid(hash) if !optimistic => hash,
        status => panic!("unexpected execution status {status:?}"),
    };

    mock_el.server.set_fcu_payload_status(
        block_hash,
        PayloadStatusV1 {
            status: PayloadStatusV1Status::Valid,
            latest_valid_hash: Some(block_hash),
            validation_error: None,
            inclusion_list_satisfied: Some(false),
        },
    );
    harness.advance_slot();
    harness.chain.recompute_head_at_current_slot().await;
    let cached_head = harness.chain.canonical_head.cached_head();
    assert_eq!(cached_head.head_block_root(), block_root);
    assert_eq!(
        cached_head.head_payload_status(),
        proto_array::PayloadStatus::Full
    );
    harness
        .chain
        .update_execution_engine_forkchoice(
            slot + 1,
            cached_head.forkchoice_update_parameters(),
            cached_head.head_payload_status(),
            beacon_chain::OverrideForkchoiceUpdate::AlreadyApplied,
        )
        .await
        .unwrap();
    assert!(is_valid_and_post_bellatrix(execution_status(
        &harness, block_root
    )));
    harness.chain.recompute_head_at_current_slot().await;

    Some((harness, block_root))
}

#[tokio::test]
async fn heze_optimistic_payload_records_the_fcu_inclusion_list_verdict() {
    let Some((harness, block_root)) = validate_heze_payload_with_unsatisfied_fcu(true).await else {
        return;
    };

    let fork_choice = harness.chain.canonical_head.fork_choice_read_lock();
    assert!(!fork_choice.should_extend_payload(&block_root).unwrap());
    drop(fork_choice);

    let head = harness.chain.canonical_head.cached_head();
    assert_eq!(head.head_block_root(), block_root);
    assert_eq!(
        head.head_payload_status(),
        proto_array::PayloadStatus::Empty
    );
}

#[tokio::test]
async fn heze_valid_payload_keeps_its_inclusion_list_verdict_on_fcu() {
    let Some((harness, block_root)) = validate_heze_payload_with_unsatisfied_fcu(false).await
    else {
        return;
    };

    let fork_choice = harness.chain.canonical_head.fork_choice_read_lock();
    assert!(fork_choice.should_extend_payload(&block_root).unwrap());
    drop(fork_choice);

    let head = harness.chain.canonical_head.cached_head();
    assert_eq!(head.head_block_root(), block_root);
    assert_eq!(head.head_payload_status(), proto_array::PayloadStatus::Full);
}
