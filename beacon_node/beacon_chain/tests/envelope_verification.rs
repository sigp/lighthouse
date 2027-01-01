use beacon_chain::AvailabilityProcessingStatus::{Imported, MissingComponents};
use beacon_chain::payload_envelope_verification::{EnvelopeError, EnvelopeSource};
use beacon_chain::pending_payload_cache::Availability;
use beacon_chain::test_utils::{
    BeaconChainHarness, fork_name_from_env, generate_data_column_sidecars_from_block, test_spec,
};
use beacon_chain::{BeaconChainError, NotifyExecutionLayer};
use bls::{PublicKeyBytes, Signature};
use eth2::types::EventKind;
use proto_array::ExecutionStatus;
use std::sync::Arc;
use types::{
    Address, BlockImportSource, Epoch, ExecPayload, ExecutionPayloadEnvelopeRefMut, ForkName,
    Hash256, Slot, Spec, WithdrawalRequest,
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
            .get_gas_limit(genesis_bid.parent_block_hash),
        Some(genesis_bid.gas_limit)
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
    let block_hash = signed_envelope.block_hash();
    let withdrawals = match signed_envelope.message_mut() {
        ExecutionPayloadEnvelopeRefMut::Gloas(m) => &mut m.execution_requests.withdrawals,
        ExecutionPayloadEnvelopeRefMut::Heze(m) => &mut m.execution_requests.withdrawals,
        ExecutionPayloadEnvelopeRefMut::Izar(m) => &mut m.execution_requests.withdrawals,
    };
    withdrawals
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

/// A gossip envelope for an unknown block is only queued if it is for the current slot and its
/// signature verifies against the head state.
#[tokio::test]
async fn gossip_checks_envelope_for_unknown_block() {
    if !fork_name_from_env().is_some_and(|f| f.gloas_enabled()) {
        return;
    }

    let harness = gloas_harness();
    harness.extend_to_slot(Slot::new(1)).await;

    let state = harness.get_current_state();
    let target_slot = Slot::new(2);
    harness.advance_slot();
    let (_block_contents, opt_envelope, _) =
        harness.make_block_with_envelope(state, target_slot).await;
    let signed_envelope = opt_envelope.expect("Gloas block should produce an envelope");

    let verify = |envelope| {
        harness
            .chain
            .verify_envelope_for_gossip(Arc::new(envelope), EnvelopeSource::Gossip)
    };

    assert!(matches!(
        verify(signed_envelope.clone()).await,
        Err(EnvelopeError::BlockRootUnknown { .. })
    ));

    let mut bad_signature = signed_envelope.clone();
    *bad_signature.signature_mut() = Signature::empty();
    assert!(matches!(
        verify(bad_signature).await,
        Err(EnvelopeError::UnknownBlockEnvelopeRejected {
            reason: "invalid signature against head state",
            ..
        })
    ));

    harness.advance_slot();
    harness.advance_slot();
    assert!(matches!(
        verify(signed_envelope).await,
        Err(EnvelopeError::UnknownBlockEnvelopeRejected {
            reason: "not current slot",
            ..
        })
    ));
}

/// Envelopes with a bad block hash are rejected from every source.
#[tokio::test]
async fn rpc_and_http_reject_payload_block_hash_mismatch() {
    if !fork_name_from_env().is_some_and(|f| f.gloas_enabled()) {
        return;
    }

    for source in [EnvelopeSource::Rpc, EnvelopeSource::Http] {
        let harness = gloas_harness();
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
        let block_hash = signed_envelope.message().payload().block_hash;
        signed_envelope.message_mut().payload_mut().extra_data = vec![0xff].try_into().unwrap();

        let result = harness
            .chain
            .verify_envelope_for_gossip(Arc::new(signed_envelope), source)
            .await;
        assert!(
            matches!(result, Err(EnvelopeError::InvalidPayloadHash(_))),
            "{source:?}: {result:?}"
        );
        assert_eq!(
            harness
                .chain
                .observed_execution_payloads
                .get_gas_limit(block_hash),
            None
        );
    }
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
    let block_hash = signed_envelope.block_hash();
    let gas_limit = signed_envelope.payload().gas_limit;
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
    replayed_envelope.message_mut().payload_mut().slot_number += 1;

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

#[tokio::test]
async fn gossip_ignores_envelope_for_received_payload_missing_from_seen_cache() {
    if !fork_name_from_env().is_some_and(|f| f.gloas_enabled()) {
        return;
    }

    let harness = gloas_harness();
    harness.extend_to_slot(Slot::new(1)).await;

    let state = harness.get_current_state();
    let target_slot = Slot::new(2);
    harness.advance_slot();
    let (block_contents, opt_envelope, _) =
        harness.make_block_with_envelope(state, target_slot).await;
    let block_root = block_contents.0.canonical_root();
    let block = block_contents.0.clone();
    harness
        .process_block(target_slot, block_root, block_contents)
        .await
        .expect("block should be processed");
    harness.process_gossip_columns(&block, None).await;

    let envelope = Arc::new(opt_envelope.expect("Gloas block should produce an envelope"));
    let gossip_verified = harness
        .chain
        .verify_envelope_for_gossip(envelope.clone(), EnvelopeSource::Gossip)
        .await
        .expect("envelope gossip verification should succeed");
    harness
        .chain
        .process_execution_payload_envelope(
            block_root,
            gossip_verified,
            NotifyExecutionLayer::Yes,
            BlockImportSource::Gossip,
            #[allow(clippy::result_large_err)]
            || Ok(()),
        )
        .await
        .expect("envelope import should succeed");

    assert!(
        harness
            .chain
            .canonical_head
            .fork_choice_read_lock()
            .is_payload_received(&block_root)
    );

    harness
        .chain
        .observed_payload_envelopes
        .prune(Slot::new(u64::MAX));

    let result = harness
        .chain
        .verify_envelope_for_gossip(envelope.clone(), EnvelopeSource::Gossip)
        .await;
    assert!(matches!(
        result,
        Err(EnvelopeError::EnvelopeAlreadySeen { .. })
    ));

    harness
        .chain
        .verify_envelope_for_gossip(envelope, EnvelopeSource::Rpc)
        .await
        .expect("RPC must still verify an envelope for a received payload");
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

/// The node imports a payload optimistically while the execution layer is syncing. Once the same
/// envelope arrives again with a valid verdict, e.g. republished over HTTP, the payload is valid.
#[tokio::test]
async fn reimported_valid_payload_promotes_optimistic_payload() {
    if !fork_name_from_env().is_some_and(|f| f.gloas_enabled()) {
        return;
    }

    let harness = gloas_harness();
    harness.extend_to_slot(Slot::new(1)).await;

    let mock = harness
        .mock_execution_layer
        .as_ref()
        .expect("mock execution layer");

    mock.server.all_payloads_syncing(true);
    let block_root = import_block_and_envelope(&harness, Slot::new(2)).await;
    assert!(is_optimistic(execution_status(&harness, block_root)));

    mock.server.all_payloads_valid();
    let envelope = harness
        .chain
        .get_payload_envelope(&block_root)
        .expect("store read should succeed")
        .expect("imported envelope should be stored");
    let gossip_verified = harness
        .chain
        .verify_envelope_for_gossip(Arc::new(envelope), EnvelopeSource::Http)
        .await
        .expect("republished envelope should verify");
    let status = harness
        .chain
        .process_execution_payload_envelope(
            block_root,
            gossip_verified,
            NotifyExecutionLayer::Yes,
            BlockImportSource::HttpApi,
            #[allow(clippy::result_large_err)]
            || Ok(()),
        )
        .await
        .expect("importing the envelope again should succeed");

    assert!(matches!(status, Imported(_, root) if root == block_root));
    assert!(
        is_valid_and_post_bellatrix(execution_status(&harness, block_root)),
        "the valid verdict must reach fork choice even though the payload was already imported",
    );
}

/// Pending components stay in the pending payload cache after import, so a component arriving
/// later makes the payload available again. Importing it again must report a duplicate without
/// writing the payload to fork choice and the database a second time.
#[tokio::test]
async fn payload_available_again_after_import_is_not_reimported() {
    if !fork_name_from_env().is_some_and(|f| f.gloas_enabled()) {
        return;
    }

    let harness = gloas_harness();
    harness.extend_to_slot(Slot::new(1)).await;
    let block_root = import_block_and_envelope(&harness, Slot::new(2)).await;
    let mut payload_receiver = harness
        .chain
        .event_handler
        .as_ref()
        .expect("event handler")
        .subscribe_execution_payload();

    // A late merge that adds nothing new, e.g. EL blobs racing the gossip columns.
    let availability = harness
        .chain
        .pending_payload_cache
        .put_kzg_verified_custody_data_columns(block_root, &[])
        .expect("cache entry should outlive the import");
    let Availability::Available(available_envelope) = availability else {
        panic!("imported payload should still be available in the cache, got {availability:?}");
    };

    let result = harness
        .chain
        .import_available_execution_payload_envelope(available_envelope)
        .await;
    assert!(
        matches!(result, Err(EnvelopeError::DuplicateFullyImported(root)) if root == block_root),
        "second import should report a duplicate, got {result:?}",
    );
    assert!(
        payload_receiver.try_recv().is_err(),
        "a duplicate import must not emit execution_payload again"
    );
}

/// A failed write poisons fork choice but leaves the payload received in memory while the store
/// lacks it. Importing the payload again must fail instead of reporting it as imported.
#[tokio::test]
async fn payload_available_again_with_poisoned_fork_choice_is_not_reported_imported() {
    if !fork_name_from_env().is_some_and(|f| f.gloas_enabled()) {
        return;
    }

    let harness = gloas_harness();
    harness.extend_to_slot(Slot::new(1)).await;
    let block_root = import_block_and_envelope(&harness, Slot::new(2)).await;
    harness.chain.canonical_head.poison_fork_choice();

    let availability = harness
        .chain
        .pending_payload_cache
        .put_kzg_verified_custody_data_columns(block_root, &[])
        .expect("cache entry should outlive the import");
    let Availability::Available(available_envelope) = availability else {
        panic!("imported payload should still be available in the cache, got {availability:?}");
    };

    let result = harness
        .chain
        .import_available_execution_payload_envelope(available_envelope)
        .await;
    assert!(
        matches!(
            result,
            Err(EnvelopeError::BeaconChainError(ref e))
                if matches!(**e, BeaconChainError::ForkChoicePoisoned)
        ),
        "import should fail due to the poisoned fork choice, got {result:?}",
    );
}

fn is_valid_and_post_bellatrix(status: ExecutionStatus) -> bool {
    matches!(status, ExecutionStatus::Valid(_))
}

fn is_optimistic(status: ExecutionStatus) -> bool {
    matches!(status, ExecutionStatus::Optimistic(_))
}
