#![cfg(all(feature = "spec-minimal", not(debug_assertions)))]

use beacon_chain::test_utils::{BeaconChainHarness, EphemeralHarnessType};
use std::sync::Arc;
use types::*;
type E = MinimalEthSpec;

/// Run separately: installs the process-wide observer and optionally exports a native SDK
/// capture to the test receiver at PQ_CL_NATIVE_TEST_ENDPOINT.
#[tokio::test]
async fn pq_cl_native_import_execution_and_cached_replay() {
    use execution_layer::{PayloadStatusV1, PayloadStatusV1Status};
    use std::time::Duration;
    let spec = Arc::new(ForkName::Pq.make_genesis_spec(E::default_spec()));
    let harness = BeaconChainHarness::<EphemeralHarnessType<E>>::builder(E::default())
        .spec(spec.clone())
        .deterministic_keypairs(E::slots_per_epoch() as usize)
        .fresh_ephemeral_store()
        .mock_execution_layer()
        .mock_execution_layer_all_payloads_valid()
        .build();
    let endpoint =
        std::env::var("PQ_CL_NATIVE_TEST_ENDPOINT").unwrap_or_else(|_| "http://127.0.0.1:1".into());
    let mut config =
        pq_measurement::Config::new(endpoint, "native-test", "test", serde_json::json!({}))
            .unwrap();
    config.pq_enabled = false;
    config.cl_context_data = Some(pq_measurement::cl::context(
        &format!(
            "{:#x}",
            harness.get_current_state().genesis_validators_root()
        ),
        0,
        spec.get_slot_duration(),
        "native-test",
        "native-test",
        true,
    ));
    let recorder = pq_measurement::Recorder::start(config).unwrap();
    pq_measurement::install_global(recorder.clone())
        .map_err(|_| "already initialized")
        .unwrap();
    let count = || {
        recorder
            .snapshot()
            .families
            .into_iter()
            .find(|(name, _)| *name == "eth.cl.object_stage")
            .unwrap()
            .1
            .generated
    };
    let slot = Slot::new(1);
    let (contents, state) = harness
        .make_pq_block(harness.get_current_state(), slot, &[])
        .await;
    let block_root = contents.0.canonical_root();
    let envelope = Arc::new(harness.make_pq_envelope(&contents.0, &state));
    harness
        .process_block(slot, block_root, contents)
        .await
        .unwrap();
    assert_eq!(count(), 1, "native block commit");
    let chain = &harness.chain;
    let first = chain
        .verify_pq_envelope_for_rpc(envelope.clone())
        .await
        .unwrap();
    let duplicate = chain
        .verify_pq_envelope_for_rpc(envelope.clone())
        .await
        .unwrap();
    let rejected = chain
        .verify_pq_envelope_for_rpc(envelope.clone())
        .await
        .unwrap();
    let mock = &harness.mock_execution_layer.as_ref().unwrap().server;
    let hash = envelope.message.payload.block_hash;
    // ACCEPTED remains distinct in telemetry while import is legitimately optimistic.
    mock.set_new_payload_status(
        hash,
        PayloadStatusV1 {
            status: PayloadStatusV1Status::Accepted,
            latest_valid_hash: None,
            validation_error: None,
            inclusion_list_satisfied: None,
        },
    );
    chain.process_verified_pq_envelope(first).await.unwrap();
    assert_eq!(
        count(),
        4,
        "EL + DA transition + optimistic envelope import"
    );
    mock.set_new_payload_status(
        hash,
        PayloadStatusV1 {
            status: PayloadStatusV1Status::Valid,
            latest_valid_hash: Some(hash),
            validation_error: None,
            inclusion_list_satisfied: None,
        },
    );
    chain.process_verified_pq_envelope(duplicate).await.unwrap();
    assert_eq!(count(), 5, "new real EL result, no fresh cached DA/import");
    mock.set_new_payload_status(
        hash,
        PayloadStatusV1 {
            status: PayloadStatusV1Status::InvalidBlockHash,
            latest_valid_hash: None,
            validation_error: Some("test rejection".into()),
            inclusion_list_satisfied: None,
        },
    );
    assert!(chain.process_verified_pq_envelope(rejected).await.is_err());
    assert_eq!(count(), 6, "rejected logical EL result is retained");
    assert!(recorder.shutdown(Duration::from_secs(3)).await);
}
