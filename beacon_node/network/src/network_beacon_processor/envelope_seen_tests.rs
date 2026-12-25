//! Regression tests for clearing the gossip envelope seen-cache after import failure.
#![cfg(test)]

use super::{InvalidBlockStorage, NetworkBeaconProcessor};
use beacon_chain::payload_envelope_verification::{EnvelopeError, EnvelopeSource};
use beacon_chain::test_utils::{BeaconChainHarness, EphemeralHarnessType, fork_name_from_env};
use beacon_processor::{BeaconProcessorConfig, BeaconProcessorSend, DuplicateCache};
use enr::CombinedKey;
use lighthouse_network::{
    MessageId, NetworkConfig, NetworkGlobals, PeerId,
    rpc::methods::{MetaData, MetaDataV2},
};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::mpsc;
use types::{SignedExecutionPayloadEnvelope, Slot, Spec};

type E = Spec;
type T = EphemeralHarnessType<E>;

struct EnvelopeImportRig {
    harness: BeaconChainHarness<T>,
    processor: Arc<NetworkBeaconProcessor<T>>,
    envelope: Arc<SignedExecutionPayloadEnvelope<E>>,
    block_root: types::Hash256,
    slot: Slot,
    builder_index: u64,
}

impl EnvelopeImportRig {
    async fn new() -> Option<Self> {
        if !fork_name_from_env().is_some_and(|f| f.gloas_enabled()) {
            return None;
        }

        let harness = BeaconChainHarness::builder(E::default())
            .default_spec()
            .deterministic_keypairs(64)
            .fresh_ephemeral_store()
            .mock_execution_layer()
            .build();

        harness.extend_to_slot(Slot::new(1)).await;

        let state = harness.get_current_state();
        let slot = Slot::new(2);
        harness.advance_slot();
        let (block_contents, opt_envelope, _) = harness.make_block_with_envelope(state, slot).await;
        let block_root = block_contents.0.canonical_root();
        harness
            .process_block(slot, block_root, block_contents)
            .await
            .expect("block should be processed");

        let envelope = Arc::new(opt_envelope.expect("Gloas block should produce an envelope"));
        let builder_index = envelope.message.builder_index;

        let spec = harness.spec.clone();
        let (network_tx, _network_rx) = mpsc::unbounded_channel();
        let (sync_tx, _sync_rx) = mpsc::unbounded_channel();
        let (beacon_processor_tx, _beacon_processor_rx) =
            mpsc::channel(BeaconProcessorConfig::default().max_work_event_queue_len);

        let meta_data = MetaData::V2(MetaDataV2 {
            seq_number: 0,
            attnets: Default::default(),
            syncnets: Default::default(),
        });
        let enr_key = CombinedKey::generate_secp256k1();
        let enr = enr::Enr::builder().build(&enr_key).unwrap();
        let network_globals = Arc::new(NetworkGlobals::new(
            enr,
            meta_data,
            vec![],
            false,
            Arc::new(NetworkConfig::default()),
            spec,
        ));

        let processor = Arc::new(NetworkBeaconProcessor {
            beacon_processor_send: BeaconProcessorSend(beacon_processor_tx),
            duplicate_cache: DuplicateCache::default(),
            chain: harness.chain.clone(),
            network_tx,
            sync_tx,
            network_globals,
            invalid_block_storage: InvalidBlockStorage::Disabled,
            executor: harness.runtime.task_executor.clone(),
        });

        Some(Self {
            harness,
            processor,
            envelope,
            block_root,
            slot,
            builder_index,
        })
    }

    async fn process_gossip_envelope(&self) {
        self.processor
            .clone()
            .process_gossip_execution_payload_envelope(
                MessageId::new(&[]),
                PeerId::random(),
                self.envelope.clone(),
                Duration::from_secs(0),
            )
            .await;
    }

    fn envelope_is_seen(&self) -> bool {
        self.harness
            .chain
            .observed_payload_envelopes
            .envelope_has_been_observed(self.slot, self.block_root, self.builder_index)
    }

    async fn gossip_verify_again(&self) -> Result<(), EnvelopeError> {
        self.harness
            .chain
            .verify_envelope_for_gossip(self.envelope.clone(), EnvelopeSource::Gossip)
            .await
            .map(|_| ())
    }
}

/// An envelope that passes gossip verification but is rejected as invalid at import must not
/// keep the `(slot, block_root, builder_index)` seen mark, so a later envelope from the same
/// builder is not ignored as a duplicate.
#[tokio::test]
async fn invalid_envelope_import_clears_seen_mark() {
    let Some(rig) = EnvelopeImportRig::new().await else {
        return;
    };

    rig.harness
        .mock_execution_layer
        .as_ref()
        .expect("mock execution layer")
        .server
        .all_payloads_invalid_block_hash_on_new_payload();

    rig.process_gossip_envelope().await;

    assert!(
        !rig.envelope_is_seen(),
        "invalid envelope import must clear the gossip seen mark"
    );
    rig.gossip_verify_again()
        .await
        .expect("a subsequent envelope for the same builder must not be rejected as already seen");
}

/// A node-side import failure (EL request error) must keep the seen mark so gossip does not
/// reprocess the same envelope.
#[tokio::test]
async fn node_side_envelope_import_error_keeps_seen_mark() {
    let Some(rig) = EnvelopeImportRig::new().await else {
        return;
    };

    let block_hash = rig.envelope.message.payload.block_hash;
    rig.harness
        .mock_execution_layer
        .as_ref()
        .expect("mock execution layer")
        .server
        .set_new_payload_error(block_hash, "execution layer timeout".to_string());

    rig.process_gossip_envelope().await;

    assert!(
        rig.envelope_is_seen(),
        "node-side envelope import error must keep the gossip seen mark"
    );
    let result = rig.gossip_verify_again().await;
    assert!(
        matches!(result, Err(EnvelopeError::EnvelopeAlreadySeen { .. })),
        "a subsequent envelope must still be ignored as already seen, got {result:?}"
    );
}
