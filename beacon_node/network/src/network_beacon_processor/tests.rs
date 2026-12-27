#![cfg(not(debug_assertions))] // Tests are too slow in debug.
#![cfg(test)]

use crate::{
    network_beacon_processor::{
        ChainSegmentProcessId, DuplicateCache, InvalidBlockStorage, NetworkBeaconProcessor,
    },
    service::NetworkMessage,
    sync::manager::BlockProcessType,
};
use beacon_chain::block_verification_types::LookupBlock;
use beacon_chain::custody_context::NodeCustodyType;
use beacon_chain::data_column_verification::GossipVerifiedDataColumn;
use beacon_chain::kzg_utils::{
    blobs_to_data_column_sidecars, blobs_to_data_column_sidecars_gloas,
    min_columns_for_reconstruction,
};
use beacon_chain::observed_data_sidecars::DoNotObserve;
use beacon_chain::test_utils::{
    AttestationStrategy, BeaconChainHarness, BlockStrategy, EphemeralHarnessType, get_kzg,
    pooled_payload_attestation_bits, ptc_seats, test_spec,
};
use beacon_chain::{BeaconChain, ChainConfig, WhenSlotSkipped};
use beacon_processor::{work_reprocessing_queue::*, *};
use enr::{self, CombinedKey};
use itertools::Itertools;
use libp2p::gossipsub::MessageAcceptance;
use lighthouse_network::rpc::InboundRequestId;
use lighthouse_network::rpc::methods::{
    BlobsByRangeRequest, BlobsByRootRequest, BlocksByHeadRequest, DataColumnsByRangeRequest,
    MetaDataV3, PayloadEnvelopesByRangeRequest, PayloadEnvelopesByRootRequest,
};
use lighthouse_network::{
    Client, MessageId, NetworkConfig, NetworkGlobals, PeerId, Response,
    rpc::methods::{MetaData, MetaDataV2},
    types::{EnrAttestationBitfield, EnrSyncCommitteeBitfield},
};
use matches::assert_matches;
use slot_clock::SlotClock;
use ssz_types::RuntimeVariableList;
use std::collections::HashSet;
use std::iter::Iterator;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::mpsc;
use types::{
    AttesterSlashing, ChainSpec, DataColumnSidecar, DataColumnSidecarList, DataColumnSubnetId,
    Domain, Epoch, EthSpec, Hash256, PayloadAttestationData, PayloadAttestationMessage,
    ProposerSlashing, SignedAggregateAndProof, SignedBeaconBlock, SignedExecutionPayloadEnvelope,
    SignedRoot, SignedVoluntaryExit, SingleAttestation, Slot, Spec, SubnetId, data::BlobIdentifier,
};

type E = Spec;
type T = EphemeralHarnessType<E>;

const SLOTS_PER_EPOCH: u64 = Spec::SLOTS_PER_EPOCH as u64;
const VALIDATOR_COUNT: usize = SLOTS_PER_EPOCH as usize;
const SMALL_CHAIN: u64 = 2;
const LONG_CHAIN: u64 = SLOTS_PER_EPOCH * 2;

const SEQ_NUMBER: u64 = 0;

/// The default time to wait for `BeaconProcessor` events.
const STANDARD_TIMEOUT: Duration = Duration::from_secs(10);

/// Provides utilities for testing the `BeaconProcessor`.
struct TestRig {
    chain: Arc<BeaconChain<T>>,
    next_block: Arc<SignedBeaconBlock<E>>,
    next_block_envelope: Option<Arc<SignedExecutionPayloadEnvelope<E>>>,
    next_data_columns: Option<DataColumnSidecarList<E>>,
    attestations: Vec<(SingleAttestation, SubnetId)>,
    next_block_attestations: Vec<(SingleAttestation, SubnetId)>,
    next_block_aggregate_attestations: Vec<SignedAggregateAndProof<E>>,
    attester_slashing: AttesterSlashing<E>,
    proposer_slashing: ProposerSlashing,
    voluntary_exit: SignedVoluntaryExit,
    beacon_processor_tx: BeaconProcessorSend<E>,
    work_journal_rx: mpsc::Receiver<&'static str>,
    network_rx: mpsc::UnboundedReceiver<NetworkMessage<E>>,
    sync_rx: mpsc::UnboundedReceiver<crate::sync::SyncMessage<E>>,
    duplicate_cache: DuplicateCache,
    network_beacon_processor: Arc<NetworkBeaconProcessor<T>>,
    _harness: BeaconChainHarness<T>,
}

/// This custom drop implementation ensures that we shut down the tokio runtime gracefully. Without
/// it, tests will hang indefinitely.
impl Drop for TestRig {
    fn drop(&mut self) {
        // Causes the beacon processor to shutdown.
        let len = BeaconProcessorConfig::default().max_work_event_queue_len;
        self.beacon_processor_tx = BeaconProcessorSend(mpsc::channel(len).0);
    }
}

pub struct TestRigParams {
    chain_length: u64,
    beacon_processor_config: BeaconProcessorConfig,
    node_custody_type: NodeCustodyType,
    generate_blobs: bool,
    enable_partial_columns: bool,
    spec: ChainSpec,
}

impl TestRig {
    pub async fn new(chain_length: u64) -> Self {
        // This allows for testing voluntary exits without building out a massive chain.
        let mut spec = test_spec::<E>();
        spec.shard_committee_period = 2;
        Self::new_parametric(TestRigParams {
            chain_length,
            beacon_processor_config: BeaconProcessorConfig::default(),
            node_custody_type: NodeCustodyType::Fullnode,
            generate_blobs: true,
            enable_partial_columns: true,
            spec,
        })
        .await
    }

    pub async fn new_supernode(chain_length: u64) -> Self {
        // This allows for testing voluntary exits without building out a massive chain.
        let mut spec = test_spec::<E>();
        spec.shard_committee_period = 2;
        Self::new_parametric(TestRigParams {
            chain_length,
            beacon_processor_config: BeaconProcessorConfig::default(),
            node_custody_type: NodeCustodyType::Supernode,
            generate_blobs: true,
            enable_partial_columns: true,
            spec,
        })
        .await
    }

    pub async fn new_with_skip_slots(chain_length: u64, skip_slots: &HashSet<u64>) -> Self {
        let mut spec = test_spec::<E>();
        spec.shard_committee_period = 2;
        Self::new_parametric_with_skip_slots(chain_length, skip_slots, spec).await
    }

    pub async fn new_parametric_with_skip_slots(
        chain_length: u64,
        skip_slots: &HashSet<u64>,
        spec: ChainSpec,
    ) -> Self {
        let spec = Arc::new(spec);
        let beacon_processor_config = BeaconProcessorConfig::default();
        let harness = BeaconChainHarness::builder(E::default())
            .spec(spec.clone())
            .deterministic_keypairs(VALIDATOR_COUNT)
            .fresh_ephemeral_store()
            .mock_execution_layer()
            .node_custody_type(NodeCustodyType::Fullnode)
            .chain_config(<_>::default())
            .build();

        // Ensure every block has at least one blob so blocks reliably have data columns.
        harness
            .mock_execution_layer
            .as_ref()
            .unwrap()
            .server
            .execution_block_generator()
            .set_min_blob_count(1);

        harness.advance_slot();

        for slot in 1..=chain_length {
            if !skip_slots.contains(&slot) {
                harness
                    .extend_chain(
                        1,
                        BlockStrategy::OnCanonicalHead,
                        AttestationStrategy::AllValidators,
                    )
                    .await;
            }

            harness.advance_slot();
        }

        Self::from_harness(harness, beacon_processor_config, spec).await
    }

    pub async fn new_parametric(params: TestRigParams) -> Self {
        let TestRigParams {
            chain_length,
            beacon_processor_config,
            node_custody_type,
            generate_blobs,
            enable_partial_columns,
            spec,
        } = params;

        let spec = Arc::new(spec);
        let harness = BeaconChainHarness::builder(E::default())
            .spec(spec.clone())
            .deterministic_keypairs(VALIDATOR_COUNT)
            .fresh_ephemeral_store()
            .mock_execution_layer()
            .node_custody_type(node_custody_type)
            .chain_config(ChainConfig {
                enable_partial_columns,
                ..ChainConfig::default()
            })
            .build();

        harness
            .execution_block_generator()
            .set_generate_blobs(generate_blobs);

        harness.advance_slot();

        for _ in 0..chain_length {
            harness
                .extend_chain(
                    1,
                    BlockStrategy::OnCanonicalHead,
                    AttestationStrategy::AllValidators,
                )
                .await;

            harness.advance_slot();
        }

        Self::from_harness(harness, beacon_processor_config, spec).await
    }

    async fn from_harness(
        harness: BeaconChainHarness<T>,
        beacon_processor_config: BeaconProcessorConfig,
        spec: Arc<ChainSpec>,
    ) -> Self {
        let head = harness.chain.head_snapshot();

        assert_eq!(
            harness.chain.slot().unwrap(),
            head.beacon_block.slot() + 1,
            "precondition: current slot is one after head"
        );

        // Ensure there is a blob in the next block. Required for some tests.
        harness
            .mock_execution_layer
            .as_ref()
            .unwrap()
            .server
            .execution_block_generator()
            .set_min_blob_count(1);
        let (next_block_tuple, next_block_envelope, next_state) = harness
            .make_block_with_envelope(head.beacon_state.clone(), harness.chain.slot().unwrap())
            .await;

        let head_state_root = head.beacon_state_root();
        let attestations = harness
            .get_single_attestations(
                &AttestationStrategy::AllValidators,
                &head.beacon_state,
                head_state_root,
                head.beacon_block_root,
                harness.chain.slot().unwrap(),
            )
            .into_iter()
            .flatten()
            .collect::<Vec<_>>();

        assert!(
            !attestations.is_empty(),
            "precondition: attestations for testing"
        );

        let next_block_attestations = harness
            .get_single_attestations(
                &AttestationStrategy::AllValidators,
                &next_state,
                next_block_tuple.0.state_root(),
                next_block_tuple.0.canonical_root(),
                next_block_tuple.0.slot(),
            )
            .into_iter()
            .flatten()
            .collect::<Vec<_>>();

        let next_block_aggregate_attestations = harness
            .make_attestations(
                &harness.get_all_validators(),
                &next_state,
                next_block_tuple.0.state_root(),
                next_block_tuple.0.canonical_root().into(),
                next_block_tuple.0.slot(),
            )
            .into_iter()
            .filter_map(|(_, aggregate_opt)| aggregate_opt)
            .collect::<Vec<_>>();

        assert!(
            !next_block_attestations.is_empty(),
            "precondition: attestation for next block are not empty"
        );

        let attester_slashing = harness.make_attester_slashing(vec![0, 1]);
        let proposer_slashing = harness.make_proposer_slashing(2);
        let voluntary_exit = harness.make_voluntary_exit(3, harness.chain.epoch().unwrap());

        let chain = harness.chain.clone();

        let (network_tx, network_rx) = mpsc::unbounded_channel();

        let BeaconProcessorChannels {
            beacon_processor_tx,
            beacon_processor_rx,
        } = BeaconProcessorChannels::new(&beacon_processor_config);

        let (sync_tx, sync_rx) = mpsc::unbounded_channel();

        // Default metadata
        let meta_data = if spec.is_peer_das_scheduled() {
            MetaData::V3(MetaDataV3 {
                seq_number: SEQ_NUMBER,
                attnets: EnrAttestationBitfield::<E>::default(),
                syncnets: EnrSyncCommitteeBitfield::<E>::default(),
                custody_group_count: spec.custody_requirement,
            })
        } else {
            MetaData::V2(MetaDataV2 {
                seq_number: SEQ_NUMBER,
                attnets: EnrAttestationBitfield::<E>::default(),
                syncnets: EnrSyncCommitteeBitfield::<E>::default(),
            })
        };

        let enr_key = CombinedKey::generate_secp256k1();
        let enr = enr::Enr::builder().build(&enr_key).unwrap();
        // The chain and the network must agree on whether partial columns are enabled.
        let mut network_config = NetworkConfig::default();
        network_config.enable_partial_columns = harness.chain.config.enable_partial_columns;
        let network_config = Arc::new(network_config);
        let network_globals = Arc::new(NetworkGlobals::new(
            enr,
            meta_data,
            vec![],
            false,
            network_config,
            spec,
        ));

        let executor = harness.runtime.task_executor.clone();

        let (work_journal_tx, work_journal_rx) = mpsc::channel(16_364);

        let duplicate_cache = DuplicateCache::default();
        let network_beacon_processor = NetworkBeaconProcessor {
            beacon_processor_send: beacon_processor_tx.clone(),
            duplicate_cache: duplicate_cache.clone(),
            chain: harness.chain.clone(),
            network_tx,
            sync_tx,
            network_globals: network_globals.clone(),
            invalid_block_storage: InvalidBlockStorage::Disabled,
            executor: executor.clone(),
        };
        let network_beacon_processor = Arc::new(network_beacon_processor);

        let beacon_processor = BeaconProcessor {
            network_globals: network_globals.clone(),
            executor,
            current_workers: 0,
            config: beacon_processor_config,
        }
        .spawn_manager(
            beacon_processor_rx,
            Some(work_journal_tx),
            harness.chain.slot_clock.clone(),
            chain.spec.maximum_gossip_clock_disparity(),
            BeaconProcessorQueueLengths::from_state(
                &chain.canonical_head.cached_head().snapshot.beacon_state,
                &chain.spec,
            )
            .unwrap(),
        );

        assert!(beacon_processor.is_ok());
        let block = next_block_tuple.0;
        let data_columns = if let Some((kzg_proofs, blobs)) = next_block_tuple.1 {
            if chain.spec.is_peer_das_enabled_for_epoch(block.epoch()) {
                let kzg = get_kzg(&chain.spec);
                let epoch = block.slot().epoch(E::slots_per_epoch());
                let sampling_indices = chain.custody_context.sampling_columns_for_epoch(epoch);
                let custody_columns: DataColumnSidecarList<E> = blobs_to_data_column_sidecars(
                    &blobs.iter().collect_vec(),
                    kzg_proofs.clone().into_iter().collect_vec(),
                    &block,
                    &kzg,
                    &chain.spec,
                )
                .unwrap()
                .into_iter()
                .filter(|c| sampling_indices.contains(c.index()))
                .collect::<Vec<_>>();

                Some(custody_columns)
            } else {
                None
            }
        } else {
            None
        };

        Self {
            chain,
            next_block: block,
            next_block_envelope: next_block_envelope.map(Arc::new),
            next_data_columns: data_columns,
            attestations,
            next_block_attestations,
            next_block_aggregate_attestations,
            attester_slashing,
            proposer_slashing: proposer_slashing.into(),
            voluntary_exit,
            beacon_processor_tx,
            work_journal_rx,
            network_rx,
            sync_rx,
            duplicate_cache,
            network_beacon_processor,
            _harness: harness,
        }
    }

    pub async fn recompute_head(&self) {
        self.chain.recompute_head_at_current_slot().await
    }

    pub fn head_root(&self) -> Hash256 {
        self.chain.head_snapshot().beacon_block_root
    }

    /// Wait for the head to become `expected`. Delayed data column reconstruction can import
    /// a block on a separate work item, so the head update is not synchronous with the
    /// gossip work journal.
    pub async fn wait_for_head_root(&self, expected: Hash256) {
        let result = tokio::time::timeout(STANDARD_TIMEOUT, async {
            while self.head_root() != expected {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await;
        assert!(
            result.is_ok(),
            "timed out waiting for the block to be imported and become head"
        );
    }

    pub fn enqueue_gossip_block(&self) {
        self.network_beacon_processor
            .send_gossip_beacon_block(
                junk_message_id(),
                junk_peer_id(),
                Client::default(),
                self.next_block.clone(),
                Duration::from_secs(0),
            )
            .unwrap();
    }

    pub fn enqueue_gossip_envelope(&self) {
        let envelope = self
            .next_block_envelope
            .as_ref()
            .expect("the next block should have an envelope post-Gloas");
        self.network_beacon_processor
            .send_gossip_execution_payload(
                junk_message_id(),
                junk_peer_id(),
                Box::new(envelope.as_ref().clone()),
                Duration::from_secs(0),
            )
            .unwrap();
    }

    pub fn enqueue_gossip_data_columns(&self, col_index: usize) {
        if let Some(data_columns) = self.next_data_columns.as_ref() {
            self.enqueue_gossip_data_column(data_columns.get(col_index).unwrap().clone());
        }
    }

    pub fn enqueue_gossip_data_column(&self, data_column: Arc<DataColumnSidecar<E>>) {
        self.network_beacon_processor
            .send_gossip_data_column_sidecar(
                junk_message_id(),
                junk_peer_id(),
                DataColumnSubnetId::from_column_index(*data_column.index(), &self.chain.spec),
                data_column,
                Duration::from_secs(0),
                true,
            )
            .unwrap();
    }

    /// The data columns of `next_block` that this node samples. Post-Gloas the harness does not
    /// return the blobs with the block, so the columns are built from the blobs held by the mock
    /// EL.
    pub fn next_block_sampling_columns(&self) -> DataColumnSidecarList<E> {
        let Ok(bid) = self.next_block.message().body().execution_payload_bid() else {
            return self.next_data_columns.clone().unwrap_or_default();
        };
        let blobs = self
            ._harness
            .execution_block_generator()
            .blobs_bundles
            .values()
            .find(|bundle| {
                bundle
                    .commitments
                    .iter()
                    .eq(bid.blob_kzg_commitments.iter())
            })
            .expect("the mock EL should hold the blobs of the next block")
            .blobs
            .clone();
        let sampling_indices = self
            .chain
            .custody_context
            .sampling_columns_for_epoch(self.next_block.epoch());
        blobs_to_data_column_sidecars_gloas(
            &blobs.iter().collect::<Vec<_>>(),
            self.next_block.canonical_root(),
            self.next_block.slot(),
            &self.chain.kzg,
            &self.chain.spec,
        )
        .expect("should build Gloas data columns")
        .into_iter()
        .filter(|column| sampling_indices.contains(column.index()))
        .collect()
    }

    pub fn enqueue_lookup_block(&self) {
        let block_root = self.next_block.canonical_root();
        self.network_beacon_processor
            .send_lookup_beacon_block(
                junk_peer_id(),
                block_root,
                LookupBlock::new(block_root, self.next_block.clone()),
                BlockProcessType::SingleBlock { id: 0 },
            )
            .unwrap();
    }

    pub fn enqueue_single_lookup_block(&self) {
        let block_root = self.next_block.canonical_root();
        self.network_beacon_processor
            .send_lookup_beacon_block(
                junk_peer_id(),
                block_root,
                LookupBlock::new(block_root, self.next_block.clone()),
                BlockProcessType::SingleBlock { id: 1 },
            )
            .unwrap();
    }

    pub fn enqueue_single_lookup_rpc_data_columns(&self) {
        if let Some(data_columns) = self.next_data_columns.clone() {
            self.network_beacon_processor
                .send_rpc_custody_columns(
                    self.next_block.canonical_root(),
                    data_columns,
                    BlockProcessType::SingleCustodyColumn(1),
                )
                .unwrap();
        }
    }

    fn processor_with_reprocess_receiver(
        &self,
    ) -> (Arc<NetworkBeaconProcessor<T>>, mpsc::Receiver<WorkEvent<E>>) {
        let (beacon_processor_tx, beacon_processor_rx) = mpsc::channel(8);
        let (network_tx, _network_rx) = mpsc::unbounded_channel();
        let (sync_tx, _sync_rx) = mpsc::unbounded_channel();
        let processor = Arc::new(NetworkBeaconProcessor {
            beacon_processor_send: BeaconProcessorSend(beacon_processor_tx),
            duplicate_cache: DuplicateCache::default(),
            chain: self.chain.clone(),
            network_tx,
            sync_tx,
            network_globals: self.network_beacon_processor.network_globals.clone(),
            invalid_block_storage: InvalidBlockStorage::Disabled,
            executor: self.network_beacon_processor.executor.clone(),
        });
        (processor, beacon_processor_rx)
    }

    pub fn enqueue_blobs_by_range_request(&self, start_slot: u64, count: u64) {
        self.network_beacon_processor
            .send_blobs_by_range_request(
                PeerId::random(),
                InboundRequestId::new_unchecked(42, 24),
                BlobsByRangeRequest { start_slot, count },
            )
            .unwrap();
    }

    pub fn enqueue_blocks_by_head_request(&self, beacon_root: Hash256, count: u64) {
        self.network_beacon_processor
            .send_blocks_by_head_request(
                PeerId::random(),
                InboundRequestId::new_unchecked(42, 24),
                BlocksByHeadRequest { beacon_root, count },
            )
            .unwrap();
    }

    pub fn enqueue_blobs_by_root_request(&self, blob_ids: RuntimeVariableList<BlobIdentifier>) {
        self.network_beacon_processor
            .send_blobs_by_roots_request(
                PeerId::random(),
                InboundRequestId::new_unchecked(42, 24),
                BlobsByRootRequest { blob_ids },
            )
            .unwrap();
    }

    pub fn enqueue_data_columns_by_range_request(&self, count: u64, columns: Vec<u64>) {
        self.network_beacon_processor
            .send_data_columns_by_range_request(
                PeerId::random(),
                InboundRequestId::new_unchecked(42, 24),
                DataColumnsByRangeRequest {
                    start_slot: 0,
                    count,
                    columns,
                },
            )
            .unwrap();
    }

    pub fn enqueue_payload_envelopes_by_range_request(&self, start_slot: u64, count: u64) {
        self.network_beacon_processor
            .send_payload_envelopes_by_range_request(
                PeerId::random(),
                InboundRequestId::new_unchecked(42, 24),
                PayloadEnvelopesByRangeRequest { start_slot, count },
            )
            .unwrap();
    }

    pub fn enqueue_payload_envelopes_by_root_request(
        &self,
        beacon_block_roots: RuntimeVariableList<Hash256>,
    ) {
        self.network_beacon_processor
            .send_payload_envelopes_by_roots_request(
                PeerId::random(),
                InboundRequestId::new_unchecked(42, 24),
                PayloadEnvelopesByRootRequest { beacon_block_roots },
            )
            .unwrap();
    }

    pub fn enqueue_backfill_batch(&self, epoch: Epoch) {
        self.network_beacon_processor
            .send_chain_segment(
                ChainSegmentProcessId::BackSyncBatchId(epoch),
                Vec::default(),
            )
            .unwrap();
    }

    pub fn enqueue_unaggregated_attestation(&self) {
        let (attestation, subnet_id) = self.attestations.first().unwrap().clone();
        self.network_beacon_processor
            .send_unaggregated_attestation(
                junk_message_id(),
                junk_peer_id(),
                attestation,
                subnet_id,
                true,
                Duration::from_secs(0),
            )
            .unwrap();
    }

    pub fn enqueue_gossip_attester_slashing(&self) {
        self.network_beacon_processor
            .send_gossip_attester_slashing(
                junk_message_id(),
                junk_peer_id(),
                Box::new(self.attester_slashing.clone()),
            )
            .unwrap();
    }

    pub fn enqueue_gossip_proposer_slashing(&self) {
        self.network_beacon_processor
            .send_gossip_proposer_slashing(
                junk_message_id(),
                junk_peer_id(),
                Box::new(self.proposer_slashing.clone()),
            )
            .unwrap();
    }

    pub fn enqueue_gossip_voluntary_exit(&self) {
        self.network_beacon_processor
            .send_gossip_voluntary_exit(
                junk_message_id(),
                junk_peer_id(),
                Box::new(self.voluntary_exit.clone()),
            )
            .unwrap();
    }

    pub fn enqueue_next_block_unaggregated_attestation(&self) {
        let (attestation, subnet_id) = self.next_block_attestations.first().unwrap().clone();
        self.network_beacon_processor
            .send_unaggregated_attestation(
                junk_message_id(),
                junk_peer_id(),
                attestation,
                subnet_id,
                true,
                Duration::from_secs(0),
            )
            .unwrap();
    }

    pub fn enqueue_next_block_aggregated_attestation(&self) {
        let aggregate = self
            .next_block_aggregate_attestations
            .first()
            .unwrap()
            .clone();
        self.network_beacon_processor
            .send_aggregated_attestation(
                junk_message_id(),
                junk_peer_id(),
                aggregate,
                Duration::from_secs(0),
            )
            .unwrap();
    }

    /// A valid payload attestation message for `next_block`, signed by the first member of the
    /// PTC for its slot.
    pub fn make_next_block_payload_attestation(&self) -> PayloadAttestationMessage {
        let slot = self.next_block.slot();
        let beacon_block_root = self.next_block.canonical_root();
        let head = self.chain.canonical_head.cached_head();
        let state = &head.snapshot.beacon_state;

        let ptc = state
            .get_ptc(slot, &self.chain.spec)
            .expect("should get PTC");
        let validator_index = *ptc.0.first().expect("PTC should not be empty") as u64;

        let data = PayloadAttestationData {
            beacon_block_root,
            slot,
            payload_present: true,
            blob_data_available: true,
        };
        let domain = self.chain.spec.get_domain(
            slot.epoch(E::slots_per_epoch()),
            Domain::PTCAttester,
            &state.fork(),
            state.genesis_validators_root(),
        );
        let signature = self._harness.validator_keypairs[validator_index as usize]
            .sk
            .sign(data.signing_root(domain));

        PayloadAttestationMessage {
            validator_index,
            data,
            signature,
        }
    }

    pub fn enqueue_payload_attestation(&self, message: PayloadAttestationMessage) {
        self.network_beacon_processor
            .send_gossip_payload_attestation(junk_message_id(), junk_peer_id(), Box::new(message))
            .unwrap();
    }

    /// Assert that the `BeaconProcessor` doesn't produce any events in the given `duration`.
    pub async fn assert_no_events_for(&mut self, duration: Duration) {
        tokio::select! {
            _ = tokio::time::sleep(duration) => (),
            event = self.work_journal_rx.recv() => panic!(
                "received {:?} within {:?} when expecting no events",
                event,
                duration
            ),
        }
    }

    /// Checks that the `BeaconProcessor` event journal contains the `expected` events in the given
    /// order with a matching number of `WORKER_FREED` events in between. `NOTHING_TO_DO` events
    /// are ignored.
    ///
    /// Given the described logic, `expected` must not contain `WORKER_FREED` or `NOTHING_TO_DO`
    /// events.
    pub async fn assert_event_journal_contains_ordered(&mut self, expected: &[WorkType]) {
        let expected = expected
            .iter()
            .map(|ev| ev.into())
            .collect::<Vec<&'static str>>();

        let mut events = Vec::with_capacity(expected.len());
        let mut worker_freed_remaining = expected.len();

        let drain_future = async {
            loop {
                match self.work_journal_rx.recv().await {
                    Some(event) if event == WORKER_FREED => {
                        worker_freed_remaining -= 1;
                        if worker_freed_remaining == 0 {
                            // Break when all expected events are finished.
                            break;
                        }
                    }
                    Some(event) if event == NOTHING_TO_DO => {
                        // Ignore these.
                    }
                    Some(event) => {
                        events.push(event);
                    }
                    None => break,
                }
            }
        };

        // Drain the expected number of events from the channel, or time out and give up.
        tokio::select! {
            _ = tokio::time::sleep(STANDARD_TIMEOUT) => panic!(
                "Timeout ({:?}) expired waiting for events. Expected {:?} but got {:?} waiting for {} `WORKER_FREED` events.",
                STANDARD_TIMEOUT,
                expected,
                events,
                worker_freed_remaining,
            ),
            _ = drain_future => {},
        }

        assert_eq!(events, expected);
        assert_eq!(worker_freed_remaining, 0);
    }

    pub async fn assert_event_journal(&mut self, expected: &[&str]) {
        self.assert_event_journal_with_timeout(expected, STANDARD_TIMEOUT, false, false)
            .await
    }

    pub async fn assert_event_journal_completes_with_timeout(
        &mut self,
        expected: &[WorkType],
        timeout: Duration,
    ) {
        self.assert_event_journal_with_timeout(
            &expected
                .iter()
                .map(Into::<&'static str>::into)
                .chain(std::iter::once(WORKER_FREED))
                .chain(std::iter::once(NOTHING_TO_DO))
                .collect::<Vec<_>>(),
            timeout,
            false,
            false,
        )
        .await
    }

    pub async fn assert_event_journal_does_not_complete_with_timeout(
        &mut self,
        expected: &[WorkType],
        timeout: Duration,
    ) {
        self.assert_not_in_event_journal_with_timeout(
            &expected
                .iter()
                .map(Into::<&'static str>::into)
                .chain(std::iter::once(WORKER_FREED))
                .chain(std::iter::once(NOTHING_TO_DO))
                .collect::<Vec<_>>(),
            timeout,
        )
        .await
    }

    pub async fn assert_event_journal_completes(&mut self, expected: &[WorkType]) {
        self.assert_event_journal(
            &expected
                .iter()
                .map(Into::<&'static str>::into)
                .chain(std::iter::once(WORKER_FREED))
                .chain(std::iter::once(NOTHING_TO_DO))
                .collect::<Vec<_>>(),
        )
        .await
    }

    /// Assert that the `BeaconProcessor` event journal is as `expected`.
    ///
    /// ## Note
    ///
    /// We won't attempt to listen for any more than `expected.len()` events. As such, it makes sense
    /// to use the `NOTHING_TO_DO` event to ensure that execution has completed.
    pub async fn assert_event_journal_with_timeout(
        &mut self,
        expected: &[&str],
        timeout: Duration,
        ignore_worker_freed: bool,
        ignore_nothing_to_do: bool,
    ) {
        let mut events = Vec::with_capacity(expected.len());

        let drain_future = async {
            while let Some(event) = self.work_journal_rx.recv().await {
                if event == WORKER_FREED && ignore_worker_freed {
                    continue;
                }

                if event == NOTHING_TO_DO && ignore_nothing_to_do {
                    continue;
                }

                events.push(event);

                // Break as soon as we collect the desired number of events.
                if events.len() >= expected.len() {
                    break;
                }
            }
        };

        // Drain the expected number of events from the channel, or time out and give up.
        tokio::select! {
            _ = tokio::time::sleep(timeout) => panic!(
                "Timeout ({:?}) expired waiting for events. Expected {:?} but got {:?}",
                timeout,
                expected,
                events
            ),
            _ = drain_future => {},
        }

        assert_eq!(events, expected);
    }

    /// Assert that the `BeaconProcessor` event journal is not as `expected`.
    pub async fn assert_not_in_event_journal_with_timeout(
        &mut self,
        expected: &[&str],
        timeout: Duration,
    ) {
        let mut events = Vec::with_capacity(expected.len());

        let drain_future = async {
            while let Some(event) = self.work_journal_rx.recv().await {
                events.push(event);

                // Break as soon as we collect the desired number of events.
                if events.len() >= expected.len() {
                    break;
                }
            }
        };

        // Panic if we don't time out.
        tokio::select! {
            _ = tokio::time::sleep(timeout) => {},
            _ = drain_future =>  panic!(
                "Got events before timeout. Expected no events but got {:?}",
                events
            ),
        }

        assert_ne!(events, expected);
    }

    /// Listen for network messages and collect them for a specified duration or until reaching a count.
    ///
    /// Returns None if no messages were received, or Some(Vec) containing the received messages.
    ///
    /// # Arguments
    ///
    /// * `timeout` - Maximum duration to listen for messages
    /// * `count` - Optional maximum number of messages to collect before returning
    pub async fn receive_network_messages_with_timeout(
        &mut self,
        timeout: Duration,
        count: Option<usize>,
    ) -> Option<Vec<NetworkMessage<E>>> {
        let mut events = vec![];

        let timeout_future = tokio::time::sleep(timeout);
        tokio::pin!(timeout_future);

        loop {
            // Break if we've received the requested count of messages
            if let Some(target_count) = count
                && events.len() >= target_count
            {
                break;
            }

            tokio::select! {
                _ = &mut timeout_future => break,
                maybe_msg = self.network_rx.recv() => {
                    match maybe_msg {
                        Some(msg) => events.push(msg),
                        None => break, // Channel closed
                    }
                }
            }
        }

        if events.is_empty() {
            None
        } else {
            Some(events)
        }
    }
}

fn junk_peer_id() -> PeerId {
    PeerId::random()
}

fn junk_message_id() -> MessageId {
    MessageId::new(&[])
}

#[tokio::test]
async fn status_finalized_checkpoint_relevance() {
    use crate::status::ToStatusMessage;
    use crate::sync::SyncMessage;
    use lighthouse_network::rpc::{GoodbyeReason, StatusMessage};

    let mut rig = TestRig::new(SLOTS_PER_EPOCH * 4).await;
    let local = rig.chain.status_message().status_v2();
    assert!(local.finalized_epoch > Epoch::new(0));
    assert!(!local.finalized_root.is_zero());
    // At the split boundary, the historical freezer lookup cannot catch a conflict.
    assert_eq!(
        rig.chain.store.get_split_slot(),
        local.finalized_epoch.start_slot(E::slots_per_epoch())
    );

    let mut conflicting = local.clone();
    conflicting.finalized_root = Hash256::repeat_byte(0x42);
    assert_ne!(conflicting.finalized_root, local.finalized_root);

    let mut genesis = local.clone();
    genesis.finalized_epoch = Epoch::new(0);
    genesis.finalized_root = Hash256::ZERO;

    let mut ahead = conflicting.clone();
    ahead.finalized_epoch += 1;

    // Allow the ahead checkpoint to have finalized without advancing our local finality.
    rig.chain.slot_clock.set_slot(
        (ahead.finalized_epoch + 2)
            .start_slot(E::slots_per_epoch())
            .as_u64(),
    );

    let mut wrong_fork = local.clone();
    wrong_fork.fork_digest[0] ^= 1;

    for (status, admitted) in [
        (local, true),
        (conflicting, false),
        (genesis, true),
        (ahead, true),
        (wrong_fork, false),
    ] {
        let status = StatusMessage::V2(status);
        for status in [StatusMessage::V1(status.status_v1()), status] {
            let peer = junk_peer_id();
            rig.network_beacon_processor
                .process_status(peer, status.clone());
            if admitted {
                assert_matches!(
                    rig.sync_rx.try_recv(),
                    Ok(SyncMessage::AddPeer(id, info))
                        if id == peer
                            && info.finalized_epoch == *status.finalized_epoch()
                            && info.finalized_root == *status.finalized_root()
                );
                assert_matches!(
                    rig.network_rx.try_recv(),
                    Err(mpsc::error::TryRecvError::Empty)
                );
            } else {
                assert_matches!(
                    rig.network_rx.try_recv(),
                    Ok(NetworkMessage::GoodbyePeer {
                        peer_id, reason: GoodbyeReason::IrrelevantNetwork, ..
                    }) if peer_id == peer
                );
                assert_matches!(
                    rig.sync_rx.try_recv(),
                    Err(mpsc::error::TryRecvError::Empty)
                );
            }
        }
    }
}

#[tokio::test]
async fn status_unfinalized_local_chain_allows_peer() {
    use crate::status::ToStatusMessage;
    use crate::sync::SyncMessage;
    use lighthouse_network::rpc::StatusMessage;

    let mut rig = TestRig::new(SMALL_CHAIN).await;
    let mut remote = rig.chain.status_message().status_v2();
    assert_eq!(remote.finalized_epoch, Epoch::new(0));
    assert!(remote.finalized_root.is_zero());
    remote.finalized_root = Hash256::repeat_byte(0x42);

    let status = StatusMessage::V2(remote);
    for status in [StatusMessage::V1(status.status_v1()), status] {
        let peer = junk_peer_id();
        rig.network_beacon_processor.process_status(peer, status);
        assert_matches!(rig.sync_rx.try_recv(), Ok(SyncMessage::AddPeer(id, _)) if id == peer);
        assert_matches!(
            rig.network_rx.try_recv(),
            Err(mpsc::error::TryRecvError::Empty)
        );
    }
}

// Test that column reconstruction is delayed for columns that arrive
// at the beginning of the slot.
#[tokio::test]
async fn data_column_reconstruction_at_slot_start() {
    if test_spec::<E>().fulu_fork_epoch.is_none() {
        return;
    };

    let mut rig = TestRig::new_supernode(SMALL_CHAIN).await;

    let slot_start = rig
        .chain
        .slot_clock
        .start_of(rig.next_block.slot())
        .unwrap();

    rig.chain
        .slot_clock
        .set_current_time(slot_start - rig.chain.spec.maximum_gossip_clock_disparity());

    assert_eq!(
        rig.chain.slot().unwrap(),
        rig.next_block.slot() - 1,
        "chain should be at the correct slot"
    );

    let num_data_columns = rig.next_data_columns.as_ref().map(|c| c.len()).unwrap_or(0);
    for i in 0..num_data_columns {
        rig.enqueue_gossip_data_columns(i);
        rig.assert_event_journal_completes(&[WorkType::GossipDataColumnSidecar])
            .await;
    }

    if num_data_columns > 0 {
        // Reconstruction is delayed by 100ms, we should not be able to complete
        // reconstruction up to this point
        rig.assert_event_journal_does_not_complete_with_timeout(
            &[WorkType::ColumnReconstruction],
            Duration::from_millis(100),
        )
        .await;

        // We've waited at least 150ms, reconstruction can now be triggered
        rig.assert_event_journal_completes_with_timeout(
            &[WorkType::ColumnReconstruction],
            Duration::from_millis(200),
        )
        .await;
    }
}

// Test that column reconstruction happens immediately for columns that arrive at the
// reconstruction deadline.
#[tokio::test]
async fn data_column_reconstruction_at_deadline() {
    let spec = test_spec::<E>();
    // Pre-Gloas data-column path: a Gloas block carries its columns in the payload envelope, so the
    // harness produces no block-level data columns and this gossip/reconstruction flow doesn't apply.
    if spec.fulu_fork_epoch.is_none() || spec.gloas_fork_epoch.is_some() {
        return;
    };

    let mut rig = TestRig::new_supernode(SMALL_CHAIN).await;

    let slot_start = rig
        .chain
        .slot_clock
        .start_of(rig.next_block.slot())
        .unwrap();

    // We push the slot clock to 3 seconds into the slot, this is the deadline to trigger reconstruction.
    let slot_duration = rig.chain.slot_clock.slot_duration().as_millis() as u64;
    let reconstruction_deadline_millis =
        (slot_duration * RECONSTRUCTION_DEADLINE.0) / RECONSTRUCTION_DEADLINE.1;
    rig.chain
        .slot_clock
        .set_current_time(slot_start + Duration::from_millis(reconstruction_deadline_millis));

    let min_columns_for_reconstruction = min_columns_for_reconstruction::<E>();

    // Reconstruction is not scheduled while fewer than half of the columns are cached, so each
    // of these columns completes without a reconstruction event, even past the deadline.
    for i in 0..min_columns_for_reconstruction - 1 {
        rig.enqueue_gossip_data_columns(i);
        rig.assert_event_journal_completes(&[WorkType::GossipDataColumnSidecar])
            .await;
    }

    // Wait for a while, as the columns above may complete faster than a reconstruction scheduled
    // without a delay is dispatched.
    rig.assert_no_events_for(QUEUED_RECONSTRUCTION_DELAY).await;

    // The column that reaches half of the columns triggers reconstruction without a delay.
    rig.enqueue_gossip_data_columns(min_columns_for_reconstruction - 1);
    rig.assert_event_journal_contains_ordered(&[
        WorkType::GossipDataColumnSidecar,
        WorkType::ColumnReconstruction,
    ])
    .await;
}

// Test that reconstruction still runs when the columns needed for it arrive after a pause longer
// than the reconstruction delay.
#[tokio::test]
async fn data_column_reconstruction_after_gossip_pause() {
    let spec = test_spec::<E>();
    // Pre-Gloas data-column path: a Gloas block carries its columns in the payload envelope, so the
    // harness produces no block-level data columns and this gossip/reconstruction flow doesn't apply.
    if spec.fulu_fork_epoch.is_none() || spec.gloas_fork_epoch.is_some() {
        return;
    };

    let mut rig = TestRig::new_supernode(SMALL_CHAIN).await;

    let slot = rig.next_block.slot();
    let block_root = rig.next_block.canonical_root();
    let epoch = slot.epoch(E::slots_per_epoch());
    let slot_start = rig.chain.slot_clock.start_of(slot).unwrap();
    rig.chain.slot_clock.set_current_time(slot_start);

    let min_columns_for_reconstruction = min_columns_for_reconstruction::<E>();

    for i in 0..min_columns_for_reconstruction - 1 {
        rig.enqueue_gossip_data_columns(i);
        rig.assert_event_journal_completes(&[WorkType::GossipDataColumnSidecar])
            .await;
    }

    // No further column arrives for longer than the reconstruction delay. There are too few
    // columns to reconstruct, so nothing is dispatched.
    rig.assert_no_events_for(QUEUED_RECONSTRUCTION_DELAY * 2)
        .await;

    rig.enqueue_gossip_data_columns(min_columns_for_reconstruction - 1);
    rig.assert_event_journal_completes(&[WorkType::GossipDataColumnSidecar])
        .await;
    rig.assert_event_journal_completes(&[WorkType::ColumnReconstruction])
        .await;

    // Reconstruction ran, so the cache now holds every column.
    assert_eq!(
        rig.chain
            .cached_data_column_indexes(&block_root, epoch)
            .map(|indexes| indexes.len()),
        Some(E::number_of_columns())
    );
}

// Test that reconstruction runs when the columns needed for it are processed concurrently.
#[tokio::test]
async fn data_column_reconstruction_with_concurrent_columns() {
    let spec = test_spec::<E>();
    // Pre-Gloas data-column path: a Gloas block carries its columns in the payload envelope, so the
    // harness produces no block-level data columns and this gossip/reconstruction flow doesn't apply.
    if spec.fulu_fork_epoch.is_none() || spec.gloas_fork_epoch.is_some() {
        return;
    };

    let mut rig = TestRig::new_supernode(SMALL_CHAIN).await;

    let slot = rig.next_block.slot();
    let block_root = rig.next_block.canonical_root();
    let epoch = slot.epoch(E::slots_per_epoch());
    let slot_start = rig.chain.slot_clock.start_of(slot).unwrap();

    // Past the deadline reconstruction is dispatched without a delay.
    let slot_duration = rig.chain.slot_clock.slot_duration().as_millis() as u64;
    let reconstruction_deadline_millis =
        (slot_duration * RECONSTRUCTION_DEADLINE.0) / RECONSTRUCTION_DEADLINE.1;
    rig.chain
        .slot_clock
        .set_current_time(slot_start + Duration::from_millis(reconstruction_deadline_millis));

    let min_columns_for_reconstruction = min_columns_for_reconstruction::<E>();
    for i in 0..min_columns_for_reconstruction {
        rig.enqueue_gossip_data_columns(i);
    }

    // Only the column that reaches half of the columns requests reconstruction, so there is a
    // single reconstruction event after all gossip events.
    let mut expected_events: Vec<WorkType> = (0..min_columns_for_reconstruction)
        .map(|_| WorkType::GossipDataColumnSidecar)
        .collect();
    expected_events.push(WorkType::ColumnReconstruction);
    rig.assert_event_journal_contains_ordered(&expected_events)
        .await;

    // Reconstruction ran, so the cache now holds every column.
    assert_eq!(
        rig.chain
            .cached_data_column_indexes(&block_root, epoch)
            .map(|indexes| indexes.len()),
        Some(E::number_of_columns())
    );
}

// Test the column reconstruction is delayed for columns that arrive for a previous slot.
#[tokio::test]
async fn data_column_reconstruction_at_next_slot() {
    if test_spec::<E>().fulu_fork_epoch.is_none() {
        return;
    };

    let mut rig = TestRig::new_supernode(SMALL_CHAIN).await;

    let slot_start = rig
        .chain
        .slot_clock
        .start_of(rig.next_block.slot())
        .unwrap();

    rig.chain
        .slot_clock
        .set_current_time(slot_start - rig.chain.spec.maximum_gossip_clock_disparity());

    assert_eq!(
        rig.chain.slot().unwrap(),
        rig.next_block.slot() - 1,
        "chain should be at the correct slot"
    );

    // We push the slot clock to the next slot.
    rig.chain
        .slot_clock
        .set_current_time(slot_start + Duration::from_secs(12));

    let num_data_columns = rig.next_data_columns.as_ref().map(|c| c.len()).unwrap_or(0);
    for i in 0..num_data_columns {
        rig.enqueue_gossip_data_columns(i);
        rig.assert_event_journal_completes(&[WorkType::GossipDataColumnSidecar])
            .await;
    }

    if num_data_columns > 0 {
        // Since we are in the next slot reconstruction for the previous slot should be delayed again
        rig.assert_event_journal_does_not_complete_with_timeout(
            &[WorkType::ColumnReconstruction],
            Duration::from_millis(100),
        )
        .await;

        // We've waited at least 150ms, reconstruction can now be triggered
        rig.assert_event_journal_completes_with_timeout(
            &[WorkType::ColumnReconstruction],
            Duration::from_millis(200),
        )
        .await;
    }
}

/// Blocks that arrive early should be queued for later processing.
#[tokio::test]
async fn import_gossip_block_acceptably_early() {
    let mut rig = new_rig_disable_blobs_pre_fulu().await;

    let slot_start = rig
        .chain
        .slot_clock
        .start_of(rig.next_block.slot())
        .unwrap();

    rig.chain
        .slot_clock
        .set_current_time(slot_start - rig.chain.spec.maximum_gossip_clock_disparity());

    assert_eq!(
        rig.chain.slot().unwrap(),
        rig.next_block.slot() - 1,
        "chain should be at the correct slot"
    );

    rig.enqueue_gossip_block();

    rig.assert_event_journal_completes(&[WorkType::GossipBlock])
        .await;

    let num_data_columns = rig.next_data_columns.as_ref().map(|c| c.len()).unwrap_or(0);
    for i in 0..num_data_columns {
        rig.enqueue_gossip_data_columns(i);
        rig.assert_event_journal_completes(&[WorkType::GossipDataColumnSidecar])
            .await;
    }

    // Note: this section of the code is a bit race-y. We're assuming that we can set the slot clock
    // and check the head in the time between the block arrived early and when its due for
    // processing.
    //
    // If this causes issues we might be able to make the block delay queue add a longer delay for
    // processing, instead of just ADDITIONAL_QUEUED_BLOCK_DELAY. Speak to @paulhauner if this test
    // starts failing.
    rig.chain.slot_clock.set_slot(rig.next_block.slot().into());

    assert!(
        rig.head_root() != rig.next_block.canonical_root(),
        "block not yet imported"
    );

    rig.assert_event_journal_completes(&[WorkType::DelayedImportBlock])
        .await;

    assert_eq!(
        rig.head_root(),
        rig.next_block.canonical_root(),
        "block should be imported and become head"
    );
}

/// Blocks that are *too* early shouldn't get into the delay queue.
#[tokio::test]
async fn import_gossip_block_unacceptably_early() {
    let mut rig = TestRig::new(SMALL_CHAIN).await;

    let slot_start = rig
        .chain
        .slot_clock
        .start_of(rig.next_block.slot())
        .unwrap();

    rig.chain.slot_clock.set_current_time(
        slot_start - rig.chain.spec.maximum_gossip_clock_disparity() - Duration::from_millis(1),
    );

    assert_eq!(
        rig.chain.slot().unwrap(),
        rig.next_block.slot() - 1,
        "chain should be at the correct slot"
    );

    rig.enqueue_gossip_block();

    rig.assert_event_journal_completes(&[WorkType::GossipBlock])
        .await;

    // Waiting for 5 seconds is a bit arbitrary, however it *should* be long enough to ensure the
    // block isn't imported.
    rig.assert_no_events_for(Duration::from_secs(5)).await;

    assert!(
        rig.head_root() != rig.next_block.canonical_root(),
        "block should not be imported"
    );
}

/// Data columns that have already been processed but unobserved should be propagated without re-importing.
#[tokio::test]
async fn accept_processed_gossip_data_columns_without_import() {
    let spec = test_spec::<E>();
    // Pre-Gloas data-column path: a Gloas block carries its columns in the payload envelope, so the
    // harness produces no block-level data columns and this gossip flow doesn't apply.
    // TODO(gloas): re-enable this test
    if spec.fulu_fork_epoch.is_none() || spec.gloas_fork_epoch.is_some() {
        return;
    };

    let mut rig = TestRig::new(SMALL_CHAIN).await;

    // GIVEN the data columns have already been processed but unobserved.
    // 1. verify data column with `DoNotObserve` to create verified but unobserved data columns.
    // 2. put verified but unobserved data columns into the data availability cache.
    let verified_data_columns: Vec<_> = rig
        .next_data_columns
        .clone()
        .unwrap()
        .into_iter()
        .map(|data_column| {
            let subnet_id =
                DataColumnSubnetId::from_column_index(*data_column.index(), &rig.chain.spec);
            GossipVerifiedDataColumn::<_, DoNotObserve>::new(data_column, subnet_id, &rig.chain)
                .expect("should be valid data column")
        })
        .collect();

    let block_root = rig.next_block.canonical_root();
    rig.chain
        .data_availability_checker
        .put_gossip_verified_data_columns(block_root, rig.next_block.slot(), verified_data_columns)
        .expect("should put data columns into availability cache");

    // WHEN an already processed but unobserved data column is received via gossip
    rig.enqueue_gossip_data_columns(0);

    // THEN the data column should be propagated without re-importing (not sure if there's an easy way to test this)
    let network_message = rig
        .receive_network_messages_with_timeout(Duration::from_millis(100), Some(1))
        .await
        .and_then(|mut vec| vec.pop())
        .expect("should receive network messages");

    assert_matches!(
        network_message,
        NetworkMessage::ValidationResult {
            propagation_source: _,
            message_id: _,
            validation_result: MessageAcceptance::Accept,
        }
    );
}

/// Blocks that arrive on-time should be processed normally.
#[tokio::test]
async fn import_gossip_block_at_current_slot() {
    let mut rig = new_rig_disable_blobs_pre_fulu().await;

    assert_eq!(
        rig.chain.slot().unwrap(),
        rig.next_block.slot(),
        "chain should be at the correct slot"
    );

    rig.enqueue_gossip_block();

    rig.assert_event_journal_completes(&[WorkType::GossipBlock])
        .await;

    let num_data_columns = rig.next_data_columns.as_ref().map(|c| c.len()).unwrap_or(0);
    for i in 0..num_data_columns {
        rig.enqueue_gossip_data_columns(i);
        rig.assert_event_journal_completes(&[WorkType::GossipDataColumnSidecar])
            .await;
    }

    rig.wait_for_head_root(rig.next_block.canonical_root())
        .await;
}

fn fork_from_env_starts_at_fulu_or_later(spec: &ChainSpec) -> bool {
    spec.fork_name_at_slot::<E>(Slot::new(0)).fulu_enabled()
}

/// Initialise a test rig with blobs disabled when the fork-from-env spec starts pre-Fulu.
/// This is used for pre-Fulu tests, where importing gossip & rpc lookup blobs is no longer supported.
async fn new_rig_disable_blobs_pre_fulu() -> TestRig {
    let spec = test_spec::<E>();
    let enable_blobs = fork_from_env_starts_at_fulu_or_later(&spec);

    TestRig::new_parametric(TestRigParams {
        chain_length: SMALL_CHAIN,
        beacon_processor_config: Default::default(),
        node_custody_type: Default::default(),
        generate_blobs: enable_blobs,
        enable_partial_columns: true,
        spec,
    })
    .await
}

/// Ensure a valid attestation can be imported.
#[tokio::test]
async fn import_gossip_attestation() {
    let mut rig = TestRig::new(SMALL_CHAIN).await;

    let initial_attns = rig.chain.naive_aggregation_pool.read().num_items();

    rig.enqueue_unaggregated_attestation();

    rig.assert_event_journal_completes(&[WorkType::GossipAttestation])
        .await;

    assert_eq!(
        rig.chain.naive_aggregation_pool.read().num_items(),
        initial_attns + 1,
        "op pool should have one more attestation"
    );
}

enum BlockImportMethod {
    Gossip,
    Rpc,
}

/// Ensure that attestations that reference an unknown block get properly re-queued and
/// re-processed upon importing the block.
async fn attestation_to_unknown_block_processed(import_method: BlockImportMethod) {
    let mut rig = if matches!(import_method, BlockImportMethod::Gossip) {
        new_rig_disable_blobs_pre_fulu().await
    } else {
        TestRig::new(SMALL_CHAIN).await
    };

    // Send the attestation but not the block, and check that it was not imported.

    let initial_attns = rig.chain.naive_aggregation_pool.read().num_items();

    rig.enqueue_next_block_unaggregated_attestation();

    rig.assert_event_journal_completes(&[WorkType::GossipAttestation])
        .await;

    assert_eq!(
        rig.chain.naive_aggregation_pool.read().num_items(),
        initial_attns,
        "Attestation should not have been included."
    );

    // Send the block and ensure that the attestation is received back and imported.
    let num_data_columns = rig.next_data_columns.as_ref().map(|c| c.len()).unwrap_or(0);
    let mut events = vec![];
    match import_method {
        BlockImportMethod::Gossip => {
            rig.enqueue_gossip_block();
            events.push(WorkType::GossipBlock);
            for i in 0..num_data_columns {
                rig.enqueue_gossip_data_columns(i);
                events.push(WorkType::GossipDataColumnSidecar);
            }
        }
        BlockImportMethod::Rpc => {
            rig.enqueue_lookup_block();
            events.push(WorkType::RpcBlock);
            if num_data_columns > 0 {
                rig.enqueue_single_lookup_rpc_data_columns();
                events.push(WorkType::RpcCustodyColumn);
            }
        }
    };

    events.push(WorkType::UnknownBlockAttestation);

    rig.assert_event_journal_contains_ordered(&events).await;

    // Run fork choice, since it isn't run when processing an RPC block. At runtime it is the
    // responsibility of the sync manager to do this.
    rig.recompute_head().await;

    assert_eq!(
        rig.head_root(),
        rig.next_block.canonical_root(),
        "Block should be imported and become head."
    );

    assert_eq!(
        rig.chain.naive_aggregation_pool.read().num_items(),
        initial_attns + 1,
        "Attestation should have been included."
    );
}

#[tokio::test]
async fn attestation_to_unknown_block_processed_after_gossip_block() {
    attestation_to_unknown_block_processed(BlockImportMethod::Gossip).await
}

#[tokio::test]
async fn attestation_to_unknown_block_processed_after_rpc_block() {
    attestation_to_unknown_block_processed(BlockImportMethod::Rpc).await
}

#[tokio::test]
async fn attestation_to_unknown_block_processed_after_engine_blobs() {
    use beacon_chain::fetch_blobs::PartialHeaderOrBid;
    use beacon_chain::payload_envelope_verification::EnvelopeSource;
    use beacon_chain::{AvailabilityProcessingStatus, NotifyExecutionLayer};
    use types::block::BlockImportSource;

    // This block/data availability ordering applies only to Fulu.
    let spec = test_spec::<E>();
    if spec.fulu_fork_epoch.is_none() || spec.gloas_fork_epoch.is_some() {
        return;
    }

    let mut rig = TestRig::new(SMALL_CHAIN).await;
    let initial_attns = rig.chain.naive_aggregation_pool.read().num_items();
    rig.enqueue_next_block_unaggregated_attestation();
    rig.assert_event_journal_completes(&[WorkType::GossipAttestation])
        .await;
    assert_eq!(
        rig.chain.naive_aggregation_pool.read().num_items(),
        initial_attns
    );

    // Process the block directly, without starting the network processor's concurrent EL fetch.
    // Withhold the columns so the explicit EL fetch below must finish importing the block.
    let block_root = rig.next_block.canonical_root();
    let result = rig
        .chain
        .process_block(
            block_root,
            LookupBlock::new(block_root, rig.next_block.clone()),
            NotifyExecutionLayer::Yes,
            BlockImportSource::Gossip,
            || Ok(()),
        )
        .await
        .unwrap();
    assert_matches!(result, AvailabilityProcessingStatus::MissingComponents(..));

    rig.network_beacon_processor
        .fetch_engine_blobs_and_publish_full(
            PartialHeaderOrBid::try_from_block(rig.next_block.as_ref()).unwrap(),
            block_root,
            false,
            EnvelopeSource::Gossip,
        )
        .await;
    assert_eq!(rig.head_root(), block_root);
    rig.assert_event_journal_contains_ordered(&[WorkType::UnknownBlockAttestation])
        .await;
    assert_eq!(
        rig.chain.naive_aggregation_pool.read().num_items(),
        initial_attns + 1
    );
}

/// With partial columns disabled, columns fetched from the EL must still be imported and published
/// as full columns, and no partial messages are sent.
#[tokio::test]
async fn engine_blobs_import_with_partial_columns_disabled() {
    use beacon_chain::fetch_blobs::PartialHeaderOrBid;
    use beacon_chain::payload_envelope_verification::EnvelopeSource;
    use beacon_chain::{AvailabilityProcessingStatus, NotifyExecutionLayer};
    use lighthouse_network::PubsubMessage;
    use types::block::BlockImportSource;

    // There are no data columns before Fulu.
    let mut spec = test_spec::<E>();
    if spec.fulu_fork_epoch.is_none() {
        return;
    }
    let is_gloas = spec.gloas_fork_epoch.is_some();
    spec.shard_committee_period = 2;

    let mut rig = TestRig::new_parametric(TestRigParams {
        chain_length: SMALL_CHAIN,
        beacon_processor_config: BeaconProcessorConfig::default(),
        node_custody_type: NodeCustodyType::Fullnode,
        generate_blobs: true,
        enable_partial_columns: false,
        spec,
    })
    .await;
    assert!(
        rig.chain
            .data_availability_checker
            .partial_assembler()
            .is_none(),
        "no partial assembler should exist when partial columns are disabled"
    );
    assert!(
        !rig.network_beacon_processor
            .network_globals
            .config
            .enable_partial_columns
    );

    // Process the block directly, without starting the network processor's concurrent EL fetch.
    // Withhold the columns so they can only come from the explicit EL fetch below.
    let block_root = rig.next_block.canonical_root();
    let epoch = rig.next_block.epoch();
    let expected_indices = rig
        .chain
        .custody_context
        .sampling_columns_for_epoch(epoch)
        .iter()
        .copied()
        .collect::<HashSet<_>>();
    let result = rig
        .chain
        .process_block(
            block_root,
            LookupBlock::new(block_root, rig.next_block.clone()),
            NotifyExecutionLayer::Yes,
            BlockImportSource::Gossip,
            || Ok(()),
        )
        .await
        .unwrap();
    if is_gloas {
        // The block is imported on its own, the columns belong to the payload envelope.
        assert_matches!(result, AvailabilityProcessingStatus::Imported(..));
    } else {
        assert_matches!(result, AvailabilityProcessingStatus::MissingComponents(..));
    }

    // Fetch the blobs from the EL and publish the resulting columns, as done after a gossip block.
    let header_or_bid = PartialHeaderOrBid::try_from_block(rig.next_block.as_ref()).unwrap();
    rig.network_beacon_processor
        .fetch_engine_blobs_and_publish_full(
            header_or_bid.clone(),
            block_root,
            true,
            EnvelopeSource::Gossip,
        )
        .await;
    rig.network_beacon_processor
        .publish_partial_data_columns(header_or_bid, block_root)
        .await;
    if is_gloas {
        assert!(
            expected_indices.iter().all(|index| rig
                .chain
                .pending_payload_cache
                .is_column_complete(&block_root, *index)),
            "the columns from the EL should be held for the payload envelope"
        );
        assert!(!rig.chain.is_block_data_imported(block_root));

        // The envelope arrives after its columns and can be imported right away.
        rig.network_beacon_processor
            .clone()
            .process_lookup_envelope(
                block_root,
                rig.next_block_envelope
                    .clone()
                    .expect("the next block should have an envelope post-Gloas"),
                BlockProcessType::SinglePayloadEnvelope(1),
            )
            .await;
        assert!(
            rig.chain
                .get_payload_envelope(&block_root)
                .unwrap()
                .is_some(),
            "the payload envelope should be imported using the columns from the EL"
        );
    } else {
        assert_eq!(
            rig.head_root(),
            block_root,
            "the block should be imported using the columns from the EL"
        );
    }
    assert!(rig.chain.is_block_data_imported(block_root));

    // Every sampled column must be published as a full column, and nothing as a partial.
    let mut published_indices = HashSet::new();
    let mut record_network_message = |message: NetworkMessage<E>| match message {
        NetworkMessage::Publish { messages } => {
            for message in messages {
                if let PubsubMessage::DataColumnSidecar(subnet_and_column) = message {
                    published_indices.insert(*subnet_and_column.1.index());
                }
            }
            published_indices.len()
        }
        NetworkMessage::PublishPartialColumns { .. } => {
            panic!("partial columns must not be published when disabled")
        }
        _ => published_indices.len(),
    };
    // Columns are published gradually by a background task.
    tokio::time::timeout(STANDARD_TIMEOUT, async {
        while let Some(message) = rig.network_rx.recv().await {
            if record_network_message(message) == expected_indices.len() {
                break;
            }
        }
    })
    .await
    .expect("all sampled columns should be published as full columns");
    while let Ok(message) = rig.network_rx.try_recv() {
        record_network_message(message);
    }
    assert_eq!(published_indices, expected_indices);
}

/// Deliver every sampled column of the next block as a full column over gossip. Each one must be
/// accepted, and together they must complete the import. A column is republished as a partial if
/// and only if partial columns are enabled.
async fn import_gossip_data_columns(enable_partial_columns: bool) {
    use beacon_chain::{AvailabilityProcessingStatus, NotifyExecutionLayer};
    use lighthouse_network::PubsubPartialMessage;
    use types::block::BlockImportSource;

    // There are no data columns before Fulu.
    let mut spec = test_spec::<E>();
    if spec.fulu_fork_epoch.is_none() {
        return;
    }
    let is_gloas = spec.gloas_fork_epoch.is_some();
    spec.shard_committee_period = 2;

    let mut rig = TestRig::new_parametric(TestRigParams {
        chain_length: SMALL_CHAIN,
        beacon_processor_config: BeaconProcessorConfig::default(),
        node_custody_type: NodeCustodyType::Fullnode,
        generate_blobs: true,
        enable_partial_columns,
        spec,
    })
    .await;
    assert_eq!(
        rig.chain
            .data_availability_checker
            .partial_assembler()
            .is_some(),
        enable_partial_columns,
        "the partial assembler should exist only if partial columns are enabled"
    );

    // Process the block directly, without starting the network processor's concurrent EL fetch, so
    // that the columns can only come from gossip.
    let block_root = rig.next_block.canonical_root();
    let result = rig
        .chain
        .process_block(
            block_root,
            LookupBlock::new(block_root, rig.next_block.clone()),
            NotifyExecutionLayer::Yes,
            BlockImportSource::Gossip,
            || Ok(()),
        )
        .await
        .unwrap();
    if is_gloas {
        // The block is imported on its own, the columns belong to the payload envelope. Execute the
        // envelope so that it is only waiting for its columns, like the block is before Gloas.
        assert_matches!(result, AvailabilityProcessingStatus::Imported(..));
        rig.network_beacon_processor
            .clone()
            .process_lookup_envelope(
                block_root,
                rig.next_block_envelope
                    .clone()
                    .expect("the next block should have an envelope post-Gloas"),
                BlockProcessType::SinglePayloadEnvelope(1),
            )
            .await;
        assert!(
            rig.chain
                .get_payload_envelope(&block_root)
                .unwrap()
                .is_none(),
            "the envelope should await its columns"
        );
    } else {
        assert_matches!(result, AvailabilityProcessingStatus::MissingComponents(..));
    }
    assert!(!rig.chain.is_block_data_imported(block_root));
    // Only messages caused by the gossip columns are of interest below.
    while rig.network_rx.try_recv().is_ok() {}

    let data_columns = rig.next_block_sampling_columns();
    let expected_indices = rig
        .chain
        .custody_context
        .sampling_columns_for_epoch(rig.next_block.epoch())
        .iter()
        .copied()
        .collect::<HashSet<_>>();
    assert_eq!(
        data_columns
            .iter()
            .map(|column| *column.index())
            .collect::<HashSet<_>>(),
        expected_indices,
        "precondition: there is a column for every sampled index"
    );
    for data_column in data_columns {
        rig.enqueue_gossip_data_column(data_column);
        rig.assert_event_journal_completes(&[WorkType::GossipDataColumnSidecar])
            .await;
    }

    if is_gloas {
        assert!(
            rig.chain
                .get_payload_envelope(&block_root)
                .unwrap()
                .is_some(),
            "the payload envelope should be imported using the columns from gossip"
        );
    } else {
        rig.wait_for_head_root(block_root).await;
    }
    assert!(rig.chain.is_block_data_imported(block_root));

    // All messages were sent before the last column finished processing.
    let mut accepted = 0;
    let mut republished_indices = HashSet::new();
    while let Ok(message) = rig.network_rx.try_recv() {
        match message {
            NetworkMessage::ValidationResult {
                validation_result, ..
            } => {
                assert_matches!(validation_result, MessageAcceptance::Accept);
                accepted += 1;
            }
            NetworkMessage::PublishPartialColumns { messages } => {
                for message in messages {
                    let index = match message {
                        PubsubPartialMessage::DataColumnFulu { column, .. } => column.index,
                        PubsubPartialMessage::DataColumnGloas { column, .. } => column.index,
                    };
                    assert!(
                        republished_indices.insert(index),
                        "column {index} was republished as a partial more than once"
                    );
                }
            }
            _ => {}
        }
    }
    assert_eq!(
        accepted,
        expected_indices.len(),
        "every gossip column should be accepted for propagation"
    );
    if enable_partial_columns {
        assert_eq!(
            republished_indices, expected_indices,
            "every gossip column should be republished as a partial"
        );
    } else {
        assert!(
            republished_indices.is_empty(),
            "partial columns must not be published when disabled"
        );
    }
}

/// With partial columns disabled, full columns received over gossip must still be accepted and
/// imported, and none of them is republished as a partial.
#[tokio::test]
async fn gossip_data_columns_import_with_partial_columns_disabled() {
    import_gossip_data_columns(false).await
}

/// The counterpart of the test above: the same columns are republished as partials if partial
/// columns are enabled, so the absence of partials above is due to the setting.
#[tokio::test]
async fn gossip_data_columns_import_with_partial_columns_enabled() {
    import_gossip_data_columns(true).await
}

/// Ensure that attestations that reference an unknown block get properly re-queued and
/// re-processed upon importing the block.
async fn aggregate_attestation_to_unknown_block(import_method: BlockImportMethod) {
    let mut rig = if matches!(import_method, BlockImportMethod::Gossip) {
        new_rig_disable_blobs_pre_fulu().await
    } else {
        TestRig::new(SMALL_CHAIN).await
    };

    // Empty the op pool.
    rig.chain.op_pool.prune_attestations(u64::MAX.into());
    assert_eq!(rig.chain.op_pool.num_attestations(), 0);

    // Send the attestation but not the block, and check that it was not imported.

    let initial_attns = rig.chain.op_pool.num_attestations();

    rig.enqueue_next_block_aggregated_attestation();

    rig.assert_event_journal_completes(&[WorkType::GossipAggregate])
        .await;

    assert_eq!(
        rig.chain.op_pool.num_attestations(),
        initial_attns,
        "Attestation should not have been included."
    );

    // Send the block and ensure that the attestation is received back and imported.
    let num_data_columns = rig.next_data_columns.as_ref().map(|c| c.len()).unwrap_or(0);
    let mut events = vec![];
    match import_method {
        BlockImportMethod::Gossip => {
            rig.enqueue_gossip_block();
            events.push(WorkType::GossipBlock);
            for i in 0..num_data_columns {
                rig.enqueue_gossip_data_columns(i);
                events.push(WorkType::GossipDataColumnSidecar)
            }
        }
        BlockImportMethod::Rpc => {
            rig.enqueue_lookup_block();
            events.push(WorkType::RpcBlock);
            if num_data_columns > 0 {
                rig.enqueue_single_lookup_rpc_data_columns();
                events.push(WorkType::RpcCustodyColumn);
            }
        }
    };

    events.push(WorkType::UnknownBlockAggregate);

    rig.assert_event_journal_contains_ordered(&events).await;

    // Run fork choice, since it isn't run when processing an RPC block. At runtime it is the
    // responsibility of the sync manager to do this.
    rig.recompute_head().await;

    assert_eq!(
        rig.head_root(),
        rig.next_block.canonical_root(),
        "Block should be imported and become head."
    );

    assert_eq!(
        rig.chain.op_pool.num_attestations(),
        initial_attns + 1,
        "Attestation should have been included."
    );
}

#[tokio::test]
async fn aggregate_attestation_to_unknown_block_processed_after_gossip_block() {
    aggregate_attestation_to_unknown_block(BlockImportMethod::Gossip).await
}

#[tokio::test]
async fn aggregate_attestation_to_unknown_block_processed_after_rpc_block() {
    aggregate_attestation_to_unknown_block(BlockImportMethod::Rpc).await
}

async fn payload_attestation_to_unknown_block_processed(import_method: BlockImportMethod) {
    // Only test when the Gloas fork is scheduled
    if test_spec::<E>().gloas_fork_epoch.is_none() {
        return;
    }

    let mut rig = TestRig::new(SMALL_CHAIN).await;

    // Send the payload attestation but not the block, and check that it was not imported.

    let message = rig.make_next_block_payload_attestation();
    let bits_before = pooled_payload_attestation_bits(&rig.chain, &message.data);
    let expected_bits = ptc_seats(&rig.chain, message.data.slot, message.validator_index);

    rig.enqueue_payload_attestation(message.clone());

    rig.assert_event_journal_completes(&[WorkType::GossipPayloadAttestation])
        .await;

    assert_eq!(
        pooled_payload_attestation_bits(&rig.chain, &message.data),
        bits_before,
        "Payload attestation should not have been included."
    );

    // The gossipsub validation result should be withheld while the payload attestation is
    // queued for re-processing.
    assert!(
        rig.receive_network_messages_with_timeout(Duration::from_millis(100), None)
            .await
            .is_none(),
        "no validation result should be sent while the payload attestation is queued"
    );

    // Send the block and ensure that the payload attestation is received back and imported.
    let num_data_columns = rig.next_data_columns.as_ref().map(|c| c.len()).unwrap_or(0);
    let mut events = vec![];
    match import_method {
        BlockImportMethod::Gossip => {
            rig.enqueue_gossip_block();
            events.push(WorkType::GossipBlock);
            for i in 0..num_data_columns {
                rig.enqueue_gossip_data_columns(i);
                events.push(WorkType::GossipDataColumnSidecar);
            }
        }
        BlockImportMethod::Rpc => {
            rig.enqueue_lookup_block();
            events.push(WorkType::RpcBlock);
            if num_data_columns > 0 {
                rig.enqueue_single_lookup_rpc_data_columns();
                events.push(WorkType::RpcCustodyColumn);
            }
        }
    };

    events.push(WorkType::UnknownBlockPayloadAttestation);

    rig.assert_event_journal_contains_ordered(&events).await;

    assert_eq!(
        pooled_payload_attestation_bits(&rig.chain, &message.data),
        bits_before + expected_bits,
        "Payload attestation should have been included."
    );

    // The re-processed payload attestation should have been propagated with an `Accept`
    // validation result.
    let messages = rig
        .receive_network_messages_with_timeout(Duration::from_millis(100), None)
        .await
        .expect("should receive validation results after block import");
    let accepts_count = messages
        .iter()
        .filter(|msg| {
            matches!(
                msg,
                NetworkMessage::ValidationResult {
                    validation_result: MessageAcceptance::Accept,
                    ..
                }
            )
        })
        .count();
    let expected_accepts_count = match import_method {
        // The gossip block import also propagates an `Accept` for the block itself.
        BlockImportMethod::Gossip => 2,
        // RPC blocks never touch gossipsub, so the only `Accept` is the re-processed
        // payload attestation's.
        BlockImportMethod::Rpc => 1,
    };
    assert_eq!(
        accepts_count, expected_accepts_count,
        "re-processed payload attestation should be propagated"
    );
}

#[tokio::test]
async fn payload_attestation_to_unknown_block_processed_after_gossip_block() {
    payload_attestation_to_unknown_block_processed(BlockImportMethod::Gossip).await
}

#[tokio::test]
async fn payload_attestation_to_unknown_block_processed_after_rpc_block() {
    payload_attestation_to_unknown_block_processed(BlockImportMethod::Rpc).await
}

/// Ensure that a payload attestation referencing an unknown block gets re-queued and, when the
/// block is never seen, is received back on timeout without being imported.
#[tokio::test]
async fn requeue_unknown_block_gossip_payload_attestation_without_import() {
    // Only test when the Gloas fork is scheduled
    if test_spec::<E>().gloas_fork_epoch.is_none() {
        return;
    }

    let mut rig = TestRig::new(SMALL_CHAIN).await;

    // Send the payload attestation but not the block, and check that it was not imported.

    let message = rig.make_next_block_payload_attestation();
    let bits_before = pooled_payload_attestation_bits(&rig.chain, &message.data);

    rig.enqueue_payload_attestation(message.clone());

    rig.assert_event_journal_completes(&[WorkType::GossipPayloadAttestation])
        .await;

    assert_eq!(
        pooled_payload_attestation_bits(&rig.chain, &message.data),
        bits_before,
        "Payload attestation should not have been included."
    );

    // Ensure that the payload attestation is received back on timeout but not imported.

    rig.assert_event_journal_with_timeout(
        &[
            WorkType::UnknownBlockPayloadAttestation.into(),
            WORKER_FREED,
            NOTHING_TO_DO,
        ],
        Duration::from_secs(1) + QUEUED_ATTESTATION_DELAY,
        false,
        false,
    )
    .await;

    assert_eq!(
        pooled_payload_attestation_bits(&rig.chain, &message.data),
        bits_before,
        "Payload attestation should not have been included."
    );
}

/// A payload-present PTC vote for a block whose envelope we have not seen triggers an envelope
/// lookup.
#[tokio::test]
async fn payload_present_ptc_vote_triggers_envelope_lookup() {
    if test_spec::<E>().gloas_fork_epoch.is_none() {
        return;
    }

    let mut rig = TestRig::new(SMALL_CHAIN).await;
    let block_root = rig.next_block.canonical_root();

    rig.enqueue_gossip_block();
    rig.assert_event_journal_contains_ordered(&[WorkType::GossipBlock])
        .await;
    rig.wait_for_head_root(block_root).await;
    assert!(!rig.chain.envelope_is_known_to_fork_choice(&block_root));
    while rig.sync_rx.try_recv().is_ok() {}

    let message = rig.make_next_block_payload_attestation();
    assert!(message.data.payload_present);
    rig.enqueue_payload_attestation(message);
    rig.assert_event_journal_contains_ordered(&[WorkType::GossipPayloadAttestation])
        .await;

    let mut requested = false;
    while let Ok(message) = rig.sync_rx.try_recv() {
        if let crate::sync::SyncMessage::UnknownPayloadEnvelopeFromAttestation(_, root) = message {
            assert_eq!(root, block_root);
            requested = true;
        }
    }
    assert!(requested, "PTC vote should trigger an envelope lookup");
}

/// Ensure that a payload envelope arriving before its slot (e.g. due to clock drift) is re-queued
/// and re-processed once the slot arrives.
#[tokio::test]
async fn requeue_early_gossip_payload_envelope() {
    // Only test when the Gloas fork is scheduled
    if test_spec::<E>().gloas_fork_epoch.is_none() {
        return;
    }

    let mut rig = TestRig::new(SMALL_CHAIN).await;
    let block_root = rig.next_block.canonical_root();

    // Import the block for the next slot.
    rig.enqueue_gossip_block();
    rig.assert_event_journal_completes(&[WorkType::GossipBlock])
        .await;

    // Wind the clock back to just before the block's slot, so the envelope arrives "early".
    let slot_start = rig
        .chain
        .slot_clock
        .start_of(rig.next_block.slot())
        .unwrap();
    rig.chain
        .slot_clock
        .set_current_time(slot_start - rig.chain.spec.maximum_gossip_clock_disparity());
    assert_eq!(
        rig.chain.slot().unwrap(),
        rig.next_block.slot() - 1,
        "chain should be at the correct slot"
    );

    // The envelope passes gossip verification but is queued until its slot instead of imported.
    rig.enqueue_gossip_envelope();
    rig.assert_event_journal_completes(&[WorkType::GossipExecutionPayload])
        .await;
    assert!(
        rig.chain
            .get_payload_envelope(&block_root)
            .unwrap()
            .is_none(),
        "The early envelope should not have been imported."
    );
    assert!(
        rig.chain
            .pending_payload_cache
            .get_executed_payload_envelope(&block_root)
            .is_none(),
        "The early envelope should be queued, not in the data availability checker."
    );

    // Restore the clock and ensure the envelope is released and re-processed when its slot
    // arrives.
    rig.chain.slot_clock.set_current_time(slot_start);
    rig.assert_event_journal_with_timeout(
        &[
            WorkType::DelayedImportEnvelope.into(),
            WORKER_FREED,
            NOTHING_TO_DO,
        ],
        Duration::from_secs(2),
        false,
        false,
    )
    .await;

    // The released envelope has been re-processed into the data availability checker, where its
    // import remains pending on data column availability, which is not exercised here.
    assert!(
        rig.chain
            .pending_payload_cache
            .get_executed_payload_envelope(&block_root)
            .is_some(),
        "The envelope should have been re-processed into the data availability checker."
    );
}

/// An RPC envelope can finish execution verification before its custody columns arrive. When the
/// columns make the envelope available, the processor must notify the reprocessing queue.
#[tokio::test]
async fn rpc_columns_notify_after_deferred_envelope_import() {
    use beacon_chain::{AvailabilityProcessingStatus, NotifyExecutionLayer};
    use types::BlockImportSource;

    if test_spec::<E>().gloas_fork_epoch.is_none() {
        return;
    }

    let rig = TestRig::new(SMALL_CHAIN).await;
    let block_root = rig.next_block.canonical_root();

    let block_result = rig
        .chain
        .process_block(
            block_root,
            LookupBlock::new(block_root, rig.next_block.clone()),
            NotifyExecutionLayer::Yes,
            BlockImportSource::Lookup,
            || Ok(()),
        )
        .await;
    assert_matches!(block_result, Ok(AvailabilityProcessingStatus::Imported(..)));

    let (processor, mut beacon_processor_rx) = rig.processor_with_reprocess_receiver();
    processor
        .clone()
        .process_lookup_envelope(
            block_root,
            rig.next_block_envelope
                .clone()
                .expect("the next block should have an envelope post-Gloas"),
            BlockProcessType::SinglePayloadEnvelope(1),
        )
        .await;
    assert!(
        rig.chain
            .get_payload_envelope(&block_root)
            .unwrap()
            .is_none(),
        "envelope should await custody columns"
    );
    assert!(
        rig.chain
            .pending_payload_cache
            .get_executed_payload_envelope(&block_root)
            .is_some(),
        "executed envelope should remain pending on custody columns"
    );
    assert_matches!(
        beacon_processor_rx.try_recv(),
        Err(mpsc::error::TryRecvError::Empty)
    );

    let bid = rig
        .next_block
        .message()
        .body()
        .execution_payload_bid()
        .expect("Gloas payload bid");
    let blobs = {
        let generator = rig._harness.execution_block_generator();
        generator
            .blobs_bundles
            .values()
            .find(|bundle| {
                bundle
                    .commitments
                    .iter()
                    .eq(bid.blob_kzg_commitments.iter())
            })
            .expect("blobs for next block")
            .blobs
            .clone()
    };
    let sampling_indices = rig
        .chain
        .custody_context
        .sampling_columns_for_epoch(rig.next_block.epoch());
    let custody_columns = blobs_to_data_column_sidecars_gloas(
        &blobs.iter().collect::<Vec<_>>(),
        block_root,
        rig.next_block.slot(),
        &rig.chain.kzg,
        &rig.chain.spec,
    )
    .expect("build Gloas columns")
    .into_iter()
    .filter(|column| sampling_indices.contains(column.index()))
    .collect();
    processor
        .clone()
        .process_rpc_custody_columns(
            block_root,
            custody_columns,
            BlockProcessType::SingleCustodyColumn(1),
        )
        .await;

    assert!(
        rig.chain
            .get_payload_envelope(&block_root)
            .unwrap()
            .is_some(),
        "columns should complete envelope import"
    );
    assert_matches!(
        beacon_processor_rx.try_recv(),
        Ok(WorkEvent {
            work: Work::Reprocess(ReprocessQueueMessage::PayloadEnvelopeImported {
                block_root: notified_root
            }),
            ..
        }) if notified_root == block_root
    );
    assert_matches!(
        beacon_processor_rx.try_recv(),
        Err(mpsc::error::TryRecvError::Empty)
    );
}

/// Before Gloas, RPC custody columns complete a block import and should release work waiting for
/// that block rather than work waiting for a payload envelope.
#[tokio::test]
async fn rpc_columns_notify_after_deferred_block_import() {
    use beacon_chain::{AvailabilityProcessingStatus, NotifyExecutionLayer};
    use types::BlockImportSource;

    let spec = test_spec::<E>();
    if spec.fulu_fork_epoch.is_none() || spec.gloas_fork_epoch.is_some() {
        return;
    }

    let rig = TestRig::new(SMALL_CHAIN).await;
    let block_root = rig.next_block.canonical_root();
    let custody_columns = rig
        .next_data_columns
        .clone()
        .expect("the next block should have data columns pre-Gloas");

    let block_result = rig
        .chain
        .process_block(
            block_root,
            LookupBlock::new(block_root, rig.next_block.clone()),
            NotifyExecutionLayer::Yes,
            BlockImportSource::Lookup,
            || Ok(()),
        )
        .await;
    assert_matches!(
        block_result,
        Ok(AvailabilityProcessingStatus::MissingComponents(_, pending_root))
            if pending_root == block_root
    );

    let (processor, mut beacon_processor_rx) = rig.processor_with_reprocess_receiver();
    processor
        .clone()
        .process_rpc_custody_columns(
            block_root,
            custody_columns,
            BlockProcessType::SingleCustodyColumn(1),
        )
        .await;

    assert_matches!(
        beacon_processor_rx.try_recv(),
        Ok(WorkEvent {
            work: Work::Reprocess(ReprocessQueueMessage::BlockImported {
                block_root: notified_root
            }),
            ..
        }) if notified_root == block_root
    );
    assert_matches!(
        beacon_processor_rx.try_recv(),
        Err(mpsc::error::TryRecvError::Empty)
    );
}

/// Before Gloas, column reconstruction completes a block import and should notify the
/// reprocessing queue with `BlockImported`.
#[tokio::test]
async fn reconstructed_columns_notify_after_deferred_block_import() {
    use beacon_chain::{AvailabilityProcessingStatus, NotifyExecutionLayer};
    use types::BlockImportSource;

    let spec = test_spec::<E>();
    if spec.fulu_fork_epoch.is_none() || spec.gloas_fork_epoch.is_some() {
        return;
    }

    let rig = TestRig::new_supernode(SMALL_CHAIN).await;
    let block_root = rig.next_block.canonical_root();
    let slot = rig.next_block.slot();

    let block_result = rig
        .chain
        .process_block(
            block_root,
            LookupBlock::new(block_root, rig.next_block.clone()),
            NotifyExecutionLayer::Yes,
            BlockImportSource::Lookup,
            || Ok(()),
        )
        .await;
    assert_matches!(
        block_result,
        Ok(AvailabilityProcessingStatus::MissingComponents(_, pending_root))
            if pending_root == block_root
    );

    let mut partial_columns = rig
        .next_data_columns
        .clone()
        .expect("the next block should have data columns pre-Gloas");
    partial_columns.truncate(E::number_of_columns() / 2);
    let partial_result = rig.chain.process_rpc_custody_columns(partial_columns).await;
    assert_matches!(
        partial_result,
        Ok(AvailabilityProcessingStatus::MissingComponents(_, pending_root))
            if pending_root == block_root
    );

    let (processor, mut beacon_processor_rx) = rig.processor_with_reprocess_receiver();
    processor
        .attempt_data_column_reconstruction(slot, block_root)
        .await;

    assert!(
        rig.chain.is_block_data_imported(block_root),
        "reconstruction should import the block"
    );
    assert_matches!(
        beacon_processor_rx.try_recv(),
        Ok(WorkEvent {
            work: Work::Reprocess(ReprocessQueueMessage::BlockImported {
                block_root: notified_root
            }),
            ..
        }) if notified_root == block_root
    );
    assert_matches!(
        beacon_processor_rx.try_recv(),
        Err(mpsc::error::TryRecvError::Empty)
    );
}

/// Under Gloas, column reconstruction completes an envelope import and should notify the
/// reprocessing queue with `PayloadEnvelopeImported`.
#[tokio::test]
async fn reconstructed_columns_notify_after_deferred_envelope_import() {
    use beacon_chain::{AvailabilityProcessingStatus, NotifyExecutionLayer};
    use types::BlockImportSource;

    if test_spec::<E>().gloas_fork_epoch.is_none() {
        return;
    }

    let rig = TestRig::new_supernode(SMALL_CHAIN).await;
    let block_root = rig.next_block.canonical_root();
    let slot = rig.next_block.slot();

    let block_result = rig
        .chain
        .process_block(
            block_root,
            LookupBlock::new(block_root, rig.next_block.clone()),
            NotifyExecutionLayer::Yes,
            BlockImportSource::Lookup,
            || Ok(()),
        )
        .await;
    assert_matches!(block_result, Ok(AvailabilityProcessingStatus::Imported(..)));

    let (processor, mut beacon_processor_rx) = rig.processor_with_reprocess_receiver();
    processor
        .clone()
        .process_lookup_envelope(
            block_root,
            rig.next_block_envelope
                .clone()
                .expect("the next block should have an envelope post-Gloas"),
            BlockProcessType::SinglePayloadEnvelope(1),
        )
        .await;
    assert!(
        rig.chain
            .get_payload_envelope(&block_root)
            .unwrap()
            .is_none(),
        "envelope should await custody columns"
    );
    assert!(
        rig.chain
            .pending_payload_cache
            .get_executed_payload_envelope(&block_root)
            .is_some(),
        "executed envelope should remain pending on custody columns"
    );
    assert_matches!(
        beacon_processor_rx.try_recv(),
        Err(mpsc::error::TryRecvError::Empty)
    );

    let bid = rig
        .next_block
        .message()
        .body()
        .execution_payload_bid()
        .expect("Gloas payload bid");
    let blobs = {
        let generator = rig._harness.execution_block_generator();
        generator
            .blobs_bundles
            .values()
            .find(|bundle| {
                bundle
                    .commitments
                    .iter()
                    .eq(bid.blob_kzg_commitments.iter())
            })
            .expect("blobs for next block")
            .blobs
            .clone()
    };
    let mut partial_columns = blobs_to_data_column_sidecars_gloas(
        &blobs.iter().collect::<Vec<_>>(),
        block_root,
        slot,
        &rig.chain.kzg,
        &rig.chain.spec,
    )
    .expect("build Gloas columns");
    partial_columns.truncate(E::number_of_columns() / 2);
    let partial_result = rig.chain.process_rpc_custody_columns(partial_columns).await;
    assert_matches!(
        partial_result,
        Ok(AvailabilityProcessingStatus::MissingComponents(_, pending_root))
            if pending_root == block_root
    );
    assert_matches!(
        beacon_processor_rx.try_recv(),
        Err(mpsc::error::TryRecvError::Empty)
    );

    processor
        .attempt_data_column_reconstruction(slot, block_root)
        .await;

    assert!(
        rig.chain
            .get_payload_envelope(&block_root)
            .unwrap()
            .is_some(),
        "reconstruction should import the envelope"
    );
    assert!(
        rig.chain.is_block_data_imported(block_root),
        "reconstruction should import the envelope"
    );
    assert_matches!(
        beacon_processor_rx.try_recv(),
        Ok(WorkEvent {
            work: Work::Reprocess(ReprocessQueueMessage::PayloadEnvelopeImported {
                block_root: notified_root
            }),
            ..
        }) if notified_root == block_root
    );
    assert_matches!(
        beacon_processor_rx.try_recv(),
        Err(mpsc::error::TryRecvError::Empty)
    );
}

/// Ensure that attestations that reference an unknown block get properly re-queued and re-processed
/// when the block is not seen.
#[tokio::test]
async fn requeue_unknown_block_gossip_attestation_without_import() {
    let mut rig = TestRig::new(SMALL_CHAIN).await;

    // Send the attestation but not the block, and check that it was not imported.

    let initial_attns = rig.chain.naive_aggregation_pool.read().num_items();

    rig.enqueue_next_block_unaggregated_attestation();

    rig.assert_event_journal_completes(&[WorkType::GossipAttestation])
        .await;

    assert_eq!(
        rig.chain.naive_aggregation_pool.read().num_items(),
        initial_attns,
        "Attestation should not have been included."
    );

    // Ensure that the attestation is received back but not imported.

    rig.assert_event_journal_with_timeout(
        &[
            WorkType::UnknownBlockAttestation.into(),
            WORKER_FREED,
            NOTHING_TO_DO,
        ],
        Duration::from_secs(1) + QUEUED_ATTESTATION_DELAY,
        false,
        false,
    )
    .await;

    assert_eq!(
        rig.chain.naive_aggregation_pool.read().num_items(),
        initial_attns,
        "Attestation should not have been included."
    );
}

/// Ensure that aggregate that reference an unknown block get properly re-queued and re-processed
/// when the block is not seen.
#[tokio::test]
async fn requeue_unknown_block_gossip_aggregated_attestation_without_import() {
    let mut rig = TestRig::new(SMALL_CHAIN).await;

    // Send the attestation but not the block, and check that it was not imported.

    let initial_attns = rig.chain.op_pool.num_attestations();

    rig.enqueue_next_block_aggregated_attestation();

    rig.assert_event_journal_completes(&[WorkType::GossipAggregate])
        .await;

    assert_eq!(
        rig.chain.naive_aggregation_pool.read().num_items(),
        initial_attns,
        "Attestation should not have been included."
    );

    // Ensure that the attestation is received back but not imported.

    rig.assert_event_journal_with_timeout(
        &[
            WorkType::UnknownBlockAggregate.into(),
            WORKER_FREED,
            NOTHING_TO_DO,
        ],
        Duration::from_secs(1) + QUEUED_ATTESTATION_DELAY,
        false,
        false,
    )
    .await;

    assert_eq!(
        rig.chain.op_pool.num_attestations(),
        initial_attns,
        "Attestation should not have been included."
    );
}

/// Ensure a bunch of valid operations can be imported.
#[tokio::test]
async fn import_misc_gossip_ops() {
    // Exits need the long chain so validators aren't too young to exit.
    let mut rig = TestRig::new(LONG_CHAIN).await;

    /*
     * Attester slashing
     */

    let initial_attester_slashings = rig.chain.op_pool.num_attester_slashings();

    rig.enqueue_gossip_attester_slashing();

    rig.assert_event_journal_completes(&[WorkType::GossipAttesterSlashing])
        .await;

    assert_eq!(
        rig.chain.op_pool.num_attester_slashings(),
        initial_attester_slashings
            + usize::from(
                !rig.chain
                    .config
                    .attester_slashings_disabled(rig.chain.epoch().unwrap(), &rig.chain.spec)
            ),
        "only eligible attester slashings should enter the pool"
    );

    /*
     * Proposer slashing
     */

    let initial_proposer_slashings = rig.chain.op_pool.num_proposer_slashings();

    rig.enqueue_gossip_proposer_slashing();

    rig.assert_event_journal_completes(&[WorkType::GossipProposerSlashing])
        .await;

    assert_eq!(
        rig.chain.op_pool.num_proposer_slashings(),
        initial_proposer_slashings + 1,
        "op pool should have one more proposer slashing"
    );

    /*
     * Voluntary exit
     */

    let initial_voluntary_exits = rig.chain.op_pool.num_voluntary_exits();

    rig.enqueue_gossip_voluntary_exit();

    rig.assert_event_journal_completes(&[WorkType::GossipVoluntaryExit])
        .await;

    assert_eq!(
        rig.chain.op_pool.num_voluntary_exits(),
        initial_voluntary_exits + 1,
        "op pool should have one more exit"
    );
}

/// Ensure that rpc block going to the reprocessing queue flow
/// works when the duplicate cache handle is held by another task.
#[tokio::test]
async fn test_rpc_block_reprocessing() {
    let mut rig = TestRig::new(SMALL_CHAIN).await;
    let next_block_root = rig.next_block.canonical_root();

    // Insert the next block into the duplicate cache manually
    let handle = rig.duplicate_cache.check_and_insert(next_block_root);
    rig.enqueue_single_lookup_block();
    rig.assert_event_journal_completes(&[WorkType::RpcBlock])
        .await;

    let num_data_columns = rig.next_data_columns.as_ref().map(|c| c.len()).unwrap_or(0);
    if num_data_columns > 0 {
        rig.enqueue_single_lookup_rpc_data_columns();
        rig.assert_event_journal_completes(&[WorkType::RpcCustodyColumn])
            .await;
    }

    // next_block shouldn't be processed since it couldn't get the
    // duplicate cache handle
    assert_ne!(next_block_root, rig.head_root());

    drop(handle);

    // The block should arrive at the beacon processor again after
    // the specified delay.
    tokio::time::sleep(QUEUED_RPC_BLOCK_DELAY).await;

    rig.assert_event_journal(&[WorkType::RpcBlock.into()]).await;

    let max_retries = 3;
    let mut success = false;
    for _ in 0..max_retries {
        // Add an extra delay for block processing
        tokio::time::sleep(Duration::from_millis(10)).await;
        // head should update to the next block now since the duplicate
        // cache handle was dropped.
        if next_block_root == rig.head_root() {
            success = true;
            break;
        }
    }
    assert!(
        success,
        "expected head_root to be {:?} but was {:?}",
        next_block_root,
        rig.head_root()
    );
}

/// Ensure that backfill batches get rate-limited and processing is scheduled at specified intervals.
#[tokio::test]
async fn test_backfill_sync_processing() {
    let mut rig = TestRig::new(SMALL_CHAIN).await;
    // Note: to verify the exact event times in an integration test is not straight forward here
    // (not straight forward to manipulate `TestingSlotClock` due to cloning of `SlotClock` in code)
    // and makes the test very slow, hence timing calculation is unit tested separately in
    // `work_reprocessing_queue`.
    for i in 0..1 {
        rig.enqueue_backfill_batch(Epoch::new(i));
        // ensure queued batch is not processed until later
        rig.assert_no_events_for(Duration::from_millis(100)).await;
        // A new batch should be processed within a slot.
        rig.assert_event_journal_with_timeout(
            &[
                WorkType::ChainSegmentBackfill.into(),
                WORKER_FREED,
                NOTHING_TO_DO,
            ],
            rig.chain.slot_clock.slot_duration(),
            false,
            false,
        )
        .await;
    }
}

/// Ensure that backfill batches get processed as fast as they can when rate-limiting is disabled.
#[tokio::test]
async fn test_backfill_sync_processing_rate_limiting_disabled() {
    let beacon_processor_config = BeaconProcessorConfig {
        enable_backfill_rate_limiting: false,
        ..Default::default()
    };
    let mut rig = TestRig::new_parametric(TestRigParams {
        chain_length: SMALL_CHAIN,
        beacon_processor_config,
        node_custody_type: NodeCustodyType::Fullnode,
        generate_blobs: true,
        enable_partial_columns: true,
        spec: test_spec::<E>(),
    })
    .await;

    for i in 0..3 {
        rig.enqueue_backfill_batch(Epoch::new(i));
    }

    // ensure all batches are processed
    rig.assert_event_journal_with_timeout(
        &[
            WorkType::ChainSegmentBackfill.into(),
            WorkType::ChainSegmentBackfill.into(),
            WorkType::ChainSegmentBackfill.into(),
        ],
        Duration::from_millis(100),
        true,
        true,
    )
    .await;
}

#[tokio::test]
async fn test_blobs_by_range() {
    if test_spec::<E>().deneb_fork_epoch.is_none() {
        return;
    };
    let mut rig = TestRig::new(64).await;
    let start_slot = 0;
    let slot_count = 32;
    rig.enqueue_blobs_by_range_request(start_slot, slot_count);

    let mut blob_count = 0;
    for slot in 0..slot_count {
        let root = rig
            .chain
            .block_root_at_slot(Slot::new(slot), WhenSlotSkipped::None)
            .unwrap();
        blob_count += root
            .map(|root| {
                rig.chain
                    .get_blobs(&root)
                    .map(|list| list.len())
                    .unwrap_or(0)
            })
            .unwrap_or(0);
    }
    let mut actual_count = 0;
    while let Some(next) = rig.network_rx.recv().await {
        if let NetworkMessage::SendResponse {
            peer_id: _,
            response: Response::BlobsByRange(blob),
            inbound_request_id: _,
        } = next
        {
            if blob.is_some() {
                actual_count += 1;
            } else {
                break;
            }
        } else {
            panic!("unexpected message {:?}", next);
        }
    }
    if test_spec::<E>().fulu_fork_epoch.is_some() {
        assert_eq!(0, actual_count, "Post-Fulu should return 0 blobs");
    } else {
        assert_eq!(blob_count, actual_count);
    }
}

#[tokio::test]
async fn test_blobs_by_range_spans_fulu_fork() {
    // Only test for Electra & Fulu fork transition
    if test_spec::<E>().electra_fork_epoch.is_none() {
        return;
    };
    let mut spec = test_spec::<E>();
    spec.fulu_fork_epoch = Some(Epoch::new(1));
    spec.gloas_fork_epoch = Some(Epoch::new(2));

    // This test focuses on Electra→Fulu blob counts (epoch 0 to 1). Build 62 blocks since no need for Gloas activation at slot 64.
    let mut rig = TestRig::new_parametric(TestRigParams {
        chain_length: 62,
        beacon_processor_config: BeaconProcessorConfig::default(),
        node_custody_type: NodeCustodyType::Fullnode,
        generate_blobs: true,
        enable_partial_columns: true,
        spec,
    })
    .await;

    let start_slot = 16;
    // This will span from epoch 0 (Electra) to epoch 1 (Fulu)
    let slot_count = 32;

    rig.enqueue_blobs_by_range_request(start_slot, slot_count);

    let mut blob_count = 0;
    for slot in start_slot..slot_count {
        let root = rig
            .chain
            .block_root_at_slot(Slot::new(slot), WhenSlotSkipped::None)
            .unwrap();
        blob_count += root
            .map(|root| {
                rig.chain
                    .get_blobs(&root)
                    .map(|list| list.len())
                    .unwrap_or(0)
            })
            .unwrap_or(0);
    }

    let mut actual_count = 0;

    while let Some(next) = rig.network_rx.recv().await {
        if let NetworkMessage::SendResponse {
            peer_id: _,
            response: Response::BlobsByRange(blob),
            inbound_request_id: _,
        } = next
        {
            if blob.is_some() {
                actual_count += 1;
            } else {
                break;
            }
        } else {
            panic!("unexpected message {:?}", next);
        }
    }
    assert_eq!(blob_count, actual_count);
}

#[tokio::test]
async fn test_blobs_by_root() {
    if test_spec::<E>().deneb_fork_epoch.is_none() {
        return;
    };

    let mut rig = TestRig::new(64).await;

    // Get the block root of a sample slot, e.g., slot 1
    let block_root = rig
        .chain
        .block_root_at_slot(Slot::new(1), WhenSlotSkipped::None)
        .unwrap()
        .unwrap();

    let blobs = rig.chain.get_blobs(&block_root).unwrap();
    let blob_count = blobs.len();

    let blob_ids: Vec<BlobIdentifier> = (0..blob_count)
        .map(|index| BlobIdentifier {
            block_root,
            index: index as u64,
        })
        .collect();

    let blob_ids_list = RuntimeVariableList::new(blob_ids, blob_count).unwrap();

    rig.enqueue_blobs_by_root_request(blob_ids_list);

    let mut blob_count = 0;
    let root = rig
        .chain
        .block_root_at_slot(Slot::new(1), WhenSlotSkipped::None)
        .unwrap();
    blob_count += root
        .map(|root| {
            rig.chain
                .get_blobs(&root)
                .map(|list| list.len())
                .unwrap_or(0)
        })
        .unwrap_or(0);

    let mut actual_count = 0;

    while let Some(next) = rig.network_rx.recv().await {
        if let NetworkMessage::SendResponse {
            peer_id: _,
            response: Response::BlobsByRoot(blob),
            inbound_request_id: _,
        } = next
        {
            if blob.is_some() {
                actual_count += 1;
            } else {
                break;
            }
        } else {
            panic!("unexpected message {:?}", next);
        }
    }
    assert_eq!(blob_count, actual_count);
}

#[tokio::test]
async fn test_blobs_by_root_post_fulu_should_return_empty() {
    // Only test for Fulu fork
    if test_spec::<E>().fulu_fork_epoch.is_none() {
        return;
    };

    let mut rig = TestRig::new(64).await;

    let block_root = rig
        .chain
        .block_root_at_slot(Slot::new(1), WhenSlotSkipped::None)
        .unwrap()
        .unwrap();

    let blob_ids = vec![BlobIdentifier {
        block_root,
        index: 0,
    }];

    let blob_ids_list = RuntimeVariableList::new(blob_ids, 1).unwrap();

    rig.enqueue_blobs_by_root_request(blob_ids_list);

    let mut actual_count = 0;

    while let Some(next) = rig.network_rx.recv().await {
        if let NetworkMessage::SendResponse {
            peer_id: _,
            response: Response::BlobsByRoot(blob),
            inbound_request_id: _,
        } = next
        {
            if blob.is_some() {
                actual_count += 1;
            } else {
                break;
            }
        } else {
            panic!("unexpected message {:?}", next);
        }
    }
    // Post-Fulu should return 0 blobs
    assert_eq!(0, actual_count);
}

#[tokio::test]
async fn test_data_columns_by_range_request_only_returns_requested_columns() {
    if test_spec::<E>().fulu_fork_epoch.is_none() {
        return;
    };

    let mut rig = TestRig::new(64).await;
    let slot_count = 4;

    let all_custody_columns = rig
        .chain
        .custody_context
        .sampling_columns_for_epoch(rig.chain.epoch().unwrap());
    let available_columns: Vec<u64> = all_custody_columns.to_vec();

    let requested_columns = vec![available_columns[0], available_columns[2]];

    rig.enqueue_data_columns_by_range_request(slot_count, requested_columns.clone());

    let mut received_columns = Vec::new();

    while let Some(next) = rig.network_rx.recv().await {
        if let NetworkMessage::SendResponse {
            peer_id: _,
            response: Response::DataColumnsByRange(data_column),
            inbound_request_id: _,
        } = next
        {
            if let Some(column) = data_column {
                received_columns.push(*column.index());
            } else {
                break;
            }
        } else {
            panic!("unexpected message {:?}", next);
        }
    }

    for received_index in &received_columns {
        assert!(
            requested_columns.contains(received_index),
            "Received column index {} was not in requested columns {:?}",
            received_index,
            requested_columns
        );
    }

    let unique_received: HashSet<_> = received_columns.into_iter().collect();
    assert!(
        !unique_received.is_empty(),
        "Should have received at least some data columns"
    );
}

/// Test that DataColumnsByRange answers in `(slot, column_index)` order, without repeats, when the
/// request lists its columns in another order.
#[tokio::test]
async fn test_data_columns_by_range_response_in_slot_and_column_order() {
    if test_spec::<E>().fulu_fork_epoch.is_none() {
        return;
    };

    let mut rig = TestRig::new(64).await;
    let slot_count = 4;

    let mut available_columns: Vec<u64> = rig
        .chain
        .custody_context
        .sampling_columns_for_epoch(rig.chain.epoch().unwrap())
        .to_vec();
    available_columns.sort_unstable();

    // Decreasing order, with one column twice.
    let requested_columns = vec![
        available_columns[2],
        available_columns[0],
        available_columns[2],
    ];

    rig.enqueue_data_columns_by_range_request(slot_count, requested_columns);

    let mut received = Vec::new();

    while let Some(next) = rig.network_rx.recv().await {
        if let NetworkMessage::SendResponse {
            peer_id: _,
            response: Response::DataColumnsByRange(data_column),
            inbound_request_id: _,
        } = next
        {
            if let Some(column) = data_column {
                received.push((column.slot(), *column.index()));
            } else {
                break;
            }
        } else {
            panic!("unexpected message {:?}", next);
        }
    }

    assert!(
        !received.is_empty(),
        "Should have received at least some data columns"
    );
    let mut expected = received.clone();
    expected.sort_unstable();
    expected.dedup();
    assert_eq!(received, expected);
}

/// Test that DataColumnsByRange keeps serving the columns the node custodied before a CGC
/// increase for ranges custody backfill has not reached yet, and only refuses requests that
/// need a column the node does not have there.
#[tokio::test]
async fn test_data_columns_by_range_during_cgc_backfill() {
    if test_spec::<E>().fulu_fork_epoch.is_none() {
        return;
    };

    let mut rig = TestRig::new(64).await;
    let slot_count = 4;

    let custody_columns = rig
        .chain
        .custody_context
        .custody_columns_for_epoch(Some(Epoch::new(0)))
        .to_vec();
    let custodied_column = custody_columns[0];
    let missing_column = (0..E::number_of_columns() as u64)
        .find(|column| !custody_columns.contains(column))
        .expect("a full node should not custody every column");

    // Perform a CGC increase that takes effect next epoch and has not been backfilled.
    let cgc_change = rig
        .chain
        .custody_context
        .register_validators(vec![(42, 1337)], rig.chain.slot().unwrap())
        .expect("should trigger a CGC increase");
    assert_eq!(cgc_change.effective_epoch, rig.chain.epoch().unwrap() + 1);
    assert!(cgc_change.new_custody_group_count > cgc_change.old_custody_group_count);
    rig.chain.update_data_column_custody_info(Some(
        cgc_change.effective_epoch.start_slot(E::slots_per_epoch()),
    ));

    // A column custodied before the increase is still served.
    rig.enqueue_data_columns_by_range_request(slot_count, vec![custodied_column]);
    let mut received_columns = 0;
    while let Some(next) = rig.network_rx.recv().await {
        if let NetworkMessage::SendResponse {
            peer_id: _,
            response: Response::DataColumnsByRange(data_column),
            inbound_request_id: _,
        } = next
        {
            if let Some(column) = data_column {
                assert_eq!(*column.index(), custodied_column);
                received_columns += 1;
            } else {
                break;
            }
        } else {
            panic!("unexpected message {:?}", next);
        }
    }
    assert!(
        received_columns > 0,
        "Should have received at least some data columns"
    );

    // A request that needs a column the node did not custody at that epoch is refused.
    rig.enqueue_data_columns_by_range_request(slot_count, vec![custodied_column, missing_column]);
    match rig.network_rx.recv().await.expect("a network message") {
        NetworkMessage::SendErrorResponse { error, .. } => {
            assert_matches!(
                error,
                lighthouse_network::rpc::RpcErrorResponse::ResourceUnavailable
            );
        }
        other => panic!("expected SendErrorResponse, got {:?}", other),
    }
}

/// Test that DataColumnsByRange does not return duplicate data columns for skip slots.
///
/// When skip slots occur, `forwards_iter_block_roots` returns the same block root for
/// consecutive slots. The deduplication in `get_block_roots_from_store` must use
/// `unique_by` on the root (not the full `(root, slot)` tuple) to avoid serving
/// duplicate data columns for the same block.
#[tokio::test]
async fn test_data_columns_by_range_no_duplicates_with_skip_slots() {
    if test_spec::<E>().fulu_fork_epoch.is_none() {
        return;
    };

    // Build a chain of 128 slots (4 epochs) with skip slots at positions 5 and 6.
    // After 4 epochs, finalized_epoch=2 (finalized_slot=64). Requesting slots 0-9
    // satisfies req_start_slot + req_count <= finalized_slot (10 <= 64), which routes
    // through `get_block_roots_from_store` — the code path with the bug.
    let skip_slots: HashSet<u64> = [5, 6].into_iter().collect();
    let mut rig = TestRig::new_with_skip_slots(128, &skip_slots).await;

    let all_custody_columns = rig
        .chain
        .custody_context
        .custody_columns_for_epoch(Some(Epoch::new(0)));
    let requested_column = vec![all_custody_columns[0]];

    // Request a range that spans the skip slots (slots 0 through 9).
    let start_slot = 0;
    let slot_count = 10;

    rig.network_beacon_processor
        .send_data_columns_by_range_request(
            PeerId::random(),
            InboundRequestId::new_unchecked(42, 24),
            DataColumnsByRangeRequest {
                start_slot,
                count: slot_count,
                columns: requested_column.clone(),
            },
        )
        .unwrap();

    // Collect block roots from all data column responses.
    let mut block_roots: Vec<Hash256> = Vec::new();

    while let Some(next) = rig.network_rx.recv().await {
        if let NetworkMessage::SendResponse {
            peer_id: _,
            response: Response::DataColumnsByRange(data_column),
            inbound_request_id: _,
        } = next
        {
            if let Some(column) = data_column {
                block_roots.push(column.block_root());
            } else {
                break;
            }
        } else {
            panic!("unexpected message {:?}", next);
        }
    }

    assert!(
        !block_roots.is_empty(),
        "Should have received at least some data columns"
    );

    // Before the fix, skip slots caused the same block root to appear multiple times
    // (once per skip slot) because .unique() on (Hash256, Slot) tuples didn't deduplicate.
    let unique_roots: HashSet<_> = block_roots.iter().collect();
    assert_eq!(
        block_roots.len(),
        unique_roots.len(),
        "Response contained duplicate block roots: got {} columns but only {} unique roots",
        block_roots.len(),
        unique_roots.len(),
    );
}

/// Test that DataColumnsByRange succeeds when the requested range starts at a skip slot
/// that is also the Gloas fork slot.
///
/// The forwards block roots iterator pairs a leading skip slot with the root of the closest
/// prior block. Before the fix, the handler derived the SSZ fork from the skip slot (Gloas)
/// and failed to decode the pre-fork block's stored Fulu sidecar, aborting the whole stream
/// with a server error (https://github.com/sigp/lighthouse/issues/9638).
#[tokio::test]
async fn test_data_columns_by_range_skip_slot_at_fork_boundary() {
    if test_spec::<E>().fulu_fork_epoch.is_none() {
        return;
    };

    let mut spec = test_spec::<E>();
    spec.shard_committee_period = 2;
    spec.gloas_fork_epoch = Some(Epoch::new(2));

    let gloas_fork_slot = Epoch::new(2).start_slot(E::slots_per_epoch());

    // Skip the Gloas fork slot so the last block before the requested range is a Fulu block.
    // Build 160 slots (5 epochs) so finalized_epoch=3 (finalized_slot=96) and a request for
    // slots 64..72 satisfies req_start_slot + req_count <= finalized_slot, routing through
    // `get_block_roots_from_store` — the code path with the bug.
    let skip_slots: HashSet<u64> = [gloas_fork_slot.as_u64()].into_iter().collect();
    let mut rig = TestRig::new_parametric_with_skip_slots(160, &skip_slots, spec).await;

    // Precondition: the last pre-fork block exists and has data columns in the store.
    let pre_fork_root = rig
        .chain
        .block_root_at_slot(gloas_fork_slot - 1, WhenSlotSkipped::None)
        .unwrap()
        .unwrap();
    let stored_columns = rig.chain.store.get_data_column_keys(pre_fork_root).unwrap();
    assert!(
        !stored_columns.is_empty(),
        "precondition: pre-fork block should have data columns in the store"
    );

    let custody_columns = rig
        .chain
        .custody_context
        .custody_columns_for_epoch(Some(Epoch::new(2)));
    let requested_columns: Vec<u64> = custody_columns
        .iter()
        .copied()
        .filter(|c| stored_columns.contains(c))
        .take(1)
        .collect();
    assert!(
        !requested_columns.is_empty(),
        "precondition: a stored column of the pre-fork block should be requested"
    );

    let slot_count = 8;

    // Count the columns stored for blocks within the requested range.
    let mut expected_count = 0;
    for slot in gloas_fork_slot.as_u64()..gloas_fork_slot.as_u64() + slot_count {
        if let Some(root) = rig
            .chain
            .block_root_at_slot(Slot::new(slot), WhenSlotSkipped::None)
            .unwrap()
        {
            let stored = rig.chain.store.get_data_column_keys(root).unwrap();
            expected_count += stored
                .iter()
                .filter(|c| requested_columns.contains(c))
                .count();
        }
    }

    rig.network_beacon_processor
        .send_data_columns_by_range_request(
            PeerId::random(),
            InboundRequestId::new_unchecked(42, 24),
            DataColumnsByRangeRequest {
                start_slot: gloas_fork_slot.as_u64(),
                count: slot_count,
                columns: requested_columns,
            },
        )
        .unwrap();

    // The stream must terminate without a server error, and no returned sidecar may belong
    // to a block before the requested range.
    let mut received_count = 0;
    while let Some(next) = rig.network_rx.recv().await {
        if let NetworkMessage::SendResponse {
            peer_id: _,
            response: Response::DataColumnsByRange(data_column),
            inbound_request_id: _,
        } = next
        {
            if let Some(column) = data_column {
                assert!(
                    column.slot() >= gloas_fork_slot,
                    "received column for pre-range slot {}",
                    column.slot()
                );
                received_count += 1;
            } else {
                break;
            }
        } else {
            panic!("unexpected message {:?}", next);
        }
    }

    assert_eq!(received_count, expected_count);
    assert!(
        expected_count > 0,
        "in-range blocks should have data columns"
    );
}

#[tokio::test]
async fn test_payload_envelopes_by_range() {
    // Only test when Gloas fork is scheduled
    if test_spec::<E>().gloas_fork_epoch.is_none() {
        return;
    };

    let mut rig = TestRig::new(64).await;
    let start_slot = 0;
    let slot_count = 32;

    // The harness stores a valid payload envelope for every produced Gloas block.
    let mut expected_roots = Vec::new();
    for slot in start_slot..slot_count {
        // Genesis (slot 0) has no canonical execution payload, so the by-range handler filters it
        // out via `block_has_canonical_payload` even if an envelope is stored for it.
        if slot == 0 {
            continue;
        }
        if let Some(root) = rig
            .chain
            .block_root_at_slot(Slot::new(slot), WhenSlotSkipped::None)
            .unwrap()
        {
            expected_roots.push(root);
        }
    }

    rig.enqueue_payload_envelopes_by_range_request(start_slot, slot_count);

    let mut actual_roots = Vec::new();
    while let Some(next) = rig.network_rx.recv().await {
        if let NetworkMessage::SendResponse {
            peer_id: _,
            response: Response::PayloadEnvelopesByRange(envelope),
            inbound_request_id: _,
        } = next
        {
            if let Some(env) = envelope {
                actual_roots.push(env.beacon_block_root());
            } else {
                break;
            }
        } else if let NetworkMessage::SendErrorResponse { .. } = next {
            // Error response terminates the stream
            break;
        } else {
            panic!("unexpected message {:?}", next);
        }
    }
    assert_eq!(expected_roots, actual_roots);
}

#[tokio::test]
async fn test_payload_envelopes_by_root() {
    // Only test when Gloas fork is scheduled
    if test_spec::<E>().gloas_fork_epoch.is_none() {
        return;
    };

    let mut rig = TestRig::new(64).await;

    let block_root = rig
        .chain
        .block_root_at_slot(Slot::new(1), WhenSlotSkipped::None)
        .unwrap()
        .unwrap();

    let roots = RuntimeVariableList::new(vec![block_root], 1).unwrap();
    rig.enqueue_payload_envelopes_by_root_request(roots);

    let mut actual_roots = Vec::new();
    while let Some(next) = rig.network_rx.recv().await {
        if let NetworkMessage::SendResponse {
            peer_id: _,
            response: Response::PayloadEnvelopesByRoot(envelope),
            inbound_request_id: _,
        } = next
        {
            if let Some(env) = envelope {
                actual_roots.push(env.beacon_block_root());
            } else {
                break;
            }
        } else {
            panic!("unexpected message {:?}", next);
        }
    }
    assert_eq!(vec![block_root], actual_roots);
}

#[tokio::test]
async fn test_payload_envelopes_by_root_unknown_root_returns_empty() {
    // Only test when Gloas fork is scheduled
    if test_spec::<E>().gloas_fork_epoch.is_none() {
        return;
    };

    let mut rig = TestRig::new(64).await;

    // Use a root with no block: the harness persists an envelope for every block it produces, so a
    // real block root would already have one. An unknown root has no stored envelope.
    let block_root = Hash256::repeat_byte(0xaa);

    let roots = RuntimeVariableList::new(vec![block_root], 1).unwrap();
    rig.enqueue_payload_envelopes_by_root_request(roots);

    let mut actual_count = 0;
    while let Some(next) = rig.network_rx.recv().await {
        if let NetworkMessage::SendResponse {
            peer_id: _,
            response: Response::PayloadEnvelopesByRoot(envelope),
            inbound_request_id: _,
        } = next
        {
            if envelope.is_some() {
                actual_count += 1;
            } else {
                break;
            }
        } else {
            panic!("unexpected message {:?}", next);
        }
    }
    assert_eq!(0, actual_count);
}

#[tokio::test]
async fn test_payload_envelopes_by_range_no_duplicates_with_skip_slots() {
    // Only test when Gloas fork is scheduled
    if test_spec::<E>().gloas_fork_epoch.is_none() {
        return;
    };

    // Build a chain of 128 slots (4 epochs) with skip slots at positions 5 and 6.
    let skip_slots: HashSet<u64> = [5, 6].into_iter().collect();
    let mut rig = TestRig::new_with_skip_slots(128, &skip_slots).await;

    let start_slot = 0u64;
    let slot_count = 10u64;

    rig.enqueue_payload_envelopes_by_range_request(start_slot, slot_count);

    let mut beacon_block_roots: Vec<Hash256> = Vec::new();
    while let Some(next) = rig.network_rx.recv().await {
        if let NetworkMessage::SendResponse {
            peer_id: _,
            response: Response::PayloadEnvelopesByRange(envelope),
            inbound_request_id: _,
        } = next
        {
            if let Some(env) = envelope {
                beacon_block_roots.push(env.beacon_block_root());
            } else {
                break;
            }
        } else if let NetworkMessage::SendErrorResponse { .. } = next {
            break;
        } else {
            panic!("unexpected message {:?}", next);
        }
    }

    assert!(
        !beacon_block_roots.is_empty(),
        "Should have received at least some payload envelopes"
    );

    // Skip slots should not cause duplicate envelopes for the same block root
    let unique_roots: HashSet<_> = beacon_block_roots.iter().collect();
    assert_eq!(
        beacon_block_roots.len(),
        unique_roots.len(),
        "Response contained duplicate block roots: got {} envelopes but only {} unique roots",
        beacon_block_roots.len(),
        unique_roots.len(),
    );
}

// TODO(ePBS): Add integration tests for envelope deferral (UnknownBlockForEnvelope):
//   1. Gossip envelope arrives before its block → queued via UnknownBlockForEnvelope
//   2. Block imported → envelope released and processed successfully
//   3. Timeout path → envelope released and re-verified

/// Drain `network_rx` collecting `Response::BlocksByHead(Some(_))` block roots until the
/// stream terminator (`None`) arrives. Panics on any other message type so tests fail
/// loudly if an error response sneaks in.
async fn drain_blocks_by_head_response(rig: &mut TestRig) -> Vec<Hash256> {
    let mut roots = Vec::new();
    while let Some(msg) = rig.network_rx.recv().await {
        match msg {
            NetworkMessage::SendResponse {
                response: Response::BlocksByHead(Some(block)),
                ..
            } => roots.push(block.canonical_root()),
            NetworkMessage::SendResponse {
                response: Response::BlocksByHead(None),
                ..
            } => return roots,
            other => panic!("unexpected message: {:?}", other),
        }
    }
    roots
}

// `BlocksByHead` request that crosses the finalized boundary: proto-array supplies
// the unfinalized head + ancestors down to the finalized root, then the freezer's
// `BeaconBlockRoots` index supplies the rest. Verifies the spillover path
// `get_block_roots_ancestor_of_head` takes when count > proto-array depth.
#[tokio::test]
async fn test_blocks_by_head_spillover_into_freezer() {
    // Long enough for finalization + state migration to populate the freezer.
    let mut rig = TestRig::new(SLOTS_PER_EPOCH * 4).await;

    // Sanity-check the precondition: finalization advanced past genesis and the split
    // slot is non-zero, so the freezer's `BeaconBlockRoots` column has entries.
    assert!(
        rig.chain
            .canonical_head
            .cached_head()
            .finalized_checkpoint()
            .epoch
            > Epoch::new(0),
        "test precondition: chain must have finalized past epoch 0",
    );
    assert!(
        rig.chain.store.get_split_slot() > Slot::new(0),
        "test precondition: state migration must have populated the freezer",
    );

    let head_slot = rig.chain.canonical_head.cached_head().head_slot();
    let head_root = rig.chain.canonical_head.cached_head().head_block_root();

    // Walk all the way back to slot 1: exercises both proto-array (above finalization)
    // and freezer (at/below finalization).
    let count = head_slot.as_u64();
    rig.enqueue_blocks_by_head_request(head_root, count);
    let actual = drain_blocks_by_head_response(&mut rig).await;

    // Build the canonical descending root list independently. The harness has no skip
    // slots so every slot in [1, head_slot] has a unique block, but we still dedup
    // defensively to mirror the function under test.
    let mut expected: Vec<Hash256> = Vec::new();
    let mut last: Option<Hash256> = None;
    for offset in 0..count {
        let slot = Slot::new(head_slot.as_u64() - offset);
        if let Some(root) = rig
            .chain
            .block_root_at_slot(slot, WhenSlotSkipped::Prev)
            .unwrap()
            && Some(root) != last
        {
            expected.push(root);
            last = Some(root);
        }
    }

    assert_eq!(
        actual, expected,
        "BlocksByHead must serve the full canonical parent chain across the finalized boundary",
    );
    assert_eq!(actual.first(), Some(&head_root), "first root must be head");
}

// `BlocksByHead` with `beacon_root` set to a finalized block root (case-2 fallback in
// `get_block_roots_ancestor_of_head`): proto-array doesn't track it, so we
// `get_blinded_block` for its slot, verify canonicity via the freezer index, and walk
// back from there.
#[tokio::test]
async fn test_blocks_by_head_finalized_root() {
    let mut rig = TestRig::new(SLOTS_PER_EPOCH * 4).await;

    let finalized_root = rig
        .chain
        .canonical_head
        .cached_head()
        .finalized_checkpoint()
        .root;
    let finalized_slot = rig
        .chain
        .get_blinded_block(&finalized_root)
        .unwrap()
        .expect("finalized block exists in store")
        .slot();
    assert!(
        finalized_slot > Slot::new(0),
        "test precondition: finalized block must not be genesis",
    );

    let count = 8u64.min(finalized_slot.as_u64());
    rig.enqueue_blocks_by_head_request(finalized_root, count);
    let actual = drain_blocks_by_head_response(&mut rig).await;

    let mut expected: Vec<Hash256> = Vec::new();
    let mut last: Option<Hash256> = None;
    for offset in 0..count {
        let slot = Slot::new(finalized_slot.as_u64() - offset);
        if let Some(root) = rig
            .chain
            .block_root_at_slot(slot, WhenSlotSkipped::Prev)
            .unwrap()
            && Some(root) != last
        {
            expected.push(root);
            last = Some(root);
        }
    }

    assert_eq!(actual, expected);
    assert_eq!(
        actual.first(),
        Some(&finalized_root),
        "first root must be the requested finalized root",
    );
}

// `BlocksByHead` for a `beacon_root` we don't have. Spec says we MUST return an error
// (we map this to `ResourceUnavailable`).
#[tokio::test]
async fn test_blocks_by_head_unknown_root() {
    let mut rig = TestRig::new(SLOTS_PER_EPOCH).await;
    rig.enqueue_blocks_by_head_request(Hash256::repeat_byte(0xab), 4);

    match rig.network_rx.recv().await.expect("a network message") {
        NetworkMessage::SendErrorResponse { error, .. } => {
            assert_matches!(
                error,
                lighthouse_network::rpc::RpcErrorResponse::ResourceUnavailable
            );
        }
        other => panic!("expected SendErrorResponse, got {:?}", other),
    }
}
/// The opt-in `cl` telemetry hooks observe a real gossip block through beacon-processor
/// admission, gossip verification and import, and leave its processing unchanged.
///
/// The recorder is process-wide; nextest runs each test in its own process. The exporter points
/// at a closed port: export failure must never affect block processing.
#[tokio::test]
async fn cl_telemetry_observes_gossip_block_lifecycle() {
    use eth_telemetry::cl;
    let mut config = eth_telemetry::Config::new("http://127.0.0.1:1", "test-node", "test").unwrap();
    config.cl_context_data = Some(cl::context(
        &format!("{:#x}", Hash256::ZERO),
        0,
        Duration::from_secs(12),
        "test",
        "test-node",
        true,
        false,
        "test-libp2p",
    ));
    let recorder = eth_telemetry::Recorder::start(config).unwrap();
    assert!(eth_telemetry::install_global(recorder.clone()).is_ok());
    let generated = |name: &str| {
        recorder
            .snapshot()
            .families
            .into_iter()
            .find(|(family, _)| *family == name)
            .unwrap()
            .1
            .generated
    };

    let mut rig = new_rig_disable_blobs_pre_fulu().await;
    // The rig builds its chain through `BeaconChain::import_block` without any gossip receipt:
    // the import stage covers every ingress path, so those blocks already produced results.
    let imports_before = generated("eth.cl.object_stage");
    assert_eq!(imports_before, SMALL_CHAIN);
    assert_eq!(generated("eth.cl.object_received"), 0);
    // Delivery and inline decode, as `lighthouse_network` performs them before this crate.
    let id = lighthouse_network::service::cl_telemetry::gossip_id(&junk_message_id());
    let attempt = cl::received(
        cl::Kind::Block,
        "/eth2/00000000/beacon_block/ssz_snappy",
        &id,
    )
    .unwrap();
    attempt.decode_started();
    attempt.decode_finished();
    cl::decoded(
        &attempt,
        &id,
        cl::block_object(
            rig.next_block.slot().as_u64(),
            rig.next_block.message().proposer_index(),
        ),
    );
    cl::handoff(attempt);
    assert_eq!(generated("eth.cl.object_received"), 1);
    assert_eq!(generated("eth.cl.object_processed"), 0);

    rig.enqueue_gossip_block();
    rig.assert_event_journal_completes(&[WorkType::GossipBlock])
        .await;
    // One attempt closed at the verifier's return: an accepted record is only generated with
    // both validation boundaries and a decoded object, so this is the complete lifecycle.
    assert_eq!(generated("eth.cl.object_processed"), 1);
    // The attempt is closed: a later submission of the same ID finds nothing to adopt.
    assert!(cl::submit(&id).is_none());

    let num_data_columns = rig.next_data_columns.as_ref().map(|c| c.len()).unwrap_or(0);
    for i in 0..num_data_columns {
        rig.enqueue_gossip_data_columns(i);
        rig.assert_event_journal_completes(&[WorkType::GossipDataColumnSidecar])
            .await;
    }
    rig.wait_for_head_root(rig.next_block.canonical_root())
        .await;
    // Exactly one fresh import result for the one block imported from gossip.
    assert_eq!(generated("eth.cl.object_stage"), imports_before + 1);
    assert_eq!(generated("eth.cl.object_publication"), 0);
    assert_eq!(generated("eth.cl.object_received"), 1);
}

/// A gossip envelope with the `cl` profile enabled: the hooks observe its receipt, queue
/// admission, gossip verification and import, and leave its processing unchanged. An envelope
/// that arrives before its block closes its attempt once the reprocess queue holds it.
#[tokio::test]
async fn cl_telemetry_observes_gossip_envelope_lifecycle() {
    use eth_telemetry::cl;
    if test_spec::<E>().gloas_fork_epoch.is_none() {
        return;
    }
    let mut config = eth_telemetry::Config::new("http://127.0.0.1:1", "test-node", "test").unwrap();
    config.cl_context_data = Some(cl::context(
        &format!("{:#x}", Hash256::ZERO),
        0,
        Duration::from_secs(12),
        "test",
        "test-node",
        true,
        true,
        "test-libp2p",
    ));
    let recorder = eth_telemetry::Recorder::start(config).unwrap();
    assert!(eth_telemetry::install_global(recorder.clone()).is_ok());
    let generated = |name: &str| {
        recorder
            .snapshot()
            .families
            .into_iter()
            .find(|(family, _)| *family == name)
            .unwrap()
            .1
            .generated
    };

    let mut rig = TestRig::new_parametric(TestRigParams {
        chain_length: SMALL_CHAIN,
        beacon_processor_config: Default::default(),
        node_custody_type: Default::default(),
        generate_blobs: false,
        enable_partial_columns: true,
        spec: test_spec::<E>(),
    })
    .await;
    let envelope = rig.next_block_envelope.clone().unwrap();
    let block_root = rig.next_block.canonical_root();
    let id = lighthouse_network::service::cl_telemetry::gossip_id(&junk_message_id());
    // Delivery and inline decode, as `lighthouse_network` performs them before this crate.
    let deliver = || {
        let attempt = cl::received(
            cl::Kind::Envelope,
            "/eth2/00000000/execution_payload/ssz_snappy",
            &id,
        )
        .unwrap();
        attempt.decode_started();
        attempt.decode_finished();
        cl::decoded(
            &attempt,
            &id,
            cl::envelope_object(
                envelope.slot().as_u64(),
                envelope.builder_index(),
                format!("{:#x}", envelope.beacon_block_root()),
                format!("{:#x}", envelope.block_hash().into_root()),
            ),
        );
        cl::handoff(attempt);
    };
    let stages_before = generated("eth.cl.object_stage");

    // The block is unknown: the envelope waits in the reprocess queue.
    deliver();
    assert_eq!(generated("eth.cl.object_received"), 1);
    rig.enqueue_gossip_envelope();
    rig.assert_event_journal_completes(&[WorkType::GossipExecutionPayload])
        .await;
    assert_eq!(generated("eth.cl.object_processed"), 1);
    assert!(cl::submit(&id).is_none());

    // The block arrives: its import is one stage result, and it releases the waiting envelope,
    // whose re-verification opens no attempt and whose import is one stage result.
    rig.enqueue_gossip_block();
    rig.assert_event_journal_contains_ordered(&[
        WorkType::GossipBlock,
        WorkType::DelayedImportEnvelope,
    ])
    .await;
    // The released work finishes its import after the worker is freed.
    let imported = async {
        while rig
            .chain
            .get_payload_envelope(&block_root)
            .unwrap()
            .is_none()
        {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    };
    tokio::time::timeout(Duration::from_secs(5), imported)
        .await
        .expect("the released envelope is imported");
    assert_eq!(generated("eth.cl.object_processed"), 1);
    assert_eq!(generated("eth.cl.object_stage"), stages_before + 2);

    // A later copy of the same message is a new attempt on the first receipt. It is now a
    // duplicate, and the gossip verifier closes it.
    deliver();
    rig.enqueue_gossip_envelope();
    rig.assert_event_journal_contains_ordered(&[WorkType::GossipExecutionPayload])
        .await;
    assert_eq!(generated("eth.cl.object_processed"), 2);
    assert!(cl::submit(&id).is_none());
    assert_eq!(generated("eth.cl.object_stage"), stages_before + 2);
    assert_eq!(generated("eth.cl.object_received"), 1);
    assert_eq!(generated("eth.cl.object_publication"), 0);
}
