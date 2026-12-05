use beacon_chain::custody_context::NodeCustodyType;
use beacon_chain::proposer_preferences_verification::gossip_verified_proposer_preferences::GossipVerifiedProposerPreferences;
use beacon_chain::test_utils::RelativeSyncCommittee;
use beacon_chain::{
    BeaconChain, ChainConfig, StateSkipConfig, WhenSlotSkipped,
    test_utils::{
        AttestationStrategy, BeaconChainHarness, BlockStrategy, EphemeralHarnessType,
        fork_name_from_env, pooled_payload_attestation_bits, ptc_seats, test_spec,
    },
};
use bls::{AggregateSignature, Keypair, PublicKeyBytes, SecretKey, Signature, SignatureBytes};
use eth2::{
    BLOB_DATA_INCLUDED_HEADER, BeaconNodeHttpClient, CONSENSUS_VERSION_HEADER, CONTENT_TYPE_HEADER,
    Error,
    Error::ServerMessage,
    JSON_CONTENT_TYPE_HEADER, Timeouts,
    mixin::{RequestAccept, ResponseForkName, ResponseOptional},
    types::{
        BlockId as CoreBlockId, ForkChoiceNode, ProduceBlockV3Response, ProduceBlockV4Metadata,
        StateId as CoreStateId, *,
    },
};
use execution_layer::expected_gas_limit;
use execution_layer::test_utils::{
    DEFAULT_BUILDER_PAYLOAD_VALUE_WEI, DEFAULT_GAS_LIMIT, DEFAULT_MOCK_EL_PAYLOAD_VALUE_WEI,
    MockBuilder, Operation, mock_builder_extra_data, mock_el_extra_data,
};
use fixed_bytes::FixedBytesExtended;
use fork_choice::PayloadStatus;
use futures::FutureExt;
use futures::stream::{Stream, StreamExt};
use http_api::{
    BlockId, StateId,
    test_utils::{ApiServer, create_api_server},
};
use lighthouse_network::{Enr, PeerId, types::SyncState};
use network::NetworkReceivers;
use network_utils::enr_ext::EnrExt;
use operation_pool::attestation_storage::CheckpointKey;
use proto_array::{ExecutionStatus, ParentPayloadStatus, PayloadBlockHash, core::ProtoNode};
use reqwest::{RequestBuilder, Response, StatusCode};
use sensitive_url::SensitiveUrl;
use serde_utils::quoted_u64::Quoted;
use slot_clock::SlotClock;
use ssz::{BitList, Decode};
use state_processing::GloasVerificationContext;
use state_processing::per_block_processing::get_expected_withdrawals;
use state_processing::per_slot_processing;
use state_processing::state_advance::partial_state_advance;
use std::convert::TryInto;
use std::sync::Arc;
use store::StoreOp;
use tokio::time::Duration;
use tree_hash::TreeHash;
use types::ApplicationDomain;
use types::{
    Address, Builder, Domain, EthSpec, ExecutionBlockHash, ExecutionPayloadBidGloas,
    ExecutionPayloadBidHeze, Hash256, ProposerPreferences, RelativeEpoch, SelectionProof,
    SignedExecutionPayloadBid, SignedExecutionPayloadBidGloas, SignedExecutionPayloadBidHeze,
    SignedExecutionPayloadEnvelope, SignedProposerPreferences, SignedRoot, SingleAttestation, Slot,
    Spec,
    attestation::AttestationBase,
    consts::gloas::{BUILDER_INDEX_SELF_BUILD, PAYLOAD_BUILDER_VERSION},
};

type E = Spec;

const SLOTS_PER_EPOCH: u64 = Spec::SLOTS_PER_EPOCH as u64;
const VALIDATOR_COUNT: usize = SLOTS_PER_EPOCH as usize;
const CHAIN_LENGTH: u64 = SLOTS_PER_EPOCH * 5 - 1; // Make `next_block` an epoch transition
const JUSTIFIED_EPOCH: u64 = 4;
const FINALIZED_EPOCH: u64 = 3;
const EXTERNAL_ADDR: &str = "/ip4/0.0.0.0/tcp/9000";

/// Skipping the slots around the epoch boundary allows us to check that we're obtaining states
/// from skipped slots for the finalized and justified checkpoints (instead of the state from the
/// block that those roots point to).
const SKIPPED_SLOTS: &[u64] = &[
    JUSTIFIED_EPOCH * SLOTS_PER_EPOCH - 1,
    JUSTIFIED_EPOCH * SLOTS_PER_EPOCH,
    FINALIZED_EPOCH * SLOTS_PER_EPOCH - 1,
    FINALIZED_EPOCH * SLOTS_PER_EPOCH,
];

struct ApiTester {
    ctx: Arc<http_api::Context<EphemeralHarnessType<E>>>,
    harness: Arc<BeaconChainHarness<EphemeralHarnessType<E>>>,
    chain: Arc<BeaconChain<EphemeralHarnessType<E>>>,
    client: BeaconNodeHttpClient,
    next_block: PublishBlockRequest<E>,
    reorg_block: PublishBlockRequest<E>,
    attestations: Vec<Attestation<E>>,
    single_attestations: Vec<SingleAttestation>,
    contribution_and_proofs: Vec<SignedContributionAndProof<E>>,
    attester_slashing: AttesterSlashing<E>,
    proposer_slashing: ProposerSlashing,
    voluntary_exit: SignedVoluntaryExit,
    bls_to_execution_change: SignedBlsToExecutionChange,
    network_rx: NetworkReceivers<E>,
    local_enr: Enr,
    external_peer_id: PeerId,
    mock_builder: Option<Arc<MockBuilder<E>>>,
}

struct ApiTesterConfig {
    spec: ChainSpec,
    retain_historic_states: bool,
    node_custody_type: NodeCustodyType,
}

struct BuilderStateTestFixture {
    state_id: CoreStateId,
    pending_id: BuilderId,
}

struct BuilderPendingWithdrawalsTestFixture {
    state_id: CoreStateId,
    withdrawals: Vec<types::BuilderPendingWithdrawal>,
}

struct BuilderPendingPaymentsTestFixture {
    state_id: CoreStateId,
    payments: Vec<types::BuilderPendingPayment>,
}

impl Default for ApiTesterConfig {
    fn default() -> Self {
        let mut spec = E::default_spec();
        spec.shard_committee_period = 2;
        Self {
            spec,
            retain_historic_states: false,
            node_custody_type: NodeCustodyType::Fullnode,
        }
    }
}

impl ApiTesterConfig {
    fn retain_historic_states(mut self) -> Self {
        self.retain_historic_states = true;
        self
    }
}

impl ApiTester {
    pub async fn new() -> Self {
        // This allows for testing voluntary exits without building out a massive chain.
        Self::new_from_config(ApiTesterConfig::default()).await
    }

    pub async fn new_with_hard_forks() -> Self {
        let config = ApiTesterConfig {
            spec: test_spec::<E>(),
            ..Default::default()
        };
        Self::new_from_config(config).await
    }

    pub async fn new_from_config(config: ApiTesterConfig) -> Self {
        let spec = Arc::new(config.spec);

        let mut harness = BeaconChainHarness::builder(E::default())
            .spec(spec.clone())
            .chain_config(ChainConfig {
                archive: config.retain_historic_states,
                ..ChainConfig::default()
            })
            .deterministic_keypairs(VALIDATOR_COUNT)
            .deterministic_withdrawal_keypairs(VALIDATOR_COUNT)
            .fresh_ephemeral_store()
            .mock_execution_layer()
            .node_custody_type(config.node_custody_type)
            .build();

        harness.advance_slot();

        for _ in 0..CHAIN_LENGTH {
            let slot = harness.chain.slot().unwrap().as_u64();

            if !SKIPPED_SLOTS.contains(&slot) {
                harness
                    .extend_chain_with_light_client_data(
                        1,
                        BlockStrategy::OnCanonicalHead,
                        AttestationStrategy::AllValidators,
                    )
                    .await;
            }

            harness.advance_slot();
        }

        let head = harness.chain.head_snapshot();

        assert_eq!(
            harness.chain.slot().unwrap(),
            head.beacon_block.slot() + 1,
            "precondition: current slot is one after head"
        );

        // Set a min blob count for the next block for get_blobs testing
        harness.execution_block_generator().set_min_blob_count(2);

        let (next_block, _next_state) = harness
            .make_block(head.beacon_state.clone(), harness.chain.slot().unwrap())
            .await;
        let next_block = PublishBlockRequest::from(next_block);

        // `make_block` adds random graffiti, so this will produce an alternate block
        let (reorg_block, _reorg_state) = harness
            .make_block(head.beacon_state.clone(), harness.chain.slot().unwrap() + 1)
            .await;
        let reorg_block = PublishBlockRequest::from(reorg_block);

        let head_state_root = head.beacon_state_root();
        let attestations = harness
            .get_unaggregated_attestations(
                &AttestationStrategy::AllValidators,
                &head.beacon_state,
                head_state_root,
                head.beacon_block_root,
                harness.chain.slot().unwrap(),
            )
            .into_iter()
            .flat_map(|vec| vec.into_iter().map(|(attestation, _subnet_id)| attestation))
            .collect::<Vec<_>>();

        assert!(
            !attestations.is_empty(),
            "precondition: attestations for testing"
        );

        let fork_name = harness
            .chain
            .spec
            .fork_name_at_slot::<E>(harness.chain.slot().unwrap());

        let single_attestations = if fork_name.electra_enabled() {
            harness
                .get_single_attestations(
                    &AttestationStrategy::AllValidators,
                    &head.beacon_state,
                    head_state_root,
                    head.beacon_block_root,
                    harness.chain.slot().unwrap(),
                )
                .into_iter()
                .flat_map(|vec| vec.into_iter().map(|(attestation, _subnet_id)| attestation))
                .collect::<Vec<_>>()
        } else {
            vec![]
        };

        let current_epoch = harness
            .chain
            .slot()
            .expect("should get current slot")
            .epoch(E::slots_per_epoch());
        let is_altair = spec
            .altair_fork_epoch
            .map(|epoch| epoch <= current_epoch)
            .unwrap_or(false);
        let contribution_and_proofs = if is_altair {
            harness
                .make_sync_contributions(
                    &head.beacon_state,
                    head_state_root,
                    harness.chain.slot().unwrap(),
                    RelativeSyncCommittee::Current,
                )
                .into_iter()
                .filter_map(|(_, contribution)| contribution)
                .collect::<Vec<_>>()
        } else {
            vec![]
        };

        let attester_slashing = harness.make_attester_slashing(vec![0, 1]);
        let proposer_slashing = harness.make_proposer_slashing(2);
        let voluntary_exit = harness.make_voluntary_exit(3, harness.chain.epoch().unwrap());
        let bls_to_execution_change = harness.make_bls_to_execution_change(4, Address::zero());

        let chain = harness.chain.clone();

        assert_eq!(
            chain
                .canonical_head
                .cached_head()
                .finalized_checkpoint()
                .epoch,
            2,
            "precondition: finality"
        );
        assert_eq!(
            chain
                .canonical_head
                .cached_head()
                .justified_checkpoint()
                .epoch,
            3,
            "precondition: justification"
        );

        let ApiServer {
            ctx,
            server,
            listening_socket,
            network_rx,
            local_enr,
            external_peer_id,
        } = create_api_server(chain.clone(), &harness.runtime).await;

        harness.runtime.task_executor.spawn(server, "api_server");

        // Late-initalize the mock builder now that the mock execution node and beacon API ports
        // have been allocated.
        let beacon_api_port = listening_socket.port();
        let beacon_url =
            SensitiveUrl::parse(format!("http://127.0.0.1:{beacon_api_port}").as_str()).unwrap();

        // Be strict with validator registrations, but don't bother applying operations, that flag
        // is only used by mock-builder tests.
        let strict_registrations = true;
        let apply_operations = true;

        let mock_builder_server =
            harness.set_mock_builder(beacon_url.clone(), strict_registrations, apply_operations);

        // Start the mock builder service prior to building the chain out.
        harness
            .runtime
            .task_executor
            .spawn(mock_builder_server, "mock_builder_server");

        let mock_builder = harness.mock_builder.clone();

        let client = BeaconNodeHttpClient::new(
            beacon_url,
            Timeouts::set_all(harness.spec.get_slot_duration()),
        );

        Self {
            ctx,
            harness: Arc::new(harness),
            chain,
            client,
            next_block,
            reorg_block,
            attestations,
            single_attestations,
            contribution_and_proofs,
            attester_slashing,
            proposer_slashing,
            voluntary_exit,
            bls_to_execution_change,
            network_rx,
            local_enr,
            external_peer_id,
            mock_builder,
        }
    }

    pub async fn new_from_genesis() -> Self {
        let harness = Arc::new(
            BeaconChainHarness::builder(E::default())
                .default_spec()
                .deterministic_keypairs(VALIDATOR_COUNT)
                .deterministic_withdrawal_keypairs(VALIDATOR_COUNT)
                .fresh_ephemeral_store()
                .mock_execution_layer()
                .build(),
        );

        harness.advance_slot();

        let head = harness.chain.head_snapshot();

        let (next_block, _next_state) = harness
            .make_block(head.beacon_state.clone(), harness.chain.slot().unwrap())
            .await;
        let next_block = PublishBlockRequest::from(next_block);

        // `make_block` adds random graffiti, so this will produce an alternate block
        let (reorg_block, _reorg_state) = harness
            .make_block(head.beacon_state.clone(), harness.chain.slot().unwrap())
            .await;
        let reorg_block = PublishBlockRequest::from(reorg_block);

        let head_state_root = head.beacon_state_root();
        let attestations = harness
            .get_unaggregated_attestations(
                &AttestationStrategy::AllValidators,
                &head.beacon_state,
                head_state_root,
                head.beacon_block_root,
                harness.chain.slot().unwrap(),
            )
            .into_iter()
            .flat_map(|vec| vec.into_iter().map(|(attestation, _subnet_id)| attestation))
            .collect::<Vec<_>>();

        let attester_slashing = harness.make_attester_slashing(vec![0, 1]);
        let proposer_slashing = harness.make_proposer_slashing(2);
        let voluntary_exit = harness.make_voluntary_exit(3, harness.chain.epoch().unwrap());
        let bls_to_execution_change = harness.make_bls_to_execution_change(4, Address::zero());

        let chain = harness.chain.clone();

        let ApiServer {
            ctx,
            server,
            listening_socket,
            network_rx,
            local_enr,
            external_peer_id,
        } = create_api_server(chain.clone(), &harness.runtime).await;

        harness.runtime.task_executor.spawn(server, "api_server");

        let client = BeaconNodeHttpClient::new(
            SensitiveUrl::parse(&format!(
                "http://{}:{}",
                listening_socket.ip(),
                listening_socket.port()
            ))
            .unwrap(),
            Timeouts::set_all(harness.spec.get_slot_duration()),
        );

        Self {
            ctx,
            harness,
            chain,
            client,
            next_block,
            reorg_block,
            attestations,
            single_attestations: vec![],
            contribution_and_proofs: vec![],
            attester_slashing,
            proposer_slashing,
            voluntary_exit,
            bls_to_execution_change,
            network_rx,
            local_enr,
            external_peer_id,
            mock_builder: None,
        }
    }

    fn validator_keypairs(&self) -> &[Keypair] {
        &self.harness.validator_keypairs
    }

    pub async fn new_mev_tester() -> Self {
        let tester = Self::new_with_hard_forks()
            .await
            .test_post_validator_register_validator()
            .await;
        // Make sure bids always meet the minimum threshold.
        tester.mock_builder.as_ref().unwrap();
        tester
    }

    pub async fn new_mev_tester_default_payload_value() -> Self {
        let mut config = ApiTesterConfig::default();
        config.spec.altair_fork_epoch = Some(Epoch::new(0));
        config.spec.bellatrix_fork_epoch = Some(Epoch::new(0));
        let tester = Self::new_from_config(config)
            .await
            .test_post_validator_register_validator()
            .await;
        tester
            .mock_builder
            .as_ref()
            .unwrap()
            .add_operation(Operation::Value(Uint256::from(
                DEFAULT_BUILDER_PAYLOAD_VALUE_WEI,
            )));
        tester
    }

    fn skip_slots(self, count: u64) -> Self {
        for _ in 0..count {
            self.chain
                .slot_clock
                .set_slot(self.chain.slot().unwrap().as_u64() + 1);
        }

        self
    }

    fn interesting_state_ids(&self) -> Vec<StateId> {
        let mut ids = vec![
            StateId(CoreStateId::Head),
            StateId(CoreStateId::Genesis),
            StateId(CoreStateId::Finalized),
            StateId(CoreStateId::Justified),
            StateId(CoreStateId::Slot(Slot::new(0))),
            StateId(CoreStateId::Slot(Slot::new(32))),
            StateId(CoreStateId::Slot(Slot::from(SKIPPED_SLOTS[0]))),
            StateId(CoreStateId::Slot(Slot::from(SKIPPED_SLOTS[1]))),
            StateId(CoreStateId::Slot(Slot::from(SKIPPED_SLOTS[2]))),
            StateId(CoreStateId::Slot(Slot::from(SKIPPED_SLOTS[3]))),
            StateId(CoreStateId::Root(Hash256::zero())),
        ];
        ids.push(StateId(CoreStateId::Root(
            self.chain.canonical_head.cached_head().head_state_root(),
        )));
        ids
    }

    fn interesting_block_ids(&self) -> Vec<BlockId> {
        let mut ids = vec![
            BlockId(CoreBlockId::Head),
            BlockId(CoreBlockId::Genesis),
            BlockId(CoreBlockId::Finalized),
            BlockId(CoreBlockId::Justified),
            BlockId(CoreBlockId::Slot(Slot::new(0))),
            BlockId(CoreBlockId::Slot(Slot::new(32))),
            BlockId(CoreBlockId::Slot(Slot::from(SKIPPED_SLOTS[0]))),
            BlockId(CoreBlockId::Slot(Slot::from(SKIPPED_SLOTS[1]))),
            BlockId(CoreBlockId::Slot(Slot::from(SKIPPED_SLOTS[2]))),
            BlockId(CoreBlockId::Slot(Slot::from(SKIPPED_SLOTS[3]))),
            BlockId(CoreBlockId::Root(Hash256::zero())),
        ];
        ids.push(BlockId(CoreBlockId::Root(
            self.chain.canonical_head.cached_head().head_block_root(),
        )));
        ids
    }
    pub async fn test_beacon_genesis(self) -> Self {
        let result = self.client.get_beacon_genesis().await.unwrap().data;

        let state = &self.chain.head_snapshot().beacon_state;
        let expected = GenesisData {
            genesis_time: state.genesis_time(),
            genesis_validators_root: state.genesis_validators_root(),
            genesis_fork_version: self.chain.spec.genesis_fork_version,
        };

        assert_eq!(result, expected);

        self
    }

    // finalization tests
    pub async fn test_beacon_states_root_finalized(self) -> Self {
        for state_id in self.interesting_state_ids() {
            let state_root = state_id.root(&self.chain);
            let state = state_id.state(&self.chain);

            // if .root or .state fail, skip the test. those would be errors outside the scope
            // of this test, here we're testing the finalized field assuming the call to .is_finalized_state
            // occurs after the state_root and state calls, and that the state_root and state calls
            // were correct.
            if state_root.is_err() || state.is_err() {
                continue;
            }

            // now that we know the state is valid, we can unwrap() everything we need
            let result = self
                .client
                .get_beacon_states_root(state_id.0)
                .await
                .unwrap()
                .unwrap()
                .finalized
                .unwrap();

            let (state_root, _, _) = state_root.unwrap();
            let (state, _, _) = state.unwrap();
            let state_slot = state.slot();
            let expected = self
                .chain
                .is_finalized_state(&state_root, state_slot)
                .unwrap();

            assert_eq!(result, expected, "{:?}", state_id);
        }

        self
    }

    pub async fn test_beacon_states_fork_finalized(self) -> Self {
        for state_id in self.interesting_state_ids() {
            let state_root = state_id.root(&self.chain);
            let state = state_id.state(&self.chain);

            // if .root or .state fail, skip the test. those would be errors outside the scope
            // of this test, here we're testing the finalized field assuming the call to .is_finalized_state
            // occurs after the state_root and state calls, and that the state_root and state calls
            // were correct.
            if state_root.is_err() || state.is_err() {
                continue;
            }

            // now that we know the state is valid, we can unwrap() everything we need
            let result = self
                .client
                .get_beacon_states_fork(state_id.0)
                .await
                .unwrap()
                .unwrap()
                .finalized
                .unwrap();

            let (state_root, _, _) = state_root.unwrap();
            let (state, _, _) = state.unwrap();
            let state_slot = state.slot();
            let expected = self
                .chain
                .is_finalized_state(&state_root, state_slot)
                .unwrap();

            assert_eq!(result, expected, "{:?}", state_id);
        }

        self
    }

    pub async fn test_beacon_states_finality_checkpoints_finalized(self) -> Self {
        for state_id in self.interesting_state_ids() {
            let state_root = state_id.root(&self.chain);
            let state = state_id.state(&self.chain);

            // if .root or .state fail, skip the test. those would be errors outside the scope
            // of this test, here we're testing the finalized field assuming the call to .is_finalized_state
            // occurs after the state_root and state calls, and that the state_root and state calls
            // were correct.
            if state_root.is_err() || state.is_err() {
                continue;
            }

            // now that we know the state is valid, we can unwrap() everything we need
            let result = self
                .client
                .get_beacon_states_finality_checkpoints(state_id.0)
                .await
                .unwrap()
                .unwrap()
                .finalized
                .unwrap();

            let (state_root, _, _) = state_root.unwrap();
            let (state, _, _) = state.unwrap();
            let state_slot = state.slot();
            let expected = self
                .chain
                .is_finalized_state(&state_root, state_slot)
                .unwrap();

            assert_eq!(result, expected, "{:?}", state_id);
        }

        self
    }

    pub async fn test_beacon_headers_block_id_finalized(self) -> Self {
        for block_id in self.interesting_block_ids() {
            let block_root = block_id.root(&self.chain);
            let block = block_id.full_block(&self.chain).await;

            // if .root or .state fail, skip the test. those would be errors outside the scope
            // of this test, here we're testing the finalized field assuming the call to .is_finalized_state
            // occurs after the state_root and state calls, and that the state_root and state calls
            // were correct.
            if block_root.is_err() || block.is_err() {
                continue;
            }

            // now that we know the block is valid, we can unwrap() everything we need
            let result = self
                .client
                .get_beacon_headers_block_id(block_id.0)
                .await
                .unwrap()
                .unwrap()
                .finalized
                .unwrap();

            let (block_root, _, _) = block_root.unwrap();
            let (block, _, _) = block.unwrap();
            let block_slot = block.slot();
            let expected = self
                .chain
                .is_finalized_block(&block_root, block_slot)
                .unwrap();

            assert_eq!(result, expected, "{:?}", block_id);
        }

        self
    }

    pub async fn test_beacon_blocks_finalized(self) -> Self {
        for block_id in self.interesting_block_ids() {
            let block_root = block_id.root(&self.chain);
            let block = block_id.full_block(&self.chain).await;

            // if .root or .full_block fail, skip the test. those would be errors outside the scope
            // of this test, here we're testing the finalized field assuming the call to .is_finalized_block
            // occurs after those calls, and that they were correct.
            if block_root.is_err() || block.is_err() {
                continue;
            }

            // now that we know the block is valid, we can unwrap() everything we need
            let result = self
                .client
                .get_beacon_blocks::<E>(block_id.0)
                .await
                .unwrap()
                .unwrap()
                .metadata()
                .finalized
                .unwrap();

            let (block_root, _, _) = block_root.unwrap();
            let (block, _, _) = block.unwrap();
            let block_slot = block.slot();
            let expected = self
                .chain
                .is_finalized_block(&block_root, block_slot)
                .unwrap();

            assert_eq!(result, expected, "{:?}", block_id);
        }

        self
    }

    pub async fn test_beacon_blinded_blocks_finalized(self) -> Self {
        for block_id in self.interesting_block_ids() {
            let block_root = block_id.root(&self.chain);
            let block = block_id.full_block(&self.chain).await;

            // if .root or .full_block fail, skip the test. those would be errors outside the scope
            // of this test, here we're testing the finalized field assuming the call to .is_finalized_block
            // occurs after those calls, and that they were correct.
            if block_root.is_err() || block.is_err() {
                continue;
            }

            // now that we know the block is valid, we can unwrap() everything we need
            let result = self
                .client
                .get_beacon_blinded_blocks::<E>(block_id.0)
                .await
                .unwrap()
                .unwrap()
                .metadata()
                .finalized
                .unwrap();

            let (block_root, _, _) = block_root.unwrap();
            let (block, _, _) = block.unwrap();
            let block_slot = block.slot();
            let expected = self
                .chain
                .is_finalized_block(&block_root, block_slot)
                .unwrap();

            assert_eq!(result, expected, "{:?}", block_id);
        }

        self
    }

    pub async fn test_debug_beacon_states_finalized(self) -> Self {
        for state_id in self.interesting_state_ids() {
            let state_root = state_id.root(&self.chain);
            let state = state_id.state(&self.chain);

            // if .root or .state fail, skip the test. those would be errors outside the scope
            // of this test, here we're testing the finalized field assuming the call to .is_finalized_state
            // occurs after the state_root and state calls, and that the state_root and state calls
            // were correct.
            if state_root.is_err() || state.is_err() {
                continue;
            }

            // now that we know the state is valid, we can unwrap() everything we need
            let result = self
                .client
                .get_debug_beacon_states::<E>(state_id.0)
                .await
                .unwrap()
                .unwrap()
                .metadata()
                .finalized
                .unwrap();

            let (state_root, _, _) = state_root.unwrap();
            let (state, _, _) = state.unwrap();
            let state_slot = state.slot();
            let expected = self
                .chain
                .is_finalized_state(&state_root, state_slot)
                .unwrap();

            assert_eq!(result, expected, "{:?}", state_id);
        }

        self
    }

    pub async fn test_beacon_states_root(self) -> Self {
        for state_id in self.interesting_state_ids() {
            let result = self
                .client
                .get_beacon_states_root(state_id.0)
                .await
                .unwrap()
                .map(|res| res.data.root);

            let expected = state_id
                .root(&self.chain)
                .ok()
                .map(|(root, _execution_optimistic, _finalized)| root);

            assert_eq!(result, expected, "{:?}", state_id);
        }

        self
    }

    pub async fn test_beacon_states_fork(self) -> Self {
        for state_id in self.interesting_state_ids() {
            let result = self
                .client
                .get_beacon_states_fork(state_id.0)
                .await
                .unwrap()
                .map(|res| res.data);

            let expected = state_id.fork(&self.chain).ok();

            assert_eq!(result, expected, "{:?}", state_id);
        }

        self
    }

    pub async fn test_beacon_states_finality_checkpoints(self) -> Self {
        for state_id in self.interesting_state_ids() {
            let result = self
                .client
                .get_beacon_states_finality_checkpoints(state_id.0)
                .await
                .unwrap()
                .map(|res| res.data);

            let expected = state_id.state(&self.chain).ok().map(
                |(state, _execution_optimistic, _finalized)| FinalityCheckpointsData {
                    previous_justified: state.previous_justified_checkpoint(),
                    current_justified: state.current_justified_checkpoint(),
                    finalized: state.finalized_checkpoint(),
                },
            );

            assert_eq!(result, expected, "{:?}", state_id);
        }

        self
    }

    pub async fn post_beacon_states_validator_balances_unsupported_media_failure(self) -> Self {
        for state_id in self.interesting_state_ids() {
            for validator_indices in self.interesting_validator_indices() {
                let validator_index_ids = validator_indices
                    .iter()
                    .cloned()
                    .map(ValidatorId::Index)
                    .collect::<Vec<ValidatorId>>();

                let unsupported_media_response = self
                    .client
                    .post_beacon_states_validator_balances_with_ssz_header(
                        state_id.0,
                        validator_index_ids,
                    )
                    .await;

                if let Err(unsupported_media_response) = unsupported_media_response {
                    match unsupported_media_response {
                        ServerMessage(error) => {
                            assert_eq!(error.code, 415)
                        }
                        _ => panic!("Should error with unsupported media response"),
                    }
                } else {
                    panic!("Should error with unsupported media response");
                }
            }
        }

        self
    }

    pub async fn test_beacon_states_validator_balances(self) -> Self {
        for state_id in self.interesting_state_ids() {
            for validator_indices in self.interesting_validator_indices() {
                let state_opt = state_id.state(&self.chain).ok();
                let validators: Vec<Validator> = match state_opt.as_ref() {
                    Some((state, _execution_optimistic, _finalized)) => state.validators().to_vec(),
                    None => vec![],
                };
                let validator_index_ids = validator_indices
                    .iter()
                    .cloned()
                    .map(ValidatorId::Index)
                    .collect::<Vec<ValidatorId>>();
                let validator_pubkey_ids = validator_indices
                    .iter()
                    .cloned()
                    .map(|i| {
                        ValidatorId::PublicKey(
                            validators
                                .get(i as usize)
                                .map_or(PublicKeyBytes::empty(), |val| val.pubkey),
                        )
                    })
                    .collect::<Vec<ValidatorId>>();

                let result_index_ids = self
                    .client
                    .get_beacon_states_validator_balances(
                        state_id.0,
                        Some(validator_index_ids.as_slice()),
                    )
                    .await
                    .unwrap()
                    .map(|res| res.data);
                let result_pubkey_ids = self
                    .client
                    .get_beacon_states_validator_balances(
                        state_id.0,
                        Some(validator_pubkey_ids.as_slice()),
                    )
                    .await
                    .unwrap()
                    .map(|res| res.data);
                let result_post_index_ids = self
                    .client
                    .post_beacon_states_validator_balances(state_id.0, validator_index_ids)
                    .await
                    .unwrap()
                    .map(|res| res.data);
                let result_post_pubkey_ids = self
                    .client
                    .post_beacon_states_validator_balances(state_id.0, validator_pubkey_ids)
                    .await
                    .unwrap()
                    .map(|res| res.data);

                let expected = state_opt.map(|(state, _execution_optimistic, _finalized)| {
                    // If validator_indices is empty, return balances for all validators
                    if validator_indices.is_empty() {
                        state
                            .balances()
                            .iter()
                            .enumerate()
                            .map(|(index, balance)| ValidatorBalanceData {
                                index: index as u64,
                                balance: *balance,
                            })
                            .collect()
                    } else {
                        // Same behaviour as before for the else branch
                        let mut validators = Vec::with_capacity(validator_indices.len());

                        for i in validator_indices {
                            if i < state.balances().len() as u64 {
                                validators.push(ValidatorBalanceData {
                                    index: i,
                                    balance: *state.balances().get(i as usize).unwrap(),
                                });
                            }
                        }

                        validators
                    }
                });

                assert_eq!(result_index_ids, expected, "{:?}", state_id);
                assert_eq!(result_pubkey_ids, expected, "{:?}", state_id);
                assert_eq!(result_post_index_ids, expected, "{:?}", state_id);
                assert_eq!(result_post_pubkey_ids, expected, "{:?}", state_id);
            }
        }

        self
    }

    pub async fn test_beacon_states_validator_balances_ssz(self) -> Self {
        for state_id in self.interesting_state_ids() {
            let state_opt = state_id.state(&self.chain).ok();
            let validators: Vec<Validator> = match state_opt.as_ref() {
                Some((state, _, _)) => state.validators().to_vec(),
                None => vec![],
            };
            let all_ssz_result = self
                .client
                .get_beacon_states_validator_balances_ssz(state_id.0, None)
                .await
                .unwrap();

            if all_ssz_result.is_some() || state_opt.is_some() {
                let ssz_bytes = all_ssz_result.expect("response should exist");
                let result = Vec::<ValidatorBalanceData>::from_ssz_bytes(&ssz_bytes)
                    .expect("should decode SSZ validator balances");

                let (state, _, _) = state_opt.as_ref().expect("state should exist");
                let expected: Vec<ValidatorBalanceData> = state
                    .balances()
                    .iter()
                    .enumerate()
                    .map(|(index, balance)| ValidatorBalanceData {
                        index: index as u64,
                        balance: *balance,
                    })
                    .collect();

                assert_eq!(result, expected, "{:?}", state_id);
            }

            for validator_indices in self.interesting_validator_indices() {
                let validator_index_ids: Vec<ValidatorId> = validator_indices
                    .iter()
                    .cloned()
                    .map(ValidatorId::Index)
                    .collect();

                let validator_pubkey_ids: Vec<ValidatorId> = validator_indices
                    .iter()
                    .cloned()
                    .map(|i| {
                        ValidatorId::PublicKey(
                            validators
                                .get(i as usize)
                                .map_or(PublicKeyBytes::empty(), |val| val.pubkey),
                        )
                    })
                    .collect();

                let ssz_result = match self
                    .client
                    .get_beacon_states_validator_balances_ssz(
                        state_id.0,
                        Some(validator_index_ids.as_slice()),
                    )
                    .await
                {
                    Ok(response) => response,
                    Err(e) => panic!("query failed incorrectly: {e:?}"),
                };

                if ssz_result.is_none() && state_opt.is_none() {
                    continue;
                }

                let ssz_bytes = ssz_result.expect("response should exist");
                let get_result_index_ids = Vec::<ValidatorBalanceData>::from_ssz_bytes(&ssz_bytes)
                    .expect("should decode SSZ validator balances");

                let get_ssz_bytes_pubkey = self
                    .client
                    .get_beacon_states_validator_balances_ssz(
                        state_id.0,
                        Some(validator_pubkey_ids.as_slice()),
                    )
                    .await
                    .unwrap()
                    .expect("response should exist");
                let get_result_pubkey_ids =
                    Vec::<ValidatorBalanceData>::from_ssz_bytes(&get_ssz_bytes_pubkey)
                        .expect("should decode SSZ validator balances");

                let post_ssz_bytes_index = self
                    .client
                    .post_beacon_states_validator_balances_ssz(state_id.0, validator_index_ids)
                    .await
                    .unwrap()
                    .expect("response should exist");
                let post_result_index_ids =
                    Vec::<ValidatorBalanceData>::from_ssz_bytes(&post_ssz_bytes_index)
                        .expect("should decode SSZ validator balances");

                let post_ssz_bytes_pubkey = self
                    .client
                    .post_beacon_states_validator_balances_ssz(state_id.0, validator_pubkey_ids)
                    .await
                    .unwrap()
                    .expect("response should exist");
                let post_result_pubkey_ids =
                    Vec::<ValidatorBalanceData>::from_ssz_bytes(&post_ssz_bytes_pubkey)
                        .expect("should decode SSZ validator balances");

                let expected: Vec<ValidatorBalanceData> = {
                    let (state, _, _) = state_opt.as_ref().expect("state should exist");
                    // If validator_indices is empty, all balances are returned.
                    if validator_indices.is_empty() {
                        state
                            .balances()
                            .iter()
                            .enumerate()
                            .map(|(index, balance)| ValidatorBalanceData {
                                index: index as u64,
                                balance: *balance,
                            })
                            .collect()
                    } else {
                        let mut validators = Vec::with_capacity(validator_indices.len());
                        for i in validator_indices {
                            if i < state.balances().len() as u64 {
                                validators.push(ValidatorBalanceData {
                                    index: i,
                                    balance: *state.balances().get(i as usize).unwrap(),
                                });
                            }
                        }
                        validators
                    }
                };

                assert_eq!(get_result_index_ids, expected, "{:?}", state_id);
                assert_eq!(get_result_pubkey_ids, expected, "{:?}", state_id);
                assert_eq!(post_result_index_ids, expected, "{:?}", state_id);
                assert_eq!(post_result_pubkey_ids, expected, "{:?}", state_id);
            }
        }
        self
    }

    pub async fn test_beacon_states_validator_identities(self) -> Self {
        for state_id in self.interesting_state_ids() {
            for validator_indices in self.interesting_validator_indices() {
                let state_opt = state_id.state(&self.chain).ok();
                let validators: Vec<Validator> = match state_opt.as_ref() {
                    Some((state, _execution_optimistic, _finalized)) => state.validators().to_vec(),
                    None => vec![],
                };

                let validator_index_ids = validator_indices
                    .iter()
                    .cloned()
                    .map(ValidatorId::Index)
                    .collect::<Vec<ValidatorId>>();

                let validator_pubkey_ids = validator_indices
                    .iter()
                    .cloned()
                    .map(|i| {
                        ValidatorId::PublicKey(
                            validators
                                .get(i as usize)
                                .map_or(PublicKeyBytes::empty(), |val| val.pubkey),
                        )
                    })
                    .collect::<Vec<ValidatorId>>();

                let result_index_ids = self
                    .client
                    .post_beacon_states_validator_identities(state_id.0, validator_index_ids)
                    .await
                    .unwrap()
                    .map(|res| res.data);
                let result_pubkey_ids = self
                    .client
                    .post_beacon_states_validator_identities(state_id.0, validator_pubkey_ids)
                    .await
                    .unwrap()
                    .map(|res| res.data);

                let expected = state_opt.map(|(state, _execution_optimistic, _finalized)| {
                    // If validator_indices is empty, return identities for all validators
                    if validator_indices.is_empty() {
                        state
                            .validators()
                            .iter()
                            .enumerate()
                            .map(|(index, validator)| ValidatorIdentityData {
                                index: index as u64,
                                pubkey: validator.pubkey,
                                activation_epoch: validator.activation_epoch,
                            })
                            .collect()
                    } else {
                        let mut validators = Vec::with_capacity(validator_indices.len());

                        for i in validator_indices {
                            if i < state.validators().len() as u64 {
                                // access each validator, and then transform the data into ValidatorIdentityData
                                let validator = state.validators().get(i as usize).unwrap();
                                validators.push(ValidatorIdentityData {
                                    index: i,
                                    pubkey: validator.pubkey,
                                    activation_epoch: validator.activation_epoch,
                                });
                            }
                        }

                        validators
                    }
                });

                assert_eq!(result_index_ids, expected, "{:?}", state_id);
                assert_eq!(result_pubkey_ids, expected, "{:?}", state_id);
            }
        }
        self
    }

    pub async fn test_beacon_states_validator_identities_ssz(self) -> Self {
        for state_id in self.interesting_state_ids() {
            for validator_indices in self.interesting_validator_indices() {
                let state_opt = state_id.state(&self.chain).ok();

                let validators: Vec<Validator> = match state_opt.as_ref() {
                    Some((state, _, _)) => state.validators().to_vec(),
                    None => vec![],
                };

                let validator_index_ids: Vec<ValidatorId> = validator_indices
                    .iter()
                    .cloned()
                    .map(ValidatorId::Index)
                    .collect();

                let validator_pubkey_ids: Vec<ValidatorId> = validator_indices
                    .iter()
                    .cloned()
                    .map(|i| {
                        ValidatorId::PublicKey(
                            validators
                                .get(i as usize)
                                .map_or(PublicKeyBytes::empty(), |val| val.pubkey),
                        )
                    })
                    .collect();

                let ssz_result = match self
                    .client
                    .post_beacon_states_validator_identities_ssz(state_id.0, validator_index_ids)
                    .await
                {
                    Ok(response) => response,
                    Err(e) => panic!("query failed incorrectly: {e:?}"),
                };

                if ssz_result.is_none() && state_opt.is_none() {
                    continue;
                }

                let ssz_bytes = ssz_result.expect("response should exist");
                let result_index_ids = Vec::<ValidatorIdentityData>::from_ssz_bytes(&ssz_bytes)
                    .expect("should decode SSZ validator identities");

                let ssz_bytes_pubkey = self
                    .client
                    .post_beacon_states_validator_identities_ssz(state_id.0, validator_pubkey_ids)
                    .await
                    .unwrap()
                    .expect("response should exist");
                let result_pubkey_ids =
                    Vec::<ValidatorIdentityData>::from_ssz_bytes(&ssz_bytes_pubkey)
                        .expect("should decode SSZ validator identities");

                let expected: Vec<ValidatorIdentityData> = {
                    let (state, _, _) = state_opt.as_ref().expect("state should exist");
                    if validator_indices.is_empty() {
                        state
                            .validators()
                            .iter()
                            .enumerate()
                            .map(|(index, validator)| ValidatorIdentityData {
                                index: index as u64,
                                pubkey: validator.pubkey,
                                activation_epoch: validator.activation_epoch,
                            })
                            .collect()
                    } else {
                        let mut validators = Vec::with_capacity(validator_indices.len());
                        for i in validator_indices {
                            if i < state.validators().len() as u64 {
                                let validator = state.validators().get(i as usize).unwrap();
                                validators.push(ValidatorIdentityData {
                                    index: i,
                                    pubkey: validator.pubkey,
                                    activation_epoch: validator.activation_epoch,
                                });
                            }
                        }
                        validators
                    }
                };

                assert_eq!(result_index_ids, expected, "{:?}", state_id);
                assert_eq!(result_pubkey_ids, expected, "{:?}", state_id);
            }
        }
        self
    }

    pub async fn test_beacon_states_validators(self) -> Self {
        for state_id in self.interesting_state_ids() {
            for statuses in self.interesting_validator_statuses() {
                for validator_indices in self.interesting_validator_indices() {
                    let state_opt = state_id
                        .state(&self.chain)
                        .ok()
                        .map(|(state, _execution_optimistic, _finalized)| state);
                    let validators: Vec<Validator> = match state_opt.as_ref() {
                        Some(state) => state.validators().to_vec(),
                        None => vec![],
                    };
                    let validator_index_ids = validator_indices
                        .iter()
                        .cloned()
                        .map(ValidatorId::Index)
                        .collect::<Vec<ValidatorId>>();
                    let validator_pubkey_ids = validator_indices
                        .iter()
                        .cloned()
                        .map(|i| {
                            ValidatorId::PublicKey(
                                validators
                                    .get(i as usize)
                                    .map_or(PublicKeyBytes::empty(), |val| val.pubkey),
                            )
                        })
                        .collect::<Vec<ValidatorId>>();

                    let result_index_ids = self
                        .client
                        .get_beacon_states_validators(
                            state_id.0,
                            Some(validator_index_ids.as_slice()),
                            Some(statuses.as_slice()),
                        )
                        .await
                        .unwrap()
                        .map(|res| res.data);
                    let result_pubkey_ids = self
                        .client
                        .get_beacon_states_validators(
                            state_id.0,
                            Some(validator_pubkey_ids.as_slice()),
                            Some(statuses.as_slice()),
                        )
                        .await
                        .unwrap()
                        .map(|res| res.data);
                    let post_result_index_ids = self
                        .client
                        .post_beacon_states_validators(
                            state_id.0,
                            Some(validator_index_ids),
                            Some(statuses.clone()),
                        )
                        .await
                        .unwrap()
                        .map(|res| res.data);
                    let post_result_pubkey_ids = self
                        .client
                        .post_beacon_states_validators(
                            state_id.0,
                            Some(validator_pubkey_ids),
                            Some(statuses.clone()),
                        )
                        .await
                        .unwrap()
                        .map(|res| res.data);

                    let expected = state_opt.map(|state| {
                        let epoch = state.current_epoch();
                        let far_future_epoch = self.chain.spec.far_future_epoch;

                        let mut validators = Vec::with_capacity(validator_indices.len());

                        let expected_indices = if validator_indices.is_empty() {
                            (0..state.validators().len() as u64).collect()
                        } else {
                            validator_indices.clone()
                        };

                        for i in expected_indices {
                            if i >= state.validators().len() as u64 {
                                continue;
                            }
                            let validator = state.validators().get(i as usize).unwrap().clone();
                            let status = ValidatorStatus::from_validator(
                                &validator,
                                epoch,
                                far_future_epoch,
                            );
                            if statuses.is_empty()
                                || statuses.contains(&status)
                                || statuses.contains(&status.superstatus())
                            {
                                validators.push(ValidatorData {
                                    index: i,
                                    balance: *state.balances().get(i as usize).unwrap(),
                                    status,
                                    validator,
                                });
                            }
                        }

                        validators
                    });

                    assert_eq!(result_index_ids, expected, "{:?}", state_id);
                    assert_eq!(result_pubkey_ids, expected, "{:?}", state_id);
                    assert_eq!(post_result_index_ids, expected, "{:?}", state_id);
                    assert_eq!(post_result_pubkey_ids, expected, "{:?}", state_id);
                }
            }
        }

        self
    }

    fn builder_state_test_fixture(&self) -> BuilderStateTestFixture {
        let mut state = self.chain.head_snapshot().beacon_state.clone();
        let finalized_epoch = state.finalized_checkpoint().epoch;
        assert!(
            finalized_epoch > 0,
            "precondition: finalized epoch permits an active builder"
        );

        let builder =
            |keypair_index: usize, deposit_epoch: Epoch, withdrawable_epoch: Epoch| Builder {
                pubkey: self.validator_keypairs()[keypair_index].pk.clone().into(),
                version: PAYLOAD_BUILDER_VERSION,
                execution_address: Address::repeat_byte(keypair_index as u8 + 1),
                balance: self.chain.spec.min_deposit_amount,
                deposit_epoch,
                withdrawable_epoch,
            };

        let active = builder(0, Epoch::new(0), self.chain.spec.far_future_epoch);
        let pending = builder(1, finalized_epoch, self.chain.spec.far_future_epoch);
        let pending_id = BuilderId::PublicKey(pending.pubkey);
        let exited = builder(2, Epoch::new(0), state.current_epoch());
        let builders = state.builders_mut().unwrap();
        assert!(builders.is_empty());
        builders.push(active).unwrap();
        builders.push(pending).unwrap();
        builders.push(exited).unwrap();

        let state_root = state.update_tree_hash_cache().unwrap();
        self.chain.store.put_state(&state_root, &state).unwrap();

        BuilderStateTestFixture {
            state_id: CoreStateId::Root(state_root),
            pending_id,
        }
    }

    fn builder_pending_withdrawals_test_fixture(&self) -> BuilderPendingWithdrawalsTestFixture {
        let mut state = self.chain.head_snapshot().beacon_state.clone();

        let withdrawals = (0..3u64)
            .map(|i| types::BuilderPendingWithdrawal {
                fee_recipient: Address::repeat_byte(i as u8 + 1),
                amount: self.chain.spec.min_deposit_amount * (i + 1),
                builder_index: i,
            })
            .collect::<Vec<_>>();

        let pending_withdrawals = state.builder_pending_withdrawals_mut().unwrap();
        assert!(pending_withdrawals.is_empty());
        for withdrawal in &withdrawals {
            pending_withdrawals.push(withdrawal.clone()).unwrap();
        }

        let state_root = state.update_tree_hash_cache().unwrap();
        self.chain.store.put_state(&state_root, &state).unwrap();

        BuilderPendingWithdrawalsTestFixture {
            state_id: CoreStateId::Root(state_root),
            withdrawals,
        }
    }

    fn builder_pending_payments_test_fixture(&self) -> BuilderPendingPaymentsTestFixture {
        let mut state = self.chain.head_snapshot().beacon_state.clone();

        // Give every slot of the fixed-length vector a distinct, non-default payment.
        let payments = (0..E::builder_pending_payments_limit() as u64)
            .map(|i| types::BuilderPendingPayment {
                weight: self.chain.spec.min_deposit_amount * (i + 1),
                withdrawal: types::BuilderPendingWithdrawal {
                    fee_recipient: Address::repeat_byte(i as u8 + 1),
                    amount: self.chain.spec.min_deposit_amount * (i + 2),
                    builder_index: i,
                },
                proposer_index: i + 10,
            })
            .collect::<Vec<_>>();

        let pending_payments = state.builder_pending_payments_mut().unwrap();
        assert_eq!(pending_payments.len(), payments.len());
        for (index, payment) in payments.iter().enumerate() {
            *pending_payments.get_mut(index).unwrap() = payment.clone();
        }

        let state_root = state.update_tree_hash_cache().unwrap();
        self.chain.store.put_state(&state_root, &state).unwrap();

        BuilderPendingPaymentsTestFixture {
            state_id: CoreStateId::Root(state_root),
            payments,
        }
    }

    pub async fn test_beacon_state_builders_filters(self) -> Self {
        let fixture = self.builder_state_test_fixture();
        let all_builders = self
            .client
            .post_beacon_states_builders(fixture.state_id, None, None)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(all_builders.execution_optimistic, Some(false));
        assert_eq!(all_builders.finalized, Some(false));
        assert_eq!(
            all_builders
                .data
                .iter()
                .map(|builder| (builder.index, builder.status))
                .collect::<Vec<_>>(),
            vec![
                (0, BuilderStatus::Active),
                (1, BuilderStatus::Pending),
                (2, BuilderStatus::Exited),
            ]
        );

        let builders_url = self
            .client
            .server()
            .expose_full()
            .join(&format!(
                "/eth/v1/beacon/states/{}/builders",
                fixture.state_id
            ))
            .unwrap();

        let bodyless_response = reqwest::Client::new()
            .post(builders_url.clone())
            .send()
            .await
            .unwrap();
        assert_eq!(bodyless_response.status(), StatusCode::OK);
        let bodyless_builders: ExecutionOptimisticFinalizedResponse<Vec<BuilderData>> =
            bodyless_response.json().await.unwrap();
        assert_eq!(bodyless_builders, all_builders);

        let empty_filters = self
            .client
            .post_beacon_states_builders(fixture.state_id, Some(vec![]), Some(vec![]))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(empty_filters, all_builders);

        let filtered_by_index = self
            .client
            .post_beacon_states_builders(
                fixture.state_id,
                Some(vec![BuilderId::Index(0), BuilderId::Index(u64::MAX)]),
                Some(vec![BuilderStatus::Active]),
            )
            .await
            .unwrap()
            .unwrap();
        assert_eq!(filtered_by_index.data, vec![all_builders.data[0].clone()]);

        let filtered_by_pubkey = self
            .client
            .post_beacon_states_builders(fixture.state_id, Some(vec![fixture.pending_id]), None)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(filtered_by_pubkey.data, vec![all_builders.data[1].clone()]);

        let filtered_by_status = self
            .client
            .post_beacon_states_builders(fixture.state_id, None, Some(vec![BuilderStatus::Pending]))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(filtered_by_status.data, vec![all_builders.data[1].clone()]);

        let malformed_id_response = reqwest::Client::new()
            .post(builders_url)
            .header(CONTENT_TYPE_HEADER, JSON_CONTENT_TYPE_HEADER)
            .body(r#"{"ids":["0xzz"]}"#)
            .send()
            .await
            .unwrap();
        assert_eq!(malformed_id_response.status(), StatusCode::BAD_REQUEST);

        self
    }

    pub async fn test_beacon_state_builders_pre_gloas(self) -> Self {
        let error = self
            .client
            .post_beacon_states_builders(CoreStateId::Head, None, None)
            .await
            .unwrap_err();
        assert_eq!(error.status(), Some(StatusCode::BAD_REQUEST));
        self
    }

    pub async fn test_beacon_states_builder_pending_pre_gloas(self) -> Self {
        let error = self
            .client
            .get_beacon_states_builder_pending_withdrawals(CoreStateId::Head)
            .await
            .unwrap_err();
        assert_eq!(error.status(), Some(StatusCode::BAD_REQUEST));

        let error = self
            .client
            .get_beacon_states_builder_pending_withdrawals_ssz(CoreStateId::Head)
            .await
            .unwrap_err();
        assert_eq!(error.status(), Some(StatusCode::BAD_REQUEST));

        let error = self
            .client
            .get_beacon_states_builder_pending_payments(CoreStateId::Head)
            .await
            .unwrap_err();
        assert_eq!(error.status(), Some(StatusCode::BAD_REQUEST));

        let error = self
            .client
            .get_beacon_states_builder_pending_payments_ssz(CoreStateId::Head)
            .await
            .unwrap_err();
        assert_eq!(error.status(), Some(StatusCode::BAD_REQUEST));

        self
    }

    pub async fn test_beacon_states_validator_id(self) -> Self {
        for state_id in self.interesting_state_ids() {
            let state_opt = state_id
                .state(&self.chain)
                .ok()
                .map(|(state, _execution_optimistic, _finalized)| state);
            let validators = match state_opt.as_ref() {
                Some(state) => state.validators().to_vec(),
                None => vec![],
            };

            for (i, validator) in validators.into_iter().enumerate() {
                let validator_ids = &[
                    ValidatorId::PublicKey(validator.pubkey),
                    ValidatorId::Index(i as u64),
                ];

                for validator_id in validator_ids {
                    let result = self
                        .client
                        .get_beacon_states_validator_id(state_id.0, validator_id)
                        .await
                        .unwrap()
                        .map(|res| res.data);

                    if result.is_none() && state_opt.is_none() {
                        continue;
                    }

                    let state = state_opt.as_ref().expect("result should be none");

                    let expected = {
                        let epoch = state.current_epoch();
                        let far_future_epoch = self.chain.spec.far_future_epoch;

                        ValidatorData {
                            index: i as u64,
                            balance: *state.balances().get(i).unwrap(),
                            status: ValidatorStatus::from_validator(
                                &validator,
                                epoch,
                                far_future_epoch,
                            ),
                            validator: validator.clone(),
                        }
                    };

                    assert_eq!(result, Some(expected), "{:?}, {:?}", state_id, validator_id);
                }
            }
        }

        self
    }

    pub async fn test_beacon_states_committees(self) -> Self {
        for state_id in self.interesting_state_ids() {
            let mut state_opt = state_id
                .state(&self.chain)
                .ok()
                .map(|(state, _execution_optimistic, _finalized)| state);

            let epoch_opt = state_opt.as_ref().map(|state| state.current_epoch());
            let results = self
                .client
                .get_beacon_states_committees(state_id.0, None, None, epoch_opt)
                .await
                .unwrap()
                .map(|res| res.data);

            if results.is_none() && state_opt.is_none() {
                continue;
            }

            let state = state_opt.as_mut().expect("result should be none");

            state.build_all_committee_caches(&self.chain.spec).unwrap();
            let committees = state
                .get_beacon_committees_at_epoch(RelativeEpoch::Current)
                .unwrap();

            for (i, result) in results.unwrap().into_iter().enumerate() {
                let expected = &committees[i];

                assert_eq!(result.index, expected.index, "{}", state_id);
                assert_eq!(result.slot, expected.slot, "{}", state_id);
                assert_eq!(
                    result
                        .validators
                        .into_iter()
                        .map(|i| i as usize)
                        .collect::<Vec<_>>(),
                    expected.committee.to_vec(),
                    "{}",
                    state_id
                );
            }
        }

        self
    }

    pub async fn test_beacon_states_randao(self) -> Self {
        for state_id in self.interesting_state_ids() {
            let mut state_opt = state_id
                .state(&self.chain)
                .ok()
                .map(|(state, _execution_optimistic, _finalized)| state);

            let epoch_opt = state_opt.as_ref().map(|state| state.current_epoch());
            let result = self
                .client
                .get_beacon_states_randao(state_id.0, epoch_opt)
                .await
                .unwrap()
                .map(|res| res.data);

            if result.is_none() && state_opt.is_none() {
                continue;
            }

            let state = state_opt.as_mut().expect("result should be none");
            let randao_mix = state
                .get_randao_mix(state.slot().epoch(E::slots_per_epoch()))
                .unwrap();

            assert_eq!(result.unwrap().randao, *randao_mix);
        }

        self
    }

    pub async fn test_beacon_states_pending_deposits(self) -> Self {
        for state_id in self.interesting_state_ids() {
            let mut state_opt = state_id
                .state(&self.chain)
                .ok()
                .map(|(state, _execution_optimistic, _finalized)| state);

            let result = match self
                .client
                .get_beacon_states_pending_deposits(state_id.0)
                .await
            {
                Ok(response) => response,
                Err(e) => panic!("query failed incorrectly: {e:?}"),
            };

            if result.is_none() && state_opt.is_none() {
                continue;
            }

            let state = state_opt.as_mut().expect("result should be none");
            let expected = state.pending_deposits().unwrap();

            let response = result.unwrap();
            assert_eq!(response.data(), &expected.to_vec());

            // Check that the version header is returned in the response
            let fork_name = state.fork_name(&self.chain.spec).unwrap();
            assert_eq!(response.version(), Some(fork_name),);
        }

        self
    }

    pub async fn test_beacon_states_pending_deposits_ssz(self) -> Self {
        for state_id in self.interesting_state_ids() {
            let mut state_opt = state_id
                .state(&self.chain)
                .ok()
                .map(|(state, _execution_optimistic, _finalized)| state);

            let ssz_response = match self
                .client
                .get_beacon_states_pending_deposits_ssz(state_id.0)
                .await
            {
                Ok(response) => response,
                Err(e) => panic!("query failed incorrectly: {e:?}"),
            };

            if ssz_response.is_none() && state_opt.is_none() {
                continue;
            }

            let state = state_opt.as_mut().expect("state should exist");
            let expected = state.pending_deposits().unwrap();

            let response = ssz_response.expect("response should exist");
            let decoded = Vec::<types::PendingDeposit>::from_ssz_bytes(&response)
                .expect("should decode SSZ pending deposits");
            assert_eq!(decoded, expected.to_vec(), "{:?}", state_id);
        }

        self
    }

    pub async fn test_beacon_states_pending_partial_withdrawals(self) -> Self {
        for state_id in self.interesting_state_ids() {
            let mut state_opt = state_id
                .state(&self.chain)
                .ok()
                .map(|(state, _execution_optimistic, _finalized)| state);

            let result = match self
                .client
                .get_beacon_states_pending_partial_withdrawals(state_id.0)
                .await
            {
                Ok(response) => response,
                Err(e) => panic!("query failed incorrectly: {e:?}"),
            };

            if result.is_none() && state_opt.is_none() {
                continue;
            }

            let state = state_opt.as_mut().expect("result should be none");
            let expected = state.pending_partial_withdrawals().unwrap();

            let response = result.unwrap();
            assert_eq!(response.data(), &expected.to_vec());

            // Check that the version header is returned in the response
            let fork_name = state.fork_name(&self.chain.spec).unwrap();
            assert_eq!(response.version(), Some(fork_name),);
        }

        self
    }

    pub async fn test_beacon_states_pending_partial_withdrawals_ssz(self) -> Self {
        for state_id in self.interesting_state_ids() {
            let mut state_opt = state_id
                .state(&self.chain)
                .ok()
                .map(|(state, _execution_optimistic, _finalized)| state);

            let ssz_response = match self
                .client
                .get_beacon_states_pending_partial_withdrawals_ssz(state_id.0)
                .await
            {
                Ok(response) => response,
                Err(e) => panic!("query failed incorrectly: {e:?}"),
            };

            if ssz_response.is_none() && state_opt.is_none() {
                continue;
            }

            let state = state_opt.as_mut().expect("state should exist");
            let expected = state.pending_partial_withdrawals().unwrap();

            let response = ssz_response.expect("response should exist");
            let decoded = Vec::<types::PendingPartialWithdrawal>::from_ssz_bytes(&response)
                .expect("should decode SSZ pending partial withdrawals");
            assert_eq!(decoded, expected.to_vec(), "{:?}", state_id);
        }

        self
    }

    pub async fn test_beacon_states_pending_consolidations(self) -> Self {
        for state_id in self.interesting_state_ids() {
            let mut state_opt = state_id
                .state(&self.chain)
                .ok()
                .map(|(state, _execution_optimistic, _finalized)| state);

            let result = match self
                .client
                .get_beacon_states_pending_consolidations(state_id.0)
                .await
            {
                Ok(response) => response,
                Err(e) => panic!("query failed incorrectly: {e:?}"),
            };

            if result.is_none() && state_opt.is_none() {
                continue;
            }

            let state = state_opt.as_mut().expect("result should be none");
            let expected = state.pending_consolidations().unwrap();

            let response = result.unwrap();
            assert_eq!(response.data(), &expected.to_vec());

            // Check that the version header is returned in the response
            let fork_name = state.fork_name(&self.chain.spec).unwrap();
            assert_eq!(response.version(), Some(fork_name),);
        }

        self
    }

    pub async fn test_beacon_states_pending_consolidations_ssz(self) -> Self {
        for state_id in self.interesting_state_ids() {
            let mut state_opt = state_id
                .state(&self.chain)
                .ok()
                .map(|(state, _execution_optimistic, _finalized)| state);

            let ssz_response = match self
                .client
                .get_beacon_states_pending_consolidations_ssz(state_id.0)
                .await
            {
                Ok(response) => response,
                Err(e) => panic!("query failed incorrectly: {e:?}"),
            };

            if ssz_response.is_none() && state_opt.is_none() {
                continue;
            }

            let state = state_opt.as_mut().expect("state should exist");
            let expected = state.pending_consolidations().unwrap();

            let ssz_bytes = ssz_response.expect("response should exist");

            let decoded = Vec::<types::PendingConsolidation>::from_ssz_bytes(&ssz_bytes)
                .expect("should decode SSZ pending consolidations");
            assert_eq!(decoded, expected.to_vec(), "{:?}", state_id);
        }

        self
    }

    pub async fn test_beacon_states_proposer_lookahead(self) -> Self {
        for state_id in self.interesting_state_ids() {
            let mut state_opt = state_id
                .state(&self.chain)
                .ok()
                .map(|(state, _execution_optimistic, _finalized)| state);

            let result = match self
                .client
                .get_beacon_states_proposer_lookahead(state_id.0)
                .await
            {
                Ok(response) => response,
                Err(e) => panic!("query failed incorrectly: {e:?}"),
            };

            if result.is_none() && state_opt.is_none() {
                continue;
            }

            let state = state_opt.as_mut().expect("result should be none");
            let expected = state.proposer_lookahead().unwrap().to_vec();

            let response = result.unwrap();
            // Compare Vec<u64> directly, not Vec<String>
            assert_eq!(response.data().0, expected);

            // Check that the version header is returned in the response
            let fork_name = state.fork_name(&self.chain.spec).unwrap();
            assert_eq!(response.version(), Some(fork_name),);
        }

        self
    }

    pub async fn test_beacon_states_proposer_lookahead_ssz(self) -> Self {
        for state_id in self.interesting_state_ids() {
            let mut state_opt = state_id
                .state(&self.chain)
                .ok()
                .map(|(state, _execution_optimistic, _finalized)| state);

            let result = match self
                .client
                .get_beacon_states_proposer_lookahead_ssz(state_id.0)
                .await
            {
                Ok(response) => response,
                Err(e) => panic!("query failed incorrectly: {e:?}"),
            };

            if result.is_none() && state_opt.is_none() {
                continue;
            }

            let state = state_opt.as_mut().expect("result should be none");
            let expected = state.proposer_lookahead().unwrap();

            let ssz_bytes = result.unwrap();
            let decoded = Vec::<u64>::from_ssz_bytes(&ssz_bytes)
                .expect("should decode SSZ proposer lookahead");
            assert_eq!(decoded, expected.to_vec());
        }

        self
    }

    pub async fn test_beacon_states_builder_pending_withdrawals(self) -> Self {
        let fixture = self.builder_pending_withdrawals_test_fixture();

        let response = self
            .client
            .get_beacon_states_builder_pending_withdrawals(fixture.state_id)
            .await
            .unwrap()
            .unwrap();

        assert_eq!(response.data(), &fixture.withdrawals);
        assert_eq!(response.metadata().execution_optimistic, Some(false));
        assert_eq!(response.metadata().finalized, Some(false));

        // Check that the version header is returned in the response
        assert_eq!(response.version(), Some(ForkName::Gloas));

        for state_id in self.interesting_state_ids() {
            let state_opt = state_id
                .state(&self.chain)
                .ok()
                .map(|(state, _execution_optimistic, _finalized)| state);

            let result = match self
                .client
                .get_beacon_states_builder_pending_withdrawals(state_id.0)
                .await
            {
                Ok(response) => response,
                Err(e) => panic!("query failed incorrectly: {e:?}"),
            };

            if result.is_none() && state_opt.is_none() {
                continue;
            }

            let state = state_opt.as_ref().expect("result should be none");
            let expected = state.builder_pending_withdrawals().unwrap();

            let response = result.unwrap();
            assert_eq!(response.data(), &expected.to_vec(), "{:?}", state_id);

            let fork_name = state.fork_name(&self.chain.spec).unwrap();
            assert_eq!(response.version(), Some(fork_name));
        }

        self
    }

    pub async fn test_beacon_states_ptc(self) -> Self {
        for state_id in self.interesting_state_ids() {
            let state_opt = state_id
                .state(&self.chain)
                .ok()
                .map(|(state, _execution_optimistic, _finalized)| state);

            let result = self
                .client
                .get_beacon_states_ptc::<E>(state_id.0, None)
                .await
                .unwrap()
                .map(|res| res.data);

            if result.is_none() && state_opt.is_none() {
                continue;
            }

            let state = state_opt.as_ref().expect("result should be none");

            // Without a `slot` query the committee for the state's own slot is returned.
            let expected_ptc = state.get_ptc(state.slot(), &self.chain.spec).unwrap();
            let result = result.unwrap();
            assert_eq!(result.slot, state.slot(), "{}", state_id);
            assert_eq!(
                result
                    .validators
                    .iter()
                    .map(|&i| i as usize)
                    .collect::<Vec<_>>(),
                expected_ptc.0.to_vec(),
                "{}",
                state_id
            );

            // A slot in the next epoch is within the state's PTC window.
            let next_epoch_slot = state.slot() + E::slots_per_epoch();
            let result = self
                .client
                .get_beacon_states_ptc::<E>(state_id.0, Some(next_epoch_slot))
                .await
                .unwrap()
                .unwrap()
                .data;
            let expected_ptc = state.get_ptc(next_epoch_slot, &self.chain.spec).unwrap();
            assert_eq!(result.slot, next_epoch_slot, "{}", state_id);
            assert_eq!(
                result
                    .validators
                    .iter()
                    .map(|&i| i as usize)
                    .collect::<Vec<_>>(),
                expected_ptc.0.to_vec(),
                "{}",
                state_id
            );
        }

        self
    }

    pub async fn test_beacon_states_builder_pending_withdrawals_ssz(self) -> Self {
        let fixture = self.builder_pending_withdrawals_test_fixture();

        let ssz_bytes = self
            .client
            .get_beacon_states_builder_pending_withdrawals_ssz(fixture.state_id)
            .await
            .unwrap()
            .unwrap();

        let decoded = Vec::<types::BuilderPendingWithdrawal>::from_ssz_bytes(&ssz_bytes)
            .expect("should decode SSZ builder pending withdrawals");
        assert_eq!(decoded, fixture.withdrawals);

        for state_id in self.interesting_state_ids() {
            let state_opt = state_id
                .state(&self.chain)
                .ok()
                .map(|(state, _execution_optimistic, _finalized)| state);

            let ssz_response = match self
                .client
                .get_beacon_states_builder_pending_withdrawals_ssz(state_id.0)
                .await
            {
                Ok(response) => response,
                Err(e) => panic!("query failed incorrectly: {e:?}"),
            };

            if ssz_response.is_none() && state_opt.is_none() {
                continue;
            }

            let state = state_opt.as_ref().expect("state should exist");
            let expected = state.builder_pending_withdrawals().unwrap();

            let response = ssz_response.expect("response should exist");
            let decoded = Vec::<types::BuilderPendingWithdrawal>::from_ssz_bytes(&response)
                .expect("should decode SSZ builder pending withdrawals");
            assert_eq!(decoded, expected.to_vec(), "{:?}", state_id);
        }

        self
    }

    pub async fn test_beacon_states_builder_pending_payments(self) -> Self {
        let fixture = self.builder_pending_payments_test_fixture();

        let response = self
            .client
            .get_beacon_states_builder_pending_payments(fixture.state_id)
            .await
            .unwrap()
            .unwrap();

        assert_eq!(response.data(), &fixture.payments);
        assert_eq!(response.metadata().execution_optimistic, Some(false));
        assert_eq!(response.metadata().finalized, Some(false));

        // Check that the version header is returned in the response
        assert_eq!(response.version(), Some(ForkName::Gloas));

        for state_id in self.interesting_state_ids() {
            let state_opt = state_id
                .state(&self.chain)
                .ok()
                .map(|(state, _execution_optimistic, _finalized)| state);

            let result = match self
                .client
                .get_beacon_states_builder_pending_payments(state_id.0)
                .await
            {
                Ok(response) => response,
                Err(e) => panic!("query failed incorrectly: {e:?}"),
            };

            if result.is_none() && state_opt.is_none() {
                continue;
            }

            let state = state_opt.as_ref().expect("result should be none");
            let expected = state.builder_pending_payments().unwrap();

            let response = result.unwrap();
            assert_eq!(response.data(), &expected.to_vec(), "{:?}", state_id);

            let fork_name = state.fork_name(&self.chain.spec).unwrap();
            assert_eq!(response.version(), Some(fork_name));
        }

        self
    }

    pub async fn test_beacon_states_builder_pending_payments_ssz(self) -> Self {
        let fixture = self.builder_pending_payments_test_fixture();

        let ssz_bytes = self
            .client
            .get_beacon_states_builder_pending_payments_ssz(fixture.state_id)
            .await
            .unwrap()
            .unwrap();

        let decoded = Vec::<types::BuilderPendingPayment>::from_ssz_bytes(&ssz_bytes)
            .expect("should decode SSZ builder pending payments");
        assert_eq!(decoded, fixture.payments);

        for state_id in self.interesting_state_ids() {
            let state_opt = state_id
                .state(&self.chain)
                .ok()
                .map(|(state, _execution_optimistic, _finalized)| state);

            let ssz_response = match self
                .client
                .get_beacon_states_builder_pending_payments_ssz(state_id.0)
                .await
            {
                Ok(response) => response,
                Err(e) => panic!("query failed incorrectly: {e:?}"),
            };

            if ssz_response.is_none() && state_opt.is_none() {
                continue;
            }

            let state = state_opt.as_ref().expect("state should exist");
            let expected = state.builder_pending_payments().unwrap();

            let response = ssz_response.expect("response should exist");
            let decoded = Vec::<types::BuilderPendingPayment>::from_ssz_bytes(&response)
                .expect("should decode SSZ builder pending payments");
            assert_eq!(decoded, expected.to_vec(), "{:?}", state_id);
        }

        self
    }

    pub async fn test_beacon_states_ptc_ssz(self) -> Self {
        for state_id in self.interesting_state_ids() {
            let state_opt = state_id
                .state(&self.chain)
                .ok()
                .map(|(state, _execution_optimistic, _finalized)| state);

            let result = match self
                .client
                .get_beacon_states_ptc_ssz(state_id.0, None)
                .await
            {
                Ok(response) => response,
                Err(e) => panic!("query failed incorrectly: {e:?}"),
            };

            if result.is_none() && state_opt.is_none() {
                continue;
            }

            let state = state_opt.as_ref().expect("result should be none");

            // Without a `slot` query the committee for the state's own slot is returned.
            let expected_ptc = state.get_ptc(state.slot(), &self.chain.spec).unwrap();
            let decoded =
                PtcData::<E>::from_ssz_bytes(&result.unwrap()).expect("should decode SSZ PTC");
            assert_eq!(decoded.slot, state.slot(), "{}", state_id);
            assert_eq!(
                decoded
                    .validators
                    .iter()
                    .map(|&i| i as usize)
                    .collect::<Vec<_>>(),
                expected_ptc.0.to_vec(),
                "{}",
                state_id
            );

            // A slot in the next epoch is within the state's PTC window.
            let next_epoch_slot = state.slot() + E::slots_per_epoch();
            let ssz_bytes = self
                .client
                .get_beacon_states_ptc_ssz(state_id.0, Some(next_epoch_slot))
                .await
                .unwrap()
                .expect("response should exist");
            let decoded = PtcData::<E>::from_ssz_bytes(&ssz_bytes).expect("should decode SSZ PTC");
            let expected_ptc = state.get_ptc(next_epoch_slot, &self.chain.spec).unwrap();
            assert_eq!(decoded.slot, next_epoch_slot, "{}", state_id);
            assert_eq!(
                decoded
                    .validators
                    .iter()
                    .map(|&i| i as usize)
                    .collect::<Vec<_>>(),
                expected_ptc.0.to_vec(),
                "{}",
                state_id
            );
        }

        self
    }

    pub async fn test_beacon_headers_all_slots(self) -> Self {
        for slot in 0..CHAIN_LENGTH {
            let slot = Slot::from(slot);

            let result = self
                .client
                .get_beacon_headers(Some(slot), None)
                .await
                .unwrap()
                .map(|res| res.data);

            let root = self
                .chain
                .block_root_at_slot(slot, WhenSlotSkipped::None)
                .unwrap();

            if root.is_none() && result.is_none() {
                continue;
            }

            let root = root.unwrap();
            let block = self
                .chain
                .block_at_slot(slot, WhenSlotSkipped::Prev)
                .unwrap()
                .unwrap();
            let header = BlockHeaderData {
                root,
                canonical: true,
                header: BlockHeaderAndSignature {
                    message: block.message().block_header(),
                    signature: block.signature().clone().into(),
                },
            };
            let expected = vec![header];

            assert_eq!(result.unwrap(), expected, "slot {:?}", slot);
        }

        self
    }

    pub async fn test_beacon_headers_all_parents(self) -> Self {
        let mut roots = self
            .chain
            .forwards_iter_block_roots(Slot::new(0))
            .unwrap()
            .map(Result::unwrap)
            .map(|(root, _slot)| root)
            .collect::<Vec<_>>();

        // The iterator natively returns duplicate roots for skipped slots.
        roots.dedup();

        for i in 1..roots.len() {
            let parent_root = roots[i - 1];
            let child_root = roots[i];

            let result = self
                .client
                .get_beacon_headers(None, Some(parent_root))
                .await
                .unwrap()
                .unwrap()
                .data;

            assert_eq!(result.len(), 1, "i {}", i);
            assert_eq!(result[0].root, child_root, "i {}", i);
        }

        self
    }

    pub async fn test_beacon_headers_block_id(self) -> Self {
        for block_id in self.interesting_block_ids() {
            let result = self
                .client
                .get_beacon_headers_block_id(block_id.0)
                .await
                .unwrap()
                .map(|res| res.data);

            let block_root_opt = block_id
                .root(&self.chain)
                .ok()
                .map(|(root, _execution_optimistic, _finalized)| root);

            if let CoreBlockId::Slot(slot) = block_id.0 {
                if block_root_opt.is_none() {
                    assert!(SKIPPED_SLOTS.contains(&slot.as_u64()));
                } else {
                    assert!(!SKIPPED_SLOTS.contains(&slot.as_u64()));
                }
            }

            let block_opt = block_id
                .full_block(&self.chain)
                .await
                .ok()
                .map(|(block, _execution_optimistic, _finalized)| block);

            if block_opt.is_none() && result.is_none() {
                continue;
            }

            let result = result.unwrap();
            let block = block_opt.unwrap();
            let block_root = block_root_opt.unwrap();
            let canonical = self
                .chain
                .block_root_at_slot(block.slot(), WhenSlotSkipped::None)
                .unwrap()
                .is_some_and(|canonical| block_root == canonical);

            assert_eq!(result.canonical, canonical, "{:?}", block_id);
            assert_eq!(result.root, block_root, "{:?}", block_id);
            assert_eq!(
                result.header.message,
                block.message().block_header(),
                "{:?}",
                block_id
            );
            assert_eq!(
                result.header.signature,
                block.signature().clone().into(),
                "{:?}",
                block_id
            );
        }

        self
    }

    pub async fn test_beacon_blocks_root(self) -> Self {
        for block_id in self.interesting_block_ids() {
            let result = self
                .client
                .get_beacon_blocks_root(block_id.0)
                .await
                .unwrap()
                .map(|res| res.data.root);

            let expected = block_id
                .root(&self.chain)
                .ok()
                .map(|(root, _execution_optimistic, _finalized)| root);
            if let CoreBlockId::Slot(slot) = block_id.0 {
                if expected.is_none() {
                    assert!(SKIPPED_SLOTS.contains(&slot.as_u64()));
                } else {
                    assert!(!SKIPPED_SLOTS.contains(&slot.as_u64()));
                }
            }
            assert_eq!(result, expected, "{:?}", block_id);
        }

        self
    }

    pub async fn test_post_beacon_blocks_valid(mut self) -> Self {
        let next_block = self.next_block.clone();

        self.client
            .post_beacon_blocks_v2(&next_block, None)
            .await
            .unwrap();

        assert!(
            self.network_rx.network_recv.recv().await.is_some(),
            "valid blocks should be sent to network"
        );

        self
    }

    pub async fn test_post_beacon_blocks_ssz_valid(mut self) -> Self {
        let next_block = &self.next_block;

        self.client
            .post_beacon_blocks_v2_ssz(next_block, None, None)
            .await
            .unwrap();

        assert!(
            self.network_rx.network_recv.recv().await.is_some(),
            "valid blocks should be sent to network"
        );

        self
    }

    pub async fn test_post_beacon_blocks_invalid(mut self) -> Self {
        let block = self
            .harness
            .make_block_with_modifier(
                self.harness.get_current_state(),
                self.harness.get_current_slot(),
                |b| {
                    *b.state_root_mut() = Hash256::zero();
                },
            )
            .await
            .0;

        let response: Result<Response, Error> = self
            .client
            .post_beacon_blocks_v2(&PublishBlockRequest::from(block), None)
            .await;

        assert!(response.is_ok());

        assert_eq!(response.unwrap().status(), StatusCode::ACCEPTED);

        assert!(
            self.network_rx.network_recv.recv().await.is_some(),
            "gossip valid blocks should be sent to network"
        );

        self
    }

    pub async fn test_post_beacon_blocks_ssz_invalid(mut self) -> Self {
        let block = self
            .harness
            .make_block_with_modifier(
                self.harness.get_current_state(),
                self.harness.get_current_slot(),
                |b| {
                    *b.state_root_mut() = Hash256::zero();
                },
            )
            .await
            .0;

        let response: Result<Response, Error> = self
            .client
            .post_beacon_blocks_v2(&PublishBlockRequest::from(block), None)
            .await;

        assert!(response.is_ok());
        assert_eq!(response.unwrap().status(), StatusCode::ACCEPTED);
        assert!(
            self.network_rx.network_recv.recv().await.is_some(),
            "gossip valid blocks should be sent to network"
        );

        self
    }

    pub async fn test_post_beacon_blocks_duplicate(self) -> Self {
        let block_contents = self
            .harness
            .make_block(
                self.harness.get_current_state(),
                self.harness.get_current_slot(),
            )
            .await
            .0
            .into();

        assert!(
            self.client
                .post_beacon_blocks_v2(&block_contents, None)
                .await
                .is_ok()
        );

        // Blinded deneb block contents is just the blinded block
        let blinded_block_contents = block_contents.signed_block().clone_as_blinded();

        // Test all the POST methods in sequence, they should all behave the same.
        let responses = vec![
            self.client
                .post_beacon_blocks_v2(&block_contents, None)
                .await
                .unwrap(),
            self.client
                .post_beacon_blocks_v2_ssz(&block_contents, None, None)
                .await
                .unwrap(),
            self.client
                .post_beacon_blinded_blocks_v2(&blinded_block_contents, None)
                .await
                .unwrap(),
            self.client
                .post_beacon_blinded_blocks_v2_ssz(&blinded_block_contents, None)
                .await
                .unwrap(),
        ];
        for (i, response) in responses.into_iter().enumerate() {
            assert_eq!(response.status(), StatusCode::ACCEPTED, "response {i}");
        }

        self
    }

    pub async fn test_beacon_blocks(self) -> Self {
        for block_id in self.interesting_block_ids() {
            let expected = block_id
                .full_block(&self.chain)
                .await
                .ok()
                .map(|(block, _execution_optimistic, _finalized)| block);

            if let CoreBlockId::Slot(slot) = block_id.0 {
                if expected.is_none() {
                    assert!(SKIPPED_SLOTS.contains(&slot.as_u64()));
                } else {
                    assert!(!SKIPPED_SLOTS.contains(&slot.as_u64()));
                }
            }

            // Check the JSON endpoint.
            let json_result = self.client.get_beacon_blocks(block_id.0).await.unwrap();

            if let (Some(json), Some(expected)) = (&json_result, &expected) {
                assert_eq!(json.data(), expected.as_ref(), "{:?}", block_id);
                assert_eq!(
                    json.version(),
                    Some(expected.fork_name(&self.chain.spec).unwrap())
                );
            } else {
                assert_eq!(json_result, None);
                assert_eq!(expected, None);
            }

            // Check the SSZ endpoint.
            let ssz_result = self
                .client
                .get_beacon_blocks_ssz(block_id.0, &self.chain.spec)
                .await
                .unwrap();
            assert_eq!(
                ssz_result.as_ref(),
                expected.as_ref().map(|b| b.as_ref()),
                "{:?}",
                block_id
            );

            // Check that the legacy v1 API still works but doesn't return a version field.
            let v1_result = self.client.get_beacon_blocks_v1(block_id.0).await.unwrap();
            if let (Some(v1_result), Some(expected)) = (&v1_result, &expected) {
                assert_eq!(v1_result.version(), None);
                assert_eq!(v1_result.data(), expected.as_ref());
            } else {
                assert_eq!(v1_result, None);
                assert_eq!(expected, None);
            }

            // Check that version headers are provided.
            let url = self.client.get_beacon_blocks_path(block_id.0).unwrap();

            let builders: Vec<fn(RequestBuilder) -> RequestBuilder> = vec![
                |b| b,
                |b| b.accept(Accept::Ssz),
                |b| b.accept(Accept::Json),
                |b| b.accept(Accept::Any),
            ];

            for req_builder in builders {
                let raw_res = self
                    .client
                    .get_response(url.clone(), req_builder)
                    .await
                    .optional()
                    .unwrap();
                if let (Some(raw_res), Some(expected)) = (&raw_res, &expected) {
                    assert_eq!(
                        raw_res.fork_name_from_header().unwrap(),
                        Some(expected.fork_name(&self.chain.spec).unwrap())
                    );
                } else {
                    assert!(raw_res.is_none());
                    assert_eq!(expected, None);
                }
            }
        }

        self
    }

    pub async fn test_beacon_blinded_blocks(self) -> Self {
        for block_id in self.interesting_block_ids() {
            let expected = block_id
                .blinded_block(&self.chain)
                .ok()
                .map(|(block, _execution_optimistic, _finalized)| block);

            if let CoreBlockId::Slot(slot) = block_id.0 {
                if expected.is_none() {
                    assert!(SKIPPED_SLOTS.contains(&slot.as_u64()));
                } else {
                    assert!(!SKIPPED_SLOTS.contains(&slot.as_u64()));
                }
            }

            // Check the JSON endpoint.
            let json_result = self
                .client
                .get_beacon_blinded_blocks(block_id.0)
                .await
                .unwrap();

            if let (Some(json), Some(expected)) = (&json_result, &expected) {
                assert_eq!(json.data(), expected, "{:?}", block_id);
                assert_eq!(
                    json.version(),
                    Some(expected.fork_name(&self.chain.spec).unwrap())
                );
            } else {
                assert_eq!(json_result, None);
                assert_eq!(expected, None);
            }

            // Check the SSZ endpoint.
            let ssz_result = self
                .client
                .get_beacon_blinded_blocks_ssz(block_id.0, &self.chain.spec)
                .await
                .unwrap();
            assert_eq!(ssz_result.as_ref(), expected.as_ref(), "{:?}", block_id);

            // Check that version headers are provided.
            let url = self
                .client
                .get_beacon_blinded_blocks_path(block_id.0)
                .unwrap();

            let builders: Vec<fn(RequestBuilder) -> RequestBuilder> = vec![
                |b| b,
                |b| b.accept(Accept::Ssz),
                |b| b.accept(Accept::Json),
                |b| b.accept(Accept::Any),
            ];

            for req_builder in builders {
                let raw_res = self
                    .client
                    .get_response(url.clone(), req_builder)
                    .await
                    .optional()
                    .unwrap();
                if let (Some(raw_res), Some(expected)) = (&raw_res, &expected) {
                    assert_eq!(
                        raw_res.fork_name_from_header().unwrap(),
                        Some(expected.fork_name(&self.chain.spec).unwrap())
                    );
                } else {
                    assert!(raw_res.is_none());
                    assert_eq!(expected, None);
                }
            }
        }

        self
    }

    pub async fn test_get_blob_sidecars(self, use_indices: bool) -> Self {
        let block_id = BlockId(CoreBlockId::Head);
        let (block_root, _, _) = block_id.root(&self.chain).unwrap();
        let (block, _, _) = block_id.full_block(&self.chain).await.unwrap();
        let num_blobs = block.num_expected_blobs();
        let blob_indices = if use_indices {
            Some((0..num_blobs.saturating_sub(1) as u64).collect::<Vec<_>>())
        } else {
            None
        };
        let result = match self
            .client
            .get_blob_sidecars::<E>(
                CoreBlockId::Root(block_root),
                blob_indices.as_deref(),
                &self.chain.spec,
            )
            .await
        {
            Ok(result) => result.unwrap().into_data(),
            Err(e) => panic!("query failed incorrectly: {e:?}"),
        };

        assert_eq!(
            result.len(),
            blob_indices.map_or(num_blobs, |indices| indices.len())
        );
        let expected = block.slot();
        assert_eq!(result.first().unwrap().slot(), expected);

        self
    }

    pub async fn test_get_blobs(self, versioned_hashes: bool) -> Self {
        let block_id = BlockId(CoreBlockId::Head);
        let (block_root, _, _) = block_id.root(&self.chain).unwrap();
        let (block, _, _) = block_id.full_block(&self.chain).await.unwrap();
        let num_blobs = block.num_expected_blobs();

        let versioned_hashes: Option<Vec<Hash256>> = if versioned_hashes {
            Some(
                block
                    .message()
                    .body()
                    .blob_kzg_commitments()
                    .unwrap()
                    .iter()
                    .map(|commitment| commitment.calculate_versioned_hash())
                    .collect(),
            )
        } else {
            None
        };

        let result = match self
            .client
            .get_blobs::<E>(CoreBlockId::Root(block_root), versioned_hashes.as_deref())
            .await
        {
            Ok(response) => response.unwrap().into_data(),
            Err(e) => panic!("query failed incorrectly: {e:?}"),
        };

        assert_eq!(
            result.len(),
            versioned_hashes.map_or(num_blobs, |versioned_hashes| versioned_hashes.len())
        );

        self
    }

    pub async fn test_get_blobs_follow_commitment_order(self) -> Self {
        let block_id = BlockId(CoreBlockId::Head);
        let (block_root, _, _) = block_id.root(&self.chain).unwrap();
        let (block, _, _) = block_id.full_block(&self.chain).await.unwrap();

        let versioned_hashes: Vec<Hash256> = block
            .message()
            .blob_kzg_commitments()
            .unwrap()
            .iter()
            .map(|commitment| commitment.calculate_versioned_hash())
            .collect();
        let num_blobs = versioned_hashes.len();
        assert!(num_blobs >= 2, "test block must contain at least two blobs");

        // The unfiltered response is in commitment order
        let all_blobs = self
            .client
            .get_blobs::<E>(CoreBlockId::Root(block_root), None)
            .await
            .unwrap()
            .unwrap()
            .into_data();
        assert_eq!(all_blobs.len(), num_blobs);

        // Every hash in reverse order
        let request: Vec<Hash256> = versioned_hashes.iter().rev().copied().collect();

        let result = self
            .client
            .get_blobs::<E>(CoreBlockId::Root(block_root), Some(&request))
            .await
            .unwrap()
            .unwrap()
            .into_data();

        assert_eq!(result.len(), num_blobs);
        for (index, (returned, expected)) in result.iter().zip(&all_blobs).enumerate() {
            assert_eq!(
                returned.blob, expected.blob,
                "blob at position {index} does not follow commitment order"
            );
        }

        self
    }

    pub async fn test_get_blobs_post_fulu_full_node(self, versioned_hashes: bool) -> Self {
        let block_id = BlockId(CoreBlockId::Head);
        let (block_root, _, _) = block_id.root(&self.chain).unwrap();
        let (block, _, _) = block_id.full_block(&self.chain).await.unwrap();

        let versioned_hashes: Option<Vec<Hash256>> = if versioned_hashes {
            Some(
                block
                    .message()
                    .body()
                    .blob_kzg_commitments()
                    .unwrap()
                    .iter()
                    .map(|commitment| commitment.calculate_versioned_hash())
                    .collect(),
            )
        } else {
            None
        };

        match self
            .client
            .get_blobs::<E>(CoreBlockId::Root(block_root), versioned_hashes.as_deref())
            .await
        {
            Ok(result) => panic!("Full node are unable to return blobs post-Fulu: {result:?}"),
            // Post-Fulu, full nodes don't store blobs and return error 400 (Bad Request)
            Err(e) => assert_eq!(e.status().unwrap(), 400),
        };

        self
    }

    /// Test fetching of blob sidecars that are not available in the database due to pruning.
    ///
    /// If `zero_blobs` is false, test a block with >0 blobs, which should be unavailable.
    /// If `zero_blobs` is true, then test a block with 0 blobs, which should still be available.
    pub async fn test_get_blob_sidecars_pruned(self, zero_blobs: bool) -> Self {
        // Prune all blobs prior to the database's split epoch.
        let store = &self.chain.store;
        let split_epoch = store.get_split_slot().epoch(E::slots_per_epoch());
        let force_prune = true;
        self.chain
            .store
            .try_prune_blobs(force_prune, split_epoch)
            .unwrap();

        let oldest_blob_slot = store.get_data_info().oldest_data_slot;

        assert_ne!(
            oldest_blob_slot, 0,
            "blob pruning should have pruned some blobs"
        );

        // Find a block with either 0 blobs or 1+ depending on the value of `zero_blobs`.
        let mut test_slot = None;
        for slot in 0..oldest_blob_slot.as_u64() {
            let block_id = BlockId(CoreBlockId::Slot(Slot::new(slot)));
            let (block, _, _) = block_id.blinded_block(&self.chain).unwrap();
            let num_blobs = block.num_expected_blobs();

            if (zero_blobs && num_blobs == 0) || (!zero_blobs && num_blobs > 0) {
                test_slot = Some(Slot::new(slot));
                break;
            }
        }
        let test_slot = test_slot.unwrap_or_else(|| {
            panic!("should be able to find a block matching zero_blobs={zero_blobs}")
        });

        match self
            .client
            .get_blob_sidecars::<E>(CoreBlockId::Slot(test_slot), None, &self.chain.spec)
            .await
        {
            Ok(result) => {
                if zero_blobs {
                    assert_eq!(
                        &result.unwrap().into_data()[..],
                        &[],
                        "empty blobs are always available"
                    );
                } else {
                    assert_eq!(result, None, "blobs should have been pruned");
                }
            }
            Err(e) => panic!("failed with non-404 status: {e:?}"),
        }

        self
    }

    pub async fn test_get_blob_sidecars_pre_deneb(self) -> Self {
        let oldest_blob_slot = self.chain.store.get_data_info().oldest_data_slot;
        assert_ne!(
            oldest_blob_slot, 0,
            "oldest_blob_slot should be non-zero and post-Deneb"
        );
        let test_slot = oldest_blob_slot - 1;
        assert!(
            !self
                .chain
                .spec
                .fork_name_at_slot::<E>(test_slot)
                .deneb_enabled(),
            "Deneb should not be enabled at {test_slot}"
        );

        match self
            .client
            .get_blob_sidecars::<E>(CoreBlockId::Slot(test_slot), None, &self.chain.spec)
            .await
        {
            Ok(result) => panic!("queries for pre-Deneb slots should fail. got: {result:?}"),
            Err(e) => assert_eq!(e.status().unwrap(), 400),
        }

        self
    }

    pub async fn test_beacon_blocks_attestations(self) -> Self {
        for block_id in self.interesting_block_ids() {
            let result = self
                .client
                .get_beacon_blocks_attestations_v2(block_id.0)
                .await
                .unwrap()
                .map(|res| res.into_data());

            let expected = block_id.full_block(&self.chain).await.ok().map(
                |(block, _execution_optimistic, _finalized)| {
                    block
                        .message()
                        .body()
                        .attestations()
                        .map(|att| att.clone_as_attestation())
                        .collect::<Vec<_>>()
                },
            );

            if let CoreBlockId::Slot(slot) = block_id.0 {
                if expected.is_none() {
                    assert!(SKIPPED_SLOTS.contains(&slot.as_u64()));
                } else {
                    assert!(!SKIPPED_SLOTS.contains(&slot.as_u64()));
                }
            }

            assert_eq!(result, expected, "{:?}", block_id);
        }

        self
    }

    pub async fn test_post_beacon_pool_attestations_valid(mut self) -> Self {
        let fork_name = self
            .attestations
            .first()
            .map(|att| self.chain.spec.fork_name_at_slot::<E>(att.data().slot))
            .unwrap();

        let state = &self.chain.head_snapshot().beacon_state;

        let attestations = self
            .attestations
            .clone()
            .into_iter()
            .map(|attn| {
                let aggregation_bits = attn.get_aggregation_bits();

                if aggregation_bits.len() != 1 {
                    panic!("Must be an unaggregated attestation")
                }

                let aggregation_bit = *aggregation_bits.first().unwrap();

                let committee = state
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

        self.client
            .post_beacon_pool_attestations_v2::<E>(attestations, fork_name)
            .await
            .unwrap();

        assert!(
            self.network_rx.network_recv.recv().await.is_some(),
            "valid attestation should be sent to network"
        );

        self
    }

    pub async fn test_post_beacon_pool_attestations_valid_v2(mut self) -> Self {
        if self.single_attestations.is_empty() {
            return self;
        }
        let fork_name = self
            .single_attestations
            .first()
            .map(|att| self.chain.spec.fork_name_at_slot::<E>(att.data.slot))
            .unwrap();

        self.client
            .post_beacon_pool_attestations_v2::<E>(self.single_attestations.clone(), fork_name)
            .await
            .unwrap();
        assert!(
            self.network_rx.network_recv.recv().await.is_some(),
            "valid attestation should be sent to network"
        );

        self
    }

    pub async fn test_post_beacon_pool_attestations_invalid_v1(mut self) -> Self {
        let mut attestations = Vec::new();
        let state = &self.chain.head_snapshot().beacon_state;
        for attestation in &self.attestations {
            let mut invalid_attestation = attestation.clone();
            invalid_attestation.data_mut().slot += 1;

            // Convert valid attestation into valid `SingleAttestation`
            let aggregation_bits = attestation.get_aggregation_bits();

            if aggregation_bits.len() != 1 {
                panic!("Must be an unaggregated attestation")
            }

            let aggregation_bit = *aggregation_bits.first().unwrap();

            let committee = state
                .get_beacon_committee(
                    attestation.data().slot,
                    attestation.committee_index().unwrap(),
                )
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
            let attestation = attestation
                .to_single_attestation_with_attester_index(attester_index as u64)
                .unwrap();

            // Convert invalid attestation to invalid `SingleAttestation`
            let aggregation_bits = invalid_attestation.get_aggregation_bits();

            if aggregation_bits.len() != 1 {
                panic!("Must be an unaggregated attestation")
            }

            let aggregation_bit = *aggregation_bits.first().unwrap();

            let committee = state
                .get_beacon_committee(
                    invalid_attestation.data().slot,
                    invalid_attestation.committee_index().unwrap(),
                )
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
            let invalid_attestation = invalid_attestation
                .to_single_attestation_with_attester_index(attester_index as u64)
                .unwrap();

            // add both to ensure we only fail on invalid attestations
            attestations.push(attestation.clone());
            attestations.push(invalid_attestation);
        }

        let fork_name = self
            .attestations
            .first()
            .map(|att| self.chain.spec.fork_name_at_slot::<E>(att.data().slot))
            .unwrap();

        let err = self
            .client
            .post_beacon_pool_attestations_v2::<E>(attestations, fork_name)
            .await
            .unwrap_err();

        match err {
            Error::ServerIndexedMessage(IndexedErrorMessage {
                code,
                message: _,
                failures,
            }) => {
                assert_eq!(code, 400);
                assert_eq!(failures.len(), self.attestations.len());
            }
            _ => panic!("query did not fail correctly"),
        }

        assert!(
            self.network_rx.network_recv.recv().await.is_some(),
            "if some attestations are valid, we should send them to the network"
        );

        self
    }
    pub async fn test_post_beacon_pool_attestations_invalid_v2(mut self) -> Self {
        if self.single_attestations.is_empty() {
            return self;
        }
        let mut attestations = Vec::new();
        for attestation in &self.single_attestations {
            let mut invalid_attestation = attestation.clone();
            invalid_attestation.data.slot += 1;

            // add both to ensure we only fail on invalid attestations
            attestations.push(attestation.clone());
            attestations.push(invalid_attestation);
        }

        let fork_name = self
            .attestations
            .first()
            .map(|att| self.chain.spec.fork_name_at_slot::<E>(att.data().slot))
            .unwrap();
        let err_v2 = self
            .client
            .post_beacon_pool_attestations_v2::<E>(attestations, fork_name)
            .await
            .unwrap_err();

        match err_v2 {
            Error::ServerIndexedMessage(IndexedErrorMessage {
                code,
                message: _,
                failures,
            }) => {
                assert_eq!(code, 400);
                assert_eq!(failures.len(), self.attestations.len());
            }
            _ => panic!("query did not fail correctly"),
        }

        assert!(
            self.network_rx.network_recv.recv().await.is_some(),
            "if some attestations are valid, we should send them to the network"
        );

        self
    }

    pub async fn test_get_beacon_light_client_updates_ssz(self) -> Self {
        let current_epoch = self.chain.epoch().unwrap();
        let current_sync_committee_period = current_epoch
            .sync_committee_period(&self.chain.spec)
            .unwrap();

        let response = match self
            .client
            .get_beacon_light_client_updates_ssz::<E>(current_sync_committee_period, 1)
            .await
        {
            Ok(result) => result.expect("light client update should exist"),
            Err(e) => panic!("query failed incorrectly: {e:?}"),
        };

        let expected = self
            .chain
            .store
            .get_light_client_updates(current_sync_committee_period, 1)
            .unwrap();
        assert_eq!(1, expected.len());
        let expected_update = &expected[0];

        // A single chunk: `response_chunk_len (u64 LE) ++ context ++ payload`, nothing trailing.
        let (response_chunk_len, response_chunk) = response.split_at(8);
        let response_chunk_len = u64::from_le_bytes(response_chunk_len.try_into().unwrap());
        assert_eq!(response_chunk_len, response_chunk.len() as u64);

        let (context, payload) = response_chunk.split_at(4);
        let epoch = expected_update
            .attested_header_slot()
            .epoch(E::slots_per_epoch());
        assert_eq!(context, self.chain.compute_fork_digest(epoch));

        let fork_name = self.chain.spec.fork_name_at_epoch(epoch);
        let update = LightClientUpdate::<E>::from_ssz_bytes(payload, &fork_name).unwrap();
        assert_eq!(&update, expected_update);

        self
    }

    pub async fn test_get_beacon_light_client_updates(self) -> Self {
        let current_epoch = self.chain.epoch().unwrap();
        let current_sync_committee_period = current_epoch
            .sync_committee_period(&self.chain.spec)
            .unwrap();

        match self
            .client
            .get_beacon_light_client_updates::<E>(current_sync_committee_period, 1)
            .await
        {
            Ok(result) => result,
            Err(e) => panic!("query failed incorrectly: {e:?}"),
        };

        let expected = self
            .chain
            .store
            .get_light_client_updates(current_sync_committee_period, 1)
            .unwrap();

        assert_eq!(1, expected.len());
        self
    }

    pub async fn test_get_beacon_light_client_bootstrap(self) -> Self {
        let block_id = BlockId(CoreBlockId::Finalized);
        let (block_root, _, _) = block_id.root(&self.chain).unwrap();

        let result = match self
            .client
            .get_light_client_bootstrap::<E>(block_root)
            .await
        {
            Ok(result) => result,
            Err(e) => panic!("query failed incorrectly: {e:?}"),
        };

        assert!(result.is_some());

        let expected = self
            .chain
            .light_client_server_cache
            .get_light_client_bootstrap(&self.chain.store, &block_root, 1u64, &self.chain.spec);

        assert!(expected.is_ok());
        assert_eq!(result.unwrap().data(), &expected.unwrap().unwrap().0);

        self
    }

    pub async fn test_get_beacon_light_client_optimistic_update(self) -> Self {
        // get_beacon_light_client_optimistic_update returns Ok(None) on 404 NOT FOUND
        let result = match self
            .client
            .get_beacon_light_client_optimistic_update::<E>()
            .await
        {
            Ok(result) => result.map(|res| res.into_data()),
            Err(e) => panic!("query failed incorrectly: {e:?}"),
        };

        let expected = self
            .chain
            .light_client_server_cache
            .get_latest_optimistic_update();
        assert_eq!(result, expected);

        self
    }

    pub async fn test_get_beacon_light_client_finality_update(self) -> Self {
        let result = match self
            .client
            .get_beacon_light_client_finality_update::<E>()
            .await
        {
            Ok(result) => result.map(|res| res.into_data()),
            Err(e) => panic!("query failed incorrectly: {e:?}"),
        };

        let expected = self
            .chain
            .light_client_server_cache
            .get_latest_finality_update();
        assert_eq!(result, expected);

        self
    }

    pub async fn test_get_beacon_pool_attestations(self) {
        let result = self
            .client
            .get_beacon_pool_attestations_v1(None, None)
            .await
            .unwrap()
            .data;

        let mut expected = self.chain.op_pool.get_all_attestations();
        expected.extend(self.chain.naive_aggregation_pool.read().iter().cloned());

        assert_eq!(result, expected);

        let result = self
            .client
            .get_beacon_pool_attestations_v2(None, None)
            .await
            .unwrap()
            .into_data();

        assert_eq!(result, expected);

        let result_committee_index_filtered = self
            .client
            .get_beacon_pool_attestations_v1(None, Some(0))
            .await
            .unwrap()
            .data;

        let expected_committee_index_filtered = expected
            .clone()
            .into_iter()
            .filter(|att| att.get_committee_indices_map().contains(&0))
            .collect::<Vec<_>>();

        assert_eq!(
            result_committee_index_filtered,
            expected_committee_index_filtered
        );

        let result_committee_index_filtered = self
            .client
            .get_beacon_pool_attestations_v1(None, Some(1))
            .await
            .unwrap()
            .data;

        let expected_committee_index_filtered = expected
            .clone()
            .into_iter()
            .filter(|att| att.get_committee_indices_map().contains(&1))
            .collect::<Vec<_>>();

        assert_eq!(
            result_committee_index_filtered,
            expected_committee_index_filtered
        );

        let fork_name = self
            .harness
            .chain
            .spec
            .fork_name_at_slot::<E>(self.harness.chain.slot().unwrap());

        // aggregate electra attestations
        if fork_name.electra_enabled() {
            // Take and drop the lock in a block to avoid clippy complaining
            // about taking locks across await points
            {
                let mut all_attestations = self.chain.op_pool.attestations.write();
                let (prev_epoch_key, curr_epoch_key) =
                    CheckpointKey::keys_for_state(&self.harness.get_current_state());
                all_attestations.aggregate_across_committees(prev_epoch_key);
                all_attestations.aggregate_across_committees(curr_epoch_key);
            }
            let result_committee_index_filtered = self
                .client
                .get_beacon_pool_attestations_v2(None, Some(0))
                .await
                .unwrap()
                .into_data();
            let mut expected = self.chain.op_pool.get_all_attestations();
            expected.extend(self.chain.naive_aggregation_pool.read().iter().cloned());
            let expected_committee_index_filtered = expected
                .clone()
                .into_iter()
                .filter(|att| att.get_committee_indices_map().contains(&0))
                .collect::<Vec<_>>();
            assert_eq!(
                result_committee_index_filtered,
                expected_committee_index_filtered
            );
        }
    }

    pub async fn test_post_beacon_pool_attester_slashings_valid_v1(mut self) -> Self {
        self.client
            .post_beacon_pool_attester_slashings_v1(&self.attester_slashing)
            .await
            .unwrap();

        assert!(
            self.network_rx.network_recv.recv().await.is_some(),
            "valid attester slashing should be sent to network"
        );

        self
    }

    pub async fn test_post_beacon_pool_attester_slashings_valid_v2(mut self) -> Self {
        let fork_name = self
            .chain
            .spec
            .fork_name_at_slot::<E>(self.attester_slashing.attestation_1().data().slot);
        self.client
            .post_beacon_pool_attester_slashings_v2(&self.attester_slashing, fork_name)
            .await
            .unwrap();

        assert!(
            self.network_rx.network_recv.recv().await.is_some(),
            "valid attester slashing should be sent to network"
        );

        self
    }

    pub async fn test_post_beacon_pool_attester_slashings_invalid_v1(mut self) -> Self {
        let mut slashing = self.attester_slashing.clone();
        match &mut slashing {
            AttesterSlashing::Base(slashing) => {
                slashing.attestation_1.data.slot += 1;
            }
            AttesterSlashing::Electra(slashing) => {
                slashing.attestation_1.data.slot += 1;
            }
            AttesterSlashing::Gloas(slashing) => {
                slashing.attestation_1.data.slot += 1;
            }
        }

        self.client
            .post_beacon_pool_attester_slashings_v1(&slashing)
            .await
            .unwrap_err();

        assert!(
            self.network_rx.network_recv.recv().now_or_never().is_none(),
            "invalid attester slashing should not be sent to network"
        );

        self
    }

    pub async fn test_post_beacon_pool_attester_slashings_invalid_v2(mut self) -> Self {
        let mut slashing = self.attester_slashing.clone();
        match &mut slashing {
            AttesterSlashing::Base(slashing) => {
                slashing.attestation_1.data.slot += 1;
            }
            AttesterSlashing::Electra(slashing) => {
                slashing.attestation_1.data.slot += 1;
            }
            AttesterSlashing::Gloas(slashing) => {
                slashing.attestation_1.data.slot += 1;
            }
        }

        let fork_name = self
            .chain
            .spec
            .fork_name_at_slot::<E>(self.attester_slashing.attestation_1().data().slot);
        self.client
            .post_beacon_pool_attester_slashings_v2(&slashing, fork_name)
            .await
            .unwrap_err();

        assert!(
            self.network_rx.network_recv.recv().now_or_never().is_none(),
            "invalid attester slashing should not be sent to network"
        );

        self
    }

    pub async fn test_post_beacon_pool_attester_slashings_future_fork_v2(mut self) -> Self {
        let current_fork = self
            .chain
            .spec
            .fork_name_at_slot::<E>(self.chain.slot_clock.now().unwrap());
        let Some(future_fork) = current_fork.next_fork() else {
            return self;
        };

        // Use a fresh slashing, as `self.attester_slashing` is already in the pool.
        let slashing = self.harness.make_attester_slashing(vec![2, 3]);

        // A header for a fork that is not yet active is accepted, e.g. a slashing posted
        // just before the fork boundary. Block production converts the variant as needed.
        self.client
            .post_beacon_pool_attester_slashings_v2(&slashing, future_fork)
            .await
            .unwrap();

        assert!(
            self.network_rx.network_recv.recv().await.is_some(),
            "valid attester slashing should be sent to network"
        );

        self
    }

    pub async fn test_get_beacon_pool_attester_slashings(self) -> Self {
        let result = self
            .client
            .get_beacon_pool_attester_slashings_v1()
            .await
            .unwrap()
            .data;

        let expected = self.chain.op_pool.get_all_attester_slashings();

        assert_eq!(result, expected);

        let result = self
            .client
            .get_beacon_pool_attester_slashings_v2()
            .await
            .unwrap()
            .into_data();
        assert_eq!(result, expected);

        self
    }

    pub async fn test_post_beacon_pool_proposer_slashings_valid(mut self) -> Self {
        self.client
            .post_beacon_pool_proposer_slashings(&self.proposer_slashing)
            .await
            .unwrap();

        assert!(
            self.network_rx.network_recv.recv().await.is_some(),
            "valid proposer slashing should be sent to network"
        );

        self
    }

    pub async fn test_post_beacon_pool_proposer_slashings_invalid(mut self) -> Self {
        let mut slashing = self.proposer_slashing.clone();
        slashing.signed_header_1.message.slot += 1;

        self.client
            .post_beacon_pool_proposer_slashings(&slashing)
            .await
            .unwrap_err();

        assert!(
            self.network_rx.network_recv.recv().now_or_never().is_none(),
            "invalid proposer slashing should not be sent to network"
        );

        self
    }

    pub async fn test_get_beacon_pool_proposer_slashings(self) -> Self {
        let result = self
            .client
            .get_beacon_pool_proposer_slashings()
            .await
            .unwrap()
            .data;

        let expected = self.chain.op_pool.get_all_proposer_slashings();

        assert_eq!(result, expected);

        self
    }

    pub async fn test_post_beacon_pool_voluntary_exits_valid(mut self) -> Self {
        self.client
            .post_beacon_pool_voluntary_exits(&self.voluntary_exit)
            .await
            .unwrap();

        assert!(
            self.network_rx.network_recv.recv().await.is_some(),
            "valid exit should be sent to network"
        );

        self
    }

    pub async fn test_post_beacon_pool_voluntary_exits_invalid(mut self) -> Self {
        let mut exit = self.voluntary_exit.clone();
        exit.message.epoch += 1;

        self.client
            .post_beacon_pool_voluntary_exits(&exit)
            .await
            .unwrap_err();

        assert!(
            self.network_rx.network_recv.recv().now_or_never().is_none(),
            "invalid exit should not be sent to network"
        );

        self
    }

    pub async fn test_get_beacon_pool_voluntary_exits(self) -> Self {
        let result = self
            .client
            .get_beacon_pool_voluntary_exits()
            .await
            .unwrap()
            .data;

        let expected = self.chain.op_pool.get_all_voluntary_exits();

        assert_eq!(result, expected);

        self
    }

    fn make_valid_payload_attestation_message(
        &self,
        ptc_offset: usize,
    ) -> PayloadAttestationMessage {
        let head = self.chain.head_snapshot();
        let head_slot = head.beacon_block.slot();
        let head_root = head.beacon_block_root;
        let fork = head.beacon_state.fork();
        let genesis_validators_root = self.chain.genesis_validators_root;

        // Gossip propagation requires the message slot to be within
        // `MAXIMUM_GOSSIP_CLOCK_DISPARITY` of the slot clock. The harness setup
        // leaves the slot clock at `head_slot + 1`, which makes a message for
        // `head_slot` look like a past slot. Rewind the clock to the head slot.
        self.chain.slot_clock.set_slot(head_slot.as_u64());

        let ptc = head
            .beacon_state
            .get_ptc(head_slot, &self.chain.spec)
            .expect("should get PTC");

        // Find distinct validator indices in the PTC (may contain duplicates due to
        // weighted sampling with a small validator set).
        let mut seen = std::collections::HashSet::new();
        let distinct_indices: Vec<usize> = ptc
            .0
            .iter()
            .copied()
            .filter(|idx| seen.insert(*idx))
            .collect();
        let validator_index = distinct_indices[ptc_offset % distinct_indices.len()];

        let data = PayloadAttestationData {
            beacon_block_root: head_root,
            slot: head_slot,
            payload_present: true,
            blob_data_available: true,
        };

        let epoch = head_slot.epoch(E::slots_per_epoch());
        let domain =
            self.chain
                .spec
                .get_domain(epoch, Domain::PTCAttester, &fork, genesis_validators_root);
        let signing_root = data.signing_root(domain);
        let sk = &self.validator_keypairs()[validator_index].sk;
        let signature = sk.sign(signing_root);

        PayloadAttestationMessage {
            validator_index: validator_index as u64,
            data,
            signature,
        }
    }

    pub async fn test_post_beacon_pool_payload_attestations_valid(mut self) -> Self {
        let message = self.make_valid_payload_attestation_message(0);
        let fork_name = self.chain.spec.fork_name_at_slot::<E>(message.data.slot);

        let bits_before = pooled_payload_attestation_bits(&self.chain, &message.data);
        let expected_bits = ptc_seats(&self.chain, message.data.slot, message.validator_index);

        self.client
            .post_beacon_pool_payload_attestations(std::slice::from_ref(&message), fork_name)
            .await
            .unwrap();

        assert!(
            self.network_rx.network_recv.recv().await.is_some(),
            "valid payload attestation should be sent to network"
        );

        assert_eq!(
            pooled_payload_attestation_bits(&self.chain, &message.data),
            bits_before + expected_bits,
            "payload attestation should be added to op pool"
        );

        self
    }

    pub async fn test_post_beacon_pool_payload_attestations_valid_ssz(mut self) -> Self {
        let message = self.make_valid_payload_attestation_message(1);
        let fork_name = self.chain.spec.fork_name_at_slot::<E>(message.data.slot);

        let bits_before = pooled_payload_attestation_bits(&self.chain, &message.data);
        let expected_bits = ptc_seats(&self.chain, message.data.slot, message.validator_index);

        self.client
            .post_beacon_pool_payload_attestations_ssz(std::slice::from_ref(&message), fork_name)
            .await
            .unwrap();

        assert!(
            self.network_rx.network_recv.recv().await.is_some(),
            "valid payload attestation (SSZ) should be sent to network"
        );

        assert_eq!(
            pooled_payload_attestation_bits(&self.chain, &message.data),
            bits_before + expected_bits,
            "payload attestation should be added to op pool"
        );

        self
    }

    pub async fn test_get_beacon_pool_payload_attestations(mut self) -> Self {
        let pool_count_before = self.chain.op_pool.num_payload_attestations();

        let first = self.make_valid_payload_attestation_message(0);
        let first_slot = first.data.slot;
        let fork_name = self.chain.spec.fork_name_at_slot::<E>(first_slot);

        self.client
            .post_beacon_pool_payload_attestations(std::slice::from_ref(&first), fork_name)
            .await
            .unwrap();

        assert!(
            self.network_rx.network_recv.recv().await.is_some(),
            "valid payload attestation should be sent to network"
        );

        self.harness.extend_slots(1).await;

        let first_only = self
            .client
            .get_beacon_pool_payload_attestations::<E>(Some(first_slot))
            .await
            .unwrap();

        assert_eq!(first_only.version(), Some(ForkName::Gloas));
        assert_eq!(first_only.data().len(), 1);
        assert_eq!(first_only.data()[0].data, first.data);

        let second = self.make_valid_payload_attestation_message(0);
        let second_slot = second.data.slot;
        assert!(second_slot > first_slot);
        let fork_name = self.chain.spec.fork_name_at_slot::<E>(second_slot);

        self.client
            .post_beacon_pool_payload_attestations(std::slice::from_ref(&second), fork_name)
            .await
            .unwrap();

        assert!(
            self.network_rx.network_recv.recv().await.is_some(),
            "valid payload attestation should be sent to network"
        );

        // An omitted slot returns every slot held, not just the current one.
        let all = self
            .client
            .get_beacon_pool_payload_attestations::<E>(None)
            .await
            .unwrap();

        assert_eq!(all.version(), Some(ForkName::Gloas));
        assert_eq!(all.data().len(), pool_count_before + 2);
        assert!(all.data().iter().any(|a| a.data == first.data));
        assert!(all.data().iter().any(|a| a.data == second.data));

        // An explicit slot excludes the others.
        let second_only = self
            .client
            .get_beacon_pool_payload_attestations::<E>(Some(second_slot))
            .await
            .unwrap();

        assert_eq!(second_only.data().len(), 1);
        assert_eq!(second_only.data()[0].data, second.data);

        // A slot with nothing in the pool is an empty list, not an error.
        let empty = self
            .client
            .get_beacon_pool_payload_attestations::<E>(Some(first_slot - 1))
            .await
            .unwrap();

        assert_eq!(empty.version(), Some(ForkName::Gloas));
        assert!(empty.data().is_empty());

        self
    }

    pub async fn test_get_beacon_pool_payload_attestations_ssz(mut self) -> Self {
        let message = self.make_valid_payload_attestation_message(0);
        let slot = message.data.slot;
        let fork_name = self.chain.spec.fork_name_at_slot::<E>(slot);

        self.client
            .post_beacon_pool_payload_attestations(&[message], fork_name)
            .await
            .unwrap();

        assert!(
            self.network_rx.network_recv.recv().await.is_some(),
            "valid payload attestation should be sent to network"
        );

        let json = self
            .client
            .get_beacon_pool_payload_attestations::<E>(Some(slot))
            .await
            .unwrap();

        let bytes = self
            .client
            .get_beacon_pool_payload_attestations_ssz(Some(slot))
            .await
            .unwrap()
            .expect("SSZ response should be present");

        let ssz = Vec::<PayloadAttestation<E>>::from_ssz_bytes(&bytes).unwrap();

        assert!(!ssz.is_empty());
        assert_eq!(&ssz, json.data());

        self
    }

    fn make_valid_signed_proposer_preferences(
        &self,
        slot_offset: usize,
    ) -> SignedProposerPreferences {
        let head = self.chain.head_snapshot();
        let head_slot = head.beacon_block.slot();
        let head_state = &head.beacon_state;
        let genesis_validators_root = self.chain.genesis_validators_root;

        let proposer_lookahead = head_state
            .proposer_lookahead()
            .expect("should get proposer_lookahead");

        // Pick a future slot in the next epoch to ensure it's always valid.
        // The lookahead covers 2 epochs: index = epoch_offset * slots_per_epoch + slot_in_epoch.
        let slots_per_epoch = E::slots_per_epoch() as usize;
        let next_epoch = head_slot.epoch(E::slots_per_epoch()) + 1;
        let next_epoch_start = next_epoch.start_slot(E::slots_per_epoch());
        let proposal_slot = next_epoch_start + Slot::new((slot_offset % slots_per_epoch) as u64);

        let lookahead_index = slots_per_epoch + (slot_offset % slots_per_epoch);
        let validator_index = *proposer_lookahead
            .get(lookahead_index)
            .expect("slot index should be in lookahead") as usize;

        let dependent_root = head_state
            .proposer_shuffling_decision_root_at_epoch(
                proposal_slot.epoch(E::slots_per_epoch()),
                head.beacon_block_root,
                &self.chain.spec,
            )
            .expect("should compute proposer shuffling decision root");

        let preferences = ProposerPreferences {
            dependent_root,
            proposal_slot,
            validator_index: validator_index as u64,
            fee_recipient: Address::repeat_byte(0xaa),
            target_gas_limit: 30_000_000,
        };

        let epoch = proposal_slot.epoch(E::slots_per_epoch());
        let fork = head_state.fork();
        let domain = self.chain.spec.get_domain(
            epoch,
            Domain::ProposerPreferences,
            &fork,
            genesis_validators_root,
        );
        let signing_root = preferences.signing_root(domain);
        let sk = &self.validator_keypairs()[validator_index].sk;
        let signature = sk.sign(signing_root);

        SignedProposerPreferences {
            message: preferences,
            signature,
        }
    }

    // Each sub-test uses a unique slot_offset (1-5) because the gossip cache deduplicates on
    // (slot, dependent_root, validator_index). Reusing an offset from an earlier test would hit
    // "already seen" instead of testing the intended condition.
    pub async fn test_post_validator_proposer_preferences_valid(mut self) -> Self {
        let signed = self.make_valid_signed_proposer_preferences(1);
        let fork_name = self
            .chain
            .spec
            .fork_name_at_slot::<E>(signed.message.proposal_slot);

        self.client
            .post_validator_proposer_preferences(&[signed], fork_name)
            .await
            .unwrap();

        assert!(
            self.network_rx.network_recv.recv().await.is_some(),
            "valid proposer preferences should be sent to network"
        );

        self
    }

    pub async fn test_post_validator_proposer_preferences_valid_ssz(mut self) -> Self {
        let signed = self.make_valid_signed_proposer_preferences(2);
        let fork_name = self
            .chain
            .spec
            .fork_name_at_slot::<E>(signed.message.proposal_slot);

        self.client
            .post_validator_proposer_preferences_ssz(&vec![signed], fork_name)
            .await
            .unwrap();

        assert!(
            self.network_rx.network_recv.recv().await.is_some(),
            "valid proposer preferences (SSZ) should be sent to network"
        );

        self
    }

    pub async fn test_post_validator_proposer_preferences_invalid_sig(self) -> Self {
        let mut signed = self.make_valid_signed_proposer_preferences(3);
        signed.signature = Signature::empty();
        let fork_name = self
            .chain
            .spec
            .fork_name_at_slot::<E>(signed.message.proposal_slot);

        let result = self
            .client
            .post_validator_proposer_preferences(&[signed], fork_name)
            .await;

        assert!(result.is_err(), "invalid signature should be rejected");

        self
    }

    pub async fn test_post_validator_proposer_preferences_invalid_sig_ssz(self) -> Self {
        let mut signed = self.make_valid_signed_proposer_preferences(4);
        signed.signature = Signature::empty();
        let fork_name = self
            .chain
            .spec
            .fork_name_at_slot::<E>(signed.message.proposal_slot);

        let result = self
            .client
            .post_validator_proposer_preferences_ssz(&vec![signed], fork_name)
            .await;

        assert!(
            result.is_err(),
            "invalid signature should be rejected via SSZ route"
        );

        self
    }

    pub async fn test_post_validator_proposer_preferences_duplicate(mut self) -> Self {
        let signed = self.make_valid_signed_proposer_preferences(5);
        let fork_name = self
            .chain
            .spec
            .fork_name_at_slot::<E>(signed.message.proposal_slot);

        // First submission should succeed.
        self.client
            .post_validator_proposer_preferences(std::slice::from_ref(&signed), fork_name)
            .await
            .unwrap();
        self.network_rx.network_recv.recv().await;

        // Second submission of the same preferences should return 200 (already known, not an error).
        self.client
            .post_validator_proposer_preferences(&[signed], fork_name)
            .await
            .unwrap();

        self
    }

    pub async fn test_get_beacon_proposer_preferences(mut self) -> Self {
        let signed = self.make_valid_signed_proposer_preferences(6);
        let fork_name = self
            .chain
            .spec
            .fork_name_at_slot::<E>(signed.message.proposal_slot);

        self.client
            .post_validator_proposer_preferences(std::slice::from_ref(&signed), fork_name)
            .await
            .unwrap();

        assert!(
            self.network_rx.network_recv.recv().await.is_some(),
            "valid proposer preferences should be sent to network"
        );

        let response = self
            .client
            .get_beacon_proposer_preferences(
                Some(signed.message.proposal_slot),
                Some(signed.message.dependent_root),
            )
            .await
            .unwrap();

        assert_eq!(response.data(), &vec![signed]);

        assert_eq!(response.version(), Some(ForkName::Gloas));

        self
    }

    pub async fn test_get_beacon_proposer_preferences_ssz(mut self) -> Self {
        let signed = self.make_valid_signed_proposer_preferences(7);
        let fork_name = self
            .chain
            .spec
            .fork_name_at_slot::<E>(signed.message.proposal_slot);

        self.client
            .post_validator_proposer_preferences(std::slice::from_ref(&signed), fork_name)
            .await
            .unwrap();

        assert!(
            self.network_rx.network_recv.recv().await.is_some(),
            "valid proposer preferences should be sent to network"
        );

        let ssz_bytes = self
            .client
            .get_beacon_proposer_preferences_ssz(
                Some(signed.message.proposal_slot),
                Some(signed.message.dependent_root),
            )
            .await
            .unwrap()
            .expect("SSZ response should be present");

        let decoded = Vec::<SignedProposerPreferences>::from_ssz_bytes(&ssz_bytes)
            .expect("should decode SSZ proposer preferences");
        assert_eq!(decoded, vec![signed]);

        self
    }

    /// Build a `SignedExecutionPayloadBid`
    fn make_signed_execution_payload_bid(&self) -> (SignedExecutionPayloadBid<E>, ForkName) {
        let head = self.chain.canonical_head.cached_head();
        let slot = self.chain.slot().unwrap();
        let fork_name = self.chain.spec.fork_name_at_slot::<E>(slot);

        let signature = bls::Signature::empty();
        let signed = if fork_name.heze_enabled() {
            SignedExecutionPayloadBid::Heze(SignedExecutionPayloadBidHeze {
                message: ExecutionPayloadBidHeze {
                    parent_block_hash: ExecutionBlockHash::zero(),
                    parent_block_root: head.head_block_root(),
                    block_hash: ExecutionBlockHash::zero(),
                    prev_randao: Hash256::zero(),
                    fee_recipient: Address::zero(),
                    gas_limit: 30_000_000,
                    builder_index: 0,
                    slot,
                    value: 100,
                    execution_payment: 0,
                    blob_kzg_commitments: Default::default(),
                    execution_requests_root: Hash256::zero(),
                    inclusion_list_bits: Default::default(),
                },
                signature,
            })
        } else {
            SignedExecutionPayloadBid::Gloas(SignedExecutionPayloadBidGloas {
                message: ExecutionPayloadBidGloas {
                    parent_block_hash: ExecutionBlockHash::zero(),
                    parent_block_root: head.head_block_root(),
                    block_hash: ExecutionBlockHash::zero(),
                    prev_randao: Hash256::zero(),
                    fee_recipient: Address::zero(),
                    gas_limit: 30_000_000,
                    builder_index: 0,
                    slot,
                    value: 100,
                    execution_payment: 0,
                    blob_kzg_commitments: Default::default(),
                    execution_requests_root: Hash256::zero(),
                },
                signature,
            })
        };

        (signed, fork_name)
    }

    /// JSON bid with a valid structure reaches gossip verification and is rejected with 400.
    pub async fn test_post_beacon_execution_payload_bids_json(self) -> Self {
        let (bid, fork_name) = self.make_signed_execution_payload_bid();

        let result = self
            .client
            .post_beacon_execution_payload_bids(&bid, fork_name)
            .await;

        assert!(
            result.is_err(),
            "bid should be rejected by gossip verification"
        );

        self
    }

    /// SSZ bid with a valid structure reaches gossip verification and is rejected with 400.
    pub async fn test_post_beacon_execution_payload_bids_ssz(self) -> Self {
        let (bid, fork_name) = self.make_signed_execution_payload_bid();

        let result = self
            .client
            .post_beacon_execution_payload_bids_ssz(&bid, fork_name)
            .await;

        assert!(
            result.is_err(),
            "bid (SSZ) should be rejected by gossip verification"
        );

        self
    }

    pub async fn test_get_config_fork_schedule(self) -> Self {
        let result = self.client.get_config_fork_schedule().await.unwrap().data;

        let expected: Vec<Fork> = ForkName::list_all()
            .into_iter()
            .filter_map(|fork| self.chain.spec.fork_for_name(fork))
            .collect();

        assert_eq!(result, expected);

        self
    }

    pub async fn test_get_config_spec(self) -> Self {
        let result = if self.chain.spec.is_heze_scheduled() {
            self.client
                .get_config_spec::<ConfigAndPresetHeze>()
                .await
                .map(|res| ConfigAndPreset::Heze(res.data))
        } else if self.chain.spec.is_gloas_scheduled() {
            self.client
                .get_config_spec::<ConfigAndPresetGloas>()
                .await
                .map(|res| ConfigAndPreset::Gloas(res.data))
        } else if self.chain.spec.is_fulu_scheduled() {
            self.client
                .get_config_spec::<ConfigAndPresetFulu>()
                .await
                .map(|res| ConfigAndPreset::Fulu(res.data))
        } else {
            self.client
                .get_config_spec::<ConfigAndPresetElectra>()
                .await
                .map(|res| ConfigAndPreset::Electra(res.data))
        }
        .unwrap();
        let expected = ConfigAndPreset::from_chain_spec::<E>(&self.chain.spec);

        assert_eq!(result, expected);

        self
    }

    pub async fn test_get_config_deposit_contract(self) -> Self {
        let result = self
            .client
            .get_config_deposit_contract()
            .await
            .unwrap()
            .data;

        let expected = DepositContractData {
            address: self.chain.spec.deposit_contract_address,
            chain_id: self.chain.spec.deposit_chain_id,
        };

        assert_eq!(result, expected);

        self
    }

    pub async fn test_get_node_version(self) -> Self {
        let result = self.client.get_node_version().await.unwrap().data;

        let expected = VersionData {
            version: lighthouse_version::version_with_platform(),
        };

        assert_eq!(result, expected);

        self
    }

    pub async fn test_get_node_version_v2(self) -> Self {
        let result = self.client.get_node_version_v2().await.unwrap().data;

        let beacon_node = eth2::types::version_with_commit();
        let execution_client = self
            .chain
            .execution_layer
            .as_ref()
            .unwrap()
            .get_engine_version(None)
            .await
            .unwrap()
            .into_iter()
            .next()
            .unwrap();

        let expected = VersionDataV2 {
            beacon_node: JsonClientVersion {
                code: beacon_node.code,
                name: beacon_node.name,
                version: beacon_node.version,
                commit: beacon_node.commit,
            },
            execution_client: Some(JsonClientVersion {
                code: execution_client.code.to_string(),
                name: execution_client.name,
                version: execution_client.version,
                commit: format!("0x{}", execution_client.commit),
            }),
        };

        assert_eq!(result, expected);

        self
    }

    pub async fn test_get_node_syncing(self) -> Self {
        let result = self.client.get_node_syncing().await.unwrap().data;
        let head_slot = self.chain.canonical_head.cached_head().head_slot();
        let sync_distance = self.chain.slot().unwrap() - head_slot;

        let expected = SyncingData {
            is_syncing: false,
            is_optimistic: false,
            // these tests run without the Bellatrix fork enabled
            el_offline: false,
            head_slot,
            sync_distance,
        };

        assert_eq!(result, expected);

        self
    }

    pub async fn test_get_node_syncing_stalled(self) -> Self {
        // Set sync status to stalled.
        *self
            .ctx
            .network_globals
            .as_ref()
            .unwrap()
            .sync_state
            .write() = SyncState::Stalled;

        let is_syncing = self
            .client
            .get_node_syncing()
            .await
            .unwrap()
            .data
            .is_syncing;
        assert!(is_syncing);

        // Reset sync state.
        *self
            .ctx
            .network_globals
            .as_ref()
            .unwrap()
            .sync_state
            .write() = SyncState::Synced;

        self
    }

    pub async fn test_get_node_identity(self) -> Self {
        let result = self.client.get_node_identity().await.unwrap().data;

        let expected = IdentityData {
            peer_id: self.local_enr.peer_id().to_string(),
            enr: self.local_enr.clone(),
            p2p_addresses: self.local_enr.multiaddr_p2p_tcp(),
            discovery_addresses: self.local_enr.multiaddr_p2p_udp(),
            metadata: MetaData::V2(MetaDataV2 {
                seq_number: 0,
                attnets: "0x0000000000000000".to_string(),
                syncnets: "0x00".to_string(),
            }),
        };

        assert_eq!(result, expected);

        self
    }

    pub async fn test_get_node_health(self) -> Self {
        let status = self.client.get_node_health().await;
        match status {
            Ok(status) => {
                assert_eq!(status, 200);
            }
            Err(_) => {
                panic!("should return valid status");
            }
        }
        self
    }

    pub async fn test_get_node_peers_by_id(self) -> Self {
        let result = self
            .client
            .get_node_peers_by_id(self.external_peer_id)
            .await
            .unwrap()
            .data;

        let expected = PeerData {
            peer_id: self.external_peer_id.to_string(),
            enr: None,
            last_seen_p2p_address: EXTERNAL_ADDR.to_string(),
            state: PeerState::Connected,
            direction: PeerDirection::Inbound,
        };

        assert_eq!(result, expected);

        self
    }

    pub async fn test_get_node_peers(self) -> Self {
        let peer_states: Vec<Option<&[PeerState]>> = vec![
            Some(&[PeerState::Connected]),
            Some(&[PeerState::Connecting]),
            Some(&[PeerState::Disconnected]),
            Some(&[PeerState::Disconnecting]),
            None,
            Some(&[PeerState::Connected, PeerState::Connecting]),
        ];
        let peer_dirs: Vec<Option<&[PeerDirection]>> = vec![
            Some(&[PeerDirection::Outbound]),
            Some(&[PeerDirection::Inbound]),
            Some(&[PeerDirection::Inbound, PeerDirection::Outbound]),
            None,
        ];

        for states in peer_states {
            for dirs in peer_dirs.clone() {
                let result = self.client.get_node_peers(states, dirs).await.unwrap();
                let expected_peer = PeerData {
                    peer_id: self.external_peer_id.to_string(),
                    enr: None,
                    last_seen_p2p_address: EXTERNAL_ADDR.to_string(),
                    state: PeerState::Connected,
                    direction: PeerDirection::Inbound,
                };

                let state_match =
                    states.is_none_or(|states| states.contains(&PeerState::Connected));
                let dir_match = dirs.is_none_or(|dirs| dirs.contains(&PeerDirection::Inbound));

                let mut expected_peers = Vec::new();
                if state_match && dir_match {
                    expected_peers.push(expected_peer);
                }

                assert_eq!(
                    result,
                    PeersData {
                        meta: PeersMetaData {
                            count: expected_peers.len() as u64
                        },
                        data: expected_peers,
                    }
                );
            }
        }
        self
    }

    pub async fn test_get_node_peer_count(self) -> Self {
        let result = self.client.get_node_peer_count().await.unwrap().data;
        assert_eq!(
            result,
            PeerCount {
                connected: 1,
                connecting: 0,
                disconnected: 0,
                disconnecting: 0,
            }
        );
        self
    }

    pub async fn test_get_debug_beacon_states(self) -> Self {
        for state_id in self.interesting_state_ids() {
            let result_json = self
                .client
                .get_debug_beacon_states(state_id.0)
                .await
                .unwrap();

            let mut expected = state_id
                .state(&self.chain)
                .ok()
                .map(|(state, _execution_optimistic, _finalized)| state);
            expected.as_mut().map(|state| state.drop_all_caches());

            if let (Some(json), Some(expected)) = (&result_json, &expected) {
                assert_eq!(json.data(), expected, "{:?}", state_id);
                assert_eq!(
                    json.version(),
                    Some(expected.fork_name(&self.chain.spec).unwrap())
                );
            } else {
                assert_eq!(result_json, None);
                assert_eq!(expected, None);
            }

            // Check SSZ API.
            let result_ssz = self
                .client
                .get_debug_beacon_states_ssz(state_id.0, &self.chain.spec)
                .await
                .unwrap();
            assert_eq!(result_ssz, expected, "{:?}", state_id);

            // Check that version headers are provided.
            let url = self
                .client
                .get_debug_beacon_states_path(state_id.0)
                .unwrap();

            let builders: Vec<fn(RequestBuilder) -> RequestBuilder> =
                vec![|b| b, |b| b.accept(Accept::Ssz)];

            for req_builder in builders {
                let raw_res = self
                    .client
                    .get_response(url.clone(), req_builder)
                    .await
                    .optional()
                    .unwrap();
                if let (Some(raw_res), Some(expected)) = (&raw_res, &expected) {
                    assert_eq!(
                        raw_res.fork_name_from_header().unwrap(),
                        Some(expected.fork_name(&self.chain.spec).unwrap())
                    );
                } else {
                    assert!(raw_res.is_none());
                    assert_eq!(expected, None);
                }
            }
        }

        self
    }

    pub async fn test_get_debug_beacon_heads(self) -> Self {
        let result = self
            .client
            .get_debug_beacon_heads()
            .await
            .unwrap()
            .data
            .into_iter()
            .map(|head| (head.root, head.slot))
            .collect::<Vec<_>>();

        let expected = self.chain.heads();

        assert_eq!(result, expected);

        self
    }

    pub async fn test_get_debug_fork_choice_v1(self) -> Self {
        let result = self.client.get_debug_fork_choice_v1().await.unwrap();

        let beacon_fork_choice = self.chain.canonical_head.fork_choice_read_lock();

        let expected_proto_array = beacon_fork_choice.proto_array().core_proto_array();

        assert_eq!(
            result.justified_checkpoint,
            beacon_fork_choice.justified_checkpoint()
        );
        assert_eq!(
            result.finalized_checkpoint,
            beacon_fork_choice.finalized_checkpoint()
        );

        let expected_fork_choice_nodes: Vec<ForkChoiceNode> = expected_proto_array
            .nodes
            .iter()
            .map(|node| {
                let execution_status = node
                    .execution_status()
                    .is_execution_enabled()
                    .then(|| node.execution_status().to_string());
                ForkChoiceNode {
                    slot: node.slot(),
                    block_root: node.root(),
                    parent_root: node
                        .parent()
                        .and_then(|index| expected_proto_array.nodes.get(index))
                        .map(|parent| parent.root()),
                    justified_epoch: node.justified_checkpoint().epoch,
                    finalized_epoch: node.finalized_checkpoint().epoch,
                    weight: node.weight(),
                    validity: execution_status,
                    execution_block_hash: match node.block_hash() {
                        PayloadBlockHash::Hash(block_hash) => Some(block_hash.into_root()),
                        PayloadBlockHash::PreMerge => None,
                    },
                    extra_data: ForkChoiceExtraData {
                        target_root: node.target_root(),
                        justified_root: node.justified_checkpoint().root,
                        finalized_root: node.finalized_checkpoint().root,
                        unrealized_justified_root: node
                            .unrealized_justified_checkpoint()
                            .map(|checkpoint| checkpoint.root),
                        unrealized_finalized_root: node
                            .unrealized_finalized_checkpoint()
                            .map(|checkpoint| checkpoint.root),
                        unrealized_justified_epoch: node
                            .unrealized_justified_checkpoint()
                            .map(|checkpoint| checkpoint.epoch),
                        unrealized_finalized_epoch: node
                            .unrealized_finalized_checkpoint()
                            .map(|checkpoint| checkpoint.epoch),
                        execution_status: node.execution_status().to_string(),
                        best_child: node
                            .best_child()
                            .ok()
                            .flatten()
                            .and_then(|index| expected_proto_array.nodes.get(index))
                            .map(|child| child.root()),
                        best_descendant: node
                            .best_descendant()
                            .ok()
                            .flatten()
                            .and_then(|index| expected_proto_array.nodes.get(index))
                            .map(|descendant| descendant.root()),
                    },
                }
            })
            .collect();

        assert_eq!(result.fork_choice_nodes, expected_fork_choice_nodes);

        // need to drop beacon_fork_choice here, else borrow checker will complain
        // that self cannot be moved out since beacon_fork_choice borrowed self.chain
        // and might still live after self is moved out
        drop(beacon_fork_choice);
        self
    }

    pub async fn test_get_debug_fork_choice_v2(self) -> Self {
        let result = self.client.get_debug_fork_choice().await.unwrap().data;

        // Read before taking the fork choice lock, so the two locks are never held together.
        let cached_head = self.chain.canonical_head.cached_head();
        let beacon_fork_choice = self.chain.canonical_head.fork_choice_read_lock();
        let proto_array_fork_choice = beacon_fork_choice.proto_array();
        let proto_array = proto_array_fork_choice.core_proto_array();

        assert_eq!(
            result.justified_checkpoint,
            beacon_fork_choice.justified_checkpoint()
        );
        assert_eq!(
            result.finalized_checkpoint,
            beacon_fork_choice.finalized_checkpoint()
        );

        let head_root = cached_head.head_block_root();
        let expected_extra_data = ForkChoiceExtraDataV2 {
            head_root,
            // Fork choice tracks a pre-Gloas head as `Empty`, but the response shows it as its
            // single `Full` node.
            head_payload_status: match proto_array.get_block(head_root) {
                Some(ProtoNode::V17(_)) => PayloadStatus::Full,
                _ => cached_head.head_payload_status(),
            },
            proposer_boost_root: beacon_fork_choice.proposer_boost_root(),
            unrealized_justified_checkpoint: beacon_fork_choice.unrealized_justified_checkpoint(),
            unrealized_finalized_checkpoint: beacon_fork_choice.unrealized_finalized_checkpoint(),
        };
        assert_eq!(result.extra_data, expected_extra_data);

        // Each proto-array node expands into its block's `(block_root, payload_status)` nodes, in
        // the order the handler pushes them.
        let mut expected_fork_choice_nodes = vec![];
        for proto_node in &proto_array.nodes {
            let block_root = proto_node.root();
            let parent = proto_node
                .parent()
                .and_then(|index| proto_array.nodes.get(index));
            // A pruned parent gives a zero root.
            let parent_root = parent.map_or_else(Hash256::zero, |parent| parent.root());
            let extra_data = ForkChoiceNodeExtraDataV2 {
                target_root: proto_node.target_root(),
                state_root: proto_node.state_root(),
                unrealized_justified_checkpoint: proto_node.unrealized_justified_checkpoint(),
                unrealized_finalized_checkpoint: proto_node.unrealized_finalized_checkpoint(),
                execution_status: proto_node.execution_status().to_string(),
            };

            match proto_node {
                // A pre-Gloas block is a single `Full` node.
                ProtoNode::V17(_) => expected_fork_choice_nodes.push(ForkChoiceNodeV2 {
                    slot: proto_node.slot(),
                    block_root,
                    payload_status: PayloadStatus::Full,
                    parent_root,
                    parent_payload_status: parent.map(|_| PayloadStatus::Full),
                    justified_checkpoint: *proto_node.justified_checkpoint(),
                    finalized_checkpoint: *proto_node.finalized_checkpoint(),
                    weight: proto_node.weight(),
                    validity: proto_array_fork_choice
                        .get_block_execution_status_assuming_full(&block_root)
                        .unwrap(),
                    execution_block_hash: match proto_node.block_hash() {
                        PayloadBlockHash::Hash(block_hash) => block_hash,
                        PayloadBlockHash::PreMerge => ExecutionBlockHash::zero(),
                    },
                    payload_attester_count: 0,
                    payload_availability_yes_count: 0,
                    payload_data_availability_yes_count: 0,
                    extra_data,
                }),
                // A Gloas block is a `Pending` node, with `Empty` below it and `Full` once the
                // payload arrives.
                ProtoNode::V29(gloas_node) => {
                    let pending = ForkChoiceNodeV2 {
                        slot: proto_node.slot(),
                        block_root,
                        payload_status: PayloadStatus::Pending,
                        parent_root,
                        parent_payload_status: parent.map(|_| {
                            match gloas_node.parent_payload_status {
                                ParentPayloadStatus::Empty => PayloadStatus::Empty,
                                ParentPayloadStatus::Full | ParentPayloadStatus::PreGloas => {
                                    PayloadStatus::Full
                                }
                            }
                        }),
                        justified_checkpoint: *proto_node.justified_checkpoint(),
                        finalized_checkpoint: *proto_node.finalized_checkpoint(),
                        weight: gloas_node.weight,
                        validity: proto_array.inherited_execution_status(block_root).unwrap(),
                        execution_block_hash: gloas_node.execution_payload_parent_hash,
                        payload_attester_count: gloas_node.ptc_participation.num_set_bits() as u64,
                        payload_availability_yes_count: gloas_node
                            .payload_timeliness_votes
                            .num_set_bits()
                            as u64,
                        payload_data_availability_yes_count: gloas_node
                            .payload_data_availability_votes
                            .num_set_bits()
                            as u64,
                        extra_data,
                    };
                    let empty = ForkChoiceNodeV2 {
                        payload_status: PayloadStatus::Empty,
                        parent_root: block_root,
                        parent_payload_status: Some(PayloadStatus::Pending),
                        weight: gloas_node.empty_payload_weight,
                        ..pending.clone()
                    };
                    expected_fork_choice_nodes.push(pending);
                    expected_fork_choice_nodes.push(empty.clone());
                    if gloas_node.payload_received {
                        expected_fork_choice_nodes.push(ForkChoiceNodeV2 {
                            payload_status: PayloadStatus::Full,
                            weight: gloas_node.full_payload_weight,
                            validity: proto_array_fork_choice
                                .get_block_execution_status_assuming_full(&block_root)
                                .unwrap(),
                            execution_block_hash: gloas_node.execution_payload_block_hash,
                            ..empty
                        });
                    }
                }
            }
        }
        assert_eq!(result.fork_choice_nodes, expected_fork_choice_nodes);

        let has_node = |block_root: Hash256, payload_status: PayloadStatus| {
            result
                .fork_choice_nodes
                .iter()
                .any(|node| node.block_root == block_root && node.payload_status == payload_status)
        };

        // The head and every parent link name a node in the response.
        assert!(has_node(
            result.extra_data.head_root,
            result.extra_data.head_payload_status
        ));
        for node in &result.fork_choice_nodes {
            if let Some(parent_payload_status) = node.parent_payload_status {
                assert!(
                    has_node(node.parent_root, parent_payload_status),
                    "dangling parent link on {:?} {:?}",
                    node.block_root,
                    node.payload_status
                );
            }
        }

        // need to drop beacon_fork_choice here, else borrow checker will complain
        // that self cannot be moved out since beacon_fork_choice borrowed self.chain
        // and might still live after self is moved out
        drop(beacon_fork_choice);
        self
    }

    fn validator_count(&self) -> usize {
        self.chain.head_snapshot().beacon_state.validators().len()
    }

    fn interesting_validator_indices(&self) -> Vec<Vec<u64>> {
        let validator_count = self.validator_count() as u64;

        let mut interesting = vec![
            vec![],
            vec![0],
            vec![0, 1],
            vec![0, 1, 3],
            vec![validator_count],
            vec![validator_count, 1],
            vec![validator_count, 1, 3],
            vec![u64::MAX],
            vec![u64::MAX, 1],
            vec![u64::MAX, 1, 3],
        ];

        interesting.push((0..validator_count).collect());

        interesting
    }

    fn interesting_validator_statuses(&self) -> Vec<Vec<ValidatorStatus>> {
        let interesting = vec![
            vec![],
            vec![ValidatorStatus::Active],
            vec![
                ValidatorStatus::PendingInitialized,
                ValidatorStatus::PendingQueued,
                ValidatorStatus::ActiveOngoing,
                ValidatorStatus::ActiveExiting,
                ValidatorStatus::ActiveSlashed,
                ValidatorStatus::ExitedUnslashed,
                ValidatorStatus::ExitedSlashed,
                ValidatorStatus::WithdrawalPossible,
                ValidatorStatus::WithdrawalDone,
                ValidatorStatus::Active,
                ValidatorStatus::Pending,
                ValidatorStatus::Exited,
                ValidatorStatus::Withdrawal,
            ],
        ];
        interesting
    }

    pub async fn test_get_validator_duties_attester(self) -> Self {
        let current_epoch = self.chain.epoch().unwrap().as_u64();

        let half = current_epoch / 2;
        let first = current_epoch - half;
        let last = current_epoch + half;

        for epoch in first..=last {
            for indices in self.interesting_validator_indices() {
                let epoch = Epoch::from(epoch);

                // The endpoint does not allow getting duties past the next epoch.
                if epoch > current_epoch + 1 {
                    assert_eq!(
                        self.client
                            .post_validator_duties_attester(epoch, indices.as_slice())
                            .await
                            .unwrap_err()
                            .status()
                            .map(Into::into),
                        Some(400)
                    );
                    continue;
                }

                let results = self
                    .client
                    .post_validator_duties_attester(epoch, indices.as_slice())
                    .await
                    .unwrap();

                let dependent_root = self
                    .chain
                    .block_root_at_slot(
                        (epoch - 1).start_slot(E::slots_per_epoch()) - 1,
                        WhenSlotSkipped::Prev,
                    )
                    .unwrap()
                    .unwrap_or(self.chain.head_beacon_block_root());

                assert_eq!(results.dependent_root, dependent_root);

                let result_duties = results.data;

                let mut state = self
                    .chain
                    .state_at_slot(
                        epoch.start_slot(E::slots_per_epoch()),
                        StateSkipConfig::WithStateRoots,
                    )
                    .unwrap();
                state
                    .build_committee_cache(RelativeEpoch::Current, &self.chain.spec)
                    .unwrap();

                let expected_len = indices
                    .iter()
                    .filter(|i| **i < state.validators().len() as u64)
                    .count();

                assert_eq!(result_duties.len(), expected_len);

                for (indices_set, &i) in indices.iter().enumerate() {
                    if let Some(duty) = state
                        .get_attestation_duties(i as usize, RelativeEpoch::Current)
                        .unwrap()
                    {
                        let expected = AttesterData {
                            pubkey: state.validators().get(i as usize).unwrap().pubkey,
                            validator_index: i,
                            committees_at_slot: duty.committees_at_slot,
                            committee_index: duty.index,
                            committee_length: duty.committee_len as u64,
                            validator_committee_index: duty.committee_position as u64,
                            slot: duty.slot,
                        };

                        let result = result_duties
                            .iter()
                            .find(|duty| duty.validator_index == i)
                            .unwrap();

                        assert_eq!(
                            *result, expected,
                            "epoch: {}, indices_set: {}",
                            epoch, indices_set
                        );
                    } else {
                        assert!(
                            !result_duties.iter().any(|duty| duty.validator_index == i),
                            "validator index should not exist in response"
                        );
                    }
                }
            }
        }

        self
    }

    pub async fn test_get_validator_duties_proposer(self) -> Self {
        let current_epoch = self.chain.epoch().unwrap();

        for epoch in 0..=self.chain.epoch().unwrap().as_u64() + 1 {
            let epoch = Epoch::from(epoch);

            let dependent_root = self
                .chain
                .block_root_at_slot(
                    epoch.start_slot(E::slots_per_epoch()) - 1,
                    WhenSlotSkipped::Prev,
                )
                .unwrap()
                .unwrap_or(self.chain.head_beacon_block_root());

            // Block import primes the proposer cache for each epoch it runs through (to gate
            // proposer boost), so epochs `<= current_epoch` are already cached. The only epoch
            // for which we can observe the endpoint's own caching behaviour is
            // `current_epoch + 1`, which no block import has touched yet.
            if epoch == current_epoch + 1 {
                assert!(
                    self.chain
                        .beacon_proposer_cache
                        .lock()
                        .get_epoch::<E>(dependent_root, epoch)
                        .is_none(),
                    "the proposer cache should miss initially for the next epoch"
                );
            }

            let result = self
                .client
                .get_validator_duties_proposer(epoch)
                .await
                .unwrap();

            // A current-epoch request should leave the cache primed (block import already did so,
            // but this is still a useful end-to-end check). A request for `current_epoch + 1`
            // should not prime the cache.
            if epoch == current_epoch {
                assert!(
                    self.chain
                        .beacon_proposer_cache
                        .lock()
                        .get_epoch::<E>(dependent_root, epoch)
                        .is_some(),
                    "the proposer cache should be primed for the current epoch"
                );
            } else if epoch == current_epoch + 1 {
                assert!(
                    self.chain
                        .beacon_proposer_cache
                        .lock()
                        .get_epoch::<E>(dependent_root, epoch)
                        .is_none(),
                    "a request for the next epoch should not prime the proposer cache"
                );
            }

            let mut state = self
                .chain
                .state_at_slot(
                    epoch.start_slot(E::slots_per_epoch()),
                    StateSkipConfig::WithStateRoots,
                )
                .unwrap();

            state
                .build_committee_cache(RelativeEpoch::Current, &self.chain.spec)
                .unwrap();

            let expected_duties = epoch
                .slot_iter(E::slots_per_epoch())
                .map(|slot| {
                    let index = state
                        .get_beacon_proposer_index(slot, &self.chain.spec)
                        .unwrap();
                    let pubkey = state.validators().get(index).unwrap().pubkey;

                    ProposerData {
                        pubkey,
                        validator_index: index as u64,
                        slot,
                    }
                })
                .collect::<Vec<_>>();

            let expected = DutiesResponse {
                data: expected_duties,
                execution_optimistic: Some(false),
                dependent_root,
            };

            assert_eq!(result, expected);

            // If it's the current epoch, check the function with a primed proposer cache.
            if epoch == current_epoch {
                // This is technically a double-check, but it's defensive.
                assert!(
                    self.chain
                        .beacon_proposer_cache
                        .lock()
                        .get_epoch::<E>(dependent_root, epoch)
                        .is_some(),
                    "the request should prime the proposer cache"
                );

                let result = self
                    .client
                    .get_validator_duties_proposer(epoch)
                    .await
                    .unwrap();

                assert_eq!(result, expected);
            }
        }

        // Requests to the epochs after the next epoch should fail.
        self.client
            .get_validator_duties_proposer(current_epoch + 2)
            .await
            .unwrap_err();

        self
    }

    pub async fn test_get_validator_duties_proposer_v2(self) -> Self {
        let current_epoch = self.chain.epoch().unwrap();

        for epoch in 0..=current_epoch.as_u64() + 1 {
            let epoch = Epoch::from(epoch);

            // Compute the true dependent root using the spec's decision slot.
            let decision_slot = self.chain.spec.proposer_shuffling_decision_slot::<E>(epoch);
            let dependent_root = self
                .chain
                .block_root_at_slot(decision_slot, WhenSlotSkipped::Prev)
                .unwrap()
                .unwrap_or(self.chain.head_beacon_block_root());

            let result = self
                .client
                .get_validator_duties_proposer_v2(epoch)
                .await
                .unwrap();

            let mut state = self
                .chain
                .state_at_slot(
                    epoch.start_slot(E::slots_per_epoch()),
                    StateSkipConfig::WithStateRoots,
                )
                .unwrap();

            state
                .build_committee_cache(RelativeEpoch::Current, &self.chain.spec)
                .unwrap();

            let expected_duties = epoch
                .slot_iter(E::slots_per_epoch())
                .map(|slot| {
                    let index = state
                        .get_beacon_proposer_index(slot, &self.chain.spec)
                        .unwrap();
                    let pubkey = state.validators().get(index).unwrap().pubkey;

                    ProposerData {
                        pubkey,
                        validator_index: index as u64,
                        slot,
                    }
                })
                .collect::<Vec<_>>();

            let expected = DutiesResponse {
                data: expected_duties,
                execution_optimistic: Some(false),
                dependent_root,
            };

            assert_eq!(result, expected);

            // v1 and v2 should return the same data.
            let v1_result = self
                .client
                .get_validator_duties_proposer(epoch)
                .await
                .unwrap();
            assert_eq!(result.data, v1_result.data);
        }

        // Requests to the epochs after the next epoch should fail.
        self.client
            .get_validator_duties_proposer_v2(current_epoch + 2)
            .await
            .unwrap_err();

        self
    }

    pub async fn test_get_validator_duties_early(self) -> Self {
        let current_epoch = self.chain.epoch().unwrap();
        let next_epoch = current_epoch + 1;
        let current_epoch_start = self
            .chain
            .slot_clock
            .start_of(current_epoch.start_slot(E::slots_per_epoch()))
            .unwrap();

        self.chain.slot_clock.set_current_time(
            current_epoch_start
                - self.chain.spec.maximum_gossip_clock_disparity()
                - Duration::from_millis(1),
        );

        let dependent_root = self
            .chain
            .block_root_at_slot(
                self.chain
                    .spec
                    .proposer_shuffling_decision_slot::<E>(current_epoch),
                WhenSlotSkipped::Prev,
            )
            .unwrap()
            .unwrap_or(self.chain.head_beacon_block_root());

        self.client
            .get_validator_duties_proposer(current_epoch)
            .await
            .expect("should get proposer duties for the next epoch outside of tolerance");

        assert!(
            self.chain
                .beacon_proposer_cache
                .lock()
                .get_epoch::<E>(dependent_root, current_epoch)
                .is_none(),
            "should not prime the proposer cache outside of tolerance"
        );

        assert_eq!(
            self.client
                .post_validator_duties_attester(next_epoch, &[0])
                .await
                .unwrap_err()
                .status()
                .map(Into::into),
            Some(400),
            "should not get attester duties outside of tolerance"
        );

        assert_eq!(
            self.client
                .post_validator_duties_ptc(next_epoch, &[0])
                .await
                .unwrap_err()
                .status()
                .map(Into::into),
            Some(400),
            "should not get ptc duties outside of tolerance"
        );

        self.chain.slot_clock.set_current_time(
            current_epoch_start - self.chain.spec.maximum_gossip_clock_disparity(),
        );

        self.client
            .get_validator_duties_proposer(current_epoch)
            .await
            .expect("should get proposer duties within tolerance");

        assert!(
            self.chain
                .beacon_proposer_cache
                .lock()
                .get_epoch::<E>(dependent_root, current_epoch)
                .is_some(),
            "should prime the proposer cache inside the tolerance"
        );

        self.client
            .post_validator_duties_attester(next_epoch, &[0])
            .await
            .expect("should get attester duties within tolerance");

        self.client
            .post_validator_duties_ptc(next_epoch, &[0])
            .await
            .expect("should get ptc duties within tolerance");

        self
    }

    pub async fn test_get_validator_duties_ptc(self) -> Self {
        let current_epoch = self.chain.epoch().unwrap().as_u64();

        let half = current_epoch / 2;
        let first = current_epoch - half;
        let last = current_epoch + half;

        for epoch in first..=last {
            for indices in self.interesting_validator_indices() {
                let epoch = Epoch::from(epoch);

                // The endpoint does not allow getting duties past the next epoch.
                if epoch > current_epoch + 1 {
                    assert_eq!(
                        self.client
                            .post_validator_duties_ptc(epoch, indices.as_slice())
                            .await
                            .unwrap_err()
                            .status()
                            .map(Into::into),
                        Some(400)
                    );
                    continue;
                }

                let results = self
                    .client
                    .post_validator_duties_ptc(epoch, indices.as_slice())
                    .await
                    .unwrap();

                let dependent_root = self
                    .chain
                    .block_root_at_slot(
                        (epoch - 1).start_slot(E::slots_per_epoch()) - 1,
                        WhenSlotSkipped::Prev,
                    )
                    .unwrap()
                    .unwrap_or(self.chain.head_beacon_block_root());

                assert_eq!(results.dependent_root, dependent_root);

                let result_duties = results.data;

                let state = self
                    .chain
                    .state_at_slot(
                        epoch.start_slot(E::slots_per_epoch()),
                        StateSkipConfig::WithStateRoots,
                    )
                    .unwrap();

                let expected_duties: Vec<PtcDuty> = indices
                    .iter()
                    .filter_map(|&validator_index| {
                        let validator = state.validators().get(validator_index as usize)?;
                        let slot = state
                            .get_ptc_assignment(validator_index as usize, epoch, &self.chain.spec)
                            .unwrap()?;
                        Some(PtcDuty {
                            pubkey: validator.pubkey,
                            validator_index,
                            slot,
                        })
                    })
                    .collect();

                assert_eq!(
                    result_duties, expected_duties,
                    "ptc duties should exactly match state assignments"
                );
            }
        }

        self
    }

    pub async fn test_block_production(self) -> Self {
        // Pre-Gloas endpoint test; post-Gloas block production is v4-only.
        if self.chain.spec.is_gloas_scheduled() {
            return self;
        }
        let fork = self.chain.canonical_head.cached_head().head_fork();
        let genesis_validators_root = self.chain.genesis_validators_root;

        for _ in 0..E::slots_per_epoch() * 3 {
            let slot = self.chain.slot().unwrap();
            let epoch = self.chain.epoch().unwrap();

            let proposer_pubkey_bytes = self
                .client
                .get_validator_duties_proposer(epoch)
                .await
                .unwrap()
                .data
                .into_iter()
                .find(|duty| duty.slot == slot)
                .map(|duty| duty.pubkey)
                .unwrap();
            let proposer_pubkey = (&proposer_pubkey_bytes).try_into().unwrap();

            let sk = self
                .validator_keypairs()
                .iter()
                .find(|kp| kp.pk == proposer_pubkey)
                .map(|kp| kp.sk.clone())
                .unwrap();

            let randao_reveal = {
                let domain = self.chain.spec.get_domain(
                    epoch,
                    Domain::Randao,
                    &fork,
                    genesis_validators_root,
                );
                let message = epoch.signing_root(domain);
                sk.sign(message).into()
            };

            let block = self
                .client
                .get_validator_blocks::<E>(slot, &randao_reveal, None)
                .await
                .unwrap()
                .into_data()
                .deconstruct()
                .0;

            let signed_block = block.sign(&sk, &fork, genesis_validators_root, &self.chain.spec);
            let signed_block_contents =
                PublishBlockRequest::try_from(Arc::new(signed_block.clone())).unwrap();

            self.client
                .post_beacon_blocks_v2(&signed_block_contents, None)
                .await
                .unwrap();

            assert_eq!(self.chain.head_beacon_block().as_ref(), &signed_block);

            self.chain.slot_clock.set_slot(slot.as_u64() + 1);
        }

        self
    }

    pub async fn test_block_production_ssz(self) -> Self {
        // Pre-Gloas endpoint test; post-Gloas block production is v4-only.
        if self.chain.spec.is_gloas_scheduled() {
            return self;
        }
        let fork = self.chain.canonical_head.cached_head().head_fork();
        let genesis_validators_root = self.chain.genesis_validators_root;

        for _ in 0..E::slots_per_epoch() * 3 {
            let slot = self.chain.slot().unwrap();
            let epoch = self.chain.epoch().unwrap();

            let proposer_pubkey_bytes = self
                .client
                .get_validator_duties_proposer(epoch)
                .await
                .unwrap()
                .data
                .into_iter()
                .find(|duty| duty.slot == slot)
                .map(|duty| duty.pubkey)
                .unwrap();
            let proposer_pubkey = (&proposer_pubkey_bytes).try_into().unwrap();

            let sk = self
                .validator_keypairs()
                .iter()
                .find(|kp| kp.pk == proposer_pubkey)
                .map(|kp| kp.sk.clone())
                .unwrap();

            let randao_reveal = {
                let domain = self.chain.spec.get_domain(
                    epoch,
                    Domain::Randao,
                    &fork,
                    genesis_validators_root,
                );
                let message = epoch.signing_root(domain);
                sk.sign(message).into()
            };

            let block_bytes = self
                .client
                .get_validator_blocks_ssz::<E>(slot, &randao_reveal, None)
                .await
                .unwrap()
                .expect("block bytes");

            let block_contents =
                FullBlockContents::<E>::from_ssz_bytes(&block_bytes, &self.chain.spec)
                    .expect("block contents bytes can be decoded");

            let signed_block_contents =
                block_contents.sign(&sk, &fork, genesis_validators_root, &self.chain.spec);

            self.client
                .post_beacon_blocks_v2_ssz(&signed_block_contents, None, None)
                .await
                .unwrap();

            assert_eq!(
                self.chain.head_beacon_block(),
                *signed_block_contents.signed_block()
            );

            self.chain.slot_clock.set_slot(slot.as_u64() + 1);
        }

        self
    }

    /// Check that the metadata from the headers & JSON response body are consistent, and that the
    /// consensus block value is non-zero.
    fn check_block_v3_metadata(
        metadata: &ProduceBlockV3Metadata,
        response: &JsonProduceBlockV3Response<E>,
    ) {
        // Compare fork name to ForkVersionedResponse rather than metadata consensus_version, which
        // is deserialized to a dummy value.
        assert_eq!(metadata.consensus_version, response.version);
        assert_eq!(ForkName::Base, response.metadata.consensus_version);
        assert_eq!(
            metadata.execution_payload_blinded,
            response.metadata.execution_payload_blinded
        );
        assert_eq!(
            metadata.execution_payload_value,
            response.metadata.execution_payload_value
        );
        assert_eq!(
            metadata.consensus_block_value,
            response.metadata.consensus_block_value
        );
        assert!(!metadata.consensus_block_value.is_zero());
    }

    pub async fn test_block_production_v3_ssz(self) -> Self {
        // Pre-Gloas endpoint test; post-Gloas block production is v4-only.
        if self.chain.spec.is_gloas_scheduled() {
            return self;
        }
        let fork = self.chain.canonical_head.cached_head().head_fork();
        let genesis_validators_root = self.chain.genesis_validators_root;

        for _ in 0..E::slots_per_epoch() * 3 {
            let slot = self.chain.slot().unwrap();
            let epoch = self.chain.epoch().unwrap();

            let proposer_pubkey_bytes = self
                .client
                .get_validator_duties_proposer(epoch)
                .await
                .unwrap()
                .data
                .into_iter()
                .find(|duty| duty.slot == slot)
                .map(|duty| duty.pubkey)
                .unwrap();
            let proposer_pubkey = (&proposer_pubkey_bytes).try_into().unwrap();

            let sk = self
                .validator_keypairs()
                .iter()
                .find(|kp| kp.pk == proposer_pubkey)
                .map(|kp| kp.sk.clone())
                .unwrap();

            let randao_reveal = {
                let domain = self.chain.spec.get_domain(
                    epoch,
                    Domain::Randao,
                    &fork,
                    genesis_validators_root,
                );
                let message = epoch.signing_root(domain);
                sk.sign(message).into()
            };

            let (response, metadata) = self
                .client
                .get_validator_blocks_v3_ssz::<E>(slot, &randao_reveal, None, None, None)
                .await
                .unwrap();

            match response {
                ProduceBlockV3Response::Blinded(blinded_block) => {
                    assert!(metadata.execution_payload_blinded);
                    assert_eq!(
                        metadata.consensus_version,
                        blinded_block.to_ref().fork_name(&self.chain.spec).unwrap()
                    );
                    let signed_blinded_block =
                        blinded_block.sign(&sk, &fork, genesis_validators_root, &self.chain.spec);

                    self.client
                        .post_beacon_blinded_blocks_ssz(&signed_blinded_block)
                        .await
                        .unwrap();

                    let head_block = self.chain.head_beacon_block().clone_as_blinded();
                    assert_eq!(head_block, signed_blinded_block);

                    self.chain.slot_clock.set_slot(slot.as_u64() + 1);
                }
                ProduceBlockV3Response::Full(block_contents) => {
                    assert!(!metadata.execution_payload_blinded);
                    assert_eq!(
                        metadata.consensus_version,
                        block_contents
                            .block()
                            .to_ref()
                            .fork_name(&self.chain.spec)
                            .unwrap()
                    );
                    let signed_block_contents =
                        block_contents.sign(&sk, &fork, genesis_validators_root, &self.chain.spec);

                    self.client
                        .post_beacon_blocks_v2_ssz(&signed_block_contents, None, None)
                        .await
                        .unwrap();

                    assert_eq!(
                        self.chain.head_beacon_block(),
                        *signed_block_contents.signed_block()
                    );

                    self.chain.slot_clock.set_slot(slot.as_u64() + 1);
                }
            }
        }

        self
    }

    /// Get the proposer secret key and randao reveal for the given slot.
    async fn proposer_setup(
        &self,
        slot: Slot,
        epoch: Epoch,
        fork: &Fork,
        genesis_validators_root: Hash256,
    ) -> (SecretKey, SignatureBytes) {
        let proposer_pubkey_bytes = self
            .client
            .get_validator_duties_proposer(epoch)
            .await
            .unwrap()
            .data
            .into_iter()
            .find(|duty| duty.slot == slot)
            .map(|duty| duty.pubkey)
            .unwrap();
        let proposer_pubkey = (&proposer_pubkey_bytes).try_into().unwrap();

        let sk = self
            .validator_keypairs()
            .iter()
            .find(|kp| kp.pk == proposer_pubkey)
            .map(|kp| kp.sk.clone())
            .unwrap();

        let randao_reveal = {
            let domain =
                self.chain
                    .spec
                    .get_domain(epoch, Domain::Randao, fork, genesis_validators_root);
            let message = epoch.signing_root(domain);
            sk.sign(message).into()
        };

        (sk, randao_reveal)
    }

    /// Assert block metadata and verify the envelope cache.
    fn assert_v4_block_metadata(
        &self,
        block: &BeaconBlock<E>,
        metadata: &ProduceBlockV4Metadata,
        slot: Slot,
    ) {
        assert_eq!(
            metadata.consensus_version,
            block.to_ref().fork_name(&self.chain.spec).unwrap()
        );
        // TODO(gloas): check why consensus block value is 0
        // assert!(!metadata.consensus_block_value.is_zero());
        assert_eq!(
            metadata.execution_payload_value,
            Uint256::from(DEFAULT_MOCK_EL_PAYLOAD_VALUE_WEI)
        );
        assert!(!metadata.execution_payload_included);

        let block_root = block.tree_hash_root();
        let envelope = self
            .chain
            .pending_payload_envelopes
            .read()
            .get_by_block_root(block_root)
            .cloned()
            .expect("envelope should exist in pending cache for local building");
        assert_eq!(envelope.beacon_block_root, block_root);
        assert_eq!(envelope.slot(), slot);
    }

    /// Assert envelope fields match the expected block root and slot.
    fn assert_envelope_fields(
        &self,
        envelope: &ExecutionPayloadEnvelope<E>,
        block_root: Hash256,
        slot: Slot,
    ) {
        assert_eq!(envelope.beacon_block_root, block_root);
        assert_eq!(envelope.slot(), slot);
        assert_eq!(envelope.builder_index, BUILDER_INDEX_SELF_BUILD);
    }

    /// Sign an execution payload envelope.
    fn sign_envelope(
        &self,
        envelope: ExecutionPayloadEnvelope<E>,
        sk: &SecretKey,
        epoch: Epoch,
        fork: &Fork,
        genesis_validators_root: Hash256,
    ) -> SignedExecutionPayloadEnvelope<E> {
        let domain =
            self.chain
                .spec
                .get_domain(epoch, Domain::BeaconBuilder, fork, genesis_validators_root);
        let signing_root = envelope.signing_root(domain);
        let signature = sk.sign(signing_root);

        SignedExecutionPayloadEnvelope {
            message: envelope,
            signature,
        }
    }

    fn advance_to_gloas_slot(&self) -> Option<(Slot, Epoch, ForkName)> {
        for _ in 0..E::slots_per_epoch() * 3 {
            let slot = self.chain.slot().unwrap();
            let fork_name = self.chain.spec.fork_name_at_slot::<E>(slot);
            if fork_name.gloas_enabled() {
                return Some((slot, self.chain.epoch().unwrap(), fork_name));
            }
            self.chain.slot_clock.set_slot(slot.as_u64() + 1);
        }
        None
    }

    async fn build_and_post_block_for_envelope(
        &self,
        slot: Slot,
        epoch: Epoch,
        fork: &Fork,
        genesis_validators_root: Hash256,
    ) -> (SecretKey, u64, ExecutionPayloadEnvelope<E>) {
        let (sk, randao_reveal) = self
            .proposer_setup(slot, epoch, fork, genesis_validators_root)
            .await;

        let (response, _metadata) = self
            .client
            .post_validator_blocks_v4::<E>(
                slot,
                &randao_reveal,
                None,
                false,
                &eth2::types::BuilderConfig::empty(),
                None,
                ForkName::Gloas,
            )
            .await
            .unwrap();
        let block = response.into_block();
        let block_root = block.tree_hash_root();
        let proposer_index = block.proposer_index();

        let signed_block = block.sign(&sk, fork, genesis_validators_root, &self.chain.spec);
        let signed_block_request = PublishBlockRequest::try_from(Arc::new(signed_block)).unwrap();
        self.client
            .post_beacon_blocks_v2(&signed_block_request, None)
            .await
            .unwrap();

        let envelope = self
            .client
            .get_validator_execution_payload_envelopes::<E>(slot, block_root)
            .await
            .unwrap()
            .data;

        (sk, proposer_index, envelope)
    }

    pub async fn test_envelope_post_consensus_invalid_returns_400_no_broadcast(mut self) -> Self {
        if !self.chain.spec.is_gloas_scheduled() {
            return self;
        }

        let fork = self.chain.canonical_head.cached_head().head_fork();
        let genesis_validators_root = self.chain.genesis_validators_root;
        let Some((slot, epoch, fork_name)) = self.advance_to_gloas_slot() else {
            return self;
        };

        let (sk, _, mut envelope) = self
            .build_and_post_block_for_envelope(slot, epoch, &fork, genesis_validators_root)
            .await;
        envelope.payload.gas_limit = envelope.payload.gas_limit.saturating_add(1);
        let signed_envelope =
            self.sign_envelope(envelope, &sk, epoch, &fork, genesis_validators_root);

        while self.network_rx.network_recv.recv().now_or_never().is_some() {}

        let err = self
            .client
            .post_beacon_execution_payload_envelopes(
                &signed_envelope,
                fork_name,
                Some(BroadcastValidation::Consensus),
            )
            .await
            .expect_err("consensus-invalid envelope should fail");

        assert_eq!(err.status(), Some(StatusCode::BAD_REQUEST));
        assert!(self.network_rx.network_recv.recv().now_or_never().is_none());

        self.chain.slot_clock.set_slot(slot.as_u64() + 1);

        self
    }

    pub async fn test_envelope_post_gossip_partial_pass_returns_202(mut self) -> Self {
        if !self.chain.spec.is_gloas_scheduled() {
            return self;
        }

        let fork = self.chain.canonical_head.cached_head().head_fork();
        let genesis_validators_root = self.chain.genesis_validators_root;
        let Some((slot, epoch, fork_name)) = self.advance_to_gloas_slot() else {
            return self;
        };

        let (sk, _, envelope) = self
            .build_and_post_block_for_envelope(slot, epoch, &fork, genesis_validators_root)
            .await;
        // The envelope passes gossip checks, and the EL rejects its payload on import.
        let parent_hash = envelope.payload.parent_hash;
        self.harness.mock_execution_layer.as_ref().inspect(|el| {
            el.server.all_payloads_invalid_on_new_payload(parent_hash);
        });
        let signed_envelope =
            self.sign_envelope(envelope, &sk, epoch, &fork, genesis_validators_root);

        while self.network_rx.network_recv.recv().now_or_never().is_some() {}

        let url = self
            .client
            .post_beacon_execution_payload_envelopes_path(Some(BroadcastValidation::Gossip))
            .unwrap();
        let response = reqwest::Client::new()
            .post(url)
            .header(CONTENT_TYPE_HEADER, JSON_CONTENT_TYPE_HEADER)
            .header(CONSENSUS_VERSION_HEADER, fork_name.to_string())
            .header(BLOB_DATA_INCLUDED_HEADER, "false")
            .json(&signed_envelope)
            .send()
            .await
            .unwrap();

        self.harness.mock_execution_layer.as_ref().inspect(|el| {
            el.server.all_payloads_valid();
        });
        assert_eq!(response.status(), StatusCode::ACCEPTED);
        assert!(self.network_rx.network_recv.recv().now_or_never().is_some());

        self.chain.slot_clock.set_slot(slot.as_u64() + 1);

        self
    }

    pub async fn test_envelope_post_equivocation_returns_400(mut self) -> Self {
        if !self.chain.spec.is_gloas_scheduled() {
            return self;
        }

        let fork = self.chain.canonical_head.cached_head().head_fork();
        let genesis_validators_root = self.chain.genesis_validators_root;
        let Some((slot, epoch, fork_name)) = self.advance_to_gloas_slot() else {
            return self;
        };

        let (sk, proposer_index, envelope) = self
            .build_and_post_block_for_envelope(slot, epoch, &fork, genesis_validators_root)
            .await;
        let signed_envelope =
            self.sign_envelope(envelope, &sk, epoch, &fork, genesis_validators_root);

        self.chain
            .observed_slashable
            .write()
            .observe_slashable(slot, proposer_index, Hash256::repeat_byte(0xee))
            .unwrap();

        while self.network_rx.network_recv.recv().now_or_never().is_some() {}

        let err = self
            .client
            .post_beacon_execution_payload_envelopes(
                &signed_envelope,
                fork_name,
                Some(BroadcastValidation::ConsensusAndEquivocation),
            )
            .await
            .expect_err("equivocating envelope should fail");

        assert_eq!(err.status(), Some(StatusCode::BAD_REQUEST));
        assert!(self.network_rx.network_recv.recv().now_or_never().is_none());

        self.chain.slot_clock.set_slot(slot.as_u64() + 1);

        self
    }

    pub async fn test_block_production_v4_missing_include_payload_returns_400(self) -> Self {
        if !self.chain.spec.is_gloas_scheduled() {
            return self;
        }

        let fork = self.chain.canonical_head.cached_head().head_fork();
        let genesis_validators_root = self.chain.genesis_validators_root;
        let Some((slot, epoch, _fork_name)) = self.advance_to_gloas_slot() else {
            return self;
        };

        let (_sk, randao_reveal) = self
            .proposer_setup(slot, epoch, &fork, genesis_validators_root)
            .await;

        let mut url = self
            .client
            .post_validator_blocks_v4_path(
                slot,
                &randao_reveal,
                None,
                SkipRandaoVerification::No,
                false,
                None,
            )
            .await
            .unwrap();
        let query_pairs = url
            .query_pairs()
            .filter(|(key, _)| key != "include_payload")
            .map(|(key, value)| (key.into_owned(), value.into_owned()))
            .collect::<Vec<_>>();
        url.query_pairs_mut().clear();
        for (key, value) in &query_pairs {
            url.query_pairs_mut().append_pair(key, value);
        }

        let response = reqwest::Client::new().get(url).send().await.unwrap();
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);

        self.chain.slot_clock.set_slot(slot.as_u64() + 1);

        self
    }

    pub async fn test_block_production_v4_missing_consensus_version_header_returns_400(
        self,
    ) -> Self {
        if !self.chain.spec.is_gloas_scheduled() {
            return self;
        }

        let fork = self.chain.canonical_head.cached_head().head_fork();
        let genesis_validators_root = self.chain.genesis_validators_root;
        let Some((slot, epoch, _fork_name)) = self.advance_to_gloas_slot() else {
            return self;
        };

        let (_sk, randao_reveal) = self
            .proposer_setup(slot, epoch, &fork, genesis_validators_root)
            .await;

        let url = self
            .client
            .post_validator_blocks_v4_path(
                slot,
                &randao_reveal,
                None,
                SkipRandaoVerification::No,
                false,
                None,
            )
            .await
            .unwrap();

        // A valid body, but no `Eth-Consensus-Version` header: the header is required
        // (beacon-APIs #630), so the request must fail with a 400.
        let response = reqwest::Client::new()
            .post(url)
            .json(&eth2::types::BuilderConfig::empty())
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);

        self.chain.slot_clock.set_slot(slot.as_u64() + 1);

        self
    }

    pub async fn test_block_production_v4_zero_length_entry_fields_return_400(self) -> Self {
        if !self.chain.spec.is_gloas_scheduled() {
            return self;
        }

        let fork = self.chain.canonical_head.cached_head().head_fork();
        let genesis_validators_root = self.chain.genesis_validators_root;
        let Some((slot, epoch, _fork_name)) = self.advance_to_gloas_slot() else {
            return self;
        };

        let (_sk, randao_reveal) = self
            .proposer_setup(slot, epoch, &fork, genesis_validators_root)
            .await;

        let url = self
            .client
            .post_validator_blocks_v4_path(
                slot,
                &randao_reveal,
                None,
                SkipRandaoVerification::No,
                false,
                None,
            )
            .await
            .unwrap();

        let valid_auth = eth2::types::SignedRequestAuth {
            message: eth2::types::RequestAuth {
                data: eth2::types::RequestAuthData::new(b"http://builder.example.com".to_vec())
                    .unwrap(),
                slot,
            },
            signature: Signature::empty(),
        };
        let entry = |url: &str, auth: eth2::types::SignedRequestAuth| eth2::types::BuilderEntry {
            url: url.parse().unwrap(),
            auth,
            builder_pubkeys: <_>::default(),
            max_execution_payment: 0,
            min_bid: 0,
            builder_boost_factor: 100,
        };

        // A zero-length `url` and a zero-length auth `data` each make the body invalid
        // (beacon-APIs #630), so the request must fail with a 400.
        let empty_url_entry = entry("", valid_auth.clone());
        let mut empty_data_auth = valid_auth;
        empty_data_auth.message.data = eth2::types::RequestAuthData::default();
        let empty_data_entry = entry("http://builder.example.com", empty_data_auth);

        for bad_entry in [empty_url_entry, empty_data_entry] {
            let config = serde_json::json!({
                "min_bid": "0",
                "builder_boost_factor": "100",
                "builders": [bad_entry],
            });
            let response = reqwest::Client::new()
                .post(url.clone())
                .header(eth2::CONSENSUS_VERSION_HEADER, "gloas")
                .json(&config)
                .send()
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        }

        self.chain.slot_clock.set_slot(slot.as_u64() + 1);

        self
    }

    /// The `POST validator/builder_preferences` URL, for raw requests that bypass the eth2 client
    /// (which always sets the required header).
    fn builder_preferences_url(&self) -> reqwest::Url {
        let mut url = self.client.server().expose_full().clone();
        url.path_segments_mut()
            .unwrap()
            .push("eth")
            .push("v1")
            .push("validator")
            .push("builder_preferences");
        url
    }

    /// A `BuilderPreferenceEntry` that passes the endpoint's body validation.
    fn valid_builder_preference_entry() -> eth2::types::BuilderPreferenceEntry {
        eth2::types::BuilderPreferenceEntry {
            proposer_pubkey: PublicKeyBytes::empty(),
            url: "http://builder.example.com".parse().unwrap(),
            auth: eth2::types::SignedRequestAuth {
                message: eth2::types::RequestAuth {
                    data: eth2::types::RequestAuthData::new(b"http://builder.example.com".to_vec())
                        .unwrap(),
                    slot: Slot::new(0),
                },
                signature: Signature::empty(),
            },
            max_execution_payment: 0,
        }
    }

    pub async fn test_builder_preferences_missing_consensus_version_header_returns_400(
        self,
    ) -> Self {
        if !self.chain.spec.is_gloas_scheduled() {
            return self;
        }

        // A valid body, but no `Eth-Consensus-Version` header: the header is required
        // (beacon-APIs #630), so the request must fail with a 400.
        let response = reqwest::Client::new()
            .post(self.builder_preferences_url())
            .json(&vec![Self::valid_builder_preference_entry()])
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);

        self
    }

    pub async fn test_builder_preferences_zero_length_entry_fields_return_400(self) -> Self {
        if !self.chain.spec.is_gloas_scheduled() {
            return self;
        }

        // A zero-length `url` and a zero-length auth `data` each make the body invalid
        // (beacon-APIs #630), so the request must fail with a 400.
        let mut empty_url_entry = Self::valid_builder_preference_entry();
        empty_url_entry.url = "".parse().unwrap();
        let mut empty_data_entry = Self::valid_builder_preference_entry();
        empty_data_entry.auth.message.data = eth2::types::RequestAuthData::default();

        for bad_entry in [empty_url_entry, empty_data_entry] {
            let response = reqwest::Client::new()
                .post(self.builder_preferences_url())
                .header(eth2::CONSENSUS_VERSION_HEADER, "gloas")
                .json(&vec![bad_entry])
                .send()
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        }

        self
    }

    pub async fn test_builder_preferences_oversize_list_returns_400(self) -> Self {
        if !self.chain.spec.is_gloas_scheduled() {
            return self;
        }

        // The submission list is bounded at `MAX_SUBMITTED_BUILDER_PREFERENCES` entries
        // (beacon-APIs #630); one more is an invalid body.
        let entries = vec![
            Self::valid_builder_preference_entry();
            eth2::types::MAX_SUBMITTED_BUILDER_PREFERENCES + 1
        ];
        let response = reqwest::Client::new()
            .post(self.builder_preferences_url())
            .header(eth2::CONSENSUS_VERSION_HEADER, "gloas")
            .json(&entries)
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);

        self
    }

    pub async fn test_builder_preferences_without_builder_service_returns_400(self) -> Self {
        if !self.chain.spec.is_gloas_scheduled() {
            return self;
        }

        // The test harness never wires a builder service into the chain, so a well-formed
        // submission reaches the handler and must be rejected as a client-side misconfiguration
        // (400 with a self-explanatory message), not a 500.
        let response = reqwest::Client::new()
            .post(self.builder_preferences_url())
            .header(eth2::CONSENSUS_VERSION_HEADER, "gloas")
            .json(&vec![Self::valid_builder_preference_entry()])
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        let body = response.text().await.unwrap();
        assert!(
            body.contains("no builder service"),
            "unexpected error body: {body}"
        );

        self
    }

    pub async fn test_envelope_post_when_syncing_returns_503(mut self) -> Self {
        if !self.chain.spec.is_gloas_scheduled() {
            return self;
        }

        let fork = self.chain.canonical_head.cached_head().head_fork();
        let genesis_validators_root = self.chain.genesis_validators_root;
        let Some((slot, epoch, fork_name)) = self.advance_to_gloas_slot() else {
            return self;
        };

        let (sk, _, envelope) = self
            .build_and_post_block_for_envelope(slot, epoch, &fork, genesis_validators_root)
            .await;
        let signed_envelope =
            self.sign_envelope(envelope, &sk, epoch, &fork, genesis_validators_root);

        // Simulate a syncing node: long-range sync with the head beyond the sync tolerance.
        let network_globals = self.ctx.network_globals.as_ref().unwrap();
        *network_globals.sync_state.write() = SyncState::SyncingFinalized {
            start_slot: Slot::new(0),
            target_slot: Slot::new(u64::MAX),
        };
        let head_slot = self.chain.canonical_head.cached_head().head_slot();
        let tolerance = self.chain.config.sync_tolerance_epochs * E::slots_per_epoch();
        let original_slot = self.chain.slot().unwrap();
        self.chain
            .slot_clock
            .set_slot(head_slot.as_u64() + tolerance + 1);

        while self.network_rx.network_recv.recv().now_or_never().is_some() {}

        let err = self
            .client
            .post_beacon_execution_payload_envelopes(&signed_envelope, fork_name, None)
            .await
            .expect_err("envelope post should fail while syncing");

        assert_eq!(err.status(), Some(StatusCode::SERVICE_UNAVAILABLE));
        assert!(self.network_rx.network_recv.recv().now_or_never().is_none());

        *network_globals.sync_state.write() = SyncState::Synced;
        self.chain.slot_clock.set_slot(original_slot.as_u64() + 1);

        self
    }

    pub async fn test_envelope_post_stateful_no_cached_blobs_returns_400(mut self) -> Self {
        if !self.chain.spec.is_gloas_scheduled() {
            return self;
        }

        let fork = self.chain.canonical_head.cached_head().head_fork();
        let genesis_validators_root = self.chain.genesis_validators_root;
        let Some((slot, epoch, fork_name)) = self.advance_to_gloas_slot() else {
            return self;
        };

        let (sk, _, envelope) = self
            .build_and_post_block_for_envelope(slot, epoch, &fork, genesis_validators_root)
            .await;

        // Drain the cached blobs so the node has nothing to attach. The mock EL is configured
        // with a minimum blob count, so the block's bid commits to blobs.
        let drained_blobs = self
            .chain
            .pending_payload_envelopes
            .write()
            .take_blobs(envelope.beacon_block_root);
        assert!(
            drained_blobs.is_some_and(|blobs| !blobs.is_empty()),
            "precondition: the block should commit to blobs"
        );

        let signed_envelope =
            self.sign_envelope(envelope, &sk, epoch, &fork, genesis_validators_root);

        while self.network_rx.network_recv.recv().now_or_never().is_some() {}

        let err = self
            .client
            .post_beacon_execution_payload_envelopes(&signed_envelope, fork_name, None)
            .await
            .expect_err("stateful envelope post without cached blobs should fail");

        assert_eq!(err.status(), Some(StatusCode::BAD_REQUEST));
        assert!(self.network_rx.network_recv.recv().now_or_never().is_none());

        self.chain.slot_clock.set_slot(slot.as_u64() + 1);

        self
    }

    pub async fn test_get_beacon_execution_payload_envelopes(self) -> Self {
        if !self.chain.spec.is_gloas_scheduled() {
            return self;
        }

        let fork = self.chain.canonical_head.cached_head().head_fork();
        let genesis_validators_root = self.chain.genesis_validators_root;
        let Some((slot, epoch, fork_name)) = self.advance_to_gloas_slot() else {
            return self;
        };

        let (sk, _, envelope) = self
            .build_and_post_block_for_envelope(slot, epoch, &fork, genesis_validators_root)
            .await;
        let block_root = envelope.beacon_block_root;
        let signed_envelope =
            self.sign_envelope(envelope, &sk, epoch, &fork, genesis_validators_root);

        self.client
            .post_beacon_execution_payload_envelopes(&signed_envelope, fork_name, None)
            .await
            .unwrap();

        // Simulate payload pruning after finalization. The HTTP API should reconstruct the full
        // envelope from the retained summary and the payload body returned by the mock EL.
        self.chain
            .store
            .do_atomically_with_block_and_blobs_cache(vec![StoreOp::DeletePayload(block_root)])
            .unwrap();
        assert!(
            self.chain
                .store
                .get_payload_envelope_summary(&block_root)
                .unwrap()
                .is_some()
        );
        assert!(
            self.chain
                .store
                .get_payload_body(&block_root)
                .unwrap()
                .is_none()
        );

        let json_envelope = self
            .client
            .get_beacon_execution_payload_envelopes::<E>(CoreBlockId::Root(block_root))
            .await
            .unwrap()
            .expect("envelope should be returned")
            .into_data();
        assert_eq!(json_envelope, signed_envelope);

        let ssz_envelope = self
            .client
            .get_beacon_execution_payload_envelopes_ssz::<E>(CoreBlockId::Root(block_root))
            .await
            .unwrap()
            .expect("envelope should be returned");
        assert_eq!(ssz_envelope, signed_envelope);

        let missing = self
            .client
            .get_beacon_execution_payload_envelopes::<E>(CoreBlockId::Root(Hash256::repeat_byte(
                0xab,
            )))
            .await
            .unwrap();
        assert!(missing.is_none());

        self.chain.slot_clock.set_slot(slot.as_u64() + 1);

        self
    }

    /// Test V4 block production with `include_payload=false` (JSON). Only runs if Gloas is
    /// scheduled.
    pub async fn test_block_production_v4_without_payload(self) -> Self {
        if !self.chain.spec.is_gloas_scheduled() {
            return self;
        }

        let fork = self.chain.canonical_head.cached_head().head_fork();
        let genesis_validators_root = self.chain.genesis_validators_root;

        for _ in 0..E::slots_per_epoch() * 3 {
            let slot = self.chain.slot().unwrap();
            let epoch = self.chain.epoch().unwrap();
            let fork_name = self.chain.spec.fork_name_at_slot::<E>(slot);

            if !fork_name.gloas_enabled() {
                self.chain.slot_clock.set_slot(slot.as_u64() + 1);
                continue;
            }

            let (sk, randao_reveal) = self
                .proposer_setup(slot, epoch, &fork, genesis_validators_root)
                .await;

            let (response, metadata) = self
                .client
                .post_validator_blocks_v4::<E>(
                    slot,
                    &randao_reveal,
                    None,
                    false,
                    &eth2::types::BuilderConfig::empty(),
                    None,
                    ForkName::Gloas,
                )
                .await
                .unwrap();
            let block = response.into_block();

            self.assert_v4_block_metadata(&block, &metadata, slot);

            let envelope = self
                .client
                .get_validator_execution_payload_envelopes::<E>(slot, block.tree_hash_root())
                .await
                .unwrap()
                .data;

            self.assert_envelope_fields(&envelope, block.tree_hash_root(), slot);

            // A request for a root this node did not build must miss (reorg-resistance).
            assert!(
                self.client
                    .get_validator_execution_payload_envelopes::<E>(
                        slot,
                        Hash256::repeat_byte(0xff)
                    )
                    .await
                    .is_err()
            );

            let signed_block = block.sign(&sk, &fork, genesis_validators_root, &self.chain.spec);
            let signed_block_request =
                PublishBlockRequest::try_from(Arc::new(signed_block.clone())).unwrap();
            self.client
                .post_beacon_blocks_v2(&signed_block_request, None)
                .await
                .unwrap();
            assert_eq!(self.chain.head_beacon_block(), Arc::new(signed_block));

            let signed_envelope =
                self.sign_envelope(envelope, &sk, epoch, &fork, genesis_validators_root);
            self.client
                .post_beacon_execution_payload_envelopes(&signed_envelope, fork_name, None)
                .await
                .unwrap();

            self.chain.slot_clock.set_slot(slot.as_u64() + 1);
        }

        self
    }

    /// Test V4 block production with `include_payload=false` (SSZ). Only runs if Gloas is
    /// scheduled.
    pub async fn test_block_production_v4_without_payload_ssz(self) -> Self {
        if !self.chain.spec.is_gloas_scheduled() {
            return self;
        }

        let fork = self.chain.canonical_head.cached_head().head_fork();
        let genesis_validators_root = self.chain.genesis_validators_root;

        for _ in 0..E::slots_per_epoch() * 3 {
            let slot = self.chain.slot().unwrap();
            let epoch = self.chain.epoch().unwrap();
            let fork_name = self.chain.spec.fork_name_at_slot::<E>(slot);

            if !fork_name.gloas_enabled() {
                self.chain.slot_clock.set_slot(slot.as_u64() + 1);
                continue;
            }

            let (sk, randao_reveal) = self
                .proposer_setup(slot, epoch, &fork, genesis_validators_root)
                .await;

            let (response, metadata) = self
                .client
                .post_validator_blocks_v4_ssz::<E>(
                    slot,
                    &randao_reveal,
                    None,
                    false,
                    &eth2::types::BuilderConfig::empty(),
                    None,
                    ForkName::Gloas,
                )
                .await
                .unwrap();
            let block = response.into_block();

            self.assert_v4_block_metadata(&block, &metadata, slot);

            let envelope = self
                .client
                .get_validator_execution_payload_envelopes_ssz::<E>(slot, block.tree_hash_root())
                .await
                .unwrap();

            self.assert_envelope_fields(&envelope, block.tree_hash_root(), slot);

            let signed_block = block.sign(&sk, &fork, genesis_validators_root, &self.chain.spec);
            let signed_block_request =
                PublishBlockRequest::try_from(Arc::new(signed_block.clone())).unwrap();
            self.client
                .post_beacon_blocks_v2_ssz(&signed_block_request, None, None)
                .await
                .unwrap();
            assert_eq!(self.chain.head_beacon_block(), Arc::new(signed_block));

            let signed_envelope =
                self.sign_envelope(envelope, &sk, epoch, &fork, genesis_validators_root);
            self.client
                .post_beacon_execution_payload_envelopes_ssz(&signed_envelope, fork_name, None)
                .await
                .unwrap();

            self.chain.slot_clock.set_slot(slot.as_u64() + 1);
        }

        self
    }

    /// Test V4 stateless block production with `include_payload=true` (JSON). The response
    /// should bundle the execution payload envelope, blobs and KZG proofs.
    pub async fn test_block_production_v4_with_payload(self) -> Self {
        self.run_block_production_v4_with_payload(false).await
    }

    /// Test V4 stateless block production with `include_payload=true` (SSZ).
    pub async fn test_block_production_v4_with_payload_ssz(self) -> Self {
        self.run_block_production_v4_with_payload(true).await
    }

    async fn run_block_production_v4_with_payload(self, ssz: bool) -> Self {
        if !self.chain.spec.is_gloas_scheduled() {
            return self;
        }

        let fork = self.chain.canonical_head.cached_head().head_fork();
        let genesis_validators_root = self.chain.genesis_validators_root;

        for _ in 0..E::slots_per_epoch() * 3 {
            let slot = self.chain.slot().unwrap();
            let epoch = self.chain.epoch().unwrap();
            let fork_name = self.chain.spec.fork_name_at_slot::<E>(slot);

            if !fork_name.gloas_enabled() {
                self.chain.slot_clock.set_slot(slot.as_u64() + 1);
                continue;
            }

            let (sk, randao_reveal) = self
                .proposer_setup(slot, epoch, &fork, genesis_validators_root)
                .await;

            let (response, metadata) = if ssz {
                self.client
                    .post_validator_blocks_v4_ssz::<E>(
                        slot,
                        &randao_reveal,
                        None,
                        true,
                        &eth2::types::BuilderConfig::empty(),
                        None,
                        ForkName::Gloas,
                    )
                    .await
                    .unwrap()
            } else {
                self.client
                    .post_validator_blocks_v4::<E>(
                        slot,
                        &randao_reveal,
                        None,
                        true,
                        &eth2::types::BuilderConfig::empty(),
                        None,
                        ForkName::Gloas,
                    )
                    .await
                    .unwrap()
            };

            let BlockAndEnvelope {
                block,
                execution_payload_envelope: envelope,
                kzg_proofs,
                blobs,
            } = self.unwrap_v4_block_contents(response, &metadata, slot);

            let signed_block = block.sign(&sk, &fork, genesis_validators_root, &self.chain.spec);
            let signed_block_request =
                PublishBlockRequest::try_from(Arc::new(signed_block.clone())).unwrap();
            if ssz {
                self.client
                    .post_beacon_blocks_v2_ssz(&signed_block_request, None, None)
                    .await
                    .unwrap();
            } else {
                self.client
                    .post_beacon_blocks_v2(&signed_block_request, None)
                    .await
                    .unwrap();
            }
            assert_eq!(self.chain.head_beacon_block(), Arc::new(signed_block));

            // Clear the pending cache to simulate publishing via a beacon node that did not
            // produce the block, then publish the bundled envelope, blobs and proofs.
            self.chain
                .pending_payload_envelopes
                .write()
                .remove(envelope.beacon_block_root);
            let signed_envelope =
                self.sign_envelope(envelope, &sk, epoch, &fork, genesis_validators_root);
            let contents = SignedExecutionPayloadEnvelopeContents {
                signed_execution_payload_envelope: signed_envelope,
                kzg_proofs,
                blobs,
            };
            if ssz {
                self.client
                    .post_beacon_execution_payload_envelope_contents_ssz(&contents, fork_name, None)
                    .await
                    .unwrap();
            } else {
                self.client
                    .post_beacon_execution_payload_envelope_contents(&contents, fork_name, None)
                    .await
                    .unwrap();
            }

            self.chain.slot_clock.set_slot(slot.as_u64() + 1);
        }

        self
    }

    /// Assert an `include_payload=true` v4 response carries the full block contents, verify the
    /// bundled envelope, and return the block contents for signing/publishing.
    fn unwrap_v4_block_contents(
        &self,
        response: ProduceBlockV4Response<E>,
        metadata: &ProduceBlockV4Metadata,
        slot: Slot,
    ) -> BlockAndEnvelope<E> {
        // Local building always has a payload to include.
        assert!(metadata.execution_payload_included);
        let block_contents = match response {
            ProduceBlockV4Response::BlockAndEnvelope(block_contents) => block_contents,
            ProduceBlockV4Response::BlockOnly(_) => {
                panic!("expected block contents when include_payload=true")
            }
        };

        let block_root = block_contents.block.tree_hash_root();
        self.assert_envelope_fields(&block_contents.execution_payload_envelope, block_root, slot);

        // The bundled envelope should match the one cached for the stateful flow.
        let cached_envelope = self
            .chain
            .pending_payload_envelopes
            .read()
            .get_by_block_root(block_root)
            .cloned()
            .expect("envelope should exist in pending cache for local building");
        assert_eq!(block_contents.execution_payload_envelope, *cached_envelope);

        block_contents
    }

    pub async fn test_block_production_no_verify_randao(self) -> Self {
        // Pre-Gloas endpoint test; post-Gloas block production is v4-only.
        if self.chain.spec.is_gloas_scheduled() {
            return self;
        }
        for _ in 0..E::slots_per_epoch() {
            let slot = self.chain.slot().unwrap();

            let block = self
                .client
                .get_validator_blocks_modular::<E>(
                    slot,
                    &Signature::infinity().unwrap().into(),
                    None,
                    SkipRandaoVerification::Yes,
                )
                .await
                .unwrap()
                .into_data()
                .deconstruct()
                .0;
            assert_eq!(block.slot(), slot);
            self.chain.slot_clock.set_slot(slot.as_u64() + 1);
        }

        self
    }

    pub async fn test_block_production_verify_randao_invalid(self) -> Self {
        // Pre-Gloas endpoint test; post-Gloas block production is v4-only.
        if self.chain.spec.is_gloas_scheduled() {
            return self;
        }
        let fork = self.chain.canonical_head.cached_head().head_fork();
        let genesis_validators_root = self.chain.genesis_validators_root;

        for _ in 0..E::slots_per_epoch() {
            let slot = self.chain.slot().unwrap();
            let epoch = self.chain.epoch().unwrap();

            let proposer_pubkey_bytes = self
                .client
                .get_validator_duties_proposer(epoch)
                .await
                .unwrap()
                .data
                .into_iter()
                .find(|duty| duty.slot == slot)
                .map(|duty| duty.pubkey)
                .unwrap();
            let proposer_pubkey = (&proposer_pubkey_bytes).try_into().unwrap();

            let sk = self
                .validator_keypairs()
                .iter()
                .find(|kp| kp.pk == proposer_pubkey)
                .map(|kp| kp.sk.clone())
                .unwrap();

            let bad_randao_reveal = {
                let domain = self.chain.spec.get_domain(
                    epoch,
                    Domain::Randao,
                    &fork,
                    genesis_validators_root,
                );
                let message = (epoch + 1).signing_root(domain);
                sk.sign(message).into()
            };

            // Check failure with no `skip_randao_verification` passed.
            self.client
                .get_validator_blocks::<E>(slot, &bad_randao_reveal, None)
                .await
                .unwrap_err();

            // Check failure with `skip_randao_verification` (requires infinity sig).
            self.client
                .get_validator_blocks_modular::<E>(
                    slot,
                    &bad_randao_reveal,
                    None,
                    SkipRandaoVerification::Yes,
                )
                .await
                .unwrap_err();

            self.chain.slot_clock.set_slot(slot.as_u64() + 1);
        }

        self
    }

    pub async fn test_blinded_block_production(&self) {
        let fork = self.chain.canonical_head.cached_head().head_fork();
        let genesis_validators_root = self.chain.genesis_validators_root;

        for _ in 0..E::slots_per_epoch() * 3 {
            let slot = self.chain.slot().unwrap();
            let epoch = self.chain.epoch().unwrap();

            let proposer_pubkey_bytes = self
                .client
                .get_validator_duties_proposer(epoch)
                .await
                .unwrap()
                .data
                .into_iter()
                .find(|duty| duty.slot == slot)
                .map(|duty| duty.pubkey)
                .unwrap();
            let proposer_pubkey = (&proposer_pubkey_bytes).try_into().unwrap();

            let sk = self
                .validator_keypairs()
                .iter()
                .find(|kp| kp.pk == proposer_pubkey)
                .map(|kp| kp.sk.clone())
                .unwrap();

            let randao_reveal = {
                let domain = self.chain.spec.get_domain(
                    epoch,
                    Domain::Randao,
                    &fork,
                    genesis_validators_root,
                );
                let message = epoch.signing_root(domain);
                sk.sign(message).into()
            };

            let block = self
                .client
                .get_validator_blinded_blocks::<E>(slot, &randao_reveal, None)
                .await
                .unwrap()
                .into_data();

            let signed_block = block.sign(&sk, &fork, genesis_validators_root, &self.chain.spec);

            self.client
                .post_beacon_blinded_blocks(&signed_block)
                .await
                .unwrap();

            let head_block = self
                .client
                .get_beacon_blocks(CoreBlockId::Head)
                .await
                .unwrap()
                .unwrap()
                .into_data();

            assert_eq!(head_block.clone_as_blinded(), signed_block);

            self.chain.slot_clock.set_slot(slot.as_u64() + 1);
        }
    }

    pub async fn test_blinded_block_production_ssz(&self) {
        let fork = self.chain.canonical_head.cached_head().head_fork();
        let genesis_validators_root = self.chain.genesis_validators_root;

        for _ in 0..E::slots_per_epoch() * 3 {
            let slot = self.chain.slot().unwrap();
            let epoch = self.chain.epoch().unwrap();

            let proposer_pubkey_bytes = self
                .client
                .get_validator_duties_proposer(epoch)
                .await
                .unwrap()
                .data
                .into_iter()
                .find(|duty| duty.slot == slot)
                .map(|duty| duty.pubkey)
                .unwrap();
            let proposer_pubkey = (&proposer_pubkey_bytes).try_into().unwrap();

            let sk = self
                .validator_keypairs()
                .iter()
                .find(|kp| kp.pk == proposer_pubkey)
                .map(|kp| kp.sk.clone())
                .unwrap();

            let randao_reveal = {
                let domain = self.chain.spec.get_domain(
                    epoch,
                    Domain::Randao,
                    &fork,
                    genesis_validators_root,
                );
                let message = epoch.signing_root(domain);
                sk.sign(message).into()
            };

            let block_contents_bytes = self
                .client
                .get_validator_blinded_blocks_ssz::<E>(slot, &randao_reveal, None)
                .await
                .unwrap()
                .expect("block bytes");

            let block_contents =
                FullBlockContents::<E>::from_ssz_bytes(&block_contents_bytes, &self.chain.spec)
                    .expect("block contents bytes can be decoded");

            let signed_block_contents =
                block_contents.sign(&sk, &fork, genesis_validators_root, &self.chain.spec);

            self.client
                .post_beacon_blinded_blocks_ssz(
                    &signed_block_contents.signed_block().clone_as_blinded(),
                )
                .await
                .unwrap();

            let head_block = self
                .client
                .get_beacon_blocks(CoreBlockId::Head)
                .await
                .unwrap()
                .unwrap()
                .into_data();

            let signed_block = signed_block_contents.signed_block();
            assert_eq!(head_block, **signed_block);

            self.chain.slot_clock.set_slot(slot.as_u64() + 1);
        }
    }

    pub async fn test_blinded_block_production_no_verify_randao(self) -> Self {
        for _ in 0..E::slots_per_epoch() {
            let slot = self.chain.slot().unwrap();

            let blinded_block = self
                .client
                .get_validator_blinded_blocks_modular::<E>(
                    slot,
                    &Signature::infinity().unwrap().into(),
                    None,
                    SkipRandaoVerification::Yes,
                )
                .await
                .unwrap()
                .into_data();
            assert_eq!(blinded_block.slot(), slot);
            self.chain.slot_clock.set_slot(slot.as_u64() + 1);
        }

        self
    }

    pub async fn test_blinded_block_production_verify_randao_invalid(self) -> Self {
        let fork = self.chain.canonical_head.cached_head().head_fork();
        let genesis_validators_root = self.chain.genesis_validators_root;

        for _ in 0..E::slots_per_epoch() {
            let slot = self.chain.slot().unwrap();
            let epoch = self.chain.epoch().unwrap();

            let proposer_pubkey_bytes = self
                .client
                .get_validator_duties_proposer(epoch)
                .await
                .unwrap()
                .data
                .into_iter()
                .find(|duty| duty.slot == slot)
                .map(|duty| duty.pubkey)
                .unwrap();
            let proposer_pubkey = (&proposer_pubkey_bytes).try_into().unwrap();

            let sk = self
                .validator_keypairs()
                .iter()
                .find(|kp| kp.pk == proposer_pubkey)
                .map(|kp| kp.sk.clone())
                .unwrap();

            let bad_randao_reveal = {
                let domain = self.chain.spec.get_domain(
                    epoch,
                    Domain::Randao,
                    &fork,
                    genesis_validators_root,
                );
                let message = (epoch + 1).signing_root(domain);
                sk.sign(message).into()
            };

            // Check failure with full randao verification enabled.
            self.client
                .get_validator_blinded_blocks::<E>(slot, &bad_randao_reveal, None)
                .await
                .unwrap_err();

            // Check failure with `skip_randao_verification` (requires infinity sig).
            self.client
                .get_validator_blinded_blocks_modular::<E>(
                    slot,
                    &bad_randao_reveal,
                    None,
                    SkipRandaoVerification::Yes,
                )
                .await
                .unwrap_err();

            self.chain.slot_clock.set_slot(slot.as_u64() + 1);
        }

        self
    }

    pub async fn test_get_validator_attestation_data(self) -> Self {
        let mut state = self.chain.head_beacon_state_cloned();
        let slot = state.slot();
        state
            .build_committee_cache(RelativeEpoch::Current, &self.chain.spec)
            .unwrap();

        for index in 0..state.get_committee_count_at_slot(slot).unwrap() {
            let result = self
                .client
                .get_validator_attestation_data(slot, index)
                .await
                .unwrap()
                .data;

            let expected = self
                .chain
                .produce_unaggregated_attestation(slot, index)
                .unwrap()
                .data()
                .clone();

            assert_eq!(result, expected);
        }

        // The committee_index in the response must always be 0 post-Electra,
        // regardless of the query parameter.
        let committee_count = state.get_committee_count_at_slot(slot).unwrap();
        if committee_count > 0 {
            let result = self
                .client
                .get_validator_attestation_data(slot, 1)
                .await
                .unwrap()
                .data;
            assert_eq!(result.index, 0);
        }

        self
    }

    pub async fn test_get_validator_attestation_data_ssz(self) -> Self {
        let mut state = self.chain.head_beacon_state_cloned();
        let slot = state.slot();
        state
            .build_committee_cache(RelativeEpoch::Current, &self.chain.spec)
            .unwrap();
        for index in 0..state.get_committee_count_at_slot(slot).unwrap() {
            let result = self
                .client
                .get_validator_attestation_data_ssz(slot, index)
                .await
                .unwrap();

            let expected = self
                .chain
                .produce_unaggregated_attestation(slot, index)
                .unwrap()
                .data()
                .clone();

            assert_eq!(result, expected);
        }

        self
    }

    pub async fn test_get_validator_payload_attestation_data(self) -> Self {
        // Payload attestations are only valid for the current slot when a block has
        // already arrived. The harness setup leaves the slot clock at `head_slot + 1`
        // with no block produced for that slot, so rewind the clock to the head slot.
        let slot = self.chain.head_snapshot().beacon_block.slot();
        self.chain.slot_clock.set_slot(slot.as_u64());
        let fork_name = self.chain.spec.fork_name_at_slot::<E>(slot);

        let response = self
            .client
            .get_validator_payload_attestation_data(slot)
            .await
            .unwrap()
            .expect("expected payload attestation data for slot with block");

        assert_eq!(response.version(), Some(fork_name));

        let result = response.into_data();
        let expected = self.chain.produce_payload_attestation_data(slot).unwrap();

        assert_eq!(result.beacon_block_root, expected.beacon_block_root);
        assert_eq!(result.slot, expected.slot);
        assert_eq!(result.payload_present, expected.payload_present);
        assert_eq!(result.blob_data_available, expected.blob_data_available);

        let ssz_result = self
            .client
            .get_validator_payload_attestation_data_ssz(slot)
            .await
            .unwrap()
            .expect("expected SSZ payload attestation data for slot with block");

        assert_eq!(ssz_result, expected);

        self
    }

    /// Regression test: publishing an envelope via the HTTP API must import it locally so
    /// that `produce_payload_attestation_data` returns `payload_present = true`. Without
    /// local import, the `envelope_times_cache` is never populated and PTC voters on the
    /// same node incorrectly vote MISSING for their own payload.
    pub async fn test_payload_attestation_present_after_envelope_publish(self) -> Self {
        if !self.chain.spec.is_gloas_scheduled() {
            return self;
        }

        let fork = self.chain.canonical_head.cached_head().head_fork();
        let genesis_validators_root = self.chain.genesis_validators_root;

        for _ in 0..E::slots_per_epoch() * 3 {
            let slot = self.chain.slot().unwrap();
            let epoch = self.chain.epoch().unwrap();
            let fork_name = self.chain.spec.fork_name_at_slot::<E>(slot);

            if !fork_name.gloas_enabled() {
                self.chain.slot_clock.set_slot(slot.as_u64() + 1);
                continue;
            }

            let (sk, randao_reveal) = self
                .proposer_setup(slot, epoch, &fork, genesis_validators_root)
                .await;

            // Produce and publish a block.
            let (response, _metadata) = self
                .client
                .post_validator_blocks_v4::<E>(
                    slot,
                    &randao_reveal,
                    None,
                    false,
                    &eth2::types::BuilderConfig::empty(),
                    None,
                    ForkName::Gloas,
                )
                .await
                .unwrap();
            let block = response.into_block();
            let block_root = block.tree_hash_root();

            let signed_block = block.sign(&sk, &fork, genesis_validators_root, &self.chain.spec);
            let signed_block_request =
                PublishBlockRequest::try_from(Arc::new(signed_block)).unwrap();
            self.client
                .post_beacon_blocks_v2(&signed_block_request, None)
                .await
                .unwrap();

            // Retrieve and publish the envelope.
            let envelope = self
                .client
                .get_validator_execution_payload_envelopes::<E>(slot, block_root)
                .await
                .unwrap()
                .data;

            let signed_envelope =
                self.sign_envelope(envelope, &sk, epoch, &fork, genesis_validators_root);
            self.client
                .post_beacon_execution_payload_envelopes(&signed_envelope, fork_name, None)
                .await
                .unwrap();

            // The payload attestation data endpoint must now report the payload as present.
            let pa_data = self
                .client
                .get_validator_payload_attestation_data(slot)
                .await
                .unwrap()
                .expect("expected payload attestation data for slot with block")
                .into_data();

            assert_eq!(pa_data.beacon_block_root, block_root);
            assert_eq!(pa_data.slot, slot);
            assert!(
                pa_data.payload_present,
                "payload attestation should report payload_present=true after publishing \
                 the envelope via the HTTP API (slot {slot})"
            );
            assert!(
                pa_data.blob_data_available,
                "blob_data_available should be true once the envelope is imported (slot {slot})"
            );

            self.chain.slot_clock.set_slot(slot.as_u64() + 1);
        }

        self
    }

    /// When a payload hasn't been seen, the payload attestation data
    /// must report `payload_present = false` and `blob_data_available = false`.
    pub async fn test_payload_attestation_unavailable_without_envelope(self) -> Self {
        if !self.chain.spec.is_gloas_scheduled() {
            return self;
        }

        let fork = self.chain.canonical_head.cached_head().head_fork();
        let genesis_validators_root = self.chain.genesis_validators_root;

        for _ in 0..E::slots_per_epoch() * 3 {
            let slot = self.chain.slot().unwrap();
            let epoch = self.chain.epoch().unwrap();
            let fork_name = self.chain.spec.fork_name_at_slot::<E>(slot);

            if !fork_name.gloas_enabled() {
                self.chain.slot_clock.set_slot(slot.as_u64() + 1);
                continue;
            }

            let (sk, randao_reveal) = self
                .proposer_setup(slot, epoch, &fork, genesis_validators_root)
                .await;

            // Produce and publish a block, but withhold its envelope.
            let (response, _metadata) = self
                .client
                .post_validator_blocks_v4::<E>(
                    slot,
                    &randao_reveal,
                    None,
                    false,
                    &eth2::types::BuilderConfig::empty(),
                    None,
                    ForkName::Gloas,
                )
                .await
                .unwrap();
            let block = response.into_block();
            let block_root = block.tree_hash_root();

            let signed_block = block.sign(&sk, &fork, genesis_validators_root, &self.chain.spec);
            let signed_block_request =
                PublishBlockRequest::try_from(Arc::new(signed_block)).unwrap();
            self.client
                .post_beacon_blocks_v2(&signed_block_request, None)
                .await
                .unwrap();

            let pa_data = self
                .client
                .get_validator_payload_attestation_data(slot)
                .await
                .unwrap()
                .expect("expected payload attestation data for slot with block")
                .into_data();

            assert_eq!(pa_data.beacon_block_root, block_root);
            assert!(
                !pa_data.payload_present,
                "payload_present should be false when the envelope is withheld (slot {slot})"
            );
            assert!(
                !pa_data.blob_data_available,
                "blob_data_available should be false when the envelope is not imported (slot {slot})"
            );

            return self;
        }

        self
    }

    pub async fn test_get_validator_payload_attestation_data_pre_gloas(self) -> Self {
        let slot = self.chain.slot().unwrap();

        // The endpoint should return a 400 error for pre-Gloas forks
        match self
            .client
            .get_validator_payload_attestation_data(slot)
            .await
        {
            Ok(result) => panic!("query for pre-Gloas slot should fail, got: {result:?}"),
            Err(e) => assert_eq!(e.status().unwrap(), 400),
        }

        self
    }

    pub async fn test_get_validator_payload_attestation_data_no_block(self) -> Self {
        // Advance the slot clock without producing a block
        self.harness.advance_slot();
        let slot = self.chain.slot().unwrap();

        // Should return None when no block exists for the slot
        let result = self
            .client
            .get_validator_payload_attestation_data(slot)
            .await
            .unwrap();

        assert!(
            result.is_none(),
            "expected None for empty slot, got: {result:?}"
        );

        self
    }

    #[allow(clippy::await_holding_lock)] // This is a test, so it should be fine.
    pub async fn test_get_validator_aggregate_attestation_v1(self) -> Self {
        let attestation = self
            .chain
            .head_beacon_block()
            .message()
            .body()
            .attestations()
            .next()
            .unwrap()
            .clone_as_attestation();
        let result = self
            .client
            .get_validator_aggregate_attestation_v1(
                attestation.data().slot,
                attestation.data().tree_hash_root(),
            )
            .await
            .unwrap()
            .unwrap()
            .data;
        let expected = attestation;

        assert_eq!(result, expected);

        self
    }

    pub async fn test_get_validator_aggregate_attestation_v2(self) -> Self {
        let attestations = self
            .chain
            .naive_aggregation_pool
            .read()
            .iter()
            .cloned()
            .collect::<Vec<_>>();
        for attestation in attestations {
            let result = self
                .client
                .get_validator_aggregate_attestation_v2(
                    attestation.data().slot,
                    attestation.data().tree_hash_root(),
                    attestation.committee_index().expect("committee index"),
                )
                .await
                .unwrap()
                .unwrap()
                .into_data();
            let expected = attestation;

            assert_eq!(result, expected);
        }
        self
    }

    pub async fn test_get_validator_aggregate_attestation_v2_ssz(self) -> Self {
        let attestations = self
            .chain
            .naive_aggregation_pool
            .read()
            .iter()
            .cloned()
            .collect::<Vec<_>>();

        for attestation in attestations {
            let slot = attestation.data().slot;
            let attestation_data_root = attestation.data().tree_hash_root();
            let committee_index = attestation.committee_index().expect("committee index");

            let result = self
                .client
                .get_validator_aggregate_attestation_v2_ssz::<E>(
                    slot,
                    attestation_data_root,
                    committee_index,
                )
                .await
                .unwrap()
                .expect("response should exist");

            assert_eq!(result, attestation);
        }
        self
    }

    pub async fn get_aggregate(&mut self) -> SignedAggregateAndProof<E> {
        let slot = self.chain.slot().unwrap();
        let epoch = self.chain.epoch().unwrap();

        let mut head = self.chain.head_snapshot().as_ref().clone();
        while head.beacon_state.current_epoch() < epoch {
            per_slot_processing(
                &mut head.beacon_state,
                None,
                GloasVerificationContext::FullVerification,
                &self.chain.spec,
            )
            .unwrap();
        }
        head.beacon_state
            .build_committee_cache(RelativeEpoch::Current, &self.chain.spec)
            .unwrap();

        let committee_len = head.beacon_state.get_committee_count_at_slot(slot).unwrap();
        let fork = head.beacon_state.fork();
        let genesis_validators_root = self.chain.genesis_validators_root;

        let duties = self
            .client
            .post_validator_duties_attester(
                epoch,
                (0..self.validator_keypairs().len() as u64)
                    .collect::<Vec<u64>>()
                    .as_slice(),
            )
            .await
            .unwrap()
            .data;

        let (i, kp, duty, proof) = self
            .validator_keypairs()
            .iter()
            .enumerate()
            .find_map(|(i, kp)| {
                let duty = duties[i].clone();

                let proof = SelectionProof::new::<E>(
                    duty.slot,
                    &kp.sk,
                    &fork,
                    genesis_validators_root,
                    &self.chain.spec,
                );

                if proof
                    .is_aggregator(committee_len as usize, &self.chain.spec)
                    .unwrap()
                {
                    Some((i, kp, duty, proof))
                } else {
                    None
                }
            })
            .expect("there is at least one aggregator for this epoch")
            .clone();

        if duty.slot > slot {
            self.chain.slot_clock.set_slot(duty.slot.into());
        }

        let attestation_data = self
            .client
            .get_validator_attestation_data(duty.slot, duty.committee_index)
            .await
            .unwrap()
            .data;

        // TODO(electra) make fork-agnostic
        let mut attestation = Attestation::Base(AttestationBase {
            aggregation_bits: BitList::with_capacity(duty.committee_length as usize).unwrap(),
            data: attestation_data,
            signature: AggregateSignature::infinity(),
        });

        attestation
            .sign(
                &kp.sk,
                duty.validator_committee_index as usize,
                &fork,
                genesis_validators_root,
                &self.chain.spec,
            )
            .unwrap();

        SignedAggregateAndProof::from_aggregate(
            i as u64,
            attestation.to_ref(),
            Some(proof),
            &kp.sk,
            &fork,
            genesis_validators_root,
            &self.chain.spec,
        )
    }

    pub async fn test_get_validator_aggregate_and_proofs_valid_v1(mut self) -> Self {
        let aggregate = self.get_aggregate().await;

        self.client
            .post_validator_aggregate_and_proof_v1::<E>(&[aggregate])
            .await
            .unwrap();

        assert!(self.network_rx.network_recv.recv().await.is_some());

        self
    }

    pub async fn test_get_validator_aggregate_and_proofs_invalid_v1(mut self) -> Self {
        let mut aggregate = self.get_aggregate().await;
        match &mut aggregate {
            SignedAggregateAndProof::Base(aggregate) => {
                aggregate.message.aggregate.data.slot += 1;
            }
            SignedAggregateAndProof::Electra(aggregate) => {
                aggregate.message.aggregate.data.slot += 1;
            }
            SignedAggregateAndProof::Gloas(aggregate) => {
                aggregate.message.aggregate.data.slot += 1;
            }
        }

        self.client
            .post_validator_aggregate_and_proof_v1::<E>(&[aggregate.clone()])
            .await
            .unwrap_err();

        assert!(self.network_rx.network_recv.recv().now_or_never().is_none());

        self
    }

    pub async fn test_get_validator_aggregate_and_proofs_valid_v2(mut self) -> Self {
        let aggregate = self.get_aggregate().await;
        let fork_name = self
            .chain
            .spec
            .fork_name_at_slot::<E>(aggregate.message().aggregate().data().slot);
        self.client
            .post_validator_aggregate_and_proof_v2::<E>(&[aggregate], fork_name)
            .await
            .unwrap();

        assert!(self.network_rx.network_recv.recv().await.is_some());

        self
    }

    pub async fn test_get_validator_aggregate_and_proofs_invalid_v2(mut self) -> Self {
        let mut aggregate = self.get_aggregate().await;
        match &mut aggregate {
            SignedAggregateAndProof::Base(aggregate) => {
                aggregate.message.aggregate.data.slot += 1;
            }
            SignedAggregateAndProof::Electra(aggregate) => {
                aggregate.message.aggregate.data.slot += 1;
            }
            SignedAggregateAndProof::Gloas(aggregate) => {
                aggregate.message.aggregate.data.slot += 1;
            }
        }

        let fork_name = self
            .chain
            .spec
            .fork_name_at_slot::<E>(aggregate.message().aggregate().data().slot);
        self.client
            .post_validator_aggregate_and_proof_v2::<E>(&[aggregate], fork_name)
            .await
            .unwrap_err();
        assert!(self.network_rx.network_recv.recv().now_or_never().is_none());

        self
    }

    pub async fn test_get_validator_beacon_committee_subscriptions(mut self) -> Self {
        let subscription = BeaconCommitteeSubscription {
            validator_index: 0,
            committee_index: 0,
            committees_at_slot: 1,
            slot: Slot::new(1),
            is_aggregator: true,
        };

        self.client
            .post_validator_beacon_committee_subscriptions(&[subscription])
            .await
            .unwrap();

        self.network_rx
            .validator_subscription_recv
            .recv()
            .now_or_never()
            .unwrap();

        self
    }

    async fn generate_validator_registration_data(
        &self,
        fee_recipient_generator: impl Fn(usize) -> Address,
        gas_limit: u64,
    ) -> (Vec<SignedValidatorRegistrationData>, Vec<Address>) {
        let mut registrations = vec![];
        let mut fee_recipients = vec![];

        let genesis_epoch = self.chain.spec.genesis_slot.epoch(E::slots_per_epoch());
        let fork = Fork {
            current_version: self.chain.spec.genesis_fork_version,
            previous_version: self.chain.spec.genesis_fork_version,
            epoch: genesis_epoch,
        };

        for (val_index, keypair) in self.validator_keypairs().iter().enumerate() {
            let pubkey = keypair.pk.compress();
            let fee_recipient = fee_recipient_generator(val_index);

            let data = ValidatorRegistrationData {
                fee_recipient,
                gas_limit,
                timestamp: 0,
                pubkey,
            };

            let domain = self.chain.spec.get_domain(
                genesis_epoch,
                Domain::ApplicationMask(ApplicationDomain::Builder),
                &fork,
                Hash256::zero(),
            );
            let message = data.signing_root(domain);
            let signature = keypair.sk.sign(message);

            let signed = SignedValidatorRegistrationData {
                message: data,
                signature,
            };

            fee_recipients.push(fee_recipient);
            registrations.push(signed);
        }

        (registrations, fee_recipients)
    }

    pub async fn test_post_validator_register_validator(self) -> Self {
        let (registrations, fee_recipients) = self
            .generate_validator_registration_data(
                |val_index| Address::from_low_u64_be(val_index as u64),
                DEFAULT_GAS_LIMIT,
            )
            .await;

        self.client
            .post_validator_register_validator(&registrations)
            .await
            .unwrap();

        for (val_index, (_, fee_recipient)) in self
            .chain
            .head_snapshot()
            .beacon_state
            .validators()
            .into_iter()
            .zip(fee_recipients)
            .enumerate()
        {
            let actual_fee_recipient = self
                .chain
                .execution_layer
                .as_ref()
                .unwrap()
                .get_suggested_fee_recipient(val_index as u64)
                .await;
            let actual_gas_limit = self
                .chain
                .execution_layer
                .as_ref()
                .unwrap()
                .get_proposer_gas_limit(val_index as u64)
                .await;
            assert_eq!(actual_fee_recipient, fee_recipient);
            assert_eq!(actual_gas_limit, Some(DEFAULT_GAS_LIMIT));
        }

        self
    }

    pub async fn test_post_validator_register_validator_slashed(self) -> Self {
        // slash a validator
        self.client
            .post_beacon_pool_attester_slashings_v1(&self.attester_slashing)
            .await
            .unwrap();

        self.harness
            .extend_chain(
                1,
                BlockStrategy::OnCanonicalHead,
                AttestationStrategy::AllValidators,
            )
            .await;

        let (registrations, fee_recipients) = self
            .generate_validator_registration_data(
                |val_index| Address::from_low_u64_be(val_index as u64),
                DEFAULT_GAS_LIMIT,
            )
            .await;

        self.client
            .post_validator_register_validator(&registrations)
            .await
            .unwrap();

        for (val_index, (_, fee_recipient)) in self
            .chain
            .head_snapshot()
            .beacon_state
            .validators()
            .into_iter()
            .zip(fee_recipients)
            .enumerate()
        {
            let actual = self
                .chain
                .execution_layer
                .as_ref()
                .unwrap()
                .get_suggested_fee_recipient(val_index as u64)
                .await;
            if val_index == 0 || val_index == 1 {
                assert_eq!(actual, Address::from_low_u64_be(val_index as u64));
            } else {
                assert_eq!(actual, fee_recipient);
            }
        }

        self
    }

    pub async fn test_post_validator_register_validator_higher_gas_limit(&self) {
        let (registrations, fee_recipients) = self
            .generate_validator_registration_data(
                |val_index| Address::from_low_u64_be(val_index as u64),
                DEFAULT_GAS_LIMIT + 10_000_000,
            )
            .await;

        self.client
            .post_validator_register_validator(&registrations)
            .await
            .unwrap();

        for (val_index, (_, fee_recipient)) in self
            .chain
            .head_snapshot()
            .beacon_state
            .validators()
            .into_iter()
            .zip(fee_recipients)
            .enumerate()
        {
            let actual_fee_recipient = self
                .chain
                .execution_layer
                .as_ref()
                .unwrap()
                .get_suggested_fee_recipient(val_index as u64)
                .await;
            let actual_gas_limit = self
                .chain
                .execution_layer
                .as_ref()
                .unwrap()
                .get_proposer_gas_limit(val_index as u64)
                .await;
            assert_eq!(actual_fee_recipient, fee_recipient);
            assert_eq!(actual_gas_limit, Some(DEFAULT_GAS_LIMIT + 10_000_000));
        }
    }

    pub async fn test_post_validator_liveness_epoch(self) -> Self {
        let epoch = self.chain.epoch().unwrap();
        let head_state = self.chain.head_beacon_state_cloned();
        let indices = (0..head_state.validators().len())
            .map(|i| i as u64)
            .collect::<Vec<_>>();

        // Construct the expected response
        let expected: Vec<StandardLivenessResponseData> = head_state
            .validators()
            .iter()
            .enumerate()
            .map(|(index, _)| StandardLivenessResponseData {
                index: index as u64,
                is_live: false,
            })
            .collect();

        let result = self
            .client
            .post_validator_liveness_epoch(epoch, &indices)
            .await
            .unwrap()
            .data;

        assert_eq!(result, expected);

        let attestations = self
            .attestations
            .clone()
            .into_iter()
            .map(|attn| {
                let aggregation_bits = attn.get_aggregation_bits();

                if aggregation_bits.len() != 1 {
                    panic!("Must be an unaggregated attestation")
                }

                let aggregation_bit = *aggregation_bits.first().unwrap();

                let committee = head_state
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

        let fork_name = self
            .chain
            .spec
            .fork_name_at_slot::<E>(attestations.first().unwrap().data.slot);

        // Attest to the current slot
        self.client
            .post_beacon_pool_attestations_v2::<E>(attestations, fork_name)
            .await
            .unwrap();

        let result = self
            .client
            .post_validator_liveness_epoch(epoch, &indices)
            .await
            .unwrap()
            .data;

        let committees = head_state
            .get_beacon_committees_at_slot(self.chain.slot().unwrap())
            .unwrap();
        let attesting_validators: Vec<usize> = committees
            .into_iter()
            .flat_map(|committee| committee.committee.iter().cloned())
            .collect();
        // All attesters should now be considered live
        let expected = expected
            .into_iter()
            .map(|mut a| {
                if attesting_validators.contains(&(a.index as usize)) {
                    a.is_live = true;
                }
                a
            })
            .collect::<Vec<_>>();

        assert_eq!(result, expected);

        self
    }

    // Helper function for tests that require a valid RANDAO signature.
    async fn get_test_randao(&self, slot: Slot, epoch: Epoch) -> (u64, SignatureBytes) {
        let fork = self.chain.canonical_head.cached_head().head_fork();
        let genesis_validators_root = self.chain.genesis_validators_root;

        let (proposer_pubkey_bytes, proposer_index) = self
            .client
            .get_validator_duties_proposer(epoch)
            .await
            .unwrap()
            .data
            .into_iter()
            .find(|duty| duty.slot == slot)
            .map(|duty| (duty.pubkey, duty.validator_index))
            .unwrap();
        let proposer_pubkey = (&proposer_pubkey_bytes).try_into().unwrap();

        let sk = self
            .validator_keypairs()
            .iter()
            .find(|kp| kp.pk == proposer_pubkey)
            .map(|kp| kp.sk.clone())
            .unwrap();

        let randao_reveal = {
            let domain =
                self.chain
                    .spec
                    .get_domain(epoch, Domain::Randao, &fork, genesis_validators_root);
            let message = epoch.signing_root(domain);
            sk.sign(message).into()
        };
        (proposer_index, randao_reveal)
    }

    pub async fn test_payload_v3_respects_registration(self) -> Self {
        // Pre-Gloas endpoint test; post-Gloas block production is v4-only.
        if self.chain.spec.is_gloas_scheduled() {
            return self;
        }
        let slot = self.chain.slot().unwrap();
        let epoch = self.chain.epoch().unwrap();

        let (proposer_index, randao_reveal) = self.get_test_randao(slot, epoch).await;

        let (payload_type, metadata) = self
            .client
            .get_validator_blocks_v3::<E>(slot, &randao_reveal, None, None, None)
            .await
            .unwrap();
        Self::check_block_v3_metadata(&metadata, &payload_type);

        let payload: BlindedPayload<E> = match payload_type.data {
            ProduceBlockV3Response::Blinded(payload) => {
                payload.body().execution_payload().unwrap().into()
            }
            ProduceBlockV3Response::Full(_) => panic!("Expecting a blinded payload"),
        };

        let expected_fee_recipient = Address::from_low_u64_be(proposer_index);
        assert_eq!(payload.fee_recipient(), expected_fee_recipient);
        assert_eq!(payload.gas_limit(), DEFAULT_GAS_LIMIT);

        self
    }

    pub async fn test_payload_v3_zero_builder_boost_factor(self) -> Self {
        // Pre-Gloas endpoint test; post-Gloas block production is v4-only.
        if self.chain.spec.is_gloas_scheduled() {
            return self;
        }
        let slot = self.chain.slot().unwrap();
        let epoch = self.chain.epoch().unwrap();

        let (proposer_index, randao_reveal) = self.get_test_randao(slot, epoch).await;

        let (payload_type, metadata) = self
            .client
            .get_validator_blocks_v3::<E>(slot, &randao_reveal, None, Some(0), None)
            .await
            .unwrap();
        Self::check_block_v3_metadata(&metadata, &payload_type);

        let payload: FullPayload<E> = match payload_type.data {
            ProduceBlockV3Response::Full(payload) => {
                payload.block().body().execution_payload().unwrap().into()
            }
            ProduceBlockV3Response::Blinded(_) => panic!("Expecting a full payload"),
        };

        let expected_fee_recipient = Address::from_low_u64_be(proposer_index);
        assert_eq!(payload.fee_recipient(), expected_fee_recipient);
        // This is the graffiti of the mock execution layer, not the builder.
        assert_eq!(payload.extra_data(), mock_el_extra_data::<E>());

        self
    }

    pub async fn test_payload_v3_max_builder_boost_factor(self) -> Self {
        // Pre-Gloas endpoint test; post-Gloas block production is v4-only.
        if self.chain.spec.is_gloas_scheduled() {
            return self;
        }
        let slot = self.chain.slot().unwrap();
        let epoch = self.chain.epoch().unwrap();

        let (proposer_index, randao_reveal) = self.get_test_randao(slot, epoch).await;

        let (payload_type, metadata) = self
            .client
            .get_validator_blocks_v3::<E>(slot, &randao_reveal, None, Some(u64::MAX), None)
            .await
            .unwrap();
        Self::check_block_v3_metadata(&metadata, &payload_type);

        let payload: BlindedPayload<E> = match payload_type.data {
            ProduceBlockV3Response::Blinded(payload) => {
                payload.body().execution_payload().unwrap().into()
            }
            ProduceBlockV3Response::Full(_) => panic!("Expecting a blinded payload"),
        };

        let expected_fee_recipient = Address::from_low_u64_be(proposer_index);
        assert_eq!(payload.fee_recipient(), expected_fee_recipient);
        assert_eq!(payload.gas_limit(), DEFAULT_GAS_LIMIT);

        self
    }

    pub async fn test_payload_respects_registration(self) -> Self {
        let slot = self.chain.slot().unwrap();
        let epoch = self.chain.epoch().unwrap();

        let (proposer_index, randao_reveal) = self.get_test_randao(slot, epoch).await;

        let payload: BlindedPayload<E> = self
            .client
            .get_validator_blinded_blocks::<E>(slot, &randao_reveal, None)
            .await
            .unwrap()
            .into_data()
            .body()
            .execution_payload()
            .unwrap()
            .into();

        let expected_fee_recipient = Address::from_low_u64_be(proposer_index);
        assert_eq!(payload.fee_recipient(), expected_fee_recipient);
        assert_eq!(payload.gas_limit(), DEFAULT_GAS_LIMIT);

        // If this cache is empty, it indicates fallback was not used, so the payload came from the
        // mock builder.
        assert!(
            self.chain
                .execution_layer
                .as_ref()
                .unwrap()
                .get_payload_by_root(&payload.tree_hash_root())
                .is_none()
        );

        self
    }

    pub async fn test_payload_accepts_mutated_gas_limit(self) -> Self {
        // Mutate gas limit.
        let builder_limit = expected_gas_limit(
            DEFAULT_GAS_LIMIT,
            DEFAULT_GAS_LIMIT + 10_000_000,
            self.chain.spec.as_ref(),
        )
        .expect("calculate expected gas limit");
        self.mock_builder
            .as_ref()
            .unwrap()
            .add_operation(Operation::GasLimit(builder_limit as usize));

        let slot = self.chain.slot().unwrap();
        let epoch = self.chain.epoch().unwrap();

        let (proposer_index, randao_reveal) = self.get_test_randao(slot, epoch).await;

        let payload: BlindedPayload<E> = self
            .client
            .get_validator_blinded_blocks::<E>(slot, &randao_reveal, None)
            .await
            .unwrap()
            .into_data()
            .body()
            .execution_payload()
            .unwrap()
            .into();

        let expected_fee_recipient = Address::from_low_u64_be(proposer_index);
        assert_eq!(payload.fee_recipient(), expected_fee_recipient);
        assert_eq!(payload.gas_limit(), builder_limit);

        // This cache should not be populated because fallback should not have been used.
        assert!(
            self.chain
                .execution_layer
                .as_ref()
                .unwrap()
                .get_payload_by_root(&payload.tree_hash_root())
                .is_none()
        );
        // Another way is to check for the extra data of the mock builder
        assert_eq!(payload.extra_data(), mock_builder_extra_data::<E>());

        self
    }

    pub async fn test_builder_payload_rejected_when_gas_limit_incorrect(self) -> Self {
        self.test_post_validator_register_validator_higher_gas_limit()
            .await;

        // Mutate gas limit.
        self.mock_builder
            .as_ref()
            .unwrap()
            .add_operation(Operation::GasLimit(1));

        let slot = self.chain.slot().unwrap();
        let epoch = self.chain.epoch().unwrap();

        let (_, randao_reveal) = self.get_test_randao(slot, epoch).await;

        let payload: BlindedPayload<E> = self
            .client
            .get_validator_blinded_blocks::<E>(slot, &randao_reveal, None)
            .await
            .unwrap()
            .into_data()
            .body()
            .execution_payload()
            .unwrap()
            .into();

        // If this cache is populated, it indicates fallback to the local EE was correctly used.
        assert!(
            self.chain
                .execution_layer
                .as_ref()
                .unwrap()
                .get_payload_by_root(&payload.tree_hash_root())
                .is_some()
        );
        // another way is to check for the extra data of the local EE
        assert_eq!(payload.extra_data(), mock_el_extra_data::<E>());

        self
    }

    pub async fn test_payload_v3_accepts_mutated_gas_limit(self) -> Self {
        // Pre-Gloas endpoint test; post-Gloas block production is v4-only.
        if self.chain.spec.is_gloas_scheduled() {
            return self;
        }
        // Mutate gas limit.
        self.mock_builder
            .as_ref()
            .unwrap()
            .add_operation(Operation::GasLimit(DEFAULT_GAS_LIMIT as usize));

        let slot = self.chain.slot().unwrap();
        let epoch = self.chain.epoch().unwrap();

        let (proposer_index, randao_reveal) = self.get_test_randao(slot, epoch).await;

        let (payload_type, metadata) = self
            .client
            .get_validator_blocks_v3::<E>(slot, &randao_reveal, None, None, None)
            .await
            .unwrap();
        Self::check_block_v3_metadata(&metadata, &payload_type);

        let payload: BlindedPayload<E> = match payload_type.data {
            ProduceBlockV3Response::Blinded(payload) => {
                payload.body().execution_payload().unwrap().into()
            }
            ProduceBlockV3Response::Full(_) => panic!("Expecting a blinded payload"),
        };

        let expected_fee_recipient = Address::from_low_u64_be(proposer_index);
        assert_eq!(payload.fee_recipient(), expected_fee_recipient);
        assert_eq!(payload.gas_limit(), DEFAULT_GAS_LIMIT);

        self
    }

    pub async fn test_payload_accepts_changed_fee_recipient(self) -> Self {
        let test_fee_recipient = "0x4242424242424242424242424242424242424242"
            .parse::<Address>()
            .unwrap();

        // Mutate fee recipient.
        self.mock_builder
            .as_ref()
            .unwrap()
            .add_operation(Operation::FeeRecipient(test_fee_recipient));

        let slot = self.chain.slot().unwrap();
        let epoch = self.chain.epoch().unwrap();

        let (_, randao_reveal) = self.get_test_randao(slot, epoch).await;

        let payload: BlindedPayload<E> = self
            .client
            .get_validator_blinded_blocks::<E>(slot, &randao_reveal, None)
            .await
            .unwrap()
            .into_data()
            .body()
            .execution_payload()
            .unwrap()
            .into();

        assert_eq!(payload.fee_recipient(), test_fee_recipient);

        // This cache should not be populated because fallback should not have been used.
        assert!(
            self.chain
                .execution_layer
                .as_ref()
                .unwrap()
                .get_payload_by_root(&payload.tree_hash_root())
                .is_none()
        );
        // Another way is to check for the extra data of the mock builder
        assert_eq!(payload.extra_data(), mock_builder_extra_data::<E>());

        self
    }

    pub async fn test_payload_v3_accepts_changed_fee_recipient(self) -> Self {
        // Pre-Gloas endpoint test; post-Gloas block production is v4-only.
        if self.chain.spec.is_gloas_scheduled() {
            return self;
        }
        let test_fee_recipient = "0x4242424242424242424242424242424242424242"
            .parse::<Address>()
            .unwrap();

        // Mutate fee recipient.
        self.mock_builder
            .as_ref()
            .unwrap()
            .add_operation(Operation::FeeRecipient(test_fee_recipient));

        let slot = self.chain.slot().unwrap();
        let epoch = self.chain.epoch().unwrap();

        let (_, randao_reveal) = self.get_test_randao(slot, epoch).await;

        let (payload_type, metadata) = self
            .client
            .get_validator_blocks_v3::<E>(slot, &randao_reveal, None, None, None)
            .await
            .unwrap();
        Self::check_block_v3_metadata(&metadata, &payload_type);

        let payload: BlindedPayload<E> = match payload_type.data {
            ProduceBlockV3Response::Blinded(payload) => {
                payload.body().execution_payload().unwrap().into()
            }
            ProduceBlockV3Response::Full(_) => panic!("Expecting a blinded payload"),
        };

        assert_eq!(payload.fee_recipient(), test_fee_recipient);

        self
    }

    pub async fn test_payload_rejects_invalid_parent_hash(self) -> Self {
        let invalid_parent_hash =
            "0x4242424242424242424242424242424242424242424242424242424242424242"
                .parse::<Hash256>()
                .unwrap();

        // Mutate parent hash.
        self.mock_builder
            .as_ref()
            .unwrap()
            .add_operation(Operation::ParentHash(invalid_parent_hash));

        let slot = self.chain.slot().unwrap();
        let epoch = self.chain.epoch().unwrap();
        let expected_parent_hash = self
            .chain
            .head_snapshot()
            .beacon_state
            .latest_execution_payload_header()
            .unwrap()
            .block_hash();

        let (_, randao_reveal) = self.get_test_randao(slot, epoch).await;

        let payload: BlindedPayload<E> = self
            .client
            .get_validator_blinded_blocks::<E>(slot, &randao_reveal, None)
            .await
            .unwrap()
            .into_data()
            .body()
            .execution_payload()
            .unwrap()
            .into();

        assert_eq!(payload.parent_hash(), expected_parent_hash);

        // If this cache is populated, it indicates fallback to the local EE was correctly used.
        assert!(
            self.chain
                .execution_layer
                .as_ref()
                .unwrap()
                .get_payload_by_root(&payload.tree_hash_root())
                .is_some()
        );
        // another way is to check for the extra data of the local EE
        assert_eq!(payload.extra_data(), mock_el_extra_data::<E>());

        self
    }

    pub async fn test_payload_v3_rejects_invalid_parent_hash(self) -> Self {
        // Pre-Gloas endpoint test; post-Gloas block production is v4-only.
        if self.chain.spec.is_gloas_scheduled() {
            return self;
        }
        let invalid_parent_hash =
            "0x4242424242424242424242424242424242424242424242424242424242424242"
                .parse::<Hash256>()
                .unwrap();

        // Mutate parent hash.
        self.mock_builder
            .as_ref()
            .unwrap()
            .add_operation(Operation::ParentHash(invalid_parent_hash));

        let slot = self.chain.slot().unwrap();
        let epoch = self.chain.epoch().unwrap();
        let expected_parent_hash = self
            .chain
            .head_snapshot()
            .beacon_state
            .latest_execution_payload_header()
            .unwrap()
            .block_hash();

        let (_, randao_reveal) = self.get_test_randao(slot, epoch).await;

        let (payload_type, metadata) = self
            .client
            .get_validator_blocks_v3::<E>(slot, &randao_reveal, None, None, None)
            .await
            .unwrap();
        Self::check_block_v3_metadata(&metadata, &payload_type);

        let payload: FullPayload<E> = match payload_type.data {
            ProduceBlockV3Response::Full(payload) => {
                payload.block().body().execution_payload().unwrap().into()
            }
            ProduceBlockV3Response::Blinded(_) => panic!("Expecting a blinded payload"),
        };

        assert_eq!(payload.parent_hash(), expected_parent_hash);

        self
    }

    pub async fn test_payload_rejects_invalid_prev_randao(self) -> Self {
        let invalid_prev_randao =
            "0x4242424242424242424242424242424242424242424242424242424242424242"
                .parse::<Hash256>()
                .unwrap();

        // Mutate prev randao.
        self.mock_builder
            .as_ref()
            .unwrap()
            .add_operation(Operation::PrevRandao(invalid_prev_randao));

        let slot = self.chain.slot().unwrap();
        let epoch = self.chain.epoch().unwrap();
        let expected_prev_randao = self
            .chain
            .canonical_head
            .cached_head()
            .head_random()
            .unwrap();
        let (_, randao_reveal) = self.get_test_randao(slot, epoch).await;

        let payload: BlindedPayload<E> = self
            .client
            .get_validator_blinded_blocks::<E>(slot, &randao_reveal, None)
            .await
            .unwrap()
            .into_data()
            .body()
            .execution_payload()
            .unwrap()
            .into();

        assert_eq!(payload.prev_randao(), expected_prev_randao);

        // If this cache is populated, it indicates fallback to the local EE was correctly used.
        assert!(
            self.chain
                .execution_layer
                .as_ref()
                .unwrap()
                .get_payload_by_root(&payload.tree_hash_root())
                .is_some()
        );
        // another way is to check for the extra data of the local EE
        assert_eq!(payload.extra_data(), mock_el_extra_data::<E>());

        self
    }

    pub async fn test_payload_v3_rejects_invalid_prev_randao(self) -> Self {
        // Pre-Gloas endpoint test; post-Gloas block production is v4-only.
        if self.chain.spec.is_gloas_scheduled() {
            return self;
        }
        let invalid_prev_randao =
            "0x4242424242424242424242424242424242424242424242424242424242424242"
                .parse::<Hash256>()
                .unwrap();

        // Mutate prev randao.
        self.mock_builder
            .as_ref()
            .unwrap()
            .add_operation(Operation::PrevRandao(invalid_prev_randao));

        let slot = self.chain.slot().unwrap();
        let epoch = self.chain.epoch().unwrap();
        let expected_prev_randao = self
            .chain
            .canonical_head
            .cached_head()
            .head_random()
            .unwrap();
        let (_, randao_reveal) = self.get_test_randao(slot, epoch).await;

        let (payload_type, metadata) = self
            .client
            .get_validator_blocks_v3::<E>(slot, &randao_reveal, None, None, None)
            .await
            .unwrap();
        Self::check_block_v3_metadata(&metadata, &payload_type);

        let payload: FullPayload<E> = match payload_type.data {
            ProduceBlockV3Response::Full(payload) => {
                payload.block().body().execution_payload().unwrap().into()
            }
            ProduceBlockV3Response::Blinded(_) => panic!("Expecting a full payload"),
        };

        assert_eq!(payload.prev_randao(), expected_prev_randao);

        self
    }

    pub async fn test_payload_rejects_invalid_block_number(self) -> Self {
        let invalid_block_number = 2;

        // Mutate block number.
        self.mock_builder
            .as_ref()
            .unwrap()
            .add_operation(Operation::BlockNumber(invalid_block_number));

        let slot = self.chain.slot().unwrap();
        let epoch = self.chain.epoch().unwrap();
        let expected_block_number = self
            .chain
            .head_snapshot()
            .beacon_state
            .latest_execution_payload_header()
            .unwrap()
            .block_number()
            + 1;

        let (_, randao_reveal) = self.get_test_randao(slot, epoch).await;

        let payload: BlindedPayload<E> = self
            .client
            .get_validator_blinded_blocks::<E>(slot, &randao_reveal, None)
            .await
            .unwrap()
            .into_data()
            .body()
            .execution_payload()
            .unwrap()
            .into();

        assert_eq!(payload.block_number(), expected_block_number);

        // If this cache is populated, it indicates fallback to the local EE was correctly used.
        assert!(
            self.chain
                .execution_layer
                .as_ref()
                .unwrap()
                .get_payload_by_root(&payload.tree_hash_root())
                .is_some()
        );
        // another way is to check for the extra data of the local EE
        assert_eq!(payload.extra_data(), mock_el_extra_data::<E>());

        self
    }

    pub async fn test_payload_v3_rejects_invalid_block_number(self) -> Self {
        // Pre-Gloas endpoint test; post-Gloas block production is v4-only.
        if self.chain.spec.is_gloas_scheduled() {
            return self;
        }
        let invalid_block_number = 2;

        // Mutate block number.
        self.mock_builder
            .as_ref()
            .unwrap()
            .add_operation(Operation::BlockNumber(invalid_block_number));

        let slot = self.chain.slot().unwrap();
        let epoch = self.chain.epoch().unwrap();
        let expected_block_number = self
            .chain
            .head_snapshot()
            .beacon_state
            .latest_execution_payload_header()
            .unwrap()
            .block_number()
            + 1;

        let (_, randao_reveal) = self.get_test_randao(slot, epoch).await;

        let (payload_type, metadata) = self
            .client
            .get_validator_blocks_v3::<E>(slot, &randao_reveal, None, None, None)
            .await
            .unwrap();
        Self::check_block_v3_metadata(&metadata, &payload_type);

        let payload: FullPayload<E> = match payload_type.data {
            ProduceBlockV3Response::Full(payload) => {
                payload.block().body().execution_payload().unwrap().into()
            }
            ProduceBlockV3Response::Blinded(_) => panic!("Expecting a full payload"),
        };

        assert_eq!(payload.block_number(), expected_block_number);

        self
    }

    pub async fn test_payload_rejects_invalid_timestamp(self) -> Self {
        let invalid_timestamp = 2;

        // Mutate timestamp.
        self.mock_builder
            .as_ref()
            .unwrap()
            .add_operation(Operation::Timestamp(invalid_timestamp));

        let slot = self.chain.slot().unwrap();
        let epoch = self.chain.epoch().unwrap();
        let min_expected_timestamp = self
            .chain
            .head_snapshot()
            .beacon_state
            .latest_execution_payload_header()
            .unwrap()
            .timestamp();

        let (_, randao_reveal) = self.get_test_randao(slot, epoch).await;

        let payload: BlindedPayload<E> = self
            .client
            .get_validator_blinded_blocks::<E>(slot, &randao_reveal, None)
            .await
            .unwrap()
            .into_data()
            .body()
            .execution_payload()
            .unwrap()
            .into();

        assert!(payload.timestamp() > min_expected_timestamp);

        // If this cache is populated, it indicates fallback to the local EE was correctly used.
        assert!(
            self.chain
                .execution_layer
                .as_ref()
                .unwrap()
                .get_payload_by_root(&payload.tree_hash_root())
                .is_some()
        );
        // another way is to check for the extra data of the local EE
        assert_eq!(payload.extra_data(), mock_el_extra_data::<E>());

        self
    }

    pub async fn test_payload_v3_rejects_invalid_timestamp(self) -> Self {
        // Pre-Gloas endpoint test; post-Gloas block production is v4-only.
        if self.chain.spec.is_gloas_scheduled() {
            return self;
        }
        let invalid_timestamp = 2;

        // Mutate timestamp.
        self.mock_builder
            .as_ref()
            .unwrap()
            .add_operation(Operation::Timestamp(invalid_timestamp));

        let slot = self.chain.slot().unwrap();
        let epoch = self.chain.epoch().unwrap();
        let min_expected_timestamp = self
            .chain
            .head_snapshot()
            .beacon_state
            .latest_execution_payload_header()
            .unwrap()
            .timestamp();

        let (_, randao_reveal) = self.get_test_randao(slot, epoch).await;

        let (payload_type, metadata) = self
            .client
            .get_validator_blocks_v3::<E>(slot, &randao_reveal, None, None, None)
            .await
            .unwrap();
        Self::check_block_v3_metadata(&metadata, &payload_type);

        let payload: FullPayload<E> = match payload_type.data {
            ProduceBlockV3Response::Full(payload) => {
                payload.block().body().execution_payload().unwrap().into()
            }
            ProduceBlockV3Response::Blinded(_) => panic!("Expecting a blinded payload"),
        };

        assert!(payload.timestamp() > min_expected_timestamp);

        self
    }

    pub async fn test_payload_rejects_invalid_signature(self) -> Self {
        self.mock_builder.as_ref().unwrap().invalid_signatures();

        let slot = self.chain.slot().unwrap();
        let epoch = self.chain.epoch().unwrap();

        let (_, randao_reveal) = self.get_test_randao(slot, epoch).await;

        let payload: BlindedPayload<E> = self
            .client
            .get_validator_blinded_blocks::<E>(slot, &randao_reveal, None)
            .await
            .unwrap()
            .into_data()
            .body()
            .execution_payload()
            .unwrap()
            .into();

        // If this cache is populated, it indicates fallback to the local EE was correctly used.
        assert!(
            self.chain
                .execution_layer
                .as_ref()
                .unwrap()
                .get_payload_by_root(&payload.tree_hash_root())
                .is_some()
        );
        // another way is to check for the extra data of the local EE
        assert_eq!(payload.extra_data(), mock_el_extra_data::<E>());

        self
    }

    pub async fn test_payload_v3_rejects_invalid_signature(self) -> Self {
        // Pre-Gloas endpoint test; post-Gloas block production is v4-only.
        if self.chain.spec.is_gloas_scheduled() {
            return self;
        }
        self.mock_builder.as_ref().unwrap().invalid_signatures();

        let slot = self.chain.slot().unwrap();
        let epoch = self.chain.epoch().unwrap();

        let (_, randao_reveal) = self.get_test_randao(slot, epoch).await;

        let (payload_type, metadata) = self
            .client
            .get_validator_blocks_v3::<E>(slot, &randao_reveal, None, None, None)
            .await
            .unwrap();
        Self::check_block_v3_metadata(&metadata, &payload_type);

        match payload_type.data {
            ProduceBlockV3Response::Full(_) => (),
            ProduceBlockV3Response::Blinded(_) => panic!("Expecting a full payload"),
        };

        self
    }

    pub async fn test_builder_chain_health_skips(self) -> Self {
        let slot = self.chain.slot().unwrap();

        // Since we are proposing this slot, start the count from the previous slot.
        let prev_slot = slot - Slot::new(1);
        let head_slot = self.chain.canonical_head.cached_head().head_slot();
        let epoch = self.chain.epoch().unwrap();

        // Inclusive here to make sure we advance one slot past the threshold.
        for _ in (prev_slot - head_slot).as_usize()..=self.chain.config.builder_fallback_skips {
            self.harness.advance_slot();
        }

        let (_, randao_reveal) = self.get_test_randao(slot, epoch).await;

        let payload: BlindedPayload<E> = self
            .client
            .get_validator_blinded_blocks::<E>(slot, &randao_reveal, None)
            .await
            .unwrap()
            .into_data()
            .body()
            .execution_payload()
            .unwrap()
            .into();

        // If this cache is populated, it indicates fallback to the local EE was correctly used.
        assert!(
            self.chain
                .execution_layer
                .as_ref()
                .unwrap()
                .get_payload_by_root(&payload.tree_hash_root())
                .is_some()
        );
        // another way is to check for the extra data of the local EE
        assert_eq!(payload.extra_data(), mock_el_extra_data::<E>());

        self
    }

    pub async fn test_builder_v3_chain_health_skips(self) -> Self {
        // Pre-Gloas endpoint test; post-Gloas block production is v4-only.
        if self.chain.spec.is_gloas_scheduled() {
            return self;
        }
        let slot = self.chain.slot().unwrap();

        // Since we are proposing this slot, start the count from the previous slot.
        let prev_slot = slot - Slot::new(1);
        let head_slot = self.chain.canonical_head.cached_head().head_slot();
        let epoch = self.chain.epoch().unwrap();

        // Inclusive here to make sure we advance one slot past the threshold.
        for _ in (prev_slot - head_slot).as_usize()..=self.chain.config.builder_fallback_skips {
            self.harness.advance_slot();
        }

        let (_, randao_reveal) = self.get_test_randao(slot, epoch).await;

        let (payload_type, metadata) = self
            .client
            .get_validator_blocks_v3::<E>(slot, &randao_reveal, None, None, None)
            .await
            .unwrap();
        Self::check_block_v3_metadata(&metadata, &payload_type);

        match payload_type.data {
            ProduceBlockV3Response::Full(_) => (),
            ProduceBlockV3Response::Blinded(_) => panic!("Expecting a full payload"),
        };

        self
    }

    pub async fn test_builder_chain_health_skips_per_epoch(self) -> Self {
        // Fill an epoch with `builder_fallback_skips_per_epoch` skip slots.
        for i in 0..E::slots_per_epoch() {
            if i == 0 || i as usize > self.chain.config.builder_fallback_skips_per_epoch {
                self.harness
                    .extend_chain(
                        1,
                        BlockStrategy::OnCanonicalHead,
                        AttestationStrategy::AllValidators,
                    )
                    .await;
            }
            self.harness.advance_slot();
        }

        let next_slot = self.chain.slot().unwrap();

        let (_, randao_reveal) = self
            .get_test_randao(next_slot, next_slot.epoch(E::slots_per_epoch()))
            .await;

        let payload: BlindedPayload<E> = self
            .client
            .get_validator_blinded_blocks::<E>(next_slot, &randao_reveal, None)
            .await
            .unwrap()
            .into_data()
            .body()
            .execution_payload()
            .unwrap()
            .into();

        // This cache should not be populated because fallback should not have been used.
        assert!(
            self.chain
                .execution_layer
                .as_ref()
                .unwrap()
                .get_payload_by_root(&payload.tree_hash_root())
                .is_none()
        );
        // Another way is to check for the extra data of the mock builder
        assert_eq!(payload.extra_data(), mock_builder_extra_data::<E>());

        // Without proposing, advance into the next slot, this should make us cross the threshold
        // number of skips, causing us to use the fallback.
        self.harness.advance_slot();
        let next_slot = self.chain.slot().unwrap();

        let (_, randao_reveal) = self
            .get_test_randao(next_slot, next_slot.epoch(E::slots_per_epoch()))
            .await;

        let payload: BlindedPayload<E> = self
            .client
            .get_validator_blinded_blocks::<E>(next_slot, &randao_reveal, None)
            .await
            .unwrap()
            .into_data()
            .body()
            .execution_payload()
            .unwrap()
            .into();

        // If this cache is populated, it indicates fallback to the local EE was correctly used.
        assert!(
            self.chain
                .execution_layer
                .as_ref()
                .unwrap()
                .get_payload_by_root(&payload.tree_hash_root())
                .is_some()
        );
        // another way is to check for the extra data of the local EE
        assert_eq!(payload.extra_data(), mock_el_extra_data::<E>());

        self
    }

    pub async fn test_builder_v3_chain_health_skips_per_epoch(self) -> Self {
        // Pre-Gloas endpoint test; post-Gloas block production is v4-only.
        if self.chain.spec.is_gloas_scheduled() {
            return self;
        }
        // Fill an epoch with `builder_fallback_skips_per_epoch` skip slots.
        for i in 0..E::slots_per_epoch() {
            if i == 0 || i as usize > self.chain.config.builder_fallback_skips_per_epoch {
                self.harness
                    .extend_chain(
                        1,
                        BlockStrategy::OnCanonicalHead,
                        AttestationStrategy::AllValidators,
                    )
                    .await;
            }
            self.harness.advance_slot();
        }

        let next_slot = self.chain.slot().unwrap();

        let (_, randao_reveal) = self
            .get_test_randao(next_slot, next_slot.epoch(E::slots_per_epoch()))
            .await;

        let (payload_type, metadata) = self
            .client
            .get_validator_blocks_v3::<E>(next_slot, &randao_reveal, None, None, None)
            .await
            .unwrap();
        Self::check_block_v3_metadata(&metadata, &payload_type);

        match payload_type.data {
            ProduceBlockV3Response::Blinded(_) => (),
            ProduceBlockV3Response::Full(_) => panic!("Expecting a blinded payload"),
        };

        // Without proposing, advance into the next slot, this should make us cross the threshold
        // number of skips, causing us to use the fallback.
        self.harness.advance_slot();
        let next_slot = self.chain.slot().unwrap();

        let (_, randao_reveal) = self
            .get_test_randao(next_slot, next_slot.epoch(E::slots_per_epoch()))
            .await;

        let (payload_type, metadata) = self
            .client
            .get_validator_blocks_v3::<E>(next_slot, &randao_reveal, None, None, None)
            .await
            .unwrap();
        Self::check_block_v3_metadata(&metadata, &payload_type);

        match payload_type.data {
            ProduceBlockV3Response::Full(_) => (),
            ProduceBlockV3Response::Blinded(_) => panic!("Expecting a full payload"),
        };

        self
    }

    pub async fn test_builder_chain_health_epochs_since_finalization(self) -> Self {
        let skips = E::slots_per_epoch()
            * self.chain.config.builder_fallback_epochs_since_finalization as u64;

        for _ in 0..skips {
            self.harness.advance_slot();
        }

        // Fill the next epoch with blocks, should be enough to justify, not finalize.
        for _ in 0..E::slots_per_epoch() {
            self.harness
                .extend_chain(
                    1,
                    BlockStrategy::OnCanonicalHead,
                    AttestationStrategy::AllValidators,
                )
                .await;
            self.harness.advance_slot();
        }

        let next_slot = self.chain.slot().unwrap();

        let (_, randao_reveal) = self
            .get_test_randao(next_slot, next_slot.epoch(E::slots_per_epoch()))
            .await;

        let payload: BlindedPayload<E> = self
            .client
            .get_validator_blinded_blocks::<E>(next_slot, &randao_reveal, None)
            .await
            .unwrap()
            .into_data()
            .body()
            .execution_payload()
            .unwrap()
            .into();

        // If this cache is populated, it indicates fallback to the local EE was correctly used.
        assert!(
            self.chain
                .execution_layer
                .as_ref()
                .unwrap()
                .get_payload_by_root(&payload.tree_hash_root())
                .is_some()
        );
        // another way is to check for the extra data of the local EE
        assert_eq!(payload.extra_data(), mock_el_extra_data::<E>());

        // Fill another epoch with blocks, should be enough to finalize. (Sneaky plus 1 because this
        // scenario starts at an epoch boundary).
        for _ in 0..E::slots_per_epoch() + 1 {
            self.harness
                .extend_chain(
                    1,
                    BlockStrategy::OnCanonicalHead,
                    AttestationStrategy::AllValidators,
                )
                .await;
            self.harness.advance_slot();
        }

        let next_slot = self.chain.slot().unwrap();

        let (_, randao_reveal) = self
            .get_test_randao(next_slot, next_slot.epoch(E::slots_per_epoch()))
            .await;

        let payload: BlindedPayload<E> = self
            .client
            .get_validator_blinded_blocks::<E>(next_slot, &randao_reveal, None)
            .await
            .unwrap()
            .into_data()
            .body()
            .execution_payload()
            .unwrap()
            .into();

        // This cache should not be populated because fallback should not have been used.
        assert!(
            self.chain
                .execution_layer
                .as_ref()
                .unwrap()
                .get_payload_by_root(&payload.tree_hash_root())
                .is_none()
        );
        // Another way is to check for the extra data of the mock builder
        assert_eq!(payload.extra_data(), mock_builder_extra_data::<E>());

        self
    }

    pub async fn test_builder_v3_chain_health_epochs_since_finalization(self) -> Self {
        // Pre-Gloas endpoint test; post-Gloas block production is v4-only.
        if self.chain.spec.is_gloas_scheduled() {
            return self;
        }
        let skips = E::slots_per_epoch()
            * self.chain.config.builder_fallback_epochs_since_finalization as u64;

        for _ in 0..skips {
            self.harness.advance_slot();
        }

        // Fill the next epoch with blocks, should be enough to justify, not finalize.
        for _ in 0..E::slots_per_epoch() {
            self.harness
                .extend_chain(
                    1,
                    BlockStrategy::OnCanonicalHead,
                    AttestationStrategy::AllValidators,
                )
                .await;
            self.harness.advance_slot();
        }

        let next_slot = self.chain.slot().unwrap();

        let (_, randao_reveal) = self
            .get_test_randao(next_slot, next_slot.epoch(E::slots_per_epoch()))
            .await;

        let (payload_type, metadata) = self
            .client
            .get_validator_blocks_v3::<E>(next_slot, &randao_reveal, None, None, None)
            .await
            .unwrap();
        Self::check_block_v3_metadata(&metadata, &payload_type);

        match payload_type.data {
            ProduceBlockV3Response::Full(_) => (),
            ProduceBlockV3Response::Blinded(_) => panic!("Expecting a full payload"),
        };

        // Fill another epoch with blocks, should be enough to finalize. (Sneaky plus 1 because this
        // scenario starts at an epoch boundary).
        for _ in 0..E::slots_per_epoch() + 1 {
            self.harness
                .extend_chain(
                    1,
                    BlockStrategy::OnCanonicalHead,
                    AttestationStrategy::AllValidators,
                )
                .await;
            self.harness.advance_slot();
        }

        let next_slot = self.chain.slot().unwrap();

        let (_, randao_reveal) = self
            .get_test_randao(next_slot, next_slot.epoch(E::slots_per_epoch()))
            .await;

        let (payload_type, metadata) = self
            .client
            .get_validator_blocks_v3::<E>(next_slot, &randao_reveal, None, None, None)
            .await
            .unwrap();
        Self::check_block_v3_metadata(&metadata, &payload_type);

        match payload_type.data {
            ProduceBlockV3Response::Blinded(_) => (),
            ProduceBlockV3Response::Full(_) => panic!("Expecting a blinded payload"),
        };

        self
    }

    pub async fn test_builder_chain_health_optimistic_head(self) -> Self {
        // Make sure the next payload verification will return optimistic before advancing the chain.
        self.harness.mock_execution_layer.as_ref().inspect(|el| {
            el.server.all_payloads_syncing(true);
        });
        self.harness
            .extend_chain(
                1,
                BlockStrategy::OnCanonicalHead,
                AttestationStrategy::AllValidators,
            )
            .await;
        self.harness.advance_slot();

        let slot = self.chain.slot().unwrap();
        let epoch = self.chain.epoch().unwrap();

        let (proposer_index, randao_reveal) = self.get_test_randao(slot, epoch).await;

        let payload: BlindedPayload<E> = self
            .client
            .get_validator_blinded_blocks::<E>(slot, &randao_reveal, None)
            .await
            .unwrap()
            .into_data()
            .body()
            .execution_payload()
            .unwrap()
            .into();

        let expected_fee_recipient = Address::from_low_u64_be(proposer_index);
        assert_eq!(payload.fee_recipient(), expected_fee_recipient);

        // If this cache is populated, it indicates fallback to the local EE was correctly used.
        assert!(
            self.chain
                .execution_layer
                .as_ref()
                .unwrap()
                .get_payload_by_root(&payload.tree_hash_root())
                .is_some()
        );
        // another way is to check for the extra data of the local EE
        assert_eq!(payload.extra_data(), mock_el_extra_data::<E>());

        self
    }

    pub async fn test_builder_v3_chain_health_optimistic_head(self) -> Self {
        // Pre-Gloas endpoint test; post-Gloas block production is v4-only.
        if self.chain.spec.is_gloas_scheduled() {
            return self;
        }
        // Make sure the next payload verification will return optimistic before advancing the chain.
        self.harness.mock_execution_layer.as_ref().inspect(|el| {
            el.server.all_payloads_syncing(true);
        });
        self.harness
            .extend_chain(
                1,
                BlockStrategy::OnCanonicalHead,
                AttestationStrategy::AllValidators,
            )
            .await;
        self.harness.advance_slot();

        let slot = self.chain.slot().unwrap();
        let epoch = self.chain.epoch().unwrap();

        let (proposer_index, randao_reveal) = self.get_test_randao(slot, epoch).await;

        let (payload_type, metadata) = self
            .client
            .get_validator_blocks_v3::<E>(slot, &randao_reveal, None, None, None)
            .await
            .unwrap();
        Self::check_block_v3_metadata(&metadata, &payload_type);

        let payload: FullPayload<E> = match payload_type.data {
            ProduceBlockV3Response::Full(payload) => {
                payload.block().body().execution_payload().unwrap().into()
            }
            ProduceBlockV3Response::Blinded(_) => panic!("Expecting a full payload"),
        };

        let expected_fee_recipient = Address::from_low_u64_be(proposer_index);
        assert_eq!(payload.fee_recipient(), expected_fee_recipient);

        self
    }

    pub async fn test_builder_payload_chosen_when_more_profitable(self) -> Self {
        // Mutate value.
        self.mock_builder
            .as_ref()
            .unwrap()
            .add_operation(Operation::Value(Uint256::from(
                DEFAULT_MOCK_EL_PAYLOAD_VALUE_WEI + 1,
            )));

        let slot = self.chain.slot().unwrap();
        let epoch = self.chain.epoch().unwrap();

        let (_, randao_reveal) = self.get_test_randao(slot, epoch).await;

        let payload: BlindedPayload<E> = self
            .client
            .get_validator_blinded_blocks::<E>(slot, &randao_reveal, None)
            .await
            .unwrap()
            .into_data()
            .body()
            .execution_payload()
            .unwrap()
            .into();

        // The builder's payload should've been chosen, so this cache should not be populated
        assert!(
            self.chain
                .execution_layer
                .as_ref()
                .unwrap()
                .get_payload_by_root(&payload.tree_hash_root())
                .is_none()
        );
        // Another way is to check for the extra data of the mock builder
        assert_eq!(payload.extra_data(), mock_builder_extra_data::<E>());

        self
    }

    pub async fn test_builder_payload_v3_chosen_when_more_profitable(self) -> Self {
        // Pre-Gloas endpoint test; post-Gloas block production is v4-only.
        if self.chain.spec.is_gloas_scheduled() {
            return self;
        }
        // Mutate value.
        self.mock_builder
            .as_ref()
            .unwrap()
            .add_operation(Operation::Value(Uint256::from(
                DEFAULT_MOCK_EL_PAYLOAD_VALUE_WEI + 1,
            )));

        let slot = self.chain.slot().unwrap();
        let epoch = self.chain.epoch().unwrap();

        let (_, randao_reveal) = self.get_test_randao(slot, epoch).await;

        let (payload_type, metadata) = self
            .client
            .get_validator_blocks_v3::<E>(slot, &randao_reveal, None, None, None)
            .await
            .unwrap();
        Self::check_block_v3_metadata(&metadata, &payload_type);

        match payload_type.data {
            ProduceBlockV3Response::Blinded(_) => (),
            ProduceBlockV3Response::Full(_) => panic!("Expecting a blinded payload"),
        };

        self
    }

    pub async fn test_local_payload_chosen_when_equally_profitable(self) -> Self {
        // Mutate value.
        self.mock_builder
            .as_ref()
            .unwrap()
            .add_operation(Operation::Value(Uint256::from(
                DEFAULT_MOCK_EL_PAYLOAD_VALUE_WEI,
            )));

        let slot = self.chain.slot().unwrap();
        let epoch = self.chain.epoch().unwrap();

        let (_, randao_reveal) = self.get_test_randao(slot, epoch).await;

        let payload: BlindedPayload<E> = self
            .client
            .get_validator_blinded_blocks::<E>(slot, &randao_reveal, None)
            .await
            .unwrap()
            .into_data()
            .body()
            .execution_payload()
            .unwrap()
            .into();

        // The local payload should've been chosen, so this cache should be populated
        assert!(
            self.chain
                .execution_layer
                .as_ref()
                .unwrap()
                .get_payload_by_root(&payload.tree_hash_root())
                .is_some()
        );
        // another way is to check for the extra data of the local EE
        assert_eq!(payload.extra_data(), mock_el_extra_data::<E>());

        self
    }

    pub async fn test_local_payload_v3_chosen_when_equally_profitable(self) -> Self {
        // Pre-Gloas endpoint test; post-Gloas block production is v4-only.
        if self.chain.spec.is_gloas_scheduled() {
            return self;
        }
        // Mutate value.
        self.mock_builder
            .as_ref()
            .unwrap()
            .add_operation(Operation::Value(Uint256::from(
                DEFAULT_MOCK_EL_PAYLOAD_VALUE_WEI,
            )));

        let slot = self.chain.slot().unwrap();
        let epoch = self.chain.epoch().unwrap();

        let (_, randao_reveal) = self.get_test_randao(slot, epoch).await;

        let (payload_type, metadata) = self
            .client
            .get_validator_blocks_v3::<E>(slot, &randao_reveal, None, None, None)
            .await
            .unwrap();
        Self::check_block_v3_metadata(&metadata, &payload_type);

        match payload_type.data {
            ProduceBlockV3Response::Full(_) => (),
            ProduceBlockV3Response::Blinded(_) => panic!("Expecting a full payload"),
        };

        self
    }

    pub async fn test_local_payload_chosen_when_more_profitable(self) -> Self {
        // Mutate value.
        self.mock_builder
            .as_ref()
            .unwrap()
            .add_operation(Operation::Value(Uint256::from(
                DEFAULT_MOCK_EL_PAYLOAD_VALUE_WEI - 1,
            )));

        let slot = self.chain.slot().unwrap();
        let epoch = self.chain.epoch().unwrap();

        let (_, randao_reveal) = self.get_test_randao(slot, epoch).await;

        let payload: BlindedPayload<E> = self
            .client
            .get_validator_blinded_blocks::<E>(slot, &randao_reveal, None)
            .await
            .unwrap()
            .into_data()
            .body()
            .execution_payload()
            .unwrap()
            .into();

        // The local payload should've been chosen, so this cache should be populated
        assert!(
            self.chain
                .execution_layer
                .as_ref()
                .unwrap()
                .get_payload_by_root(&payload.tree_hash_root())
                .is_some()
        );
        // another way is to check for the extra data of the local EE
        assert_eq!(payload.extra_data(), mock_el_extra_data::<E>());

        self
    }

    pub async fn test_local_payload_v3_chosen_when_more_profitable(self) -> Self {
        // Pre-Gloas endpoint test; post-Gloas block production is v4-only.
        if self.chain.spec.is_gloas_scheduled() {
            return self;
        }
        // Mutate value.
        self.mock_builder
            .as_ref()
            .unwrap()
            .add_operation(Operation::Value(Uint256::from(
                DEFAULT_MOCK_EL_PAYLOAD_VALUE_WEI - 1,
            )));

        let slot = self.chain.slot().unwrap();
        let epoch = self.chain.epoch().unwrap();

        let (_, randao_reveal) = self.get_test_randao(slot, epoch).await;

        let (payload_type, metadata) = self
            .client
            .get_validator_blocks_v3::<E>(slot, &randao_reveal, None, None, None)
            .await
            .unwrap();
        Self::check_block_v3_metadata(&metadata, &payload_type);

        match payload_type.data {
            ProduceBlockV3Response::Full(_) => (),
            ProduceBlockV3Response::Blinded(_) => panic!("Expecting a full payload"),
        };

        self
    }

    pub async fn test_builder_works_post_capella(self) -> Self {
        // Ensure builder payload is chosen
        self.mock_builder
            .as_ref()
            .unwrap()
            .add_operation(Operation::Value(Uint256::from(
                DEFAULT_MOCK_EL_PAYLOAD_VALUE_WEI + 1,
            )));

        let slot = self.chain.slot().unwrap();
        let epoch = self.chain.epoch().unwrap();
        let (_, randao_reveal) = self.get_test_randao(slot, epoch).await;

        let payload: BlindedPayload<E> = self
            .client
            .get_validator_blinded_blocks::<E>(slot, &randao_reveal, None)
            .await
            .unwrap()
            .into_data()
            .body()
            .execution_payload()
            .unwrap()
            .into();

        // The builder's payload should've been chosen, so this cache should not be populated
        assert!(
            self.chain
                .execution_layer
                .as_ref()
                .unwrap()
                .get_payload_by_root(&payload.tree_hash_root())
                .is_none()
        );
        // Another way is to check for the extra data of the mock builder
        assert_eq!(payload.extra_data(), mock_builder_extra_data::<E>());

        self
    }

    pub async fn test_builder_works_post_deneb(self) -> Self {
        // Pre-Gloas endpoint test; post-Gloas block production is v4-only.
        if self.chain.spec.is_gloas_scheduled() {
            return self;
        }
        // Ensure builder payload is chosen
        self.mock_builder
            .as_ref()
            .unwrap()
            .add_operation(Operation::Value(Uint256::from(
                DEFAULT_MOCK_EL_PAYLOAD_VALUE_WEI + 1,
            )));

        let slot = self.chain.slot().unwrap();
        let epoch = self.chain.epoch().unwrap();
        let (_, randao_reveal) = self.get_test_randao(slot, epoch).await;

        let (payload_type, metadata) = self
            .client
            .get_validator_blocks_v3::<E>(slot, &randao_reveal, None, None, None)
            .await
            .unwrap();
        Self::check_block_v3_metadata(&metadata, &payload_type);

        let _block_contents = match payload_type.data {
            ProduceBlockV3Response::Blinded(payload) => payload,
            ProduceBlockV3Response::Full(_) => panic!("Expecting a blinded payload"),
        };

        self
    }

    pub async fn test_lighthouse_rejects_invalid_withdrawals_root(self) -> Self {
        // Ensure builder payload *would be* chosen
        self.mock_builder
            .as_ref()
            .unwrap()
            .add_operation(Operation::Value(Uint256::from(
                DEFAULT_MOCK_EL_PAYLOAD_VALUE_WEI + 1,
            )));
        // Set withdrawals root to something invalid
        self.mock_builder
            .as_ref()
            .unwrap()
            .add_operation(Operation::WithdrawalsRoot(Hash256::repeat_byte(0x42)));

        let slot = self.chain.slot().unwrap();
        let epoch = self.chain.epoch().unwrap();
        let (_, randao_reveal) = self.get_test_randao(slot, epoch).await;

        let payload: BlindedPayload<E> = self
            .client
            .get_validator_blinded_blocks::<E>(slot, &randao_reveal, None)
            .await
            .unwrap()
            .into_data()
            .body()
            .execution_payload()
            .unwrap()
            .into();

        // The local payload should've been chosen because the builder's was invalid
        assert!(
            self.chain
                .execution_layer
                .as_ref()
                .unwrap()
                .get_payload_by_root(&payload.tree_hash_root())
                .is_some()
        );
        self
    }

    pub async fn test_lighthouse_rejects_invalid_withdrawals_root_v3(self) -> Self {
        // Pre-Gloas endpoint test; post-Gloas block production is v4-only.
        if self.chain.spec.is_gloas_scheduled() {
            return self;
        }
        // Ensure builder payload *would be* chosen
        self.mock_builder
            .as_ref()
            .unwrap()
            .add_operation(Operation::Value(Uint256::from(
                DEFAULT_MOCK_EL_PAYLOAD_VALUE_WEI + 1,
            )));
        // Set withdrawals root to something invalid
        self.mock_builder
            .as_ref()
            .unwrap()
            .add_operation(Operation::WithdrawalsRoot(Hash256::repeat_byte(0x42)));

        let slot = self.chain.slot().unwrap();
        let epoch = self.chain.epoch().unwrap();
        let (_, randao_reveal) = self.get_test_randao(slot, epoch).await;

        let (payload_type, metadata) = self
            .client
            .get_validator_blocks_v3::<E>(slot, &randao_reveal, None, None, None)
            .await
            .unwrap();
        Self::check_block_v3_metadata(&metadata, &payload_type);

        match payload_type.data {
            ProduceBlockV3Response::Full(_) => (),
            ProduceBlockV3Response::Blinded(_) => panic!("Expecting a full payload"),
        };

        self
    }

    #[cfg(target_os = "linux")]
    pub async fn test_get_lighthouse_health(self) -> Self {
        self.client.get_lighthouse_health().await.unwrap();

        self
    }

    #[cfg(not(target_os = "linux"))]
    pub async fn test_get_lighthouse_health(self) -> Self {
        self.client.get_lighthouse_health().await.unwrap_err();

        self
    }

    pub async fn test_get_lighthouse_syncing(self) -> Self {
        self.client.get_lighthouse_syncing().await.unwrap();

        self
    }

    pub async fn test_get_lighthouse_proto_array(self) -> Self {
        self.client.get_lighthouse_proto_array().await.unwrap();

        self
    }

    pub async fn test_get_lighthouse_validator_inclusion_global(self) -> Self {
        let epoch = self.chain.epoch().unwrap() - 1;
        self.client
            .get_lighthouse_validator_inclusion_global(epoch)
            .await
            .unwrap();

        self
    }

    pub async fn test_get_lighthouse_validator_inclusion(self) -> Self {
        let epoch = self.chain.epoch().unwrap() - 1;
        self.client
            .get_lighthouse_validator_inclusion(epoch, ValidatorId::Index(0))
            .await
            .unwrap();

        self
    }

    pub async fn test_post_lighthouse_database_reconstruct(self) -> Self {
        let response = self
            .client
            .post_lighthouse_database_reconstruct()
            .await
            .unwrap();
        assert_eq!(response, "success");
        self
    }

    pub async fn test_post_lighthouse_add_remove_peer(self) -> Self {
        let trusted_peers = self.ctx.network_globals.as_ref().unwrap().trusted_peers();
        // Check that there aren't any trusted peers on startup
        assert!(trusted_peers.is_empty());
        let enr = AdminPeer { enr: "enr:-QESuEDpVVjo8dmDuneRhLnXdIGY3e9NQiaG4sJR3GS-VMQCQDsmBYoQhJRaPeZzPlTsZj2F8v-iV4lKJEYIRIyztqexHodhdHRuZXRziAwAAAAAAAAAhmNsaWVudNiKTGlnaHRob3VzZYw3LjAuMC1iZXRhLjSEZXRoMpDS8Zl_YAAJEAAIAAAAAAAAgmlkgnY0gmlwhIe11XmDaXA2kCoBBPkAOitZAAAAAAAAAAKEcXVpY4IjKYVxdWljNoIjg4lzZWNwMjU2azGhA43ihEr9BUVVnIHIfFqBR3Izs4YRHHPsTqIbUgEb3Hc8iHN5bmNuZXRzD4N0Y3CCIyiEdGNwNoIjgoN1ZHCCIyiEdWRwNoIjgg".to_string() };
        self.client
            .post_lighthouse_add_peer(enr.clone())
            .await
            .unwrap();
        let trusted_peers = self.ctx.network_globals.as_ref().unwrap().trusted_peers();
        // Should have 1 trusted peer
        assert_eq!(trusted_peers.len(), 1);

        self.client.post_lighthouse_remove_peer(enr).await.unwrap();
        let trusted_peers = self.ctx.network_globals.as_ref().unwrap().trusted_peers();
        // Should be empty after removing
        assert!(trusted_peers.is_empty());

        self
    }

    pub async fn test_post_lighthouse_liveness(self) -> Self {
        let epoch = self.chain.epoch().unwrap();
        let head_state = self.chain.head_beacon_state_cloned();
        let indices = (0..head_state.validators().len())
            .map(|i| i as u64)
            .collect::<Vec<_>>();

        // Construct the expected response
        let expected: Vec<LivenessResponseData> = head_state
            .validators()
            .iter()
            .enumerate()
            .map(|(index, _)| LivenessResponseData {
                index: index as u64,
                is_live: false,
                epoch,
            })
            .collect();

        let result = self
            .client
            .post_lighthouse_liveness(indices.as_slice(), epoch)
            .await
            .unwrap()
            .data;

        assert_eq!(result, expected);

        let attestations = self
            .attestations
            .clone()
            .into_iter()
            .map(|attn| {
                let aggregation_bits = attn.get_aggregation_bits();

                if aggregation_bits.len() != 1 {
                    panic!("Must be an unaggregated attestation")
                }

                let aggregation_bit = *aggregation_bits.first().unwrap();

                let committee = head_state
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

        let fork_name = self
            .chain
            .spec
            .fork_name_at_slot::<E>(attestations.first().unwrap().data.slot);

        // Attest to the current slot
        self.client
            .post_beacon_pool_attestations_v2::<E>(attestations, fork_name)
            .await
            .unwrap();

        let result = self
            .client
            .post_lighthouse_liveness(indices.as_slice(), epoch)
            .await
            .unwrap()
            .data;

        let committees = head_state
            .get_beacon_committees_at_slot(self.chain.slot().unwrap())
            .unwrap();
        let attesting_validators: Vec<usize> = committees
            .into_iter()
            .flat_map(|committee| committee.committee.iter().cloned())
            .collect();
        // All attesters should now be considered live
        let expected = expected
            .into_iter()
            .map(|mut a| {
                if attesting_validators.contains(&(a.index as usize)) {
                    a.is_live = true;
                }
                a
            })
            .collect::<Vec<_>>();

        assert_eq!(result, expected);

        self
    }

    pub async fn test_get_events(self) -> Self {
        // Subscribe to all events
        let topics = vec![
            EventTopic::SingleAttestation,
            EventTopic::VoluntaryExit,
            EventTopic::Block,
            EventTopic::BlockGossip,
            EventTopic::Head,
            EventTopic::FinalizedCheckpoint,
            EventTopic::AttesterSlashing,
            EventTopic::ProposerSlashing,
            EventTopic::BlsToExecutionChange,
        ];
        let mut events_future = self
            .client
            .get_events::<E>(topics.as_slice())
            .await
            .unwrap();

        let expected_attestation_len = self.attestations.len();

        let state = self.harness.get_current_state();
        let attestations = self
            .attestations
            .clone()
            .into_iter()
            .map(|attn| {
                let aggregation_bits = attn.get_aggregation_bits();

                if aggregation_bits.len() != 1 {
                    panic!("Must be an unaggregated attestation")
                }

                let aggregation_bit = *aggregation_bits.first().unwrap();

                let committee = state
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

        let fork_name = self
            .chain
            .spec
            .fork_name_at_slot::<E>(attestations.first().unwrap().data.slot);

        self.client
            .post_beacon_pool_attestations_v2::<E>(attestations.clone(), fork_name)
            .await
            .unwrap();

        let attestation_events = poll_events(
            &mut events_future,
            expected_attestation_len,
            Duration::from_millis(10000),
        )
        .await;
        assert_eq!(
            attestation_events.as_slice(),
            attestations
                .into_iter()
                .map(|single_attestation| EventKind::SingleAttestation(Box::new(
                    single_attestation
                )))
                .collect::<Vec<_>>()
                .as_slice()
        );

        // Produce a voluntary exit event
        self.client
            .post_beacon_pool_voluntary_exits(&self.voluntary_exit)
            .await
            .unwrap();

        let exit_events = poll_events(&mut events_future, 1, Duration::from_millis(10000)).await;
        assert_eq!(
            exit_events.as_slice(),
            &[EventKind::VoluntaryExit(self.voluntary_exit.clone())]
        );

        // Produce a BLS to execution change event
        self.client
            .post_beacon_pool_bls_to_execution_changes(std::slice::from_ref(
                &self.bls_to_execution_change,
            ))
            .await
            .unwrap();

        let bls_events = poll_events(&mut events_future, 1, Duration::from_millis(10000)).await;
        assert_eq!(
            bls_events.as_slice(),
            &[EventKind::BlsToExecutionChange(Box::new(
                self.bls_to_execution_change.clone()
            ))]
        );

        // Submit the next block, which is on an epoch boundary, so this will produce a finalized
        // checkpoint event, head event, and block event
        let block_root = self.next_block.signed_block().canonical_root();

        // current_duty_dependent_root = block root because this is the first slot of the epoch
        let current_duty_dependent_root = self.chain.head_beacon_block_root();
        let current_slot = self.chain.slot().unwrap();
        let next_slot = self.next_block.signed_block().slot();
        let finalization_distance = E::slots_per_epoch() * 2;

        let expected_block = EventKind::Block(SseBlock {
            block: block_root,
            slot: next_slot,
            execution_optimistic: false,
            builder_index: None,
            block_hash: None,
        });

        let expected_head = EventKind::Head(SseHead {
            block: block_root,
            slot: next_slot,
            state: self.next_block.signed_block().state_root(),
            current_duty_dependent_root,
            previous_duty_dependent_root: self
                .chain
                .block_root_at_slot(current_slot - E::slots_per_epoch(), WhenSlotSkipped::Prev)
                .unwrap()
                .unwrap(),
            epoch_transition: true,
            execution_optimistic: false,
        });

        let finalized_block_root = self
            .chain
            .block_root_at_slot(next_slot - finalization_distance, WhenSlotSkipped::Prev)
            .unwrap()
            .unwrap();
        let finalized_block = self
            .chain
            .get_blinded_block(&finalized_block_root)
            .unwrap()
            .unwrap();
        let finalized_state_root = finalized_block.state_root();

        let expected_finalized = EventKind::FinalizedCheckpoint(SseFinalizedCheckpoint {
            block: finalized_block_root,
            state: finalized_state_root,
            epoch: Epoch::new(3),
            execution_optimistic: false,
        });

        self.client
            .post_beacon_blocks_v2(&self.next_block, None)
            .await
            .unwrap();

        let expected_gossip = EventKind::BlockGossip(Box::new(BlockGossip {
            slot: next_slot,
            block: block_root,
        }));

        let block_events = poll_events(&mut events_future, 4, Duration::from_millis(10000)).await;
        assert_eq!(
            block_events.as_slice(),
            &[
                expected_gossip,
                // SSE `Head`` event is now emitted before `Block` event, because we only emit the block event
                // after it's persisted to the database. We could consider changing this later, but
                // we might have to serve http API requests for blocks from early_attester_cache
                // before they're persisted to the database.
                // https://github.com/sigp/lighthouse/pull/8718#issuecomment-3815593310
                expected_head,
                expected_block,
                expected_finalized
            ]
        );

        // Test a reorg event
        let mut chain_reorg_event_future = self
            .client
            .get_events::<E>(&[EventTopic::ChainReorg])
            .await
            .unwrap();

        let expected_reorg = EventKind::ChainReorg(SseChainReorg {
            slot: self.reorg_block.signed_block().slot(),
            depth: 1,
            old_head_block: self.next_block.signed_block().canonical_root(),
            old_head_state: self.next_block.signed_block().state_root(),
            new_head_block: self.reorg_block.signed_block().canonical_root(),
            new_head_state: self.reorg_block.signed_block().state_root(),
            epoch: self
                .next_block
                .signed_block()
                .slot()
                .epoch(E::slots_per_epoch()),
            execution_optimistic: false,
        });

        self.harness.advance_slot();

        self.client
            .post_beacon_blocks_v2(&self.reorg_block, None)
            .await
            .unwrap();

        let reorg_event = poll_events(
            &mut chain_reorg_event_future,
            1,
            Duration::from_millis(10000),
        )
        .await;
        assert_eq!(reorg_event.as_slice(), &[expected_reorg]);

        // Test attester slashing event
        let mut attester_slashing_event_future = self
            .client
            .get_events::<E>(&[EventTopic::AttesterSlashing])
            .await
            .unwrap();

        self.harness.add_attester_slashing(vec![1, 2, 3]).unwrap();

        let attester_slashing_event = poll_events(
            &mut attester_slashing_event_future,
            1,
            Duration::from_millis(10000),
        )
        .await;

        assert!(attester_slashing_event.len() == 1);

        // Test proposer slashing event
        let mut proposer_slashing_event_future = self
            .client
            .get_events::<E>(&[EventTopic::ProposerSlashing])
            .await
            .unwrap();

        self.harness.add_proposer_slashing(1).unwrap();

        let proposer_slashing_event = poll_events(
            &mut proposer_slashing_event_future,
            1,
            Duration::from_millis(10000),
        )
        .await;

        assert!(proposer_slashing_event.len() == 1);

        self
    }

    pub async fn test_get_expected_withdrawals_invalid_state(self) -> Self {
        let state_id = CoreStateId::Root(Hash256::zero());

        let result = self.client.get_expected_withdrawals(&state_id).await;

        match result {
            Err(e) => {
                assert_eq!(e.status().unwrap(), 404);
            }
            _ => panic!("query did not fail correctly"),
        }

        self
    }

    pub async fn test_get_expected_withdrawals_capella(self) -> Self {
        let slot = self.chain.slot().unwrap();
        let state_id = CoreStateId::Slot(slot);

        // calculate the expected withdrawals
        let (mut state, _, _) = StateId(state_id).state(&self.chain).unwrap();
        let proposal_slot = state.slot() + 1;
        let proposal_epoch = proposal_slot.epoch(E::slots_per_epoch());
        let (state_root, _, _) = StateId(state_id).root(&self.chain).unwrap();
        if proposal_epoch != state.current_epoch() {
            let _ = partial_state_advance(
                &mut state,
                Some(state_root),
                proposal_slot,
                None,
                &self.chain.spec,
            );
        }
        let expected_withdrawals = get_expected_withdrawals(&state, &self.chain.spec)
            .unwrap()
            .withdrawals()
            .to_vec();

        // fetch expected withdrawals from the client
        let result = self.client.get_expected_withdrawals(&state_id).await;
        match result {
            Ok(withdrawal_response) => {
                assert_eq!(withdrawal_response.execution_optimistic, Some(false));
                assert_eq!(withdrawal_response.finalized, Some(false));
                assert_eq!(withdrawal_response.data, expected_withdrawals);
            }
            Err(_) => {
                panic!("query failed incorrectly");
            }
        }

        self
    }

    pub async fn test_get_expected_withdrawals_pre_capella(self) -> Self {
        let state_id = CoreStateId::Head;

        let result = self.client.get_expected_withdrawals(&state_id).await;

        match result {
            Err(e) => {
                assert_eq!(e.status().unwrap(), 400);
            }
            _ => panic!("query did not fail correctly"),
        }

        self
    }

    pub async fn test_get_events_electra(self) -> Self {
        let topics = vec![EventTopic::SingleAttestation];
        let mut events_future = self
            .client
            .get_events::<E>(topics.as_slice())
            .await
            .unwrap();

        let expected_attestation_len = self.single_attestations.len();

        let fork_name = self
            .chain
            .spec
            .fork_name_at_slot::<E>(self.chain.slot().unwrap());

        self.client
            .post_beacon_pool_attestations_v2::<E>(self.single_attestations.clone(), fork_name)
            .await
            .unwrap();

        let attestation_events = poll_events(
            &mut events_future,
            expected_attestation_len,
            Duration::from_millis(10000),
        )
        .await;

        assert_eq!(
            attestation_events.as_slice(),
            self.single_attestations
                .clone()
                .into_iter()
                .map(|single_attestation| EventKind::SingleAttestation(Box::new(
                    single_attestation
                )))
                .collect::<Vec<_>>()
                .as_slice()
        );

        self
    }

    pub async fn test_get_events_altair(self) -> Self {
        let topics = vec![EventTopic::ContributionAndProof];
        let mut events_future = self
            .client
            .get_events::<E>(topics.as_slice())
            .await
            .unwrap();

        let expected_contribution_len = self.contribution_and_proofs.len();

        self.client
            .post_validator_contribution_and_proofs(self.contribution_and_proofs.as_slice())
            .await
            .unwrap();

        let contribution_events = poll_events(
            &mut events_future,
            expected_contribution_len,
            Duration::from_millis(10000),
        )
        .await;
        assert_eq!(
            contribution_events.as_slice(),
            self.contribution_and_proofs
                .clone()
                .into_iter()
                .map(|contribution| EventKind::ContributionAndProof(Box::new(contribution)))
                .collect::<Vec<_>>()
                .as_slice()
        );

        self
    }

    pub async fn test_get_events_from_genesis(self) -> Self {
        let topics = vec![EventTopic::Block, EventTopic::Head];
        let mut events_future = self
            .client
            .get_events::<E>(topics.as_slice())
            .await
            .unwrap();

        let signed_block = self.next_block.signed_block();
        let block_root = signed_block.canonical_root();
        let next_slot = signed_block.slot();
        let bid = signed_block
            .message()
            .body()
            .signed_execution_payload_bid()
            .ok();

        let expected_block = EventKind::Block(SseBlock {
            block: block_root,
            slot: next_slot,
            execution_optimistic: false,
            builder_index: bid.as_ref().map(|bid| Quoted {
                value: bid.message().builder_index(),
            }),
            block_hash: bid.map(|bid| bid.message().block_hash()),
        });

        let expected_head = EventKind::Head(SseHead {
            block: block_root,
            slot: next_slot,
            state: signed_block.state_root(),
            current_duty_dependent_root: self.chain.genesis_block_root,
            previous_duty_dependent_root: self.chain.genesis_block_root,
            epoch_transition: false,
            execution_optimistic: false,
        });

        self.client
            .post_beacon_blocks_v2(&self.next_block, None)
            .await
            .unwrap();

        let block_events = poll_events(&mut events_future, 2, Duration::from_millis(10000)).await;
        // SSE `Head`` event is now emitted before `Block` event, because we only emit the block event
        // after it's persisted to the database. We could consider changing this later, but
        // we might have to serve http API requests for blocks from early_attester_cache
        // before they're persisted to the database.
        // https://github.com/sigp/lighthouse/pull/8718#issuecomment-3815593310
        assert_eq!(block_events.as_slice(), &[expected_head, expected_block]);

        self
    }

    pub async fn test_get_head_v2_events(self) -> Self {
        let fork = self.chain.canonical_head.cached_head().head_fork();
        let genesis_validators_root = self.chain.genesis_validators_root;

        let slot = self.chain.slot().unwrap();
        let epoch = self.chain.epoch().unwrap();

        let old_head_slot = self.chain.head_snapshot().beacon_block.slot();
        let is_epoch_transition = epoch > old_head_slot.epoch(E::slots_per_epoch());

        let current_epoch_dependent_root = self
            .chain
            .block_root_at_slot(
                (epoch - 1).start_slot(E::slots_per_epoch()) - 1,
                WhenSlotSkipped::Prev,
            )
            .unwrap()
            .unwrap_or(self.chain.head_beacon_block_root());

        let next_epoch_dependent_root = self
            .chain
            .block_root_at_slot(
                epoch.start_slot(E::slots_per_epoch()) - 1,
                WhenSlotSkipped::Prev,
            )
            .unwrap()
            .unwrap_or(self.chain.head_beacon_block_root());

        let (sk, randao_reveal) = self
            .proposer_setup(slot, epoch, &fork, genesis_validators_root)
            .await;

        let (response, _metadata) = self
            .client
            .post_validator_blocks_v4::<E>(
                slot,
                &randao_reveal,
                None,
                false,
                &eth2::types::BuilderConfig::empty(),
                None,
                ForkName::Gloas,
            )
            .await
            .unwrap();
        let block = response.into_block();

        let envelope = self
            .client
            .get_validator_execution_payload_envelopes::<E>(slot, block.tree_hash_root())
            .await
            .unwrap()
            .data;

        let signed_bid = block.body().signed_execution_payload_bid().unwrap();
        let expected_builder_index = signed_bid.message().builder_index();
        let expected_block_hash = signed_bid.message().block_hash();
        assert_eq!(expected_builder_index, BUILDER_INDEX_SELF_BUILD);
        let signed_block = block.sign(&sk, &fork, genesis_validators_root, &self.chain.spec);
        let block_root = signed_block.canonical_root();
        let state_root = signed_block.state_root();
        let signed_block_request = PublishBlockRequest::try_from(Arc::new(signed_block)).unwrap();

        let topics = vec![EventTopic::HeadV2, EventTopic::Block];
        let mut events_future = self
            .client
            .get_events::<E>(topics.as_slice())
            .await
            .unwrap();

        self.client
            .post_beacon_blocks_v2(&signed_block_request, None)
            .await
            .unwrap();

        let initial_events = poll_events(&mut events_future, 2, Duration::from_millis(10000)).await;

        let block_event = initial_events
            .iter()
            .find_map(|event| match event {
                EventKind::Block(data) => Some(data),
                _ => None,
            })
            .expect("Gloas block event");
        assert_eq!(block_event.block, block_root);
        assert_eq!(block_event.slot, slot);
        assert_eq!(
            block_event.builder_index.as_ref().map(|index| index.value),
            Some(expected_builder_index)
        );
        assert_eq!(block_event.block_hash, Some(expected_block_hash));

        let expected_fork_name = self.chain.spec.fork_name_at_slot::<E>(slot);

        // First emit of the head_v2 event, PayloadStatus is always Empty
        let expected_head_v2 = EventKind::HeadV2(Box::new(ForkVersionedResponse {
            version: expected_fork_name,
            metadata: Default::default(),
            data: SseHeadV2 {
                block: block_root,
                slot,
                state: state_root,
                payload_status: PayloadStatus::Empty,
                epoch_transition: is_epoch_transition,
                current_epoch_dependent_root,
                next_epoch_dependent_root,
                execution_optimistic: false,
            },
        }));

        assert!(initial_events.contains(&expected_head_v2));

        let result_fork_name = match initial_events
            .iter()
            .find(|event| matches!(event, EventKind::HeadV2(_)))
        {
            // head_v2 event should have a version field
            Some(EventKind::HeadV2(result)) => result.version,
            _ => panic!("Should have a version in response"),
        };

        assert_eq!(expected_fork_name, result_fork_name);

        // Post the envelope to reveal the payload
        // PayloadStatus should change from Empty to Full
        let signed_envelope =
            self.sign_envelope(envelope, &sk, epoch, &fork, genesis_validators_root);
        self.client
            .post_beacon_execution_payload_envelopes(&signed_envelope, expected_fork_name, None)
            .await
            .unwrap();

        // Should emit a second head_v2 event with payload_status=Full
        let head_v2_events_second_emission =
            poll_events(&mut events_future, 1, Duration::from_millis(10000)).await;

        let result = match &head_v2_events_second_emission[0] {
            EventKind::HeadV2(result) => &result.data,
            _ => panic!("should have a head_v2 event"),
        };

        // Assert that we are still at the same slot and block_root
        assert_eq!(result.slot, slot);
        assert_eq!(result.block, block_root);
        // PayloadStatus should be Full on the second emission of the head_v2 event
        assert_eq!(result.payload_status, PayloadStatus::Full);

        self
    }

    pub async fn test_get_head_v2_events_pre_gloas(self) -> Self {
        assert!(!self.chain.spec.is_gloas_scheduled());

        let signed_block = self.next_block.signed_block();
        let block_root = signed_block.canonical_root();
        let slot = signed_block.slot();
        let state_root = signed_block.state_root();
        let epoch = slot.epoch(E::slots_per_epoch());
        let old_head_slot = self.chain.head_snapshot().beacon_block.slot();
        let is_epoch_transition = epoch > old_head_slot.epoch(E::slots_per_epoch());

        let current_epoch_dependent_root = self
            .chain
            .block_root_at_slot(
                (epoch - 1).start_slot(E::slots_per_epoch()) - 1,
                WhenSlotSkipped::Prev,
            )
            .unwrap()
            .unwrap_or(self.chain.head_beacon_block_root());

        let next_epoch_dependent_root = self
            .chain
            .block_root_at_slot(
                epoch.start_slot(E::slots_per_epoch()) - 1,
                WhenSlotSkipped::Prev,
            )
            .unwrap()
            .unwrap_or(self.chain.head_beacon_block_root());

        let expected_fork_name = self.chain.spec.fork_name_at_slot::<E>(slot);

        let topics = vec![EventTopic::HeadV2];
        let mut events_future = self
            .client
            .get_events::<E>(topics.as_slice())
            .await
            .unwrap();

        self.client
            .post_beacon_blocks_v2(&self.next_block, None)
            .await
            .unwrap();

        let events = poll_events(&mut events_future, 1, Duration::from_millis(10000)).await;

        let expected_head_v2 = EventKind::HeadV2(Box::new(ForkVersionedResponse {
            version: expected_fork_name,
            metadata: Default::default(),
            data: SseHeadV2 {
                block: block_root,
                slot,
                state: state_root,
                payload_status: PayloadStatus::Full,
                epoch_transition: is_epoch_transition,
                current_epoch_dependent_root,
                next_epoch_dependent_root,
                execution_optimistic: false,
            },
        }));

        assert_eq!(events.as_slice(), &[expected_head_v2]);

        self
    }

    pub async fn test_check_optimistic_responses(&mut self) {
        // Pre-Gloas endpoint test; post-Gloas block production is v4-only.
        if self.chain.spec.is_gloas_scheduled() {
            return;
        }
        // Check responses are not optimistic.
        let result = self
            .client
            .get_beacon_headers_block_id(CoreBlockId::Head)
            .await
            .unwrap()
            .unwrap();

        assert_eq!(result.execution_optimistic, Some(false));

        // Change head to be optimistic.
        if let Some(head_node) = self
            .chain
            .canonical_head
            .fork_choice_write_lock()
            .proto_array_mut()
            .core_proto_array_mut()
            .nodes
            .last_mut()
            && let ProtoNode::V17(head_node) = head_node
        {
            head_node.execution_status = ExecutionStatus::Optimistic(ExecutionBlockHash::zero())
        }

        // Check responses are now optimistic.
        let result = self
            .client
            .get_beacon_headers_block_id(CoreBlockId::Head)
            .await
            .unwrap()
            .unwrap();

        assert_eq!(result.execution_optimistic, Some(true));
    }

    fn make_signed_inclusion_list(&self, slot: Slot) -> SignedInclusionList {
        self.make_signed_inclusion_list_with_transaction(slot, 0xaa)
    }

    /// An inclusion list for `slot` from the first committee member, holding a single
    /// one-byte transaction.
    fn make_signed_inclusion_list_with_transaction(
        &self,
        slot: Slot,
        transaction_byte: u8,
    ) -> SignedInclusionList {
        let genesis_validators_root = self.chain.genesis_validators_root;
        let head_state = self.chain.head_beacon_state_cloned();
        let (committee, dependent_root) = self
            .chain
            .inclusion_list_committee(self.chain.head_beacon_block_root(), slot)
            .unwrap();
        let validator_index = committee[0];
        let sk: &SecretKey = &self.validator_keypairs()[validator_index as usize].sk;
        let inclusion_list = InclusionList {
            slot,
            validator_index,
            dependent_root,
            transactions: vec![vec![transaction_byte].try_into().unwrap()]
                .try_into()
                .unwrap(),
        };

        self.sign_inclusion_list(
            inclusion_list,
            sk,
            &head_state.fork(),
            genesis_validators_root,
        )
    }

    fn sign_inclusion_list(
        &self,
        inclusion_list: InclusionList,
        sk: &SecretKey,
        fork: &Fork,
        genesis_validators_root: Hash256,
    ) -> SignedInclusionList {
        let epoch = inclusion_list.slot.epoch(E::slots_per_epoch());
        let domain = self.chain.spec.get_domain(
            epoch,
            Domain::InclusionListCommittee,
            fork,
            genesis_validators_root,
        );
        let signing_root = inclusion_list.signing_root(domain);
        let signature = sk.sign(signing_root);

        SignedInclusionList {
            message: inclusion_list,
            signature,
        }
    }

    pub async fn test_inclusion_list_post_pre_heze_returns_400(mut self) -> Self {
        let slot = self.chain.slot().unwrap();
        let signed_il = self.make_signed_inclusion_list(slot);

        let response = self
            .client
            .post_validator_inclusion_list(&signed_il, self.chain.spec.fork_name_at_slot::<E>(slot))
            .await
            .expect_err("publishing inclusion list pre-Heze should fail");

        assert_eq!(response.status(), Some(StatusCode::BAD_REQUEST));
        assert!(self.network_rx.network_recv.recv().now_or_never().is_none());

        self
    }

    pub async fn test_inclusion_list_post_ssz_pre_heze_returns_400(mut self) -> Self {
        let slot = self.chain.slot().unwrap();
        let signed_il = self.make_signed_inclusion_list(slot);

        let response = self
            .client
            .post_validator_inclusion_list_ssz(
                &signed_il,
                self.chain.spec.fork_name_at_slot::<E>(slot),
            )
            .await
            .expect_err("publishing inclusion list pre-Heze should fail");

        assert_eq!(response.status(), Some(StatusCode::BAD_REQUEST));
        assert!(self.network_rx.network_recv.recv().now_or_never().is_none());

        self
    }

    pub async fn test_inclusion_list_post_fork_name_invalid_returns_400(mut self) -> Self {
        if !self.chain.spec.is_heze_scheduled() {
            return self;
        }

        let slot = self.chain.slot().unwrap();
        let signed_il = self.make_signed_inclusion_list(slot);
        let err = self
            .client
            .post_validator_inclusion_list(&signed_il, ForkName::Gloas)
            .await
            .expect_err("publishing inclusion list should fail");

        assert_eq!(err.status(), Some(StatusCode::BAD_REQUEST));
        assert!(self.network_rx.network_recv.recv().now_or_never().is_none());

        self
    }

    pub async fn test_inclusion_list_post_ssz_fork_name_invalid_returns_400(mut self) -> Self {
        if !self.chain.spec.is_heze_scheduled() {
            return self;
        }

        let slot = self.chain.slot().unwrap();
        let signed_il = self.make_signed_inclusion_list(slot);
        let err = self
            .client
            .post_validator_inclusion_list_ssz(&signed_il, ForkName::Gloas)
            .await
            .expect_err("publishing inclusion list should fail");

        assert_eq!(err.status(), Some(StatusCode::BAD_REQUEST));
        assert!(self.network_rx.network_recv.recv().now_or_never().is_none());

        self
    }

    pub async fn test_inclusion_list_post_while_syncing_returns_503(mut self) -> Self {
        if !self.chain.spec.is_heze_scheduled() {
            return self;
        }

        let original_slot = self.chain.slot().unwrap();
        let signed_il = self.make_signed_inclusion_list(original_slot);

        let network_globals = self.ctx.network_globals.as_ref().unwrap();
        *network_globals.sync_state.write() = SyncState::SyncingFinalized {
            start_slot: Slot::new(0),
            target_slot: Slot::new(u64::MAX),
        };

        let head_slot = self.chain.canonical_head.cached_head().head_slot();
        let tolerance = self.chain.config.sync_tolerance_epochs * E::slots_per_epoch();
        self.chain
            .slot_clock
            .set_slot(head_slot.as_u64() + tolerance + 1);

        while self.network_rx.network_recv.recv().now_or_never().is_some() {}

        let err = self
            .client
            .post_validator_inclusion_list(
                &signed_il,
                self.chain.spec.fork_name_at_slot::<E>(original_slot),
            )
            .await
            .expect_err("publishing inclusion list should fail while syncing");

        assert_eq!(err.status(), Some(StatusCode::SERVICE_UNAVAILABLE));
        assert!(self.network_rx.network_recv.recv().now_or_never().is_none());

        *network_globals.sync_state.write() = SyncState::Synced;
        self.chain.slot_clock.set_slot(original_slot.as_u64() + 1);

        self
    }

    pub async fn test_inclusion_list_post_ssz_while_syncing_returns_503(mut self) -> Self {
        if !self.chain.spec.is_heze_scheduled() {
            return self;
        }

        let original_slot = self.chain.slot().unwrap();
        let signed_il = self.make_signed_inclusion_list(original_slot);

        let network_globals = self.ctx.network_globals.as_ref().unwrap();
        *network_globals.sync_state.write() = SyncState::SyncingFinalized {
            start_slot: Slot::new(0),
            target_slot: Slot::new(u64::MAX),
        };

        let head_slot = self.chain.canonical_head.cached_head().head_slot();
        let tolerance = self.chain.config.sync_tolerance_epochs * E::slots_per_epoch();
        self.chain
            .slot_clock
            .set_slot(head_slot.as_u64() + tolerance + 1);

        while self.network_rx.network_recv.recv().now_or_never().is_some() {}

        let err = self
            .client
            .post_validator_inclusion_list_ssz(
                &signed_il,
                self.chain.spec.fork_name_at_slot::<E>(original_slot),
            )
            .await
            .expect_err("publishing inclusion list should fail while syncing");

        assert_eq!(err.status(), Some(StatusCode::SERVICE_UNAVAILABLE));
        assert!(self.network_rx.network_recv.recv().now_or_never().is_none());

        *network_globals.sync_state.write() = SyncState::Synced;
        self.chain.slot_clock.set_slot(original_slot.as_u64() + 1);

        self
    }

    pub async fn test_inclusion_list_post_valid(mut self) -> Self {
        if !self.chain.spec.is_heze_scheduled() {
            return self;
        }

        let slot = self.chain.slot().unwrap();
        let signed_il = self.make_signed_inclusion_list(slot);

        self.client
            .post_validator_inclusion_list(&signed_il, self.chain.spec.fork_name_at_slot::<E>(slot))
            .await
            .expect("publishing valid inclusion list (json) should be successful");

        assert!(
            self.network_rx.network_recv.recv().await.is_some(),
            "valid inclusion list should be sent to network"
        );
        let stored = self
            .chain
            .inclusion_list_store
            .read()
            .get_signed_inclusion_lists(
                slot,
                signed_il.message.dependent_root,
                &[signed_il.message.validator_index],
            );
        assert_eq!(
            stored,
            vec![signed_il],
            "published inclusion list should be added to the store"
        );

        self.chain.slot_clock.set_slot(slot.as_u64() + 1);

        self
    }

    pub async fn test_inclusion_list_post_known_is_not_republished(mut self) -> Self {
        if !self.chain.spec.is_heze_scheduled() {
            return self;
        }

        let slot = self.chain.slot().unwrap();
        let fork_name = self.chain.spec.fork_name_at_slot::<E>(slot);
        let first = self.make_signed_inclusion_list_with_transaction(slot, 0xaa);
        let equivocating = self.make_signed_inclusion_list_with_transaction(slot, 0xbb);
        let third = self.make_signed_inclusion_list_with_transaction(slot, 0xcc);

        for (signed_il, published, expected_stored) in [
            // The first list from the validator is stored and published
            (&first, true, vec![first.clone()]),
            // The same list again is already known, so it is not published again
            (&first, false, vec![first.clone()]),
            // A second, different list flags the validator as an equivocator. It is published so
            // peers learn about it, and the validator's lists are no longer served.
            (&equivocating, true, vec![]),
            // A third list is neither stored nor published.
            (&third, false, vec![]),
        ] {
            self.client
                .post_validator_inclusion_list(signed_il, fork_name)
                .await
                .expect("publishing inclusion list should be successful");

            assert_eq!(
                self.network_rx.network_recv.recv().now_or_never().is_some(),
                published,
                "unexpected publish result"
            );
            let stored = self
                .chain
                .inclusion_list_store
                .read()
                .get_signed_inclusion_lists(
                    slot,
                    first.message.dependent_root,
                    &[first.message.validator_index],
                );
            assert_eq!(stored, expected_stored);
        }

        self.chain.slot_clock.set_slot(slot.as_u64() + 1);

        self
    }

    pub async fn test_inclusion_list_post_ssz_valid(mut self) -> Self {
        if !self.chain.spec.is_heze_scheduled() {
            return self;
        }

        let slot = self.chain.slot().unwrap();
        let signed_il = self.make_signed_inclusion_list(slot);

        self.client
            .post_validator_inclusion_list_ssz(
                &signed_il,
                self.chain.spec.fork_name_at_slot::<E>(slot),
            )
            .await
            .expect("publishing valid inclusion list (ssz) should be successful");

        assert!(
            self.network_rx.network_recv.recv().await.is_some(),
            "valid inclusion list (SSZ) should be sent to network"
        );

        self.chain.slot_clock.set_slot(slot.as_u64() + 1);

        self
    }

    pub async fn test_inclusion_list_post_invalid_signature_returns_400(mut self) -> Self {
        if !self.chain.spec.is_heze_scheduled() {
            return self;
        }

        let slot = self.chain.slot().unwrap();
        let valid = self.make_signed_inclusion_list(slot);
        let validator_index = valid.message.validator_index;
        // Sign the committee member's list with another validator's key
        let wrong_signer = (validator_index as usize + 1) % self.validator_count();
        let signed_il = self.sign_inclusion_list(
            valid.message,
            &self.validator_keypairs()[wrong_signer].sk,
            &self.chain.head_beacon_state_cloned().fork(),
            self.chain.genesis_validators_root,
        );

        let err = self
            .client
            .post_validator_inclusion_list(&signed_il, self.chain.spec.fork_name_at_slot::<E>(slot))
            .await
            .expect_err("publishing an inclusion list with an invalid signature should fail");

        assert_eq!(err.status(), Some(StatusCode::BAD_REQUEST));
        assert!(self.network_rx.network_recv.recv().now_or_never().is_none());
        assert!(
            self.chain
                .inclusion_list_store
                .read()
                .get_signed_inclusion_lists(
                    slot,
                    signed_il.message.dependent_root,
                    &[validator_index]
                )
                .is_empty()
        );

        self.chain.slot_clock.set_slot(slot.as_u64() + 1);

        self
    }

    pub async fn test_inclusion_list_post_non_committee_member_returns_400(mut self) -> Self {
        if !self.chain.spec.is_heze_scheduled() {
            return self;
        }

        let slot = self.chain.slot().unwrap();
        let (committee, dependent_root) = self
            .chain
            .inclusion_list_committee(self.chain.head_beacon_block_root(), slot)
            .unwrap();
        let validator_index = (0..self.validator_count() as u64)
            .find(|index| !committee.contains(index))
            .expect("some validator should be outside the inclusion list committee");
        let signed_il = self.sign_inclusion_list(
            InclusionList {
                slot,
                validator_index,
                dependent_root,
                transactions: vec![vec![0xaa].try_into().unwrap()].try_into().unwrap(),
            },
            &self.validator_keypairs()[validator_index as usize].sk,
            &self.chain.head_beacon_state_cloned().fork(),
            self.chain.genesis_validators_root,
        );

        let err = self
            .client
            .post_validator_inclusion_list(&signed_il, self.chain.spec.fork_name_at_slot::<E>(slot))
            .await
            .expect_err("publishing an inclusion list from a non-committee member should fail");

        assert_eq!(err.status(), Some(StatusCode::BAD_REQUEST));
        assert!(self.network_rx.network_recv.recv().now_or_never().is_none());

        self.chain.slot_clock.set_slot(slot.as_u64() + 1);

        self
    }

    pub async fn test_inclusion_list_post_empty_transactions_is_not_published(mut self) -> Self {
        if !self.chain.spec.is_heze_scheduled() {
            return self;
        }

        let slot = self.chain.slot().unwrap();
        let valid = self.make_signed_inclusion_list(slot);
        let validator_index = valid.message.validator_index;
        let signed_il = self.sign_inclusion_list(
            InclusionList {
                transactions: Default::default(),
                ..valid.message
            },
            &self.validator_keypairs()[validator_index as usize].sk,
            &self.chain.head_beacon_state_cloned().fork(),
            self.chain.genesis_validators_root,
        );

        // Gossip ignores an empty list, so the endpoint accepts it without publishing it
        self.client
            .post_validator_inclusion_list(&signed_il, self.chain.spec.fork_name_at_slot::<E>(slot))
            .await
            .expect("publishing an empty inclusion list should not fail");

        assert!(self.network_rx.network_recv.recv().now_or_never().is_none());
        assert!(
            self.chain
                .inclusion_list_store
                .read()
                .get_signed_inclusion_lists(
                    slot,
                    signed_il.message.dependent_root,
                    &[validator_index]
                )
                .is_empty()
        );

        self.chain.slot_clock.set_slot(slot.as_u64() + 1);

        self
    }

    async fn test_get_beacon_rewards_blocks_at_head(
        &self,
    ) -> ExecutionOptimisticFinalizedResponse<StandardBlockReward> {
        self.client
            .get_beacon_rewards_blocks(CoreBlockId::Head)
            .await
            .unwrap()
    }

    async fn test_beacon_block_rewards_fulu(self) -> Self {
        for _ in 0..E::slots_per_epoch() {
            let state = self.harness.get_current_state();
            let slot = state.slot() + Slot::new(1);
            // calculate beacon block rewards / penalties
            let ((signed_block, _maybe_blob_sidecars), mut state) =
                self.harness.make_block_return_pre_state(state, slot).await;

            let beacon_block_reward = self
                .harness
                .chain
                .compute_beacon_block_reward(signed_block.message(), &mut state)
                .unwrap();
            self.harness.extend_slots(1).await;
            let response = self.test_get_beacon_rewards_blocks_at_head().await;
            assert_eq!(response.execution_optimistic, Some(false));
            assert_eq!(response.finalized, Some(false));
            assert_eq!(beacon_block_reward, response.data);
        }
        self
    }

    async fn test_get_beacon_rewards_sync_committee_at_head(
        &self,
    ) -> ExecutionOptimisticFinalizedResponse<Vec<SyncCommitteeReward>> {
        self.client
            .post_beacon_rewards_sync_committee(CoreBlockId::Head, &[])
            .await
            .unwrap()
    }

    async fn test_beacon_sync_committee_rewards_fulu(self) -> Self {
        for _ in 0..E::slots_per_epoch() {
            let state = self.harness.get_current_state();
            let slot = state.slot() + Slot::new(1);

            let ((signed_block, _maybe_blob_sidecars), mut state) =
                self.harness.make_block_return_pre_state(state, slot).await;

            let mut expected_rewards = self
                .harness
                .chain
                .compute_sync_committee_rewards(signed_block.message(), &mut state)
                .unwrap();
            expected_rewards.sort_by_key(|r| r.validator_index);

            self.harness.extend_slots(1).await;

            let response = self.test_get_beacon_rewards_sync_committee_at_head().await;
            assert_eq!(response.execution_optimistic, Some(false));
            assert_eq!(response.finalized, Some(false));
            let mut api_rewards = response.data;
            api_rewards.sort_by_key(|r| r.validator_index);
            assert_eq!(expected_rewards, api_rewards);
        }
        self
    }

    async fn test_get_beacon_rewards_attestations(
        &self,
        epoch: Epoch,
    ) -> ExecutionOptimisticFinalizedResponse<StandardAttestationRewards> {
        self.client
            .post_beacon_rewards_attestations(epoch, &[])
            .await
            .unwrap()
    }

    async fn test_beacon_attestation_rewards_fulu(self) -> Self {
        // Check 3 epochs.
        let num_epochs = 3;
        for _ in 0..num_epochs {
            self.harness
                .extend_slots(E::slots_per_epoch() as usize)
                .await;

            let epoch = self.chain.epoch().unwrap() - 1;

            let expected_rewards = self
                .harness
                .chain
                .compute_attestation_rewards(epoch, vec![])
                .unwrap();

            let response = self.test_get_beacon_rewards_attestations(epoch).await;
            assert_eq!(response.execution_optimistic, Some(false));
            assert_eq!(response.finalized, Some(false));
            assert_eq!(expected_rewards, response.data);
        }
        self
    }

    async fn get_validator_blocks_v3_path_graffiti_policy(self) -> Self {
        let slot = self.chain.slot().unwrap();
        let epoch = self.chain.epoch().unwrap();
        let (_, randao_reveal) = self.get_test_randao(slot, epoch).await;
        let graffiti = Some(Graffiti::from([0; GRAFFITI_BYTES_LEN]));
        let builder_boost_factor = None;

        // When GraffitiPolicy is None
        let no_graffiti_policy_path = self
            .client
            .get_validator_blocks_v3_path(
                slot,
                &randao_reveal,
                graffiti.as_ref(),
                SkipRandaoVerification::Yes,
                builder_boost_factor,
                None,
            )
            .await
            .unwrap();

        // Default case where GraffitiPolicy is AppendClientVersions
        let default_path = self
            .client
            .get_validator_blocks_v3_path(
                slot,
                &randao_reveal,
                graffiti.as_ref(),
                SkipRandaoVerification::Yes,
                builder_boost_factor,
                Some(GraffitiPolicy::AppendClientVersions),
            )
            .await
            .unwrap();

        let query_none_path = no_graffiti_policy_path.query().unwrap_or("");
        let query_default_path = default_path.query().unwrap_or("");
        // When GraffitiPolicy is AppendClientVersions (default GraffitiPolicy), the HTTP API query path should not contain "graffiti_policy"
        assert!(
            !query_default_path.contains("graffiti_policy"),
            "URL should not contain graffiti_policy parameter (same as PreserveUserGraffiti). URL is: {}",
            query_default_path
        );
        // The HTTP API query path for GraffiliPolicy is None should be the same as the default (GraffitiPolicy = AppendClientVersions)
        assert_eq!(query_none_path, query_default_path);

        let preserve_path = self
            .client
            .get_validator_blocks_v3_path(
                slot,
                &randao_reveal,
                graffiti.as_ref(),
                SkipRandaoVerification::Yes,
                builder_boost_factor,
                Some(GraffitiPolicy::PreserveUserGraffiti),
            )
            .await
            .unwrap();

        let query_preserve_path = preserve_path.query().unwrap_or("");
        // When GraffitiPolicy is set to PreserveUserGraffiti, the HTTP API query path should contain "graffiti_policy"
        assert!(
            query_preserve_path.contains("graffiti_policy"),
            "URL should not contain graffiti_policy parameter when using PreserveUserGraffiti. URL is: {}",
            query_preserve_path
        );

        self
    }

    async fn post_validator_blocks_v4_path_graffiti_policy(self) -> Self {
        let slot = self.chain.slot().unwrap();
        let epoch = self.chain.epoch().unwrap();
        let (_, randao_reveal) = self.get_test_randao(slot, epoch).await;
        let graffiti = Some(Graffiti::from([0; GRAFFITI_BYTES_LEN]));
        // When GraffitiPolicy is None
        let no_graffiti_policy_path = self
            .client
            .post_validator_blocks_v4_path(
                slot,
                &randao_reveal,
                graffiti.as_ref(),
                SkipRandaoVerification::Yes,
                false,
                None,
            )
            .await
            .unwrap();

        // Default case where GraffitiPolicy is AppendClientVersions
        let default_path = self
            .client
            .post_validator_blocks_v4_path(
                slot,
                &randao_reveal,
                graffiti.as_ref(),
                SkipRandaoVerification::Yes,
                false,
                Some(GraffitiPolicy::AppendClientVersions),
            )
            .await
            .unwrap();

        let query_none_path = no_graffiti_policy_path.query().unwrap_or("");
        let query_default_path = default_path.query().unwrap_or("");
        // When GraffitiPolicy is AppendClientVersions (default GraffitiPolicy), the HTTP API query path should not contain "graffiti_policy"
        assert!(
            !query_default_path.contains("graffiti_policy"),
            "URL should not contain graffiti_policy parameter (same as PreserveUserGraffiti). URL is: {}",
            query_default_path
        );
        // The HTTP API query path for GraffiliPolicy is None should be the same as the default (GraffitiPolicy = AppendClientVersions)
        assert_eq!(query_none_path, query_default_path);

        let preserve_path = self
            .client
            .post_validator_blocks_v4_path(
                slot,
                &randao_reveal,
                graffiti.as_ref(),
                SkipRandaoVerification::Yes,
                false,
                Some(GraffitiPolicy::PreserveUserGraffiti),
            )
            .await
            .unwrap();

        let query_preserve_path = preserve_path.query().unwrap_or("");
        // When GraffitiPolicy is set to PreserveUserGraffiti, the HTTP API query path should contain "graffiti_policy"
        assert!(
            query_preserve_path.contains("graffiti_policy"),
            "URL should not contain graffiti_policy parameter when using PreserveUserGraffiti. URL is: {}",
            query_preserve_path
        );

        self
    }
}

async fn poll_events<S: Stream<Item = Result<EventKind<E>, eth2::Error>> + Unpin, E: EthSpec>(
    stream: &mut S,
    num_events: usize,
    timeout: Duration,
) -> Vec<EventKind<E>> {
    let mut events = Vec::new();

    let collect_stream_fut = async {
        loop {
            if let Some(result) = stream.next().await {
                events.push(result.unwrap());
                if events.len() == num_events {
                    return;
                }
            }
        }
    };

    tokio::select! {
        _ = collect_stream_fut => { events }
        _ = tokio::time::sleep(timeout) => { events }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn get_events() {
    ApiTester::new().await.test_get_events().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn get_events_altair() {
    let mut config = ApiTesterConfig::default();
    config.spec.altair_fork_epoch = Some(Epoch::new(0));
    ApiTester::new_from_config(config)
        .await
        .test_get_events_altair()
        .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn get_events_electra() {
    let mut config = ApiTesterConfig::default();
    config.spec.altair_fork_epoch = Some(Epoch::new(0));
    config.spec.bellatrix_fork_epoch = Some(Epoch::new(0));
    config.spec.capella_fork_epoch = Some(Epoch::new(0));
    config.spec.deneb_fork_epoch = Some(Epoch::new(0));
    config.spec.electra_fork_epoch = Some(Epoch::new(0));
    ApiTester::new_from_config(config)
        .await
        .test_get_events_electra()
        .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn get_events_from_genesis() {
    ApiTester::new_from_genesis()
        .await
        .test_get_events_from_genesis()
        .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn get_head_v2_events() {
    let mut config = ApiTesterConfig::default();
    config.spec.altair_fork_epoch = Some(Epoch::new(0));
    config.spec.bellatrix_fork_epoch = Some(Epoch::new(0));
    config.spec.capella_fork_epoch = Some(Epoch::new(0));
    config.spec.deneb_fork_epoch = Some(Epoch::new(0));
    config.spec.electra_fork_epoch = Some(Epoch::new(0));
    config.spec.fulu_fork_epoch = Some(Epoch::new(0));
    config.spec.gloas_fork_epoch = Some(Epoch::new(0));
    ApiTester::new_from_config(config)
        .await
        .test_get_head_v2_events()
        .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn get_head_v2_events_pre_gloas() {
    let mut config = ApiTesterConfig::default();
    config.spec.altair_fork_epoch = Some(Epoch::new(0));
    config.spec.bellatrix_fork_epoch = Some(Epoch::new(0));
    config.spec.capella_fork_epoch = Some(Epoch::new(0));
    config.spec.deneb_fork_epoch = Some(Epoch::new(0));
    config.spec.electra_fork_epoch = Some(Epoch::new(0));
    config.spec.fulu_fork_epoch = Some(Epoch::new(0));
    ApiTester::new_from_config(config)
        .await
        .test_get_head_v2_events_pre_gloas()
        .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_unsupported_media_response() {
    ApiTester::new()
        .await
        .post_beacon_states_validator_balances_unsupported_media_failure()
        .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn beacon_get_state_hashes() {
    ApiTester::new()
        .await
        .test_beacon_states_root_finalized()
        .await
        .test_beacon_states_finality_checkpoints_finalized()
        .await
        .test_beacon_states_root()
        .await
        .test_beacon_states_finality_checkpoints()
        .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn beacon_get_state_info() {
    ApiTester::new()
        .await
        .test_beacon_genesis()
        .await
        .test_beacon_states_fork_finalized()
        .await
        .test_debug_beacon_states_finalized()
        .await
        .test_beacon_states_fork()
        .await
        .test_beacon_states_validators()
        .await
        .test_beacon_states_validator_balances()
        .await
        .test_beacon_states_validator_identities()
        .await
        .test_beacon_states_committees()
        .await
        .test_beacon_states_validator_id()
        .await
        .test_beacon_states_randao()
        .await
        .test_beacon_states_validator_identities_ssz()
        .await
        .test_beacon_states_validator_balances_ssz()
        .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn beacon_get_state_info_electra() {
    let mut config = ApiTesterConfig::default();
    config.spec.altair_fork_epoch = Some(Epoch::new(0));
    config.spec.bellatrix_fork_epoch = Some(Epoch::new(0));
    config.spec.capella_fork_epoch = Some(Epoch::new(0));
    config.spec.deneb_fork_epoch = Some(Epoch::new(0));
    config.spec.electra_fork_epoch = Some(Epoch::new(0));
    ApiTester::new_from_config(config)
        .await
        .test_beacon_states_pending_deposits()
        .await
        .test_beacon_states_pending_deposits_ssz()
        .await
        .test_beacon_states_pending_partial_withdrawals()
        .await
        .test_beacon_states_pending_partial_withdrawals_ssz()
        .await
        .test_beacon_states_pending_consolidations()
        .await
        .test_beacon_states_pending_consolidations_ssz()
        .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn beacon_get_state_info_fulu() {
    let mut config = ApiTesterConfig::default();
    config.spec.altair_fork_epoch = Some(Epoch::new(0));
    config.spec.bellatrix_fork_epoch = Some(Epoch::new(0));
    config.spec.capella_fork_epoch = Some(Epoch::new(0));
    config.spec.deneb_fork_epoch = Some(Epoch::new(0));
    config.spec.electra_fork_epoch = Some(Epoch::new(0));
    config.spec.fulu_fork_epoch = Some(Epoch::new(0));
    ApiTester::new_from_config(config)
        .await
        .test_beacon_states_proposer_lookahead()
        .await
        .test_beacon_states_proposer_lookahead_ssz()
        .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn beacon_get_state_info_gloas() {
    let mut config = ApiTesterConfig::default();
    config.spec.altair_fork_epoch = Some(Epoch::new(0));
    config.spec.bellatrix_fork_epoch = Some(Epoch::new(0));
    config.spec.capella_fork_epoch = Some(Epoch::new(0));
    config.spec.deneb_fork_epoch = Some(Epoch::new(0));
    config.spec.electra_fork_epoch = Some(Epoch::new(0));
    config.spec.fulu_fork_epoch = Some(Epoch::new(0));
    config.spec.gloas_fork_epoch = Some(Epoch::new(0));
    ApiTester::new_from_config(config)
        .await
        .test_beacon_states_builder_pending_withdrawals()
        .await
        .test_beacon_states_builder_pending_withdrawals_ssz()
        .await
        .test_beacon_states_builder_pending_payments()
        .await
        .test_beacon_states_builder_pending_payments_ssz()
        .await
        .test_beacon_states_ptc()
        .await
        .test_beacon_states_ptc_ssz()
        .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn beacon_state_builders_gloas() {
    let mut config = ApiTesterConfig::default();
    config.spec.altair_fork_epoch = Some(Epoch::new(0));
    config.spec.bellatrix_fork_epoch = Some(Epoch::new(0));
    config.spec.capella_fork_epoch = Some(Epoch::new(0));
    config.spec.deneb_fork_epoch = Some(Epoch::new(0));
    config.spec.electra_fork_epoch = Some(Epoch::new(0));
    config.spec.fulu_fork_epoch = Some(Epoch::new(0));
    config.spec.gloas_fork_epoch = Some(Epoch::new(0));
    ApiTester::new_from_config(config)
        .await
        .test_beacon_state_builders_filters()
        .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn beacon_state_builders_pre_gloas() {
    ApiTester::new()
        .await
        .test_beacon_state_builders_pre_gloas()
        .await
        .test_beacon_states_builder_pending_pre_gloas()
        .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn beacon_get_blocks() {
    ApiTester::new()
        .await
        .test_beacon_headers_block_id_finalized()
        .await
        .test_beacon_blocks_finalized()
        .await
        .test_beacon_blinded_blocks_finalized()
        .await
        .test_beacon_headers_all_slots()
        .await
        .test_beacon_headers_all_parents()
        .await
        .test_beacon_headers_block_id()
        .await
        .test_beacon_blocks()
        .await
        .test_beacon_blinded_blocks()
        .await
        .test_beacon_blocks_attestations()
        .await
        .test_beacon_blocks_root()
        .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_beacon_pool_attestations_electra() {
    let mut config = ApiTesterConfig::default();
    config.spec.altair_fork_epoch = Some(Epoch::new(0));
    config.spec.bellatrix_fork_epoch = Some(Epoch::new(0));
    config.spec.capella_fork_epoch = Some(Epoch::new(0));
    config.spec.deneb_fork_epoch = Some(Epoch::new(0));
    config.spec.electra_fork_epoch = Some(Epoch::new(0));
    ApiTester::new_from_config(config)
        .await
        .test_get_beacon_pool_attestations()
        .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_beacon_pool_attestations_base() {
    ApiTester::new()
        .await
        .test_get_beacon_pool_attestations()
        .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn beacon_get_pools() {
    ApiTester::new()
        .await
        .test_get_beacon_pool_attester_slashings()
        .await
        .test_get_beacon_pool_proposer_slashings()
        .await
        .test_get_beacon_pool_voluntary_exits()
        .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn post_beacon_blocks_valid() {
    ApiTester::new().await.test_post_beacon_blocks_valid().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn post_beacon_blocks_ssz_valid() {
    ApiTester::new()
        .await
        .test_post_beacon_blocks_ssz_valid()
        .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_post_beacon_blocks_ssz_invalid() {
    ApiTester::new()
        .await
        .test_post_beacon_blocks_ssz_invalid()
        .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn post_beacon_blocks_invalid() {
    ApiTester::new()
        .await
        .test_post_beacon_blocks_invalid()
        .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn post_beacon_blocks_duplicate() {
    ApiTester::new()
        .await
        .test_post_beacon_blocks_duplicate()
        .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn beacon_pools_post_attestations_valid() {
    ApiTester::new()
        .await
        .test_post_beacon_pool_attestations_valid()
        .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn beacon_pools_post_attestations_invalid_v1() {
    ApiTester::new()
        .await
        .test_post_beacon_pool_attestations_invalid_v1()
        .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn beacon_pools_post_attestations_valid_v2() {
    ApiTester::new()
        .await
        .test_post_beacon_pool_attestations_valid_v2()
        .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn beacon_pools_post_attestations_invalid_v2() {
    ApiTester::new()
        .await
        .test_post_beacon_pool_attestations_invalid_v2()
        .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn beacon_pools_post_attester_slashings_valid_v1() {
    ApiTester::new()
        .await
        .test_post_beacon_pool_attester_slashings_valid_v1()
        .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn beacon_pools_post_attester_slashings_invalid_v1() {
    ApiTester::new()
        .await
        .test_post_beacon_pool_attester_slashings_invalid_v1()
        .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn beacon_pools_post_attester_slashings_valid_v2() {
    let mut spec = ForkName::Fulu.make_genesis_spec(E::default_spec());
    spec.gloas_fork_epoch = Some(Epoch::new(6));
    let config = ApiTesterConfig {
        spec,
        ..<_>::default()
    };

    ApiTester::new_from_config(config)
        .await
        .test_post_beacon_pool_attester_slashings_valid_v2()
        .await
        .test_post_beacon_pool_attester_slashings_future_fork_v2()
        .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn beacon_pools_post_attester_slashings_invalid_v2() {
    ApiTester::new()
        .await
        .test_post_beacon_pool_attester_slashings_invalid_v2()
        .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn beacon_pools_post_proposer_slashings_valid() {
    ApiTester::new()
        .await
        .test_post_beacon_pool_proposer_slashings_valid()
        .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn beacon_pools_post_proposer_slashings_invalid() {
    ApiTester::new()
        .await
        .test_post_beacon_pool_proposer_slashings_invalid()
        .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn beacon_pools_post_voluntary_exits_valid() {
    ApiTester::new()
        .await
        .test_post_beacon_pool_voluntary_exits_valid()
        .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn beacon_pools_post_voluntary_exits_invalid() {
    ApiTester::new()
        .await
        .test_post_beacon_pool_voluntary_exits_invalid()
        .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn config_get() {
    ApiTester::new()
        .await
        .test_get_config_fork_schedule()
        .await
        .test_get_config_spec()
        .await
        .test_get_config_deposit_contract()
        .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn debug_get() {
    ApiTester::new_with_hard_forks()
        .await
        .test_get_debug_beacon_states()
        .await
        .test_get_debug_beacon_heads()
        .await
        .test_get_debug_fork_choice_v1()
        .await
        .test_get_debug_fork_choice_v2()
        .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn node_get() {
    ApiTester::new()
        .await
        .test_get_node_version()
        .await
        .test_get_node_version_v2()
        .await
        .test_get_node_syncing()
        .await
        .test_get_node_syncing_stalled()
        .await
        .test_get_node_identity()
        .await
        .test_get_node_health()
        .await
        .test_get_node_peers_by_id()
        .await
        .test_get_node_peers()
        .await
        .test_get_node_peer_count()
        .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn get_light_client_updates() {
    let config = ApiTesterConfig {
        spec: ForkName::Altair.make_genesis_spec(E::default_spec()),
        ..<_>::default()
    };
    ApiTester::new_from_config(config)
        .await
        .test_get_beacon_light_client_updates()
        .await
        .test_get_beacon_light_client_updates_ssz()
        .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn get_light_client_bootstrap() {
    let config = ApiTesterConfig {
        spec: ForkName::Altair.make_genesis_spec(E::default_spec()),
        ..<_>::default()
    };
    ApiTester::new_from_config(config)
        .await
        .test_get_beacon_light_client_bootstrap()
        .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn get_light_client_optimistic_update() {
    let config = ApiTesterConfig {
        spec: ForkName::Altair.make_genesis_spec(E::default_spec()),
        ..<_>::default()
    };
    ApiTester::new_from_config(config)
        .await
        .test_get_beacon_light_client_optimistic_update()
        .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn get_light_client_finality_update() {
    let config = ApiTesterConfig {
        spec: ForkName::Altair.make_genesis_spec(E::default_spec()),
        ..<_>::default()
    };
    ApiTester::new_from_config(config)
        .await
        .test_get_beacon_light_client_finality_update()
        .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn get_validator_duties_early() {
    if !fork_name_from_env().is_some_and(|f| f.gloas_enabled()) {
        return;
    }
    ApiTester::new_with_hard_forks()
        .await
        .test_get_validator_duties_early()
        .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn get_validator_duties_attester() {
    ApiTester::new()
        .await
        .test_get_validator_duties_attester()
        .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn get_validator_duties_attester_with_skip_slots() {
    ApiTester::new()
        .await
        .skip_slots(E::slots_per_epoch() * 2)
        .test_get_validator_duties_attester()
        .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn get_validator_duties_proposer() {
    ApiTester::new_from_config(ApiTesterConfig::default().retain_historic_states())
        .await
        .test_get_validator_duties_proposer()
        .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn get_validator_duties_proposer_with_skip_slots() {
    ApiTester::new_from_config(ApiTesterConfig::default().retain_historic_states())
        .await
        .skip_slots(E::slots_per_epoch() * 2)
        .test_get_validator_duties_proposer()
        .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn get_validator_duties_proposer_v2() {
    ApiTester::new_from_config(ApiTesterConfig {
        spec: test_spec::<E>(),
        retain_historic_states: true,
        ..ApiTesterConfig::default()
    })
    .await
    .test_get_validator_duties_proposer_v2()
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn get_validator_duties_proposer_v2_with_skip_slots() {
    ApiTester::new_from_config(ApiTesterConfig {
        spec: test_spec::<E>(),
        retain_historic_states: true,
        ..ApiTesterConfig::default()
    })
    .await
    .skip_slots(E::slots_per_epoch() * 2)
    .test_get_validator_duties_proposer_v2()
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn get_validator_duties_ptc() {
    if !fork_name_from_env().is_some_and(|f| f.gloas_enabled()) {
        return;
    }
    ApiTester::new_with_hard_forks()
        .await
        .test_get_validator_duties_ptc()
        .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn get_validator_duties_ptc_with_skip_slots() {
    if !fork_name_from_env().is_some_and(|f| f.gloas_enabled()) {
        return;
    }
    ApiTester::new_with_hard_forks()
        .await
        .skip_slots(E::slots_per_epoch() * 2)
        .test_get_validator_duties_ptc()
        .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn block_production() {
    ApiTester::new().await.test_block_production().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn block_production_with_skip_slots() {
    ApiTester::new()
        .await
        .skip_slots(E::slots_per_epoch() * 2)
        .test_block_production()
        .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn block_production_no_verify_randao() {
    ApiTester::new()
        .await
        .test_block_production_no_verify_randao()
        .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn block_production_verify_randao_invalid() {
    ApiTester::new()
        .await
        .test_block_production_verify_randao_invalid()
        .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn block_production_ssz_full_payload() {
    ApiTester::new().await.test_block_production_ssz().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn block_production_ssz_with_skip_slots() {
    ApiTester::new()
        .await
        .skip_slots(E::slots_per_epoch() * 2)
        .test_block_production_ssz()
        .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn block_production_ssz_v3() {
    ApiTester::new().await.test_block_production_v3_ssz().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn block_production_v3_ssz_with_skip_slots() {
    ApiTester::new()
        .await
        .skip_slots(E::slots_per_epoch() * 2)
        .test_block_production_v3_ssz()
        .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn block_production_v4() {
    ApiTester::new_with_hard_forks()
        .await
        .test_block_production_v4_without_payload()
        .await
        .test_block_production_v4_without_payload_ssz()
        .await
        .test_block_production_v4_with_payload()
        .await
        .test_block_production_v4_with_payload_ssz()
        .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn blinded_block_production_full_payload_premerge() {
    ApiTester::new().await.test_blinded_block_production().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn blinded_block_production_ssz_full_payload_premerge() {
    ApiTester::new()
        .await
        .test_blinded_block_production_ssz()
        .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn blinded_block_production_with_skip_slots_full_payload_premerge() {
    ApiTester::new()
        .await
        .skip_slots(E::slots_per_epoch() * 2)
        .test_blinded_block_production()
        .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn blinded_block_production_ssz_with_skip_slots_full_payload_premerge() {
    ApiTester::new()
        .await
        .skip_slots(E::slots_per_epoch() * 2)
        .test_blinded_block_production_ssz()
        .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn blinded_block_production_no_verify_randao_full_payload_premerge() {
    ApiTester::new()
        .await
        .test_blinded_block_production_no_verify_randao()
        .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn blinded_block_production_verify_randao_invalid_full_payload_premerge() {
    ApiTester::new()
        .await
        .test_blinded_block_production_verify_randao_invalid()
        .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn blinded_block_production_blinded_payload_premerge() {
    ApiTester::new().await.test_blinded_block_production().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn blinded_block_production_with_skip_slots_blinded_payload_premerge() {
    ApiTester::new()
        .await
        .skip_slots(E::slots_per_epoch() * 2)
        .test_blinded_block_production()
        .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn blinded_block_production_no_verify_randao_blinded_payload_premerge() {
    ApiTester::new()
        .await
        .test_blinded_block_production_no_verify_randao()
        .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn blinded_block_production_verify_randao_invalid_blinded_payload_premerge() {
    ApiTester::new()
        .await
        .test_blinded_block_production_verify_randao_invalid()
        .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn get_validator_attestation_data() {
    ApiTester::new()
        .await
        .test_get_validator_attestation_data()
        .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn get_validator_attestation_data_ssz() {
    ApiTester::new()
        .await
        .test_get_validator_attestation_data_ssz()
        .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn get_validator_attestation_data_with_skip_slots() {
    ApiTester::new()
        .await
        .skip_slots(E::slots_per_epoch() * 2)
        .test_get_validator_attestation_data()
        .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn get_validator_payload_attestation_data() {
    if !fork_name_from_env().is_some_and(|f| f.gloas_enabled()) {
        return;
    }
    ApiTester::new_with_hard_forks()
        .await
        .test_get_validator_payload_attestation_data()
        .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn get_validator_payload_attestation_data_pre_gloas() {
    if fork_name_from_env().is_some_and(|f| f.gloas_enabled()) {
        return;
    }
    ApiTester::new()
        .await
        .test_get_validator_payload_attestation_data_pre_gloas()
        .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn get_validator_payload_attestation_data_no_block() {
    if !fork_name_from_env().is_some_and(|f| f.gloas_enabled()) {
        return;
    }
    ApiTester::new_with_hard_forks()
        .await
        .test_get_validator_payload_attestation_data_no_block()
        .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn payload_attestation_present_after_envelope_publish() {
    ApiTester::new_with_hard_forks()
        .await
        .test_payload_attestation_present_after_envelope_publish()
        .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn envelope_api() {
    if !fork_name_from_env().is_some_and(|f| f.gloas_enabled()) {
        return;
    }
    ApiTester::new_with_hard_forks()
        .await
        .test_block_production_v4_missing_include_payload_returns_400()
        .await
        .test_block_production_v4_missing_consensus_version_header_returns_400()
        .await
        .test_block_production_v4_zero_length_entry_fields_return_400()
        .await
        .test_builder_preferences_missing_consensus_version_header_returns_400()
        .await
        .test_builder_preferences_zero_length_entry_fields_return_400()
        .await
        .test_builder_preferences_oversize_list_returns_400()
        .await
        .test_builder_preferences_without_builder_service_returns_400()
        .await
        .test_envelope_post_consensus_invalid_returns_400_no_broadcast()
        .await
        .test_envelope_post_gossip_partial_pass_returns_202()
        .await
        .test_envelope_post_equivocation_returns_400()
        .await
        .test_envelope_post_stateful_no_cached_blobs_returns_400()
        .await
        .test_get_beacon_execution_payload_envelopes()
        .await
        .test_envelope_post_when_syncing_returns_503()
        .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn payload_attestation_unavailable_without_envelope() {
    ApiTester::new_with_hard_forks()
        .await
        .test_payload_attestation_unavailable_without_envelope()
        .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn post_beacon_pool_payload_attestations_valid() {
    if !fork_name_from_env().is_some_and(|f| f.gloas_enabled()) {
        return;
    }
    ApiTester::new_with_hard_forks()
        .await
        .test_post_beacon_pool_payload_attestations_valid()
        .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn post_beacon_pool_payload_attestations_valid_ssz() {
    if !fork_name_from_env().is_some_and(|f| f.gloas_enabled()) {
        return;
    }
    // Use a separate harness from the JSON variant so that the SSZ sub-test does
    // not collide with the JSON sub-test in the gossip dedup cache (with the
    // small `VALIDATOR_COUNT` used by these tests, the slot's PTC may hold only
    // one distinct validator, making the second message a duplicate).
    ApiTester::new_with_hard_forks()
        .await
        .test_post_beacon_pool_payload_attestations_valid_ssz()
        .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn get_beacon_pool_payload_attestations() {
    if !fork_name_from_env().is_some_and(|f| f.gloas_enabled()) {
        return;
    }
    ApiTester::new_with_hard_forks()
        .await
        .test_get_beacon_pool_payload_attestations()
        .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn get_beacon_pool_payload_attestations_ssz() {
    if !fork_name_from_env().is_some_and(|f| f.gloas_enabled()) {
        return;
    }
    ApiTester::new_with_hard_forks()
        .await
        .test_get_beacon_pool_payload_attestations_ssz()
        .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn get_validator_aggregate_attestation_v1() {
    ApiTester::new()
        .await
        .test_get_validator_aggregate_attestation_v1()
        .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn get_validator_aggregate_attestation_v2() {
    ApiTester::new()
        .await
        .test_get_validator_aggregate_attestation_v2()
        .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn get_validator_aggregate_attestation_v2_ssz() {
    ApiTester::new()
        .await
        .test_get_validator_aggregate_attestation_v2_ssz()
        .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn get_validator_aggregate_attestation_with_skip_slots_v1() {
    ApiTester::new()
        .await
        .skip_slots(E::slots_per_epoch() * 2)
        .test_get_validator_aggregate_attestation_v1()
        .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn get_validator_aggregate_attestation_with_skip_slots_v2() {
    ApiTester::new()
        .await
        .skip_slots(E::slots_per_epoch() * 2)
        .test_get_validator_aggregate_attestation_v2()
        .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn get_validator_aggregate_and_proofs_valid_v1() {
    ApiTester::new()
        .await
        .test_get_validator_aggregate_and_proofs_valid_v1()
        .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn get_validator_aggregate_and_proofs_valid_with_skip_slots_v1() {
    ApiTester::new()
        .await
        .skip_slots(E::slots_per_epoch() * 2)
        .test_get_validator_aggregate_and_proofs_valid_v1()
        .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn get_validator_aggregate_and_proofs_valid_v2() {
    ApiTester::new()
        .await
        .test_get_validator_aggregate_and_proofs_valid_v2()
        .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn get_validator_aggregate_and_proofs_valid_with_skip_slots_v2() {
    ApiTester::new()
        .await
        .skip_slots(E::slots_per_epoch() * 2)
        .test_get_validator_aggregate_and_proofs_valid_v2()
        .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn get_validator_aggregate_and_proofs_invalid_v1() {
    ApiTester::new()
        .await
        .test_get_validator_aggregate_and_proofs_invalid_v1()
        .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn get_validator_aggregate_and_proofs_invalid_with_skip_slots_v1() {
    ApiTester::new()
        .await
        .skip_slots(E::slots_per_epoch() * 2)
        .test_get_validator_aggregate_and_proofs_invalid_v1()
        .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn get_validator_aggregate_and_proofs_invalid_v2() {
    ApiTester::new()
        .await
        .test_get_validator_aggregate_and_proofs_invalid_v2()
        .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn get_validator_aggregate_and_proofs_invalid_with_skip_slots_v2() {
    ApiTester::new()
        .await
        .skip_slots(E::slots_per_epoch() * 2)
        .test_get_validator_aggregate_and_proofs_invalid_v2()
        .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn get_validator_beacon_committee_subscriptions() {
    ApiTester::new()
        .await
        .test_get_validator_beacon_committee_subscriptions()
        .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn post_validator_register_validator() {
    ApiTester::new()
        .await
        .test_post_validator_register_validator()
        .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn post_validator_register_validator_slashed() {
    ApiTester::new()
        .await
        .test_post_validator_register_validator_slashed()
        .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn post_validator_register_valid() {
    // Gloas builder model is fundamentally different (bids, not payloads).
    if test_spec::<E>().is_gloas_scheduled() {
        return;
    }
    ApiTester::new_mev_tester()
        .await
        .test_payload_respects_registration()
        .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn post_validator_zero_builder_boost_factor() {
    // Gloas builder model is fundamentally different (bids, not payloads).
    if test_spec::<E>().is_gloas_scheduled() {
        return;
    }
    ApiTester::new_mev_tester()
        .await
        .test_payload_v3_zero_builder_boost_factor()
        .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn post_validator_max_builder_boost_factor() {
    // Gloas builder model is fundamentally different (bids, not payloads).
    if test_spec::<E>().is_gloas_scheduled() {
        return;
    }
    ApiTester::new_mev_tester()
        .await
        .test_payload_v3_max_builder_boost_factor()
        .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn post_validator_register_valid_v3() {
    // Gloas builder model is fundamentally different (bids, not payloads).
    if test_spec::<E>().is_gloas_scheduled() {
        return;
    }
    ApiTester::new_mev_tester()
        .await
        .test_payload_v3_respects_registration()
        .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn post_validator_register_gas_limit_mutation() {
    // Gloas builder model is fundamentally different (bids, not payloads).
    if test_spec::<E>().is_gloas_scheduled() {
        return;
    }
    ApiTester::new_mev_tester()
        .await
        .test_builder_payload_rejected_when_gas_limit_incorrect()
        .await
        .test_payload_accepts_mutated_gas_limit()
        .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn post_validator_register_gas_limit_mutation_v3() {
    // Gloas builder model is fundamentally different (bids, not payloads).
    if test_spec::<E>().is_gloas_scheduled() {
        return;
    }
    ApiTester::new_mev_tester()
        .await
        .test_payload_v3_accepts_mutated_gas_limit()
        .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn post_validator_register_fee_recipient_mutation() {
    // Gloas builder model is fundamentally different (bids, not payloads).
    if test_spec::<E>().is_gloas_scheduled() {
        return;
    }
    ApiTester::new_mev_tester()
        .await
        .test_payload_accepts_changed_fee_recipient()
        .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn post_validator_register_fee_recipient_mutation_v3() {
    // Gloas builder model is fundamentally different (bids, not payloads).
    if test_spec::<E>().is_gloas_scheduled() {
        return;
    }
    ApiTester::new_mev_tester()
        .await
        .test_payload_v3_accepts_changed_fee_recipient()
        .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn get_blinded_block_invalid_parent_hash() {
    // Gloas builder model is fundamentally different (bids, not payloads).
    if test_spec::<E>().is_gloas_scheduled() {
        return;
    }
    ApiTester::new_mev_tester()
        .await
        .test_payload_rejects_invalid_parent_hash()
        .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn get_full_block_invalid_parent_hash_v3() {
    // Gloas builder model is fundamentally different (bids, not payloads).
    if test_spec::<E>().is_gloas_scheduled() {
        return;
    }
    ApiTester::new_mev_tester()
        .await
        .test_payload_v3_rejects_invalid_parent_hash()
        .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn get_blinded_block_invalid_prev_randao() {
    // Gloas builder model is fundamentally different (bids, not payloads).
    if test_spec::<E>().is_gloas_scheduled() {
        return;
    }
    ApiTester::new_mev_tester()
        .await
        .test_payload_rejects_invalid_prev_randao()
        .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn get_full_block_invalid_prev_randao_v3() {
    // Gloas builder model is fundamentally different (bids, not payloads).
    if test_spec::<E>().is_gloas_scheduled() {
        return;
    }
    ApiTester::new_mev_tester()
        .await
        .test_payload_v3_rejects_invalid_prev_randao()
        .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn get_blinded_block_invalid_block_number() {
    // Gloas builder model is fundamentally different (bids, not payloads).
    if test_spec::<E>().is_gloas_scheduled() {
        return;
    }
    ApiTester::new_mev_tester()
        .await
        .test_payload_rejects_invalid_block_number()
        .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn get_full_block_invalid_block_number_v3() {
    // Gloas builder model is fundamentally different (bids, not payloads).
    if test_spec::<E>().is_gloas_scheduled() {
        return;
    }
    ApiTester::new_mev_tester()
        .await
        .test_payload_v3_rejects_invalid_block_number()
        .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn get_blinded_block_invalid_timestamp() {
    // Gloas builder model is fundamentally different (bids, not payloads).
    if test_spec::<E>().is_gloas_scheduled() {
        return;
    }
    ApiTester::new_mev_tester()
        .await
        .test_payload_rejects_invalid_timestamp()
        .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn get_full_block_invalid_timestamp_v3() {
    // Gloas builder model is fundamentally different (bids, not payloads).
    if test_spec::<E>().is_gloas_scheduled() {
        return;
    }
    ApiTester::new_mev_tester()
        .await
        .test_payload_v3_rejects_invalid_timestamp()
        .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn get_blinded_block_invalid_signature() {
    // Gloas builder model is fundamentally different (bids, not payloads).
    if test_spec::<E>().is_gloas_scheduled() {
        return;
    }
    ApiTester::new_mev_tester()
        .await
        .test_payload_rejects_invalid_signature()
        .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn get_full_block_invalid_signature_v3() {
    // Gloas builder model is fundamentally different (bids, not payloads).
    if test_spec::<E>().is_gloas_scheduled() {
        return;
    }
    ApiTester::new_mev_tester()
        .await
        .test_payload_v3_rejects_invalid_signature()
        .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn builder_chain_health_skips() {
    // Gloas builder model is fundamentally different (bids, not payloads).
    if test_spec::<E>().is_gloas_scheduled() {
        return;
    }
    ApiTester::new_mev_tester()
        .await
        .test_builder_chain_health_skips()
        .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn builder_chain_health_skips_v3() {
    // Gloas builder model is fundamentally different (bids, not payloads).
    if test_spec::<E>().is_gloas_scheduled() {
        return;
    }
    ApiTester::new_mev_tester()
        .await
        .test_builder_v3_chain_health_skips()
        .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn builder_chain_health_skips_per_epoch() {
    // Gloas builder model is fundamentally different (bids, not payloads).
    if test_spec::<E>().is_gloas_scheduled() {
        return;
    }
    ApiTester::new_mev_tester()
        .await
        .test_builder_chain_health_skips_per_epoch()
        .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn builder_chain_health_skips_per_epoch_v3() {
    // Gloas builder model is fundamentally different (bids, not payloads).
    if test_spec::<E>().is_gloas_scheduled() {
        return;
    }
    ApiTester::new_mev_tester()
        .await
        .test_builder_v3_chain_health_skips_per_epoch()
        .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn builder_chain_health_epochs_since_finalization() {
    // Gloas builder model is fundamentally different (bids, not payloads).
    if test_spec::<E>().is_gloas_scheduled() {
        return;
    }
    ApiTester::new_mev_tester()
        .await
        .test_builder_chain_health_epochs_since_finalization()
        .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn builder_chain_health_epochs_since_finalization_v3() {
    // Gloas builder model is fundamentally different (bids, not payloads).
    if test_spec::<E>().is_gloas_scheduled() {
        return;
    }
    ApiTester::new_mev_tester()
        .await
        .test_builder_v3_chain_health_epochs_since_finalization()
        .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn builder_chain_health_optimistic_head() {
    // Gloas builder model is fundamentally different (bids, not payloads).
    if test_spec::<E>().is_gloas_scheduled() {
        return;
    }
    ApiTester::new_mev_tester()
        .await
        .test_builder_chain_health_optimistic_head()
        .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn builder_chain_health_optimistic_head_v3() {
    // Gloas builder model is fundamentally different (bids, not payloads).
    if test_spec::<E>().is_gloas_scheduled() {
        return;
    }
    ApiTester::new_mev_tester()
        .await
        .test_builder_v3_chain_health_optimistic_head()
        .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn builder_payload_chosen_by_profit() {
    ApiTester::new_mev_tester_default_payload_value()
        .await
        .test_builder_payload_chosen_when_more_profitable()
        .await
        .test_local_payload_chosen_when_equally_profitable()
        .await
        .test_local_payload_chosen_when_more_profitable()
        .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn builder_payload_chosen_by_profit_v3() {
    ApiTester::new_mev_tester_default_payload_value()
        .await
        .test_builder_payload_v3_chosen_when_more_profitable()
        .await
        .test_local_payload_v3_chosen_when_equally_profitable()
        .await
        .test_local_payload_v3_chosen_when_more_profitable()
        .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn builder_works_post_capella() {
    let mut config = ApiTesterConfig::default();
    config.spec.altair_fork_epoch = Some(Epoch::new(0));
    config.spec.bellatrix_fork_epoch = Some(Epoch::new(0));
    config.spec.capella_fork_epoch = Some(Epoch::new(0));

    ApiTester::new_from_config(config)
        .await
        .test_post_validator_register_validator()
        .await
        .test_builder_works_post_capella()
        .await
        .test_lighthouse_rejects_invalid_withdrawals_root()
        .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn builder_works_post_deneb() {
    let mut config = ApiTesterConfig::default();
    config.spec.altair_fork_epoch = Some(Epoch::new(0));
    config.spec.bellatrix_fork_epoch = Some(Epoch::new(0));
    config.spec.capella_fork_epoch = Some(Epoch::new(0));
    config.spec.deneb_fork_epoch = Some(Epoch::new(0));

    ApiTester::new_from_config(config)
        .await
        .test_post_validator_register_validator()
        .await
        .test_builder_works_post_deneb()
        .await
        .test_lighthouse_rejects_invalid_withdrawals_root_v3()
        .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn get_blob_sidecars() {
    let mut config = ApiTesterConfig {
        retain_historic_states: false,
        spec: E::default_spec(),
        node_custody_type: NodeCustodyType::Supernode,
    };
    config.spec.altair_fork_epoch = Some(Epoch::new(0));
    config.spec.bellatrix_fork_epoch = Some(Epoch::new(0));
    config.spec.capella_fork_epoch = Some(Epoch::new(0));
    config.spec.deneb_fork_epoch = Some(Epoch::new(0));
    config.spec.electra_fork_epoch = Some(Epoch::new(0));
    config.spec.fulu_fork_epoch = Some(Epoch::new(0));

    ApiTester::new_from_config(config)
        .await
        .test_post_beacon_blocks_valid()
        .await
        .test_get_blob_sidecars(false)
        .await
        .test_get_blob_sidecars(true)
        .await
        .test_get_blobs(false)
        .await
        .test_get_blobs(true)
        .await
        .test_get_blobs_follow_commitment_order()
        .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn get_blobs_post_fulu_supernode() {
    let mut config = ApiTesterConfig {
        retain_historic_states: false,
        spec: E::default_spec(),
        node_custody_type: NodeCustodyType::Supernode,
    };
    config.spec.altair_fork_epoch = Some(Epoch::new(0));
    config.spec.bellatrix_fork_epoch = Some(Epoch::new(0));
    config.spec.capella_fork_epoch = Some(Epoch::new(0));
    config.spec.deneb_fork_epoch = Some(Epoch::new(0));
    config.spec.electra_fork_epoch = Some(Epoch::new(0));
    config.spec.fulu_fork_epoch = Some(Epoch::new(0));

    ApiTester::new_from_config(config)
        .await
        .test_post_beacon_blocks_valid()
        .await
        // We can call the same get_blobs function in this test
        // because the function will call get_blobs_by_versioned_hashes which handles peerDAS post-Fulu
        .test_get_blobs(false)
        .await
        .test_get_blobs(true)
        .await
        .test_get_blobs_follow_commitment_order()
        .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn get_blobs_post_fulu_full_node() {
    let mut config = ApiTesterConfig::default();
    config.spec.altair_fork_epoch = Some(Epoch::new(0));
    config.spec.bellatrix_fork_epoch = Some(Epoch::new(0));
    config.spec.capella_fork_epoch = Some(Epoch::new(0));
    config.spec.deneb_fork_epoch = Some(Epoch::new(0));
    config.spec.electra_fork_epoch = Some(Epoch::new(0));
    config.spec.fulu_fork_epoch = Some(Epoch::new(0));

    ApiTester::new_from_config(config)
        .await
        .test_post_beacon_blocks_valid()
        .await
        .test_get_blobs_post_fulu_full_node(false)
        .await
        .test_get_blobs_post_fulu_full_node(true)
        .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn get_blob_sidecars_pruned() {
    let mut config = ApiTesterConfig::default();
    config.spec.altair_fork_epoch = Some(Epoch::new(0));
    config.spec.bellatrix_fork_epoch = Some(Epoch::new(0));
    config.spec.capella_fork_epoch = Some(Epoch::new(0));
    config.spec.deneb_fork_epoch = Some(Epoch::new(0));

    ApiTester::new_from_config(config)
        .await
        .test_get_blob_sidecars_pruned(false)
        .await
        .test_get_blob_sidecars_pruned(true)
        .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn get_blob_sidecars_pre_deneb() {
    let mut config = ApiTesterConfig::default();
    config.spec.altair_fork_epoch = Some(Epoch::new(0));
    config.spec.bellatrix_fork_epoch = Some(Epoch::new(0));
    config.spec.capella_fork_epoch = Some(Epoch::new(0));
    config.spec.deneb_fork_epoch = Some(Epoch::new(1));

    ApiTester::new_from_config(config)
        .await
        .test_get_blob_sidecars_pre_deneb()
        .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn post_validator_liveness_epoch() {
    ApiTester::new()
        .await
        .test_post_validator_liveness_epoch()
        .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn lighthouse_endpoints() {
    ApiTester::new()
        .await
        .test_get_lighthouse_health()
        .await
        .test_get_lighthouse_syncing()
        .await
        .test_get_lighthouse_proto_array()
        .await
        .test_get_lighthouse_validator_inclusion()
        .await
        .test_get_lighthouse_validator_inclusion_global()
        .await
        .test_post_lighthouse_database_reconstruct()
        .await
        .test_post_lighthouse_liveness()
        .await
        .test_post_lighthouse_add_remove_peer()
        .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn optimistic_responses() {
    // Gloas builder model is fundamentally different (bids, not payloads).
    if test_spec::<E>().is_gloas_scheduled() {
        return;
    }
    ApiTester::new_with_hard_forks()
        .await
        .test_check_optimistic_responses()
        .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn expected_withdrawals_invalid_pre_capella() {
    let mut config = ApiTesterConfig::default();
    config.spec.altair_fork_epoch = Some(Epoch::new(0));
    ApiTester::new_from_config(config)
        .await
        .test_get_expected_withdrawals_pre_capella()
        .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn expected_withdrawals_invalid_state() {
    let mut config = ApiTesterConfig::default();
    config.spec.altair_fork_epoch = Some(Epoch::new(0));
    config.spec.bellatrix_fork_epoch = Some(Epoch::new(0));
    config.spec.capella_fork_epoch = Some(Epoch::new(0));
    ApiTester::new_from_config(config)
        .await
        .test_get_expected_withdrawals_invalid_state()
        .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn expected_withdrawals_valid_capella() {
    let mut config = ApiTesterConfig::default();
    config.spec.altair_fork_epoch = Some(Epoch::new(0));
    config.spec.bellatrix_fork_epoch = Some(Epoch::new(0));
    config.spec.capella_fork_epoch = Some(Epoch::new(0));
    ApiTester::new_from_config(config)
        .await
        .test_get_expected_withdrawals_capella()
        .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn get_beacon_rewards_blocks_fulu() {
    let mut config = ApiTesterConfig::default();
    config.spec.altair_fork_epoch = Some(Epoch::new(0));
    config.spec.bellatrix_fork_epoch = Some(Epoch::new(0));
    config.spec.capella_fork_epoch = Some(Epoch::new(0));
    config.spec.deneb_fork_epoch = Some(Epoch::new(0));
    config.spec.electra_fork_epoch = Some(Epoch::new(0));
    config.spec.fulu_fork_epoch = Some(Epoch::new(0));
    ApiTester::new_from_config(config)
        .await
        .test_beacon_block_rewards_fulu()
        .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn get_beacon_rewards_sync_committee_fulu() {
    let mut config = ApiTesterConfig::default();
    config.spec.altair_fork_epoch = Some(Epoch::new(0));
    config.spec.bellatrix_fork_epoch = Some(Epoch::new(0));
    config.spec.capella_fork_epoch = Some(Epoch::new(0));
    config.spec.deneb_fork_epoch = Some(Epoch::new(0));
    config.spec.electra_fork_epoch = Some(Epoch::new(0));
    config.spec.fulu_fork_epoch = Some(Epoch::new(0));
    ApiTester::new_from_config(config)
        .await
        .test_beacon_sync_committee_rewards_fulu()
        .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn get_beacon_rewards_attestations_fulu() {
    let mut config = ApiTesterConfig::default();
    config.spec.altair_fork_epoch = Some(Epoch::new(0));
    config.spec.bellatrix_fork_epoch = Some(Epoch::new(0));
    config.spec.capella_fork_epoch = Some(Epoch::new(0));
    config.spec.deneb_fork_epoch = Some(Epoch::new(0));
    config.spec.electra_fork_epoch = Some(Epoch::new(0));
    config.spec.fulu_fork_epoch = Some(Epoch::new(0));
    ApiTester::new_from_config(config)
        .await
        .test_beacon_attestation_rewards_fulu()
        .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn get_validator_blocks_http_api_path() {
    ApiTester::new()
        .await
        .get_validator_blocks_v3_path_graffiti_policy()
        .await
        .post_validator_blocks_v4_path_graffiti_policy()
        .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn post_validator_proposer_preferences() {
    if !fork_name_from_env().is_some_and(|f| f.gloas_enabled()) {
        return;
    }
    ApiTester::new_with_hard_forks()
        .await
        .test_post_validator_proposer_preferences_valid()
        .await
        .test_post_validator_proposer_preferences_valid_ssz()
        .await
        .test_post_validator_proposer_preferences_invalid_sig()
        .await
        .test_post_validator_proposer_preferences_invalid_sig_ssz()
        .await
        .test_post_validator_proposer_preferences_duplicate()
        .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn get_beacon_proposer_preferences() {
    if !fork_name_from_env().is_some_and(|f| f.gloas_enabled()) {
        return;
    }
    ApiTester::new_with_hard_forks()
        .await
        .test_get_beacon_proposer_preferences()
        .await
        .test_get_beacon_proposer_preferences_ssz()
        .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn get_beacon_proposer_preferences_before_gloas() {
    let mut spec = ForkName::Fulu.make_genesis_spec(E::default_spec());
    spec.gloas_fork_epoch = Some(Epoch::new(6));
    let config = ApiTesterConfig {
        spec,
        ..<_>::default()
    };
    let tester = ApiTester::new_from_config(config).await;

    assert_eq!(
        tester
            .chain
            .spec
            .fork_name_at_slot::<E>(tester.chain.slot().unwrap()),
        ForkName::Fulu
    );
    let mut signed = SignedProposerPreferences::empty();
    signed.message.proposal_slot = Epoch::new(6).start_slot(E::slots_per_epoch());
    tester
        .chain
        .gossip_verified_proposer_preferences_cache
        .insert_preferences(GossipVerifiedProposerPreferences {
            signed_preferences: Arc::new(signed.clone()),
        });

    let response = tester
        .client
        .get_beacon_proposer_preferences(Some(signed.message.proposal_slot), None)
        .await
        .unwrap();
    assert_eq!(response.data(), &vec![signed]);
    assert_eq!(response.version(), Some(ForkName::Gloas));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn post_beacon_execution_payload_bids() {
    if !fork_name_from_env().is_some_and(|f| f.gloas_enabled()) {
        return;
    }
    ApiTester::new_with_hard_forks()
        .await
        .test_post_beacon_execution_payload_bids_json()
        .await
        .test_post_beacon_execution_payload_bids_ssz()
        .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn inclusion_list_publish_pre_heze() {
    if fork_name_from_env().is_some_and(|f| f.heze_enabled()) {
        return;
    }
    ApiTester::new_with_hard_forks()
        .await
        .test_inclusion_list_post_pre_heze_returns_400()
        .await
        .test_inclusion_list_post_ssz_pre_heze_returns_400()
        .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn inclusion_list_api() {
    if !fork_name_from_env().is_some_and(|f| f.heze_enabled()) {
        return;
    }

    ApiTester::new_with_hard_forks()
        .await
        .test_inclusion_list_post_fork_name_invalid_returns_400()
        .await
        .test_inclusion_list_post_ssz_fork_name_invalid_returns_400()
        .await
        .test_inclusion_list_post_while_syncing_returns_503()
        .await
        .test_inclusion_list_post_ssz_while_syncing_returns_503()
        .await
        .test_inclusion_list_post_valid()
        .await
        .test_inclusion_list_post_ssz_valid()
        .await
        .test_inclusion_list_post_invalid_signature_returns_400()
        .await
        .test_inclusion_list_post_non_committee_member_returns_400()
        .await
        .test_inclusion_list_post_empty_transactions_is_not_published()
        .await
        .test_inclusion_list_post_known_is_not_republished()
        .await;
}
