use crate::execution_engine::{
    ACCOUNT1, ACCOUNT2, ExecutionEngine, GenericExecutionEngine, KEYSTORE_PASSWORD, PRIVATE_KEYS,
};
use crate::transactions::transactions;
use alloy_network::{EthereumWallet, TransactionBuilder};
use alloy_primitives::Address as AlloyAddress;
use alloy_provider::{Provider, ProviderBuilder};
use alloy_signer_local::PrivateKeySigner;
use bls::PublicKeyBytes;
use execution_layer::test_utils::DEFAULT_GAS_LIMIT;
use execution_layer::{
    BlockByNumberQuery, BlockProposalContentsType, BuilderParams, ChainHealth, ExecutionLayer,
    LATEST_TAG, PayloadAttributes, PayloadParameters, PayloadStatus,
};
use fixed_bytes::FixedBytesExtended;
use fork_choice::ForkchoiceUpdateParameters;
use reqwest::{Client, header::CONTENT_TYPE};
use sensitive_url::SensitiveUrl;
use serde_json::{Value, json};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use task_executor::TaskExecutor;
use tokio::time::sleep;
use types::execution::BlockProductionVersion;
use types::{
    Address, ChainSpec, EthSpec, ExecutionBlockHash, ExecutionPayload, ExecutionPayloadHeader,
    ForkName, Hash256, Slot, Spec, Uint256,
};

const EXECUTION_ENGINE_START_TIMEOUT: Duration = Duration::from_secs(60);
const PAYLOAD_BODY_TIMEOUT: Duration = Duration::from_secs(5);

const TEST_FORK: ForkName = ForkName::Capella;

struct ExecutionPair<Engine, E: EthSpec> {
    /// The Lighthouse `ExecutionLayer` struct, connected to the `execution_engine` via HTTP.
    execution_layer: ExecutionLayer<E>,
    /// A handle to external EE process, once this is dropped the process will be killed.
    #[allow(dead_code)]
    execution_engine: ExecutionEngine<Engine>,
}

/// A rig that holds two EE processes for testing.
///
/// There are two EEs held here so that we can test out-of-order application of payloads, and other
/// edge-cases.
pub struct TestRig<Engine, E: EthSpec = Spec> {
    #[allow(dead_code)]
    runtime: Arc<tokio::runtime::Runtime>,
    ee_a: ExecutionPair<Engine, E>,
    ee_b: ExecutionPair<Engine, E>,
    spec: ChainSpec,
    _runtime_shutdown: async_channel::Sender<()>,
    use_local_signing: bool,
}

/// Import a private key into the execution engine and unlock it so that we can
/// make transactions with the corresponding account.
async fn import_and_unlock(http_url: SensitiveUrl, priv_keys: &[&str], password: &str) {
    for priv_key in priv_keys {
        let body = json!(
            {
                "jsonrpc":"2.0",
                "method":"personal_importRawKey",
                "params":[priv_key, password],
                "id":1
            }
        );

        let client = Client::builder().build().unwrap();
        let request = client
            .post(http_url.expose_full().clone())
            .header(CONTENT_TYPE, "application/json")
            .json(&body);

        let response: Value = request
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap()
            .json()
            .await
            .unwrap();

        let account = response.get("result").unwrap().as_str().unwrap();

        let body = json!(
            {
                "jsonrpc":"2.0",
                "method":"personal_unlockAccount",
                "params":[account, password],
                "id":1
            }
        );

        let request = client
            .post(http_url.expose_full().clone())
            .header(CONTENT_TYPE, "application/json")
            .json(&body);

        let _response: Value = request
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap()
            .json()
            .await
            .unwrap();
    }
}

impl<Engine: GenericExecutionEngine> TestRig<Engine> {
    pub fn new(generic_engine: Engine, use_local_signing: bool) -> Self {
        let runtime = Arc::new(
            tokio::runtime::Builder::new_multi_thread()
                .enable_all()
                .build()
                .unwrap(),
        );
        let (runtime_shutdown, exit) = async_channel::bounded(1);
        let (shutdown_tx, _) = futures::channel::mpsc::channel(1);
        let executor = TaskExecutor::new(Arc::downgrade(&runtime), exit, shutdown_tx);
        let mut spec = TEST_FORK.make_genesis_spec(Spec::default_spec());
        spec.terminal_total_difficulty = Uint256::ZERO;

        let fee_recipient = None;

        let ee_a = {
            let execution_engine = ExecutionEngine::new(generic_engine.clone());
            let url = Some(execution_engine.http_auth_url());

            let config = execution_layer::Config {
                execution_endpoint: url,
                secret_file: None,
                suggested_fee_recipient: Some(Address::repeat_byte(42)),
                default_datadir: execution_engine.datadir(),
                ..Default::default()
            };
            let execution_layer = ExecutionLayer::from_config(config, executor.clone()).unwrap();
            ExecutionPair {
                execution_engine,
                execution_layer,
            }
        };

        let ee_b = {
            let execution_engine = ExecutionEngine::new(generic_engine);
            let url = Some(execution_engine.http_auth_url());

            let config = execution_layer::Config {
                execution_endpoint: url,
                secret_file: None,
                suggested_fee_recipient: fee_recipient,
                default_datadir: execution_engine.datadir(),
                ..Default::default()
            };
            let execution_layer = ExecutionLayer::from_config(config, executor).unwrap();
            ExecutionPair {
                execution_engine,
                execution_layer,
            }
        };

        Self {
            runtime,
            ee_a,
            ee_b,
            spec,
            _runtime_shutdown: runtime_shutdown,
            use_local_signing,
        }
    }

    pub fn perform_tests_blocking(&self) {
        self.runtime
            .handle()
            .block_on(async { self.perform_tests().await });
    }

    pub async fn wait_until_synced(&self) {
        let start_instant = Instant::now();

        for pair in [&self.ee_a, &self.ee_b] {
            loop {
                // Run the routine to check for online nodes.
                pair.execution_layer.watchdog_task().await;

                if !pair.execution_layer.is_offline_or_erroring().await {
                    break;
                } else if start_instant + EXECUTION_ENGINE_START_TIMEOUT > Instant::now() {
                    sleep(Duration::from_millis(500)).await;
                } else {
                    panic!("timeout waiting for execution engines to come online")
                }
            }
        }
    }

    pub async fn perform_tests(&self) {
        self.wait_until_synced().await;

        // TODO(gloas): this needs to be for post-Gloas cases
        let head_payload_status = fork_choice::PayloadStatus::Pending;

        // Create a local signer in case we need to sign transactions locally
        let private_key_signer: PrivateKeySigner =
            PRIVATE_KEYS[0].parse().expect("Invalid private key");
        let wallet = EthereumWallet::from(private_key_signer);

        // We hardcode the accounts here since some EEs start with a default unlocked account
        let account1 = AlloyAddress::from_slice(&hex::decode(ACCOUNT1).unwrap());
        let account2 = AlloyAddress::from_slice(&hex::decode(ACCOUNT2).unwrap());

        /*
         * Read the genesis block hash from both pairs, check it's equal.
         * Since TTD=0, the genesis block is the terminal PoW block.
         */

        let genesis_block = self
            .ee_a
            .execution_layer
            .get_block_by_number(BlockByNumberQuery::Tag(LATEST_TAG))
            .await
            .unwrap()
            .expect("should have genesis block");

        let terminal_pow_block_hash = genesis_block.block_hash;

        assert_eq!(
            terminal_pow_block_hash,
            self.ee_b
                .execution_layer
                .get_block_by_number(BlockByNumberQuery::Tag(LATEST_TAG))
                .await
                .unwrap()
                .expect("should have genesis block")
                .block_hash
        );

        // Submit transactions before getting payload
        let txs = transactions::<Spec>(account1, account2);
        let mut pending_txs = Vec::new();

        if self.use_local_signing {
            // Sign locally with the Signer middleware
            for (i, mut tx) in txs.clone().into_iter().enumerate() {
                // The local signer uses eth_sendRawTransaction, so we need to manually set the nonce
                tx = tx.with_nonce(i as u64);
                let wallet_provider = ProviderBuilder::new().wallet(wallet.clone()).connect_http(
                    self.ee_a
                        .execution_engine
                        .http_url()
                        .to_string()
                        .parse()
                        .unwrap(),
                );
                let pending_tx = wallet_provider.send_transaction(tx).await.unwrap();
                pending_txs.push(pending_tx);
            }
        } else {
            // Sign on the EE
            // Import and unlock all private keys to sign transactions on the EE
            let _ = futures::future::join_all([&self.ee_a, &self.ee_b].iter().map(|ee| {
                import_and_unlock(
                    ee.execution_engine.http_url(),
                    &PRIVATE_KEYS,
                    KEYSTORE_PASSWORD,
                )
            }))
            .await;

            for tx in txs.clone().into_iter() {
                let pending_tx = self
                    .ee_a
                    .execution_engine
                    .provider
                    .send_transaction(tx)
                    .await
                    .unwrap();
                pending_txs.push(pending_tx);
            }
        }

        /*
         * Execution Engine A:
         *
         * Produce a valid payload atop the terminal block.
         */

        let parent_hash = terminal_pow_block_hash;
        let parent_gas_limit = DEFAULT_GAS_LIMIT;
        let timestamp = timestamp_now();
        let prev_randao = Hash256::zero();
        let head_root = Hash256::zero();
        let justified_block_hash = ExecutionBlockHash::zero();
        let finalized_block_hash = ExecutionBlockHash::zero();
        let forkchoice_update_params = ForkchoiceUpdateParameters {
            head_root,
            head_hash: Some(parent_hash),
            justified_hash: Some(justified_block_hash),
            finalized_hash: Some(finalized_block_hash),
        };
        let proposer_index = 0;

        // To save sending proposer preparation data, just set the fee recipient
        // to the fee recipient configured for EE A.
        let prepared = self
            .ee_a
            .execution_layer
            .insert_proposer(
                Slot::new(1), // Insert proposer for the next slot
                head_root,
                fork_choice::PayloadStatus::Pending,
                proposer_index,
                PayloadAttributes::new(
                    timestamp,
                    prev_randao,
                    Address::repeat_byte(42),
                    Some(vec![]),
                    None,
                    None,
                    None,
                ),
            )
            .await;

        assert!(!prepared, "Inserting proposer for the first time");

        // Make a fcu call with the PayloadAttributes that we inserted previously
        let prepare = self
            .ee_a
            .execution_layer
            .notify_forkchoice_updated(
                parent_hash,
                justified_block_hash,
                finalized_block_hash,
                Slot::new(0),
                Hash256::zero(),
                head_payload_status,
                &[],
            )
            .await
            .unwrap();

        assert_eq!(prepare, PayloadStatus::Valid);

        // Add a delay to give the EE sufficient time to pack the
        // submitted transactions into a payload.
        // This is required when running on under resourced nodes and
        // in CI.
        sleep(Duration::from_secs(3)).await;

        let builder_params = BuilderParams {
            pubkey: PublicKeyBytes::empty(),
            slot: Slot::new(0),
            chain_health: ChainHealth::Healthy,
        };
        let suggested_fee_recipient = self
            .ee_a
            .execution_layer
            .get_suggested_fee_recipient(proposer_index)
            .await;
        let payload_attributes = PayloadAttributes::new(
            timestamp,
            prev_randao,
            suggested_fee_recipient,
            Some(vec![]),
            None,
            None,
            None,
        );

        let payload_parameters = PayloadParameters {
            parent_hash,
            parent_gas_limit: Some(parent_gas_limit),
            proposer_gas_limit: None,
            payload_attributes: &payload_attributes,
            forkchoice_update_params: &forkchoice_update_params,
            current_fork: TEST_FORK,
        };

        let block_proposal_content_type = self
            .ee_a
            .execution_layer
            .get_payload(
                payload_parameters,
                builder_params,
                &self.spec,
                None,
                BlockProductionVersion::FullV2,
            )
            .await
            .unwrap();

        let valid_payload = match block_proposal_content_type {
            BlockProposalContentsType::Full(block) => block.to_payload().execution_payload(),
            BlockProposalContentsType::Blinded(_) => panic!("Should always be a full payload"),
        };

        assert_eq!(valid_payload.transactions().len(), pending_txs.len());

        /*
         * Execution Engine A:
         *
         * Indicate that the payload is the head of the chain, before submitting a
         * `notify_new_payload`.
         */
        let head_block_hash = valid_payload.block_hash();
        let finalized_block_hash = ExecutionBlockHash::zero();
        let slot = Slot::new(42);
        let head_block_root = Hash256::repeat_byte(42);
        let status = self
            .ee_a
            .execution_layer
            .notify_forkchoice_updated(
                head_block_hash,
                justified_block_hash,
                finalized_block_hash,
                slot,
                head_block_root,
                head_payload_status,
                &[],
            )
            .await
            .unwrap();
        assert_eq!(status, PayloadStatus::Syncing);

        /*
         * Execution Engine A:
         *
         * Provide the valid payload back to the EE again.
         */

        // TODO: again consider forks here
        let status = self
            .ee_a
            .execution_layer
            .notify_new_payload(valid_payload.to_ref().try_into().unwrap())
            .await
            .unwrap();
        assert_eq!(status, PayloadStatus::Valid);
        check_payload_reconstruction(&self.ee_a, &valid_payload).await;

        /*
         * Execution Engine A:
         *
         * Indicate that the payload is the head of the chain.
         *
         * Do not provide payload attributes (we'll test that later).
         */
        let head_block_hash = valid_payload.block_hash();
        let finalized_block_hash = ExecutionBlockHash::zero();
        let slot = Slot::new(42);
        let head_block_root = Hash256::repeat_byte(42);
        let status = self
            .ee_a
            .execution_layer
            .notify_forkchoice_updated(
                head_block_hash,
                justified_block_hash,
                finalized_block_hash,
                slot,
                head_block_root,
                head_payload_status,
                &[],
            )
            .await
            .unwrap();
        assert_eq!(status, PayloadStatus::Valid);

        // Verify that all submitted txs were successful
        for pending_tx in pending_txs {
            let tx_receipt = pending_tx.get_receipt().await.unwrap();
            assert!(
                tx_receipt.status(),
                "Tx index {:?} has invalid status ",
                tx_receipt.transaction_index
            );
        }

        /*
         * Execution Engine A:
         *
         * Provide an invalidated payload to the EE.
         */

        // TODO: again think about forks here
        let mut invalid_payload = valid_payload.clone();
        *invalid_payload.prev_randao_mut() = Hash256::from_low_u64_be(42);
        let status = self
            .ee_a
            .execution_layer
            .notify_new_payload(invalid_payload.to_ref().try_into().unwrap())
            .await
            .unwrap();
        assert!(matches!(
            status,
            PayloadStatus::InvalidBlockHash { .. }
                // Geth is returning `INVALID` with a `null` LVH to indicate it
                // does not know the invalid ancestor.
                | PayloadStatus::Invalid {
                    latest_valid_hash: None,
                    ..
                }
        ));

        /*
         * Execution Engine A:
         *
         * Produce another payload atop the previous one.
         */

        let parent_hash = valid_payload.block_hash();
        let timestamp = valid_payload.timestamp() + 1;
        let prev_randao = Hash256::zero();
        let proposer_index = 0;
        let builder_params = BuilderParams {
            pubkey: PublicKeyBytes::empty(),
            slot: Slot::new(0),
            chain_health: ChainHealth::Healthy,
        };
        let suggested_fee_recipient = self
            .ee_a
            .execution_layer
            .get_suggested_fee_recipient(proposer_index)
            .await;
        let payload_attributes = PayloadAttributes::new(
            timestamp,
            prev_randao,
            suggested_fee_recipient,
            Some(vec![]),
            None,
            None,
            None,
        );

        let payload_parameters = PayloadParameters {
            parent_hash,
            parent_gas_limit: Some(parent_gas_limit),
            proposer_gas_limit: None,
            payload_attributes: &payload_attributes,
            forkchoice_update_params: &forkchoice_update_params,
            current_fork: TEST_FORK,
        };

        let block_proposal_content_type = self
            .ee_a
            .execution_layer
            .get_payload(
                payload_parameters,
                builder_params,
                &self.spec,
                None,
                BlockProductionVersion::FullV2,
            )
            .await
            .unwrap();

        let second_payload = match block_proposal_content_type {
            BlockProposalContentsType::Full(block) => block.to_payload().execution_payload(),
            BlockProposalContentsType::Blinded(_) => panic!("Should always be a full payload"),
        };

        /*
         * Execution Engine A:
         *
         * Provide the second payload back to the EE again.
         */

        // TODO: again consider forks here
        let status = self
            .ee_a
            .execution_layer
            .notify_new_payload(second_payload.to_ref().try_into().unwrap())
            .await
            .unwrap();
        assert_eq!(status, PayloadStatus::Valid);
        check_payload_reconstruction(&self.ee_a, &second_payload).await;

        /*
         * Execution Engine A:
         *
         * Indicate that the payload is the head of the chain, providing payload attributes.
         */
        let head_block_hash = second_payload.block_hash();
        let finalized_block_hash = ExecutionBlockHash::zero();
        // To save sending proposer preparation data, just set the fee recipient
        // to the fee recipient configured for EE A.
        let payload_attributes = PayloadAttributes::new(
            timestamp,
            prev_randao,
            Address::repeat_byte(42),
            Some(vec![]),
            None,
            None,
            None,
        );
        let slot = Slot::new(42);
        let head_block_root = Hash256::repeat_byte(100);
        let validator_index = 0;
        self.ee_a
            .execution_layer
            .insert_proposer(
                slot,
                head_block_root,
                head_payload_status,
                validator_index,
                payload_attributes,
            )
            .await;
        let status = self
            .ee_a
            .execution_layer
            .notify_forkchoice_updated(
                head_block_hash,
                justified_block_hash,
                finalized_block_hash,
                slot,
                head_block_root,
                head_payload_status,
                &[],
            )
            .await
            .unwrap();
        assert_eq!(status, PayloadStatus::Valid);

        /*
         * Execution Engine B:
         *
         * Provide the second payload, without providing the first.
         */
        // TODO: again consider forks here
        let status = self
            .ee_b
            .execution_layer
            .notify_new_payload(second_payload.to_ref().try_into().unwrap())
            .await
            .unwrap();
        assert!(matches!(status, PayloadStatus::Syncing));

        /*
         * Execution Engine B:
         *
         * Set the second payload as the head, without providing payload attributes.
         */
        let head_block_hash = second_payload.block_hash();
        let finalized_block_hash = ExecutionBlockHash::zero();
        let slot = Slot::new(42);
        let head_block_root = Hash256::repeat_byte(42);
        let status = self
            .ee_b
            .execution_layer
            .notify_forkchoice_updated(
                head_block_hash,
                justified_block_hash,
                finalized_block_hash,
                slot,
                head_block_root,
                head_payload_status,
                &[],
            )
            .await
            .unwrap();
        assert_eq!(status, PayloadStatus::Syncing);

        /*
         * Execution Engine B:
         *
         * Provide the first payload to the EE.
         */

        // TODO: again consider forks here
        let status = self
            .ee_b
            .execution_layer
            .notify_new_payload(valid_payload.to_ref().try_into().unwrap())
            .await
            .unwrap();
        assert_eq!(status, PayloadStatus::Valid);
        check_payload_reconstruction(&self.ee_b, &valid_payload).await;

        /*
         * Execution Engine B:
         *
         * Provide the second payload, now the first has been provided.
         */
        let status = self
            .ee_b
            .execution_layer
            .notify_new_payload(second_payload.to_ref().try_into().unwrap())
            .await
            .unwrap();
        assert_eq!(status, PayloadStatus::Valid);
        check_payload_reconstruction(&self.ee_b, &second_payload).await;

        /*
         * Execution Engine B:
         *
         * Set the second payload as the head, without providing payload attributes.
         */
        let head_block_hash = second_payload.block_hash();
        let finalized_block_hash = ExecutionBlockHash::zero();
        let slot = Slot::new(42);
        let head_block_root = Hash256::repeat_byte(42);
        let status = self
            .ee_b
            .execution_layer
            .notify_forkchoice_updated(
                head_block_hash,
                justified_block_hash,
                finalized_block_hash,
                slot,
                head_block_root,
                head_payload_status,
                &[],
            )
            .await
            .unwrap();
        assert_eq!(status, PayloadStatus::Valid);
    }
}

/// Check that the given payload can be re-constructed by fetching it from the EE.
///
/// Panic if payload reconstruction fails.
async fn check_payload_reconstruction<E: GenericExecutionEngine>(
    ee: &ExecutionPair<E, Spec>,
    payload: &ExecutionPayload<Spec>,
) {
    // check via payload bodies method
    let capabilities = ee
        .execution_layer
        .get_engine_capabilities(None)
        .await
        .unwrap();

    assert!(
        // if the engine doesn't have this capability, we need to update the client in our tests
        capabilities.get_payload_bodies_by_hash_v1,
        "Testing engine does not support payload bodies by hash"
    );

    // Geth v1.17.12 answers VALID before writing the block and its bodies endpoint does not wait for the write (go-ethereum #35866).
    let deadline = Instant::now() + PAYLOAD_BODY_TIMEOUT;
    let body = loop {
        let mut bodies = ee
            .execution_layer
            .get_payload_bodies_by_hash(vec![payload.block_hash()])
            .await
            .unwrap();
        assert_eq!(bodies.len(), 1);
        if let Some(body) = bodies.pop().unwrap() {
            break body;
        }
        assert!(
            Instant::now() < deadline,
            "execution engine has no body for valid block {:?}",
            payload.block_hash()
        );
        sleep(Duration::from_millis(10)).await;
    };
    let header = ExecutionPayloadHeader::from(payload.to_ref());
    let reconstructed_from_body = body.to_payload(header).unwrap();
    assert_eq!(reconstructed_from_body, *payload);
}

/// Returns the duration since the unix epoch.
pub fn timestamp_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_else(|_| Duration::from_secs(0))
        .as_secs()
}
