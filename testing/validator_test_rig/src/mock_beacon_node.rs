use eth2::types::{
    DutiesResponse, GenericResponse, ProduceBlockV4Response, ProposerData, PublishBlockRequest,
    RootData, SignedExecutionPayloadEnvelopeContents, SubmittedBuilderPreferences, SyncingData,
};
use eth2::{BLOB_DATA_INCLUDED_HEADER, BeaconNodeHttpClient, CONSENSUS_VERSION_HEADER, Timeouts};
use mockito::{Matcher, Mock, Server, ServerGuard};
use regex::Regex;
use reqwest::StatusCode;
use sensitive_url::SensitiveUrl;
use ssz::{Decode, Encode};
use std::marker::PhantomData;
use std::str::FromStr;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tracing::info;
use types::{
    ChainSpec, ConfigAndPreset, Epoch, EthSpec, ExecutionPayloadEnvelope, ForkName,
    ForkVersionDecode, Hash256, PayloadAttestationData, PayloadAttestationMessage,
    SignedBlindedBeaconBlock, SignedContributionAndProof, SignedExecutionPayloadEnvelope, Slot,
    SyncCommitteeContribution, SyncCommitteeMessage, SyncDuty,
};

pub struct MockBeaconNode<E: EthSpec> {
    server: ServerGuard,
    pub beacon_api_client: BeaconNodeHttpClient,
    _phantom: PhantomData<E>,
    pub received_blinded_blocks: Arc<Mutex<Vec<SignedBlindedBeaconBlock<E>>>>,
    pub received_full_blocks: Arc<Mutex<Vec<PublishBlockRequest<E>>>>,
    pub execution_payload_envelope: Arc<Mutex<Vec<SignedExecutionPayloadEnvelope<E>>>>,
    pub execution_payload_envelope_contents:
        Arc<Mutex<Vec<SignedExecutionPayloadEnvelopeContents<E>>>>,
    pub payload_attestation_message: Arc<Mutex<Vec<PayloadAttestationMessage>>>,
    pub builder_preferences: Arc<Mutex<Vec<SubmittedBuilderPreferences>>>,
    pub sync_committee_messages: Arc<Mutex<Vec<SyncCommitteeMessage>>>,
    pub sync_committee_contributions: Arc<Mutex<Vec<SignedContributionAndProof<E>>>>,
}

impl<E: EthSpec> MockBeaconNode<E> {
    pub async fn new() -> Self {
        // mock server logging
        let server = Server::new_async().await;
        let beacon_api_client = BeaconNodeHttpClient::new(
            SensitiveUrl::from_str(&server.url()).unwrap(),
            Timeouts::set_all(Duration::from_secs(1)),
        );
        Self {
            server,
            beacon_api_client,
            _phantom: PhantomData,
            received_blinded_blocks: Arc::new(Mutex::new(Vec::new())),
            received_full_blocks: Arc::new(Mutex::new(Vec::new())),
            execution_payload_envelope: Arc::new(Mutex::new(Vec::new())),
            execution_payload_envelope_contents: Arc::new(Mutex::new(Vec::new())),
            payload_attestation_message: Arc::new(Mutex::new(Vec::new())),
            builder_preferences: Arc::new(Mutex::new(Vec::new())),
            sync_committee_messages: Arc::new(Mutex::new(Vec::new())),
            sync_committee_contributions: Arc::new(Mutex::new(Vec::new())),
        }
    }

    /// Resets all mocks
    #[allow(dead_code)]
    pub fn reset_mocks(&mut self) {
        self.server.reset();
    }

    pub fn mock_offline_node(&mut self) -> Mock {
        let path_pattern = Regex::new(r"^/eth/v1/node/version$").unwrap();

        self.server
            .mock("GET", Matcher::Regex(path_pattern.to_string()))
            .with_status(StatusCode::INTERNAL_SERVER_ERROR.as_u16() as usize)
            .with_header("content-type", "application/json")
            .with_body(r#"{"message":"Internal Server Error"}"#)
            .create()
    }

    pub fn mock_online_node(&mut self) -> Mock {
        let path_pattern = Regex::new(r"^/eth/v1/node/version$").unwrap();

        self.server
            .mock("GET", Matcher::Regex(path_pattern.to_string()))
            .with_status(200)
            .with_header("content-type", "application/json")
            .with_body(
                r#"{
                "data": {
                    "version": "lighthouse-mock"
                }
            }"#,
            )
            .create()
    }

    pub fn mock_get_config_spec(&mut self, spec: &ChainSpec) {
        let path_pattern = Regex::new(r"^/eth/v1/config/spec$").unwrap();
        let config_and_preset = ConfigAndPreset::from_chain_spec::<E>(spec);
        let data = GenericResponse::from(config_and_preset);
        self.server
            .mock("GET", Matcher::Regex(path_pattern.to_string()))
            .with_status(200)
            .with_body(serde_json::to_string(&data).unwrap())
            .create();
    }

    pub fn mock_get_node_syncing(&mut self, response: SyncingData) {
        let path_pattern = Regex::new(r"^/eth/v1/node/syncing$").unwrap();

        let data = GenericResponse::from(response);

        self.server
            .mock("GET", Matcher::Regex(path_pattern.to_string()))
            .with_status(200)
            .with_body(serde_json::to_string(&data).unwrap())
            .create();
    }

    /// Mocks `POST /eth/v1/validator/duties/sync/{epoch}`
    pub fn mock_sync_duties(&mut self, epoch: Epoch, duties: Vec<SyncDuty>) -> Mock {
        let path_pattern = Regex::new(&format!(
            r"^/eth/v1/validator/duties/sync/{}$",
            epoch.as_u64()
        ))
        .unwrap();
        let response =
            GenericResponse::from(duties).add_execution_optimistic_finalized(false, false);

        self.server
            .mock("POST", Matcher::Regex(path_pattern.to_string()))
            .with_status(200)
            .with_header("content-type", "application/json")
            .with_body(serde_json::to_string(&response).unwrap())
            .create()
    }

    /// Mocks `GET /eth/v2/validator/duties/proposer/{epoch}` with an optional `delay`.
    pub fn mock_get_validator_duties_proposer_v2(
        &mut self,
        epoch: Epoch,
        duties: Vec<ProposerData>,
        delay: Duration,
    ) -> Mock {
        let path_pattern = Regex::new(&format!(
            r"^/eth/v2/validator/duties/proposer/{}$",
            epoch.as_u64()
        ))
        .unwrap();
        let response = DutiesResponse {
            dependent_root: Hash256::ZERO,
            execution_optimistic: Some(false),
            data: duties,
        };
        let body = serde_json::to_vec(&response).unwrap();

        self.server
            .mock("GET", Matcher::Regex(path_pattern.to_string()))
            .with_status(200)
            .with_header("content-type", "application/json")
            .with_body_from_request(move |_| {
                std::thread::sleep(delay);
                body.clone()
            })
            .create()
    }

    /// Mocks `GET /eth/v1/beacon/blocks/head/root`
    pub fn mock_get_head_block_root(&mut self, root: Hash256) -> Mock {
        let path_pattern = Regex::new(r"^/eth/v1/beacon/blocks/head/root$").unwrap();
        let response = GenericResponse::from(RootData { root })
            .add_execution_optimistic_finalized(false, false);

        self.server
            .mock("GET", Matcher::Regex(path_pattern.to_string()))
            .with_status(200)
            .with_header("content-type", "application/json")
            .with_body(serde_json::to_string(&response).unwrap())
            .create()
    }

    /// Mocks `POST /eth/v1/beacon/pool/sync_committees`
    pub fn mock_post_sync_committee_messages(&mut self) -> Mock {
        let path_pattern = Regex::new(r"^/eth/v1/beacon/pool/sync_committees$").unwrap();
        let sync_committee_messages = Arc::clone(&self.sync_committee_messages);

        self.server
            .mock("POST", Matcher::Regex(path_pattern.to_string()))
            .with_status(200)
            .with_body_from_request(move |request| {
                let body = request.body().expect("Failed to get request body");
                let messages: Vec<SyncCommitteeMessage> = serde_json::from_slice(body)
                    .expect("Failed to deserialize sync committee messages");
                sync_committee_messages.lock().unwrap().extend(messages);
                vec![]
            })
            .create()
    }

    /// Mocks `GET /eth/v1/validator/sync_committee_contribution`, matching the slot, block root
    /// and subcommittee index of `contribution`.
    pub fn mock_get_sync_committee_contribution(
        &mut self,
        contribution: &SyncCommitteeContribution<E>,
    ) -> Mock {
        let path_pattern = Regex::new(r"^/eth/v1/validator/sync_committee_contribution$").unwrap();
        let response = GenericResponse::from(contribution.clone());

        self.server
            .mock("GET", Matcher::Regex(path_pattern.to_string()))
            .match_query(Matcher::AllOf(vec![
                Matcher::UrlEncoded("slot".into(), contribution.slot.to_string()),
                Matcher::UrlEncoded(
                    "beacon_block_root".into(),
                    format!("{:?}", contribution.beacon_block_root),
                ),
                Matcher::UrlEncoded(
                    "subcommittee_index".into(),
                    contribution.subcommittee_index.to_string(),
                ),
            ]))
            .with_status(200)
            .with_header("content-type", "application/json")
            .with_body(serde_json::to_string(&response).unwrap())
            .create()
    }

    /// Mocks `POST /eth/v1/validator/contribution_and_proofs`
    pub fn mock_post_contribution_and_proofs(&mut self) -> Mock {
        let path_pattern = Regex::new(r"^/eth/v1/validator/contribution_and_proofs$").unwrap();
        let sync_committee_contributions = Arc::clone(&self.sync_committee_contributions);

        self.server
            .mock("POST", Matcher::Regex(path_pattern.to_string()))
            .with_status(200)
            .with_body_from_request(move |request| {
                let body = request.body().expect("Failed to get request body");
                let contributions: Vec<SignedContributionAndProof<E>> =
                    serde_json::from_slice(body)
                        .expect("Failed to deserialize sync committee contributions");
                sync_committee_contributions
                    .lock()
                    .unwrap()
                    .extend(contributions);
                vec![]
            })
            .create()
    }

    /// Mocks `POST /eth/v1/validator/sync_committee_subscriptions`
    pub fn mock_sync_committee_subscriptions(&mut self) -> Mock {
        let path_pattern = Regex::new(r"^/eth/v1/validator/sync_committee_subscriptions$").unwrap();

        self.server
            .mock("POST", Matcher::Regex(path_pattern.to_string()))
            .with_status(200)
            .create()
    }

    /// Mocks `POST /eth/v4/validator/blocks/{slot}`, matching the given `include_payload` query
    /// value and answering with `response`.
    pub fn mock_post_validator_blocks_v4(
        &mut self,
        response: &ProduceBlockV4Response<E>,
        include_payload: bool,
        fork_name: ForkName,
        slot: Slot,
    ) -> Mock {
        let path_pattern =
            Regex::new(&format!(r"^/eth/v4/validator/blocks/{}", slot.as_u64())).unwrap();

        let (payload_included, data) = match response {
            ProduceBlockV4Response::BlockOnly(block) => (false, serde_json::json!(block)),
            ProduceBlockV4Response::BlockAndEnvelope(contents) => {
                (true, serde_json::json!(contents))
            }
        };
        let body = serde_json::json!({
            "version": fork_name.to_string(),
            "consensus_block_value": "0",
            "execution_payload_value": "0",
            "execution_payload_included": payload_included,
            "data": data,
        });

        self.server
            .mock("POST", Matcher::Regex(path_pattern.to_string()))
            .match_query(Matcher::UrlEncoded(
                "include_payload".into(),
                include_payload.to_string(),
            ))
            .match_header("accept", "application/json")
            .with_status(200)
            .with_header("Eth-Consensus-Version", &fork_name.to_string())
            .with_header("Eth-Consensus-Block-Value", "0")
            .with_header("Eth-Execution-Payload-Value", "0")
            .with_header(
                "Eth-Execution-Payload-Included",
                &payload_included.to_string(),
            )
            .with_body(serde_json::to_string(&body).unwrap())
            .create()
    }

    /// Mocks `POST /eth/v4/validator/blocks/{slot}` (SSZ), matching the given `include_payload`
    /// query value and answering with `response`.
    pub fn mock_post_validator_blocks_v4_ssz(
        &mut self,
        response: &ProduceBlockV4Response<E>,
        include_payload: bool,
        fork_name: ForkName,
        slot: Slot,
    ) -> Mock {
        let path_pattern =
            Regex::new(&format!(r"^/eth/v4/validator/blocks/{}", slot.as_u64())).unwrap();

        let (payload_included, ssz_bytes) = match response {
            ProduceBlockV4Response::BlockOnly(block) => (false, block.as_ssz_bytes()),
            ProduceBlockV4Response::BlockAndEnvelope(contents) => (true, contents.as_ssz_bytes()),
        };

        self.server
            .mock("POST", Matcher::Regex(path_pattern.to_string()))
            .match_query(Matcher::UrlEncoded(
                "include_payload".into(),
                include_payload.to_string(),
            ))
            .match_header("accept", "application/octet-stream")
            .with_status(200)
            // These headers are required for v4 get validator block endpoint: https://github.com/ethereum/beacon-APIs/pull/580
            .with_header("Eth-Consensus-Version", &fork_name.to_string())
            .with_header("Eth-Consensus-Block-Value", "0")
            .with_header("Eth-Execution-Payload-Value", "0")
            .with_header(
                "Eth-Execution-Payload-Included",
                &payload_included.to_string(),
            )
            .with_body(ssz_bytes)
            .create()
    }

    /// Mocks `POST /eth/v4/validator/blocks/{slot}` (SSZ) returning error, matching the given
    /// `include_payload` query value.
    pub fn mock_post_validator_blocks_v4_ssz_error(
        &mut self,
        slot: Slot,
        include_payload: bool,
    ) -> Mock {
        let path_pattern =
            Regex::new(&format!(r"^/eth/v4/validator/blocks/{}", slot.as_u64())).unwrap();

        self.server
            .mock("POST", Matcher::Regex(path_pattern.to_string()))
            .match_query(Matcher::UrlEncoded(
                "include_payload".into(),
                include_payload.to_string(),
            ))
            .match_header("accept", "application/octet-stream")
            .with_status(500)
            .with_body(r#"{"message":"Internal server error"}"#)
            .create()
    }

    /// Mocks `GET /eth/v1/validator/payload_attestation_data?slot`
    pub fn mock_get_validator_payload_attestation_data(
        &mut self,
        data: &PayloadAttestationData,
        fork_name: ForkName,
        slot: Slot,
    ) -> Mock {
        let path_pattern = Regex::new(r"^/eth/v1/validator/payload_attestation_data$").unwrap();

        let body = serde_json::json!({
        "version": fork_name.to_string(),
        "data": data,
        });

        self.server
            .mock("GET", Matcher::Regex(path_pattern.to_string()))
            .match_query(Matcher::UrlEncoded("slot".into(), slot.to_string()))
            .with_status(200)
            .with_header("content-type", "application/json")
            .with_body(serde_json::to_string(&body).unwrap())
            .create()
    }

    /// Mocks `GET /eth/v1/validator/payload_attestation_data?slot` returning 204 when no block
    /// has been received for the requested slot
    pub fn mock_get_validator_payload_attestation_data_no_block(&mut self, slot: Slot) -> Mock {
        let path_pattern = Regex::new(r"^/eth/v1/validator/payload_attestation_data$").unwrap();

        self.server
            .mock("GET", Matcher::Regex(path_pattern.to_string()))
            .match_query(Matcher::UrlEncoded("slot".into(), slot.to_string()))
            .with_status(204)
            .create()
    }

    /// Mocks `GET /eth/v1/validator/payload_attestation_data?slot` returning error
    pub fn mock_get_validator_payload_attestation_data_error(&mut self, slot: Slot) -> Mock {
        let path_pattern = Regex::new(r"^/eth/v1/validator/payload_attestation_data$").unwrap();

        self.server
            .mock("GET", Matcher::Regex(path_pattern.to_string()))
            .match_query(Matcher::UrlEncoded("slot".into(), slot.to_string()))
            .with_status(500)
            .with_header("content-type", "application/json")
            .with_body(r#"{"message":"Internal server error"}"#)
            .create()
    }

    /// Mocks `GET /eth/v1/validator/execution_payload_envelopes/{slot}/{beacon_block_root}` (SSZ)
    pub fn mock_get_validator_execution_payload_envelope_ssz(
        &mut self,
        envelope: &ExecutionPayloadEnvelope<E>,
        slot: Slot,
        beacon_block_root: Hash256,
    ) -> Mock {
        let path_pattern = Regex::new(&format!(
            r"^/eth/v1/validator/execution_payload_envelopes/{}/{}$",
            slot.as_u64(),
            beacon_block_root,
        ))
        .unwrap();

        let ssz_bytes = envelope.as_ssz_bytes();

        self.server
            .mock("GET", Matcher::Regex(path_pattern.to_string()))
            .match_header("accept", "application/octet-stream")
            .with_status(200)
            .with_header("content-type", "application/octet-stream")
            .with_body(ssz_bytes)
            .create()
    }

    /// Mocks `GET /eth/v1/validator/execution_payload_envelopes/{slot}/{beacon_block_root}` returning error.
    pub fn mock_get_validator_execution_payload_envelope_ssz_error(
        &mut self,
        slot: Slot,
        beacon_block_root: Hash256,
    ) -> Mock {
        let path_pattern = Regex::new(&format!(
            r"^/eth/v1/validator/execution_payload_envelopes/{}/{}$",
            slot.as_u64(),
            beacon_block_root,
        ))
        .unwrap();

        self.server
            .mock("GET", Matcher::Regex(path_pattern.to_string()))
            .match_header("accept", "application/octet-stream")
            .with_status(500)
            .with_body(r#"{"message":"Internal server error"}"#)
            .create()
    }

    /// Mocks the `post_beacon_blinded_blocks_v2_ssz` response with an optional `delay`.
    pub fn mock_post_beacon_blinded_blocks_v2_ssz(&mut self, delay: Duration) -> Mock {
        let path_pattern = Regex::new(r"^/eth/v2/beacon/blinded_blocks$").unwrap();
        let url = self.server.url();

        let received_blinded_blocks = Arc::clone(&self.received_blinded_blocks);

        self.server
            .mock("POST", Matcher::Regex(path_pattern.to_string()))
            .match_header("content-type", "application/octet-stream")
            .with_status(200)
            .with_body_from_request(move |request| {
                info!(
                    "{}",
                    format!(
                        "Received published block request on server {} with delay {} s",
                        url,
                        delay.as_secs(),
                    )
                );

                let body = request.body().expect("Failed to get request body");
                let block: SignedBlindedBeaconBlock<E> =
                    SignedBlindedBeaconBlock::any_from_ssz_bytes(body)
                        .expect("Failed to deserialize body as SignedBlindedBeaconBlock");

                received_blinded_blocks.lock().unwrap().push(block);

                std::thread::sleep(delay);
                vec![]
            })
            .create()
    }

    /// Mocks `POST /eth/v2/beacon/blocks` (SSZ)
    pub fn mock_post_beacon_blocks_v2_ssz(&mut self, fork_name: ForkName) -> Mock {
        self.mock_post_beacon_blocks_v2_ssz_with_delay(fork_name, Duration::from_secs(0))
    }

    /// Mocks `POST /eth/v2/beacon/blocks` (SSZ) with a `delay`.
    pub fn mock_post_beacon_blocks_v2_ssz_with_delay(
        &mut self,
        fork_name: ForkName,
        delay: Duration,
    ) -> Mock {
        let path_pattern = Regex::new(r"^/eth/v2/beacon/blocks$").unwrap();

        let received_full_blocks = Arc::clone(&self.received_full_blocks);

        self.server
            .mock("POST", Matcher::Regex(path_pattern.to_string()))
            .match_header("content-type", "application/octet-stream")
            .with_status(200)
            .with_body_from_request(move |request| {
                std::thread::sleep(delay);
                let body = request.body().expect("Failed to get request body");
                let block = PublishBlockRequest::<E>::from_ssz_bytes(body, fork_name)
                    .expect("Failed to deserialize PublishBlockRequest from SSZ");
                received_full_blocks.lock().unwrap().push(block);
                vec![]
            })
            .create()
    }

    /// Mocks `POST /eth/v2/beacon/blocks` (SSZ) returning error.
    pub fn mock_post_beacon_blocks_v2_ssz_error(&mut self) -> Mock {
        let path_pattern = Regex::new(r"^/eth/v2/beacon/blocks$").unwrap();

        self.server
            .mock("POST", Matcher::Regex(path_pattern.to_string()))
            .match_header("content-type", "application/octet-stream")
            .with_status(503)
            .with_body(r#"{"message":"Service unavailable"}"#)
            .create()
    }

    /// Mocks `POST /eth/v1/validator/builder_preferences` (SSZ).
    pub fn mock_post_validator_builder_preferences_ssz(
        &mut self,
        fork_name: ForkName,
        status: u16,
        response_body: &str,
    ) -> Mock {
        self.mock_post_validator_builder_preferences_ssz_with_hook(
            fork_name,
            status,
            response_body,
            || {},
        )
    }

    /// Mocks `POST /eth/v1/validator/builder_preferences` (SSZ) and runs `hook` after receipt.
    pub fn mock_post_validator_builder_preferences_ssz_with_hook<F>(
        &mut self,
        fork_name: ForkName,
        status: u16,
        response_body: &str,
        hook: F,
    ) -> Mock
    where
        F: Fn() + Send + Sync + 'static,
    {
        let builder_preferences = Arc::clone(&self.builder_preferences);
        let response_body = response_body.as_bytes().to_vec();

        self.server
            .mock("POST", "/eth/v1/validator/builder_preferences")
            .match_header("content-type", "application/octet-stream")
            .match_header(
                CONSENSUS_VERSION_HEADER,
                Matcher::Exact(fork_name.to_string()),
            )
            .with_status(status as usize)
            .with_header("content-type", "application/json")
            .with_body_from_request(move |request| {
                let body = request.body().expect("Failed to get request body");
                let entries = SubmittedBuilderPreferences::from_ssz_bytes(body)
                    .expect("Failed to deserialize builder preferences as SSZ");
                builder_preferences.lock().unwrap().push(entries);
                hook();
                response_body.clone()
            })
            .create()
    }

    /// Mocks `POST /eth/v1/validator/builder_preferences` (JSON).
    pub fn mock_post_validator_builder_preferences_json(
        &mut self,
        fork_name: ForkName,
        status: u16,
        response_body: &str,
    ) -> Mock {
        let builder_preferences = Arc::clone(&self.builder_preferences);
        let response_body = response_body.as_bytes().to_vec();

        self.server
            .mock("POST", "/eth/v1/validator/builder_preferences")
            .match_header("content-type", "application/json")
            .match_header(
                CONSENSUS_VERSION_HEADER,
                Matcher::Exact(fork_name.to_string()),
            )
            .with_status(status as usize)
            .with_header("content-type", "application/json")
            .with_body_from_request(move |request| {
                let body = request.body().expect("Failed to get request body");
                let entries: SubmittedBuilderPreferences = serde_json::from_slice(body)
                    .expect("Failed to deserialize builder preferences as JSON");
                builder_preferences.lock().unwrap().push(entries);
                response_body.clone()
            })
            .create()
    }

    /// Mocks `POST /eth/v1/validator/builder_preferences` regardless of headers. Registered after
    /// a fork-matched mock, it catches submissions labeled with any other fork.
    pub fn mock_post_validator_builder_preferences_any_fork(&mut self) -> Mock {
        self.server
            .mock(
                "POST",
                Matcher::Regex(r"^/eth/v1/validator/builder_preferences$".to_string()),
            )
            .with_status(200)
            .create()
    }

    /// Mocks `POST /eth/v1/beacon/pool/payload_attestations`
    pub fn mock_post_beacon_pool_payload_attestations(&mut self) -> Mock {
        let path_pattern = Regex::new(r"^/eth/v1/beacon/pool/payload_attestations$").unwrap();
        let payload_attestation_message = Arc::clone(&self.payload_attestation_message);

        self.server
            .mock("POST", Matcher::Regex(path_pattern.to_string()))
            .match_header("content-type", "application/json")
            .with_status(200)
            .with_body_from_request(move |request| {
                let body = request.body().expect("Failed to get request body");
                let message: Vec<PayloadAttestationMessage> = serde_json::from_slice(body)
                    .expect("Failed to deserialize payload attestations");
                payload_attestation_message.lock().unwrap().extend(message);
                vec![]
            })
            .create()
    }

    /// Mocks `POST /eth/v1/beacon/pool/payload_attestations` (SSZ) with an optional `delay`.
    pub fn mock_post_beacon_pool_payload_attestations_ssz(&mut self, delay: Duration) -> Mock {
        let path_pattern = Regex::new(r"^/eth/v1/beacon/pool/payload_attestations$").unwrap();
        let url = self.server.url();

        let payload_attestation_message = Arc::clone(&self.payload_attestation_message);

        self.server
            .mock("POST", Matcher::Regex(path_pattern.to_string()))
            .match_header("content-type", "application/octet-stream")
            .with_status(200)
            .with_body_from_request(move |request| {
                info!(
                    "Received payload attestation SSZ on server {} with delay {} ms",
                    url,
                    delay.as_secs(),
                );
                let body = request.body().expect("Failed to get request body");

                let chunk_size = <PayloadAttestationMessage as Decode>::ssz_fixed_len();
                let messages: Vec<PayloadAttestationMessage> = body
                    .chunks(chunk_size)
                    .map(|chunk| {
                        PayloadAttestationMessage::from_ssz_bytes(chunk)
                            .expect("Failed to deserialize PayloadAttestationMessage from SSZ")
                    })
                    .collect();

                payload_attestation_message.lock().unwrap().extend(messages);
                std::thread::sleep(delay);
                vec![]
            })
            .create()
    }

    /// Mocks `POST /eth/v1/beacon/pool/payload_attestations` (SSZ) returning error
    pub fn mock_post_beacon_pool_payload_attestations_ssz_error(&mut self) -> Mock {
        let path_pattern = Regex::new(r"^/eth/v1/beacon/pool/payload_attestations$").unwrap();

        self.server
            .mock("POST", Matcher::Regex(path_pattern.to_string()))
            .match_header("content-type", "application/octet-stream")
            .with_status(500)
            .with_body(r#"{"message":"Internal server error"}"#)
            .create()
    }

    /// Base mock for `POST /eth/v1/beacon/execution_payload_envelopes` (SSZ).
    fn post_beacon_execution_payload_envelope_ssz_mock(
        &mut self,
        blob_data_included: bool,
    ) -> Mock {
        let path_pattern = Regex::new(r"^/eth/v1/beacon/execution_payload_envelopes$").unwrap();

        self.server
            .mock("POST", Matcher::Regex(path_pattern.to_string()))
            .match_header("content-type", "application/octet-stream")
            .match_header(
                CONSENSUS_VERSION_HEADER,
                Matcher::Regex("^(gloas|heze|izar)$".to_string()),
            )
            .match_header(
                BLOB_DATA_INCLUDED_HEADER,
                blob_data_included.to_string().as_str(),
            )
    }

    /// Mocks `POST /eth/v1/beacon/execution_payload_envelopes` (SSZ) to receive signed envelopes.
    pub fn mock_post_beacon_execution_payload_envelope_ssz(&mut self) -> Mock {
        let execution_payload_envelope = Arc::clone(&self.execution_payload_envelope);

        self.post_beacon_execution_payload_envelope_ssz_mock(false)
            .with_status(200)
            .with_body_from_request(move |request| {
                let body = request.body().expect("Failed to get request body");
                let envelope = SignedExecutionPayloadEnvelope::<E>::from_ssz_bytes_by_fork(
                    body,
                    request_fork(request),
                )
                .expect("Failed to deserialize SignedExecutionPayloadEnvelope from SSZ");
                execution_payload_envelope.lock().unwrap().push(envelope);
                vec![]
            })
            .create()
    }

    /// Mocks `POST /eth/v1/beacon/execution_payload_envelopes` (SSZ) to receive envelope contents.
    pub fn mock_post_beacon_execution_payload_envelope_contents_ssz(&mut self) -> Mock {
        let received = Arc::clone(&self.execution_payload_envelope_contents);

        self.post_beacon_execution_payload_envelope_ssz_mock(true)
            .with_status(200)
            .with_body_from_request(move |request| {
                let body = request.body().expect("Failed to get request body");
                let contents =
                    SignedExecutionPayloadEnvelopeContents::<E>::from_ssz_bytes_for_fork(
                        body,
                        request_fork(request),
                    )
                    .expect(
                        "Failed to deserialize SignedExecutionPayloadEnvelopeContents from SSZ",
                    );
                received.lock().unwrap().push(contents);
                vec![]
            })
            .create()
    }

    /// Mocks `POST /eth/v1/beacon/execution_payload_envelopes` (SSZ) returning error for envelope
    /// contents.
    pub fn mock_post_beacon_execution_payload_envelope_contents_ssz_error(&mut self) -> Mock {
        self.post_beacon_execution_payload_envelope_ssz_mock(true)
            .with_status(500)
            .with_body(r#"{"message":"Internal server error"}"#)
            .create()
    }

    /// Mocks `POST /eth/v1/beacon/execution_payload_envelopes` (SSZ), failing the first
    /// `failures` requests and accepting later ones.
    pub fn mock_post_beacon_execution_payload_envelope_ssz_fail_first(
        &mut self,
        failures: usize,
    ) -> Mock {
        let attempts = Arc::new(Mutex::new(0usize));
        let attempts_for_status = Arc::clone(&attempts);
        let execution_payload_envelope = Arc::clone(&self.execution_payload_envelope);

        self.post_beacon_execution_payload_envelope_ssz_mock(false)
            .with_status_code_from_request(move |_| {
                let mut attempts = attempts_for_status.lock().unwrap();
                *attempts += 1;
                if *attempts <= failures { 500 } else { 200 }
            })
            .with_body_from_request(move |request| {
                if *attempts.lock().unwrap() <= failures {
                    return br#"{"message":"Internal server error"}"#.to_vec();
                }
                let body = request.body().expect("Failed to get request body");
                let envelope = SignedExecutionPayloadEnvelope::<E>::from_ssz_bytes_by_fork(
                    body,
                    request_fork(request),
                )
                .expect("Failed to deserialize SignedExecutionPayloadEnvelope from SSZ");
                execution_payload_envelope.lock().unwrap().push(envelope);
                vec![]
            })
            .create()
    }

    /// Mocks `POST /eth/v1/beacon/execution_payload_envelopes` (SSZ) returning error.
    pub fn mock_post_beacon_execution_payload_envelope_ssz_error(&mut self) -> Mock {
        self.post_beacon_execution_payload_envelope_ssz_mock(false)
            .with_status(500)
            .with_body(r#"{"message":"Internal server error"}"#)
            .create()
    }

    /// Mocks `POST /eth/v1/validator/proposer_preferences`
    pub fn mock_post_validator_proposer_preferences_json(&mut self) -> Mock {
        let path_pattern = Regex::new(r"^/eth/v1/validator/proposer_preferences$").unwrap();

        self.server
            .mock("POST", Matcher::Regex(path_pattern.to_string()))
            .match_header("content-type", "application/json")
            .with_status(200)
            .create()
    }

    /// Mocks `POST /eth/v1/validator/proposer_preferences` for a matching `target_gas_limit`.
    pub fn mock_post_validator_proposer_preferences_json_with_gas_limit(
        &mut self,
        gas_limit: u64,
    ) -> Mock {
        let path_pattern = Regex::new(r"^/eth/v1/validator/proposer_preferences$").unwrap();

        self.server
            .mock("POST", Matcher::Regex(path_pattern.to_string()))
            .match_header("content-type", "application/json")
            .match_body(Matcher::Regex(format!(
                r#""target_gas_limit":"{gas_limit}""#
            )))
            .with_status(200)
            .create()
    }

    /// Mocks `POST /eth/v1/validator/proposer_preferences` (SSZ)
    pub fn mock_post_validator_proposer_preferences_ssz(&mut self) -> Mock {
        let path_pattern = Regex::new(r"^/eth/v1/validator/proposer_preferences$").unwrap();

        self.server
            .mock("POST", Matcher::Regex(path_pattern.to_string()))
            .match_header("content-type", "application/octet-stream")
            .with_status(200)
            .create()
    }

    /// Mocks `POST /eth/v1/validator/proposer_preferences` (SSZ) returning error
    pub fn mock_post_validator_proposer_preferences_ssz_error(&mut self) -> Mock {
        let path_pattern = Regex::new(r"^/eth/v1/validator/proposer_preferences$").unwrap();

        self.server
            .mock("POST", Matcher::Regex(path_pattern.to_string()))
            .match_header("content-type", "application/octet-stream")
            .with_status(500)
            .with_body(r#"{"message":"Internal server error"}"#)
            .create()
    }
}

/// The fork in the `Eth-Consensus-Version` header of a request.
fn request_fork(request: &mockito::Request) -> ForkName {
    request
        .header(CONSENSUS_VERSION_HEADER)
        .first()
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.parse().ok())
        .expect("Request should have a valid Eth-Consensus-Version header")
}
