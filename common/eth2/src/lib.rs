//! This crate provides two major things:
//!
//! 1. The types served by the `http_api` crate.
//! 2. A wrapper around `reqwest` that forms a HTTP client, able of consuming the endpoints served
//!    by the `http_api` crate.
//!
//! Eventually it would be ideal to publish this crate on crates.io, however we have some local
//! dependencies preventing this presently.

pub mod beacon_response;
pub mod error;
#[cfg(feature = "lighthouse")]
pub mod lighthouse;
#[cfg(feature = "lighthouse")]
pub mod lighthouse_vc;
pub mod mixin;
pub mod types;

pub use beacon_response::{
    BeaconResponse, EmptyMetadata, ExecutionOptimisticFinalizedBeaconResponse,
    ExecutionOptimisticFinalizedMetadata, ForkVersionedResponse, UnversionedResponse,
};

pub use self::error::{Error, ok_or_error, success_or_error};
pub use sensitive_url::SensitiveUrl;

use self::mixin::{RequestAccept, ResponseOptional};
use self::types::*;
use bls::SignatureBytes;
use context_deserialize::ContextDeserialize;
use educe::Educe;
#[cfg(feature = "events")]
use futures::Stream;
#[cfg(feature = "events")]
use futures_util::StreamExt;
#[cfg(feature = "network")]
use libp2p::PeerId;
use reqwest::{
    Body, IntoUrl, RequestBuilder, Response, StatusCode, Url,
    header::{HeaderMap, HeaderValue},
};
#[cfg(feature = "events")]
use reqwest_eventsource::{Event, RequestBuilderExt};
use serde::{Serialize, de::DeserializeOwned};
use ssz::{Decode, Encode};
use std::fmt;
use std::future::Future;
use std::time::Duration;
use types::execution::SignedExecutionProofEnvelope;
use types::{
    PayloadAttestation, PayloadAttestationData, PayloadAttestationMessageGloas,
    SignedExecutionPayloadBid, SignedProposerPreferencesGloas,
};

pub const V1: EndpointVersion = EndpointVersion(1);
pub const V2: EndpointVersion = EndpointVersion(2);
pub const V3: EndpointVersion = EndpointVersion(3);
pub const V4: EndpointVersion = EndpointVersion(4);

pub const CONSENSUS_VERSION_HEADER: &str = "Eth-Consensus-Version";
pub const EXECUTION_PAYLOAD_BLINDED_HEADER: &str = "Eth-Execution-Payload-Blinded";
pub const EXECUTION_PAYLOAD_VALUE_HEADER: &str = "Eth-Execution-Payload-Value";
pub const EXECUTION_PAYLOAD_INCLUDED_HEADER: &str = "Eth-Execution-Payload-Included";
pub const CONSENSUS_BLOCK_VALUE_HEADER: &str = "Eth-Consensus-Block-Value";
pub const BLOB_DATA_INCLUDED_HEADER: &str = "Eth-Blob-Data-Included";
pub const BUILDER_URL_HEADER: &str = "Eth-Builder-Url";

pub const CONTENT_TYPE_HEADER: &str = "Content-Type";
pub const SSZ_CONTENT_TYPE_HEADER: &str = "application/octet-stream";
pub const JSON_CONTENT_TYPE_HEADER: &str = "application/json";

/// Specific optimized timeout constants for HTTP requests involved in different validator duties.
/// This can help ensure that proper endpoint fallback occurs.
const HTTP_ATTESTATION_TIMEOUT_QUOTIENT: u32 = 4;
const HTTP_ATTESTER_DUTIES_TIMEOUT_QUOTIENT: u32 = 4;
const HTTP_ATTESTATION_SUBSCRIPTIONS_TIMEOUT_QUOTIENT: u32 = 24;
const HTTP_ATTESTATION_AGGREGATOR_TIMEOUT_QUOTIENT: u32 = 24; // For DVT involving middleware only
const HTTP_LIVENESS_TIMEOUT_QUOTIENT: u32 = 4;
const HTTP_PROPOSAL_TIMEOUT_QUOTIENT: u32 = 2;
const HTTP_PROPOSER_DUTIES_TIMEOUT_QUOTIENT: u32 = 4;
const HTTP_SYNC_COMMITTEE_CONTRIBUTION_TIMEOUT_QUOTIENT: u32 = 4;
const HTTP_SYNC_DUTIES_TIMEOUT_QUOTIENT: u32 = 4;
const HTTP_SYNC_AGGREGATOR_TIMEOUT_QUOTIENT: u32 = 24; // For DVT involving middleware only
// TODO(EIP-7732): Determine what this quotient should be
const HTTP_PTC_DUTIES_TIMEOUT_QUOTIENT: u32 = 4;
const HTTP_INCLUSION_LIST_DUTIES_TIMEOUT_QUOTIENT: u32 = 4;
const HTTP_GET_BEACON_BLOCK_SSZ_TIMEOUT_QUOTIENT: u32 = 4;
const HTTP_GET_DEBUG_BEACON_STATE_QUOTIENT: u32 = 4;
const HTTP_GET_DEPOSIT_SNAPSHOT_QUOTIENT: u32 = 4;
const HTTP_GET_VALIDATOR_BLOCK_TIMEOUT_QUOTIENT: u32 = 4;
const HTTP_PAYLOAD_ATTESTATION_TIMEOUT_QUOTIENT: u32 = 4;
const HTTP_DEFAULT_TIMEOUT_QUOTIENT: u32 = 4;

/// A struct to define a variety of different timeouts for different validator tasks to ensure
/// proper fallback behaviour.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Timeouts {
    pub attestation: Duration,
    pub attester_duties: Duration,
    pub attestation_subscriptions: Duration,
    pub attestation_aggregators: Duration,
    pub liveness: Duration,
    pub proposal: Duration,
    pub proposer_duties: Duration,
    pub sync_committee_contribution: Duration,
    pub sync_duties: Duration,
    pub sync_aggregators: Duration,
    pub ptc_duties: Duration,
    pub inclusion_list_duties: Duration,
    pub get_beacon_blocks_ssz: Duration,
    pub get_debug_beacon_states: Duration,
    pub get_deposit_snapshot: Duration,
    pub get_validator_block: Duration,
    pub payload_attestation: Duration,
    pub default: Duration,
}

impl Timeouts {
    pub fn set_all(timeout: Duration) -> Self {
        Timeouts {
            attestation: timeout,
            attester_duties: timeout,
            attestation_subscriptions: timeout,
            attestation_aggregators: timeout,
            liveness: timeout,
            proposal: timeout,
            proposer_duties: timeout,
            sync_committee_contribution: timeout,
            sync_duties: timeout,
            sync_aggregators: timeout,
            ptc_duties: timeout,
            inclusion_list_duties: timeout,
            get_beacon_blocks_ssz: timeout,
            get_debug_beacon_states: timeout,
            get_deposit_snapshot: timeout,
            get_validator_block: timeout,
            payload_attestation: timeout,
            default: timeout,
        }
    }

    pub fn use_optimized_timeouts(base_timeout: Duration) -> Self {
        Timeouts {
            attestation: base_timeout / HTTP_ATTESTATION_TIMEOUT_QUOTIENT,
            attester_duties: base_timeout / HTTP_ATTESTER_DUTIES_TIMEOUT_QUOTIENT,
            attestation_subscriptions: base_timeout
                / HTTP_ATTESTATION_SUBSCRIPTIONS_TIMEOUT_QUOTIENT,
            attestation_aggregators: base_timeout / HTTP_ATTESTATION_AGGREGATOR_TIMEOUT_QUOTIENT,
            liveness: base_timeout / HTTP_LIVENESS_TIMEOUT_QUOTIENT,
            proposal: base_timeout / HTTP_PROPOSAL_TIMEOUT_QUOTIENT,
            proposer_duties: base_timeout / HTTP_PROPOSER_DUTIES_TIMEOUT_QUOTIENT,
            sync_committee_contribution: base_timeout
                / HTTP_SYNC_COMMITTEE_CONTRIBUTION_TIMEOUT_QUOTIENT,
            sync_duties: base_timeout / HTTP_SYNC_DUTIES_TIMEOUT_QUOTIENT,
            sync_aggregators: base_timeout / HTTP_SYNC_AGGREGATOR_TIMEOUT_QUOTIENT,
            ptc_duties: base_timeout / HTTP_PTC_DUTIES_TIMEOUT_QUOTIENT,
            inclusion_list_duties: base_timeout / HTTP_INCLUSION_LIST_DUTIES_TIMEOUT_QUOTIENT,
            get_beacon_blocks_ssz: base_timeout / HTTP_GET_BEACON_BLOCK_SSZ_TIMEOUT_QUOTIENT,
            get_debug_beacon_states: base_timeout / HTTP_GET_DEBUG_BEACON_STATE_QUOTIENT,
            get_deposit_snapshot: base_timeout / HTTP_GET_DEPOSIT_SNAPSHOT_QUOTIENT,
            get_validator_block: base_timeout / HTTP_GET_VALIDATOR_BLOCK_TIMEOUT_QUOTIENT,
            payload_attestation: base_timeout / HTTP_PAYLOAD_ATTESTATION_TIMEOUT_QUOTIENT,
            default: base_timeout / HTTP_DEFAULT_TIMEOUT_QUOTIENT,
        }
    }
}

/// A wrapper around `reqwest::Client` which provides convenience methods for interfacing with a
/// Lighthouse Beacon Node HTTP server (`http_api`).
#[derive(Clone, Debug, Educe)]
#[educe(PartialEq)]
pub struct BeaconNodeHttpClient {
    #[educe(PartialEq(ignore))]
    client: reqwest::Client,
    server: SensitiveUrl,
    timeouts: Timeouts,
}

impl Eq for BeaconNodeHttpClient {}

impl fmt::Display for BeaconNodeHttpClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.server.fmt(f)
    }
}

impl BeaconNodeHttpClient {
    pub fn new(server: SensitiveUrl, timeouts: Timeouts) -> Self {
        Self {
            client: reqwest::Client::new(),
            server,
            timeouts,
        }
    }

    pub fn from_components(
        server: SensitiveUrl,
        client: reqwest::Client,
        timeouts: Timeouts,
    ) -> Self {
        Self {
            client,
            server,
            timeouts,
        }
    }
    // Returns a reference to the `SensitiveUrl` of the server.
    pub fn server(&self) -> &SensitiveUrl {
        &self.server
    }

    /// Return the path with the standard `/eth/vX` prefix applied.
    fn eth_path(&self, version: EndpointVersion) -> Result<Url, Error> {
        let mut path = self.server.expose_full().clone();

        path.path_segments_mut()
            .map_err(|()| Error::InvalidUrl(self.server.clone()))?
            // Drop a trailing empty segment so a base URL with a trailing slash
            // (e.g. `https://host/<api-key>/`) does not produce a double slash.
            .pop_if_empty()
            .push("eth")
            .push(&version.to_string());

        Ok(path)
    }

    /// Perform a HTTP GET request.
    async fn get<T: DeserializeOwned, U: IntoUrl>(&self, url: U) -> Result<T, Error> {
        let response = self.get_response(url, |b| b).await?;
        Ok(response.json().await?)
    }

    /// Perform an HTTP GET request, returning the `Response` for processing.
    pub async fn get_response<U: IntoUrl>(
        &self,
        url: U,
        builder: impl FnOnce(RequestBuilder) -> RequestBuilder,
    ) -> Result<Response, Error> {
        let response = builder(self.client.get(url).timeout(self.timeouts.default))
            .send()
            .await?;
        ok_or_error(response).await
    }

    /// Perform a HTTP GET request with a custom timeout.
    async fn get_with_timeout<T: DeserializeOwned, U: IntoUrl>(
        &self,
        url: U,
        timeout: Duration,
    ) -> Result<T, Error> {
        let response = self
            .get_response(url, |builder| builder.timeout(timeout))
            .await?;
        Ok(response.json().await?)
    }

    /// Perform a HTTP GET request, returning `None` on a 404 error.
    async fn get_opt<T: DeserializeOwned, U: IntoUrl>(&self, url: U) -> Result<Option<T>, Error> {
        match self
            .get_response(url, |b| b.accept(Accept::Json))
            .await
            .optional()?
        {
            Some(response) => Ok(Some(response.json().await?)),
            None => Ok(None),
        }
    }

    /// Perform a HTTP GET request with a custom timeout, returning `None` on a 404 error.
    async fn get_opt_with_timeout<T: DeserializeOwned, U: IntoUrl>(
        &self,
        url: U,
        timeout: Duration,
    ) -> Result<Option<T>, Error> {
        let opt_response = self
            .get_response(url, |b| b.timeout(timeout).accept(Accept::Json))
            .await
            .optional()?;
        match opt_response {
            Some(response) => Ok(Some(response.json().await?)),
            None => Ok(None),
        }
    }

    pub async fn get_fork_contextual<T, U, Ctx, Meta>(
        &self,
        url: U,
        ctx_constructor: impl Fn(ForkName) -> Ctx,
    ) -> Result<Option<ForkVersionedResponse<T, Meta>>, Error>
    where
        U: IntoUrl,
        T: ContextDeserialize<'static, Ctx>,
        Meta: DeserializeOwned,
        Ctx: Clone,
    {
        let response = self
            .get_response(url, |b| b.accept(Accept::Json))
            .await
            .optional()?;

        let Some(resp) = response else {
            return Ok(None);
        };

        let bytes = resp.bytes().await?;

        #[derive(serde::Deserialize)]
        struct Helper {
            // TODO: remove this default once checkpointz follows the spec
            #[serde(default = "ForkName::latest_stable")]
            version: ForkName,
            #[serde(flatten)]
            metadata: serde_json::Value,
            data: serde_json::Value,
        }

        let helper: Helper = serde_json::from_slice(&bytes).map_err(Error::InvalidJson)?;

        let metadata: Meta = serde_json::from_value(helper.metadata).map_err(Error::InvalidJson)?;

        let ctx = ctx_constructor(helper.version);

        let data: T = ContextDeserialize::context_deserialize(helper.data, ctx)
            .map_err(Error::InvalidJson)?;

        Ok(Some(ForkVersionedResponse {
            version: helper.version,
            metadata,
            data,
        }))
    }

    /// Perform a HTTP GET request using an 'accept' header, returning `None` on a 404 error.
    pub async fn get_bytes_opt_accept_header<U: IntoUrl>(
        &self,
        url: U,
        accept_header: Accept,
        timeout: Duration,
    ) -> Result<Option<Vec<u8>>, Error> {
        let opt_response = self
            .get_response(url, |b| b.accept(accept_header).timeout(timeout))
            .await
            .optional()?;
        match opt_response {
            Some(resp) => Ok(Some(resp.bytes().await?.into_iter().collect::<Vec<_>>())),
            None => Ok(None),
        }
    }

    /// Perform a HTTP GET request using an 'accept' header, returning `None` on a 404 error.
    pub async fn get_response_with_response_headers<U: IntoUrl, F, T>(
        &self,
        url: U,
        accept_header: Accept,
        timeout: Duration,
        parser: impl FnOnce(Response, HeaderMap) -> F,
    ) -> Result<Option<T>, Error>
    where
        F: Future<Output = Result<T, Error>>,
    {
        let opt_response = self
            .get_response(url, |b| b.accept(accept_header).timeout(timeout))
            .await
            .optional()?;

        match opt_response {
            Some(resp) => {
                let response_headers = resp.headers().clone();
                let parsed_response = parser(resp, response_headers).await?;
                Ok(Some(parsed_response))
            }
            None => Ok(None),
        }
    }

    /// Perform a HTTP POST request, using an `accept` header for the response and exposing the
    /// response headers to `parser`. Returns `None` on a 404 error.
    ///
    /// `fork_name` is sent as the `Eth-Consensus-Version` request header (required on every
    /// endpoint this helper serves, per beacon-APIs #630). `build_body` attaches the request body
    /// (and its content-type) to the request builder, so the caller controls whether the body is
    /// sent as JSON or SSZ.
    pub async fn post_response_with_response_headers<U: IntoUrl, F, R>(
        &self,
        url: U,
        accept_header: Accept,
        fork_name: ForkName,
        timeout: Duration,
        build_body: impl FnOnce(RequestBuilder) -> RequestBuilder,
        parser: impl FnOnce(Response, HeaderMap) -> F,
    ) -> Result<Option<R>, Error>
    where
        F: Future<Output = Result<R, Error>>,
    {
        let request = build_body(
            self.client
                .post(url)
                .timeout(timeout)
                .accept(accept_header)
                .header(CONSENSUS_VERSION_HEADER, fork_name.to_string()),
        );
        let response = request.send().await?;

        let opt_response = ok_or_error(response).await.optional()?;

        match opt_response {
            Some(resp) => {
                let response_headers = resp.headers().clone();
                let parsed_response = parser(resp, response_headers).await?;
                Ok(Some(parsed_response))
            }
            None => Ok(None),
        }
    }

    /// Perform a HTTP POST request.
    async fn post<T: Serialize, U: IntoUrl>(&self, url: U, body: &T) -> Result<(), Error> {
        self.post_generic(url, body, None).await?;
        Ok(())
    }

    /// Perform a HTTP POST request, returning a JSON response.
    async fn post_with_response<T: Serialize, U: IntoUrl, R: DeserializeOwned>(
        &self,
        url: U,
        body: &T,
    ) -> Result<R, Error> {
        self.post_generic(url, body, None)
            .await?
            .json()
            .await
            .map_err(Into::into)
    }

    async fn post_with_opt_response<T: Serialize, U: IntoUrl, R: DeserializeOwned>(
        &self,
        url: U,
        body: &T,
    ) -> Result<Option<R>, Error> {
        if let Some(response) = self.post_generic(url, body, None).await.optional()? {
            response.json().await.map_err(Into::into)
        } else {
            Ok(None)
        }
    }

    /// Perform a HTTP POST request with a custom timeout.
    async fn post_with_timeout<T: Serialize, U: IntoUrl>(
        &self,
        url: U,
        body: &T,
        timeout: Duration,
    ) -> Result<(), Error> {
        self.post_generic(url, body, Some(timeout)).await?;
        Ok(())
    }

    /// Optional bounded measurement context. Invalid telemetry is omitted, never a duty error.
    async fn post_with_measurement<T: Serialize, U: IntoUrl>(
        &self,
        url: U,
        body: &T,
        timeout: Option<Duration>,
        fork: Option<ForkName>,
        measurement: Option<&str>,
    ) -> Result<(), Error> {
        let mut request = self
            .client
            .post(url)
            .json(body)
            .timeout(timeout.unwrap_or(self.timeouts.default));
        if let Some(fork) = fork {
            request = request.header(CONSENSUS_VERSION_HEADER, fork.to_string());
        }
        if let Some(value) = measurement
            .filter(|value| value.len() <= 16 * 1024)
            .and_then(|value| reqwest::header::HeaderValue::from_str(value).ok())
        {
            request = request.header("x-lighthouse-pq-measurement", value);
        }
        success_or_error(request.send().await?).await?;
        Ok(())
    }

    /// Perform a HTTP POST request with a custom timeout and consensus header.
    async fn post_with_timeout_and_consensus_header<T: Serialize, U: IntoUrl>(
        &self,
        url: U,
        body: &T,
        timeout: Duration,
        fork_name: ForkName,
    ) -> Result<(), Error> {
        self.post_generic_with_consensus_version(url, body, Some(timeout), fork_name)
            .await?;
        Ok(())
    }

    /// Perform a HTTP POST request with a custom timeout, returning a JSON response.
    async fn post_with_timeout_and_response<T: DeserializeOwned, U: IntoUrl, V: Serialize>(
        &self,
        url: U,
        body: &V,
        timeout: Duration,
    ) -> Result<T, Error> {
        self.post_generic(url, body, Some(timeout))
            .await?
            .json()
            .await
            .map_err(Error::from)
    }

    /// Perform a HTTP POST request using an 'accept' header, returning `None` on a 404 error.
    pub async fn post_bytes_opt_accept_header<T: Serialize, U: IntoUrl>(
        &self,
        url: U,
        body: &T,
        accept_header: Accept,
        timeout: Duration,
    ) -> Result<Option<Vec<u8>>, Error> {
        let response = self
            .client
            .post(url)
            .json(body)
            .accept(accept_header)
            .timeout(timeout)
            .send()
            .await?;
        let opt_response = ok_or_error(response).await.optional()?;
        match opt_response {
            Some(resp) => Ok(Some(resp.bytes().await?.into_iter().collect::<Vec<_>>())),
            None => Ok(None),
        }
    }

    /// Generic POST function supporting arbitrary responses and timeouts.
    async fn post_generic<T: Serialize, U: IntoUrl>(
        &self,
        url: U,
        body: &T,
        timeout: Option<Duration>,
    ) -> Result<Response, Error> {
        let builder = self
            .client
            .post(url)
            .timeout(timeout.unwrap_or(self.timeouts.default));
        let response = builder.json(body).send().await?;
        success_or_error(response).await
    }

    /// Generic POST function supporting arbitrary responses and timeouts.
    async fn post_generic_with_consensus_version<T: Serialize, U: IntoUrl>(
        &self,
        url: U,
        body: &T,
        timeout: Option<Duration>,
        fork: ForkName,
    ) -> Result<Response, Error> {
        self.post_generic_with_envelope_headers(url, body, timeout, fork, None)
            .await
    }

    /// Generic POST function with `Eth-Consensus-Version` and optional
    /// `Eth-Blob-Data-Included` headers.
    async fn post_generic_with_envelope_headers<T: Serialize, U: IntoUrl>(
        &self,
        url: U,
        body: &T,
        timeout: Option<Duration>,
        fork: ForkName,
        blob_data_included: Option<bool>,
    ) -> Result<Response, Error> {
        let mut builder = self
            .client
            .post(url)
            .timeout(timeout.unwrap_or(self.timeouts.default))
            .header(CONSENSUS_VERSION_HEADER, fork.to_string());
        if let Some(blob_data_included) = blob_data_included {
            builder = builder.header(BLOB_DATA_INCLUDED_HEADER, blob_data_included.to_string());
        }
        let response = builder.json(body).send().await?;
        success_or_error(response).await
    }

    /// Generic POST function with `Eth-Consensus-Version` and optional
    /// `Eth-Blob-Data-Included` headers and an SSZ body.
    async fn post_generic_with_envelope_headers_and_ssz_body<T: Into<Body>, U: IntoUrl>(
        &self,
        url: U,
        body: T,
        timeout: Option<Duration>,
        fork: ForkName,
        blob_data_included: Option<bool>,
        builder_url: Option<&str>,
    ) -> Result<Response, Error> {
        let mut builder = self
            .client
            .post(url)
            .timeout(timeout.unwrap_or(self.timeouts.default))
            .header(CONSENSUS_VERSION_HEADER, fork.to_string())
            .header("Content-Type", "application/octet-stream");
        if let Some(blob_data_included) = blob_data_included {
            builder = builder.header(BLOB_DATA_INCLUDED_HEADER, blob_data_included.to_string());
        }
        // Echo the winning builder's URL (beacon-APIs #630) so the beacon node forwards the block to
        // that builder; only set on a block published after a direct-builder bid won.
        if let Some(builder_url) = builder_url {
            builder = builder.header(BUILDER_URL_HEADER, builder_url);
        }
        let response = builder.body(body).send().await?;
        success_or_error(response).await
    }

    /// Generic POST function that includes octet-stream content type header.
    async fn post_generic_with_ssz_header<T: Serialize, U: IntoUrl>(
        &self,
        url: U,
        body: &T,
    ) -> Result<Response, Error> {
        let builder = self.client.post(url).timeout(self.timeouts.default);
        let mut headers = HeaderMap::new();

        headers.insert(
            "Content-Type",
            HeaderValue::from_static("application/octet-stream"),
        );
        let response = builder.headers(headers).json(body).send().await?;
        success_or_error(response).await
    }

    /// Generic POST function supporting arbitrary responses and timeouts.
    async fn post_generic_with_consensus_version_and_ssz_body<T: Into<Body>, U: IntoUrl>(
        &self,
        url: U,
        body: T,
        timeout: Option<Duration>,
        fork: ForkName,
    ) -> Result<Response, Error> {
        self.post_generic_with_envelope_headers_and_ssz_body(url, body, timeout, fork, None, None)
            .await
    }

    /// `GET beacon/genesis`
    ///
    /// ## Errors
    ///
    /// May return a `404` if beacon chain genesis has not yet occurred.
    pub async fn get_beacon_genesis(&self) -> Result<GenericResponse<GenesisData>, Error> {
        let mut path = self.eth_path(V1)?;

        path.path_segments_mut()
            .map_err(|()| Error::InvalidUrl(self.server.clone()))?
            .push("beacon")
            .push("genesis");

        self.get(path).await
    }

    /// `GET beacon/states/{state_id}/root`
    ///
    /// Returns `Ok(None)` on a 404 error.
    pub async fn get_beacon_states_root(
        &self,
        state_id: StateId,
    ) -> Result<Option<ExecutionOptimisticFinalizedResponse<RootData>>, Error> {
        let mut path = self.eth_path(V1)?;

        path.path_segments_mut()
            .map_err(|()| Error::InvalidUrl(self.server.clone()))?
            .push("beacon")
            .push("states")
            .push(&state_id.to_string())
            .push("root");

        self.get_opt(path).await
    }

    /// `GET beacon/states/{state_id}/fork`
    ///
    /// Returns `Ok(None)` on a 404 error.
    pub async fn get_beacon_states_fork(
        &self,
        state_id: StateId,
    ) -> Result<Option<ExecutionOptimisticFinalizedResponse<Fork>>, Error> {
        let mut path = self.eth_path(V1)?;

        path.path_segments_mut()
            .map_err(|()| Error::InvalidUrl(self.server.clone()))?
            .push("beacon")
            .push("states")
            .push(&state_id.to_string())
            .push("fork");

        self.get_opt(path).await
    }

    /// `GET beacon/states/{state_id}/finality_checkpoints`
    ///
    /// Returns `Ok(None)` on a 404 error.
    pub async fn get_beacon_states_finality_checkpoints(
        &self,
        state_id: StateId,
    ) -> Result<Option<ExecutionOptimisticFinalizedResponse<FinalityCheckpointsData>>, Error> {
        let mut path = self.eth_path(V1)?;

        path.path_segments_mut()
            .map_err(|()| Error::InvalidUrl(self.server.clone()))?
            .push("beacon")
            .push("states")
            .push(&state_id.to_string())
            .push("finality_checkpoints");

        self.get_opt(path).await
    }

    /// `GET beacon/states/{state_id}/validator_balances?id`
    ///
    /// Returns `Ok(None)` on a 404 error.
    pub async fn get_beacon_states_validator_balances(
        &self,
        state_id: StateId,
        ids: Option<&[ValidatorId]>,
    ) -> Result<Option<ExecutionOptimisticFinalizedResponse<Vec<ValidatorBalanceData>>>, Error>
    {
        let mut path = self.eth_path(V1)?;

        path.path_segments_mut()
            .map_err(|()| Error::InvalidUrl(self.server.clone()))?
            .push("beacon")
            .push("states")
            .push(&state_id.to_string())
            .push("validator_balances");

        if let Some(ids) = ids {
            let id_string = ids
                .iter()
                .map(|i| i.to_string())
                .collect::<Vec<_>>()
                .join(",");
            path.query_pairs_mut().append_pair("id", &id_string);
        }

        self.get_opt(path).await
    }

    /// `GET beacon/states/{state_id}/validator_balances?id`
    ///
    /// Returns `Ok(None)` on a 404 error.
    pub async fn get_beacon_states_validator_balances_ssz(
        &self,
        state_id: StateId,
        ids: Option<&[ValidatorId]>,
    ) -> Result<Option<Vec<u8>>, Error> {
        let mut path = self.eth_path(V1)?;

        path.path_segments_mut()
            .map_err(|()| Error::InvalidUrl(self.server.clone()))?
            .push("beacon")
            .push("states")
            .push(&state_id.to_string())
            .push("validator_balances");

        if let Some(ids) = ids {
            let id_string = ids
                .iter()
                .map(|i| i.to_string())
                .collect::<Vec<_>>()
                .join(",");
            path.query_pairs_mut().append_pair("id", &id_string);
        }

        self.get_bytes_opt_accept_header(path, Accept::Ssz, self.timeouts.default)
            .await
    }

    /// TESTING ONLY: This request should fail with a 415 response code.
    pub async fn post_beacon_states_validator_balances_with_ssz_header(
        &self,
        state_id: StateId,
        ids: Vec<ValidatorId>,
    ) -> Result<Response, Error> {
        let mut path = self.eth_path(V1)?;

        path.path_segments_mut()
            .map_err(|()| Error::InvalidUrl(self.server.clone()))?
            .push("beacon")
            .push("states")
            .push(&state_id.to_string())
            .push("validator_balances");

        let request = ValidatorBalancesRequestBody { ids };

        self.post_generic_with_ssz_header(path, &request).await
    }

    /// `POST beacon/states/{state_id}/validator_balances`
    ///
    /// Returns `Ok(None)` on a 404 error.
    pub async fn post_beacon_states_validator_balances(
        &self,
        state_id: StateId,
        ids: Vec<ValidatorId>,
    ) -> Result<Option<ExecutionOptimisticFinalizedResponse<Vec<ValidatorBalanceData>>>, Error>
    {
        let mut path = self.eth_path(V1)?;

        path.path_segments_mut()
            .map_err(|()| Error::InvalidUrl(self.server.clone()))?
            .push("beacon")
            .push("states")
            .push(&state_id.to_string())
            .push("validator_balances");

        let request = ValidatorBalancesRequestBody { ids };

        self.post_with_opt_response(path, &request).await
    }

    /// `POST beacon/states/{state_id}/validator_balances`
    ///
    /// Returns `Ok(None)` on a 404 error.
    pub async fn post_beacon_states_validator_balances_ssz(
        &self,
        state_id: StateId,
        ids: Vec<ValidatorId>,
    ) -> Result<Option<Vec<u8>>, Error> {
        let mut path = self.eth_path(V1)?;

        path.path_segments_mut()
            .map_err(|()| Error::InvalidUrl(self.server.clone()))?
            .push("beacon")
            .push("states")
            .push(&state_id.to_string())
            .push("validator_balances");

        let request = ValidatorBalancesRequestBody { ids };

        self.post_bytes_opt_accept_header(path, &request, Accept::Ssz, self.timeouts.default)
            .await
    }

    /// `POST beacon/states/{state_id}/validator_identities`
    ///
    ///  Returns `Ok(None)` on a 404 error.
    pub async fn post_beacon_states_validator_identities(
        &self,
        state_id: StateId,
        ids: Vec<ValidatorId>,
    ) -> Result<Option<ExecutionOptimisticFinalizedResponse<Vec<ValidatorIdentityData>>>, Error>
    {
        let mut path = self.eth_path(V1)?;

        path.path_segments_mut()
            .map_err(|()| Error::InvalidUrl(self.server.clone()))?
            .push("beacon")
            .push("states")
            .push(&state_id.to_string())
            .push("validator_identities");

        let request = ValidatorIdentitiesRequestBody { ids };

        self.post_with_opt_response(path, &request).await
    }

    /// `POST beacon/states/{state_id}/validator_identities`
    ///
    ///  Returns `Ok(None)` on a 404 error.
    pub async fn post_beacon_states_validator_identities_ssz(
        &self,
        state_id: StateId,
        ids: Vec<ValidatorId>,
    ) -> Result<Option<Vec<u8>>, Error> {
        let mut path = self.eth_path(V1)?;

        path.path_segments_mut()
            .map_err(|()| Error::InvalidUrl(self.server.clone()))?
            .push("beacon")
            .push("states")
            .push(&state_id.to_string())
            .push("validator_identities");

        let request = ValidatorIdentitiesRequestBody { ids };

        self.post_bytes_opt_accept_header(path, &request, Accept::Ssz, self.timeouts.default)
            .await
    }

    /// `GET beacon/states/{state_id}/validators?id,status`
    ///
    /// Returns `Ok(None)` on a 404 error.
    pub async fn get_beacon_states_validators(
        &self,
        state_id: StateId,
        ids: Option<&[ValidatorId]>,
        statuses: Option<&[ValidatorStatus]>,
    ) -> Result<Option<ExecutionOptimisticFinalizedResponse<Vec<ValidatorData>>>, Error> {
        let mut path = self.eth_path(V1)?;

        path.path_segments_mut()
            .map_err(|()| Error::InvalidUrl(self.server.clone()))?
            .push("beacon")
            .push("states")
            .push(&state_id.to_string())
            .push("validators");

        if let Some(ids) = ids {
            let id_string = ids
                .iter()
                .map(|i| i.to_string())
                .collect::<Vec<_>>()
                .join(",");
            path.query_pairs_mut().append_pair("id", &id_string);
        }

        if let Some(statuses) = statuses {
            let status_string = statuses
                .iter()
                .map(|i| i.to_string())
                .collect::<Vec<_>>()
                .join(",");
            path.query_pairs_mut().append_pair("status", &status_string);
        }

        self.get_opt(path).await
    }

    /// `POST beacon/states/{state_id}/validators`
    ///
    /// Returns `Ok(None)` on a 404 error.
    pub async fn post_beacon_states_validators(
        &self,
        state_id: StateId,
        ids: Option<Vec<ValidatorId>>,
        statuses: Option<Vec<ValidatorStatus>>,
    ) -> Result<Option<ExecutionOptimisticFinalizedResponse<Vec<ValidatorData>>>, Error> {
        let mut path = self.eth_path(V1)?;

        path.path_segments_mut()
            .map_err(|()| Error::InvalidUrl(self.server.clone()))?
            .push("beacon")
            .push("states")
            .push(&state_id.to_string())
            .push("validators");

        let request = ValidatorsRequestBody { ids, statuses };

        self.post_with_opt_response(path, &request).await
    }

    /// `POST beacon/states/{state_id}/builders`
    ///
    /// Returns `Ok(None)` on a 404 error.
    pub async fn post_beacon_states_builders(
        &self,
        state_id: StateId,
        ids: Option<Vec<BuilderId>>,
        statuses: Option<Vec<BuilderStatus>>,
    ) -> Result<Option<ExecutionOptimisticFinalizedResponse<Vec<BuilderData>>>, Error> {
        let mut path = self.eth_path(V1)?;

        path.path_segments_mut()
            .map_err(|()| Error::InvalidUrl(self.server.clone()))?
            .push("beacon")
            .push("states")
            .push(&state_id.to_string())
            .push("builders");

        let request = BuildersRequestBody { ids, statuses };

        self.post_with_opt_response(path, &request).await
    }

    /// `GET beacon/states/{state_id}/committees?slot,index,epoch`
    ///
    /// Returns `Ok(None)` on a 404 error.
    pub async fn get_beacon_states_committees(
        &self,
        state_id: StateId,
        slot: Option<Slot>,
        index: Option<u64>,
        epoch: Option<Epoch>,
    ) -> Result<Option<ExecutionOptimisticFinalizedResponse<Vec<CommitteeData>>>, Error> {
        let mut path = self.eth_path(V1)?;

        path.path_segments_mut()
            .map_err(|()| Error::InvalidUrl(self.server.clone()))?
            .push("beacon")
            .push("states")
            .push(&state_id.to_string())
            .push("committees");

        if let Some(slot) = slot {
            path.query_pairs_mut()
                .append_pair("slot", &slot.to_string());
        }

        if let Some(index) = index {
            path.query_pairs_mut()
                .append_pair("index", &index.to_string());
        }

        if let Some(epoch) = epoch {
            path.query_pairs_mut()
                .append_pair("epoch", &epoch.to_string());
        }

        self.get_opt(path).await
    }

    /// `GET beacon/states/{state_id}/sync_committees?epoch`
    pub async fn get_beacon_states_sync_committees(
        &self,
        state_id: StateId,
        epoch: Option<Epoch>,
    ) -> Result<ExecutionOptimisticFinalizedResponse<SyncCommitteeByValidatorIndices>, Error> {
        let mut path = self.eth_path(V1)?;

        path.path_segments_mut()
            .map_err(|()| Error::InvalidUrl(self.server.clone()))?
            .push("beacon")
            .push("states")
            .push(&state_id.to_string())
            .push("sync_committees");

        if let Some(epoch) = epoch {
            path.query_pairs_mut()
                .append_pair("epoch", &epoch.to_string());
        }

        self.get(path).await
    }

    /// `GET /eth/v1/beacon/states/{state_id}/ptc`
    ///
    /// Returns `Ok(None)` on a 404 error.
    pub async fn get_beacon_states_ptc<E: EthSpec>(
        &self,
        state_id: StateId,
        slot: Option<Slot>,
    ) -> Result<Option<ExecutionOptimisticFinalizedResponse<PtcData<E>>>, Error> {
        let mut path = self.eth_path(V1)?;

        path.path_segments_mut()
            .map_err(|()| Error::InvalidUrl(self.server.clone()))?
            .push("beacon")
            .push("states")
            .push(&state_id.to_string())
            .push("ptc");

        if let Some(slot) = slot {
            path.query_pairs_mut()
                .append_pair("slot", &slot.to_string());
        }

        self.get_opt(path).await
    }

    /// `GET /eth/v1/beacon/states/{state_id}/ptc`
    ///
    /// Returns `Ok(None)` on a 404 error.
    pub async fn get_beacon_states_ptc_ssz(
        &self,
        state_id: StateId,
        slot: Option<Slot>,
    ) -> Result<Option<Vec<u8>>, Error> {
        let mut path = self.eth_path(V1)?;

        path.path_segments_mut()
            .map_err(|()| Error::InvalidUrl(self.server.clone()))?
            .push("beacon")
            .push("states")
            .push(&state_id.to_string())
            .push("ptc");

        if let Some(slot) = slot {
            path.query_pairs_mut()
                .append_pair("slot", &slot.to_string());
        }

        self.get_bytes_opt_accept_header(path, Accept::Ssz, self.timeouts.default)
            .await
    }

    /// `GET beacon/states/{state_id}/randao?epoch`
    pub async fn get_beacon_states_randao(
        &self,
        state_id: StateId,
        epoch: Option<Epoch>,
    ) -> Result<Option<ExecutionOptimisticFinalizedResponse<RandaoMix>>, Error> {
        let mut path = self.eth_path(V1)?;

        path.path_segments_mut()
            .map_err(|()| Error::InvalidUrl(self.server.clone()))?
            .push("beacon")
            .push("states")
            .push(&state_id.to_string())
            .push("randao");

        if let Some(epoch) = epoch {
            path.query_pairs_mut()
                .append_pair("epoch", &epoch.to_string());
        }

        self.get_opt(path).await
    }

    /// `GET beacon/states/{state_id}/validators/{validator_id}`
    ///
    /// Returns `Ok(None)` on a 404 error.
    pub async fn get_beacon_states_validator_id(
        &self,
        state_id: StateId,
        validator_id: &ValidatorId,
    ) -> Result<Option<ExecutionOptimisticFinalizedResponse<ValidatorData>>, Error> {
        let mut path = self.eth_path(V1)?;

        path.path_segments_mut()
            .map_err(|()| Error::InvalidUrl(self.server.clone()))?
            .push("beacon")
            .push("states")
            .push(&state_id.to_string())
            .push("validators")
            .push(&validator_id.to_string());

        self.get_opt(path).await
    }

    /// `GET beacon/states/{state_id}/pending_deposits`
    ///
    /// Returns `Ok(None)` on a 404 error.
    pub async fn get_beacon_states_pending_deposits(
        &self,
        state_id: StateId,
    ) -> Result<Option<ExecutionOptimisticFinalizedBeaconResponse<Vec<PendingDeposit>>>, Error>
    {
        let mut path = self.eth_path(V1)?;

        path.path_segments_mut()
            .map_err(|()| Error::InvalidUrl(self.server.clone()))?
            .push("beacon")
            .push("states")
            .push(&state_id.to_string())
            .push("pending_deposits");

        self.get_fork_contextual(path, |fork| fork)
            .await
            .map(|opt| opt.map(BeaconResponse::ForkVersioned))
    }

    /// `GET beacon/states/{state_id}/pending_deposits`
    ///
    /// Returns `Ok(None)` on a 404 error.
    pub async fn get_beacon_states_pending_deposits_ssz(
        &self,
        state_id: StateId,
    ) -> Result<Option<Vec<u8>>, Error> {
        let mut path = self.eth_path(V1)?;

        path.path_segments_mut()
            .map_err(|()| Error::InvalidUrl(self.server.clone()))?
            .push("beacon")
            .push("states")
            .push(&state_id.to_string())
            .push("pending_deposits");

        self.get_bytes_opt_accept_header(path, Accept::Ssz, self.timeouts.default)
            .await
    }

    /// `GET beacon/states/{state_id}/pending_partial_withdrawals`
    ///
    /// Returns `Ok(None)` on a 404 error.
    pub async fn get_beacon_states_pending_partial_withdrawals(
        &self,
        state_id: StateId,
    ) -> Result<
        Option<ExecutionOptimisticFinalizedBeaconResponse<Vec<PendingPartialWithdrawal>>>,
        Error,
    > {
        let mut path = self.eth_path(V1)?;

        path.path_segments_mut()
            .map_err(|()| Error::InvalidUrl(self.server.clone()))?
            .push("beacon")
            .push("states")
            .push(&state_id.to_string())
            .push("pending_partial_withdrawals");

        self.get_fork_contextual(path, |fork| fork)
            .await
            .map(|opt| opt.map(BeaconResponse::ForkVersioned))
    }

    /// `GET beacon/states/{state_id}/pending_partial_withdrawals`
    ///
    /// Returns `Ok(None)` on a 404 error.
    pub async fn get_beacon_states_pending_partial_withdrawals_ssz(
        &self,
        state_id: StateId,
    ) -> Result<Option<Vec<u8>>, Error> {
        let mut path = self.eth_path(V1)?;

        path.path_segments_mut()
            .map_err(|()| Error::InvalidUrl(self.server.clone()))?
            .push("beacon")
            .push("states")
            .push(&state_id.to_string())
            .push("pending_partial_withdrawals");

        self.get_bytes_opt_accept_header(path, Accept::Ssz, self.timeouts.default)
            .await
    }

    /// `GET beacon/states/{state_id}/builder_pending_withdrawals`
    ///
    /// Returns `Ok(None)` on a 404 error.
    pub async fn get_beacon_states_builder_pending_withdrawals(
        &self,
        state_id: StateId,
    ) -> Result<
        Option<ExecutionOptimisticFinalizedBeaconResponse<Vec<BuilderPendingWithdrawal>>>,
        Error,
    > {
        let mut path = self.eth_path(V1)?;

        path.path_segments_mut()
            .map_err(|()| Error::InvalidUrl(self.server.clone()))?
            .push("beacon")
            .push("states")
            .push(&state_id.to_string())
            .push("builder_pending_withdrawals");

        self.get_fork_contextual(path, |fork| fork)
            .await
            .map(|opt| opt.map(BeaconResponse::ForkVersioned))
    }

    /// `GET beacon/states/{state_id}/builder_pending_withdrawals`
    ///
    /// Returns `Ok(None)` on a 404 error.
    pub async fn get_beacon_states_builder_pending_withdrawals_ssz(
        &self,
        state_id: StateId,
    ) -> Result<Option<Vec<u8>>, Error> {
        let mut path = self.eth_path(V1)?;

        path.path_segments_mut()
            .map_err(|()| Error::InvalidUrl(self.server.clone()))?
            .push("beacon")
            .push("states")
            .push(&state_id.to_string())
            .push("builder_pending_withdrawals");

        self.get_bytes_opt_accept_header(path, Accept::Ssz, self.timeouts.default)
            .await
    }

    /// `GET beacon/states/{state_id}/builder_pending_payments`
    ///
    /// Returns `Ok(None)` on a 404 error.
    pub async fn get_beacon_states_builder_pending_payments(
        &self,
        state_id: StateId,
    ) -> Result<Option<ExecutionOptimisticFinalizedBeaconResponse<Vec<BuilderPendingPayment>>>, Error>
    {
        let mut path = self.eth_path(V1)?;

        path.path_segments_mut()
            .map_err(|()| Error::InvalidUrl(self.server.clone()))?
            .push("beacon")
            .push("states")
            .push(&state_id.to_string())
            .push("builder_pending_payments");

        self.get_fork_contextual(path, |fork| fork)
            .await
            .map(|opt| opt.map(BeaconResponse::ForkVersioned))
    }

    /// `GET beacon/states/{state_id}/builder_pending_payments`
    ///
    /// Returns `Ok(None)` on a 404 error.
    pub async fn get_beacon_states_builder_pending_payments_ssz(
        &self,
        state_id: StateId,
    ) -> Result<Option<Vec<u8>>, Error> {
        let mut path = self.eth_path(V1)?;

        path.path_segments_mut()
            .map_err(|()| Error::InvalidUrl(self.server.clone()))?
            .push("beacon")
            .push("states")
            .push(&state_id.to_string())
            .push("builder_pending_payments");

        self.get_bytes_opt_accept_header(path, Accept::Ssz, self.timeouts.default)
            .await
    }

    /// `GET beacon/states/{state_id}/pending_consolidations`
    ///
    /// Returns `Ok(None)` on a 404 error.
    pub async fn get_beacon_states_pending_consolidations(
        &self,
        state_id: StateId,
    ) -> Result<Option<ExecutionOptimisticFinalizedBeaconResponse<Vec<PendingConsolidation>>>, Error>
    {
        let mut path = self.eth_path(V1)?;

        path.path_segments_mut()
            .map_err(|()| Error::InvalidUrl(self.server.clone()))?
            .push("beacon")
            .push("states")
            .push(&state_id.to_string())
            .push("pending_consolidations");

        self.get_fork_contextual(path, |fork| fork)
            .await
            .map(|opt| opt.map(BeaconResponse::ForkVersioned))
    }

    /// `GET beacon/states/{state_id}/pending_consolidations`
    ///
    /// Returns `Ok(None)` on a 404 error.
    pub async fn get_beacon_states_pending_consolidations_ssz(
        &self,
        state_id: StateId,
    ) -> Result<Option<Vec<u8>>, Error> {
        let mut path = self.eth_path(V1)?;

        path.path_segments_mut()
            .map_err(|()| Error::InvalidUrl(self.server.clone()))?
            .push("beacon")
            .push("states")
            .push(&state_id.to_string())
            .push("pending_consolidations");

        self.get_bytes_opt_accept_header(path, Accept::Ssz, self.timeouts.default)
            .await
    }

    /// `GET beacon/states/{state_id}/proposer_lookahead`
    ///
    /// Returns `Ok(None)` on a 404 error.
    pub async fn get_beacon_states_proposer_lookahead(
        &self,
        state_id: StateId,
    ) -> Result<Option<ExecutionOptimisticFinalizedBeaconResponse<ValidatorIndexData>>, Error> {
        let mut path = self.eth_path(V1)?;

        path.path_segments_mut()
            .map_err(|()| Error::InvalidUrl(self.server.clone()))?
            .push("beacon")
            .push("states")
            .push(&state_id.to_string())
            .push("proposer_lookahead");

        self.get_fork_contextual(path, |fork| fork)
            .await
            .map(|opt| opt.map(BeaconResponse::ForkVersioned))
    }

    /// `GET beacon/states/{state_id}/proposer_lookahead`
    ///
    /// Returns `Ok(None)` on a 404 error.
    pub async fn get_beacon_states_proposer_lookahead_ssz(
        &self,
        state_id: StateId,
    ) -> Result<Option<Vec<u8>>, Error> {
        let mut path = self.eth_path(V1)?;

        path.path_segments_mut()
            .map_err(|()| Error::InvalidUrl(self.server.clone()))?
            .push("beacon")
            .push("states")
            .push(&state_id.to_string())
            .push("proposer_lookahead");

        self.get_bytes_opt_accept_header(path, Accept::Ssz, self.timeouts.default)
            .await
    }

    /// `GET beacon/light_client/updates`
    ///
    /// Returns `Ok(None)` on a 404 error.
    pub async fn get_beacon_light_client_updates<E: EthSpec>(
        &self,
        start_period: u64,
        count: u64,
    ) -> Result<Option<Vec<BeaconResponse<LightClientUpdate<E>>>>, Error> {
        let mut path = self.eth_path(V1)?;

        path.path_segments_mut()
            .map_err(|()| Error::InvalidUrl(self.server.clone()))?
            .push("beacon")
            .push("light_client")
            .push("updates");

        path.query_pairs_mut()
            .append_pair("start_period", &start_period.to_string());

        path.query_pairs_mut()
            .append_pair("count", &count.to_string());

        self.get_opt(path).await.map(|opt| {
            opt.map(|updates: Vec<_>| {
                updates
                    .into_iter()
                    .map(BeaconResponse::ForkVersioned)
                    .collect()
            })
        })
    }

    /// `GET beacon/light_client/updates`
    ///
    /// Returns `Ok(None)` on a 404 error.
    pub async fn get_beacon_light_client_updates_ssz<E: EthSpec>(
        &self,
        start_period: u64,
        count: u64,
    ) -> Result<Option<Vec<u8>>, Error> {
        let mut path = self.eth_path(V1)?;

        path.path_segments_mut()
            .map_err(|()| Error::InvalidUrl(self.server.clone()))?
            .push("beacon")
            .push("light_client")
            .push("updates");

        path.query_pairs_mut()
            .append_pair("start_period", &start_period.to_string());

        path.query_pairs_mut()
            .append_pair("count", &count.to_string());

        self.get_bytes_opt_accept_header(path, Accept::Ssz, self.timeouts.default)
            .await
    }

    /// `GET beacon/light_client/bootstrap`
    ///
    /// Returns `Ok(None)` on a 404 error.
    pub async fn get_light_client_bootstrap<E: EthSpec>(
        &self,
        block_root: Hash256,
    ) -> Result<Option<BeaconResponse<LightClientBootstrap<E>>>, Error> {
        let mut path = self.eth_path(V1)?;

        path.path_segments_mut()
            .map_err(|()| Error::InvalidUrl(self.server.clone()))?
            .push("beacon")
            .push("light_client")
            .push("bootstrap")
            .push(&format!("{:?}", block_root));

        self.get_opt(path)
            .await
            .map(|opt| opt.map(BeaconResponse::ForkVersioned))
    }

    /// `GET beacon/light_client/optimistic_update`
    ///
    /// Returns `Ok(None)` on a 404 error.
    pub async fn get_beacon_light_client_optimistic_update<E: EthSpec>(
        &self,
    ) -> Result<Option<BeaconResponse<LightClientOptimisticUpdate<E>>>, Error> {
        let mut path = self.eth_path(V1)?;

        path.path_segments_mut()
            .map_err(|()| Error::InvalidUrl(self.server.clone()))?
            .push("beacon")
            .push("light_client")
            .push("optimistic_update");

        self.get_opt(path)
            .await
            .map(|opt| opt.map(BeaconResponse::ForkVersioned))
    }

    /// `GET beacon/light_client/finality_update`
    ///
    /// Returns `Ok(None)` on a 404 error.
    pub async fn get_beacon_light_client_finality_update<E: EthSpec>(
        &self,
    ) -> Result<Option<BeaconResponse<LightClientFinalityUpdate<E>>>, Error> {
        let mut path = self.eth_path(V1)?;

        path.path_segments_mut()
            .map_err(|()| Error::InvalidUrl(self.server.clone()))?
            .push("beacon")
            .push("light_client")
            .push("finality_update");

        self.get_opt(path)
            .await
            .map(|opt| opt.map(BeaconResponse::ForkVersioned))
    }

    /// `GET beacon/headers?slot,parent_root`
    ///
    /// Returns `Ok(None)` on a 404 error.
    pub async fn get_beacon_headers(
        &self,
        slot: Option<Slot>,
        parent_root: Option<Hash256>,
    ) -> Result<Option<ExecutionOptimisticFinalizedResponse<Vec<BlockHeaderData>>>, Error> {
        let mut path = self.eth_path(V1)?;

        path.path_segments_mut()
            .map_err(|()| Error::InvalidUrl(self.server.clone()))?
            .push("beacon")
            .push("headers");

        if let Some(slot) = slot {
            path.query_pairs_mut()
                .append_pair("slot", &slot.to_string());
        }

        if let Some(root) = parent_root {
            path.query_pairs_mut()
                .append_pair("parent_root", &format!("{:?}", root));
        }

        self.get_opt(path).await
    }

    /// `GET beacon/headers/{block_id}`
    ///
    /// Returns `Ok(None)` on a 404 error.
    pub async fn get_beacon_headers_block_id(
        &self,
        block_id: BlockId,
    ) -> Result<Option<ExecutionOptimisticFinalizedResponse<BlockHeaderData>>, Error> {
        let mut path = self.eth_path(V1)?;

        path.path_segments_mut()
            .map_err(|()| Error::InvalidUrl(self.server.clone()))?
            .push("beacon")
            .push("headers")
            .push(&block_id.to_string());

        self.get_opt(path).await
    }

    /// `POST beacon/blocks`
    ///
    /// Returns `Ok(None)` on a 404 error.
    pub async fn post_beacon_blocks<E: EthSpec>(
        &self,
        block_contents: &PublishBlockRequest<E>,
    ) -> Result<(), Error> {
        let mut path = self.eth_path(V1)?;

        path.path_segments_mut()
            .map_err(|()| Error::InvalidUrl(self.server.clone()))?
            .push("beacon")
            .push("blocks");

        let fork_name = block_contents.signed_block().fork_name_unchecked();
        self.post_generic_with_consensus_version(
            path,
            block_contents,
            Some(self.timeouts.proposal),
            fork_name,
        )
        .await?;

        Ok(())
    }

    /// `POST beacon/blocks`
    ///
    /// Returns `Ok(None)` on a 404 error.
    pub async fn post_beacon_blocks_ssz<E: EthSpec>(
        &self,
        block_contents: &PublishBlockRequest<E>,
    ) -> Result<(), Error> {
        let mut path = self.eth_path(V1)?;

        path.path_segments_mut()
            .map_err(|()| Error::InvalidUrl(self.server.clone()))?
            .push("beacon")
            .push("blocks");

        self.post_generic_with_consensus_version_and_ssz_body(
            path,
            block_contents.as_ssz_bytes(),
            Some(self.timeouts.proposal),
            block_contents.signed_block().fork_name_unchecked(),
        )
        .await?;

        Ok(())
    }

    /// `POST beacon/blinded_blocks`
    ///
    /// Returns `Ok(None)` on a 404 error.
    pub async fn post_beacon_blinded_blocks<E: EthSpec>(
        &self,
        block: &SignedBlindedBeaconBlock<E>,
    ) -> Result<(), Error> {
        let mut path = self.eth_path(V1)?;

        path.path_segments_mut()
            .map_err(|()| Error::InvalidUrl(self.server.clone()))?
            .push("beacon")
            .push("blinded_blocks");

        self.post_with_timeout(path, block, self.timeouts.proposal)
            .await?;

        Ok(())
    }

    /// `POST beacon/blinded_blocks`
    ///
    /// Returns `Ok(None)` on a 404 error.
    pub async fn post_beacon_blinded_blocks_ssz<E: EthSpec>(
        &self,
        block: &SignedBlindedBeaconBlock<E>,
    ) -> Result<(), Error> {
        let mut path = self.eth_path(V1)?;

        path.path_segments_mut()
            .map_err(|()| Error::InvalidUrl(self.server.clone()))?
            .push("beacon")
            .push("blinded_blocks");

        self.post_generic_with_consensus_version_and_ssz_body(
            path,
            block.as_ssz_bytes(),
            Some(self.timeouts.proposal),
            block.fork_name_unchecked(),
        )
        .await?;

        Ok(())
    }

    pub fn post_beacon_blocks_v2_path(
        &self,
        validation_level: Option<BroadcastValidation>,
    ) -> Result<Url, Error> {
        let mut path = self.eth_path(V2)?;
        path.path_segments_mut()
            .map_err(|_| Error::InvalidUrl(self.server.clone()))?
            .extend(&["beacon", "blocks"]);

        path.set_query(
            validation_level
                .map(|v| format!("broadcast_validation={}", v))
                .as_deref(),
        );

        Ok(path)
    }

    pub fn post_beacon_blinded_blocks_v2_path(
        &self,
        validation_level: Option<BroadcastValidation>,
    ) -> Result<Url, Error> {
        let mut path = self.eth_path(V2)?;
        path.path_segments_mut()
            .map_err(|_| Error::InvalidUrl(self.server.clone()))?
            .extend(&["beacon", "blinded_blocks"]);

        path.set_query(
            validation_level
                .map(|v| format!("broadcast_validation={}", v))
                .as_deref(),
        );

        Ok(path)
    }

    /// `POST v2/beacon/blocks`
    pub async fn post_beacon_blocks_v2<E: EthSpec>(
        &self,
        block_contents: &PublishBlockRequest<E>,
        validation_level: Option<BroadcastValidation>,
    ) -> Result<Response, Error> {
        let response = self
            .post_generic_with_consensus_version(
                self.post_beacon_blocks_v2_path(validation_level)?,
                block_contents,
                Some(self.timeouts.proposal),
                block_contents.signed_block().message().body().fork_name(),
            )
            .await?;

        Ok(response)
    }

    /// `POST v2/beacon/blocks`
    /// `builder_url` echoes the `Eth-Builder-Url` from `produceBlockV4` (beacon-APIs #630) so the
    /// beacon node forwards the block to the builder that won selection; `None` for a self-built or
    /// p2p-won block.
    pub async fn post_beacon_blocks_v2_ssz<E: EthSpec>(
        &self,
        block_contents: &PublishBlockRequest<E>,
        validation_level: Option<BroadcastValidation>,
        builder_url: Option<&str>,
    ) -> Result<Response, Error> {
        let response = self
            .post_generic_with_envelope_headers_and_ssz_body(
                self.post_beacon_blocks_v2_path(validation_level)?,
                block_contents.as_ssz_bytes(),
                Some(self.timeouts.proposal),
                block_contents.signed_block().message().body().fork_name(),
                None,
                builder_url,
            )
            .await?;

        Ok(response)
    }

    /// `POST v2/beacon/blinded_blocks`
    pub async fn post_beacon_blinded_blocks_v2<E: EthSpec>(
        &self,
        signed_block: &SignedBlindedBeaconBlock<E>,
        validation_level: Option<BroadcastValidation>,
    ) -> Result<Response, Error> {
        let response = self
            .post_generic_with_consensus_version(
                self.post_beacon_blinded_blocks_v2_path(validation_level)?,
                signed_block,
                Some(self.timeouts.proposal),
                signed_block.message().body().fork_name(),
            )
            .await?;

        Ok(response)
    }

    /// `POST v2/beacon/blinded_blocks`
    pub async fn post_beacon_blinded_blocks_v2_ssz<E: EthSpec>(
        &self,
        signed_block: &SignedBlindedBeaconBlock<E>,
        validation_level: Option<BroadcastValidation>,
    ) -> Result<Response, Error> {
        let response = self
            .post_generic_with_consensus_version_and_ssz_body(
                self.post_beacon_blinded_blocks_v2_path(validation_level)?,
                signed_block.as_ssz_bytes(),
                Some(self.timeouts.proposal),
                signed_block.message().body().fork_name(),
            )
            .await?;

        Ok(response)
    }

    /// Path for `v2/beacon/blocks`
    pub fn get_beacon_blocks_path(&self, block_id: BlockId) -> Result<Url, Error> {
        let mut path = self.eth_path(V2)?;
        path.path_segments_mut()
            .map_err(|()| Error::InvalidUrl(self.server.clone()))?
            .push("beacon")
            .push("blocks")
            .push(&block_id.to_string());
        Ok(path)
    }

    /// Path for `v1/beacon/blob_sidecars/{block_id}`
    pub fn get_blob_sidecars_path(&self, block_id: BlockId) -> Result<Url, Error> {
        let mut path = self.eth_path(V1)?;
        path.path_segments_mut()
            .map_err(|()| Error::InvalidUrl(self.server.clone()))?
            .push("beacon")
            .push("blob_sidecars")
            .push(&block_id.to_string());
        Ok(path)
    }

    /// Path for `v1/beacon/blobs/{blob_id}`
    pub fn get_blobs_path(&self, block_id: BlockId) -> Result<Url, Error> {
        let mut path = self.eth_path(V1)?;
        path.path_segments_mut()
            .map_err(|()| Error::InvalidUrl(self.server.clone()))?
            .push("beacon")
            .push("blobs")
            .push(&block_id.to_string());
        Ok(path)
    }

    /// Path for `v1/beacon/blinded_blocks/{block_id}`
    pub fn get_beacon_blinded_blocks_path(&self, block_id: BlockId) -> Result<Url, Error> {
        let mut path = self.eth_path(V1)?;
        path.path_segments_mut()
            .map_err(|()| Error::InvalidUrl(self.server.clone()))?
            .push("beacon")
            .push("blinded_blocks")
            .push(&block_id.to_string());
        Ok(path)
    }

    /// `GET v2/beacon/blocks`
    ///
    /// Returns `Ok(None)` on a 404 error.
    pub async fn get_beacon_blocks<E: EthSpec>(
        &self,
        block_id: BlockId,
    ) -> Result<Option<ExecutionOptimisticFinalizedBeaconResponse<SignedBeaconBlock<E>>>, Error>
    {
        let path = self.get_beacon_blocks_path(block_id)?;
        self.get_opt(path)
            .await
            .map(|opt| opt.map(BeaconResponse::ForkVersioned))
    }

    /// `GET v1/beacon/blob_sidecars/{block_id}`
    ///
    /// Returns `Ok(None)` on a 404 error.
    pub async fn get_blob_sidecars<E: EthSpec>(
        &self,
        block_id: BlockId,
        indices: Option<&[u64]>,
        spec: &ChainSpec,
    ) -> Result<Option<ExecutionOptimisticFinalizedBeaconResponse<BlobSidecarList<E>>>, Error> {
        let mut path = self.get_blob_sidecars_path(block_id)?;
        if let Some(indices) = indices {
            let indices_string = indices
                .iter()
                .map(|i| i.to_string())
                .collect::<Vec<_>>()
                .join(",");
            path.query_pairs_mut()
                .append_pair("indices", &indices_string);
        }

        self.get_fork_contextual(path, |fork| {
            // TODO(EIP-7892): this will overestimate the max number of blobs
            // It would be better if we could get an epoch passed into this function
            (fork, spec.max_blobs_per_block_within_fork(fork) as usize)
        })
        .await
        .map(|opt| opt.map(BeaconResponse::ForkVersioned))
    }

    /// `GET v1/beacon/blobs/{block_id}`
    ///
    /// Returns `Ok(None)` on a 404 error.
    pub async fn get_blobs<E: EthSpec>(
        &self,
        block_id: BlockId,
        versioned_hashes: Option<&[Hash256]>,
    ) -> Result<Option<ExecutionOptimisticFinalizedBeaconResponse<Vec<BlobWrapper<E>>>>, Error>
    {
        let mut path = self.get_blobs_path(block_id)?;
        if let Some(hashes) = versioned_hashes {
            let hashes_string = hashes
                .iter()
                .map(|hash| hash.to_string())
                .collect::<Vec<_>>()
                .join(",");
            path.query_pairs_mut()
                .append_pair("versioned_hashes", &hashes_string);
        }

        self.get_opt(path)
            .await
            .map(|opt| opt.map(BeaconResponse::Unversioned))
    }

    /// `GET v1/beacon/blinded_blocks/{block_id}`
    ///
    /// Returns `Ok(None)` on a 404 error.
    pub async fn get_beacon_blinded_blocks<E: EthSpec>(
        &self,
        block_id: BlockId,
    ) -> Result<
        Option<ExecutionOptimisticFinalizedBeaconResponse<SignedBlindedBeaconBlock<E>>>,
        Error,
    > {
        let path = self.get_beacon_blinded_blocks_path(block_id)?;
        self.get_opt(path)
            .await
            .map(|opt| opt.map(BeaconResponse::ForkVersioned))
    }

    /// `GET v1/beacon/blocks` (LEGACY)
    ///
    /// Returns `Ok(None)` on a 404 error.
    pub async fn get_beacon_blocks_v1<E: EthSpec>(
        &self,
        block_id: BlockId,
    ) -> Result<Option<BeaconResponse<SignedBeaconBlock<E>>>, Error> {
        let mut path = self.eth_path(V1)?;

        path.path_segments_mut()
            .map_err(|()| Error::InvalidUrl(self.server.clone()))?
            .push("beacon")
            .push("blocks")
            .push(&block_id.to_string());

        self.get_opt(path)
            .await
            .map(|opt| opt.map(BeaconResponse::Unversioned))
    }

    /// `GET beacon/blocks` as SSZ
    ///
    /// Returns `Ok(None)` on a 404 error.
    pub async fn get_beacon_blocks_ssz<E: EthSpec>(
        &self,
        block_id: BlockId,
        spec: &ChainSpec,
    ) -> Result<Option<SignedBeaconBlock<E>>, Error> {
        let path = self.get_beacon_blocks_path(block_id)?;

        self.get_bytes_opt_accept_header(path, Accept::Ssz, self.timeouts.get_beacon_blocks_ssz)
            .await?
            .map(|bytes| SignedBeaconBlock::from_ssz_bytes(&bytes, spec).map_err(Error::InvalidSsz))
            .transpose()
    }

    /// `GET beacon/blinded_blocks/{block_id}` as SSZ
    ///
    /// Returns `Ok(None)` on a 404 error.
    pub async fn get_beacon_blinded_blocks_ssz<E: EthSpec>(
        &self,
        block_id: BlockId,
        spec: &ChainSpec,
    ) -> Result<Option<SignedBlindedBeaconBlock<E>>, Error> {
        let path = self.get_beacon_blinded_blocks_path(block_id)?;

        self.get_bytes_opt_accept_header(path, Accept::Ssz, self.timeouts.get_beacon_blocks_ssz)
            .await?
            .map(|bytes| {
                SignedBlindedBeaconBlock::from_ssz_bytes(&bytes, spec).map_err(Error::InvalidSsz)
            })
            .transpose()
    }

    /// `GET beacon/blocks/{block_id}/root`
    ///
    /// Returns `Ok(None)` on a 404 error.
    pub async fn get_beacon_blocks_root(
        &self,
        block_id: BlockId,
    ) -> Result<Option<ExecutionOptimisticFinalizedResponse<RootData>>, Error> {
        let mut path = self.eth_path(V1)?;

        path.path_segments_mut()
            .map_err(|()| Error::InvalidUrl(self.server.clone()))?
            .push("beacon")
            .push("blocks")
            .push(&block_id.to_string())
            .push("root");

        self.get_opt(path).await
    }

    /// `GET v1/beacon/blocks/{block_id}/attestations`
    ///
    /// Returns `Ok(None)` on a 404 error.
    pub async fn get_beacon_blocks_attestations_v1<E: EthSpec>(
        &self,
        block_id: BlockId,
    ) -> Result<Option<ExecutionOptimisticFinalizedResponse<Vec<Attestation<E>>>>, Error> {
        let mut path = self.eth_path(V1)?;

        path.path_segments_mut()
            .map_err(|()| Error::InvalidUrl(self.server.clone()))?
            .push("beacon")
            .push("blocks")
            .push(&block_id.to_string())
            .push("attestations");

        self.get_opt(path).await
    }

    /// `GET v2/beacon/blocks/{block_id}/attestations`
    ///
    /// Returns `Ok(None)` on a 404 error.
    pub async fn get_beacon_blocks_attestations_v2<E: EthSpec>(
        &self,
        block_id: BlockId,
    ) -> Result<Option<ExecutionOptimisticFinalizedBeaconResponse<Vec<Attestation<E>>>>, Error>
    {
        let mut path = self.eth_path(V2)?;

        path.path_segments_mut()
            .map_err(|()| Error::InvalidUrl(self.server.clone()))?
            .push("beacon")
            .push("blocks")
            .push(&block_id.to_string())
            .push("attestations");

        self.get_opt(path)
            .await
            .map(|opt| opt.map(BeaconResponse::ForkVersioned))
    }

    /// `POST v2/beacon/pool/attestations`
    pub async fn post_beacon_pool_attestations_v2<E: EthSpec>(
        &self,
        attestations: Vec<SingleAttestation>,
        fork_name: ForkName,
    ) -> Result<(), Error> {
        let mut path = self.eth_path(V2)?;

        path.path_segments_mut()
            .map_err(|()| Error::InvalidUrl(self.server.clone()))?
            .push("beacon")
            .push("pool")
            .push("attestations");

        self.post_with_timeout_and_consensus_header(
            path,
            &attestations,
            self.timeouts.attestation,
            fork_name,
        )
        .await?;

        Ok(())
    }

    /// `GET v1/beacon/pool/attestations?slot,committee_index`
    pub async fn get_beacon_pool_attestations_v1<E: EthSpec>(
        &self,
        slot: Option<Slot>,
        committee_index: Option<u64>,
    ) -> Result<GenericResponse<Vec<Attestation<E>>>, Error> {
        let mut path = self.eth_path(V1)?;

        path.path_segments_mut()
            .map_err(|()| Error::InvalidUrl(self.server.clone()))?
            .push("beacon")
            .push("pool")
            .push("attestations");

        if let Some(slot) = slot {
            path.query_pairs_mut()
                .append_pair("slot", &slot.to_string());
        }

        if let Some(index) = committee_index {
            path.query_pairs_mut()
                .append_pair("committee_index", &index.to_string());
        }

        self.get(path).await
    }

    /// `GET v2/beacon/pool/attestations?slot,committee_index`
    pub async fn get_beacon_pool_attestations_v2<E: EthSpec>(
        &self,
        slot: Option<Slot>,
        committee_index: Option<u64>,
    ) -> Result<BeaconResponse<Vec<Attestation<E>>>, Error> {
        let mut path = self.eth_path(V2)?;

        path.path_segments_mut()
            .map_err(|()| Error::InvalidUrl(self.server.clone()))?
            .push("beacon")
            .push("pool")
            .push("attestations");

        if let Some(slot) = slot {
            path.query_pairs_mut()
                .append_pair("slot", &slot.to_string());
        }

        if let Some(index) = committee_index {
            path.query_pairs_mut()
                .append_pair("committee_index", &index.to_string());
        }

        self.get(path).await.map(BeaconResponse::ForkVersioned)
    }

    /// `POST v1/beacon/pool/attester_slashings`
    pub async fn post_beacon_pool_attester_slashings_v1<E: EthSpec>(
        &self,
        slashing: &AttesterSlashing<E>,
    ) -> Result<(), Error> {
        let mut path = self.eth_path(V1)?;

        path.path_segments_mut()
            .map_err(|()| Error::InvalidUrl(self.server.clone()))?
            .push("beacon")
            .push("pool")
            .push("attester_slashings");

        self.post_generic(path, slashing, None).await?;

        Ok(())
    }

    /// `POST v2/beacon/pool/attester_slashings`
    pub async fn post_beacon_pool_attester_slashings_v2<E: EthSpec>(
        &self,
        slashing: &AttesterSlashing<E>,
        fork_name: ForkName,
    ) -> Result<(), Error> {
        let mut path = self.eth_path(V2)?;

        path.path_segments_mut()
            .map_err(|()| Error::InvalidUrl(self.server.clone()))?
            .push("beacon")
            .push("pool")
            .push("attester_slashings");

        self.post_generic_with_consensus_version(path, slashing, None, fork_name)
            .await?;

        Ok(())
    }

    /// `GET v1/beacon/pool/attester_slashings`
    pub async fn get_beacon_pool_attester_slashings_v1<E: EthSpec>(
        &self,
    ) -> Result<GenericResponse<Vec<AttesterSlashing<E>>>, Error> {
        let mut path = self.eth_path(V1)?;

        path.path_segments_mut()
            .map_err(|()| Error::InvalidUrl(self.server.clone()))?
            .push("beacon")
            .push("pool")
            .push("attester_slashings");

        self.get(path).await
    }

    /// `GET v2/beacon/pool/attester_slashings`
    pub async fn get_beacon_pool_attester_slashings_v2<E: EthSpec>(
        &self,
    ) -> Result<BeaconResponse<Vec<AttesterSlashing<E>>>, Error> {
        let mut path = self.eth_path(V2)?;

        path.path_segments_mut()
            .map_err(|()| Error::InvalidUrl(self.server.clone()))?
            .push("beacon")
            .push("pool")
            .push("attester_slashings");

        self.get(path).await.map(BeaconResponse::ForkVersioned)
    }

    /// `POST beacon/pool/proposer_slashings`
    pub async fn post_beacon_pool_proposer_slashings(
        &self,
        slashing: &ProposerSlashingBase,
    ) -> Result<(), Error> {
        let mut path = self.eth_path(V1)?;

        path.path_segments_mut()
            .map_err(|()| Error::InvalidUrl(self.server.clone()))?
            .push("beacon")
            .push("pool")
            .push("proposer_slashings");

        self.post(path, slashing).await?;

        Ok(())
    }

    /// `GET beacon/pool/proposer_slashings`
    pub async fn get_beacon_pool_proposer_slashings(
        &self,
    ) -> Result<GenericResponse<Vec<ProposerSlashingBase>>, Error> {
        let mut path = self.eth_path(V1)?;

        path.path_segments_mut()
            .map_err(|()| Error::InvalidUrl(self.server.clone()))?
            .push("beacon")
            .push("pool")
            .push("proposer_slashings");

        self.get(path).await
    }

    /// `POST beacon/pool/voluntary_exits`
    pub async fn post_beacon_pool_voluntary_exits(
        &self,
        exit: &SignedVoluntaryExit,
    ) -> Result<(), Error> {
        let mut path = self.eth_path(V1)?;

        path.path_segments_mut()
            .map_err(|()| Error::InvalidUrl(self.server.clone()))?
            .push("beacon")
            .push("pool")
            .push("voluntary_exits");

        self.post(path, exit).await?;

        Ok(())
    }

    /// `GET beacon/pool/voluntary_exits`
    pub async fn get_beacon_pool_voluntary_exits(
        &self,
    ) -> Result<GenericResponse<Vec<SignedVoluntaryExit>>, Error> {
        let mut path = self.eth_path(V1)?;

        path.path_segments_mut()
            .map_err(|()| Error::InvalidUrl(self.server.clone()))?
            .push("beacon")
            .push("pool")
            .push("voluntary_exits");

        self.get(path).await
    }

    /// `POST beacon/pool/sync_committees`
    pub async fn post_beacon_pool_sync_committee_signatures(
        &self,
        signatures: &[SyncCommitteeMessage],
    ) -> Result<(), Error> {
        let mut path = self.eth_path(V1)?;

        path.path_segments_mut()
            .map_err(|()| Error::InvalidUrl(self.server.clone()))?
            .push("beacon")
            .push("pool")
            .push("sync_committees");

        self.post(path, &signatures).await?;

        Ok(())
    }

    /// `POST beacon/pool/payload_attestations` (JSON)
    pub async fn post_beacon_pool_payload_attestations(
        &self,
        messages: &[PayloadAttestationMessageGloas],
        fork_name: ForkName,
    ) -> Result<(), Error> {
        let mut path = self.eth_path(V1)?;

        path.path_segments_mut()
            .map_err(|()| Error::InvalidUrl(self.server.clone()))?
            .push("beacon")
            .push("pool")
            .push("payload_attestations");

        self.post_generic_with_consensus_version(path, &messages, None, fork_name)
            .await?;

        Ok(())
    }

    /// `POST beacon/pool/payload_attestations` (SSZ)
    pub async fn post_beacon_pool_payload_attestations_ssz(
        &self,
        messages: &[PayloadAttestationMessageGloas],
        fork_name: ForkName,
    ) -> Result<(), Error> {
        let mut path = self.eth_path(V1)?;

        path.path_segments_mut()
            .map_err(|()| Error::InvalidUrl(self.server.clone()))?
            .push("beacon")
            .push("pool")
            .push("payload_attestations");

        let ssz_body: Vec<u8> = messages.iter().flat_map(|m| m.as_ssz_bytes()).collect();

        self.post_generic_with_consensus_version_and_ssz_body(path, ssz_body, None, fork_name)
            .await?;

        Ok(())
    }

    pub async fn post_beacon_pool_payload_attestations_pq(
        &self,
        messages: &[PayloadAttestationMessagePq],
    ) -> Result<(), Error> {
        let mut path = self.eth_path(V1)?;
        path.path_segments_mut()
            .map_err(|()| Error::InvalidUrl(self.server.clone()))?
            .push("beacon")
            .push("pool")
            .push("payload_attestations");
        let bytes: Vec<u8> = messages
            .iter()
            .flat_map(|message| message.as_ssz_bytes())
            .collect();
        self.post_generic_with_consensus_version_and_ssz_body(path, bytes, None, ForkName::Pq)
            .await?;
        Ok(())
    }

    /// `GET beacon/pool/payload_attestations?slot`
    pub async fn get_beacon_pool_payload_attestations<E: EthSpec>(
        &self,
        slot: Option<Slot>,
    ) -> Result<BeaconResponse<Vec<PayloadAttestation<E>>>, Error> {
        let mut path = self.eth_path(V1)?;

        path.path_segments_mut()
            .map_err(|()| Error::InvalidUrl(self.server.clone()))?
            .push("beacon")
            .push("pool")
            .push("payload_attestations");

        if let Some(slot) = slot {
            path.query_pairs_mut()
                .append_pair("slot", &slot.to_string());
        }

        self.get(path).await.map(BeaconResponse::ForkVersioned)
    }

    /// `GET beacon/pool/payload_attestations?slot` (SSZ)
    pub async fn get_beacon_pool_payload_attestations_ssz(
        &self,
        slot: Option<Slot>,
    ) -> Result<Option<Vec<u8>>, Error> {
        let mut path = self.eth_path(V1)?;

        path.path_segments_mut()
            .map_err(|()| Error::InvalidUrl(self.server.clone()))?
            .push("beacon")
            .push("pool")
            .push("payload_attestations");

        if let Some(slot) = slot {
            path.query_pairs_mut()
                .append_pair("slot", &slot.to_string());
        }

        self.get_bytes_opt_accept_header(path, Accept::Ssz, self.timeouts.default)
            .await
    }

    /// `POST beacon/pool/bls_to_execution_changes`
    pub async fn post_beacon_pool_bls_to_execution_changes(
        &self,
        address_changes: &[SignedBlsToExecutionChange],
    ) -> Result<(), Error> {
        let mut path = self.eth_path(V1)?;

        path.path_segments_mut()
            .map_err(|()| Error::InvalidUrl(self.server.clone()))?
            .push("beacon")
            .push("pool")
            .push("bls_to_execution_changes");

        self.post(path, &address_changes).await?;

        Ok(())
    }

    /// `GET beacon/proposer_preferences?slot,dependent_root`
    pub async fn get_beacon_proposer_preferences(
        &self,
        slot: Option<Slot>,
        dependent_root: Option<Hash256>,
    ) -> Result<BeaconResponse<Vec<SignedProposerPreferencesGloas>>, Error> {
        let mut path = self.eth_path(V1)?;

        path.path_segments_mut()
            .map_err(|()| Error::InvalidUrl(self.server.clone()))?
            .push("beacon")
            .push("proposer_preferences");

        if let Some(slot) = slot {
            path.query_pairs_mut()
                .append_pair("slot", &slot.to_string());
        }

        if let Some(root) = dependent_root {
            path.query_pairs_mut()
                .append_pair("dependent_root", &format!("{:?}", root));
        }

        self.get(path).await.map(BeaconResponse::ForkVersioned)
    }

    /// `GET beacon/proposer_preferences?slot,dependent_root` (SSZ)
    pub async fn get_beacon_proposer_preferences_ssz(
        &self,
        slot: Option<Slot>,
        dependent_root: Option<Hash256>,
    ) -> Result<Option<Vec<u8>>, Error> {
        let mut path = self.eth_path(V1)?;

        path.path_segments_mut()
            .map_err(|()| Error::InvalidUrl(self.server.clone()))?
            .push("beacon")
            .push("proposer_preferences");

        if let Some(slot) = slot {
            path.query_pairs_mut()
                .append_pair("slot", &slot.to_string());
        }

        if let Some(root) = dependent_root {
            path.query_pairs_mut()
                .append_pair("dependent_root", &format!("{:?}", root));
        }

        self.get_bytes_opt_accept_header(path, Accept::Ssz, self.timeouts.default)
            .await
    }

    /// `POST validator/proposer_preferences`
    pub async fn post_validator_proposer_preferences(
        &self,
        signed_preferences: &[SignedProposerPreferencesGloas],
        fork_name: ForkName,
    ) -> Result<(), Error> {
        let mut path = self.eth_path(V1)?;

        path.path_segments_mut()
            .map_err(|()| Error::InvalidUrl(self.server.clone()))?
            .push("validator")
            .push("proposer_preferences");

        self.post_generic_with_consensus_version(path, &signed_preferences, None, fork_name)
            .await?;

        Ok(())
    }

    /// `POST validator/proposer_preferences` (SSZ)
    pub async fn post_validator_proposer_preferences_ssz(
        &self,
        signed_preferences: &Vec<SignedProposerPreferencesGloas>,
        fork_name: ForkName,
    ) -> Result<(), Error> {
        let mut path = self.eth_path(V1)?;

        path.path_segments_mut()
            .map_err(|()| Error::InvalidUrl(self.server.clone()))?
            .push("validator")
            .push("proposer_preferences");

        let ssz_body = signed_preferences.as_ssz_bytes();

        self.post_generic_with_consensus_version_and_ssz_body(path, ssz_body, None, fork_name)
            .await?;

        Ok(())
    }

    /// `POST beacon/rewards/sync_committee`
    pub async fn post_validator_proposer_preferences_pq(
        &self,
        preferences: &Vec<SignedProposerPreferencesPq>,
    ) -> Result<(), Error> {
        let mut path = self.eth_path(V1)?;
        path.path_segments_mut()
            .map_err(|()| Error::InvalidUrl(self.server.clone()))?
            .push("validator")
            .push("proposer_preferences");
        self.post_generic_with_consensus_version_and_ssz_body(
            path,
            preferences.as_ssz_bytes(),
            None,
            ForkName::Pq,
        )
        .await?;
        Ok(())
    }

    /// `POST beacon/rewards/sync_committee`
    pub async fn post_beacon_rewards_sync_committee(
        &self,
        block_id: BlockId,
        validators: &[ValidatorId],
    ) -> Result<ExecutionOptimisticFinalizedResponse<Vec<SyncCommitteeReward>>, Error> {
        let mut path = self.eth_path(V1)?;

        path.path_segments_mut()
            .map_err(|()| Error::InvalidUrl(self.server.clone()))?
            .push("beacon")
            .push("rewards")
            .push("sync_committee")
            .push(&block_id.to_string());

        self.post_with_response(path, &validators).await
    }

    /// `GET beacon/rewards/blocks`
    pub async fn get_beacon_rewards_blocks(
        &self,
        block_id: BlockId,
    ) -> Result<ExecutionOptimisticFinalizedResponse<StandardBlockReward>, Error> {
        let mut path = self.eth_path(V1)?;

        path.path_segments_mut()
            .map_err(|()| Error::InvalidUrl(self.server.clone()))?
            .push("beacon")
            .push("rewards")
            .push("blocks")
            .push(&block_id.to_string());

        self.get(path).await
    }

    /// `POST beacon/rewards/attestations`
    pub async fn post_beacon_rewards_attestations(
        &self,
        epoch: Epoch,
        validators: &[ValidatorId],
    ) -> Result<ExecutionOptimisticFinalizedResponse<StandardAttestationRewards>, Error> {
        let mut path = self.eth_path(V1)?;

        path.path_segments_mut()
            .map_err(|()| Error::InvalidUrl(self.server.clone()))?
            .push("beacon")
            .push("rewards")
            .push("attestations")
            .push(&epoch.to_string());

        self.post_with_response(path, &validators).await
    }

    // GET builder/states/{state_id}/expected_withdrawals
    pub async fn get_expected_withdrawals(
        &self,
        state_id: &StateId,
    ) -> Result<ExecutionOptimisticFinalizedResponse<Vec<Withdrawal>>, Error> {
        let mut path = self.eth_path(V1)?;

        path.path_segments_mut()
            .map_err(|()| Error::InvalidUrl(self.server.clone()))?
            .push("builder")
            .push("states")
            .push(&state_id.to_string())
            .push("expected_withdrawals");

        self.get(path).await
    }

    /// `POST validator/contribution_and_proofs`
    pub async fn post_validator_contribution_and_proofs<E: EthSpec>(
        &self,
        signed_contributions: &[SignedContributionAndProof<E>],
    ) -> Result<(), Error> {
        let mut path = self.eth_path(V1)?;

        path.path_segments_mut()
            .map_err(|()| Error::InvalidUrl(self.server.clone()))?
            .push("validator")
            .push("contribution_and_proofs");

        self.post_with_timeout(
            path,
            &signed_contributions,
            self.timeouts.sync_committee_contribution,
        )
        .await?;

        Ok(())
    }

    /// `POST validator/prepare_beacon_proposer`
    pub async fn post_validator_prepare_beacon_proposer(
        &self,
        preparation_data: &[ProposerPreparationData],
    ) -> Result<(), Error> {
        self.post_validator_prepare_beacon_proposer_with_measurement(preparation_data, None)
            .await
    }

    pub async fn post_validator_prepare_beacon_proposer_with_measurement(
        &self,
        preparation_data: &[ProposerPreparationData],
        measurement: Option<&str>,
    ) -> Result<(), Error> {
        let mut path = self.eth_path(V1)?;

        path.path_segments_mut()
            .map_err(|()| Error::InvalidUrl(self.server.clone()))?
            .push("validator")
            .push("prepare_beacon_proposer");

        self.post_with_measurement(path, &preparation_data, None, None, measurement)
            .await?;

        Ok(())
    }

    /// `POST validator/register_validator`
    pub async fn post_validator_register_validator(
        &self,
        registration_data: &[SignedValidatorRegistrationData],
    ) -> Result<(), Error> {
        let mut path = self.eth_path(V1)?;

        path.path_segments_mut()
            .map_err(|()| Error::InvalidUrl(self.server.clone()))?
            .push("validator")
            .push("register_validator");

        self.post(path, &registration_data).await?;

        Ok(())
    }

    /// `POST validator/builder_preferences`
    ///
    /// Ask the beacon node to submit builder preferences ahead of the bid request (beacon-APIs #630).
    /// The body is a flat list of entries, each naming its own `proposer_pubkey`, so one request may
    /// cover several proposers. `fork_name` is sent as the required `Eth-Consensus-Version` header.
    pub async fn post_validator_builder_preferences(
        &self,
        entries: &SubmittedBuilderPreferences,
        fork_name: ForkName,
    ) -> Result<(), Error> {
        let mut path = self.eth_path(V1)?;

        path.path_segments_mut()
            .map_err(|()| Error::InvalidUrl(self.server.clone()))?
            .push("validator")
            .push("builder_preferences");

        self.post_with_timeout_and_consensus_header(
            path,
            &entries,
            self.timeouts.default,
            fork_name,
        )
        .await?;

        Ok(())
    }

    /// `POST validator/builder_preferences` (SSZ)
    pub async fn post_validator_builder_preferences_ssz(
        &self,
        entries: &SubmittedBuilderPreferences,
        fork_name: ForkName,
    ) -> Result<(), Error> {
        let mut path = self.eth_path(V1)?;

        path.path_segments_mut()
            .map_err(|()| Error::InvalidUrl(self.server.clone()))?
            .push("validator")
            .push("builder_preferences");

        let ssz_body = entries.as_ssz_bytes();
        self.post_generic_with_consensus_version_and_ssz_body(path, ssz_body, None, fork_name)
            .await?;

        Ok(())
    }

    /// `GET config/fork_schedule`
    pub async fn get_config_fork_schedule(&self) -> Result<GenericResponse<Vec<Fork>>, Error> {
        let mut path = self.eth_path(V1)?;

        path.path_segments_mut()
            .map_err(|()| Error::InvalidUrl(self.server.clone()))?
            .push("config")
            .push("fork_schedule");

        self.get(path).await
    }

    /// `GET config/spec`
    pub async fn get_config_spec<T: Serialize + DeserializeOwned>(
        &self,
    ) -> Result<GenericResponse<T>, Error> {
        let mut path = self.eth_path(V1)?;

        path.path_segments_mut()
            .map_err(|()| Error::InvalidUrl(self.server.clone()))?
            .push("config")
            .push("spec");

        self.get(path).await
    }

    /// `GET config/deposit_contract`
    pub async fn get_config_deposit_contract(
        &self,
    ) -> Result<GenericResponse<DepositContractData>, Error> {
        let mut path = self.eth_path(V1)?;

        path.path_segments_mut()
            .map_err(|()| Error::InvalidUrl(self.server.clone()))?
            .push("config")
            .push("deposit_contract");

        self.get(path).await
    }

    /// `GET node/version`
    pub async fn get_node_version(&self) -> Result<GenericResponse<VersionData>, Error> {
        let mut path = self.eth_path(V1)?;

        path.path_segments_mut()
            .map_err(|()| Error::InvalidUrl(self.server.clone()))?
            .push("node")
            .push("version");

        self.get(path).await
    }

    /// `GET v2/node/version`
    pub async fn get_node_version_v2(&self) -> Result<GenericResponse<VersionDataV2>, Error> {
        let mut path = self.eth_path(V2)?;

        path.path_segments_mut()
            .map_err(|()| Error::InvalidUrl(self.server.clone()))?
            .push("node")
            .push("version");

        self.get(path).await
    }

    /// `GET node/identity`
    #[cfg(feature = "network")]
    pub async fn get_node_identity(&self) -> Result<GenericResponse<IdentityData>, Error> {
        let mut path = self.eth_path(V1)?;

        path.path_segments_mut()
            .map_err(|()| Error::InvalidUrl(self.server.clone()))?
            .push("node")
            .push("identity");

        self.get(path).await
    }

    /// `GET node/syncing`
    pub async fn get_node_syncing(&self) -> Result<GenericResponse<SyncingData>, Error> {
        let mut path = self.eth_path(V1)?;

        path.path_segments_mut()
            .map_err(|()| Error::InvalidUrl(self.server.clone()))?
            .push("node")
            .push("syncing");

        self.get(path).await
    }

    /// `GET node/health`
    pub async fn get_node_health(&self) -> Result<StatusCode, Error> {
        let mut path = self.eth_path(V1)?;

        path.path_segments_mut()
            .map_err(|()| Error::InvalidUrl(self.server.clone()))?
            .push("node")
            .push("health");

        let status = self
            .client
            .get(path)
            .timeout(self.timeouts.default)
            .send()
            .await?
            .status();
        if status == StatusCode::OK || status == StatusCode::PARTIAL_CONTENT {
            Ok(status)
        } else {
            Err(Error::StatusCode(status))
        }
    }

    /// `GET node/peers/{peer_id}`
    #[cfg(feature = "network")]
    pub async fn get_node_peers_by_id(
        &self,
        peer_id: PeerId,
    ) -> Result<GenericResponse<PeerData>, Error> {
        let mut path = self.eth_path(V1)?;

        path.path_segments_mut()
            .map_err(|()| Error::InvalidUrl(self.server.clone()))?
            .push("node")
            .push("peers")
            .push(&peer_id.to_string());

        self.get(path).await
    }

    /// `GET node/peers`
    pub async fn get_node_peers(
        &self,
        states: Option<&[PeerState]>,
        directions: Option<&[PeerDirection]>,
    ) -> Result<PeersData, Error> {
        let mut path = self.eth_path(V1)?;

        path.path_segments_mut()
            .map_err(|()| Error::InvalidUrl(self.server.clone()))?
            .push("node")
            .push("peers");

        if let Some(states) = states {
            let state_string = states
                .iter()
                .map(|i| i.to_string())
                .collect::<Vec<_>>()
                .join(",");
            path.query_pairs_mut().append_pair("state", &state_string);
        }

        if let Some(directions) = directions {
            let dir_string = directions
                .iter()
                .map(|i| i.to_string())
                .collect::<Vec<_>>()
                .join(",");
            path.query_pairs_mut().append_pair("direction", &dir_string);
        }

        self.get(path).await
    }

    /// `GET node/peer_count`
    pub async fn get_node_peer_count(&self) -> Result<GenericResponse<PeerCount>, Error> {
        let mut path = self.eth_path(V1)?;

        path.path_segments_mut()
            .map_err(|()| Error::InvalidUrl(self.server.clone()))?
            .push("node")
            .push("peer_count");

        self.get(path).await
    }

    /// URL path for `v2/debug/beacon/states/{state_id}`.
    pub fn get_debug_beacon_states_path(&self, state_id: StateId) -> Result<Url, Error> {
        let mut path = self.eth_path(V2)?;

        path.path_segments_mut()
            .map_err(|()| Error::InvalidUrl(self.server.clone()))?
            .push("debug")
            .push("beacon")
            .push("states")
            .push(&state_id.to_string());
        Ok(path)
    }

    /// `GET v2/debug/beacon/states/{state_id}`
    pub async fn get_debug_beacon_states<E: EthSpec>(
        &self,
        state_id: StateId,
    ) -> Result<Option<ExecutionOptimisticFinalizedBeaconResponse<BeaconState<E>>>, Error> {
        let path = self.get_debug_beacon_states_path(state_id)?;
        self.get_opt(path)
            .await
            .map(|opt| opt.map(BeaconResponse::ForkVersioned))
    }

    /// `GET debug/beacon/states/{state_id}`
    /// `-H "accept: application/octet-stream"`
    pub async fn get_debug_beacon_states_ssz<E: EthSpec>(
        &self,
        state_id: StateId,
        spec: &ChainSpec,
    ) -> Result<Option<BeaconState<E>>, Error> {
        let path = self.get_debug_beacon_states_path(state_id)?;

        self.get_bytes_opt_accept_header(path, Accept::Ssz, self.timeouts.get_debug_beacon_states)
            .await?
            .map(|bytes| BeaconState::from_ssz_bytes(&bytes, spec).map_err(Error::InvalidSsz))
            .transpose()
    }

    /// `GET v2/debug/beacon/heads`
    pub async fn get_debug_beacon_heads(
        &self,
    ) -> Result<GenericResponse<Vec<ChainHeadData>>, Error> {
        let mut path = self.eth_path(V2)?;

        path.path_segments_mut()
            .map_err(|()| Error::InvalidUrl(self.server.clone()))?
            .push("debug")
            .push("beacon")
            .push("heads");

        self.get(path).await
    }

    /// `GET v1/debug/beacon/heads` (LEGACY)
    pub async fn get_debug_beacon_heads_v1(
        &self,
    ) -> Result<GenericResponse<Vec<ChainHeadData>>, Error> {
        let mut path = self.eth_path(V1)?;

        path.path_segments_mut()
            .map_err(|()| Error::InvalidUrl(self.server.clone()))?
            .push("debug")
            .push("beacon")
            .push("heads");

        self.get(path).await
    }

    /// `GET v1/debug/fork_choice`
    pub async fn get_debug_fork_choice(&self) -> Result<ForkChoice, Error> {
        let mut path = self.eth_path(V1)?;

        path.path_segments_mut()
            .map_err(|()| Error::InvalidUrl(self.server.clone()))?
            .push("debug")
            .push("fork_choice");

        self.get(path).await
    }

    /// `GET validator/duties/proposer/{epoch}`
    pub async fn get_validator_duties_proposer(
        &self,
        epoch: Epoch,
    ) -> Result<DutiesResponse<Vec<ProposerData>>, Error> {
        let mut path = self.eth_path(V1)?;

        path.path_segments_mut()
            .map_err(|()| Error::InvalidUrl(self.server.clone()))?
            .push("validator")
            .push("duties")
            .push("proposer")
            .push(&epoch.to_string());

        self.get_with_timeout(path, self.timeouts.proposer_duties)
            .await
    }

    /// `GET v2/validator/duties/proposer/{epoch}`
    pub async fn get_validator_duties_proposer_v2(
        &self,
        epoch: Epoch,
    ) -> Result<DutiesResponse<Vec<ProposerData>>, Error> {
        let mut path = self.eth_path(V2)?;

        path.path_segments_mut()
            .map_err(|()| Error::InvalidUrl(self.server.clone()))?
            .push("validator")
            .push("duties")
            .push("proposer")
            .push(&epoch.to_string());

        self.get_with_timeout(path, self.timeouts.proposer_duties)
            .await
    }

    /// `GET v2/validator/blocks/{slot}`
    pub async fn get_validator_blocks<E: EthSpec>(
        &self,
        slot: Slot,
        randao_reveal: &SignatureBytes,
        graffiti: Option<&Graffiti>,
    ) -> Result<BeaconResponse<FullBlockContents<E>>, Error> {
        self.get_validator_blocks_modular(slot, randao_reveal, graffiti, SkipRandaoVerification::No)
            .await
    }

    /// `GET v2/validator/blocks/{slot}`
    pub async fn get_validator_blocks_modular<E: EthSpec>(
        &self,
        slot: Slot,
        randao_reveal: &SignatureBytes,
        graffiti: Option<&Graffiti>,
        skip_randao_verification: SkipRandaoVerification,
    ) -> Result<BeaconResponse<FullBlockContents<E>>, Error> {
        let path = self
            .get_validator_blocks_path::<E>(slot, randao_reveal, graffiti, skip_randao_verification)
            .await?;

        self.get(path).await.map(BeaconResponse::ForkVersioned)
    }

    /// returns `GET v2/validator/blocks/{slot}` URL path
    pub async fn get_validator_blocks_path<E: EthSpec>(
        &self,
        slot: Slot,
        randao_reveal: &SignatureBytes,
        graffiti: Option<&Graffiti>,
        skip_randao_verification: SkipRandaoVerification,
    ) -> Result<Url, Error> {
        let mut path = self.eth_path(V2)?;

        path.path_segments_mut()
            .map_err(|()| Error::InvalidUrl(self.server.clone()))?
            .push("validator")
            .push("blocks")
            .push(&slot.to_string());

        path.query_pairs_mut()
            .append_pair("randao_reveal", &randao_reveal.to_string());

        if let Some(graffiti) = graffiti {
            path.query_pairs_mut()
                .append_pair("graffiti", &graffiti.to_string());
        }

        if skip_randao_verification == SkipRandaoVerification::Yes {
            path.query_pairs_mut()
                .append_pair("skip_randao_verification", "");
        }

        Ok(path)
    }

    /// returns `GET v3/validator/blocks/{slot}` URL path
    pub async fn get_validator_blocks_v3_path(
        &self,
        slot: Slot,
        randao_reveal: &SignatureBytes,
        graffiti: Option<&Graffiti>,
        skip_randao_verification: SkipRandaoVerification,
        builder_booster_factor: Option<u64>,
        graffiti_policy: Option<GraffitiPolicy>,
    ) -> Result<Url, Error> {
        let mut path = self.eth_path(V3)?;

        path.path_segments_mut()
            .map_err(|()| Error::InvalidUrl(self.server.clone()))?
            .push("validator")
            .push("blocks")
            .push(&slot.to_string());

        path.query_pairs_mut()
            .append_pair("randao_reveal", &randao_reveal.to_string());

        if let Some(graffiti) = graffiti {
            path.query_pairs_mut()
                .append_pair("graffiti", &graffiti.to_string());
        }

        if skip_randao_verification == SkipRandaoVerification::Yes {
            path.query_pairs_mut()
                .append_pair("skip_randao_verification", "");
        }

        if let Some(builder_booster_factor) = builder_booster_factor {
            path.query_pairs_mut()
                .append_pair("builder_boost_factor", &builder_booster_factor.to_string());
        }

        // Only append the HTTP URL request if the graffiti_policy is PreserveUserGraffiti
        // If AppendClientVersions (default), then we do not modify the HTTP URL request
        // so that the default case is compliant to the spec
        if let Some(GraffitiPolicy::PreserveUserGraffiti) = graffiti_policy {
            path.query_pairs_mut()
                .append_pair("graffiti_policy", "PreserveUserGraffiti");
        }

        Ok(path)
    }

    /// `GET v3/validator/blocks/{slot}`
    pub async fn get_validator_blocks_v3<E: EthSpec>(
        &self,
        slot: Slot,
        randao_reveal: &SignatureBytes,
        graffiti: Option<&Graffiti>,
        builder_booster_factor: Option<u64>,
        graffiti_policy: Option<GraffitiPolicy>,
    ) -> Result<(JsonProduceBlockV3Response<E>, ProduceBlockV3Metadata), Error> {
        self.get_validator_blocks_v3_modular(
            slot,
            randao_reveal,
            graffiti,
            SkipRandaoVerification::No,
            builder_booster_factor,
            graffiti_policy,
        )
        .await
    }

    /// `GET v3/validator/blocks/{slot}`
    pub async fn get_validator_blocks_v3_modular<E: EthSpec>(
        &self,
        slot: Slot,
        randao_reveal: &SignatureBytes,
        graffiti: Option<&Graffiti>,
        skip_randao_verification: SkipRandaoVerification,
        builder_booster_factor: Option<u64>,
        graffiti_policy: Option<GraffitiPolicy>,
    ) -> Result<(JsonProduceBlockV3Response<E>, ProduceBlockV3Metadata), Error> {
        let path = self
            .get_validator_blocks_v3_path(
                slot,
                randao_reveal,
                graffiti,
                skip_randao_verification,
                builder_booster_factor,
                graffiti_policy,
            )
            .await?;

        let opt_result = self
            .get_response_with_response_headers(
                path,
                Accept::Json,
                self.timeouts.get_validator_block,
                |response, headers| async move {
                    let header_metadata = ProduceBlockV3Metadata::try_from(&headers)
                        .map_err(Error::InvalidHeaders)?;
                    if header_metadata.execution_payload_blinded {
                        let blinded_response = response
                            .json::<ForkVersionedResponse<BlindedBeaconBlock<E>,
                                ProduceBlockV3Metadata>>()
                            .await?
                            .map_data(ProduceBlockV3Response::Blinded);
                        Ok((blinded_response, header_metadata))
                    } else {
                        let full_block_response= response
                            .json::<ForkVersionedResponse<FullBlockContents<E>,
                            ProduceBlockV3Metadata>>()
                            .await?
                            .map_data(ProduceBlockV3Response::Full);
                        Ok((full_block_response, header_metadata))
                    }
                },
            )
            .await?;

        // Generic handler is optional but this route should never 404 unless unimplemented, so
        // treat that as an error.
        opt_result.ok_or(Error::StatusCode(StatusCode::NOT_FOUND))
    }

    /// `GET v3/validator/blocks/{slot}` in ssz format
    pub async fn get_validator_blocks_v3_ssz<E: EthSpec>(
        &self,
        slot: Slot,
        randao_reveal: &SignatureBytes,
        graffiti: Option<&Graffiti>,
        builder_booster_factor: Option<u64>,
        graffiti_policy: Option<GraffitiPolicy>,
    ) -> Result<(ProduceBlockV3Response<E>, ProduceBlockV3Metadata), Error> {
        self.get_validator_blocks_v3_modular_ssz::<E>(
            slot,
            randao_reveal,
            graffiti,
            SkipRandaoVerification::No,
            builder_booster_factor,
            graffiti_policy,
        )
        .await
    }

    /// `GET v3/validator/blocks/{slot}` in ssz format
    pub async fn get_validator_blocks_v3_modular_ssz<E: EthSpec>(
        &self,
        slot: Slot,
        randao_reveal: &SignatureBytes,
        graffiti: Option<&Graffiti>,
        skip_randao_verification: SkipRandaoVerification,
        builder_booster_factor: Option<u64>,
        graffiti_policy: Option<GraffitiPolicy>,
    ) -> Result<(ProduceBlockV3Response<E>, ProduceBlockV3Metadata), Error> {
        let path = self
            .get_validator_blocks_v3_path(
                slot,
                randao_reveal,
                graffiti,
                skip_randao_verification,
                builder_booster_factor,
                graffiti_policy,
            )
            .await?;

        let opt_response = self
            .get_response_with_response_headers(
                path,
                Accept::Ssz,
                self.timeouts.get_validator_block,
                |response, headers| async move {
                    let metadata = ProduceBlockV3Metadata::try_from(&headers)
                        .map_err(Error::InvalidHeaders)?;
                    let response_bytes = response.bytes().await?;

                    // Parse bytes based on metadata.
                    let response = if metadata.execution_payload_blinded {
                        ProduceBlockV3Response::Blinded(
                            BlindedBeaconBlock::from_ssz_bytes_for_fork(
                                &response_bytes,
                                metadata.consensus_version,
                            )
                            .map_err(Error::InvalidSsz)?,
                        )
                    } else {
                        ProduceBlockV3Response::Full(
                            FullBlockContents::from_ssz_bytes_for_fork(
                                &response_bytes,
                                metadata.consensus_version,
                            )
                            .map_err(Error::InvalidSsz)?,
                        )
                    };

                    Ok((response, metadata))
                },
            )
            .await?;

        // Generic handler is optional but this route should never 404 unless unimplemented, so
        // treat that as an error.
        opt_response.ok_or(Error::StatusCode(StatusCode::NOT_FOUND))
    }

    /// returns the `POST v4/validator/blocks/{slot}` URL path
    #[allow(clippy::too_many_arguments)]
    pub async fn post_validator_blocks_v4_path(
        &self,
        slot: Slot,
        randao_reveal: &SignatureBytes,
        graffiti: Option<&Graffiti>,
        skip_randao_verification: SkipRandaoVerification,
        include_payload: bool,
        graffiti_policy: Option<GraffitiPolicy>,
    ) -> Result<Url, Error> {
        let mut path = self.eth_path(V4)?;

        path.path_segments_mut()
            .map_err(|()| Error::InvalidUrl(self.server.clone()))?
            .push("validator")
            .push("blocks")
            .push(&slot.to_string());

        path.query_pairs_mut()
            .append_pair("randao_reveal", &randao_reveal.to_string());

        if let Some(graffiti) = graffiti {
            path.query_pairs_mut()
                .append_pair("graffiti", &graffiti.to_string());
        }

        if skip_randao_verification == SkipRandaoVerification::Yes {
            path.query_pairs_mut()
                .append_pair("skip_randao_verification", "");
        }

        path.query_pairs_mut()
            .append_pair("include_payload", &include_payload.to_string());

        // Only append the HTTP URL request if the graffiti_policy is PreserveUserGraffiti
        // If AppendClientVersions (default), then we do not modify the HTTP URL request
        // so that the default case is compliant to the spec
        if let Some(GraffitiPolicy::PreserveUserGraffiti) = graffiti_policy {
            path.query_pairs_mut()
                .append_pair("graffiti_policy", "PreserveUserGraffiti");
        }

        Ok(path)
    }

    /// `POST v4/validator/blocks/{slot}`
    #[allow(clippy::too_many_arguments)]
    pub async fn post_validator_blocks_v4<E: EthSpec>(
        &self,
        slot: Slot,
        randao_reveal: &SignatureBytes,
        graffiti: Option<&Graffiti>,
        include_payload: bool,
        builder_config: &BuilderConfig,
        graffiti_policy: Option<GraffitiPolicy>,
        fork_name: ForkName,
    ) -> Result<(ProduceBlockV4Response<E>, ProduceBlockV4Metadata), Error> {
        self.post_validator_blocks_v4_modular(
            slot,
            randao_reveal,
            graffiti,
            SkipRandaoVerification::No,
            include_payload,
            builder_config,
            graffiti_policy,
            fork_name,
        )
        .await
    }

    pub async fn post_validator_blocks_pq<E: EthSpec>(
        &self,
        slot: Slot,
        randao_reveal: &VrfProof,
        graffiti: Option<&Graffiti>,
    ) -> Result<PqBlockAndEnvelope<E>, Error> {
        let mut path = self.eth_path(V4)?;
        path.path_segments_mut()
            .map_err(|()| Error::InvalidUrl(self.server.clone()))?
            .push("validator")
            .push("blocks")
            .push(&slot.to_string());
        path.query_pairs_mut()
            .append_pair(
                "randao_reveal",
                &serde_utils::hex::encode(randao_reveal.as_ssz_bytes()),
            )
            .append_pair("include_payload", "true");
        if let Some(graffiti) = graffiti {
            path.query_pairs_mut()
                .append_pair("graffiti", &graffiti.to_string());
        }
        let result = self
            .post_response_with_response_headers(
                path,
                Accept::Json,
                ForkName::Pq,
                self.timeouts.get_validator_block,
                |request| request.json(&BuilderConfig::empty()),
                |response, _| async move {
                    let response: ForkVersionedResponse<
                        PqBlockAndEnvelope<E>,
                        ProduceBlockV4Metadata,
                    > = response.json().await?;
                    Ok(response.data)
                },
            )
            .await?;
        result.ok_or(Error::StatusCode(StatusCode::NOT_FOUND))
    }

    /// `POST v4/validator/blocks/{slot}`
    ///
    /// `fork_name` is sent as the required `Eth-Consensus-Version` request header (beacon-APIs
    /// #630): the active consensus version the request belongs to.
    ///
    /// Returns either a bare block or the full [`BlockAndEnvelope`] (block + execution payload
    /// envelope + blobs + KZG proofs) depending on the `Eth-Execution-Payload-Included` response
    /// header. Note that a builder bid yields a bare block even when `include_payload=true`.
    #[allow(clippy::too_many_arguments)]
    pub async fn post_validator_blocks_v4_modular<E: EthSpec>(
        &self,
        slot: Slot,
        randao_reveal: &SignatureBytes,
        graffiti: Option<&Graffiti>,
        skip_randao_verification: SkipRandaoVerification,
        include_payload: bool,
        builder_config: &BuilderConfig,
        graffiti_policy: Option<GraffitiPolicy>,
        fork_name: ForkName,
    ) -> Result<(ProduceBlockV4Response<E>, ProduceBlockV4Metadata), Error> {
        let path = self
            .post_validator_blocks_v4_path(
                slot,
                randao_reveal,
                graffiti,
                skip_randao_verification,
                include_payload,
                graffiti_policy,
            )
            .await?;

        let opt_result = self
            .post_response_with_response_headers(
                path,
                Accept::Json,
                fork_name,
                self.timeouts.get_validator_block,
                |request| request.json(builder_config),
                |response, headers| async move {
                    let metadata = ProduceBlockV4Metadata::try_from(&headers)
                        .map_err(Error::InvalidHeaders)?;
                    let block_response = if metadata.execution_payload_included {
                        ProduceBlockV4Response::BlockAndEnvelope(
                            response
                                .json::<ForkVersionedResponse<
                                    BlockAndEnvelope<E>,
                                    ProduceBlockV4Metadata,
                                >>()
                                .await?
                                .data,
                        )
                    } else {
                        ProduceBlockV4Response::BlockOnly(
                            response
                                .json::<ForkVersionedResponse<
                                    BeaconBlock<E>,
                                    ProduceBlockV4Metadata,
                                >>()
                                .await?
                                .data,
                        )
                    };
                    Ok((block_response, metadata))
                },
            )
            .await?;

        opt_result.ok_or(Error::StatusCode(StatusCode::NOT_FOUND))
    }

    /// `POST v4/validator/blocks/{slot}` in ssz format
    #[allow(clippy::too_many_arguments)]
    pub async fn post_validator_blocks_v4_ssz<E: EthSpec>(
        &self,
        slot: Slot,
        randao_reveal: &SignatureBytes,
        graffiti: Option<&Graffiti>,
        include_payload: bool,
        builder_config: &BuilderConfig,
        graffiti_policy: Option<GraffitiPolicy>,
        fork_name: ForkName,
    ) -> Result<(ProduceBlockV4Response<E>, ProduceBlockV4Metadata), Error> {
        self.post_validator_blocks_v4_modular_ssz::<E>(
            slot,
            randao_reveal,
            graffiti,
            SkipRandaoVerification::No,
            include_payload,
            builder_config,
            graffiti_policy,
            fork_name,
        )
        .await
    }

    /// `POST v4/validator/blocks/{slot}` in ssz format
    ///
    /// See [`Self::post_validator_blocks_v4_modular`] for the response semantics.
    #[allow(clippy::too_many_arguments)]
    pub async fn post_validator_blocks_v4_modular_ssz<E: EthSpec>(
        &self,
        slot: Slot,
        randao_reveal: &SignatureBytes,
        graffiti: Option<&Graffiti>,
        skip_randao_verification: SkipRandaoVerification,
        include_payload: bool,
        builder_config: &BuilderConfig,
        graffiti_policy: Option<GraffitiPolicy>,
        fork_name: ForkName,
    ) -> Result<(ProduceBlockV4Response<E>, ProduceBlockV4Metadata), Error> {
        let path = self
            .post_validator_blocks_v4_path(
                slot,
                randao_reveal,
                graffiti,
                skip_randao_verification,
                include_payload,
                graffiti_policy,
            )
            .await?;

        let opt_response = self
            .post_response_with_response_headers(
                path,
                Accept::Ssz,
                fork_name,
                self.timeouts.get_validator_block,
                |request| {
                    request
                        .header("Content-Type", "application/octet-stream")
                        .body(builder_config.as_ssz_bytes())
                },
                |response, headers| async move {
                    let metadata = ProduceBlockV4Metadata::try_from(&headers)
                        .map_err(Error::InvalidHeaders)?;
                    let response_bytes = response.bytes().await?;
                    let block_response = if metadata.execution_payload_included {
                        ProduceBlockV4Response::BlockAndEnvelope(
                            BlockAndEnvelope::from_ssz_bytes_for_fork(
                                &response_bytes,
                                metadata.consensus_version,
                            )
                            .map_err(Error::InvalidSsz)?,
                        )
                    } else {
                        ProduceBlockV4Response::BlockOnly(
                            BeaconBlock::from_ssz_bytes_for_fork(
                                &response_bytes,
                                metadata.consensus_version,
                            )
                            .map_err(Error::InvalidSsz)?,
                        )
                    };

                    Ok((block_response, metadata))
                },
            )
            .await?;

        opt_response.ok_or(Error::StatusCode(StatusCode::NOT_FOUND))
    }

    /// `GET v1/validator/execution_payload_envelopes/{slot}/{beacon_block_root}`
    pub async fn get_validator_execution_payload_envelopes<E: EthSpec>(
        &self,
        slot: Slot,
        beacon_block_root: Hash256,
    ) -> Result<ForkVersionedResponse<ExecutionPayloadEnvelopeGloas<E>>, Error> {
        let mut path = self.eth_path(V1)?;

        path.path_segments_mut()
            .map_err(|()| Error::InvalidUrl(self.server.clone()))?
            .push("validator")
            .push("execution_payload_envelopes")
            .push(&slot.to_string())
            .push(&beacon_block_root.to_string());

        self.get(path).await
    }

    /// `GET v1/validator/execution_payload_envelopes/{slot}/{beacon_block_root}` in SSZ format
    pub async fn get_validator_execution_payload_envelopes_ssz<E: EthSpec>(
        &self,
        slot: Slot,
        beacon_block_root: Hash256,
    ) -> Result<ExecutionPayloadEnvelopeGloas<E>, Error> {
        let mut path = self.eth_path(V1)?;

        path.path_segments_mut()
            .map_err(|()| Error::InvalidUrl(self.server.clone()))?
            .push("validator")
            .push("execution_payload_envelopes")
            .push(&slot.to_string())
            .push(&beacon_block_root.to_string());

        let opt_response = self
            .get_bytes_opt_accept_header(path, Accept::Ssz, self.timeouts.get_validator_block)
            .await?;

        let response_bytes = opt_response.ok_or(Error::StatusCode(StatusCode::NOT_FOUND))?;

        ExecutionPayloadEnvelopeGloas::from_ssz_bytes(&response_bytes).map_err(Error::InvalidSsz)
    }

    /// Path for `v1/beacon/execution_payload_envelopes`
    pub fn post_beacon_execution_payload_envelopes_path(
        &self,
        validation_level: Option<BroadcastValidation>,
    ) -> Result<Url, Error> {
        let mut path = self.eth_path(V1)?;

        path.path_segments_mut()
            .map_err(|()| Error::InvalidUrl(self.server.clone()))?
            .push("beacon")
            .push("execution_payload_envelopes");

        if let Some(validation_level) = validation_level {
            path.query_pairs_mut()
                .append_pair("broadcast_validation", &validation_level.to_string());
        }

        Ok(path)
    }

    /// `POST v1/beacon/execution_payload_envelopes`
    ///
    /// Submits the envelope alone (stateful flow); the beacon node attaches blobs and KZG
    /// proofs from its cache, so this must be sent to the beacon node that built the
    /// payload.
    pub async fn post_beacon_execution_payload_envelopes<E: EthSpec>(
        &self,
        envelope: &SignedExecutionPayloadEnvelopeGloas<E>,
        fork_name: ForkName,
        validation_level: Option<BroadcastValidation>,
    ) -> Result<(), Error> {
        let path = self.post_beacon_execution_payload_envelopes_path(validation_level)?;

        self.post_generic_with_envelope_headers(
            path,
            envelope,
            Some(self.timeouts.proposal),
            fork_name,
            Some(false),
        )
        .await?;

        Ok(())
    }

    /// `POST v1/beacon/execution_payload_envelopes` in SSZ format
    ///
    /// See [`Self::post_beacon_execution_payload_envelopes`] for the request semantics.
    pub async fn post_beacon_execution_payload_envelopes_ssz<E: EthSpec>(
        &self,
        envelope: &SignedExecutionPayloadEnvelopeGloas<E>,
        fork_name: ForkName,
        validation_level: Option<BroadcastValidation>,
    ) -> Result<(), Error> {
        let path = self.post_beacon_execution_payload_envelopes_path(validation_level)?;

        self.post_generic_with_envelope_headers_and_ssz_body(
            path,
            envelope.as_ssz_bytes(),
            Some(self.timeouts.proposal),
            fork_name,
            Some(false),
            None,
        )
        .await?;

        Ok(())
    }

    /// `POST v1/beacon/execution_payload_envelopes`
    ///
    /// Submits the full envelope bundled with blobs and KZG proofs (stateless flow), allowing
    /// publication via a beacon node that did not build the payload.
    pub async fn post_beacon_execution_payload_envelope_contents<E: EthSpec>(
        &self,
        contents: &SignedExecutionPayloadEnvelopeContents<E>,
        fork_name: ForkName,
        validation_level: Option<BroadcastValidation>,
    ) -> Result<(), Error> {
        let path = self.post_beacon_execution_payload_envelopes_path(validation_level)?;

        self.post_generic_with_envelope_headers(
            path,
            contents,
            Some(self.timeouts.proposal),
            fork_name,
            Some(true),
        )
        .await?;

        Ok(())
    }

    /// `POST v1/beacon/execution_payload_envelopes` in SSZ format
    ///
    /// See [`Self::post_beacon_execution_payload_envelope_contents`] for the request semantics.
    pub async fn post_beacon_execution_payload_envelope_contents_ssz<E: EthSpec>(
        &self,
        contents: &SignedExecutionPayloadEnvelopeContents<E>,
        fork_name: ForkName,
        validation_level: Option<BroadcastValidation>,
    ) -> Result<(), Error> {
        let path = self.post_beacon_execution_payload_envelopes_path(validation_level)?;

        self.post_generic_with_envelope_headers_and_ssz_body(
            path,
            contents.as_ssz_bytes(),
            Some(self.timeouts.proposal),
            fork_name,
            Some(true),
            None,
        )
        .await?;

        Ok(())
    }

    /// `POST v1/beacon/execution_payload_bids`
    pub async fn post_beacon_execution_payload_envelope_pq<E: EthSpec>(
        &self,
        contents: &PqSignedEnvelopeContents<E>,
    ) -> Result<(), Error> {
        let path = self
            .post_beacon_execution_payload_envelopes_path(Some(BroadcastValidation::Consensus))?;
        self.post_generic_with_envelope_headers_and_ssz_body(
            path,
            contents.as_ssz_bytes(),
            Some(self.timeouts.proposal),
            ForkName::Pq,
            Some(true),
            None,
        )
        .await?;
        Ok(())
    }

    /// `POST v1/beacon/execution_payload_bids`
    pub async fn post_beacon_execution_payload_bids<E: EthSpec>(
        &self,
        bid: &SignedExecutionPayloadBid<E>,
        fork_name: ForkName,
    ) -> Result<(), Error> {
        let mut path = self.eth_path(V1)?;

        path.path_segments_mut()
            .map_err(|()| Error::InvalidUrl(self.server.clone()))?
            .push("beacon")
            .push("execution_payload_bids");

        self.post_generic_with_consensus_version(
            path,
            bid,
            Some(self.timeouts.proposal),
            fork_name,
        )
        .await?;

        Ok(())
    }

    /// `POST v1/beacon/execution_payload_bids` in SSZ format
    pub async fn post_beacon_execution_payload_bids_ssz<E: EthSpec>(
        &self,
        bid: &SignedExecutionPayloadBid<E>,
        fork_name: ForkName,
    ) -> Result<(), Error> {
        let mut path = self.eth_path(V1)?;

        path.path_segments_mut()
            .map_err(|()| Error::InvalidUrl(self.server.clone()))?
            .push("beacon")
            .push("execution_payload_bids");

        self.post_generic_with_consensus_version_and_ssz_body(
            path,
            bid.as_ssz_bytes(),
            Some(self.timeouts.proposal),
            fork_name,
        )
        .await?;

        Ok(())
    }

    /// `POST beacon/execution_proofs` (SSZ)
    ///
    /// Takes the proofs by value because each can be megabytes.
    pub async fn post_beacon_execution_proofs(
        &self,
        proofs: Vec<SignedExecutionProofEnvelope>,
    ) -> Result<(), Error> {
        let mut path = self.eth_path(V1)?;

        path.path_segments_mut()
            .map_err(|()| Error::InvalidUrl(self.server.clone()))?
            .push("beacon")
            .push("execution_proofs");

        let response = self
            .client
            .post(path)
            .timeout(self.timeouts.default)
            .header("Content-Type", "application/octet-stream")
            .body(proofs.as_ssz_bytes())
            .send()
            .await?;
        success_or_error(response).await?;

        Ok(())
    }

    /// Path for `v1/beacon/execution_payload_envelopes/{block_id}`
    pub fn get_beacon_execution_payload_envelopes_path(
        &self,
        block_id: BlockId,
    ) -> Result<Url, Error> {
        let mut path = self.eth_path(V1)?;
        path.path_segments_mut()
            .map_err(|()| Error::InvalidUrl(self.server.clone()))?
            .push("beacon")
            .push("execution_payload_envelopes")
            .push(&block_id.to_string());
        Ok(path)
    }

    /// `GET v1/beacon/execution_payload_envelopes/{block_id}`
    ///
    /// Returns `Ok(None)` on a 404 error.
    pub async fn get_beacon_execution_payload_envelopes<E: EthSpec>(
        &self,
        block_id: BlockId,
    ) -> Result<
        Option<ExecutionOptimisticFinalizedBeaconResponse<SignedExecutionPayloadEnvelopeGloas<E>>>,
        Error,
    > {
        let path = self.get_beacon_execution_payload_envelopes_path(block_id)?;
        self.get_opt(path)
            .await
            .map(|opt| opt.map(BeaconResponse::ForkVersioned))
    }

    /// `GET v1/beacon/execution_payload_envelopes/{block_id}` in SSZ format
    ///
    /// Returns `Ok(None)` on a 404 error.
    pub async fn get_beacon_execution_payload_envelopes_ssz<E: EthSpec>(
        &self,
        block_id: BlockId,
    ) -> Result<Option<SignedExecutionPayloadEnvelopeGloas<E>>, Error> {
        let path = self.get_beacon_execution_payload_envelopes_path(block_id)?;
        let opt_response = self
            .get_bytes_opt_accept_header(path, Accept::Ssz, self.timeouts.get_beacon_blocks_ssz)
            .await?;
        match opt_response {
            Some(bytes) => SignedExecutionPayloadEnvelopeGloas::from_ssz_bytes(&bytes)
                .map(Some)
                .map_err(Error::InvalidSsz),
            None => Ok(None),
        }
    }

    /// `GET v2/validator/blocks/{slot}` in ssz format
    pub async fn get_validator_blocks_ssz<E: EthSpec>(
        &self,
        slot: Slot,
        randao_reveal: &SignatureBytes,
        graffiti: Option<&Graffiti>,
    ) -> Result<Option<Vec<u8>>, Error> {
        self.get_validator_blocks_modular_ssz::<E>(
            slot,
            randao_reveal,
            graffiti,
            SkipRandaoVerification::No,
        )
        .await
    }

    /// `GET v2/validator/blocks/{slot}` in ssz format
    pub async fn get_validator_blocks_modular_ssz<E: EthSpec>(
        &self,
        slot: Slot,
        randao_reveal: &SignatureBytes,
        graffiti: Option<&Graffiti>,
        skip_randao_verification: SkipRandaoVerification,
    ) -> Result<Option<Vec<u8>>, Error> {
        let path = self
            .get_validator_blocks_path::<E>(slot, randao_reveal, graffiti, skip_randao_verification)
            .await?;

        self.get_bytes_opt_accept_header(path, Accept::Ssz, self.timeouts.get_validator_block)
            .await
    }

    /// `GET v2/validator/blinded_blocks/{slot}`
    pub async fn get_validator_blinded_blocks<E: EthSpec>(
        &self,
        slot: Slot,
        randao_reveal: &SignatureBytes,
        graffiti: Option<&Graffiti>,
    ) -> Result<BeaconResponse<BlindedBeaconBlock<E>>, Error> {
        self.get_validator_blinded_blocks_modular(
            slot,
            randao_reveal,
            graffiti,
            SkipRandaoVerification::No,
        )
        .await
    }

    /// returns `GET v1/validator/blinded_blocks/{slot}` URL path
    pub async fn get_validator_blinded_blocks_path<E: EthSpec>(
        &self,
        slot: Slot,
        randao_reveal: &SignatureBytes,
        graffiti: Option<&Graffiti>,
        skip_randao_verification: SkipRandaoVerification,
    ) -> Result<Url, Error> {
        let mut path = self.eth_path(V1)?;

        path.path_segments_mut()
            .map_err(|()| Error::InvalidUrl(self.server.clone()))?
            .push("validator")
            .push("blinded_blocks")
            .push(&slot.to_string());

        path.query_pairs_mut()
            .append_pair("randao_reveal", &randao_reveal.to_string());

        if let Some(graffiti) = graffiti {
            path.query_pairs_mut()
                .append_pair("graffiti", &graffiti.to_string());
        }

        if skip_randao_verification == SkipRandaoVerification::Yes {
            path.query_pairs_mut()
                .append_key_only("skip_randao_verification");
        }

        Ok(path)
    }

    /// `GET v1/validator/blinded_blocks/{slot}`
    pub async fn get_validator_blinded_blocks_modular<E: EthSpec>(
        &self,
        slot: Slot,
        randao_reveal: &SignatureBytes,
        graffiti: Option<&Graffiti>,
        skip_randao_verification: SkipRandaoVerification,
    ) -> Result<BeaconResponse<BlindedBeaconBlock<E>>, Error> {
        let path = self
            .get_validator_blinded_blocks_path::<E>(
                slot,
                randao_reveal,
                graffiti,
                skip_randao_verification,
            )
            .await?;

        self.get(path).await.map(BeaconResponse::ForkVersioned)
    }

    /// `GET v2/validator/blinded_blocks/{slot}` in ssz format
    pub async fn get_validator_blinded_blocks_ssz<E: EthSpec>(
        &self,
        slot: Slot,
        randao_reveal: &SignatureBytes,
        graffiti: Option<&Graffiti>,
    ) -> Result<Option<Vec<u8>>, Error> {
        self.get_validator_blinded_blocks_modular_ssz::<E>(
            slot,
            randao_reveal,
            graffiti,
            SkipRandaoVerification::No,
        )
        .await
    }

    pub async fn get_validator_blinded_blocks_modular_ssz<E: EthSpec>(
        &self,
        slot: Slot,
        randao_reveal: &SignatureBytes,
        graffiti: Option<&Graffiti>,
        skip_randao_verification: SkipRandaoVerification,
    ) -> Result<Option<Vec<u8>>, Error> {
        let path = self
            .get_validator_blinded_blocks_path::<E>(
                slot,
                randao_reveal,
                graffiti,
                skip_randao_verification,
            )
            .await?;

        self.get_bytes_opt_accept_header(path, Accept::Ssz, self.timeouts.get_validator_block)
            .await
    }

    /// `GET validator/attestation_data?slot,committee_index`
    pub async fn get_validator_attestation_data(
        &self,
        slot: Slot,
        committee_index: CommitteeIndex,
    ) -> Result<GenericResponse<AttestationData>, Error> {
        let mut path = self.eth_path(V1)?;

        path.path_segments_mut()
            .map_err(|()| Error::InvalidUrl(self.server.clone()))?
            .push("validator")
            .push("attestation_data");

        path.query_pairs_mut()
            .append_pair("slot", &slot.to_string())
            .append_pair("committee_index", &committee_index.to_string());

        self.get_with_timeout(path, self.timeouts.attestation).await
    }

    /// `GET v1/validator/attestation_data?slot,committee_index` in SSZ format
    pub async fn get_validator_attestation_data_ssz(
        &self,
        slot: Slot,
        committee_index: CommitteeIndex,
    ) -> Result<AttestationData, Error> {
        let mut path = self.eth_path(V1)?;

        path.path_segments_mut()
            .map_err(|()| Error::InvalidUrl(self.server.clone()))?
            .push("validator")
            .push("attestation_data");

        path.query_pairs_mut()
            .append_pair("slot", &slot.to_string())
            .append_pair("committee_index", &committee_index.to_string());

        let opt_response = self
            .get_bytes_opt_accept_header(path, Accept::Ssz, self.timeouts.attestation)
            .await?;

        let response_bytes = opt_response.ok_or(Error::StatusCode(StatusCode::NOT_FOUND))?;

        AttestationData::from_ssz_bytes(&response_bytes).map_err(Error::InvalidSsz)
    }

    /// `POST validator/inclusion_list`
    pub async fn post_validator_inclusion_list(
        &self,
        signed_inclusion_list: &SignedInclusionList,
        fork_name: ForkName,
    ) -> Result<(), Error> {
        let mut path = self.eth_path(V1)?;

        path.path_segments_mut()
            .map_err(|()| Error::InvalidUrl(self.server.clone()))?
            .push("validator")
            .push("inclusion_list");

        // The request body is wrapped in a `data` object, per the beacon-APIs specs
        let body = serde_json::json!({ "data": signed_inclusion_list });
        self.post_generic_with_consensus_version(path, &body, None, fork_name)
            .await?;

        Ok(())
    }

    /// `POST validator/inclusion_list` (SSZ)
    pub async fn post_validator_inclusion_list_ssz(
        &self,
        signed_inclusion_list: &SignedInclusionList,
        fork_name: ForkName,
    ) -> Result<(), Error> {
        let mut path = self.eth_path(V1)?;

        path.path_segments_mut()
            .map_err(|()| Error::InvalidUrl(self.server.clone()))?
            .push("validator")
            .push("inclusion_list");

        let ssz_body = signed_inclusion_list.as_ssz_bytes();

        self.post_generic_with_consensus_version_and_ssz_body(path, ssz_body, None, fork_name)
            .await?;

        Ok(())
    }

    /// `GET validator/payload_attestation_data?slot`
    /// Returns `None` if no block has been received for the requested slot (204).
    pub async fn get_validator_payload_attestation_data(
        &self,
        slot: Slot,
    ) -> Result<Option<BeaconResponse<PayloadAttestationData>>, Error> {
        let mut path = self.eth_path(V1)?;

        path.path_segments_mut()
            .map_err(|()| Error::InvalidUrl(self.server.clone()))?
            .push("validator")
            .push("payload_attestation_data");

        path.query_pairs_mut()
            .append_pair("slot", &slot.to_string());

        let response = self
            .get_response(path, |b| b.timeout(self.timeouts.payload_attestation))
            .await?;

        if response.status() == StatusCode::NO_CONTENT {
            return Ok(None);
        }

        Ok(Some(BeaconResponse::ForkVersioned(response.json().await?)))
    }

    /// `GET validator/payload_attestation_data?slot` in SSZ format
    /// Returns `None` if no block has been received for the requested slot (204).
    pub async fn get_validator_payload_attestation_data_ssz(
        &self,
        slot: Slot,
    ) -> Result<Option<PayloadAttestationData>, Error> {
        let mut path = self.eth_path(V1)?;

        path.path_segments_mut()
            .map_err(|()| Error::InvalidUrl(self.server.clone()))?
            .push("validator")
            .push("payload_attestation_data");

        path.query_pairs_mut()
            .append_pair("slot", &slot.to_string());

        let response = self
            .get_response(path, |b| {
                b.accept(Accept::Ssz)
                    .timeout(self.timeouts.payload_attestation)
            })
            .await?;

        if response.status() == StatusCode::NO_CONTENT {
            return Ok(None);
        }

        let bytes = response.bytes().await?;

        PayloadAttestationData::from_ssz_bytes(&bytes)
            .map(Some)
            .map_err(Error::InvalidSsz)
    }

    /// `GET v1/validator/aggregate_attestation?slot,attestation_data_root`
    pub async fn get_validator_aggregate_attestation_v1<E: EthSpec>(
        &self,
        slot: Slot,
        attestation_data_root: Hash256,
    ) -> Result<Option<GenericResponse<Attestation<E>>>, Error> {
        let mut path = self.eth_path(V1)?;

        path.path_segments_mut()
            .map_err(|()| Error::InvalidUrl(self.server.clone()))?
            .push("validator")
            .push("aggregate_attestation");

        path.query_pairs_mut()
            .append_pair("slot", &slot.to_string())
            .append_pair(
                "attestation_data_root",
                &format!("{:?}", attestation_data_root),
            );

        self.get_opt_with_timeout(path, self.timeouts.attestation)
            .await
    }

    /// `GET v2/validator/aggregate_attestation?slot,attestation_data_root,committee_index`
    pub async fn get_validator_aggregate_attestation_v2<E: EthSpec>(
        &self,
        slot: Slot,
        attestation_data_root: Hash256,
        committee_index: CommitteeIndex,
    ) -> Result<Option<BeaconResponse<Attestation<E>>>, Error> {
        let mut path = self.eth_path(V2)?;

        path.path_segments_mut()
            .map_err(|()| Error::InvalidUrl(self.server.clone()))?
            .push("validator")
            .push("aggregate_attestation");

        path.query_pairs_mut()
            .append_pair("slot", &slot.to_string())
            .append_pair(
                "attestation_data_root",
                &format!("{:?}", attestation_data_root),
            )
            .append_pair("committee_index", &committee_index.to_string());

        self.get_opt_with_timeout(path, self.timeouts.attestation)
            .await
            .map(|opt| opt.map(BeaconResponse::ForkVersioned))
    }

    /// Fetch the PQ aggregate and its proof from the v2 endpoint.
    pub async fn get_validator_pq_aggregate<E: EthSpec>(
        &self,
        slot: Slot,
        attestation_data_root: Hash256,
        committee_index: CommitteeIndex,
    ) -> Result<Option<ForkVersionedResponse<types::PqAggregate<E>>>, Error> {
        self.get_validator_pq_aggregate_at(slot, attestation_data_root, committee_index, 0)
            .await
    }

    pub async fn get_validator_pq_aggregate_at<E: EthSpec>(
        &self,
        slot: Slot,
        attestation_data_root: Hash256,
        committee_index: CommitteeIndex,
        aggregator_position: u64,
    ) -> Result<Option<ForkVersionedResponse<types::PqAggregate<E>>>, Error> {
        self.get_validator_pq_aggregate_internal(
            slot,
            attestation_data_root,
            committee_index,
            aggregator_position,
            None,
        )
        .await
    }

    /// Wait for an already-running PQ committee proof at the beacon node.
    pub async fn wait_for_validator_pq_aggregate_at<E: EthSpec>(
        &self,
        slot: Slot,
        attestation_data_root: Hash256,
        committee_index: CommitteeIndex,
        aggregator_position: u64,
        validator_index: u64,
        timeout: Duration,
    ) -> Result<Option<ForkVersionedResponse<types::PqAggregate<E>>>, Error> {
        self.get_validator_pq_aggregate_internal(
            slot,
            attestation_data_root,
            committee_index,
            aggregator_position,
            Some((validator_index, timeout)),
        )
        .await
    }

    async fn get_validator_pq_aggregate_internal<E: EthSpec>(
        &self,
        slot: Slot,
        attestation_data_root: Hash256,
        committee_index: CommitteeIndex,
        aggregator_position: u64,
        wait: Option<(u64, Duration)>,
    ) -> Result<Option<ForkVersionedResponse<types::PqAggregate<E>>>, Error> {
        let mut path = self.eth_path(V2)?;
        path.path_segments_mut()
            .map_err(|()| Error::InvalidUrl(self.server.clone()))?
            .push("validator")
            .push("aggregate_attestation");
        path.query_pairs_mut()
            .append_pair("slot", &slot.to_string())
            .append_pair(
                "attestation_data_root",
                &format!("{attestation_data_root:?}"),
            )
            .append_pair("committee_index", &committee_index.to_string())
            .append_pair("aggregator_position", &aggregator_position.to_string());
        if let Some((validator_index, _)) = wait {
            path.query_pairs_mut()
                .append_pair("wait_for_pq", "true")
                .append_pair("validator_index", &validator_index.to_string());
        }
        self.get_opt_with_timeout(
            path,
            wait.map_or(self.timeouts.attestation, |(_, timeout)| timeout),
        )
        .await
    }

    /// `GET v2/validator/aggregate_attestation?slot,attestation_data_root,committee_index` in SSZ format
    ///
    /// Returns `Ok(None)` on a 404 error.
    pub async fn get_validator_aggregate_attestation_v2_ssz<E: EthSpec>(
        &self,
        slot: Slot,
        attestation_data_root: Hash256,
        committee_index: CommitteeIndex,
    ) -> Result<Option<Attestation<E>>, Error> {
        let mut path = self.eth_path(V2)?;

        path.path_segments_mut()
            .map_err(|()| Error::InvalidUrl(self.server.clone()))?
            .push("validator")
            .push("aggregate_attestation");

        path.query_pairs_mut()
            .append_pair("slot", &slot.to_string())
            .append_pair(
                "attestation_data_root",
                &format!("{:?}", attestation_data_root),
            )
            .append_pair("committee_index", &committee_index.to_string());

        self.get_response_with_response_headers(
            path,
            Accept::Ssz,
            self.timeouts.attestation,
            |response, headers| async move {
                let fork_name = headers
                    .get(CONSENSUS_VERSION_HEADER)
                    .and_then(|v| v.to_str().ok())
                    .and_then(|s| s.parse::<ForkName>().ok())
                    .ok_or_else(|| {
                        Error::InvalidHeaders(
                            "missing or invalid Eth-Consensus-Version header".into(),
                        )
                    })?;
                let bytes = response.bytes().await?.into_iter().collect::<Vec<_>>();
                let attestation = if fork_name.electra_enabled() {
                    AttestationElectra::<E>::from_ssz_bytes(&bytes)
                        .map(Attestation::Electra)
                        .map_err(Error::InvalidSsz)?
                } else {
                    AttestationBase::<E>::from_ssz_bytes(&bytes)
                        .map(Attestation::Base)
                        .map_err(Error::InvalidSsz)?
                };
                Ok(attestation)
            },
        )
        .await
    }

    /// `GET validator/sync_committee_contribution`
    pub async fn get_validator_sync_committee_contribution<E: EthSpec>(
        &self,
        sync_committee_data: &SyncContributionData,
    ) -> Result<Option<GenericResponse<SyncCommitteeContribution<E>>>, Error> {
        let mut path = self.eth_path(V1)?;

        path.path_segments_mut()
            .map_err(|()| Error::InvalidUrl(self.server.clone()))?
            .push("validator")
            .push("sync_committee_contribution");

        path.query_pairs_mut()
            .append_pair("slot", &sync_committee_data.slot.to_string())
            .append_pair(
                "beacon_block_root",
                &format!("{:?}", sync_committee_data.beacon_block_root),
            )
            .append_pair(
                "subcommittee_index",
                &sync_committee_data.subcommittee_index.to_string(),
            );

        self.get_opt(path).await
    }

    /// `POST lighthouse/liveness`
    pub async fn post_lighthouse_liveness(
        &self,
        ids: &[u64],
        epoch: Epoch,
    ) -> Result<GenericResponse<Vec<LivenessResponseData>>, Error> {
        let mut path = self.server.expose_full().clone();

        path.path_segments_mut()
            .map_err(|()| Error::InvalidUrl(self.server.clone()))?
            .pop_if_empty()
            .push("lighthouse")
            .push("liveness");

        self.post_with_timeout_and_response(
            path,
            &LivenessRequestData {
                indices: ids.to_vec(),
                epoch,
            },
            self.timeouts.liveness,
        )
        .await
    }

    /// `POST validator/liveness/{epoch}`
    pub async fn post_validator_liveness_epoch(
        &self,
        epoch: Epoch,
        indices: &[u64],
    ) -> Result<GenericResponse<Vec<StandardLivenessResponseData>>, Error> {
        let mut path = self.eth_path(V1)?;

        path.path_segments_mut()
            .map_err(|()| Error::InvalidUrl(self.server.clone()))?
            .push("validator")
            .push("liveness")
            .push(&epoch.to_string());

        self.post_with_timeout_and_response(
            path,
            &ValidatorIndexDataRef(indices),
            self.timeouts.liveness,
        )
        .await
    }

    /// `POST validator/duties/attester/{epoch}`
    pub async fn post_validator_duties_attester(
        &self,
        epoch: Epoch,
        indices: &[u64],
    ) -> Result<DutiesResponse<Vec<AttesterData>>, Error> {
        let mut path = self.eth_path(V1)?;

        path.path_segments_mut()
            .map_err(|()| Error::InvalidUrl(self.server.clone()))?
            .push("validator")
            .push("duties")
            .push("attester")
            .push(&epoch.to_string());

        self.post_with_timeout_and_response(
            path,
            &ValidatorIndexDataRef(indices),
            self.timeouts.attester_duties,
        )
        .await
    }

    /// `POST v1/validator/aggregate_and_proofs`
    pub async fn post_validator_aggregate_and_proof_v1<E: EthSpec>(
        &self,
        aggregates: &[SignedAggregateAndProof<E>],
    ) -> Result<(), Error> {
        let mut path = self.eth_path(V1)?;

        path.path_segments_mut()
            .map_err(|()| Error::InvalidUrl(self.server.clone()))?
            .push("validator")
            .push("aggregate_and_proofs");

        self.post_with_timeout(path, &aggregates, self.timeouts.attestation)
            .await?;

        Ok(())
    }

    /// `POST v2/validator/aggregate_and_proofs`
    pub async fn post_validator_aggregate_and_proof_v2<E: EthSpec>(
        &self,
        aggregates: &[SignedAggregateAndProof<E>],
        fork_name: ForkName,
    ) -> Result<(), Error> {
        self.post_validator_aggregate_and_proof_v2_with_measurement(aggregates, fork_name, None)
            .await
    }

    pub async fn post_validator_aggregate_and_proof_v2_with_measurement<E: EthSpec>(
        &self,
        aggregates: &[SignedAggregateAndProof<E>],
        fork_name: ForkName,
        measurement: Option<&str>,
    ) -> Result<(), Error> {
        let mut path = self.eth_path(V2)?;

        path.path_segments_mut()
            .map_err(|()| Error::InvalidUrl(self.server.clone()))?
            .push("validator")
            .push("aggregate_and_proofs");

        self.post_with_measurement(
            path,
            &aggregates,
            Some(self.timeouts.attestation),
            Some(fork_name),
            measurement,
        )
        .await?;

        Ok(())
    }

    /// `POST validator/beacon_committee_subscriptions`
    pub async fn post_validator_beacon_committee_subscriptions(
        &self,
        subscriptions: &[BeaconCommitteeSubscription],
    ) -> Result<(), Error> {
        self.post_validator_beacon_committee_subscriptions_with_measurement(subscriptions, None)
            .await
    }

    pub async fn post_validator_beacon_committee_subscriptions_with_measurement(
        &self,
        subscriptions: &[BeaconCommitteeSubscription],
        measurement: Option<&str>,
    ) -> Result<(), Error> {
        let mut path = self.eth_path(V1)?;

        path.path_segments_mut()
            .map_err(|()| Error::InvalidUrl(self.server.clone()))?
            .push("validator")
            .push("beacon_committee_subscriptions");

        self.post_with_measurement(
            path,
            &subscriptions,
            Some(self.timeouts.attestation_subscriptions),
            None,
            measurement,
        )
        .await?;

        Ok(())
    }

    /// `POST validator/sync_committee_subscriptions`
    pub async fn post_validator_sync_committee_subscriptions(
        &self,
        subscriptions: &[SyncCommitteeSubscription],
    ) -> Result<(), Error> {
        let mut path = self.eth_path(V1)?;

        path.path_segments_mut()
            .map_err(|()| Error::InvalidUrl(self.server.clone()))?
            .push("validator")
            .push("sync_committee_subscriptions");

        self.post(path, &subscriptions).await?;

        Ok(())
    }

    /// `GET events?topics`
    #[cfg(feature = "events")]
    pub async fn get_events<E: EthSpec>(
        &self,
        topic: &[EventTopic],
    ) -> Result<impl Stream<Item = Result<EventKind<E>, Error>> + use<E>, Error> {
        let mut path = self.eth_path(V1)?;
        path.path_segments_mut()
            .map_err(|()| Error::InvalidUrl(self.server.clone()))?
            .push("events");

        let topic_string = topic
            .iter()
            .map(|i| i.to_string())
            .collect::<Vec<_>>()
            .join(",");
        path.query_pairs_mut().append_pair("topics", &topic_string);

        // Do not use a timeout for the events endpoint. Using a regular timeout will trigger a
        // timeout every `timeout` seconds, regardless of any data streamed from the endpoint.
        // In future we could add a read_timeout, but that can only be configured globally on the
        // Client.
        let mut es = self
            .client
            .get(path)
            .timeout(Duration::MAX)
            .eventsource()
            .map_err(Error::SseEventSource)?;
        // If we don't await `Event::Open` here, then the consumer
        // will not get any Message events until they start awaiting the stream.
        // This is a way to register the stream with the sse server before
        // message events start getting emitted.
        while let Some(event) = es.next().await {
            match event {
                Ok(Event::Open) => break,
                Err(err) => return Err(Error::SseClient(err.into())),
                // This should never happen as we are guaranteed to get the
                // Open event before any message starts coming through.
                Ok(Event::Message(_)) => continue,
            }
        }
        Ok(Box::pin(es.filter_map(|event| async move {
            match event {
                Ok(Event::Open) => None,
                Ok(Event::Message(message)) => {
                    Some(EventKind::from_sse_bytes(&message.event, &message.data))
                }
                Err(err) => Some(Err(Error::SseClient(err.into()))),
            }
        })))
    }

    /// `POST validator/duties/sync/{epoch}`
    pub async fn post_validator_duties_sync(
        &self,
        epoch: Epoch,
        indices: &[u64],
    ) -> Result<ExecutionOptimisticFinalizedResponse<Vec<SyncDuty>>, Error> {
        let mut path = self.eth_path(V1)?;

        path.path_segments_mut()
            .map_err(|()| Error::InvalidUrl(self.server.clone()))?
            .push("validator")
            .push("duties")
            .push("sync")
            .push(&epoch.to_string());

        self.post_with_timeout_and_response(
            path,
            &ValidatorIndexDataRef(indices),
            self.timeouts.sync_duties,
        )
        .await
    }

    /// `POST validator/beacon_committee_selections`
    pub async fn post_validator_beacon_committee_selections(
        &self,
        selections: &[BeaconCommitteeSelection],
    ) -> Result<GenericResponse<Vec<BeaconCommitteeSelection>>, Error> {
        let mut path = self.eth_path(V1)?;

        path.path_segments_mut()
            .map_err(|()| Error::InvalidUrl(self.server.clone()))?
            .push("validator")
            .push("beacon_committee_selections");

        self.post_with_timeout_and_response(
            path,
            &selections,
            self.timeouts.attestation_aggregators,
        )
        .await
    }

    /// `POST validator/sync_committee_selections`
    pub async fn post_validator_sync_committee_selections(
        &self,
        selections: &[SyncCommitteeSelection],
    ) -> Result<GenericResponse<Vec<SyncCommitteeSelection>>, Error> {
        let mut path = self.eth_path(V1)?;

        path.path_segments_mut()
            .map_err(|()| Error::InvalidUrl(self.server.clone()))?
            .push("validator")
            .push("sync_committee_selections");

        self.post_with_timeout_and_response(path, &selections, self.timeouts.sync_aggregators)
            .await
    }

    // TODO(EIP-7732): Create corresponding beacon node response endpoint per spec
    // https://github.com/ethereum/beacon-APIs/pull/552
    /// `POST validator/duties/ptc/{epoch}`
    pub async fn post_validator_duties_ptc(
        &self,
        epoch: Epoch,
        indices: &[u64],
    ) -> Result<DutiesResponse<Vec<PtcDuty>>, Error> {
        let mut path = self.eth_path(V1)?;

        path.path_segments_mut()
            .map_err(|()| Error::InvalidUrl(self.server.clone()))?
            .push("validator")
            .push("duties")
            .push("ptc")
            .push(&epoch.to_string());

        self.post_with_timeout_and_response(
            path,
            &ValidatorIndexDataRef(indices),
            self.timeouts.ptc_duties,
        )
        .await
    }

    /// `POST validator/duties/inclusion_list/{epoch}`
    pub async fn post_validator_duties_inclusion_list(
        &self,
        epoch: Epoch,
        indices: &[u64],
    ) -> Result<DutiesResponse<Vec<InclusionListDuty>>, Error> {
        let mut path = self.eth_path(V1)?;

        path.path_segments_mut()
            .map_err(|()| Error::InvalidUrl(self.server.clone()))?
            .push("validator")
            .push("duties")
            .push("inclusion_list")
            .push(&epoch.to_string());

        self.post_with_timeout_and_response(
            path,
            &ValidatorIndexDataRef(indices),
            self.timeouts.inclusion_list_duties,
        )
        .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    fn eth_v2_prefix(base: &str) -> String {
        let server = SensitiveUrl::parse(base).expect("valid base url");
        let client = BeaconNodeHttpClient::new(server, Timeouts::set_all(Duration::from_secs(1)));
        client.eth_path(V2).unwrap().to_string()
    }

    // A trailing slash on the base URL must not change the resulting endpoint
    // path. With a path-embedded API key this previously produced a `//eth`
    // double slash that providers redirect to a key-less, unauthenticated path.
    // See https://github.com/sigp/lighthouse/issues/9545.
    #[test]
    fn eth_path_is_trailing_slash_tolerant() {
        // The reported case: a path-embedded API key with a trailing slash.
        assert_eq!(
            eth_v2_prefix("https://example.com/secret-key/"),
            "https://example.com/secret-key/eth/v2"
        );
        assert_eq!(
            eth_v2_prefix("https://example.com/secret-key/"),
            eth_v2_prefix("https://example.com/secret-key")
        );
        // Regression guard: a bare host with a trailing slash.
        assert_eq!(
            eth_v2_prefix("http://localhost:5052/"),
            eth_v2_prefix("http://localhost:5052")
        );
    }
}
