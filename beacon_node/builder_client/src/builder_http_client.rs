use crate::{
    DEFAULT_USER_AGENT, Error, JSON_ACCEPT_VALUE, PREFERENCE_ACCEPT_VALUE,
    content_type_from_header, ok_or_error, success_or_error,
};
use bls::PublicKeyBytes;
use eth2::types::{
    BuilderPreferencesRequest, ContentType, EthSpec, ExecutionBlockHash, ForkName,
    ForkVersionDecode, ForkVersionedResponse, Hash256, SignedBeaconBlock,
    SignedExecutionPayloadBid, SignedRequestAuth, Slot,
};
use eth2::{
    CONSENSUS_VERSION_HEADER, CONTENT_TYPE_HEADER, JSON_CONTENT_TYPE_HEADER,
    SSZ_CONTENT_TYPE_HEADER,
};
use reqwest::header::{ACCEPT, HeaderMap, HeaderName, HeaderValue};
use reqwest::{StatusCode, Url};
use sensitive_url::SensitiveUrl;
use ssz::Encode;
use std::time::Duration;
use tracing::warn;

/// Default timeout of a `getExecutionPayloadBid` request, the same as the pre-Gloas
/// `--builder-header-timeout` default. The bid deadline bounds a request that starts late.
pub const DEFAULT_GET_EXECUTION_PAYLOAD_BID_TIMEOUT_MILLIS: u64 = 1000;

/// Default timeout for builder submit requests (preferences and signed block).
pub const DEFAULT_SUBMIT_TIMEOUT_MILLIS: u64 = 1000;

/// Longest wait for a `GET /eth/v1/builder/status` request used to warm the bid connection.
pub const DEFAULT_BUILDER_STATUS_TIMEOUT_MILLIS: u64 = 2000;

/// How far before the proposal slot builder connections are warmed, in basis points of the slot
/// duration (1667 bps is 2 s of a 12 s slot).
pub const BUILDER_CONNECTION_WARMUP_BEFORE_SLOT_BPS: u64 = 1667;

/// Time reserved so a status ping finishes before the remaining warmup window ends.
pub const BUILDER_STATUS_FINISH_MARGIN_MILLIS: u64 = 250;

/// Timeout for a status ping with `remaining` time left in the warmup window.
///
/// The timeout is `remaining` minus [`BUILDER_STATUS_FINISH_MARGIN_MILLIS`], capped at
/// [`DEFAULT_BUILDER_STATUS_TIMEOUT_MILLIS`]. Returns `None` when `remaining` is at most that
/// margin.
pub fn builder_status_timeout(remaining: Duration) -> Option<Duration> {
    let timeout = remaining
        .saturating_sub(Duration::from_millis(BUILDER_STATUS_FINISH_MARGIN_MILLIS))
        .min(Duration::from_millis(DEFAULT_BUILDER_STATUS_TIMEOUT_MILLIS));
    (!timeout.is_zero()).then_some(timeout)
}

/// Whether `slot` should be warmed now from a preference submission.
///
/// The current slot is warmed before `bid_deadline`. The next slot is warmed once `until_slot` is
/// at most `lead`. `until_slot` is `duration_to_slot(slot)`.
pub fn should_warm_builder_slot_now(
    current_slot: Slot,
    slot: Slot,
    time_into_current_slot: Duration,
    until_slot: Option<Duration>,
    lead: Duration,
    bid_deadline: Duration,
) -> bool {
    if slot == current_slot {
        return time_into_current_slot < bid_deadline;
    }
    if slot == current_slot.saturating_add(1u64) {
        return until_slot.is_some_and(|remaining| !remaining.is_zero() && remaining <= lead);
    }
    false
}

/// Header advertising the proposer's request timeout (in milliseconds) to the builder.
pub(crate) const X_TIMEOUT_MS: HeaderName = HeaderName::from_static("x-timeout-ms");
/// Header carrying the Unix send-time (in milliseconds) so the builder can measure latency.
pub(crate) const DATE_MILLISECONDS: HeaderName = HeaderName::from_static("date-milliseconds");

/// `{builder_url}/eth/v1/builder/{endpoint}/{slot}/{parent_hash}/{parent_root}/{proposer_pubkey}`,
/// the path of a bid request or bid stream. `None` if `builder_url` cannot be a base.
pub(crate) fn bid_url(
    builder_url: &SensitiveUrl,
    endpoint: &str,
    slot: Slot,
    executed_ancestor_hash: ExecutionBlockHash,
    parent_root: Hash256,
    proposer_pubkey: &PublicKeyBytes,
) -> Option<Url> {
    let mut url = builder_url.expose_full().clone();
    url.path_segments_mut()
        .ok()?
        .push("eth")
        .push("v1")
        .push("builder")
        .push(endpoint)
        .push(&slot.to_string())
        // The spec names this path parameter `parent_hash`.
        .push(&format!("{executed_ancestor_hash:?}"))
        .push(&format!("{parent_root:?}"))
        .push(&proposer_pubkey.as_hex_string());
    Some(url)
}

/// A client for the Gloas (ePBS) Builder API.
///
/// This client is **not** bound to a single builder URL and holds **no** per-connection state:
/// every request takes the target `builder_url` as a parameter, so one instance can fan out to any
/// number of builders. SSZ negotiation is done per-request rather than cached, because in Gloas the
/// bid request and the signed-block submission are separated by a full VC round-trip
/// (produce -> sign -> publish) and so cannot share instance state.
#[derive(Clone)]
pub struct BuilderHttpClient {
    client: reqwest::Client,
    /// Client for `submitSignedBeaconBlock` only. The target URL arrives over the wire (the
    /// `Eth-Builder-Url` request header echoed by the VC) and is an SSRF risk, so beacon-APIs
    /// `publishBlock` requires that the forwarding request "MUST NOT follow redirects" — reqwest's
    /// redirect policy is client-wide, hence a dedicated client with redirects disabled.
    no_redirect_client: reqwest::Client,
    user_agent: String,
    /// Only use json for all request/response types.
    disable_ssz: bool,
}

impl BuilderHttpClient {
    pub fn new(user_agent: Option<String>, disable_ssz: bool) -> Result<Self, Error> {
        let user_agent = user_agent.unwrap_or_else(|| DEFAULT_USER_AGENT.to_string());
        let client = reqwest::Client::builder().user_agent(&user_agent).build()?;
        let no_redirect_client = reqwest::Client::builder()
            .user_agent(&user_agent)
            .redirect(reqwest::redirect::Policy::none())
            .build()?;
        Ok(Self {
            client,
            no_redirect_client,
            user_agent,
            disable_ssz,
        })
    }

    pub fn get_user_agent(&self) -> &str {
        &self.user_agent
    }

    /// Build the HTTP headers sent with a `getExecutionPayloadBid` request.
    ///
    /// Sets three headers:
    /// - `Accept`: requests SSZ (with JSON fallback) for the response, or JSON only when
    ///   `disable_ssz` is set. This governs the (larger) bid response encoding only.
    /// - `X-Timeout-Ms`: the proposer's request timeout, measured from `Date-Milliseconds`. The
    ///   builder must respond within this window; required by the builder spec.
    /// - `Date-Milliseconds`: the Unix ms send time, letting the builder estimate transit delay;
    ///   required by the builder spec.
    ///
    /// The `Accept` header is best-effort (logged and skipped if it cannot be constructed). The two
    /// required timing headers are built from `timeout` and the system clock, so their construction
    /// cannot realistically fail.
    fn compute_get_execution_payload_bid_headers(&self, timeout: Duration) -> HeaderMap {
        let mut headers = HeaderMap::new();

        let accept_value = if self.disable_ssz {
            JSON_ACCEPT_VALUE
        } else {
            PREFERENCE_ACCEPT_VALUE
        };

        match HeaderValue::from_str(accept_value) {
            Ok(accept_header) => {
                headers.insert(ACCEPT, accept_header);
            }
            Err(e) => {
                warn!("Invalid accept value: {}", e);
            }
        }

        // Advertise our timeout to the builder so it can bound its own work.
        headers.insert(X_TIMEOUT_MS, HeaderValue::from(timeout.as_millis() as u64));

        // Timestamp the request (Unix ms) so the builder can measure one-way latency.
        match std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_millis() as u64)
        {
            Ok(now_millis) => {
                headers.insert(DATE_MILLISECONDS, HeaderValue::from(now_millis));
            }
            Err(e) => {
                warn!("Failed to compute date header: {}", e);
            }
        }

        headers
    }

    /// `POST /eth/v1/builder/execution_payload_bid/{slot}/{parent_hash}/{parent_root}/{proposer_pubkey}`
    ///
    /// Request a bid from a single builder. Returns `Ok(None)` if the builder has no bid available
    /// (HTTP 204).
    ///
    /// `timeout` bounds the whole request and is sent to the builder as `X-Timeout-Ms`.
    ///
    /// The `SignedRequestAuth` body is required by the builder spec (a builder returns 400 if it
    /// is missing), and `RequestAuth` is fork-versioned, so the `Eth-Consensus-Version` header is
    /// required too. The body is small and always sent as JSON; SSZ is only negotiated for the
    /// (larger) response via the `Accept` header, and the response is decoded according to its
    /// `Content-Type`.
    #[allow(clippy::too_many_arguments)]
    pub async fn get_execution_payload_bid<E: EthSpec>(
        &self,
        builder_url: &SensitiveUrl,
        slot: Slot,
        executed_ancestor_hash: ExecutionBlockHash,
        parent_root: Hash256,
        proposer_pubkey: &PublicKeyBytes,
        signed_request_auth: &SignedRequestAuth,
        fork_name: ForkName,
        timeout: Duration,
    ) -> Result<Option<SignedExecutionPayloadBid<E>>, Error> {
        let path = bid_url(
            builder_url,
            "execution_payload_bid",
            slot,
            executed_ancestor_hash,
            parent_root,
            proposer_pubkey,
        )
        .ok_or_else(|| Error::InvalidUrl(builder_url.clone()))?;

        let headers = self.compute_get_execution_payload_bid_headers(timeout);
        // The auth body is tiny; always send it as JSON. SSZ-encoding it buys nothing and avoids
        // having to probe the builder's SSZ request-ingest support.
        let request = self
            .client
            .post(path)
            .timeout(timeout)
            .headers(headers)
            .header(CONSENSUS_VERSION_HEADER, fork_name.to_string())
            .json(signed_request_auth);

        let response = ok_or_error(request.send().await.map_err(Error::from)?).await?;

        if response.status() == StatusCode::NO_CONTENT {
            return Ok(None);
        }

        let response_headers = response.headers().clone();
        let response_bytes = response.bytes().await?;

        match content_type_from_header(&response_headers) {
            ContentType::Ssz => {
                let bid = SignedExecutionPayloadBid::<E>::from_ssz_bytes_by_fork(
                    &response_bytes,
                    fork_name,
                )
                .map_err(Error::InvalidSsz)?;
                Ok(Some(bid))
            }
            ContentType::Json => {
                let versioned: ForkVersionedResponse<SignedExecutionPayloadBid<E>> =
                    serde_json::from_slice(&response_bytes).map_err(Error::InvalidJson)?;
                if versioned.version != fork_name {
                    return Err(Error::InvalidFork {
                        expected: fork_name,
                        received: versioned.version,
                    });
                }
                Ok(Some(versioned.data))
            }
        }
    }

    /// `POST /eth/v1/builder/builder_preferences/{validator_pubkey}`
    ///
    /// Submit a validator's builder preferences to a builder ahead of the bid request (typically in
    /// the epoch before the proposal, so the builder has them before `getExecutionPayloadBid`
    /// arrives). Success is HTTP 202.
    ///
    /// `BuilderPreferencesRequest` is fork-versioned, so `fork_name` is sent as the required
    /// `Eth-Consensus-Version` header (builder-specs #165); the body is small and sent as JSON.
    pub async fn submit_builder_preferences(
        &self,
        builder_url: &SensitiveUrl,
        proposer_pubkey: &PublicKeyBytes,
        preferences: &BuilderPreferencesRequest,
        fork_name: ForkName,
    ) -> Result<(), Error> {
        let mut path = builder_url.expose_full().clone();

        path.path_segments_mut()
            .map_err(|()| Error::InvalidUrl(builder_url.clone()))?
            .push("eth")
            .push("v1")
            .push("builder")
            .push("builder_preferences")
            .push(proposer_pubkey.as_hex_string().as_str());

        let timeout = Duration::from_millis(DEFAULT_SUBMIT_TIMEOUT_MILLIS);
        let request = self
            .client
            .post(path)
            .timeout(timeout)
            .header(CONSENSUS_VERSION_HEADER, fork_name.to_string())
            .json(preferences);

        let response = success_or_error(request.send().await.map_err(Error::from)?).await?;

        if response.status() == StatusCode::ACCEPTED {
            Ok(())
        } else {
            // ACCEPTED is the only valid status code response
            Err(Error::StatusCode(response.status()))
        }
    }

    /// `POST /eth/v1/builder/beacon_blocks`
    ///
    /// Submit the signed Gloas beacon block to the builder that won selection. On success (HTTP
    /// 202) the builder becomes responsible for publishing the execution payload envelope.
    ///
    /// `ssz_request` selects the request-body encoding: SSZ when `true` and the client has SSZ
    /// enabled, otherwise JSON.
    ///
    /// Sent via [`Self::no_redirect_client`]: `builder_url` is wire input (`Eth-Builder-Url`), and
    /// the spec forbids following redirects on this request. A redirect response surfaces as
    /// [`Error::StatusCode`] like any other non-202.
    pub async fn submit_signed_beacon_block<E: EthSpec>(
        &self,
        builder_url: &SensitiveUrl,
        block: &SignedBeaconBlock<E>,
        ssz_request: bool,
    ) -> Result<(), Error> {
        let mut path = builder_url.expose_full().clone();

        path.path_segments_mut()
            .map_err(|()| Error::InvalidUrl(builder_url.clone()))?
            .push("eth")
            .push("v1")
            .push("builder")
            .push("beacon_blocks");

        let mut headers = HeaderMap::new();
        headers.insert(
            CONSENSUS_VERSION_HEADER,
            HeaderValue::from_str(&block.fork_name_unchecked().to_string())
                .map_err(|e| Error::InvalidHeaders(format!("{}", e)))?,
        );

        let timeout = Duration::from_millis(DEFAULT_SUBMIT_TIMEOUT_MILLIS);
        let request = if ssz_request && !self.disable_ssz {
            headers.insert(
                CONTENT_TYPE_HEADER,
                HeaderValue::from_str(SSZ_CONTENT_TYPE_HEADER)
                    .map_err(|e| Error::InvalidHeaders(format!("{}", e)))?,
            );
            self.no_redirect_client
                .post(path)
                .timeout(timeout)
                .headers(headers)
                .body(block.as_ssz_bytes())
        } else {
            headers.insert(
                CONTENT_TYPE_HEADER,
                HeaderValue::from_str(JSON_CONTENT_TYPE_HEADER)
                    .map_err(|e| Error::InvalidHeaders(format!("{}", e)))?,
            );
            self.no_redirect_client
                .post(path)
                .timeout(timeout)
                .headers(headers)
                .json(block)
        };

        let response = success_or_error(request.send().await.map_err(Error::from)?).await?;

        if response.status() == StatusCode::ACCEPTED {
            Ok(())
        } else {
            // ACCEPTED is the only valid status code response
            Err(Error::StatusCode(response.status()))
        }
    }

    /// `GET /eth/v1/builder/status`
    ///
    /// Sends the request on the same client used for bid requests, so a later bid can reuse the
    /// connection. Returns the HTTP status of a completed exchange, including a non-200. The
    /// response body is always read so the connection can return to the idle pool.
    pub async fn get_builder_status(
        &self,
        builder_url: &SensitiveUrl,
        timeout: Duration,
    ) -> Result<StatusCode, Error> {
        if !matches!(builder_url.expose_full().scheme(), "http" | "https") {
            return Err(Error::InvalidUrl(builder_url.clone()));
        }

        let mut path = builder_url.expose_full().clone();
        path.path_segments_mut()
            .map_err(|()| Error::InvalidUrl(builder_url.clone()))?
            .push("eth")
            .push("v1")
            .push("builder")
            .push("status");

        let response = self
            .client
            .get(path)
            .timeout(timeout)
            .send()
            .await
            .map_err(Error::from)?;
        let status = response.status();
        let _ = response.bytes().await.map_err(Error::from)?;
        Ok(status)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use arbitrary::Arbitrary;
    use eth2::types::beacon_response::EmptyMetadata;
    use eth2::types::{ForkName, SignedExecutionPayloadBid, Spec};
    use mockito::{Matcher, Server, ServerGuard};
    use std::str::FromStr;
    use std::sync::Arc;

    type E = Spec;

    const DEFAULT_BID_TIMEOUT: Duration =
        Duration::from_millis(DEFAULT_GET_EXECUTION_PAYLOAD_BID_TIMEOUT_MILLIS);

    fn client_for() -> BuilderHttpClient {
        BuilderHttpClient::new(None, false).unwrap()
    }

    fn builder_url(server: &ServerGuard) -> SensitiveUrl {
        SensitiveUrl::from_str(&server.url()).unwrap()
    }

    fn signed_request_auth() -> SignedRequestAuth {
        let mut u = types::test_utils::test_unstructured();
        SignedRequestAuth::arbitrary(&mut u).unwrap()
    }

    fn empty_bid_response() -> ForkVersionedResponse<SignedExecutionPayloadBid<E>> {
        ForkVersionedResponse {
            version: ForkName::Gloas,
            metadata: EmptyMetadata {},
            data: SignedExecutionPayloadBid::empty(),
        }
    }

    fn mock_bid(server: &mut ServerGuard, content_type: ContentType) {
        let body = empty_bid_response();
        let mut mock = server.mock(
            "POST",
            Matcher::Regex(r"^/eth/v1/builder/execution_payload_bid/.+$".to_string()),
        );
        mock = match content_type {
            ContentType::Json => mock
                .with_header(CONTENT_TYPE_HEADER, JSON_CONTENT_TYPE_HEADER)
                .with_header(CONSENSUS_VERSION_HEADER, "gloas")
                .with_body(serde_json::to_string(&body).unwrap()),
            ContentType::Ssz => mock
                .with_header(CONTENT_TYPE_HEADER, SSZ_CONTENT_TYPE_HEADER)
                .with_header(CONSENSUS_VERSION_HEADER, "gloas")
                .with_body(body.data.as_ssz_bytes()),
        };
        mock.with_status(200).create();
    }

    async fn request_bid(server: &ServerGuard) -> Option<SignedExecutionPayloadBid<E>> {
        request_bid_with(&builder_url(server), DEFAULT_BID_TIMEOUT)
            .await
            .expect("bid request should succeed")
    }

    async fn request_bid_with(
        url: &SensitiveUrl,
        timeout: Duration,
    ) -> Result<Option<SignedExecutionPayloadBid<E>>, Error> {
        client_for()
            .get_execution_payload_bid::<E>(
                url,
                Slot::new(1),
                ExecutionBlockHash::repeat_byte(1),
                Hash256::repeat_byte(2),
                &PublicKeyBytes::empty(),
                &signed_request_auth(),
                ForkName::Gloas,
                timeout,
            )
            .await
    }

    #[tokio::test]
    async fn get_execution_payload_bid_json() {
        let mut server = Server::new_async().await;
        mock_bid(&mut server, ContentType::Json);
        let bid = request_bid(&server).await.expect("should have a bid");
        assert_eq!(bid, SignedExecutionPayloadBid::empty());
    }

    #[tokio::test]
    async fn get_execution_payload_bid_ssz() {
        let mut server = Server::new_async().await;
        mock_bid(&mut server, ContentType::Ssz);
        let bid = request_bid(&server).await.expect("should have a bid");
        assert_eq!(bid, SignedExecutionPayloadBid::empty());
    }

    #[tokio::test]
    async fn submit_builder_preferences_accepted() {
        use arbitrary::Arbitrary;
        let mut server = Server::new_async().await;
        server
            .mock(
                "POST",
                Matcher::Regex(r"^/eth/v1/builder/builder_preferences/.+$".to_string()),
            )
            .with_status(202)
            .create();

        let mut u = types::test_utils::test_unstructured();
        let preferences = BuilderPreferencesRequest::arbitrary(&mut u).unwrap();

        client_for()
            .submit_builder_preferences(
                &builder_url(&server),
                &PublicKeyBytes::empty(),
                &preferences,
                ForkName::Gloas,
            )
            .await
            .expect("preferences should be accepted");
    }

    /// The bid request must carry the spec-required headers: `Eth-Consensus-Version` (fork of the
    /// auth body), `Date-Milliseconds` + `X-Timeout-Ms` (timing), a JSON `Content-Type` for the
    /// auth body, and an `Accept` preferring SSZ for the response.
    #[tokio::test]
    async fn bid_request_sends_expected_headers() {
        let mut server = Server::new_async().await;
        let mock = server
            .mock(
                "POST",
                Matcher::Regex(r"^/eth/v1/builder/execution_payload_bid/.+$".to_string()),
            )
            .match_header("accept", PREFERENCE_ACCEPT_VALUE)
            .match_header(CONSENSUS_VERSION_HEADER, "gloas")
            .match_header(CONTENT_TYPE_HEADER, JSON_CONTENT_TYPE_HEADER)
            .match_header(
                X_TIMEOUT_MS.as_str(),
                DEFAULT_GET_EXECUTION_PAYLOAD_BID_TIMEOUT_MILLIS
                    .to_string()
                    .as_str(),
            )
            .match_header(
                DATE_MILLISECONDS.as_str(),
                Matcher::Regex(r"^\d+$".to_string()),
            )
            .match_header("user-agent", DEFAULT_USER_AGENT)
            .with_status(204)
            .create();

        assert!(request_bid(&server).await.is_none());
        mock.assert_async().await;
    }

    /// The request's timeout is the `X-Timeout-Ms` the builder is sent.
    #[tokio::test]
    async fn bid_request_sends_its_timeout() {
        let mut server = Server::new_async().await;
        let mock = server
            .mock(
                "POST",
                Matcher::Regex(r"^/eth/v1/builder/execution_payload_bid/.+$".to_string()),
            )
            .match_header(X_TIMEOUT_MS.as_str(), "750")
            .with_status(204)
            .create();

        let result = request_bid_with(&builder_url(&server), Duration::from_millis(750))
            .await
            .expect("bid request should succeed");
        assert!(result.is_none());
        mock.assert_async().await;
    }

    /// A builder that accepts the connection but never answers fails the bid request once its
    /// timeout has passed.
    #[tokio::test]
    async fn bid_request_times_out_at_its_timeout() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url =
            SensitiveUrl::from_str(&format!("http://{}", listener.local_addr().unwrap())).unwrap();
        // Hold accepted connections open without ever writing a response.
        let _server = tokio::spawn(async move {
            let mut connections = vec![];
            while let Ok((stream, _)) = listener.accept().await {
                connections.push(stream);
            }
        });

        let result = tokio::time::timeout(
            Duration::from_millis(250),
            request_bid_with(&url, Duration::from_millis(50)),
        )
        .await
        .expect("bid request should time out at its 50 ms timeout");
        assert!(
            matches!(&result, Err(Error::Reqwest(e)) if e.inner().is_timeout()),
            "expected a timeout, got {result:?}"
        );
    }

    /// With SSZ responses disabled, the bid request's `Accept` asks for JSON only.
    #[tokio::test]
    async fn bid_request_accepts_json_only_when_ssz_disabled() {
        let mut server = Server::new_async().await;
        let mock = server
            .mock(
                "POST",
                Matcher::Regex(r"^/eth/v1/builder/execution_payload_bid/.+$".to_string()),
            )
            .match_header("accept", JSON_ACCEPT_VALUE)
            .with_status(204)
            .create();

        BuilderHttpClient::new(None, true)
            .unwrap()
            .get_execution_payload_bid::<E>(
                &builder_url(&server),
                Slot::new(1),
                ExecutionBlockHash::repeat_byte(1),
                Hash256::repeat_byte(2),
                &PublicKeyBytes::empty(),
                &signed_request_auth(),
                ForkName::Gloas,
                DEFAULT_BID_TIMEOUT,
            )
            .await
            .expect("bid request should succeed");
        mock.assert_async().await;
    }

    /// The preferences submission must carry `Eth-Consensus-Version` (the body is fork-versioned)
    /// and a JSON `Content-Type`.
    #[tokio::test]
    async fn submit_builder_preferences_sends_expected_headers() {
        let mut server = Server::new_async().await;
        let mock = server
            .mock(
                "POST",
                Matcher::Regex(r"^/eth/v1/builder/builder_preferences/.+$".to_string()),
            )
            .match_header(CONSENSUS_VERSION_HEADER, "gloas")
            .match_header(CONTENT_TYPE_HEADER, JSON_CONTENT_TYPE_HEADER)
            .with_status(202)
            .create();

        let mut u = types::test_utils::test_unstructured();
        let preferences = BuilderPreferencesRequest::arbitrary(&mut u).unwrap();
        client_for()
            .submit_builder_preferences(
                &builder_url(&server),
                &PublicKeyBytes::empty(),
                &preferences,
                ForkName::Gloas,
            )
            .await
            .expect("preferences should be accepted");
        mock.assert_async().await;
    }

    #[tokio::test]
    async fn get_execution_payload_bid_no_content() {
        let mut server = Server::new_async().await;
        server
            .mock(
                "POST",
                Matcher::Regex(r"^/eth/v1/builder/execution_payload_bid/.+$".to_string()),
            )
            .with_status(204)
            .create();
        assert!(request_bid(&server).await.is_none());
    }

    const DEFAULT_STATUS_TIMEOUT: Duration =
        Duration::from_millis(DEFAULT_BUILDER_STATUS_TIMEOUT_MILLIS);

    #[tokio::test]
    async fn get_builder_status_ok() {
        let mut server = Server::new_async().await;
        let mock = server
            .mock("GET", "/eth/v1/builder/status")
            .with_status(200)
            .create();

        let status = client_for()
            .get_builder_status(&builder_url(&server), DEFAULT_STATUS_TIMEOUT)
            .await
            .expect("status request should complete");
        assert_eq!(status, StatusCode::OK);
        mock.assert_async().await;
    }

    /// A completed non-200 is still a successful status request; the status is returned as-is.
    #[tokio::test]
    async fn get_builder_status_returns_non_success_status() {
        let mut server = Server::new_async().await;
        let mock = server
            .mock("GET", "/eth/v1/builder/status")
            .with_status(404)
            .with_body("missing")
            .create();

        let status = client_for()
            .get_builder_status(&builder_url(&server), DEFAULT_STATUS_TIMEOUT)
            .await
            .expect("a completed exchange should warm the connection");
        assert_eq!(status, StatusCode::NOT_FOUND);
        mock.assert_async().await;
    }

    #[tokio::test]
    async fn get_builder_status_times_out() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url =
            SensitiveUrl::from_str(&format!("http://{}", listener.local_addr().unwrap())).unwrap();
        let _server = tokio::spawn(async move {
            let mut connections = vec![];
            while let Ok((stream, _)) = listener.accept().await {
                connections.push(stream);
            }
        });

        let result = tokio::time::timeout(
            Duration::from_millis(250),
            client_for().get_builder_status(&url, Duration::from_millis(50)),
        )
        .await
        .expect("status request should time out at its 50 ms timeout");
        assert!(
            matches!(&result, Err(Error::Reqwest(e)) if e.inner().is_timeout()),
            "expected a timeout, got {result:?}"
        );
    }

    #[tokio::test]
    async fn get_builder_status_rejects_unsupported_scheme() {
        let url = SensitiveUrl::from_str("ftp://builder.example.com").unwrap();
        let result = client_for()
            .get_builder_status(&url, DEFAULT_STATUS_TIMEOUT)
            .await;
        assert!(matches!(result, Err(Error::InvalidUrl(_))));
    }

    #[tokio::test]
    async fn status_then_bid_reuses_connection() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url =
            SensitiveUrl::from_str(&format!("http://{}", listener.local_addr().unwrap())).unwrap();
        let accepts = Arc::new(AtomicUsize::new(0));
        let server_accepts = accepts.clone();
        let _server = tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    break;
                };
                server_accepts.fetch_add(1, Ordering::SeqCst);
                tokio::spawn(async move {
                    let mut buf = Vec::new();
                    let mut tmp = [0u8; 1024];
                    loop {
                        let header_end = loop {
                            if let Some(index) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                                break index + 4;
                            }
                            match stream.read(&mut tmp).await {
                                Ok(0) | Err(_) => return,
                                Ok(n) => buf.extend_from_slice(&tmp[..n]),
                            }
                        };
                        let header_text = String::from_utf8_lossy(&buf[..header_end]).into_owned();
                        let content_length = header_text
                            .lines()
                            .find_map(|line| {
                                let (name, value) = line.split_once(':')?;
                                name.eq_ignore_ascii_case("content-length")
                                    .then(|| value.trim().parse::<usize>().ok())
                                    .flatten()
                            })
                            .unwrap_or(0);
                        let request_is_get = header_text.starts_with("GET ");
                        while buf.len() < header_end + content_length {
                            match stream.read(&mut tmp).await {
                                Ok(0) | Err(_) => return,
                                Ok(n) => buf.extend_from_slice(&tmp[..n]),
                            }
                        }
                        let response = if request_is_get {
                            "HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: keep-alive\r\n\r\n"
                        } else {
                            "HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: keep-alive\r\n\r\n"
                        };
                        if stream.write_all(response.as_bytes()).await.is_err() {
                            return;
                        }
                        buf.drain(..header_end + content_length);
                    }
                });
            }
        });

        let client = client_for();
        let status = client
            .get_builder_status(&url, DEFAULT_STATUS_TIMEOUT)
            .await
            .expect("status request should complete");
        assert_eq!(status, StatusCode::OK);

        let bid = client
            .get_execution_payload_bid::<E>(
                &url,
                Slot::new(1),
                ExecutionBlockHash::repeat_byte(1),
                Hash256::repeat_byte(2),
                &PublicKeyBytes::empty(),
                &signed_request_auth(),
                ForkName::Gloas,
                DEFAULT_BID_TIMEOUT,
            )
            .await
            .expect("bid request should succeed");
        assert!(bid.is_none());
        assert_eq!(
            accepts.load(Ordering::SeqCst),
            1,
            "the bid should reuse the connection opened by the status ping"
        );
    }

    #[test]
    fn builder_status_timeout_leaves_a_margin_before_the_slot() {
        assert_eq!(
            builder_status_timeout(Duration::from_millis(2000)),
            Some(Duration::from_millis(1750))
        );
        assert_eq!(
            builder_status_timeout(Duration::from_millis(1000)),
            Some(Duration::from_millis(750))
        );
        assert_eq!(
            builder_status_timeout(Duration::from_millis(10_000)),
            Some(Duration::from_millis(DEFAULT_BUILDER_STATUS_TIMEOUT_MILLIS))
        );
        assert_eq!(builder_status_timeout(Duration::from_millis(250)), None);
        assert_eq!(builder_status_timeout(Duration::ZERO), None);
    }

    #[test]
    fn should_warm_builder_slot_now_covers_the_current_and_next_slot() {
        let current = Slot::new(10);
        let lead = Duration::from_millis(2000);
        let bid_deadline = Duration::from_millis(2000);

        assert!(should_warm_builder_slot_now(
            current,
            current,
            Duration::ZERO,
            None,
            lead,
            bid_deadline,
        ));
        assert!(!should_warm_builder_slot_now(
            current,
            current,
            bid_deadline,
            None,
            lead,
            bid_deadline,
        ));
        assert!(should_warm_builder_slot_now(
            current,
            current.saturating_add(1u64),
            Duration::ZERO,
            Some(lead),
            lead,
            bid_deadline,
        ));
        assert!(!should_warm_builder_slot_now(
            current,
            current.saturating_add(1u64),
            Duration::ZERO,
            Some(lead.saturating_add(Duration::from_millis(1))),
            lead,
            bid_deadline,
        ));
        assert!(!should_warm_builder_slot_now(
            current,
            current.saturating_add(1u64),
            Duration::ZERO,
            None,
            lead,
            bid_deadline,
        ));
        assert!(!should_warm_builder_slot_now(
            current,
            current.saturating_add(2u64),
            Duration::ZERO,
            Some(lead),
            lead,
            bid_deadline,
        ));
    }

    #[tokio::test]
    async fn get_execution_payload_bid_rejects_invalid_fork() {
        let mut server = Server::new_async().await;
        mock_bid(&mut server, ContentType::Json);
        let result = client_for()
            .get_execution_payload_bid::<E>(
                &builder_url(&server),
                Slot::new(1),
                ExecutionBlockHash::repeat_byte(1),
                Hash256::repeat_byte(2),
                &PublicKeyBytes::empty(),
                &signed_request_auth(),
                ForkName::Heze,
                DEFAULT_BID_TIMEOUT,
            )
            .await;
        assert!(matches!(
            result,
            Err(Error::InvalidFork {
                expected: ForkName::Heze,
                received: ForkName::Gloas,
            })
        ));
    }
}
