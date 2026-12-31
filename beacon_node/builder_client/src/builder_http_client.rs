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
use eth2::{CONSENSUS_VERSION_HEADER, SSZ_CONTENT_TYPE_HEADER};
use reqwest::header::{ACCEPT, CONTENT_TYPE, HeaderMap, HeaderName, HeaderValue};
use reqwest::{RequestBuilder, Response, StatusCode, Url};
use sensitive_url::SensitiveUrl;
use serde::Serialize;
use ssz::Encode;
use std::time::{Duration, Instant};
use tracing::warn;

/// Default bid request timeout, the spec's `BUILDER_PROPOSAL_DELAY_TOLERANCE`.
pub const DEFAULT_GET_EXECUTION_PAYLOAD_BID_TIMEOUT_MILLIS: u64 = 500;

/// Default timeout for builder submit requests (preferences and signed block).
pub const DEFAULT_SUBMIT_TIMEOUT_MILLIS: u64 = 1000;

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
    proposer_pubkey: &impl std::fmt::Display,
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
        .push(&proposer_pubkey.to_string());
    Some(url)
}

enum BuilderPost {
    Bid(Duration),
    Preferences,
    SignedBlock,
}

/// A client for the Gloas (ePBS) Builder API.
///
/// This client is **not** bound to a single builder URL and holds **no** per-connection state:
/// every request takes the target `builder_url` as a parameter, so one instance can fan out to any
/// number of builders. POST requests prefer SSZ unless disabled, with one JSON retry if the
/// builder returns HTTP 415. This lets signed-block submission negotiate independently of the bid
/// request, across the VC round-trip (produce -> sign -> publish).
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

    async fn post_ssz_with_json_fallback<T: Encode + Serialize>(
        &self,
        endpoint: BuilderPost,
        url: Url,
        fork: ForkName,
        body: &T,
    ) -> Result<Response, reqwest::Error> {
        let submit_timeout = Duration::from_millis(DEFAULT_SUBMIT_TIMEOUT_MILLIS);
        let (client, timeout) = match endpoint {
            BuilderPost::Bid(timeout) => (&self.client, timeout),
            BuilderPost::Preferences => (&self.client, submit_timeout),
            BuilderPost::SignedBlock => (&self.no_redirect_client, submit_timeout),
        };
        let post = || {
            client
                .post(url.clone())
                .header(CONSENSUS_VERSION_HEADER, fork.to_string())
        };
        let send = |request: RequestBuilder, remaining| {
            let request = match endpoint {
                BuilderPost::Bid(_) => {
                    request.headers(self.compute_get_execution_payload_bid_headers(remaining))
                }
                _ => request,
            };
            request.timeout(remaining).send()
        };

        if self.disable_ssz {
            return send(post().json(body), timeout).await;
        }
        let request = post()
            .header(CONTENT_TYPE, SSZ_CONTENT_TYPE_HEADER)
            .body(body.as_ssz_bytes());
        let started = Instant::now();
        let response = send(request, timeout).await?;
        if response.status() != StatusCode::UNSUPPORTED_MEDIA_TYPE || started.elapsed() >= timeout {
            return Ok(response);
        }

        let retry = post().json(body);
        let remaining = timeout.saturating_sub(started.elapsed());
        if remaining.is_zero() {
            return Ok(response);
        }
        drop(response);
        send(retry, remaining).await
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
    /// `timeout` bounds both attempts and is sent to the builder as `X-Timeout-Ms`. A retry
    /// carries the remaining budget and a fresh `Date-Milliseconds` timestamp.
    ///
    /// The `SignedRequestAuth` body is required by the builder spec (a builder returns 400 if it
    /// is missing), and `RequestAuth` is fork-versioned, so the `Eth-Consensus-Version` header is
    /// required too. The response is negotiated via `Accept` and decoded according to its
    /// `Content-Type`.
    #[allow(clippy::too_many_arguments)]
    pub async fn get_execution_payload_bid<E: EthSpec>(
        &self,
        builder_url: &SensitiveUrl,
        slot: Slot,
        executed_ancestor_hash: ExecutionBlockHash,
        parent_root: Hash256,
        proposer_pubkey: &impl std::fmt::Display,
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

        let response = self
            .post_ssz_with_json_fallback(
                BuilderPost::Bid(timeout),
                path,
                fork_name,
                signed_request_auth,
            )
            .await?;
        let response = ok_or_error(response).await?;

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
    /// `Eth-Consensus-Version` header (builder-specs #165).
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

        let response = self
            .post_ssz_with_json_fallback(BuilderPost::Preferences, path, fork_name, preferences)
            .await?;
        let response = success_or_error(response).await?;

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
    /// Sent via [`Self::no_redirect_client`]: `builder_url` is wire input (`Eth-Builder-Url`), and
    /// the spec forbids following redirects on this request. A redirect response is an error.
    pub async fn submit_signed_beacon_block<E: EthSpec>(
        &self,
        builder_url: &SensitiveUrl,
        block: &SignedBeaconBlock<E>,
    ) -> Result<(), Error> {
        let mut path = builder_url.expose_full().clone();

        path.path_segments_mut()
            .map_err(|()| Error::InvalidUrl(builder_url.clone()))?
            .push("eth")
            .push("v1")
            .push("builder")
            .push("beacon_blocks");

        let response = self
            .post_ssz_with_json_fallback(
                BuilderPost::SignedBlock,
                path,
                block.fork_name_unchecked(),
                block,
            )
            .await?;
        let response = success_or_error(response).await?;

        if response.status() == StatusCode::ACCEPTED {
            Ok(())
        } else {
            // ACCEPTED is the only valid status code response
            Err(Error::StatusCode(response.status()))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use arbitrary::Arbitrary;
    use eth2::types::beacon_response::EmptyMetadata;
    use eth2::types::{ForkName, SignedExecutionPayloadBid, SignedExecutionPayloadBidBase, Spec};
    use eth2::{CONTENT_TYPE_HEADER, JSON_CONTENT_TYPE_HEADER, SSZ_CONTENT_TYPE_HEADER};
    use mockito::{Matcher, Server, ServerGuard};
    use std::str::FromStr;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicU64, Ordering};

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
            data: SignedExecutionPayloadBidBase::empty().into(),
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
        request_bid_with(&client_for(), &builder_url(server), DEFAULT_BID_TIMEOUT)
            .await
            .expect("bid request should succeed")
    }

    async fn request_bid_with(
        client: &BuilderHttpClient,
        url: &SensitiveUrl,
        timeout: Duration,
    ) -> Result<Option<SignedExecutionPayloadBid<E>>, Error> {
        client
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
        assert_eq!(bid, SignedExecutionPayloadBidBase::empty().into());
    }

    #[tokio::test]
    async fn get_execution_payload_bid_ssz() {
        let mut server = Server::new_async().await;
        mock_bid(&mut server, ContentType::Ssz);
        let bid = request_bid(&server).await.expect("should have a bid");
        assert_eq!(bid, SignedExecutionPayloadBidBase::empty().into());
    }

    #[tokio::test]
    async fn submit_builder_preferences_uses_json_after_415_or_when_disabled() {
        let mut u = types::test_utils::test_unstructured();
        let preferences = BuilderPreferencesRequest::arbitrary(&mut u).unwrap();

        for disable_ssz in [false, true] {
            let mut server = Server::new_async().await;
            let path = format!(
                "/eth/v1/builder/builder_preferences/{}",
                PublicKeyBytes::empty().as_hex_string()
            );
            let ssz = server
                .mock("POST", path.as_str())
                .match_header(CONSENSUS_VERSION_HEADER, "gloas")
                .match_header(CONTENT_TYPE_HEADER, SSZ_CONTENT_TYPE_HEADER)
                .match_body(preferences.as_ssz_bytes())
                .with_status(415)
                .expect(usize::from(!disable_ssz))
                .create();
            let json = server
                .mock("POST", path.as_str())
                .match_header(CONSENSUS_VERSION_HEADER, "gloas")
                .match_header(CONTENT_TYPE_HEADER, JSON_CONTENT_TYPE_HEADER)
                .match_body(Matcher::Json(serde_json::to_value(&preferences).unwrap()))
                .with_status(202)
                .create();

            BuilderHttpClient::new(None, disable_ssz)
                .unwrap()
                .submit_builder_preferences(
                    &builder_url(&server),
                    &PublicKeyBytes::empty(),
                    &preferences,
                    ForkName::Gloas,
                )
                .await
                .expect("preferences should be accepted");
            ssz.assert_async().await;
            json.assert_async().await;
        }
    }

    /// The bid request must carry the spec-required headers: `Eth-Consensus-Version` (fork of the
    /// auth body), `Date-Milliseconds` + `X-Timeout-Ms` (timing), an SSZ `Content-Type` for the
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
            .match_header(CONTENT_TYPE_HEADER, SSZ_CONTENT_TYPE_HEADER)
            .match_body(signed_request_auth().as_ssz_bytes())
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

        let result = request_bid_with(
            &client_for(),
            &builder_url(&server),
            Duration::from_millis(750),
        )
        .await
        .expect("bid request should succeed");
        assert!(result.is_none());
        mock.assert_async().await;
    }

    #[tokio::test]
    async fn bid_request_json_retry_uses_remaining_timeout() {
        let mut server = Server::new_async().await;
        let path = Matcher::Regex(r"^/eth/v1/builder/execution_payload_bid/.+$".to_string());
        let first_date = Arc::new(AtomicU64::new(0));
        let date_on_first_attempt = first_date.clone();
        let ssz = server
            .mock("POST", path.clone())
            .match_header(CONTENT_TYPE_HEADER, SSZ_CONTENT_TYPE_HEADER)
            .match_header(X_TIMEOUT_MS, "700")
            .match_body(signed_request_auth().as_ssz_bytes())
            .with_status_code_from_request(move |request| {
                date_on_first_attempt.store(
                    request.headers()[DATE_MILLISECONDS]
                        .to_str()
                        .unwrap()
                        .parse()
                        .unwrap(),
                    Ordering::Relaxed,
                );
                std::thread::sleep(Duration::from_millis(250));
                415
            })
            .create();
        let json = server
            .mock("POST", path)
            .match_header(CONTENT_TYPE_HEADER, JSON_CONTENT_TYPE_HEADER)
            .match_header(CONSENSUS_VERSION_HEADER, "gloas")
            .match_header(ACCEPT, PREFERENCE_ACCEPT_VALUE)
            .match_body(Matcher::Json(
                serde_json::to_value(signed_request_auth()).unwrap(),
            ))
            .match_request(move |request| {
                let timeout: u64 = request.headers()[X_TIMEOUT_MS]
                    .to_str()
                    .unwrap()
                    .parse()
                    .unwrap();
                let date: u64 = request.headers()[DATE_MILLISECONDS]
                    .to_str()
                    .unwrap()
                    .parse()
                    .unwrap();
                (1..=450).contains(&timeout) && date > first_date.load(Ordering::Relaxed)
            })
            .with_status_code_from_request(|_| {
                // A fresh 700 ms timeout would let this response through.
                std::thread::sleep(Duration::from_millis(550));
                204
            })
            .create();

        let result = request_bid_with(
            &client_for(),
            &builder_url(&server),
            Duration::from_millis(700),
        )
        .await;
        assert!(
            matches!(&result, Err(Error::Reqwest(e)) if e.inner().is_timeout()),
            "{result:?}"
        );
        ssz.assert_async().await;
        json.assert_async().await;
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

        let client = client_for();
        let result = tokio::time::timeout(
            Duration::from_millis(250),
            request_bid_with(&client, &url, Duration::from_millis(50)),
        )
        .await
        .expect("bid request should time out at its 50 ms timeout");
        assert!(
            matches!(&result, Err(Error::Reqwest(e)) if e.inner().is_timeout()),
            "expected a timeout, got {result:?}"
        );
    }

    #[tokio::test]
    async fn bid_request_uses_json_after_415_or_when_disabled() {
        let path = Matcher::Regex(r"^/eth/v1/builder/execution_payload_bid/.+$".to_string());
        for (disable_ssz, accept) in [(false, PREFERENCE_ACCEPT_VALUE), (true, JSON_ACCEPT_VALUE)] {
            let mut server = Server::new_async().await;
            let ssz = server
                .mock("POST", path.clone())
                .match_header(ACCEPT, PREFERENCE_ACCEPT_VALUE)
                .match_header(CONTENT_TYPE_HEADER, SSZ_CONTENT_TYPE_HEADER)
                .match_body(signed_request_auth().as_ssz_bytes())
                .with_status(415)
                .expect(usize::from(!disable_ssz))
                .create();
            let json = server
                .mock("POST", path.clone())
                .match_header(ACCEPT, accept)
                .match_header(CONSENSUS_VERSION_HEADER, "gloas")
                .match_header(CONTENT_TYPE_HEADER, JSON_CONTENT_TYPE_HEADER)
                .match_body(Matcher::Json(
                    serde_json::to_value(signed_request_auth()).unwrap(),
                ))
                .with_status(204)
                .create();

            let result = request_bid_with(
                &BuilderHttpClient::new(None, disable_ssz).unwrap(),
                &builder_url(&server),
                DEFAULT_BID_TIMEOUT,
            )
            .await
            .expect("bid request should succeed");
            assert!(result.is_none());
            ssz.assert_async().await;
            json.assert_async().await;
        }
    }

    /// The preferences submission must carry `Eth-Consensus-Version` (the body is fork-versioned)
    /// and an SSZ `Content-Type`.
    #[tokio::test]
    async fn submit_builder_preferences_sends_expected_headers() {
        let mut server = Server::new_async().await;
        let mut u = types::test_utils::test_unstructured();
        let preferences = BuilderPreferencesRequest::arbitrary(&mut u).unwrap();
        let mock = server
            .mock(
                "POST",
                Matcher::Regex(r"^/eth/v1/builder/builder_preferences/.+$".to_string()),
            )
            .match_header(CONSENSUS_VERSION_HEADER, "gloas")
            .match_header(CONTENT_TYPE_HEADER, SSZ_CONTENT_TYPE_HEADER)
            .match_body(preferences.as_ssz_bytes())
            .with_status(202)
            .create();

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

    #[tokio::test]
    async fn get_execution_payload_bid_rejects_invalid_fork() {
        let mut server = Server::new_async().await;
        mock_bid(&mut server, ContentType::Json);
        let json = server
            .mock(
                "POST",
                Matcher::Regex(r"^/eth/v1/builder/execution_payload_bid/.+$".to_string()),
            )
            .match_header(CONTENT_TYPE_HEADER, JSON_CONTENT_TYPE_HEADER)
            .expect(0)
            .create();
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
        json.assert_async().await;
    }
}
