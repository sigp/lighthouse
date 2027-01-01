use crate::bid_streams::{StreamBid, StreamFallback};
use crate::builder_http_client::DEFAULT_GET_EXECUTION_PAYLOAD_BID_TIMEOUT_MILLIS;
use crate::metrics;
use crate::{BidStreams, BuilderHttpClient, Error as BuilderClientError};
use bls::PublicKeyBytes;
use eth2::types::{
    BuilderEntry, BuilderPreferenceEntry, BuilderPreferences, BuilderPreferencesRequest,
    BuilderPubkeys, BuilderUrl, EthSpec, ExecutionBlockHash, ForkName, Hash256, SignedBeaconBlock,
    SignedExecutionPayloadBid, Slot,
};
use futures::future::join_all;
use parking_lot::Mutex;
use reqwest::StatusCode;
use sensitive_url::SensitiveUrl;
use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::fmt::Display;
use std::future::Future;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tracing::{debug, warn};

/// Bound on stored `(slot, url)` warmup pairs, across all slots.
const MAX_STORED_WARMUP_URLS: usize = 8192;

/// A validated direct builder bid, with the provenance and per-builder policy needed to turn it into
/// a selection candidate.
///
/// The per-builder `min_bid` / `max_execution_payment` / `builder_boost_factor` are carried up as-is;
/// this crate applies no bid math (the `min_bid` floor and the boost are proposer policy resolved on
/// the beacon-chain side).
#[derive(Clone)]
pub struct DirectBid<E: EthSpec> {
    /// The signed bid returned by the builder.
    pub signed_bid: Arc<SignedExecutionPayloadBid<E>>,
    /// URL of the builder that returned this bid, so a winning block can be forwarded to it via
    /// `submitSignedBeaconBlock` (echoed to the beacon node as `Eth-Builder-Url`).
    pub builder_url: SensitiveUrl,
    /// The proposer's `max_execution_payment` cap for this builder, from its `BuilderEntry`.
    pub max_execution_payment: u64,
    /// The proposer's `builder_boost_factor` for this builder, from its `BuilderEntry`.
    pub builder_boost_factor: u64,
    /// The proposer's `min_bid` acceptance floor (gwei) for this builder, from its `BuilderEntry`.
    pub min_bid: u64,
}

/// The per-proposal parameters used to address each `getExecutionPayloadBid` request.
///
/// Validation of returned bids is performed entirely by the caller's `validate` callback (which has
/// the beacon-chain state), so this only carries what's needed to build the request.
#[derive(Clone)]
pub struct BidRequestContext {
    pub slot: Slot,
    /// The latest executed ancestor's payload hash (the parent's payload when building on FULL,
    /// otherwise the payload the parent built on). Sent as the builder API's `parent_hash` path
    /// parameter, and the hash a returned bid must name as its `parent_block_hash`.
    pub executed_ancestor_hash: ExecutionBlockHash,
    pub parent_root: Hash256,
    pub proposer_pubkey: PublicKeyBytes,
    /// The active consensus version at `slot`, sent as the required `Eth-Consensus-Version`
    /// header on each bid request.
    pub fork_name: ForkName,
}

impl BidRequestContext {
    /// Whether `other` builds on the same parent block and execution payload.
    pub(crate) fn same_parent_as(&self, other: &Self) -> bool {
        self.executed_ancestor_hash == other.executed_ancestor_hash
            && self.parent_root == other.parent_root
    }
}

/// Orchestrates direct builder bid requests.
///
/// Fans `getExecutionPayloadBid` out to the builders a proposer configured and returns the validated
/// bids for the block producer to rank against the local and gossip payloads. With bid streams
/// enabled, an entry's stream bid can stand in for the request (see [`BidStreams`]).
pub struct Builders<E: EthSpec> {
    client: Arc<BuilderHttpClient>,
    bid_streams: Option<Arc<BidStreams<E>>>,
    /// Longest wait for a bid request, also sent to the builder as `X-Timeout-Ms`. The bid deadline
    /// can shorten it.
    bid_timeout: Duration,
    /// Unique builder URLs to warm for each proposal slot, keyed by slot.
    warmup_urls: Mutex<BTreeMap<Slot, HashSet<BuilderUrl>>>,
}

/// A single failed builder-preference submission, identified by its position in the submitted list.
pub struct SubmissionFailure {
    /// Index of the failing entry in the submitted list.
    pub index: usize,
    /// Why the submission failed.
    pub error: BuilderClientError,
}

impl<E: EthSpec> Builders<E> {
    pub fn new(client: Arc<BuilderHttpClient>) -> Self {
        Self {
            client,
            bid_streams: None,
            bid_timeout: Duration::from_millis(DEFAULT_GET_EXECUTION_PAYLOAD_BID_TIMEOUT_MILLIS),
            warmup_urls: Mutex::new(BTreeMap::new()),
        }
    }

    /// Defaults to `DEFAULT_GET_EXECUTION_PAYLOAD_BID_TIMEOUT_MILLIS`.
    pub fn with_bid_timeout(mut self, bid_timeout: Duration) -> Self {
        self.bid_timeout = bid_timeout;
        self
    }

    /// Use `bid_streams` for the entries that have a stream bid at block production.
    pub fn with_bid_streams(mut self, bid_streams: Arc<BidStreams<E>>) -> Self {
        self.bid_streams = Some(bid_streams);
        self
    }

    /// The bid streams, when enabled.
    pub fn bid_streams(&self) -> Option<&BidStreams<E>> {
        self.bid_streams.as_deref()
    }

    /// Forward a signed beacon block to the builder that won this slot's bid, via
    /// `submitSignedBeaconBlock`.
    ///
    /// Submitted as JSON: the builder's SSZ preference from bid time isn't carried across the
    /// `Eth-Builder-Url` header round-trip, and builders must accept JSON.
    pub async fn forward_signed_block(
        &self,
        builder_url: &SensitiveUrl,
        block: &SignedBeaconBlock<E>,
    ) -> Result<(), BuilderClientError> {
        self.client
            .submit_signed_beacon_block(builder_url, block, false)
            .await
    }

    /// Request bids from every builder in `entries` concurrently, validate them, and return the
    /// valid ones.
    ///
    /// Every entry is a bid request to its `url`, which beacon-APIs #630 requires (a zero-length url
    /// is invalid); an entry whose `url` is empty, malformed, or not http(s) can't be requested and
    /// is skipped. One request is made **per entry** — several entries MAY share a `url` with
    /// different `auth`, so requests are not de-duplicated by URL (#630 forbids two entries sharing
    /// both a `url` and their `auth`'s `data`).
    ///
    /// Each builder runs in its own pipeline — request, then the producer-supplied `validate`
    /// callback, which performs *all* bid validation against the block producer's advanced beacon
    /// state (consensus consistency, builder eligibility, collateral, and the BLS signature). The
    /// entry's `builder_pubkeys` filter (empty accepts any builder) is passed to `validate` so it
    /// can enforce that the bid is signed by one of the expected builders — the state and signing
    /// domain that check needs live on the producer side, not here. The per-builder `min_bid` floor
    /// is likewise a proposer policy applied by the caller (see `DirectBid::min_bid`), not here. These
    /// pipelines run
    /// **concurrently across builders**, so a slow builder or an expensive validation for one bid
    /// does not hold up the others. A failure, timeout, empty (204) response, or validation error
    /// for one builder is isolated: it is logged and that bid is skipped.
    ///
    /// With bid streams enabled, an entry's bid comes from its stream or a request, as described
    /// in [`crate::bid_streams`], and the proposal's streams are closed.
    ///
    /// `bid_deadline` is when every bid request must have ended. Each request waits for the bid
    /// timeout or until `bid_deadline`, whichever is sooner, and sends that wait as
    /// `X-Timeout-Ms`. A request that would start at or after `bid_deadline` is not sent, and that
    /// builder gives no bid. The deadline bounds the request only, not the validation after it.
    /// With `None`, each request waits for the bid timeout.
    ///
    /// Returns every bid that passed validation; the block producer turns each into a selection
    /// candidate and ranks them.
    pub async fn request_and_validate_bids<F, Fut, Err>(
        &self,
        ctx: &BidRequestContext,
        entries: &[BuilderEntry],
        bid_deadline: Option<Instant>,
        validate: F,
    ) -> Vec<DirectBid<E>>
    where
        F: Fn(Arc<SignedExecutionPayloadBid<E>>, BuilderPubkeys) -> Fut,
        Fut: Future<Output = Result<(), Err>>,
        Err: Display,
    {
        // Resolve each entry to a `(resolved_url, entry)` target. Every entry must carry a valid url
        // (#630); one that's empty, malformed, or non-http(s) can't be requested and is skipped. One
        // request is made per entry (no URL de-duplication).
        let mut targets = Vec::new();
        for entry in entries {
            let url = match entry.url.to_sensitive_url() {
                Ok(url) => url,
                Err(e) => {
                    warn!(error = ?e, "Skipping builder entry with a malformed URL");
                    continue;
                }
            };
            if !matches!(url.expose_full().scheme(), "http" | "https") {
                warn!(url = ?url, "Skipping builder entry with an unsupported URL scheme");
                continue;
            }
            targets.push((url, entry));
        }

        // Block production either uses the stream bids or requests over HTTP, so the streams
        // have nothing left to do: taking the bids closes them.
        let stream_bids: Vec<_> = match self.bid_streams.as_deref() {
            Some(bid_streams) => bid_streams
                .take_bids(ctx, targets.iter().map(|(_, entry)| *entry))
                .into_iter()
                .map(Some)
                .collect(),
            None => targets.iter().map(|_| None).collect(),
        };

        // Run one pipeline per builder and let them run concurrently across builders. Each
        // request carries its own timeout, so a slow builder cannot delay the others.
        let pipelines = targets
            .iter()
            .zip(stream_bids)
            .map(|((url, entry), stream_bid)| {
                self.bid_for_entry(ctx, url, entry, stream_bid, bid_deadline, &validate)
            });
        join_all(pipelines).await.into_iter().flatten().collect()
    }

    /// One entry's bid: its stream bid or a request, as described in [`crate::bid_streams`].
    /// `stream_bid` is `None` without bid streams.
    async fn bid_for_entry<F, Fut, Err>(
        &self,
        ctx: &BidRequestContext,
        url: &SensitiveUrl,
        entry: &BuilderEntry,
        stream_bid: Option<Result<StreamBid, StreamFallback>>,
        bid_deadline: Option<Instant>,
        validate: &F,
    ) -> Option<DirectBid<E>>
    where
        F: Fn(Arc<SignedExecutionPayloadBid<E>>, BuilderPubkeys) -> Fut,
        Fut: Future<Output = Result<(), Err>>,
        Err: Display,
    {
        let (Some(bid_streams), Some(stream_bid)) = (self.bid_streams.as_deref(), stream_bid)
        else {
            return self
                .request_bid(ctx, url, entry, bid_deadline, validate)
                .await;
        };
        match stream_bid {
            Ok(stream_bid) => {
                match validate_stream_bid(bid_streams, ctx, url, entry, stream_bid, validate).await
                {
                    Ok(direct_bid) => return Some(direct_bid),
                    Err(error) => {
                        warn!(url = ?url, %error, "Streamed builder bid failed validation");
                        record_fallback(url, StreamFallback::InvalidBid);
                    }
                }
            }
            Err(StreamFallback::NoBid) => {
                record_fallback(url, StreamFallback::NoBid);
                return None;
            }
            Err(fallback) => record_fallback(url, fallback),
        }
        self.request_bid(ctx, url, entry, bid_deadline, validate)
            .await
    }

    /// Request a bid from the entry's builder and validate it. The request is not sent once
    /// `bid_deadline` has passed.
    async fn request_bid<F, Fut, Err>(
        &self,
        ctx: &BidRequestContext,
        url: &SensitiveUrl,
        entry: &BuilderEntry,
        bid_deadline: Option<Instant>,
        validate: &F,
    ) -> Option<DirectBid<E>>
    where
        F: Fn(Arc<SignedExecutionPayloadBid<E>>, BuilderPubkeys) -> Fut,
        Fut: Future<Output = Result<(), Err>>,
        Err: Display,
    {
        let Some(timeout) = self.bid_request_timeout(bid_deadline) else {
            warn!(url = ?url, slot = %ctx.slot, "Skipping builder bid request past the bid deadline");
            metrics::inc_counter(&metrics::BUILDER_BID_REQUESTS_PAST_DEADLINE);
            return None;
        };
        let response = self
            .client
            .get_execution_payload_bid::<E>(
                url,
                ctx.slot,
                ctx.executed_ancestor_hash,
                ctx.parent_root,
                &ctx.proposer_pubkey,
                &entry.auth,
                ctx.fork_name,
                timeout,
            )
            .await;

        match response {
            Ok(Some(bid)) => validate_bid(url, entry, Arc::new(bid), "http", validate)
                .await
                .inspect_err(|error| {
                    warn!(url = ?url, %error, "Builder bid failed validation");
                })
                .ok(),
            Ok(None) => {
                debug!(url = ?url, "Builder returned no bid");
                None
            }
            Err(error) => {
                warn!(url = ?url, error = %error, "Builder bid request failed");
                None
            }
        }
    }

    /// The wait for a bid request sent now: the bid timeout, cut to whole milliseconds left before
    /// `bid_deadline`. `None` when less than a millisecond is left.
    fn bid_request_timeout(&self, bid_deadline: Option<Instant>) -> Option<Duration> {
        let Some(bid_deadline) = bid_deadline else {
            return Some(self.bid_timeout);
        };
        let left = Duration::from_millis(
            bid_deadline
                .saturating_duration_since(Instant::now())
                .as_millis() as u64,
        );
        (!left.is_zero()).then(|| self.bid_timeout.min(left))
    }

    /// Submit a proposer's builder preferences to each entry's builder, concurrently and
    /// best-effort.
    ///
    /// One submission is made per entry — entries are **not** de-duplicated by URL, since
    /// beacon-APIs #630 allows several entries to share a `url`. Each submission is isolated: a
    /// malformed URL or a failed request is recorded against that entry's index and never aborts the
    /// others. The submissions run **concurrently**, so a slow builder cannot delay the rest.
    ///
    /// Returns `Ok(())` when every entry was submitted, or the per-entry [`SubmissionFailure`]s by
    /// index.
    pub async fn submit_builder_preferences(
        &self,
        entries: Vec<BuilderPreferenceEntry>,
        fork_name: ForkName,
    ) -> Result<(), Vec<SubmissionFailure>> {
        let client = &self.client;
        let submissions = entries
            .into_iter()
            .enumerate()
            .map(|(index, entry)| async move {
                let url = entry
                    .url
                    .to_sensitive_url()
                    .map_err(|e| SubmissionFailure {
                        index,
                        error: e.into(),
                    })?;
                let request = BuilderPreferencesRequest::new(
                    BuilderPreferences {
                        max_execution_payment: entry.max_execution_payment,
                    },
                    entry.auth,
                );
                client
                    .submit_builder_preferences(&url, &entry.proposer_pubkey, &request, fork_name)
                    .await
                    .map_err(|error| SubmissionFailure { index, error })
            });

        let failures: Vec<SubmissionFailure> = join_all(submissions)
            .await
            .into_iter()
            .filter_map(Result::err)
            .collect();

        if failures.is_empty() {
            Ok(())
        } else {
            Err(failures)
        }
    }

    /// Store unique builder URLs from `builder_preferences` for proposals in
    /// `current_slot..=max_slot`. Slots before `current_slot` are pruned. Malformed or non-`http(s)`
    /// URLs are skipped. Storage is bounded to [`MAX_STORED_WARMUP_URLS`] `(slot, url)` pairs.
    ///
    /// Returns the slots that have at least one URL from these entries, including URLs already
    /// stored.
    pub fn store_warmup_urls(
        &self,
        entries: &[BuilderPreferenceEntry],
        current_slot: Slot,
        max_slot: Slot,
    ) -> Vec<Slot> {
        let mut warmup_urls = self.warmup_urls.lock();
        prune_warmup_urls_locked(&mut warmup_urls, current_slot);

        let mut total: usize = warmup_urls.values().map(HashSet::len).sum();
        let mut stored_slots = BTreeSet::new();
        let mut skipped = 0;

        for entry in entries {
            let slot = entry.auth.message.slot;
            if slot < current_slot || slot > max_slot {
                skipped += 1;
                continue;
            }
            let Some(url) = warmup_builder_url(&entry.url) else {
                skipped += 1;
                continue;
            };
            let slot_urls = warmup_urls.entry(slot).or_default();
            if slot_urls.contains(&url) {
                stored_slots.insert(slot);
                continue;
            }
            if total >= MAX_STORED_WARMUP_URLS {
                skipped += 1;
                continue;
            }
            slot_urls.insert(url);
            total += 1;
            stored_slots.insert(slot);
        }

        if skipped > 0 {
            debug!(
                stored_slots = stored_slots.len(),
                received = entries.len(),
                skipped,
                %current_slot,
                "Ignored builder warmup URLs outside the stored slot range, with an unusable URL, \
                 or above the storage limit"
            );
        }

        stored_slots.into_iter().collect()
    }

    /// Unique builder URLs stored for `slot`.
    pub fn warmup_urls_for_slot(&self, slot: Slot) -> Vec<BuilderUrl> {
        self.warmup_urls
            .lock()
            .get(&slot)
            .map(|urls| urls.iter().cloned().collect())
            .unwrap_or_default()
    }

    /// Drop warmup URLs for slots before `current_slot`.
    pub fn prune_warmup_urls(&self, current_slot: Slot) {
        prune_warmup_urls_locked(&mut self.warmup_urls.lock(), current_slot);
    }

    /// Ping `GET /eth/v1/builder/status` for every unique URL stored for `slot`.
    ///
    /// Failures are logged and ignored. A completed exchange, including a non-200, leaves a
    /// connection the later bid request can reuse.
    pub async fn warm_builders_for_slot(&self, slot: Slot, timeout: Duration) {
        let urls = self.warmup_urls_for_slot(slot);
        if urls.is_empty() {
            return;
        }

        let pings = urls.into_iter().map(|builder_url| {
            let client = self.client.clone();
            async move {
                let Ok(url) = builder_url.to_sensitive_url() else {
                    warn!(url = %builder_url, %slot, "Skipping builder warmup for a malformed URL");
                    return;
                };
                match client.get_builder_status(&url, timeout).await {
                    Ok(status) => {
                        let outcome = if status == StatusCode::OK {
                            "success"
                        } else {
                            "http_error"
                        };
                        metrics::inc_counter_vec(&metrics::BUILDER_STATUS_CHECKS, &[outcome]);
                        debug!(url = ?url, %status, %slot, "Warmed builder connection");
                    }
                    Err(error) => {
                        metrics::inc_counter_vec(
                            &metrics::BUILDER_STATUS_CHECKS,
                            &["transport_error"],
                        );
                        warn!(url = ?url, error = %error, %slot, "Builder connection warmup failed");
                    }
                }
            }
        });
        join_all(pings).await;
    }
}

fn prune_warmup_urls_locked(
    warmup_urls: &mut BTreeMap<Slot, HashSet<BuilderUrl>>,
    current_slot: Slot,
) {
    *warmup_urls = warmup_urls.split_off(&current_slot);
}

/// Parse `builder_url` and accept it only if it can be requested over `http` or `https`.
fn warmup_builder_url(builder_url: &BuilderUrl) -> Option<BuilderUrl> {
    let url = builder_url.to_sensitive_url().ok()?;
    matches!(url.expose_full().scheme(), "http" | "https").then(|| builder_url.clone())
}

/// Validate `signed_bid` as the entry's bid, counting its `source` when it passes.
async fn validate_bid<E, F, Fut, Err>(
    url: &SensitiveUrl,
    entry: &BuilderEntry,
    signed_bid: Arc<SignedExecutionPayloadBid<E>>,
    source: &'static str,
    validate: &F,
) -> Result<DirectBid<E>, Err>
where
    E: EthSpec,
    F: Fn(Arc<SignedExecutionPayloadBid<E>>, BuilderPubkeys) -> Fut,
    Fut: Future<Output = Result<(), Err>>,
{
    validate(signed_bid.clone(), entry.builder_pubkeys.clone()).await?;
    metrics::inc_counter_vec(&metrics::BUILDER_BID_SOURCE, &[source]);
    Ok(DirectBid {
        signed_bid,
        builder_url: url.clone(),
        max_execution_payment: entry.max_execution_payment,
        builder_boost_factor: entry.builder_boost_factor,
        min_bid: entry.min_bid,
    })
}

/// Decode and validate a stream bid, observing its age when it passes.
async fn validate_stream_bid<E, F, Fut, Err>(
    bid_streams: &BidStreams<E>,
    ctx: &BidRequestContext,
    url: &SensitiveUrl,
    entry: &BuilderEntry,
    stream_bid: StreamBid,
    validate: &F,
) -> Result<DirectBid<E>, String>
where
    E: EthSpec,
    F: Fn(Arc<SignedExecutionPayloadBid<E>>, BuilderPubkeys) -> Fut,
    Fut: Future<Output = Result<(), Err>>,
    Err: Display,
{
    let signed_bid = bid_streams
        .decode_bid(stream_bid.bid_ssz, ctx.fork_name)
        .await?;
    let direct_bid = validate_bid(url, entry, signed_bid, "stream", validate)
        .await
        .map_err(|error| error.to_string())?;
    metrics::observe_duration(
        &metrics::BUILDER_BID_STREAM_BID_AGE,
        stream_bid.received_at.elapsed(),
    );
    Ok(direct_bid)
}

fn record_fallback(url: &SensitiveUrl, fallback: StreamFallback) {
    debug!(url = ?url, reason = fallback.as_str(), "No usable builder stream bid");
    metrics::inc_counter_vec(&metrics::BUILDER_BID_STREAM_FALLBACKS, &[fallback.as_str()]);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::builder_http_client::X_TIMEOUT_MS;
    use bls::Signature;
    use eth2::types::beacon_response::EmptyMetadata;
    use eth2::types::{
        BuilderPreferenceEntry, ExecutionPayloadBid, ForkName, ForkVersionedResponse, RequestAuth,
        RequestAuthData, SignedExecutionPayloadBid, SignedRequestAuth, Spec,
    };
    use eth2::{CONSENSUS_VERSION_HEADER, CONTENT_TYPE_HEADER, JSON_CONTENT_TYPE_HEADER};
    use mockito::{Matcher, Mock, Server, ServerGuard};
    use std::collections::HashSet;

    type E = Spec;

    const BID_PATH: &str = r"^/eth/v1/builder/execution_payload_bid/.+$";

    fn entry(url: &str, max_execution_payment: u64) -> BuilderEntry {
        BuilderEntry {
            url: url.parse().unwrap(),
            auth: SignedRequestAuth {
                message: RequestAuth {
                    data: RequestAuthData::new(url.as_bytes().to_vec()).unwrap(),
                    slot: Slot::new(1),
                },
                signature: Signature::empty(),
            },
            builder_pubkeys: BuilderPubkeys::default(),
            max_execution_payment,
            min_bid: 0,
            builder_boost_factor: 100,
        }
    }

    fn bid_body(value: u64) -> String {
        let body = ForkVersionedResponse {
            version: ForkName::Gloas,
            metadata: EmptyMetadata {},
            data: SignedExecutionPayloadBid::<E> {
                message: ExecutionPayloadBid {
                    slot: Slot::new(1),
                    parent_block_hash: ExecutionBlockHash::zero(),
                    parent_block_root: Hash256::ZERO,
                    value,
                    ..ExecutionPayloadBid::default()
                },
                signature: Signature::empty(),
            },
        };
        serde_json::to_string(&body).unwrap()
    }

    /// A bid mock for `server`, not yet created.
    fn bid_mock(server: &mut ServerGuard, value: u64) -> Mock {
        server
            .mock("POST", Matcher::Regex(BID_PATH.to_string()))
            .with_header(CONTENT_TYPE_HEADER, JSON_CONTENT_TYPE_HEADER)
            .with_header(CONSENSUS_VERSION_HEADER, "gloas")
            .with_body(bid_body(value))
            .with_status(200)
    }

    fn mock_bid(server: &mut ServerGuard, value: u64) -> Mock {
        bid_mock(server, value).create()
    }

    fn context() -> BidRequestContext {
        BidRequestContext {
            slot: Slot::new(1),
            executed_ancestor_hash: ExecutionBlockHash::zero(),
            parent_root: Hash256::ZERO,
            proposer_pubkey: PublicKeyBytes::empty(),
            fork_name: ForkName::Gloas,
        }
    }

    fn builders() -> Builders<E> {
        Builders::new(Arc::new(BuilderHttpClient::new(None, false).unwrap()))
    }

    #[tokio::test]
    async fn fans_out_and_returns_all_valid_bids() {
        let mut server_a = Server::new_async().await;
        let mut server_b = Server::new_async().await;
        mock_bid(&mut server_a, 100);
        mock_bid(&mut server_b, 200);

        let builders = builders();
        let entries = vec![entry(&server_a.url(), 1000), entry(&server_b.url(), 1000)];

        let bids: Vec<DirectBid<E>> = builders
            .request_and_validate_bids(&context(), &entries, None, |_bid, _expected| async {
                Ok::<(), String>(())
            })
            .await;
        let mut values: Vec<u64> = bids.iter().map(|b| b.signed_bid.message.value).collect();
        values.sort_unstable();
        assert_eq!(values, vec![100, 200]);
    }

    #[tokio::test]
    async fn skips_invalid_url_entry() {
        let builders = builders();
        // #630 requires a url; an empty one is invalid and can't be requested, so it is skipped.
        let entries = vec![entry("", 1000)];

        let bids: Vec<DirectBid<E>> = builders
            .request_and_validate_bids(&context(), &entries, None, |_bid, _expected| async {
                Ok::<(), String>(())
            })
            .await;
        assert!(bids.is_empty());
    }

    #[tokio::test]
    async fn requests_each_entry_even_when_url_is_shared() {
        let mut server = Server::new_async().await;
        // Two entries share a URL but carry different `auth`, so both are requested (one per entry).
        let mock = mock_bid(&mut server, 100).expect(2);

        let builders = builders();
        let entry_a = entry(&server.url(), 1000);
        let mut entry_b = entry(&server.url(), 1000);
        entry_b.auth.message.slot = Slot::new(2);
        let entries = vec![entry_a, entry_b];

        let bids: Vec<DirectBid<E>> = builders
            .request_and_validate_bids(&context(), &entries, None, |_bid, _expected| async {
                Ok::<(), String>(())
            })
            .await;
        assert_eq!(bids.len(), 2);
        mock.assert();
    }

    #[tokio::test]
    async fn returns_bid_carrying_min_bid_for_the_caller() {
        // The transport layer does not enforce the `min_bid` floor: it returns the bid carrying its
        // entry's `min_bid` for the beacon-chain-side caller to enforce.
        let mut server = Server::new_async().await;
        mock_bid(&mut server, 100);

        let builders = builders();
        let mut entry = entry(&server.url(), 1000);
        entry.min_bid = 500;
        let entries = vec![entry];

        let bids: Vec<DirectBid<E>> = builders
            .request_and_validate_bids(&context(), &entries, None, |_bid, _expected| async {
                Ok::<(), String>(())
            })
            .await;
        assert_eq!(bids.len(), 1);
        assert_eq!(bids[0].min_bid, 500);
    }

    async fn request_with_deadline(
        builders: &Builders<E>,
        entries: &[BuilderEntry],
        bid_deadline: Option<Instant>,
    ) -> Vec<DirectBid<E>> {
        builders
            .request_and_validate_bids(&context(), entries, bid_deadline, |_bid, _expected| async {
                Ok::<(), String>(())
            })
            .await
    }

    /// With the bid deadline further away than the bid timeout, the request waits for the full bid
    /// timeout and sends it as `X-Timeout-Ms`.
    #[tokio::test]
    async fn bid_request_far_from_deadline_uses_full_timeout() {
        let mut server = Server::new_async().await;
        let mock = bid_mock(&mut server, 100)
            .match_header(X_TIMEOUT_MS.as_str(), "400")
            .create();

        let builders = builders().with_bid_timeout(Duration::from_millis(400));
        let deadline = Instant::now() + Duration::from_secs(10);
        let bids =
            request_with_deadline(&builders, &[entry(&server.url(), 1000)], Some(deadline)).await;
        assert_eq!(bids.len(), 1);
        mock.assert_async().await;
    }

    /// With less time left before the bid deadline than the bid timeout, the request waits only
    /// for the time left and sends that as `X-Timeout-Ms`.
    #[tokio::test]
    async fn bid_request_near_deadline_waits_for_time_left() {
        let mut server = Server::new_async().await;
        // Some of the 300 ms left passes before the request is sent.
        let mock = bid_mock(&mut server, 100)
            .match_header(
                X_TIMEOUT_MS.as_str(),
                Matcher::Regex(r"^(2\d\d|300)$".to_string()),
            )
            .create();

        let builders = builders().with_bid_timeout(Duration::from_millis(1000));
        let deadline = Instant::now() + Duration::from_millis(300);
        let bids =
            request_with_deadline(&builders, &[entry(&server.url(), 1000)], Some(deadline)).await;
        assert_eq!(bids.len(), 1);
        mock.assert_async().await;
    }

    /// Past the bid deadline no request is sent to that builder, and it gives no bid.
    #[tokio::test]
    async fn bid_request_past_deadline_is_not_sent() {
        let mut server = Server::new_async().await;
        let mock = bid_mock(&mut server, 100).expect(0).create();

        let builders = builders();
        let bids = request_with_deadline(
            &builders,
            &[entry(&server.url(), 1000)],
            Some(Instant::now()),
        )
        .await;
        assert!(bids.is_empty());
        mock.assert_async().await;
    }

    /// A request that fails or times out at the bid deadline costs only that builder its bid.
    #[tokio::test]
    async fn slow_builder_cut_at_deadline_keeps_other_bids() {
        let mut fast = Server::new_async().await;
        mock_bid(&mut fast, 100);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let slow_url = format!("http://{}", listener.local_addr().unwrap());
        // Hold accepted connections open without ever writing a response.
        let _slow = tokio::spawn(async move {
            let mut connections = vec![];
            while let Ok((stream, _)) = listener.accept().await {
                connections.push(stream);
            }
        });

        let builders = builders().with_bid_timeout(Duration::from_millis(1000));
        let entries = vec![entry(&fast.url(), 1000), entry(&slow_url, 1000)];
        let started = Instant::now();
        let bids = request_with_deadline(
            &builders,
            &entries,
            Some(started + Duration::from_millis(200)),
        )
        .await;
        assert!(
            started.elapsed() < Duration::from_millis(900),
            "the deadline cut the wait"
        );
        assert_eq!(bids.len(), 1);
        assert_eq!(bids[0].signed_bid.message.value, 100);
    }

    #[tokio::test]
    async fn rejects_bid_failing_producer_validation() {
        let mut server = Server::new_async().await;
        mock_bid(&mut server, 100);

        let builders = builders();
        let entries = vec![entry(&server.url(), 1000)];
        // The producer callback rejects the bid (e.g. a failed signature or ineligible builder).
        let bids: Vec<DirectBid<E>> = builders
            .request_and_validate_bids(&context(), &entries, None, |_bid, _expected| async {
                Err::<(), String>("rejected by producer".to_string())
            })
            .await;
        assert!(bids.is_empty());
    }

    fn preference_entry(url: &str, slot: Slot) -> BuilderPreferenceEntry {
        BuilderPreferenceEntry {
            proposer_pubkey: PublicKeyBytes::empty(),
            url: url.parse().unwrap(),
            auth: SignedRequestAuth {
                message: RequestAuth {
                    data: RequestAuthData::new(url.as_bytes().to_vec()).unwrap(),
                    slot,
                },
                signature: Signature::empty(),
            },
            max_execution_payment: 0,
        }
    }

    fn stored_urls(builders: &Builders<E>, slot: Slot) -> HashSet<String> {
        builders
            .warmup_urls_for_slot(slot)
            .into_iter()
            .map(|url| url.to_string())
            .collect()
    }

    fn status_mock(server: &mut ServerGuard, status: usize) -> Mock {
        server
            .mock("GET", "/eth/v1/builder/status")
            .with_status(status)
            .create()
    }

    #[test]
    fn store_warmup_urls_deduplicates_per_slot() {
        let builders = builders();
        let first = preference_entry("https://builder.example", Slot::new(2));
        let mut second = preference_entry("https://builder.example", Slot::new(2));
        second.max_execution_payment = 1;

        let slots = builders.store_warmup_urls(&[first, second], Slot::new(1), Slot::new(10));
        assert_eq!(slots, vec![Slot::new(2)]);
        assert_eq!(
            stored_urls(&builders, Slot::new(2)),
            HashSet::from(["https://builder.example".to_string()])
        );
    }

    #[test]
    fn store_warmup_urls_prunes_past_and_skips_out_of_range_or_non_http() {
        let builders = builders();
        builders.store_warmup_urls(
            &[preference_entry("https://old.example", Slot::new(1))],
            Slot::new(1),
            Slot::new(10),
        );

        let slots = builders.store_warmup_urls(
            &[
                preference_entry("https://keep.example", Slot::new(3)),
                preference_entry("https://past.example", Slot::new(1)),
                preference_entry("https://future.example", Slot::new(11)),
                preference_entry("ftp://builder.example", Slot::new(3)),
            ],
            Slot::new(2),
            Slot::new(10),
        );

        assert_eq!(slots, vec![Slot::new(3)]);
        assert!(stored_urls(&builders, Slot::new(1)).is_empty());
        assert_eq!(
            stored_urls(&builders, Slot::new(3)),
            HashSet::from(["https://keep.example".to_string()])
        );
        assert!(stored_urls(&builders, Slot::new(11)).is_empty());
    }

    #[test]
    fn store_warmup_urls_keeps_more_than_one_proposal_worth_of_urls_in_a_slot() {
        let builders = builders();
        let entries: Vec<_> = (0..65)
            .map(|i| preference_entry(&format!("https://builder-{i}.example"), Slot::new(4)))
            .collect();

        let slots = builders.store_warmup_urls(&entries, Slot::new(1), Slot::new(10));
        assert_eq!(slots, vec![Slot::new(4)]);
        assert_eq!(builders.warmup_urls_for_slot(Slot::new(4)).len(), 65);
    }

    #[test]
    fn store_warmup_urls_honours_the_global_cap() {
        let builders = builders();
        let entries: Vec<_> = (0..MAX_STORED_WARMUP_URLS + 1)
            .map(|i| {
                preference_entry(
                    &format!("https://builder-{i}.example"),
                    Slot::new(1 + (i as u64 / 100)),
                )
            })
            .collect();

        builders.store_warmup_urls(&entries, Slot::new(1), Slot::new(200));
        let stored: usize = (1..=200)
            .map(|slot| builders.warmup_urls_for_slot(Slot::new(slot)).len())
            .sum();
        assert_eq!(stored, MAX_STORED_WARMUP_URLS);

        // Re-storing an already-kept URL still reports its slot after the cap is full.
        let existing = entries.first().unwrap().clone();
        let slots = builders.store_warmup_urls(&[existing], Slot::new(1), Slot::new(200));
        assert_eq!(slots, vec![Slot::new(1)]);
    }

    #[test]
    fn prune_warmup_urls_drops_slots_before_current() {
        let builders = builders();
        builders.store_warmup_urls(
            &[
                preference_entry("https://a.example", Slot::new(2)),
                preference_entry("https://b.example", Slot::new(3)),
            ],
            Slot::new(1),
            Slot::new(10),
        );

        builders.prune_warmup_urls(Slot::new(3));
        assert!(stored_urls(&builders, Slot::new(2)).is_empty());
        assert_eq!(
            stored_urls(&builders, Slot::new(3)),
            HashSet::from(["https://b.example".to_string()])
        );
    }

    #[tokio::test]
    async fn warm_builders_for_slot_pings_every_stored_url() {
        let mut server_a = Server::new_async().await;
        let mut server_b = Server::new_async().await;
        let mock_a = status_mock(&mut server_a, 200).expect(1);
        let mock_b = status_mock(&mut server_b, 200).expect(1);

        let builders = builders();
        builders.store_warmup_urls(
            &[
                preference_entry(&server_a.url(), Slot::new(5)),
                preference_entry(&server_a.url(), Slot::new(5)),
                preference_entry(&server_b.url(), Slot::new(5)),
            ],
            Slot::new(1),
            Slot::new(10),
        );

        builders
            .warm_builders_for_slot(Slot::new(5), Duration::from_millis(500))
            .await;
        mock_a.assert_async().await;
        mock_b.assert_async().await;
    }

    #[tokio::test]
    async fn warm_builders_for_slot_treats_non_success_status_as_completed() {
        let mut server = Server::new_async().await;
        let mock = status_mock(&mut server, 404).expect(1);

        let builders = builders();
        builders.store_warmup_urls(
            &[preference_entry(&server.url(), Slot::new(5))],
            Slot::new(1),
            Slot::new(10),
        );

        builders
            .warm_builders_for_slot(Slot::new(5), Duration::from_millis(500))
            .await;
        mock.assert_async().await;
    }

    #[tokio::test]
    async fn hanging_builder_does_not_stop_other_warmups() {
        let mut fast = Server::new_async().await;
        let mock = status_mock(&mut fast, 200).expect(1);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let slow_url = format!("http://{}", listener.local_addr().unwrap());
        let _slow = tokio::spawn(async move {
            let mut connections = vec![];
            while let Ok((stream, _)) = listener.accept().await {
                connections.push(stream);
            }
        });

        let builders = builders();
        builders.store_warmup_urls(
            &[
                preference_entry(&fast.url(), Slot::new(5)),
                preference_entry(&slow_url, Slot::new(5)),
            ],
            Slot::new(1),
            Slot::new(10),
        );

        let started = Instant::now();
        builders
            .warm_builders_for_slot(Slot::new(5), Duration::from_millis(150))
            .await;
        assert!(
            started.elapsed() < Duration::from_millis(900),
            "the hanging builder was cut by the status timeout"
        );
        mock.assert_async().await;
    }
}
