use crate::BeaconNodeFallback;
use eth2::types::{EventKind, EventTopic, Hash256, SseHead};
use futures::StreamExt;
use slot_clock::SlotClock;
use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::{RwLock, broadcast};
use tokio::time::sleep;
use tracing::{debug, info, warn};
use types::EthSpec;

type CacheHashMap = HashMap<usize, SseHead>;

// This is used to send the index derived from `CandidateBeaconNode` to validator services.
#[derive(Clone, Debug)]
pub struct HeadEvent {
    pub beacon_node_index: usize,
    pub slot: types::Slot,
    pub beacon_block_root: Hash256,
}
// This is used to send a signal when a payload is available to the
// `PayloadAttestationService` for further processing.
#[derive(Debug)]
pub struct PayloadAvailableEvent {
    pub beacon_node_index: usize,
    pub slot: types::Slot,
    pub block_root: Hash256,
}

async fn poll_for_current_slot_head<T: SlotClock>(
    receiver: &mut broadcast::Receiver<HeadEvent>,
    slot_clock: &T,
) -> Option<HeadEvent> {
    loop {
        match receiver.recv().await {
            Ok(head_event) => {
                // A clock read only fails pre-genesis (services start after the genesis
                // wait) or when the system clock is broken, so treat it like a closed
                // channel and disable head monitoring.
                let Some(current_slot) = slot_clock.now() else {
                    warn!("Failed to read slot clock while polling head events");
                    return None;
                };
                if head_event.slot == current_slot {
                    return Some(head_event);
                }
            }
            Err(broadcast::error::RecvError::Lagged(skipped)) => {
                warn!(skipped, "Head monitor channel lagged");
            }
            Err(broadcast::error::RecvError::Closed) => {
                warn!("Head monitor channel closed unexpectedly");
                return None;
            }
        }
    }
}

/// Wait for a head event for the current slot, or until `deadline` has elapsed.
///
/// Returns `None` when the deadline fires. If the head event channel closes, head monitoring
/// is disabled by clearing `head_monitor_rx` and the deadline is awaited as usual.
pub async fn head_event_or_deadline<T: SlotClock>(
    head_monitor_rx: &mut Option<broadcast::Receiver<HeadEvent>>,
    slot_clock: &T,
    deadline: Duration,
) -> Option<HeadEvent> {
    let deadline = sleep(deadline);
    tokio::pin!(deadline);
    if let Some(receiver) = head_monitor_rx {
        tokio::select! {
            _ = &mut deadline => return None,
            event = poll_for_current_slot_head(receiver, slot_clock) => {
                if event.is_some() {
                    return event;
                }
                *head_monitor_rx = None;
            },
        }
    }
    deadline.await;
    None
}

/// Cache to maintain the latest head received from each of the beacon nodes
/// in the `BeaconNodeFallback`.
#[derive(Debug)]
pub struct BeaconHeadCache {
    cache: RwLock<CacheHashMap>,
}

impl BeaconHeadCache {
    /// Creates a new empty beacon head cache.
    pub fn new() -> Self {
        Self {
            cache: RwLock::new(HashMap::new()),
        }
    }

    /// Retrieves the cached head for a specific beacon node.
    /// Returns `None` if no head has been cached for that node yet.
    pub async fn get(&self, beacon_node_index: usize) -> Option<SseHead> {
        self.cache.read().await.get(&beacon_node_index).cloned()
    }

    pub(crate) async fn head_at_slot(&self, slot: types::Slot) -> Option<HeadEvent> {
        self.cache
            .read()
            .await
            .iter()
            .filter(|(_, head)| head.slot == slot && !head.execution_optimistic)
            .min_by_key(|(index, _)| **index)
            .map(|(&beacon_node_index, head)| HeadEvent {
                beacon_node_index,
                slot,
                beacon_block_root: head.block,
            })
    }

    /// Stores or updates the head event for a specific beacon node.
    /// Replaces any previously cached head for the given node.
    pub async fn insert(&self, beacon_node_index: usize, head: SseHead) {
        self.cache.write().await.insert(beacon_node_index, head);
    }

    /// Checks if the given head is the latest among all cached heads.
    /// Returns `true` if the head's slot is >= all cached heads' slots.
    pub async fn is_latest(&self, head: &SseHead) -> bool {
        let cache = self.cache.read().await;
        cache
            .values()
            .all(|cache_head| head.slot >= cache_head.slot)
    }

    /// Clears all cached heads, removing entries for all beacon nodes.
    /// Useful when beacon node candidates are refreshed to avoid stale references.
    pub async fn purge_cache(&self) {
        self.cache.write().await.clear();
    }
}

impl Default for BeaconHeadCache {
    fn default() -> Self {
        Self::new()
    }
}

// Updates the head cache and streams the latest non-optimistic head events from connected BNs.
pub async fn poll_head_event_from_beacon_nodes<E: EthSpec, T: SlotClock + 'static>(
    beacon_nodes: Arc<BeaconNodeFallback<T>>,
) -> Result<(), String> {
    let head_cache = beacon_nodes
        .beacon_head_cache
        .clone()
        .ok_or("Unable to start head monitor without beacon_head_cache")?;
    let head_monitor_send = beacon_nodes
        .head_monitor_send
        .clone()
        .ok_or("Unable to start head monitor without head_monitor_send")?;

    info!("Starting head monitoring service");
    let candidates = {
        let candidates_guard = beacon_nodes.candidates.read().await;
        candidates_guard.clone()
    };

    // Clear the cache in case it contains stale data from a previous run. This function gets
    // restarted if it fails (see monitoring in `start_fallback_updater_service`).
    head_cache.purge_cache().await;

    // Create Vec of streams, which we will select over.
    let mut streams = vec![];

    for candidate in &candidates {
        let head_event_stream = candidate
            .beacon_node
            .get_events::<E>(&[EventTopic::Head])
            .await;

        let head_event_stream = match head_event_stream {
            Ok(stream) => stream,
            Err(e) => {
                warn!(error = ?e, node_index = candidate.index, "Failed to get head event stream");
                continue;
            }
        };

        streams.push(head_event_stream.map(|event| (candidate.index, event)));
    }

    if streams.is_empty() {
        return Err("No beacon nodes available for head event streaming".to_string());
    }

    // Combine streams into a single stream and poll events from any of them.
    let mut combined_stream = futures::stream::select_all(streams);

    while let Some((candidate_index, event_result)) = combined_stream.next().await {
        match event_result {
            Ok(EventKind::Head(head)) => {
                debug!(
                    candidate_index,
                    block_root = ?head.block,
                    slot = %head.slot,
                    "New head from beacon node"
                );

                // Skip optimistic heads - the beacon node can't produce valid
                // attestation data when its execution layer is not verified
                if head.execution_optimistic {
                    debug!(
                        candidate_index,
                        block_root = ?head.block,
                        slot = %head.slot,
                        "Skipping optimistic head"
                    );
                    continue;
                }

                head_cache.insert(candidate_index, head.clone()).await;

                if !head_cache.is_latest(&head).await {
                    debug!(
                        candidate_index,
                        block_root = ?head.block,
                        slot = %head.slot,
                        "Skipping stale head"
                    );
                    continue;
                }

                if head_monitor_send
                    .send(HeadEvent {
                        beacon_node_index: candidate_index,
                        slot: head.slot,
                        beacon_block_root: head.block,
                    })
                    .is_err()
                {
                    return Err("Head monitoring service channel closed".into());
                }
            }
            Ok(event) => {
                warn!(
                    event_kind = event.topic_name(),
                    candidate_index, "Received unexpected event from BN"
                );
                continue;
            }
            Err(e) => {
                return Err(format!(
                    "Head monitoring stream error, node: {candidate_index}, error: {e:?}"
                ));
            }
        }
    }

    Err("Stream ended unexpectedly".into())
}

pub async fn poll_payload_available_event_from_beacon_nodes<E: EthSpec, T: SlotClock + 'static>(
    beacon_nodes: Arc<BeaconNodeFallback<T>>,
) -> Result<(), String> {
    let payload_available_send = beacon_nodes
        .payload_available_send
        .clone()
        .ok_or("Unable to start payload monitor without payload_available_send")?;

    let candidates = {
        let candidates_guard = beacon_nodes.candidates.read().await;
        candidates_guard.clone()
    };

    let mut streams = vec![];

    for candidate in &candidates {
        let payload_event_stream = candidate
            .beacon_node
            .get_events::<E>(&[EventTopic::ExecutionPayloadAvailable])
            .await;
        let payload_event_stream = match payload_event_stream {
            Ok(stream) => stream,
            Err(e) => {
                warn!(error = ?e, node_index = candidate.index,
                      "Failed to get execution payload available stream");
                continue;
            }
        };

        streams.push(payload_event_stream.map(|event| (candidate.index, event)))
    }

    if streams.is_empty() {
        return Err("No beacon nodes available for payload_available streaming".to_string());
    }

    let mut combined = futures::stream::select_all(streams);

    while let Some((candidate_index, event_result)) = combined.next().await {
        match event_result {
            Ok(EventKind::ExecutionPayloadAvailable(ev)) => {
                debug!(
                    candidate_index,
                    block_root = ?ev.block_root,
                    slot = %ev.slot,
                    "New payload from beacon node"
                );
                if payload_available_send
                    .send(PayloadAvailableEvent {
                        beacon_node_index: candidate_index,
                        slot: ev.slot,
                        block_root: ev.block_root,
                    })
                    .await
                    .is_err()
                {
                    return Err("Payload available channel closed".into());
                }
            }
            Ok(event) => {
                warn!(
                    event_kind = event.topic_name(),
                    "Unexpected event in payload_available stream"
                );
                continue;
            }
            Err(e) => {
                return Err(format!("payload_available stream error: {e:?}"));
            }
        }
    }

    Err("payload_available stream ended unexpectedly".into())
}

#[cfg(test)]
mod tests {
    use super::*;
    use bls::FixedBytesExtended;
    use slot_clock::ManualSlotClock;
    use std::time::Duration;
    use tokio::time::Instant;
    use types::{Hash256, Slot};

    fn create_sse_head(slot: u64, block_root: u8) -> SseHead {
        SseHead {
            slot: types::Slot::new(slot),
            block: Hash256::from_low_u64_be(block_root as u64),
            state: Hash256::from_low_u64_be(block_root as u64),
            epoch_transition: false,
            previous_duty_dependent_root: Hash256::from_low_u64_be(block_root as u64),
            current_duty_dependent_root: Hash256::from_low_u64_be(block_root as u64),
            execution_optimistic: false,
        }
    }

    #[tokio::test]
    async fn cached_early_trigger_requires_a_verified_head_in_the_requested_slot() {
        let cache = BeaconHeadCache::new();
        let slot = types::Slot::new(4);
        let mut optimistic = create_sse_head(4, 1);
        optimistic.execution_optimistic = true;
        cache.insert(0, optimistic).await;
        cache.insert(1, create_sse_head(3, 2)).await;
        assert!(cache.head_at_slot(slot).await.is_none());
        let verified = create_sse_head(4, 3);
        cache.insert(2, verified.clone()).await;
        let head = cache.head_at_slot(slot).await.unwrap();
        assert_eq!(head.beacon_node_index, 2);
        assert_eq!(head.beacon_block_root, verified.block);
    }

    #[tokio::test]
    async fn test_beacon_head_cache_insertion_and_retrieval() {
        let cache = BeaconHeadCache::new();
        let head_1 = create_sse_head(1, 1);
        let head_2 = create_sse_head(2, 2);

        cache.insert(0, head_1.clone()).await;
        cache.insert(1, head_2.clone()).await;

        assert_eq!(cache.get(0).await, Some(head_1));
        assert_eq!(cache.get(1).await, Some(head_2));
        assert_eq!(cache.get(2).await, None);
    }

    #[tokio::test]
    async fn test_beacon_head_cache_update() {
        let cache = BeaconHeadCache::new();
        let head_old = create_sse_head(1, 1);
        let head_new = create_sse_head(2, 2);

        cache.insert(0, head_old).await;
        cache.insert(0, head_new.clone()).await;

        assert_eq!(cache.get(0).await, Some(head_new));
    }

    #[tokio::test]
    async fn test_is_latest_with_higher_slot() {
        let cache = BeaconHeadCache::new();
        let head_1 = create_sse_head(1, 1);
        let head_2 = create_sse_head(2, 2);
        let head_3 = create_sse_head(3, 3);

        cache.insert(0, head_1).await;
        cache.insert(1, head_2).await;

        assert!(cache.is_latest(&head_3).await);
    }

    #[tokio::test]
    async fn test_is_latest_with_lower_slot() {
        let cache = BeaconHeadCache::new();
        let head_1 = create_sse_head(1, 1);
        let head_2 = create_sse_head(2, 2);
        let head_older = create_sse_head(1, 99);

        cache.insert(0, head_1).await;
        cache.insert(1, head_2).await;

        assert!(!cache.is_latest(&head_older).await);
    }

    #[tokio::test]
    async fn test_is_latest_with_equal_slot() {
        let cache = BeaconHeadCache::new();
        let head_1 = create_sse_head(5, 1);
        let head_2 = create_sse_head(5, 2);
        let head_equal = create_sse_head(5, 3);

        cache.insert(0, head_1).await;
        cache.insert(1, head_2).await;

        assert!(cache.is_latest(&head_equal).await);
    }

    #[tokio::test]
    async fn test_is_latest_empty_cache() {
        let cache = BeaconHeadCache::new();
        let head = create_sse_head(1, 1);

        assert!(cache.is_latest(&head).await);
    }

    #[tokio::test]
    async fn test_purge_cache_clears_all_entries() {
        let cache = BeaconHeadCache::new();
        let head_1 = create_sse_head(1, 1);
        let head_2 = create_sse_head(2, 2);

        cache.insert(0, head_1).await;
        cache.insert(1, head_2).await;

        assert!(cache.get(0).await.is_some());
        assert!(cache.get(1).await.is_some());

        cache.purge_cache().await;

        assert!(cache.get(0).await.is_none());
        assert!(cache.get(1).await.is_none());
    }

    #[tokio::test]
    async fn test_head_event_creation() {
        let block_root = Hash256::from_low_u64_be(99);
        let event = HeadEvent {
            beacon_node_index: 42,
            slot: Slot::new(123),
            beacon_block_root: block_root,
        };
        assert_eq!(event.beacon_node_index, 42);
        assert_eq!(event.slot, Slot::new(123));
        assert_eq!(event.beacon_block_root, block_root);
    }

    fn head_event(slot: u64, block_root: u64) -> HeadEvent {
        HeadEvent {
            beacon_node_index: 0,
            slot: Slot::new(slot),
            beacon_block_root: Hash256::from_low_u64_be(block_root),
        }
    }

    #[tokio::test]
    async fn test_ignores_stale_head_events() {
        let slot_clock =
            ManualSlotClock::new(Slot::new(0), Duration::ZERO, Duration::from_secs(12));
        slot_clock.set_slot(2);
        let (sender, mut receiver) = broadcast::channel(2);

        sender.send(head_event(1, 1)).unwrap();
        sender.send(head_event(2, 2)).unwrap();

        let event = poll_for_current_slot_head(&mut receiver, &slot_clock)
            .await
            .unwrap();
        assert_eq!(event.beacon_block_root, Hash256::from_low_u64_be(2));
    }

    #[tokio::test]
    async fn test_recovers_from_lagged_head_events() {
        let slot_clock =
            ManualSlotClock::new(Slot::new(0), Duration::ZERO, Duration::from_secs(12));
        slot_clock.set_slot(2);
        let (sender, mut receiver) = broadcast::channel(1);

        sender.send(head_event(1, 1)).unwrap();
        sender.send(head_event(2, 2)).unwrap();

        let event = poll_for_current_slot_head(&mut receiver, &slot_clock)
            .await
            .unwrap();
        assert_eq!(event.beacon_block_root, Hash256::from_low_u64_be(2));
    }

    #[tokio::test]
    async fn test_clock_read_failure_is_terminal() {
        let slot_clock = ManualSlotClock::new(
            Slot::new(0),
            Duration::from_secs(10),
            Duration::from_secs(12),
        );
        // A time before genesis makes clock reads fail.
        slot_clock.set_current_time(Duration::from_secs(5));
        let (sender, mut receiver) = broadcast::channel(1);
        sender.send(head_event(0, 1)).unwrap();

        assert!(
            poll_for_current_slot_head(&mut receiver, &slot_clock)
                .await
                .is_none()
        );
    }

    #[tokio::test]
    async fn test_returns_when_head_event_channel_closes() {
        let slot_clock =
            ManualSlotClock::new(Slot::new(0), Duration::ZERO, Duration::from_secs(12));
        let (sender, mut receiver) = broadcast::channel(1);
        drop(sender);

        assert!(
            poll_for_current_slot_head(&mut receiver, &slot_clock)
                .await
                .is_none()
        );
    }

    #[tokio::test(start_paused = true)]
    async fn test_head_event_returned_before_deadline() {
        let slot_clock =
            ManualSlotClock::new(Slot::new(0), Duration::ZERO, Duration::from_secs(12));
        let (sender, receiver) = broadcast::channel(1);
        let mut head_monitor_rx = Some(receiver);
        sender.send(head_event(0, 1)).unwrap();

        let start = Instant::now();
        let event =
            head_event_or_deadline(&mut head_monitor_rx, &slot_clock, Duration::from_secs(4))
                .await
                .unwrap();

        assert_eq!(event.beacon_block_root, Hash256::from_low_u64_be(1));
        assert_eq!(start.elapsed(), Duration::ZERO);
        assert!(head_monitor_rx.is_some());
    }

    #[tokio::test(start_paused = true)]
    async fn test_deadline_keeps_head_monitoring_enabled() {
        let slot_clock =
            ManualSlotClock::new(Slot::new(0), Duration::ZERO, Duration::from_secs(12));
        let (_sender, receiver) = broadcast::channel::<HeadEvent>(1);
        let mut head_monitor_rx = Some(receiver);

        let start = Instant::now();
        let event =
            head_event_or_deadline(&mut head_monitor_rx, &slot_clock, Duration::from_secs(4)).await;

        assert!(event.is_none());
        assert_eq!(start.elapsed(), Duration::from_secs(4));
        assert!(head_monitor_rx.is_some());
    }

    #[tokio::test(start_paused = true)]
    async fn test_closed_channel_disables_head_monitoring_and_awaits_deadline() {
        let slot_clock =
            ManualSlotClock::new(Slot::new(0), Duration::ZERO, Duration::from_secs(12));
        let (sender, receiver) = broadcast::channel::<HeadEvent>(1);
        let mut head_monitor_rx = Some(receiver);
        drop(sender);

        let start = Instant::now();
        let event =
            head_event_or_deadline(&mut head_monitor_rx, &slot_clock, Duration::from_secs(4)).await;

        assert!(event.is_none());
        assert_eq!(start.elapsed(), Duration::from_secs(4));
        assert!(head_monitor_rx.is_none());
    }

    #[tokio::test]
    async fn test_cache_caches_multiple_heads_from_different_nodes() {
        let cache = BeaconHeadCache::new();
        let head_1 = create_sse_head(10, 1);
        let head_2 = create_sse_head(5, 2);
        let head_3 = create_sse_head(8, 3);

        cache.insert(0, head_1.clone()).await;
        cache.insert(1, head_2.clone()).await;
        cache.insert(2, head_3.clone()).await;

        // Verify all are stored
        assert_eq!(cache.get(0).await, Some(head_1));
        assert_eq!(cache.get(1).await, Some(head_2));
        assert_eq!(cache.get(2).await, Some(head_3));

        // The latest should be slot 10
        let head_10 = create_sse_head(10, 99);
        assert!(cache.is_latest(&head_10).await);

        // Anything with slot > 10 should be latest
        let head_11 = create_sse_head(11, 99);
        assert!(cache.is_latest(&head_11).await);

        // Anything with slot < 10 should not be latest
        let head_9 = create_sse_head(9, 99);
        assert!(!cache.is_latest(&head_9).await);
    }

    #[tokio::test]
    async fn test_cache_handles_concurrent_operations() {
        let cache = Arc::new(BeaconHeadCache::new());
        let mut handles = vec![];

        // Spawn multiple tasks that insert heads concurrently
        for i in 0..10 {
            let cache_clone = cache.clone();
            let handle = tokio::spawn(async move {
                let head = create_sse_head(i as u64, (i % 256) as u8);
                cache_clone.insert(i, head).await;
            });
            handles.push(handle);
        }

        // Wait for all tasks to complete
        for handle in handles {
            handle.await.unwrap();
        }

        // Verify all heads are cached
        for i in 0..10 {
            assert!(cache.get(i).await.is_some());
        }
    }

    #[tokio::test]
    async fn test_is_latest_after_cache_updates() {
        let cache = BeaconHeadCache::new();

        // Start with head at slot 5
        let head_5 = create_sse_head(5, 1);
        cache.insert(0, head_5.clone()).await;
        assert!(cache.is_latest(&head_5).await);

        // Add a higher slot
        let head_10 = create_sse_head(10, 2);
        cache.insert(1, head_10.clone()).await;

        // head_5 should no longer be latest
        assert!(!cache.is_latest(&head_5).await);
        // head_10 should be latest
        assert!(cache.is_latest(&head_10).await);

        // Add an even higher slot
        let head_15 = create_sse_head(15, 3);
        cache.insert(2, head_15.clone()).await;

        // head_10 should no longer be latest
        assert!(!cache.is_latest(&head_10).await);
        // head_15 should be latest
        assert!(cache.is_latest(&head_15).await);
    }

    #[tokio::test]
    async fn test_cache_default_is_empty() {
        let cache = BeaconHeadCache::default();
        assert!(cache.get(0).await.is_none());
        assert!(cache.get(999).await.is_none());
    }

    #[tokio::test]
    async fn test_is_latest_with_multiple_same_slot_heads() {
        let cache = BeaconHeadCache::new();
        let head_slot_5_node1 = create_sse_head(5, 1);
        let head_slot_5_node2 = create_sse_head(5, 2);
        let head_slot_5_node3 = create_sse_head(5, 3);

        cache.insert(0, head_slot_5_node1).await;
        cache.insert(1, head_slot_5_node2).await;

        // All heads with slot 5 should be considered latest
        assert!(cache.is_latest(&head_slot_5_node3).await);

        // But heads with slot 4 should not be latest
        let head_slot_4 = create_sse_head(4, 4);
        assert!(!cache.is_latest(&head_slot_4).await);
    }
}
