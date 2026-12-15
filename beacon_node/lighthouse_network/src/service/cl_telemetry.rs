//! Hooks of the opt-in `cl` telemetry-event profile (`--telemetry-events=cl`) on the network task.
//!
//! Observation only. With the profile disabled every function here returns after one atomic
//! load, and nothing in this module can change a subscription, a validation result or a peer
//! score. Only beacon blocks are observed; every other topic returns before any timestamp,
//! allocation or lock.

use crate::types::PubsubMessage;
use eth_telemetry::cl::{self, Attempt, Kind, Publication, PublicationSource};
use libp2p::gossipsub::{MessageId, PublishError, TopicHash};
use types::EthSpec;

/// The message ID as the profile's lowercase `0x` hex. Never computed for telemetry: this is
/// the ID gossipsub already derived.
pub fn gossip_id(id: &MessageId) -> String {
    format!("0x{}", hex::encode(&id.0))
}

/// The topic-kind segment of beacon block topics (`GossipKind::BeaconBlock`, checked in tests).
const BEACON_BLOCK_TOPIC: &str = "beacon_block";

/// Whether `topic` is `/eth2/<digest>/beacon_block/<encoding>`, without allocating.
fn is_block_topic(topic: &str) -> bool {
    let mut parts = topic.split('/');
    parts.nth(3) == Some(BEACON_BLOCK_TOPIC) && parts.next().is_some() && parts.next().is_none()
}

/// Complete-object application delivery of a gossip block, before SSZ decode.
///
/// The receipt time is read after one constant-time topic-kind comparison and before the message
/// ID is formatted or any registry is touched. The receipt record is admitted to the exporter
/// here, independently of the later decode and validation results.
pub(super) fn block_receipt(topic: &TopicHash, id: &MessageId) -> Option<Attempt> {
    let recorder = eth_telemetry::cl_global()?;
    if !is_block_topic(topic.as_str()) {
        return None;
    }
    let received = recorder.point();
    cl::received_at(Kind::Block, topic.as_str(), &gossip_id(id), received)
}

/// Attach existing decoded scalars to the attempt and release this task's guard: the attempt
/// stays registered until the beacon-processor submission adopts it by message ID.
pub(super) fn block_decoded<E: EthSpec>(
    attempt: Attempt,
    id: &MessageId,
    message: &PubsubMessage<E>,
) {
    if let Some(object) = block_object(message) {
        cl::decoded(&attempt, &gossip_id(id), object);
    }
    cl::handoff(attempt);
}

/// Existing scalar metadata only: never computes a root or encodes a payload for telemetry.
pub fn block_object<E: EthSpec>(message: &PubsubMessage<E>) -> Option<cl::Object> {
    match message {
        PubsubMessage::BeaconBlock(block) => Some(cl::block_object(
            block.slot().as_u64(),
            block.message().proposer_index(),
        )),
        _ => None,
    }
}

/// A publication of an already encoded block retried from the gossip cache. No origin evidence
/// or decoded identity is retained there, so the role is `unknown` and the object `not_exposed`.
pub(super) fn cached_block_retry(topic_kind_is_block: bool) -> Option<Publication> {
    if !topic_kind_is_block {
        return None;
    }
    cl::publication(
        Kind::Block,
        cl::missing("not_exposed"),
        PublicationSource::Unknown,
    )
}

/// Record the synchronous gossipsub return of an invoked publication. The result time is read
/// before any formatting. `Ok` means at least one peer queue accepted the message; it is not
/// delivery to any peer.
pub(super) fn publication_returned(
    publication: &Publication,
    topic: impl FnOnce() -> String,
    result: &Result<MessageId, PublishError>,
) {
    let Some(recorder) = eth_telemetry::cl_global() else {
        return;
    };
    let returned = recorder.point();
    let (outcome, reason) = publication_outcome(result);
    let id = result.as_ref().ok().map(gossip_id);
    publication.finish_at(Some(&topic()), id.as_deref(), outcome, reason, returned);
}

/// Telemetry `(outcome, reason)` of one synchronous gossipsub publish return.
pub(super) fn publication_outcome<T>(
    result: &Result<T, PublishError>,
) -> (&'static str, &'static str) {
    match result {
        Ok(_) => ("accepted", "none"),
        Err(PublishError::Duplicate) => ("duplicate_suppressed", "duplicate"),
        Err(PublishError::NoPeersSubscribedToTopic) => ("failed", "no_peers"),
        Err(PublishError::AllQueuesFull(_)) => ("failed", "queue_full"),
        Err(_) => ("failed", "other"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn publication_outcome_uses_typed_gossipsub_results() {
        for (error, expected) in [
            (
                PublishError::Duplicate,
                ("duplicate_suppressed", "duplicate"),
            ),
            (
                PublishError::NoPeersSubscribedToTopic,
                ("failed", "no_peers"),
            ),
            (PublishError::AllQueuesFull(2), ("failed", "queue_full")),
            (PublishError::MessageTooLarge, ("failed", "other")),
        ] {
            assert_eq!(publication_outcome(&Err::<(), _>(error)), expected);
        }
        assert_eq!(publication_outcome(&Ok(())), ("accepted", "none"));
    }

    #[test]
    fn only_block_topics_are_observed() {
        use crate::types::{GossipEncoding, GossipKind, GossipTopic};
        let topic = GossipTopic::new(GossipKind::BeaconBlock, GossipEncoding::default(), [1; 4]);
        assert!(is_block_topic(&topic.to_string()));
        assert!(is_block_topic("/eth2/01234567/beacon_block/ssz_snappy"));
        for topic in [
            "/eth2/01234567/beacon_attestation_3/ssz_snappy",
            "/eth2/01234567/beacon_aggregate_and_proof/ssz_snappy",
            "/eth2/01234567/data_column_sidecar_5/ssz_snappy",
            "/eth2/01234567/beacon_block",
            "/eth2/01234567/beacon_block/ssz_snappy/extra",
            "/eth2/beacon_block/ssz_snappy",
            "beacon_block",
            "",
        ] {
            assert!(!is_block_topic(topic), "{topic}");
        }
    }

    /// Disabled profile: no guard, no registry, no behaviour change.
    #[test]
    fn disabled_profile_returns_no_guards() {
        if eth_telemetry::cl_global().is_some() {
            return;
        }
        let topic = TopicHash::from_raw("/eth2/01234567/beacon_block/ssz_snappy");
        assert!(block_receipt(&topic, &MessageId::new(&[1; 20])).is_none());
        assert!(cached_block_retry(true).is_none());
    }
}
