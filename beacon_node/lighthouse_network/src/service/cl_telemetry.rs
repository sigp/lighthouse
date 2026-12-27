//! Hooks of the opt-in `cl` telemetry-event profile (`--telemetry-events=cl`) on the network task.
//!
//! Observation only. With the profile disabled every function here returns after one atomic
//! load, and nothing in this module can change a subscription, a validation result or a peer
//! score. Only beacon blocks and execution payload envelopes are observed; every other topic
//! returns before any timestamp, allocation or lock.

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
/// The topic-kind segment of envelope topics (`GossipKind::ExecutionPayload`, checked in tests).
const EXECUTION_PAYLOAD_TOPIC: &str = "execution_payload";

/// The observed kind of `/eth2/<digest>/<kind>/<encoding>`, without allocating.
fn topic_kind(topic: &str) -> Option<Kind> {
    let mut parts = topic.split('/');
    let kind = match parts.nth(3)? {
        BEACON_BLOCK_TOPIC => Kind::Block,
        EXECUTION_PAYLOAD_TOPIC => Kind::Envelope,
        _ => return None,
    };
    (parts.next().is_some() && parts.next().is_none()).then_some(kind)
}

/// Complete-object application delivery of a gossip block or envelope, before SSZ decode.
///
/// The receipt time is read after one constant-time topic-kind comparison and before the message
/// ID is formatted or any registry is touched. The receipt record is admitted to the exporter
/// here, independently of the later decode and validation results.
pub(super) fn object_receipt(topic: &TopicHash, id: &MessageId) -> Option<Attempt> {
    let recorder = eth_telemetry::cl_global()?;
    let kind = topic_kind(topic.as_str())?;
    let received = recorder.point();
    cl::received_at(kind, topic.as_str(), &gossip_id(id), received)
}

/// Attach existing decoded scalars to the attempt and release this task's guard: the attempt
/// stays registered until the beacon-processor submission adopts it by message ID.
pub(super) fn object_decoded<E: EthSpec>(
    attempt: Attempt,
    id: &MessageId,
    message: &PubsubMessage<E>,
) {
    if let Some((_, object)) = observed_object(message) {
        cl::decoded(&attempt, &gossip_id(id), object);
    }
    cl::handoff(attempt);
}

/// Existing scalar metadata only: never computes a root or encodes a payload for telemetry.
pub fn observed_object<E: EthSpec>(message: &PubsubMessage<E>) -> Option<(Kind, cl::Object)> {
    match message {
        PubsubMessage::BeaconBlock(block) => Some((
            Kind::Block,
            cl::block_object(block.slot().as_u64(), block.message().proposer_index()),
        )),
        PubsubMessage::ExecutionPayload(envelope) => Some((
            Kind::Envelope,
            cl::envelope_object(
                envelope.slot().as_u64(),
                envelope.builder_index(),
                format!("{:#x}", envelope.beacon_block_root()),
                format!("{:#x}", envelope.block_hash().into_root()),
            ),
        )),
        _ => None,
    }
}

/// A publication of an already encoded block or envelope retried from the gossip cache. No origin
/// evidence or decoded identity is retained there, so the role is `unknown` and the object
/// `not_exposed`.
pub(super) fn cached_object_retry(kind: Option<Kind>) -> Option<Publication> {
    cl::publication(
        kind?,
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
    fn only_block_and_envelope_topics_are_observed() {
        use crate::types::{GossipEncoding, GossipKind, GossipTopic};
        let topic = GossipTopic::new(GossipKind::BeaconBlock, GossipEncoding::default(), [1; 4]);
        assert!(matches!(topic_kind(&topic.to_string()), Some(Kind::Block)));
        let topic = GossipTopic::new(
            GossipKind::ExecutionPayload,
            GossipEncoding::default(),
            [1; 4],
        );
        assert!(matches!(
            topic_kind(&topic.to_string()),
            Some(Kind::Envelope)
        ));
        assert!(matches!(
            topic_kind("/eth2/01234567/beacon_block/ssz_snappy"),
            Some(Kind::Block)
        ));
        assert!(matches!(
            topic_kind("/eth2/01234567/execution_payload/ssz_snappy"),
            Some(Kind::Envelope)
        ));
        for topic in [
            "/eth2/01234567/beacon_attestation_3/ssz_snappy",
            "/eth2/01234567/beacon_aggregate_and_proof/ssz_snappy",
            "/eth2/01234567/data_column_sidecar_5/ssz_snappy",
            "/eth2/01234567/execution_payload_bid/ssz_snappy",
            "/eth2/01234567/execution_payload",
            "/eth2/01234567/beacon_block",
            "/eth2/01234567/beacon_block/ssz_snappy/extra",
            "/eth2/beacon_block/ssz_snappy",
            "beacon_block",
            "",
        ] {
            assert!(topic_kind(topic).is_none(), "{topic}");
        }
    }

    /// Disabled profile: no guard, no registry, no behaviour change.
    #[test]
    fn disabled_profile_returns_no_guards() {
        if eth_telemetry::cl_global().is_some() {
            return;
        }
        for topic in [
            "/eth2/01234567/beacon_block/ssz_snappy",
            "/eth2/01234567/execution_payload/ssz_snappy",
        ] {
            let topic = TopicHash::from_raw(topic);
            assert!(object_receipt(&topic, &MessageId::new(&[1; 20])).is_none());
        }
        assert!(cached_object_retry(Some(Kind::Block)).is_none());
        assert!(cached_object_retry(Some(Kind::Envelope)).is_none());
    }
}
