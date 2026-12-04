use lighthouse_network::{
    service::pq_metadata,
    types::{WaggleKind, WaggleTopic},
};
use pq_measurement::{
    Point, duty,
    gossip::{self, AggregateMessage, AggregateMetadata, HandoffAdmission},
};
use serde_json::Value;
use types::{AggregateId, EthSpec, SignedAggregateAndProofPq};

pub(super) fn message(fork_digest: [u8; 4], id: AggregateId) -> AggregateMessage {
    AggregateMessage::waggle(
        WaggleTopic::new(WaggleKind::BeaconAggregateAndProof, fork_digest).to_string(),
        id.slot.as_u64(),
        id.aggregator_index,
        format!("{:#x}", id.header_root),
    )
}

/// The API still has the original proof here. Later actors own only its chunks.
#[derive(Debug)]
pub(super) struct OriginMetadata {
    aggregate: AggregateMetadata,
    duty: Value,
}

impl OriginMetadata {
    pub(super) fn new<E: EthSpec>(aggregate: &SignedAggregateAndProofPq<E>) -> Option<Box<Self>> {
        pq_measurement::global()?;
        let signed = &aggregate.message;
        Some(Box::new(Self {
            aggregate: pq_metadata::decoded(aggregate, None),
            duty: duty::publication_metadata(
                signed.aggregate.data.slot.as_u64(),
                Some(signed.aggregator_index),
                signed.proof.as_ref(),
            ),
        }))
    }
}

#[derive(Debug)]
pub(crate) struct OriginPublication {
    pub(super) id: AggregateId,
    message: AggregateMessage,
    handoff: Point,
    metadata: Option<OriginMetadata>,
}

impl OriginPublication {
    pub(super) fn new(
        id: AggregateId,
        fork_digest: [u8; 4],
        handoff: Point,
        metadata: OriginMetadata,
    ) -> Box<Self> {
        Box::new(Self {
            id,
            message: message(fork_digest, id),
            handoff,
            metadata: Some(metadata),
        })
    }

    pub(super) fn finish(
        &mut self,
        admission: Option<HandoffAdmission>,
        invoked: Option<&Point>,
        dispatch: Option<&Point>,
        outcome: &'static str,
        reason: &'static str,
    ) {
        let Some(metadata) = self.metadata.take() else {
            return;
        };
        let Some(returned) = pq_measurement::point() else {
            return;
        };
        let publication = gossip::published(
            self.message.clone(),
            gossip::Publication {
                handoff: Some(&self.handoff),
                handoff_admission: admission,
                invoked,
                returned: &returned,
                dispatch,
                observes_dispatch: true,
                outcome,
                reason,
            },
            metadata.aggregate,
            metadata.duty,
        );
        if let Some(publication) = publication
            && outcome == "accepted"
        {
            duty::published(
                self.id.slot.as_u64(),
                Some(self.id.aggregator_index),
                &publication,
                &returned,
                &returned,
                true,
            );
        }
    }
}

impl Drop for OriginPublication {
    fn drop(&mut self) {
        // Rejected sends consume their observation at the sender. A still-armed item
        // was accepted by the topic queue and then dropped before native invocation.
        self.finish(
            Some(HandoffAdmission::Accepted),
            None,
            None,
            "cancelled",
            "cancelled",
        );
    }
}
