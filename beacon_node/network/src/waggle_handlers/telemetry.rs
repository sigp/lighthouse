use lighthouse_network::{
    service::pq_metadata,
    types::{WaggleKind, WaggleTopic},
};
use pq_measurement::{
    Point, duty,
    gossip::{self, AggregateMessage, AggregateMetadata, HandoffAdmission},
    wap,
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
    wap: Option<duty::CheckedCommittee>,
}

impl OriginMetadata {
    pub(super) fn new<E: EthSpec>(aggregate: &SignedAggregateAndProofPq<E>) -> Option<Box<Self>> {
        pq_measurement::global()?;
        let signed = &aggregate.message;
        Some(Box::new(Self {
            aggregate: pq_metadata::decoded(aggregate, None),
            duty: if wap::enabled() {
                // Only attach a revision identified by this submission's cache check.
                duty::publication_proof_metadata(signed.proof.as_ref())
            } else {
                duty::publication_metadata(
                    signed.aggregate.data.slot.as_u64(),
                    Some(signed.aggregator_index),
                    signed.proof.as_ref(),
                )
            },
            wap: None,
        }))
    }

    pub(super) fn attach_wap(&mut self, checked: duty::CheckedCommittee) {
        checked.bind_publication(&mut self.duty);
        self.wap = Some(checked);
    }

    pub(super) fn fail_wap(&mut self) {
        if let Some(checked) = self.wap.take()
            && let Some(terminal) = pq_measurement::point()
        {
            checked.finish(&terminal, "failed", "other", None, None);
        }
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
        if let Some(checked) = metadata.wap {
            let (duty_outcome, duty_reason) = match (outcome, reason) {
                ("accepted", _) => ("published", "none"),
                (_, "shutdown") => ("cancelled", "shutdown"),
                ("cancelled", _) => ("cancelled", "other"),
                (_, "duplicate") => ("failed", "duplicate"),
                (_, "invalid") => ("failed", "invalid"),
                (_, "queue_full") => ("failed", "queue_full"),
                _ => ("failed", "other"),
            };
            checked.finish(
                &returned,
                duty_outcome,
                duty_reason,
                publication.as_ref(),
                (duty_outcome == "published").then_some(invoked).flatten(),
            );
        } else if !wap::enabled()
            && let Some(publication) = publication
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
