//! Beacon-processor hooks of the opt-in `cl` telemetry-event profile for gossip blocks.
//!
//! Observation only: nothing here changes what is queued, verified, propagated or penalised.
//! With the profile disabled each function returns after one atomic load.

use beacon_chain::BlockError;
use eth_telemetry::cl::{self, Attempt, Submission};
use lighthouse_network::MessageId;
use lighthouse_network::service::cl_telemetry::gossip_id;
use tokio::sync::mpsc::error::TrySendError;
use types::Hash256;

/// Stamp the queue submission of the attempt opened at delivery for this message ID and adopt
/// its guard. Call directly before the beacon-processor `try_send`.
pub(super) fn submit_block(message_id: &MessageId) -> Option<Attempt> {
    eth_telemetry::cl_global()?;
    cl::submit(&gossip_id(message_id))
}

/// Record the return of the beacon-processor send. Success is an accepted admission whose
/// instant is not exposed; a refusal is timed at this error return.
pub(super) fn admission<T>(submission: Submission, result: &Result<(), Box<TrySendError<T>>>) {
    match result.as_ref().map_err(|error| error.as_ref()) {
        Ok(()) => submission.accepted(),
        Err(TrySendError::Full(_)) => submission.refused("queue_full"),
        Err(TrySendError::Closed(_)) => submission.refused("shutdown"),
    }
}

/// Close the attempt at the return of `BeaconChain::verify_block_for_gossip`, where the typed
/// result fixes the gossip disposition. The root is the verifier's own output.
pub(super) fn block_verified(
    attempt: &Attempt,
    error: Option<&BlockError>,
    block_root: Option<Hash256>,
) {
    let (outcome, reason) = block_disposition(error, block_root.is_some());
    attempt.finish_validation(block_root.map(|root| format!("{root:#x}")), outcome, reason);
}

/// Telemetry `(outcome, reason)` of a gossip block verification result, mirroring the gossip
/// dispositions applied by `process_gossip_unverified_block`. Exhaustive on purpose: a new
/// `BlockError` variant must be classified here.
///
/// `has_root` is false when verification failed before the block root was available; such
/// blocks are always IGNOREd, whatever the error.
fn block_disposition(error: Option<&BlockError>, has_root: bool) -> (&'static str, &'static str) {
    let Some(error) = error else {
        return ("accepted", "none");
    };
    match error {
        // Internal failures: no statement about the block.
        BlockError::BeaconChainError(_)
        | BlockError::InternalError(_)
        | BlockError::AvailabilityCheck(_)
        | BlockError::EnvelopeError(_)
        | BlockError::DataColumnSlotMismatch { .. } => ("error", "other"),
        // An execution-layer failure that is not the block's fault.
        BlockError::ExecutionPayloadError(error) if !error.penalize_peer() => ("error", "other"),
        _ if !has_root => ("ignored", "other"),
        // Passed to sync block lookup; its retention and later processing are not observed here,
        // so this is not reported as a deferral.
        BlockError::ParentUnknown { .. } => ("ignored", "unknown_parent"),
        BlockError::DuplicateFullyImported(_) | BlockError::DuplicateImportStatusUnknown(..) => {
            ("ignored", "duplicate")
        }
        BlockError::Slashable
        | BlockError::FutureSlot { .. }
        | BlockError::WouldRevertFinalizedSlot { .. }
        | BlockError::ParentExecutionPayloadInvalid { .. } => ("ignored", "other"),
        BlockError::NotFinalizedDescendant { .. }
        | BlockError::StateRootMismatch { .. }
        | BlockError::IncorrectBlockProposer { .. }
        | BlockError::BlockSlotLimitReached
        | BlockError::NonLinearSlots
        | BlockError::UnknownValidator(_)
        | BlockError::PerBlockProcessingError(_)
        | BlockError::NonLinearParentRoots
        | BlockError::BlockIsNotLaterThanParent { .. }
        | BlockError::InvalidSignature(_)
        | BlockError::WeakSubjectivityConflict
        | BlockError::InconsistentFork(_)
        | BlockError::ExecutionPayloadError(_)
        | BlockError::KnownInvalidExecutionPayload(_)
        | BlockError::GenesisBlock
        | BlockError::InvalidBlobCount { .. }
        | BlockError::BidParentRootMismatch { .. }
        | BlockError::EmptyParentPayloadHashMismatch { .. } => ("rejected", "invalid"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use beacon_chain::BeaconChainError;
    use types::Slot;

    #[test]
    fn block_dispositions_keep_typed_distinctions() {
        let root = Hash256::repeat_byte(1);
        assert_eq!(block_disposition(None, true), ("accepted", "none"));
        for (error, expected) in [
            (
                BlockError::ParentUnknown {
                    parent_root: root,
                    parent_block_hash: None,
                },
                ("ignored", "unknown_parent"),
            ),
            (
                BlockError::DuplicateFullyImported(root),
                ("ignored", "duplicate"),
            ),
            (
                BlockError::DuplicateImportStatusUnknown(root),
                ("ignored", "duplicate"),
            ),
            (BlockError::Slashable, ("ignored", "other")),
            (
                BlockError::FutureSlot {
                    present_slot: Slot::new(1),
                    block_slot: Slot::new(2),
                },
                ("ignored", "other"),
            ),
            (BlockError::NonLinearSlots, ("rejected", "invalid")),
            (BlockError::GenesisBlock, ("rejected", "invalid")),
            (
                BlockError::BeaconChainError(Box::new(BeaconChainError::CannotAttestToFutureState)),
                ("error", "other"),
            ),
            (BlockError::InternalError("test".into()), ("error", "other")),
        ] {
            assert_eq!(block_disposition(Some(&error), true), expected, "{error:?}");
        }
        // Without a block root the block is IGNOREd whatever the error, except that internal
        // errors stay internal errors.
        assert_eq!(
            block_disposition(Some(&BlockError::NonLinearSlots), false),
            ("ignored", "other")
        );
        assert_eq!(
            block_disposition(Some(&BlockError::InternalError("test".into())), false),
            ("error", "other")
        );
    }

    #[test]
    fn admission_is_a_no_op_when_the_profile_is_disabled() {
        if eth_telemetry::cl_global().is_some() {
            return;
        }
        assert!(submit_block(&MessageId::new(&[1; 20])).is_none());
    }
}
