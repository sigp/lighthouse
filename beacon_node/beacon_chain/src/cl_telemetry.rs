//! Native-stage hooks of the opt-in `cl` telemetry-event profile (`--telemetry-events=cl`).
//!
//! Observation only. A stage guard is created when the native operation begins and finished at
//! its actual result; it holds no lock and performs no lookup. With the profile disabled the
//! guard is inert and the object closure is never called.
//!
//! Only the block and envelope `import` stages are instrumented. On forks where the execution
//! payload is
//! embedded in the block, the block's data-availability decision
//! (`DataAvailabilityChecker`, reached from `check_block_availability_and_import` and the
//! data-first paths in `process_availability`) and its `newPayload` result
//! (`execution_payload::notify_new_payload`) are real stages, but wire `eth.telemetry/0.5`
//! cannot express them for `object_kind = beacon_block`, so no rows are emitted for them.

use crate::block_verification_types::{AsBlock, AvailableBlock};
use crate::payload_envelope_verification::EnvelopeError;
use crate::{BeaconChainError, BlockError, ForkChoiceError};
use eth_telemetry::cl::{Kind, Stage, block_object, envelope_object};
use types::{EthSpec, Hash256, SignedExecutionPayloadEnvelope};

/// Begin observing one `BeaconChain::import_block` operation.
pub(crate) fn block_import<E: EthSpec>(block: &AvailableBlock<E>, block_root: Hash256) -> Stage {
    Stage::new(Kind::Block, "import", || {
        let mut object = block_object(block.slot().as_u64(), block.message().proposer_index());
        object["beacon_block_root"] = serde_json::json!(format!("{block_root:#x}"));
        object
    })
}

/// Close the stage at the return of the import. Success was already captured at the commit
/// point, before notifications; a block already in fork choice is not a fresh result.
pub(crate) fn block_import_returned(stage: &mut Stage, result: &Result<Hash256, BlockError>) {
    match result {
        Ok(_) => {}
        Err(BlockError::DuplicateFullyImported(_)) => stage.disarm(),
        Err(error) => stage.finish("error", block_import_reason(error)),
    }
}

/// Begin observing one `BeaconChain::import_execution_payload_envelope` operation. The beacon
/// block root is the import's own argument.
pub(crate) fn envelope_import<E: EthSpec>(
    envelope: &SignedExecutionPayloadEnvelope<E>,
    block_root: Hash256,
) -> Stage {
    Stage::new(Kind::Envelope, "import", || {
        envelope_object(
            envelope.slot().as_u64(),
            envelope.builder_index(),
            format!("{block_root:#x}"),
            format!("{:#x}", envelope.block_hash().into_root()),
        )
    })
}

/// Close the stage at the return of the import. Success was already captured at the commit
/// point, before notifications.
pub(crate) fn envelope_import_returned(stage: &mut Stage, result: &Result<Hash256, EnvelopeError>) {
    if let Err(error) = result {
        stage.finish("error", envelope_import_reason(error));
    }
}

fn envelope_import_reason(error: &EnvelopeError) -> &'static str {
    match error {
        EnvelopeError::BeaconChainError(error)
            if matches!(error.as_ref(), BeaconChainError::DBError(_)) =>
        {
            "storage_error"
        }
        _ => "other",
    }
}

fn block_import_reason(error: &BlockError) -> &'static str {
    match error {
        BlockError::NotFinalizedDescendant { .. } | BlockError::WeakSubjectivityConflict => {
            "invalid_object"
        }
        BlockError::BeaconChainError(error) => match error.as_ref() {
            BeaconChainError::DBError(_) => "storage_error",
            BeaconChainError::ForkChoiceError(ForkChoiceError::InvalidBlock(
                fork_choice::InvalidBlock::NotFinalizedDescendant { .. },
            )) => "invalid_object",
            _ => "other",
        },
        _ => "other",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn import_error_reasons_are_typed() {
        assert_eq!(
            block_import_reason(&BlockError::WeakSubjectivityConflict),
            "invalid_object"
        );
        assert_eq!(
            block_import_reason(&BlockError::BeaconChainError(Box::new(
                BeaconChainError::DBError(store::Error::DBError {
                    message: "test".into()
                })
            ))),
            "storage_error"
        );
        assert_eq!(
            block_import_reason(&BlockError::InternalError("test".into())),
            "other"
        );
    }

    #[test]
    fn envelope_import_error_reasons_are_typed() {
        assert_eq!(
            envelope_import_reason(&EnvelopeError::from(store::Error::DBError {
                message: "test".into()
            })),
            "storage_error"
        );
        assert_eq!(
            envelope_import_reason(&EnvelopeError::BlockRootNotInForkChoice(Hash256::ZERO)),
            "other"
        );
        assert_eq!(
            envelope_import_reason(&EnvelopeError::InternalError("test".into())),
            "other"
        );
    }

    /// With the profile disabled the guard is inert: no object is built and nothing is emitted.
    #[test]
    fn disabled_profile_builds_no_object() {
        if eth_telemetry::cl_global().is_some() {
            return;
        }
        let mut stage = Stage::new(Kind::Block, "import", || {
            unreachable!("object metadata is not built while disabled")
        });
        block_import_returned(&mut stage, &Ok(Hash256::ZERO));
        block_import_returned(&mut stage, &Err(BlockError::GenesisBlock));
    }
}
