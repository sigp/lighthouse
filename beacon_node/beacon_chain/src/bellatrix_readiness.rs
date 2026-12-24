//! Provides tools for checking genesis execution payload consistency.

use crate::{BeaconChain, BeaconChainError as Error, BeaconChainTypes};
use execution_layer::BlockByNumberQuery;
use types::*;

pub enum GenesisExecutionPayloadStatus {
    Correct(ExecutionBlockHash),
    BlockHashMismatch {
        got: ExecutionBlockHash,
        expected: ExecutionBlockHash,
    },
    TransactionsRootMismatch {
        got: Hash256,
        expected: Hash256,
    },
    WithdrawalsRootMismatch {
        got: Hash256,
        expected: Hash256,
    },
    OtherMismatch,
    Irrelevant,
    AlreadyHappened,
    NoExecutionLayer,
}

impl<T: BeaconChainTypes> BeaconChain<T> {
    /// Check that the execution payload embedded in the genesis state matches the EL's genesis
    /// block.
    pub async fn check_genesis_execution_payload_is_correct(
        &self,
    ) -> Result<GenesisExecutionPayloadStatus, Error> {
        let head_snapshot = self.head_snapshot();
        let genesis_state = &head_snapshot.beacon_state;

        if genesis_state.slot() != 0 {
            return Ok(GenesisExecutionPayloadStatus::AlreadyHappened);
        }

        // From Gloas onwards the genesis bid has a zero block hash. The state's
        // latest_block_hash points to the execution genesis block itself.
        let exec_block_hash = if let Ok(hash) = genesis_state.latest_block_hash() {
            *hash
        } else if let Ok(header) = genesis_state.latest_execution_payload_header() {
            header.block_hash()
        } else {
            return Ok(GenesisExecutionPayloadStatus::Irrelevant);
        };

        let Some(execution_layer) = self.execution_layer.as_ref() else {
            return Ok(GenesisExecutionPayloadStatus::NoExecutionLayer);
        };

        // Use getBlockByNumber(0) to check that the block hash matches.
        let execution_block = execution_layer
            .get_block_by_number(BlockByNumberQuery::Tag("0x0"))
            .await
            .map_err(|e| Error::ExecutionLayerGetBlockByNumberFailed(Box::new(e)))?
            .ok_or(Error::BlockHashMissingFromExecutionLayer(exec_block_hash))?;

        if execution_block.block_hash != exec_block_hash {
            return Ok(GenesisExecutionPayloadStatus::BlockHashMismatch {
                got: execution_block.block_hash,
                expected: exec_block_hash,
            });
        }

        Ok(GenesisExecutionPayloadStatus::Correct(exec_block_hash))
    }
}
