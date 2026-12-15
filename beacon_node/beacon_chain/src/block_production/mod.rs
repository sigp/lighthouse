use std::{sync::Arc, time::Duration};

use fork_choice::PayloadStatus;
use proto_array::{ParentPayloadStatus, ProposerHeadError};
use slot_clock::SlotClock;
use tracing::{debug, debug_span, error, info, instrument, warn};
use types::consts::altair::SYNC_COMMITTEE_SUBNET_COUNT;
use types::{
    BeaconState, EthSpec, Hash256, SignedExecutionPayloadEnvelopeSummary, Slot,
    SyncContributionData,
};

use crate::{
    BeaconChain, BeaconChainTypes, BlockProductionError, StateSkipConfig,
    fork_choice_signal::ForkChoiceWaitResult, metrics,
};

mod bid_selection;
mod gloas;

pub use gloas::PayloadEnvelopeContents;

/// State loaded from the database for block production.
pub(crate) struct BlockProductionState<E: EthSpec> {
    pub state: BeaconState<E>,
    pub state_root: Option<Hash256>,
    pub parent_root: Hash256,
    pub parent_payload_status: PayloadStatus,
    pub parent_envelope: Option<Arc<SignedExecutionPayloadEnvelopeSummary<E>>>,
}

/// Inputs assembled for producing a block via a proposer re-org.
struct ReOrgInputs<E: EthSpec> {
    state: BeaconState<E>,
    state_root: Hash256,
    parent_root: Hash256,
    parent_payload_status: PayloadStatus,
    parent_envelope: Option<Arc<SignedExecutionPayloadEnvelopeSummary<E>>>,
}

impl<T: BeaconChainTypes> BeaconChain<T> {
    /// Load a beacon state from the database for block production. This is a long-running process
    /// that should not be performed in an `async` context.
    ///
    /// The returned `PayloadStatus` is the payload status of the parent block to be built upon.
    #[instrument(skip_all, level = "debug")]
    pub(crate) fn load_state_for_block_production(
        self: &Arc<Self>,
        slot: Slot,
    ) -> Result<BlockProductionState<T::EthSpec>, BlockProductionError> {
        let fork_choice_timer = metrics::start_timer(&metrics::BLOCK_PRODUCTION_FORK_CHOICE_TIMES);
        self.wait_for_fork_choice_before_block_production(slot)?;
        drop(fork_choice_timer);

        let state_load_timer = metrics::start_timer(&metrics::BLOCK_PRODUCTION_STATE_LOAD_TIMES);

        // Atomically read some values from the head whilst avoiding holding cached head `Arc` any
        // longer than necessary. If the head has a payload envelope (Gloas full head), cheaply
        // clone the `Arc` so we can pass it to block production without a DB load.
        let (head_slot, head_block_root, head_state_root, head_payload_status, head_envelope) = {
            let head = self.canonical_head.cached_head();
            (
                head.head_slot(),
                head.head_block_root(),
                head.head_state_root(),
                head.head_payload_status(),
                head.snapshot.execution_envelope.clone(),
            )
        };

        let result = if head_slot < slot {
            // Attempt an aggressive re-org if configured and the conditions are right.
            if let Some(inputs) = self.get_state_for_re_org(slot, head_slot, head_block_root) {
                info!(
                    %slot,
                    head_to_reorg = %head_block_root,
                    "Proposing block to re-org current head"
                );
                BlockProductionState {
                    state: inputs.state,
                    state_root: Some(inputs.state_root),
                    parent_root: inputs.parent_root,
                    parent_payload_status: inputs.parent_payload_status,
                    parent_envelope: inputs.parent_envelope,
                }
            } else {
                // Continuation: the new block builds on the current head. Fetch the head state
                // advanced through to `slot`, which should be present in the state cache thanks to
                // the state advance timer.
                let parent_state_root = head_state_root;
                let (state_root, state) = self
                    .store
                    .get_advanced_hot_state(head_block_root, slot, parent_state_root)
                    .map_err(BlockProductionError::FailedToLoadState)?
                    .ok_or(BlockProductionError::UnableToProduceAtSlot(slot))?;

                BlockProductionState {
                    state,
                    state_root: Some(state_root),
                    parent_root: head_block_root,
                    parent_payload_status: head_payload_status,
                    parent_envelope: head_envelope,
                }
            }
        } else {
            warn!(
                message = "this block is more likely to be orphaned",
                %slot,
                "Producing block that conflicts with head"
            );
            let mut state = self
                .state_at_slot(slot - 1, StateSkipConfig::WithStateRoots)
                .map_err(|_| BlockProductionError::UnableToProduceAtSlot(slot))?;
            let state_root = state.update_tree_hash_cache()?;
            // This historical state builds on an ancestor of the current head.
            let parent_root = state.get_latest_block_root(state_root);

            BlockProductionState {
                state,
                state_root: Some(state_root),
                parent_root,
                parent_payload_status: head_payload_status,
                parent_envelope: head_envelope,
            }
        };

        drop(state_load_timer);

        Ok(result)
    }

    /// If configured, wait for the fork choice run at the start of the slot to complete.
    #[instrument(level = "debug", skip_all)]
    fn wait_for_fork_choice_before_block_production(
        self: &Arc<Self>,
        slot: Slot,
    ) -> Result<(), BlockProductionError> {
        if let Some(rx) = &self.fork_choice_signal_rx {
            let current_slot = self
                .slot()
                .map_err(|_| BlockProductionError::UnableToReadSlot)?;

            let timeout = Duration::from_millis(self.config.fork_choice_before_proposal_timeout_ms);

            if slot == current_slot || slot == current_slot + 1 {
                match rx.wait_for_fork_choice(slot, timeout) {
                    ForkChoiceWaitResult::Success(fc_slot) => {
                        debug!(
                            %slot,
                            fork_choice_slot = %fc_slot,
                            "Fork choice successfully updated before block production"
                        );
                    }
                    ForkChoiceWaitResult::Behind(fc_slot) => {
                        warn!(
                            fork_choice_slot = %fc_slot,
                            %slot,
                            message = "this block may be orphaned",
                            "Fork choice notifier out of sync with block production"
                        );
                    }
                    ForkChoiceWaitResult::TimeOut => {
                        warn!(
                            message = "this block may be orphaned",
                            "Timed out waiting for fork choice before proposal"
                        );
                    }
                }
            } else {
                error!(
                    %slot,
                    %current_slot,
                    message = "check clock sync, this block may be orphaned",
                    "Producing block at incorrect slot"
                );
            }
        }
        Ok(())
    }

    /// Fetch the beacon state to use for producing a block if a 1-slot proposer re-org is viable.
    ///
    /// This function will return `None` if proposer re-orgs are disabled.
    #[instrument(skip_all, level = "debug")]
    fn get_state_for_re_org(
        &self,
        slot: Slot,
        head_slot: Slot,
        canonical_head: Hash256,
    ) -> Option<ReOrgInputs<T::EthSpec>> {
        if self.config.disable_proposer_reorg {
            return None;
        }

        // Read the clock at millisecond precision, as the re-org cutoff need not fall on a whole
        // second (it is 834ms for 5s slots).
        let slot_delay = self
            .slot_clock
            .millis_from_current_slot_start()
            .or_else(|| {
                warn!(error = "unable to read slot clock", "Not attempting re-org");
                None
            })?;

        // Attempt a proposer re-org if:
        //
        // 1. It seems we have time to propagate and still receive the proposer boost.
        // 2. The current head block was seen late.
        // 3. The `get_proposer_head` conditions from fork choice pass.
        let re_org_cutoff_duration = self
            .spec
            .compute_slot_component_duration(self.spec.proposer_reorg_cutoff_bps)
            .ok()?;

        let proposing_on_time = slot_delay < re_org_cutoff_duration;
        if !proposing_on_time {
            debug!(reason = "not proposing on time", "Not attempting re-org");
            return None;
        }

        let head_late = self.block_observed_after_attestation_deadline(canonical_head, head_slot);
        if !head_late {
            debug!(reason = "head not late", "Not attempting re-org");
            return None;
        }

        // Is the current head weak and appropriate for re-orging?
        let proposer_head_timer =
            metrics::start_timer(&metrics::BLOCK_PRODUCTION_GET_PROPOSER_HEAD_TIMES);
        let proposer_head = self
            .canonical_head
            .fork_choice_read_lock()
            .get_proposer_head(slot, canonical_head, &self.spec)
            .map_err(|e| match e {
                ProposerHeadError::DoNotReOrg(reason) => {
                    debug!(
                        %reason,
                        "Not attempting re-org"
                    );
                }
                ProposerHeadError::Error(e) => {
                    warn!(
                        error = ?e,
                        "Not attempting re-org"
                    );
                }
            })
            .ok()?;

        drop(proposer_head_timer);
        let re_org_parent_block = proposer_head.parent_node.root();

        // The head uniquely determines the parent payload status for the re-org block, whichever
        // variant (full or empty) it builds on must have more weight, or else we would have already
        // re-orged away from this block naturally, and it would not be the head, by definition.
        let parent_payload_status = match proposer_head.head_node.get_parent_payload_status() {
            ParentPayloadStatus::Full => PayloadStatus::Full,
            ParentPayloadStatus::Empty | ParentPayloadStatus::PreGloas => PayloadStatus::Empty,
        };

        let (state_root, state) = self
            .store
            .get_advanced_hot_state_from_cache(re_org_parent_block, slot)
            .or_else(|| {
                warn!(reason = "no state in cache", "Not attempting re-org");
                None
            })?;

        let parent_envelope = if parent_payload_status == PayloadStatus::Full {
            let envelope = self
                .store
                .get_payload_envelope_summary(&re_org_parent_block)
                .ok()
                .flatten()
                .map(Arc::new)
                .or_else(|| {
                    warn!(
                        reason = "missing execution payload envelope",
                        "Not attempting re-org"
                    );
                    None
                })?;
            Some(envelope)
        } else {
            None
        };

        info!(
            weak_head = ?canonical_head,
            parent = ?re_org_parent_block,
            head_weight = proposer_head.head_node.weight(),
            threshold_weight = proposer_head.re_org_head_weight_threshold,
            "Attempting re-org due to weak head"
        );

        Some(ReOrgInputs {
            state,
            state_root,
            parent_root: re_org_parent_block,
            parent_payload_status,
            parent_envelope,
        })
    }

    /// Copy the naive sync committee contributions for the parent slot of `state` into the op
    /// pool. This lets sync committee messages reach the block even when no aggregator published
    /// a contribution for their subcommittee.
    ///
    /// Like the naive attestation import, this does not apply the optimistic filter used by
    /// `get_aggregated_sync_committee_contribution`: the contributions are for the parent of the
    /// block being produced, so they are only as optimistic as the block itself.
    pub(crate) fn import_naive_sync_contributions(&self, state: &BeaconState<T::EthSpec>) {
        let _guard = debug_span!("import_naive_sync_aggregation_pool").entered();

        // Sync aggregates are formed from the contributions of the previous slot. If the block
        // root is unavailable, `get_sync_aggregate` will fail and report it.
        let slot = state.slot().saturating_sub(1u64);
        let Ok(&beacon_block_root) = state.get_block_root(slot) else {
            return;
        };

        let contributions = {
            let naive_pool = self.naive_sync_aggregation_pool.read();
            (0..SYNC_COMMITTEE_SUBNET_COUNT)
                .filter_map(|subcommittee_index| {
                    naive_pool.get(&SyncContributionData {
                        slot,
                        beacon_block_root,
                        subcommittee_index,
                    })
                })
                .collect::<Vec<_>>()
        };

        for contribution in contributions {
            if let Err(e) = self.op_pool.insert_sync_contribution(contribution) {
                // Don't stop block production if there's an error, just create a log.
                error!(
                    reason = ?e,
                    "Sync contribution did not transfer to op pool"
                );
            }
        }
    }
}
