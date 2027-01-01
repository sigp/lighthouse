//! Pre-slot HTTP warmup for Gloas builder connections.
//!
//! Bid requests often go out after the reqwest idle timeout has closed the previous connection, so
//! DNS, TCP and TLS then run inside the bid timeout. This service pings stored builder URLs shortly
//! before the proposal slot so the later bid can reuse a live connection.

use crate::{BeaconChain, BeaconChainTypes};
use builder_client::{BUILDER_CONNECTION_WARMUP_BEFORE_SLOT_BPS, builder_status_timeout};
use slot_clock::SlotClock;
use std::sync::Arc;
use std::time::Duration;
use task_executor::TaskExecutor;
use tokio::time::sleep;
use tracing::error;
use types::Slot;

/// Spawns a routine that warms builder HTTP connections before each slot.
///
/// This routine runs once per slot, `BUILDER_CONNECTION_WARMUP_BEFORE_SLOT_BPS` before the next
/// slot.
///
/// The service is started only when `chain.builders` is present.
pub fn start_builder_warmup_service<T: BeaconChainTypes>(
    executor: TaskExecutor,
    chain: Arc<BeaconChain<T>>,
) {
    if chain.builders.is_some() {
        executor.clone().spawn(
            async move { builder_warmup_service(executor, chain).await },
            "builder_warmup_service",
        );
    }
}

async fn builder_warmup_service<T: BeaconChainTypes>(
    executor: TaskExecutor,
    chain: Arc<BeaconChain<T>>,
) {
    let slot_duration = chain.slot_clock.slot_duration();
    let mut last_warmed_slot: Option<Slot> = None;

    loop {
        let Ok(lead) = chain
            .spec
            .compute_slot_component_duration(BUILDER_CONNECTION_WARMUP_BEFORE_SLOT_BPS)
        else {
            error!("Failed to compute builder warmup lead");
            sleep(slot_duration).await;
            continue;
        };

        match chain.slot_clock.duration_to_next_slot() {
            Some(until_next_slot) if until_next_slot > lead => {
                sleep(until_next_slot.saturating_sub(lead)).await;
            }
            Some(_) => {}
            None => {
                error!("Failed to read slot clock");
                // If we can't read the slot clock, just wait another slot.
                sleep(slot_duration).await;
                continue;
            }
        }

        let Ok(current_slot) = chain.slot() else {
            error!("Failed to read slot clock for builder warmup");
            sleep(slot_duration).await;
            continue;
        };
        let next_slot = current_slot.saturating_add(1u64);

        // The target slot has started, so bidding may already have begun.
        let Some(remaining) = chain
            .slot_clock
            .duration_to_slot(next_slot)
            .filter(|remaining| !remaining.is_zero())
        else {
            continue;
        };
        // The wait can return slightly before the lead.
        if remaining > lead {
            continue;
        }

        if let Some(builders) = chain.builders.clone() {
            builders.prune_warmup_urls(current_slot);

            if last_warmed_slot != Some(next_slot) {
                if let Some(timeout) = builder_status_timeout(remaining)
                    && !builders.warmup_urls_for_slot(next_slot).is_empty()
                {
                    executor.spawn(
                        async move {
                            builders.warm_builders_for_slot(next_slot, timeout).await;
                        },
                        "builder_connection_warmup",
                    );
                }
                last_warmed_slot = Some(next_slot);
            }
        }

        match chain.slot_clock.duration_to_slot(next_slot) {
            Some(until_next_slot) if !until_next_slot.is_zero() => {
                // Avoid a busy loop if the slot clock has not yet advanced.
                sleep(until_next_slot.max(Duration::from_millis(1))).await;
            }
            _ => continue,
        }
    }
}
