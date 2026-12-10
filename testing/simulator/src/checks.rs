use crate::local_network::LocalNetwork;
use node_test_rig::eth2::types::{BlockId, FinalityCheckpointsData, StateId};
use std::collections::HashSet;
use std::time::Duration;
use typenum::Unsigned;
use types::{Epoch, EthSpec, ExecPayload, ExecutionBlockHash, Slot};

/// Checks that all of the validators have on-boarded by the start of the second eth1 voting
/// period.
pub async fn verify_initial_validator_count<E: EthSpec>(
    network: LocalNetwork<E>,
    slot_duration: Duration,
    initial_validator_count: usize,
) -> Result<(), String> {
    slot_delay(Slot::new(1), slot_duration).await;
    verify_validator_count(network, initial_validator_count).await?;
    Ok(())
}

/// Checks that all of the validators have on-boarded by the start of the second eth1 voting
/// period.
pub async fn verify_validator_onboarding<E: EthSpec>(
    network: LocalNetwork<E>,
    slot_duration: Duration,
    expected_validator_count: usize,
) -> Result<(), String> {
    slot_delay(
        Slot::new(E::SlotsPerEth1VotingPeriod::to_u64()),
        slot_duration,
    )
    .await;
    verify_validator_count(network, expected_validator_count).await?;
    Ok(())
}

/// Checks that the chain has made the first possible finalization.
///
/// Intended to be run as soon as chain starts.
pub async fn verify_first_finalization<E: EthSpec>(
    network: LocalNetwork<E>,
    slot_duration: Duration,
) -> Result<(), String> {
    epoch_delay(Epoch::new(4), slot_duration, E::slots_per_epoch()).await;
    verify_all_finalized_at(network, Epoch::new(2)).await?;
    Ok(())
}

/// Delays for `epochs`, plus half a slot extra.
pub async fn epoch_delay(epochs: Epoch, slot_duration: Duration, slots_per_epoch: u64) {
    let duration = slot_duration * (epochs.as_u64() * slots_per_epoch) as u32 + slot_duration / 2;
    tokio::time::sleep(duration).await
}

/// Delays for `slots`, plus half a slot extra.
async fn slot_delay(slots: Slot, slot_duration: Duration) {
    let duration = slot_duration * slots.as_u64() as u32 + slot_duration / 2;
    tokio::time::sleep(duration).await;
}

/// Verifies that all beacon nodes in the given network have a head state that has a finalized
/// epoch of `epoch`.
pub async fn verify_all_finalized_at<E: EthSpec>(
    network: LocalNetwork<E>,
    epoch: Epoch,
) -> Result<(), String> {
    let epochs = {
        let mut epochs = Vec::new();
        for remote_node in network.remote_nodes()? {
            epochs.push(
                remote_node
                    .get_beacon_states_finality_checkpoints(StateId::Head)
                    .await
                    .map(|body| body.unwrap().data.finalized.epoch)
                    .map_err(|e| format!("Get head via http failed: {:?}", e))?,
            );
        }
        epochs
    };

    if epochs.iter().any(|node_epoch| *node_epoch != epoch) {
        Err(format!(
            "Nodes are not finalized at epoch {}. Finalized epochs: {:?}",
            epoch, epochs
        ))
    } else {
        Ok(())
    }
}

/// Verifies that all beacon nodes in the given `network` have a head state that contains
/// `expected_count` validators.
async fn verify_validator_count<E: EthSpec>(
    network: LocalNetwork<E>,
    expected_count: usize,
) -> Result<(), String> {
    let validator_counts = {
        let mut validator_counts = Vec::new();
        for remote_node in network.remote_nodes()? {
            let vc = remote_node
                .get_debug_beacon_states::<E>(StateId::Head)
                .await
                .map(|body| body.unwrap().into_data())
                .map_err(|e| format!("Get state root via http failed: {:?}", e))?
                .validators()
                .len();
            validator_counts.push(vc);
        }
        validator_counts
    };

    if validator_counts
        .iter()
        .any(|count| *count != expected_count)
    {
        Err(format!(
            "Nodes do not all have {} validators in their state. Validator counts: {:?}",
            expected_count, validator_counts
        ))
    } else {
        Ok(())
    }
}

/// Verifies that there's been a block produced at every slot up to and including `slot`.
pub async fn verify_full_block_production_up_to<E: EthSpec>(
    network: LocalNetwork<E>,
    slot: Slot,
    slot_duration: Duration,
) -> Result<(), String> {
    slot_delay(slot, slot_duration).await;
    let beacon_nodes = network.beacon_nodes.read();
    let beacon_chain = beacon_nodes[0].client.beacon_chain().unwrap();
    let block_slots = beacon_chain
        .chain_dump()
        .unwrap()
        .iter()
        .take_while(|s| s.beacon_block.slot() <= slot)
        .map(|s| s.beacon_block.slot().as_usize())
        .collect::<Vec<_>>();
    let num_blocks = block_slots.len();
    if num_blocks != slot.as_usize() + 1 {
        let missed_slots = (0..slot.as_usize())
            .filter(|slot| !block_slots.contains(slot))
            .collect::<Vec<_>>();
        return Err(format!(
            "There wasn't a block produced at every slot, got: {}, expected: {}, missed: {:?}",
            num_blocks,
            slot.as_usize() + 1,
            missed_slots
        ));
    }
    Ok(())
}

/// Verify that all nodes have the correct fork version after the `fork_epoch`.
pub async fn verify_fork_version<E: EthSpec>(
    network: LocalNetwork<E>,
    fork_epoch: Epoch,
    slot_duration: Duration,
    fork_version: [u8; 4],
) -> Result<(), String> {
    epoch_delay(fork_epoch, slot_duration, E::slots_per_epoch()).await;
    for remote_node in network.remote_nodes()? {
        let remote_fork_version = remote_node
            .get_beacon_states_fork(StateId::Head)
            .await
            .map(|resp| resp.unwrap().data.current_version)
            .map_err(|e| format!("Failed to get fork from beacon node: {:?}", e))?;
        if fork_version != remote_fork_version {
            return Err(format!(
                "Fork version after FORK_EPOCH is incorrect, got: {:?}, expected: {:?}",
                remote_fork_version, fork_version,
            ));
        }
    }
    Ok(())
}

/// A late block makes the sync committee sign the grandparent root, so the next block's
/// aggregate comes out empty rather than partial. Tolerate a few of those. A partial aggregate
/// means contributions were actually lost, and is never tolerated.
const MAX_EMPTY_SYNC_AGGREGATES: usize = 3;

/// Verify that the sync aggregates from `sync_committee_start_slot` until `upto_slot` are full,
/// allowing up to `MAX_EMPTY_SYNC_AGGREGATES` empty ones caused by late blocks.
pub async fn verify_full_sync_aggregates_up_to<E: EthSpec>(
    network: LocalNetwork<E>,
    sync_committee_start_slot: Slot,
    upto_slot: Slot,
    slot_duration: Duration,
) -> Result<(), String> {
    slot_delay(upto_slot, slot_duration).await;
    let remote_nodes = network.remote_nodes()?;
    let remote_node = remote_nodes.first().unwrap();
    let mut empty_aggregate_slots = vec![];

    for slot in sync_committee_start_slot.as_u64()..=upto_slot.as_u64() {
        let sync_aggregate_count = remote_node
            .get_beacon_blocks::<E>(BlockId::Slot(Slot::new(slot)))
            .await
            .map(|resp| {
                resp.unwrap_or_else(|| {
                    panic!(
                        "Beacon block for slot {} not returned from Beacon API",
                        slot
                    )
                })
                .data()
                .message()
                .body()
                .sync_aggregate()
                .map(|agg| agg.num_set_bits())
            })
            .map_err(|e| format!("Error while getting beacon block: {:?}", e))?
            .map_err(|_| format!("Altair block {} should have sync aggregate", slot))?;

        if sync_aggregate_count == 0 {
            empty_aggregate_slots.push(slot);
        } else if sync_aggregate_count != E::sync_committee_size() {
            return Err(format!(
                "Sync aggregate at slot {} was partial, got: {}, expected: {}",
                slot,
                sync_aggregate_count,
                E::sync_committee_size()
            ));
        }
    }

    if empty_aggregate_slots.len() > MAX_EMPTY_SYNC_AGGREGATES {
        return Err(format!(
            "{} empty sync aggregates, expected at most {}. Slots: {:?}",
            empty_aggregate_slots.len(),
            MAX_EMPTY_SYNC_AGGREGATES,
            empty_aggregate_slots
        ));
    }

    Ok(())
}

// TODO(EIP-7732): Add verify_ptc_duties_executed function to verify that PTC duties are being fetched and executed correctly when Gloas fork is enabled

/// Verify that the first merged PoS block got finalized.
pub async fn verify_transition_block_finalized<E: EthSpec>(
    network: LocalNetwork<E>,
    transition_epoch: Epoch,
    slot_duration: Duration,
    should_verify: bool,
) -> Result<(), String> {
    if !should_verify {
        return Ok(());
    }
    epoch_delay(transition_epoch + 2, slot_duration, E::slots_per_epoch()).await;
    let mut block_hashes = Vec::new();
    for remote_node in network.remote_nodes()?.iter() {
        let execution_block_hash: ExecutionBlockHash = remote_node
            .get_beacon_blocks::<E>(BlockId::Finalized)
            .await
            .map(|body| body.unwrap().into_data())
            .map_err(|e| format!("Get state root via http failed: {:?}", e))?
            .message()
            .execution_payload()
            .map(|payload| payload.block_hash())
            .map_err(|e| format!("Execution payload does not exist: {:?}", e))?;
        block_hashes.push(execution_block_hash);
    }

    let first = block_hashes[0];
    if block_hashes.iter().all(|&item| item == first) {
        Ok(())
    } else {
        Err(format!(
            "Terminal block not finalized on all nodes Finalized block hashes:{:?}",
            block_hashes
        ))
    }
}

pub(crate) async fn verify_light_client_updates<E: EthSpec>(
    network: LocalNetwork<E>,
    start_slot: Slot,
    end_slot: Slot,
    slot_duration: Duration,
) -> Result<(), String> {
    slot_delay(start_slot, slot_duration).await;

    // Tolerance of 2 slot allows for 1 single missed slot.
    let light_client_update_slot_tolerance = Slot::new(2);
    let remote_nodes = network.remote_nodes()?;
    let client = remote_nodes.first().unwrap();
    let mut have_seen_block = false;
    let mut have_achieved_finality = false;

    for slot in start_slot.as_u64()..=end_slot.as_u64() {
        slot_delay(Slot::new(1), slot_duration).await;
        let slot = Slot::new(slot);
        let previous_slot = slot - 1;

        let sync_committee_period = slot
            .epoch(E::slots_per_epoch())
            .sync_committee_period(&E::default_spec())
            .unwrap();

        let previous_slot_block = client
            .get_beacon_blocks::<E>(BlockId::Slot(previous_slot))
            .await
            .map_err(|e| {
                format!("Unable to get beacon block for previous slot {previous_slot:?}: {e:?}")
            })?;
        let previous_slot_has_block = previous_slot_block.is_some();

        if !have_seen_block {
            // Make sure we have seen the first block in Altair, to make sure we have sync aggregates available.
            if previous_slot_has_block {
                have_seen_block = true;
            }
            // Wait for another slot before we check the first update to avoid race condition.
            continue;
        }

        // Make sure previous slot has a block, otherwise skip checking for the signature slot distance
        if !previous_slot_has_block {
            continue;
        }

        // Verify light client optimistic update. `signature_slot_distance` should be 1 in the ideal scenario.
        let signature_slot = client
            .get_beacon_light_client_optimistic_update::<E>()
            .await
            .map_err(|e| format!("Error while getting light client updates: {:?}", e))?
            .ok_or(format!("Light client optimistic update not found {slot:?}"))?
            .data()
            .signature_slot();
        let signature_slot_distance = slot - signature_slot;
        if signature_slot_distance > light_client_update_slot_tolerance {
            return Err(format!(
                "Existing optimistic update too old: signature slot {signature_slot}, current slot {slot:?}"
            ));
        }

        // Verify light client finality update. `signature_slot_distance` should be 1 in the ideal scenario.
        // NOTE: Currently finality updates are produced as long as the finalized block is known, even if the finalized header
        // sync committee period does not match the signature slot committee period.
        // TODO: This complies with the current spec, but we should check if this is a bug.
        if !have_achieved_finality {
            let FinalityCheckpointsData { finalized, .. } = client
                .get_beacon_states_finality_checkpoints(StateId::Head)
                .await
                .map_err(|e| format!("Unable to get beacon state finality checkpoint: {e:?}"))?
                .ok_or("Unable to get head state".to_string())?
                .data;
            if !finalized.root.is_zero() {
                // Wait for another slot before we check the first finality update to avoid race condition.
                have_achieved_finality = true;
            }
            continue;
        }
        let signature_slot = client
            .get_beacon_light_client_finality_update::<E>()
            .await
            .map_err(|e| format!("Error while getting light client updates: {:?}", e))?
            .ok_or(format!("Light client finality update not found {slot:?}"))?
            .data()
            .signature_slot();
        let signature_slot_distance = slot - signature_slot;
        if signature_slot_distance > light_client_update_slot_tolerance {
            return Err(format!(
                "Existing finality update too old: signature slot {signature_slot}, current slot {slot:?}"
            ));
        }

        let light_client_updates = client
            .get_beacon_light_client_updates::<E>(sync_committee_period, 1)
            .await
            .map_err(|e| format!("Error while getting light client update: {:?}", e))?
            .ok_or(format!("Light client update not found {slot:?}"))?;

        // Ensure we're only storing a single light client update for the given sync committee period
        if light_client_updates.len() != 1 {
            return Err(format!(
                "{} light client updates was returned when only one was expected.",
                light_client_updates.len()
            ));
        }
    }

    Ok(())
}

/// Checks that a node is synced with the network.
/// Useful for ensuring that a node which started after genesis is able to sync to the head.
pub async fn ensure_node_synced_up_to_slot<E: EthSpec>(
    network: LocalNetwork<E>,
    node_index: usize,
    upto_slot: Slot,
    slot_duration: Duration,
) -> Result<(), String> {
    slot_delay(upto_slot, slot_duration).await;
    let node = &network
        .remote_nodes()?
        .get(node_index)
        .expect("Should get node")
        .clone();

    let head = node
        .get_beacon_blocks::<E>(BlockId::Head)
        .await
        .ok()
        .flatten()
        .ok_or(format!("No head block exists on node {node_index}"))?
        .into_data();

    // Check the head block is synced with the rest of the network.
    if head.slot() >= upto_slot {
        Ok(())
    } else {
        Err(format!(
            "Head not synced for node {node_index}. Found {}; Should be {upto_slot}",
            head.slot()
        ))
    }
}

/// Verifies that there's been blobs produced at every slot with a block from `blob_start_slot` up
/// to and including `upto_slot`.
pub async fn verify_full_blob_production_up_to<E: EthSpec>(
    network: LocalNetwork<E>,
    blob_start_slot: Slot,
    upto_slot: Slot,
    slot_duration: Duration,
) -> Result<(), String> {
    slot_delay(upto_slot, slot_duration).await;
    let remote_nodes = network.remote_nodes()?;
    let remote_node = remote_nodes.first().unwrap();

    for slot in blob_start_slot.as_u64()..=upto_slot.as_u64() {
        // Ensure block exists.
        let block = remote_node
            .get_beacon_blocks::<E>(BlockId::Slot(Slot::new(slot)))
            .await
            .ok()
            .flatten();

        // Only check blobs if the block exists. If you also want to ensure full block production, use
        // the `verify_full_block_production_up_to` function.
        if block.is_some() {
            remote_node
                .get_blobs::<E>(BlockId::Slot(Slot::new(slot)), None)
                .await
                .map_err(|e| format!("Failed to get blobs at slot {slot:?}: {e:?}"))?
                .ok_or_else(|| format!("No blobs available at slot {slot:?}"))?;
        }
    }

    Ok(())
}

// Causes the beacon node at `node_index` to disconnect from the execution layer.
pub async fn disconnect_from_execution_layer<E: EthSpec>(
    network: LocalNetwork<E>,
    node_index: usize,
) -> Result<(), String> {
    eprintln!("Disabling Execution Node {node_index}");

    // Force the execution node to return the `syncing` status.
    network.execution_nodes.read()[node_index]
        .server
        .all_payloads_syncing(false);
    Ok(())
}

// Causes the beacon node at `node_index` to reconnect from the execution layer.
pub async fn reconnect_to_execution_layer<E: EthSpec>(
    network: LocalNetwork<E>,
    node_index: usize,
) -> Result<(), String> {
    network.execution_nodes.read()[node_index]
        .server
        .all_payloads_valid();

    eprintln!("Enabling Execution Node {node_index}");
    Ok(())
}

/// Ensure all validators have attested correctly.
///
/// Checks attestation rewards for head, target, and source.
/// A positive reward indicates a correct vote.
pub async fn check_attestation_correctness<E: EthSpec>(
    network: LocalNetwork<E>,
    start_epoch: u64,
    upto_epoch: u64,
    slot_duration: Duration,
    // Select which node to query. Will use this node to determine the global network performance.
    node_index: usize,
    acceptable_attestation_performance: f64,
) -> Result<(), String> {
    epoch_delay(Epoch::new(upto_epoch), slot_duration, E::slots_per_epoch()).await;

    let remote_node = &network.remote_nodes()?[node_index];

    let mut head_successes: f64 = 0.0;
    let mut target_successes: f64 = 0.0;
    let mut source_successes: f64 = 0.0;
    let mut total: f64 = 0.0;

    let end_epoch = upto_epoch
        .checked_sub(2)
        .ok_or_else(|| "upto_epoch must be >= 2 to have attestation rewards".to_string())?;
    for epoch in start_epoch..=end_epoch {
        let response = remote_node
            .post_beacon_rewards_attestations(Epoch::new(epoch), &[])
            .await
            .map_err(|e| format!("Unable to get attestation rewards for epoch {epoch}: {e}"))?;

        for reward in &response.data.total_rewards {
            total += 1.0;

            // A positive reward means the validator made a correct vote.
            if reward.head > 0 {
                head_successes += 1.0;
            }
            if reward.target > 0 {
                target_successes += 1.0;
            }
            if reward.source > 0 {
                source_successes += 1.0;
            }
        }
    }

    if total == 0.0 {
        return Err("No attestation rewards data found".to_string());
    }

    let head_percent = head_successes / total * 100.0;
    let target_percent = target_successes / total * 100.0;
    let source_percent = source_successes / total * 100.0;

    eprintln!("Total Attestations: {}", total);
    eprintln!("Head: {}: {:.2}%", head_successes, head_percent);
    eprintln!("Target: {}: {:.2}%", target_successes, target_percent);
    eprintln!("Source: {}: {:.2}%", source_successes, source_percent);

    if head_percent < acceptable_attestation_performance {
        return Err("Head percent was below required level".to_string());
    }
    if target_percent < acceptable_attestation_performance {
        return Err("Target percent was below required level".to_string());
    }
    if source_percent < acceptable_attestation_performance {
        return Err("Source percent was below required level".to_string());
    }

    Ok(())
}

/// Verifies block and payload production from slot 1 up to and including `upto_slot`, for a
/// chain whose blocks carry a payload bid (Gloas and later):
///
/// - At most `max_missed_slots` slots have no canonical block.
/// - At most `max_missing_payloads` canonical blocks have a payload that their child does not
///   build on, which is the case if the payload was not revealed or not imported in time.
/// - On every node, the `latest_block_hash` of the state at `upto_slot` is the block hash of
///   the bid of a block of the last epoch, so the execution chain advances with the beacon
///   chain.
/// - The blocks include the votes of at least `min_attester_inclusion_percent` percent of the
///   attesters of the slots before `upto_slot`, of which each of the
///   `attesting_validator_count` validators is one per epoch. The attesters of the validator
///   clients of one node only reach the blocks of the proposers of another node over the
///   attestation subnets.
///
/// The blocks are read from the first node. Prints the counts.
pub async fn verify_block_and_payload_production_up_to<E: EthSpec>(
    network: LocalNetwork<E>,
    upto_slot: Slot,
    slot_duration: Duration,
    max_missed_slots: usize,
    max_missing_payloads: usize,
    attesting_validator_count: usize,
    min_attester_inclusion_percent: usize,
) -> Result<(), String> {
    slot_delay(upto_slot, slot_duration).await;
    let remote_nodes = network.remote_nodes()?;
    let first_node = remote_nodes.first().ok_or("No beacon node to query")?;

    let mut blocks = vec![];
    let mut missed_slots = vec![];
    for slot in 1..=upto_slot.as_u64() {
        let block = first_node
            .get_beacon_blocks::<E>(BlockId::Slot(Slot::new(slot)))
            .await
            .map_err(|e| format!("Failed to get the block at slot {slot}: {e:?}"))?;
        match block {
            Some(block) => blocks.push(block.into_data()),
            None => missed_slots.push(slot),
        }
    }

    // A block builds on the payload of its parent if its bid names the block hash of the bid
    // of its parent as the parent of its own payload.
    let mut missing_payload_slots = vec![];
    for (parent, child) in blocks.iter().zip(blocks.iter().skip(1)) {
        let parent_block_hash = parent
            .payload_bid_block_hash()
            .map_err(|e| format!("Block at slot {} has no payload bid: {e:?}", parent.slot()))?;
        if !child.is_parent_block_full(parent_block_hash) {
            missing_payload_slots.push(parent.slot().as_u64());
        }
    }

    // An attester is named by the slot and the committee of its attestation and its position
    // in the aggregation bits. That holds for attestations of one committee each, which is what
    // a network of the size of a simulation has: one committee per slot.
    let included_attesters = blocks
        .iter()
        .flat_map(|block| block.message().body().attestations())
        .flat_map(|attestation| {
            let attestation_slot = attestation.data().slot;
            let committee_index = attestation.committee_index();
            attestation
                .set_aggregation_bits()
                .into_iter()
                .map(move |position| (attestation_slot, committee_index, position))
        })
        .filter(|(attestation_slot, _, _)| *attestation_slot < upto_slot)
        .collect::<HashSet<_>>()
        .len();
    // The attesters of the slots from 1 to the one before `upto_slot`.
    let expected_attesters = attesting_validator_count * (upto_slot.as_usize().saturating_sub(1))
        / E::slots_per_epoch() as usize;

    println!(
        "Block and payload production up to slot {upto_slot}: {} blocks, missed slots {:?}, \
         blocks whose payload is not built on {:?}, votes of {included_attesters} of \
         {expected_attesters} attesters included",
        blocks.len(),
        missed_slots,
        missing_payload_slots
    );

    if missed_slots.len() > max_missed_slots {
        return Err(format!(
            "Blocks are missing at {} slots, more than the {max_missed_slots} tolerated: \
             {missed_slots:?}",
            missed_slots.len()
        ));
    }
    if missing_payload_slots.len() > max_missing_payloads {
        return Err(format!(
            "The payloads of {} blocks are not built on, more than the {max_missing_payloads} \
             tolerated. Slots: {missing_payload_slots:?}",
            missing_payload_slots.len()
        ));
    }

    if included_attesters * 100 < expected_attesters * min_attester_inclusion_percent {
        return Err(format!(
            "The blocks include the votes of {included_attesters} of {expected_attesters} \
             attesters, fewer than {min_attester_inclusion_percent}%"
        ));
    }

    let recent_block_hashes = blocks
        .iter()
        .filter(|block| block.slot() + E::slots_per_epoch() >= upto_slot)
        .filter_map(|block| block.payload_bid_block_hash().ok())
        .collect::<Vec<_>>();
    for (node_index, remote_node) in remote_nodes.iter().enumerate() {
        let state = remote_node
            .get_debug_beacon_states::<E>(StateId::Slot(upto_slot))
            .await
            .map_err(|e| format!("Failed to get the state at slot {upto_slot}: {e:?}"))?
            .ok_or_else(|| format!("Node {node_index} has no state at slot {upto_slot}"))?
            .into_data();
        let latest_block_hash = *state
            .latest_block_hash()
            .map_err(|e| format!("The state has no latest block hash: {e:?}"))?;
        if !recent_block_hashes.contains(&latest_block_hash) {
            return Err(format!(
                "The latest block hash {latest_block_hash:?} of node {node_index} at slot \
                 {upto_slot} is not the payload of a block of the last epoch"
            ));
        }
    }

    Ok(())
}
