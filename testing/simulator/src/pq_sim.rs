//! A simulation of a network that runs the Pq fork from genesis: beacon nodes with a mock
//! execution layer, and validator clients that sign with XMSS keys.
//!
//! The genesis state is an interop state, so the validators sign with the post-quantum keys
//! that are derived from their BLS keys: the validator clients run with
//! `insecure_interop_pq_signers`.

use crate::local_network::LocalNetworkParams;
use crate::retry::with_retry;
use crate::{LocalNetwork, checks};
use clap::ArgMatches;
use environment::tracing_common;
use futures::prelude::*;
use logging::build_workspace_filter;
use node_test_rig::{
    ValidatorFiles,
    environment::{EnvironmentBuilder, LoggerConfig},
    testing_validator_config,
};
use rayon::prelude::*;
use std::cmp::max;
use std::path::PathBuf;
use std::sync::Arc;
use tokio::time::sleep;
use tracing::Level;
use tracing_subscriber::prelude::*;
use tracing_subscriber::{EnvFilter, layer::SubscriberExt, util::SubscriberInitExt};
use types::{Epoch, EthSpec, ForkName, MinimalEthSpec};

const END_EPOCH: u64 = 8;
/// The beacon nodes derive the XMSS keys and the VRF trees of the validators for the genesis
/// state, and the validator clients derive them again, before genesis.
const GENESIS_DELAY: u64 = 50;
/// The epoch at which a beacon node without validators joins the network and syncs.
const SYNC_NODE_START_EPOCH: u64 = END_EPOCH - 3;
/// The count of slots without a block that the simulation tolerates.
const MAX_MISSED_SLOTS: usize = 2;
/// The count of blocks whose payload is not built on that the simulation tolerates.
const MAX_MISSING_PAYLOADS: usize = 2;
/// The share of the attesters whose votes the blocks must include. Votes of the first slots can
/// be lost: a node joins the attestation subnets with the first subscription of its validator
/// client.
const MIN_ATTESTER_INCLUSION_PERCENT: usize = 90;
/// The share of the validators that are in the core of the attesting set, whose votes justify
/// and count in fork choice.
const CORE_PERCENT: usize = 80;
/// The share of the validators that the orbit of the attesting set has a seat for: half of
/// the validators outside the core, drawn anew for each epoch. They attest too. The rest
/// propose and do not attest.
const ORBIT_PERCENT: usize = 10;

const SUGGESTED_FEE_RECIPIENT: [u8; 20] =
    [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];

#[allow(clippy::large_stack_frames)]
pub fn run_pq_sim(matches: &ArgMatches) -> Result<(), String> {
    let (_name, subcommand_matches) = matches.subcommand().expect("subcommand");
    let node_count = subcommand_matches
        .get_one::<String>("nodes")
        .expect("missing nodes default")
        .parse::<usize>()
        .expect("missing nodes default");
    // A beacon node without validators that is added with a delay.
    let extra_nodes: usize = 1;
    let validators_per_node = subcommand_matches
        .get_one::<String>("validators-per-node")
        .expect("missing validators-per-node default")
        .parse::<usize>()
        .expect("missing validators-per-node default");
    let speed_up_factor = subcommand_matches
        .get_one::<String>("speed-up-factor")
        .expect("missing speed-up-factor default")
        .parse::<u64>()
        .expect("missing speed-up-factor default");
    let log_level = subcommand_matches
        .get_one::<String>("debug-level")
        .expect("missing debug-level");

    let continue_after_checks = subcommand_matches.get_flag("continue-after-checks");
    let log_dir = subcommand_matches
        .get_one::<String>("log-dir")
        .map(PathBuf::from);
    let disable_stdout_logging = subcommand_matches.get_flag("disable-stdout-logging");

    println!("PQ Simulator:");
    println!(" nodes: {}", node_count);
    println!(" validators-per-node: {}", validators_per_node);
    println!(" core-percent: {}", CORE_PERCENT);
    println!(" orbit-percent: {}", ORBIT_PERCENT);
    println!(" speed-up-factor: {}", speed_up_factor);
    println!(" continue-after-checks: {}", continue_after_checks);
    println!(" log-dir: {:?}", log_dir);
    println!(" disable-stdout-logging: {}", disable_stdout_logging);

    // Generate the directories and keystores required for the validator clients. The keystores
    // hold the BLS keys of the interop validators, which their post-quantum keys are derived
    // from.
    let validator_files = (0..node_count)
        .into_par_iter()
        .map(|i| {
            println!(
                "Generating keystores for validator {} of {}",
                i + 1,
                node_count
            );

            let indices =
                (i * validators_per_node..(i + 1) * validators_per_node).collect::<Vec<_>>();
            ValidatorFiles::with_keystores(&indices).unwrap()
        })
        .collect::<Vec<_>>();

    let (
        env_builder,
        logger_config,
        stdout_logging_layer,
        file_logging_layer,
        _sse_logging_layer_opt,
        libp2p_discv5_layer,
    ) = tracing_common::construct_logger(
        LoggerConfig {
            path: log_dir,
            debug_level: tracing_common::parse_level(&log_level.clone()),
            logfile_debug_level: tracing_common::parse_level(&log_level.clone()),
            log_format: None,
            logfile_format: None,
            log_color: true,
            logfile_color: false,
            disable_log_timestamp: false,
            max_log_size: 200,
            max_log_number: 5,
            compression: false,
            is_restricted: true,
            sse_logging: false,
            extra_info: false,
        },
        matches,
        EnvironmentBuilder::minimal(),
    );

    let workspace_filter = build_workspace_filter()?;
    let mut logging_layers = vec![];
    if !disable_stdout_logging {
        logging_layers.push(
            stdout_logging_layer
                .with_filter(logger_config.debug_level)
                .with_filter(workspace_filter.clone())
                .boxed(),
        );
    }
    if let Some(file_logging_layer) = file_logging_layer {
        logging_layers.push(
            file_logging_layer
                .with_filter(logger_config.logfile_debug_level)
                .with_filter(workspace_filter)
                .boxed(),
        );
    }
    if let Some(libp2p_discv5_layer) = libp2p_discv5_layer {
        logging_layers.push(
            libp2p_discv5_layer
                .with_filter(
                    EnvFilter::builder()
                        .with_default_directive(Level::DEBUG.into())
                        .from_env_lossy(),
                )
                .boxed(),
        );
    }

    if let Err(e) = tracing_subscriber::registry()
        .with(logging_layers)
        .try_init()
    {
        eprintln!("Failed to initialize dependency logging: {e}");
    }

    let mut env = env_builder.multi_threaded_tokio_runtime()?.build()?;

    // Every fork is active from genesis, Pq included.
    let mut spec = ForkName::Pq.make_genesis_spec((*env.eth2_config.spec).clone());

    let total_validator_count = validators_per_node * node_count;
    let genesis_delay = GENESIS_DELAY;

    let mut slot_duration_ms = spec.get_slot_duration().as_millis() as u64;
    slot_duration_ms /= speed_up_factor;
    slot_duration_ms = max(1_000, slot_duration_ms);
    spec = spec.set_slot_duration_ms::<MinimalEthSpec>(slot_duration_ms);

    spec.genesis_delay = genesis_delay;
    spec.min_genesis_time = 0;
    spec.min_genesis_active_validator_count = total_validator_count as u64;
    spec.core_size = (total_validator_count * CORE_PERCENT / 100) as u64;
    spec.orbit_size = (total_validator_count * ORBIT_PERCENT / 100) as u64;
    let attesting_validator_count = (spec.core_size + spec.orbit_size) as usize;
    let spec = Arc::new(spec);
    env.eth2_config.spec = spec.clone();

    let slot_duration = spec.get_slot_duration();
    let slots_per_epoch = MinimalEthSpec::slots_per_epoch();
    let end_slot = Epoch::new(END_EPOCH).start_slot(slots_per_epoch);

    let context = env.core_context();

    let main_future = async {
        /*
         * Create a new `LocalNetwork` with one beacon node.
         */
        let max_retries = 3;
        let (network, mut beacon_config, mock_execution_config) = with_retry(max_retries, || {
            Box::pin(LocalNetwork::create_local_network(
                None,
                None,
                LocalNetworkParams {
                    validator_count: total_validator_count,
                    node_count,
                    extra_nodes,
                    proposer_nodes: 0,
                    genesis_delay,
                },
                context.clone(),
            ))
        })
        .await?;

        // There is no light client protocol at Pq.
        beacon_config.network.enable_light_client_server = false;
        beacon_config.chain.enable_light_client_server = false;

        // Add nodes to the network.
        for _ in 0..node_count {
            network
                .add_beacon_node(beacon_config.clone(), mock_execution_config.clone(), false)
                .await?;
        }

        /*
         * One by one, add validators to the network.
         */
        let executor = context.executor.clone();
        for (i, files) in validator_files.into_iter().enumerate() {
            let network_1 = network.clone();
            executor.spawn(
                async move {
                    let mut validator_config = testing_validator_config();
                    validator_config.validator_store.fee_recipient =
                        Some(SUGGESTED_FEE_RECIPIENT.into());
                    // The keystores hold BLS keys only: sign with the post-quantum keys that an
                    // interop genesis state derives from them.
                    validator_config.insecure_interop_pq_signers = true;
                    // Every second validator client publishes the payload envelope that its
                    // node returns with the block. The others fetch it from the node.
                    validator_config.stateless_block_production = i % 2 == 1;
                    println!("Adding validator client {}", i);

                    network_1
                        .add_validator_client(validator_config, i, files)
                        .await
                        .expect("should add validator");
                },
                "vc",
            );
        }

        // Set all payloads as valid. This effectively assumes the EL is infalliable.
        network.execution_nodes.write().iter().for_each(|node| {
            node.server.all_payloads_valid();
        });

        let duration_to_genesis = network.duration_to_genesis().await?;
        println!("Duration to genesis: {}", duration_to_genesis.as_secs());
        sleep(duration_to_genesis).await;

        /*
         * Start the checks that ensure the network performs as expected.
         *
         * As in the basic simulation, the checks count time from genesis, so they rely on the
         * validator clients being ready by then.
         */
        let network_1 = network.clone();

        let (
            first_finalization,
            last_finalization,
            production,
            validator_count,
            blobs,
            start_node_with_delay,
            sync,
        ) = futures::join!(
            // Check that the chain finalizes at the first given opportunity.
            checks::verify_first_finalization(network.clone(), slot_duration),
            // Check that the chain keeps finalizing until the end, on every node, including
            // the one that synced.
            async {
                checks::epoch_delay(Epoch::new(END_EPOCH), slot_duration, slots_per_epoch).await;
                checks::verify_all_finalized_at(network.clone(), Epoch::new(END_EPOCH - 2)).await
            },
            // Check that a block is produced and its payload imported at (nearly) every slot,
            // that the execution chain of every node advances with its beacon chain, and that
            // the blocks include the votes of (nearly) all attesters.
            checks::verify_block_and_payload_production_up_to(
                network.clone(),
                end_slot,
                slot_duration,
                MAX_MISSED_SLOTS,
                MAX_MISSING_PAYLOADS,
                attesting_validator_count,
                MIN_ATTESTER_INCLUSION_PERCENT,
            ),
            // Check that the chain starts with the expected validator count.
            checks::verify_initial_validator_count(
                network.clone(),
                slot_duration,
                total_validator_count,
            ),
            // Check that the blobs of every block are available.
            checks::verify_full_blob_production_up_to(
                network.clone(),
                Epoch::new(0).start_slot(slots_per_epoch),
                end_slot,
                slot_duration
            ),
            network_1.add_beacon_node_with_delay(
                beacon_config.clone(),
                mock_execution_config.clone(),
                SYNC_NODE_START_EPOCH,
                slot_duration,
                slots_per_epoch
            ),
            checks::ensure_node_synced_up_to_slot(
                network.clone(),
                // This must be set to be the node which was just created. Should be equal to
                // `node_count`.
                node_count,
                end_slot,
                slot_duration,
            ),
        );

        production?;
        first_finalization?;
        last_finalization?;
        validator_count?;
        blobs?;
        start_node_with_delay?;
        sync?;

        // The `final_future` either completes immediately or never completes, depending on the value
        // of `continue_after_checks`.

        if continue_after_checks {
            future::pending::<()>().await;
        }
        /*
         * End the simulation by dropping the network. This will kill all running beacon nodes and
         * validator clients.
         */
        println!(
            "Simulation complete. Finished with {} beacon nodes and {} validator clients",
            network.beacon_node_count() + network.proposer_node_count(),
            network.validator_client_count()
        );

        // Be explicit about dropping the network, as this kills all the nodes. This ensures
        // all the checks have adequate time to pass.
        drop(network);
        Ok::<(), String>(())
    };

    env.runtime().block_on(main_future).unwrap();

    env.fire_signal();
    env.shutdown_on_idle();

    Ok(())
}
