//! Writes what a local testnet that is at the Pq fork from genesis starts from: a testnet
//! directory with the config and an interop genesis state, and a directory of validator
//! keystores for each node.
//!
//! The genesis state registers, for each validator, the post-quantum keys that
//! `genesis::PqKeys::interop` derives from its interop BLS secret key. A validator client signs
//! with the same keys when it is started with `--insecure-interop-pq-signers` and the VRF tree
//! depth given here. Everyone knows these keys: this is for testing only.

use clap::ArgMatches;
use clap_utils::{parse_optional, parse_required};
use eth2_network_config::{Eth2NetworkConfig, GenesisStateSource};
use execution_layer::test_utils::generate_genesis_header;
use genesis::{INTEROP_VRF_TREE_DEPTH, InteropGenesisBuilder};
use rayon::prelude::*;
use serde_json::Value;
use ssz::Encode;
use std::fs;
use std::path::{Path, PathBuf};
use std::str::FromStr;
use types::test_utils::generate_deterministic_keypairs;
use types::{
    ChainSpec, Config, EthSpec, ExecutionBlockHash, ExecutionPayloadHeader,
    ExecutionPayloadHeaderFulu, ForkName, Hash256, Uint256,
};
use validator_dir::insecure_keys::build_deterministic_validator_dirs;

/// The name of the network in `config.yaml`.
const CONFIG_NAME: &str = "pq-local";

pub fn run<E: EthSpec>(matches: &ArgMatches) -> Result<(), String> {
    let output_dir: PathBuf = parse_required(matches, "output-dir")?;
    let validators_dir: PathBuf = parse_required(matches, "validators-dir")?;
    let node_count: usize = parse_required(matches, "node-count")?;
    let validators_per_node: usize = parse_required(matches, "validators-per-node")?;
    let genesis_time: u64 = parse_required(matches, "genesis-time")?;
    let execution_genesis_block: Option<PathBuf> =
        parse_optional(matches, "execution-genesis-block")?;
    let deposit_chain_id: Option<u64> = parse_optional(matches, "deposit-chain-id")?;
    let vrf_tree_depth: usize =
        parse_optional(matches, "vrf-tree-depth")?.unwrap_or(INTEROP_VRF_TREE_DEPTH);
    let config_overrides = matches
        .get_many::<String>("config-override")
        .map(|values| values.cloned().collect::<Vec<_>>())
        .unwrap_or_default();
    let force = matches.get_flag("force");

    let validator_count = node_count
        .checked_mul(validators_per_node)
        .filter(|count| *count > 0)
        .ok_or("--node-count and --validators-per-node must not be zero")?;
    if vrf_tree_depth > types::consts::pq::VRF_TREE_DEPTH {
        return Err(format!(
            "--vrf-tree-depth must be at most {}",
            types::consts::pq::VRF_TREE_DEPTH
        ));
    }
    if output_dir.exists() && !force {
        return Err(format!(
            "{} already exists, use --force to overwrite its files",
            output_dir.display()
        ));
    }

    // Every fork is active from genesis, Heze included: a Pq genesis state is the upgrade of a
    // Heze state.
    let mut spec = ForkName::Pq.make_genesis_spec(E::default_spec());
    spec.config_name = Some(CONFIG_NAME.to_string());
    spec.min_genesis_time = genesis_time;
    spec.genesis_delay = 0;
    spec.min_genesis_active_validator_count = validator_count as u64;
    if let Some(deposit_chain_id) = deposit_chain_id {
        spec.deposit_chain_id = deposit_chain_id;
        spec.deposit_network_id = deposit_chain_id;
    }
    let spec = apply_config_overrides::<E>(&spec, &config_overrides)?;
    if spec.pq_fork_epoch != Some(E::genesis_epoch()) {
        return Err("PQ_FORK_EPOCH must be 0: this command builds a Pq genesis state".to_string());
    }

    // The state commits to the genesis block of the execution chain: the first payload is built
    // on its hash.
    let execution_payload_header = match &execution_genesis_block {
        Some(path) => execution_payload_header_from_json::<E>(path, genesis_time)?,
        None => generate_genesis_header::<E>(&spec)
            .ok_or("no execution genesis header for the genesis fork")?,
    };
    let execution_block_hash = execution_payload_header.block_hash();

    eprintln!(
        "Building the Pq genesis state of {validator_count} validators (VRF tree depth \
         {vrf_tree_depth})"
    );
    let keypairs = generate_deterministic_keypairs(validator_count);
    let genesis_state = InteropGenesisBuilder::<E>::new()
        .set_execution_payload_header(execution_payload_header)
        .set_vrf_tree_depth(vrf_tree_depth)
        .build_genesis_state(
            &keypairs,
            genesis_time,
            execution_block_hash.into_root(),
            &spec,
        )?;

    let network_config = Eth2NetworkConfig {
        deposit_contract_deploy_block: 0,
        boot_enr: None,
        genesis_state_source: GenesisStateSource::IncludedBytes,
        genesis_state_bytes: Some(genesis_state.as_ssz_bytes().into()),
        config: Config::from_chain_spec::<E>(&spec),
        kzg_trusted_setup: kzg::trusted_setup::get_trusted_setup(),
    };
    network_config.force_write_to_file(output_dir.clone())?;

    // The validators of node `n` are the interop validators `n * validators_per_node` and on.
    (0..node_count).into_par_iter().try_for_each(|node| {
        let node_dir = validators_dir.join(format!("node_{}", node.saturating_add(1)));
        let first = node.saturating_mul(validators_per_node);
        let indices = (first..first.saturating_add(validators_per_node)).collect::<Vec<_>>();
        for dir in ["validators", "secrets"] {
            fs::create_dir_all(node_dir.join(dir))
                .map_err(|e| format!("Unable to create {}: {e}", node_dir.join(dir).display()))?;
        }
        build_deterministic_validator_dirs(
            node_dir.join("validators"),
            node_dir.join("secrets"),
            &indices,
        )
    })?;

    println!("testnet_dir: {}", output_dir.display());
    println!("validator_count: {validator_count}");
    println!("genesis_time: {genesis_time}");
    println!(
        "genesis_validators_root: {:?}",
        genesis_state.genesis_validators_root()
    );
    println!("execution_genesis_block_hash: {execution_block_hash:?}");
    println!("core_size: {}", spec.core_size);
    println!("orbit_size: {}", spec.orbit_size);
    println!("vrf_tree_depth: {vrf_tree_depth}");
    Ok(())
}

/// `spec` with the values of `overrides`, each a `KEY=VALUE` with a key of `config.yaml`.
fn apply_config_overrides<E: EthSpec>(
    spec: &ChainSpec,
    overrides: &[String],
) -> Result<ChainSpec, String> {
    if overrides.is_empty() {
        return Ok(spec.clone());
    }
    let mut config = yaml_serde::to_value(Config::from_chain_spec::<E>(spec))
        .map_err(|e| format!("Unable to encode the config: {e}"))?;
    let mapping = config
        .as_mapping_mut()
        .ok_or("the config is not a YAML mapping")?;
    for config_override in overrides {
        let (key, value) = config_override
            .split_once('=')
            .ok_or_else(|| format!("--config-override takes KEY=VALUE, got {config_override}"))?;
        if !mapping.contains_key(key) {
            return Err(format!("{key} is not a key of config.yaml"));
        }
        let value = yaml_serde::from_str::<yaml_serde::Value>(value)
            .map_err(|e| format!("Unable to parse the value of {key}: {e}"))?;
        mapping.insert(key.into(), value);
    }
    yaml_serde::from_value::<Config>(config)
        .map_err(|e| format!("Unable to apply --config-override: {e}"))?
        .apply_to_chain_spec::<E>(spec)
        .ok_or_else(|| "the overridden config does not fit the preset".to_string())
}

/// The header of the genesis block of the execution chain, from the JSON that
/// `eth_getBlockByNumber("0x0", false)` returns for it.
///
/// The genesis state keeps the hash of the block, which the first payload is built on, and
/// its gas limit and `mixHash`. A Fulu header carries them into the state whichever fork is
/// active at genesis.
fn execution_payload_header_from_json<E: EthSpec>(
    path: &Path,
    genesis_time: u64,
) -> Result<ExecutionPayloadHeader<E>, String> {
    let json =
        fs::read_to_string(path).map_err(|e| format!("Unable to read {}: {e}", path.display()))?;
    let block: Value = serde_json::from_str(&json)
        .map_err(|e| format!("Unable to parse {}: {e}", path.display()))?;
    // Accept the JSON-RPC response as well as its `result`.
    let block = block.get("result").unwrap_or(&block);

    let field = |name: &str| {
        block
            .get(name)
            .and_then(Value::as_str)
            .ok_or_else(|| format!("{} has no \"{name}\"", path.display()))
    };
    let hash = |name: &str| {
        Hash256::from_str(field(name)?).map_err(|e| format!("invalid \"{name}\": {e}"))
    };
    let quantity = |name: &str| {
        let hex = field(name)?;
        u64::from_str_radix(hex.trim_start_matches("0x"), 16)
            .map_err(|e| format!("invalid \"{name}\" {hex}: {e}"))
    };

    let timestamp = quantity("timestamp")?;
    if timestamp > genesis_time {
        return Err(format!(
            "the execution genesis block has timestamp {timestamp}, after the genesis time \
             {genesis_time}: the payload of slot 1 could not follow it"
        ));
    }
    let base_fee_per_gas = match block.get("baseFeePerGas").and_then(Value::as_str) {
        Some(hex) => Uint256::from_str_radix(hex.trim_start_matches("0x"), 16)
            .map_err(|e| format!("invalid \"baseFeePerGas\" {hex}: {e}"))?,
        None => Uint256::ZERO,
    };

    Ok(ExecutionPayloadHeader::Fulu(ExecutionPayloadHeaderFulu {
        parent_hash: ExecutionBlockHash::from_root(hash("parentHash")?),
        state_root: hash("stateRoot")?,
        receipts_root: hash("receiptsRoot")?,
        prev_randao: hash("mixHash")?,
        block_number: quantity("number")?,
        gas_limit: quantity("gasLimit")?,
        gas_used: quantity("gasUsed")?,
        timestamp,
        base_fee_per_gas,
        block_hash: ExecutionBlockHash::from_root(hash("hash")?),
        ..Default::default()
    }))
}
