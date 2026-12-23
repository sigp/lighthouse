//! A helper library for parsing values from `clap::ArgMatches`.

use clap::ArgMatches;
use clap::builder::styling::*;
use eth2_network_config::{
    Eth2NetworkConfig, default_hardcoded_network_for_preset, supported_hardcoded_net_names,
};
use ssz::Decode;
use std::path::PathBuf;
use std::str::FromStr;
use types::{ChainSpec, Config, EthSpec, EthSpecId, Spec};

pub mod flags;

pub const BAD_TESTNET_DIR_MESSAGE: &str = "The hard-coded testnet directory was invalid. \
                                        This happens when Lighthouse is migrating between spec versions \
                                        or when there is no default public network to connect to. \
                                        During these times you must specify a --testnet-dir.";

pub const FLAG_HEADER: &str = "Flags";

/// The default network name as a string.
pub const fn default_network_name() -> &'static str {
    Spec::PRESET_BASE
}

/// The default hardcoded network to load when no network flags are supplied.
pub const fn default_hardcoded_network() -> Option<&'static str> {
    default_hardcoded_network_for_preset(Spec::SPEC_ID)
}

/// Try to parse the eth2 network config from the `network`, `testnet-dir` flags in that order.
/// Returns the compiled preset's default hardcoded network if neither flag is set and one exists.
pub fn get_eth2_network_config(cli_args: &ArgMatches) -> Result<Eth2NetworkConfig, String> {
    let optional_network_config = if cli_args.contains_id("network") {
        parse_hardcoded_network(cli_args, "network")?
    } else if cli_args.contains_id("testnet-dir") {
        parse_testnet_dir(cli_args, "testnet-dir")?
    } else {
        // If neither is present, assume the default hardcoded network for this compiled preset.
        let network_name = default_hardcoded_network().ok_or_else(|| {
            "This binary was compiled for the minimal preset, which has no default hardcoded \
             network. Please specify --network or --testnet-dir."
                .to_string()
        })?;
        Eth2NetworkConfig::constant(network_name)?
    };

    let eth2_network_config =
        optional_network_config.ok_or_else(|| BAD_TESTNET_DIR_MESSAGE.to_string())?;

    Ok(eth2_network_config)
}

/// Attempts to load the testnet dir at the path if `name` is in `matches`, returning an error if
/// the path cannot be found or the testnet dir is invalid.
pub fn parse_testnet_dir(
    matches: &ArgMatches,
    name: &'static str,
) -> Result<Option<Eth2NetworkConfig>, String> {
    let path = parse_required::<PathBuf>(matches, name)?;
    Eth2NetworkConfig::load(path.clone())
        .map_err(|e| format!("Unable to open testnet dir at {:?}: {}", path, e))
        .map(Some)
}

/// Attempts to load a hardcoded network config if `name` is in `matches`, returning an error if
/// the name is not a valid network name.
pub fn parse_hardcoded_network(
    matches: &ArgMatches,
    name: &str,
) -> Result<Option<Eth2NetworkConfig>, String> {
    let network_name = parse_required::<String>(matches, name)?;
    Eth2NetworkConfig::constant(network_name.as_str())
}

/// Errors if the network uses a different preset from the one this binary was compiled for.
pub fn check_network_preset(eth2_network_config: &Eth2NetworkConfig) -> Result<(), String> {
    let network_preset = eth2_network_config.eth_spec_id()?;
    if network_preset == Spec::SPEC_ID {
        return Ok(());
    }

    let build_hint = match network_preset {
        EthSpecId::Mainnet => "without the `spec-minimal` or `spec-gnosis` features".to_string(),
        other => format!("with `--features spec-{other}`"),
    };
    let supported_networks = match supported_hardcoded_net_names() {
        [] => "none (use --testnet-dir)".to_string(),
        names => names.join(", "),
    };
    Err(format!(
        "This binary was compiled for the `{}` preset and cannot run a `{}` preset network. \
         Build it {} to run this network. Built-in networks for this binary: {}.",
        Spec::PRESET_BASE,
        network_preset,
        build_hint,
        supported_networks,
    ))
}

/// If `name` is in `matches`, parses the value as a path. Otherwise, attempts to find the user's
/// home directory and appends `default` to it.
pub fn parse_path_with_default_in_home_dir(
    matches: &ArgMatches,
    name: &'static str,
    default: PathBuf,
) -> Result<PathBuf, String> {
    matches
        .get_one::<String>(name)
        .map(|dir| {
            dir.parse::<PathBuf>()
                .map_err(|e| format!("Unable to parse {}: {}", name, e))
        })
        .unwrap_or_else(|| {
            dirs::home_dir()
                .map(|home| home.join(default))
                .ok_or_else(|| format!("Unable to locate home directory. Try specifying {}", name))
        })
}

/// Returns the value of `name` or an error if it is not in `matches` or does not parse
/// successfully using `std::string::FromStr`.
pub fn parse_required<T>(matches: &ArgMatches, name: &str) -> Result<T, String>
where
    T: FromStr,
    <T as FromStr>::Err: std::fmt::Display,
{
    parse_optional(matches, name)?.ok_or_else(|| format!("{} not specified", name))
}

/// Returns the value of `name` (if present) or an error if it does not parse successfully using
/// `std::string::FromStr`.
pub fn parse_optional<T>(matches: &ArgMatches, name: &str) -> Result<Option<T>, String>
where
    T: FromStr,
    <T as FromStr>::Err: std::fmt::Display,
{
    matches
        .try_get_one::<String>(name)
        .map_err(|e| format!("Unable to parse {}: {}", name, e))?
        .map(|val| {
            val.parse()
                .map_err(|e| format!("Unable to parse {}: {}", name, e))
        })
        .transpose()
}

/// Returns the value of `name` or an error if it is not in `matches` or does not parse
/// successfully using `ssz::Decode`.
///
/// Expects the value of `name` to be 0x-prefixed ASCII-hex.
pub fn parse_ssz_required<T: Decode>(
    matches: &ArgMatches,
    name: &'static str,
) -> Result<T, String> {
    parse_ssz_optional(matches, name)?.ok_or_else(|| format!("{} not specified", name))
}

/// Returns the value of `name` (if present) or an error if it does not parse successfully using
/// `ssz::Decode`.
///
/// Expects the value of `name` (if any) to be 0x-prefixed ASCII-hex.
pub fn parse_ssz_optional<T: Decode>(
    matches: &ArgMatches,
    name: &'static str,
) -> Result<Option<T>, String> {
    matches
        .get_one::<String>(name)
        .map(|val| {
            if let Some(stripped) = val.strip_prefix("0x") {
                let vec = hex::decode(stripped)
                    .map_err(|e| format!("Unable to parse {} as hex: {:?}", name, e))?;

                T::from_ssz_bytes(&vec)
                    .map_err(|e| format!("Unable to parse {} as SSZ: {:?}", name, e))
            } else {
                Err(format!("Unable to parse {}, must have 0x prefix", name))
            }
        })
        .transpose()
}

/// Writes configs to file if `dump-config` or `dump-chain-config` flags are set
pub fn check_dump_configs<S, E>(
    matches: &ArgMatches,
    config: S,
    spec: &ChainSpec,
) -> Result<(), String>
where
    S: serde::Serialize,
    E: EthSpec,
{
    if let Some(dump_path) = parse_optional::<PathBuf>(matches, "dump-config")? {
        let mut file = std::fs::File::create(dump_path)
            .map_err(|e| format!("Failed to open file for writing config: {:?}", e))?;
        serde_json::to_writer(&mut file, &config)
            .map_err(|e| format!("Error serializing config: {:?}", e))?;
    }
    if let Some(dump_path) = parse_optional::<PathBuf>(matches, "dump-chain-config")? {
        let chain_config = Config::from_chain_spec::<E>(spec);
        let mut file = std::fs::File::create(dump_path)
            .map_err(|e| format!("Failed to open file for writing chain config: {:?}", e))?;
        yaml_serde::to_writer(&mut file, &chain_config)
            .map_err(|e| format!("Error serializing config: {:?}", e))?;
    }
    Ok(())
}

pub fn get_color_style() -> Styles {
    Styles::styled()
        .header(AnsiColor::Yellow.on_default())
        .usage(AnsiColor::Green.on_default())
        .literal(AnsiColor::Green.on_default())
        .placeholder(AnsiColor::Green.on_default())
}

pub fn parse_flag(matches: &ArgMatches, name: &str) -> bool {
    *matches.get_one::<bool>(name).unwrap_or(&false)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hardcoded_network(name: &str) -> Eth2NetworkConfig {
        Eth2NetworkConfig::constant(name)
            .expect("should decode hardcoded network")
            .expect("hardcoded network should exist")
    }

    #[test]
    fn check_network_preset_accepts_only_compiled_preset() {
        // No hardcoded network uses the minimal preset, so relabel one.
        let mut minimal_network = hardcoded_network("mainnet");
        minimal_network.config.preset_base = EthSpecId::Minimal.to_string();

        for (name, network, preset) in [
            ("mainnet", hardcoded_network("mainnet"), EthSpecId::Mainnet),
            ("sepolia", hardcoded_network("sepolia"), EthSpecId::Mainnet),
            ("gnosis", hardcoded_network("gnosis"), EthSpecId::Gnosis),
            ("chiado", hardcoded_network("chiado"), EthSpecId::Gnosis),
            ("minimal", minimal_network, EthSpecId::Minimal),
        ] {
            let result = check_network_preset(&network);
            assert_eq!(
                result.is_ok(),
                preset == Spec::SPEC_ID,
                "{name} network on a {} build: {result:?}",
                Spec::SPEC_ID
            );
        }
    }
}
