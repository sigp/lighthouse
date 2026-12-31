use crate::transition_blocks::load_from_ssz_with;
use account_utils::validator_definitions::{SigningDefinition, ValidatorDefinitions};
use clap::ArgMatches;
use clap_utils::parse_required;
use eth2_network_config::Eth2NetworkConfig;
use std::{collections::HashSet, fs::File, path::PathBuf};
use types::{BeaconState, EthSpec, ValidatorPubkey};

pub fn run<E: EthSpec>(network: Eth2NetworkConfig, args: &ArgMatches) -> Result<(), String> {
    let spec = network.chain_spec::<E>()?;
    let path: PathBuf = parse_required(args, "genesis")?;
    let mut state: BeaconState<E> = load_from_ssz_with(&path, &spec, BeaconState::from_ssz_bytes)?;
    if state.slot() != spec.genesis_slot || !state.fork_name_unchecked().izar_enabled() {
        return Err("expected an Izar genesis state at the genesis slot".into());
    }
    let definitions: PathBuf = parse_required(args, "definitions")?;
    let file = File::open(&definitions).map_err(|e| format!("{}: {e}", definitions.display()))?;
    let definitions: ValidatorDefinitions = yaml_serde::from_reader(file)
        .map_err(|_| "unable to parse validator definitions".to_string())?;
    let mut checked = HashSet::new();
    for definition in definitions.as_slice().iter().filter(|d| d.enabled) {
        let ValidatorPubkey::Xmss(key) = definition.voting_public_key else {
            continue;
        };
        if !checked.insert(key) {
            return Err(format!("duplicate assigned validator {key}"));
        }
        let SigningDefinition::LocalKeystore {
            voting_keystore_path,
            ..
        } = &definition.signing_definition
        else {
            return Err(format!(
                "expected a local keystore for assigned validator {key}"
            ));
        };
        let index = state
            .get_xmss_validator_index(&key)
            .map_err(|e| format!("{e:?}"))?
            .ok_or_else(|| format!("assigned XMSS key {key} is absent from genesis"))?;
        let record = state
            .get_validator_record(index)
            .map_err(|e| format!("{e:?}"))?;
        let expected = record.vrf_root().map_err(|e| format!("{e:?}"))?;
        let actual = initialized_validators::verified_izar_vrf_root(
            key,
            voting_keystore_path,
            &definition.signing_definition,
            spec.deposit_chain_id,
            args.get_flag("allow-devnet-pruning"),
        )
        .map_err(|e| format!("cannot load assigned validator {key}: {e:?}"))?;
        if actual != expected {
            return Err(format!(
                "VRF root mismatch for genesis validator {index} ({key})"
            ));
        }
    }
    if checked.is_empty() {
        return Err("no enabled XMSS validators in the assignment".into());
    }
    println!(
        "Verified {} assigned XMSS validators and their VRF roots against genesis",
        checked.len()
    );
    Ok(())
}
