use clap::ArgMatches;
use clap_utils::parse_required;
use eth2_network_config::Eth2NetworkConfig;
use state_processing::common::{
    attesting_indices_base, attesting_indices_electra, attesting_indices_gloas,
};
use std::fs::File;
use std::io::Read;
use std::path::{Path, PathBuf};
use types::*;

fn read_file_bytes(filename: &Path) -> Result<Vec<u8>, String> {
    let mut bytes = vec![];
    let mut file = File::open(filename)
        .map_err(|e| format!("Unable to open {}: {}", filename.display(), e))?;
    file.read_to_end(&mut bytes)
        .map_err(|e| format!("Unable to read {}: {}", filename.display(), e))?;
    Ok(bytes)
}

pub fn run<E: EthSpec>(
    network_config: Option<Eth2NetworkConfig>,
    matches: &ArgMatches,
) -> Result<(), String> {
    let spec = &match network_config {
        Some(network_config) => network_config.chain_spec::<E>()?,
        None => E::default_spec(),
    };

    let state_file: PathBuf = parse_required(matches, "state")?;
    let attestations_file: PathBuf = parse_required(matches, "attestations")?;

    let mut state = BeaconState::<E>::from_ssz_bytes(&read_file_bytes(&state_file)?, spec)
        .map_err(|e| format!("Invalid state: {:?}", e))?;
    state
        .build_all_committee_caches(spec)
        .map_err(|e| format!("{:?}", e))?;

    let attestations: Vec<Attestation<E>> =
        serde_json::from_slice(&read_file_bytes(&attestations_file)?)
            .map_err(|e| format!("Invalid attestation list: {:?}", e))?;

    let indexed_attestations = attestations
        .into_iter()
        .map(|att| match att {
            Attestation::Base(att) => {
                let committee = state.get_beacon_committee(att.data.slot, att.data.index)?;
                attesting_indices_base::get_indexed_attestation(committee.committee, &att)
            }
            Attestation::Electra(att) => {
                attesting_indices_electra::get_indexed_attestation_from_state(&state, &att)
            }
            Attestation::Gloas(att) => {
                attesting_indices_gloas::get_indexed_attestation_from_state(&state, &att)
            }
        })
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| format!("Error constructing indexed attestation: {:?}", e))?;

    let string_output = serde_json::to_string_pretty(&indexed_attestations)
        .map_err(|e| format!("Unable to convert to JSON: {:?}", e))?;
    println!("{}", string_output);

    Ok(())
}
