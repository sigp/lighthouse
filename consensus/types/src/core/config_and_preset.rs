use maplit::hashmap;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::HashMap;
use superstruct::superstruct;

use crate::core::{
    AltairPreset, BasePreset, BellatrixPreset, CapellaPreset, ChainSpec, Config, DenebPreset,
    ElectraPreset, EthSpec, FuluPreset, GloasPreset, HezePreset, IzarPreset, consts,
};

/// Fusion of a runtime-config with the compile-time preset values.
///
/// Mostly useful for the API.
#[superstruct(
    variants(Deneb, Electra, Fulu, Gloas, Heze, Izar),
    variant_attributes(derive(Serialize, Deserialize, Debug, PartialEq, Clone))
)]
#[derive(Serialize, Deserialize, Debug, PartialEq, Clone)]
#[serde(untagged)]
pub struct ConfigAndPreset {
    #[serde(flatten)]
    pub config: Config,

    #[serde(flatten)]
    pub base_preset: BasePreset,
    #[serde(flatten)]
    pub altair_preset: AltairPreset,
    #[serde(flatten)]
    pub bellatrix_preset: BellatrixPreset,
    #[serde(flatten)]
    pub capella_preset: CapellaPreset,
    #[serde(flatten)]
    pub deneb_preset: DenebPreset,
    #[superstruct(only(Electra, Fulu, Gloas, Heze, Izar))]
    #[serde(flatten)]
    pub electra_preset: ElectraPreset,
    #[superstruct(only(Fulu, Gloas, Heze, Izar))]
    #[serde(flatten)]
    pub fulu_preset: FuluPreset,
    #[superstruct(only(Gloas, Heze, Izar))]
    #[serde(flatten)]
    pub gloas_preset: GloasPreset,
    #[superstruct(only(Heze, Izar))]
    #[serde(flatten)]
    pub heze_preset: HezePreset,
    #[superstruct(only(Izar))]
    #[serde(flatten)]
    pub izar_preset: IzarPreset,
    /// The `extra_fields` map allows us to gracefully decode fields intended for future hard forks.
    #[serde(flatten)]
    pub extra_fields: HashMap<String, Value>,
}

impl ConfigAndPreset {
    pub fn from_chain_spec<E: EthSpec>(spec: &ChainSpec) -> Self {
        let mut config = Config::from_chain_spec::<E>(spec);
        let base_preset = BasePreset::from_chain_spec::<E>(spec);
        let altair_preset = AltairPreset::from_chain_spec::<E>(spec);
        let bellatrix_preset = BellatrixPreset::from_chain_spec::<E>(spec);
        let capella_preset = CapellaPreset::from_chain_spec::<E>(spec);
        let deneb_preset = DenebPreset::from_chain_spec::<E>(spec);
        let extra_fields = get_extra_fields(spec);

        if !spec.is_gloas_scheduled() {
            // Remove gas limit schedule for backwards-compatibility.
            config.gas_limit_schedule.set_skip_serializing();
        }

        if spec.is_izar_scheduled() {
            let electra_preset = ElectraPreset::from_chain_spec::<E>(spec);
            let fulu_preset = FuluPreset::from_chain_spec::<E>(spec);
            let gloas_preset = GloasPreset::from_chain_spec::<E>(spec);
            let heze_preset = HezePreset::from_chain_spec::<E>(spec);
            let izar_preset = IzarPreset::from_chain_spec::<E>(spec);

            ConfigAndPreset::Izar(ConfigAndPresetIzar {
                config,
                base_preset,
                altair_preset,
                bellatrix_preset,
                capella_preset,
                deneb_preset,
                electra_preset,
                fulu_preset,
                gloas_preset,
                heze_preset,
                izar_preset,
                extra_fields,
            })
        } else if spec.is_heze_scheduled() {
            let electra_preset = ElectraPreset::from_chain_spec::<E>(spec);
            let fulu_preset = FuluPreset::from_chain_spec::<E>(spec);
            let gloas_preset = GloasPreset::from_chain_spec::<E>(spec);
            let heze_preset = HezePreset::from_chain_spec::<E>(spec);

            ConfigAndPreset::Heze(ConfigAndPresetHeze {
                config,
                base_preset,
                altair_preset,
                bellatrix_preset,
                capella_preset,
                deneb_preset,
                electra_preset,
                fulu_preset,
                gloas_preset,
                heze_preset,
                extra_fields,
            })
        } else if spec.is_gloas_scheduled() {
            let electra_preset = ElectraPreset::from_chain_spec::<E>(spec);
            let fulu_preset = FuluPreset::from_chain_spec::<E>(spec);
            let gloas_preset = GloasPreset::from_chain_spec::<E>(spec);

            ConfigAndPreset::Gloas(ConfigAndPresetGloas {
                config,
                base_preset,
                altair_preset,
                bellatrix_preset,
                capella_preset,
                deneb_preset,
                electra_preset,
                fulu_preset,
                gloas_preset,
                extra_fields,
            })
        } else if spec.is_fulu_scheduled() {
            let electra_preset = ElectraPreset::from_chain_spec::<E>(spec);
            let fulu_preset = FuluPreset::from_chain_spec::<E>(spec);

            ConfigAndPreset::Fulu(ConfigAndPresetFulu {
                config,
                base_preset,
                altair_preset,
                bellatrix_preset,
                capella_preset,
                deneb_preset,
                electra_preset,
                fulu_preset,
                extra_fields,
            })
        } else {
            // Remove blob schedule for backwards-compatibility.
            config.blob_schedule.set_skip_serializing();

            let electra_preset = ElectraPreset::from_chain_spec::<E>(spec);

            ConfigAndPreset::Electra(ConfigAndPresetElectra {
                config,
                base_preset,
                altair_preset,
                bellatrix_preset,
                capella_preset,
                deneb_preset,
                electra_preset,
                extra_fields,
            })
        }
    }
}

/// Get a hashmap of constants to add to the `PresetAndConfig`
pub fn get_extra_fields(spec: &ChainSpec) -> HashMap<String, Value> {
    let hex_string = |value: &[u8]| format!("0x{}", hex::encode(value)).into();
    let u32_hex = |v: u32| hex_string(&v.to_le_bytes());
    let u8_hex = |v: u8| hex_string(&v.to_le_bytes());
    hashmap! {
        "attestation_subnet_prefix_bits".to_uppercase() => spec.attestation_subnet_prefix_bits.to_string().into(),
        "bls_withdrawal_prefix".to_uppercase() => u8_hex(spec.bls_withdrawal_prefix_byte),
        "eth1_address_withdrawal_prefix".to_uppercase() => u8_hex(spec.eth1_address_withdrawal_prefix_byte),
        "domain_beacon_proposer".to_uppercase() => u32_hex(spec.domain_beacon_proposer),
        "domain_beacon_attester".to_uppercase() => u32_hex(spec.domain_beacon_attester),
        "domain_randao".to_uppercase()=> u32_hex(spec.domain_randao),
        "domain_deposit".to_uppercase()=> u32_hex(spec.domain_deposit),
        "domain_voluntary_exit".to_uppercase() => u32_hex(spec.domain_voluntary_exit),
        "domain_selection_proof".to_uppercase() => u32_hex(spec.domain_selection_proof),
        "domain_aggregate_and_proof".to_uppercase() => u32_hex(spec.domain_aggregate_and_proof),
        "domain_application_mask".to_uppercase()=> u32_hex(spec.domain_application_mask),
        "target_aggregators_per_committee".to_uppercase() =>
            spec.target_aggregators_per_committee.to_string().into(),
        "domain_contribution_and_proof".to_uppercase() =>
            u32_hex(spec.domain_contribution_and_proof),
        "domain_sync_committee".to_uppercase() => u32_hex(spec.domain_sync_committee),
        "domain_sync_committee_selection_proof".to_uppercase() =>
            u32_hex(spec.domain_sync_committee_selection_proof),
        "domain_bls_to_execution_change".to_uppercase() => u32_hex(spec.domain_bls_to_execution_change),
        "domain_beacon_builder".to_uppercase() => u32_hex(spec.domain_beacon_builder),
        "domain_ptc_attester".to_uppercase() => u32_hex(spec.domain_ptc_attester),
        "domain_proposer_preferences".to_uppercase() => u32_hex(spec.domain_proposer_preferences),
        "domain_builder_deposit".to_uppercase() => u32_hex(spec.domain_builder_deposit),
        "sync_committee_subnet_count".to_uppercase() =>
            consts::altair::SYNC_COMMITTEE_SUBNET_COUNT.to_string().into(),
        "target_aggregators_per_sync_subcommittee".to_uppercase() =>
            consts::altair::TARGET_AGGREGATORS_PER_SYNC_SUBCOMMITTEE.to_string().into(),
        // Deneb
        "versioned_hash_version_kzg".to_uppercase() => consts::deneb::VERSIONED_HASH_VERSION_KZG.to_string().into(),
        // Electra
        "compounding_withdrawal_prefix".to_uppercase() => u8_hex(spec.compounding_withdrawal_prefix_byte),
        "unset_deposit_requests_start_index".to_uppercase() => spec.unset_deposit_requests_start_index.to_string().into(),
        "full_exit_request_amount".to_uppercase() => spec.full_exit_request_amount.to_string().into(),
        // Gloas
        "builder_payment_threshold_numerator".to_uppercase() => spec.builder_payment_threshold_numerator.to_string().into(),
        "builder_payment_threshold_denominator".to_uppercase() => spec.builder_payment_threshold_denominator.to_string().into(),
        "builder_withdrawal_prefix".to_uppercase() => u8_hex(spec.builder_withdrawal_prefix_byte),
        "builder_index_self_build".to_uppercase() => consts::gloas::BUILDER_INDEX_SELF_BUILD.to_string().into(),
        "builder_index_flag".to_uppercase() => consts::gloas::BUILDER_INDEX_FLAG.to_string().into(),
    }
}

#[cfg(test)]
mod test {
    use super::*;
    use crate::{Epoch, GasLimitSchedule, GasLimitScheduleEntry, MainnetEthSpec};
    use std::fs::File;
    use tempfile::NamedTempFile;

    #[test]
    fn extra_fields_round_trip() {
        let tmp_file = NamedTempFile::new().expect("failed to create temp file");
        let writer = File::options()
            .read(false)
            .write(true)
            .open(tmp_file.as_ref())
            .expect("error opening file");
        let mut mainnet_spec = ChainSpec::mainnet();
        // TODO(heze): bump this test to roundtrip a heze config once Heze is enabled.
        // setting gloas_fork_epoch because we are roundtripping a gloas config
        mainnet_spec.gloas_fork_epoch = Some(Epoch::new(42));
        let mut yamlconfig = ConfigAndPreset::from_chain_spec::<MainnetEthSpec>(&mainnet_spec);
        let (k1, v1) = ("SAMPLE_HARDFORK_KEY1", "123456789");
        let (k2, v2) = ("SAMPLE_HARDFORK_KEY2", "987654321");
        let (k3, v3) = ("SAMPLE_HARDFORK_KEY3", 32);
        let (k4, v4) = ("SAMPLE_HARDFORK_KEY4", Value::Null);
        yamlconfig.extra_fields_mut().insert(k1.into(), v1.into());
        yamlconfig.extra_fields_mut().insert(k2.into(), v2.into());
        yamlconfig.extra_fields_mut().insert(k3.into(), v3.into());
        yamlconfig.extra_fields_mut().insert(k4.into(), v4);

        yaml_serde::to_writer(writer, &yamlconfig).expect("failed to write or serialize");

        let reader = File::options()
            .read(true)
            .write(false)
            .open(tmp_file.as_ref())
            .expect("error while opening the file");
        let from: ConfigAndPresetGloas =
            yaml_serde::from_reader(reader).expect("error while deserializing");
        assert_eq!(ConfigAndPreset::Gloas(from), yamlconfig);
    }

    #[test]
    fn test_attestation_subnet_prefix_bits_in_extra_fields() {
        let mainnet_spec = ChainSpec::mainnet();
        let config = ConfigAndPreset::from_chain_spec::<MainnetEthSpec>(&mainnet_spec);
        let extra_fields = config.extra_fields();
        assert!(extra_fields.contains_key("ATTESTATION_SUBNET_PREFIX_BITS"));

        // For mainnet: 64 subnets, 0 extra bits -> ceil(log2(64)) + 0 = 6
        assert_eq!(
            extra_fields.get("ATTESTATION_SUBNET_PREFIX_BITS"),
            Some(&Value::String("6".to_string()))
        );
    }

    #[test]
    fn gas_limit_schedule_in_config_spec() {
        let mut spec = ChainSpec::mainnet();
        spec.gloas_fork_epoch = None;
        let config = ConfigAndPreset::from_chain_spec::<MainnetEthSpec>(&spec);
        let json = serde_json::to_value(&config).expect("should serialize");
        assert!(
            json.get("GAS_LIMIT_SCHEDULE").is_none(),
            "GAS_LIMIT_SCHEDULE is hidden while Gloas is not scheduled"
        );

        spec.gloas_fork_epoch = Some(Epoch::new(42));
        spec.gas_limit_schedule = GasLimitSchedule::new(vec![
            GasLimitScheduleEntry {
                epoch: Epoch::new(100),
                gas_limit: 75_000_000,
            },
            GasLimitScheduleEntry {
                epoch: Epoch::new(42),
                gas_limit: 60_000_000,
            },
        ]);
        let config = ConfigAndPreset::from_chain_spec::<MainnetEthSpec>(&spec);
        let json = serde_json::to_value(&config).expect("should serialize");
        assert_eq!(
            json.get("GAS_LIMIT_SCHEDULE"),
            Some(&serde_json::json!([
                {"EPOCH": "42", "GAS_LIMIT": "60000000"},
                {"EPOCH": "100", "GAS_LIMIT": "75000000"},
            ]))
        );
    }

    // This is not exhaustive, but it can be extended as new fields are added to the spec.
    #[test]
    fn test_required_spec_fields_exist() {
        let mainnet_spec = ChainSpec::mainnet();
        let config = ConfigAndPreset::from_chain_spec::<MainnetEthSpec>(&mainnet_spec);
        let json = serde_json::to_value(&config).expect("should serialize");
        let obj = json.as_object().expect("should be an object");
        let required_fields = [
            "EPOCHS_PER_SUBNET_SUBSCRIPTION",
            "ATTESTATION_SUBNET_COUNT",
            "ATTESTATION_SUBNET_EXTRA_BITS",
            "ATTESTATION_SUBNET_PREFIX_BITS",
            "UPDATE_TIMEOUT",
            "DOMAIN_BLS_TO_EXECUTION_CHANGE",
        ];
        for field in required_fields {
            assert!(obj.contains_key(field), "Missing required field: {}", field);
        }
    }
}
