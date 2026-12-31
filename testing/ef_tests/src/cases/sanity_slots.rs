use super::common::{load_config, testing_spec_with_config};
use super::*;
use crate::bls_setting::BlsSetting;
use crate::case_result::compare_beacon_state_results_without_caches;
use crate::decode::{ssz_decode_state, yaml_decode_file};
use serde::Deserialize;
use state_processing::{GloasVerificationContext, per_slot_processing};
use types::BeaconState;

#[derive(Debug, Clone, Default, Deserialize)]
pub struct Metadata {
    pub description: Option<String>,
    pub bls_setting: Option<BlsSetting>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(bound = "E: EthSpec")]
pub struct SanitySlots<E: EthSpec> {
    pub metadata: Metadata,
    pub config: Option<types::Config>,
    pub pre: BeaconState<E>,
    pub slots: u64,
    pub post: Option<BeaconState<E>>,
}

impl<E: EthSpec> LoadCase for SanitySlots<E> {
    fn load_from_dir(path: &Path, fork_name: ForkName) -> Result<Self, Error> {
        let config = load_config::<E>(path, fork_name)?;
        let spec = &testing_spec_with_config::<E>(fork_name, config.as_ref())?;
        let metadata_path = path.join("meta.yaml");
        let metadata: Metadata = if metadata_path.is_file() {
            yaml_decode_file(&metadata_path)?
        } else {
            Metadata::default()
        };
        let pre = ssz_decode_state(&path.join("pre.ssz_snappy"), spec)?;
        let slots: u64 = yaml_decode_file(&path.join("slots.yaml"))?;
        let post_file = path.join("post.ssz_snappy");
        let post = if post_file.is_file() {
            Some(ssz_decode_state(&post_file, spec)?)
        } else {
            None
        };

        Ok(Self {
            metadata,
            config,
            pre,
            slots,
            post,
        })
    }
}

impl<E: EthSpec> Case for SanitySlots<E> {
    fn description(&self) -> String {
        self.metadata.description.clone().unwrap_or_default()
    }

    fn result(&self, _case_index: usize, fork_name: ForkName) -> Result<(), Error> {
        self.metadata.bls_setting.unwrap_or_default().check()?;

        let mut state = self.pre.clone();
        let mut expected = self.post.clone();
        let spec = &testing_spec_with_config::<E>(fork_name, self.config.as_ref())?;

        // Processing requires the epoch cache.
        state.build_caches(spec).unwrap();

        let mut result = (0..self.slots)
            .try_for_each(|_| {
                per_slot_processing(
                    &mut state,
                    None,
                    GloasVerificationContext::FullVerification,
                    spec,
                )
                .map(|_| ())
            })
            .map(|_| state);

        compare_beacon_state_results_without_caches(&mut result, &mut expected)
    }
}

#[cfg(all(test, feature = "ef_tests", not(feature = "fake_crypto")))]
#[test]
fn orb2_epoch_32_reset_matches_reference() {
    use ssz::Encode;
    use state_processing::per_epoch_processing::izar_attesting_set::initialize_attesting_sets;
    use types::{Epoch, MinimalEthSpec};

    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("orb2-fixtures/epoch_32_reset");
    let case = SanitySlots::<MinimalEthSpec>::load_from_dir(&path, ForkName::Izar).unwrap();
    let spec =
        testing_spec_with_config::<MinimalEthSpec>(ForkName::Izar, case.config.as_ref()).unwrap();
    assert_eq!(case.pre.current_epoch(), Epoch::new(0));
    assert_eq!(spec.izar_fork_epoch, Some(Epoch::new(0)));
    assert_eq!(spec.attester_slashings_disabled_epoch, Epoch::new(0));

    let mut genesis = case.pre.clone();
    *genesis.attesting_sets_mut().unwrap() = Default::default();
    initialize_attesting_sets(&mut genesis, &spec).unwrap();
    assert_eq!(genesis.as_ssz_bytes(), case.pre.as_ssz_bytes());

    case.result(0, ForkName::Izar).unwrap();
}
