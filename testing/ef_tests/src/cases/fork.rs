use super::common::{load_config, testing_spec_with_config};
use super::*;
use crate::case_result::compare_beacon_state_results_without_caches;
use crate::decode::{ssz_decode_state, yaml_decode_file};
use serde::Deserialize;
use ssz::{Decode, Encode};
use state_processing::GloasVerificationContext;
use state_processing::upgrade::{
    upgrade_to_altair, upgrade_to_bellatrix, upgrade_to_capella, upgrade_to_deneb,
    upgrade_to_electra, upgrade_to_fulu, upgrade_to_gloas, upgrade_to_heze, upgrade_to_izar,
};
use store::{
    StoreConfig,
    hdiff::{HDiff, HDiffBuffer},
};
use types::BeaconState;

#[derive(Debug, Clone, Default, Deserialize)]
pub struct Metadata {
    pub fork: String,
}

impl Metadata {
    fn fork_name(&self) -> ForkName {
        self.fork.parse().unwrap()
    }
}

#[derive(Debug)]
pub struct ForkTest<E: EthSpec> {
    pub metadata: Metadata,
    pub config: Option<types::Config>,
    pub pre: BeaconState<E>,
    pub post: BeaconState<E>,
}

impl<E: EthSpec> LoadCase for ForkTest<E> {
    fn load_from_dir(path: &Path, fork_name: ForkName) -> Result<Self, Error> {
        let metadata: Metadata = yaml_decode_file(&path.join("meta.yaml"))?;
        assert_eq!(metadata.fork_name(), fork_name);
        let config = load_config::<E>(path, fork_name)?;

        // Decode pre-state with previous fork.
        let pre_spec = &fork_name
            .previous_fork()
            .unwrap_or(ForkName::Base)
            .make_genesis_spec(E::default_spec());
        let pre = ssz_decode_state(&path.join("pre.ssz_snappy"), pre_spec)?;

        // Decode post-state with target fork.
        let post_spec = &fork_name.make_genesis_spec(E::default_spec());
        let post = ssz_decode_state(&path.join("post.ssz_snappy"), post_spec)?;

        Ok(Self {
            metadata,
            config,
            pre,
            post,
        })
    }
}

impl<E: EthSpec> Case for ForkTest<E> {
    fn is_enabled_for_fork(fork_name: ForkName) -> bool {
        // Upgrades exist targeting all forks except phase0/base.
        // Fork tests also need BLS.
        cfg!(not(feature = "fake_crypto")) && fork_name != ForkName::Base
    }

    fn result(&self, _case_index: usize, fork_name: ForkName) -> Result<(), Error> {
        let mut result_state = self.pre.clone();
        let mut expected = Some(self.post.clone());
        let spec = &testing_spec_with_config::<E>(fork_name, self.config.as_ref())?;

        let mut result = match fork_name {
            ForkName::Base => panic!("phase0 not supported"),
            ForkName::Altair => upgrade_to_altair(&mut result_state, spec).map(|_| result_state),
            ForkName::Bellatrix => {
                upgrade_to_bellatrix(&mut result_state, spec).map(|_| result_state)
            }
            ForkName::Capella => upgrade_to_capella(&mut result_state, spec).map(|_| result_state),
            ForkName::Deneb => upgrade_to_deneb(&mut result_state, spec).map(|_| result_state),
            ForkName::Electra => upgrade_to_electra(&mut result_state, spec).map(|_| result_state),
            ForkName::Fulu => upgrade_to_fulu(&mut result_state, spec).map(|_| result_state),
            ForkName::Gloas => upgrade_to_gloas(
                &mut result_state,
                GloasVerificationContext::FullVerification,
                spec,
            )
            .map(|_| result_state),
            ForkName::Heze => upgrade_to_heze(&mut result_state, spec).map(|_| result_state),
            ForkName::Izar => upgrade_to_izar(&mut result_state, spec).map(|_| result_state),
        };

        compare_beacon_state_results_without_caches(&mut result, &mut expected)?;
        if let (ForkName::Izar, Ok(result)) = (fork_name, result) {
            self.check_state_storage(result, spec)?;
        }
        Ok(())
    }
}

impl<E: EthSpec> ForkTest<E> {
    fn check_state_storage(
        &self,
        post: BeaconState<E>,
        spec: &types::ChainSpec,
    ) -> Result<(), Error> {
        let storage_error = |err: store::hdiff::Error| Error::InternalError(format!("{err:?}"));
        let config = StoreConfig::default();
        let mut pre_buffer = HDiffBuffer::from_state(self.pre.clone());
        let pre_spec = ForkName::Heze.make_genesis_spec(E::default_spec());
        let pre = pre_buffer.as_state::<E>(&pre_spec).map_err(storage_error)?;
        if pre.as_ssz_bytes() != self.pre.as_ssz_bytes() {
            return Err(Error::NotEqual("legacy HDiff state roundtrip".into()));
        }

        let post_buffer = HDiffBuffer::from_state(post.clone());
        let delta = HDiff::compute(&pre_buffer, &post_buffer, &config).map_err(storage_error)?;
        let persisted_delta = HDiff::from_ssz_bytes(&delta.as_ssz_bytes())
            .map_err(|err| Error::InternalError(format!("{err:?}")))?;
        persisted_delta
            .apply(&mut pre_buffer, &config)
            .map_err(storage_error)?;
        let restored = pre_buffer.as_state::<E>(spec).map_err(storage_error)?;
        if restored.as_ssz_bytes() != post.as_ssz_bytes() {
            return Err(Error::NotEqual("Izar HDiff state roundtrip".into()));
        }
        Ok(())
    }
}

#[cfg(all(test, feature = "ef_tests", not(feature = "fake_crypto")))]
#[test]
fn orb2_mid_hold_fork_matches_reference() {
    use types::{Epoch, MinimalEthSpec};

    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("orb2-fixtures/mid_hold_fork");
    let case = ForkTest::<MinimalEthSpec>::load_from_dir(&path, ForkName::Izar).unwrap();
    assert_eq!(case.pre.current_epoch(), Epoch::new(3));
    let late = case.post.validators().len().checked_sub(1).unwrap() as u64;
    let core = &case.post.get_attesting_set(Epoch::new(3)).unwrap().core;
    let next = &case.post.get_attesting_set(Epoch::new(4)).unwrap().core;
    assert!(!core.as_slice().contains(&late));
    assert!(next.as_slice().contains(&late));

    case.result(0, ForkName::Izar).unwrap();
}
