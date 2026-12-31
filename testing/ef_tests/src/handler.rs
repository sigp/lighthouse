use crate::FeatureName;
use crate::cases::{self, Case, Cases, EpochTransition, LoadCase, Operation};
use crate::type_name::TypeName;
use context_deserialize::ContextDeserialize;
use educe::Educe;
use std::fs::{self, DirEntry};
use std::marker::PhantomData;
use std::path::PathBuf;
use types::{BeaconState, EthSpec, ForkName};

const IZAR_HANDLERS: &str = include_str!("../izar_handlers.txt");

pub trait Handler {
    type Case: Case + LoadCase;

    fn config_name() -> &'static str {
        "general"
    }

    fn runner_name() -> &'static str;

    fn handler_name(&self) -> String;

    fn handler_path(&self, fork_or_feature_name: &str) -> PathBuf {
        PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("consensus-spec-tests")
            .join("tests")
            .join(Self::config_name())
            .join(fork_or_feature_name)
            .join(Self::runner_name())
            .join(self.handler_name())
    }

    // Add forks here to exclude them from EF spec testing. Helpful for adding future or
    // unspecified forks.
    fn disabled_forks(&self) -> Vec<ForkName> {
        vec![]
    }

    fn is_enabled_for_fork(&self, fork_name: ForkName) -> bool {
        Self::Case::is_enabled_for_fork(fork_name)
    }

    fn is_enabled_for_feature(&self, feature_name: FeatureName) -> bool {
        Self::Case::is_enabled_for_feature(feature_name)
    }

    fn run(&self) {
        // Allow a single fork to be exercised against a locally generated corpus.
        let selected_fork = std::env::var("EF_TEST_FORK").ok().map(|name| {
            name.parse::<ForkName>()
                .expect("EF_TEST_FORK is a recognized fork name")
        });
        for fork_name in ForkName::list_all() {
            if selected_fork.is_some_and(|selected| selected != fork_name) {
                continue;
            }
            if fork_name == ForkName::Izar {
                let name = format!("{}/{}", Self::runner_name(), self.handler_name());
                if !IZAR_HANDLERS.lines().any(|line| line == name) {
                    continue;
                }
                // A caller can explicitly select the pre-Izar corpus for historical tests.
                if selected_fork.is_none()
                    && std::env::var("CONSENSUS_SPECS_TEST_VERSION").as_deref() == Ok("v1.7.4")
                {
                    continue;
                }
                let version_path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
                    .join("consensus-spec-tests/.vector-version");
                let version = fs::read_to_string(&version_path).unwrap_or_else(|error| {
                    panic!(
                        "missing EF corpus version at {}: {error}",
                        version_path.display()
                    )
                });
                let expected_version = std::env::var("CONSENSUS_SPECS_TEST_VERSION")
                    .unwrap_or_else(|_| "v1.7.5".to_owned());
                assert_eq!(
                    version.trim(),
                    expected_version,
                    "EF corpus version mismatch"
                );
            }
            if !self.disabled_forks().contains(&fork_name) && self.is_enabled_for_fork(fork_name) {
                self.run_for_fork(fork_name);
            }
        }

        if selected_fork.is_some() {
            return;
        }

        // Run feature tests for future forks that are not yet added to `ForkName`.
        // This runs tests in the directory named by the feature instead of the fork name.
        // e.g. consensus-spec-tests/tests/general/[feature_name]/[runner_name]
        // e.g. consensus-spec-tests/tests/general/peerdas/ssz_static
        for feature_name in FeatureName::list_all() {
            if self.is_enabled_for_feature(feature_name) {
                self.run_for_feature(feature_name);
            }
        }
    }

    // Do NOT override this function.
    // TODO: use default keyword when stable.
    fn rayon_enabled() -> bool {
        #[cfg(feature = "disable_rayon")]
        {
            false
        }
        #[cfg(not(feature = "disable_rayon"))]
        {
            Self::use_rayon()
        }
    }

    fn use_rayon() -> bool {
        true
    }

    fn run_for_fork(&self, fork_name: ForkName) {
        let fork_name_str = fork_name.to_string();
        let handler_path = self.handler_path(&fork_name_str);

        // Iterate through test suites
        let as_directory = |entry: Result<DirEntry, std::io::Error>| -> Option<DirEntry> {
            entry
                .ok()
                .filter(|e| e.file_type().map(|ty| ty.is_dir()).unwrap())
        };

        let test_cases = fs::read_dir(&handler_path)
            .unwrap_or_else(|e| panic!("handler dir {} exists: {:?}", handler_path.display(), e))
            .filter_map(as_directory)
            .flat_map(|suite| fs::read_dir(suite.path()).expect("suite dir exists"))
            .filter_map(as_directory)
            .map(|test_case_dir| {
                let path = test_case_dir.path();
                let case = Self::Case::load_from_dir(&path, fork_name).expect("test should load");
                (path, case)
            })
            .collect();

        let results = Cases { test_cases }.test_results(fork_name, Self::rayon_enabled());
        if fork_name == ForkName::Izar {
            assert!(
                !results.is_empty(),
                "no cases in {}",
                handler_path.display()
            );
            let (failed, skipped_crypto, skipped_known) =
                crate::results::categorize_results(&results);
            println!(
                "{}: {} cases, {} passed, {} failed, {} crypto skips, {} known skips",
                handler_path.display(),
                results.len(),
                results.len() - failed.len() - skipped_crypto.len() - skipped_known.len(),
                failed.len(),
                skipped_crypto.len(),
                skipped_known.len()
            );
        }

        let name = format!(
            "{}/{}/{}",
            fork_name_str,
            Self::runner_name(),
            self.handler_name()
        );
        crate::results::assert_tests_pass(&name, &handler_path, &results);
    }

    fn run_for_feature(&self, feature_name: FeatureName) {
        let feature_name_str = feature_name.to_string();
        let fork_name = feature_name.fork_name();
        let handler_path = self.handler_path(&feature_name_str);

        // Iterate through test suites
        let as_directory = |entry: Result<DirEntry, std::io::Error>| -> Option<DirEntry> {
            entry
                .ok()
                .filter(|e| e.file_type().map(|ty| ty.is_dir()).unwrap())
        };

        let test_cases = fs::read_dir(&handler_path)
            .unwrap_or_else(|e| panic!("handler dir {} exists: {:?}", handler_path.display(), e))
            .filter_map(as_directory)
            .flat_map(|suite| fs::read_dir(suite.path()).expect("suite dir exists"))
            .filter_map(as_directory)
            .map(|test_case_dir| {
                let path = test_case_dir.path();
                let case = Self::Case::load_from_dir(&path, fork_name).expect("test should load");
                (path, case)
            })
            .collect();

        let results = Cases { test_cases }.test_results(fork_name, Self::rayon_enabled());

        let name = format!(
            "{}/{}/{}",
            feature_name_str,
            Self::runner_name(),
            self.handler_name()
        );
        crate::results::assert_tests_pass(&name, &handler_path, &results);
    }
}

macro_rules! bls_eth_handler {
    ($runner_name: ident, $case_name:ident, $handler_name:expr) => {
        #[derive(Educe)]
        #[educe(Default)]
        pub struct $runner_name;

        impl Handler for $runner_name {
            type Case = cases::$case_name;

            fn runner_name() -> &'static str {
                "bls"
            }

            fn handler_name(&self) -> String {
                $handler_name.into()
            }
        }
    };
}

macro_rules! bls_handler {
    ($runner_name: ident, $case_name:ident, $handler_name:expr) => {
        #[derive(Educe)]
        #[educe(Default)]
        pub struct $runner_name;

        impl Handler for $runner_name {
            type Case = cases::$case_name;

            fn runner_name() -> &'static str {
                "bls"
            }

            fn config_name() -> &'static str {
                "bls12-381-tests"
            }

            fn handler_name(&self) -> String {
                $handler_name.into()
            }

            fn run(&self) {
                let fork_name = ForkName::Base;
                let fork_name_str = fork_name.to_string();
                let handler_path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
                    .join("consensus-spec-tests")
                    .join(Self::config_name())
                    .join(self.handler_name());

                let as_file = |entry: Result<DirEntry, std::io::Error>| -> Option<DirEntry> {
                    entry
                        .ok()
                        .filter(|e| e.file_type().map(|ty| ty.is_file()).unwrap_or(false))
                };
                let test_cases: Vec<(PathBuf, Self::Case)> = fs::read_dir(&handler_path)
                    .expect("handler dir exists")
                    .filter_map(as_file)
                    .map(|test_case_path| {
                        let path = test_case_path.path();
                        let case =
                            Self::Case::load_from_dir(&path, fork_name).expect("test should load");

                        (path, case)
                    })
                    .collect();

                let results = Cases { test_cases }.test_results(fork_name, Self::rayon_enabled());

                let name = format!(
                    "{}/{}/{}",
                    fork_name_str,
                    Self::runner_name(),
                    self.handler_name()
                );
                crate::results::assert_tests_pass(&name, &handler_path, &results);
            }
        }
    };
}

bls_handler!(BlsAggregateSigsHandler, BlsAggregateSigs, "aggregate");
bls_handler!(BlsSignMsgHandler, BlsSign, "sign");
bls_handler!(BlsBatchVerifyHandler, BlsBatchVerify, "batch_verify");
bls_handler!(BlsVerifyMsgHandler, BlsVerify, "verify");
bls_handler!(
    BlsAggregateVerifyHandler,
    BlsAggregateVerify,
    "aggregate_verify"
);
bls_handler!(
    BlsFastAggregateVerifyHandler,
    BlsFastAggregateVerify,
    "fast_aggregate_verify"
);
bls_eth_handler!(
    BlsEthAggregatePubkeysHandler,
    BlsEthAggregatePubkeys,
    "eth_aggregate_pubkeys"
);
bls_eth_handler!(
    BlsEthFastAggregateVerifyHandler,
    BlsEthFastAggregateVerify,
    "eth_fast_aggregate_verify"
);

/// Handler for SSZ types.
pub struct SszStaticHandler<T, E> {
    fixture_name: Option<&'static str>,
    supported_forks: Vec<ForkName>,
    _phantom: PhantomData<(T, E)>,
}

impl<T, E> Default for SszStaticHandler<T, E> {
    fn default() -> Self {
        Self::for_forks(ForkName::list_all())
    }
}

impl<T, E> SszStaticHandler<T, E> {
    pub fn for_forks(supported_forks: Vec<ForkName>) -> Self {
        SszStaticHandler {
            fixture_name: None,
            supported_forks,
            _phantom: PhantomData,
        }
    }

    pub fn with_fixture_name(mut self, name: &'static str) -> Self {
        self.fixture_name = Some(name);
        self
    }

    pub fn base_only() -> Self {
        Self::for_forks(vec![ForkName::Base])
    }

    pub fn altair_only() -> Self {
        Self::for_forks(vec![ForkName::Altair])
    }

    pub fn bellatrix_only() -> Self {
        Self::for_forks(vec![ForkName::Bellatrix])
    }

    pub fn capella_only() -> Self {
        Self::for_forks(vec![ForkName::Capella])
    }

    pub fn deneb_only() -> Self {
        Self::for_forks(vec![ForkName::Deneb])
    }

    pub fn electra_only() -> Self {
        Self::for_forks(vec![ForkName::Electra])
    }

    pub fn fulu_only() -> Self {
        Self::for_forks(vec![ForkName::Fulu])
    }

    pub fn gloas_only() -> Self {
        Self::for_forks(vec![ForkName::Gloas])
    }

    pub fn heze_only() -> Self {
        Self::for_forks(vec![ForkName::Heze])
    }

    pub fn izar_only() -> Self {
        Self::for_forks(vec![ForkName::Izar])
    }

    pub fn pre_izar() -> Self {
        Self::for_forks(ForkName::list_all()[..9].to_vec())
    }

    pub fn gloas_through_heze() -> Self {
        Self::for_forks(vec![ForkName::Gloas, ForkName::Heze])
    }

    pub fn electra_through_heze() -> Self {
        Self::for_forks(ForkName::list_all()[5..9].to_vec())
    }

    pub fn altair_and_later() -> Self {
        Self::for_forks(ForkName::list_all()[1..].to_vec())
    }

    pub fn merge_and_later() -> Self {
        Self::for_forks(ForkName::list_all()[2..].to_vec())
    }

    pub fn capella_and_later() -> Self {
        Self::for_forks(ForkName::list_all()[3..].to_vec())
    }

    pub fn deneb_and_later() -> Self {
        Self::for_forks(ForkName::list_all()[4..].to_vec())
    }

    pub fn electra_and_later() -> Self {
        Self::for_forks(ForkName::list_all()[5..].to_vec())
    }

    pub fn electra_through_fulu() -> Self {
        Self::for_forks(ForkName::list_all()[5..7].to_vec())
    }

    pub fn fulu_and_later() -> Self {
        Self::for_forks(ForkName::list_all()[6..].to_vec())
    }

    pub fn gloas_and_later() -> Self {
        Self::for_forks(ForkName::list_all()[7..].to_vec())
    }

    pub fn heze_and_later() -> Self {
        Self::for_forks(ForkName::list_all()[8..].to_vec())
    }

    pub fn pre_electra() -> Self {
        Self::for_forks(ForkName::list_all()[0..5].to_vec())
    }

    pub fn pre_heze() -> Self {
        Self::for_forks(ForkName::list_all()[0..8].to_vec())
    }

    pub fn pre_capella() -> Self {
        Self::for_forks(ForkName::list_all()[0..3].to_vec())
    }
}

/// Handler for SSZ types that implement `CachedTreeHash`.
#[derive(Educe)]
#[educe(Default)]
pub struct SszStaticTHCHandler<T, E>(PhantomData<(T, E)>);

/// Handler for SSZ types that don't implement `ssz::Decode`.
pub struct SszStaticWithSpecHandler<T, E> {
    supported_forks: Vec<ForkName>,
    _phantom: PhantomData<(T, E)>,
}

impl<T, E> Default for SszStaticWithSpecHandler<T, E> {
    fn default() -> Self {
        Self::for_forks(ForkName::list_all())
    }
}

impl<T, E> SszStaticWithSpecHandler<T, E> {
    pub fn for_forks(supported_forks: Vec<ForkName>) -> Self {
        SszStaticWithSpecHandler {
            supported_forks,
            _phantom: PhantomData,
        }
    }

    pub fn fulu_and_later() -> Self {
        Self::for_forks(ForkName::list_all()[6..].to_vec())
    }
}

impl<T, E> Handler for SszStaticHandler<T, E>
where
    T: cases::SszStaticType
        + for<'de> ContextDeserialize<'de, ForkName>
        + tree_hash::TreeHash
        + ssz::Decode
        + TypeName,
    E: TypeName,
{
    type Case = cases::SszStatic<T>;

    fn config_name() -> &'static str {
        E::name()
    }

    fn runner_name() -> &'static str {
        "ssz_static"
    }

    fn handler_name(&self) -> String {
        self.fixture_name.unwrap_or_else(T::name).into()
    }

    fn is_enabled_for_fork(&self, fork_name: ForkName) -> bool {
        self.supported_forks.contains(&fork_name)
    }
}

/// Handler for the `ssz_limit` cases of a list type with no container of its own, such as
/// `Attestations`. The spec names these types, so the directory name is given explicitly.
pub struct SszLimitHandler<T, E> {
    name: &'static str,
    forks: Vec<ForkName>,
    _phantom: PhantomData<(T, E)>,
}

impl<T, E> SszLimitHandler<T, E> {
    pub fn new(name: &'static str) -> Self {
        Self {
            name,
            forks: vec![ForkName::Gloas, ForkName::Heze, ForkName::Izar],
            _phantom: PhantomData,
        }
    }
}

impl<T, E> SszLimitHandler<T, E> {
    pub fn for_forks(mut self, forks: Vec<ForkName>) -> Self {
        self.forks = forks;
        self
    }
}

impl<T, E> Handler for SszLimitHandler<T, E>
where
    T: cases::SszStaticType + tree_hash::TreeHash + ssz::Decode,
    E: TypeName,
{
    type Case = cases::SszLimit<T>;

    fn config_name() -> &'static str {
        E::name()
    }

    fn runner_name() -> &'static str {
        "ssz_static"
    }

    fn handler_name(&self) -> String {
        self.name.into()
    }

    fn is_enabled_for_fork(&self, fork_name: ForkName) -> bool {
        self.forks.contains(&fork_name)
            && (fork_name == ForkName::Izar || self.handler_path(&fork_name.to_string()).is_dir())
    }
}

impl<E> Handler for SszStaticTHCHandler<BeaconState<E>, E>
where
    E: EthSpec + TypeName,
{
    type Case = cases::SszStaticTHC<BeaconState<E>>;

    fn config_name() -> &'static str {
        E::name()
    }

    fn runner_name() -> &'static str {
        "ssz_static"
    }

    fn handler_name(&self) -> String {
        BeaconState::<E>::name().into()
    }
}

impl<T, E> Handler for SszStaticWithSpecHandler<T, E>
where
    T: TypeName,
    E: EthSpec + TypeName,
    cases::SszStaticWithSpec<T>: Case + LoadCase,
{
    type Case = cases::SszStaticWithSpec<T>;

    fn config_name() -> &'static str {
        E::name()
    }

    fn runner_name() -> &'static str {
        "ssz_static"
    }

    fn handler_name(&self) -> String {
        T::name().into()
    }

    fn is_enabled_for_fork(&self, fork_name: ForkName) -> bool {
        self.supported_forks.contains(&fork_name)
    }
}

#[derive(Educe)]
#[educe(Default)]
pub struct ShufflingHandler<E>(PhantomData<E>);

impl<E: EthSpec + TypeName> Handler for ShufflingHandler<E> {
    type Case = cases::Shuffling<E>;

    fn config_name() -> &'static str {
        E::name()
    }

    fn runner_name() -> &'static str {
        "shuffling"
    }

    fn handler_name(&self) -> String {
        "core".into()
    }

    fn is_enabled_for_fork(&self, fork_name: ForkName) -> bool {
        fork_name == ForkName::Base
    }
}

#[derive(Educe)]
#[educe(Default)]
pub struct SanityBlocksHandler<E>(PhantomData<E>);

impl<E: EthSpec + TypeName> Handler for SanityBlocksHandler<E> {
    type Case = cases::SanityBlocks<E>;

    fn config_name() -> &'static str {
        E::name()
    }

    fn runner_name() -> &'static str {
        "sanity"
    }

    fn handler_name(&self) -> String {
        "blocks".into()
    }

    fn is_enabled_for_fork(&self, fork_name: ForkName) -> bool {
        // Older fixtures did not always declare their signature requirements. Izar cases
        // declare them explicitly and can be split across both crypto profiles.
        fork_name.izar_enabled() || cfg!(not(feature = "fake_crypto"))
    }
}

#[derive(Educe)]
#[educe(Default)]
pub struct SanitySlotsHandler<E>(PhantomData<E>);

impl<E: EthSpec + TypeName> Handler for SanitySlotsHandler<E> {
    type Case = cases::SanitySlots<E>;

    fn config_name() -> &'static str {
        E::name()
    }

    fn runner_name() -> &'static str {
        "sanity"
    }

    fn handler_name(&self) -> String {
        "slots".into()
    }

    fn is_enabled_for_fork(&self, fork_name: ForkName) -> bool {
        // Some sanity tests compute sync committees, which requires real crypto.
        fork_name == ForkName::Base || cfg!(not(feature = "fake_crypto"))
    }
}

#[derive(Educe)]
#[educe(Default)]
pub struct RandomHandler<E>(PhantomData<E>);

impl<E: EthSpec + TypeName> Handler for RandomHandler<E> {
    type Case = cases::SanityBlocks<E>;

    fn config_name() -> &'static str {
        E::name()
    }

    fn runner_name() -> &'static str {
        "random"
    }

    fn handler_name(&self) -> String {
        "random".into()
    }
}

#[derive(Educe)]
#[educe(Default)]
pub struct EpochProcessingHandler<E, T>(PhantomData<(E, T)>);

impl<E: EthSpec + TypeName, T: EpochTransition<E>> Handler for EpochProcessingHandler<E, T> {
    type Case = cases::EpochProcessing<E, T>;

    fn config_name() -> &'static str {
        E::name()
    }

    fn runner_name() -> &'static str {
        "epoch_processing"
    }

    fn handler_name(&self) -> String {
        T::name().into()
    }
}

pub struct RewardsHandler<E: EthSpec> {
    handler_name: &'static str,
    _phantom: PhantomData<E>,
}

impl<E: EthSpec> RewardsHandler<E> {
    pub fn new(handler_name: &'static str) -> Self {
        Self {
            handler_name,
            _phantom: PhantomData,
        }
    }
}

impl<E: EthSpec + TypeName> Handler for RewardsHandler<E> {
    type Case = cases::RewardsTest<E>;

    fn config_name() -> &'static str {
        E::name()
    }

    fn runner_name() -> &'static str {
        "rewards"
    }

    fn handler_name(&self) -> String {
        self.handler_name.to_string()
    }

    fn is_enabled_for_fork(&self, fork_name: ForkName) -> bool {
        if self.handler_name == "inactivity_scores" {
            // These tests were added in v1.7.0-alpha.2 and are available for Altair and later.
            fork_name.altair_enabled()
        } else {
            true
        }
    }
}

#[derive(Educe)]
#[educe(Default)]
pub struct ForkHandler<E>(PhantomData<E>);

impl<E: EthSpec + TypeName> Handler for ForkHandler<E> {
    type Case = cases::ForkTest<E>;

    fn config_name() -> &'static str {
        E::name()
    }

    fn runner_name() -> &'static str {
        "fork"
    }

    fn handler_name(&self) -> String {
        "fork".into()
    }
}

#[derive(Educe)]
#[educe(Default)]
pub struct TransitionHandler<E>(PhantomData<E>);

impl<E: EthSpec + TypeName> Handler for TransitionHandler<E> {
    type Case = cases::TransitionTest<E>;

    fn config_name() -> &'static str {
        E::name()
    }

    fn runner_name() -> &'static str {
        "transition"
    }

    fn handler_name(&self) -> String {
        "core".into()
    }
}

#[derive(Educe)]
#[educe(Default)]
pub struct FinalityHandler<E>(PhantomData<E>);

impl<E: EthSpec + TypeName> Handler for FinalityHandler<E> {
    // Reuse the blocks case runner.
    type Case = cases::SanityBlocks<E>;

    fn config_name() -> &'static str {
        E::name()
    }

    fn runner_name() -> &'static str {
        "finality"
    }

    fn handler_name(&self) -> String {
        "finality".into()
    }
}

pub struct ForkChoiceHandler<E> {
    handler_name: String,
    _phantom: PhantomData<E>,
}

impl<E: EthSpec> ForkChoiceHandler<E> {
    pub fn new(handler_name: &str) -> Self {
        Self {
            handler_name: handler_name.into(),
            _phantom: PhantomData,
        }
    }
}

impl<E: EthSpec + TypeName> Handler for ForkChoiceHandler<E> {
    type Case = cases::ForkChoiceTest<E>;

    fn config_name() -> &'static str {
        E::name()
    }

    fn runner_name() -> &'static str {
        "fork_choice"
    }

    fn handler_name(&self) -> String {
        self.handler_name.clone()
    }

    fn use_rayon() -> bool {
        // The fork choice tests use `block_on` which can cause panics with rayon.
        false
    }

    fn is_enabled_for_fork(&self, fork_name: ForkName) -> bool {
        if self.handler_name == "payload_boost" && !fork_name.izar_enabled() {
            return false;
        }

        // We no longer run on_merge_block tests since removing merge support.
        if self.handler_name == "on_merge_block" {
            return false;
        }

        // Tests are no longer generated for the base/phase0 specification.
        if fork_name == ForkName::Base {
            return false;
        }

        // Deposit tests exist only for Electra and later.
        if self.handler_name == "deposit_with_reorg" && !fork_name.electra_enabled() {
            return false;
        }

        // Proposer head tests removed in Gloas.
        if self.handler_name == "get_proposer_head" && fork_name.gloas_enabled() {
            return false;
        }

        // on_attestation, on_execution_payload_envelope, get_parent_payload_status,
        // on_payload_attestation_message, payload_timeliness, payload_data_availability,
        // should_apply_proposer_boost and filter_node_tree_variants tests exist only for Gloas and
        // later.
        if (self.handler_name == "on_attestation"
            || self.handler_name == "on_execution_payload_envelope"
            || self.handler_name == "get_parent_payload_status"
            || self.handler_name == "on_payload_attestation_message"
            || self.handler_name == "payload_timeliness"
            || self.handler_name == "payload_data_availability"
            || self.handler_name == "should_apply_proposer_boost"
            || self.handler_name == "filter_node_tree_variants")
            && !fork_name.gloas_enabled()
        {
            return false;
        }

        // These tests check block validity (which may include signatures) and there is no need to
        // run them with fake crypto.
        cfg!(not(feature = "fake_crypto"))
    }

    fn disabled_forks(&self) -> Vec<ForkName> {
        vec![]
    }
}

pub struct ForkChoiceComplianceHandler<E> {
    handler_name: String,
    _phantom: PhantomData<E>,
}

impl<E: EthSpec> ForkChoiceComplianceHandler<E> {
    pub fn new(handler_name: &str) -> Self {
        Self {
            handler_name: handler_name.into(),
            _phantom: PhantomData,
        }
    }
}

impl<E: EthSpec + TypeName> Handler for ForkChoiceComplianceHandler<E> {
    type Case = cases::ForkChoiceTest<E>;

    fn config_name() -> &'static str {
        E::name()
    }

    fn runner_name() -> &'static str {
        "fork_choice_compliance"
    }

    fn handler_name(&self) -> String {
        self.handler_name.clone()
    }

    fn use_rayon() -> bool {
        false
    }

    fn is_enabled_for_fork(&self, fork_name: ForkName) -> bool {
        cfg!(feature = "fake_crypto") && matches!(fork_name, ForkName::Fulu | ForkName::Gloas)
    }

    fn disabled_forks(&self) -> Vec<ForkName> {
        vec![]
    }
}

pub struct FastConfirmationHandler<E> {
    handler_name: String,
    _phantom: PhantomData<E>,
}

impl<E: EthSpec> FastConfirmationHandler<E> {
    pub fn new(handler_name: &str) -> Self {
        Self {
            handler_name: handler_name.into(),
            _phantom: PhantomData,
        }
    }
}

impl<E: EthSpec + TypeName> Handler for FastConfirmationHandler<E> {
    type Case = cases::ForkChoiceTest<E>;

    fn config_name() -> &'static str {
        E::name()
    }

    fn runner_name() -> &'static str {
        "fast_confirmation"
    }

    fn handler_name(&self) -> String {
        self.handler_name.clone()
    }

    fn use_rayon() -> bool {
        false
    }

    fn is_enabled_for_fork(&self, fork_name: ForkName) -> bool {
        // FCR vectors carry `bls_setting: 2` (fake signatures), so they must run under fake_crypto.
        fork_name != ForkName::Base && cfg!(feature = "fake_crypto")
    }

    fn disabled_forks(&self) -> Vec<ForkName> {
        vec![]
    }
}

#[derive(Educe)]
#[educe(Default)]
pub struct OptimisticSyncHandler<E>(PhantomData<E>);

impl<E: EthSpec + TypeName> Handler for OptimisticSyncHandler<E> {
    type Case = cases::ForkChoiceTest<E>;

    fn config_name() -> &'static str {
        E::name()
    }

    fn runner_name() -> &'static str {
        "sync"
    }

    fn handler_name(&self) -> String {
        "optimistic".into()
    }

    fn use_rayon() -> bool {
        // The opt sync tests use `block_on` which can cause panics with rayon.
        false
    }

    fn is_enabled_for_fork(&self, fork_name: ForkName) -> bool {
        fork_name.bellatrix_enabled() && cfg!(not(feature = "fake_crypto"))
    }

    fn disabled_forks(&self) -> Vec<ForkName> {
        // TODO(gloas): remove once we have Gloas optimistic sync tests
        vec![ForkName::Gloas, ForkName::Heze, ForkName::Izar]
    }
}

#[derive(Educe)]
#[educe(Default)]
pub struct GenesisValidityHandler<E>(PhantomData<E>);

impl<E: EthSpec + TypeName> Handler for GenesisValidityHandler<E> {
    type Case = cases::GenesisValidity<E>;

    fn config_name() -> &'static str {
        E::name()
    }

    fn runner_name() -> &'static str {
        "genesis"
    }

    fn handler_name(&self) -> String {
        "validity".into()
    }
}

#[derive(Educe)]
#[educe(Default)]
pub struct GenesisInitializationHandler<E>(PhantomData<E>);

impl<E: EthSpec + TypeName> Handler for GenesisInitializationHandler<E> {
    type Case = cases::GenesisInitialization<E>;

    fn config_name() -> &'static str {
        E::name()
    }

    fn runner_name() -> &'static str {
        "genesis"
    }

    fn handler_name(&self) -> String {
        "initialization".into()
    }
}

#[derive(Educe)]
#[educe(Default)]
pub struct KZGBlobToKZGCommitmentHandler<E>(PhantomData<E>);

impl<E: EthSpec> Handler for KZGBlobToKZGCommitmentHandler<E> {
    type Case = cases::KZGBlobToKZGCommitment<E>;

    fn config_name() -> &'static str {
        "general"
    }

    fn runner_name() -> &'static str {
        "kzg"
    }

    fn handler_name(&self) -> String {
        "blob_to_kzg_commitment".into()
    }
}

#[derive(Educe)]
#[educe(Default)]
pub struct KZGComputeBlobKZGProofHandler<E>(PhantomData<E>);

impl<E: EthSpec> Handler for KZGComputeBlobKZGProofHandler<E> {
    type Case = cases::KZGComputeBlobKZGProof<E>;

    fn config_name() -> &'static str {
        "general"
    }

    fn runner_name() -> &'static str {
        "kzg"
    }

    fn handler_name(&self) -> String {
        "compute_blob_kzg_proof".into()
    }
}

#[derive(Educe)]
#[educe(Default)]
pub struct KZGComputeKZGProofHandler<E>(PhantomData<E>);

impl<E: EthSpec> Handler for KZGComputeKZGProofHandler<E> {
    type Case = cases::KZGComputeKZGProof<E>;

    fn config_name() -> &'static str {
        "general"
    }

    fn runner_name() -> &'static str {
        "kzg"
    }

    fn handler_name(&self) -> String {
        "compute_kzg_proof".into()
    }
}

#[derive(Educe)]
#[educe(Default)]
pub struct KZGVerifyBlobKZGProofHandler<E>(PhantomData<E>);

impl<E: EthSpec> Handler for KZGVerifyBlobKZGProofHandler<E> {
    type Case = cases::KZGVerifyBlobKZGProof<E>;

    fn config_name() -> &'static str {
        "general"
    }

    fn runner_name() -> &'static str {
        "kzg"
    }

    fn handler_name(&self) -> String {
        "verify_blob_kzg_proof".into()
    }
}

#[derive(Educe)]
#[educe(Default)]
pub struct KZGVerifyBlobKZGProofBatchHandler<E>(PhantomData<E>);

impl<E: EthSpec> Handler for KZGVerifyBlobKZGProofBatchHandler<E> {
    type Case = cases::KZGVerifyBlobKZGProofBatch<E>;

    fn config_name() -> &'static str {
        "general"
    }

    fn runner_name() -> &'static str {
        "kzg"
    }

    fn handler_name(&self) -> String {
        "verify_blob_kzg_proof_batch".into()
    }
}

#[derive(Educe)]
#[educe(Default)]
pub struct KZGVerifyKZGProofHandler<E>(PhantomData<E>);

impl<E: EthSpec> Handler for KZGVerifyKZGProofHandler<E> {
    type Case = cases::KZGVerifyKZGProof<E>;

    fn config_name() -> &'static str {
        "general"
    }

    fn runner_name() -> &'static str {
        "kzg"
    }

    fn handler_name(&self) -> String {
        "verify_kzg_proof".into()
    }
}

#[derive(Educe)]
#[educe(Default)]
pub struct GetCustodyGroupsHandler<E>(PhantomData<E>);

impl<E: EthSpec + TypeName> Handler for GetCustodyGroupsHandler<E> {
    type Case = cases::GetCustodyGroups<E>;

    fn config_name() -> &'static str {
        E::name()
    }

    fn runner_name() -> &'static str {
        "networking"
    }

    fn handler_name(&self) -> String {
        "get_custody_groups".into()
    }
}

#[derive(Educe)]
#[educe(Default)]
pub struct ComputeColumnsForCustodyGroupHandler<E>(PhantomData<E>);

impl<E: EthSpec + TypeName> Handler for ComputeColumnsForCustodyGroupHandler<E> {
    type Case = cases::ComputeColumnsForCustodyGroups<E>;

    fn config_name() -> &'static str {
        E::name()
    }

    fn runner_name() -> &'static str {
        "networking"
    }

    fn handler_name(&self) -> String {
        "compute_columns_for_custody_group".into()
    }
}

pub struct GossipValidationHandler<E> {
    handler_name: &'static str,
    supported_forks: Vec<ForkName>,
    _phantom: PhantomData<E>,
}

impl<E> GossipValidationHandler<E> {
    pub fn new(handler_name: &'static str) -> Self {
        Self::for_forks(handler_name, ForkName::list_all())
    }

    pub fn for_forks(handler_name: &'static str, supported_forks: Vec<ForkName>) -> Self {
        Self {
            handler_name,
            supported_forks,
            _phantom: PhantomData,
        }
    }

    pub fn latest_stable(handler_name: &'static str) -> Self {
        Self::for_forks(handler_name, vec![ForkName::latest_stable()])
    }

    pub fn latest_stable_and_later(handler_name: &'static str) -> Self {
        Self::for_forks(
            handler_name,
            vec![ForkName::latest_stable(), ForkName::Gloas, ForkName::Heze],
        )
    }

    pub fn gloas_and_later(handler_name: &'static str) -> Self {
        Self::for_forks(handler_name, vec![ForkName::Gloas, ForkName::Heze])
    }
}

impl<E: EthSpec + TypeName> Handler for GossipValidationHandler<E> {
    type Case = cases::GossipValidation<E>;

    fn use_rayon() -> bool {
        // Some gossip validation tests use `block_on` which can cause panics with rayon.
        false
    }

    fn config_name() -> &'static str {
        E::name()
    }

    fn runner_name() -> &'static str {
        "networking"
    }

    fn handler_name(&self) -> String {
        self.handler_name.into()
    }

    fn is_enabled_for_fork(&self, fork_name: ForkName) -> bool {
        if fork_name.izar_enabled() {
            // The Izar manifest selects handlers and requires their vectors to be present.
            return true;
        }
        let fork_name_str = fork_name.to_string();
        self.supported_forks.contains(&fork_name) && self.handler_path(&fork_name_str).exists()
    }
}

#[derive(Educe)]
#[educe(Default)]
pub struct KZGComputeCellsHandler<E>(PhantomData<E>);

impl<E: EthSpec> Handler for KZGComputeCellsHandler<E> {
    type Case = cases::KZGComputeCells<E>;

    fn config_name() -> &'static str {
        "general"
    }

    fn runner_name() -> &'static str {
        "kzg"
    }

    fn handler_name(&self) -> String {
        "compute_cells".into()
    }

    fn disabled_forks(&self) -> Vec<ForkName> {
        // TODO(gloas): remove once we have Gloas KZG tests
        vec![ForkName::Gloas, ForkName::Heze, ForkName::Izar]
    }
}

#[derive(Educe)]
#[educe(Default)]
pub struct KZGComputeCellsAndKZGProofHandler<E>(PhantomData<E>);

impl<E: EthSpec> Handler for KZGComputeCellsAndKZGProofHandler<E> {
    type Case = cases::KZGComputeCellsAndKZGProofs<E>;

    fn config_name() -> &'static str {
        "general"
    }

    fn runner_name() -> &'static str {
        "kzg"
    }

    fn handler_name(&self) -> String {
        "compute_cells_and_kzg_proofs".into()
    }

    fn disabled_forks(&self) -> Vec<ForkName> {
        // TODO(gloas): remove once we have Gloas KZG tests
        vec![ForkName::Gloas, ForkName::Heze, ForkName::Izar]
    }
}

#[derive(Educe)]
#[educe(Default)]
pub struct KZGVerifyCellKZGProofBatchHandler<E>(PhantomData<E>);

impl<E: EthSpec> Handler for KZGVerifyCellKZGProofBatchHandler<E> {
    type Case = cases::KZGVerifyCellKZGProofBatch<E>;

    fn config_name() -> &'static str {
        "general"
    }

    fn runner_name() -> &'static str {
        "kzg"
    }

    fn handler_name(&self) -> String {
        "verify_cell_kzg_proof_batch".into()
    }

    fn disabled_forks(&self) -> Vec<ForkName> {
        // TODO(gloas): remove once we have Gloas KZG tests
        vec![ForkName::Gloas, ForkName::Heze, ForkName::Izar]
    }
}

#[derive(Educe)]
#[educe(Default)]
pub struct KZGRecoverCellsAndKZGProofHandler<E>(PhantomData<E>);

impl<E: EthSpec> Handler for KZGRecoverCellsAndKZGProofHandler<E> {
    type Case = cases::KZGRecoverCellsAndKZGProofs<E>;

    fn config_name() -> &'static str {
        "general"
    }

    fn runner_name() -> &'static str {
        "kzg"
    }

    fn handler_name(&self) -> String {
        "recover_cells_and_kzg_proofs".into()
    }

    fn disabled_forks(&self) -> Vec<ForkName> {
        // TODO(gloas): remove once we have Gloas KZG tests
        vec![ForkName::Gloas, ForkName::Heze, ForkName::Izar]
    }
}

#[derive(Educe)]
#[educe(Default)]
pub struct KzgInclusionMerkleProofValidityHandler<E>(PhantomData<E>);

impl<E: EthSpec + TypeName> Handler for KzgInclusionMerkleProofValidityHandler<E> {
    type Case = cases::KzgInclusionMerkleProofValidity<E>;

    fn config_name() -> &'static str {
        E::name()
    }

    fn runner_name() -> &'static str {
        "merkle_proof"
    }

    fn handler_name(&self) -> String {
        "single_merkle_proof".into()
    }

    fn is_enabled_for_fork(&self, fork_name: ForkName) -> bool {
        fork_name.deneb_enabled()
    }

    fn disabled_forks(&self) -> Vec<ForkName> {
        // TODO(gloas): remove once we have Gloas KZG merkle proof tests
        vec![ForkName::Gloas, ForkName::Heze, ForkName::Izar]
    }
}

#[derive(Educe)]
#[educe(Default)]
pub struct MerkleProofValidityHandler<E>(PhantomData<E>);

impl<E: EthSpec + TypeName> Handler for MerkleProofValidityHandler<E> {
    type Case = cases::GenericMerkleProofValidity<E>;

    fn config_name() -> &'static str {
        E::name()
    }

    fn runner_name() -> &'static str {
        "light_client"
    }

    fn handler_name(&self) -> String {
        "single_merkle_proof".into()
    }

    fn is_enabled_for_fork(&self, fork_name: ForkName) -> bool {
        fork_name.altair_enabled()
    }

    fn disabled_forks(&self) -> Vec<ForkName> {
        vec![ForkName::Izar]
    }
}

#[derive(Educe)]
#[educe(Default)]
pub struct LightClientUpdateHandler<E>(PhantomData<E>);

impl<E: EthSpec + TypeName> Handler for LightClientUpdateHandler<E> {
    type Case = cases::LightClientVerifyIsBetterUpdate<E>;

    fn config_name() -> &'static str {
        E::name()
    }

    fn runner_name() -> &'static str {
        "light_client"
    }

    fn handler_name(&self) -> String {
        "update_ranking".into()
    }

    fn is_enabled_for_fork(&self, fork_name: ForkName) -> bool {
        // Enabled in Altair
        fork_name.altair_enabled()
    }

    fn disabled_forks(&self) -> Vec<ForkName> {
        vec![ForkName::Izar]
    }
}

#[derive(Educe)]
#[educe(Default)]
pub struct OperationsHandler<E, O>(PhantomData<(E, O)>);

impl<E: EthSpec + TypeName, O: Operation<E>> Handler for OperationsHandler<E, O> {
    type Case = cases::Operations<E, O>;

    fn config_name() -> &'static str {
        E::name()
    }

    fn runner_name() -> &'static str {
        "operations"
    }

    fn handler_name(&self) -> String {
        O::handler_name()
    }
}
