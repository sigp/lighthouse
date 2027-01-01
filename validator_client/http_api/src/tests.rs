#![cfg(test)]
#![cfg(not(debug_assertions))]

mod keystores;

use doppelganger_service::DoppelgangerService;
use initialized_validators::{Config as InitializedValidatorsConfig, InitializedValidators};

use crate::{ApiSecret, Config as HttpConfig, Context};
use account_utils::{
    eth2_wallet::WalletBuilder, mnemonic_from_phrase, random_mnemonic, random_password,
    random_password_string, validator_definitions::ValidatorDefinitions,
};
use bls::{Keypair, PublicKeyBytes};
use builder_store::{BuilderDefinition, BuilderStore};
use deposit_contract::decode_eth1_tx_data;
use eth2::{
    Error as ApiError,
    lighthouse_vc::{
        http_client::{StatusCode, ValidatorClientHttpClient},
        types::*,
    },
    types::ErrorMessage as ApiErrorMessage,
};
use eth2_keystore::KeystoreBuilder;
use graffiti_file::GraffitiFile;
use lighthouse_validator_store::{Config as ValidatorStoreConfig, LighthouseValidatorStore};
use parking_lot::RwLock;
use sensitive_url::SensitiveUrl;
use slashing_protection::{SLASHING_PROTECTION_FILENAME, SlashingDatabase};
use slot_clock::{SlotClock, TestingSlotClock};
use std::future::Future;
use std::net::{IpAddr, Ipv4Addr};
use std::str::FromStr;
use std::sync::Arc;
use std::time::Duration;
use task_executor::test_utils::TestRuntime;
use tempfile::{TempDir, tempdir};
use types::graffiti::GraffitiString;
use validator_store::ValidatorStore;
use zeroize::Zeroizing;

const PASSWORD_BYTES: &[u8] = &[42, 50, 37];
pub const TEST_DEFAULT_FEE_RECIPIENT: Address = Address::repeat_byte(42);

type E = Spec;

struct ApiTester {
    client: ValidatorClientHttpClient,
    initialized_validators: Arc<RwLock<InitializedValidators>>,
    validator_store: Arc<LighthouseValidatorStore<TestingSlotClock, E>>,
    configured_builders: BuilderStore,
    url: SensitiveUrl,
    slot_clock: TestingSlotClock,
    spec: Arc<ChainSpec>,
    _validator_dir: TempDir,
    _secrets_dir: TempDir,
    _test_runtime: TestRuntime,
}

impl ApiTester {
    pub async fn new() -> Self {
        let config = ValidatorStoreConfig {
            fee_recipient: Some(TEST_DEFAULT_FEE_RECIPIENT),
            ..Default::default()
        };
        Self::new_with_config(config).await
    }

    pub async fn new_with_config(config: ValidatorStoreConfig) -> Self {
        Self::new_with_config_and_graffiti_file(config, None).await
    }

    pub async fn new_with_graffiti_file(graffiti_file: GraffitiFile) -> Self {
        let config = ValidatorStoreConfig {
            fee_recipient: Some(TEST_DEFAULT_FEE_RECIPIENT),
            ..Default::default()
        };
        Self::new_with_config_and_graffiti_file(config, Some(graffiti_file)).await
    }

    async fn new_with_config_and_graffiti_file(
        config: ValidatorStoreConfig,
        graffiti_file: Option<GraffitiFile>,
    ) -> Self {
        let validator_dir = tempdir().unwrap();
        let secrets_dir = tempdir().unwrap();
        let token_path = tempdir().unwrap().path().join("api-token.txt");
        let configured_builders = BuilderStore::open_or_create(validator_dir.path()).unwrap();

        let validator_defs = ValidatorDefinitions::open_or_create(validator_dir.path()).unwrap();

        let initialized_validators = InitializedValidators::from_definitions(
            validator_defs,
            validator_dir.path().into(),
            InitializedValidatorsConfig::default(),
        )
        .await
        .unwrap();

        let api_secret = ApiSecret::create_or_open(&token_path).unwrap();
        let api_pubkey = api_secret.api_token();

        let spec = Arc::new(E::default_spec());

        let slashing_db_path = validator_dir.path().join(SLASHING_PROTECTION_FILENAME);
        let slashing_protection = SlashingDatabase::open_or_create(&slashing_db_path).unwrap();

        let genesis_time: u64 = 0;
        let slot_clock = TestingSlotClock::new(
            Slot::new(0),
            Duration::from_secs(genesis_time),
            Duration::from_secs(1),
        );

        let test_runtime = TestRuntime::default();

        let validator_store = Arc::new(LighthouseValidatorStore::<_, E>::new(
            initialized_validators,
            slashing_protection,
            Hash256::repeat_byte(42),
            spec.clone(),
            Some(Arc::new(DoppelgangerService::default())),
            slot_clock.clone(),
            &config,
            test_runtime.task_executor.clone(),
        ));

        validator_store
            .register_all_in_doppelganger_protection_if_enabled()
            .expect("Should attach doppelganger service");

        let initialized_validators = validator_store.initialized_validators();

        let context = Arc::new(Context {
            task_executor: test_runtime.task_executor.clone(),
            api_secret,
            block_service: None,
            validator_dir: Some(validator_dir.path().into()),
            configured_builders: configured_builders.clone(),
            secrets_dir: Some(secrets_dir.path().into()),
            validator_store: Some(validator_store.clone()),
            graffiti_file,
            graffiti_flag: Some(Graffiti::default()),
            spec: spec.clone(),
            config: HttpConfig {
                enabled: true,
                listen_addr: IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)),
                listen_port: 0,
                allow_origin: None,
                allow_keystore_export: true,
                store_passwords_in_secrets_dir: false,
                http_token_path: token_path,
                bn_long_timeouts: false,
            },
            sse_logging_components: None,
            slot_clock: slot_clock.clone(),
        });
        let ctx = context.clone();
        let (listening_socket, server) =
            super::serve::<_, E>(ctx, test_runtime.task_executor.exit())
                .await
                .unwrap();

        tokio::spawn(server);

        let url = SensitiveUrl::parse(&format!(
            "http://{}:{}",
            listening_socket.ip(),
            listening_socket.port()
        ))
        .unwrap();

        let client = ValidatorClientHttpClient::new(url.clone(), api_pubkey).unwrap();

        Self {
            client,
            initialized_validators,
            validator_store,
            configured_builders,
            url,
            slot_clock,
            spec,
            _validator_dir: validator_dir,
            _secrets_dir: secrets_dir,
            _test_runtime: test_runtime,
        }
    }

    pub fn invalid_token_client(&self) -> ValidatorClientHttpClient {
        let tmp = tempdir().unwrap().path().join("invalid-token.txt");
        let api_secret = ApiSecret::create_or_open(tmp).unwrap();
        let invalid_pubkey = api_secret.api_token();
        ValidatorClientHttpClient::new(self.url.clone(), invalid_pubkey.clone()).unwrap()
    }

    pub async fn test_with_invalid_auth<F, A, T>(self, func: F) -> Self
    where
        F: Fn(ValidatorClientHttpClient) -> A,
        A: Future<Output = Result<T, ApiError>>,
    {
        /*
         * Test with an invalid Authorization header.
         */
        match func(self.invalid_token_client()).await {
            Err(ApiError::ServerMessage(ApiErrorMessage { code: 403, .. })) => (),
            Err(other) => panic!("expected authorized error, got {:?}", other),
            Ok(_) => panic!("expected authorized error, got Ok"),
        }

        /*
         * Test with a missing Authorization header.
         */
        let mut missing_token_client = self.client.clone();
        missing_token_client.send_authorization_header(false);
        match func(missing_token_client).await {
            Err(ApiError::ServerMessage(ApiErrorMessage {
                code: 401, message, ..
            })) if message.contains("missing Authorization header") => (),
            Err(other) => panic!("expected missing header error, got {:?}", other),
            Ok(_) => panic!("expected missing header error, got Ok"),
        }

        self
    }

    pub fn invalidate_api_token(mut self) -> Self {
        self.client = self.invalid_token_client();
        self
    }

    pub async fn test_get_lighthouse_version_invalid(self) -> Self {
        self.client.get_lighthouse_version().await.unwrap_err();
        self
    }

    pub async fn test_get_lighthouse_spec(self) -> Self {
        let result = if self.spec.is_izar_scheduled() {
            self.client
                .get_lighthouse_spec::<ConfigAndPresetIzar>()
                .await
                .map(|res| ConfigAndPreset::Izar(res.data))
        } else if self.spec.is_heze_scheduled() {
            self.client
                .get_lighthouse_spec::<ConfigAndPresetHeze>()
                .await
                .map(|res| ConfigAndPreset::Heze(res.data))
        } else if self.spec.is_gloas_scheduled() {
            self.client
                .get_lighthouse_spec::<ConfigAndPresetGloas>()
                .await
                .map(|res| ConfigAndPreset::Gloas(res.data))
        } else if self.spec.is_fulu_scheduled() {
            self.client
                .get_lighthouse_spec::<ConfigAndPresetFulu>()
                .await
                .map(|res| ConfigAndPreset::Fulu(res.data))
        } else {
            self.client
                .get_lighthouse_spec::<ConfigAndPresetElectra>()
                .await
                .map(|res| ConfigAndPreset::Electra(res.data))
        }
        .unwrap();
        let expected = ConfigAndPreset::from_chain_spec::<E>(&self.spec);

        assert_eq!(result, expected);

        self
    }

    pub async fn test_get_lighthouse_version(self) -> Self {
        let result = self.client.get_lighthouse_version().await.unwrap().data;

        let expected = VersionData {
            version: lighthouse_version::version_with_platform(),
        };

        assert_eq!(result, expected);

        self
    }

    #[cfg(target_os = "linux")]
    pub async fn test_get_lighthouse_health(self) -> Self {
        self.client.get_lighthouse_health().await.unwrap();

        self
    }

    #[cfg(not(target_os = "linux"))]
    pub async fn test_get_lighthouse_health(self) -> Self {
        self.client.get_lighthouse_health().await.unwrap_err();

        self
    }
    pub fn vals_total(&self) -> usize {
        self.initialized_validators.read().num_total()
    }

    pub fn vals_enabled(&self) -> usize {
        self.initialized_validators.read().num_enabled()
    }

    pub fn assert_enabled_validators_count(self, count: usize) -> Self {
        assert_eq!(self.vals_enabled(), count);
        self
    }

    pub fn assert_validators_count(self, count: usize) -> Self {
        assert_eq!(self.vals_total(), count);
        self
    }

    pub async fn create_hd_validators(self, s: HdValidatorScenario) -> Self {
        let initial_vals = self.vals_total();
        let initial_enabled_vals = self.vals_enabled();

        let validators = (0..s.count)
            .map(|i| ValidatorRequest {
                enable: !s.disabled.contains(&i),
                description: format!("boi #{}", i),
                graffiti: None,
                suggested_fee_recipient: None,
                gas_limit: None,
                builder_proposals: None,
                builder_boost_factor: None,
                prefer_builder_proposals: None,
                deposit_gwei: E::default_spec().max_effective_balance,
            })
            .collect::<Vec<_>>();

        let (response, mnemonic) = if s.specify_mnemonic {
            let mnemonic = Zeroizing::from(random_mnemonic().phrase().to_string());
            let request = CreateValidatorsMnemonicRequest {
                mnemonic: mnemonic.clone(),
                key_derivation_path_offset: s.key_derivation_path_offset,
                validators: validators.clone(),
            };
            let response = self
                .client
                .post_lighthouse_validators_mnemonic(&request)
                .await
                .unwrap()
                .data;

            (response, mnemonic)
        } else {
            assert_eq!(
                s.key_derivation_path_offset, 0,
                "cannot use a derivation offset without specifying a mnemonic"
            );
            let response = self
                .client
                .post_lighthouse_validators(validators.clone())
                .await
                .unwrap()
                .data;
            (response.validators.clone(), response.mnemonic.clone())
        };

        assert_eq!(response.len(), s.count);
        assert_eq!(self.vals_total(), initial_vals + s.count);
        assert_eq!(
            self.vals_enabled(),
            initial_enabled_vals + s.count - s.disabled.len()
        );

        let server_vals = self.client.get_lighthouse_validators().await.unwrap().data;

        assert_eq!(server_vals.len(), self.vals_total());

        // Ensure the server lists all of these newly created validators.
        for validator in &response {
            assert!(
                server_vals
                    .iter()
                    .any(|server_val| server_val.voting_pubkey == validator.voting_pubkey)
            );
        }

        /*
         * Verify that we can regenerate all the keys from the mnemonic.
         */

        let mnemonic = mnemonic_from_phrase(mnemonic.as_str()).unwrap();
        let mut wallet = WalletBuilder::from_mnemonic(&mnemonic, PASSWORD_BYTES, "".to_string())
            .unwrap()
            .build()
            .unwrap();

        wallet
            .set_nextaccount(s.key_derivation_path_offset)
            .unwrap();

        for validator in response.iter().take(s.count) {
            let keypairs = wallet
                .next_validator(PASSWORD_BYTES, PASSWORD_BYTES, PASSWORD_BYTES)
                .unwrap();
            let voting_keypair = keypairs.voting.decrypt_keypair(PASSWORD_BYTES).unwrap();

            assert_eq!(
                validator.voting_pubkey,
                voting_keypair.pk.clone().into(),
                "the locally generated voting pk should match the server response"
            );

            let withdrawal_keypair = keypairs.withdrawal.decrypt_keypair(PASSWORD_BYTES).unwrap();

            let deposit_bytes = serde_utils::hex::decode(&validator.eth1_deposit_tx_data).unwrap();

            let (deposit_data, _) =
                decode_eth1_tx_data(&deposit_bytes, E::default_spec().max_effective_balance)
                    .unwrap();

            assert_eq!(
                deposit_data.pubkey,
                voting_keypair.pk.clone().into(),
                "the locally generated voting pk should match the deposit data"
            );

            assert_eq!(
                deposit_data.withdrawal_credentials,
                Hash256::from_slice(&bls::get_withdrawal_credentials(
                    &withdrawal_keypair.pk,
                    E::default_spec().bls_withdrawal_prefix_byte
                )),
                "the locally generated withdrawal creds should match the deposit data"
            );

            assert_eq!(
                deposit_data.signature,
                deposit_data.create_signature(&voting_keypair.sk, &E::default_spec()),
                "the locally-generated deposit sig should create the same deposit sig"
            );
        }

        self
    }

    pub async fn create_keystore_validators(self, s: KeystoreValidatorScenario) -> Self {
        let initial_vals = self.vals_total();
        let initial_enabled_vals = self.vals_enabled();

        let password = random_password();
        let keypair = Keypair::random();
        let keystore = KeystoreBuilder::new(&keypair, password.as_bytes(), String::new())
            .unwrap()
            .build()
            .unwrap();

        if !s.correct_password {
            let request = KeystoreValidatorsPostRequest {
                enable: s.enabled,
                password: String::from_utf8(random_password().as_ref().to_vec())
                    .unwrap()
                    .into(),
                keystore,
                graffiti: None,
                suggested_fee_recipient: None,
                gas_limit: None,
                builder_proposals: None,
                builder_boost_factor: None,
                prefer_builder_proposals: None,
            };

            self.client
                .post_lighthouse_validators_keystore(&request)
                .await
                .unwrap_err();

            return self;
        }

        let request = KeystoreValidatorsPostRequest {
            enable: s.enabled,
            password: String::from_utf8(password.as_ref().to_vec())
                .unwrap()
                .into(),
            keystore,
            graffiti: None,
            suggested_fee_recipient: None,
            gas_limit: None,
            builder_proposals: None,
            builder_boost_factor: None,
            prefer_builder_proposals: None,
        };

        let response = self
            .client
            .post_lighthouse_validators_keystore(&request)
            .await
            .unwrap()
            .data;

        let num_enabled = s.enabled as usize;

        assert_eq!(self.vals_total(), initial_vals + 1);
        assert_eq!(self.vals_enabled(), initial_enabled_vals + num_enabled);

        let server_vals = self.client.get_lighthouse_validators().await.unwrap().data;

        assert_eq!(server_vals.len(), self.vals_total());

        assert_eq!(response.voting_pubkey, keypair.pk.into());
        assert_eq!(response.enabled, s.enabled);

        self
    }

    pub async fn create_web3signer_validators(self, s: Web3SignerValidatorScenario) -> Self {
        let initial_vals = self.vals_total();
        let initial_enabled_vals = self.vals_enabled();

        let request: Vec<_> = (0..s.count)
            .map(|i| {
                let kp = Keypair::random();
                Web3SignerValidatorRequest {
                    enable: s.enabled,
                    description: format!("{}", i),
                    graffiti: None,
                    suggested_fee_recipient: None,
                    gas_limit: None,
                    builder_proposals: None,
                    builder_boost_factor: None,
                    prefer_builder_proposals: None,
                    voting_public_key: kp.pk,
                    url: format!("http://signer_{}.com/", i),
                    root_certificate_path: None,
                    request_timeout_ms: None,
                    client_identity_path: None,
                    client_identity_password: None,
                }
            })
            .collect();

        self.client
            .post_lighthouse_validators_web3signer(&request)
            .await
            .unwrap();

        assert_eq!(self.vals_total(), initial_vals + s.count);
        if s.enabled {
            assert_eq!(self.vals_enabled(), initial_enabled_vals + s.count);
        } else {
            assert_eq!(self.vals_enabled(), initial_enabled_vals);
        };

        self
    }

    pub async fn test_sign_voluntary_exits(self, index: usize, maybe_epoch: Option<Epoch>) -> Self {
        let validator = &self.client.get_lighthouse_validators().await.unwrap().data[index];
        // manually setting validator index in `ValidatorStore`
        self.initialized_validators
            .write()
            .set_index(&validator.voting_pubkey, 0);

        let expected_exit_epoch = maybe_epoch.unwrap_or_else(|| self.get_current_epoch());

        let resp = self
            .client
            .post_validator_voluntary_exit(&validator.voting_pubkey, maybe_epoch)
            .await;

        assert!(resp.is_ok());
        assert_eq!(resp.unwrap().data.message.epoch, expected_exit_epoch);

        self
    }

    fn get_current_epoch(&self) -> Epoch {
        self.slot_clock
            .now()
            .map(|s| s.epoch(E::slots_per_epoch()))
            .unwrap()
    }

    pub async fn set_validator_enabled(self, index: usize, enabled: bool) -> Self {
        let validator = &self.client.get_lighthouse_validators().await.unwrap().data[index];

        self.client
            .patch_lighthouse_validators(
                &validator.voting_pubkey,
                Some(enabled),
                None,
                None,
                None,
                None,
                None,
            )
            .await
            .unwrap();

        assert_eq!(
            self.initialized_validators
                .read()
                .is_enabled(&validator.voting_pubkey.decompress().unwrap())
                .unwrap(),
            enabled
        );

        assert!(
            self.client
                .get_lighthouse_validators()
                .await
                .unwrap()
                .data
                .into_iter()
                .find(|v| v.voting_pubkey == validator.voting_pubkey)
                .map(|v| v.enabled == enabled)
                .unwrap()
        );

        // Check the server via an individual request.
        assert_eq!(
            self.client
                .get_lighthouse_validators_pubkey(&validator.voting_pubkey)
                .await
                .unwrap()
                .unwrap()
                .data
                .enabled,
            enabled
        );

        self
    }

    pub async fn set_gas_limit(self, index: usize, gas_limit: u64) -> Self {
        let validator = &self.client.get_lighthouse_validators().await.unwrap().data[index];

        self.client
            .patch_lighthouse_validators(
                &validator.voting_pubkey,
                None,
                Some(gas_limit),
                None,
                None,
                None,
                None,
            )
            .await
            .unwrap();

        self
    }

    pub async fn assert_gas_limit(self, index: usize, gas_limit: u64) -> Self {
        let validator = &self.client.get_lighthouse_validators().await.unwrap().data[index];

        assert_eq!(
            self.validator_store.get_gas_limit(&validator.voting_pubkey),
            gas_limit
        );

        self
    }

    pub async fn set_builder_proposals(self, index: usize, builder_proposals: bool) -> Self {
        let validator = &self.client.get_lighthouse_validators().await.unwrap().data[index];

        self.client
            .patch_lighthouse_validators(
                &validator.voting_pubkey,
                None,
                None,
                Some(builder_proposals),
                None,
                None,
                None,
            )
            .await
            .unwrap();

        self
    }

    pub async fn set_builder_boost_factor(self, index: usize, builder_boost_factor: u64) -> Self {
        let validator = &self.client.get_lighthouse_validators().await.unwrap().data[index];

        self.client
            .patch_lighthouse_validators(
                &validator.voting_pubkey,
                None,
                None,
                None,
                Some(builder_boost_factor),
                None,
                None,
            )
            .await
            .unwrap();

        self
    }

    pub async fn set_prefer_builder_proposals(
        self,
        index: usize,
        prefer_builder_proposals: bool,
    ) -> Self {
        let validator = &self.client.get_lighthouse_validators().await.unwrap().data[index];

        self.client
            .patch_lighthouse_validators(
                &validator.voting_pubkey,
                None,
                None,
                None,
                None,
                Some(prefer_builder_proposals),
                None,
            )
            .await
            .unwrap();

        self
    }

    pub async fn assert_builder_proposals(self, index: usize, builder_proposals: bool) -> Self {
        let validator = &self.client.get_lighthouse_validators().await.unwrap().data[index];

        assert_eq!(
            self.validator_store
                .get_builder_proposals_testing_only(&validator.voting_pubkey),
            builder_proposals
        );

        self
    }

    pub async fn assert_builder_boost_factor(
        self,
        index: usize,
        builder_boost_factor: Option<u64>,
    ) -> Self {
        let validator = &self.client.get_lighthouse_validators().await.unwrap().data[index];

        assert_eq!(
            self.validator_store
                .get_builder_boost_factor_testing_only(&validator.voting_pubkey),
            builder_boost_factor
        );

        self
    }

    pub async fn assert_validator_derived_builder_boost_factor(
        self,
        index: usize,
        builder_boost_factor: Option<u64>,
    ) -> Self {
        let validator = &self.client.get_lighthouse_validators().await.unwrap().data[index];

        assert_eq!(
            self.validator_store
                .determine_builder_boost_factor(&validator.voting_pubkey),
            builder_boost_factor
        );

        self
    }

    pub fn assert_default_builder_boost_factor(self, builder_boost_factor: Option<u64>) -> Self {
        assert_eq!(
            self.validator_store
                .determine_builder_boost_factor(&PublicKeyBytes::empty()),
            builder_boost_factor
        );

        self
    }

    pub async fn assert_prefer_builder_proposals(
        self,
        index: usize,
        prefer_builder_proposals: bool,
    ) -> Self {
        let validator = &self.client.get_lighthouse_validators().await.unwrap().data[index];

        assert_eq!(
            self.validator_store
                .get_prefer_builder_proposals_testing_only(&validator.voting_pubkey),
            prefer_builder_proposals
        );

        self
    }

    pub async fn set_graffiti(self, index: usize, graffiti: &str) -> Self {
        let validator = &self.client.get_lighthouse_validators().await.unwrap().data[index];
        let graffiti_str = GraffitiString::from_str(graffiti).unwrap();
        self.client
            .patch_lighthouse_validators(
                &validator.voting_pubkey,
                None,
                None,
                None,
                None,
                None,
                Some(graffiti_str),
            )
            .await
            .unwrap();

        self
    }

    pub async fn assert_graffiti(self, index: usize, graffiti: &str) -> Self {
        let validator = &self.client.get_lighthouse_validators().await.unwrap().data[index];
        let graffiti_str = GraffitiString::from_str(graffiti).unwrap();
        assert_eq!(
            self.validator_store.graffiti(&validator.voting_pubkey),
            Some(graffiti_str.into())
        );

        self
    }

    pub async fn test_set_graffiti(self, index: usize, graffiti: &str) -> Self {
        let validator = &self.client.get_lighthouse_validators().await.unwrap().data[index];
        let graffiti_str = GraffitiString::from_str(graffiti).unwrap();
        let resp = self
            .client
            .set_graffiti(&validator.voting_pubkey, graffiti_str)
            .await;

        assert!(resp.is_ok());

        self
    }

    pub async fn test_delete_graffiti(self, index: usize) -> Self {
        let validator = &self.client.get_lighthouse_validators().await.unwrap().data[index];
        let resp = self.client.get_graffiti(&validator.voting_pubkey).await;

        assert!(resp.is_ok());
        let old_graffiti = resp.unwrap().graffiti;

        let resp = self.client.delete_graffiti(&validator.voting_pubkey).await;

        assert!(resp.is_ok());

        let resp = self.client.get_graffiti(&validator.voting_pubkey).await;

        assert!(resp.is_ok());
        assert_ne!(old_graffiti, resp.unwrap().graffiti);

        self
    }

    pub async fn test_get_graffiti(self, index: usize, expected_graffiti: &str) -> Self {
        let validator = &self.client.get_lighthouse_validators().await.unwrap().data[index];
        let resp = self.client.get_graffiti(&validator.voting_pubkey).await;

        assert!(resp.is_ok());
        assert_eq!(resp.unwrap().graffiti, expected_graffiti);

        self
    }
}

struct HdValidatorScenario {
    count: usize,
    specify_mnemonic: bool,
    key_derivation_path_offset: u32,
    disabled: Vec<usize>,
}

struct KeystoreValidatorScenario {
    enabled: bool,
    correct_password: bool,
}

struct Web3SignerValidatorScenario {
    count: usize,
    enabled: bool,
}

#[tokio::test]
async fn invalid_pubkey() {
    ApiTester::new()
        .await
        .invalidate_api_token()
        .test_get_lighthouse_version_invalid()
        .await;
}

#[tokio::test]
async fn routes_with_invalid_auth() {
    ApiTester::new()
        .await
        .test_with_invalid_auth(|client| async move { client.get_lighthouse_version().await })
        .await
        .test_with_invalid_auth(|client| async move { client.get_lighthouse_health().await })
        .await
        .test_with_invalid_auth(|client| async move {
            client.get_lighthouse_spec::<types::Config>().await
        })
        .await
        .test_with_invalid_auth(|client| async move { client.get_lighthouse_validators().await })
        .await
        .test_with_invalid_auth(|client| async move {
            client
                .get_lighthouse_validators_pubkey(&PublicKeyBytes::empty())
                .await
        })
        .await
        .test_with_invalid_auth(|client| async move {
            client
                .post_lighthouse_validators(vec![ValidatorRequest {
                    enable: <_>::default(),
                    description: <_>::default(),
                    graffiti: <_>::default(),
                    suggested_fee_recipient: <_>::default(),
                    gas_limit: <_>::default(),
                    builder_proposals: <_>::default(),
                    deposit_gwei: <_>::default(),
                    builder_boost_factor: <_>::default(),
                    prefer_builder_proposals: <_>::default(),
                }])
                .await
        })
        .await
        .test_with_invalid_auth(|client| async move {
            client
                .post_lighthouse_validators_mnemonic(&CreateValidatorsMnemonicRequest {
                    mnemonic: String::default().into(),
                    key_derivation_path_offset: <_>::default(),
                    validators: <_>::default(),
                })
                .await
        })
        .await
        .test_with_invalid_auth(|client| async move {
            let password = random_password();
            let keypair = Keypair::random();
            let keystore = KeystoreBuilder::new(&keypair, password.as_bytes(), String::new())
                .unwrap()
                .build()
                .unwrap();
            client
                .post_lighthouse_validators_keystore(&KeystoreValidatorsPostRequest {
                    password: String::default().into(),
                    enable: <_>::default(),
                    keystore,
                    graffiti: <_>::default(),
                    suggested_fee_recipient: <_>::default(),
                    gas_limit: <_>::default(),
                    builder_proposals: <_>::default(),
                    builder_boost_factor: <_>::default(),
                    prefer_builder_proposals: <_>::default(),
                })
                .await
        })
        .await
        .test_with_invalid_auth(|client| async move {
            client
                .patch_lighthouse_validators(
                    &PublicKeyBytes::empty(),
                    Some(false),
                    None,
                    None,
                    None,
                    None,
                    None,
                )
                .await
        })
        .await
        .test_with_invalid_auth(|client| async move {
            client.get_builder_config(&PublicKeyBytes::empty()).await
        })
        .await
        .test_with_invalid_auth(|client| async move {
            client
                .post_builder_config(&PublicKeyBytes::empty(), &BuilderConfig::default())
                .await
        })
        .await
        .test_with_invalid_auth(|client| async move {
            client.delete_builder_config(&PublicKeyBytes::empty()).await
        })
        .await
        .test_with_invalid_auth(|client| async move { client.get_keystores().await })
        .await
        .test_with_invalid_auth(|client| async move {
            let password = random_password_string();
            let keypair = Keypair::random();
            let keystore = KeystoreBuilder::new(&keypair, password.as_ref(), String::new())
                .unwrap()
                .build()
                .map(KeystoreJsonStr)
                .unwrap();
            client
                .post_keystores(&ImportKeystoresRequest {
                    keystores: vec![keystore],
                    passwords: vec![password],
                    slashing_protection: None,
                })
                .await
        })
        .await
        .test_with_invalid_auth(|client| async move {
            let keypair = Keypair::random();
            client
                .delete_keystores(&DeleteKeystoresRequest {
                    pubkeys: vec![keypair.pk.compress()],
                })
                .await
        })
        .await
        .test_with_invalid_auth(|client| async move {
            client.delete_graffiti(&PublicKeyBytes::empty()).await
        })
        .await
        .test_with_invalid_auth(|client| async move {
            client.get_graffiti(&PublicKeyBytes::empty()).await
        })
        .await
        .test_with_invalid_auth(|client| async move {
            client
                .set_graffiti(&PublicKeyBytes::empty(), GraffitiString::default())
                .await
        })
        .await;
}

async fn builder_configuration_tester() -> (ApiTester, PublicKeyBytes) {
    let tester = ApiTester::new()
        .await
        .create_hd_validators(HdValidatorScenario {
            count: 1,
            specify_mnemonic: false,
            key_derivation_path_offset: 0,
            disabled: vec![],
        })
        .await;
    let validator = tester
        .client
        .get_lighthouse_validators()
        .await
        .unwrap()
        .data[0]
        .voting_pubkey;
    (tester, validator)
}

fn builder_entry(url: &str) -> BuilderEntry {
    BuilderEntry {
        url: url.parse().unwrap(),
        auth_data: None,
        builder_pubkeys: None,
        max_execution_payment: None,
        min_bid: None,
        builder_boost_factor: None,
    }
}

#[tokio::test]
async fn builder_configuration_lifecycle() {
    let (tester, validator) = builder_configuration_tester().await;
    tester
        .configured_builders
        .insert(BuilderDefinition {
            enabled: true,
            url: "https://global-builder.example".parse().unwrap(),
            auth_data: None,
            builder_pubkeys: vec![],
            max_execution_payment: 7,
            min_bid: None,
            builder_boost_factor: None,
        })
        .unwrap();

    let inherited = tester.client.get_builder_config(&validator).await.unwrap();
    assert_eq!(inherited.min_bid.unwrap().value, 0);
    assert_eq!(inherited.builder_boost_factor.unwrap().value, 100);
    let inherited_builders = inherited.builders.as_ref().unwrap();
    assert_eq!(inherited_builders.len(), 1);
    assert_eq!(
        &**inherited_builders[0].auth_data.as_ref().unwrap(),
        b"global-builder.example"
    );
    assert_eq!(
        inherited_builders[0].max_execution_payment.unwrap().value,
        7
    );

    let empty_post = tester
        .client
        .post_builder_config(&validator, &BuilderConfig::default())
        .await
        .unwrap();
    assert_eq!(empty_post.status(), StatusCode::ACCEPTED);
    assert_eq!(
        tester.client.get_builder_config(&validator).await.unwrap(),
        inherited
    );

    let hostname_default = BuilderConfig {
        builders: Some(vec![builder_entry(
            "HTTPS://Builder.Example:443/path?query#fragment",
        )]),
        ..Default::default()
    };
    tester
        .client
        .post_builder_config(&validator, &hostname_default)
        .await
        .unwrap();
    let resolved = tester.client.get_builder_config(&validator).await.unwrap();
    let resolved_builder = &resolved.builders.as_ref().unwrap()[0];
    assert_eq!(
        &**resolved_builder.auth_data.as_ref().unwrap(),
        b"builder.example"
    );
    assert_eq!(
        resolved_builder.url,
        hostname_default.builders.as_ref().unwrap()[0].url
    );

    let custom = BuilderConfig {
        min_bid: Some(Quoted { value: 3 }),
        builder_boost_factor: Some(Quoted { value: 115 }),
        builders: Some(vec![BuilderEntry {
            auth_data: Some(RequestAuthData::new(b"validator-auth".to_vec()).unwrap()),
            builder_pubkeys: Some(vec![]),
            max_execution_payment: Some(Quoted { value: 8 }),
            ..builder_entry("https://builder.example")
        }]),
    };
    tester
        .client
        .post_builder_config(&validator, &custom)
        .await
        .unwrap();
    let mut expected = custom.clone();
    let expected_builder = &mut expected.builders.as_mut().unwrap()[0];
    expected_builder.min_bid = custom.min_bid;
    expected_builder.builder_boost_factor = custom.builder_boost_factor;
    assert_eq!(
        tester.client.get_builder_config(&validator).await.unwrap(),
        expected
    );

    let empty_list = BuilderConfig {
        builders: Some(vec![]),
        ..Default::default()
    };
    tester
        .client
        .post_builder_config(&validator, &empty_list)
        .await
        .unwrap();
    let resolved_empty = tester.client.get_builder_config(&validator).await.unwrap();
    assert_eq!(resolved_empty.min_bid, inherited.min_bid);
    assert_eq!(
        resolved_empty.builder_boost_factor,
        inherited.builder_boost_factor
    );
    assert_eq!(resolved_empty.builders, Some(vec![]));

    let delete = tester
        .client
        .delete_builder_config(&validator)
        .await
        .unwrap();
    assert_eq!(delete.status(), StatusCode::NO_CONTENT);
    assert_eq!(
        tester.client.get_builder_config(&validator).await.unwrap(),
        inherited
    );
}

#[tokio::test]
async fn builder_configuration_uses_validator_definitions_boost_factor() {
    let (tester, validator) = builder_configuration_tester().await;
    tester
        .configured_builders
        .insert(BuilderDefinition {
            enabled: true,
            url: "https://global-builder.example".parse().unwrap(),
            auth_data: None,
            builder_pubkeys: vec![],
            max_execution_payment: 0,
            min_bid: None,
            builder_boost_factor: Some(95),
        })
        .unwrap();
    let boosts = |config: BuilderConfig| {
        (
            config.builder_boost_factor.unwrap().value,
            config.builders.unwrap()[0]
                .builder_boost_factor
                .unwrap()
                .value,
        )
    };
    let get = |tester: &ApiTester| {
        let client = tester.client.clone();
        async move { boosts(client.get_builder_config(&validator).await.unwrap()) }
    };

    assert_eq!(get(&tester).await, (100, 95));

    let tester = tester.set_builder_boost_factor(0, 50).await;
    assert_eq!(get(&tester).await, (50, 50));

    let tester = tester.set_prefer_builder_proposals(0, true).await;
    assert_eq!(get(&tester).await, (u64::MAX, u64::MAX));

    let tester = tester.set_prefer_builder_proposals(0, false).await;
    assert_eq!(get(&tester).await, (50, 50));

    tester
        .client
        .post_builder_config(
            &validator,
            &BuilderConfig {
                builder_boost_factor: Some(Quoted { value: 30 }),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(get(&tester).await, (30, 30));

    tester
        .client
        .delete_builder_config(&validator)
        .await
        .unwrap();
    assert_eq!(get(&tester).await, (50, 50));
}

#[tokio::test]
async fn builder_configuration_unknown_validator() {
    let tester = ApiTester::new().await;
    let unknown = Keypair::random().pk.compress();
    assert_server_error_code(tester.client.get_builder_config(&unknown).await, 404);
    assert_server_error_code(
        tester
            .client
            .post_builder_config(&unknown, &BuilderConfig::default())
            .await,
        404,
    );
    assert_server_error_code(tester.client.delete_builder_config(&unknown).await, 404);
}

#[tokio::test]
async fn builder_configuration_rejects_invalid_input() {
    let (tester, validator) = builder_configuration_tester().await;
    let invalid = BuilderConfig {
        builders: Some(vec![BuilderEntry {
            builder_pubkeys: Some(vec![]),
            max_execution_payment: Some(Quoted { value: 1 }),
            ..builder_entry("ftp://builder.example")
        }]),
        ..Default::default()
    };
    assert_server_error_code(
        tester
            .client
            .post_builder_config(&validator, &invalid)
            .await,
        400,
    );

    let empty_auth = BuilderConfig {
        builders: Some(vec![BuilderEntry {
            auth_data: Some(RequestAuthData::default()),
            builder_pubkeys: Some(vec![]),
            max_execution_payment: Some(Quoted { value: 1 }),
            ..builder_entry("https://builder.example")
        }]),
        ..Default::default()
    };
    assert_server_error_code(
        tester
            .client
            .post_builder_config(&validator, &empty_auth)
            .await,
        400,
    );

    let before = tester.client.get_builder_config(&validator).await.unwrap();
    let duplicate = builder_entry("https://duplicate-builder.example");
    assert_server_error_code(
        tester
            .client
            .post_builder_config(
                &validator,
                &BuilderConfig {
                    builders: Some(vec![duplicate.clone(), duplicate]),
                    ..Default::default()
                },
            )
            .await,
        400,
    );
    assert_eq!(
        tester.client.get_builder_config(&validator).await.unwrap(),
        before
    );
}

fn assert_server_error_code<T: std::fmt::Debug>(result: Result<T, ApiError>, expected: u16) {
    match result {
        Err(ApiError::ServerMessage(ApiErrorMessage { code, .. })) if code == expected => (),
        other => panic!("expected HTTP {expected}, got {other:?}"),
    }
}

#[tokio::test]
async fn simple_getters() {
    ApiTester::new()
        .await
        .test_get_lighthouse_version()
        .await
        .test_get_lighthouse_health()
        .await
        .test_get_lighthouse_spec()
        .await;
}

#[tokio::test]
async fn hd_validator_creation() {
    ApiTester::new()
        .await
        .assert_enabled_validators_count(0)
        .assert_validators_count(0)
        .create_hd_validators(HdValidatorScenario {
            count: 2,
            specify_mnemonic: true,
            key_derivation_path_offset: 0,
            disabled: vec![],
        })
        .await
        .assert_enabled_validators_count(2)
        .assert_validators_count(2)
        .create_hd_validators(HdValidatorScenario {
            count: 1,
            specify_mnemonic: false,
            key_derivation_path_offset: 0,
            disabled: vec![0],
        })
        .await
        .assert_enabled_validators_count(2)
        .assert_validators_count(3)
        .create_hd_validators(HdValidatorScenario {
            count: 0,
            specify_mnemonic: true,
            key_derivation_path_offset: 4,
            disabled: vec![],
        })
        .await
        .assert_enabled_validators_count(2)
        .assert_validators_count(3);
}

#[tokio::test]
async fn validator_exit() {
    ApiTester::new()
        .await
        .create_hd_validators(HdValidatorScenario {
            count: 2,
            specify_mnemonic: false,
            key_derivation_path_offset: 0,
            disabled: vec![],
        })
        .await
        .assert_enabled_validators_count(2)
        .assert_validators_count(2)
        .test_sign_voluntary_exits(0, None)
        .await
        .test_sign_voluntary_exits(0, Some(Epoch::new(256)))
        .await;
}

#[tokio::test]
async fn validator_enabling() {
    ApiTester::new()
        .await
        .create_hd_validators(HdValidatorScenario {
            count: 2,
            specify_mnemonic: false,
            key_derivation_path_offset: 0,
            disabled: vec![],
        })
        .await
        .assert_enabled_validators_count(2)
        .assert_validators_count(2)
        .set_validator_enabled(0, false)
        .await
        .assert_enabled_validators_count(1)
        .assert_validators_count(2)
        .set_validator_enabled(0, true)
        .await
        .assert_enabled_validators_count(2)
        .assert_validators_count(2);
}

#[tokio::test]
async fn validator_gas_limit() {
    ApiTester::new()
        .await
        .create_hd_validators(HdValidatorScenario {
            count: 2,
            specify_mnemonic: false,
            key_derivation_path_offset: 0,
            disabled: vec![],
        })
        .await
        .assert_enabled_validators_count(2)
        .assert_validators_count(2)
        .set_gas_limit(0, 500)
        .await
        .assert_gas_limit(0, 500)
        .await
        // Update gas limit while validator is disabled.
        .set_validator_enabled(0, false)
        .await
        .assert_enabled_validators_count(1)
        .assert_validators_count(2)
        .set_gas_limit(0, 1000)
        .await
        .set_validator_enabled(0, true)
        .await
        .assert_enabled_validators_count(2)
        .assert_gas_limit(0, 1000)
        .await;
}

#[tokio::test]
async fn validator_builder_proposals() {
    ApiTester::new()
        .await
        .create_hd_validators(HdValidatorScenario {
            count: 2,
            specify_mnemonic: false,
            key_derivation_path_offset: 0,
            disabled: vec![],
        })
        .await
        .assert_enabled_validators_count(2)
        .assert_validators_count(2)
        .set_builder_proposals(0, true)
        .await
        // Test setting builder proposals while the validator is disabled
        .set_validator_enabled(0, false)
        .await
        .assert_enabled_validators_count(1)
        .assert_validators_count(2)
        .set_builder_proposals(0, false)
        .await
        .set_validator_enabled(0, true)
        .await
        .assert_enabled_validators_count(2)
        .assert_builder_proposals(0, false)
        .await;
}

#[tokio::test]
async fn validator_builder_boost_factor() {
    ApiTester::new()
        .await
        .create_hd_validators(HdValidatorScenario {
            count: 2,
            specify_mnemonic: false,
            key_derivation_path_offset: 0,
            disabled: vec![],
        })
        .await
        .assert_enabled_validators_count(2)
        .assert_validators_count(2)
        .set_builder_boost_factor(0, 120)
        .await
        // Test setting builder proposals while the validator is disabled
        .set_validator_enabled(0, false)
        .await
        .assert_enabled_validators_count(1)
        .assert_validators_count(2)
        .set_builder_boost_factor(0, 80)
        .await
        .set_validator_enabled(0, true)
        .await
        .assert_enabled_validators_count(2)
        .assert_builder_boost_factor(0, Some(80))
        .await;
}

/// Verifies the builder boost factors translated from the `builder_proposals`,
/// `prefer_builder_proposals` and `builder_boost_factor` values.
#[tokio::test]
async fn validator_derived_builder_boost_factor_with_process_defaults() {
    let config = ValidatorStoreConfig {
        builder_proposals: true,
        prefer_builder_proposals: false,
        builder_boost_factor: Some(80),
        ..ValidatorStoreConfig::default()
    };
    ApiTester::new_with_config(config)
        .await
        .create_hd_validators(HdValidatorScenario {
            count: 3,
            specify_mnemonic: false,
            key_derivation_path_offset: 0,
            disabled: vec![],
        })
        .await
        .assert_default_builder_boost_factor(Some(80))
        .assert_validator_derived_builder_boost_factor(0, Some(80))
        .await
        .set_builder_proposals(0, false)
        .await
        .assert_validator_derived_builder_boost_factor(0, Some(0))
        .await
        .set_builder_boost_factor(1, 120)
        .await
        .assert_validator_derived_builder_boost_factor(1, Some(120))
        .await
        .set_prefer_builder_proposals(2, true)
        .await
        .assert_validator_derived_builder_boost_factor(2, Some(u64::MAX))
        .await;
}

#[tokio::test]
async fn validator_builder_boost_factor_global_builder_proposals_true() {
    let config = ValidatorStoreConfig {
        builder_proposals: true,
        prefer_builder_proposals: false,
        builder_boost_factor: None,
        ..ValidatorStoreConfig::default()
    };
    ApiTester::new_with_config(config)
        .await
        .assert_default_builder_boost_factor(None);
}

#[tokio::test]
async fn validator_builder_boost_factor_global_builder_proposals_false() {
    let config = ValidatorStoreConfig {
        builder_proposals: false,
        prefer_builder_proposals: false,
        builder_boost_factor: None,
        ..ValidatorStoreConfig::default()
    };
    ApiTester::new_with_config(config)
        .await
        .assert_default_builder_boost_factor(Some(0));
}

#[tokio::test]
async fn validator_builder_boost_factor_global_prefer_builder_proposals_true() {
    let config = ValidatorStoreConfig {
        builder_proposals: true,
        prefer_builder_proposals: true,
        builder_boost_factor: None,
        ..ValidatorStoreConfig::default()
    };
    ApiTester::new_with_config(config)
        .await
        .assert_default_builder_boost_factor(Some(u64::MAX));
}

#[tokio::test]
async fn validator_builder_boost_factor_global_prefer_builder_proposals_true_override() {
    let config = ValidatorStoreConfig {
        builder_proposals: false,
        prefer_builder_proposals: true,
        builder_boost_factor: None,
        ..ValidatorStoreConfig::default()
    };
    ApiTester::new_with_config(config)
        .await
        .assert_default_builder_boost_factor(Some(u64::MAX));
}

#[tokio::test]
async fn prefer_builder_proposals_validator() {
    ApiTester::new()
        .await
        .create_hd_validators(HdValidatorScenario {
            count: 2,
            specify_mnemonic: false,
            key_derivation_path_offset: 0,
            disabled: vec![],
        })
        .await
        .assert_enabled_validators_count(2)
        .assert_validators_count(2)
        .set_prefer_builder_proposals(0, false)
        .await
        // Test setting builder proposals while the validator is disabled
        .set_validator_enabled(0, false)
        .await
        .assert_enabled_validators_count(1)
        .assert_validators_count(2)
        .set_prefer_builder_proposals(0, true)
        .await
        .set_validator_enabled(0, true)
        .await
        .assert_enabled_validators_count(2)
        .assert_prefer_builder_proposals(0, true)
        .await;
}

#[tokio::test]
async fn validator_graffiti() {
    ApiTester::new()
        .await
        .create_hd_validators(HdValidatorScenario {
            count: 2,
            specify_mnemonic: false,
            key_derivation_path_offset: 0,
            disabled: vec![],
        })
        .await
        .assert_enabled_validators_count(2)
        .assert_validators_count(2)
        .set_graffiti(0, "Mr F was here")
        .await
        .assert_graffiti(0, "Mr F was here")
        .await
        // Test setting graffiti while the validator is disabled
        .set_validator_enabled(0, false)
        .await
        .assert_enabled_validators_count(1)
        .assert_validators_count(2)
        .set_graffiti(0, "Mr F was here again")
        .await
        .set_validator_enabled(0, true)
        .await
        .assert_enabled_validators_count(2)
        .assert_graffiti(0, "Mr F was here again")
        .await;
}

#[tokio::test]
async fn validator_graffiti_api() {
    ApiTester::new()
        .await
        .create_hd_validators(HdValidatorScenario {
            count: 2,
            specify_mnemonic: false,
            key_derivation_path_offset: 0,
            disabled: vec![],
        })
        .await
        .assert_enabled_validators_count(2)
        .assert_validators_count(2)
        .set_graffiti(0, "Mr F was here")
        .await
        .test_get_graffiti(0, "Mr F was here")
        .await
        .test_set_graffiti(0, "Uncle Bill was here")
        .await
        .test_get_graffiti(0, "Uncle Bill was here")
        .await
        .test_delete_graffiti(0)
        .await;
}

#[tokio::test]
async fn validator_graffiti_api_with_graffiti_file() {
    let graffiti_dir = tempdir().unwrap();
    let graffiti_path = graffiti_dir.path().join("graffiti.txt");
    std::fs::write(&graffiti_path, "default: from the graffiti file").unwrap();

    ApiTester::new_with_graffiti_file(GraffitiFile::new(graffiti_path))
        .await
        .create_hd_validators(HdValidatorScenario {
            count: 1,
            specify_mnemonic: false,
            key_derivation_path_offset: 0,
            disabled: vec![],
        })
        .await
        .test_get_graffiti(0, "from the graffiti file")
        .await;
}

#[tokio::test]
async fn keystore_validator_creation() {
    ApiTester::new()
        .await
        .assert_enabled_validators_count(0)
        .assert_validators_count(0)
        .create_keystore_validators(KeystoreValidatorScenario {
            correct_password: true,
            enabled: true,
        })
        .await
        .assert_enabled_validators_count(1)
        .assert_validators_count(1)
        .create_keystore_validators(KeystoreValidatorScenario {
            correct_password: false,
            enabled: true,
        })
        .await
        .assert_enabled_validators_count(1)
        .assert_validators_count(1)
        .create_keystore_validators(KeystoreValidatorScenario {
            correct_password: true,
            enabled: false,
        })
        .await
        .assert_enabled_validators_count(1)
        .assert_validators_count(2);
}

#[tokio::test]
async fn web3signer_validator_creation() {
    ApiTester::new()
        .await
        .assert_enabled_validators_count(0)
        .assert_validators_count(0)
        .create_web3signer_validators(Web3SignerValidatorScenario {
            count: 1,
            enabled: true,
        })
        .await
        .assert_enabled_validators_count(1)
        .assert_validators_count(1);
}
