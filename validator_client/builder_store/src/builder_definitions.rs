use crate::Config;
use account_utils::write_file_via_temporary;
use bls::PublicKeyBytes;
use builder_types::{BuilderPubkeys, BuilderUrl, MAX_BUILDER_ENTRIES, RequestAuthData};
use serde::{Deserialize, Deserializer, Serialize, de};
use std::collections::{BTreeMap, HashSet};
use std::fs::{File, create_dir_all};
use std::io;
use std::path::{Path, PathBuf};
use std::str::FromStr;
use tracing::error;

/// The file name for the serialized `BuilderConfigFile` struct.
pub const BUILDERS_FILENAME: &str = "builder_definitions.yml";
/// The temporary file name for the serialized `BuilderConfigFile` struct.
///
/// This is used to achieve an atomic update of the contents on disk, without truncation.
pub const BUILDERS_TEMP_FILENAME: &str = ".builder_definitions.yml.tmp";

#[derive(Debug)]
pub enum Error {
    /// The config file could not be opened.
    UnableToOpenFile(io::Error),
    /// The config file could not be parsed as YAML.
    UnableToParseFile(yaml_serde::Error),
    /// The builders file could not be serialized as YAML.
    UnableToEncodeFile(yaml_serde::Error),
    /// The builders file or temp file could not be written to the filesystem.
    UnableToWriteFile(filesystem::Error),
    /// The validator directory could not be created.
    UnableToCreateValidatorDir(PathBuf),
    /// A builder with the given URL already exists.
    DuplicateBuilderAuth(BuilderUrl),
    /// A builder URL could not be parsed as a URL.
    InvalidBuilderUrl(BuilderUrl),
    /// A builder URL does not use an `http`/`https` scheme.
    UnsupportedUrlScheme(BuilderUrl),
    /// More than `MAX_BUILDER_ENTRIES` builders are enabled, exceeding what fits in a
    /// `BuilderConfig`.
    TooManyEnabledBuilders { enabled: usize, max: usize },
    /// A builder entry contains more public keys than fits in a `BuilderEntry`.
    TooManyBuilderPubkeys(BuilderUrl),
    /// A builder entry contains an explicitly empty authentication value.
    EmptyAuthData(BuilderUrl),
}

/// A single builder in the config file: a direct bid request, with optional per-builder overrides
/// of the global bid policy.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct BuilderDefinition {
    /// Indicates whether this definition is enabled or disabled.
    pub enabled: bool,
    /// The URL the beacon node uses to contact this builder. Routing metadata; never signed.
    pub url: BuilderUrl,
    /// Opaque authentication data signed into `RequestAuth.data`, agreed with the builder out of
    /// band, as a `0x`-prefixed hex string. When unset, it defaults to the lowercase ASCII hostname
    /// of `url`. Must be non-empty when set: a zero-length `data` is invalid on the wire.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "serde_option_auth_data"
    )]
    pub auth_data: Option<RequestAuthData>,
    /// The builder BLS public keys this builder's bids may be signed by, hex-encoded. Empty (or
    /// omitted) accepts any builder; otherwise a bid not signed by one of them is rejected.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub builder_pubkeys: Vec<PublicKeyBytes>,
    /// The maximum execution payment, in gwei, that we're willing to accept from this builder.
    pub max_execution_payment: u64,
    /// Per-builder override of the global minimum total payment (gwei). Inherits the global when
    /// unset.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min_bid: Option<u64>,
    /// Per-builder override of the global boost factor. Inherits the global when unset.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub builder_boost_factor: Option<u64>,
}

fn default_builder_boost_factor() -> u64 {
    100
}

/// Serde helper: represent `Option<RequestAuthData>` as a `0x`-prefixed hex string in the config
/// file (matching how other byte fields are encoded), omitting it entirely when `None`.
mod serde_option_auth_data {
    use super::RequestAuthData;
    use serde::{Deserialize, Deserializer, Serializer, de};

    pub fn serialize<S: Serializer>(
        value: &Option<RequestAuthData>,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        match value {
            Some(data) => serializer.serialize_some(&format!("0x{}", hex::encode(&data[..]))),
            None => serializer.serialize_none(),
        }
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<Option<RequestAuthData>, D::Error> {
        let Some(s) = Option::<String>::deserialize(deserializer)? else {
            return Ok(None);
        };
        let stripped = s.strip_prefix("0x").unwrap_or(&s);
        let bytes = hex::decode(stripped).map_err(de::Error::custom)?;
        let data = RequestAuthData::new(bytes)
            .map_err(|_| de::Error::custom("auth_data exceeds the maximum size"))?;
        Ok(Some(data))
    }
}

/// A per-validator builder configuration as submitted through the keymanager API.
///
/// Every field is optional so that an omitted value can inherit from the global configuration.
/// `builders: Some(vec![])` is intentionally different from `builders: None`: the former disables
/// direct builder requests for this validator, while the latter follows the global builder list.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct ValidatorBuilderConfig {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min_bid: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub builder_boost_factor: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub builders: Option<Vec<ValidatorBuilderDefinition>>,
}

/// A builder entry in a per-validator configuration.
///
/// Unlike [`BuilderDefinition`], `max_execution_payment` is optional because the keymanager API
/// allows it to inherit from the validator client's matching global builder definition.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ValidatorBuilderDefinition {
    pub url: BuilderUrl,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "serde_option_auth_data"
    )]
    pub auth_data: Option<RequestAuthData>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub builder_pubkeys: Vec<PublicKeyBytes>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_execution_payment: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min_bid: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub builder_boost_factor: Option<u64>,
}

/// A fully resolved builder configuration used by the validator client and the HTTP API.
#[derive(Debug, Clone, PartialEq)]
pub struct ResolvedBuilderConfig {
    pub min_bid: u64,
    pub builder_boost_factor: u64,
    pub builders: Vec<BuilderDefinition>,
}

impl ValidatorBuilderConfig {
    pub(crate) fn validate(&self) -> Result<(), Error> {
        let Some(builders) = &self.builders else {
            return Ok(());
        };

        if builders.len() > MAX_BUILDER_ENTRIES {
            return Err(Error::TooManyEnabledBuilders {
                enabled: builders.len(),
                max: MAX_BUILDER_ENTRIES,
            });
        }

        let mut seen_auth_urls = HashSet::new();
        for builder in builders {
            validate_builder_definition(&builder.url, &builder.auth_data, &mut seen_auth_urls)?;
            if BuilderPubkeys::new(builder.builder_pubkeys.clone()).is_err() {
                return Err(Error::TooManyBuilderPubkeys(builder.url.clone()));
            }
        }

        Ok(())
    }
}

/// The validator client's builder configuration file.
///
/// Holds the global bid-policy defaults plus the list of builders to request bids from directly. It
/// resolves into the wire `BuilderConfig` at block-production time: the globals govern p2p bids and
/// fill in any builder that omits `min_bid`/`builder_boost_factor`.
///
/// A global that still has its built-in default (`min_bid` 0, `builder_boost_factor` 100, or an
/// empty `builders` list) is filled from the CLI. Any other file value wins, and CLI values are
/// not written back to the file.
#[derive(Clone, Serialize, Deserialize)]
pub struct BuilderConfigFile {
    /// Global minimum total payment (gwei). Applies to p2p bids and is inherited by any builder that
    /// omits its own `min_bid`.
    #[serde(default)]
    pub min_bid: u64,
    /// Global boost factor. Applies to p2p bids and is inherited by any builder that omits its own
    /// `builder_boost_factor`.
    #[serde(default = "default_builder_boost_factor")]
    pub builder_boost_factor: u64,
    /// The builders to request bids from directly.
    #[serde(default)]
    pub builders: Vec<BuilderDefinition>,
    /// Per-validator overrides. The key is the compressed validator public key in hex form.
    #[serde(
        default,
        skip_serializing_if = "BTreeMap::is_empty",
        deserialize_with = "deserialize_validator_configs_and_standardize_pubkeys"
    )]
    pub validator_configs: BTreeMap<String, ValidatorBuilderConfig>,
}

fn deserialize_validator_configs_and_standardize_pubkeys<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> Result<BTreeMap<String, ValidatorBuilderConfig>, D::Error> {
    let configs = BTreeMap::<String, ValidatorBuilderConfig>::deserialize(deserializer)?;
    let mut standardized = BTreeMap::new();
    for (key, config) in configs {
        let public_key = PublicKeyBytes::from_str(&key).map_err(de::Error::custom)?;
        if standardized
            .insert(public_key.to_string(), config)
            .is_some()
        {
            return Err(de::Error::custom("duplicate validator public key"));
        }
    }
    Ok(standardized)
}

impl Default for BuilderConfigFile {
    fn default() -> Self {
        Self {
            min_bid: 0,
            builder_boost_factor: default_builder_boost_factor(),
            builders: Vec::new(),
            validator_configs: BTreeMap::new(),
        }
    }
}

impl BuilderConfigFile {
    /// Open an existing file or create a new, empty one if it does not exist.
    pub fn open_or_create<P: AsRef<Path>>(validators_dir: P) -> Result<Self, Error> {
        create_dir_all(validators_dir.as_ref()).map_err(|_| {
            Error::UnableToCreateValidatorDir(PathBuf::from(validators_dir.as_ref()))
        })?;
        let builders_file_path = validators_dir.as_ref().join(BUILDERS_FILENAME);
        if !builders_file_path.exists() {
            let this = Self::default();
            this.save(&validators_dir)?;
        }
        Self::open(validators_dir)
    }

    /// Open an existing file, returning an error if the file does not exist.
    pub fn open<P: AsRef<Path>>(validators_dir: P) -> Result<Self, Error> {
        let config_path = validators_dir.as_ref().join(BUILDERS_FILENAME);
        let file = File::options()
            .write(true)
            .read(true)
            .create_new(false)
            .open(config_path)
            .map_err(Error::UnableToOpenFile)?;
        let config: Self = yaml_serde::from_reader(file).map_err(Error::UnableToParseFile)?;
        config.validate()?;
        Ok(config)
    }

    /// Encodes `self` as a YAML string and atomically writes it to the `CONFIG_FILENAME` file in
    /// the `validators_dir` directory.
    ///
    /// Will create a new file if it does not exist or overwrite any existing file.
    pub fn save<P: AsRef<Path>>(&self, validators_dir: P) -> Result<(), Error> {
        let config_path = validators_dir.as_ref().join(BUILDERS_FILENAME);
        let temp_path = validators_dir.as_ref().join(BUILDERS_TEMP_FILENAME);
        let mut bytes = vec![];
        yaml_serde::to_writer(&mut bytes, self).map_err(Error::UnableToEncodeFile)?;

        write_file_via_temporary(&config_path, &temp_path, &bytes)
            .map_err(Error::UnableToWriteFile)?;

        Ok(())
    }

    pub fn as_slice(&self) -> &[BuilderDefinition] {
        &self.builders
    }

    pub fn push(&mut self, definition: BuilderDefinition) {
        self.builders.push(definition);
    }

    pub fn validate(&self) -> Result<(), Error> {
        // The enabled builders must fit in a `BuilderConfig`'s bounded list, so
        // `BuilderStore::builder_config` cannot overflow when constructing it.
        let enabled = self.builders.iter().filter(|d| d.enabled).count();
        if enabled > MAX_BUILDER_ENTRIES {
            return Err(Error::TooManyEnabledBuilders {
                enabled,
                max: MAX_BUILDER_ENTRIES,
            });
        }

        let mut seen_auth_urls = HashSet::new();

        for definition in &self.builders {
            if !definition.enabled {
                // ignore disabled builders
                continue;
            }
            let url = &definition.url;
            validate_builder_definition(url, &definition.auth_data, &mut seen_auth_urls)?;
        }

        for config in self.validator_configs.values() {
            config.validate()?;
        }

        Ok(())
    }

    /// Resolve the configuration that applies to `validator_pubkey`.
    pub fn resolved_for(
        &self,
        validator_pubkey: &PublicKeyBytes,
        validator_definitions_boost_factor: Option<u64>,
        cli_config: &Config,
    ) -> ResolvedBuilderConfig {
        let global_min_bid = resolve_global_u64(self.min_bid, cli_config.min_bid, 0);
        let global_builder_boost_factor = resolve_global_u64(
            self.builder_boost_factor,
            cli_config.builder_boost_factor,
            default_builder_boost_factor(),
        );
        // An empty file list is the built-in default, including the list Lighthouse writes when it
        // creates the file. A non-empty list is an explicit choice and hides `--builder-urls`.
        let global_builders = if self.builders.is_empty() {
            cli_config
                .builders
                .as_deref()
                .unwrap_or(self.builders.as_slice())
        } else {
            self.builders.as_slice()
        };
        let validator_config = self.validator_configs.get(&validator_pubkey.to_string());
        let validator_min_bid = validator_config.and_then(|config| config.min_bid);
        let validator_builder_boost_factor = validator_config
            .and_then(|config| config.builder_boost_factor)
            .or(validator_definitions_boost_factor);
        let min_bid = validator_min_bid.unwrap_or(global_min_bid);
        let builder_boost_factor =
            validator_builder_boost_factor.unwrap_or(global_builder_boost_factor);

        let builders = match validator_config.and_then(|config| config.builders.as_ref()) {
            Some(builders) => builders
                .iter()
                .map(|builder| {
                    Self::resolve_validator_builder(
                        builder,
                        min_bid,
                        builder_boost_factor,
                        global_builders,
                    )
                })
                .collect(),
            None => global_builders
                .iter()
                .filter(|builder| {
                    if !builder.enabled {
                        return false;
                    }
                    if BuilderPubkeys::new(builder.builder_pubkeys.clone()).is_err() {
                        error!(
                            builder_url = %builder.url,
                            "Too many builder pubkeys; omitting builder from config"
                        );
                        return false;
                    }
                    if builder
                        .auth_data
                        .as_ref()
                        .is_some_and(|auth_data| auth_data.is_empty())
                    {
                        error!(
                            builder_url = %builder.url,
                            "Zero-length auth_data is invalid; omitting builder from config"
                        );
                        return false;
                    }
                    true
                })
                .map(|builder| {
                    let mut builder = builder.clone();
                    // Validator defaults override values on inherited global builders.
                    builder.min_bid = Some(
                        validator_min_bid
                            .or(builder.min_bid)
                            .unwrap_or(global_min_bid),
                    );
                    builder.builder_boost_factor = Some(
                        validator_builder_boost_factor
                            .or(builder.builder_boost_factor)
                            .unwrap_or(global_builder_boost_factor),
                    );
                    builder
                })
                .collect(),
        };

        ResolvedBuilderConfig {
            min_bid,
            builder_boost_factor,
            builders,
        }
    }

    fn resolve_validator_builder(
        builder: &ValidatorBuilderDefinition,
        min_bid: u64,
        builder_boost_factor: u64,
        global_builders: &[BuilderDefinition],
    ) -> BuilderDefinition {
        let max_execution_payment = builder
            .max_execution_payment
            .or_else(|| Self::global_max_execution_payment(builder, global_builders))
            .unwrap_or_default();

        BuilderDefinition {
            enabled: true,
            url: builder.url.clone(),
            auth_data: builder.auth_data.clone(),
            builder_pubkeys: builder.builder_pubkeys.clone(),
            max_execution_payment,
            min_bid: Some(builder.min_bid.unwrap_or(min_bid)),
            builder_boost_factor: Some(
                builder.builder_boost_factor.unwrap_or(builder_boost_factor),
            ),
        }
    }

    fn global_max_execution_payment(
        builder: &ValidatorBuilderDefinition,
        global_builders: &[BuilderDefinition],
    ) -> Option<u64> {
        let auth_data = builder
            .auth_data
            .clone()
            .map(Ok)
            .unwrap_or_else(|| builder.url.to_default_auth_data())
            .ok()?;
        global_builders
            .iter()
            .filter(|global| global.enabled)
            .find(|global| {
                global.url == builder.url
                    && global
                        .auth_data
                        .clone()
                        .map(Ok)
                        .unwrap_or_else(|| global.url.to_default_auth_data())
                        .is_ok_and(|global_auth| global_auth == auth_data)
            })
            .map(|global| global.max_execution_payment)
    }
}

/// Prefer `file_value` when the operator changed it from `builtin`. Otherwise use the CLI flag.
fn resolve_global_u64(file_value: u64, cli_value: Option<u64>, builtin: u64) -> u64 {
    if file_value != builtin {
        file_value
    } else {
        cli_value.unwrap_or(builtin)
    }
}

fn validate_builder_definition(
    url: &BuilderUrl,
    auth_data: &Option<RequestAuthData>,
    seen_auth_urls: &mut HashSet<(BuilderUrl, RequestAuthData)>,
) -> Result<(), Error> {
    // Reject malformed or non-http(s) builder URLs here, at config load, rather than silently
    // skipping them during block proposal.
    let sensitive_url = url
        .to_sensitive_url()
        .map_err(|_| Error::InvalidBuilderUrl(url.clone()))?;
    if !matches!(sensitive_url.expose_full().scheme(), "http" | "https") {
        return Err(Error::UnsupportedUrlScheme(url.clone()));
    }

    // A zero-length auth `data` is invalid on the wire; reject it here at config load, rather than
    // silently omitting the builder during block proposal.
    if auth_data.as_ref().is_some_and(|data| data.is_empty()) {
        return Err(Error::EmptyAuthData(url.clone()));
    }

    let auth = auth_data
        .clone()
        .map(Ok)
        .unwrap_or_else(|| url.to_default_auth_data())
        .map_err(|_| Error::InvalidBuilderUrl(url.clone()))?;
    // Two entries cannot contain the same URL and auth data.
    if !seen_auth_urls.insert((url.clone(), auth)) {
        return Err(Error::DuplicateBuilderAuth(url.clone()));
    }

    Ok(())
}

impl<'a> IntoIterator for &'a BuilderConfigFile {
    type Item = &'a BuilderDefinition;
    type IntoIter = std::slice::Iter<'a, BuilderDefinition>;

    fn into_iter(self) -> Self::IntoIter {
        self.builders.iter()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn auth_data_round_trips_as_hex() {
        let definition = BuilderDefinition {
            enabled: true,
            url: "http://builder.example.com".parse().unwrap(),
            auth_data: Some(RequestAuthData::new(b"hello".to_vec()).unwrap()),
            builder_pubkeys: vec![],
            max_execution_payment: 1,
            min_bid: None,
            builder_boost_factor: None,
        };

        let yaml = yaml_serde::to_string(&definition).unwrap();
        // "hello" is 0x68656c6c6f, a hex string — not a YAML sequence of byte values.
        assert!(
            yaml.contains("0x68656c6c6f"),
            "auth_data not hex-encoded:\n{yaml}"
        );

        let decoded: BuilderDefinition = yaml_serde::from_str(&yaml).unwrap();
        assert_eq!(decoded, definition);
    }

    #[test]
    fn omits_none_optional_fields() {
        let definition = BuilderDefinition {
            enabled: true,
            url: "http://builder.example.com".parse().unwrap(),
            auth_data: None,
            builder_pubkeys: vec![],
            max_execution_payment: 1,
            min_bid: None,
            builder_boost_factor: None,
        };
        let yaml = yaml_serde::to_string(&definition).unwrap();
        for field in [
            "auth_data",
            "builder_pubkeys",
            "min_bid",
            "builder_boost_factor",
        ] {
            assert!(
                !yaml.contains(field),
                "unset `{field}` should be omitted:\n{yaml}"
            );
        }
    }

    #[test]
    fn validator_config_pubkey_keys_use_standard_format() {
        let public_key = bls::Keypair::random().pk.compress();
        let encoded = public_key.to_string();
        let uppercase = format!("0x{}", encoded[2..].to_uppercase());
        let yaml = format!("validator_configs:\n  {uppercase}: {{}}\n");

        let config: BuilderConfigFile = yaml_serde::from_str(&yaml).unwrap();
        assert!(config.validator_configs.contains_key(&encoded));

        let invalid = "validator_configs:\n  not-a-public-key: {}\n";
        assert!(yaml_serde::from_str::<BuilderConfigFile>(invalid).is_err());
    }

    fn definition(enabled: bool, auth_data: Option<RequestAuthData>) -> BuilderDefinition {
        BuilderDefinition {
            enabled,
            url: "https://builder.example".parse().unwrap(),
            auth_data,
            builder_pubkeys: vec![],
            max_execution_payment: 1,
            min_bid: None,
            builder_boost_factor: None,
        }
    }

    #[test]
    fn validate_rejects_enabled_empty_auth_allows_omitted_and_disabled() {
        let mut config = BuilderConfigFile {
            builders: vec![definition(true, Some(RequestAuthData::default()))],
            ..Default::default()
        };
        assert!(matches!(config.validate(), Err(Error::EmptyAuthData(_))));

        config.builders = vec![definition(true, None)];
        assert!(config.validate().is_ok());

        config.builders = vec![definition(false, Some(RequestAuthData::default()))];
        assert!(config.validate().is_ok());
    }
}
