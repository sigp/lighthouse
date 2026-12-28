//! Provides a file format for defining validators that should be initialized by this validator.
//!
//! Serves as the source-of-truth of which validators this validator client should attempt (or not
//! attempt) to load into the `crate::intialized_validators::InitializedValidators` struct.

use crate::{default_keystore_password_path, read_password_string, write_file_via_temporary};
use eth2_keystore::Keystore;
use regex::Regex;
use serde::{Deserialize, Deserializer, Serialize};
use std::collections::HashSet;
use std::fs::{self, File, create_dir_all};
use std::io;
use std::path::{Path, PathBuf};
use tracing::{debug, error};
use types::{Address, ValidatorPubkey, graffiti::GraffitiString};
use validator_dir::VOTING_KEYSTORE_FILE;
use zeroize::Zeroizing;

/// The file name for the serialized `ValidatorDefinitions` struct.
pub const CONFIG_FILENAME: &str = "validator_definitions.yml";

/// The temporary file name for the serialized `ValidatorDefinitions` struct.
///
/// This is used to achieve an atomic update of the contents on disk, without truncation.
/// See: https://github.com/sigp/lighthouse/issues/2159
pub const CONFIG_TEMP_FILENAME: &str = ".validator_definitions.yml.tmp";

#[derive(Debug)]
pub enum Error {
    /// The config file could not be opened.
    UnableToOpenFile(io::Error),
    /// The config file could not be parsed as YAML.
    UnableToParseFile(yaml_serde::Error),
    /// There was an error whilst performing the recursive keystore search function.
    UnableToSearchForKeystores(io::Error),
    /// The config file could not be serialized as YAML.
    UnableToEncodeFile(yaml_serde::Error),
    /// The config file or temp file could not be written to the filesystem.
    UnableToWriteFile(filesystem::Error),
    /// The public key from the keystore is invalid.
    InvalidKeystorePubkey,
    /// The keystore was unable to be opened.
    UnableToOpenKeystore(eth2_keystore::Error),
    /// The validator directory could not be created.
    UnableToCreateValidatorDir(PathBuf),
    UnableToReadKeystorePassword(String),
    KeystoreWithoutPassword,
}

/// Defines how a password for a validator keystore will be persisted.
pub enum PasswordStorage {
    /// Store the password in the `validator_definitions.yml` file.
    ValidatorDefinitions(Zeroizing<String>),
    /// Store the password in a separate, dedicated file (likely in the "secrets" directory).
    File(PathBuf),
    /// Don't store the password at all.
    None,
}

#[derive(Clone, PartialEq, Serialize, Deserialize, Hash, Eq)]
pub struct Web3SignerDefinition {
    pub url: String,
    /// Path to a .pem file.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub root_certificate_path: Option<PathBuf>,
    /// Specifies a request timeout.
    ///
    /// The timeout is applied from when the request starts connecting until the response body has finished.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub request_timeout_ms: Option<u64>,

    /// Path to a PKCS12 file.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub client_identity_path: Option<PathBuf>,

    /// Password for the PKCS12 file.
    ///
    /// An empty password will be used if this is omitted.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub client_identity_password: Option<String>,
}

/// Defines how the validator client should attempt to sign messages for this validator.
#[derive(Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type")]
pub enum SigningDefinition {
    /// A validator that is defined by an EIP-2335 keystore on the local filesystem.
    #[serde(rename = "local_keystore")]
    LocalKeystore {
        voting_keystore_path: PathBuf,
        #[serde(skip_serializing_if = "Option::is_none")]
        voting_keystore_password_path: Option<PathBuf>,
        #[serde(skip_serializing_if = "Option::is_none")]
        voting_keystore_password: Option<Zeroizing<String>>,
    },
    /// A validator that defers to a Web3Signer HTTP server for signing.
    ///
    /// https://github.com/ConsenSys/web3signer
    #[serde(rename = "web3signer")]
    Web3Signer(Web3SignerDefinition),
}

impl SigningDefinition {
    pub fn is_local_keystore(&self) -> bool {
        matches!(self, SigningDefinition::LocalKeystore { .. })
    }

    pub fn voting_keystore_password(&self) -> Result<Option<Zeroizing<String>>, Error> {
        match self {
            SigningDefinition::LocalKeystore {
                voting_keystore_password: Some(password),
                ..
            } => Ok(Some(password.clone())),
            SigningDefinition::LocalKeystore {
                voting_keystore_password_path: Some(path),
                ..
            } => read_password_string(path)
                .map(Option::Some)
                .map_err(Error::UnableToReadKeystorePassword),
            SigningDefinition::LocalKeystore { .. } => Err(Error::KeystoreWithoutPassword),
            SigningDefinition::Web3Signer(_) => Ok(None),
        }
    }

    pub fn voting_keystore_password_path(&self) -> Option<&PathBuf> {
        match self {
            SigningDefinition::LocalKeystore {
                voting_keystore_password_path: Some(path),
                ..
            } => Some(path),
            _ => None,
        }
    }
}

/// `PublicKeyBytes` can hold an invalid key, which the definitions file must not have.
fn valid_pubkey<'de, D: Deserializer<'de>>(deserializer: D) -> Result<ValidatorPubkey, D::Error> {
    let pubkey = ValidatorPubkey::deserialize(deserializer)?;
    match &pubkey {
        ValidatorPubkey::Bls(bytes) => bytes
            .decompress()
            .map(|_| pubkey)
            .map_err(|e| serde::de::Error::custom(format!("{e:?}"))),
        ValidatorPubkey::Xmss(_) => Ok(pubkey),
    }
}

/// A validator that may be initialized by this validator client.
///
/// Presently there is only a single variant, however we expect more variants to arise (e.g.,
/// remote signing).
#[derive(Clone, PartialEq, Serialize, Deserialize)]
pub struct ValidatorDefinition {
    pub enabled: bool,
    #[serde(deserialize_with = "valid_pubkey")]
    pub voting_public_key: ValidatorPubkey,
    #[serde(default)]
    #[serde(skip_serializing_if = "Option::is_none")]
    pub graffiti: Option<GraffitiString>,
    #[serde(default)]
    #[serde(skip_serializing_if = "Option::is_none")]
    pub suggested_fee_recipient: Option<Address>,
    #[serde(default)]
    #[serde(skip_serializing_if = "Option::is_none")]
    pub gas_limit: Option<u64>,
    #[serde(default)]
    #[serde(skip_serializing_if = "Option::is_none")]
    pub builder_proposals: Option<bool>,
    #[serde(default)]
    #[serde(skip_serializing_if = "Option::is_none")]
    pub builder_boost_factor: Option<u64>,
    #[serde(default)]
    #[serde(skip_serializing_if = "Option::is_none")]
    pub prefer_builder_proposals: Option<bool>,
    #[serde(default)]
    pub description: String,
    #[serde(flatten)]
    pub signing_definition: SigningDefinition,
}

impl ValidatorDefinition {
    /// Create a new definition for a voting keystore at the given `voting_keystore_path` that can
    /// be unlocked with `voting_keystore_password`.
    ///
    /// ## Notes
    ///
    /// This function does not check the password against the keystore.
    #[allow(clippy::too_many_arguments)]
    pub fn new_keystore_with_password<P: AsRef<Path>>(
        voting_keystore_path: P,
        voting_keystore_password_storage: PasswordStorage,
        graffiti: Option<GraffitiString>,
        suggested_fee_recipient: Option<Address>,
        gas_limit: Option<u64>,
        builder_proposals: Option<bool>,
        builder_boost_factor: Option<u64>,
        prefer_builder_proposals: Option<bool>,
    ) -> Result<Self, Error> {
        let voting_keystore_path = voting_keystore_path.as_ref().into();
        let keystore =
            Keystore::from_json_file(&voting_keystore_path).map_err(Error::UnableToOpenKeystore)?;
        let voting_public_key = keystore.public_key().ok_or(Error::InvalidKeystorePubkey)?;
        let (voting_keystore_password_path, voting_keystore_password) =
            match voting_keystore_password_storage {
                PasswordStorage::ValidatorDefinitions(password) => (None, Some(password)),
                PasswordStorage::File(path) => (Some(path), None),
                PasswordStorage::None => (None, None),
            };

        Ok(ValidatorDefinition {
            enabled: true,
            voting_public_key: voting_public_key.into(),
            description: keystore.description().unwrap_or("").to_string(),
            graffiti,
            suggested_fee_recipient,
            gas_limit,
            builder_proposals,
            builder_boost_factor,
            prefer_builder_proposals,
            signing_definition: SigningDefinition::LocalKeystore {
                voting_keystore_path,
                voting_keystore_password_path,
                voting_keystore_password,
            },
        })
    }

    pub fn check_fee_recipient(
        &self,
        global_fee_recipient: Option<Address>,
    ) -> Option<&ValidatorPubkey> {
        // Skip disabled validators. Also skip if validator has its own fee set, or the global flag is set
        if !self.enabled || self.suggested_fee_recipient.is_some() || global_fee_recipient.is_some()
        {
            return None;
        }

        Some(&self.voting_public_key)
    }
}

/// A list of `ValidatorDefinition` that serves as a serde-able configuration file which defines a
/// list of validators to be initialized by this validator client.
#[derive(Default, Serialize, Deserialize)]
pub struct ValidatorDefinitions(Vec<ValidatorDefinition>);

impl From<Vec<ValidatorDefinition>> for ValidatorDefinitions {
    fn from(vec: Vec<ValidatorDefinition>) -> Self {
        Self(vec)
    }
}

impl ValidatorDefinitions {
    /// Open an existing file or create a new, empty one if it does not exist.
    pub fn open_or_create<P: AsRef<Path>>(validators_dir: P) -> Result<Self, Error> {
        create_dir_all(validators_dir.as_ref()).map_err(|_| {
            Error::UnableToCreateValidatorDir(PathBuf::from(validators_dir.as_ref()))
        })?;
        let config_path = validators_dir.as_ref().join(CONFIG_FILENAME);
        if !config_path.exists() {
            let this = Self::default();
            this.save(&validators_dir)?;
        }
        Self::open(validators_dir)
    }

    /// Open an existing file, returning an error if the file does not exist.
    pub fn open<P: AsRef<Path>>(validators_dir: P) -> Result<Self, Error> {
        let config_path = validators_dir.as_ref().join(CONFIG_FILENAME);
        let file = File::options()
            .write(true)
            .read(true)
            .create_new(false)
            .open(config_path)
            .map_err(Error::UnableToOpenFile)?;
        yaml_serde::from_reader(file).map_err(Error::UnableToParseFile)
    }

    /// Perform a recursive, exhaustive search through `validators_dir` and add any keystores
    /// matching the `validator_dir::VOTING_KEYSTORE_FILE` file name.
    ///
    /// Returns the count of *new* keystores that were added to `self` during this search.
    ///
    /// ## Notes
    ///
    /// Determines the path for the password file based upon the scheme defined by
    /// `account_utils::default_keystore_password_path`.
    ///
    /// If a keystore cannot be parsed the function does not exit early. Instead it logs an `error`
    /// and continues searching.
    pub fn discover_local_keystores<P: AsRef<Path>>(
        &mut self,
        validators_dir: P,
        secrets_dir: P,
    ) -> Result<usize, Error> {
        let mut keystore_paths = vec![];
        recursively_find_voting_keystores(validators_dir, &mut keystore_paths)
            .map_err(Error::UnableToSearchForKeystores)?;

        let known_paths: HashSet<&PathBuf> = self
            .0
            .iter()
            .filter_map(|def| match &def.signing_definition {
                SigningDefinition::LocalKeystore {
                    voting_keystore_path,
                    ..
                } => Some(voting_keystore_path),
                // A Web3Signer validator does not use a local keystore file.
                SigningDefinition::Web3Signer { .. } => None,
            })
            .collect();

        let known_pubkeys: HashSet<ValidatorPubkey> =
            self.0.iter().map(|def| def.voting_public_key).collect();

        let mut new_defs = keystore_paths
            .into_iter()
            .filter_map(|voting_keystore_path| {
                if known_paths.contains(&voting_keystore_path) {
                    return None;
                }

                let keystore_result = File::options()
                    .read(true)
                    .create(false)
                    .open(&voting_keystore_path)
                    .map_err(|e| format!("{:?}", e))
                    .and_then(|file| {
                        Keystore::from_json_reader(file).map_err(|e| format!("{:?}", e))
                    });

                let keystore = match keystore_result {
                    Ok(keystore) => keystore,
                    Err(e) => {
                        error!(
                            error = ?e,
                            keystore = ?voting_keystore_path,
                            "Unable to read validator keystore"
                        );
                        return None;
                    }
                };

                let voting_keystore_password_path = Some(default_keystore_password_path(
                    &keystore,
                    secrets_dir.as_ref(),
                ))
                .filter(|path| path.exists());

                let voting_public_key = match keystore.public_key().map(ValidatorPubkey::from) {
                    Some(pubkey) => {
                        if known_pubkeys.contains(&pubkey) {
                            return None;
                        } else {
                            pubkey
                        }
                    }
                    None => {
                        error!(
                            keystore = ?voting_keystore_path,
                            "Invalid keystore public key"
                        );
                        return None;
                    }
                };

                Some(ValidatorDefinition {
                    enabled: true,
                    voting_public_key,
                    description: keystore.description().unwrap_or("").to_string(),
                    graffiti: None,
                    suggested_fee_recipient: None,
                    gas_limit: None,
                    builder_proposals: None,
                    builder_boost_factor: None,
                    prefer_builder_proposals: None,
                    signing_definition: SigningDefinition::LocalKeystore {
                        voting_keystore_path,
                        voting_keystore_password_path,
                        voting_keystore_password: None,
                    },
                })
            })
            .collect::<Vec<_>>();

        let new_defs_count = new_defs.len();

        self.0.append(&mut new_defs);

        Ok(new_defs_count)
    }

    /// Encodes `self` as a YAML string and atomically writes it to the `CONFIG_FILENAME` file in
    /// the `validators_dir` directory.
    ///
    /// Will create a new file if it does not exist or overwrite any existing file.
    pub fn save<P: AsRef<Path>>(&self, validators_dir: P) -> Result<(), Error> {
        let config_path = validators_dir.as_ref().join(CONFIG_FILENAME);
        let temp_path = validators_dir.as_ref().join(CONFIG_TEMP_FILENAME);
        let mut bytes = vec![];
        yaml_serde::to_writer(&mut bytes, self).map_err(Error::UnableToEncodeFile)?;

        write_file_via_temporary(&config_path, &temp_path, &bytes)
            .map_err(Error::UnableToWriteFile)?;

        Ok(())
    }

    /// Retain only the definitions matching the given predicate.
    pub fn retain(&mut self, f: impl FnMut(&ValidatorDefinition) -> bool) {
        self.0.retain(f);
    }

    /// Adds a new `ValidatorDefinition` to `self`.
    pub fn push(&mut self, def: ValidatorDefinition) {
        self.0.push(def)
    }

    /// Returns a slice of all `ValidatorDefinition` in `self`.
    pub fn as_slice(&self) -> &[ValidatorDefinition] {
        self.0.as_slice()
    }

    /// Returns a mutable slice of all `ValidatorDefinition` in `self`.
    pub fn as_mut_slice(&mut self) -> &mut [ValidatorDefinition] {
        self.0.as_mut_slice()
    }

    // Returns an iterator over all the `voting_keystore_password_paths` in self.
    pub fn iter_voting_keystore_password_paths(&self) -> impl Iterator<Item = &PathBuf> {
        self.0
            .iter()
            .filter_map(|def| def.signing_definition.voting_keystore_password_path())
    }

    /// Called after loading to run safety checks on all validators
    pub fn check_all_fee_recipients(
        &self,
        global_fee_recipient: Option<Address>,
    ) -> Result<(), String> {
        let missing: Vec<&ValidatorPubkey> = self
            .0
            .iter()
            .filter_map(|def| def.check_fee_recipient(global_fee_recipient))
            .collect();

        if !missing.is_empty() {
            let pubkeys = missing
                .iter()
                .map(|pk| pk.to_string())
                .collect::<Vec<_>>()
                .join(", ");

            return Err(format!(
                "The following validators are missing a `suggested_fee_recipient`: {}. \
                 Fix this by adding a `suggested_fee_recipient` in the \
                 `validator_definitions.yml` or by supplying a fallback fee \
                 recipient via the `--suggested-fee-recipient` flag.",
                pubkeys
            ));
        }

        // Friendly reminder for users using the fallback flag
        if global_fee_recipient.is_some() {
            let count = self
                .0
                .iter()
                .filter(|d| d.enabled && d.suggested_fee_recipient.is_none())
                .count();
            if count > 0 {
                debug!(
                    "The fallback --suggested-fee-recipient is being used for {} validator(s). \
                     You may alternatively set the fee recipient for each validator individually via `validator_definitions.yml`.",
                    count
                );
            }
        }

        Ok(())
    }
}

/// Perform an exhaustive tree search of `dir`, adding any discovered voting keystore paths to
/// `matches`.
///
/// ## Errors
///
/// Returns with an error immediately if any filesystem error is raised.
pub fn recursively_find_voting_keystores<P: AsRef<Path>>(
    dir: P,
    matches: &mut Vec<PathBuf>,
) -> Result<(), io::Error> {
    fs::read_dir(dir)?.try_for_each(|dir_entry| {
        let dir_entry = dir_entry?;
        let file_type = dir_entry.file_type()?;
        if file_type.is_dir() {
            recursively_find_voting_keystores(dir_entry.path(), matches)?
        } else if file_type.is_file()
            && dir_entry
                .file_name()
                .to_str()
                .is_some_and(is_voting_keystore)
        {
            matches.push(dir_entry.path())
        }
        Ok(())
    })
}

/// Returns `true` if we should consider the `file_name` to represent a voting keystore.
pub fn is_voting_keystore(file_name: &str) -> bool {
    // All formats end with `.json`.
    if !file_name.ends_with(".json") {
        return false;
    }

    // The format used by Lighthouse.
    if file_name == VOTING_KEYSTORE_FILE {
        return true;
    }

    // The format exported by the `ethstaker-deposit-cli` library.
    //
    // Reference to function that generates keystores:
    //
    // https://github.com/eth-educators/ethstaker-deposit-cli/blob/80d536374de838ccae142974ed0e747b46beb030/ethstaker_deposit/credentials.py#L186-L190
    //
    // Since we include the key derivation path of `m/12381/3600/x/0/0` this should only ever match
    // with a voting keystore and never a withdrawal keystore.
    //
    // Key derivation path reference:
    //
    // https://eips.ethereum.org/EIPS/eip-2334
    if Regex::new("keystore-m_12381_3600_[0-9]+_0_0-[0-9]+.json")
        .expect("regex is valid")
        .is_match(file_name)
    {
        return true;
    }

    // The format exported by Prysm. I don't have a reference for this, but it was shared via
    // Discord to Paul H.
    if Regex::new("keystore-[0-9]+.json")
        .expect("regex is valid")
        .is_match(file_name)
    {
        return true;
    }

    false
}

#[cfg(test)]
mod tests {
    use super::*;
    use bls::Keypair;
    use std::str::FromStr;

    #[test]
    fn voting_keystore_filename_lighthouse() {
        assert!(is_voting_keystore(VOTING_KEYSTORE_FILE));
    }

    #[test]
    fn voting_keystore_filename_launchpad() {
        assert!(!is_voting_keystore("cats"));
        assert!(!is_voting_keystore(&format!("a{}", VOTING_KEYSTORE_FILE)));
        assert!(!is_voting_keystore(&format!("{}b", VOTING_KEYSTORE_FILE)));
        assert!(is_voting_keystore(
            "keystore-m_12381_3600_0_0_0-1593476250.json"
        ));
        assert!(is_voting_keystore(
            "keystore-m_12381_3600_1_0_0-1593476250.json"
        ));
        assert!(is_voting_keystore("keystore-m_12381_3600_1_0_0-1593.json"));
        assert!(!is_voting_keystore(
            "keystore-m_12381_3600_0_0-1593476250.json"
        ));
        assert!(!is_voting_keystore(
            "keystore-m_12381_3600_1_0-1593476250.json"
        ));
    }

    #[test]
    fn voting_keystore_filename_prysm() {
        assert!(is_voting_keystore("keystore-0.json"));
        assert!(is_voting_keystore("keystore-1.json"));
        assert!(is_voting_keystore("keystore-101238259.json"));
        assert!(!is_voting_keystore("keystore-.json"));
        assert!(!is_voting_keystore("keystore-0a.json"));
        assert!(!is_voting_keystore("keystore-cats.json"));
    }

    #[test]
    fn bls_and_xmss_entries_load_and_save_unchanged() {
        let file = "\
- enabled: true
  voting_public_key: 0xaf3c7ddab7e293834710fca2d39d068f884455ede270e0d0293dc818e4f2f0f975355067e8437955cb29aec674e5c9e7
  suggested_fee_recipient: 0x0101010101010101010101010101010101010101
  description: ''
  type: local_keystore
  voting_keystore_path: a.json
  voting_keystore_password_path: a.txt
- enabled: false
  voting_public_key: 0x339e9836c5d85a099cd0f35afe9e64f0831975cd310a2085e2f7215762566dbb1bd38cd14a458361
  description: ''
  type: web3signer
  url: http://localhost
";
        let definitions: ValidatorDefinitions = yaml_serde::from_str(file).unwrap();
        let is_bls = |def: &ValidatorDefinition| def.voting_public_key.as_bls().is_some();
        let kinds: Vec<_> = definitions.as_slice().iter().map(is_bls).collect();
        assert_eq!(kinds, [true, false]);
        assert_eq!(yaml_serde::to_string(&definitions).unwrap(), file);
    }

    #[test]
    fn graffiti_checks() {
        let no_graffiti = r#"---
        description: ""
        enabled: true
        type: local_keystore
        voting_keystore_path: ""
        voting_public_key: "0xaf3c7ddab7e293834710fca2d39d068f884455ede270e0d0293dc818e4f2f0f975355067e8437955cb29aec674e5c9e7"
        "#;
        let def: ValidatorDefinition = yaml_serde::from_str(no_graffiti).unwrap();
        assert!(def.graffiti.is_none());

        let invalid_graffiti = r#"---
        description: ""
        enabled: true
        type: local_keystore
        graffiti: "mrfwasheremrfwasheremrfwasheremrf"
        voting_keystore_path: ""
        voting_public_key: "0xaf3c7ddab7e293834710fca2d39d068f884455ede270e0d0293dc818e4f2f0f975355067e8437955cb29aec674e5c9e7"
        "#;

        let def: Result<ValidatorDefinition, _> = yaml_serde::from_str(invalid_graffiti);
        assert!(def.is_err());

        let valid_graffiti = r#"---
        description: ""
        enabled: true
        type: local_keystore
        graffiti: "mrfwashere"
        voting_keystore_path: ""
        voting_public_key: "0xaf3c7ddab7e293834710fca2d39d068f884455ede270e0d0293dc818e4f2f0f975355067e8437955cb29aec674e5c9e7"
        "#;

        let def: ValidatorDefinition = yaml_serde::from_str(valid_graffiti).unwrap();
        assert_eq!(
            def.graffiti,
            Some(GraffitiString::from_str("mrfwashere").unwrap())
        );
    }

    #[test]
    fn suggested_fee_recipient_checks() {
        let no_suggested_fee_recipient = r#"---
        description: ""
        enabled: true
        type: local_keystore
        voting_keystore_path: ""
        voting_public_key: "0xaf3c7ddab7e293834710fca2d39d068f884455ede270e0d0293dc818e4f2f0f975355067e8437955cb29aec674e5c9e7"
        "#;
        let def: ValidatorDefinition = yaml_serde::from_str(no_suggested_fee_recipient).unwrap();
        assert!(def.suggested_fee_recipient.is_none());

        let invalid_suggested_fee_recipient = r#"---
        description: ""
        enabled: true
        type: local_keystore
        suggested_fee_recipient: "foopy"
        voting_keystore_path: ""
        voting_public_key: "0xaf3c7ddab7e293834710fca2d39d068f884455ede270e0d0293dc818e4f2f0f975355067e8437955cb29aec674e5c9e7"
        "#;

        let def: Result<ValidatorDefinition, _> =
            yaml_serde::from_str(invalid_suggested_fee_recipient);
        assert!(def.is_err());

        let valid_suggested_fee_recipient = r#"---
        description: ""
        enabled: true
        type: local_keystore
        suggested_fee_recipient: "0xa2e334e71511686bcfe38bb3ee1ad8f6babcc03d"
        voting_keystore_path: ""
        voting_public_key: "0xaf3c7ddab7e293834710fca2d39d068f884455ede270e0d0293dc818e4f2f0f975355067e8437955cb29aec674e5c9e7"
        "#;

        let def: ValidatorDefinition = yaml_serde::from_str(valid_suggested_fee_recipient).unwrap();
        assert_eq!(
            def.suggested_fee_recipient,
            Some(Address::from_str("0xa2e334e71511686bcfe38bb3ee1ad8f6babcc03d").unwrap())
        );
    }

    #[test]
    fn gas_limit_checks() {
        let no_gas_limit = r#"---
        description: ""
        enabled: true
        type: local_keystore
        suggested_fee_recipient: "0xa2e334e71511686bcfe38bb3ee1ad8f6babcc03d"
        voting_keystore_path: ""
        voting_public_key: "0xaf3c7ddab7e293834710fca2d39d068f884455ede270e0d0293dc818e4f2f0f975355067e8437955cb29aec674e5c9e7"
        "#;
        let def: ValidatorDefinition = yaml_serde::from_str(no_gas_limit).unwrap();
        assert!(def.gas_limit.is_none());

        let invalid_gas_limit = r#"---
        description: ""
        enabled: true
        type: local_keystore
        suggested_fee_recipient: "0xa2e334e71511686bcfe38bb3ee1ad8f6babcc03d"
        gas_limit: "banana"
        voting_keystore_path: ""
        voting_public_key: "0xaf3c7ddab7e293834710fca2d39d068f884455ede270e0d0293dc818e4f2f0f975355067e8437955cb29aec674e5c9e7"
        "#;

        let def: Result<ValidatorDefinition, _> = yaml_serde::from_str(invalid_gas_limit);
        assert!(def.is_err());

        let valid_gas_limit = r#"---
        description: ""
        enabled: true
        type: local_keystore
        suggested_fee_recipient: "0xa2e334e71511686bcfe38bb3ee1ad8f6babcc03d"
        gas_limit: 35000000
        voting_keystore_path: ""
        voting_public_key: "0xaf3c7ddab7e293834710fca2d39d068f884455ede270e0d0293dc818e4f2f0f975355067e8437955cb29aec674e5c9e7"
        "#;

        let def: ValidatorDefinition = yaml_serde::from_str(valid_gas_limit).unwrap();
        assert_eq!(def.gas_limit, Some(35000000));
    }

    #[test]
    fn builder_proposals_checks() {
        let no_builder_proposals = r#"---
        description: ""
        enabled: true
        type: local_keystore
        suggested_fee_recipient: "0xa2e334e71511686bcfe38bb3ee1ad8f6babcc03d"
        voting_keystore_path: ""
        voting_public_key: "0xaf3c7ddab7e293834710fca2d39d068f884455ede270e0d0293dc818e4f2f0f975355067e8437955cb29aec674e5c9e7"
        "#;
        let def: ValidatorDefinition = yaml_serde::from_str(no_builder_proposals).unwrap();
        assert!(def.builder_proposals.is_none());

        let invalid_builder_proposals = r#"---
        description: ""
        enabled: true
        type: local_keystore
        suggested_fee_recipient: "0xa2e334e71511686bcfe38bb3ee1ad8f6babcc03d"
        builder_proposals: "banana"
        voting_keystore_path: ""
        voting_public_key: "0xaf3c7ddab7e293834710fca2d39d068f884455ede270e0d0293dc818e4f2f0f975355067e8437955cb29aec674e5c9e7"
        "#;

        let def: Result<ValidatorDefinition, _> = yaml_serde::from_str(invalid_builder_proposals);
        assert!(def.is_err());

        let valid_builder_proposals = r#"---
        description: ""
        enabled: true
        type: local_keystore
        suggested_fee_recipient: "0xa2e334e71511686bcfe38bb3ee1ad8f6babcc03d"
        builder_proposals: true
        voting_keystore_path: ""
        voting_public_key: "0xaf3c7ddab7e293834710fca2d39d068f884455ede270e0d0293dc818e4f2f0f975355067e8437955cb29aec674e5c9e7"
        "#;

        let def: ValidatorDefinition = yaml_serde::from_str(valid_builder_proposals).unwrap();
        assert_eq!(def.builder_proposals, Some(true));
    }

    #[test]
    fn fee_recipient_check_enabled_validator_cases() {
        let def = ValidatorDefinition {
            enabled: true,
            voting_public_key: ValidatorPubkey::from_str(
                "0xaf3c7ddab7e293834710fca2d39d068f884455ede270e0d0293dc818e4f2f0f975355067e8437955cb29aec674e5c9e7"
            ).unwrap(),
            description: String::new(),
            graffiti: None,
            suggested_fee_recipient: None,
            gas_limit: None,
            builder_proposals: None,
            builder_boost_factor: None,
            prefer_builder_proposals: None,
            signing_definition: SigningDefinition::LocalKeystore {
                voting_keystore_path: PathBuf::new(),
                voting_keystore_password_path: None,
                voting_keystore_password: None,
            }
        };

        // Should return Some(pubkey) when no fee recipient is set
        let check_result = def.check_fee_recipient(None);
        assert!(check_result.is_some());

        // Should return None since global fee recipient is set
        let global_fee_recipient =
            Some(Address::from_str("0xa2e334e71511686bcfe38bb3ee1ad8f6babcc03d").unwrap());
        let check_result = def.check_fee_recipient(global_fee_recipient);
        assert!(check_result.is_none());
    }

    #[test]
    fn fee_recipient_check_passes_with_validator_specific() {
        let def = ValidatorDefinition {
            enabled: true,
            voting_public_key: ValidatorPubkey::from_str(
                "0xaf3c7ddab7e293834710fca2d39d068f884455ede270e0d0293dc818e4f2f0f975355067e8437955cb29aec674e5c9e7"
            ).unwrap(),
            description: String::new(),
            graffiti: None,
            suggested_fee_recipient: Some(Address::from_str("0xa2e334e71511686bcfe38bb3ee1ad8f6babcc03d").unwrap()),
            gas_limit: None,
            builder_proposals: None,
            builder_boost_factor: None,
            prefer_builder_proposals: None,
            signing_definition: SigningDefinition::LocalKeystore {
                voting_keystore_path: PathBuf::new(),
                voting_keystore_password_path: None,
                voting_keystore_password: None,
            },
        };

        // Should return None because suggested_fee_recipient is set
        let check_result = def.check_fee_recipient(None);
        assert!(check_result.is_none());
    }

    #[test]
    fn fee_recipient_check_skips_disabled_validators() {
        let def = ValidatorDefinition {
            enabled: false,
            voting_public_key: ValidatorPubkey::from_str(
                "0xaf3c7ddab7e293834710fca2d39d068f884455ede270e0d0293dc818e4f2f0f975355067e8437955cb29aec674e5c9e7"
            ).unwrap(),
            description: String::new(),
            graffiti: None,
            suggested_fee_recipient: None,
            gas_limit: None,
            builder_proposals: None,
            builder_boost_factor: None,
            prefer_builder_proposals: None,
            signing_definition: SigningDefinition::LocalKeystore {
                voting_keystore_path: PathBuf::new(),
                voting_keystore_password_path: None,
                voting_keystore_password: None,
            },
        };

        // Should return None because validator is disabled
        let check_result = def.check_fee_recipient(None);
        assert!(check_result.is_none());
    }

    #[test]
    fn check_all_fee_recipients_reports_all_missing() {
        let keypair1 = Keypair::random();
        let keypair2 = Keypair::random();

        let def1 = ValidatorDefinition {
            enabled: true,
            voting_public_key: keypair1.pk.clone().into(),
            description: String::new(),
            graffiti: None,
            suggested_fee_recipient: None,
            gas_limit: None,
            builder_proposals: None,
            builder_boost_factor: None,
            prefer_builder_proposals: None,
            signing_definition: SigningDefinition::LocalKeystore {
                voting_keystore_path: PathBuf::new(),
                voting_keystore_password_path: None,
                voting_keystore_password: None,
            },
        };

        let def2 = ValidatorDefinition {
            enabled: true,
            voting_public_key: keypair2.pk.clone().into(),
            description: String::new(),
            graffiti: None,
            suggested_fee_recipient: None, // Missing recipient
            gas_limit: None,
            builder_proposals: None,
            builder_boost_factor: None,
            prefer_builder_proposals: None,
            signing_definition: SigningDefinition::LocalKeystore {
                voting_keystore_path: PathBuf::new(),
                voting_keystore_password_path: None,
                voting_keystore_password: None,
            },
        };

        let defs = ValidatorDefinitions::from(vec![def1, def2]);

        // Should fail because both defs have no fee recipient and no global fee recipient is set
        let result = defs.check_all_fee_recipients(None);
        assert!(result.is_err());
        let err = result.unwrap_err();

        // Check that both public keys are mentioned in the error message
        let pk1_string = keypair1.pk.to_string();
        let pk2_string = keypair2.pk.to_string();

        assert!(err.contains(&pk1_string), "Error message missing pubkey 1");
        assert!(err.contains(&pk2_string), "Error message missing pubkey 2");
        assert!(err.contains("are missing a `suggested_fee_recipient`"));
    }

    #[test]
    fn check_all_fee_recipients_passes_all_configured() {
        let keypair = Keypair::random();
        let def1 = ValidatorDefinition {
            enabled: true,
            voting_public_key: keypair.pk.clone().into(),
            description: String::new(),
            graffiti: None,
            suggested_fee_recipient: Some(
                Address::from_str("0xa2e334e71511686bcfe38bb3ee1ad8f6babcc03d").unwrap(),
            ),
            gas_limit: None,
            builder_proposals: None,
            builder_boost_factor: None,
            prefer_builder_proposals: None,
            signing_definition: SigningDefinition::LocalKeystore {
                voting_keystore_path: PathBuf::new(),
                voting_keystore_password_path: None,
                voting_keystore_password: None,
            },
        };

        let def2 = ValidatorDefinition {
            enabled: true,
            voting_public_key: keypair.pk.clone().into(),
            description: String::new(),
            graffiti: None,
            suggested_fee_recipient: Some(
                Address::from_str("0xb2e334e71511686bcfe38bb3ee1ad8f6babcc03d").unwrap(),
            ),
            gas_limit: None,
            builder_proposals: None,
            builder_boost_factor: None,
            prefer_builder_proposals: None,
            signing_definition: SigningDefinition::LocalKeystore {
                voting_keystore_path: PathBuf::new(),
                voting_keystore_password_path: None,
                voting_keystore_password: None,
            },
        };

        let defs = ValidatorDefinitions::from(vec![def1, def2]);

        // Should pass - all validators have fee recipients
        assert!(defs.check_all_fee_recipients(None).is_ok());
    }

    #[test]
    fn check_all_fee_recipients_passes_with_global() {
        let keypair = Keypair::random();
        let def1 = ValidatorDefinition {
            enabled: true,
            voting_public_key: keypair.pk.clone().into(),
            description: String::new(),
            graffiti: None,
            suggested_fee_recipient: None,
            gas_limit: None,
            builder_proposals: None,
            builder_boost_factor: None,
            prefer_builder_proposals: None,
            signing_definition: SigningDefinition::LocalKeystore {
                voting_keystore_path: PathBuf::new(),
                voting_keystore_password_path: None,
                voting_keystore_password: None,
            },
        };

        let def2 = ValidatorDefinition {
            enabled: true,
            voting_public_key: keypair.pk.clone().into(),
            description: String::new(),
            graffiti: None,
            suggested_fee_recipient: None,
            gas_limit: None,
            builder_proposals: None,
            builder_boost_factor: None,
            prefer_builder_proposals: None,
            signing_definition: SigningDefinition::LocalKeystore {
                voting_keystore_path: PathBuf::new(),
                voting_keystore_password_path: None,
                voting_keystore_password: None,
            },
        };

        let defs = ValidatorDefinitions::from(vec![def1, def2]);

        // Should pass - global fee recipient is set
        let global_fee_recipient =
            Some(Address::from_str("0xa2e334e71511686bcfe38bb3ee1ad8f6babcc03d").unwrap());
        assert!(defs.check_all_fee_recipients(global_fee_recipient).is_ok());
    }
}
