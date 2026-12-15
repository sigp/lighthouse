//! The file format that defines the post-quantum keys of validators, loaded from ERC-8519
//! keystores.
//!
//! An ERC-8519 keystore holds a leanXMSS identity and no BLS key, so it cannot be described by
//! `validator_definitions.yml`, whose key is a BLS public key. These keystores are defined in a
//! file of their own with the same role: the source of truth for which post-quantum keys the
//! validator client should load.

use crate::validator_definitions::{Error, recursively_find_voting_keystores};
use crate::write_file_via_temporary;
use bls::PublicKeyBytes;
use eth2_keystore::{PqKeystore, keystore_version, pq::PQ_KEYSTORE_VERSION};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::fs::{self, File, create_dir_all};
use std::ops::RangeInclusive;
use std::path::{Path, PathBuf};
use tracing::error;
use types::{Address, XmssPublicKey, graffiti::GraffitiString, xmss_deposit_pubkey};
use zeroize::Zeroizing;

/// The file name for the serialized `PqValidatorDefinitions` struct.
pub const PQ_CONFIG_FILENAME: &str = "pq_validator_definitions.yml";

/// The temporary file used to update `PQ_CONFIG_FILENAME` atomically.
pub const PQ_CONFIG_TEMP_FILENAME: &str = ".pq_validator_definitions.yml.tmp";

/// The leaves that a leanXMSS key signs at: those from `first` to `last`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct XmssLeaves {
    pub first: u32,
    pub last: u32,
}

impl std::str::FromStr for XmssLeaves {
    type Err = &'static str;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        if value == "full" {
            return Ok(Self {
                first: 0,
                last: u32::MAX,
            });
        }
        let (first, last) = value.split_once(':').ok_or("expected first:last or full")?;
        let first = first.parse().map_err(|_| "first index must be a u32")?;
        let last = last.parse().map_err(|_| "last index must be a u32")?;
        if first > last {
            return Err("first index must not exceed the last index");
        }
        Ok(Self { first, last })
    }
}

impl XmssLeaves {
    pub fn range(self) -> RangeInclusive<u32> {
        self.first..=self.last
    }
}

/// The post-quantum keys of a validator, defined by an ERC-8519 keystore on the local filesystem.
#[derive(Clone, PartialEq, Serialize, Deserialize)]
pub struct PqValidatorDefinition {
    pub enabled: bool,
    /// The leanXMSS public key recorded by the keystore. It is a claim until the validator
    /// client has generated the key from the decrypted seed.
    pub xmss_public_key: XmssPublicKey,
    /// The public key that names the validator in the validator registry, for a validator that
    /// registered `xmss_public_key` before the Pq fork (EIP-8483): its BLS public key.
    ///
    /// `None` for a validator that deposited with `xmss_public_key`. The registry names it by
    /// `XMSS_DEPOSIT_PREFIX` followed by the key.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub validator_pubkey: Option<PublicKeyBytes>,
    /// The depth of the populated part of the validator's VRF tree, which has a RANDAO reveal
    /// for the first `2^vrf_tree_depth` slots. It must be the depth of the tree whose root the
    /// validator registered: a tree of another depth has another root, so its reveals do not
    /// verify.
    ///
    /// A keystore does not record the depth, so a definition that `discover_local_keystores`
    /// adds has none. The validator client does not load an enabled definition without it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vrf_tree_depth: Option<usize>,
    /// The leaves that the validator's leanXMSS key is generated over. They must be those of
    /// the key whose public key the validator is known by: the key of the same seed over other
    /// leaves has another public key.
    ///
    /// A keystore does not record the leaves, so a definition that `discover_local_keystores`
    /// adds has none. The validator client does not load an enabled definition without them.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub xmss_leaves: Option<XmssLeaves>,
    #[serde(default)]
    pub description: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub graffiti: Option<GraffitiString>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub suggested_fee_recipient: Option<Address>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gas_limit: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub builder_proposals: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub builder_boost_factor: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prefer_builder_proposals: Option<bool>,
    pub voting_keystore_path: PathBuf,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub voting_keystore_password_path: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub voting_keystore_password: Option<Zeroizing<String>>,
}

impl PqValidatorDefinition {
    /// The public key that names the validator in the validator registry.
    pub fn registry_pubkey(&self) -> PublicKeyBytes {
        self.validator_pubkey
            .unwrap_or_else(|| xmss_deposit_pubkey(&self.xmss_public_key))
    }
}

/// The post-quantum keys that this validator client loads from ERC-8519 keystores.
#[derive(Default, Serialize, Deserialize)]
pub struct PqValidatorDefinitions(Vec<PqValidatorDefinition>);

impl From<Vec<PqValidatorDefinition>> for PqValidatorDefinitions {
    fn from(vec: Vec<PqValidatorDefinition>) -> Self {
        Self(vec)
    }
}

impl PqValidatorDefinitions {
    /// Open the file in `validators_dir`. A missing file is an empty list and is not created
    /// until there is something to save, so a directory of BLS validators is left untouched.
    pub fn open_or_default<P: AsRef<Path>>(validators_dir: P) -> Result<Self, Error> {
        let config_path = validators_dir.as_ref().join(PQ_CONFIG_FILENAME);
        if !config_path.exists() {
            return Ok(Self::default());
        }
        let file = File::options()
            .read(true)
            .create_new(false)
            .open(config_path)
            .map_err(Error::UnableToOpenFile)?;
        yaml_serde::from_reader(file).map_err(Error::UnableToParseFile)
    }

    /// Search `validators_dir` recursively and add every version 5 voting keystore that is not
    /// yet defined. Keystores of other versions are left to `ValidatorDefinitions`.
    ///
    /// The password of a keystore is expected at `secrets_dir/0x<pubkey>`.
    ///
    /// A keystore does not record the validator that registered its key, so a new definition
    /// names the validator that deposited with the key. See
    /// `PqValidatorDefinition::validator_pubkey`.
    ///
    /// Returns the count of new definitions. A keystore that cannot be parsed is logged and
    /// skipped.
    pub fn discover_local_keystores<P: AsRef<Path>>(
        &mut self,
        validators_dir: P,
        secrets_dir: P,
    ) -> Result<usize, Error> {
        let mut keystore_paths = vec![];
        recursively_find_voting_keystores(validators_dir.as_ref(), &mut keystore_paths)
            .map_err(Error::UnableToSearchForKeystores)?;
        for entry in
            fs::read_dir(validators_dir.as_ref()).map_err(Error::UnableToSearchForKeystores)?
        {
            let entry = entry.map_err(Error::UnableToSearchForKeystores)?;
            let path = entry.path();
            if path.extension().is_some_and(|ext| ext == "json")
                && path
                    .file_stem()
                    .and_then(|stem| stem.to_str())
                    .is_some_and(|stem| stem.parse::<XmssPublicKey>().is_ok())
                && entry
                    .file_type()
                    .map_err(Error::UnableToSearchForKeystores)?
                    .is_file()
            {
                keystore_paths.push(path);
            }
        }
        // A deterministic order keeps the definitions file stable between runs.
        keystore_paths.sort();

        // A failed startup may have persisted definitions before their password files arrived.
        for def in &mut self.0 {
            if def.voting_keystore_password.is_none() && def.voting_keystore_password_path.is_none()
            {
                def.voting_keystore_password_path =
                    find_pq_password_path(def.xmss_public_key, secrets_dir.as_ref());
            }
        }

        let known_paths: HashSet<PathBuf> = self
            .0
            .iter()
            .map(|def| def.voting_keystore_path.clone())
            .collect();
        let mut known_pubkeys: HashSet<XmssPublicKey> =
            self.0.iter().map(|def| def.xmss_public_key).collect();

        let mut new_defs = vec![];
        for voting_keystore_path in keystore_paths {
            if known_paths.contains(&voting_keystore_path) {
                continue;
            }
            let Ok(json) = fs::read_to_string(&voting_keystore_path) else {
                // `ValidatorDefinitions::discover_local_keystores` reports an unreadable file.
                continue;
            };
            if keystore_version(&json) != Some(PQ_KEYSTORE_VERSION) {
                continue;
            }
            let keystore = match PqKeystore::from_json_str(&json) {
                Ok(keystore) => keystore,
                Err(error) => {
                    error!(
                        ?error,
                        keystore = ?voting_keystore_path,
                        "Unable to read PQ validator keystore"
                    );
                    continue;
                }
            };
            let xmss_public_key = XmssPublicKey::from(*keystore.pubkey());
            if !known_pubkeys.insert(xmss_public_key) {
                error!(
                    keystore = ?voting_keystore_path,
                    %xmss_public_key,
                    "Ignoring a second PQ keystore for the same public key"
                );
                continue;
            }
            let voting_keystore_password_path =
                find_pq_password_path(xmss_public_key, secrets_dir.as_ref());
            new_defs.push(PqValidatorDefinition {
                enabled: true,
                xmss_public_key,
                validator_pubkey: None,
                vrf_tree_depth: None,
                xmss_leaves: None,
                description: keystore.description().unwrap_or("").to_string(),
                graffiti: None,
                suggested_fee_recipient: None,
                gas_limit: None,
                builder_proposals: None,
                builder_boost_factor: None,
                prefer_builder_proposals: None,
                voting_keystore_path,
                voting_keystore_password_path,
                voting_keystore_password: None,
            });
        }

        let new_defs_count = new_defs.len();
        self.0.append(&mut new_defs);
        Ok(new_defs_count)
    }

    /// Write `self` atomically to `PQ_CONFIG_FILENAME` in `validators_dir`.
    pub fn save<P: AsRef<Path>>(&self, validators_dir: P) -> Result<(), Error> {
        create_dir_all(validators_dir.as_ref()).map_err(|_| {
            Error::UnableToCreateValidatorDir(PathBuf::from(validators_dir.as_ref()))
        })?;
        let config_path = validators_dir.as_ref().join(PQ_CONFIG_FILENAME);
        let temp_path = validators_dir.as_ref().join(PQ_CONFIG_TEMP_FILENAME);
        let mut bytes = vec![];
        yaml_serde::to_writer(&mut bytes, self).map_err(Error::UnableToEncodeFile)?;
        write_file_via_temporary(&config_path, &temp_path, &bytes)
            .map_err(Error::UnableToWriteFile)?;
        Ok(())
    }

    pub fn as_slice(&self) -> &[PqValidatorDefinition] {
        self.0.as_slice()
    }

    pub fn as_mut_slice(&mut self) -> &mut [PqValidatorDefinition] {
        self.0.as_mut_slice()
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// The enabled definitions that have no fee recipient of their own.
    pub fn missing_fee_recipients(&self) -> Vec<XmssPublicKey> {
        self.0
            .iter()
            .filter(|def| def.enabled && def.suggested_fee_recipient.is_none())
            .map(|def| def.xmss_public_key)
            .collect()
    }
}

/// eth2-val-tools writes extensionless passwords. Egg also exports a flat .txt layout.
fn find_pq_password_path(pubkey: XmssPublicKey, secrets_dir: &Path) -> Option<PathBuf> {
    let path = secrets_dir.join(pubkey.to_string());
    [path.clone(), path.with_extension("txt")]
        .into_iter()
        .find(|path| path.is_file())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn definition(yaml: &str) -> PqValidatorDefinition {
        yaml_serde::from_str(yaml).unwrap()
    }

    #[test]
    fn registry_pubkey_is_the_named_validator_or_the_deposit_encoding() {
        let xmss_public_key = format!("0x{}", "ab".repeat(40));
        let deposited = definition(&format!(
            "enabled: true\nxmss_public_key: '{xmss_public_key}'\nvoting_keystore_path: keystore.json\n"
        ));
        assert_eq!(deposited.validator_pubkey, None);
        assert_eq!(deposited.vrf_tree_depth, None);
        assert_eq!(deposited.xmss_leaves, None);
        let deposit_pubkey = deposited.registry_pubkey();
        assert_eq!(deposit_pubkey.as_serialized()[..8], [0; 8]);
        assert_eq!(deposit_pubkey.as_serialized()[8..], [0xab; 40]);

        let validator_pubkey = format!("0x{}", "8f".repeat(48));
        let registered = definition(&format!(
            "enabled: true\nxmss_public_key: '{xmss_public_key}'\nvalidator_pubkey: '{validator_pubkey}'\nvrf_tree_depth: 20\nxmss_leaves:\n  first: 32768\n  last: 65535\nvoting_keystore_path: keystore.json\n"
        ));
        assert_eq!(registered.vrf_tree_depth, Some(20));
        assert_eq!(
            registered.xmss_leaves.map(XmssLeaves::range),
            Some(32_768..=65_535)
        );
        assert_eq!(registered.registry_pubkey().as_serialized(), [0x8f; 48]);

        // The fields that are not set are not written.
        let yaml = yaml_serde::to_string(&deposited).unwrap();
        assert!(!yaml.contains("validator_pubkey"));
        assert!(!yaml.contains("vrf_tree_depth"));
        assert!(!yaml.contains("xmss_leaves"));
        assert!(definition(&yaml) == deposited);
        let yaml = yaml_serde::to_string(&registered).unwrap();
        assert!(definition(&yaml) == registered);
    }
}
