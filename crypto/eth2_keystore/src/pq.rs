//! Provides a JSON keystore for the account seed of a post-quantum validator or builder, as
//! specified by ERC-8519.

use crate::derived_key::DerivedKey;
use crate::json_keystore::{
    ChecksumModule, EmptyMap, EmptyString, Kdf, KdfModule, Scrypt, Sha256Checksum,
};
use crate::keystore::{derive_key, normalize, validate_parameters};
use crate::{Error, HASH_SIZE, IV_SIZE, SALT_SIZE, Uuid};
use aes::Aes256;
use cipher::generic_array::GenericArray;
use cipher::{KeyIvInit, StreamCipher};
use ctr::Ctr128BE;
use eth2_key_derivation::PqAccountSeed;
use rand::prelude::*;
use serde::{Deserialize, Serialize};
use serde_repr::*;
use sha2::{Digest, Sha256};
use std::fs;
use std::path::Path;

const DKLEN: usize = 64;
const PUBKEY_LEN: usize = 40;
const VRF_ROOT_LEN: usize = 40;
/// The log2 of the number of leaves or slots of a tree that is not pruned.
const FULL_LOG_LIFETIME: u32 = 32;

pub const ROLE_VALIDATOR: u32 = 0;
pub const ROLE_BUILDER: u32 = 1;

#[derive(Debug, Clone, PartialEq, Serialize_repr, Deserialize_repr)]
#[repr(u8)]
enum Version {
    V5 = 5,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
enum Scheme {
    #[serde(rename = "leanxmss")]
    LeanXmss,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
enum CipherFunction {
    #[serde(rename = "aes-256-ctr")]
    Aes256Ctr,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct CipherParams {
    #[serde(with = "hex::serde")]
    iv: [u8; IV_SIZE],
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct CipherModule {
    function: CipherFunction,
    params: CipherParams,
    #[serde(with = "hex::serde")]
    message: [u8; 32],
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Crypto {
    kdf: KdfModule,
    checksum: ChecksumModule,
    cipher: CipherModule,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
struct VrfRoot(#[serde(with = "hex::serde")] [u8; VRF_ROOT_LEN]);

/// An ERC-8519 keystore.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PqKeystore {
    crypto: Crypto,
    #[serde(default)]
    description: String,
    scheme: Scheme,
    chain_id: u32,
    role: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    xmss_log_lifetime: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    vrf_log_lifetime: Option<u32>,
    #[serde(with = "hex::serde")]
    pubkey: [u8; PUBKEY_LEN],
    #[serde(skip_serializing_if = "Option::is_none")]
    vrf_root: Option<VrfRoot>,
    path: String,
    uuid: Uuid,
    version: Version,
}

impl PqKeystore {
    /// Encrypts `account_seed` with a random salt and IV.
    ///
    /// `vrf` is the root and the log lifetime of the VRF tree of a validator, or `None` for a
    /// builder. `pubkey` and `vrf` must be generated from `account_seed`. They are not checked here.
    pub fn encrypt(
        account_seed: &PqAccountSeed,
        password: &[u8],
        pubkey: [u8; PUBKEY_LEN],
        chain_id: u32,
        xmss_log_lifetime: u32,
        vrf: Option<([u8; VRF_ROOT_LEN], u32)>,
        path: String,
    ) -> Result<Self, Error> {
        if normalize(password)?.is_empty() {
            return Err(Error::EmptyPassword);
        }
        let salt = rand::rng().random::<[u8; SALT_SIZE]>();
        let iv = rand::rng().random();
        let kdf = Kdf::Scrypt(Scrypt {
            dklen: DKLEN as u32,
            ..Scrypt::default_scrypt(salt.to_vec())
        });
        let key = decryption_key(password, &kdf)?;
        let mut message = *account_seed.as_bytes();
        apply_aes_256_ctr(&key, &iv, &mut message);

        let mut keystore = Self {
            crypto: Crypto {
                kdf: KdfModule {
                    function: kdf.function(),
                    params: kdf,
                    message: EmptyString,
                },
                checksum: ChecksumModule {
                    function: Sha256Checksum::function(),
                    params: EmptyMap,
                    message: Vec::new().into(),
                },
                cipher: CipherModule {
                    function: CipherFunction::Aes256Ctr,
                    params: CipherParams { iv },
                    message,
                },
            },
            description: String::new(),
            scheme: Scheme::LeanXmss,
            chain_id,
            role: match vrf {
                Some(_) => ROLE_VALIDATOR,
                None => ROLE_BUILDER,
            },
            xmss_log_lifetime: Some(xmss_log_lifetime),
            vrf_log_lifetime: vrf.map(|(_, log_lifetime)| log_lifetime),
            pubkey,
            vrf_root: vrf.map(|(root, _)| VrfRoot(root)),
            path,
            uuid: Uuid::new_v4(),
            version: Version::V5,
        };
        keystore.check()?;
        keystore.crypto.checksum.message = keystore.checksum(&key).to_vec().into();
        Ok(keystore)
    }

    /// Decrypts the account seed.
    ///
    /// The checksum proves that the public fields, except `path`, were not modified, not that they
    /// are right. Before it uses the seed, the caller must check `chain_id` and `role`, and refuse a
    /// log lifetime under 32 outside a development network. Then it must compare `pubkey` and the
    /// VRF root with those generated from the seed.
    pub fn decrypt(&self, password: &[u8]) -> Result<PqAccountSeed, Error> {
        let Crypto { kdf, cipher, .. } = &self.crypto;
        if kdf.function != kdf.params.function() {
            return Err(Error::InvalidJson("wrong params for kdf.function".into()));
        }
        let key = decryption_key(password, &kdf.params)?;
        if self.checksum(&key)[..] != *self.crypto.checksum.message.as_bytes() {
            return Err(Error::InvalidPasswordOrModifiedKeystore);
        }
        let mut account_seed = PqAccountSeed::from_bytes(cipher.message);
        apply_aes_256_ctr(&key, &cipher.params.iv, account_seed.as_mut_bytes());
        Ok(account_seed)
    }

    pub fn pubkey(&self) -> &[u8; PUBKEY_LEN] {
        &self.pubkey
    }

    /// The `DEPOSIT_CHAIN_ID` of the network of the key.
    pub fn chain_id(&self) -> u32 {
        self.chain_id
    }

    /// `ROLE_VALIDATOR` or `ROLE_BUILDER`.
    pub fn role(&self) -> u32 {
        self.role
    }

    pub fn xmss_log_lifetime(&self) -> u32 {
        self.xmss_log_lifetime.unwrap_or(FULL_LOG_LIFETIME)
    }

    /// The root and the log lifetime of the VRF tree of a validator, or `None` for a builder.
    pub fn vrf(&self) -> Option<(&[u8; VRF_ROOT_LEN], u32)> {
        let log_lifetime = self.vrf_log_lifetime.unwrap_or(FULL_LOG_LIFETIME);
        self.vrf_root.as_ref().map(|root| (&root.0, log_lifetime))
    }

    pub fn to_json_string(&self) -> Result<String, Error> {
        serde_json::to_string(self).map_err(|e| Error::UnableToSerialize(e.to_string()))
    }

    pub fn from_json_str(json: &str) -> Result<Self, Error> {
        let keystore: Self =
            serde_json::from_str(json).map_err(|e| Error::InvalidJson(e.to_string()))?;
        keystore.check()?;
        Ok(keystore)
    }

    pub fn from_json_file<P: AsRef<Path>>(path: P) -> Result<Self, Error> {
        fs::read_to_string(path)
            .map_err(|e| Error::ReadError(e.to_string()))
            .and_then(|json| Self::from_json_str(&json))
    }

    /// Checks the rules of ERC-8519 that the types of the fields do not enforce.
    fn check(&self) -> Result<(), Error> {
        let valid_role = match self.role {
            ROLE_VALIDATOR => self.vrf_root.is_some(),
            ROLE_BUILDER => self.vrf_root.is_none() && self.vrf_log_lifetime.is_none(),
            _unsupported => false,
        };
        let error = if !(1..1 << 31).contains(&self.chain_id) {
            "chain_id is not in 1..2^31"
        } else if !valid_role {
            "role is not 0 with a vrf_root, or 1 without VRF fields"
        } else if self.xmss_log_lifetime() > 32 || self.vrf().is_some_and(|(_, b)| b > 32) {
            "a log lifetime is over 32"
        } else if !self.path.is_empty() && !self.is_account_path() {
            "path is not m/5326/3600/<chain_id>/<role>/<account>/<generation>"
        } else {
            return Ok(());
        };
        Err(Error::InvalidJson(error.into()))
    }

    fn is_account_path(&self) -> bool {
        let is_index = |index: &str| {
            !index.starts_with('+') && index.parse::<u32>().is_ok_and(|index| index < 1 << 31)
        };
        self.path
            .strip_prefix(&format!("m/5326/3600/{}/{}/", self.chain_id, self.role))
            .and_then(|indices| indices.split_once('/'))
            .is_some_and(|(account, generation)| is_index(account) && is_index(generation))
    }

    /// The SHA-256 hash of the second half of `key` and of the fields, with big-endian integers. A
    /// builder has no VRF fields.
    fn checksum(&self, key: &DerivedKey<DKLEN>) -> [u8; HASH_SIZE] {
        let mut hasher = Sha256::new();
        hasher.update(&key.as_bytes()[32..]);
        hasher.update(self.crypto.cipher.params.iv);
        hasher.update(self.crypto.cipher.message);
        hasher.update(self.pubkey);
        if let Some((root, _)) = self.vrf() {
            hasher.update(root);
        }
        for field in [self.chain_id, self.role, self.xmss_log_lifetime()] {
            hasher.update(field.to_be_bytes());
        }
        if let Some((_, log_lifetime)) = self.vrf() {
            hasher.update(log_lifetime.to_be_bytes());
        }
        hasher.finalize().into()
    }
}

fn decryption_key(password: &[u8], kdf: &Kdf) -> Result<DerivedKey<DKLEN>, Error> {
    validate_parameters(kdf, DKLEN as u32)?;
    derive_key(normalize(password)?.as_ref(), kdf)
}

fn apply_aes_256_ctr(key: &DerivedKey<DKLEN>, iv: &[u8; IV_SIZE], data: &mut [u8]) {
    let key = GenericArray::from_slice(&key.as_bytes()[..32]);
    Ctr128BE::<Aes256>::new(key, GenericArray::from_slice(iv)).apply_keystream(data);
}
