//! Provides a JSON keystore for the account seed of a post-quantum validator, as specified by
//! ERC-8519.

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

/// Account role from the ERC-8517 derivation path.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Serialize_repr, Deserialize_repr)]
#[repr(u32)]
pub enum PqRole {
    Validator = 0,
    Builder = 1,
}

fn hex40<'de, D: serde::Deserializer<'de>>(d: D) -> Result<[u8; 40], D::Error> {
    use serde::de::Error as _;
    let s = String::deserialize(d)?;
    if !s
        .bytes()
        .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
    {
        return Err(D::Error::custom("expected lowercase hexadecimal"));
    }
    let mut bytes = [0; 40];
    hex::decode_to_slice(s, &mut bytes).map_err(D::Error::custom)?;
    Ok(bytes)
}

mod optional_root {
    use super::*;
    pub fn deserialize<'de, D: serde::Deserializer<'de>>(
        d: D,
    ) -> Result<Option<[u8; 40]>, D::Error> {
        hex40(d).map(Some)
    }
    pub fn serialize<S: serde::Serializer>(
        root: &Option<[u8; 40]>,
        s: S,
    ) -> Result<S::Ok, S::Error> {
        root.as_ref().map(hex::encode).serialize(s)
    }
}

/// Parse the original JSON number without rounding e.g. 31.9999999999999999 to 32.
/// Serde has already validated the JSON syntax. Only numbers can start with a digit or '-'.
fn deserialize_lifetime<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Option<u8>, D::Error> {
    let raw = Box::<serde_json::value::RawValue>::deserialize(d)?;
    exact_lifetime(raw.get())
        .map(Some)
        .ok_or_else(|| serde::de::Error::custom("expected an integer from 0 through 32"))
}

fn exact_lifetime(raw: &str) -> Option<u8> {
    let unsigned = raw.strip_prefix('-').unwrap_or(raw);
    if !unsigned.as_bytes().first()?.is_ascii_digit() {
        return None;
    }
    let (mantissa, exponent) = unsigned.split_once(['e', 'E']).unwrap_or((unsigned, "0"));
    let (whole, fraction) = mantissa.split_once('.').unwrap_or((mantissa, ""));
    let digits = [whole, fraction].concat();
    let digits = digits.trim_start_matches('0');
    if digits.is_empty() {
        return Some(0);
    }
    if raw.starts_with('-') {
        return None;
    }
    let significant = digits.trim_end_matches('0');
    let trailing = i64::try_from(digits.len() - significant.len()).ok()?;
    let scale = exponent
        .parse::<i64>()
        .ok()?
        .checked_sub(i64::try_from(fraction.len()).ok()?)?
        .checked_add(trailing)?;
    // Any nonzero integer <= 32 has at most two digits.
    let value = significant.parse::<u8>().ok()?;
    match scale {
        0 if value <= 32 => Some(value),
        1 if value <= 3 => Some(value * 10),
        _ => None,
    }
}

/// The public fields bound to the encrypted seed by the checksum.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
struct PqIdentity {
    chain_id: u32,
    role: PqRole,
    #[serde(serialize_with = "hex::serde::serialize", deserialize_with = "hex40")]
    pubkey: [u8; PUBKEY_LEN],
    #[serde(
        default,
        with = "optional_root",
        skip_serializing_if = "Option::is_none"
    )]
    vrf_root: Option<[u8; 40]>,
}

impl PqIdentity {
    fn validate(&self) -> Result<(), &'static str> {
        if !(1..1 << 31).contains(&self.chain_id) {
            return Err("chain_id must be between 1 and 2^31 - 1");
        }
        if self.vrf_root.is_some() != (self.role == PqRole::Validator) {
            return Err("vrf_root is required for validators and forbidden for builders");
        }
        Ok(())
    }

    fn checksum(
        &self,
        key: &DerivedKey<DKLEN>,
        iv: &[u8; IV_SIZE],
        message: &[u8; 32],
        xmss_lifetime: u8,
        vrf_lifetime: u8,
    ) -> [u8; HASH_SIZE] {
        let mut hasher = Sha256::new();
        hasher.update(&key.as_bytes()[32..]);
        hasher.update(iv);
        hasher.update(message);
        hasher.update(self.pubkey);
        if let Some(root) = &self.vrf_root {
            hasher.update(root);
        }
        hasher.update(self.chain_id.to_be_bytes());
        hasher.update((self.role as u32).to_be_bytes());
        hasher.update(u32::from(xmss_lifetime).to_be_bytes());
        if self.role == PqRole::Validator {
            hasher.update(u32::from(vrf_lifetime).to_be_bytes());
        }
        hasher.finalize().into()
    }
}

/// An ERC-8519 keystore.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(try_from = "PqKeystoreJson")]
pub struct PqKeystore(PqKeystoreJson);

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
struct PqKeystoreJson {
    crypto: Crypto,
    #[serde(default)]
    description: String,
    scheme: Scheme,
    #[serde(flatten)]
    identity: PqIdentity,
    #[serde(
        default,
        deserialize_with = "deserialize_lifetime",
        skip_serializing_if = "Option::is_none"
    )]
    xmss_log_lifetime: Option<u8>,
    #[serde(
        default,
        deserialize_with = "deserialize_lifetime",
        skip_serializing_if = "Option::is_none"
    )]
    vrf_log_lifetime: Option<u8>,
    path: String,
    uuid: Uuid,
    version: Version,
}

impl TryFrom<PqKeystoreJson> for PqKeystore {
    type Error = &'static str;
    fn try_from(json: PqKeystoreJson) -> Result<Self, Self::Error> {
        json.identity.validate()?;
        if json.identity.role == PqRole::Builder && json.vrf_log_lifetime.is_some() {
            return Err("vrf_log_lifetime is forbidden for builders");
        }
        Ok(Self(json))
    }
}

fn valid_path(path: &str, chain_id: u32, role: PqRole) -> bool {
    if path.is_empty() {
        return true;
    }
    let Some(suffix) = path.strip_prefix("m/5326/3600/") else {
        return false;
    };
    let mut parts = suffix.split('/').map(|part| {
        if part.bytes().all(|b| b.is_ascii_digit()) {
            part.parse::<u32>().ok()
        } else {
            None
        }
    });
    parts.next() == Some(Some(chain_id))
        && parts.next() == Some(Some(role as u32))
        && matches!(parts.next(), Some(Some(index)) if index < 1 << 31)
        && matches!(parts.next(), Some(Some(generation)) if generation < 1 << 31)
        && parts.next().is_none()
}

impl PqKeystore {
    /// Encrypts `account_seed` with a random salt and IV.
    ///
    /// `pubkey` must be the leanXMSS public key generated from `account_seed`. It is not checked
    /// here.
    pub fn encrypt(
        account_seed: &PqAccountSeed,
        password: &[u8],
        pubkey: [u8; PUBKEY_LEN],
        path: String,
        chain_id: u32,
        role: PqRole,
        vrf_root: Option<[u8; 40]>,
    ) -> Result<Self, Error> {
        if normalize(password)?.is_empty() {
            return Err(Error::EmptyPassword);
        }
        let identity = PqIdentity {
            pubkey,
            vrf_root,
            chain_id,
            role,
        };
        identity
            .validate()
            .map_err(|e| Error::InvalidJson(e.into()))?;
        if !valid_path(&path, chain_id, role) {
            return Err(Error::InvalidPqPath);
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

        Ok(Self(PqKeystoreJson {
            crypto: Crypto {
                kdf: KdfModule {
                    function: kdf.function(),
                    params: kdf,
                    message: EmptyString,
                },
                checksum: ChecksumModule {
                    function: Sha256Checksum::function(),
                    params: EmptyMap,
                    message: identity
                        .checksum(&key, &iv, &message, 32, 32)
                        .to_vec()
                        .into(),
                },
                cipher: CipherModule {
                    function: CipherFunction::Aes256Ctr,
                    params: CipherParams { iv },
                    message,
                },
            },
            description: String::new(),
            scheme: Scheme::LeanXmss,
            identity,
            xmss_log_lifetime: None,
            vrf_log_lifetime: None,
            path,
            uuid: Uuid::new_v4(),
            version: Version::V5,
        }))
    }

    /// Authenticates the keystore and checks it against the caller's network and role
    /// before decrypting the account seed.
    pub fn decrypt(
        &self,
        password: &[u8],
        expected_chain_id: u64,
        expected_role: PqRole,
    ) -> Result<PqAccountSeed, Error> {
        self.decrypt_with_pruning(password, expected_chain_id, expected_role, false)
    }

    /// Set `allow_devnet_pruning` only when the operator has configured a development network.
    pub fn decrypt_with_pruning(
        &self,
        password: &[u8],
        expected_chain_id: u64,
        expected_role: PqRole,
        allow_devnet_pruning: bool,
    ) -> Result<PqAccountSeed, Error> {
        let json = &self.0;
        let Crypto { kdf, cipher, .. } = &json.crypto;
        if kdf.function != kdf.params.function() {
            return Err(Error::InvalidJson("wrong params for kdf.function".into()));
        }
        let key = decryption_key(password, &kdf.params)?;
        let identity = &json.identity;
        if identity.checksum(
            &key,
            &cipher.params.iv,
            &cipher.message,
            self.xmss_log_lifetime(),
            self.vrf_log_lifetime().unwrap_or(32),
        )[..]
            != *json.crypto.checksum.message.as_bytes()
        {
            return Err(Error::InvalidPasswordOrModifiedKeystore);
        }
        if u64::from(identity.chain_id) != expected_chain_id || identity.role != expected_role {
            return Err(Error::PqNetworkOrRoleMismatch);
        }
        if !valid_path(&json.path, identity.chain_id, identity.role) {
            return Err(Error::InvalidPqPath);
        }
        if !allow_devnet_pruning
            && (self.xmss_log_lifetime() < 32 || self.vrf_log_lifetime().is_some_and(|b| b < 32))
        {
            return Err(Error::PrunedKeyDisabled);
        }
        let mut account_seed = PqAccountSeed::from_bytes(cipher.message);
        apply_aes_256_ctr(&key, &cipher.params.iv, account_seed.as_mut_bytes());
        Ok(account_seed)
    }

    pub fn pubkey(&self) -> &[u8; PUBKEY_LEN] {
        &self.0.identity.pubkey
    }

    pub fn xmss_log_lifetime(&self) -> u8 {
        self.0.xmss_log_lifetime.unwrap_or(32)
    }

    pub fn vrf_log_lifetime(&self) -> Option<u8> {
        (self.0.identity.role == PqRole::Validator).then(|| self.0.vrf_log_lifetime.unwrap_or(32))
    }

    pub fn vrf_root(&self) -> Option<&[u8; 40]> {
        self.0.identity.vrf_root.as_ref()
    }

    pub fn to_json_string(&self) -> Result<String, Error> {
        serde_json::to_string(self).map_err(|e| Error::UnableToSerialize(e.to_string()))
    }

    pub fn from_json_str(json: &str) -> Result<Self, Error> {
        serde_json::from_str(json).map_err(|e| Error::InvalidJson(e.to_string()))
    }

    pub fn from_json_file<P: AsRef<Path>>(path: P) -> Result<Self, Error> {
        fs::read_to_string(path)
            .map_err(|e| Error::ReadError(e.to_string()))
            .and_then(|json| Self::from_json_str(&json))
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
