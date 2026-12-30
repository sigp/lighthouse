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

/// An ERC-8519 keystore.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PqKeystore {
    crypto: Crypto,
    #[serde(default)]
    description: String,
    scheme: Scheme,
    #[serde(with = "hex::serde")]
    pubkey: [u8; PUBKEY_LEN],
    path: String,
    uuid: Uuid,
    version: Version,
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

        Ok(Self {
            crypto: Crypto {
                kdf: KdfModule {
                    function: kdf.function(),
                    params: kdf,
                    message: EmptyString,
                },
                checksum: ChecksumModule {
                    function: Sha256Checksum::function(),
                    params: EmptyMap,
                    message: checksum(&key, &message, &pubkey).to_vec().into(),
                },
                cipher: CipherModule {
                    function: CipherFunction::Aes256Ctr,
                    params: CipherParams { iv },
                    message,
                },
            },
            description: String::new(),
            scheme: Scheme::LeanXmss,
            pubkey,
            path,
            uuid: Uuid::new_v4(),
            version: Version::V5,
        })
    }

    /// Decrypts the account seed.
    ///
    /// The checksum covers the public key, but not the IV: if only the IV was modified, this returns
    /// another seed. The caller must compare `pubkey` with the key generated from the seed.
    pub fn decrypt(&self, password: &[u8]) -> Result<PqAccountSeed, Error> {
        let Crypto { kdf, cipher, .. } = &self.crypto;
        if kdf.function != kdf.params.function() {
            return Err(Error::InvalidJson("wrong params for kdf.function".into()));
        }
        let key = decryption_key(password, &kdf.params)?;
        if checksum(&key, &cipher.message, &self.pubkey)[..]
            != *self.crypto.checksum.message.as_bytes()
        {
            return Err(Error::InvalidPasswordOrModifiedKeystore);
        }
        let mut account_seed = PqAccountSeed::from_bytes(cipher.message);
        apply_aes_256_ctr(&key, &cipher.params.iv, account_seed.as_mut_bytes());
        Ok(account_seed)
    }

    pub fn pubkey(&self) -> &[u8; PUBKEY_LEN] {
        &self.pubkey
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

/// `SHA256(decryption_key[32:64] | cipher_message | pubkey)`.
fn checksum(key: &DerivedKey<DKLEN>, cipher_message: &[u8], pubkey: &[u8]) -> [u8; HASH_SIZE] {
    let mut hasher = Sha256::new();
    hasher.update(&key.as_bytes()[32..]);
    hasher.update(cipher_message);
    hasher.update(pubkey);
    hasher.finalize().into()
}

fn apply_aes_256_ctr(key: &DerivedKey<DKLEN>, iv: &[u8; IV_SIZE], data: &mut [u8]) {
    let key = GenericArray::from_slice(&key.as_bytes()[..32]);
    Ctr128BE::<Aes256>::new(key, GenericArray::from_slice(iv)).apply_keystream(data);
}
