//! Post-quantum validator keys: the seed derivation of ERC-8517 and the keystore of ERC-8519.
//!
//! An ERC-8519 keystore (version 5, scheme `leanxmss`) encrypts the 32-octet *account seed* of
//! ERC-8517 under AES-256-CTR with a 64-octet decryption key. The leanXMSS seed and, for a
//! validator, the VRF seed are expanded from the account seed.
//!
//! This module holds no BLS types. It does not generate the leanXMSS public key: the caller must
//! check the key generated from the decrypted seed against [`PqKeystore::pubkey`] before using
//! the keystore, as ERC-8519 requires. The checksum covers the public key, so a keystore whose
//! `pubkey` was changed fails as a wrong password does.

use crate::json_keystore::{
    ChecksumModule, EmptyMap, EmptyString, HexBytes, Kdf, KdfModule, Pbkdf2, Prf, Scrypt,
    Sha256Checksum,
};
use aes::Aes256;
use cipher::generic_array::GenericArray;
use cipher::{KeyIvInit, StreamCipher};
use ctr::Ctr128BE;
use hmac::{Hmac, Mac};
use pbkdf2::pbkdf2;
use scrypt::{Params as ScryptParams, scrypt};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256, Sha512};
use std::fmt;
use std::io::Read;
use std::path::Path;
use std::str::FromStr;
use unicode_normalization::UnicodeNormalization;
use uuid::Uuid;
use zeroize::{Zeroize, Zeroizing};

/// The `version` of an ERC-8519 keystore.
pub const PQ_KEYSTORE_VERSION: u64 = 5;
/// The only `scheme` this implementation knows.
pub const PQ_KEYSTORE_SCHEME: &str = "leanxmss";
/// The length of the account seed and of each seed expanded from it.
pub const PQ_SEED_LEN: usize = 32;
/// The length of a leanXMSS public key.
pub const PQ_PUBKEY_LEN: usize = 40;
/// The length of the ERC-8519 decryption key.
pub const PQ_DKLEN: u32 = 64;
const PQ_IV_LEN: usize = 16;
const PQ_CHECKSUM_LEN: usize = 32;

const MASTER_KEY_DOMAIN: &[u8] = b"Ethereum PQ seed";
const PQ_PURPOSE: u32 = 5326;
const COIN_TYPE: u32 = 3600;
const HARDENED_OFFSET: u32 = 1 << 31;
const XMSS_SEED_INFO: &[u8] = b"leanXMSS key";
const VRF_SEED_INFO: &[u8] = b"VRF key";

/// Bounds shared with the EIP-2335 implementation, to refuse parameters that only serve to
/// exhaust memory or time.
const MAX_PBKDF2_C: u32 = 80_000_000;

#[derive(Debug, PartialEq)]
pub enum PqError {
    InvalidJson(String),
    ReadError(String),
    /// The `version` is not 5.
    UnsupportedVersion(u64),
    /// The `scheme` is not one this implementation knows.
    UnknownScheme(String),
    UnsupportedCipher(String),
    /// `dklen` is not 64, or another KDF parameter is unusable.
    InvalidKdfParams(&'static str),
    InvalidIvLength(usize),
    InvalidCipherMessageLength(usize),
    InvalidChecksumLength(usize),
    /// `pubkey` is not the lowercase hexadecimal characters of a leanXMSS public key.
    InvalidPubkey,
    InvalidPath(String),
    InvalidPasswordBytes,
    /// The checksum does not match: the password is wrong or the keystore was modified.
    InvalidPassword,
    /// The root seed is outside the 16 to 64 octets ERC-8517 allows.
    InvalidSeedLength(usize),
    /// A chain ID outside `[1, 2^31)`.
    InvalidChainId(u64),
    /// A role this implementation does not support.
    UnsupportedRole(u64),
    /// An account index outside `[0, 2^31)`.
    InvalidAccount(u64),
    Kdf(String),
}

impl fmt::Display for PqError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{self:?}")
    }
}

/// The role of an ERC-8517 account.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PqRole {
    Validator,
    Builder,
}

impl PqRole {
    pub fn index(self) -> u32 {
        match self {
            PqRole::Validator => 0,
            PqRole::Builder => 1,
        }
    }

    fn from_index(index: u64) -> Result<Self, PqError> {
        match index {
            0 => Ok(PqRole::Validator),
            1 => Ok(PqRole::Builder),
            other => Err(PqError::UnsupportedRole(other)),
        }
    }
}

/// An ERC-8517 account path, `m/5326/3600/<chain_id>/<role>/<account>`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct PqAccountPath {
    chain_id: u32,
    role: PqRole,
    account: u32,
}

impl PqAccountPath {
    /// Returns an error unless `1 <= chain_id < 2^31` and `account < 2^31`. A chain ID is never
    /// reduced into the range.
    pub fn new(chain_id: u64, role: PqRole, account: u64) -> Result<Self, PqError> {
        let chain_id = u32::try_from(chain_id)
            .ok()
            .filter(|chain_id| (1..HARDENED_OFFSET).contains(chain_id))
            .ok_or(PqError::InvalidChainId(chain_id))?;
        let account = u32::try_from(account)
            .ok()
            .filter(|account| *account < HARDENED_OFFSET)
            .ok_or(PqError::InvalidAccount(account))?;
        Ok(Self {
            chain_id,
            role,
            account,
        })
    }

    /// The `DEPOSIT_CHAIN_ID` of the network the account belongs to.
    pub fn chain_id(&self) -> u64 {
        u64::from(self.chain_id)
    }

    pub fn role(&self) -> PqRole {
        self.role
    }

    /// The account index. It is the position of the account in its mnemonic, not a validator
    /// index.
    pub fn account(&self) -> u32 {
        self.account
    }
}

impl fmt::Display for PqAccountPath {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "m/{PQ_PURPOSE}/{COIN_TYPE}/{}/{}/{}",
            self.chain_id,
            self.role.index(),
            self.account
        )
    }
}

impl FromStr for PqAccountPath {
    type Err = PqError;

    fn from_str(path: &str) -> Result<Self, PqError> {
        let invalid = || PqError::InvalidPath(path.to_string());
        let parts: Vec<&str> = path.split('/').collect();
        let [master, purpose, coin_type, chain_id, role, account] = parts.as_slice() else {
            return Err(invalid());
        };
        // Canonical decimal only: no sign, no leading zero, no hardening marker.
        let number = |part: &str| -> Result<u64, PqError> {
            if part.is_empty()
                || !part.bytes().all(|byte| byte.is_ascii_digit())
                || (part.len() > 1 && part.starts_with('0'))
            {
                return Err(invalid());
            }
            part.parse().map_err(|_| invalid())
        };
        if *master != "m"
            || number(purpose)? != u64::from(PQ_PURPOSE)
            || number(coin_type)? != u64::from(COIN_TYPE)
        {
            return Err(invalid());
        }
        Self::new(
            number(chain_id)?,
            PqRole::from_index(number(role)?)?,
            number(account)?,
        )
    }
}

type Seed = Zeroizing<[u8; PQ_SEED_LEN]>;

fn hmac_sha512(key: &[u8], parts: &[&[u8]]) -> Result<Zeroizing<[u8; 64]>, PqError> {
    let mut mac =
        Hmac::<Sha512>::new_from_slice(key).map_err(|error| PqError::Kdf(error.to_string()))?;
    for part in parts {
        mac.update(part);
    }
    let mut output = Zeroizing::new([0; 64]);
    output.copy_from_slice(&mac.finalize().into_bytes());
    Ok(output)
}

/// `HKDF-Expand(prk, info, 32)` with SHA-256, which is its first output block.
fn hkdf_expand_32(prk: &[u8; PQ_SEED_LEN], info: &[u8]) -> Result<Seed, PqError> {
    let mut mac =
        Hmac::<Sha256>::new_from_slice(prk).map_err(|error| PqError::Kdf(error.to_string()))?;
    mac.update(info);
    mac.update(&[1]);
    let mut output = Zeroizing::new([0; PQ_SEED_LEN]);
    output.copy_from_slice(&mac.finalize().into_bytes());
    Ok(output)
}

/// The account seed of ERC-8517: the secret of one validator or builder on one network.
#[derive(Clone)]
pub struct PqAccountSeed(Seed);

impl PqAccountSeed {
    pub fn from_bytes(bytes: [u8; PQ_SEED_LEN]) -> Self {
        Self(Zeroizing::new(bytes))
    }

    /// Derive the account seed at `path` from a root seed, usually the BIP-39 seed of a mnemonic.
    pub fn derive(seed: &[u8], path: &PqAccountPath) -> Result<Self, PqError> {
        if !(16..=64).contains(&seed.len()) {
            return Err(PqError::InvalidSeedLength(seed.len()));
        }
        let mut node = hmac_sha512(MASTER_KEY_DOMAIN, &[seed])?;
        for index in [
            PQ_PURPOSE,
            COIN_TYPE,
            path.chain_id,
            path.role.index(),
            path.account,
        ] {
            let hardened = index
                .checked_add(HARDENED_OFFSET)
                .ok_or(PqError::InvalidAccount(u64::from(index)))?;
            let (key, chain_code) = node.split_at(32);
            node = hmac_sha512(chain_code, &[&[0], key, &hardened.to_be_bytes()])?;
        }
        let mut account_seed = Zeroizing::new([0; PQ_SEED_LEN]);
        account_seed.copy_from_slice(&node[..32]);
        Ok(Self(account_seed))
    }

    pub fn as_bytes(&self) -> &[u8; PQ_SEED_LEN] {
        &self.0
    }

    /// The seed of the leanXMSS signing key.
    pub fn xmss_seed(&self) -> Result<Seed, PqError> {
        hkdf_expand_32(&self.0, XMSS_SEED_INFO)
    }

    /// The seed of the VRF tree. A builder has none and must not ask for it.
    pub fn vrf_seed(&self) -> Result<Seed, PqError> {
        hkdf_expand_32(&self.0, VRF_SEED_INFO)
    }
}

impl fmt::Debug for PqAccountSeed {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("PqAccountSeed(<redacted>)")
    }
}

/// The key derivation function of a new keystore.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PqKdf {
    Scrypt,
    Pbkdf2,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct JsonCipherParams {
    iv: HexBytes,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct JsonCipherModule {
    function: String,
    params: JsonCipherParams,
    message: HexBytes,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct JsonCrypto {
    kdf: KdfModule,
    checksum: ChecksumModule,
    cipher: JsonCipherModule,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
struct JsonPqKeystore {
    crypto: JsonCrypto,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    description: Option<String>,
    scheme: String,
    pubkey: String,
    path: String,
    uuid: Uuid,
    version: u64,
}

/// Returns the `version` of a keystore JSON document without interpreting anything else.
///
/// A tool that supports both EIP-2335 and ERC-8519 tells them apart by this field.
pub fn keystore_version(json: &str) -> Option<u64> {
    #[derive(Deserialize)]
    struct VersionOnly {
        version: u64,
    }
    serde_json::from_str::<VersionOnly>(json)
        .ok()
        .map(|keystore| keystore.version)
}

/// An ERC-8519 keystore.
#[derive(Debug, Clone, PartialEq)]
pub struct PqKeystore {
    json: JsonPqKeystore,
    pubkey: [u8; PQ_PUBKEY_LEN],
    path: Option<PqAccountPath>,
}

impl PqKeystore {
    /// Encrypt `account_seed` under `password`.
    ///
    /// `pubkey` must be the leanXMSS public key generated from the account seed's leanXMSS seed.
    /// It is stored in clear, under the checksum, and is not checked here.
    #[allow(clippy::too_many_arguments)]
    pub fn encrypt(
        account_seed: &PqAccountSeed,
        password: &[u8],
        pubkey: [u8; PQ_PUBKEY_LEN],
        path: Option<PqAccountPath>,
        kdf: PqKdf,
        salt: [u8; 32],
        iv: [u8; PQ_IV_LEN],
        uuid: Uuid,
    ) -> Result<Self, PqError> {
        let kdf = match kdf {
            PqKdf::Scrypt => Kdf::Scrypt(Scrypt {
                dklen: PQ_DKLEN,
                n: 262_144,
                r: 8,
                p: 1,
                salt: salt.to_vec().into(),
            }),
            PqKdf::Pbkdf2 => Kdf::Pbkdf2(Pbkdf2 {
                c: 262_144,
                dklen: PQ_DKLEN,
                prf: Prf::HmacSha256,
                salt: salt.to_vec().into(),
            }),
        };
        let key = decryption_key(password, &kdf)?;
        let mut message = account_seed.as_bytes().to_vec();
        apply_aes_256_ctr(&key, &iv, &mut message);
        let checksum = checksum(&key, &message, &pubkey);
        let json = JsonPqKeystore {
            crypto: JsonCrypto {
                kdf: KdfModule {
                    function: kdf.function(),
                    params: kdf,
                    message: EmptyString,
                },
                checksum: ChecksumModule {
                    function: Sha256Checksum::function(),
                    params: EmptyMap,
                    message: checksum.to_vec().into(),
                },
                cipher: JsonCipherModule {
                    function: "aes-256-ctr".into(),
                    params: JsonCipherParams {
                        iv: iv.to_vec().into(),
                    },
                    message: message.into(),
                },
            },
            description: None,
            scheme: PQ_KEYSTORE_SCHEME.into(),
            pubkey: hex::encode(pubkey),
            path: path.map(|path| path.to_string()).unwrap_or_default(),
            uuid,
            version: PQ_KEYSTORE_VERSION,
        };
        Ok(Self { json, pubkey, path })
    }

    pub fn from_json_str(json: &str) -> Result<Self, PqError> {
        match keystore_version(json) {
            Some(PQ_KEYSTORE_VERSION) => {}
            Some(other) => return Err(PqError::UnsupportedVersion(other)),
            None => return Err(PqError::InvalidJson("missing integer version".into())),
        }
        let json: JsonPqKeystore =
            serde_json::from_str(json).map_err(|error| PqError::InvalidJson(error.to_string()))?;
        Self::validate(json)
    }

    pub fn from_json_reader<R: Read>(mut reader: R) -> Result<Self, PqError> {
        let mut json = String::new();
        reader
            .read_to_string(&mut json)
            .map_err(|error| PqError::ReadError(error.to_string()))?;
        Self::from_json_str(&json)
    }

    pub fn from_json_file<P: AsRef<Path>>(path: P) -> Result<Self, PqError> {
        std::fs::read_to_string(path)
            .map_err(|error| PqError::ReadError(error.to_string()))
            .and_then(|json| Self::from_json_str(&json))
    }

    pub fn to_json_string(&self) -> Result<String, PqError> {
        serde_json::to_string(&self.json).map_err(|error| PqError::InvalidJson(error.to_string()))
    }

    fn validate(json: JsonPqKeystore) -> Result<Self, PqError> {
        if json.version != PQ_KEYSTORE_VERSION {
            return Err(PqError::UnsupportedVersion(json.version));
        }
        if json.scheme != PQ_KEYSTORE_SCHEME {
            return Err(PqError::UnknownScheme(json.scheme));
        }
        if json.crypto.cipher.function != "aes-256-ctr" {
            return Err(PqError::UnsupportedCipher(json.crypto.cipher.function));
        }
        validate_kdf(&json.crypto.kdf.params)?;
        let iv_len = json.crypto.cipher.params.iv.len();
        if iv_len != PQ_IV_LEN {
            return Err(PqError::InvalidIvLength(iv_len));
        }
        let message_len = json.crypto.cipher.message.len();
        if message_len != PQ_SEED_LEN {
            return Err(PqError::InvalidCipherMessageLength(message_len));
        }
        let checksum_len = json.crypto.checksum.message.len();
        if checksum_len != PQ_CHECKSUM_LEN {
            return Err(PqError::InvalidChecksumLength(checksum_len));
        }
        // As in the schema's pattern, no prefix and no upper case, for a key of
        // `PQ_PUBKEY_LEN` octets.
        if json.pubkey.len() != PQ_PUBKEY_LEN * 2
            || !json
                .pubkey
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
        {
            return Err(PqError::InvalidPubkey);
        }
        let mut pubkey = [0; PQ_PUBKEY_LEN];
        hex::decode_to_slice(&json.pubkey, &mut pubkey).map_err(|_| PqError::InvalidPubkey)?;
        // The empty string is a valid path: the origin of the account seed is unknown.
        let path = if json.path.is_empty() {
            None
        } else {
            Some(json.path.parse()?)
        };
        Ok(Self { json, pubkey, path })
    }

    /// The leanXMSS public key recorded in clear. It is unverified until the caller has compared
    /// it with the key generated from the decrypted seed.
    pub fn pubkey(&self) -> &[u8; PQ_PUBKEY_LEN] {
        &self.pubkey
    }

    /// The ERC-8517 path of the account seed, if the keystore records one.
    pub fn path(&self) -> Option<PqAccountPath> {
        self.path
    }

    pub fn uuid(&self) -> &Uuid {
        &self.json.uuid
    }

    pub fn description(&self) -> Option<&str> {
        self.json.description.as_deref()
    }

    pub fn kdf(&self) -> PqKdf {
        match self.json.crypto.kdf.params {
            Kdf::Scrypt(_) => PqKdf::Scrypt,
            Kdf::Pbkdf2(_) => PqKdf::Pbkdf2,
        }
    }

    /// Decrypt the account seed.
    ///
    /// Returns [`PqError::InvalidPassword`] if the checksum does not match, which also covers a
    /// modified ciphertext, checksum, salt, KDF parameter or public key.
    pub fn decrypt(&self, password: &[u8]) -> Result<PqAccountSeed, PqError> {
        let crypto = &self.json.crypto;
        let key = decryption_key(password, &crypto.kdf.params)?;
        let cipher_message = crypto.cipher.message.as_bytes();
        if checksum(&key, cipher_message, &self.pubkey)[..] != *crypto.checksum.message.as_bytes() {
            return Err(PqError::InvalidPassword);
        }
        let mut seed = Zeroizing::new([0; PQ_SEED_LEN]);
        if cipher_message.len() != seed.len() {
            return Err(PqError::InvalidCipherMessageLength(cipher_message.len()));
        }
        seed.copy_from_slice(cipher_message);
        let mut iv = [0; PQ_IV_LEN];
        let stored_iv = crypto.cipher.params.iv.as_bytes();
        if stored_iv.len() != iv.len() {
            return Err(PqError::InvalidIvLength(stored_iv.len()));
        }
        iv.copy_from_slice(stored_iv);
        apply_aes_256_ctr(&key, &iv, seed.as_mut_slice());
        Ok(PqAccountSeed(seed))
    }
}

fn validate_kdf(kdf: &Kdf) -> Result<(), PqError> {
    match kdf {
        Kdf::Pbkdf2(params) => {
            if params.dklen != PQ_DKLEN {
                return Err(PqError::InvalidKdfParams("pbkdf2 dklen must be 64"));
            }
            if params.c == 0 || params.c > MAX_PBKDF2_C {
                return Err(PqError::InvalidKdfParams("pbkdf2 c is out of range"));
            }
            if params.salt.is_empty() {
                return Err(PqError::InvalidKdfParams("empty salt"));
            }
        }
        Kdf::Scrypt(params) => {
            if params.dklen != PQ_DKLEN {
                return Err(PqError::InvalidKdfParams("scrypt dklen must be 64"));
            }
            if params.n <= 1 || !params.n.is_power_of_two() || params.r == 0 || params.p == 0 {
                return Err(PqError::InvalidKdfParams("scrypt n, r or p is invalid"));
            }
            // Memory use is 128 * n * r * p octets and must fit a u32, as for EIP-2335.
            params
                .n
                .checked_mul(params.p)
                .and_then(|npr| npr.checked_mul(params.r))
                .and_then(|npr| npr.checked_mul(128))
                .ok_or(PqError::InvalidKdfParams("scrypt parameters are too large"))?;
            if params.salt.is_empty() {
                return Err(PqError::InvalidKdfParams("empty salt"));
            }
        }
    }
    Ok(())
}

/// The password encoding of EIP-2335: NFKD, then the C0, Delete and C1 control codes removed.
fn encode_password(password: &[u8]) -> Result<Zeroizing<String>, PqError> {
    let mut encoded: Zeroizing<String> = std::str::from_utf8(password)
        .map_err(|_| PqError::InvalidPasswordBytes)?
        .nfkd()
        .collect::<String>()
        .into();
    encoded.retain(|c| !c.is_control());
    Ok(encoded)
}

fn decryption_key(password: &[u8], kdf: &Kdf) -> Result<Zeroizing<[u8; 64]>, PqError> {
    validate_kdf(kdf)?;
    let password = encode_password(password)?;
    let mut key = Zeroizing::new([0; PQ_DKLEN as usize]);
    match kdf {
        Kdf::Pbkdf2(params) => pbkdf2::<Hmac<Sha256>>(
            password.as_bytes(),
            params.salt.as_bytes(),
            params.c,
            key.as_mut_slice(),
        )
        .map_err(|error| PqError::Kdf(error.to_string()))?,
        Kdf::Scrypt(params) => {
            let log_n = u8::try_from(params.n.trailing_zeros())
                .map_err(|_| PqError::InvalidKdfParams("scrypt n is invalid"))?;
            let scrypt_params = ScryptParams::new(log_n, params.r, params.p, PQ_DKLEN as usize)
                .map_err(|error| PqError::Kdf(error.to_string()))?;
            scrypt(
                password.as_bytes(),
                params.salt.as_bytes(),
                &scrypt_params,
                key.as_mut_slice(),
            )
            .map_err(|error| PqError::Kdf(error.to_string()))?
        }
    }
    Ok(key)
}

/// `SHA256(decryption_key[32:64] | cipher_message | pubkey)`.
fn checksum(
    key: &[u8; 64],
    cipher_message: &[u8],
    pubkey: &[u8; PQ_PUBKEY_LEN],
) -> [u8; PQ_CHECKSUM_LEN] {
    let mut hasher = Sha256::new();
    hasher.update(&key[32..]);
    hasher.update(cipher_message);
    hasher.update(pubkey);
    hasher.finalize().into()
}

/// AES-256 in counter mode, keyed by `decryption_key[0:32]`, with the IV as a 128-bit big-endian
/// counter.
fn apply_aes_256_ctr(key: &[u8; 64], iv: &[u8; PQ_IV_LEN], data: &mut [u8]) {
    let mut aes_key = Zeroizing::new([0u8; 32]);
    aes_key.copy_from_slice(&key[..32]);
    let mut cipher = Ctr128BE::<Aes256>::new(
        GenericArray::from_slice(aes_key.as_slice()),
        GenericArray::from_slice(iv),
    );
    cipher.apply_keystream(data);
    aes_key.zeroize();
}
