//! Provides JSON keystores for:
//!
//! - A BLS keypair, as specified by [EIP-2335](https://eips.ethereum.org/EIPS/eip-2335).
//! - The account seed of an XMSS key, as specified by
//!   [ERC-8519](https://eips.ethereum.org/EIPS/eip-8519).

mod derived_key;
mod keystore;
mod pq;

pub mod json_keystore;

pub use bls::ZeroizeHash;
pub use eth2_key_derivation::{PlainText, PqAccountSeed};
pub use keystore::{
    DKLEN, Error, HASH_SIZE, IV_SIZE, Keystore, KeystoreBuilder, SALT_SIZE, decrypt, default_kdf,
    encrypt, keypair_from_secret,
};
pub use pq::{PqKeystore, ROLE_BUILDER, ROLE_VALIDATOR};
pub use uuid::Uuid;
