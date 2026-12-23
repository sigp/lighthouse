//! Lighthouse bindings for [leanXMSS](https://github.com/ethereum/lean-xmss).
//!
//! For SSZ and tree hashing, public keys and signatures are fixed byte vectors of 40
//! and 2264 bytes respectively. A signature carries its own big-endian leaf index.

pub use lean_xmss::LeafIndex;
use lean_xmss::{LeanXmssPublicKey, LeanXmssSignature};
use serde::de::{Deserialize, Deserializer};
use serde::ser::{Serialize, Serializer};
use ssz_derive::{Decode, Encode};
use std::fmt;
use std::str::FromStr;
use tree_hash::{Hash256, PackedEncoding, TreeHash, TreeHashType};

/// Length of a serialized public key (public parameter followed by Merkle root).
pub const XMSS_PUBLIC_KEY_BYTES_LEN: usize = lean_xmss::PUB_KEY_SIZE;
/// Length of a signature, including its leaf index.
pub const XMSS_SIGNATURE_BYTES_LEN: usize = lean_xmss::SIG_SIZE;
/// Length of a secret key seed.
pub const XMSS_SECRET_KEY_BYTES_LEN: usize = lean_xmss::SECRET_KEY_LEN;
/// Length of a signed message.
pub const XMSS_MESSAGE_BYTES_LEN: usize = lean_xmss::MESSAGE_LEN;

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    #[error("invalid byte length: got {len}, expected {expected}")]
    InvalidByteLength { len: usize, expected: usize },
    #[error("invalid hex string: {0}")]
    InvalidHex(String),
}

fn decode_hex<const N: usize>(string: &str) -> Result<[u8; N], Error> {
    let stripped = string
        .strip_prefix("0x")
        .ok_or_else(|| Error::InvalidHex("must start with 0x".to_string()))?;
    let mut bytes = [0; N];
    hex::decode_to_slice(stripped, &mut bytes).map_err(|e| Error::InvalidHex(e.to_string()))?;
    Ok(bytes)
}

fn fixed_bytes<const N: usize>(bytes: &[u8]) -> Result<[u8; N], Error> {
    bytes.try_into().map_err(|_| Error::InvalidByteLength {
        len: bytes.len(),
        expected: N,
    })
}

/// Shared conversions, 0x-prefixed hex encoding and SSZ byte-vector tree hashing.
macro_rules! impl_bytes_traits {
    ($type: ident, $byte_size: expr) => {
        impl $type {
            pub fn from_bytes(bytes: &[u8]) -> Result<Self, Error> {
                fixed_bytes(bytes).map(Self)
            }

            pub fn as_bytes(&self) -> &[u8; $byte_size] {
                &self.0
            }

            pub fn to_bytes(&self) -> [u8; $byte_size] {
                self.0
            }

            /// The all-zero value, used as a placeholder before signing and as the SSZ default.
            pub fn empty() -> Self {
                Self([0; $byte_size])
            }
        }

        #[cfg(feature = "arbitrary")]
        impl arbitrary::Arbitrary<'_> for $type {
            fn arbitrary(u: &mut arbitrary::Unstructured<'_>) -> arbitrary::Result<Self> {
                let mut bytes = [0u8; $byte_size];
                u.fill_buffer(&mut bytes)?;
                Ok(Self(bytes))
            }
        }

        impl From<[u8; $byte_size]> for $type {
            fn from(bytes: [u8; $byte_size]) -> Self {
                Self(bytes)
            }
        }

        impl AsRef<[u8]> for $type {
            fn as_ref(&self) -> &[u8] {
                &self.0
            }
        }

        impl fmt::Display for $type {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(f, "0x{}", hex::encode(self.as_bytes()))
            }
        }

        impl fmt::Debug for $type {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                fmt::Display::fmt(self, f)
            }
        }

        impl FromStr for $type {
            type Err = Error;

            fn from_str(string: &str) -> Result<Self, Self::Err> {
                decode_hex(string).map(Self)
            }
        }

        impl Serialize for $type {
            fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
                serializer.collect_str(self)
            }
        }

        impl<'de> Deserialize<'de> for $type {
            fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
                let string = String::deserialize(deserializer)?;
                Self::from_str(&string).map_err(serde::de::Error::custom)
            }
        }

        impl TreeHash for $type {
            fn tree_hash_type() -> TreeHashType {
                <[u8; $byte_size]>::tree_hash_type()
            }

            fn tree_hash_packed_encoding(&self) -> PackedEncoding {
                self.0.tree_hash_packed_encoding()
            }

            fn tree_hash_packing_factor() -> usize {
                <[u8; $byte_size]>::tree_hash_packing_factor()
            }

            fn tree_hash_root(&self) -> Hash256 {
                self.0.tree_hash_root()
            }
        }
    };
}

/// The 40-byte public key. Every byte string of this length decodes.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Encode, Decode)]
#[ssz(struct_behaviour = "transparent")]
pub struct XmssPublicKey([u8; XMSS_PUBLIC_KEY_BYTES_LEN]);

impl_bytes_traits!(XmssPublicKey, XMSS_PUBLIC_KEY_BYTES_LEN);

/// The 2264-byte signature. Call [`verify`] after decoding to check its validity.
#[derive(Clone, PartialEq, Eq, Hash, Encode, Decode)]
#[ssz(struct_behaviour = "transparent")]
pub struct XmssSignature([u8; XMSS_SIGNATURE_BYTES_LEN]);

impl_bytes_traits!(XmssSignature, XMSS_SIGNATURE_BYTES_LEN);

impl XmssSignature {
    /// The leaf index claimed by this signature.
    pub fn leaf_index(&self) -> LeafIndex {
        LeanXmssSignature::from_bytes(&self.0).leaf_index()
    }
}

/// Verifies the signature using the leaf index encoded in it.
#[must_use]
pub fn verify(
    public_key: &XmssPublicKey,
    message: &[u8; XMSS_MESSAGE_BYTES_LEN],
    signature: &XmssSignature,
) -> bool {
    lean_xmss::verify(
        &LeanXmssPublicKey::from_bytes(public_key.as_bytes()),
        message,
        &LeanXmssSignature::from_bytes(signature.as_bytes()),
    )
}

#[cfg(test)]
mod tests;
