use std::fmt;
use std::str::FromStr;

use bls::{PublicKey, PublicKeyBytes};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use xmss::{XMSS_PUBLIC_KEY_BYTES_LEN, XmssPublicKey};

/// The public key of a validator: BLS before Izar, XMSS from Izar. In text, its length tells the
/// kind.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub enum ValidatorPubkey {
    Bls(PublicKeyBytes),
    Xmss(XmssPublicKey),
}

impl ValidatorPubkey {
    pub fn as_bls(&self) -> Option<&PublicKeyBytes> {
        match self {
            Self::Bls(pubkey) => Some(pubkey),
            Self::Xmss(_) => None,
        }
    }

    pub fn as_xmss(&self) -> Option<&XmssPublicKey> {
        match self {
            Self::Bls(_) => None,
            Self::Xmss(pubkey) => Some(pubkey),
        }
    }
}

impl<T: Into<PublicKeyBytes>> From<T> for ValidatorPubkey {
    fn from(pubkey: T) -> Self {
        Self::Bls(pubkey.into())
    }
}

impl PartialEq<PublicKey> for ValidatorPubkey {
    fn eq(&self, other: &PublicKey) -> bool {
        *self == Self::from(other)
    }
}

impl fmt::Display for ValidatorPubkey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Bls(pubkey) => pubkey.fmt(f),
            Self::Xmss(pubkey) => pubkey.fmt(f),
        }
    }
}

impl fmt::Debug for ValidatorPubkey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self, f)
    }
}

impl FromStr for ValidatorPubkey {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, String> {
        const XMSS_HEX_LEN: usize = "0x".len() + 2 * XMSS_PUBLIC_KEY_BYTES_LEN;
        if s.len() == XMSS_HEX_LEN {
            s.parse().map(Self::Xmss).map_err(|e| format!("{e:?}"))
        } else {
            s.parse().map(Self::Bls)
        }
    }
}

impl Serialize for ValidatorPubkey {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for ValidatorPubkey {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        String::deserialize(deserializer)?
            .parse()
            .map_err(serde::de::Error::custom)
    }
}
