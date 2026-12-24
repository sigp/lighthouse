use std::ops::{Deref, DerefMut};

use crate::{
    Address, BeaconStateError, ChainSpec, Epoch, ForkName, Hash256,
    pq::{pubkey_xmss_bytes, xmss_deposit_pubkey},
};
use bls::PublicKeyBytes;
use context_deserialize::{ContextDeserialize, context_deserialize};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use ssz_derive::{Decode, Encode};
use tree_hash_derive::TreeHash;
use xmss::XmssPublicKey;

pub type BuilderIndex = u64;

/// A builder of the registry.
///
/// This is the builder record of every fork in memory. Its own SSZ encoding, tree hash and
/// JSON are those of the forks before Izar. The Izar state stores its builders as [`BuilderIzar`],
/// which has the encodings of the Izar container.
///
/// From Izar on a builder has an XMSS public key instead of a BLS one. `pubkey` then holds
/// `XMSS_DEPOSIT_PREFIX` followed by the XMSS key: the 48 bytes that deposits and requests name
/// the builder by, see [`Builder::xmss_pubkey`].
#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Encode, Decode, TreeHash)]
#[context_deserialize(ForkName)]
pub struct Builder {
    pub pubkey: PublicKeyBytes,
    #[serde(with = "serde_utils::quoted_u8")]
    pub version: u8,
    pub execution_address: Address,
    #[serde(with = "serde_utils::quoted_u64")]
    pub balance: u64,
    pub deposit_epoch: Epoch,
    pub withdrawable_epoch: Epoch,
}

impl Builder {
    /// The XMSS public key of the builder from Izar on: the 40 bytes of `pubkey` after
    /// `XMSS_DEPOSIT_PREFIX`.
    pub fn xmss_pubkey(&self) -> XmssPublicKey {
        pubkey_xmss_bytes(&self.pubkey)
    }

    /// Construct a new registry entry from deposit data, extracting the execution address
    /// from the withdrawal credentials.
    pub fn from_deposit(
        pubkey: PublicKeyBytes,
        version: u8,
        withdrawal_credentials: Hash256,
        amount: u64,
        deposit_epoch: Epoch,
        spec: &ChainSpec,
    ) -> Result<Self, BeaconStateError> {
        let execution_address = withdrawal_credentials
            .as_slice()
            .get(12..)
            .and_then(|bytes| Address::try_from(bytes).ok())
            .ok_or(BeaconStateError::WithdrawalCredentialMissingAddress)?;

        Ok(Self {
            pubkey,
            version,
            execution_address,
            balance: amount,
            deposit_epoch,
            withdrawable_epoch: spec.far_future_epoch,
        })
    }
}

/// The SSZ encoding, tree hash and JSON of the Izar `Builder` container, which has the 40-byte
/// XMSS public key in place of the BLS one.
#[derive(Serialize, Deserialize, Encode, Decode, TreeHash)]
#[serde(rename = "Builder", deny_unknown_fields)]
struct BuilderIzarContainer {
    pubkey: XmssPublicKey,
    #[serde(with = "serde_utils::quoted_u8")]
    version: u8,
    execution_address: Address,
    #[serde(with = "serde_utils::quoted_u64")]
    balance: u64,
    deposit_epoch: Epoch,
    withdrawable_epoch: Epoch,
}

/// A builder as the Izar state stores it (the spec's `Builder` at Izar): [`Builder`] with the SSZ
/// encoding, tree hash and JSON of the Izar container.
///
/// The encodings take the XMSS key from the last 40 bytes of `pubkey`, and decoding puts
/// `XMSS_DEPOSIT_PREFIX` back in front of it. A builder whose `pubkey` does not start with the
/// prefix therefore does not survive a round trip: the builders of an Izar state are named by XMSS
/// keys only.
///
/// It dereferences to the [`Builder`] that it wraps.
#[derive(Debug, Clone, PartialEq, Eq)]
#[repr(transparent)]
pub struct BuilderIzar(Builder);

impl BuilderIzar {
    pub fn into_builder(self) -> Builder {
        self.0
    }

    fn to_container(&self) -> BuilderIzarContainer {
        BuilderIzarContainer {
            pubkey: self.xmss_pubkey(),
            version: self.version,
            execution_address: self.execution_address,
            balance: self.balance,
            deposit_epoch: self.deposit_epoch,
            withdrawable_epoch: self.withdrawable_epoch,
        }
    }
}

impl From<BuilderIzarContainer> for BuilderIzar {
    fn from(container: BuilderIzarContainer) -> Self {
        Self(Builder {
            pubkey: xmss_deposit_pubkey(&container.pubkey),
            version: container.version,
            execution_address: container.execution_address,
            balance: container.balance,
            deposit_epoch: container.deposit_epoch,
            withdrawable_epoch: container.withdrawable_epoch,
        })
    }
}

impl From<Builder> for BuilderIzar {
    fn from(builder: Builder) -> Self {
        Self(builder)
    }
}

impl From<BuilderIzar> for Builder {
    fn from(builder: BuilderIzar) -> Self {
        builder.0
    }
}

impl Deref for BuilderIzar {
    type Target = Builder;

    fn deref(&self) -> &Builder {
        &self.0
    }
}

impl DerefMut for BuilderIzar {
    fn deref_mut(&mut self) -> &mut Builder {
        &mut self.0
    }
}

impl Serialize for BuilderIzar {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        self.to_container().serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for BuilderIzar {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        BuilderIzarContainer::deserialize(deserializer).map(Self::from)
    }
}

impl<'de> ContextDeserialize<'de, ForkName> for BuilderIzar {
    fn context_deserialize<D: Deserializer<'de>>(
        deserializer: D,
        _context: ForkName,
    ) -> Result<Self, D::Error> {
        Self::deserialize(deserializer)
    }
}

impl ssz::Encode for BuilderIzar {
    fn is_ssz_fixed_len() -> bool {
        <BuilderIzarContainer as ssz::Encode>::is_ssz_fixed_len()
    }

    fn ssz_fixed_len() -> usize {
        <BuilderIzarContainer as ssz::Encode>::ssz_fixed_len()
    }

    fn ssz_bytes_len(&self) -> usize {
        <BuilderIzarContainer as ssz::Encode>::ssz_fixed_len()
    }

    fn ssz_append(&self, buf: &mut Vec<u8>) {
        self.to_container().ssz_append(buf)
    }
}

impl ssz::Decode for BuilderIzar {
    fn is_ssz_fixed_len() -> bool {
        <BuilderIzarContainer as ssz::Decode>::is_ssz_fixed_len()
    }

    fn ssz_fixed_len() -> usize {
        <BuilderIzarContainer as ssz::Decode>::ssz_fixed_len()
    }

    fn from_ssz_bytes(bytes: &[u8]) -> Result<Self, ssz::DecodeError> {
        BuilderIzarContainer::from_ssz_bytes(bytes).map(Self::from)
    }
}

impl tree_hash::TreeHash for BuilderIzar {
    fn tree_hash_type() -> tree_hash::TreeHashType {
        <BuilderIzarContainer as tree_hash::TreeHash>::tree_hash_type()
    }

    fn tree_hash_packed_encoding(&self) -> tree_hash::PackedEncoding {
        self.to_container().tree_hash_packed_encoding()
    }

    fn tree_hash_packing_factor() -> usize {
        <BuilderIzarContainer as tree_hash::TreeHash>::tree_hash_packing_factor()
    }

    fn tree_hash_root(&self) -> tree_hash::Hash256 {
        self.to_container().tree_hash_root()
    }
}

#[cfg(feature = "arbitrary")]
impl<'a> arbitrary::Arbitrary<'a> for BuilderIzar {
    fn arbitrary(u: &mut arbitrary::Unstructured<'a>) -> arbitrary::Result<Self> {
        let mut builder = Builder::arbitrary(u)?;
        builder.pubkey = xmss_deposit_pubkey(&XmssPublicKey::arbitrary(u)?);
        Ok(Self(builder))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ssz::{Decode, Encode};
    use tree_hash::TreeHash;

    mod builder {
        use super::*;
        ssz_and_tree_hash_tests!(Builder);
    }
    mod builder_izar {
        use super::*;
        ssz_and_tree_hash_tests!(BuilderIzar);
    }

    fn izar_builder() -> Builder {
        Builder {
            pubkey: xmss_deposit_pubkey(&XmssPublicKey::from([0x11; 40])),
            version: 2,
            execution_address: Address::repeat_byte(0x33),
            balance: 5,
            deposit_epoch: Epoch::new(6),
            withdrawable_epoch: Epoch::new(7),
        }
    }

    #[test]
    fn izar_encodings_are_those_of_the_spec_container() {
        assert_eq!(<Builder as Encode>::ssz_fixed_len(), 93);
        assert_eq!(<BuilderIzar as Encode>::ssz_fixed_len(), 85);

        let builder = BuilderIzar::from(izar_builder());
        let mut expected = vec![0x11; 40];
        expected.push(2);
        expected.extend_from_slice(&[0x33; 20]);
        for value in [5_u64, 6, 7] {
            expected.extend_from_slice(&value.to_le_bytes());
        }
        assert_eq!(builder.as_ssz_bytes(), expected);
        assert_eq!(BuilderIzar::from_ssz_bytes(&expected).unwrap(), builder);
        assert_eq!(builder.xmss_pubkey(), XmssPublicKey::from([0x11; 40]));
        assert_ne!(builder.tree_hash_root(), builder.0.tree_hash_root());

        let json = serde_json::to_value(&builder).unwrap();
        assert_eq!(json["pubkey"], format!("0x{}", "11".repeat(40)));
        assert_eq!(
            serde_json::from_value::<BuilderIzar>(json).unwrap(),
            builder
        );
        // The encodings before Izar keep the 48-byte name.
        let json = serde_json::to_value(izar_builder()).unwrap();
        assert_eq!(
            json["pubkey"],
            format!("0x{}{}", "00".repeat(8), "11".repeat(40))
        );
    }
}
