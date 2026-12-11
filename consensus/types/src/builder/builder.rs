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
/// JSON are those of the forks before Pq. The Pq state stores its builders as [`BuilderPq`],
/// which has the encodings of the Pq container.
///
/// From Pq on a builder has an XMSS public key instead of a BLS one. `pubkey` then holds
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
    /// The XMSS public key of the builder from Pq on: the 36 bytes of `pubkey` after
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

/// The SSZ encoding, tree hash and JSON of the Pq `Builder` container, which has the 36-byte
/// XMSS public key in place of the BLS one.
#[derive(Serialize, Deserialize, Encode, Decode, TreeHash)]
#[serde(rename = "Builder", deny_unknown_fields)]
struct BuilderPqContainer {
    pubkey: XmssPublicKey,
    #[serde(with = "serde_utils::quoted_u8")]
    version: u8,
    execution_address: Address,
    #[serde(with = "serde_utils::quoted_u64")]
    balance: u64,
    deposit_epoch: Epoch,
    withdrawable_epoch: Epoch,
}

/// A builder as the Pq state stores it (the spec's `Builder` at Pq): [`Builder`] with the SSZ
/// encoding, tree hash and JSON of the Pq container.
///
/// The encodings take the XMSS key from the last 36 bytes of `pubkey`, and decoding puts
/// `XMSS_DEPOSIT_PREFIX` back in front of it. A builder whose `pubkey` does not start with the
/// prefix therefore does not survive a round trip: the builders of a Pq state are named by XMSS
/// keys only.
///
/// It dereferences to the [`Builder`] that it wraps.
#[derive(Debug, Clone, PartialEq, Eq)]
#[repr(transparent)]
pub struct BuilderPq(Builder);

impl BuilderPq {
    pub fn into_builder(self) -> Builder {
        self.0
    }

    fn to_container(&self) -> BuilderPqContainer {
        BuilderPqContainer {
            pubkey: self.xmss_pubkey(),
            version: self.version,
            execution_address: self.execution_address,
            balance: self.balance,
            deposit_epoch: self.deposit_epoch,
            withdrawable_epoch: self.withdrawable_epoch,
        }
    }
}

impl From<BuilderPqContainer> for BuilderPq {
    fn from(container: BuilderPqContainer) -> Self {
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

impl From<Builder> for BuilderPq {
    fn from(builder: Builder) -> Self {
        Self(builder)
    }
}

impl From<BuilderPq> for Builder {
    fn from(builder: BuilderPq) -> Self {
        builder.0
    }
}

impl Deref for BuilderPq {
    type Target = Builder;

    fn deref(&self) -> &Builder {
        &self.0
    }
}

impl DerefMut for BuilderPq {
    fn deref_mut(&mut self) -> &mut Builder {
        &mut self.0
    }
}

impl Serialize for BuilderPq {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        self.to_container().serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for BuilderPq {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        BuilderPqContainer::deserialize(deserializer).map(Self::from)
    }
}

impl<'de> ContextDeserialize<'de, ForkName> for BuilderPq {
    fn context_deserialize<D: Deserializer<'de>>(
        deserializer: D,
        _context: ForkName,
    ) -> Result<Self, D::Error> {
        Self::deserialize(deserializer)
    }
}

impl ssz::Encode for BuilderPq {
    fn is_ssz_fixed_len() -> bool {
        <BuilderPqContainer as ssz::Encode>::is_ssz_fixed_len()
    }

    fn ssz_fixed_len() -> usize {
        <BuilderPqContainer as ssz::Encode>::ssz_fixed_len()
    }

    fn ssz_bytes_len(&self) -> usize {
        <BuilderPqContainer as ssz::Encode>::ssz_fixed_len()
    }

    fn ssz_append(&self, buf: &mut Vec<u8>) {
        self.to_container().ssz_append(buf)
    }
}

impl ssz::Decode for BuilderPq {
    fn is_ssz_fixed_len() -> bool {
        <BuilderPqContainer as ssz::Decode>::is_ssz_fixed_len()
    }

    fn ssz_fixed_len() -> usize {
        <BuilderPqContainer as ssz::Decode>::ssz_fixed_len()
    }

    fn from_ssz_bytes(bytes: &[u8]) -> Result<Self, ssz::DecodeError> {
        BuilderPqContainer::from_ssz_bytes(bytes).map(Self::from)
    }
}

impl tree_hash::TreeHash for BuilderPq {
    fn tree_hash_type() -> tree_hash::TreeHashType {
        <BuilderPqContainer as tree_hash::TreeHash>::tree_hash_type()
    }

    fn tree_hash_packed_encoding(&self) -> tree_hash::PackedEncoding {
        self.to_container().tree_hash_packed_encoding()
    }

    fn tree_hash_packing_factor() -> usize {
        <BuilderPqContainer as tree_hash::TreeHash>::tree_hash_packing_factor()
    }

    fn tree_hash_root(&self) -> tree_hash::Hash256 {
        self.to_container().tree_hash_root()
    }
}

#[cfg(feature = "arbitrary")]
impl<'a> arbitrary::Arbitrary<'a> for BuilderPq {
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
    mod builder_pq {
        use super::*;
        ssz_and_tree_hash_tests!(BuilderPq);
    }

    fn pq_builder() -> Builder {
        Builder {
            pubkey: xmss_deposit_pubkey(&XmssPublicKey::from([0x11; 36])),
            version: 2,
            execution_address: Address::repeat_byte(0x33),
            balance: 5,
            deposit_epoch: Epoch::new(6),
            withdrawable_epoch: Epoch::new(7),
        }
    }

    #[test]
    fn pq_encodings_are_those_of_the_spec_container() {
        assert_eq!(<Builder as Encode>::ssz_fixed_len(), 93);
        assert_eq!(<BuilderPq as Encode>::ssz_fixed_len(), 81);

        let builder = BuilderPq::from(pq_builder());
        let mut expected = vec![0x11; 36];
        expected.push(2);
        expected.extend_from_slice(&[0x33; 20]);
        for value in [5_u64, 6, 7] {
            expected.extend_from_slice(&value.to_le_bytes());
        }
        assert_eq!(builder.as_ssz_bytes(), expected);
        assert_eq!(BuilderPq::from_ssz_bytes(&expected).unwrap(), builder);
        assert_eq!(builder.xmss_pubkey(), XmssPublicKey::from([0x11; 36]));
        assert_ne!(builder.tree_hash_root(), builder.0.tree_hash_root());

        let json = serde_json::to_value(&builder).unwrap();
        assert_eq!(json["pubkey"], format!("0x{}", "11".repeat(36)));
        assert_eq!(serde_json::from_value::<BuilderPq>(json).unwrap(), builder);
        // The encodings before Pq keep the 48-byte name.
        let json = serde_json::to_value(pq_builder()).unwrap();
        assert_eq!(
            json["pubkey"],
            format!("0x{}{}", "00".repeat(12), "11".repeat(36))
        );
    }
}
