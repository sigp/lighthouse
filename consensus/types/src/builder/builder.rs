use crate::{Address, BeaconStateError, ChainSpec, Epoch, ForkName, Hash256, ValidatorPubkey};
use bls::PublicKeyBytes;
use context_deserialize::context_deserialize;
use serde::{Deserialize, Serialize};
use ssz_derive::{Decode, Encode};
use superstruct::superstruct;
use tree_hash_derive::TreeHash;
use xmss::XmssPublicKey;

pub type BuilderIndex = u64;

#[superstruct(
    variants(Base, Izar),
    variant_attributes(
        derive(
            Debug,
            Clone,
            PartialEq,
            Eq,
            Serialize,
            Deserialize,
            Encode,
            Decode,
            TreeHash
        ),
        context_deserialize(ForkName),
        cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary)),
    ),
    ref_attributes(derive(Debug, PartialEq, Eq))
)]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Encode, TreeHash)]
#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
#[serde(untagged)]
#[ssz(enum_behaviour = "transparent")]
#[tree_hash(enum_behaviour = "transparent")]
pub struct BuilderRecord {
    #[superstruct(only(Base), partial_getter(rename = "pubkey_bls"))]
    pub pubkey: PublicKeyBytes,
    #[superstruct(only(Izar), partial_getter(rename = "pubkey_xmss"))]
    pub pubkey: XmssPublicKey,
    #[superstruct(getter(copy))]
    #[serde(with = "serde_utils::quoted_u8")]
    pub version: u8,
    #[superstruct(getter(copy))]
    pub execution_address: Address,
    #[superstruct(getter(copy))]
    #[serde(with = "serde_utils::quoted_u64")]
    pub balance: u64,
    #[superstruct(getter(copy))]
    pub deposit_epoch: Epoch,
    #[superstruct(getter(copy))]
    pub withdrawable_epoch: Epoch,
}

impl BuilderRecordRef<'_> {
    pub fn pubkey(self) -> ValidatorPubkey {
        match self {
            Self::Base(builder) => ValidatorPubkey::Bls(builder.pubkey),
            Self::Izar(builder) => ValidatorPubkey::Xmss(builder.pubkey),
        }
    }

    pub fn matches_request_pubkey(self, request_pubkey: &PublicKeyBytes) -> bool {
        match self {
            Self::Base(builder) => builder.pubkey == *request_pubkey,
            Self::Izar(builder) => {
                let (prefix, key) = request_pubkey.as_serialized().split_at(8);
                prefix == [0; 8] && key == builder.pubkey.as_bytes()
            }
        }
    }
}

pub type Builder = BuilderRecordBase;
pub type BuilderIzar = BuilderRecordIzar;

impl Builder {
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
