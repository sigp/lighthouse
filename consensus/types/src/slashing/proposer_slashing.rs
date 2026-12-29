use context_deserialize::context_deserialize;
use serde::{Deserialize, Serialize};
use ssz_derive::{Decode, Encode};
use superstruct::superstruct;
use tree_hash_derive::TreeHash;

use crate::{
    block::{SignedBeaconBlockHeaderBase, SignedBeaconBlockHeaderIzar, SignedBeaconBlockHeaderRef},
    fork::ForkName,
    state::BeaconStateError,
};

/// Two conflicting proposals from the same proposer (validator).
///
/// Spec v0.12.1
#[superstruct(
    variants(Base, Izar),
    variant_attributes(
        derive(
            Debug,
            PartialEq,
            Eq,
            Hash,
            Clone,
            Serialize,
            Deserialize,
            Encode,
            Decode,
            TreeHash
        ),
        cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary)),
        context_deserialize(ForkName),
    ),
    ref_attributes(derive(Debug)),
    cast_error(
        ty = "BeaconStateError",
        expr = "BeaconStateError::IncorrectStateVariant"
    )
)]
#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
#[derive(Debug, PartialEq, Eq, Hash, Clone, Serialize, Deserialize, TreeHash)]
#[serde(untagged)]
#[tree_hash(enum_behaviour = "transparent")]
pub struct ProposerSlashing {
    #[superstruct(flatten)]
    pub signed_header_1: SignedBeaconBlockHeader,
    #[superstruct(flatten)]
    pub signed_header_2: SignedBeaconBlockHeader,
}

/// The persisted form of `ProposerSlashing`, see `AttesterSlashingOnDisk`.
#[derive(Debug, Clone, Encode, Decode)]
#[ssz(enum_behaviour = "union")]
#[allow(clippy::large_enum_variant)]
pub enum ProposerSlashingOnDisk {
    Base(ProposerSlashingBase),
    Izar(ProposerSlashingIzar),
}

impl From<ProposerSlashing> for ProposerSlashingOnDisk {
    fn from(slashing: ProposerSlashing) -> Self {
        match slashing {
            ProposerSlashing::Base(slashing) => Self::Base(slashing),
            ProposerSlashing::Izar(slashing) => Self::Izar(slashing),
        }
    }
}

impl From<ProposerSlashingOnDisk> for ProposerSlashing {
    fn from(slashing: ProposerSlashingOnDisk) -> Self {
        match slashing {
            ProposerSlashingOnDisk::Base(slashing) => Self::Base(slashing),
            ProposerSlashingOnDisk::Izar(slashing) => Self::Izar(slashing),
        }
    }
}

impl ProposerSlashing {
    /// Get proposer index, assuming slashing validity has already been checked.
    pub fn proposer_index(&self) -> u64 {
        self.to_ref().proposer_index()
    }
}

impl<'a> ProposerSlashingRef<'a> {
    pub fn signed_header_1(self) -> SignedBeaconBlockHeaderRef<'a> {
        match self {
            Self::Base(slashing) => (&slashing.signed_header_1).into(),
            Self::Izar(slashing) => (&slashing.signed_header_1).into(),
        }
    }

    pub fn signed_header_2(self) -> SignedBeaconBlockHeaderRef<'a> {
        match self {
            Self::Base(slashing) => (&slashing.signed_header_2).into(),
            Self::Izar(slashing) => (&slashing.signed_header_2).into(),
        }
    }

    /// Get proposer index, assuming slashing validity has already been checked.
    pub fn proposer_index(self) -> u64 {
        self.signed_header_1().message().proposer_index
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    ssz_and_tree_hash_tests!(ProposerSlashingBase);

    mod izar {
        use super::*;
        ssz_and_tree_hash_tests!(ProposerSlashingIzar);
    }
}
