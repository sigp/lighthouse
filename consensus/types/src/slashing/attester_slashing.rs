use context_deserialize::{ContextDeserialize, context_deserialize};
use educe::Educe;
use serde::{Deserialize, Deserializer, Serialize};
use ssz_derive::{Decode, Encode};
use superstruct::superstruct;
use tree_hash_derive::TreeHash;

use crate::{
    attestation::{
        IndexedAttestationBase, IndexedAttestationElectra, IndexedAttestationGloas,
        IndexedAttestationIzar, IndexedAttestationRef,
    },
    core::EthSpec,
    fork::ForkName,
};

#[superstruct(
    variants(Base, Electra, Gloas, Izar),
    variant_attributes(
        derive(
            Educe,
            Debug,
            Clone,
            Serialize,
            Deserialize,
            Encode,
            Decode,
            TreeHash,
        ),
        context_deserialize(ForkName),
        educe(PartialEq, Eq, Hash(bound(E: EthSpec))),
        serde(bound = "E: EthSpec"),
        cfg_attr(
            feature = "arbitrary",
            derive(arbitrary::Arbitrary),
            arbitrary(bound = "E: EthSpec")
        ),
    ),
    ref_attributes(derive(Debug))
)]
#[cfg_attr(
    feature = "arbitrary",
    derive(arbitrary::Arbitrary),
    arbitrary(bound = "E: EthSpec")
)]
#[derive(Debug, Clone, Serialize, Encode, Deserialize, TreeHash, Educe)]
#[educe(PartialEq, Eq, Hash(bound(E: EthSpec)))]
#[serde(bound = "E: EthSpec", untagged)]
#[ssz(enum_behaviour = "transparent")]
#[tree_hash(enum_behaviour = "transparent")]
pub struct AttesterSlashing<E: EthSpec> {
    #[superstruct(flatten)]
    pub attestation_1: IndexedAttestation<E>,
    #[superstruct(flatten)]
    pub attestation_2: IndexedAttestation<E>,
}

/// This is a copy of the `AttesterSlashing` enum but with `Encode` and `Decode` derived
/// using the `union` behavior for the purposes of persistence on disk. We use a separate
/// type so that we don't accidentally use this non-spec encoding in consensus objects.
#[derive(Debug, Clone, Encode, Decode, Educe)]
#[educe(PartialEq, Eq, Hash(bound(E: EthSpec)))]
#[ssz(enum_behaviour = "union")]
pub enum AttesterSlashingOnDisk<E: EthSpec> {
    Base(AttesterSlashingBase<E>),
    Electra(AttesterSlashingElectra<E>),
    Gloas(AttesterSlashingGloas<E>),
    Izar(AttesterSlashingIzar<E>),
}

#[derive(Debug, Clone, Encode)]
#[ssz(enum_behaviour = "union")]
pub enum AttesterSlashingRefOnDisk<'a, E: EthSpec> {
    Base(&'a AttesterSlashingBase<E>),
    Electra(&'a AttesterSlashingElectra<E>),
    Gloas(&'a AttesterSlashingGloas<E>),
    Izar(&'a AttesterSlashingIzar<E>),
}

impl<E: EthSpec> From<AttesterSlashing<E>> for AttesterSlashingOnDisk<E> {
    fn from(attester_slashing: AttesterSlashing<E>) -> Self {
        match attester_slashing {
            AttesterSlashing::Base(attester_slashing) => Self::Base(attester_slashing),
            AttesterSlashing::Electra(attester_slashing) => Self::Electra(attester_slashing),
            AttesterSlashing::Gloas(attester_slashing) => Self::Gloas(attester_slashing),
            AttesterSlashing::Izar(attester_slashing) => Self::Izar(attester_slashing),
        }
    }
}

impl<E: EthSpec> From<AttesterSlashingOnDisk<E>> for AttesterSlashing<E> {
    fn from(attester_slashing: AttesterSlashingOnDisk<E>) -> Self {
        match attester_slashing {
            AttesterSlashingOnDisk::Base(attester_slashing) => Self::Base(attester_slashing),
            AttesterSlashingOnDisk::Electra(attester_slashing) => Self::Electra(attester_slashing),
            AttesterSlashingOnDisk::Gloas(attester_slashing) => Self::Gloas(attester_slashing),
            AttesterSlashingOnDisk::Izar(attester_slashing) => Self::Izar(attester_slashing),
        }
    }
}

impl<'a, E: EthSpec> From<AttesterSlashingRefOnDisk<'a, E>> for AttesterSlashingRef<'a, E> {
    fn from(attester_slashing: AttesterSlashingRefOnDisk<'a, E>) -> Self {
        match attester_slashing {
            AttesterSlashingRefOnDisk::Base(attester_slashing) => Self::Base(attester_slashing),
            AttesterSlashingRefOnDisk::Electra(attester_slashing) => {
                Self::Electra(attester_slashing)
            }
            AttesterSlashingRefOnDisk::Gloas(attester_slashing) => Self::Gloas(attester_slashing),
            AttesterSlashingRefOnDisk::Izar(attester_slashing) => Self::Izar(attester_slashing),
        }
    }
}

impl<'a, E: EthSpec> From<AttesterSlashingRef<'a, E>> for AttesterSlashingRefOnDisk<'a, E> {
    fn from(attester_slashing: AttesterSlashingRef<'a, E>) -> Self {
        match attester_slashing {
            AttesterSlashingRef::Base(attester_slashing) => Self::Base(attester_slashing),
            AttesterSlashingRef::Electra(attester_slashing) => Self::Electra(attester_slashing),
            AttesterSlashingRef::Gloas(attester_slashing) => Self::Gloas(attester_slashing),
            AttesterSlashingRef::Izar(attester_slashing) => Self::Izar(attester_slashing),
        }
    }
}

impl<'a, E: EthSpec> AttesterSlashingRef<'a, E> {
    pub fn clone_as_attester_slashing(self) -> AttesterSlashing<E> {
        map_attester_slashing_ref!(&'a _, self, |slashing, cons| {
            cons(slashing);
            slashing.clone().into()
        })
    }

    pub fn attestation_1(&self) -> IndexedAttestationRef<'a, E> {
        map_attester_slashing_ref!(&'a _, self, |slashing, cons| {
            cons(slashing);
            IndexedAttestationRef::from(&slashing.attestation_1)
        })
    }

    pub fn attestation_2(&self) -> IndexedAttestationRef<'a, E> {
        map_attester_slashing_ref!(&'a _, self, |slashing, cons| {
            cons(slashing);
            IndexedAttestationRef::from(&slashing.attestation_2)
        })
    }
}

impl<E: EthSpec> AttesterSlashing<E> {
    pub fn attestation_1(&self) -> IndexedAttestationRef<'_, E> {
        self.to_ref().attestation_1()
    }

    pub fn attestation_2(&self) -> IndexedAttestationRef<'_, E> {
        self.to_ref().attestation_2()
    }
}

impl<'de, E: EthSpec> ContextDeserialize<'de, ForkName> for AttesterSlashing<E> {
    fn context_deserialize<D>(deserializer: D, context: ForkName) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        if context.izar_enabled() {
            AttesterSlashingIzar::<E>::deserialize(deserializer)
                .map_err(serde::de::Error::custom)
                .map(AttesterSlashing::Izar)
        } else if context.gloas_enabled() {
            AttesterSlashingGloas::<E>::deserialize(deserializer)
                .map_err(serde::de::Error::custom)
                .map(AttesterSlashing::Gloas)
        } else if context.electra_enabled() {
            AttesterSlashingElectra::<E>::deserialize(deserializer)
                .map_err(serde::de::Error::custom)
                .map(AttesterSlashing::Electra)
        } else {
            AttesterSlashingBase::<E>::deserialize(deserializer)
                .map_err(serde::de::Error::custom)
                .map(AttesterSlashing::Base)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::*;
    mod base {
        use super::*;
        ssz_and_tree_hash_tests!(AttesterSlashingBase<Spec>);
    }
    mod electra {
        use super::*;
        ssz_and_tree_hash_tests!(AttesterSlashingElectra<Spec>);
    }
    mod izar {
        use super::*;
        ssz_and_tree_hash_tests!(AttesterSlashingIzar<Spec>);
    }
}
