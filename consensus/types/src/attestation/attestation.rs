use std::{
    collections::HashSet,
    hash::{Hash, Hasher},
};

use bls::{AggregateSignature, SecretKey, Signature};
use context_deserialize::{ContextDeserialize, context_deserialize};
use educe::Educe;
use serde::{Deserialize, Deserializer, Serialize};
use ssz::ProgressiveBitList;
use ssz_derive::{Decode, Encode};
use ssz_types::{BitList, BitVector};
use superstruct::superstruct;
use tree_hash_derive::TreeHash;

use crate::{
    attestation::{
        AttestationData, Checkpoint, IndexedAttestation, IndexedAttestationBase,
        IndexedAttestationElectra, IndexedAttestationGloas, IndexedAttestationIzar,
    },
    core::{ChainSpec, Domain, EthSpec, Hash256, SignedRoot, Slot, SlotData},
    fork::{Fork, ForkName},
    pq::{XmssSignature, XmssSignatures},
};

#[derive(Debug, PartialEq, Clone)]
pub enum Error {
    SszTypesError(ssz_types::Error),
    BitfieldError(ssz::BitfieldError),
    AlreadySigned(usize),
    IncorrectStateVariant,
    InvalidCommitteeLength,
    InvalidCommitteeIndex,
}

impl From<ssz_types::Error> for Error {
    fn from(e: ssz_types::Error) -> Self {
        Error::SszTypesError(e)
    }
}

#[superstruct(
    variants(Base, Electra, Gloas, Izar),
    variant_attributes(
        derive(
            Debug,
            Clone,
            Serialize,
            Deserialize,
            Decode,
            Encode,
            Educe,
            TreeHash,
        ),
        context_deserialize(ForkName),
        educe(PartialEq, Hash(bound(E: EthSpec))),
        serde(bound = "E: EthSpec", deny_unknown_fields),
        cfg_attr(
            feature = "arbitrary",
            derive(arbitrary::Arbitrary),
            arbitrary(bound = "E: EthSpec")
        )
    ),
    specific_variant_attributes(
        Gloas(tree_hash(
            struct_behaviour = "progressive_container",
            active_fields(1, 1, 1, 1)
        )),
        Izar(tree_hash(
            struct_behaviour = "progressive_container",
            active_fields(1, 1, 1, 1)
        ))
    ),
    ref_attributes(derive(TreeHash), tree_hash(enum_behaviour = "transparent")),
    cast_error(ty = "Error", expr = "Error::IncorrectStateVariant"),
    partial_getter_error(ty = "Error", expr = "Error::IncorrectStateVariant")
)]
#[cfg_attr(
    feature = "arbitrary",
    derive(arbitrary::Arbitrary),
    arbitrary(bound = "E: EthSpec")
)]
#[derive(Debug, Clone, Serialize, TreeHash, Encode, Educe, Deserialize)]
#[educe(PartialEq)]
#[serde(untagged)]
#[tree_hash(enum_behaviour = "transparent")]
#[ssz(enum_behaviour = "transparent")]
#[serde(bound = "E: EthSpec", deny_unknown_fields)]
pub struct Attestation<E: EthSpec> {
    #[superstruct(only(Base), partial_getter(rename = "aggregation_bits_base"))]
    pub aggregation_bits: BitList<E::MaxValidatorsPerCommittee>,
    #[superstruct(only(Electra), partial_getter(rename = "aggregation_bits_electra"))]
    pub aggregation_bits: BitList<E::MaxValidatorsPerSlot>,
    // [Modified in Gloas:EIP7688]
    #[superstruct(only(Gloas, Izar), partial_getter(rename = "aggregation_bits_gloas"))]
    pub aggregation_bits: ProgressiveBitList,
    pub data: AttestationData,
    #[superstruct(only(Base, Electra, Gloas))]
    pub signature: AggregateSignature,
    /// One XMSS signature for each attester, in the order of their validator indices.
    // [Modified in Izar]
    #[superstruct(only(Izar), partial_getter(rename = "signature_izar"))]
    pub signature: XmssSignatures<E>,
    #[superstruct(only(Electra, Gloas, Izar))]
    pub committee_bits: BitVector<E::MaxCommitteesPerSlot>,
}

impl<E: EthSpec> Hash for Attestation<E> {
    fn hash<H>(&self, state: &mut H)
    where
        H: Hasher,
    {
        match self {
            Attestation::Base(att) => att.hash(state),
            Attestation::Electra(att) => att.hash(state),
            Attestation::Gloas(att) => att.hash(state),
            Attestation::Izar(att) => att.hash(state),
        }
    }
}

impl<E: EthSpec> Attestation<E> {
    /// Produces an attestation with empty signature.
    #[allow(clippy::too_many_arguments)]
    pub fn empty_for_signing(
        committee_index: u64,
        committee_length: usize,
        slot: Slot,
        beacon_block_root: Hash256,
        source: Checkpoint,
        target: Checkpoint,
        payload_present: bool,
        spec: &ChainSpec,
    ) -> Result<Self, Error> {
        if spec.fork_name_at_slot::<E>(slot).izar_enabled() {
            let mut committee_bits: BitVector<E::MaxCommitteesPerSlot> = BitVector::default();
            committee_bits
                .set(committee_index as usize, true)
                .map_err(|_| Error::InvalidCommitteeIndex)?;
            // As in Gloas, the attestation data index indicates payload presence.
            let index = if payload_present { 1u64 } else { 0u64 };
            Ok(Attestation::Izar(AttestationIzar {
                aggregation_bits: ProgressiveBitList::with_capacity(committee_length),
                data: AttestationData {
                    slot,
                    index,
                    beacon_block_root,
                    source,
                    target,
                },
                signature: XmssSignatures::<E>::empty(),
                committee_bits,
            }))
        } else if spec.fork_name_at_slot::<E>(slot).gloas_enabled() {
            let mut committee_bits: BitVector<E::MaxCommitteesPerSlot> = BitVector::default();
            committee_bits
                .set(committee_index as usize, true)
                .map_err(|_| Error::InvalidCommitteeIndex)?;
            // Gloas attestation data index now indicates payload presence.
            let index = if payload_present { 1u64 } else { 0u64 };
            Ok(Attestation::Gloas(AttestationGloas {
                // [Modified in Gloas:EIP7688]
                aggregation_bits: ProgressiveBitList::with_capacity(committee_length),
                data: AttestationData {
                    slot,
                    index,
                    beacon_block_root,
                    source,
                    target,
                },
                committee_bits,
                signature: AggregateSignature::infinity(),
            }))
        } else if spec.fork_name_at_slot::<E>(slot).electra_enabled() {
            let mut committee_bits: BitVector<E::MaxCommitteesPerSlot> = BitVector::default();
            committee_bits
                .set(committee_index as usize, true)
                .map_err(|_| Error::InvalidCommitteeIndex)?;
            Ok(Attestation::Electra(AttestationElectra {
                aggregation_bits: BitList::with_capacity(committee_length)
                    .map_err(|_| Error::InvalidCommitteeLength)?,
                data: AttestationData {
                    slot,
                    index: 0,
                    beacon_block_root,
                    source,
                    target,
                },
                committee_bits,
                signature: AggregateSignature::infinity(),
            }))
        } else {
            Ok(Attestation::Base(AttestationBase {
                aggregation_bits: BitList::with_capacity(committee_length)
                    .map_err(|_| Error::InvalidCommitteeLength)?,
                data: AttestationData {
                    slot,
                    index: committee_index,
                    beacon_block_root,
                    source,
                    target,
                },
                signature: AggregateSignature::infinity(),
            }))
        }
    }

    /// Aggregate another Attestation into this one.
    ///
    /// The aggregation bitfields must be disjoint, and the data must be the same.
    ///
    /// Izar attestations carry XMSS signatures, which do not aggregate: they are treated like
    /// attestations from different forks.
    pub fn aggregate(&mut self, other: AttestationRef<E>) {
        match self {
            Attestation::Base(att) => match other {
                AttestationRef::Base(oth) => {
                    att.aggregate(oth);
                }
                AttestationRef::Electra(_) | AttestationRef::Gloas(_) | AttestationRef::Izar(_) => {
                    debug_assert!(false, "Cannot aggregate attestations from different forks");
                }
            },
            Attestation::Electra(att) => match other {
                AttestationRef::Electra(oth) => {
                    att.aggregate(oth);
                }
                AttestationRef::Base(_) | AttestationRef::Gloas(_) | AttestationRef::Izar(_) => {
                    debug_assert!(false, "Cannot aggregate attestations from different forks");
                }
            },
            Attestation::Gloas(att) => match other {
                AttestationRef::Gloas(oth) => {
                    att.aggregate(oth);
                }
                AttestationRef::Base(_) | AttestationRef::Electra(_) | AttestationRef::Izar(_) => {
                    debug_assert!(false, "Cannot aggregate attestations from different forks");
                }
            },
            Attestation::Izar(_) => {
                debug_assert!(false, "Cannot aggregate Izar attestations");
            }
        }
    }

    /// Signs `self`, setting the `committee_position`'th bit of `aggregation_bits` to `true`.
    ///
    /// Returns an `AlreadySigned` error if the `committee_position`'th bit is already `true`, and
    /// an `IncorrectStateVariant` error for an Izar attestation, which a BLS key cannot sign.
    pub fn sign(
        &mut self,
        secret_key: &SecretKey,
        committee_position: usize,
        fork: &Fork,
        genesis_validators_root: Hash256,
        spec: &ChainSpec,
    ) -> Result<(), Error> {
        match self {
            Attestation::Base(att) => att.sign(
                secret_key,
                committee_position,
                fork,
                genesis_validators_root,
                spec,
            ),
            Attestation::Electra(att) => att.sign(
                secret_key,
                committee_position,
                fork,
                genesis_validators_root,
                spec,
            ),
            Attestation::Gloas(att) => att.sign(
                secret_key,
                committee_position,
                fork,
                genesis_validators_root,
                spec,
            ),
            Attestation::Izar(_) => Err(Error::IncorrectStateVariant),
        }
    }

    /// Returns an `AlreadySigned` error if the `committee_position`'th bit is already `true`, and
    /// an `IncorrectStateVariant` error for an Izar attestation, which holds no BLS signature.
    pub fn add_signature(
        &mut self,
        signature: &Signature,
        committee_position: usize,
    ) -> Result<(), Error> {
        match self {
            Attestation::Base(att) => att.add_signature(signature, committee_position),
            Attestation::Electra(att) => att.add_signature(signature, committee_position),
            Attestation::Gloas(att) => att.add_signature(signature, committee_position),
            Attestation::Izar(_) => Err(Error::IncorrectStateVariant),
        }
    }

    pub fn committee_index(&self) -> Option<u64> {
        match self {
            Attestation::Base(att) => Some(att.data.index),
            Attestation::Electra(att) => att.committee_index(),
            Attestation::Gloas(att) => att.committee_index(),
            Attestation::Izar(att) => att.committee_index(),
        }
    }

    pub fn get_committee_indices_map(&self) -> HashSet<u64> {
        match self {
            Attestation::Base(att) => HashSet::from([att.data.index]),
            Attestation::Electra(att) => att.get_committee_indices().into_iter().collect(),
            Attestation::Gloas(att) => att.get_committee_indices().into_iter().collect(),
            Attestation::Izar(att) => att.get_committee_indices().into_iter().collect(),
        }
    }

    pub fn is_aggregation_bits_zero(&self) -> bool {
        self.to_ref().is_aggregation_bits_zero()
    }

    pub fn num_set_aggregation_bits(&self) -> usize {
        self.to_ref().num_set_aggregation_bits()
    }

    pub fn get_aggregation_bit(&self, index: usize) -> Result<bool, ssz::BitfieldError> {
        match self {
            Attestation::Base(att) => att.aggregation_bits.get(index),
            Attestation::Electra(att) => att.aggregation_bits.get(index),
            Attestation::Gloas(att) => att.aggregation_bits.get(index),
            Attestation::Izar(att) => att.aggregation_bits.get(index),
        }
    }

    pub fn set_aggregation_bit(
        &mut self,
        index: usize,
        value: bool,
    ) -> Result<(), ssz::BitfieldError> {
        match self {
            Attestation::Base(att) => att.aggregation_bits.set(index, value),
            Attestation::Electra(att) => att.aggregation_bits.set(index, value),
            Attestation::Gloas(att) => att.aggregation_bits.set(index, value),
            Attestation::Izar(att) => att.aggregation_bits.set(index, value),
        }
    }

    /// Returns an `IncorrectStateVariant` error for an Izar attestation, whose signatures are not
    /// that of a `SingleAttestation`.
    pub fn to_single_attestation_with_attester_index(
        &self,
        attester_index: u64,
    ) -> Result<SingleAttestation, Error> {
        match self {
            Self::Base(attn) => attn.to_single_attestation_with_attester_index(attester_index),
            Self::Electra(attn) => attn.to_single_attestation_with_attester_index(attester_index),
            Self::Gloas(attn) => attn.to_single_attestation_with_attester_index(attester_index),
            Self::Izar(_) => Err(Error::IncorrectStateVariant),
        }
    }

    pub fn get_aggregation_bits<'a>(&'a self) -> Vec<u64> {
        map_attestation_ref!(&'a _, self.to_ref(), |attestation, cons| {
            cons(attestation);
            attestation.get_aggregation_bits()
        })
    }
}

impl<'a, E: EthSpec> AttestationRefMut<'a, E> {
    /// Consuming variant of `data_mut` that ties the returned reference to the underlying
    /// attestation rather than to `self`, making it usable from closures.
    pub fn into_data_mut(self) -> &'a mut AttestationData {
        map_attestation_ref_mut!(&'a _, self, |attestation, cons| {
            let _: fn(_) -> AttestationRefMut<'a, E> = cons;
            &mut attestation.data
        })
    }

    /// Consuming variant of `signature_mut`, see [`Self::into_data_mut`].
    pub fn into_signature_mut(self) -> Result<&'a mut AggregateSignature, Error> {
        match self {
            AttestationRefMut::Base(attestation) => Ok(&mut attestation.signature),
            AttestationRefMut::Electra(attestation) => Ok(&mut attestation.signature),
            AttestationRefMut::Gloas(attestation) => Ok(&mut attestation.signature),
            AttestationRefMut::Izar(_) => Err(Error::IncorrectStateVariant),
        }
    }
}

impl<'a, E: EthSpec> AttestationRef<'a, E> {
    pub fn clone_as_attestation(self) -> Attestation<E> {
        map_attestation_ref!(&'a _, self, |attestation, cons| {
            cons(attestation);
            attestation.clone().into()
        })
    }

    pub fn is_aggregation_bits_zero(self) -> bool {
        map_attestation_ref!(&'a _, self, |attestation, cons| {
            cons(attestation);
            attestation.aggregation_bits.is_zero()
        })
    }

    pub fn num_set_aggregation_bits(&self) -> usize {
        map_attestation_ref!(&'a _, self, |attestation, cons| {
            cons(attestation);
            attestation.aggregation_bits.num_set_bits()
        })
    }

    pub fn committee_index(&self) -> Option<u64> {
        match self {
            AttestationRef::Base(att) => Some(att.data.index),
            AttestationRef::Electra(att) => att.committee_index(),
            AttestationRef::Gloas(att) => att.committee_index(),
            AttestationRef::Izar(att) => att.committee_index(),
        }
    }

    pub fn set_aggregation_bits(&self) -> Vec<usize> {
        map_attestation_ref!(&'a _, self, |attestation, cons| {
            cons(attestation);
            attestation
                .aggregation_bits
                .iter()
                .enumerate()
                .filter(|(_i, bit)| *bit)
                .map(|(i, _bit)| i)
                .collect()
        })
    }
}

impl<E: EthSpec> AttestationElectra<E> {
    pub fn committee_index(&self) -> Option<u64> {
        self.committee_bits
            .iter()
            .enumerate()
            .find(|&(_, bit)| bit)
            .map(|(index, _)| index as u64)
    }

    pub fn get_aggregation_bits(&self) -> Vec<u64> {
        self.aggregation_bits
            .iter()
            .enumerate()
            .filter_map(|(index, bit)| if bit { Some(index as u64) } else { None })
            .collect()
    }

    pub fn get_committee_indices(&self) -> Vec<u64> {
        self.committee_bits
            .iter()
            .enumerate()
            .filter_map(|(index, bit)| if bit { Some(index as u64) } else { None })
            .collect()
    }

    /// Aggregate another Attestation into this one.
    ///
    /// The aggregation bitfields must be disjoint, and the data must be the same.
    pub fn aggregate(&mut self, other: &Self) {
        debug_assert_eq!(self.data, other.data);
        self.aggregation_bits = self.aggregation_bits.union(&other.aggregation_bits);
        self.signature.add_assign_aggregate(&other.signature);
    }

    /// Signs `self`, setting the `committee_position`'th bit of `aggregation_bits` to `true`.
    ///
    /// Returns an `AlreadySigned` error if the `committee_position`'th bit is already `true`.
    pub fn sign(
        &mut self,
        secret_key: &SecretKey,
        committee_position: usize,
        fork: &Fork,
        genesis_validators_root: Hash256,
        spec: &ChainSpec,
    ) -> Result<(), Error> {
        let domain = spec.get_domain(
            self.data.target.epoch,
            Domain::BeaconAttester,
            fork,
            genesis_validators_root,
        );
        let message = self.data.signing_root(domain);

        self.add_signature(&secret_key.sign(message), committee_position)
    }

    /// Adds `signature` to `self` and sets the `committee_position`'th bit of `aggregation_bits` to `true`.
    ///
    /// Returns an `AlreadySigned` error if the `committee_position`'th bit is already `true`.
    pub fn add_signature(
        &mut self,
        signature: &Signature,
        committee_position: usize,
    ) -> Result<(), Error> {
        if self
            .aggregation_bits
            .get(committee_position)
            .map_err(Error::BitfieldError)?
        {
            Err(Error::AlreadySigned(committee_position))
        } else {
            self.aggregation_bits
                .set(committee_position, true)
                .map_err(Error::BitfieldError)?;

            self.signature.add_assign(signature);

            Ok(())
        }
    }

    pub fn to_single_attestation_with_attester_index(
        &self,
        attester_index: u64,
    ) -> Result<SingleAttestation, Error> {
        let Some(committee_index) = self.committee_index() else {
            return Err(Error::InvalidCommitteeIndex);
        };

        Ok(SingleAttestation {
            committee_index,
            attester_index,
            data: self.data.clone(),
            signature: self.signature.clone(),
        })
    }
}

impl<E: EthSpec> AttestationGloas<E> {
    pub fn committee_index(&self) -> Option<u64> {
        self.committee_bits
            .iter()
            .enumerate()
            .find(|&(_, bit)| bit)
            .map(|(index, _)| index as u64)
    }

    pub fn get_aggregation_bits(&self) -> Vec<u64> {
        self.aggregation_bits
            .iter()
            .enumerate()
            .filter_map(|(index, bit)| if bit { Some(index as u64) } else { None })
            .collect()
    }

    pub fn get_committee_indices(&self) -> Vec<u64> {
        self.committee_bits
            .iter()
            .enumerate()
            .filter_map(|(index, bit)| if bit { Some(index as u64) } else { None })
            .collect()
    }

    /// Aggregate another Attestation into this one.
    ///
    /// The aggregation bitfields must be disjoint, and the data must be the same.
    pub fn aggregate(&mut self, other: &Self) {
        debug_assert_eq!(self.data, other.data);
        self.aggregation_bits = self.aggregation_bits.union(&other.aggregation_bits);
        self.signature.add_assign_aggregate(&other.signature);
    }

    /// Signs `self`, setting the `committee_position`'th bit of `aggregation_bits` to `true`.
    ///
    /// Returns an `AlreadySigned` error if the `committee_position`'th bit is already `true`.
    pub fn sign(
        &mut self,
        secret_key: &SecretKey,
        committee_position: usize,
        fork: &Fork,
        genesis_validators_root: Hash256,
        spec: &ChainSpec,
    ) -> Result<(), Error> {
        let domain = spec.get_domain(
            self.data.target.epoch,
            Domain::BeaconAttester,
            fork,
            genesis_validators_root,
        );
        let message = self.data.signing_root(domain);

        self.add_signature(&secret_key.sign(message), committee_position)
    }

    /// Adds `signature` to `self` and sets the `committee_position`'th bit of `aggregation_bits`
    /// to `true`.
    ///
    /// Returns an `AlreadySigned` error if the `committee_position`'th bit is already `true`.
    pub fn add_signature(
        &mut self,
        signature: &Signature,
        committee_position: usize,
    ) -> Result<(), Error> {
        if self
            .aggregation_bits
            .get(committee_position)
            .map_err(Error::BitfieldError)?
        {
            Err(Error::AlreadySigned(committee_position))
        } else {
            self.aggregation_bits
                .set(committee_position, true)
                .map_err(Error::BitfieldError)?;

            self.signature.add_assign(signature);

            Ok(())
        }
    }

    pub fn to_single_attestation_with_attester_index(
        &self,
        attester_index: u64,
    ) -> Result<SingleAttestation, Error> {
        let Some(committee_index) = self.committee_index() else {
            return Err(Error::InvalidCommitteeIndex);
        };

        Ok(SingleAttestation {
            committee_index,
            attester_index,
            data: self.data.clone(),
            signature: self.signature.clone(),
        })
    }
}

impl<E: EthSpec> AttestationIzar<E> {
    pub fn committee_index(&self) -> Option<u64> {
        self.committee_bits
            .iter()
            .enumerate()
            .find(|&(_, bit)| bit)
            .map(|(index, _)| index as u64)
    }

    pub fn get_aggregation_bits(&self) -> Vec<u64> {
        self.aggregation_bits
            .iter()
            .enumerate()
            .filter_map(|(index, bit)| if bit { Some(index as u64) } else { None })
            .collect()
    }

    pub fn get_committee_indices(&self) -> Vec<u64> {
        self.committee_bits
            .iter()
            .enumerate()
            .filter_map(|(index, bit)| if bit { Some(index as u64) } else { None })
            .collect()
    }

    /// The signatures of the attesters, in the order of their validator indices.
    pub fn signatures(&self) -> impl ExactSizeIterator<Item = &XmssSignature> + '_ {
        self.signature.iter()
    }
}

impl<E: EthSpec> AttestationBase<E> {
    /// Aggregate another Attestation into this one.
    ///
    /// The aggregation bitfields must be disjoint, and the data must be the same.
    pub fn aggregate(&mut self, other: &Self) {
        debug_assert_eq!(self.data, other.data);
        self.aggregation_bits = self.aggregation_bits.union(&other.aggregation_bits);
        self.signature.add_assign_aggregate(&other.signature);
    }

    /// Signs `self`, setting the `committee_position`'th bit of `aggregation_bits` to `true`.
    ///
    /// Returns an `AlreadySigned` error if the `committee_position`'th bit is already `true`.
    pub fn sign(
        &mut self,
        secret_key: &SecretKey,
        committee_position: usize,
        fork: &Fork,
        genesis_validators_root: Hash256,
        spec: &ChainSpec,
    ) -> Result<(), Error> {
        let domain = spec.get_domain(
            self.data.target.epoch,
            Domain::BeaconAttester,
            fork,
            genesis_validators_root,
        );
        let message = self.data.signing_root(domain);

        self.add_signature(&secret_key.sign(message), committee_position)
    }

    /// Adds `signature` to `self` and sets the `committee_position`'th bit of `aggregation_bits` to `true`.
    ///
    /// Returns an `AlreadySigned` error if the `committee_position`'th bit is already `true`.
    pub fn add_signature(
        &mut self,
        signature: &Signature,
        committee_position: usize,
    ) -> Result<(), Error> {
        if self
            .aggregation_bits
            .get(committee_position)
            .map_err(Error::BitfieldError)?
        {
            Err(Error::AlreadySigned(committee_position))
        } else {
            self.aggregation_bits
                .set(committee_position, true)
                .map_err(Error::BitfieldError)?;

            self.signature.add_assign(signature);

            Ok(())
        }
    }

    pub fn extend_aggregation_bits(
        &self,
    ) -> Result<BitList<E::MaxValidatorsPerSlot>, ssz::BitfieldError> {
        self.aggregation_bits.resize::<E::MaxValidatorsPerSlot>()
    }

    pub fn get_aggregation_bits(&self) -> Vec<u64> {
        self.aggregation_bits
            .iter()
            .enumerate()
            .filter_map(|(index, bit)| if bit { Some(index as u64) } else { None })
            .collect()
    }

    pub fn to_single_attestation_with_attester_index(
        &self,
        attester_index: u64,
    ) -> Result<SingleAttestation, Error> {
        Ok(SingleAttestation {
            committee_index: self.data.index,
            attester_index,
            data: self.data.clone(),
            signature: self.signature.clone(),
        })
    }
}

impl<E: EthSpec> SlotData for Attestation<E> {
    fn get_slot(&self) -> Slot {
        self.data().slot
    }
}

impl<E: EthSpec> SlotData for AttestationRef<'_, E> {
    fn get_slot(&self) -> Slot {
        self.data().slot
    }
}

#[derive(Debug, Clone, Encode, Decode, PartialEq)]
#[ssz(enum_behaviour = "union")]
pub enum AttestationOnDisk<E: EthSpec> {
    Base(AttestationBase<E>),
    Electra(AttestationElectra<E>),
    Gloas(AttestationGloas<E>),
    Izar(AttestationIzar<E>),
}

impl<E: EthSpec> AttestationOnDisk<E> {
    pub fn to_ref(&self) -> AttestationRefOnDisk<'_, E> {
        match self {
            AttestationOnDisk::Base(att) => AttestationRefOnDisk::Base(att),
            AttestationOnDisk::Electra(att) => AttestationRefOnDisk::Electra(att),
            AttestationOnDisk::Gloas(att) => AttestationRefOnDisk::Gloas(att),
            AttestationOnDisk::Izar(att) => AttestationRefOnDisk::Izar(att),
        }
    }
}

#[derive(Debug, Clone, Encode)]
#[ssz(enum_behaviour = "union")]
pub enum AttestationRefOnDisk<'a, E: EthSpec> {
    Base(&'a AttestationBase<E>),
    Electra(&'a AttestationElectra<E>),
    Gloas(&'a AttestationGloas<E>),
    Izar(&'a AttestationIzar<E>),
}

impl<E: EthSpec> From<Attestation<E>> for AttestationOnDisk<E> {
    fn from(attestation: Attestation<E>) -> Self {
        match attestation {
            Attestation::Base(attestation) => Self::Base(attestation),
            Attestation::Electra(attestation) => Self::Electra(attestation),
            Attestation::Gloas(attestation) => Self::Gloas(attestation),
            Attestation::Izar(attestation) => Self::Izar(attestation),
        }
    }
}

impl<E: EthSpec> From<AttestationOnDisk<E>> for Attestation<E> {
    fn from(attestation: AttestationOnDisk<E>) -> Self {
        match attestation {
            AttestationOnDisk::Base(attestation) => Self::Base(attestation),
            AttestationOnDisk::Electra(attestation) => Self::Electra(attestation),
            AttestationOnDisk::Gloas(attestation) => Self::Gloas(attestation),
            AttestationOnDisk::Izar(attestation) => Self::Izar(attestation),
        }
    }
}

impl<'a, E: EthSpec> From<AttestationRef<'a, E>> for AttestationRefOnDisk<'a, E> {
    fn from(attestation: AttestationRef<'a, E>) -> Self {
        match attestation {
            AttestationRef::Base(attestation) => Self::Base(attestation),
            AttestationRef::Electra(attestation) => Self::Electra(attestation),
            AttestationRef::Gloas(attestation) => Self::Gloas(attestation),
            AttestationRef::Izar(attestation) => Self::Izar(attestation),
        }
    }
}

impl<'a, E: EthSpec> From<AttestationRefOnDisk<'a, E>> for AttestationRef<'a, E> {
    fn from(attestation: AttestationRefOnDisk<'a, E>) -> Self {
        match attestation {
            AttestationRefOnDisk::Base(attestation) => Self::Base(attestation),
            AttestationRefOnDisk::Electra(attestation) => Self::Electra(attestation),
            AttestationRefOnDisk::Gloas(attestation) => Self::Gloas(attestation),
            AttestationRefOnDisk::Izar(attestation) => Self::Izar(attestation),
        }
    }
}

impl<'de, E: EthSpec> ContextDeserialize<'de, ForkName> for Attestation<E> {
    fn context_deserialize<D>(deserializer: D, context: ForkName) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        if context.izar_enabled() {
            AttestationIzar::<E>::deserialize(deserializer)
                .map_err(serde::de::Error::custom)
                .map(Attestation::Izar)
        } else if context.gloas_enabled() {
            AttestationGloas::<E>::deserialize(deserializer)
                .map_err(serde::de::Error::custom)
                .map(Attestation::Gloas)
        } else if context.electra_enabled() {
            AttestationElectra::<E>::deserialize(deserializer)
                .map_err(serde::de::Error::custom)
                .map(Attestation::Electra)
        } else {
            AttestationBase::<E>::deserialize(deserializer)
                .map_err(serde::de::Error::custom)
                .map(Attestation::Base)
        }
    }
}

/*
impl<'de, E: EthSpec> ContextDeserialize<'de, ForkName> for Vec<Attestation<E>> {
    fn context_deserialize<D>(
        deserializer: D,
        context: ForkName,
    ) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        if context.electra_enabled() {
            <Vec<AttestationElectra<E>>>::deserialize(deserializer)
                .map_err(serde::de::Error::custom)
                .map(|vec| vec.into_iter().map(Attestation::Electra).collect::<Vec<_>>())
        } else {
            <Vec<AttestationBase<E>>>::deserialize(deserializer)
                .map_err(serde::de::Error::custom)
                .map(|vec| vec.into_iter().map(Attestation::Base).collect::<Vec<_>>())
        }
    }
}
*/

#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
#[derive(Debug, Clone, Serialize, Deserialize, Decode, Encode, TreeHash, PartialEq)]
#[context_deserialize(ForkName)]
pub struct SingleAttestation {
    #[serde(with = "serde_utils::quoted_u64")]
    pub committee_index: u64,
    #[serde(with = "serde_utils::quoted_u64")]
    pub attester_index: u64,
    pub data: AttestationData,
    pub signature: AggregateSignature,
}

impl SingleAttestation {
    pub fn to_indexed<E: EthSpec>(
        &self,
        fork_name: ForkName,
    ) -> Result<IndexedAttestation<E>, ssz_types::Error> {
        if fork_name.gloas_enabled() {
            Ok(IndexedAttestation::Gloas(IndexedAttestationGloas {
                attesting_indices: vec![self.attester_index].try_into()?,
                data: self.data.clone(),
                signature: self.signature.clone(),
            }))
        } else if fork_name.electra_enabled() {
            Ok(IndexedAttestation::Electra(IndexedAttestationElectra {
                attesting_indices: vec![self.attester_index].try_into()?,
                data: self.data.clone(),
                signature: self.signature.clone(),
            }))
        } else {
            Ok(IndexedAttestation::Base(IndexedAttestationBase {
                attesting_indices: vec![self.attester_index].try_into()?,
                data: self.data.clone(),
                signature: self.signature.clone(),
            }))
        }
    }
}

/// The attestation of one validator with its XMSS signature, as broadcast on the attestation
/// subnets from Izar on. There are no aggregators: the proposer builds the attestations of its
/// block from these.
#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
#[derive(Debug, Clone, Serialize, Deserialize, Decode, Encode, TreeHash, PartialEq)]
#[context_deserialize(ForkName)]
pub struct SingleAttestationIzar {
    #[serde(with = "serde_utils::quoted_u64")]
    pub committee_index: u64,
    #[serde(with = "serde_utils::quoted_u64")]
    pub attester_index: u64,
    pub data: AttestationData,
    pub signature: XmssSignature,
}

impl SingleAttestationIzar {
    pub fn to_indexed<E: EthSpec>(&self) -> Result<IndexedAttestation<E>, ssz_types::Error> {
        Ok(IndexedAttestation::Izar(IndexedAttestationIzar {
            attesting_indices: vec![self.attester_index].try_into()?,
            data: self.data.clone(),
            signature: XmssSignatures::<E>::new(vec![self.signature.clone()])?,
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::*;

    mod single_attestation_izar {
        use super::*;
        ssz_and_tree_hash_tests!(SingleAttestationIzar);

        #[test]
        fn to_indexed() {
            let mut unstructured = crate::test_utils::test_unstructured();
            let single_attestation =
                <SingleAttestationIzar as arbitrary::Arbitrary>::arbitrary(&mut unstructured)
                    .unwrap();

            let IndexedAttestation::Izar(indexed_attestation) =
                single_attestation.to_indexed::<Spec>().unwrap()
            else {
                panic!("an Izar single attestation gives an Izar indexed attestation");
            };

            assert_eq!(
                indexed_attestation.attesting_indices.to_vec(),
                [single_attestation.attester_index]
            );
            assert_eq!(indexed_attestation.data, single_attestation.data);
            assert_eq!(
                indexed_attestation.signatures().collect::<Vec<_>>(),
                [&single_attestation.signature]
            );
        }
    }

    // Check the in-memory size of an `Attestation`, which is useful for reasoning about memory
    // and preventing regressions.
    //
    // This test will only pass with `blst`, if we run these tests with another
    // BLS library in future we will have to make it generic.
    #[test]
    fn size_of_base() {
        use std::mem::size_of;

        let aggregation_bits = size_of::<BitList<<Spec as EthSpec>::MaxValidatorsPerCommittee>>();
        let attestation_data = size_of::<AttestationData>();
        let signature = size_of::<AggregateSignature>();

        assert_eq!(aggregation_bits, 144);
        assert_eq!(attestation_data, 128);
        assert_eq!(signature, 288 + 16);

        let attestation_expected = aggregation_bits + attestation_data + signature;
        assert_eq!(attestation_expected, 576);
        assert_eq!(size_of::<AttestationBase<Spec>>(), attestation_expected);
    }

    #[test]
    fn size_of_electra() {
        use std::mem::size_of;

        let aggregation_bits = size_of::<BitList<<Spec as EthSpec>::MaxValidatorsPerSlot>>();
        let attestation_data = size_of::<AttestationData>();
        let committee_bits = size_of::<BitList<<Spec as EthSpec>::MaxCommitteesPerSlot>>();
        let signature = size_of::<AggregateSignature>();

        assert_eq!(aggregation_bits, 144);
        assert_eq!(committee_bits, 144);
        assert_eq!(attestation_data, 128);
        assert_eq!(signature, 288 + 16);

        let attestation_expected = aggregation_bits + committee_bits + attestation_data + signature;
        assert_eq!(attestation_expected, 720);
        assert_eq!(size_of::<AttestationElectra<Spec>>(), attestation_expected);
    }

    mod base {
        use super::*;
        ssz_and_tree_hash_tests!(AttestationBase<Spec>);
    }
    mod electra {
        use super::*;
        ssz_and_tree_hash_tests!(AttestationElectra<Spec>);
    }
    mod izar {
        use super::*;
        ssz_and_tree_hash_tests!(AttestationIzar<Spec>);

        #[test]
        fn json_gives_the_izar_variant() {
            let attestation = Attestation::<Spec>::Izar(AttestationIzar {
                aggregation_bits: ProgressiveBitList::with_capacity(4),
                data: AttestationData::default(),
                signature: XmssSignatures::<Spec>::new(vec![
                    XmssSignature::from(
                        [7; xmss::XMSS_SIGNATURE_BYTES_LEN]
                    );
                    2
                ])
                .unwrap(),
                committee_bits: BitVector::default(),
            });
            let json = serde_json::to_value(&attestation).unwrap();
            let signature_json = format!("0x{}", "07".repeat(xmss::XMSS_SIGNATURE_BYTES_LEN));
            assert_eq!(
                json["signature"],
                serde_json::json!([signature_json, signature_json])
            );

            // The fork picks the variant.
            assert_eq!(
                Attestation::context_deserialize(&json, ForkName::Izar).unwrap(),
                attestation
            );
            // Without a fork, the variants with a BLS signature are tried first and reject the
            // XMSS signatures.
            assert_eq!(
                serde_json::from_value::<Attestation<Spec>>(json).unwrap(),
                attestation
            );
        }
    }
}
