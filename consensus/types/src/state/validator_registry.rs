use milhouse::{
    AnyList, AnyListIter, AnyListIterCow, AnyListMut, AnyListRef, Cow, ProgressiveList,
};
use std::collections::BTreeMap;
use tree_hash::TreeHash;

use crate::{
    BeaconStateError, EthSpec, Hash256, Validator, ValidatorIzar, ValidatorRecord,
    ValidatorRecordRef, ValidatorRecordRefMut,
};

type LegacyUpdates = BTreeMap<usize, Validator>;
type IzarUpdates = BTreeMap<usize, ValidatorIzar>;
pub type ValidatorsIzar = ProgressiveList<ValidatorIzar, IzarUpdates>;

#[derive(Debug, Clone)]
pub enum ValidatorsOwned<E: EthSpec> {
    Legacy(AnyList<Validator, E::ValidatorRegistryLimit, LegacyUpdates>),
    Izar(ValidatorsIzar),
}

impl<E: EthSpec> PartialEq for ValidatorsOwned<E> {
    fn eq(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::Legacy(left), Self::Legacy(right)) => left == right,
            (Self::Izar(left), Self::Izar(right)) => left == right,
            _ => false,
        }
    }
}

impl<E: EthSpec> ValidatorsOwned<E> {
    pub fn as_ref(&self) -> ValidatorsRef<'_, E> {
        match self {
            Self::Legacy(validators) => ValidatorsRef::Legacy(validators.as_ref()),
            Self::Izar(validators) => ValidatorsRef::Izar(validators),
        }
    }

    pub fn get(&self, index: usize) -> Option<ValidatorRecordRef<'_>> {
        self.as_ref().get(index)
    }

    pub fn len(&self) -> usize {
        self.as_ref().len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    pub fn iter(&self) -> ValidatorIter<'_> {
        self.as_ref().iter()
    }

    pub fn to_vec(&self) -> Vec<ValidatorRecord> {
        self.as_ref().to_vec()
    }
}

#[derive(Debug)]
pub enum ValidatorsRef<'a, E: EthSpec> {
    Legacy(AnyListRef<'a, Validator, E::ValidatorRegistryLimit, LegacyUpdates>),
    Izar(&'a ValidatorsIzar),
}

impl<E: EthSpec> Copy for ValidatorsRef<'_, E> {}

impl<E: EthSpec> Clone for ValidatorsRef<'_, E> {
    fn clone(&self) -> Self {
        *self
    }
}

impl<'a, E: EthSpec> ValidatorsRef<'a, E> {
    pub fn len(self) -> usize {
        match self {
            Self::Legacy(validators) => validators.len(),
            Self::Izar(validators) => validators.len(),
        }
    }

    pub fn is_empty(self) -> bool {
        self.len() == 0
    }

    pub fn get(self, index: usize) -> Option<ValidatorRecordRef<'a>> {
        match self {
            Self::Legacy(validators) => validators.get(index).map(ValidatorRecordRef::Base),
            Self::Izar(validators) => validators.get(index).map(ValidatorRecordRef::Izar),
        }
    }

    pub fn iter(self) -> ValidatorIter<'a> {
        match self {
            Self::Legacy(validators) => ValidatorIter::Legacy(validators.iter()),
            Self::Izar(validators) => {
                ValidatorIter::Izar(AnyListIter::Progressive(validators.iter()))
            }
        }
    }

    pub fn iter_from(self, index: usize) -> Result<ValidatorIter<'a>, BeaconStateError> {
        match self {
            Self::Legacy(validators) => Ok(ValidatorIter::Legacy(validators.iter_from(index)?)),
            Self::Izar(validators) => Ok(ValidatorIter::Izar(AnyListIter::Progressive(
                validators.iter_from(index)?,
            ))),
        }
    }

    pub fn has_pending_updates(self) -> bool {
        match self {
            Self::Legacy(validators) => validators.has_pending_updates(),
            Self::Izar(validators) => validators.has_pending_updates(),
        }
    }

    pub fn to_vec(self) -> Vec<ValidatorRecord> {
        self.iter().map(ValidatorRecordRef::cloned).collect()
    }

    pub fn to_owned_list(self) -> ValidatorsOwned<E> {
        match self {
            Self::Legacy(validators) => ValidatorsOwned::Legacy(validators.to_owned_list()),
            Self::Izar(validators) => ValidatorsOwned::Izar(validators.clone()),
        }
    }

    pub fn tree_hash_root(self) -> Hash256 {
        match self {
            Self::Legacy(validators) => validators.tree_hash_root(),
            Self::Izar(validators) => validators.tree_hash_root(),
        }
    }
}

impl<'a, E: EthSpec> IntoIterator for ValidatorsRef<'a, E> {
    type Item = ValidatorRecordRef<'a>;
    type IntoIter = ValidatorIter<'a>;

    fn into_iter(self) -> Self::IntoIter {
        self.iter()
    }
}

pub enum ValidatorIter<'a> {
    Legacy(AnyListIter<'a, Validator, LegacyUpdates>),
    Izar(AnyListIter<'a, ValidatorIzar, IzarUpdates>),
}

impl<'a> Iterator for ValidatorIter<'a> {
    type Item = ValidatorRecordRef<'a>;

    fn next(&mut self) -> Option<Self::Item> {
        match self {
            Self::Legacy(iter) => iter.next().map(ValidatorRecordRef::Base),
            Self::Izar(iter) => iter.next().map(ValidatorRecordRef::Izar),
        }
    }

    fn size_hint(&self) -> (usize, Option<usize>) {
        match self {
            Self::Legacy(iter) => iter.size_hint(),
            Self::Izar(iter) => iter.size_hint(),
        }
    }
}

impl ExactSizeIterator for ValidatorIter<'_> {}

pub enum ValidatorsMut<'a, E: EthSpec> {
    Legacy(AnyListMut<'a, Validator, E::ValidatorRegistryLimit, LegacyUpdates>),
    Izar(&'a mut ValidatorsIzar),
}

impl<'a, E: EthSpec> ValidatorsMut<'a, E> {
    pub fn as_ref(&self) -> ValidatorsRef<'_, E> {
        match self {
            Self::Legacy(validators) => ValidatorsRef::Legacy(validators.as_ref()),
            Self::Izar(validators) => ValidatorsRef::Izar(validators),
        }
    }

    pub fn len(&self) -> usize {
        self.as_ref().len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    pub fn get(&self, index: usize) -> Option<ValidatorRecordRef<'_>> {
        self.as_ref().get(index)
    }

    pub fn get_mut(&mut self, index: usize) -> Option<ValidatorRecordRefMut<'_>> {
        match self {
            Self::Legacy(validators) => validators.get_mut(index).map(ValidatorRecordRefMut::Base),
            Self::Izar(validators) => validators.get_mut(index).map(ValidatorRecordRefMut::Izar),
        }
    }

    pub fn into_get_mut(self, index: usize) -> Option<ValidatorRecordRefMut<'a>> {
        match self {
            Self::Legacy(validators) => validators
                .into_get_mut(index)
                .map(ValidatorRecordRefMut::Base),
            Self::Izar(validators) => validators.get_mut(index).map(ValidatorRecordRefMut::Izar),
        }
    }

    pub fn get_cow(&mut self, index: usize) -> Option<ValidatorCow<'_>> {
        match self {
            Self::Legacy(validators) => validators.get_cow(index).map(ValidatorCow::Legacy),
            Self::Izar(validators) => validators.get_cow(index).map(ValidatorCow::Izar),
        }
    }

    pub fn into_get_cow(self, index: usize) -> Option<ValidatorCow<'a>> {
        match self {
            Self::Legacy(validators) => validators.into_get_cow(index).map(ValidatorCow::Legacy),
            Self::Izar(validators) => validators.get_cow(index).map(ValidatorCow::Izar),
        }
    }

    pub fn push(&mut self, validator: impl Into<ValidatorRecord>) -> Result<(), BeaconStateError> {
        match (self, validator.into()) {
            (Self::Legacy(validators), ValidatorRecord::Base(validator)) => {
                Ok(validators.push(validator)?)
            }
            (Self::Izar(validators), ValidatorRecord::Izar(validator)) => {
                Ok(validators.push(validator)?)
            }
            _ => Err(BeaconStateError::IncorrectStateVariant),
        }
    }

    pub fn iter_cow(&mut self) -> ValidatorIterCow<'_> {
        match self {
            Self::Legacy(validators) => ValidatorIterCow::Legacy(validators.iter_cow()),
            Self::Izar(validators) => {
                ValidatorIterCow::Izar(AnyListIterCow::Progressive(validators.iter_cow()))
            }
        }
    }

    pub fn apply_updates(&mut self) -> Result<(), BeaconStateError> {
        match self {
            Self::Legacy(validators) => Ok(validators.apply_updates()?),
            Self::Izar(validators) => Ok(validators.apply_updates()?),
        }
    }
}

pub enum ValidatorCow<'a> {
    Legacy(Cow<'a, Validator>),
    Izar(Cow<'a, ValidatorIzar>),
}

impl<'a> ValidatorCow<'a> {
    pub fn as_ref(&self) -> ValidatorRecordRef<'_> {
        match self {
            Self::Legacy(cow) => ValidatorRecordRef::Base(cow),
            Self::Izar(cow) => ValidatorRecordRef::Izar(cow),
        }
    }

    pub fn into_mut(self) -> Result<ValidatorRecordRefMut<'a>, BeaconStateError> {
        match self {
            Self::Legacy(cow) => Ok(ValidatorRecordRefMut::Base(cow.into_mut()?)),
            Self::Izar(cow) => Ok(ValidatorRecordRefMut::Izar(cow.into_mut()?)),
        }
    }

    pub fn make_mut(&mut self) -> Result<ValidatorRecordRefMut<'_>, BeaconStateError> {
        match self {
            Self::Legacy(cow) => Ok(ValidatorRecordRefMut::Base(cow.make_mut()?)),
            Self::Izar(cow) => Ok(ValidatorRecordRefMut::Izar(cow.make_mut()?)),
        }
    }
}

pub enum ValidatorIterCow<'a> {
    Legacy(AnyListIterCow<'a, Validator, LegacyUpdates>),
    Izar(AnyListIterCow<'a, ValidatorIzar, IzarUpdates>),
}

impl ValidatorIterCow<'_> {
    pub fn next_cow(&mut self) -> Option<(usize, ValidatorCow<'_>)> {
        match self {
            Self::Legacy(iter) => iter
                .next_cow()
                .map(|(index, validator)| (index, ValidatorCow::Legacy(validator))),
            Self::Izar(iter) => iter
                .next_cow()
                .map(|(index, validator)| (index, ValidatorCow::Izar(validator))),
        }
    }
}
