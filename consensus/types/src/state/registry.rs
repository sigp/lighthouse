//! Views over the validator and builder registries of a `BeaconState`.
//!
//! The validator registry is a `List<Validator>` before Gloas, a `ProgressiveList<Validator>`
//! in Gloas and Heze, and a `ProgressiveList<ValidatorIzar>` from Izar on, where the validator
//! container has other encodings (see [`ValidatorIzar`]). The builder registry likewise holds
//! [`Builder`]s before Izar and [`BuilderIzar`]s from Izar on.
//!
//! The views here give all of them one interface in terms of `Validator` and `Builder`, with
//! the methods of milhouse's `AnyListRef`, `AnyListMut` and `AnyList`, which serve the lists
//! that only differ between `List` and `ProgressiveList`. A `ValidatorIzar` dereferences to the
//! `Validator` it wraps, so no view copies or converts an element to hand out a reference.

use std::collections::BTreeMap;
use std::ops::Deref;

use milhouse::{
    Cow, Error, List, ProgressiveList,
    interface_iter::{InterfaceIter, InterfaceIterCow},
    progressive_list::{ProgressiveListIter, ProgressiveListIterCow},
};
use tree_hash::TreeHash;

use crate::{
    builder::{Builder, BuilderIzar},
    core::EthSpec,
    validator::{Validator, ValidatorIzar},
};

/// The validator registry before Gloas.
pub type Validators<E> =
    List<Validator, <E as EthSpec>::ValidatorRegistryLimit, BTreeMap<usize, Validator>>;
/// The validator registry in Gloas and Heze (EIP-7688).
pub type ValidatorsGloas = ProgressiveList<Validator, BTreeMap<usize, Validator>>;
/// The validator registry from Izar on.
pub type ValidatorsIzar = ProgressiveList<ValidatorIzar, BTreeMap<usize, ValidatorIzar>>;

/// The builder registry in Gloas and Heze.
pub type BuildersGloas = ProgressiveList<Builder>;
/// The builder registry from Izar on.
pub type BuildersIzar = ProgressiveList<BuilderIzar>;

/// Immutable view over the validator registry of any fork.
///
/// Methods take `self` by value (the view is `Copy`) and return data tied to the underlying
/// borrow `'a`, so views can be used as temporaries, e.g. `state.validators().iter()`.
#[derive(Debug)]
pub enum ValidatorsRef<'a, E: EthSpec> {
    Basic(&'a Validators<E>),
    Progressive(&'a ValidatorsGloas),
    ProgressiveIzar(&'a ValidatorsIzar),
}

impl<E: EthSpec> Clone for ValidatorsRef<'_, E> {
    fn clone(&self) -> Self {
        *self
    }
}

impl<E: EthSpec> Copy for ValidatorsRef<'_, E> {}

impl<'a, E: EthSpec> ValidatorsRef<'a, E> {
    pub fn len(self) -> usize {
        match self {
            Self::Basic(list) => list.len(),
            Self::Progressive(list) => list.len(),
            Self::ProgressiveIzar(list) => list.len(),
        }
    }

    pub fn is_empty(self) -> bool {
        self.len() == 0
    }

    pub fn get(self, index: usize) -> Option<&'a Validator> {
        match self {
            Self::Basic(list) => list.get(index),
            Self::Progressive(list) => list.get(index),
            Self::ProgressiveIzar(list) => list.get(index).map(Deref::deref),
        }
    }

    pub fn iter(self) -> ValidatorsIter<'a> {
        match self {
            Self::Basic(list) => ValidatorsIter::Basic(list.iter()),
            Self::Progressive(list) => ValidatorsIter::Progressive(list.iter()),
            Self::ProgressiveIzar(list) => ValidatorsIter::ProgressiveIzar(list.iter()),
        }
    }

    pub fn iter_from(self, index: usize) -> Result<ValidatorsIter<'a>, Error> {
        match self {
            Self::Basic(list) => list.iter_from(index).map(ValidatorsIter::Basic),
            Self::Progressive(list) => list.iter_from(index).map(ValidatorsIter::Progressive),
            Self::ProgressiveIzar(list) => {
                list.iter_from(index).map(ValidatorsIter::ProgressiveIzar)
            }
        }
    }

    pub fn has_pending_updates(self) -> bool {
        match self {
            Self::Basic(list) => list.has_pending_updates(),
            Self::Progressive(list) => list.has_pending_updates(),
            Self::ProgressiveIzar(list) => list.has_pending_updates(),
        }
    }

    pub fn to_vec(self) -> Vec<Validator> {
        self.iter().cloned().collect()
    }

    /// Clone the underlying list into an owned `ValidatorsOwned`.
    pub fn to_owned_list(self) -> ValidatorsOwned<E> {
        match self {
            Self::Basic(list) => ValidatorsOwned::Basic(list.clone()),
            Self::Progressive(list) => ValidatorsOwned::Progressive(list.clone()),
            Self::ProgressiveIzar(list) => ValidatorsOwned::ProgressiveIzar(list.clone()),
        }
    }

    /// Compute the tree hash root of the underlying list, with the validator container of its
    /// fork.
    ///
    /// NOTE: like `List`/`ProgressiveList`, this is only valid once pending updates have been
    /// applied.
    pub fn tree_hash_root(self) -> tree_hash::Hash256 {
        match self {
            Self::Basic(list) => list.tree_hash_root(),
            Self::Progressive(list) => list.tree_hash_root(),
            Self::ProgressiveIzar(list) => list.tree_hash_root(),
        }
    }
}

impl<'a, E: EthSpec> IntoIterator for ValidatorsRef<'a, E> {
    type Item = &'a Validator;
    type IntoIter = ValidatorsIter<'a>;

    fn into_iter(self) -> Self::IntoIter {
        self.iter()
    }
}

/// Mutable view over the validator registry of any fork.
#[derive(Debug)]
pub enum ValidatorsMut<'a, E: EthSpec> {
    Basic(&'a mut Validators<E>),
    Progressive(&'a mut ValidatorsGloas),
    ProgressiveIzar(&'a mut ValidatorsIzar),
}

impl<'a, E: EthSpec> ValidatorsMut<'a, E> {
    pub fn as_ref(&self) -> ValidatorsRef<'_, E> {
        match self {
            Self::Basic(list) => ValidatorsRef::Basic(list),
            Self::Progressive(list) => ValidatorsRef::Progressive(list),
            Self::ProgressiveIzar(list) => ValidatorsRef::ProgressiveIzar(list),
        }
    }

    pub fn len(&self) -> usize {
        self.as_ref().len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    pub fn get(&self, index: usize) -> Option<&Validator> {
        self.as_ref().get(index)
    }

    pub fn get_mut(&mut self, index: usize) -> Option<&mut Validator> {
        match self {
            Self::Basic(list) => list.get_mut(index),
            Self::Progressive(list) => list.get_mut(index),
            Self::ProgressiveIzar(list) => list.get_mut(index).map(|validator| &mut **validator),
        }
    }

    pub fn get_cow(&mut self, index: usize) -> Option<ValidatorCow<'_>> {
        match self {
            Self::Basic(list) => list.get_cow(index).map(ValidatorCow::Validator),
            Self::Progressive(list) => list.get_cow(index).map(ValidatorCow::Validator),
            Self::ProgressiveIzar(list) => list.get_cow(index).map(ValidatorCow::Izar),
        }
    }

    /// Appends `validator`. From Izar on its `pubkey` must be the name of an XMSS key, see
    /// [`ValidatorIzar`].
    pub fn push(&mut self, validator: Validator) -> Result<(), Error> {
        match self {
            Self::Basic(list) => list.push(validator),
            Self::Progressive(list) => list.push(validator),
            Self::ProgressiveIzar(list) => list.push(ValidatorIzar::from(validator)),
        }
    }

    pub fn apply_updates(&mut self) -> Result<(), Error> {
        match self {
            Self::Basic(list) => list.apply_updates(),
            Self::Progressive(list) => list.apply_updates(),
            Self::ProgressiveIzar(list) => list.apply_updates(),
        }
    }

    pub fn has_pending_updates(&self) -> bool {
        self.as_ref().has_pending_updates()
    }

    pub fn pop_front(&mut self, n: usize) -> Result<(), Error> {
        match self {
            Self::Basic(list) => list.pop_front(n),
            Self::Progressive(list) => list.pop_front(n),
            Self::ProgressiveIzar(list) => list.pop_front(n),
        }
    }

    pub fn iter_cow(&mut self) -> ValidatorsIterCow<'_> {
        match self {
            Self::Basic(list) => ValidatorsIterCow::Basic(list.iter_cow()),
            Self::Progressive(list) => ValidatorsIterCow::Progressive(list.iter_cow()),
            Self::ProgressiveIzar(list) => ValidatorsIterCow::ProgressiveIzar(list.iter_cow()),
        }
    }

    /// Consume the view and return a mutable reference to the validator at `index`.
    pub fn into_get_mut(self, index: usize) -> Option<&'a mut Validator> {
        match self {
            Self::Basic(list) => list.get_mut(index),
            Self::Progressive(list) => list.get_mut(index),
            Self::ProgressiveIzar(list) => list.get_mut(index).map(|validator| &mut **validator),
        }
    }

    /// Consume the view and return a CoW reference to the validator at `index`.
    pub fn into_get_cow(self, index: usize) -> Option<ValidatorCow<'a>> {
        match self {
            Self::Basic(list) => list.get_cow(index).map(ValidatorCow::Validator),
            Self::Progressive(list) => list.get_cow(index).map(ValidatorCow::Validator),
            Self::ProgressiveIzar(list) => list.get_cow(index).map(ValidatorCow::Izar),
        }
    }
}

/// The validator registry of any fork, owned.
#[derive(Debug, Clone, PartialEq)]
pub enum ValidatorsOwned<E: EthSpec> {
    Basic(Validators<E>),
    Progressive(ValidatorsGloas),
    ProgressiveIzar(ValidatorsIzar),
}

impl<E: EthSpec> ValidatorsOwned<E> {
    pub fn as_ref(&self) -> ValidatorsRef<'_, E> {
        match self {
            Self::Basic(list) => ValidatorsRef::Basic(list),
            Self::Progressive(list) => ValidatorsRef::Progressive(list),
            Self::ProgressiveIzar(list) => ValidatorsRef::ProgressiveIzar(list),
        }
    }

    pub fn as_mut(&mut self) -> ValidatorsMut<'_, E> {
        match self {
            Self::Basic(list) => ValidatorsMut::Basic(list),
            Self::Progressive(list) => ValidatorsMut::Progressive(list),
            Self::ProgressiveIzar(list) => ValidatorsMut::ProgressiveIzar(list),
        }
    }

    pub fn len(&self) -> usize {
        self.as_ref().len()
    }

    pub fn is_empty(&self) -> bool {
        self.as_ref().is_empty()
    }

    pub fn get(&self, index: usize) -> Option<&Validator> {
        self.as_ref().get(index)
    }

    pub fn iter(&self) -> ValidatorsIter<'_> {
        self.as_ref().iter()
    }

    pub fn iter_from(&self, index: usize) -> Result<ValidatorsIter<'_>, Error> {
        self.as_ref().iter_from(index)
    }

    pub fn has_pending_updates(&self) -> bool {
        self.as_ref().has_pending_updates()
    }

    pub fn to_vec(&self) -> Vec<Validator> {
        self.as_ref().to_vec()
    }
}

impl<E: EthSpec> From<Validators<E>> for ValidatorsOwned<E> {
    fn from(list: Validators<E>) -> Self {
        Self::Basic(list)
    }
}

impl<E: EthSpec> From<ValidatorsGloas> for ValidatorsOwned<E> {
    fn from(list: ValidatorsGloas) -> Self {
        Self::Progressive(list)
    }
}

impl<E: EthSpec> From<ValidatorsIzar> for ValidatorsOwned<E> {
    fn from(list: ValidatorsIzar) -> Self {
        Self::ProgressiveIzar(list)
    }
}

/// Iterator over the validator registry of any fork.
#[derive(Debug)]
pub enum ValidatorsIter<'a> {
    Basic(InterfaceIter<'a, Validator, BTreeMap<usize, Validator>>),
    Progressive(ProgressiveListIter<'a, Validator, BTreeMap<usize, Validator>>),
    ProgressiveIzar(ProgressiveListIter<'a, ValidatorIzar, BTreeMap<usize, ValidatorIzar>>),
}

impl<'a> Iterator for ValidatorsIter<'a> {
    type Item = &'a Validator;

    fn next(&mut self) -> Option<&'a Validator> {
        match self {
            Self::Basic(iter) => iter.next(),
            Self::Progressive(iter) => iter.next(),
            Self::ProgressiveIzar(iter) => iter.next().map(Deref::deref),
        }
    }

    fn size_hint(&self) -> (usize, Option<usize>) {
        match self {
            Self::Basic(iter) => iter.size_hint(),
            Self::Progressive(iter) => iter.size_hint(),
            Self::ProgressiveIzar(iter) => iter.size_hint(),
        }
    }
}

impl ExactSizeIterator for ValidatorsIter<'_> {}

/// Copy-on-write iterator over the validator registry of any fork.
#[derive(Debug)]
pub enum ValidatorsIterCow<'a> {
    Basic(InterfaceIterCow<'a, Validator, BTreeMap<usize, Validator>>),
    Progressive(ProgressiveListIterCow<'a, Validator, BTreeMap<usize, Validator>>),
    ProgressiveIzar(ProgressiveListIterCow<'a, ValidatorIzar, BTreeMap<usize, ValidatorIzar>>),
}

impl ValidatorsIterCow<'_> {
    pub fn next_cow(&mut self) -> Option<(usize, ValidatorCow<'_>)> {
        match self {
            Self::Basic(iter) => iter
                .next_cow()
                .map(|(index, cow)| (index, ValidatorCow::Validator(cow))),
            Self::Progressive(iter) => iter
                .next_cow()
                .map(|(index, cow)| (index, ValidatorCow::Validator(cow))),
            Self::ProgressiveIzar(iter) => iter
                .next_cow()
                .map(|(index, cow)| (index, ValidatorCow::Izar(cow))),
        }
    }
}

/// A copy-on-write reference to a validator of the registry of any fork: milhouse's `Cow`,
/// which the registry of Izar has for `ValidatorIzar` rather than `Validator`.
///
/// The validator is copied into the pending updates of its list when it is first made mutable.
pub enum ValidatorCow<'a> {
    Validator(Cow<'a, Validator>),
    Izar(Cow<'a, ValidatorIzar>),
}

impl Deref for ValidatorCow<'_> {
    type Target = Validator;

    fn deref(&self) -> &Validator {
        match self {
            Self::Validator(cow) => cow,
            Self::Izar(cow) => cow,
        }
    }
}

impl<'a> ValidatorCow<'a> {
    pub fn into_mut(self) -> Result<&'a mut Validator, Error> {
        match self {
            Self::Validator(cow) => cow.into_mut(),
            Self::Izar(cow) => cow.into_mut().map(|validator| &mut **validator),
        }
    }

    pub fn make_mut(&mut self) -> Result<&mut Validator, Error> {
        match self {
            Self::Validator(cow) => cow.make_mut(),
            Self::Izar(cow) => cow.make_mut().map(|validator| &mut **validator),
        }
    }
}

/// Immutable view over the builder registry of Gloas, Heze or Izar.
#[derive(Debug, Clone, Copy)]
pub enum BuildersRef<'a> {
    Progressive(&'a BuildersGloas),
    ProgressiveIzar(&'a BuildersIzar),
}

impl<'a> BuildersRef<'a> {
    pub fn len(self) -> usize {
        match self {
            Self::Progressive(list) => list.len(),
            Self::ProgressiveIzar(list) => list.len(),
        }
    }

    pub fn is_empty(self) -> bool {
        self.len() == 0
    }

    pub fn get(self, index: usize) -> Option<&'a Builder> {
        match self {
            Self::Progressive(list) => list.get(index),
            Self::ProgressiveIzar(list) => list.get(index).map(Deref::deref),
        }
    }

    pub fn iter(self) -> BuildersIter<'a> {
        match self {
            Self::Progressive(list) => BuildersIter::Progressive(list.iter()),
            Self::ProgressiveIzar(list) => BuildersIter::ProgressiveIzar(list.iter()),
        }
    }

    pub fn to_vec(self) -> Vec<Builder> {
        self.iter().cloned().collect()
    }

    /// Compute the tree hash root of the underlying list, with the builder container of its
    /// fork. Only valid once pending updates have been applied.
    pub fn tree_hash_root(self) -> tree_hash::Hash256 {
        match self {
            Self::Progressive(list) => list.tree_hash_root(),
            Self::ProgressiveIzar(list) => list.tree_hash_root(),
        }
    }
}

impl<'a> IntoIterator for BuildersRef<'a> {
    type Item = &'a Builder;
    type IntoIter = BuildersIter<'a>;

    fn into_iter(self) -> Self::IntoIter {
        self.iter()
    }
}

/// Mutable view over the builder registry of Gloas, Heze or Izar.
#[derive(Debug)]
pub enum BuildersMut<'a> {
    Progressive(&'a mut BuildersGloas),
    ProgressiveIzar(&'a mut BuildersIzar),
}

impl<'a> BuildersMut<'a> {
    pub fn as_ref(&self) -> BuildersRef<'_> {
        match self {
            Self::Progressive(list) => BuildersRef::Progressive(list),
            Self::ProgressiveIzar(list) => BuildersRef::ProgressiveIzar(list),
        }
    }

    pub fn len(&self) -> usize {
        self.as_ref().len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    pub fn get(&self, index: usize) -> Option<&Builder> {
        self.as_ref().get(index)
    }

    pub fn get_mut(&mut self, index: usize) -> Option<&mut Builder> {
        match self {
            Self::Progressive(list) => list.get_mut(index),
            Self::ProgressiveIzar(list) => list.get_mut(index).map(|builder| &mut **builder),
        }
    }

    /// Consume the view and return a mutable reference to the builder at `index`.
    pub fn into_get_mut(self, index: usize) -> Option<&'a mut Builder> {
        match self {
            Self::Progressive(list) => list.get_mut(index),
            Self::ProgressiveIzar(list) => list.get_mut(index).map(|builder| &mut **builder),
        }
    }

    /// Appends `builder`. From Izar on its `pubkey` must be the name of an XMSS key, see
    /// [`BuilderIzar`].
    pub fn push(&mut self, builder: Builder) -> Result<(), Error> {
        match self {
            Self::Progressive(list) => list.push(builder),
            Self::ProgressiveIzar(list) => list.push(BuilderIzar::from(builder)),
        }
    }
}

/// Iterator over the builder registry of Gloas, Heze or Izar.
#[derive(Debug)]
pub enum BuildersIter<'a> {
    Progressive(<&'a BuildersGloas as IntoIterator>::IntoIter),
    ProgressiveIzar(<&'a BuildersIzar as IntoIterator>::IntoIter),
}

impl<'a> Iterator for BuildersIter<'a> {
    type Item = &'a Builder;

    fn next(&mut self) -> Option<&'a Builder> {
        match self {
            Self::Progressive(iter) => iter.next(),
            Self::ProgressiveIzar(iter) => iter.next().map(Deref::deref),
        }
    }

    fn size_hint(&self) -> (usize, Option<usize>) {
        match self {
            Self::Progressive(iter) => iter.size_hint(),
            Self::ProgressiveIzar(iter) => iter.size_hint(),
        }
    }
}

impl ExactSizeIterator for BuildersIter<'_> {}
