use crate::EthSpec;
use std::marker::PhantomData;

/// The payload timeliness committee of a slot, with possible duplicates.
///
/// It has `PTC_SIZE` members before Izar and `PTC_SIZE_IZAR` members from Izar on, so its length is
/// that of the state it was read from.
#[derive(Clone, Debug, PartialEq)]
pub struct PTC<E: EthSpec>(pub Vec<usize>, PhantomData<E>);

impl<E: EthSpec> PTC<E> {
    pub fn new(members: Vec<usize>) -> Self {
        Self(members, PhantomData)
    }
}

impl<'a, E: EthSpec> IntoIterator for &'a PTC<E> {
    type Item = &'a usize;
    type IntoIter = std::slice::Iter<'a, usize>;

    fn into_iter(self) -> Self::IntoIter {
        self.0.iter()
    }
}

impl<E: EthSpec> IntoIterator for PTC<E> {
    type Item = usize;
    type IntoIter = std::vec::IntoIter<usize>;

    fn into_iter(self) -> Self::IntoIter {
        self.0.into_iter()
    }
}
