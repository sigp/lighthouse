use crate::EthSpec;
use std::marker::PhantomData;

#[derive(Clone, Debug, PartialEq)]
pub struct PTC<E: EthSpec>(pub Vec<usize>, PhantomData<E>);

impl<E: EthSpec> PTC<E> {
    pub(crate) fn new(indices: Vec<usize>) -> Self {
        Self(indices, PhantomData)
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
