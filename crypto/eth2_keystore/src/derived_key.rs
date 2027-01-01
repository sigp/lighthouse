use crate::keystore::DKLEN;
use zeroize::Zeroize;

/// Provides wrapper around `[u8; N]` that implements `Zeroize`.
#[derive(Zeroize)]
#[zeroize(drop)]
pub struct DerivedKey<const N: usize = { DKLEN as usize }>([u8; N]);

impl<const N: usize> DerivedKey<N> {
    /// Instantiates `Self` with an all-zeros byte array.
    pub fn zero() -> Self {
        Self([0; N])
    }

    /// Returns a mutable reference to the underlying byte array.
    pub fn as_mut_bytes(&mut self) -> &mut [u8] {
        &mut self.0
    }

    /// Returns a reference to the underlying byte array.
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}
