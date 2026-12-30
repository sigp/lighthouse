//! The secrets of a post-quantum validator, as specified by ERC-8517.

use crate::derived_key::hkdf_expand;
use ring::hkdf::{HKDF_SHA256, Prk};
use zeroize::{Zeroize, Zeroizing};

/// The secret of one validator on one network.
#[derive(Zeroize)]
#[zeroize(drop)]
pub struct PqAccountSeed([u8; 32]);

impl PqAccountSeed {
    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    pub fn as_mut_bytes(&mut self) -> &mut [u8; 32] {
        &mut self.0
    }

    /// The seed of the leanXMSS key.
    pub fn xmss_seed(&self) -> Zeroizing<[u8; 32]> {
        self.expand(b"leanXMSS key")
    }

    /// The seed of the validator VRF tree.
    pub fn vrf_seed(&self) -> Zeroizing<[u8; 32]> {
        self.expand(b"VRF key")
    }

    fn expand(&self, label: &[u8]) -> Zeroizing<[u8; 32]> {
        let prk = Prk::new_less_safe(HKDF_SHA256, &self.0);
        let mut seed = Zeroizing::new([0; 32]);
        seed.copy_from_slice(hkdf_expand(prk, label, 32).as_bytes());
        seed
    }
}
