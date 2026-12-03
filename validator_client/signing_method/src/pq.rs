//! Identity and seed material of a validator that holds only post-quantum keys.

use bls::PublicKeyBytes;
use eth2_keystore::{PqAccountPath, PqAccountSeed, PqError, PqKeystore, PqRole};
use std::fmt;
use types::{
    XmssPublicKey, compute_deposit_pubkey, encode_deposit_pubkey, is_legacy_deposit_pubkey,
};
use zeroize::Zeroizing;

/// The seeds the leanXMSS and VRF workers consume.
///
/// The fields are zeroized on drop and never formatted.
pub struct PqSeeds {
    xmss: Zeroizing<[u8; 32]>,
    vrf: Option<Zeroizing<[u8; 32]>>,
}

impl PqSeeds {
    /// `vrf` is `None` for a role without a VRF tree.
    pub fn new(xmss: Zeroizing<[u8; 32]>, vrf: Option<Zeroizing<[u8; 32]>>) -> Self {
        Self { xmss, vrf }
    }

    /// Expand the seeds of a validator from its ERC-8517 account seed.
    pub fn from_validator_account_seed(seed: &PqAccountSeed) -> Result<Self, PqError> {
        Ok(Self {
            xmss: seed.xmss_seed()?,
            vrf: Some(seed.vrf_seed()?),
        })
    }

    pub fn xmss_seed(&self) -> &[u8; 32] {
        &self.xmss
    }

    pub fn vrf_seed(&self) -> Option<&[u8; 32]> {
        self.vrf.as_deref()
    }
}

impl fmt::Debug for PqSeeds {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("PqSeeds(<redacted>)")
    }
}

#[derive(Debug, PartialEq)]
pub enum PqIdentityError {
    /// The keystore's path names another network.
    WrongNetwork { keystore: u64, network: u64 },
    /// The keystore's path names a role other than validator.
    NotAValidator(PqRole),
    /// The leanXMSS key generated from the decrypted seed is not the keystore's public key.
    PublicKeyMismatch {
        keystore: XmssPublicKey,
        derived: XmssPublicKey,
    },
    /// The 48-byte key is not the encoding of an XMSS identity.
    NotAPqStoreKey,
}

impl fmt::Display for PqIdentityError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::WrongNetwork { keystore, network } => write!(
                f,
                "keystore path is for chain ID {keystore}, this network's DEPOSIT_CHAIN_ID is {network}"
            ),
            Self::NotAValidator(role) => {
                write!(f, "keystore path has role {role:?}, expected a validator")
            }
            Self::PublicKeyMismatch { keystore, derived } => write!(
                f,
                "keystore public key {keystore} is not the key {derived} generated from its seed"
            ),
            Self::NotAPqStoreKey => f.write_str("not the store key of an XMSS identity"),
        }
    }
}

/// The public identity of a validator loaded from an ERC-8519 keystore.
///
/// The validator client's stores (initialized validators, duties, slashing protection,
/// doppelganger, PQ work queues) are keyed by 48 bytes. This type owns the only conversion from
/// an XMSS identity to such a key, [`Self::store_key`]. No BLS key exists for such a validator and
/// none is derived.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct PqValidatorIdentity {
    xmss_public_key: XmssPublicKey,
    path: Option<PqAccountPath>,
}

impl PqValidatorIdentity {
    pub fn new(xmss_public_key: XmssPublicKey, path: Option<PqAccountPath>) -> Self {
        Self {
            xmss_public_key,
            path,
        }
    }

    /// The identity a keystore claims. Its public key is unverified until
    /// [`Self::check_derived_public_key`] has passed.
    pub fn from_keystore(keystore: &PqKeystore) -> Self {
        Self::new(XmssPublicKey::from(*keystore.pubkey()), keystore.path())
    }

    pub fn xmss_public_key(&self) -> XmssPublicKey {
        self.xmss_public_key
    }

    /// The ERC-8517 path, if the keystore records one. `None` for a valid pathless keystore.
    pub fn path(&self) -> Option<PqAccountPath> {
        self.path
    }

    /// The account index of the ERC-8517 path. It indexes the artifacts generated from one
    /// mnemonic, network and role, and is not a validator index.
    pub fn account_index(&self) -> Option<u32> {
        self.path.map(|path| path.account())
    }

    /// The key under which byte-keyed stores hold this validator: the 48-byte deposit encoding of
    /// the XMSS public key, sixteen zero bytes followed by the key.
    ///
    /// A compressed BLS public key always has its top bit set, so this value never equals the
    /// key of a BLS validator.
    pub fn store_key(&self) -> PublicKeyBytes {
        Self::store_key_of(self.xmss_public_key)
    }

    pub fn store_key_of(xmss_public_key: XmssPublicKey) -> PublicKeyBytes {
        // The encoding is 48 bytes by construction, so deserialization cannot fail. Should the
        // encoding ever change, the empty key matches no validator.
        encode_deposit_pubkey(xmss_public_key).unwrap_or_else(|_| PublicKeyBytes::empty())
    }

    /// The XMSS public key a store key encodes, or an error for any other 48 bytes.
    pub fn xmss_public_key_of_store_key(
        store_key: &PublicKeyBytes,
    ) -> Result<XmssPublicKey, PqIdentityError> {
        if is_legacy_deposit_pubkey(store_key) || *store_key == PublicKeyBytes::empty() {
            return Err(PqIdentityError::NotAPqStoreKey);
        }
        Ok(compute_deposit_pubkey(store_key))
    }

    /// Refuse a keystore whose recorded path is for another network or role.
    ///
    /// A pathless keystore records neither and passes. Its network binding then rests on the
    /// registry and public key checks alone.
    pub fn check_network(&self, deposit_chain_id: u64) -> Result<(), PqIdentityError> {
        let Some(path) = self.path else {
            return Ok(());
        };
        if path.chain_id() != deposit_chain_id {
            return Err(PqIdentityError::WrongNetwork {
                keystore: path.chain_id(),
                network: deposit_chain_id,
            });
        }
        if path.role() != PqRole::Validator {
            return Err(PqIdentityError::NotAValidator(path.role()));
        }
        Ok(())
    }

    /// The loading check of ERC-8519: the key generated from the decrypted seed must be the
    /// keystore's public key.
    pub fn check_derived_public_key(&self, derived: XmssPublicKey) -> Result<(), PqIdentityError> {
        if derived != self.xmss_public_key {
            return Err(PqIdentityError::PublicKeyMismatch {
                keystore: self.xmss_public_key,
                derived,
            });
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn identity(path: Option<&str>) -> PqValidatorIdentity {
        PqValidatorIdentity::new(
            XmssPublicKey::from([0xab; 32]),
            path.map(|path| path.parse().unwrap()),
        )
    }

    #[test]
    fn store_key_is_the_deposit_encoding_and_round_trips() {
        let identity = identity(None);
        let key = identity.store_key();
        assert_eq!(key.as_serialized()[..16], [0; 16]);
        assert_eq!(key.as_serialized()[16..], [0xab; 32]);
        assert_eq!(
            PqValidatorIdentity::xmss_public_key_of_store_key(&key),
            Ok(identity.xmss_public_key())
        );
        // A compressed BLS key sets the top bit of its first byte and is never a store key.
        let mut bls = [0x11; 48];
        bls[0] = 0x8f;
        assert_eq!(
            PqValidatorIdentity::xmss_public_key_of_store_key(
                &PublicKeyBytes::deserialize(&bls).unwrap()
            ),
            Err(PqIdentityError::NotAPqStoreKey)
        );
        assert_eq!(
            PqValidatorIdentity::xmss_public_key_of_store_key(&PublicKeyBytes::empty()),
            Err(PqIdentityError::NotAPqStoreKey)
        );
    }

    #[test]
    fn network_and_role_follow_the_recorded_path() {
        let validator = identity(Some("m/5326/3600/3151908/0/7"));
        assert_eq!(validator.account_index(), Some(7));
        assert_eq!(validator.check_network(3_151_908), Ok(()));
        assert_eq!(
            validator.check_network(1),
            Err(PqIdentityError::WrongNetwork {
                keystore: 3_151_908,
                network: 1
            })
        );
        assert_eq!(
            identity(Some("m/5326/3600/3151908/1/7")).check_network(3_151_908),
            Err(PqIdentityError::NotAValidator(PqRole::Builder))
        );
        let pathless = identity(None);
        assert_eq!(pathless.account_index(), None);
        assert_eq!(pathless.check_network(1), Ok(()));
    }

    #[test]
    fn derived_public_key_must_match() {
        let identity = identity(None);
        assert_eq!(
            identity.check_derived_public_key(XmssPublicKey::from([0xab; 32])),
            Ok(())
        );
        assert!(matches!(
            identity.check_derived_public_key(XmssPublicKey::from([0xac; 32])),
            Err(PqIdentityError::PublicKeyMismatch { .. })
        ));
    }

    #[test]
    fn seeds_are_not_formatted() {
        let seeds =
            PqSeeds::from_validator_account_seed(&PqAccountSeed::from_bytes([7; 32])).unwrap();
        assert_eq!(format!("{seeds:?}"), "PqSeeds(<redacted>)");
        assert!(seeds.vrf_seed().is_some());
        assert_ne!(seeds.vrf_seed().unwrap(), seeds.xmss_seed());
    }
}
