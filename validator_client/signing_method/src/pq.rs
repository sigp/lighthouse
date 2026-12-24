//! The post-quantum keys of a validator: the identity and the seeds that an ERC-8519 keystore
//! gives, and the signer that they expand to.
//!
//! A [`PqSigner`] holds the leanXMSS key, which signs every message of the validator from the Pq
//! fork on, and the VRF tree, which gives the RANDAO reveals of its blocks. Both are local: no
//! remote signer holds post-quantum keys.

use crate::Error;
use bls::PublicKeyBytes;
use eth2_keystore::{PqAccountPath, PqAccountSeed, PqError, PqKeystore, PqRole};
use std::fmt;
use std::ops::RangeInclusive;
use std::sync::OnceLock;
use types::{
    Bytes40, Hash256, Slot, VrfProof, VrfRoot, XmssPublicKey, XmssSignature, xmss_deposit_pubkey,
    xmss_sign,
};
use xmss::{LeafIndex, XmssSecretKey};
use zeroize::Zeroizing;

/// The seeds that the leanXMSS key and the VRF tree of a validator are expanded from.
///
/// The fields are zeroized on drop and never formatted.
pub struct PqSeeds {
    xmss: Zeroizing<[u8; 32]>,
    vrf: Zeroizing<[u8; 32]>,
}

impl PqSeeds {
    pub fn new(xmss: Zeroizing<[u8; 32]>, vrf: Zeroizing<[u8; 32]>) -> Self {
        Self { xmss, vrf }
    }

    /// Expand the seeds of a validator from its ERC-8517 account seed.
    pub fn from_validator_account_seed(seed: &PqAccountSeed) -> Result<Self, PqError> {
        Ok(Self {
            xmss: seed.xmss_seed()?,
            vrf: seed.vrf_seed()?,
        })
    }

    pub fn xmss_seed(&self) -> &[u8; 32] {
        &self.xmss
    }

    pub fn vrf_seed(&self) -> &[u8; 32] {
        &self.vrf
    }
}

impl fmt::Debug for PqSeeds {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("PqSeeds(<redacted>)")
    }
}

#[derive(Debug, Clone, PartialEq)]
pub enum PqIdentityError {
    /// The keystore's path names another network.
    WrongNetwork { keystore: u64, network: u64 },
    /// The keystore's path names a role other than validator.
    NotAValidator(PqRole),
    /// The leanXMSS key generated from the seed is not the public key that the keystore names.
    PublicKeyMismatch {
        keystore: XmssPublicKey,
        derived: XmssPublicKey,
    },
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
        }
    }
}

/// The leanXMSS public key that an ERC-8519 keystore names, and the ERC-8517 path it records.
///
/// The public key is a claim until [`Self::check_derived_public_key`] has passed for the key
/// generated from the keystore's seed.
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

    /// The identity that a keystore claims.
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

    /// The account index of the ERC-8517 path. It is the position of the account in its
    /// mnemonic, not a validator index.
    pub fn account_index(&self) -> Option<u32> {
        self.path.map(|path| path.account())
    }

    /// The public key that names the validator with this XMSS key in the validator registry,
    /// its deposits and its requests: `XMSS_DEPOSIT_PREFIX` followed by the key.
    pub fn deposit_pubkey(&self) -> PublicKeyBytes {
        xmss_deposit_pubkey(&self.xmss_public_key)
    }

    /// Refuse a keystore whose recorded path is for another network or role.
    ///
    /// A pathless keystore records neither and passes.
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

/// The VRF tree of a validator with its root, which is computed once.
struct ExpandedVrf {
    tree: lean_vrf::VrfKey,
    root: VrfRoot,
}

/// The post-quantum signer of a validator: its leanXMSS key and its VRF tree.
///
/// Both are expanded from their seeds on first use and kept. Expanding the XMSS key hashes every
/// one-time key of its leaves, about a second for `2^16` of them, a signature takes tens of
/// milliseconds, and deriving the VRF tree takes about `2 * 2^vrf_tree_depth` hashes. Every
/// method documented as blocking must therefore run off the async executor.
///
/// The signer does not track the leaves it signed at: see [`Self::sign`].
pub struct PqSigner {
    identity: PqValidatorIdentity,
    seeds: PqSeeds,
    /// The leaves that the XMSS key is generated over. Its public key depends on them.
    xmss_leaves: RangeInclusive<LeafIndex>,
    vrf_tree_depth: usize,
    /// Package key range and its root from the trusted genesis registry.
    registered_vrf: Option<(RangeInclusive<u32>, VrfRoot)>,
    xmss: OnceLock<Result<XmssSecretKey, xmss::Error>>,
    vrf: OnceLock<Option<ExpandedVrf>>,
}

impl PqSigner {
    /// The signer for the seeds of a keystore that claims `identity`. Nothing is expanded.
    ///
    /// `xmss_leaves` are the leaves of the XMSS key whose public key the validator is known
    /// by: the key of the same seed over other leaves has another public key, which is not the
    /// one that `identity` claims. `vrf_tree_depth` is the depth of the populated part of the
    /// VRF tree whose root the validator is known by, built with leanVRF. A tree of another depth
    /// has another root, so its proofs do not verify.
    pub fn new(
        identity: PqValidatorIdentity,
        seeds: PqSeeds,
        xmss_leaves: RangeInclusive<LeafIndex>,
        vrf_tree_depth: usize,
    ) -> Self {
        Self {
            identity,
            seeds,
            xmss_leaves,
            vrf_tree_depth,
            registered_vrf: None,
            xmss: OnceLock::new(),
            vrf: OnceLock::new(),
        }
    }

    /// The signer for seeds that come without a claimed identity, such as those of an interop
    /// validator. Its identity is the public key of the XMSS key over `xmss_leaves`, which is
    /// expanded here.
    ///
    /// Blocking.
    pub fn from_seeds(
        seeds: PqSeeds,
        xmss_leaves: RangeInclusive<LeafIndex>,
        vrf_tree_depth: usize,
    ) -> Result<Self, Error> {
        let xmss_key = XmssSecretKey::from_seed_pruned(seeds.xmss_seed(), xmss_leaves.clone())
            .map_err(Error::Xmss)?;
        Ok(Self {
            identity: PqValidatorIdentity::new(xmss_key.public_key(), None),
            seeds,
            xmss_leaves,
            vrf_tree_depth,
            registered_vrf: None,
            xmss: OnceLock::from(Ok(xmss_key)),
            vrf: OnceLock::new(),
        })
    }

    /// Bind the signer to an independently authenticated registry lookup. The lookup
    /// returns the registered VRF root for the deposit encoding of the XMSS public key.
    pub fn for_registry(
        identity: PqValidatorIdentity,
        seeds: PqSeeds,
        xmss_leaves: RangeInclusive<u32>,
        vrf_slots: RangeInclusive<u32>,
        chain_id: u64,
        lookup: impl FnOnce(&PublicKeyBytes) -> Option<VrfRoot>,
    ) -> Result<Self, Error> {
        identity
            .check_network(chain_id)
            .map_err(Error::PqIdentity)?;
        let registered_root = lookup(&identity.deposit_pubkey()).ok_or(Error::UnregisteredPqKey)?;
        Self::for_registered_key(identity, seeds, xmss_leaves, vrf_slots, registered_root)
    }

    fn for_registered_key(
        identity: PqValidatorIdentity,
        seeds: PqSeeds,
        xmss_leaves: RangeInclusive<u32>,
        vrf_slots: RangeInclusive<u32>,
        registered_root: VrfRoot,
    ) -> Result<Self, Error> {
        if xmss_leaves.is_empty() || vrf_slots.is_empty() {
            return Err(Error::InvalidPqKeyRange);
        }
        let mut signer = Self::new(identity, seeds, xmss_leaves, 0);
        signer.registered_vrf = Some((vrf_slots, registered_root));
        Ok(signer)
    }

    /// Accept a compact XMSS cache only for a key authenticated by the genesis registry.
    pub fn load_registered_xmss_cache(&mut self, bytes: &[u8]) -> Result<(), Error> {
        if self.registered_vrf.is_none() || self.xmss.get().is_some() {
            return Err(Error::InvalidPqXmssCache);
        }
        let key = XmssSecretKey::from_cache_bytes(
            self.seeds.xmss_seed(),
            self.identity.xmss_public_key(),
            bytes,
        )
        .filter(|key| key.leaf_indices() == self.xmss_leaves)
        .ok_or(Error::InvalidPqXmssCache)?;
        self.xmss = OnceLock::from(Ok(key));
        Ok(())
    }

    /// Accept a VRF cache only if its window and root match the registered key.
    pub fn load_registered_vrf_cache(&mut self, bytes: &[u8]) -> Result<(), Error> {
        if self.vrf.get().is_some() {
            return Err(Error::InvalidPqVrfCache);
        }
        let (slots, registered_root) = self
            .registered_vrf
            .as_ref()
            .ok_or(Error::InvalidPqVrfCache)?;
        let root = &registered_root.0;
        let (first, rest) = bytes
            .split_first_chunk::<4>()
            .ok_or(Error::InvalidPqVrfCache)?;
        let (last, _) = rest
            .split_first_chunk::<4>()
            .ok_or(Error::InvalidPqVrfCache)?;
        if u32::from_le_bytes(*first) != *slots.start() || u32::from_le_bytes(*last) != *slots.end()
        {
            return Err(Error::InvalidPqVrfCache);
        }
        let tree = lean_vrf::VrfKey::from_cache_bytes(*self.seeds.vrf_seed(), root, bytes)
            .ok_or(Error::InvalidPqVrfCache)?;
        self.vrf = OnceLock::from(Some(ExpandedVrf {
            tree,
            root: *registered_root,
        }));
        Ok(())
    }

    pub fn identity(&self) -> &PqValidatorIdentity {
        &self.identity
    }

    /// The XMSS public key that the signer claims. [`Self::xmss_key`] returns a key only if it
    /// is the public key of that key.
    pub fn xmss_public_key(&self) -> XmssPublicKey {
        self.identity.xmss_public_key()
    }

    /// The seed of the XMSS key.
    pub fn xmss_seed(&self) -> &[u8; 32] {
        self.seeds.xmss_seed()
    }

    /// The leaves that the XMSS key signs at.
    pub fn xmss_leaves(&self) -> RangeInclusive<LeafIndex> {
        self.xmss_leaves.clone()
    }

    /// The XMSS key, if it is expanded and its public key is the one the signer claims.
    ///
    /// Never blocks.
    pub fn expanded_xmss_key(&self) -> Option<&XmssSecretKey> {
        self.xmss
            .get()?
            .as_ref()
            .ok()
            .filter(|xmss_key| xmss_key.public_key() == self.identity.xmss_public_key())
    }

    /// The XMSS key, which is expanded from its seed over its leaves if it is not expanded
    /// yet.
    ///
    /// Returns an error if the public key of the key is not the one the signer claims. That
    /// error is permanent: the key stays in place, so such a signer never signs.
    ///
    /// Blocking.
    pub fn xmss_key(&self) -> Result<&XmssSecretKey, Error> {
        self.xmss_key_with(|| {
            XmssSecretKey::from_seed_pruned(self.seeds.xmss_seed(), self.xmss_leaves.clone())
        })
    }

    fn xmss_key_with(
        &self,
        expand: impl FnOnce() -> Result<XmssSecretKey, xmss::Error>,
    ) -> Result<&XmssSecretKey, Error> {
        let xmss_key = self
            .xmss
            .get_or_init(expand)
            .as_ref()
            .map_err(|error| Error::Xmss(error.clone()))?;
        self.identity
            .check_derived_public_key(xmss_key.public_key())
            .map_err(Error::PqIdentity)?;
        Ok(xmss_key)
    }

    /// Sign `signing_root`, a message that the beacon chain verifies, at `leaf_index`.
    ///
    /// The XMSS key must never sign two different messages at one leaf. Nothing here remembers
    /// the leaves that were used: the caller must have recorded durably that `leaf_index`
    /// signs `signing_root` before it calls this, and must not call it if the leaf is recorded
    /// for another message. Signing is deterministic, so signing the same message at its leaf
    /// again gives the same signature.
    ///
    /// Returns an error for a leaf that is not one of the leaves of the key.
    ///
    /// Blocking.
    pub fn sign(
        &self,
        signing_root: Hash256,
        leaf_index: LeafIndex,
    ) -> Result<XmssSignature, Error> {
        let signature =
            xmss_sign(self.xmss_key()?, signing_root, leaf_index).map_err(Error::Xmss)?;
        if !types::xmss_verify(&self.xmss_public_key(), signing_root, &signature) {
            return Err(Error::InvalidPqXmssCache);
        }
        Ok(signature)
    }

    /// Whether the VRF tree is derived, so that [`Self::vrf_root`] and [`Self::vrf_proof`] do
    /// not block.
    pub fn is_vrf_tree_expanded(&self) -> bool {
        self.vrf.get().is_some()
    }

    fn vrf(&self) -> Result<&ExpandedVrf, Error> {
        let vrf = self
            .vrf
            .get_or_init(|| {
                let slots = if let Some((slots, _)) = &self.registered_vrf {
                    slots.clone()
                } else {
                    if self.vrf_tree_depth > lean_vrf::VRF_TREE_DEPTH {
                        return None;
                    }
                    0..=((1u64 << self.vrf_tree_depth) - 1) as u32
                };
                let tree = lean_vrf::VrfKey::pruned(*self.seeds.vrf_seed(), slots)?;
                let root = VrfRoot::from(tree.root());
                Some(ExpandedVrf { tree, root })
            })
            .as_ref()
            .ok_or(Error::InvalidPqKeyRange)?;
        if let Some((_, expected)) = self.registered_vrf
            && vrf.root != expected
        {
            return Err(Error::PqVrfRootMismatch {
                expected,
                derived: vrf.root,
            });
        }
        Ok(vrf)
    }

    /// The root of the VRF tree, which must be the VRF root of the validator in the registry.
    ///
    /// Blocking if the tree is not derived yet. The derivation is spread over the rayon pool
    /// that the caller runs in.
    pub fn vrf_root(&self) -> Result<VrfRoot, Error> {
        Ok(self.vrf()?.root)
    }

    pub fn expanded_vrf_root(&self) -> Option<VrfRoot> {
        self.vrf.get()?.as_ref().map(|vrf| vrf.root).filter(|root| {
            self.registered_vrf
                .as_ref()
                .is_none_or(|(_, expected)| root == expected)
        })
    }

    /// The VRF proof for `slot`, the RANDAO reveal of the validator's block at that slot.
    ///
    /// Returns an error for a slot beyond the populated part of the tree.
    ///
    /// Blocking if the tree is not derived yet, as for [`Self::vrf_root`]. A proof from a
    /// derived tree still takes a few thousand hashes.
    pub fn vrf_proof(&self, slot: Slot) -> Result<VrfProof, Error> {
        let vrf = self.vrf()?;
        let proof = u32::try_from(slot.as_u64())
            .ok()
            .and_then(|slot| vrf.tree.proof(slot))
            .ok_or_else(|| {
                if self.registered_vrf.is_some() {
                    Error::VrfSlotOutsideRegisteredRange(slot)
                } else {
                    Error::VrfSlotNotPopulated {
                        slot,
                        populated_slots: 1u64 << self.vrf_tree_depth,
                    }
                }
            })?;
        let proof = VrfProof::new(proof.into_iter().map(Bytes40::from).collect())
            .map_err(|_| Error::InvalidPqVrfProof)?;
        if !types::is_valid_vrf_proof(&proof, slot, vrf.root) {
            return Err(Error::InvalidPqVrfProof);
        }
        Ok(proof)
    }
}

impl fmt::Debug for PqSigner {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PqSigner")
            .field("identity", &self.identity)
            .field("xmss_leaves", &self.xmss_leaves)
            .field("vrf_tree_depth", &self.vrf_tree_depth)
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use types::{is_valid_vrf_proof, xmss_verify};

    const VRF_TREE_DEPTH: usize = 4;
    const LEAF: LeafIndex = 1 << 15;
    const LEAVES: RangeInclusive<LeafIndex> = LEAF..=LEAF + 15;

    fn xmss_public_key(seed_byte: u8) -> XmssPublicKey {
        XmssSecretKey::from_seed_pruned(&[seed_byte; 32], LEAVES)
            .unwrap()
            .public_key()
    }

    fn identity(path: Option<&str>) -> PqValidatorIdentity {
        PqValidatorIdentity::new(
            XmssPublicKey::from([0xab; 40]),
            path.map(|path| path.parse().unwrap()),
        )
    }

    fn seeds(byte: u8) -> PqSeeds {
        PqSeeds::new(
            Zeroizing::new([byte; 32]),
            Zeroizing::new([byte ^ 0xff; 32]),
        )
    }

    #[test]
    fn deposit_pubkey_is_the_deposit_encoding_of_the_key() {
        let deposit_pubkey = identity(None).deposit_pubkey();
        assert_eq!(deposit_pubkey.as_serialized()[..8], [0; 8]);
        assert_eq!(deposit_pubkey.as_serialized()[8..], [0xab; 40]);
        assert_eq!(
            types::deposit_xmss_pubkey(&deposit_pubkey),
            Some(identity(None).xmss_public_key())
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
            identity.check_derived_public_key(XmssPublicKey::from([0xab; 40])),
            Ok(())
        );
        assert!(matches!(
            identity.check_derived_public_key(XmssPublicKey::from([0xac; 40])),
            Err(PqIdentityError::PublicKeyMismatch { .. })
        ));
    }

    #[test]
    fn seeds_are_not_formatted() {
        let seeds =
            PqSeeds::from_validator_account_seed(&PqAccountSeed::from_bytes([7; 32])).unwrap();
        assert_eq!(format!("{seeds:?}"), "PqSeeds(<redacted>)");
        assert_ne!(seeds.vrf_seed(), seeds.xmss_seed());

        let signer = PqSigner::new(identity(None), seeds, LEAVES, VRF_TREE_DEPTH);
        let debug = format!("{signer:?}");
        assert!(debug.contains(&identity(None).xmss_public_key().to_string()));
        assert!(!debug.contains(&hex_of(signer.xmss_seed())));
    }

    fn hex_of(bytes: &[u8]) -> String {
        bytes.iter().map(|byte| format!("{byte:02x}")).collect()
    }

    #[test]
    fn signs_and_reveals_with_the_keys_of_its_seeds() {
        let signer = PqSigner::from_seeds(seeds(1), LEAVES, VRF_TREE_DEPTH).unwrap();
        let public_key = xmss_public_key(1);
        assert_eq!(signer.xmss_public_key(), public_key);
        assert_eq!(signer.xmss_leaves(), LEAVES);
        assert_eq!(signer.identity().path(), None);
        assert!(signer.expanded_xmss_key().is_some());

        let signing_root = Hash256::repeat_byte(3);
        let signature = signer.sign(signing_root, LEAF).unwrap();
        assert_eq!(signature.leaf_index(), LEAF);
        assert!(xmss_verify(&public_key, signing_root, &signature));
        // The same message at the same leaf gives the same signature.
        assert_eq!(signer.sign(signing_root, LEAF).unwrap(), signature);

        assert!(!signer.is_vrf_tree_expanded());
        let vrf_tree = lean_vrf::VrfKey::pruned([1 ^ 0xff; 32], 0..=15).unwrap();
        assert_eq!(signer.vrf_root().unwrap(), VrfRoot::from(vrf_tree.root()));
        assert!(signer.is_vrf_tree_expanded());
        let slot = Slot::new(5);
        let proof = signer.vrf_proof(slot).unwrap();
        assert!(is_valid_vrf_proof(&proof, slot, signer.vrf_root().unwrap()));
        assert_eq!(
            signer.vrf_proof(Slot::new(1 << VRF_TREE_DEPTH)),
            Err(Error::VrfSlotNotPopulated {
                slot: Slot::new(1 << VRF_TREE_DEPTH),
                populated_slots: 1 << VRF_TREE_DEPTH,
            })
        );
    }

    #[test]
    fn signs_at_the_leaves_of_the_key_only() {
        let signer = PqSigner::from_seeds(seeds(2), LEAVES, VRF_TREE_DEPTH).unwrap();
        for leaf_index in [0, LEAF - 1, LEAF + 16] {
            assert_eq!(
                signer.sign(Hash256::ZERO, leaf_index),
                Err(Error::Xmss(xmss::Error::LeafOutOfRange {
                    leaf_index,
                    first: LEAF,
                    last: LEAF + 15,
                }))
            );
        }
        assert!(signer.sign(Hash256::ZERO, LEAF).is_ok());
        assert!(signer.sign(Hash256::ZERO, LEAF + 15).is_ok());

        #[allow(clippy::reversed_empty_ranges)]
        let no_leaves = 1..=0;
        assert_eq!(
            PqSigner::from_seeds(seeds(2), no_leaves, VRF_TREE_DEPTH).map(|_| ()),
            Err(Error::Xmss(xmss::Error::EmptyLeafRange))
        );
    }

    #[test]
    fn concurrent_cold_signers_expand_the_key_once() {
        use std::sync::Barrier;
        use std::sync::atomic::{AtomicUsize, Ordering};
        let claimed = xmss_public_key(3);
        let signer = PqSigner::new(
            PqValidatorIdentity::new(claimed, None),
            seeds(3),
            LEAVES,
            VRF_TREE_DEPTH,
        );
        let callers = Barrier::new(8);
        let expansions = AtomicUsize::new(0);
        std::thread::scope(|scope| {
            for _ in 0..8 {
                scope.spawn(|| {
                    callers.wait();
                    let key = signer
                        .xmss_key_with(|| {
                            expansions.fetch_add(1, Ordering::Relaxed);
                            XmssSecretKey::from_seed_pruned(signer.xmss_seed(), LEAVES)
                        })
                        .unwrap();
                    assert_eq!(key.public_key(), claimed);
                });
            }
        });
        assert_eq!(expansions.load(Ordering::Relaxed), 1);
        let root = Hash256::repeat_byte(1);
        assert!(xmss_verify(
            &claimed,
            root,
            &signer.sign(root, LEAF).unwrap()
        ));
    }

    #[test]
    fn a_key_that_is_not_the_claimed_one_never_signs() {
        // The identity names the key of other seeds.
        let claimed = xmss_public_key(9);
        let signer = PqSigner::new(
            PqValidatorIdentity::new(claimed, None),
            seeds(3),
            LEAVES,
            VRF_TREE_DEPTH,
        );
        assert!(signer.expanded_xmss_key().is_none());

        let derived = xmss_public_key(3);
        let mismatch = || {
            Error::PqIdentity(PqIdentityError::PublicKeyMismatch {
                keystore: claimed,
                derived,
            })
        };
        assert_eq!(signer.sign(Hash256::ZERO, LEAF), Err(mismatch()));
        // The refusal is permanent, and the key is never handed out.
        assert_eq!(signer.xmss_key().map(|_| ()), Err(mismatch()));
        assert!(signer.expanded_xmss_key().is_none());
    }

    #[test]
    fn the_key_of_the_same_seed_over_other_leaves_is_not_the_claimed_one() {
        let claimed = xmss_public_key(4);
        let identity = PqValidatorIdentity::new(claimed, None);
        let signer = PqSigner::new(identity, seeds(4), LEAVES, VRF_TREE_DEPTH);
        assert_eq!(signer.xmss_key().unwrap().public_key(), claimed);
        assert_eq!(
            signer.expanded_xmss_key().map(|key| key.public_key()),
            Some(claimed)
        );

        let other_leaves = PqSigner::new(identity, seeds(4), LEAF..=LEAF + 16, VRF_TREE_DEPTH);
        assert!(matches!(
            other_leaves.sign(Hash256::ZERO, LEAF),
            Err(Error::PqIdentity(PqIdentityError::PublicKeyMismatch { .. }))
        ));
    }

    #[test]
    fn authenticate_both_caches_against_the_registry_and_ranges() {
        let source = XmssSecretKey::from_seed_pruned(&[7; 32], LEAVES).unwrap();
        let identity = PqValidatorIdentity::new(source.public_key(), None);
        let slots = 64..=127;
        let vrf = lean_vrf::VrfKey::pruned([7 ^ 0xff; 32], slots.clone()).unwrap();
        let lookup = |key: &PublicKeyBytes| {
            (*key == identity.deposit_pubkey()).then(|| VrfRoot::from(vrf.root()))
        };
        assert!(matches!(
            PqSigner::for_registry(identity, seeds(7), LEAVES, slots.clone(), 1, |_| None),
            Err(Error::UnregisteredPqKey)
        ));
        let mut signer =
            PqSigner::for_registry(identity, seeds(7), LEAVES, slots.clone(), 1, lookup).unwrap();
        let xmss_bytes = source.cache_to_bytes();
        let vrf_bytes = vrf.cache_to_bytes();
        let mut bad = xmss_bytes.clone();
        *bad.last_mut().unwrap() ^= 1;
        assert!(signer.load_registered_xmss_cache(&bad).is_err());
        let mut bad = vrf_bytes.clone();
        *bad.last_mut().unwrap() ^= 1;
        assert!(signer.load_registered_vrf_cache(&bad).is_err());
        signer.load_registered_xmss_cache(&xmss_bytes).unwrap();
        signer.load_registered_vrf_cache(&vrf_bytes).unwrap();
        assert!(signer.load_registered_xmss_cache(&xmss_bytes).is_err());
        assert!(signer.load_registered_vrf_cache(&vrf_bytes).is_err());
        let root = Hash256::repeat_byte(8);
        let signature = signer.sign(root, LEAF).unwrap();
        assert!(xmss_verify(&source.public_key(), root, &signature));
        for slot in [64, 127].map(Slot::new) {
            let proof = signer.vrf_proof(slot).unwrap();
            assert!(is_valid_vrf_proof(&proof, slot, VrfRoot::from(vrf.root())));
        }
        assert!(signer.vrf_proof(Slot::new(63)).is_err());
        assert!(signer.vrf_proof(Slot::new(128)).is_err());
        let mut different =
            PqSigner::for_registry(identity, seeds(7), 0..=1023, 0..=127, 1, lookup).unwrap();
        assert!(different.load_registered_xmss_cache(&xmss_bytes).is_err());
        assert!(different.load_registered_vrf_cache(&vrf_bytes).is_err());
    }
}
