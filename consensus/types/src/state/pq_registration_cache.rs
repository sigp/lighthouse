use bls::PublicKeyBytes;
use rpds::HashTrieMapSync as HashTrieMap;
use xmss::XmssPublicKey;

use crate::{
    core::Hash256,
    pq::{BuilderPqRegistration, ValidatorPqRegistration},
};

/// Lookups over `validator_pq_registrations` and `builder_pq_registrations` of a Pq state.
///
/// The cache belongs to a state, not to a chain: registrations made after the upgrade can
/// differ between branches until they are finalized.
///
/// Registrations are only ever appended in Pq, so the cache is extended with the entries it
/// has not seen yet, like the `PubkeyCache`. Where the spec scans a list and takes the first
/// match, the first entry inserted for a key is the one kept.
#[derive(Debug, PartialEq, Clone, Default)]
pub struct PqRegistrationCache {
    /// The number of entries of `validator_pq_registrations` that were added.
    validator_len: usize,
    /// The number of entries of `builder_pq_registrations` that were added.
    builder_len: usize,
    /// The XMSS public key and VRF root by validator index.
    validators: HashTrieMap<u64, (XmssPublicKey, Hash256)>,
    /// The validator index by the first 32 bytes of its PQ material, its XMSS public key.
    validator_indices: HashTrieMap<XmssPublicKey, u64>,
    /// The XMSS public key by builder BLS public key.
    builders: HashTrieMap<PublicKeyBytes, XmssPublicKey>,
}

impl PqRegistrationCache {
    /// The number of validator registrations added so far.
    pub fn validator_len(&self) -> usize {
        self.validator_len
    }

    /// The number of builder registrations added so far.
    pub fn builder_len(&self) -> usize {
        self.builder_len
    }

    /// Adds the validator registration at `position` of the state's list.
    ///
    /// Returns `false`, and adds nothing, unless `position` is the next one.
    pub fn insert_validator(
        &mut self,
        position: usize,
        registration: &ValidatorPqRegistration,
    ) -> bool {
        if position != self.validator_len {
            return false;
        }
        let (Some(xmss_pubkey), Some(vrf_root)) =
            (registration.xmss_pubkey(), registration.vrf_root())
        else {
            return false;
        };
        if !self.validators.contains_key(&registration.validator_index) {
            self.validators
                .insert_mut(registration.validator_index, (xmss_pubkey, vrf_root));
        }
        if !self.validator_indices.contains_key(&xmss_pubkey) {
            self.validator_indices
                .insert_mut(xmss_pubkey, registration.validator_index);
        }
        self.validator_len = self.validator_len.saturating_add(1);
        true
    }

    /// Adds the builder registration at `position` of the state's list.
    ///
    /// Returns `false`, and adds nothing, unless `position` is the next one.
    pub fn insert_builder(
        &mut self,
        position: usize,
        registration: &BuilderPqRegistration,
    ) -> bool {
        if position != self.builder_len {
            return false;
        }
        if !self.builders.contains_key(&registration.builder_pubkey) {
            self.builders
                .insert_mut(registration.builder_pubkey, registration.xmss_pubkey());
        }
        self.builder_len = self.builder_len.saturating_add(1);
        true
    }

    /// The XMSS public key that the validator at `validator_index` registered.
    pub fn validator_xmss_pubkey(&self, validator_index: u64) -> Option<XmssPublicKey> {
        self.validators
            .get(&validator_index)
            .map(|(xmss_pubkey, _)| *xmss_pubkey)
    }

    /// The VRF root that the validator at `validator_index` registered.
    pub fn validator_vrf_root(&self, validator_index: u64) -> Option<Hash256> {
        self.validators
            .get(&validator_index)
            .map(|(_, vrf_root)| *vrf_root)
    }

    /// Whether the validator at `validator_index` has a registration.
    pub fn is_registered_validator(&self, validator_index: u64) -> bool {
        self.validators.contains_key(&validator_index)
    }

    /// The validator of the first registration whose PQ material starts with `xmss_pubkey`.
    pub fn validator_index(&self, xmss_pubkey: &XmssPublicKey) -> Option<u64> {
        self.validator_indices.get(xmss_pubkey).copied()
    }

    /// The XMSS public key that the builder named by `builder_pubkey` registered.
    pub fn builder_xmss_pubkey(&self, builder_pubkey: &PublicKeyBytes) -> Option<XmssPublicKey> {
        self.builders.get(builder_pubkey).copied()
    }
}

#[cfg(feature = "arbitrary")]
impl arbitrary::Arbitrary<'_> for PqRegistrationCache {
    fn arbitrary(_u: &mut arbitrary::Unstructured<'_>) -> arbitrary::Result<Self> {
        Ok(Self::default())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pq::ValidatorPqData;

    fn validator_registration(validator_index: u64, key: u8, vrf: u8) -> ValidatorPqRegistration {
        let mut bytes = vec![key; 32];
        bytes.extend_from_slice(&[vrf; 32]);
        ValidatorPqRegistration {
            validator_index,
            pq_data: ValidatorPqData::new(bytes).unwrap(),
        }
    }

    #[test]
    fn validators_are_added_in_order_and_the_first_entry_wins() {
        let mut cache = PqRegistrationCache::default();
        assert!(!cache.insert_validator(1, &validator_registration(7, 1, 2)));
        assert!(cache.insert_validator(0, &validator_registration(7, 1, 2)));
        // A second entry for the validator, and a second validator with the same key.
        assert!(cache.insert_validator(1, &validator_registration(7, 3, 4)));
        assert!(cache.insert_validator(2, &validator_registration(9, 1, 5)));
        assert_eq!(cache.validator_len(), 3);

        assert_eq!(
            cache.validator_xmss_pubkey(7),
            Some(XmssPublicKey::from([1; 32]))
        );
        assert_eq!(cache.validator_vrf_root(7), Some(Hash256::repeat_byte(2)));
        assert_eq!(
            cache.validator_index(&XmssPublicKey::from([1; 32])),
            Some(7)
        );
        assert_eq!(
            cache.validator_index(&XmssPublicKey::from([3; 32])),
            Some(7)
        );
        assert!(cache.is_registered_validator(9));
        assert!(!cache.is_registered_validator(8));
        assert_eq!(cache.validator_xmss_pubkey(8), None);
    }

    #[test]
    fn builders_are_added_in_order_and_the_first_entry_wins() {
        let builder_pubkey = PublicKeyBytes::deserialize(&[0x11; 48]).unwrap();
        let registration = |key: u8| BuilderPqRegistration {
            builder_pubkey,
            pq_data: Hash256::repeat_byte(key),
        };
        let mut cache = PqRegistrationCache::default();
        assert!(!cache.insert_builder(1, &registration(1)));
        assert!(cache.insert_builder(0, &registration(1)));
        assert!(cache.insert_builder(1, &registration(2)));
        assert_eq!(cache.builder_len(), 2);
        assert_eq!(
            cache.builder_xmss_pubkey(&builder_pubkey),
            Some(XmssPublicKey::from([1; 32]))
        );
        assert_eq!(cache.builder_xmss_pubkey(&PublicKeyBytes::empty()), None);
    }
}
