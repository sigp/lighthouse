//! The pool of the attestations of the Izar fork that wait for a block.
//!
//! XMSS signatures are not aggregated, so there is no aggregate to keep: the pool holds the
//! signature of each attester, by attestation data, and a proposer builds the attestations of
//! its block from them (see `block_production::izar_attestations`). It takes the place of the
//! naive aggregation pool and of the attestations of the operation pool.
//!
//! Only attestations that passed gossip verification are inserted, and that admits one
//! attestation for each validator and target epoch, so the pool holds at most two epochs of
//! the attesting set.

use std::collections::{BTreeMap, HashMap};
use tree_hash::TreeHash;
use types::{
    AttestationData, EthSpec, Hash256, SingleAttestationIzar, Slot, XmssPublicKey, XmssSignature,
};

/// The signature of one attester for an `AttestationData`.
#[derive(Debug, Clone, PartialEq)]
pub struct PooledSignature {
    /// The committee of the attester at the slot of the attestation.
    pub committee_index: u64,
    pub signature: XmssSignature,
    /// The key that the signature was verified against when it entered the pool.
    pub xmss_pubkey: XmssPublicKey,
    /// The signing root that the signature was verified for when it entered the pool.
    pub signing_root: Hash256,
}

/// The signatures of the attesters of one `AttestationData`, by validator index.
#[derive(Debug, Clone, PartialEq)]
pub struct PooledAttestation {
    pub data: AttestationData,
    pub signatures: BTreeMap<u64, PooledSignature>,
}

/// What `SingleAttestationPool::insert` did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InsertOutcome {
    /// The attestation is the first of its attester for its data.
    Inserted,
    /// The pool already holds an attestation of this attester for this data.
    AlreadyKnown,
    /// The attestation is from a slot that the pool no longer keeps.
    SlotTooLow { lowest_permissible_slot: Slot },
}

/// The verified single attestations of the last two epochs, by slot and attestation data.
#[derive(Debug, Default)]
pub struct SingleAttestationPool {
    attestations: BTreeMap<Slot, HashMap<Hash256, PooledAttestation>>,
    lowest_permissible_slot: Slot,
}

impl SingleAttestationPool {
    /// Adds a verified attestation. `xmss_pubkey` and `signing_root` are what its signature
    /// was verified against.
    ///
    /// The pool is pruned for the slot of the attestation, so that it stays bounded when
    /// nothing else prunes it. Gossip verification admits no attestation from a future slot.
    pub fn insert<E: EthSpec>(
        &mut self,
        attestation: &SingleAttestationIzar,
        xmss_pubkey: XmssPublicKey,
        signing_root: Hash256,
    ) -> InsertOutcome {
        let data = &attestation.data;
        if data.slot < self.lowest_permissible_slot {
            return InsertOutcome::SlotTooLow {
                lowest_permissible_slot: self.lowest_permissible_slot,
            };
        }

        let pooled = self
            .attestations
            .entry(data.slot)
            .or_default()
            .entry(data.tree_hash_root())
            .or_insert_with(|| PooledAttestation {
                data: data.clone(),
                signatures: BTreeMap::new(),
            });
        if pooled.signatures.contains_key(&attestation.attester_index) {
            return InsertOutcome::AlreadyKnown;
        }
        pooled.signatures.insert(
            attestation.attester_index,
            PooledSignature {
                committee_index: attestation.committee_index,
                signature: attestation.signature.clone(),
                xmss_pubkey,
                signing_root,
            },
        );
        self.prune::<E>(data.slot);
        InsertOutcome::Inserted
    }

    /// Drops the attestations that a block at `current_slot` or later can no longer include:
    /// those whose epoch is before the previous epoch.
    pub fn prune<E: EthSpec>(&mut self, current_slot: Slot) {
        let lowest_permissible_slot = current_slot
            .epoch(E::slots_per_epoch())
            .saturating_sub(1u64)
            .start_slot(E::slots_per_epoch());
        if lowest_permissible_slot > self.lowest_permissible_slot {
            self.lowest_permissible_slot = lowest_permissible_slot;
            self.attestations = self.attestations.split_off(&lowest_permissible_slot);
        }
    }

    /// The attestations of the pool, by ascending slot.
    pub fn iter(&self) -> impl Iterator<Item = &PooledAttestation> {
        self.attestations.values().flat_map(HashMap::values)
    }

    /// The signatures that the pool holds for `data`, if any.
    pub fn get(&self, data: &AttestationData) -> Option<&PooledAttestation> {
        self.attestations
            .get(&data.slot)?
            .get(&data.tree_hash_root())
    }

    /// The number of signatures in the pool.
    pub fn num_signatures(&self) -> usize {
        self.iter()
            .map(|attestation| attestation.signatures.len())
            .sum()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use types::{Checkpoint, Epoch, Spec};

    type E = Spec;

    fn single_attestation(slot: u64, attester_index: u64, root: u8) -> SingleAttestationIzar {
        SingleAttestationIzar {
            committee_index: 0,
            attester_index,
            data: AttestationData {
                slot: Slot::new(slot),
                index: 0,
                beacon_block_root: Hash256::repeat_byte(root),
                source: Checkpoint::default(),
                target: Checkpoint {
                    epoch: Slot::new(slot).epoch(E::slots_per_epoch()),
                    root: Hash256::repeat_byte(root),
                },
            },
            signature: XmssSignature::empty(),
        }
    }

    fn insert(
        pool: &mut SingleAttestationPool,
        attestation: &SingleAttestationIzar,
    ) -> InsertOutcome {
        pool.insert::<E>(attestation, XmssPublicKey::empty(), Hash256::ZERO)
    }

    #[test]
    fn groups_signatures_by_data_and_refuses_duplicates() {
        let mut pool = SingleAttestationPool::default();
        assert_eq!(
            insert(&mut pool, &single_attestation(3, 7, 1)),
            InsertOutcome::Inserted
        );
        assert_eq!(
            insert(&mut pool, &single_attestation(3, 7, 1)),
            InsertOutcome::AlreadyKnown
        );
        assert_eq!(
            insert(&mut pool, &single_attestation(3, 5, 1)),
            InsertOutcome::Inserted
        );
        // The same slot, another vote.
        assert_eq!(
            insert(&mut pool, &single_attestation(3, 9, 2)),
            InsertOutcome::Inserted
        );
        assert_eq!(pool.num_signatures(), 3);

        let pooled = pool.get(&single_attestation(3, 0, 1).data).unwrap();
        assert_eq!(
            pooled.signatures.keys().copied().collect::<Vec<_>>(),
            vec![5, 7]
        );
        assert!(pool.get(&single_attestation(4, 0, 1).data).is_none());
    }

    #[test]
    fn prunes_the_epochs_before_the_previous_one() {
        let slots_per_epoch = E::slots_per_epoch();
        let mut pool = SingleAttestationPool::default();
        // Attestations of the first two epochs: all of them can still be included.
        for slot in 0..2 * slots_per_epoch {
            assert_eq!(
                insert(&mut pool, &single_attestation(slot, slot, 1)),
                InsertOutcome::Inserted
            );
        }
        assert_eq!(pool.num_signatures() as u64, 2 * slots_per_epoch);

        // An attestation of epoch 2 drops those of epoch 0.
        let epoch_2_slot = Epoch::new(2).start_slot(slots_per_epoch).as_u64();
        insert(&mut pool, &single_attestation(epoch_2_slot, 99, 1));
        let lowest_permissible_slot = Epoch::new(1).start_slot(slots_per_epoch);
        assert_eq!(pool.num_signatures() as u64, slots_per_epoch + 1);
        assert!(
            pool.iter()
                .all(|attestation| attestation.data.slot >= lowest_permissible_slot)
        );
        assert_eq!(
            insert(&mut pool, &single_attestation(0, 98, 1)),
            InsertOutcome::SlotTooLow {
                lowest_permissible_slot
            }
        );

        // Pruning for a slot of epoch 3 drops epoch 1, and pruning for an earlier slot neither
        // brings anything back nor lowers the bound.
        pool.prune::<E>(Epoch::new(3).start_slot(slots_per_epoch));
        assert_eq!(pool.num_signatures(), 1);
        pool.prune::<E>(Slot::new(0));
        assert_eq!(pool.num_signatures(), 1);
        assert_eq!(
            insert(&mut pool, &single_attestation(slots_per_epoch, 97, 1)),
            InsertOutcome::SlotTooLow {
                lowest_permissible_slot: Epoch::new(2).start_slot(slots_per_epoch)
            }
        );
    }
}
