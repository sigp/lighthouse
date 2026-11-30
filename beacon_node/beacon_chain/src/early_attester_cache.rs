use crate::data_availability_checker::{AvailableBlock, AvailableBlockData};
use crate::{BeaconChainError as Error, metrics};
use parking_lot::RwLock;
use proto_array::Block as ProtoBlock;
use safe_arith::SafeArith;
use std::sync::Arc;
use tracing::instrument;
use types::*;

/// Stores the minimal amount of data required to compute the committee length for any committee at any
/// slot in a given `epoch`.
pub struct CommitteeLengths {
    /// The `epoch` to which the lengths pertain.
    epoch: Epoch,
    /// The length of the shuffling in `self.epoch`.
    active_validator_indices_len: usize,
    /// The authoritative count for this epoch, including experimental PQ rotation.
    committees_per_slot: usize,
}

impl CommitteeLengths {
    /// Instantiate `Self` using `state.current_epoch()`.
    pub fn new<E: EthSpec>(state: &BeaconState<E>) -> Result<Self, Error> {
        let committee_cache = state.committee_cache(RelativeEpoch::Current)?;
        let active_validator_indices_len = committee_cache.active_validator_indices().len();
        let committees_per_slot = usize::try_from(committee_cache.committees_per_slot())
            .map_err(|_| Error::EarlyAttesterCacheError)?;

        Ok(Self {
            epoch: state.current_epoch(),
            active_validator_indices_len,
            committees_per_slot,
        })
    }

    /// Get the count of committees per each slot of `self.epoch`.
    pub fn get_committee_count_per_slot(&self) -> usize {
        self.committees_per_slot
    }

    /// Get the length of the committee at the given `slot` and `committee_index`.
    pub fn get_committee_length<E: EthSpec>(
        &self,
        slot: Slot,
        committee_index: CommitteeIndex,
    ) -> Result<usize, Error> {
        let slots_per_epoch = E::slots_per_epoch();
        let request_epoch = slot.epoch(slots_per_epoch);

        // Sanity check.
        if request_epoch != self.epoch {
            return Err(Error::EarlyAttesterCacheError);
        }

        let slots_per_epoch = slots_per_epoch as usize;
        let committees_per_slot = self.get_committee_count_per_slot();
        let index_in_epoch = compute_committee_index_in_epoch(
            slot,
            slots_per_epoch,
            committees_per_slot,
            committee_index as usize,
        )?;
        let epoch_committee_count = committees_per_slot.safe_mul(slots_per_epoch)?;
        let range = compute_committee_range_in_epoch(
            epoch_committee_count,
            index_in_epoch,
            self.active_validator_indices_len,
        )?
        .ok_or(Error::EarlyAttesterCacheError)?;

        range
            .end
            .checked_sub(range.start)
            .ok_or(Error::EarlyAttesterCacheError)
    }
}

pub struct CacheItem<E: EthSpec> {
    /*
     * Values used to create attestations.
     */
    epoch: Epoch,
    committee_lengths: CommitteeLengths,
    beacon_block_root: Hash256,
    source: Checkpoint,
    target: Checkpoint,
    /*
     * Values used to make the block available.
     */
    block: Arc<SignedBeaconBlock<E>>,
    blobs: Option<BlobSidecarList<E>>,
    data_columns: Option<DataColumnSidecarList<E>>,
    proto_block: ProtoBlock,
}

/// Provides a single-item cache which allows for attesting to blocks before those blocks have
/// reached the database.
///
/// This cache stores enough information to allow Lighthouse to:
///
/// - Produce an attestation without using `chain.canonical_head`.
/// - Verify that a block root exists (i.e., will be imported in the future) during attestation
///   verification.
/// - Provide a block which can be sent to peers via RPC.
#[derive(Default)]
pub struct EarlyAttesterCache<E: EthSpec> {
    item: RwLock<Option<CacheItem<E>>>,
}

impl<E: EthSpec> EarlyAttesterCache<E> {
    /// Removes the cached item, meaning that all future calls to `Self::try_attest` will return
    /// `None` until a new cache item is added.
    pub fn clear(&self) {
        *self.item.write() = None
    }

    /// Updates the cache item, so that `Self::try_attest` with return `Some` when given suitable
    /// parameters.
    pub fn add_head_block(
        &self,
        beacon_block_root: Hash256,
        block: &AvailableBlock<E>,
        proto_block: ProtoBlock,
        state: &BeaconState<E>,
    ) -> Result<(), Error> {
        let epoch = state.current_epoch();
        let committee_lengths = CommitteeLengths::new(state)?;
        let source = state.current_justified_checkpoint();
        let target_slot = epoch.start_slot(E::slots_per_epoch());
        let target = Checkpoint {
            epoch,
            root: if state.slot() <= target_slot {
                beacon_block_root
            } else {
                *state.get_block_root(target_slot)?
            },
        };

        let (blobs, data_columns) = match block.data() {
            AvailableBlockData::NoData => (None, None),
            AvailableBlockData::Blobs(blobs) => (Some(blobs.clone()), None),
            AvailableBlockData::DataColumns(data_columns) => (None, Some(data_columns.clone())),
        };

        let item = CacheItem {
            epoch,
            committee_lengths,
            beacon_block_root,
            source,
            target,
            block: block.block_cloned(),
            blobs,
            data_columns,
            proto_block,
        };

        *self.item.write() = Some(item);

        Ok(())
    }

    /// Will return `Some(attestation)` if all the following conditions are met:
    ///
    /// - There is a cache `item` present.
    /// - If `request_slot` is in the same epoch as `item.epoch`.
    /// - If `request_index` does not exceed `item.committee_count`.
    ///
    /// Post gloas an additional condition must be met:
    /// - `request_slot` is the same slot as `item.block.slot` (i.e. a same slot attestation).
    ///
    /// Non-same-slot Gloas attestations need `data.index` set from the canonical payload
    /// status, which the cache doesn't track. Returning `None` falls through to fork choice.
    #[instrument(skip_all, fields(%request_slot, %request_index), level = "debug")]
    pub fn try_attest(
        &self,
        request_slot: Slot,
        request_index: CommitteeIndex,
        spec: &ChainSpec,
    ) -> Result<Option<Attestation<E>>, Error> {
        let lock = self.item.read();
        let Some(item) = lock.as_ref() else {
            return Ok(None);
        };

        let request_epoch = request_slot.epoch(E::slots_per_epoch());
        if request_epoch != item.epoch {
            return Ok(None);
        }

        if request_slot < item.block.slot() {
            return Ok(None);
        }

        let committee_count = item.committee_lengths.get_committee_count_per_slot();
        if request_index >= committee_count as u64 {
            return Ok(None);
        }

        let committee_len = item
            .committee_lengths
            .get_committee_length::<E>(request_slot, request_index)?;

        let is_same_slot_attestation = request_slot == item.block.slot();
        if spec.fork_name_at_slot::<E>(request_slot).gloas_enabled() && !is_same_slot_attestation {
            return Ok(None);
        }
        let payload_present = false;

        let attestation = Attestation::empty_for_signing(
            request_index,
            committee_len,
            request_slot,
            item.beacon_block_root,
            item.source,
            item.target,
            payload_present,
            spec,
        )
        .map_err(Error::AttestationError)?;

        metrics::inc_counter(&metrics::BEACON_EARLY_ATTESTER_CACHE_HITS);

        Ok(Some(attestation))
    }

    /// Returns `true` if `block_root` matches the cached item.
    pub fn contains_block(&self, block_root: Hash256) -> bool {
        self.item
            .read()
            .as_ref()
            .is_some_and(|item| item.beacon_block_root == block_root)
    }

    /// Returns the block, if `block_root` matches the cached item.
    pub fn get_block(&self, block_root: Hash256) -> Option<Arc<SignedBeaconBlock<E>>> {
        self.item
            .read()
            .as_ref()
            .filter(|item| item.beacon_block_root == block_root)
            .map(|item| item.block.clone())
    }

    /// Returns the blobs, if `block_root` matches the cached item.
    pub fn get_blobs(&self, block_root: Hash256) -> Option<BlobSidecarList<E>> {
        self.item
            .read()
            .as_ref()
            .filter(|item| item.beacon_block_root == block_root)
            .and_then(|item| item.blobs.clone())
    }

    /// Returns the data columns, if `block_root` matches the cached item.
    pub fn get_data_columns(&self, block_root: Hash256) -> Option<DataColumnSidecarList<E>> {
        self.item
            .read()
            .as_ref()
            .filter(|item| item.beacon_block_root == block_root)
            .and_then(|item| item.data_columns.clone())
    }

    /// Returns the proto-array block, if `block_root` matches the cached item.
    pub fn get_proto_block(&self, block_root: Hash256) -> Option<ProtoBlock> {
        self.item
            .read()
            .as_ref()
            .filter(|item| item.beacon_block_root == block_root)
            .map(|item| item.proto_block.clone())
    }

    /// Fetch the slot and block root of the current head block.
    pub fn get_head_block_root(&self) -> Option<(Slot, Hash256)> {
        self.item
            .read()
            .as_ref()
            .map(|item| (item.block.slot(), item.beacon_block_root))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use state_processing::genesis::{PqGenesisValidator, initialize_pq_genesis};

    type E = MinimalEthSpec;

    fn pq_genesis(spec: &ChainSpec) -> BeaconState<E> {
        let validators = (0u64..128)
            .map(|index| {
                let mut pubkey = [0; 32];
                pubkey[..8].copy_from_slice(&index.to_le_bytes());
                PqGenesisValidator {
                    pubkey: pubkey.into(),
                    vrf_root: Hash256::ZERO,
                    withdrawal_credentials: Hash256::ZERO,
                    balance: spec.max_effective_balance,
                }
            })
            .collect();
        initialize_pq_genesis(Hash256::repeat_byte(0x42), 1234, validators, None, spec)
            .expect("PQ genesis")
    }

    #[test]
    fn committee_lengths_follow_cached_rotation() {
        let mut spec = ForkName::Pq.make_genesis_spec(E::default_spec());
        spec.x_committee_counts = vec![4, 2, 1];
        let mut state = pq_genesis(&spec);

        for (epoch, expected_count) in [(0, 4), (7, 4), (8, 2), (15, 2), (16, 1), (24, 4)] {
            let start_slot = Epoch::new(epoch).start_slot(E::slots_per_epoch());
            *state.slot_mut() = start_slot;
            state
                .force_build_committee_cache(RelativeEpoch::Current, &spec)
                .expect("current committee cache");
            let lengths = CommitteeLengths::new(&state).expect("cached lengths");
            assert_eq!(lengths.get_committee_count_per_slot(), expected_count);
            for offset in 0..E::slots_per_epoch() {
                let slot = start_slot + offset;
                for index in 0..expected_count as u64 {
                    assert_eq!(
                        lengths.get_committee_length::<E>(slot, index).unwrap(),
                        state
                            .get_beacon_committee(slot, index)
                            .unwrap()
                            .committee
                            .len(),
                    );
                }
            }
            assert!(
                lengths
                    .get_committee_length::<E>(start_slot + E::slots_per_epoch(), 0)
                    .is_err()
            );
        }
    }

    #[test]
    fn committee_lengths_follow_static_pq_cap() {
        let mut spec = ForkName::Pq.make_genesis_spec(E::default_spec());
        spec.x_max_committee_count_per_slot = 1;
        let state = pq_genesis(&spec);
        let lengths = CommitteeLengths::new(&state).expect("cached lengths");
        assert_eq!(lengths.get_committee_count_per_slot(), 1);
        assert_eq!(
            lengths.get_committee_length::<E>(Slot::new(0), 0).unwrap(),
            16
        );
    }
}
