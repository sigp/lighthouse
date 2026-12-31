//! Defines the `BeaconForkChoiceStore` which provides the persistent storage for the `ForkChoice`
//! struct.
//!
//! Additionally, the `BalancesCache` struct is defined; a cache designed to avoid database
//! reads when fork choice requires the validator balances of the justified state.

use crate::{BeaconSnapshot, metrics};
use educe::Educe;
use fixed_bytes::FixedBytesExtended;
use fork_choice::ForkChoiceStore;
use proto_array::JustifiedBalances;
use safe_arith::{ArithError, SafeArith};
use ssz_derive::{Decode, Encode};
use state_processing::state_advance::{self, complete_state_advance};
use std::collections::BTreeSet;
use std::marker::PhantomData;
use std::sync::Arc;
use store::{Error as StoreError, HotColdDB, ItemStore};
use superstruct::superstruct;
use tracing::debug;
use types::{
    AbstractExecPayload, BeaconBlockRef, BeaconState, BeaconStateError, Checkpoint, Epoch, EthSpec,
    Hash256, RelativeEpoch, Slot,
};

#[derive(Debug)]
pub enum Error {
    FailedToReadBlock(StoreError),
    MissingBlock(Hash256),
    FailedToReadState(StoreError),
    MissingState(Hash256),
    BeaconStateError(BeaconStateError),
    UnalignedCheckpoint { block_slot: Slot, state_slot: Slot },
    Arith(ArithError),
    StateAdvance(state_advance::Error),
}

impl From<BeaconStateError> for Error {
    fn from(e: BeaconStateError) -> Self {
        Error::BeaconStateError(e)
    }
}

impl From<ArithError> for Error {
    fn from(e: ArithError) -> Self {
        Error::Arith(e)
    }
}

/// The number of validator balance sets that are cached within `BalancesCache`.
const MAX_BALANCE_CACHE_SIZE: usize = 4;

#[derive(PartialEq, Clone, Debug)]
pub(crate) struct CacheItem {
    pub(crate) block_root: Hash256,
    pub(crate) epoch: Epoch,
    pub(crate) justified_balances: JustifiedBalances,
}

#[derive(PartialEq, Clone, Default, Debug)]
pub struct BalancesCache {
    pub(crate) items: Vec<CacheItem>,
}

impl BalancesCache {
    /// Add an entry for the given epoch boundary block root, built from `state`.
    ///
    /// The caller must pass a `state` at the epoch boundary slot, so that the cached balances
    /// match the checkpoint state exactly (see `on_verified_block`).
    pub fn insert<E: EthSpec>(
        &mut self,
        epoch_boundary_root: Hash256,
        state: &BeaconState<E>,
    ) -> Result<(), Error> {
        let epoch = state.current_epoch();
        if self.position(epoch_boundary_root, epoch).is_none() {
            self.insert_balances(
                epoch_boundary_root,
                epoch,
                JustifiedBalances::from_justified_state(state)?,
            );
        }

        Ok(())
    }

    fn insert_balances(&mut self, block_root: Hash256, epoch: Epoch, balances: JustifiedBalances) {
        if self.items.len() == MAX_BALANCE_CACHE_SIZE {
            self.items.remove(0);
        }
        self.items.push(CacheItem {
            block_root,
            epoch,
            justified_balances: balances,
        });
    }

    fn position(&self, block_root: Hash256, epoch: Epoch) -> Option<usize> {
        self.items
            .iter()
            .position(|item| item.block_root == block_root && item.epoch == epoch)
    }

    /// Get the balances for the given `block_root`, if any.
    ///
    /// If some balances are found, they are cloned from the cache.
    pub fn get(&mut self, block_root: Hash256, epoch: Epoch) -> Option<JustifiedBalances> {
        let i = self.position(block_root, epoch)?;
        Some(self.items[i].justified_balances.clone())
    }
}

/// Implements `fork_choice::ForkChoiceStore` in order to provide a persistent backing to the
/// `fork_choice::ForkChoice` struct.
#[derive(Debug, Educe)]
#[educe(PartialEq(bound(E: EthSpec, Hot: ItemStore, Cold: ItemStore)))]
pub struct BeaconForkChoiceStore<E: EthSpec, Hot: ItemStore, Cold: ItemStore> {
    #[educe(PartialEq(ignore))]
    store: Arc<HotColdDB<E, Hot, Cold>>,
    balances_cache: BalancesCache,
    time: Slot,
    finalized_checkpoint: Checkpoint,
    justified_checkpoint: Checkpoint,
    justified_balances: JustifiedBalances,
    weights_epoch: Epoch,
    justified_state_root: Hash256,
    unrealized_justified_checkpoint: Checkpoint,
    unrealized_justified_state_root: Hash256,
    unrealized_finalized_checkpoint: Checkpoint,
    proposer_boost_root: Hash256,
    equivocating_indices: BTreeSet<u64>,
    _phantom: PhantomData<E>,
}

impl<E, Hot, Cold> BeaconForkChoiceStore<E, Hot, Cold>
where
    E: EthSpec,
    Hot: ItemStore,
    Cold: ItemStore,
{
    fn weights_epoch(&self, checkpoint: Checkpoint) -> Epoch {
        self.store
            .spec
            .izar_fork_epoch
            .filter(|fork_epoch| *fork_epoch <= self.time.epoch(E::slots_per_epoch()))
            .map_or(checkpoint.epoch, |fork_epoch| {
                checkpoint.epoch.max(fork_epoch)
            })
    }

    fn get_justified_balances(
        &mut self,
        checkpoint: Checkpoint,
        state_root: Hash256,
    ) -> Result<(JustifiedBalances, Epoch), Error> {
        let epoch = self.weights_epoch(checkpoint);
        if let Some(balances) = self.balances_cache.get(checkpoint.root, epoch) {
            metrics::inc_counter(&metrics::BALANCES_CACHE_HITS);
            return Ok((balances, epoch));
        }
        metrics::inc_counter(&metrics::BALANCES_CACHE_MISSES);

        let state = if epoch == checkpoint.epoch {
            self.store
                .get_state(&state_root, None, true)
                .map_err(Error::FailedToReadState)?
                .ok_or(Error::MissingState(state_root))?
        } else {
            // Advance the original block at the checkpoint root, independent of the selected head.
            let block = self
                .store
                .get_blinded_block(&checkpoint.root)
                .map_err(Error::FailedToReadBlock)?
                .ok_or(Error::MissingBlock(checkpoint.root))?;
            let state_root = block.state_root();
            let mut state = self
                .store
                .get_state(&state_root, Some(block.slot()), true)
                .map_err(Error::FailedToReadState)?
                .ok_or(Error::MissingState(state_root))?;
            complete_state_advance(
                &mut state,
                Some(state_root),
                epoch.start_slot(E::slots_per_epoch()),
                None,
                &self.store.spec,
            )
            .map_err(Error::StateAdvance)?;
            state
        };
        let balances = JustifiedBalances::from_justified_state(&state)?;
        self.balances_cache
            .insert_balances(checkpoint.root, epoch, balances.clone());
        Ok((balances, epoch))
    }

    /// Initialize `Self` from some `anchor` checkpoint which may or may not be the genesis state.
    ///
    /// ## Specification
    ///
    /// Equivalent to:
    ///
    /// https://github.com/ethereum/eth2.0-specs/blob/v0.12.1/specs/phase0/fork-choice.md#get_forkchoice_store
    ///
    /// ## Notes:
    ///
    /// It is assumed that `anchor` is already persisted in `store`.
    pub fn get_forkchoice_store(
        store: Arc<HotColdDB<E, Hot, Cold>>,
        anchor: BeaconSnapshot<E>,
    ) -> Result<Self, Error> {
        let unadvanced_state_root = anchor.beacon_state_root();
        let mut anchor_state = anchor.beacon_state;
        let mut anchor_block_header = anchor_state.latest_block_header().clone();

        // The anchor state MUST be on an epoch boundary (it should be advanced by the caller).
        if !anchor_state
            .slot()
            .as_u64()
            .is_multiple_of(E::slots_per_epoch())
        {
            return Err(Error::UnalignedCheckpoint {
                block_slot: anchor_block_header.slot,
                state_slot: anchor_state.slot(),
            });
        }

        // Compute the accurate block root for the checkpoint block.
        if anchor_block_header.state_root.is_zero() {
            anchor_block_header.state_root = unadvanced_state_root;
        }
        let anchor_block_root = anchor_block_header.canonical_root();
        let anchor_epoch = anchor_state.current_epoch();
        let justified_checkpoint = Checkpoint {
            epoch: anchor_epoch,
            root: anchor_block_root,
        };
        let finalized_checkpoint = justified_checkpoint;
        let justified_balances = JustifiedBalances::from_justified_state(&anchor_state)?;
        let justified_state_root = anchor_state.canonical_root()?;

        Ok(Self {
            store,
            balances_cache: <_>::default(),
            time: anchor_state.slot(),
            justified_checkpoint,
            justified_balances,
            weights_epoch: justified_checkpoint.epoch,
            justified_state_root,
            finalized_checkpoint,
            unrealized_justified_checkpoint: justified_checkpoint,
            unrealized_justified_state_root: justified_state_root,
            unrealized_finalized_checkpoint: finalized_checkpoint,
            proposer_boost_root: Hash256::zero(),
            equivocating_indices: BTreeSet::new(),
            _phantom: PhantomData,
        })
    }

    /// Save the current state of `Self` to a `PersistedForkChoiceStore` which can be stored to the
    /// on-disk database.
    pub fn to_persisted(&self) -> PersistedForkChoiceStore {
        PersistedForkChoiceStore {
            time: self.time,
            finalized_checkpoint: self.finalized_checkpoint,
            justified_checkpoint: self.justified_checkpoint,
            justified_state_root: self.justified_state_root,
            unrealized_justified_checkpoint: self.unrealized_justified_checkpoint,
            unrealized_justified_state_root: self.unrealized_justified_state_root,
            unrealized_finalized_checkpoint: self.unrealized_finalized_checkpoint,
            proposer_boost_root: self.proposer_boost_root,
            equivocating_indices: self.equivocating_indices.clone(),
        }
    }

    /// Restore `Self` from a previously-generated `PersistedForkChoiceStore`.
    pub fn from_persisted(
        persisted: PersistedForkChoiceStore,
        store: Arc<HotColdDB<E, Hot, Cold>>,
    ) -> Result<Self, Error> {
        let justified_checkpoint = persisted.justified_checkpoint;
        let justified_state_root = persisted.justified_state_root;

        let mut fc_store = Self {
            store,
            balances_cache: <_>::default(),
            time: persisted.time,
            finalized_checkpoint: persisted.finalized_checkpoint,
            justified_checkpoint,
            justified_balances: JustifiedBalances::default(),
            weights_epoch: justified_checkpoint.epoch,
            justified_state_root,
            unrealized_justified_checkpoint: persisted.unrealized_justified_checkpoint,
            unrealized_justified_state_root: persisted.unrealized_justified_state_root,
            unrealized_finalized_checkpoint: persisted.unrealized_finalized_checkpoint,
            proposer_boost_root: persisted.proposer_boost_root,
            equivocating_indices: persisted.equivocating_indices,
            _phantom: PhantomData,
        };
        fc_store.set_justified_checkpoint(justified_checkpoint, justified_state_root)?;
        Ok(fc_store)
    }
}

impl<E, Hot, Cold> ForkChoiceStore<E> for BeaconForkChoiceStore<E, Hot, Cold>
where
    E: EthSpec,
    Hot: ItemStore,
    Cold: ItemStore,
{
    type Error = Error;

    fn get_current_slot(&self) -> Slot {
        self.time
    }

    fn set_current_slot(&mut self, slot: Slot) {
        self.time = slot
    }

    fn on_verified_block<Payload: AbstractExecPayload<E>>(
        &mut self,
        _block: BeaconBlockRef<E, Payload>,
        block_root: Hash256,
        state: &BeaconState<E>,
    ) -> Result<(), Self::Error> {
        let epoch = state.current_epoch();
        let epoch_boundary_slot = epoch.start_slot(E::slots_per_epoch());

        if state.slot() == epoch_boundary_slot {
            return self.balances_cache.insert(block_root, state);
        }

        let epoch_boundary_root = *state.get_block_root(epoch_boundary_slot)?;
        if self
            .balances_cache
            .position(epoch_boundary_root, epoch)
            .is_some()
        {
            return Ok(());
        }

        // The epoch boundary slot was skipped. We need to make sure to use the boundary state. If
        // not, a slashing included in first post boundary block would cause us to cache incorrect
        // balances.
        let epoch_boundary_state_root = *state.get_state_root(epoch_boundary_slot)?;
        debug!(
            slot = %epoch_boundary_slot,
            state_root = ?epoch_boundary_state_root,
            "Loading epoch boundary state for balances cache"
        );
        let _timer = metrics::start_timer(&metrics::BALANCES_CACHE_BOUNDARY_STATE_LOAD_TIMES);
        let update_cache = true;
        if let Some(epoch_boundary_state) = self
            .store
            .get_hot_state(&epoch_boundary_state_root, update_cache)
            .map_err(Error::FailedToReadState)?
        {
            self.balances_cache
                .insert(epoch_boundary_root, &epoch_boundary_state)?;
        }

        Ok(())
    }

    fn justified_checkpoint(&self) -> &Checkpoint {
        &self.justified_checkpoint
    }

    fn justified_state_root(&self) -> Hash256 {
        self.justified_state_root
    }

    fn justified_balances(&self) -> &JustifiedBalances {
        &self.justified_balances
    }

    fn finalized_checkpoint(&self) -> &Checkpoint {
        &self.finalized_checkpoint
    }

    fn unrealized_justified_checkpoint(&self) -> &Checkpoint {
        &self.unrealized_justified_checkpoint
    }

    fn unrealized_justified_state_root(&self) -> Hash256 {
        self.unrealized_justified_state_root
    }

    fn unrealized_finalized_checkpoint(&self) -> &Checkpoint {
        &self.unrealized_finalized_checkpoint
    }

    fn proposer_boost_root(&self) -> Hash256 {
        self.proposer_boost_root
    }

    fn set_finalized_checkpoint(&mut self, checkpoint: Checkpoint) {
        self.finalized_checkpoint = checkpoint
    }

    fn set_justified_checkpoint(
        &mut self,
        checkpoint: Checkpoint,
        justified_state_root: Hash256,
    ) -> Result<(), Error> {
        let (balances, epoch) = self.get_justified_balances(checkpoint, justified_state_root)?;
        self.justified_checkpoint = checkpoint;
        self.justified_state_root = justified_state_root;
        self.justified_balances = balances;
        self.weights_epoch = epoch;
        Ok(())
    }

    fn refresh_justified_balances(&mut self) -> Result<(), Error> {
        if self.weights_epoch != self.weights_epoch(self.justified_checkpoint) {
            let (balances, epoch) =
                self.get_justified_balances(self.justified_checkpoint, self.justified_state_root)?;
            self.justified_balances = balances;
            self.weights_epoch = epoch;
        }
        Ok(())
    }

    fn boost_parent_equivocating_weight(&self, parent: &proto_array::Block) -> Result<u64, Error> {
        if self.equivocating_indices.is_empty() {
            return Ok(0);
        }
        let mut state = self
            .store
            .get_state(&parent.state_root, Some(parent.slot), true)
            .map_err(Error::FailedToReadState)?
            .ok_or(Error::MissingState(parent.state_root))?;
        state.build_committee_cache(RelativeEpoch::Current, &self.store.spec)?;
        let balances = &self.justified_balances;
        state
            .get_beacon_committees_at_slot(parent.slot)?
            .iter()
            .flat_map(|committee| committee.committee)
            .filter(|&&index| self.equivocating_indices.contains(&(index as u64)))
            .try_fold(0u64, |total, &index| {
                let balance = balances.effective_balances.get(index).copied().unwrap_or(0);
                let slashed = balances
                    .slashed_balances
                    .get(&(index as u64))
                    .copied()
                    .unwrap_or(0);
                Ok(total.safe_add(balance)?.safe_add(slashed)?)
            })
    }

    fn set_unrealized_justified_checkpoint(&mut self, checkpoint: Checkpoint, state_root: Hash256) {
        self.unrealized_justified_checkpoint = checkpoint;
        self.unrealized_justified_state_root = state_root;
    }

    fn set_unrealized_finalized_checkpoint(&mut self, checkpoint: Checkpoint) {
        self.unrealized_finalized_checkpoint = checkpoint;
    }

    fn set_proposer_boost_root(&mut self, proposer_boost_root: Hash256) {
        self.proposer_boost_root = proposer_boost_root;
    }

    fn equivocating_indices(&self) -> &BTreeSet<u64> {
        &self.equivocating_indices
    }

    fn extend_equivocating_indices(&mut self, indices: impl IntoIterator<Item = u64>) {
        self.equivocating_indices.extend(indices);
    }
}

pub type PersistedForkChoiceStore = PersistedForkChoiceStoreV28;

/// A container which allows persisting the `BeaconForkChoiceStore` to the on-disk database.
#[superstruct(variants(V28), variant_attributes(derive(Encode, Decode)), no_enum)]
pub struct PersistedForkChoiceStore {
    pub time: Slot,
    pub finalized_checkpoint: Checkpoint,
    pub justified_checkpoint: Checkpoint,
    pub justified_state_root: Hash256,
    pub unrealized_justified_checkpoint: Checkpoint,
    pub unrealized_justified_state_root: Hash256,
    pub unrealized_finalized_checkpoint: Checkpoint,
    pub proposer_boost_root: Hash256,
    pub equivocating_indices: BTreeSet<u64>,
}

#[cfg(test)]
mod tests {
    use super::*;
    use types::{Spec, Validator};

    type E = Spec;

    #[test]
    fn balances_cache_hit_matches_justified_state() {
        let spec = E::default_spec();
        let mut state: BeaconState<E> = BeaconState::new(0, <_>::default(), &spec);
        for i in 0..4u64 {
            state
                .validators_mut()
                .push(Validator {
                    effective_balance: 32_000_000_000,
                    slashed: i == 1,
                    activation_epoch: Epoch::new(0),
                    exit_epoch: spec.far_future_epoch,
                    withdrawable_epoch: spec.far_future_epoch,
                    ..Default::default()
                })
                .unwrap();
        }

        let block_root = Hash256::repeat_byte(1);
        let mut cache = BalancesCache::default();
        cache.insert(block_root, &state).unwrap();

        let cached = cache.get(block_root, state.current_epoch()).unwrap();
        let expected = JustifiedBalances::from_justified_state(&state).unwrap();
        assert_eq!(cached, expected);
        assert!(!cached.slashed_balances.is_empty());
        assert!(cache.get(block_root, state.current_epoch() + 1).is_none());
    }
}
