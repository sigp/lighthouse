//! Performance optimizations for the Fast Confirmation Rule.
//!
//! Nothing here is a spec function; each item computes a spec-defined quantity (e.g. the
//! per-block `get_attestation_score`) via a faster algorithm. They are deliberately kept out of
//! `lib.rs` so that module reads as the spec algorithm.

use crate::slot_assignments::SlotAssignments;
use crate::{BalanceSourceData, BalanceSourceKey, Error};
use proto_array::core::{ProtoArray, VoteTracker};
use safe_arith::SafeArith;
use std::cell::{OnceCell, RefCell};
use std::collections::{BTreeSet, HashMap};
use types::{Checkpoint, Epoch, Hash256, Slot};

/// An observed-justified checkpoint paired with the balance snapshot anchored to it.
///
/// The fields are private and can only be set together through [`Self::new`], so the spec tracking
/// variable and its `get_*_balance_source` data cannot drift apart by accident. The balances carry
/// their own `checkpoint` (the one they were built for); [`Self::is_stale`] reports when that lags
/// the tracked `checkpoint` and a rebuild is due.
#[derive(Clone, Debug)]
pub struct CheckpointAndBalance {
    checkpoint: Checkpoint,
    balances: BalanceSourceData,
}

impl CheckpointAndBalance {
    pub fn new(checkpoint: Checkpoint, balances: BalanceSourceData) -> Self {
        Self {
            checkpoint,
            balances,
        }
    }

    pub fn checkpoint(&self) -> Checkpoint {
        self.checkpoint
    }

    pub fn balances(&self) -> &BalanceSourceData {
        &self.balances
    }
}

/// Cached implementation of the spec's `get_attestation_score`.
///
/// The Python spec computes `get_attestation_score(store, node, balance_source)` independently
/// for each candidate block. Lighthouse computes the same scores for a canonical chain segment in
/// one pass and then serves individual `get_attestation_score` calls from this cache.
pub(crate) struct AttestationScoreCache {
    scores: HashMap<Hash256, u64>,
}

impl AttestationScoreCache {
    pub(crate) fn for_chain(
        proto_array: &ProtoArray,
        chain: &[Hash256],
        terminal_slot: Slot,
        balance_source: &BalanceSourceData,
        votes: &[VoteTracker],
        equivocating_indices: &BTreeSet<u64>,
    ) -> Result<Self, Error> {
        Ok(Self {
            scores: precompute_chain_attestation_scores(
                proto_array,
                chain,
                terminal_slot,
                balance_source,
                votes,
                equivocating_indices,
            )?,
        })
    }

    pub(crate) fn get_attestation_score(&self, block_root: Hash256) -> Option<u64> {
        self.scores.get(&block_root).copied()
    }
}

/// Memoizes one O(V) `compute_honest_ffg_support` sweep so both FFG predicates can share it within
/// a single `get_latest_confirmed` call. The cache owns no FCR logic; callers provide the spec
/// computation as a closure.
pub(crate) struct HonestFfgSupportCache {
    support: OnceCell<u64>,
}

impl HonestFfgSupportCache {
    pub(crate) fn new() -> Self {
        Self {
            support: OnceCell::new(),
        }
    }

    pub(crate) fn get_or_compute(
        &self,
        compute: impl FnOnce() -> Result<u64, Error>,
    ) -> Result<u64, Error> {
        if let Some(support) = self.support.get() {
            return Ok(*support);
        }
        let support = compute()?;
        let _ = self.support.set(support);
        Ok(support)
    }
}

/// Committee weights for ranges that end at `end_slot`, built once per balance source in one
/// `get_latest_confirmed` call.
///
/// Each validator's balance goes in the bucket of its latest duty at or before `end_slot`. The
/// weight from `start_slot` is the sum of the buckets from `start_slot` on, so each validator
/// counts once.
pub(crate) struct CommitteeWeightCache {
    end_slot: Option<Slot>,
    weights: RefCell<Vec<CommitteeWeights>>,
}

struct CommitteeWeights {
    balance_key: BalanceSourceKey,
    window_start_slot: Slot,
    weight_from: Vec<u64>,
}

impl CommitteeWeights {
    fn new(
        balance_source: &BalanceSourceData,
        slot_assignments: &SlotAssignments,
        end_slot: Slot,
    ) -> Result<Self, Error> {
        let window_start_slot = slot_assignments.window_start_slot();
        let mut weight_from = vec![0u64; slot_assignments.window_len()?];
        for (val_idx, balance) in balance_source.active_indices() {
            if let Some(slot) = slot_assignments.latest_duty_at_or_before(val_idx, end_slot)? {
                let index = slot.safe_sub(window_start_slot)?.as_usize();
                weight_from
                    .get_mut(index)
                    .ok_or(Error::IndexOutOfBounds(index))?
                    .safe_add_assign(balance)?;
            }
        }
        let mut total = 0u64;
        for weight in weight_from.iter_mut().rev() {
            total.safe_add_assign(*weight)?;
            *weight = total;
        }
        Ok(Self {
            balance_key: balance_source.key,
            window_start_slot,
            weight_from,
        })
    }

    fn weight(&self, start_slot: Slot) -> Result<u64, Error> {
        let index = start_slot
            .max(self.window_start_slot)
            .safe_sub(self.window_start_slot)?
            .as_usize();
        Ok(self.weight_from.get(index).copied().unwrap_or(0))
    }
}

impl CommitteeWeightCache {
    pub(crate) fn new(end_slot: Option<Slot>) -> Self {
        Self {
            end_slot,
            weights: RefCell::new(Vec::new()),
        }
    }

    /// `None` if `end_slot` is not the cached end slot.
    pub(crate) fn get_or_compute(
        &self,
        balance_source: &BalanceSourceData,
        slot_assignments: &SlotAssignments,
        start_slot: Slot,
        end_slot: Slot,
    ) -> Result<Option<u64>, Error> {
        if self.end_slot != Some(end_slot) {
            return Ok(None);
        }
        if let Some(weights) = self
            .weights
            .borrow()
            .iter()
            .find(|weights| weights.balance_key == balance_source.key)
        {
            return weights.weight(start_slot).map(Some);
        }
        let weights = CommitteeWeights::new(balance_source, slot_assignments, end_slot)?;
        let weight = weights.weight(start_slot)?;
        self.weights.borrow_mut().push(weights);
        Ok(Some(weight))
    }
}

/// Identity hasher for `u64` keys derived from block-root byte prefixes.
///
/// The aggregation and projection maps below already store/compare the full key, so the prefix only
/// chooses a bucket. Avoiding SipHash over 32-byte roots matters in the same per-validator loops that
/// dominate the 1M-validator FCR benchmarks.
#[derive(Default)]
struct IdentityU64Hasher(u64);
impl std::hash::Hasher for IdentityU64Hasher {
    fn finish(&self) -> u64 {
        self.0
    }
    fn write(&mut self, _: &[u8]) {}
    fn write_u64(&mut self, n: u64) {
        self.0 = n;
    }
}

/// First 8 bytes of a block root as a `u64` (roots are uniformly distributed, so this is a good
/// hash). The stored full key disambiguates the (2⁻⁶⁴) prefix collision.
fn root_prefix(root: &Hash256) -> u64 {
    u64::from_le_bytes(
        root.as_slice()[..8]
            .try_into()
            .expect("Hash256 is 32 bytes"),
    )
}

/// A key that can be hashed cheaply from the block root it contains.
pub(crate) trait RootKey: Copy + Eq {
    fn prefix_hash(&self) -> u64;
}

impl RootKey for Hash256 {
    fn prefix_hash(&self) -> u64 {
        root_prefix(self)
    }
}

impl RootKey for (Hash256, Epoch) {
    fn prefix_hash(&self) -> u64 {
        root_prefix(&self.0) ^ self.1.as_u64()
    }
}

#[derive(Copy, Clone, PartialEq, Eq)]
struct PrefixKey<K: RootKey>(K);

impl<K: RootKey> std::hash::Hash for PrefixKey<K> {
    fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
        state.write_u64(self.0.prefix_hash());
    }
}

/// Aggregates validator balances by vote key before running expensive per-key work.
///
/// This intentionally changes the shape of the spec's per-validator loops, but not the result:
/// summing balances before projection/checkpoint lookup is equivalent to summing matching
/// validators after lookup, and avoids repeating the same ancestor walk for every validator with
/// the same latest message.
pub(crate) struct RootBalanceMap<K: RootKey> {
    map: HashMap<PrefixKey<K>, u64, std::hash::BuildHasherDefault<IdentityU64Hasher>>,
}

impl<K: RootKey> RootBalanceMap<K> {
    pub(crate) fn new() -> Self {
        Self {
            map: HashMap::default(),
        }
    }

    pub(crate) fn add(&mut self, key: K, balance: u64) -> Result<(), Error> {
        self.map
            .entry(PrefixKey(key))
            .or_insert(0)
            .safe_add_assign(balance)?;
        Ok(())
    }

    pub(crate) fn iter(&self) -> impl Iterator<Item = (K, u64)> + '_ {
        self.map.iter().map(|(key, &balance)| (key.0, balance))
    }
}

/// Projects a vote root onto the canonical chain segment: the deepest segment position the vote
/// descends from (the deepest block it "covers"). An off-segment vote walks up its ancestors until
/// it rejoins the segment; a vote deeper than the tip resolves to the tip; a vote touching only
/// blocks at/below the terminal resolves to `None`.
///
/// ```text
///   segment (terminal T excluded), positions A=0, B=1, C=2 (C = tip):
///
///       Z ── T ── [ A ── B ── C ] ── D
///                        \
///                         X ── Y   (X ── Y = side branch off B; D = child of tip C)
///
///   project(C) -> 2     C is on the segment
///   project(Y) -> 1     walk Y → X → B; B is the deepest on-segment ancestor
///   project(D) -> 2     D (deeper than the tip) walks up to the tip C
///   project(Z) -> None  Z is below the terminal T; covers nothing on the segment
/// ```
struct ChainProjector<'a> {
    proto_array: &'a ProtoArray,
    /// node index → position on the canonical chain segment.
    index_to_position: HashMap<usize, usize>,
    terminal_slot: Slot,
}

impl<'a> ChainProjector<'a> {
    fn new(proto_array: &'a ProtoArray, chain: &[Hash256], terminal_slot: Slot) -> Self {
        let mut index_to_position = HashMap::with_capacity(chain.len());
        for (pos, root) in chain.iter().enumerate() {
            if let Some(&idx) = proto_array.indices.get(root) {
                index_to_position.insert(idx, pos);
            }
        }
        Self {
            proto_array,
            index_to_position,
            terminal_slot,
        }
    }

    /// The deepest canonical position `vote_root` descends from, or `None` if it covers no block
    /// on the segment.
    fn project(&self, vote_root: Hash256) -> Option<usize> {
        let &start_idx = self.proto_array.indices.get(&vote_root)?;
        let mut idx = start_idx;
        loop {
            if let Some(&pos) = self.index_to_position.get(&idx) {
                return Some(pos);
            }
            let node = self.proto_array.nodes.get(idx)?;
            if node.slot() <= self.terminal_slot {
                break;
            }
            idx = node.parent()?;
        }
        None
    }
}

/// Precompute the per-block attestation score (spec's `get_attestation_score`) for every block on
/// `chain`, ordered `terminal_root`-exclusive .. `chain_tip`-inclusive, with `terminal_slot` the
/// terminal's slot.
///
/// One pass in place of B separate O(V × depth) `get_attestation_score` calls. Pure optimization —
/// not a spec function.
pub fn precompute_chain_attestation_scores(
    proto_array: &ProtoArray,
    chain: &[Hash256],
    terminal_slot: Slot,
    balance_source: &BalanceSourceData,
    votes: &[VoteTracker],
    equivocating_indices: &BTreeSet<u64>,
) -> Result<HashMap<Hash256, u64>, Error> {
    let vote_balances = aggregate_vote_balances(balance_source, votes, equivocating_indices)?;

    // Charge each vote root's balance to the deepest chain block it covers, then suffix-sum so every
    // block inherits its descendants' weight — one O(V × depth) pass instead of B ancestor walks.
    let chain_len = chain.len();
    let mut score_at_position = vec![0u64; chain_len];
    let projector = ChainProjector::new(proto_array, chain, terminal_slot);

    for (vote_root, balance) in vote_balances.iter() {
        let Some(pos) = projector.project(vote_root) else {
            continue;
        };
        let score = score_at_position
            .get_mut(pos)
            .ok_or(Error::IndexOutOfBounds(pos))?;
        *score = score.safe_add(balance)?;
    }

    // Suffix sum: a vote covering position j also covers all ancestors at positions 0..j.
    let mut scores = HashMap::with_capacity(chain_len);
    let mut running = 0u64;
    for i in (0..chain_len).rev() {
        running = running.safe_add(score_at_position[i])?;
        scores.insert(chain[i], running);
    }
    Ok(scores)
}

/// Sum unslashed balances by LMD vote root (skipping zero and equivocating votes), so the ancestor
/// projection runs once per distinct root rather than once per validator.
pub(crate) fn aggregate_vote_balances(
    balance_source: &BalanceSourceData,
    votes: &[VoteTracker],
    equivocating_indices: &BTreeSet<u64>,
) -> Result<RootBalanceMap<Hash256>, Error> {
    let mut balance_by_vote_root = RootBalanceMap::<Hash256>::new();

    for (val_idx, vote) in votes.iter().enumerate() {
        let vote_root = vote.current_root();
        if vote_root.is_zero() || equivocating_indices.contains(&(val_idx as u64)) {
            continue;
        }
        let balance = balance_source.unslashed_balance(val_idx);
        if balance == 0 {
            continue;
        }
        balance_by_vote_root.add(vote_root, balance)?;
    }

    Ok(balance_by_vote_root)
}
