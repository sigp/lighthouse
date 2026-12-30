//! The Merkle tree over the `2^32` one-time keys. A key pruned at `b` has the leaves `0..2^b`. On each level from `b`
//! to 31, node `1` is a surrogate: a node derived from the seed, in place of the missing subtree.

use crate::*;

/// The lowest level a [`Tree`] stores, whose nodes each have `2^10` leaves under them.
pub(crate) const CACHED_LEVEL: usize = 10;

/// The Merkle node at height `level` and index `j`: `Th(P, ADRSc(TREE, 0, level, j), left | right)`.
pub fn node(pp: &PublicParam, level: usize, j: u32, children: &[Digest; 2]) -> Digest {
    th_digests(pp, &node_adrs(level, j), children)
}

/// The address of node `j` at `level`.
pub fn node_adrs(level: usize, j: u32) -> Adrs {
    adrs(ADRS_TREE, 0, level as u32, j)
}

/// The root that `leaf`, at leaf index `e`, and its `path` reach.
pub(crate) fn tree_fold(pp: &PublicParam, e: LeafIndex, leaf: Digest, path: &[Digest]) -> Digest {
    keccak256::path_fold(leaf, e as usize, path, |level, j, children| {
        node(pp, level, j as u32, children)
    })
}
// `e as usize` keeps every bit of a leaf index.
const _: () = assert!(usize::BITS >= LeafIndex::BITS);

/// The index of the node of `level` above `leaf`.
pub(crate) fn above(leaf: LeafIndex, level: usize) -> u32 {
    (u64::from(leaf) >> level) as u32
}

/// Node `j` of `level`: `nodes[j - first]` if it exists, else the surrogate.
#[cfg(feature = "std")]
fn node_or_surrogate(pp: &PublicParam, seed: &SecretKey, nodes: &[Digest], first: u32, level: usize, j: u32) -> Digest {
    let real = j.checked_sub(first).and_then(|k| nodes.get(k as usize));
    real.copied().unwrap_or_else(|| surrogate(pp, seed, level, j))
}

/// The surrogate node `j` of `level`: the first `n` bytes of SHAKE256 of `P | ADRSc(SURROGATE, 0, level, j) | S`.
#[cfg(feature = "std")]
fn surrogate(pp: &PublicParam, seed: &SecretKey, level: usize, j: u32) -> Digest {
    let mut out = [[0; N]];
    secrets(pp, seed, &adrs(ADRS_SURROGATE, 0, level as u32, j), &mut out);
    out[0]
}

/// Levels `from..=to`, built up from `base`: the nodes of level `from`, starting at node `first`.
#[cfg(feature = "std")]
fn levels(
    pp: &PublicParam,
    seed: &SecretKey,
    first: u32,
    from: usize,
    to: usize,
    base: Vec<Digest>,
) -> Vec<Vec<Digest>> {
    let mut levels = vec![base];
    for level in from + 1..=to {
        let below = levels.last().unwrap();
        let (first_below, first) = (first >> (level - 1 - from), first >> (level - from));
        let child = |c| node_or_surrogate(pp, seed, below, first_below, level - 1, c);
        // As `node` computes them, one batch per level.
        let nodes = (first..first + below.len().div_ceil(2) as u32)
            .map(|j| (node_adrs(level, j), [child(2 * j), child(2 * j + 1)]));
        levels.push(th_many(pp, Vec::from_iter(nodes).into_iter()));
    }
    levels
}

/// The number of nodes at [`CACHED_LEVEL`]: `2^(b - CACHED_LEVEL)`, at least 1.
#[cfg(feature = "std")]
fn cached_nodes(b: u32) -> usize {
    1 << (b as usize).saturating_sub(CACHED_LEVEL)
}

/// Levels `0..=CACHED_LEVEL` under the [`CACHED_LEVEL`] node above `leaf`.
#[cfg(feature = "std")]
pub(crate) fn subtree(pp: &PublicParam, seed: &SecretKey, b: u32, leaf: LeafIndex) -> Vec<Vec<Digest>> {
    subtree_at(pp, seed, b, leaf, CACHED_LEVEL)
}

#[cfg(feature = "std")]
fn subtree_at(pp: &PublicParam, seed: &SecretKey, b: u32, leaf: LeafIndex, height: usize) -> Vec<Vec<Digest>> {
    let first = above(leaf, height) << height;
    // Keep the WOTS working set bounded by the original level-10 batch size.
    let leaves = 1 << (b as usize).min(height);
    let batch = 1 << CACHED_LEVEL;
    let mut base = Vec::with_capacity(leaves);
    for offset in (0..leaves).step_by(batch) {
        base.extend(wots_public_leaves(
            pp,
            seed,
            first + offset as u32,
            batch.min(leaves - offset),
        ));
    }
    levels(pp, seed, first, 0, height, base)
}

/// The tree of a key pruned at `b`: level `cached_level + k` is `upper[k]`.
#[cfg(feature = "std")]
pub(crate) struct Tree {
    pub(crate) b: u32,
    cached_level: usize,
    upper: Vec<Vec<Digest>>,
}

#[cfg(feature = "std")]
impl Tree {
    pub(crate) fn build(pp: &PublicParam, seed: &SecretKey, b: u32) -> Self {
        let cached = (0..cached_nodes(b) as u32)
            .map(|j| subtree(pp, seed, b, j << CACHED_LEVEL)[CACHED_LEVEL][0])
            .collect();
        Self::over(pp, seed, b, CACHED_LEVEL, cached)
    }

    /// The tree over `cached`, its nodes at `cached_level`.
    fn over(pp: &PublicParam, seed: &SecretKey, b: u32, cached_level: usize, cached: Vec<Digest>) -> Self {
        let upper = levels(pp, seed, 0, cached_level, LOG_LIFETIME, cached);
        Self { b, cached_level, upper }
    }

    /// The tree over the bytes of [`Self::cached`]. `None` if the node count is wrong.
    pub(crate) fn load(pp: &PublicParam, seed: &SecretKey, b: u32, cached: &[u8]) -> Option<Self> {
        let (cached, []) = cached.as_chunks::<N>() else {
            return None;
        };
        let level = if cached.len() == cached_nodes(b) {
            CACHED_LEVEL
        } else if b as usize == LOG_LIFETIME {
            [13, 16]
                .into_iter()
                .find(|&level| cached.len() == 1 << (LOG_LIFETIME - level))?
        } else {
            return None;
        };
        Some(Self::over(pp, seed, b, level, cached.to_vec()))
    }

    /// The nodes at the loaded or generated cache level.
    pub(crate) fn cached(&self) -> &[Digest] {
        &self.upper[0]
    }

    pub(crate) fn root(&self) -> Digest {
        self.upper[LOG_LIFETIME - self.cached_level][0]
    }

    /// The path of `leaf`, a leaf of the tree.
    pub(crate) fn path(&self, pp: &PublicParam, seed: &SecretKey, leaf: LeafIndex) -> [Digest; LOG_LIFETIME] {
        let height = self.cached_level;
        let lower = subtree_at(pp, seed, self.b, leaf, height);
        core::array::from_fn(|level| {
            let (nodes, first) = match level.checked_sub(height) {
                None => (&lower[level], above(leaf, height) << (height - level)),
                Some(k) => (&self.upper[k], 0),
            };
            node_or_surrogate(pp, seed, nodes, first, level, above(leaf, level) ^ 1)
        })
    }
}

#[cfg(all(test, feature = "std"))]
mod tests {
    use super::*;

    /// Node `j` of `level`, computed directly: real if a leaf below `2^b` is under it, else a surrogate.
    fn by_the_rule(pp: &PublicParam, seed: &SecretKey, b: u32, level: usize, j: u32) -> Digest {
        if u64::from(j) > ((1u64 << b) - 1) >> level {
            node_or_surrogate(pp, seed, &[], 0, level, j)
        } else if level == 0 {
            crate::wots::tests::one_key_leaf(pp, seed, j)
        } else {
            let child = |c| by_the_rule(pp, seed, b, level - 1, c);
            node(pp, level, j, &[child(2 * j), child(2 * j + 1)])
        }
    }

    /// `Tree::build` gives the same root as `by_the_rule`, for `b` below, at and above [`CACHED_LEVEL`].
    #[test]
    fn root_follows_the_rule() {
        let seed = [5; 32];
        for b in [0, 1, 3, 10, 11] {
            let (pp, _) = key_values(&seed, &(0..=((1u64 << b) - 1) as LeafIndex));
            let root = Tree::build(&pp, &seed, b).root();
            assert_eq!(root, by_the_rule(&pp, &seed, b, LOG_LIFETIME, 0), "b = {b}");
        }
    }
}
