//! Keys, signing and verification. The secret key holds the upper tree and caches the current signing subtree.

#[cfg(feature = "std")]
use core::ops::RangeInclusive;

use crate::*;

/// A leanXMSS public key: a public parameter and a Merkle root, ordered as its bytes.
// The fields keep this order, not the bytes', so that the pinned verifier's layout stays the one the machine-code
// proofs (`formal/Proofs/lean_sig_asm`) model: hence `Ord` by hand.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct LeanXmssPublicKey {
    pub(crate) merkle_root: Digest,
    pub(crate) public_param: PublicParam,
}

impl Ord for LeanXmssPublicKey {
    fn cmp(&self, other: &Self) -> core::cmp::Ordering {
        (self.public_param, self.merkle_root).cmp(&(other.public_param, other.merkle_root))
    }
}

impl PartialOrd for LeanXmssPublicKey {
    fn partial_cmp(&self, other: &Self) -> Option<core::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl LeanXmssPublicKey {
    pub fn to_bytes(&self) -> [u8; PUB_KEY_SIZE] {
        let mut out = [0u8; PUB_KEY_SIZE];
        out[..N].copy_from_slice(&self.public_param);
        out[N..].copy_from_slice(&self.merkle_root);
        out
    }

    pub fn from_bytes(bytes: &[u8; PUB_KEY_SIZE]) -> Self {
        Self {
            public_param: bytes[..N].try_into().unwrap(),
            merkle_root: bytes[N..].try_into().unwrap(),
        }
    }
}

/// Pops the first `L` bytes of `rest`.
fn take<const L: usize>(rest: &mut &[u8]) -> [u8; L] {
    let (first, tail) = rest.split_first_chunk().unwrap();
    *rest = tail;
    *first
}

/// A leanXMSS signature, at one leaf index.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct LeanXmssSignature {
    pub(crate) leaf_index: LeafIndex,
    pub(crate) randomizer: Randomizer,
    pub(crate) chain_values: [Digest; V],
    pub(crate) path: [Digest; LOG_LIFETIME],
}

impl LeanXmssSignature {
    pub fn leaf_index(&self) -> LeafIndex {
        self.leaf_index
    }

    /// The [`SIG_SIZE`] bytes of the signature: its 4-byte big-endian leaf index, the randomizer, the chain values,
    /// then the path.
    pub fn to_bytes(&self) -> [u8; SIG_SIZE] {
        let mut out = [0; SIG_SIZE];
        let mut at = 0;
        let parts: [&[u8]; 4] = [
            &self.leaf_index.to_be_bytes(),
            &self.randomizer,
            self.chain_values.as_flattened(),
            self.path.as_flattened(),
        ];
        for part in parts {
            out[at..at + part.len()].copy_from_slice(part);
            at += part.len();
        }
        debug_assert_eq!(at, SIG_SIZE);
        out
    }

    /// The signature whose bytes are `bytes` ([`Self::to_bytes`]).
    pub fn from_bytes(bytes: &[u8; SIG_SIZE]) -> Self {
        let mut rest = &bytes[..];
        let signature = Self {
            leaf_index: LeafIndex::from_be_bytes(take(&mut rest)),
            randomizer: take(&mut rest),
            chain_values: core::array::from_fn(|_| take(&mut rest)),
            path: core::array::from_fn(|_| take(&mut rest)),
        };
        debug_assert!(rest.is_empty());
        signature
    }
}

/// A key that signs: its seed, `SK.prf`, its public key and its tree from level 10 up. Dropping it wipes the seed and
/// `SK.prf` (best effort).
#[cfg(feature = "std")]
pub struct LeanXmssExpandedSecretKey {
    key_seed: SecretKey,
    sk_prf: SkPrf,
    public_key: LeanXmssPublicKey,
    tree: Tree,
}

#[cfg(feature = "std")]
impl Drop for LeanXmssExpandedSecretKey {
    fn drop(&mut self) {
        wipe(&mut self.key_seed);
        wipe(&mut self.sk_prf);
    }
}

#[cfg(feature = "std")]
impl core::fmt::Debug for LeanXmssExpandedSecretKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("LeanXmssExpandedSecretKey")
            .field("public_key", &self.public_key())
            .field("leaf_indices", &self.leaf_indices())
            .finish_non_exhaustive()
    }
}

/// The full key of `key_seed` (`b = 32`) and its public key. Hashes all `2^32` one-time keys on one thread, which is
/// slow and can't be interrupted or resumed: keep the key's cache ([`LeanXmssExpandedSecretKey::cache_to_bytes`]).
#[cfg(feature = "std")]
pub fn key_gen(key_seed: &SecretKey) -> (LeanXmssExpandedSecretKey, LeanXmssPublicKey) {
    let sk = LeanXmssExpandedSecretKey::pruned(key_seed, LOG_LIFETIME as u32).expect("b = 32");
    let pk = sk.public_key;
    (sk, pk)
}

/// `0..=2^b - 1`, or `None` if `b > 32`.
#[cfg(feature = "std")]
fn pruned_leaves(b: u32) -> Option<RangeInclusive<LeafIndex>> {
    (b <= LOG_LIFETIME as u32).then(|| 0..=((1u64 << b) - 1) as LeafIndex)
}

/// Signs `message` at `leaf_index`, deterministically. A leaf index is a one-time key: never sign two different
/// messages at one leaf index of a key.
///
/// # Panics
///
/// When `leaf_index` is outside a pruned key's range. When none of the `2^32` randomizer trials gives a codeword, with
/// probability below `exp(-2^15)`: impossible in practice.
#[cfg(feature = "std")]
pub fn sign(sk: &LeanXmssExpandedSecretKey, message: &Message, leaf_index: LeafIndex) -> LeanXmssSignature {
    assert!(
        sk.leaf_indices().contains(&leaf_index),
        "leaf index {leaf_index} is outside the pruned key's range"
    );
    let (pp, root, seed) = (&sk.public_key.public_param, &sk.public_key.merkle_root, &sk.key_seed);
    let (randomizer, chain_values) =
        wots_sign(pp, root, seed, &sk.sk_prf, leaf_index, message).expect("an admissible encoding");
    LeanXmssSignature {
        leaf_index,
        randomizer,
        chain_values,
        path: sk.tree.path(pp, seed, leaf_index),
    }
}

#[cfg(feature = "std")]
impl LeanXmssExpandedSecretKey {
    /// The key of `key_seed` pruned at `b`. Its tree is built, or loaded from `cached` (a public key and the cached
    /// level's bytes). `None` if `b > 32` or `cached` doesn't match.
    fn new(key_seed: &SecretKey, b: u32, cached: Option<(&LeanXmssPublicKey, usize, &[u8])>) -> Option<Self> {
        let (public_param, mut sk_prf) = key_values(key_seed, &pruned_leaves(b)?);
        let tree = match cached {
            None => Some(Tree::build(&public_param, key_seed, b)),
            // Cheap check first: a wrong seed or `b` gives a wrong public parameter.
            Some((public_key, _, _)) if public_key.public_param != public_param => None,
            Some((_, level, cached)) => Tree::load(&public_param, key_seed, b, level, cached),
        };
        let key = tree.map(|tree| Self {
            key_seed: *key_seed,
            sk_prf,
            public_key: LeanXmssPublicKey {
                merkle_root: tree.root(),
                public_param,
            },
            tree,
        });
        // Only the key, if any, keeps `SK.prf`.
        wipe(&mut sk_prf);
        key
    }

    /// The specification's `keygen S b`: a key with the leaf indices `0..2^b`. `b = 32` is the full key
    /// ([`key_gen`]). Never use one seed with two values of `b`. `None` if `b > 32`.
    pub fn pruned(key_seed: &SecretKey, b: u32) -> Option<Self> {
        Self::new(key_seed, b, None)
    }

    /// The key's leaf indices and one level of its tree, which hold no secret.
    pub fn cache_to_bytes(&self) -> Vec<u8> {
        let leaves = self.leaf_indices();
        let mut out = [leaves.start().to_le_bytes(), leaves.end().to_le_bytes()].concat();
        out.extend(self.tree.cached().as_flattened());
        out
    }

    /// Loads a key from its seed, its public key and the bytes of [`Self::cache_to_bytes`]. `None` if they don't
    /// match.
    ///
    /// `public_key` must come from a trusted place, not from next to the cache: nothing ties its root to the seed, so
    /// a forged root and cache could make the key reuse a one-time key.
    pub fn from_cache_bytes(key_seed: &SecretKey, public_key: &LeanXmssPublicKey, bytes: &[u8]) -> Option<Self> {
        // The native encoding omits the height. Small pruned ranges can have one
        // node at several heights, so the authenticated root disambiguates them.
        [CACHED_LEVEL, 13, 16]
            .into_iter()
            .find_map(|level| Self::from_cache_bytes_at_level(key_seed, public_key, level, bytes))
    }

    /// Restore nodes at the height explicitly recorded by an ERC-8519 cache.
    pub fn from_cache_bytes_at_level(
        key_seed: &SecretKey,
        public_key: &LeanXmssPublicKey,
        level: usize,
        bytes: &[u8],
    ) -> Option<Self> {
        if ![CACHED_LEVEL, 13, 16].contains(&level) {
            return None;
        }
        let (first, rest) = bytes.split_first_chunk()?;
        let (last, cached) = rest.split_first_chunk()?;
        let leaves = LeafIndex::from_le_bytes(*first)..=LeafIndex::from_le_bytes(*last);
        // The last leaf index is `2^b - 1`: `b` one bits.
        let b = leaves.end().count_ones();
        if pruned_leaves(b) != Some(leaves) {
            return None;
        }
        Self::new(key_seed, b, Some((public_key, level, cached))).filter(|sk| sk.public_key == *public_key)
    }

    /// Populate the in-memory public path cache if the leaf belongs to this key.
    pub fn prepare_signing_subtree(&self, leaf: LeafIndex) {
        if self.leaf_indices().contains(&leaf) {
            self.tree.path(&self.public_key.public_param, &self.key_seed, leaf);
        }
    }

    pub fn public_key(&self) -> LeanXmssPublicKey {
        self.public_key
    }

    /// The leaf indices the key signs at: `0..=2^b - 1`.
    pub fn leaf_indices(&self) -> RangeInclusive<LeafIndex> {
        pruned_leaves(self.tree.b).expect("a key's b is at most 32")
    }
}

/// Whether `signature` signs `message` under `pk`, at the signature's leaf index.
pub fn verify(pk: &LeanXmssPublicKey, message: &Message, signature: &LeanXmssSignature) -> bool {
    let (pp, root, e) = (&pk.public_param, &pk.merkle_root, signature.leaf_index);
    wots_leaf(pp, root, e, message, &signature.randomizer, &signature.chain_values)
        .is_some_and(|leaf| tree_fold(pp, e, leaf, &signature.path) == *root)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(feature = "std")]
    use crate::wots::tests::randomizer_of_sum;

    /// A made-up level of the tree at [`CACHED_LEVEL`], node `j` holding `j`.
    #[cfg(feature = "std")]
    fn made_up_level() -> Vec<Digest> {
        (0..1u32 << (LOG_LIFETIME - CACHED_LEVEL))
            .map(|j| core::array::from_fn(|k| j.to_le_bytes().get(k).copied().unwrap_or(0)))
            .collect()
    }

    fn unhex(hex: &str) -> Vec<u8> {
        let byte = |i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap();
        (0..hex.len()).step_by(2).map(byte).collect()
    }

    /// The known answer's leaf index.
    const KNOWN_LEAF_INDEX: LeafIndex = 0xA5C3_7E19;

    /// The known answer's seed, `S[i] = 37 i + 11`, and message, `m[i] = 7 i + 3`.
    fn known_seed_and_message() -> (SecretKey, Message) {
        (
            core::array::from_fn(|i| (37 * i + 11) as u8),
            core::array::from_fn(|i| (7 * i + 3) as u8),
        )
    }

    /// The known answer: seed, message, the full key's public key and its signature at [`KNOWN_LEAF_INDEX`].
    fn known_answer() -> (SecretKey, Message, LeanXmssPublicKey, LeanXmssSignature) {
        let mut lines = include_str!("../tests/lean_xmss/known_answer.hex").lines().map(unhex);
        let pk = LeanXmssPublicKey::from_bytes(&lines.next().unwrap().try_into().unwrap());
        let signature = LeanXmssSignature::from_bytes(&lines.next().unwrap().try_into().unwrap());
        assert_eq!(signature.leaf_index, KNOWN_LEAF_INDEX);
        let (seed, message) = known_seed_and_message();
        (seed, message, pk, signature)
    }

    /// The digits of the signature's digest, codeword or not, and the root it folds to under them: `verify`
    /// without the target-sum check.
    fn root_of_any_sum(
        pp: &PublicParam,
        root: &Digest,
        message: &Message,
        signature: &LeanXmssSignature,
    ) -> ([u8; V], Digest) {
        let e = signature.leaf_index;
        let x = digits(&message_digest(&signature.randomizer, pp, root, e, message));
        let leaf = wots_pk(pp, e, &chain_ends(pp, e, &x, &signature.chain_values));
        (x, tree_fold(pp, e, leaf, &signature.path))
    }

    /// The digest binds the leaf index: a signature moved to leaf index 6, with the same randomizer and
    /// message and that index's chains opened at the same codeword, does not verify, though its chains and its path
    /// reach the root under that codeword.
    #[cfg(feature = "std")]
    #[test]
    fn verify_binds_the_leaf_index() {
        let (seed, message) = ([3; SECRET_KEY_LEN], [9; MESSAGE_LEN]);
        let sk = LeanXmssExpandedSecretKey::pruned(&seed, 3).unwrap();
        let pk = sk.public_key;
        let (pp, root) = (&pk.public_param, &pk.merkle_root);
        let signed = sign(&sk, &message, 5);
        let x = codeword(&message_digest(&signed.randomizer, pp, root, 5, &message)).unwrap();
        let moved = LeanXmssSignature {
            leaf_index: 6,
            randomizer: signed.randomizer,
            chain_values: wots_open(pp, &seed, 6, &x),
            path: sk.tree.path(pp, &seed, 6),
        };
        let leaf = wots_pk(pp, 6, &chain_ends(pp, 6, &x, &moved.chain_values));
        assert_eq!(tree_fold(pp, 6, leaf, &moved.path), *root);
        assert!(verify(&pk, &message, &signed));
        assert!(!verify(&pk, &message, &moved));
    }

    /// The full key's known answer: the signature verifies, and the public parameter and the one-time signature are
    /// the seed's.
    ///
    /// The fixture's root is over a made-up level of the tree at [`CACHED_LEVEL`] ([`write_known_answers`]), so
    /// no test hashes all `2^32` one-time keys; below that level it is the seed's.
    #[cfg(feature = "std")]
    #[test]
    fn known_answer_verifies() {
        let (seed, message, pk, signature) = known_answer();
        assert!(verify(&pk, &message, &signature));
        let (pp, sk_prf) = key_values(&seed, &(0..=LeafIndex::MAX));
        assert_eq!(pk.public_param, pp);
        let one_time = wots_sign(&pp, &pk.merkle_root, &seed, &sk_prf, signature.leaf_index, &message).unwrap();
        assert_eq!(one_time, (signature.randomizer, signature.chain_values));
    }

    /// The full key over a made-up level of its tree (node `j` holding `j`, except the node on the known answer's
    /// path). At the known answer's leaf index its signature is the known answer's below
    /// that level, where the path's nodes are the seed's, and verifies under the root of the made-up level.
    #[cfg(feature = "std")]
    #[test]
    fn full_tree_over_a_made_up_level() {
        let (key_seed, message, pk, signature) = known_answer();
        let (pp, e) = (&pk.public_param, signature.leaf_index);
        let mut level = made_up_level();
        let leaf = wots_leaf(
            pp,
            &pk.merkle_root,
            e,
            &message,
            &signature.randomizer,
            &signature.chain_values,
        )
        .unwrap();
        level[above(e, CACHED_LEVEL) as usize] = tree_fold(pp, e, leaf, &signature.path[..CACHED_LEVEL]);
        let cached = Some((&pk, CACHED_LEVEL, level.as_flattened()));
        let sk = LeanXmssExpandedSecretKey::new(&key_seed, LOG_LIFETIME as u32, cached).unwrap();
        let signed = sign(&sk, &message, e);
        assert!(verify(&sk.public_key, &message, &signed));
        let below = SIG_SIZE - (LOG_LIFETIME - CACHED_LEVEL) * N;
        assert_eq!(signed.to_bytes()[..below], signature.to_bytes()[..below]);
    }

    /// `verify` rejects every case of `known_answer_rejects.hex`, each line a name, then a public key, a message and
    /// a signature in hex. A case is the known answer with one byte changed: in each part of the signature, the leaf
    /// index included, in the public key's public parameter and root, and in the message. The two `digit_sum` cases
    /// are the known answer's key and path with every chain opened at the digit of a digest whose digits sum to one
    /// less or one more than the target, so the target-sum check alone rejects them.
    ///
    /// The file was generated from the known answer by this crate's code ([`write_known_answers`]).
    #[test]
    fn known_answer_rejects() {
        let (_, message, pk, signature) = known_answer();
        let known = [&pk.to_bytes()[..], &message, &signature.to_bytes()].concat();
        let mut off_sums: Vec<usize> = Vec::new();
        let cases = include_str!("../tests/lean_xmss/known_answer_rejects.hex");
        assert_eq!(cases.lines().count(), 11);
        for line in cases.lines() {
            let (name, hex) = line.split_once(' ').unwrap();
            let case = unhex(&hex.replace(' ', ""));
            let (case_pk, rest) = case.split_first_chunk().unwrap();
            let (case_message, case_signature) = rest.split_first_chunk().unwrap();
            let case_pk = LeanXmssPublicKey::from_bytes(case_pk);
            let case_signature = LeanXmssSignature::from_bytes(case_signature.try_into().unwrap());
            assert!(!verify(&case_pk, case_message, &case_signature), "{name}");
            if name.starts_with("digit_sum") {
                let (x, root) = root_of_any_sum(&pk.public_param, &pk.merkle_root, &message, &case_signature);
                assert_eq!((case_pk, *case_message, root), (pk, message, pk.merkle_root), "{name}");
                off_sums.push(x.iter().map(|&digit| usize::from(digit)).sum());
            } else {
                assert_eq!(case.iter().zip(&known).filter(|(a, b)| a != b).count(), 1, "{name}");
            }
        }
        assert_eq!(off_sums, [TARGET_SUM - 1, TARGET_SUM + 1]);
    }

    /// Writes the known-answer files: the full key of the known answer's seed, over a made-up level of
    /// its tree at [`CACHED_LEVEL`] (node `j` holding `j`, but for the node above the known answer's leaf index,
    /// the seed's), its signature at [`KNOWN_LEAF_INDEX`], and the reject cases. Run once with `--ignored`.
    #[cfg(feature = "std")]
    #[test]
    #[ignore]
    fn write_known_answers() {
        use std::fmt::Write;
        let (seed, message) = known_seed_and_message();
        let e = KNOWN_LEAF_INDEX;
        let (pp, sk_prf) = key_values(&seed, &(0..=LeafIndex::MAX));
        let mut level = made_up_level();
        let b = LOG_LIFETIME as u32;
        level[above(e, CACHED_LEVEL) as usize] = subtree(&pp, &seed, b, e)[CACHED_LEVEL][0];
        let tree = Tree::load(&pp, &seed, b, CACHED_LEVEL, level.as_flattened()).unwrap();
        let pk = LeanXmssPublicKey {
            merkle_root: tree.root(),
            public_param: pp,
        };
        let sk = LeanXmssExpandedSecretKey {
            key_seed: seed,
            sk_prf,
            public_key: pk,
            tree,
        };
        let signature = sign(&sk, &message, e);
        assert!(verify(&pk, &message, &signature));
        let hex = |bytes: &[u8]| {
            bytes.iter().fold(String::new(), |mut s, b| {
                write!(s, "{b:02x}").unwrap();
                s
            })
        };
        let dir = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/lean_xmss/");
        let (pkb, sigb) = (pk.to_bytes(), signature.to_bytes());
        std::fs::write(
            format!("{dir}known_answer.hex"),
            format!("{}\n{}\n", hex(&pkb), hex(&sigb)),
        )
        .unwrap();
        let mut lines = String::new();
        let mut case = |name: &str, pk: &[u8], message: &[u8], sig: &[u8]| {
            writeln!(lines, "{name} {} {} {}", hex(pk), hex(message), hex(sig)).unwrap();
        };
        let flip = |bytes: &[u8], at: usize| {
            let mut out = bytes.to_vec();
            out[at] ^= 1;
            out
        };
        let chains = LEAF_INDEX_SIZE + RANDOMIZER_LEN;
        let path = SIG_SIZE - LOG_LIFETIME * N;
        for (name, at) in [
            ("leaf_index", 0),
            ("randomizer", LEAF_INDEX_SIZE),
            ("first_chain_value", chains),
            ("last_chain_value", path - 1),
            ("first_path_node", path),
            ("last_path_node", SIG_SIZE - 1),
        ] {
            case(name, &pkb, &message, &flip(&sigb, at));
        }
        case("public_param", &flip(&pkb, 0), &message, &sigb);
        case("root", &flip(&pkb, N), &message, &sigb);
        case("message", &pkb, &flip(&message, 0), &sigb);
        for target in [TARGET_SUM - 1, TARGET_SUM + 1] {
            let (randomizer, x) = randomizer_of_sum(&pp, &pk.merkle_root, e, &message, target);
            let forged = LeanXmssSignature {
                randomizer,
                chain_values: wots_open(&pp, &seed, e, &x),
                ..signature.clone()
            };
            case(&format!("digit_sum_{target}"), &pkb, &message, &forged.to_bytes());
        }
        std::fs::write(format!("{dir}known_answer_rejects.hex"), lines).unwrap();
    }
}
