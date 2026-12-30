//! The one-time signature, WOTS+C: `v` hash chains of `w - 1` steps, and a
//! target-sum code in place of the Winternitz checksum.
//!
//! The message digest of key `e` is `H(R | P | root | FRAME | M | BE32(e))`, its first `n` bytes read as `v` digits of
//! `log2 w` bits, most significant first within a byte. It is a codeword when they sum to `T`. The signer grinds the
//! randomizer `R` until it is, one permutation a trial.

use keccak256::{OUT_LEN, RATE};

use crate::*;

/// The signed context: `leanXMSS:160-v1`, then 3 zero bytes, as long as leanSPHINCS's.
pub const CONTEXT: [u8; 18] = *b"leanXMSS:160-v1\0\0\0";
/// FIPS 205's pure framing, `0 | len(CONTEXT) | CONTEXT`.
pub const FRAME: [u8; CONTEXT.len() + 2] = keccak256::frame(&CONTEXT);
/// Bytes of the message digest's input `R | P | root | FRAME | M | BE32(e)`: one block.
pub const DIGEST_INPUT_LEN: usize = RANDOMIZER_LEN + PUBLIC_PARAM_LEN + N + FRAME.len() + MESSAGE_LEN + LEAF_INDEX_SIZE;
const _: () = assert!(DIGEST_INPUT_LEN == 124 && DIGEST_INPUT_LEN < RATE);

/// The starts of the `v` chains of key `e`, into `out`: SHAKE256 of `P | ADRSc(WOTS_PRF, e) | S`, read to `v n` bytes.
/// Into the caller's buffer, which the caller wipes: an array returned by value can leave a second copy on the stack.
pub(crate) fn wots_secrets(pp: &PublicParam, seed: &SecretKey, e: LeafIndex, out: &mut [Digest; V]) {
    secrets(pp, seed, &adrs(ADRS_WOTS_PRF, e, 0, 0), out);
}

/// One step of chain `i` of key `e`, from position `j` to `j + 1`: `Th(P, ADRSc(CHAIN, e, i, j), value)`.
pub fn chain_step(pp: &PublicParam, e: LeafIndex, i: usize, j: usize, value: &Digest) -> Digest {
    th(pp, &chain_adrs(e, i, j), value)
}

/// `steps` steps of chain `i` of key `e` from position `start`.
pub fn chain(pp: &PublicParam, e: LeafIndex, i: usize, start: usize, steps: usize, value: Digest) -> Digest {
    debug_assert!(start + steps < CHAIN_LEN);
    (start..start + steps).fold(value, |current, j| chain_step(pp, e, i, j, &current))
}

/// The address of the step of chain `i` of key `e` from position `j`.
pub fn chain_adrs(e: LeafIndex, i: usize, j: usize) -> Adrs {
    adrs(ADRS_CHAIN, e, i as u32, j as u32)
}

/// The address of key `e`'s one-time public key.
pub fn wots_pk_adrs(e: LeafIndex) -> Adrs {
    adrs(ADRS_WOTS_PK, e, 0, 0)
}

/// The Merkle leaf of key `e`, its one-time public key: `Th` over its `v` chain ends.
pub fn wots_pk(pp: &PublicParam, e: LeafIndex, ends: &[Digest; V]) -> Digest {
    th_digests(pp, &wots_pk_adrs(e), ends)
}

/// The digest's input of key `e`, `R | P | root | FRAME | M | BE32(e)`. The leaf index makes a randomizer search
/// target one key's codeword, not any of the keys'.
pub fn digest_input(
    randomizer: &Randomizer,
    pp: &PublicParam,
    root: &Digest,
    e: LeafIndex,
    message: &Message,
) -> [u8; DIGEST_INPUT_LEN] {
    let mut out = [0; DIGEST_INPUT_LEN];
    let parts: [&[u8]; 6] = [randomizer, pp, root, &FRAME, message, &e.to_be_bytes()];
    let mut at = 0;
    for part in parts {
        out[at..at + part.len()].copy_from_slice(part);
        at += part.len();
    }
    out
}

/// The message digest of key `e`, `Keccak-256(R | P | root | FRAME | M | BE32(e))`, all 32 bytes.
pub fn message_digest(
    randomizer: &Randomizer,
    pp: &PublicParam,
    root: &Digest,
    e: LeafIndex,
    message: &Message,
) -> keccak256::Hash {
    keccak256::hash(&digest_input(randomizer, pp, root, e, message))
}

/// The randomizer `base + c`, both big endian, modulo `2^(8 RANDOMIZER_LEN)`: a 32-bit word, then a 128-bit one.
pub(crate) fn randomizer_plus(base: &Randomizer, c: u64) -> Randomizer {
    let (high, low) = base.split_first_chunk::<4>().unwrap();
    let (low, carry) = u128::from_be_bytes(*low.as_array().unwrap()).overflowing_add(c.into());
    let high = u32::from_be_bytes(*high).wrapping_add(carry.into());
    let mut out = [0; RANDOMIZER_LEN];
    out[..4].copy_from_slice(&high.to_be_bytes());
    out[4..].copy_from_slice(&low.to_be_bytes());
    out
}
const _: () = assert!(RANDOMIZER_LEN == 16 + 4);

/// The digest's `v` digits, if it is a codeword: they sum to `T`.
pub fn codeword(digest: &keccak256::Hash) -> Option<[u8; V]> {
    let x = digits(digest);
    (x.iter().map(|&d| usize::from(d)).sum::<usize>() == TARGET_SUM).then_some(x)
}

/// The `v` digits of the digest's first `n` bytes, codeword or not: digit `4 b + k` is `(byte_b >> (6 - 2 k)) & 3`.
pub fn digits(digest: &keccak256::Hash) -> [u8; V] {
    const _: () = assert!(W == 2);
    core::array::from_fn(|i| (digest[i / 4] >> (6 - 2 * (i % 4))) & 3)
}

/// Trials hashed at once.
const GRIND_BATCH: usize = 64;

/// The least `c` below `MAX_RANDOMIZER_TRIALS` whose randomizer `base + c`, as the first [`RANDOMIZER_LEN`] bytes of
/// `input`, makes its digest a codeword, and that codeword: the least, so signing one message again at a leaf index
/// gives the same signature. A trial costs one permutation, the input being one block.
fn least_trial(input: &[u8; DIGEST_INPUT_LEN], base: &Randomizer) -> Option<(u64, [u8; V])> {
    let (mut inputs, mut digests) = ([*input; GRIND_BATCH], [[0; OUT_LEN]; GRIND_BATCH]);
    (0..MAX_RANDOMIZER_TRIALS).step_by(GRIND_BATCH).find_map(|first| {
        let n = (MAX_RANDOMIZER_TRIALS - first).min(GRIND_BATCH as u64) as usize;
        for (c, input) in (first..).zip(&mut inputs[..n]) {
            input[..RANDOMIZER_LEN].copy_from_slice(&randomizer_plus(base, c));
        }
        let (inputs, digests) = (&inputs[..n], &mut digests[..n]);
        keccak256::hash_many(inputs.as_flattened(), DIGEST_INPUT_LEN, digests.as_flattened_mut());
        (first..).zip(digests.iter()).find_map(|(c, d)| Some((c, codeword(d)?)))
    })
}

/// The value of each chain of key `e` at its digit's position.
#[cfg(feature = "std")]
pub(crate) fn wots_open(pp: &PublicParam, seed: &SecretKey, e: LeafIndex, x: &[u8; V]) -> [Digest; V] {
    let mut secrets = [[0; N]; V];
    wots_secrets(pp, seed, e, &mut secrets);
    let opened = core::array::from_fn(|i| chain(pp, e, i, 0, x[i] as usize, secrets[i]));
    wipe(secrets.as_flattened_mut());
    opened
}

/// `Ots.sign`: the randomizer of the least admissible trial `R_0 + c` ([`least_trial`]), `R_0` the
/// [`first_randomizer`], and the chain value each digit opens.
#[cfg(feature = "std")]
pub(crate) fn wots_sign(
    pp: &PublicParam,
    root: &Digest,
    seed: &SecretKey,
    sk_prf: &SkPrf,
    e: LeafIndex,
    message: &Message,
) -> Option<(Randomizer, [Digest; V])> {
    let base = first_randomizer(sk_prf, pp, e, message);
    let input = digest_input(&[0; RANDOMIZER_LEN], pp, root, e, message);
    let (c, x) = least_trial(&input, &base)?;
    Some((randomizer_plus(&base, c), wots_open(pp, seed, e, &x)))
}

/// `Ots.leaf`: the leaf a claimed signature recovers, or `None` if the digest is not a codeword.
pub fn wots_leaf(
    pp: &PublicParam,
    root: &Digest,
    e: LeafIndex,
    message: &Message,
    randomizer: &Randomizer,
    values: &[Digest; V],
) -> Option<Digest> {
    let x = codeword(&message_digest(randomizer, pp, root, e, message))?;
    Some(wots_pk(pp, e, &chain_ends(pp, e, &x, values)))
}

/// Each chain's end, from the value at its digit's position.
#[cfg(not(feature = "std"))]
pub(crate) fn chain_ends(pp: &PublicParam, e: LeafIndex, x: &[u8; V], values: &[Digest; V]) -> [Digest; V] {
    core::array::from_fn(|i| {
        let start = x[i] as usize;
        chain(pp, e, i, start, CHAIN_LEN - 1 - start, values[i])
    })
}

/// Each chain's end, from the value at its digit's position: as [`chain`] computes it, each step one batch over the
/// chains still running.
#[cfg(feature = "std")]
pub fn chain_ends(pp: &PublicParam, e: LeafIndex, x: &[u8; V], values: &[Digest; V]) -> [Digest; V] {
    let mut ends = *values;
    for from in 0..CHAIN_LEN - 1 {
        let running: Vec<usize> = (0..V).filter(|&i| usize::from(x[i]) <= from).collect();
        let steps = running.iter().map(|&i| (chain_adrs(e, i, from), [ends[i]]));
        for (&i, end) in running.iter().zip(th_many(pp, steps)) {
            ends[i] = end;
        }
    }
    ends
}

/// The leaves of the `n` keys from `first` on, from the seed: what key generation and a
/// signature's path spend their hashes on. As [`wots_secrets`], [`chain`] and
/// [`wots_pk`] compute them, each stage after the secrets one batch over every key: each
/// chain step, then the leaves.
#[cfg(feature = "std")]
pub(crate) fn wots_public_leaves(pp: &PublicParam, seed: &SecretKey, first: LeafIndex, n: usize) -> Vec<Digest> {
    let key = |k: usize| first + (k / V) as u32;
    // Chain `i` of the `k`th key at `k * V + i`.
    let mut values = wots_secrets_many(pp, seed, first, n);
    for from in 0..CHAIN_LEN - 1 {
        let steps = values.iter().enumerate();
        let next = th_many(pp, steps.map(|(k, &value)| (chain_adrs(key(k), k % V, from), [value])));
        wipe(values.as_flattened_mut());
        values = next;
    }
    let ends = values.as_chunks::<V>().0.iter().enumerate();
    let leaves = th_many(pp, ends.map(|(k, &ends)| (wots_pk_adrs(first + k as u32), ends)));
    wipe(values.as_flattened_mut());
    leaves
}

/// [`wots_secrets`] of the `n` keys from `first`, the keys' chains in order.
#[cfg(feature = "std")]
fn wots_secrets_many(pp: &PublicParam, seed: &SecretKey, first: LeafIndex, n: usize) -> Vec<Digest> {
    const LEN: usize = PREFIX_LEN + SECRET_KEY_LEN;
    let mut inputs = Vec::with_capacity(n * LEN);
    for k in 0..n as u32 {
        inputs.extend_from_slice(pp);
        inputs.extend_from_slice(&adrs(ADRS_WOTS_PRF, first + k, 0, 0));
        inputs.extend_from_slice(seed);
    }
    let mut out = vec![[0; N]; n * V];
    keccak256::shake256_many(&inputs, LEN, out.as_flattened_mut(), V * N);
    wipe(&mut inputs);
    out
}

#[cfg(all(test, feature = "std"))]
pub(crate) mod tests {
    use super::*;

    /// The leaf of key `e`, one hash input at a time.
    pub(crate) fn one_key_leaf(pp: &PublicParam, seed: &SecretKey, e: LeafIndex) -> Digest {
        let mut secrets = [[0; N]; V];
        wots_secrets(pp, seed, e, &mut secrets);
        let ends = core::array::from_fn(|i| chain(pp, e, i, 0, CHAIN_LEN - 1, secrets[i]));
        wots_pk(pp, e, &ends)
    }

    /// The first randomizer, counting up from zero, under which the digits of the digest of `message` under `pp`,
    /// `root` and key `e` sum to `sum`, and those digits.
    pub(crate) fn randomizer_of_sum(
        pp: &PublicParam,
        root: &Digest,
        e: LeafIndex,
        message: &Message,
        sum: usize,
    ) -> (Randomizer, [u8; V]) {
        let trials = (0..).map(|c| randomizer_plus(&[0; RANDOMIZER_LEN], c));
        let mut trials = trials.map(|r| (r, digits(&message_digest(&r, pp, root, e, message))));
        trials
            .find(|(_, x)| x.iter().map(|&d| usize::from(d)).sum::<usize>() == sum)
            .unwrap()
    }

    fn least_trial_key() -> (SkPrf, PublicParam, Digest, LeafIndex) {
        let (pp, sk_prf) = key_values(&[7; 32], &(0..=u32::MAX));
        (sk_prf, pp, [0x5a; N], 5)
    }

    fn least_trial_message(k: u32) -> Message {
        let mut message = [0; MESSAGE_LEN];
        message[..4].copy_from_slice(&k.to_le_bytes());
        message
    }

    /// The signer takes the least admissible trial, for a message whose next admissible trial is in the same batch.
    #[test]
    fn sign_takes_the_least_trial() {
        let (sk_prf, pp, root, e) = least_trial_key();
        let message = least_trial_message(1716);
        let base = first_randomizer(&sk_prf, &pp, e, &message);
        let trial = |c: u64| codeword(&message_digest(&randomizer_plus(&base, c), &pp, &root, e, &message));
        let (least, x) = least_trial(&digest_input(&[0; RANDOMIZER_LEN], &pp, &root, e, &message), &base).unwrap();
        assert_eq!(trial(least), Some(x));
        assert!((0..least).all(|c| trial(c).is_none()));
        let batch_end = (least / GRIND_BATCH as u64 + 1) * GRIND_BATCH as u64;
        assert!(
            (least + 1..batch_end).any(|c| trial(c).is_some()),
            "two codewords in one batch"
        );
        assert_eq!(
            wots_sign(&pp, &root, &[7; 32], &sk_prf, e, &message).unwrap().0,
            randomizer_plus(&base, least)
        );
    }

    /// The first randomizer binds the leaf index: one key's first randomizers of one message at two leaf indices
    /// differ.
    #[test]
    fn first_randomizer_binds_the_leaf_index() {
        let (sk_prf, pp, _, e) = least_trial_key();
        let message = least_trial_message(0);
        assert_ne!(
            first_randomizer(&sk_prf, &pp, e, &message),
            first_randomizer(&sk_prf, &pp, e + 1, &message)
        );
    }

    /// A trial's randomizer carries across its 128-bit word and wraps at `2^160`.
    #[test]
    fn randomizer_plus_carries() {
        let mut base = [0xff; RANDOMIZER_LEN];
        assert_eq!(
            randomizer_plus(&base, 2),
            core::array::from_fn(|k| u8::from(k == RANDOMIZER_LEN - 1))
        );
        base[..4].copy_from_slice(&[0, 0, 0, 7]);
        assert_eq!(
            randomizer_plus(&base, 1),
            core::array::from_fn(|k| if k == 3 { 8 } else { 0 })
        );
    }

    /// Batched leaves equal the one-key computation: from a first key that is not aligned, for counts that are not a
    /// whole number of lanes, and up to the last key index.
    #[test]
    fn batched_leaves_match_one_key() {
        let seed = [7; 32];
        let (pp, _) = key_values(&seed, &(0..=u32::MAX));
        for (first, n) in [(3, 1), (0x1_0005, 18), (u32::MAX - 4, 5)] {
            let leaves = wots_public_leaves(&pp, &seed, first, n);
            assert_eq!(leaves.len(), n);
            for (e, leaf) in (0..n).map(|k| first + k as u32).zip(&leaves) {
                assert_eq!(*leaf, one_key_leaf(&pp, &seed, e), "key {e}");
            }
        }
    }
}
