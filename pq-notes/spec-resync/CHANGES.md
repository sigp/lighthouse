# PQ spec change inventory: `c3bc148` → `fc4c91a` (`pq-orbit`)

- Repository: `ethereum/consensus-specs`, branch `pq-orbit`.
- Old: `c3bc148065df6c489758438de8de2c1a50321fed` (what Lighthouse's `Pq` fork implements today).
- New: `fc4c91add1d417ef6850d603e69fd7fadcd334a1` ("Tag PQ changes shared with upstream pq with their EIPs").
- Compared: `specs/_features/pq/*.md`, `specs/heze/beacon-chain.md`, `specs/gloas/{fork-choice,p2p-interface}.md`
  (the only spec files with a diff), `presets/*/pq.yaml`, `configs/*.yaml`, `pyproject.toml`,
  `pysetup/`, `tests/formats/`, the pyspec test helpers and `utils/xmss*`.
- Method: content diff (`git diff -U99999 old new -- <file>`), read in full for every spec file.
  Spec text in quotation marks is verbatim. Pseudo-code is the spec's, statement for statement, but
  reflowed: wrapped expressions are joined, some parameter type annotations and docstrings are
  dropped, and elisions are marked with `...`. Every code line of sections 2 to 5 was checked
  mechanically against the new spec text; the only differences are of that kind. Rust locations were found with grep in the Lighthouse checkout at
  `f48c2df0c1` and are pointers, not a review of that code. Line numbers after a `~` are
  approximate.
- Two parts come from research sub-agents and were spot-checked, not re-derived: the leanVM
  revision research in section 2.4/2.5 and the test inventory in section 7. Each says what was
  checked.

Contents: 1 Summary · 2 Crypto and key model · 3 Constants, presets, configs · 4 Containers and
types · 5 Functions (5.1 beacon chain, 5.2 fork, 5.3 fork choice, 5.4 p2p, 5.5 validator,
5.6 builder, 5.7 weak subjectivity, 5.8 Heze) · 6 Renames · 7 Tests and vectors · 8 Unchanged but
worth confirming · 9 Proposed work breakdown · Open questions

## 1. Summary

1. **Key model:** the XMSS key and the VRF root move into the registry (`Validator.pubkey: XMSSPubkey`, new `Validator.vrf_root: VRFRoot`, `Builder.pubkey: XMSSPubkey`); `validator_pq_registrations` and `builder_pq_registrations` leave the PQ state; an unregistered validator or builder gets a key derived from its BLS key and is exited at the upgrade.
2. **leanXMSS parameters:** public key 32 → 36 bytes, signature 2404 → 1894 bytes, signed message 32 → 36 bytes (`compute_signing_root` appends 4 zero bytes); `py-lean-pq` 0.19.0 → 0.23.0b3; a full key now takes hours to generate, test keys are pruned to a leaf range that changes the public key.
3. **VRF tree:** SHAKE256 truncated to 36 bytes instead of keccak256, `VRF_TREE_DEPTH` 31 → 32, `VRFProof` 1,024 → 1,188 bytes, secrets derived in batches of 1,024.
4. **Attesting set reworked:** `attester_records` and the reserve are replaced by `attesting_sets` (an `AttestingSet {epoch, core, orbit, orbit_candidate_count}` for the previous, current and next epoch) plus `core_entry_balance`; config `CORE_SIZE` 6144 and `ORBIT_SIZE` 2048 replace `MAX_ACTIVE_VALIDATORS` 16384; `RESERVE_REWARD_QUOTIENT` is gone.
5. **Epoch processing:** `process_reserve_rewards`, `prune_attester_records`, `process_seat_updates`, `exit_unseated_entrants` are removed; new `process_attesting_set_update` runs after `process_proposer_lookahead` and overwrites the previous epoch's set; activations, effective balance updates, pending consolidations and the withdrawal sweep revert to the inherited definitions.
6. **Rewards and finality:** only the core's target votes justify, against the core's stake; flag rewards are weighed against the previous epoch's attesting set; an orbit validator's flag rewards and penalties, and the proposer reward for its attestation, are multiplied by `orbit_candidate_count / len(orbit)`; weights become source 15, target 27, head 14, sync 0.
7. **Fork choice and fast confirmation count the core only** (was: the whole attesting set); `get_slot_committee` reads committees from the head's ancestor at the slot; the whole-epoch shortcut is removed.
8. **Proposers** are drawn from every active, unslashed validator; the registration and finality conditions are gone.
9. **`BeaconState` layout:** `active_fields(width=50, gaps=(8, 9, 10, 22, 23, 28))` → `(width=53, gaps=(8, 9, 10, 22, 23, 28, 46, 47, 50))`; `builder_preregistrations` at 49, `attesting_sets` at 51, `core_entry_balance` at 52.
10. **`ExecutionRequests`:** width 9 → 10 and reordered tail: 7 `validator_preregistrations`, 8 `builder_preregistrations` (new, type `0x08`), 9 `voluntary_exits`.
11. **Deposits and requests:** `XMSS_DEPOSIT_PREFIX` 16 → 12 zero bytes, VRF root = first 36 bytes of the signature field; no deposit signature is verified; a BLS-named deposit creates a legacy-key validator that is exited at once; withdrawal, consolidation and builder exit requests name keys as prefix + XMSS key and BLS-named ones are ignored.
12. **Builders can join after the upgrade** with an XMSS-named deposit, protected by EIP-8205 builder preregistrations (`BuilderPreregistrationRequest`, `BuilderPreregistration`, `process_builder_preregistration_request`); `VALIDATOR_PREREGISTRATIONS_LIMIT` is renamed `PREREGISTRATIONS_LIMIT`.
13. **Validator PQ registration requests are no longer processed at PQ** (the late-registration path is removed).
14. **Any XMSS leaf is accepted:** `XMSS_RESERVED_LEAVES` and the check in `xmss_verify` are removed; the validator guide suggests a plain leaf counter.
15. **Presets:** `PTC_SIZE_PQ` 128 → 32 on mainnet; new `MAX_ATTESTATIONS_PQ` = 16 (the `Attestations` limit and the block packing cap, was 8), `ATTESTING_SET_EPOCHS` = 3, `ATTESTING_SET_LIMIT` = 16384, `MAX_BUILDER_PREREGISTRATION_REQUESTS_PER_PAYLOAD` = 4.
16. **Networking:** one attestation subnet for every node (`ATTESTATION_SUBNET_COUNT_PQ` = 1, `SUBNETS_PER_NODE_PQ` = 1); `MetaData` without `syncnets` and a new `GetMetaData v4`; attestation gossip validation is reordered, gains an IGNORE and advances the head state to the target epoch; attester slashing structure is checked before signatures.
17. **Upgrade:** the exit queue is carried over instead of reset; pending deposits for existing validators are re-keyed; payments of unregistered builders are settled; `initialize_attesting_sets` builds the first two sets.
18. **Envelopes:** Gloas now specifies backfill verification (`verify_backfilled_execution_payload_envelope`, `is_original_builder`, `..._signature`), which PQ skips for pre-fork blocks and does with XMSS; `verify_execution_payload_envelope` checks the signature after the consistency checks.
19. **New `weak-subjectivity.md`:** the period is computed from the core's stake, with exit churn at weight 1 and an added core entry churn.
20. **Tests:** pq handlers `seat_updates`, `reserve_rewards`, `exit_unseated_entrants` and `validator_pq_registration_request` disappear, `attesting_set_update` appears; `ssz_static` gains an `ssz_limit` suite from Gloas on that the current harness cannot load; cases override `CORE_SIZE` / `ORBIT_SIZE` through `config.yaml`.

## 2. Crypto and key model

### 2.1 Sizes and encodings, old → new

| Item | Old (`c3bc148`, py-lean-pq 0.19.0) | New (`fc4c91a`, py-lean-pq 0.23.0b3) |
|---|---|---|
| leanXMSS parameter set | two stacked trees of height 16, 16-byte nodes ("128-bit"); this cell is the sub-agent's reading of leanVM `17cb5cc`, not re-read here | one tree of height 32, **18-byte nodes ("144-bit")**; context string `leanXMSS:n18:h32:w4v72T147` (read at `c61a17c`) |
| `XMSSPubkey` | `Bytes32` = root (16) ‖ public parameter (16) | `Bytes36` = Merkle root (18) ‖ public parameter (18) |
| `XMSSSignature` / `XMSS_SIGNATURE_SIZE` | 2404 bytes | **1894** bytes = leaf index (4, little-endian `u32`) ‖ randomizer (18) ‖ 72 chain values × 18 ‖ 32 path nodes × 18 |
| Leaf index in a signature | first 4 bytes, little-endian | unchanged (pyspec `xmss.LeafIndex`: `int.from_bytes(bytes(signature)[:4], "little")`) |
| Message signed | `Bytes32` (the signing root) | `Bytes36` = signing root ‖ 4 zero bytes (`compute_signing_root` is modified, see 5.1.3) |
| Private key (seed) | `Bytes32` | `Bytes32` (unchanged) |
| Leaves per key | 2^32 | 2^32 (`XMSS_KEY_LEAVES = Uint64(2**32)` is now a named constant in `validator.md`) |
| Reserved leaves | `XMSS_RESERVED_LEAVES = 2**15`; `xmss_verify` returned `False` for a signature at a leaf below it; leaf 0 = EIP-8483 proof of possession, leaf 1 = voluntary exit, leaf 2 = preregistration | **constant removed; `xmss_verify` accepts a signature at any leaf.** Only convention left: "Leaf 0 signs the proof of possession of the key's EIP-8483 registration, so a counter for a registered key starts at leaf 1"; exits and preregistrations are signed "at a new leaf" |
| Validator `pq_data` (Heze `ValidatorPQRegistration*`) | `Bytes64` = XMSS public key (32) ‖ VRF root (32) | `Bytes72` = XMSS public key (36) ‖ VRF root (36) |
| Builder `pq_data` (Heze `BuilderPQRegistration*`) | `Bytes32` = XMSS public key | `Bytes36` = XMSS public key |
| `PQ_CONSOLIDATION_PREFIX` (Heze) | `Bytes16()`; entry = 16 zero bytes ‖ BLS public key (48) | `Bytes24()`; entry = 24 zero bytes ‖ BLS public key (48) |
| `XMSS_DEPOSIT_PREFIX` | `Bytes16()`; deposit key = 16 zero bytes ‖ XMSS public key (32) | `Bytes12()`; deposit key = 12 zero bytes ‖ XMSS public key (36) |
| VRF root in a deposit | first 32 bytes of the `signature` field | first **36** bytes of the `signature` field ("followed by 60 zero bytes" in the validator guide) |
| VRF tree hash | `keccak256`, 32-byte nodes | `shake256(data) = SHAKE256(data).digest(36)`, **36-byte nodes** |
| `VRF_TREE_DEPTH` | 31 | **32** |
| `VRFProof` | `Vector[Bytes32, 32]` = 1,024 bytes | `Vector[Bytes36, 33]` = **1,188 bytes** (secret, then 32 branch nodes) |
| VRF root type | `Root` (`Bytes32`) | `VRFRoot` (`Bytes36`) |
| VRF leaf | `keccak256(b"VRF_LEAF" + secret + uint_to_bytes(index))` | `shake256(b"VRF_LEAF" + secret + uint_to_bytes(index))` |
| VRF secret | `keccak256(b"VRF_SECRET" + vrf_seed + uint_to_bytes(index))` | batched SHAKE256 stream, see below |
| RANDAO mix-in | `sha256(prev_randao + body.randao_reveal[0] + DOMAIN_RANDAO)` with a 32-byte secret | same expression; `randao_reveal[0]` is now 36 bytes, so the preimage is 32 + 36 + 4 bytes |
| Where the key lives | `state.validator_pq_registrations[*].pq_data[:32]`, `state.builder_pq_registrations[*].pq_data` | `state.validators[i].pubkey`, `state.validators[i].vrf_root`, `state.builders[i].pubkey` |
| Unregistered validator/builder | zero key (`XMSSPubkey()`), "which no signature verifies against" | a derived, unusable key: `compute_legacy_xmss_pubkey(bls_pubkey) = shake256(bls_pubkey + 0x00)`, `compute_legacy_vrf_root(bls_pubkey) = shake256(bls_pubkey + 0x01)` |
| Self-build bid signature | `XMSSSignature()` (2404 zero bytes) | `XMSSSignature()` (1894 zero bytes) |

New VRF secret derivation (`validator.md`, `VRF_SECRET_BATCH_SIZE = Uint64(2**10)`):

```python
def compute_vrf_secret(vrf_seed: Bytes32, index: Uint64) -> Bytes36:
    batch = index // VRF_SECRET_BATCH_SIZE
    offset = 36 * (index % VRF_SECRET_BATCH_SIZE)
    data = VRF_SECRET_DOMAIN + vrf_seed + uint_to_bytes(batch)
    secrets = shake256_hash(data).digest(offset + 36)
    return Bytes36(secrets[offset:])
```

One SHAKE256 absorb of `b"VRF_SECRET" + vrf_seed + uint64_le(batch)` yields the 1,024 secrets of a
batch as one 36,864-byte output stream; secret `i` is bytes `36 * (i % 1024) .. + 36`.
`compute_vrf_node`, `compute_vrf_root`, `compute_vrf_proof` keep their shape with `shake256(left + right)`.

Hash functions in use after the change: SHA-256 (SSZ, seeds, `get_core_rank`, RANDAO mix),
SHAKE256 truncated to 36 bytes (VRF tree, legacy key derivation), and inside leanXMSS Keccak-256
truncated to 18 bytes for verification (the last per the sub-agent's reading of leanVM). `keccak256` is no longer called by the spec itself.

### 2.2 `py-lean-pq`

`pyproject.toml`: `"py-lean-pq==0.19.0"` → `"py-lean-pq==0.23.0b3"` (and the package version
`1.7.0-beta.5` → `1.7.0-beta.6`). `uv.lock` follows.

`tests/core/pyspec/eth_consensus_specs/utils/xmss.py` (the `xmss` object of the spec):

- `PUBKEY_SIZE = 36`, `SIGNATURE_SIZE = 1894`, `SEED_SIZE = 32`, `STUB_SIGNATURE = b"\x11" * SIGNATURE_SIZE`.
- **Test keys are pruned keys.** New constants `TEST_KEY_FIRST_LEAF = 2**15 - 2**9` (= 32,256) and
  `TEST_KEY_LEAVES = 2**10`; `_secret_key(seed)` is
  `leanpq.XmssSecretKey.from_seed_pruned(seed, TEST_KEY_FIRST_LEAF, TEST_KEY_FIRST_LEAF + TEST_KEY_LEAVES - 1)`
  (inclusive range 32,256..=33,279) instead of `XmssSecretKey.from_seed(seed)`. Comment in the
  source: "A full key hashes all 2**32 one-time keys, which takes hours ... Their public keys are
  not those of the full keys of the same seeds".
- `_sk_to_seed(SK)`: an `int` secret key becomes `SK.to_bytes(32, "big")` (unchanged).
- `StubPk(SK)` = `shake_256(b"XMSS stub pubkey" + seed).digest(36)` (was `sha256(...)`, 32 bytes);
  `SkToPk` returns it when XMSS is inactive.
- `Sign(SK, leaf_index, message)` → `_secret_key(seed).sign(bytes(message), int(leaf_index))`, or
  `STUB_SIGNATURE` when inactive. `Verify` → `leanpq.xmss_verify(pk, message, signature)`, `True`
  when inactive. `LeafIndex(signature)` still exists (returns `2**32 - 1` when inactive) but the
  spec no longer calls it.

### 2.3 The KAT file

`tests/core/pyspec/eth_consensus_specs/utils/xmss_kat.json`, same five keys as before with new
lengths:

| Key | Old | New |
|---|---|---|
| `seed` | 32 bytes | 32 bytes: `0b30557a9fc4e90e33587da2c7ec11365b80a5caef14395e83a8cdf2173c6186` (`seed[i] = (37 i + 11) mod 256`) |
| `leaf_index` | `1` | `2781052441` (= `0xA5C37E19`) |
| `message` | 32 bytes | 36 bytes: `030a1118...eaf1f8` (`message[i] = 7 i + 3`) |
| `pubkey` | 32 bytes | 36 bytes: `5b62cb84995802a82c180bfddc6a757afc932b531ee762d467c83e257a2bb0797524879e` |
| `signature` | 2404 bytes | 1894 bytes |

`utils/test_xmss.py` only **verifies** it (`test_verify`, wrong message `b"\x00" * 36`, wrong
public key, signature truncated by one byte, and the inactive stubs).

The vector is leanVM's own `crates/lean_xmss/tests/lean_xmss/known_answer.hex` (identical bytes,
checked). Per the upstream test source (`crates/lean_xmss/src/scheme.rs`, `write_known_answers`,
`known_answer_verifies`) it is **not the public key of a real key**: the public parameter and the
one-time signature are those of the full-range key of the seed, but the Merkle root is taken over
"a made-up level of the tree" (node `j` holding `j`) so that nobody has to hash 2^32 leaves.
Consequence for Rust: the KAT can be used for `verify(pubkey, message, signature) == true` and the
reject cases only. It cannot be reproduced with `key_gen(seed)` + `sign`, and the old Rust test
`crypto/xmss/src/lib.rs::matches_the_pyspec_library` (derive from seed, sign, compare) has no
drop-in successor. A sign/keygen cross-check needs fresh vectors made with
`py_lean_pq.XmssSecretKey.from_seed_pruned(seed, first, last)` over a small range, for example the
pyspec's 32,256..=33,279, compared with `LeanXmssExpandedSecretKey::pruned(seed, first..=last)`.

### 2.4 The Rust binding: revision to pin

Current pin (root `Cargo.toml`, line 179):
`lean_xmss = { git = "https://github.com/leanEthereum/leanVM", rev = "17cb5cc6bb9af2321cfff3a50ccbeaf612e0113b" }`
= tag `bindings-v0.19.2`.

**Proposed pin: `c61a17c4349fc810cb3715cf6d7ae71a871da365`, tag `bindings-v0.23.0-beta.3`**
(committed 2026-12-09). Confidence: high.

Evidence, with what was checked how:

- Checked directly with `gh api repos/leanEthereum/leanVM/git/ref/tags/...`: both tags are
  lightweight and resolve to the two SHAs above. At the new SHA `bindings/Cargo.toml` says
  `version = "0.23.0-beta.3"`, and `crates/lean_xmss/src/lib.rs` has `MESSAGE_LEN = 36`,
  `PUB_KEY_SIZE = N + PUBLIC_PARAM_LEN`, `SIG_SIZE = LEAF_INDEX_SIZE + RANDOMIZER_LEN + V * N +
  LOG_LIFETIME * N`, `V = 8 * N / W`, `TARGET_SUM = 147`, `LOG_LIFETIME = 32`. The pyspec KAT is
  byte-identical to `crates/lean_xmss/tests/lean_xmss/known_answer.hex` at that SHA.
- Reported by the research sub-agent, not re-verified here: `bindings/RELEASING.md` states that a
  prerelease tag `bindings-vX.Y.Z-beta.N` is published to PyPI as `X.Y.ZbN`; PyPI's
  `py-lean-pq 0.23.0b3` was uploaded about 14 minutes after the GitHub prerelease for that SHA; 419
  of the 426 files of the PyPI sdist are blob-identical to the tag, including all of
  `crates/lean_xmss/src` and `crates/keccak256/src` (the rest are packaging files).
  `bindings-v0.23.0-beta.1` (`3ff43368...`) and `-beta.2` (`f0e952ad...`) have the same wire format;
  beta.3 differs from beta.2 in performance and visibility only.

Caveats:

- The tag is **not on `main`**: it is reachable only through the tag and the branch
  `beta/0.23.0-beta.3` (verified with `git branch -r --contains`), cut from the open leanVM PR
  #1076 ("144-bit leanXMSS and leanSPHINCS, 36-byte messages"). A `rev =` pin works for cargo as
  long as the tag or branch exists upstream; if upstream deletes them the commit can become
  unfetchable. The PR head has later commits touching `lean_xmss`/`keccak256` whose effect was not
  checked.
- 0.23.0b3 is a prerelease; the newest stable `py-lean-pq` is 0.22.0, which is a different,
  incompatible parameter set (32-byte key, 1556-byte signature).

### 2.5 What changes in `crypto/xmss` (API of `lean_xmss` at the new revision)

Verified by reading `crates/lean_xmss/src/scheme.rs` at `c61a17c`:

| Item | Old (`17cb5cc`) | New (`c61a17c`) | Effect on `crypto/xmss/src/{lean,lib,fake}.rs` |
|---|---|---|---|
| `PUB_KEY_SIZE` / `SIG_SIZE` / `MESSAGE_LEN` / `SECRET_KEY_LEN` | 32 / 2404 / 32 / 32 | 36 / 1894 / 36 / 32 | `XMSS_PUBLIC_KEY_BYTES_LEN`, `XMSS_SIGNATURE_BYTES_LEN`, `XMSS_MESSAGE_BYTES_LEN` (lib.rs 38-44; the `const _: () = assert!(...)` lines in lean.rs keep them honest); the SSZ/tree-hash impls and the test `XMSS_SIGNATURE_BYTES_LEN.div_ceil(32) == 76` (now 60 chunks); `fake.rs` |
| `key_gen(&SecretKey) -> (LeanXmssExpandedSecretKey, LeanXmssPublicKey)` | built the top tree only: fast (0.6 s measured in PQ_TODO) | = `pruned(seed, 0..=LeafIndex::MAX)`: "Hashes all `2^32` one-time keys, which is slow ... runs on one thread and can be neither interrupted nor resumed" | `XmssSecretKey::from_seed` can no longer be the default path for tests, interop keys or a devnet |
| `LeanXmssExpandedSecretKey::pruned(key_seed, leaf_indices: RangeInclusive<LeafIndex>) -> Option<Self>` | - | new: key over a leaf range; `None` for an empty range. "unless they are every leaf index, its public key is not the specification's. A key of the same seed over another range has another public parameter" | expose it; **the public key depends on `(seed, first, last)`**, so genesis tooling, keystores and the validator client must agree on the range |
| `leaf_indices(&self) -> RangeInclusive<LeafIndex>` | - | new | needed to guard `sign` |
| `sign(sk, &Message, LeafIndex) -> LeanXmssSignature` | signed anywhere, building bottom trees lazily | **panics** (`assert!`) when `leaf_index` is outside the key's range | check the range and return an error; the existing `catch_unwind` in `lean.rs::sign` would turn it into `SigningFailed`, but an explicit check is clearer (CLAUDE.md: no panics) |
| `prepare`, `set_bottom_tree_cache_size`, `DEFAULT_BOTTOM_TREE_CACHE_SIZE`, `internals::{LAYER_HEIGHT, public_param, scheme_seed}` | used by `lean.rs` (lines 7, 15, 17, 51-61) and by `XmssSecretKey::{prepare, prepare_with_cancel, public_parameter}` | **removed** (single tree, no bottom-tree cache). `internals::key_values(seed, &leaves) -> (PublicParam, SkPrf)` gives the public parameter | `SUBTREE_LEAVES`, `CACHE_TOP_TREE_SIZE`, `CACHE_BOTTOM_TREE_SIZE`, `MAX_CACHE_SIZE`, `cache_tree_indices`, `prepare*`, `public_parameter` in lib.rs; the tree planning in `validator_client/lighthouse_validator_store/src/{pq.rs,xmss_cache.rs}` (slot tree / attestation tree per `SUBTREE_LEAVES`) has nothing to plan any more |
| `cache_to_bytes` / `from_cache_bytes(seed, pk, bytes) -> Option<Self>` | top-tree nodes + bottom-tree entries | `first` (LE u32) ‖ `last` (LE u32) ‖ the nodes of one tree level × 18 bytes; loading checks the public parameter and the root | on-disk XMSS tree cache format of the validator client changes; old cache files are invalid |
| `verify(&pk, &Message, &sig) -> bool`, `to_bytes` / `from_bytes` | - | same signatures, new array sizes | none beyond the sizes |
| Crate name, path, features, dependency | `crates/lean_xmss`, `default = ["std"]`, depends on `keccak256` | unchanged (sub-agent report) | `Cargo.lock` picks up the new `keccak256` |

Reported by the research sub-agent, not measured or re-read here: signing recomputes a 2^10-leaf
subtree per signature (no cache), so the 61 ms sign time in PQ_TODO will change; verification
does 112 permutations instead of 186. Measure again (`crypto/xmss/benches/benchmark.rs`).

Not a `lean_xmss` matter but adjacent: Lighthouse's VRF tree (`consensus/types/src/pq/vrf.rs`,
`beacon_node/genesis/src/pq.rs::INTEROP_VRF_TREE_DEPTH = 14`, "zero-filled beyond `2^depth` slots")
is its own code with keccak256 and must move to SHAKE256/36 bytes/depth 32/batched secrets
regardless of the pin. `alloy_primitives::keccak256` goes; a SHAKE256 with arbitrary output length
is needed in `consensus/types` (the spec needs up to 36,864 bytes of output per batch).
## 3. Constants, presets, configs

"Kind" is where the spec defines it: **constant** (hard-coded, `beacon-chain.md` / `validator.md` /
`specs/heze`), **preset** (`presets/{mainnet,minimal}/pq.yaml`), **config**
(`configs/{mainnet,minimal}.yaml`). Where one value is given it is the same for mainnet and
minimal.

### 3.1 Added, removed, changed

| Name | Kind | Old | New | Spec location |
|---|---|---|---|---|
| `XMSS_SIGNATURE_SIZE` | constant | `Uint64(2404)` | `Uint64(1894)` | `beacon-chain.md` Constants / XMSS |
| `XMSS_RESERVED_LEAVES` | constant | `Uint64(2**15)` (= 32,768) | **removed** | was Constants / XMSS |
| `DOMAIN_ORBIT` | constant | - | `DomainType("0x12000000")` | Constants / Domain types (new) |
| `TIMELY_SOURCE_WEIGHT` | constant | `Uint64(14)` (inherited Altair) | `Uint64(15)` | Constants / Incentivization weights (new section, *Modified in PQ*) |
| `TIMELY_TARGET_WEIGHT` | constant | `Uint64(26)` (inherited) | `Uint64(27)` | same |
| `TIMELY_HEAD_WEIGHT` | constant | `Uint64(14)` | `Uint64(14)` (restated) | same |
| `SYNC_REWARD_WEIGHT` | constant | `Uint64(2)` (inherited; the old PQ simply stopped paying it) | `Uint64(0)` | same |
| `PROPOSER_WEIGHT` | constant | `Uint64(8)` | `Uint64(8)` (restated) | same |
| `WEIGHT_DENOMINATOR` | constant | `Uint64(64)` | `Uint64(64)` (restated) | same |
| `VRF_TREE_DEPTH` | constant | `Uint64(31)` | `Uint64(32)` | Constants / VRF |
| `XMSS_DEPOSIT_PREFIX` | constant | `Bytes16()` | `Bytes12()` | Constants / Deposits |
| `LEGACY_XMSS_PUBKEY_DOMAIN` | constant | - | `Bytes1("0x00")` | Constants / Legacy domains (new) |
| `LEGACY_VRF_ROOT_DOMAIN` | constant | - | `Bytes1("0x01")` | same |
| `BUILDER_PREREGISTRATION_REQUEST_TYPE` | constant | - | `Bytes1("0x08")` | Constants / Execution-layer triggered requests |
| `PQ_CONSOLIDATION_PREFIX` | constant (Heze) | `Bytes16()` | `Bytes24()` | `specs/heze/beacon-chain.md` Misc |
| `VRF_SECRET_BATCH_SIZE` | constant | - | `Uint64(2**10)` (= 1,024) | `validator.md` Constants / Misc |
| `XMSS_KEY_LEAVES` | constant | - | `Uint64(2**32)` (= 4,294,967,296) | `validator.md` Constants / Misc |
| `PTC_SIZE_PQ` | preset | mainnet `128`, minimal `8` | mainnet **`32`**, minimal `8` | Presets / Misc |
| `ATTESTING_SET_EPOCHS` | preset | - | `3` | Presets / Misc |
| `ATTESTING_SET_LIMIT` | preset | - | `16384` (`2**14`) | Presets / Misc |
| `MAX_ATTESTATIONS_PQ` | preset | - (blocks used `MAX_ATTESTATIONS_ELECTRA` = 8) | `16` (`2**4`) | Presets / Max operations per block |
| `MAX_BUILDER_PREREGISTRATION_REQUESTS_PER_PAYLOAD` | preset | - | `4` (`2**2`) | Presets / Execution |
| `VALIDATOR_PREREGISTRATIONS_LIMIT` → `PREREGISTRATIONS_LIMIT` | preset | mainnet `524288`, minimal `64` | **renamed**, same values; now also bounds `builder_preregistrations` | Presets / Execution |
| `MAX_ACTIVE_VALIDATORS` | config | `16384` | **removed** | was Configs / Active set |
| `RESERVE_REWARD_QUOTIENT` | config | `10` | **removed** | was Configs / Active set |
| `CORE_SIZE` | config | - | `6144` | Configs / Attesting set (section renamed from "Active set") |
| `ORBIT_SIZE` | config | - | `2048` (`2**11`) | Configs / Attesting set |
| `ATTESTATION_SUBNET_COUNT_PQ` | config | - | `1` | `p2p-interface.md` Configs (new section); `configs/*.yaml` under "Networking / PQ" |
| `SUBNETS_PER_NODE_PQ` | config | - | `1` | same |

Derived value that follows: `PARTICIPATION_FLAG_WEIGHTS = [TIMELY_SOURCE_WEIGHT, TIMELY_TARGET_WEIGHT,
TIMELY_HEAD_WEIGHT]` = `[15, 27, 14]` (was `[14, 26, 14]`); the proposer reward denominator
`(WEIGHT_DENOMINATOR - PROPOSER_WEIGHT) * WEIGHT_DENOMINATOR // PROPOSER_WEIGHT` stays 448. The
spec's note: "Sync committees are removed, so their weight moves to the source and target flags.
The weights still sum to `WEIGHT_DENOMINATOR`."

### 3.2 Unchanged PQ values (for a complete `pq.yaml`)

| Name | Kind | mainnet | minimal |
|---|---|---|---|
| `MAX_EFFECTIVE_BALANCE_PQ` | preset | `8192000000000` | `8192000000000` |
| `MAX_ATTESTATION_SIGNATURES_PER_BLOCK` | preset | `1024` | `128` |
| `MAX_VOLUNTARY_EXIT_REQUESTS_PER_PAYLOAD` | preset | `16` | `16` |
| `MAX_VALIDATOR_PREREGISTRATION_REQUESTS_PER_PAYLOAD` | preset | `64` | `64` |
| `PREREGISTRATION_EXPIRY_EPOCHS` | preset | `8192` | `8` |
| `UNREGISTERED_VALIDATOR_WITHDRAWABILITY_DELAY` | config | `16384` | `16384` |
| `PQ_FORK_VERSION` | config | `0xef000000` | `0xef000001` |
| `PQ_FORK_EPOCH` | config | `18446744073709551615` | `18446744073709551615` |
| `VRF_LEAF_DOMAIN`, `VRF_SECRET_DOMAIN` | constant | `b"VRF_LEAF"`, `b"VRF_SECRET"` | |
| `VALIDATOR_PREREGISTRATION_REQUEST_TYPE`, `VOLUNTARY_EXIT_REQUEST_TYPE` | constant | `Bytes1("0x07")`, `Bytes1("0x09")` | |
| Heze: `VALIDATOR_PQ_REGISTRATION_REQUEST_TYPE`, `BUILDER_PQ_REGISTRATION_REQUEST_TYPE` | constant | `Bytes1("0x05")`, `Bytes1("0x06")` | |
| Heze: `MAX_VALIDATOR_PQ_REGISTRATION_REQUESTS_PER_PAYLOAD`, `MAX_BUILDER_PQ_REGISTRATION_REQUESTS_PER_PAYLOAD` | preset | `1024`, `1024` | |

The new preset files in full order: `PTC_SIZE_PQ`, `ATTESTING_SET_EPOCHS`, `ATTESTING_SET_LIMIT`,
`MAX_EFFECTIVE_BALANCE_PQ`, `MAX_ATTESTATIONS_PQ`, `MAX_ATTESTATION_SIGNATURES_PER_BLOCK`,
`MAX_VOLUNTARY_EXIT_REQUESTS_PER_PAYLOAD`, `MAX_VALIDATOR_PREREGISTRATION_REQUESTS_PER_PAYLOAD`,
`MAX_BUILDER_PREREGISTRATION_REQUESTS_PER_PAYLOAD`, `PREREGISTRATIONS_LIMIT`,
`PREREGISTRATION_EXPIRY_EPOCHS`. No change in `presets/*/heze.yaml` or `presets/*/gloas.yaml`.

### 3.3 Invariants stated by the spec

- "`CORE_SIZE + ORBIT_SIZE` must not exceed `ATTESTING_SET_LIMIT`" (6144 + 2048 = 8192 ≤ 16384).
- "`MAX_ATTESTATION_SIGNATURES_PER_BLOCK` ... must be at least
  `2 * (CORE_SIZE + ORBIT_SIZE) // SLOTS_PER_EPOCH`, so that a block can include two slots of
  attestations." Mainnet: `2 * 8192 // 32 = 512 ≤ 1024`. Minimal: `2 * 8192 // 8 = 2048 > 128`, see
  Open questions.
- "The PTC window keeps the first `PTC_SIZE_PQ` members of each committee, which assumes
  `PTC_SIZE_PQ <= PTC_SIZE`" (mainnet 32 ≤ 512, minimal 8 ≤ 16).

### 3.4 Where they live in Lighthouse

| Item | File |
|---|---|
| `XMSS_SIGNATURE_SIZE`, `XMSS_RESERVED_LEAVES`, `VRF_TREE_DEPTH` (31), `VRF_LEAF_DOMAIN`, `VRF_SECRET_DOMAIN`, `XMSS_DEPOSIT_PREFIX: [u8; 16]`, request type bytes | `consensus/types/src/core/consts.rs` (lines 47-71) |
| `XMSS_PUBLIC_KEY_BYTES_LEN`, `XMSS_SIGNATURE_BYTES_LEN`, `XMSS_MESSAGE_BYTES_LEN` | `crypto/xmss/src/lib.rs` (38-44) |
| `PtcSizePq`, `MaxVoluntaryExitRequestsPerPayload`, `MaxValidatorPreregistrationRequestsPerPayload`, `MaxXmssSignaturesBytes` (comment: "with 2404 as 4 * 601") | `consensus/types/src/core/eth_spec.rs` (190-200, 481-494, 586-593); new typenums needed for `MAX_ATTESTATIONS_PQ`, `MAX_BUILDER_PREREGISTRATION_REQUESTS_PER_PAYLOAD`, `ATTESTING_SET_EPOCHS`, `ATTESTING_SET_LIMIT`; the mainnet `PTC_SIZE_PQ` value |
| `max_effective_balance_pq`, `max_attestation_signatures_per_block`, `validator_preregistrations_limit`, `preregistration_expiry_epochs`, `unregistered_validator_withdrawability_delay`, `max_active_validators`, `reserve_reward_quotient`, `attestation_subnet_count`, `subnets_per_node` | `consensus/types/src/core/chain_spec.rs` (293-299, 321-325, 1509-1516, 1679-1681, 1985-1992, config serde around 2323 and 3029-3308) |
| preset struct `PqPreset` fields | `consensus/types/src/core/preset.rs` (395-421) |
| preset YAML | `consensus/types/presets/{mainnet,minimal}/pq.yaml` (old values, `VALIDATOR_PREREGISTRATIONS_LIMIT`) |
| config YAML | `consensus/types/configs/{mainnet,minimal}.yaml` (`MAX_ACTIVE_VALIDATORS`, `RESERVE_REWARD_QUOTIENT` at 147-153), `common/eth2_network_config/built_in_network_configs/*/config.yaml` (only `PQ_FORK_VERSION`/`PQ_FORK_EPOCH`) |
| participation weights | grep `TIMELY_SOURCE_WEIGHT`, `PARTICIPATION_FLAG_WEIGHTS`, `SYNC_REWARD_WEIGHT` in `consensus/types/src/core/consts.rs` (`altair` module): they are `const`s today and become fork-dependent |
| `DOMAIN_ORBIT` | new entry in `chain_spec.rs` `Domain` enum / `get_domain_constant` |
## 4. Containers and types

Source: `specs/_features/pq/beacon-chain.md` (sections "Types", "Containers") and
`specs/heze/beacon-chain.md`. "old" = `c3bc148`, "new" = `fc4c91a`.

The single biggest structural change: **the XMSS key and the VRF root now live in the registry
itself.** `Validator.pubkey` and `Builder.pubkey` are `XMSSPubkey` (36 bytes), `Validator` gains
`vrf_root`, and the Heze registration lists (`validator_pq_registrations`,
`builder_pq_registrations`) are dropped from the PQ `BeaconState`. Every old lookup through a
registration (`get_validator_xmss_pubkey`, `get_validator_vrf_root`, `get_builder_xmss_pubkey`,
`is_registered_validator`) becomes a field read. Execution-layer request containers keep their
48-byte key field and 96-byte signature field, but as opaque `Bytes48` / `Bytes96`.

### 4.1 Custom types

| Type | Old | New | Notes |
|---|---|---|---|
| `XMSSPubkey` | `Bytes32` | `Bytes36` | `[New in PQ:EIP8530]` |
| `XMSSSignature` | `ByteVector`, `LENGTH = XMSS_SIGNATURE_SIZE` (2404) | same definition, `XMSS_SIGNATURE_SIZE` = 1894 | "carries the index of the leaf it was made at" (unchanged wording) |
| `XMSSSignatures` | `ByteList`, `LIMIT = MAX_VALIDATORS_PER_COMMITTEE * MAX_COMMITTEES_PER_SLOT * XMSS_SIGNATURE_SIZE` | same formula; value changes with the signature size | mainnet `2048 * 64 * 1894`, minimal `2048 * 4 * 1894` |
| `VRFRoot` | did not exist (VRF roots were `Root` = 32 bytes) | `Bytes36` | new type; used in `Validator.vrf_root`, `ValidatorPreregistrationRequest.vrf_root`, `ValidatorPreregistration.vrf_root` |
| `VRFProof` | `Vector[Bytes32]`, `LENGTH = VRF_TREE_DEPTH + 1` = 32 (1,024 bytes) | `Vector[Bytes36]`, `LENGTH = VRF_TREE_DEPTH + 1` = 33 (1,188 bytes) | element 0 is the secret, elements 1.. the branch |
| `Attestations` | inherited from Gloas: `ProgressiveList[Attestation]`, `LIMIT = MAX_ATTESTATIONS_ELECTRA` (8) | `ProgressiveList[Attestation]`, `LIMIT = MAX_ATTESTATIONS_PQ` (16) | `[Modified in PQ:EIP8530]` |
| `ValidatorPreregistrationRequests` | `ProgressiveList[ValidatorPreregistrationRequest]`, `LIMIT = MAX_VALIDATOR_PREREGISTRATION_REQUESTS_PER_PAYLOAD` | unchanged | |
| `BuilderPreregistrationRequests` | - | `ProgressiveList[BuilderPreregistrationRequest]`, `LIMIT = MAX_BUILDER_PREREGISTRATION_REQUESTS_PER_PAYLOAD` | new |
| `ValidatorPreregistrations` | `ProgressiveList[ValidatorPreregistration]`, `LIMIT = None` | unchanged | the cap is enforced in `process_validator_preregistration_request` with `PREREGISTRATIONS_LIMIT` |
| `BuilderPreregistrations` | - | `ProgressiveList[BuilderPreregistration]`, `LIMIT = None` | new |
| `AttesterRecords` | `ProgressiveList[AttesterRecord]`, `LIMIT = None` | **removed** | |
| `AttestingSetIndices` | - | `ProgressiveList[ValidatorIndex]`, `LIMIT = ATTESTING_SET_LIMIT` | new; "Validator indices of a core or an orbit" |
| `AttestingSets` | - | `Vector[AttestingSet]`, `LENGTH = ATTESTING_SET_EPOCHS` (3) | new; "indexed by epoch modulo `ATTESTING_SET_EPOCHS`" |
| `VoluntaryExitRequests` | `ProgressiveList[VoluntaryExitRequest]`, `LIMIT = MAX_VOLUNTARY_EXIT_REQUESTS_PER_PAYLOAD` | unchanged (tag is now `PQ:EIP8531`) | |
| `PayloadTimelinessCommittee` | `Vector[ValidatorIndex]`, `LENGTH = PTC_SIZE_PQ` | unchanged definition; `PTC_SIZE_PQ` mainnet 128 → 32 | |

### 4.2 `BeaconState` layout

```
old: ACTIVE_FIELDS = active_fields(width=50, gaps=(8, 9, 10, 22, 23, 28))
new: ACTIVE_FIELDS = active_fields(width=53, gaps=(8, 9, 10, 22, 23, 28, 46, 47, 50))
```

Fields 0..45 are unchanged (same names, same order, same gaps). The tail:

| Index | Old | New |
|---|---|---|
| 45 | `ptc_window: PayloadTimelinessCommitteeWindow` | same |
| 46 | `validator_pq_registrations: ValidatorPQRegistrations` | **gap** (`# Removed validator_pq_registrations`) |
| 47 | `builder_pq_registrations: BuilderPQRegistrations` | **gap** (`# Removed builder_pq_registrations`) |
| 48 | `validator_preregistrations: ValidatorPreregistrations` | same |
| 49 | `attester_records: AttesterRecords` | `builder_preregistrations: BuilderPreregistrations` `[New in PQ:EIP8205]` |
| 50 | - | **gap**, no field named in the spec text. The upstream commit `68cdaba` ("pq: let new builders join with their key ...") says: "attesting_sets and core_entry_balance move to positions 51 and 52, leaving 50 free for aggregation_committee_window" (a field of upstream pq / EIP-8530 that pq-orbit does not have) |
| 51 | - | `attesting_sets: AttestingSets` `[New in PQ]` |
| 52 | - | `core_entry_balance: Gwei` `[New in PQ]` |

44 active fields in 53 positions. New note in the spec: "`attesting_sets` holds the attesting sets
of the previous, current and next epochs, at the position of the epoch modulo
`ATTESTING_SET_EPOCHS`. `core_entry_balance` is the entry budget kept for waiting core entrants."

Element types inside unchanged-looking fields did change: `validators` is a list of the new
`Validator` (9 fields, 36-byte key), `builders` of the new `Builder`, `pending_deposits` of the
re-typed `PendingDeposit`, `ptc_window` rows have `PTC_SIZE_PQ` members.

### 4.3 Modified containers

**`Validator`** (`[Modified in PQ:EIP8530]`; old PQ spec used the unmodified pre-PQ container):

```python
class Validator(Container):
    # [Modified in PQ:EIP8530]
    pubkey: XMSSPubkey
    # [New in PQ:EIP8530]
    vrf_root: VRFRoot
    withdrawal_credentials: Bytes32
    effective_balance: Gwei
    slashed: Boolean
    activation_eligibility_epoch: Epoch
    activation_epoch: Epoch
    exit_epoch: Epoch
    withdrawable_epoch: Epoch
```

9 fields (was 8). Fixed size 36 + 36 + 32 + 8 + 1 + 8 + 8 + 8 + 8 = 145 bytes (was 121). A plain
`Container`, so the Merkle tree has 16 leaves (depth 4) instead of 8 (depth 3); `pubkey` and
`vrf_root` are each a 36-byte `ByteVector`, i.e. two chunks hashed to one root.

**`Builder`** (`[Modified in PQ:EIP8530]`): `pubkey: XMSSPubkey` (was `BLSPubkey`); other fields
unchanged (`version: Uint8`, `execution_address: ExecutionAddress`, `balance: Gwei`,
`deposit_epoch: Epoch`, `withdrawable_epoch: Epoch`). Fixed size 36 + 1 + 20 + 8 + 8 + 8 = 81.

**Request / queue containers** (`[Modified in PQ:EIP8530]`; same SSZ bytes and roots as before,
only the Python type of the key and signature fields changes from `BLSPubkey` / `BLSSignature` to
raw bytes, because they may now hold `XMSS_DEPOSIT_PREFIX + XMSSPubkey` and a `VRFRoot`):

| Container | Fields (new) |
|---|---|
| `DepositRequest` | `pubkey: Bytes48`, `withdrawal_credentials: Bytes32`, `amount: Gwei`, `signature: Bytes96`, `index: Uint64` |
| `PendingDeposit` | `pubkey: Bytes48`, `withdrawal_credentials: Bytes32`, `amount: Gwei`, `signature: Bytes96`, `slot: Slot` |
| `BuilderDepositRequest` | `pubkey: Bytes48`, `withdrawal_credentials: Bytes32`, `amount: Gwei`, `signature: Bytes96` |
| `BuilderExitRequest` | `source_address: ExecutionAddress`, `pubkey: Bytes48` |
| `ConsolidationRequest` | `source_address: ExecutionAddress`, `source_pubkey: Bytes48`, `target_pubkey: Bytes48` |
| `WithdrawalRequest` | `source_address: ExecutionAddress`, `validator_pubkey: Bytes48`, `amount: Gwei` |

Implementation consequence: a Rust type that decompresses or validates these as BLS keys/signatures
must not be used on the PQ path (a 48-byte field starting with 12 zero bytes is not a BLS key).

**`ExecutionRequests`** (`[Modified in PQ:EIP8205:EIP8531]`, "The fields keep the positions they
have in EIP-8530's `ExecutionRequests`"):

```
old: ACTIVE_FIELDS = active_fields(width=9)
     0 deposits, 1 withdrawals, 2 consolidations, 3 builder_deposits, 4 builder_exits,
     5 validator_pq_registrations, 6 builder_pq_registrations,
     7 voluntary_exits, 8 validator_preregistrations
new: ACTIVE_FIELDS = active_fields(width=10)
     0 deposits, 1 withdrawals, 2 consolidations, 3 builder_deposits, 4 builder_exits,
     5 validator_pq_registrations, 6 builder_pq_registrations,
     7 validator_preregistrations, 8 builder_preregistrations, 9 voluntary_exits
```

So `voluntary_exits` moved from index 7 to 9, `validator_preregistrations` from 8 to 7, and
`builder_preregistrations: BuilderPreregistrationRequests` is new at 8. The two Heze registration
lists stay in the container (their element types changed in Heze, see 4.5) although PQ no longer
processes them.

**`BeaconBlockBody`**: unchanged (`active_fields(width=13, gaps=(1, 6, 7, 8, 9, 11))`;
`randao_reveal: VRFProof`, `graffiti`, `proposer_slashings`, `attester_slashings`, `attestations`,
`signed_execution_payload_bid`, `parent_execution_requests`). Its hash changes through the wider
`VRFProof`, the `Attestations` limit (no effect on the root of a `ProgressiveList`, only on
decoding), the signature sizes and the `ExecutionRequests` layout.

**Unchanged definitions** (only the EIP tag changed): `Attestation`
(`active_fields(width=4)`: `aggregation_bits`, `data`, `signature: XMSSSignatures`,
`committee_bits`), `IndexedAttestation` (`active_fields(width=3)`: `attesting_indices`, `data`,
`signature: XMSSSignatures`), `SingleAttestation`, `PayloadAttestationMessage`, `SignedBeaconBlock`,
`SignedBeaconBlockHeader`, `SignedExecutionPayloadBid`, `SignedExecutionPayloadEnvelope` (each with
`signature: XMSSSignature`, now 1894 bytes).

### 4.4 New / removed containers

| Container | Old | New |
|---|---|---|
| `ValidatorPreregistrationRequest` | `pubkey: XMSSPubkey`, `withdrawal_credentials: Bytes32`, `vrf_root: Root` (96 bytes) | `pubkey: XMSSPubkey`, `withdrawal_credentials: Bytes32`, `vrf_root: VRFRoot` (104 bytes) |
| `ValidatorPreregistration` | `pubkey`, `withdrawal_credentials`, `vrf_root: Root`, `expiry_epoch: Epoch` (104 bytes) | `pubkey: XMSSPubkey`, `withdrawal_credentials: Bytes32`, `vrf_root: VRFRoot`, `expiry_epoch: Epoch` (112 bytes) |
| `BuilderPreregistrationRequest` | - | `pubkey: XMSSPubkey`, `withdrawal_credentials: Bytes32` (68 bytes) `[New in PQ:EIP8205]` |
| `BuilderPreregistration` | - | `pubkey: XMSSPubkey`, `withdrawal_credentials: Bytes32`, `expiry_epoch: Epoch` (76 bytes) `[New in PQ:EIP8205]` |
| `AttesterRecord` | `validator_index: ValidatorIndex`, `attester_activation_epoch: Epoch`, `attester_exit_epoch: Epoch` | **removed** |
| `AttestingSet` | - | `epoch: Epoch`, `core: AttestingSetIndices`, `orbit: AttestingSetIndices`, `orbit_candidate_count: Uint64` `[New in PQ]` |
| `VoluntaryExitRequest` | `pubkey: XMSSPubkey` (32 bytes) | `pubkey: XMSSPubkey` (36 bytes) `[New in PQ:EIP8531]` |

`AttestingSet` note (verbatim): "`core` and `orbit` are sorted by validator index.
`orbit_candidate_count` is the number of candidates the orbit was drawn from." It is a plain
`Container` (not progressive) with two variable-size fields.

### 4.5 Heze containers (EIP-8483), used by PQ only at the upgrade and inside `ExecutionRequests`

| Container | Old | New |
|---|---|---|
| `ValidatorPQRegistrationRequest` | `source_address: ExecutionAddress`, `validator_pubkey: BLSPubkey`, `pq_data: Bytes64` (132 bytes) | `pq_data: Bytes72` (140 bytes) |
| `ValidatorPQRegistration` | `validator_index: ValidatorIndex`, `pq_data: Bytes64` | `pq_data: Bytes72` |
| `BuilderPQRegistrationRequest` | `source_address`, `builder_pubkey: BLSPubkey`, `pq_data: Bytes32` (100 bytes) | `pq_data: Bytes36` (104 bytes) |
| `BuilderPQRegistration` | `builder_pubkey: BLSPubkey`, `pq_data: Bytes32` | `pq_data: Bytes36` |

`pq_data` of a validator = `XMSSPubkey (36) || VRFRoot (36)`; of a builder = `XMSSPubkey (36)`.
A consolidation entry is `PQ_CONSOLIDATION_PREFIX (24 zero bytes) || BLSPubkey (48)`.

The Heze `BeaconState` (`active_fields(width=48, gaps=(8, 9, 10, 28))`), `BeaconBlockBody` and
`ExecutionRequests` layouts are unchanged; only the `pq_data` widths changed.

### 4.6 Types defined outside `beacon-chain.md`

- `p2p-interface.md`: `SignedProposerPreferences` (`message: ProposerPreferences`,
  `signature: XMSSSignature`) is unchanged in shape. `MetaData` loses `syncnets`:
  `(seq_number: Uint64, attnets: Attnets, custody_group_count: Uint64)` (old PQ kept the Fulu
  layout and only cleared the bits). See 5.4.3.
- `validator.md`: `XMSSLeafCounter` (a Python dataclass with `next_leaf_index: Uint64`, not an SSZ
  type).
- `fork-choice.md`: `Store` unchanged (`pre_upgrade_block_states: dict[Root, heze.BeaconState]`).

### 4.7 Rust locations

| Spec item | Rust (current) |
|---|---|
| `XMSSPubkey`, `XMSSSignature`, `XMSSSignatures` | `crypto/xmss/src/lib.rs` (`XMSS_SIGNATURE_BYTES_LEN`, public key type), `consensus/types/src/pq/signatures.rs`, `eth_spec.rs` (`MaxXmssSignaturesBytes`, currently "2404 as 4 * 601") |
| `VRFProof`, `compute_vrf_leaf`, `is_valid_vrf_proof` | `consensus/types/src/pq/vrf.rs` |
| `Validator` | `consensus/types/src/validator/validator.rs` (`pubkey: PublicKeyBytes`, one struct for all forks: needs a PQ shape with a 36-byte key and `vrf_root`) |
| `Builder` | `consensus/types/src/builder/builder.rs` (`pubkey: PublicKeyBytes`) |
| registrations, registration cache | `consensus/types/src/pq/registration.rs`, `consensus/types/src/state/pq_registration_cache.rs`, `BeaconStatePq::{validator_pq_registrations, builder_pq_registrations}` in `state/beacon_state.rs` (delete from the PQ variant; keep the types for `ExecutionRequests` and for a real Heze) |
| `AttesterRecord`, `AttesterRecordMap`, `AttestingSet` (membership helper, a different thing from the new container of the same name) | `consensus/types/src/pq/attester_record.rs` |
| preregistrations | `consensus/types/src/pq/preregistration.rs` |
| `VoluntaryExitRequest` | `consensus/types/src/pq/voluntary_exit_request.rs` |
| `ExecutionRequests` PQ variant | `consensus/types/src/execution/execution_requests.rs` (grep `ExecutionRequestsPq`) |
## 5. Functions

Conventions: "old" = behaviour at `c3bc148` (what the Rust code implements), "new" = `fc4c91a`.
"Rust" = where the old behaviour lives today; "new" = nothing to start from. A function that the
old PQ spec modified and the new one no longer mentions **reverts to the inherited
(Heze/Gloas/Electra) definition**; those are listed explicitly because the Rust code has PQ
branches for them that must go.

### 5.1 `specs/_features/pq/beacon-chain.md`

#### 5.1.1 Model change in one paragraph

Old: a capped *attesting set* of `MAX_ACTIVE_VALIDATORS` seats recorded as per-validator
`AttesterRecord`s (`attester_activation_epoch`, `attester_exit_epoch`); every other active
validator was in the *reserve* (paid `1 - 1/RESERVE_REWARD_QUOTIENT` of the attestation reward,
effective balance frozen, no activations, seats taken through consolidation churn, unseated
entrants exited). Keys came from the Heze registration lists; unregistered validators could stay in
the reserve and register late.

New: the state stores, for the previous, current and next epoch, an `AttestingSet`
(`core`, `orbit`, `orbit_candidate_count`). The **core** is up to `CORE_SIZE` validators with the
largest effective balances, changed each epoch within a balance budget (`core_entry_balance`,
`get_core_entry_churn_limit`); the **orbit** is up to `ORBIT_SIZE` other candidates drawn uniformly
per epoch with `DOMAIN_ORBIT`. Core and orbit both attest and sit in committees. Only the core's
target votes justify and only the core's latest messages count in fork choice. Orbit rewards and
penalties are multiplied by `orbit_candidate_count / len(orbit)`. Validators outside the attesting
set are ordinary active validators that do not attest, are not rewarded or penalised for
attesting, still propose and can be slashed. There is no reserve reward, no frozen effective
balance, no seat bookkeeping; activations work as before the fork. Every validator holds an XMSS
key in `Validator.pubkey`; the upgrade exits the unregistered ones.

#### 5.1.2 Crypto

| Function | Old | New | Rust |
|---|---|---|---|
| `shake256(data: bytes) -> Bytes36` | - | **new**: `Bytes36(shake256_hash(data).digest(36))`, i.e. the first 36 bytes of SHAKE256 | new (put next to `consensus/types/src/pq/vrf.rs::hash_vrf_nodes`, which uses `alloy_primitives::keccak256`) |
| `xmss_sign(privkey: Bytes32, leaf_index: Uint64, message) -> XMSSSignature` | `message: Bytes32` | `message: Bytes36` | `crypto/xmss/src/lib.rs::XmssSecretKey::sign`, `validator_client/signing_method/src/pq.rs` |
| `xmss_verify(pubkey, message, signature) -> bool` | `message: Bytes32`; returned `False` when `xmss.LeafIndex(signature) < XMSS_RESERVED_LEAVES` | `message: Bytes36`; **no leaf check**: `return xmss.Verify(pubkey, message, signature)` | `consensus/types/src/pq/signatures.rs::xmss_verify` (drop the reserved-leaf rejection and its test `rejects_signatures_at_reserved_leaves`), `crypto/xmss/src/lib.rs::verify` |

#### 5.1.3 Misc helpers

**`compute_signing_root`** (now *Modified in PQ:EIP8530*; old PQ used the inherited 32-byte root):

```python
def compute_signing_root(ssz_object: SSZObject, domain: Domain) -> Bytes36:
    signing_root = hash_tree_root(SigningData(object_root=hash_tree_root(ssz_object), domain=domain))
    # [Modified in PQ:EIP8530]
    return Bytes36(signing_root + Bytes4())
```

Every XMSS message is the 32-byte signing root followed by 4 zero bytes. Rust: every caller of
`xmss_verify` / `XmssSecretKey::sign` passes a `Hash256` today
(`per_block_processing/xmss_signature_sets.rs`, `attestation_verification/pq.rs`,
`validator_client/signing_method/src/pq.rs`); pad in one place (`XMSS_MESSAGE_BYTES_LEN` 32 → 36).

**`bytes_to_uint16`**, **`compute_balance_weighted_selection`** (threshold
`MAX_EFFECTIVE_BALANCE_PQ * random_value`), **`compute_ptc`** (`size=PTC_SIZE_PQ`): unchanged.

**`compute_vrf_leaf(secret: Bytes36, index: Uint64) -> Bytes36`**: was
`keccak256(VRF_LEAF_DOMAIN + secret + uint_to_bytes(index))` on `Bytes32`; now
`shake256(VRF_LEAF_DOMAIN + secret + uint_to_bytes(index))`. Rust: `types/src/pq/vrf.rs::compute_vrf_leaf`.

New helpers (all *New in PQ:EIP8530*, Rust: new; the natural home is
`consensus/types/src/pq/registration.rs`, which has the old `xmss_deposit_pubkey` /
`deposit_xmss_pubkey` with a 16-byte prefix):

```python
def compute_legacy_xmss_pubkey(pubkey: Bytes48) -> XMSSPubkey:
    return XMSSPubkey(shake256(pubkey + LEGACY_XMSS_PUBKEY_DOMAIN))      # domain byte 0x00, appended

def compute_legacy_vrf_root(pubkey: Bytes48) -> VRFRoot:
    return VRFRoot(shake256(pubkey + LEGACY_VRF_ROOT_DOMAIN))            # domain byte 0x01, appended

def compute_deposit_pubkey(pubkey: Bytes48) -> XMSSPubkey:
    if is_legacy_pubkey(pubkey):
        return compute_legacy_xmss_pubkey(pubkey)
    return XMSSPubkey(pubkey[12:])

def compute_deposit_vrf_root(deposit: PendingDeposit) -> VRFRoot:
    if is_legacy_pubkey(deposit.pubkey):
        return compute_legacy_vrf_root(deposit.pubkey)
    return VRFRoot(deposit.signature[:36])

def compute_pre_fork_execution_requests_root(requests: ExecutionRequests) -> Root:
    # serialize the five pre-fork lists and deserialize them as the heze list types, then
    # hash_tree_root(heze.ExecutionRequests(deposits, withdrawals, consolidations, builder_deposits,
    #     builder_exits, validator_pq_registrations, builder_pq_registrations))
```

`compute_pre_fork_execution_requests_root` replaces the inline `hash_tree_root(heze.ExecutionRequests(...))`
of the old `process_parent_execution_payload`; the result is the same root (the element containers
have the same SSZ layout before and after the fork), the function exists because the Python
element types differ.

#### 5.1.4 Predicates

| Function | Old | New | Rust |
|---|---|---|---|
| `get_max_effective_balance(validator)` | compounding: `increments = bytes_to_uint16(withdrawal_credentials[1:3])`, accepted when `MIN_ACTIVATION_BALANCE <= max_effective_balance <= MAX_EFFECTIVE_BALANCE_PQ`, else `MAX_EFFECTIVE_BALANCE_ELECTRA`; non-compounding `MIN_ACTIVATION_BALANCE` | lower bound is now `MAX_EFFECTIVE_BALANCE_ELECTRA`: `if MAX_EFFECTIVE_BALANCE_ELECTRA <= max_effective_balance <= MAX_EFFECTIVE_BALANCE_PQ: return max_effective_balance`, else `MAX_EFFECTIVE_BALANCE_ELECTRA` | `consensus/types/src/validator/validator.rs::get_max_effective_balance` (line ~284) |
| `is_legacy_pubkey(pubkey: Bytes48) -> bool` | - | **new**: `return pubkey[:12] != XMSS_DEPOSIT_PREFIX` | new |
| `is_valid_vrf_proof(state, validator_index, slot, proof)` | keccak256 over `Bytes32`, 31 levels, compared with `get_validator_vrf_root(state, validator_index)` | shake256 over `Bytes36`, `VRF_TREE_DEPTH` = 32 levels, compared with `state.validators[validator_index].vrf_root`. Body otherwise identical: `value = compute_vrf_leaf(proof[0], Uint64(slot))`; for `height in range(VRF_TREE_DEPTH)`: `slot // (2**height) % 2` → `shake256(proof[height + 1] + value)` else `shake256(value + proof[height + 1])` | `types/src/pq/vrf.rs::{is_valid_vrf_proof, compute_vrf_proof_root, hash_vrf_nodes}`, `per_block_processing/pq.rs::is_valid_randao_reveal_pq` |
| `is_pending_validator(pending_deposits, pubkey: XMSSPubkey)` | inherited (compared BLS keys, verified the deposit signature) | **modified**: `True` if any `compute_deposit_pubkey(pending_deposit.pubkey) == pubkey`. No signature check | `per_block_processing/pq.rs::is_xmss_deposit_pubkey_known` is the nearest thing |
| `is_valid_indexed_attestation` | per-index `xmss_verify(get_validator_xmss_pubkey(state, index), ...)` | same structure, key is `state.validators[index].pubkey` | `per_block_processing/xmss_signature_sets.rs::indexed_attestation_xmss_signature_sets` |
| `is_attesting_validator`, `is_reserve_validator`, `is_registered_validator`, `has_seat`, `is_refill_candidate`, `is_seat_candidate` | existed | **removed** | `types/src/pq/attester_record.rs`, `types/src/state/{beacon_state,pq_registration_cache}.rs`, `per_epoch_processing/pq.rs` |

#### 5.1.5 Beacon state accessors

Removed: `get_validator_xmss_pubkey`, `get_validator_vrf_root`, `get_builder_xmss_pubkey` (read
`state.validators[i].pubkey`, `.vrf_root`, `state.builders[i].pubkey`), `get_attester_indices`,
`get_attester_record`, `get_reserve_validator_indices`, `get_total_reserve_balance`,
`get_seat_effective_balance`, `get_seat_holders`, `get_top_seat_candidates`,
`get_effective_balance_cap`. Rust: `BeaconState::{get_validator_xmss_pubkey, get_validator_vrf_root,
get_builder_xmss_pubkey, attesting_set, attester_record_map, get_seat_effective_balance,
get_effective_balance_cap, update_pq_registration_cache, pq_registration_cache_checked}` in
`consensus/types/src/state/beacon_state.rs`; `PqRegistrationCache`;
`per_epoch_processing/pq.rs::get_total_reserve_balance`; callers in `epoch_cache.rs`,
`beacon_chain/src/attestation_rewards.rs`, `block_verification.rs`, `historical_blocks.rs`,
`payload_envelope_verification/gossip_verified_envelope.rs`,
`payload_attestation_verification/gossip_verified_payload_attestation.rs`,
`attestation_verification/pq.rs`, `block_production/pq_attestations.rs`, `genesis/src/interop.rs`,
`testing/ef_tests/src/cases/fork_choice.rs`.

New and modified (code from the spec; comprehensions reflowed onto fewer lines):

```python
def get_attesting_set(state: BeaconState, epoch: Epoch) -> AttestingSet:          # New in PQ
    attesting_set = state.attesting_sets[epoch % ATTESTING_SET_EPOCHS]
    assert attesting_set.epoch == epoch
    return attesting_set

def get_active_validator_indices(state: BeaconState, epoch: Epoch) -> Sequence[ValidatorIndex]:   # Modified
    attesting_set = get_attesting_set(state, epoch)
    return sorted(list(attesting_set.core) + list(attesting_set.orbit))

def get_eligible_validator_indices(state: BeaconState) -> Sequence[ValidatorIndex]:   # text unchanged
    previous_epoch = get_previous_epoch(state)
    attesting_indices = set(get_active_validator_indices(state, previous_epoch))
    return [ValidatorIndex(index) for index, validator in enumerate(state.validators)
            if index in attesting_indices
            or (validator.slashed and previous_epoch + 1 < validator.withdrawable_epoch)]

def get_attesting_candidates(state: BeaconState, epoch: Epoch) -> Sequence[ValidatorIndex]:   # New
    return [ValidatorIndex(index) for index, validator in enumerate(state.validators)
            if is_active_validator(validator, epoch) and not validator.slashed]

def get_total_active_stake(state: BeaconState) -> Gwei:                             # New
    epoch = get_current_epoch(state)
    return get_total_balance(state, {ValidatorIndex(index)
        for index, validator in enumerate(state.validators) if is_active_validator(validator, epoch)})

def get_total_core_balance(state: BeaconState) -> Gwei:                             # New
    return get_total_balance(state, set(get_attesting_set(state, get_current_epoch(state)).core))

def get_beacon_proposer_indices(state: BeaconState, epoch: Epoch) -> ProposerIndices:   # Modified
    indices = get_attesting_candidates(state, epoch)
    seed = get_seed(state, epoch, DOMAIN_BEACON_PROPOSER)
    return compute_proposer_indices(state, epoch, seed, indices)
```

Consequences an implementer must carry through:

- `get_active_validator_indices(state, epoch)` **fails** (assert) for an epoch whose set the state
  does not hold. A state holds exactly three: after epoch processing they are previous, current and
  next. Everything built on it (committees, `get_committee_count_per_slot`, `get_seed` users,
  `get_total_active_balance`, the churn limits, the slashing denominator, the builder payment
  quorum, `get_unslashed_participating_indices`) therefore works on core + orbit and only for those
  three epochs. Rust: `BeaconState::get_active_validator_indices` / the committee caches /
  `total_active_balance` (beacon_state.rs ~1247-1290, ~2797) already switch on `pq_enabled()`;
  replace the attester-record filter by "members of `attesting_sets[epoch % 3]`".
- `get_total_active_balance` (inherited, sums `get_active_validator_indices(current)`) is the
  **attesting-set** stake (core + orbit); `get_total_active_stake` is all active validators (used
  only by the base reward); `get_total_core_balance` is the core (used by justification, fast
  confirmation, weak subjectivity). Three different totals: keep three names.
- Proposers: old = active, registered, unslashed, `activation_eligibility_epoch <=
  finalized_checkpoint.epoch`. New = every validator active at `epoch` and not slashed (in or out of
  the attesting set), no finality condition, no registration condition. Rust:
  `BeaconState::get_proposer_candidate_indices_pq` (beacon_state.rs ~1809).
- `is_active_validator` is unchanged. A validator can be active and not attesting.

Core selection (all *New in PQ*; Rust: new, replaces `per_epoch_processing/pq.rs::{process_seat_updates, move_to_attesting_set}`).
Bodies are the spec's; parameter type annotations are dropped where the signature would not fit
(`state: BeaconState`, `epoch: Epoch`, the sequences are `Sequence[ValidatorIndex]`, `budget: Gwei`):

```python
def get_core_entry_churn_limit(state: BeaconState) -> Gwei:
    return get_consolidation_churn_limit(state) // 2

def get_core_rank(state: BeaconState, epoch: Epoch, index: ValidatorIndex) -> tuple[Gwei, Uint64, ValidatorIndex]:
    """Return the rank of validator ``index`` for the core of ``epoch``, lowest first."""
    seed = get_seed(state, epoch, DOMAIN_ORBIT)
    return (
        Gwei(MAX_EFFECTIVE_BALANCE_PQ - state.validators[index].effective_balance),
        bytes_to_uint64(sha256(seed + uint_to_bytes(index))[0:8]),
        index,
    )

def get_core_entrants(state, epoch, core: set[ValidatorIndex], candidates) -> Sequence[ValidatorIndex]:
    """Return the non-exiting candidates outside ``core``, ordered by rank for ``epoch``."""
    entrants = []
    for index in candidates:
        if index in core:
            continue
        if state.validators[index].exit_epoch != FAR_FUTURE_EPOCH:
            continue
        entrants.append(index)
    return sorted(entrants, key=lambda index: get_core_rank(state, epoch, index))

def is_core_entry_frozen(state, staying_core) -> bool:
    if not is_in_inactivity_leak(state):
        return False
    return len(staying_core) > 0

def get_core_entry_budget(state, previous_core, staying_core) -> Gwei:
    staying = set(staying_core)
    departed_balance = Gwei(0)
    for index in previous_core:
        if index not in staying:
            departed_balance += state.validators[index].effective_balance
    if is_core_entry_frozen(state, staying_core):
        return min(state.core_entry_balance + departed_balance, MAX_EFFECTIVE_BALANCE_PQ)
    return state.core_entry_balance + get_core_entry_churn_limit(state) + departed_balance

def get_qualified_core_entrants(state, epoch, staying_core, entrants) -> Sequence[ValidatorIndex]:
    """Return the entrants that fill free seats or outrank staying core validators."""
    free_seats = saturating_sub(CORE_SIZE, len(staying_core))
    qualified = list(entrants[:free_seats])
    remaining_entrants = entrants[free_seats:]
    staying_by_rank = sorted(staying_core, key=lambda index: get_core_rank(state, epoch, index), reverse=True)
    for entrant, incumbent in zip(remaining_entrants, staying_by_rank, strict=False):
        if get_core_rank(state, epoch, entrant) >= get_core_rank(state, epoch, incumbent):
            break
        qualified.append(entrant)
    return qualified

def compute_funded_core_entrants(state, qualified_entrants, budget) -> tuple[Sequence[ValidatorIndex], Gwei]:
    """Return the prefix of ``qualified_entrants`` covered by ``budget`` and the carried balance."""
    accepted = []
    remaining_budget = budget
    carried_budget = Gwei(0)
    for index in qualified_entrants:
        balance = state.validators[index].effective_balance
        if balance > remaining_budget:
            carried_budget = remaining_budget
            break
        accepted.append(index)
        remaining_budget -= balance
    return accepted, carried_budget

def get_displaced_core_validators(state, epoch, staying_core, entrant_count: int) -> Sequence[ValidatorIndex]:
    free_seats = saturating_sub(CORE_SIZE, len(staying_core))
    if entrant_count <= free_seats:
        return []
    displaced_count = entrant_count - free_seats
    staying_by_rank = sorted(staying_core, key=lambda index: get_core_rank(state, epoch, index), reverse=True)
    return staying_by_rank[:displaced_count]

def compute_updated_core(staying_core, entrants, displaced) -> Sequence[ValidatorIndex]:
    displaced_set = set(displaced)
    core = [index for index in staying_core if index not in displaced_set]
    core.extend(entrants)
    return sorted(core)
```

Points that are easy to get wrong:

- Rank is a tuple compared lexicographically, lowest = best: larger effective balance first, then
  the per-epoch hash `bytes_to_uint64(sha256(seed + uint_to_bytes(index))[0:8])` (little-endian
  first 8 bytes) with `seed = get_seed(state, epoch, DOMAIN_ORBIT)`, then the index. The seed is for
  the epoch the set is computed **for**, not the current one.
- `compute_funded_core_entrants`: `carried_budget` is the unspent budget **only if the loop breaks
  on an entrant that does not fit**. If every qualified entrant fits (or there is none), the carry is
  `Gwei(0)`: leftover budget is discarded.
- When frozen (`update_core` below), no one enters and the carry is the whole (capped) budget.
- `staying_core` excludes validators that stopped being candidates (exited by `epoch`, slashed).
  Exiting validators (`exit_epoch != FAR_FUTURE_EPOCH`) that are still active stay in the core but
  cannot enter it.

Other accessors:

| Function | Old | New | Rust |
|---|---|---|---|
| `get_attestation_signature_count(body)` | unchanged | unchanged | `per_block_processing/pq.rs:44` |
| `get_base_reward_per_increment(state)` | `EFFECTIVE_BALANCE_INCREMENT * BASE_REWARD_FACTOR // integer_squareroot(get_total_active_balance(state) + get_total_reserve_balance(state))` | `... // integer_squareroot(get_total_active_stake(state))`. Same intent (all active stake), but the old sum was attesting set + reserve of the *current* epoch computed from records; the new one is every `is_active_validator(validator, current_epoch)` | `state_processing/src/epoch_cache.rs` (uses `get_total_reserve_balance`), `operation_pool` max-cover base reward (PQ_TODO: still wrong) |
| `get_attester_base_reward(state, index, epoch)` | - | **new**, see below | new; used in `process_attestation` (proposer reward) |
| `get_validator_preregistration(state, pubkey)` | unchanged | unchanged | `per_block_processing/pq.rs:403` |
| `get_builder_preregistration(state, pubkey)` | - | **new**, same shape over `state.builder_preregistrations` | new |

```python
def get_attester_base_reward(state: BeaconState, index: ValidatorIndex, epoch: Epoch) -> Gwei:
    base_reward = get_base_reward(state, index)
    attesting_set = get_attesting_set(state, epoch)
    if index not in attesting_set.orbit:
        return base_reward
    return Gwei(base_reward * attesting_set.orbit_candidate_count // len(attesting_set.orbit))
```

#### 5.1.6 Beacon state mutators

| Function | Old | New | Rust |
|---|---|---|---|
| `queue_excess_active_balance(state, index)` | inherited (Electra): pending deposit with `pubkey=validator.pubkey`, `signature=bls.G2_POINT_AT_INFINITY` | **modified**: `pubkey=Bytes48(XMSS_DEPOSIT_PREFIX + validator.pubkey)`, `signature=Bytes96()` (all zero), `slot=GENESIS_SLOT` | `consensus/types/src/state/beacon_state.rs:3632` |
| `initiate_validator_exit`, `initiate_validator_consolidation`, `initiate_builder_exit` | same as Heze minus the `remove_*_pq_registration` call | same bodies (comments dropped; nothing to remove any more since the lists are gone) | existing PQ arms |
| `move_to_attesting_set`, `replace_attesting_validator`, `increase_frozen_effective_balance` | existed | **removed** | `per_epoch_processing/pq.rs` (lines ~101, ~275) |
| `set_max_effective_balance(validator, max_effective_balance)` | in `beacon-chain.md`, on a PQ `Validator` | **moved to `fork.md`**, takes a `heze.Validator`; only used by the upgrade | `types/src/validator/validator.rs::set_max_effective_balance` (~313) |
| `switch_to_compounding_validator` | PQ-modified: an already compounding validator got its cap raised to `MAX_EFFECTIVE_BALANCE_PQ` | **no longer modified**: inherited Electra behaviour (set the `0x02` prefix, `queue_excess_active_balance`) | remove the PQ arm |
| `update_core`, `compute_orbit`, `compute_attesting_set` | - | **new**, below | new |
| `remove_validator_preregistration(state, pubkey)` | unchanged | unchanged | `per_block_processing/pq.rs::retain_validator_preregistrations` |
| `remove_builder_preregistration(state, pubkey)` | - | **new**, same shape | new |

```python
def update_core(state: BeaconState, epoch: Epoch, candidates: Sequence[ValidatorIndex]) -> Sequence[ValidatorIndex]:
    """Update ``state.core_entry_balance`` and return the core of ``epoch``."""
    previous_core = get_attesting_set(state, Epoch(epoch - 1)).core
    candidate_set = set(candidates)
    staying_core = [index for index in previous_core if index in candidate_set]
    budget = get_core_entry_budget(state, previous_core, staying_core)
    if is_core_entry_frozen(state, staying_core):
        entrants: Sequence[ValidatorIndex] = []
        carried_budget = budget
    else:
        ranked_entrants = get_core_entrants(state, epoch, set(staying_core), candidates)
        qualified_entrants = get_qualified_core_entrants(state, epoch, staying_core, ranked_entrants)
        entrants, carried_budget = compute_funded_core_entrants(state, qualified_entrants, budget)
    displaced = get_displaced_core_validators(state, epoch, staying_core, len(entrants))
    state.core_entry_balance = carried_budget
    return compute_updated_core(staying_core, entrants, displaced)

def compute_orbit(state: BeaconState, epoch: Epoch, orbit_candidates: Sequence[ValidatorIndex]) -> Sequence[ValidatorIndex]:
    seed = get_seed(state, epoch, DOMAIN_ORBIT)
    total = Uint64(len(orbit_candidates))
    orbit = []
    for i in range(min(ORBIT_SIZE, total)):
        orbit.append(orbit_candidates[compute_shuffled_index(Uint64(i), total, seed)])
    return sorted(orbit)

def compute_attesting_set(state, epoch, core, candidates) -> AttestingSet:
    core_indices = set(core)
    orbit_candidates = [index for index in candidates if index not in core_indices]
    return AttestingSet(
        epoch=epoch,
        core=AttestingSetIndices(data=core),
        orbit=AttestingSetIndices(data=compute_orbit(state, epoch, orbit_candidates)),
        orbit_candidate_count=Uint64(len(orbit_candidates)),
    )
```

`compute_orbit` is the first `min(ORBIT_SIZE, total)` positions of the swap-or-not shuffle of the
orbit candidates (in index order) with the `DOMAIN_ORBIT` seed. In Rust, `shuffle_list` over the
candidate vector with `forwards = false` gives the same mapping as calling
`compute_shuffled_index(i, total, seed)` for each `i` (as the committee cache does); take the first
`ORBIT_SIZE` and sort.

#### 5.1.7 Signature checks that changed only in where the key comes from

`verify_block_signature` (`state.validators[proposer_index].pubkey`),
`verify_execution_payload_envelope_signature` (`state.validators[state.latest_block_header.proposer_index].pubkey`
for `BUILDER_INDEX_SELF_BUILD`, else `state.builders[builder_index].pubkey`),
`verify_execution_payload_bid_signature` (`state.builders[builder_index].pubkey`),
`process_proposer_slashing` (`proposer.pubkey`). `process_execution_payload_bid`,
`process_randao`, `process_operations`, `process_block`: text unchanged (apart from EIP tags).
Rust: `per_block_processing/xmss_signature_sets.rs` (all `get_*_xmss_pubkey` calls),
`per_block_processing/pq.rs`.

#### 5.1.8 Epoch processing

```python
def process_epoch(state: BeaconState) -> None:
    process_justification_and_finalization(state)   # Modified in PQ
    process_inactivity_updates(state)
    process_rewards_and_penalties(state)             # get_flag_index_deltas modified
    process_registry_updates(state)                  # inherited again: activations are back
    process_slashings(state)
    process_pending_deposits(state)                  # Modified in PQ:EIP8530
    process_pending_consolidations(state)            # inherited again
    process_builder_pending_payments(state)
    process_effective_balance_updates(state)         # inherited again
    process_slashings_reset(state)
    process_randao_mixes_reset(state)
    process_historical_summaries_update(state)
    process_participation_flag_updates(state)
    # Removed `process_sync_committee_updates`
    process_proposer_lookahead(state)
    process_attesting_set_update(state)              # New in PQ
    process_ptc_window(state)
    process_preregistration_expiry(state)            # New in PQ:EIP8205
```

Removed from the old list: `process_reserve_rewards` (after rewards), `prune_attester_records`,
`process_seat_updates`, `exit_unseated_entrants` (all three after pending consolidations). Note in
the spec: "`process_attesting_set_update` runs after `process_effective_balance_updates` and before
`process_ptc_window`, which reads the committees of the epoch after next."

Rust: `consensus/state_processing/src/per_epoch_processing/single_pass.rs` (the `SinglePassConfig`
flags for the PQ steps, `process_reserve_rewards`, the "second pass" effective balance update
`pq.rs::process_effective_balance_updates_pq`), `per_epoch_processing/pq.rs`.

**`process_justification_and_finalization`** (old: inherited, with `get_total_active_balance` =
attesting set and all attesting-set target votes; new: *Modified in PQ*, "Only target votes of the
core count, against the stake of the current epoch's core"):

```python
def process_justification_and_finalization(state: BeaconState) -> None:
    if get_current_epoch(state) <= GENESIS_EPOCH + 1:
        return
    previous_epoch = get_previous_epoch(state)
    current_epoch = get_current_epoch(state)
    previous_indices = get_unslashed_participating_indices(
        state, TIMELY_TARGET_FLAG_INDEX, previous_epoch
    ) & set(get_attesting_set(state, previous_epoch).core)
    current_indices = get_unslashed_participating_indices(
        state, TIMELY_TARGET_FLAG_INDEX, current_epoch
    ) & set(get_attesting_set(state, current_epoch).core)
    total_core_balance = get_total_core_balance(state)
    previous_target_balance = get_total_balance(state, previous_indices)
    current_target_balance = get_total_balance(state, current_indices)
    weigh_justification_and_finalization(state, total_core_balance, previous_target_balance, current_target_balance)
```

The denominator for both epochs is the **current** epoch's core balance. Rust: the progressive
balances cache (`consensus/state_processing/src/common/update_progressive_balances_cache.rs`,
`types/src/state/progressive_balances_cache.rs`) accumulates target balances of all attesters; at
PQ it must accumulate core members only, keyed by the epoch's own core, and justification
(`per_epoch_processing/justification_and_finalization` / `weigh_justification_and_finalization`
callers, plus fork choice's unrealized justification) must take `get_total_core_balance`.

**`get_flag_index_deltas`** (old: inherited Altair; new: *Modified in PQ*):

```python
def get_flag_index_deltas(state: BeaconState, flag_index: int) -> tuple[Sequence[Gwei], Sequence[Gwei]]:
    rewards = [Gwei(0)] * len(state.validators)
    penalties = [Gwei(0)] * len(state.validators)
    previous_epoch = get_previous_epoch(state)
    unslashed_participating_indices = get_unslashed_participating_indices(state, flag_index, previous_epoch)
    weight = PARTICIPATION_FLAG_WEIGHTS[flag_index]
    unslashed_participating_balance = get_total_balance(state, unslashed_participating_indices)
    unslashed_participating_increments = unslashed_participating_balance // EFFECTIVE_BALANCE_INCREMENT
    # [Modified in PQ]
    previous_attesting_balance = get_total_balance(state, set(get_active_validator_indices(state, previous_epoch)))
    active_increments = previous_attesting_balance // EFFECTIVE_BALANCE_INCREMENT
    for index in get_eligible_validator_indices(state):
        base_reward = get_base_reward(state, index)
        if index in unslashed_participating_indices:
            if not is_in_inactivity_leak(state):
                reward_numerator = base_reward * weight * unslashed_participating_increments
                rewards[index] += reward_numerator // (active_increments * WEIGHT_DENOMINATOR)
        elif flag_index != TIMELY_HEAD_FLAG_INDEX:
            penalties[index] += base_reward * weight // WEIGHT_DENOMINATOR
    # [New in PQ]
    attesting_set = get_attesting_set(state, previous_epoch)
    orbit = attesting_set.orbit
    count = attesting_set.orbit_candidate_count
    for index in orbit:
        rewards[index] = Gwei(rewards[index] * count // len(orbit))
        penalties[index] = Gwei(penalties[index] * count // len(orbit))
    return rewards, penalties
```

Two changes against Altair: (1) `active_increments` is the stake of the **previous** epoch's
attesting set (`get_total_balance`, so at least one increment), not `get_total_active_balance` of
the current epoch; (2) the orbit's per-flag reward and penalty are scaled **after** the integer
division of each flag, per flag (three separate floor multiplications, not one on the sum).
Inactivity penalties (`get_inactivity_penalty_deltas`) are not scaled. With the new weights
(section 3) `PARTICIPATION_FLAG_WEIGHTS = [15, 27, 14]`. Rust: `single_pass.rs` (rewards per
validator; needs the previous-epoch total and an "is in previous orbit" lookup),
`beacon_chain/src/attestation_rewards.rs` (API rewards, uses `attesting_set` / `get_total_reserve_balance`).

**`process_attesting_set_update`** (*New in PQ*, "Attesting sets have `MIN_SEED_LOOKAHEAD` epochs of
lookahead"):

```python
def process_attesting_set_update(state: BeaconState) -> None:
    """Fix the attesting set of the epoch after next."""
    epoch = Epoch(get_current_epoch(state) + MIN_SEED_LOOKAHEAD + 1)
    candidates = get_attesting_candidates(state, epoch)
    core = update_core(state, epoch, candidates)
    state.attesting_sets[epoch % ATTESTING_SET_EPOCHS] = compute_attesting_set(state, epoch, core, candidates)
```

It runs before the slot is incremented, so `get_current_epoch(state)` is the epoch that is ending,
`epoch` is "current + 2", and the slot it overwrites (`(current + 2) % 3 == (current - 1) % 3`) held
the **previous** epoch's set. Everything that reads the previous epoch's set (justification,
inactivity updates, rewards, `get_eligible_validator_indices`) has already run; nothing after it in
`process_epoch` may read it. `process_ptc_window` right after it needs the new set. The seed
`get_seed(state, epoch, DOMAIN_ORBIT)` reads the RANDAO mix of the ending epoch, which
`process_randao_mixes_reset` has already copied forward, the same mix the committees of `epoch` use.
`is_in_inactivity_leak` sees the finality of this epoch's `process_justification_and_finalization`.
`get_core_entry_churn_limit` uses `get_consolidation_churn_limit`, i.e. the attesting-set stake of
the ending epoch. Effective balances are the freshly updated ones.

**Reverted to inherited** (delete the PQ branches):

| Function | Old PQ modification | Now |
|---|---|---|
| `process_registry_updates` | activations removed (seat updates replaced them) | inherited: eligibility (`is_eligible_for_activation_queue`), ejection, **and activation** of `is_eligible_for_activation` validators at `compute_activation_exit_epoch(current_epoch)` |
| `process_pending_consolidations` | called `increase_frozen_effective_balance` on the target | inherited |
| `process_effective_balance_updates` | cap `get_effective_balance_cap` (frozen without a seat) | inherited: cap `get_max_effective_balance(validator)` (which has the new lower bound). Rust: delete `pq.rs::process_effective_balance_updates_pq` and the second pass; the single-pass loop can update effective balances again |
| `get_validators_sweep_withdrawals` | swept above `get_effective_balance_cap` | inherited. Rust: `per_block_processing/withdrawals.rs` (uses `attester_record_map`, `get_effective_balance_cap`) |
| `is_valid_switch_to_compounding_request` | accepted `0x01` or compounding below `MAX_EFFECTIVE_BALANCE_PQ` | still listed as modified, but only for the key: `source_pubkey = XMSSPubkey(consolidation_request.source_pubkey[12:])`, and the credential test is again `has_eth1_withdrawal_credential(source_validator)` only |

**`apply_pending_deposit`** (old: BLS key = no registration, verified the BLS deposit signature, XMSS
deposit registered when the key was new and `effective_balance >= MIN_ACTIVATION_BALANCE`; new):

```python
def apply_pending_deposit(state: BeaconState, deposit: PendingDeposit) -> None:
    pubkey = compute_deposit_pubkey(deposit.pubkey)
    validator_pubkeys = [validator.pubkey for validator in state.validators]
    if pubkey not in validator_pubkeys:
        # Do not create validators with BLS withdrawal credentials
        if deposit.withdrawal_credentials[:1] == BLS_WITHDRAWAL_PREFIX:
            return
        index = get_index_for_new_validator(state)
        add_validator_to_registry(state, pubkey, compute_deposit_vrf_root(deposit),
                                  deposit.withdrawal_credentials, deposit.amount)
        if is_legacy_pubkey(deposit.pubkey):
            epoch = get_current_epoch(state)
            validator = state.validators[index]
            validator.exit_epoch = epoch
            validator.withdrawable_epoch = epoch + MIN_VALIDATOR_WITHDRAWABILITY_DELAY
    else:
        validator_index = ValidatorIndex(validator_pubkeys.index(pubkey))
        increase_balance(state, validator_index, deposit.amount)
```

No deposit signature is verified any more, for either kind of key. A deposit naming a BLS key
creates a validator whose key is `compute_legacy_xmss_pubkey(bls_key)` and exits it at once (no
churn) so the sweep refunds it; a later deposit for the same BLS key tops that validator up. There
is no minimum-balance condition and no "key already registered" branch: a new XMSS validator goes
through the normal activation queue. Rust: `per_epoch_processing/pq.rs::apply_new_validator_deposit_pq`
(line 39) and the deposit branch of `single_pass.rs`; the pubkey cache must be keyed by the 36-byte
key.

**`process_pending_deposits`**: now *Modified in PQ:EIP8530*, only to look the validator up by
`pubkey = compute_deposit_pubkey(deposit.pubkey)` in `[validator.pubkey ...]`; the rest (finality,
`MAX_PENDING_DEPOSITS_PER_EPOCH`, exited → postpone, withdrawn → apply without churn,
`get_activation_churn_limit`) is the inherited text.

**`get_validator_from_deposit`** / **`add_validator_to_registry`**: take
`(pubkey: XMSSPubkey, vrf_root: VRFRoot, withdrawal_credentials, amount)`; the validator is built
with `vrf_root`; `add_validator_to_registry` uses `get_index_for_new_validator` and
`set_or_append_list` on `validators`, `balances`, both participation lists and `inactivity_scores`
(the inherited Altair helpers).

**`process_preregistration_expiry`**: unchanged for validators; additionally filters
`state.builder_preregistrations` with the same test `latest_payload_epoch < preregistration.expiry_epoch`
where `latest_payload_epoch = compute_epoch_at_slot(state.latest_execution_payload_bid.slot)`.
Rust: `per_epoch_processing/pq.rs:421`.

#### 5.1.9 Block processing

**`process_attestation`** (old: inherited Gloas; new: *Modified in PQ:EIP8530*). One line differs
from Gloas:

```python
                # [Modified in PQ]
                proposer_reward_numerator += (
                    get_attester_base_reward(state, index, data.target.epoch) * weight
                )
```

i.e. the proposer reward for an orbit attester is scaled like that attester's flag rewards. The
spec also restates `assert data.target.epoch in (get_previous_epoch(state), get_current_epoch(state))`
("whose attesting sets the state holds"). Rust:
`consensus/state_processing/src/per_block_processing/process_operations.rs` (Altair+/Gloas
attestation path, base reward from the epoch cache), `beacon_chain/src/beacon_block_reward.rs` /
`attestation_rewards.rs`, `operation_pool` max cover.

**`apply_parent_execution_payload`**: request handlers called, in order: `process_deposit_request`,
`process_withdrawal_request`, `process_consolidation_request`, `process_builder_deposit_request`,
`process_builder_exit_request`, ~~`process_validator_pq_registration_request`~~ (**removed**; old PQ
still processed late validator registrations), ~~`process_builder_pq_registration_request`~~
(removed in both), `process_validator_preregistration_request`,
`process_builder_preregistration_request` (**new**), `process_voluntary_exit_request`. Note the
order: preregistrations before voluntary exits (old: validator registrations, validator
preregistrations, voluntary exits, same relative order). Rust: `per_block_processing/pq.rs:310`.

**`process_parent_execution_payload`**: for a full parent with
`compute_epoch_at_slot(parent_bid.slot) < PQ_FORK_EPOCH`:
`assert len(requests.validator_preregistrations) == 0`,
`assert len(requests.builder_preregistrations) == 0` (**new**),
`assert len(requests.voluntary_exits) == 0`,
`requests_root = compute_pre_fork_execution_requests_root(requests)`. Rust: `pq.rs:261`.

**`get_execution_requests_list`**: type bytes in order `0x00 deposits, 0x01 withdrawals,
0x02 consolidations, 0x03 builder_deposits, 0x04 builder_exits, 0x05 validator_pq_registrations,
0x06 builder_pq_registrations, 0x07 validator_preregistrations, 0x08 builder_preregistrations`
(**new**), `0x09 voluntary_exits`. Rust: `pq.rs::verify_execution_request_list_lengths_pq` (347),
`types/src/execution/execution_requests.rs`, engine API conversion in `beacon_node/execution_layer`.

**`process_deposit_request`**:

```python
def process_deposit_request(state: BeaconState, deposit_request: DepositRequest) -> None:
    pubkey = compute_deposit_pubkey(deposit_request.pubkey)
    preregistration = get_validator_preregistration(state, pubkey)
    if preregistration is not None:
        if deposit_request.withdrawal_credentials != preregistration.withdrawal_credentials:
            return
        if VRFRoot(deposit_request.signature[:36]) != preregistration.vrf_root:
            return
        remove_validator_preregistration(state, pubkey)
    state.pending_deposits.append(PendingDeposit(pubkey=deposit_request.pubkey, ..., slot=state.slot))
```

Old: the preregistration lookup happened only when `deposit_request.pubkey[:16] == XMSS_DEPOSIT_PREFIX`,
with `Root(signature[:32])`. New: always, on `compute_deposit_pubkey` (so a BLS-named deposit is
checked against a preregistration of its derived legacy key), with `VRFRoot(signature[:36])`.
Rust: `pq.rs:448`.

**`process_builder_deposit_request`** (old: inherited Gloas, BLS-keyed, signature-checked; "a builder
created after the upgrade has no XMSS key"; new: *Modified in PQ:EIP8205:EIP8530*):

```python
def process_builder_deposit_request(state: BeaconState, request: BuilderDepositRequest) -> None:
    if not is_builder_withdrawal_credential(request.withdrawal_credentials):
        return
    pubkey = compute_deposit_pubkey(request.pubkey)
    preregistration = get_builder_preregistration(state, pubkey)
    if preregistration is not None:
        if request.withdrawal_credentials != preregistration.withdrawal_credentials:
            return
        remove_builder_preregistration(state, pubkey)

    builder_pubkeys = [builder.pubkey for builder in state.builders]
    if pubkey not in builder_pubkeys:
        builder_index = get_index_for_new_builder(state)
        add_builder_to_registry(state, pubkey, PAYLOAD_BUILDER_VERSION,
            ExecutionAddress(request.withdrawal_credentials[12:]), request.amount, state.slot)
        if is_legacy_pubkey(request.pubkey):
            initiate_builder_exit(state, builder_index)
    else:
        builder_index = BuilderIndex(builder_pubkeys.index(pubkey))
        builder = state.builders[builder_index]
        if builder.withdrawable_epoch != FAR_FUTURE_EPOCH and builder.balance == 0:
            epoch = get_current_epoch(state)
            builder.withdrawable_epoch = epoch + MIN_BUILDER_WITHDRAWABILITY_DELAY
        builder.balance += request.amount
```

No signature check for a new builder. `add_builder_to_registry` takes `pubkey: XMSSPubkey`.
Rust: `consensus/state_processing/src/per_block_processing/process_operations.rs` (`process_builder_deposit_request`
948, `process_builder_exit_request` 1009, `process_withdrawal_requests` 811, `process_deposit_requests` 906,
`process_consolidation_request` 1115) and `BeaconState::{add_validator_to_registry 2570, add_builder_to_registry 2616,
queue_excess_active_balance 3632, switch_to_compounding_validator 3657}`, plus `builder_deposits_cache.rs`; all are keyed
by `PublicKeyBytes` and need a PQ arm keyed by the 36-byte key.

**`process_builder_exit_request`**: `pubkey = XMSSPubkey(request.pubkey[12:])` (no legacy
derivation here: the last 36 bytes are taken whatever the first 12 are), looked up in
`[builder.pubkey ...]`; then the Gloas checks (`is_active_builder`, `execution_address ==
source_address`, `get_pending_balance_to_withdraw_for_builder == 0`), `initiate_builder_exit`.

**`process_withdrawal_request`**: `if is_legacy_pubkey(withdrawal_request.validator_pubkey): return`
first; then `request_pubkey = XMSSPubkey(withdrawal_request.validator_pubkey[12:])` for the lookup;
the remainder is the inherited Electra/Gloas text.

**`process_consolidation_request`**: returns at once if `is_legacy_pubkey(source_pubkey)` or
`is_legacy_pubkey(target_pubkey)`; all lookups use `XMSSPubkey(...[12:])`; otherwise the inherited
text (switch-to-compounding path, `PENDING_CONSOLIDATIONS_LIMIT`, churn > `MIN_ACTIVATION_BALANCE`,
credentials, activity, `SHARD_COMMITTEE_PERIOD`, pending withdrawals,
`initiate_validator_consolidation`). The `source_pubkey == target_pubkey` comparison is on the raw
48 bytes.

**`process_validator_pq_registration_request`**: old PQ modified it (late registration of an active,
unregistered validator; key uniqueness across registrations, preregistrations, validators and
pending deposits; `activation_eligibility_epoch = current_epoch + 1`). **Removed**: PQ processes no
registration request. Rust: `pq.rs:487`, `testing/ef_tests/src/cases/operations.rs`.

**`process_validator_preregistration_request`**: limit constant renamed
(`PREREGISTRATIONS_LIMIT`); the "already known" tests are now
`request.pubkey in [validator.pubkey for validator in state.validators]` and
`is_pending_validator(state.pending_deposits, request.pubkey)` (old: registered keys, then
`XMSS_DEPOSIT_PREFIX + pubkey` among validator BLS keys and pending deposit keys). Rust: `pq.rs:544`.

**`process_builder_preregistration_request`** (*New in PQ:EIP8205*): return if
`len(state.builder_preregistrations) >= PREREGISTRATIONS_LIMIT`, or
`get_builder_preregistration(state, request.pubkey) is not None`, or
`request.pubkey in [builder.pubkey for builder in state.builders]`; else append
`BuilderPreregistration(pubkey, withdrawal_credentials, expiry_epoch=get_current_epoch(state) + PREREGISTRATION_EXPIRY_EPOCHS)`.
Rust: new.

**`process_voluntary_exit_request`**: the validator is found by
`request.pubkey in [validator.pubkey ...]` (old: by the registration whose `pq_data[:32]` matched);
the four conditions are unchanged (active, not exiting,
`current_epoch >= activation_epoch + SHARD_COMMITTEE_PERIOD`,
`get_pending_balance_to_withdraw == 0`). Rust: `pq.rs:580`.

#### 5.1.10 Inherited functions whose result changes because their inputs changed

Not in the PQ document, but the Rust PQ branches must agree with them:

- `process_inactivity_updates`, `get_inactivity_penalty_deltas`: iterate
  `get_eligible_validator_indices` = previous epoch's core + orbit (plus slashed, not yet
  withdrawable). A validator that rotates out of the orbit keeps its inactivity score untouched
  until it attests again.
- `process_slashings`: `total_balance = get_total_active_balance(state)` = core + orbit stake of the
  current epoch.
- `get_builder_payment_quorum_threshold`, `get_balance_churn_limit`, `get_activation_churn_limit`,
  `get_exit_churn_limit`, `get_consolidation_churn_limit`: all on `get_total_active_balance` = core +
  orbit stake.
- `get_committee_count_per_slot`: `len(get_active_validator_indices(state, epoch))` = core + orbit.
  With the mainnet sizes: `8192 // 32 // 128 = 2` committees per slot.
- `process_proposer_lookahead`: uses the modified `get_beacon_proposer_indices` (all candidates), so
  it does not depend on the attesting set and its position before `process_attesting_set_update` is
  harmless.
- `process_ptc_window` / `compute_ptc`: committees of the epoch after next, i.e. the set written
  just before.
- `slash_validator`, `process_attester_slashing`: any validator can be slashed, in the attesting
  set or not; a slashed validator stops being an attesting candidate from the next set computed.
### 5.2 `specs/_features/pq/fork.md` (upgrade)

Configs unchanged: `PQ_FORK_VERSION = Version("0xef000000")`, `PQ_FORK_EPOCH = Epoch(18446744073709551615)`.

Rust: `consensus/state_processing/src/upgrade/pq.rs` (`upgrade_to_pq`, `upgrade_state_to_pq`;
PQ_TODO: "structural only (drops fields, empty new lists, truncates the PTC window)"), and
`consensus/state_processing/src/genesis.rs` (`initialize_pq_genesis`, which contains the only
implementation of the old `compute_attester_records`). Since the implementation starts PQ at
genesis, the functions below matter mostly as the definition of **what a PQ genesis state must look
like** (`initialize_attesting_sets`, the lookahead) and for the `fork` / `transition` /
`fork_choice/upgrade` spec tests, which need a real Heze.

What the upgrade does, old → new:

| Aspect | Old | New |
|---|---|---|
| Keys | registrations stay in the state; registry keeps BLS keys | each registered key (and VRF root) is written into `Validator.pubkey` / `.vrf_root` / `Builder.pubkey`; registrations are dropped from the state |
| Unregistered validator | stayed in the reserve if active, not exiting, with execution credentials; otherwise exited with `withdrawable_epoch <= epoch + UNREGISTERED_VALIDATOR_WITHDRAWABILITY_DELAY` | **always exited**: key `compute_legacy_xmss_pubkey(bls)`, root `compute_legacy_vrf_root(bls)`, `exit_epoch = min(exit_epoch, epoch)`; `withdrawable_epoch` unchanged if slashed, else `min(withdrawable_epoch, epoch + UNREGISTERED_VALIDATOR_WITHDRAWABILITY_DELAY)` |
| Registered validator | `activation_epoch = min(activation_epoch, epoch)` when its eligibility was finalized | record copied unchanged (`exit_epoch`, `withdrawable_epoch`, activation fields as they are) |
| Registration of a key that equals some validator's/builder's legacy-derived key | not considered | ignored (`get_validator_pq_registrations`, `get_builder_pq_registrations`), so such a validator/builder counts as unregistered |
| Unregistered builder | kept, could not bid, left by exit request | `pubkey = compute_legacy_xmss_pubkey(builder.pubkey)`, `withdrawable_epoch = min(builder.withdrawable_epoch, epoch)` (exited at the upgrade) |
| Builder pending payments of unregistered builders | carried | cleared (`BuilderPendingPayment.empty()`); those with `payment.weight >= quorum` are appended to `builder_pending_withdrawals` |
| Pending deposits | carried as they are | deposits for an **existing** validator get `pubkey = Bytes48(XMSS_DEPOSIT_PREFIX + validator.pubkey)` (the validator's new XMSS key); others keep their BLS key ("The validator it creates after the fork is exited at once, so the deposit is refunded") |
| Exit queue | reset: `exit_balance_to_consume = Gwei(0)` then `get_exit_churn_limit(post)`, `earliest_exit_epoch = compute_activation_exit_epoch(epoch)` | **carried**: `exit_balance_to_consume=pre.exit_balance_to_consume`, `earliest_exit_epoch=pre.earliest_exit_epoch` |
| Consolidation queue | carried | carried |
| Attesting set | `attester_records = compute_attester_records(pre)`: registered active validators, top `MAX_ACTIVE_VALIDATORS` by effective balance (ties: lower index), from the upgrade epoch | `attesting_sets = AttestingSets()` then `initialize_attesting_sets(post)`; `core_entry_balance = Gwei(0)` |
| Proposer lookahead | recomputed from `post` for `MIN_SEED_LOOKAHEAD + 1` epochs | same, after `initialize_attesting_sets` |
| PTC window | each committee truncated to its first `PTC_SIZE_PQ` members | same ("assumes `PTC_SIZE_PQ <= PTC_SIZE`") |
| New lists | `validator_preregistrations=ValidatorPreregistrations()` | plus `builder_preregistrations=BuilderPreregistrations()` |

Functions:

| Function | Status | Behaviour |
|---|---|---|
| `set_max_effective_balance(validator: heze.Validator, max_effective_balance)` | moved here from `beacon-chain.md` | writes `uint_to_bytes(Uint16(max_effective_balance // EFFECTIVE_BALANCE_INCREMENT))` into `withdrawal_credentials[1:3]` |
| `merge_consolidation_registrations(pre)` | rewritten as four helpers, same result except the prefix width | below |
| `get_consolidation_targets(pre, key_holders, consolidation_entries) -> dict[source, target]` | new (split out) | for each entry: `target_pubkey = BLSPubkey(entry.pq_data[24:])`; skip unless the target exists, is in `key_holders` (holds a key registration), has compounding credentials, and `target.withdrawal_credentials[12:] == source.withdrawal_credentials[12:]` |
| `apply_upgrade_consolidation(pre, source, target)` | new (split out) | `increase_balance(pre, target, pre.balances[source])`; source: balance 0, `effective_balance = 0`, `exit_epoch = withdrawable_epoch = epoch` |
| `settle_consolidation_target(pre, target)` | new (split out) | `effective_balance = min(balance - balance % EFFECTIVE_BALANCE_INCREMENT, MAX_EFFECTIVE_BALANCE_PQ)`; if that exceeds `MAX_EFFECTIVE_BALANCE_ELECTRA`, `set_max_effective_balance(target_validator, MAX_EFFECTIVE_BALANCE_PQ)` |
| `retarget_pending_operations(pre, target_of)` | new (split out) | `pending_consolidations[*].target_index` and `pending_partial_withdrawals[*].validator_index` that name a merged source are moved to its target |
| `get_validator_pq_registrations(pre)` | new | registrations whose `XMSSPubkey(pq_data[:36])` is **not** in `[compute_legacy_xmss_pubkey(v.pubkey) for v in pre.validators]` |
| `get_builder_pq_registrations(pre)` | new | same with `XMSSPubkey(pq_data)` against the builders' legacy keys |
| `compute_validators(pre) -> Validators` | rewritten | builds PQ `Validator`s as in the table above; `pubkey = XMSSPubkey(pq_data[:36])`, `vrf_root = VRFRoot(pq_data[36:])` for registered ones |
| `compute_builders(pre) -> Builders` | new | registered (by `builder.pubkey in registered`): `XMSSPubkey(pq_data)`, `withdrawable_epoch` kept; else legacy key and `min(withdrawable_epoch, epoch)` |
| `compute_pending_deposits(pre, validators) -> PendingDeposits` | new | see table |
| `compute_builder_pending_withdrawals(pre)` | new | see table; `quorum = heze.get_builder_payment_quorum_threshold(pre)`; payments with `withdrawal.amount == 0` are skipped |
| `compute_builder_pending_payments(pre)` | new | see table |
| `compute_attester_records(pre)` | **removed** | |
| `compute_upgrade_attesting_set(post, epoch) -> AttestingSet` | new | below |
| `initialize_attesting_sets(state)` | new | below |

`merge_consolidation_registrations` order (matters for the state it leaves): split registrations into
consolidation entries (`pq_data[:24] == PQ_CONSOLIDATION_PREFIX`) and key registrations;
`target_of = get_consolidation_targets(...)`; `apply_upgrade_consolidation` for every pair;
`settle_consolidation_target` for every distinct target;
`pre.validator_pq_registrations = key registrations only`; `retarget_pending_operations`. Note: "A
pending deposit for a merged source stays on the source to be withdrawn by the sweep, and the
target keeps its own VRF root."

```python
def compute_upgrade_attesting_set(post: BeaconState, epoch: Epoch) -> AttestingSet:
    upgrade_epoch = get_current_epoch(post)
    upgrade_candidates = get_attesting_candidates(post, upgrade_epoch)
    upgrade_core = get_core_entrants(post, upgrade_epoch, set(), upgrade_candidates)[:CORE_SIZE]
    # The next epoch keeps the upgrade epoch's core
    candidates = get_attesting_candidates(post, epoch)
    core = [index for index in upgrade_core if index in candidates]
    return compute_attesting_set(post, epoch, sorted(core), candidates)

def initialize_attesting_sets(state: BeaconState) -> None:
    epoch = get_current_epoch(state)
    if epoch > GENESIS_EPOCH:
        previous_epoch = Epoch(epoch - 1)
        state.attesting_sets[previous_epoch % ATTESTING_SET_EPOCHS] = AttestingSet(
            epoch=previous_epoch, core=AttestingSetIndices(), orbit=AttestingSetIndices(),
            orbit_candidate_count=Uint64(0))
    for next_epoch in (epoch, epoch + 1):
        attesting_set = compute_upgrade_attesting_set(state, Epoch(next_epoch))
        state.attesting_sets[next_epoch % ATTESTING_SET_EPOCHS] = attesting_set
```

Details:

- The initial core is the first `CORE_SIZE` of `get_core_entrants(post, upgrade_epoch, set(), candidates)`:
  active, unslashed, **not exiting** (`exit_epoch == FAR_FUTURE_EPOCH`) validators ranked by
  `get_core_rank` with the upgrade epoch's `DOMAIN_ORBIT` seed. No budget applies
  (`core_entry_balance` starts at 0 and the first `process_attesting_set_update` adds
  `get_core_entry_churn_limit`).
- The set of `epoch + 1` has the **same core** minus validators that are not candidates at
  `epoch + 1`, and its own orbit (seed of `epoch + 1`, candidates of `epoch + 1`).
- At genesis (`epoch == GENESIS_EPOCH`) no previous-epoch set is written: the third slot of
  `attesting_sets` stays the default `AttestingSet()` with `epoch = 0`, empty lists and count 0.
  (`get_attesting_set` for an epoch other than 0 and 1 then fails its assertion.) How the pyspec
  test genesis fills `attesting_sets` is in section 7.
- `get_seed(post, epoch + 1, DOMAIN_ORBIT)` at the upgrade reads the same RANDAO mix as the
  committees of `epoch + 1` computed in the upgrade state.

`upgrade_to_pq(pre)` call order: `merge_consolidation_registrations(pre)`;
`validators = compute_validators(pre)`; build `post` (fields as in the table; `proposer_lookahead=ProposerLookahead()`,
`attesting_sets=AttestingSets()`, `core_entry_balance=Gwei(0)`); `initialize_attesting_sets(post)`;
then the lookahead: `get_beacon_proposer_indices(post, Epoch(epoch + i))` for
`i in range(MIN_SEED_LOOKAHEAD + 1)`.
### 5.3 `specs/_features/pq/fork-choice.md` (and `specs/gloas/fork-choice.md`)

Headline: **fork choice and fast confirmation count the votes of the core only** (old: of the
attesting set, i.e. every "active" validator). Orbit validators attest and are rewarded, but their
latest messages weigh nothing in LMD-GHOST, proposer boost fractions, reorg thresholds and FFG
estimates.

Rust: `consensus/proto_array/src/justified_balances.rs` (line 28, `state.attesting_set()` decides
which balances are non-zero), `consensus/proto_array/src/proto_array.rs` (`has_payload_vote_margin`
296, `is_head_weak` 890, `should_extend_payload` 2096, `calculate_committee_fraction` 2495),
`consensus/fork_choice/src/fork_choice.rs`, `consensus/fast_confirmation/src/{lib.rs,balance_source.rs,slot_assignments.rs}`.

#### 5.3.1 Changes in Gloas that PQ now inherits

`specs/gloas/fork-choice.md`:

- `payload_timeliness` and `payload_data_availability` take the threshold from the vote list:
  `ptc_size = len(store.payload_timeliness_vote[root])`,
  `threshold = ptc_size // PAYLOAD_TIMELY_THRESHOLD_DENOMINATOR` (resp.
  `len(store.payload_data_availability_vote[root]) // DATA_AVAILABILITY_THRESHOLD_DENOMINATOR`).
  The old PQ document carried exactly this as *Modified `payload_timeliness`* / *Modified
  `payload_data_availability`*; those two sections are gone from the PQ document. No behaviour
  change at PQ; at Gloas the result is the same as with `PTC_SIZE`. Rust: PQ_TODO `wzotsvvw` ("PTC
  thresholds from `PTC_SIZE_PQ`") already does this.
- New `execution_payload_envelope_matches_block(envelope, beacon_block_root, slot,
  parent_beacon_block_root, parent_block_hash, bid) -> bool`, returning `False` in this order:
  `envelope.builder_index != bid.builder_index`; `envelope.payload.gas_limit != bid.gas_limit`;
  `envelope.payload.slot_number != slot`; `envelope.beacon_block_root != beacon_block_root`;
  `envelope.parent_beacon_block_root != parent_beacon_block_root`;
  `envelope.payload.prev_randao != bid.prev_randao`; `envelope.payload.block_hash != bid.block_hash`;
  `envelope.payload.parent_hash != parent_block_hash`;
  `hash_tree_root(envelope.execution_requests) != bid.execution_requests_root`.
- `verify_execution_payload_envelope` is restructured around it: compute the block root from
  `state.latest_block_header` (with `state_root` filled), assert the match against `state.slot`,
  `state.latest_block_header.parent_root`, `state.latest_block_hash`,
  `state.latest_execution_payload_bid`; then
  `payload.timestamp == compute_time_at_slot(state.genesis_time, state.slot)`, the withdrawals
  root, and **only then** `verify_execution_payload_envelope_signature` (it used to be the first
  check), then the engine call. Same set of conditions; only the order (which failure is hit
  first) changed. Rust: `beacon_node/beacon_chain/src/payload_envelope_verification/`,
  `consensus/state_processing/src/envelope_processing.rs` (grep `verify_execution_payload_envelope`).

#### 5.3.2 Handlers

| Function | Old | New |
|---|---|---|
| `on_tick_per_slot` | unchanged | unchanged (`upgrade_store_states(store)` once `compute_epoch_at_slot(current_slot) >= PQ_FORK_EPOCH`) |
| `on_block` | pre-upgrade branch inline | pre-upgrade branch is `state = process_pre_upgrade_block(store, signed_block)` (new helper, same steps: copy `store.pre_upgrade_block_states[parent_root]`, decode the block as `heze.SignedBeaconBlock`, `heze.state_transition(..., validate_result=True)`, store the Heze post-state, return `upgrade_state_for_fork_choice(pre, PQ_FORK_EPOCH)`). Vote lists `[None] * PTC_SIZE_PQ`; no `notify_ptc_messages` (unchanged) |
| `on_execution_payload_envelope` | unchanged | unchanged |
| `on_payload_attestation_message` | key from `get_validator_xmss_pubkey` | key is `state.validators[ptc_message.validator_index].pubkey`; otherwise unchanged (no `is_from_block`, must be for the current slot, XMSS verify) |

`Store` (`pre_upgrade_block_states`), `get_forkchoice_store`, `upgrade_state_for_fork_choice`,
`upgrade_store_states`, `update_checkpoints`, `store_target_checkpoint_state`,
`validate_on_attestation` (`assert target.epoch >= PQ_FORK_EPOCH`), `has_payload_vote_margin`
(rewritten as a loop, same result: `score > len(votes) * PROPOSER_SCORE_BOOST // 100`),
`should_extend_payload`: unchanged in behaviour.

#### 5.3.3 Weights: core only (all new in this revision)

```python
def get_fork_choice_indices(state: BeaconState) -> set[ValidatorIndex]:          # New in PQ
    """Return the validators whose latest messages fork choice counts: the core of the epoch of ``state``."""
    return set(get_attesting_set(state, get_current_epoch(state)).core)

def get_attestation_score(store: Store, node: ForkChoiceNode, state: BeaconState) -> Gwei:   # Modified
    unslashed_and_active_indices = [
        index for index in get_fork_choice_indices(state) if not state.validators[index].slashed
    ]
    return Gwei(sum(state.validators[index].effective_balance for index in unslashed_and_active_indices
        if (index in store.latest_messages and index not in store.equivocating_indices
            and is_ancestor(store, get_supported_node(store, store.latest_messages[index]), node))))

def calculate_committee_fraction(state: BeaconState, committee_percent: Uint64) -> Gwei:    # Modified
    unslashed_and_active_indices: set[ValidatorIndex] = set()
    # [Modified in PQ]
    for index in get_fork_choice_indices(state):
        if not state.validators[index].slashed:
            unslashed_and_active_indices.add(index)
    total_balance = get_total_balance(state, unslashed_and_active_indices)
    committee_weight = total_balance // Uint64(SLOTS_PER_EPOCH)
    return (committee_weight * committee_percent) // 100
```

- `get_attestation_score` is called with the justified checkpoint state, so the voters are **the
  core of the justified state's current epoch** (the justified checkpoint's epoch), with that
  state's effective balances. Old: `get_active_validator_indices(state, get_current_epoch(state))`
  = attesting set.
- `calculate_committee_fraction` (proposer boost, reorg thresholds): old = inherited phase0 text,
  the unslashed members of `get_active_validator_indices(state, get_current_epoch(state))` (the
  attesting set); new = the **unslashed core** (`get_total_balance`, so at least one increment)
  `// SLOTS_PER_EPOCH`, times `committee_percent // 100`. Only the index source changed.
- `is_head_weak`: the equivocating-committee term only counts indices that are also in
  `voters = get_fork_choice_indices(justified_state)`:
  `if index in store.equivocating_indices and index in voters`; committees still come from
  `head_state` at `head_block.slot`.

Rust: `JustifiedBalances::from_justified_state` must give a non-zero balance only to unslashed core
members of the justified state's current epoch (today: attesting-set members);
`calculate_committee_fraction` takes `justified_balances.total_effective_balance`, which then is
the unslashed core total, as required. `is_head_weak` needs the voter filter.

#### 5.3.4 Fast confirmation (all sections below are new or changed in this revision)

**`get_slot_committee`** (*Modified in PQ*, "A state holds only three epochs of attesting sets, so
the committees of a slot are read from the head's ancestor at that slot, processed to the slot's
epoch if needed. Slots before the upgrade have empty committees."):

```python
def get_slot_committee(store: Store, slot: Slot) -> set[ValidatorIndex]:
    epoch = compute_epoch_at_slot(slot)
    ancestor = get_ancestor(store, get_head(store), slot)
    shuffling_source = store.block_states[ancestor.root]
    if get_current_epoch(shuffling_source) < epoch:
        shuffling_source = shuffling_source.copy()
        process_slots(shuffling_source, compute_start_slot_at_epoch(epoch))
    committees_count = get_committee_count_per_slot(shuffling_source, epoch)
    participants: set[ValidatorIndex] = set()
    for i in range(committees_count):
        participants.update(get_beacon_committee(shuffling_source, slot, CommitteeIndex(i)))
    return participants
```

Old PQ: inherited (committees of any of the last epochs read from the head state, with the
attester records making older epochs computable). New: the head state cannot give the committees of
an epoch two before its own, so the source is the block state of the head's ancestor at `slot`.
Rust: `consensus/fast_confirmation/src/slot_assignments.rs` (window of shufflings keyed by
`attestation_shuffling_id`).

**`get_node_support_between_slots`**, **`get_equivocation_score`**,
**`compute_committee_weight_between_slots`**: the filter "attests at the `balance_source` epoch"
(`is_attesting_validator(balance_source, index, get_current_epoch(balance_source))`) becomes "is in
`voters = get_fork_choice_indices(balance_source)`" (core of the balance source's current epoch).
In `compute_committee_weight_between_slots` the whole-epoch shortcut is **removed**
(`is_full_validator_set_covered` → `get_total_active_balance`), "since the epoch's total includes
the orbit"; the function always sums `participants & voters`. Rust: `lib.rs` 858, 1086-1115, 1538;
`balance_source.rs` 87-145 (`active_indices`, `unslashed_and_active_indices` must be the core).

**`get_current_target_score`** (*Modified*): iterates
`get_attesting_set(state, get_current_epoch(state)).core` of `state = get_pulled_up_head_state(store)`
instead of the active validators; rest unchanged.

**`get_core_participants_till_now(store, balance_source)`** (*New*): union of `get_slot_committee`
for the slots from the start of the current epoch up to but excluding the current slot,
intersected with `get_attesting_set(balance_source, current_epoch).core`.

**`compute_honest_ffg_support_for_current_target`** (*Modified*):

```python
def compute_honest_ffg_support_for_current_target(store: Store) -> Gwei:
    balance_source = get_pulled_up_head_state(store)
    total_core_balance = get_total_core_balance(balance_source)
    ffg_support_for_checkpoint = get_current_target_score(store)
    core_participants = get_core_participants_till_now(store, balance_source)
    ffg_weight_till_now = Gwei(sum(balance_source.validators[index].effective_balance for index in core_participants))
    remaining_ffg_weight = total_core_balance - ffg_weight_till_now
    remaining_honest_ffg_weight = remaining_ffg_weight // 100 * (100 - CONFIRMATION_BYZANTINE_THRESHOLD)
    equivocation_score = Gwei(sum(balance_source.validators[index].effective_balance
                                  for index in core_participants & store.equivocating_indices))
    adversarial_weight = saturating_sub(
        ffg_weight_till_now // 100 * CONFIRMATION_BYZANTINE_THRESHOLD, equivocation_score)
    min_honest_ffg_support = saturating_sub(ffg_support_for_checkpoint, adversarial_weight)
    return min_honest_ffg_support + remaining_honest_ffg_weight
```

Note `ffg_weight_till_now` sums the effective balances of the core participants directly (slashed
ones included), not through `compute_committee_weight_between_slots`.

**`will_no_conflicting_checkpoint_be_justified`**: `3 * honest_ffg_support > 1 * total_core_balance`;
**`will_current_target_be_justified`**: `3 * honest_ffg_support >= 2 * total_core_balance`, both
with `total_core_balance = get_total_core_balance(get_pulled_up_head_state(store))` (old:
`get_total_active_balance`). Rust: `lib.rs` 1145, 1175, 1203, 1253.
### 5.4 `specs/_features/pq/p2p-interface.md` (and `specs/gloas/p2p-interface.md`)

Rust: `beacon_node/lighthouse_network` (topics, MetaData, RPC protocols, ENR), `beacon_node/network`
(subnet service, gossip handlers), `beacon_node/beacon_chain/src/{attestation_verification/pq.rs,
block_verification.rs, payload_attestation_verification/, payload_envelope_verification/,
historical_blocks.rs}`, `consensus/types/src/attestation/subnet_id.rs`,
`consensus/state_processing/src/verify_operation.rs` (slashings).

#### 5.4.1 Configs (new section)

`ATTESTATION_SUBNET_COUNT_PQ = Uint64(1)`, `SUBNETS_PER_NODE_PQ = Uint64(1)` (*New in PQ:EIP8530*).
"There is one attestation subnet, `beacon_attestation_0`, which every node subscribes to".

Old: no PQ subnet config; "Every node with attached validators subscribes to all
`ATTESTATION_SUBNET_COUNT` attestation subnets and sets every bit of `attnets`". Rust: the
"all-subnets policy" of PQ_TODO (`zxrxlllq`; `beacon_node/network/src/subnet_service/mod.rs`,
`lighthouse_network/src/types/{globals,topics}.rs`, "One `beacon_committee_subscriptions` call for
a PQ slot subscribes the node to all 64 subnets") is replaced by: one topic, always subscribed, by
every node (with or without validators).

#### 5.4.2 Helpers

| Function | Old | New |
|---|---|---|
| `compute_fork_version(epoch)` | unchanged | unchanged |
| `compute_attestation_subnet_prefix_bits()` | inherited (`ceillog2(ATTESTATION_SUBNET_COUNT) + ATTESTATION_SUBNET_EXTRA_BITS`) | **modified**: `ceillog2(ATTESTATION_SUBNET_COUNT_PQ) + ATTESTATION_SUBNET_EXTRA_BITS` (= `ATTESTATION_SUBNET_EXTRA_BITS`, since `ceillog2(1) = 0`) |
| `compute_subscribed_subnet(node_id, epoch, index)` | inherited | **modified**: last line `SubnetID((permutated_prefix + index) % ATTESTATION_SUBNET_COUNT_PQ)` (always 0) |
| `compute_subscribed_subnets(node_id, epoch)` | inherited | **modified**: `for index in range(SUBNETS_PER_NODE_PQ)` (one subnet) |
| `compute_subnet_for_attestation(committees_per_slot, slot, committee_index)` (in `validator.md`) | inherited | **modified**: `% ATTESTATION_SUBNET_COUNT_PQ`; "With one subnet, every attestation goes to subnet 0" |

Rust: `consensus/types/src/attestation/subnet_id.rs` (`compute_subnet_for_attestation` line 53,
`compute_subnet` 86-99 with `spec.attestation_subnet_count`, `compute_attestation_subnets` 106-127), `chain_spec.rs`
(`attestation_subnet_count`, `subnets_per_node`, `attestation_subnet_prefix_bits` at 321-325, 1187).
These are single values today; PQ needs fork-dependent ones.

#### 5.4.3 MetaData, GetMetaData v4, ENR

- Old: "a node sets no bit of `syncnets` in its `MetaData` and ENR after `PQ_FORK_EPOCH`".
- New (*Modified in PQ:EIP8530*): `MetaData` **drops the `syncnets` field**:
  `(seq_number: Uint64, attnets: Attnets, custody_group_count: Uint64)`. "`Attnets` keeps its
  length of `ATTESTATION_SUBNET_COUNT` bits, and a node sets bit 0 only."
- New req/resp protocol **`GetMetaData v4`**, protocol ID `/eth2/beacon_chain/req/metadata/4/`, no
  request content, response `(MetaData)` with the new definition; "Other conditions for the
  `GetMetaData` protocol are unchanged from the Altair p2p networking document."
- ENR: "nodes no longer include the `syncnets` field in their ENR after `PQ_FORK_EPOCH`."

Rust: `lighthouse_network/src/rpc/{protocol.rs,methods.rs,codec.rs}` (`SupportedProtocol::MetaDataV1..V3`,
`MetaData::V1..V3`), `types/globals.rs`, `service/utils.rs` (persisted metadata),
`discovery/mod.rs` + `discovery/enr.rs`, `http_api/src/utils.rs`, `common/eth2` `MetaData` types.
All new.

#### 5.4.4 Gossip topics

Removed topics (unchanged list): `beacon_aggregate_and_proof`,
`sync_committee_contribution_and_proof`, `sync_committee_{subnet_id}`, `bls_to_execution_change`,
`voluntary_exit`, light client topics. `SignedProposerPreferences` (`signature: XMSSSignature`)
unchanged.

| Topic / function | Old | New |
|---|---|---|
| `beacon_block` / `validate_beacon_block_gossip` | key from `get_validator_xmss_pubkey(state, block.proposer_index)` | `state.validators[block.proposer_index].pubkey`; everything else identical (including the `[REJECT]` on `get_attestation_signature_count(block.body) > MAX_ATTESTATION_SIGNATURES_PER_BLOCK` before the parent checks) |
| `proposer_slashing`, `payload_attestation_message`, `proposer_preferences` | registration lookups | `state.validators[...].pubkey`; otherwise identical (`proposer_preferences` keeps the `[IGNORE]` for `proposal_epoch == PQ_FORK_EPOCH and PQ_FORK_EPOCH != GENESIS_EPOCH`) |
| `attester_slashing` / `validate_attester_slashing_gossip` | after the count check: seen check, slashable data, index range of attestation 1, **`is_valid_indexed_attestation(attestation_1)`**, index range of 2, **`is_valid_indexed_attestation(attestation_2)`**, at least one slashable validator | **reordered: structure before signatures**, see below |
| `execution_payload_bid` / `validate_execution_payload_bid_gossip` | not in the PQ document (inherited Gloas, which compared `request.pubkey == builder.pubkey` on BLS keys) | *Modified in PQ:EIP8530*: the "parent's payload does not try to exit the builder" check compares `XMSSPubkey(request.pubkey[12:]) == builder.pubkey`; the signature check goes through the modified `verify_execution_payload_bid_signature`. Everything else is the Gloas text restated |
| `beacon_attestation_{subnet_id}` / `validate_beacon_attestation_gossip` | committees and key from the head state as it is | **reordered and changed**, see below |

New `validate_attester_slashing_gossip` order:

1. `[REJECT]` `len(attestation_1.attesting_indices) + len(attestation_2.attesting_indices) > MAX_ATTESTATION_SIGNATURES_PER_BLOCK` ("too many attester slashing signatures").
2. `[IGNORE]` no new index in the intersection (`seen.attester_slashing_indices`).
3. `[REJECT]` `not is_slashable_attestation_data(...)`.
4. `[REJECT]` an index of attestation 1 out of range; then of attestation 2.
5. For each of attestation 1 then 2 (new): `[REJECT]` no indices
   (`"indexed attestation {number} has no indices"`); `[REJECT]`
   `list(indices) != sorted(set(indices))`; `[REJECT]`
   `len(indexed_attestation.signature) != len(indices) * XMSS_SIGNATURE_SIZE`
   ("has the wrong signature length").
6. `[REJECT]` no slashable validator in the intersection.
7. `[REJECT]` `not is_valid_indexed_attestation(state, attestation_1)`, then `attestation_2`
   (signatures last).

All outcomes that were `REJECT` stay `REJECT`; what changes is which message/condition is reported
and that no XMSS verification happens for a structurally invalid or non-slashable slashing.
Rust: `consensus/state_processing/src/verify_operation.rs` and
`per_block_processing/verify_attester_slashing.rs` (PQ arm from `zqqwmvlz`), gossip side in
`beacon_node/network/src/network_beacon_processor/gossip_methods.rs`.

New `validate_beacon_attestation_gossip` order ("Committees are read from the head state processed
to the target epoch, since a state holds only three epochs of attesting sets"):

1. `[IGNORE]` already seen `(target_epoch, attester_index)`.
2. `[REJECT]` `data.index > 1`.
3. `[IGNORE]` block not seen; `[REJECT]` block failed validation.
4. `[IGNORE]` future slot; `[IGNORE]` epoch not current or previous; `[REJECT]`
   `target_epoch != compute_epoch_at_slot(data.slot)`. ("The epoch checks come before any committee
   is read"; before, the committee-index and subnet checks came first.)
5. `state = store.block_states[get_head(store).root]`;
   **new `[IGNORE]`** `if target_epoch + 1 < get_current_epoch(state)` ("attestation epoch is older
   than the head state's previous epoch"); **new**: `if get_current_epoch(state) < target_epoch:
   state = state.copy(); process_slots(state, compute_start_slot_at_epoch(target_epoch))`.
6. `[REJECT]` `committee_index >= get_committee_count_per_slot(state, target_epoch)`.
7. `[REJECT]` wrong subnet (`compute_subnet_for_attestation`, now always 0).
8. `[REJECT]` attester not in `get_beacon_committee(state, data.slot, committee_index)`.
9. `[REJECT]` signature: `state.validators[attester_index].pubkey`,
   `get_domain(state, DOMAIN_BEACON_ATTESTER, target_epoch)`.
10. `[REJECT]` target not an ancestor of the LMD block; `[IGNORE]` finalized checkpoint not an
    ancestor; `verify_attestation_payload_status`; mark seen.

Rust: `beacon_node/beacon_chain/src/attestation_verification/pq.rs`. Lighthouse normally takes the
committee from the shuffling cache keyed by the attestation's target/decision root, not from the
head state; the spec-test runner `gossip_beacon_attestation` checks the outcome per message (see
section 7), so the new IGNORE in step 5 and the reordering are observable there.

#### 5.4.5 Req/Resp: backfilled envelopes

`specs/gloas/p2p-interface.md` gained (under `ExecutionPayloadEnvelopesByRange v1`):

- `verify_backfilled_execution_payload_envelope(block, next_block, envelope, execution_engine)`:
  `next_bid.parent_block_hash == envelope.payload.block_hash`;
  `execution_payload_envelope_matches_block(envelope, hash_tree_root(block), block.slot,
  block.parent_root, block.body.signed_execution_payload_bid.message.parent_block_hash,
  block.body.signed_execution_payload_bid.message)`;
  `execution_engine.is_valid_block_hash(envelope.payload, envelope.parent_beacon_block_root,
  get_execution_requests_list(envelope.execution_requests))`. "a node MUST verify each envelope"
  with it when backfilling before its weak subjectivity checkpoint.
- `is_original_builder(state, builder_index, slot)`: `builder_index < len(state.builders)` and
  `state.builders[builder_index].deposit_epoch < compute_epoch_at_slot(slot)`.
- `verify_backfilled_execution_payload_envelope_signature(state, block, signed_envelope)`: key is
  `state.validators[block.proposer_index].pubkey` for `BUILDER_INDEX_SELF_BUILD`, the builder's key
  if `is_original_builder`, otherwise **return without checking** ("Other envelopes are stored and
  served as received"); domain `compute_domain(DOMAIN_BEACON_BUILDER,
  compute_fork_version(compute_epoch_at_slot(block.slot)), state.genesis_validators_root)`.

PQ modifies the last one (*Modified in PQ:EIP8530*): **return at once if
`compute_epoch_at_slot(block.slot) < PQ_FORK_EPOCH`** ("The envelopes of blocks before the fork are
signed with BLS keys, which the state no longer holds"), and verify with `xmss_verify`.

Rust: `beacon_node/beacon_chain/src/historical_blocks.rs` (PQ_TODO `rtqokuom` already verifies
proposer and envelope signatures at backfill and only checks an external builder "if the builder
at that index was deposited before the block's epoch", which is `is_original_builder`). To add or
confirm: the structural check `verify_backfilled_execution_payload_envelope` (bid/envelope/next-bid
consistency and `is_valid_block_hash`), and the pre-fork skip.

### 5.5 `specs/_features/pq/validator.md`

Rust: `validator_client/*` (`signing_method/src/pq.rs`, `lighthouse_validator_store/src/{pq.rs,xmss_cache.rs}`,
`slashing_protection` `signed_leaves`, `validator_services`), `consensus/types/src/pq/leaf_schedule.rs`,
`beacon_node/beacon_chain/src/block_production/{pq.rs,pq_attestations.rs}`,
`beacon_node/beacon_chain/src/single_attestation_pool.rs`, `beacon_node/execution_layer`.

Constants (`Misc`, *New in PQ:EIP8530*): `VRF_SECRET_DOMAIN = b"VRF_SECRET"` (unchanged),
`VRF_SECRET_BATCH_SIZE = Uint64(2**10)` (new), `XMSS_KEY_LEAVES = Uint64(2**32)` (new).

| Item | Old | New |
|---|---|---|
| `XMSSLeafCounter`, `get_next_xmss_leaf_index(counter)` | - | **new** "minimal example of leaf management": a dataclass with `next_leaf_index: Uint64`; the function asserts `counter.next_leaf_index < XMSS_KEY_LEAVES`, returns it and increments. "Leaf 0 signs the proof of possession of the key's EIP-8483 registration, so a counter for a registered key starts at leaf 1." "Once all `XMSS_KEY_LEAVES` leaves are used, the validator must rotate its key." |
| `compute_vrf_secret(vrf_seed, index) -> Bytes36` | one keccak256 per index | batched SHAKE256, see section 2.1 |
| `compute_vrf_node`, `compute_vrf_root -> VRFRoot`, `compute_vrf_proof` | keccak256, `Bytes32`, depth 31 | `shake256`, `Bytes36`, depth 32; same recursion; `compute_vrf_proof` = `[compute_vrf_secret(vrf_seed, slot)] + [compute_vrf_node(vrf_seed, height, (slot // 2**height) ^ 1) for height in range(VRF_TREE_DEPTH)]` |
| Validator assignments | "A validator in the reserve does not attest ... watch `state.attester_records`" | "A validator attests in an epoch only if it is in that epoch's attesting set, `get_attesting_set(state, epoch)`, in its core or its orbit. The attesting set of the next epoch is in the state from the start of the current one. A validator outside the attesting set still proposes in the slots that `state.proposer_lookahead` gives it." Duties for the upgrade epoch and the next come from the upgraded state |
| Depositing | prefix 16 bytes, VRF root = first 32 bytes of the signature, "the rest of which is ignored"; entry only with `MIN_ACTIVATION_BALANCE` and a seat | "`XMSS_DEPOSIT_PREFIX` followed by its XMSS public key as the public key, and its VRF root as the first 36 bytes of the signature, followed by 60 zero bytes"; credentials `0x01` or `0x02`; "Execution layer requests name the validator the same way." Preregistration is signed "at a new leaf" (old: leaf 2) |
| `get_signed_proposer_preferences`, `get_block_signature`, `get_attestation_signature`, `get_payload_attestation_message_signature`, `compute_new_state_root` | `(privkey: Bytes32, leaf_index: Uint64)`, `xmss_sign` | unchanged signatures; the signing root is now 36 bytes |
| Attestations in a block | one function `compute_block_attestations`; cap `MAX_ATTESTATIONS_ELECTRA` distinct data | split into `is_valid_single_attestation_for_block`, `group_single_attestations`, `compute_attestation_from_group`, `compute_block_attestations`; cap **`MAX_ATTESTATIONS_PQ`** distinct data; same algorithm (first single attestation per attester per data, skip out-of-range committee / non-member / bad signature against `state.validators[attester_index].pubkey`, stop at `MAX_ATTESTATION_SIGNATURES_PER_BLOCK` signatures, a new data beyond the cap is skipped with `continue`); ordering rules 1-3 unchanged in substance |
| Attester slashings | trim to shared indices, split into slashings of at most `MAX_ATTESTATION_SIGNATURES_PER_BLOCK // 2` indices | unchanged (shorter text) |
| Voluntary exits | signed at leaf 1 | signed "at a new leaf" |
| Signed execution payload bid (new subsection) | - | "For self-builds, the signature MUST be the empty `XMSSSignature()`, which is all zero bytes, and the `bid.value` MUST be zero." |
| Parent execution requests (new subsection) | - | building on a full parent from before the fork: convert the Heze `ExecutionRequests` to the PQ type "by copying its request lists and leaving the preregistration and voluntary exit request lists empty", for `parent_execution_requests` and for `apply_parent_execution_payload` in `prepare_execution_payload` |
| `get_execution_requests(execution_requests_list)` | parsed types up to `0x07` and `0x09` | also parses `BUILDER_PREREGISTRATION_REQUEST_TYPE` (`0x08`) into `builder_preregistrations`; accepted type order `0x00..0x09` strictly ascending |
| `compute_subnet_for_attestation` | inherited | modified, see 5.4.2 |
| Protection best practices | fixed leaves 0/1/2 below `XMSS_RESERVED_LEAVES`; "Every message that the beacon chain verifies MUST use a leaf at or above `XMSS_RESERVED_LEAVES`" | no reserved range. "sign each message at a new leaf, for example one from `get_next_xmss_leaf_index`, and record that the leaf is used before releasing the signature ... It covers every message the key signs, including its preregistration, which is signed before the validator exists." New rule: "A key MUST NOT be used both as a validator's and as a builder's. Their signers keep separate leaf records, so they would sign at the same leaves. As in EIP-8530, the beacon chain does not check this across validators and builders." |

Rust consequences:

- `consensus/types/src/pq/leaf_schedule.rs` (attestation leaf `2^15 + epoch`, slot leaves from
  `2^15 + 2^29`, 8 per slot) is a Lighthouse scheme, still permitted by the spec (any leaf is
  accepted) but it spreads signatures over the whole 2^32 range, which a pruned key cannot cover
  and a full key takes hours to build (section 2.5). A counter in the style of
  `get_next_xmss_leaf_index`, persisted in `signed_leaves`, fits a pruned key. Design decision, see
  Open questions.
- Duties: the attester duty of validator `v` at epoch `e` exists only if `v` is in
  `attesting_sets[e % 3]`; proposer duties are independent of it. The duties endpoints and the
  validator client's duty service must not treat "active" as "attests".
- Block production (`block_production/pq_attestations.rs`): cap of distinct `AttestationData` 8 → 16
  (`MAX_ATTESTATIONS_PQ`).
- `VrfTree` (`types/src/pq/vrf.rs`, `beacon_node/genesis/src/pq.rs`, the VC's `randao_vrf_proof`):
  36-byte nodes, depth 32, batched secrets; the "zero-filled beyond `2^depth` slots" shortcut is
  still a Lighthouse convention, not the spec's tree.

### 5.6 `specs/_features/pq/builder.md`

- Intro: "A builder that did not register is exited at the upgrade. A new builder preregisters and
  then joins with a deposit that names its key" (old: an unregistered builder could not bid and
  left by exit request; no new builders with keys).
- New section *Becoming a builder*: **Preregister** (*New in PQ:EIP8205*): sign the binding of the
  XMSS key to the withdrawal credentials at a new leaf, the system contract emits a
  `BuilderPreregistrationRequest`; wait until it is in `state.builder_preregistrations`, deposit
  before `expiry_epoch`; to renew, resubmit the same request after expiry; to change, use a new
  key. **Submit deposit** (*Modified in PQ:EIP8530*): the deposit names "`XMSS_DEPOSIT_PREFIX`, 12
  zero bytes, followed by the builder's XMSS public key, and its `signature` is ignored"; an
  existing key is topped up; a `pubkey` not starting with the prefix "is treated as a legacy
  deposit, so the builder it creates initiates its exit at once"; "A builder exit request names the
  builder the same way"; "A builder MUST NOT use a key that a validator uses".
- `get_execution_payload_bid_signature`, `get_execution_payload_envelope_signature`: unchanged
  (`privkey: Bytes32, leaf_index: Uint64`, `xmss_sign`).

Rust: no builder client side exists at PQ (PQ_TODO: "Builder bids and proposer preferences at PQ
(decoded and ignored on gossip, 501 on the API)"); the state-transition side is in 5.1.9.

### 5.7 `specs/_features/pq/weak-subjectivity.md` (new file)

```python
def compute_weak_subjectivity_period(state: BeaconState) -> Epoch:
    """
        - exit churn (weighted 1)
        - activation churn (weighted 1/3)
        - consolidation churn (weighted 1)
        - core entry churn (weighted 1)
    """
    # [Modified in PQ]
    t = get_total_core_balance(state)
    delta = (
        # An exit also frees a core seat, which its effective balance refills
        get_exit_churn_limit(state)
        + get_activation_churn_limit(state) // 3
        + get_consolidation_churn_limit(state)
        # [New in PQ]
        + get_core_entry_churn_limit(state)
    )
    epochs_for_validator_set_churn = Epoch(SAFETY_DECAY * t // (2 * delta * 100))
    return MIN_VALIDATOR_WITHDRAWABILITY_DELAY + epochs_for_validator_set_churn
```

Against the Gloas version (`specs/gloas/weak-subjectivity.md`): `t` was
`get_total_active_balance(state)`; the exit term was `2 * get_exit_churn_limit(state) // 3`; there
was no core entry term. The old PQ spec had no weak-subjectivity document (it relied on the Gloas
function with `get_total_active_balance` = attesting set). Rust:
`consensus/types/src/state/beacon_state.rs::compute_weak_subjectivity_period` (3935) dispatching to
`compute_weak_subjectivity_period_electra` (4529) / `_gloas` (4545); add a PQ arm.
### 5.8 `specs/heze/beacon-chain.md` (EIP-8483, the base PQ builds on)

Relevant to Lighthouse in two ways: the registration request types stay inside the PQ
`ExecutionRequests` (so their SSZ shape matters at PQ even though nothing processes them), and a
real Heze would need the rest. PQ_TODO: Heze is "an inert, never-activated fork".

| Item | Old | New |
|---|---|---|
| EIP-8483 link | commit `edba685d7f9a99910c0b5bb5d8c99ffd58e9f56d` | commit `03b1c726e1f3c8a2a3ad3a9793e7253c110bb811` |
| `PQ_CONSOLIDATION_PREFIX` | `Bytes16()` | `Bytes24()` |
| `ValidatorPQRegistrationRequest.pq_data`, `ValidatorPQRegistration.pq_data` | `Bytes64` ("132-byte record", "64 bytes of post-quantum (PQ) material") | `Bytes72` ("140-byte record", "72 bytes") |
| `BuilderPQRegistrationRequest.pq_data`, `BuilderPQRegistration.pq_data` | `Bytes32` ("100-byte record", "only 32 bytes") | `Bytes36` ("104-byte record", "only 36 bytes") |
| Uniqueness of key material | "first 32 bytes" of `pq_data` | "first 36 bytes": `registration.pq_data[:36] == request.pq_data[:36]` |
| Consolidation entry test | `request.pq_data[:16] == PQ_CONSOLIDATION_PREFIX`, target `BLSPubkey(request.pq_data[16:])` | `request.pq_data[:24] == PQ_CONSOLIDATION_PREFIX`, target `BLSPubkey(request.pq_data[24:])` |
| `remove_validator_pq_registration(state, validator_index)` | rebuilt the list without the entry (order preserved) | **swap-remove**: `registrations[i] = registrations[len(registrations) - 1]; registrations.pop(); return` for the first match |
| `remove_builder_pq_registration(state, builder_pubkey)` | order-preserving filter | same swap-remove, matching on `builder_pubkey` |

The swap-remove changes the order of the remaining registrations and therefore the Heze state root
after an exit or consolidation of a registered validator/builder. It does not touch a PQ state
(the lists are gone there) but matters for any Heze state Lighthouse would process, and for
`fork`/`transition` vectors.

The other Heze sections in the diff (`BeaconBlockBody`, `BeaconState`
`active_fields(width=48, gaps=(8, 9, 10, 28))`, `ExecutionRequests`, `initiate_*`,
`get_execution_requests_list`, `process_builder_pq_registration_request`) changed only in these
widths and wording. `presets/*/heze.yaml`, `specs/heze/{fork,p2p-interface,validator,...}.md`:
no diff.

Rust: `consensus/types/src/pq/registration.rs` (`ValidatorPqData = FixedVector<u8, U64>`,
`pq_data_xmss_pubkey`, `pq_data_vrf_root`, `is_pq_consolidation_entry`,
`pq_data_consolidation_target`, `xmss_deposit_pubkey`, `deposit_xmss_pubkey`, the test
`request_sizes_match_the_predeploy_records`), `consensus/types/src/core/consts.rs`.
## 6. Renames

Pure renames (same meaning, safe to do mechanically first):

| Old | New |
|---|---|
| `VALIDATOR_PREREGISTRATIONS_LIMIT` | `PREREGISTRATIONS_LIMIT` |
| config section "Active set" | "Attesting set" |
| tags `[New in PQ]` / `[Modified in PQ]` on EIP-derived items | `[New in PQ:EIP8530]`, `[... PQ:EIP8205]`, `[... PQ:EIP8531]` (documentation only; items tagged `PQ` alone are specific to pq-orbit) |
| test helper module `test/helpers/pq/reserve.py` | `test/helpers/pq/attesting_set.py` (different content, see section 7) |

Replacements (old identifier disappears, a different construct takes its place; rename then fix
semantics):

| Old | New | Note |
|---|---|---|
| "attesting set" = capped set of seat holders (`attester_records`) | "attesting set" = `AttestingSet` of an epoch = **core** + **orbit** | same word, different object |
| "reserve" (active, registered or not, outside the attesting set) | no name; "validators outside the attesting set" | no reserve reward, no frozen effective balance |
| "seat" (`has_seat`, `get_seat_holders`, `process_seat_updates`) | "core" membership (`update_core` and its helpers) | budgeted by `core_entry_balance`, not by consolidation churn epochs |
| `MAX_ACTIVE_VALIDATORS` (16,384, config) | `CORE_SIZE` (6,144) + `ORBIT_SIZE` (2,048), config; list bound `ATTESTING_SET_LIMIT` (16,384, preset) | not a rename of the value |
| `RESERVE_REWARD_QUOTIENT` | removed; orbit scaling by `orbit_candidate_count / len(orbit)` | |
| `AttesterRecord`, `AttesterRecords` | `AttestingSet`, `AttestingSetIndices`, `AttestingSets` | |
| `state.attester_records` | `state.attesting_sets` (+ `state.core_entry_balance`) | |
| `is_attesting_validator(state, index, epoch)` | `index in get_active_validator_indices(state, epoch)` (i.e. in `get_attesting_set(state, epoch).core` or `.orbit`) | only for the three epochs the state holds |
| `is_reserve_validator(state, index, epoch)` | `is_active_validator(v, epoch) and index not in get_active_validator_indices(state, epoch)` | no spec function |
| `get_total_active_balance(state) + get_total_reserve_balance(state)` | `get_total_active_stake(state)` | |
| `get_validator_xmss_pubkey(state, index)` | `state.validators[index].pubkey` | |
| `get_validator_vrf_root(state, index)` | `state.validators[index].vrf_root` | |
| `get_builder_xmss_pubkey(state, builder_index)` | `state.builders[builder_index].pubkey` | |
| `is_registered_validator(state, index)` | always true for an active validator ("Every active validator holds an XMSS key") | unregistered ones are exited with a legacy-derived key |
| `state.validator_pq_registrations`, `state.builder_pq_registrations` | gone from the PQ state (gaps 46, 47); `Validator.pubkey` / `.vrf_root`, `Builder.pubkey` | the Heze types remain for `ExecutionRequests` and the upgrade |
| `deposit.pubkey[:16] == XMSS_DEPOSIT_PREFIX` | `not is_legacy_pubkey(deposit.pubkey)` (`pubkey[:12] == XMSS_DEPOSIT_PREFIX`) | |
| `XMSSPubkey(deposit.pubkey[16:])` | `compute_deposit_pubkey(deposit.pubkey)` (also maps BLS keys to legacy keys) or `XMSSPubkey(x[12:])` in request handlers | |
| `Root(deposit.signature[:32])` | `compute_deposit_vrf_root(deposit)` / `VRFRoot(signature[:36])` | |
| `BLSPubkey(XMSS_DEPOSIT_PREFIX + pubkey)` | `Bytes48(XMSS_DEPOSIT_PREFIX + validator.pubkey)` | |
| VRF root type `Root` | `VRFRoot` | 32 → 36 bytes |
| `keccak256` in the VRF tree | `shake256` (36-byte output) | |
| inline `hash_tree_root(heze.ExecutionRequests(...))` | `compute_pre_fork_execution_requests_root(requests)` | |
| `process_reserve_rewards` | removed; `get_flag_index_deltas` scales the orbit | |
| `prune_attester_records` + `process_seat_updates` + `exit_unseated_entrants` | `process_attesting_set_update` | moved to after `process_proposer_lookahead` |
| `compute_attester_records(pre)` (fork) | `initialize_attesting_sets(post)` / `compute_upgrade_attesting_set(post, epoch)` | |
| `get_seat_effective_balance`, `get_effective_balance_cap`, `increase_frozen_effective_balance` | removed; plain `effective_balance` and `get_max_effective_balance` | |
| `process_validator_pq_registration_request` at PQ | removed | |
| `MAX_ATTESTATIONS_ELECTRA` as the PQ block's cap on distinct attestation data | `MAX_ATTESTATIONS_PQ` | 8 → 16 |
| `compute_block_attestations` (one function) | `is_valid_single_attestation_for_block`, `group_single_attestations`, `compute_attestation_from_group`, `compute_block_attestations` | same algorithm |
| `PTC_SIZE`-independent thresholds as PQ modifications of `payload_timeliness` / `payload_data_availability` | the same code in `specs/gloas/fork-choice.md` | PQ document no longer lists them |
| leaf 0 / leaf 1 / leaf 2 and `XMSS_RESERVED_LEAVES` | `XMSSLeafCounter` / `get_next_xmss_leaf_index`; only leaf 0 keeps a conventional meaning | |
| `pq_data: Bytes64` / `Bytes32` (Heze) | `Bytes72` / `Bytes36` | |

Rust names that will collide or mislead after the change:

- `types::pq::AttestingSet` (an enum for membership tests in `consensus/types/src/pq/attester_record.rs`)
  vs. the new SSZ container `AttestingSet`.
- `BeaconState::attesting_set()` (returns that enum) vs. `get_attesting_set(state, epoch)`.
- `ChainSpec::max_active_validators`, `reserve_reward_quotient`, `validator_preregistrations_limit`.
- `PqRegistrationCache`, `BeaconStateError::{PqRegistrationCacheInconsistent, PqRegistrationCacheIncomplete}`.
- `XMSS_RESERVED_LEAVES`, `leaf_schedule::{XMSS_ATTESTATION_LEAVES, XMSS_LEAVES_PER_SLOT, XMSS_SLOT_LEAVES_START}`.
- `INTEROP_VRF_TREE_DEPTH`, `VrfProofLength = typenum::U32` (now 33 elements of 36 bytes; `VrfProof = FixedVector<Hash256, _>` cannot hold 36-byte nodes).
## 7. Tests and vectors

Provenance: this section was compiled from the test sources by a research sub-agent (the
generator was not run, no vector of the new revision was inspected). Spot-checked against the
sources afterwards: the genesis `attesting_sets` code, `XMSS_TEST_LEAF_INDEX = 2**15`, the
`get_process_calls` order, the first key of `xmss_pubkeys.bin`, the `value.yaml` requirement of
`testing/ef_tests/src/cases/ssz_static.rs` and the absence of `load_config` in `cases/fork.rs` and
`cases/transition.rs`. The `ssz_limit` handler lists in 7.5 are derived statically and are the
least certain part.

Three facts to keep in mind while reading:

- With the shipped configs (`CORE_SIZE: 6144` on minimal too) and the default test state (64
  validators on minimal), every genesis validator is in the core and the orbit is empty. The orbit,
  displacement and the entry budget are exercised only by cases that override `CORE_SIZE` /
  `ORBIT_SIZE` in their `config.yaml`. A runner that ignores `config.yaml` computes wrong states
  for exactly the cases that test the new logic.
- Every signed test message is signed at leaf `2**15` (= 32,768) of a **pruned** key over leaves
  32,256..=33,279 with seed `(i + 1).to_bytes(32, "big")` for validator `i`. Vectors only need
  verification; reproducing a test key in Rust needs the same seed and range.
- Symbols newly deprecated (removed from the generated pq module) by `pysetup/spec_builders/pq.py`:
  `G2_POINT_AT_INFINITY`, `MAX_ATTESTATIONS_ELECTRA`, `SUBNETS_PER_NODE`, `BuilderPQRegistration`,
  `BuilderPQRegistrations`, `ValidatorPQRegistration`, `ValidatorPQRegistrations`, `Syncnets`,
  `is_valid_builder_deposit_signature`, `is_valid_deposit_signature`,
  `onboard_builders_from_pending_deposits`, `process_validator_pq_registration_request`. The spec
  cache key of the pq builder hashes `state.attesting_sets` instead of `state.attester_records`, and
  the cached total is `get_total_active_stake` instead of `get_total_reserve_balance`.


OLD = `c3bc148065df6c489758438de8de2c1a50321fed`, NEW = `remote-pq-orbit` (`fc4c91add1d417ef6850d603e69fd7fadcd334a1`). `T/` = `tests/core/pyspec/eth_consensus_specs/test/`. `pyproject.toml`: version `1.7.0-beta.5` → `1.7.0-beta.6`, `py-lean-pq==0.19.0` → `py-lean-pq==0.23.0b3`. Everything below is read from source; the generator was not run (no vectors of NEW were inspected). The vectors under `testing/ef_tests/consensus-spec-tests/tests/minimal/pq` in the Lighthouse tree are OLD-era and were used only to confirm directory shapes.

### 7.1 How runner / handler names are derived (unchanged OLD → NEW)

Authoritative source: `RUNNERS` in `T/pytest_plugins/yield_generator.py` (no diff). Runner = nearest parent directory named in `RUNNERS`; files under `unittests/` produce no vectors. Handler rules:

| directory | runner | handler |
|---|---|---|
| `block_processing/` | `operations` | file name minus `test_process_` (`test_process_sync_aggregate_random` → `sync_aggregate`) |
| `epoch_processing/` | `epoch_processing` | file name minus `test_process_` / `test_apply_` (`test_apply_pending_deposit` → `pending_deposits`) |
| `sanity/` | `sanity` | file name minus `test_`; `test_deposit_transition`, `test_epoch_boundary`, `test_lookahead` → `blocks`; `test_lookahead_slots` → `slots` |
| `fork/` | `fork` | fixed `fork` |
| `transition/` | `transition` | fixed `core` |
| `fork_choice/`, `fast_confirmation/`, `networking/`, `rewards/`, `finality/`, `random/`, `merkle_proof/`, `genesis/`, `kzg/`, `bls/`, `sync/` | same | file name minus `test_` |
| `ssz_static/` | `ssz_static` | set explicitly per type by `T/phase0/ssz_static/test_ssz_static.py` |

Suite defaults to `pyspec_tests`; case = function name minus `test_`. `TESTGEN_FORKS = (*MAINNET_FORKS, GLOAS, HEZE, PQ)`. A test that yields nothing leaves a case directory with only `config.yaml` and `manifest.yaml` (visible in the OLD vectors: `operations/validator_pq_registration_request/pyspec_tests/late_registration_proposes_once_finalized`); a `(key, None)` yield is dropped by `T/utils/yield_generator.py` (`if value is None: continue`), so a test whose only yield is `yield "post", None` ends the same way; `has_test_data` in `testing/ef_tests/src/handler.rs` already skips those.

Epoch sub-transition order used by the test helpers, `get_process_calls` in `T/helpers/epoch_processing.py` (each name runs only if `hasattr(spec, name)`):

- OLD entries removed: `"process_reserve_rewards",  # pq` (after `process_rewards_and_penalties`), and `"prune_attester_records"`, `"process_seat_updates"`, `"exit_unseated_entrants"` (after `process_pending_consolidations`).
- NEW entry added: `"process_attesting_set_update",  # pq` between `"process_proposer_lookahead"` and `"process_ptc_window"`.
- Resulting pq order at NEW (identical to `process_epoch` in `specs/_features/pq/beacon-chain.md`): `process_justification_and_finalization`, `process_inactivity_updates`, `process_rewards_and_penalties`, `process_registry_updates`, `process_slashings`, `process_pending_deposits`, `process_pending_consolidations`, `process_builder_pending_payments`, `process_effective_balance_updates`, `process_slashings_reset`, `process_randao_mixes_reset`, `process_historical_summaries_update`, `process_participation_flag_updates`, `process_proposer_lookahead`, `process_attesting_set_update`, `process_ptc_window`, `process_preregistration_expiry`. (`process_eth1_data_reset` is deprecated by `pysetup/spec_builders/heze.py`, `process_sync_committee_updates` by `pysetup/spec_builders/pq.py`.)

`tests/formats/epoch_processing/README.md` and `tests/formats/operations/README.md` did not change and still do not list the pq handlers (`attesting_set_update`, `preregistration_expiry`, `voluntary_exit_request`, `validator_preregistration_request`, `randao`); the operations table still lists `validator_pq_registration_request` / `builder_pq_registration_request` as "new in Heze".

### 7.2 Test files under `T/pq/` (status, handler, cases)

Handler set of fork `pq`, OLD → NEW:

- `epoch_processing`: **removed** `seat_updates`, `reserve_rewards`, `exit_unseated_entrants`; **added** `attesting_set_update`. `justification_and_finalization` and `rewards_and_penalties` existed (inherited tests) and gain pq-only cases.
- `operations`: **removed** `validator_pq_registration_request`. No new handler name: the builder preregistration tests live in the existing `builder_deposit_request` handler.
- `sanity/slots`: the pq file is deleted, the handler survives through inherited tests. `light_client/single_merkle_proof`: its only case in the OLD pq vectors (`execution_block_hash_merkle_proof`) now excludes PQ (7.3).
- `fork`, `transition`, `fork_choice`, `networking`, `rewards`, `finality`, `fast_confirmation`: same handler names, cases renamed / added / dropped.

Rename pairs below are matched by position and content in the file; git only records `test_pq_fork_top_n.py` → `test_pq_fork_attesting_set.py` as a rename.

| file (`T/pq/…`) | status | handler | cases OLD → NEW |
|---|---|---|---|
| `epoch_processing/test_process_attesting_set_update.py` | A | `attesting_set_update` | 16 functions, all `@with_phases([PQ])` + `@spec_configured_state_test({...})`. 10 emit vectors: `larger_candidate_replaces_smallest_core_validator`, `tie_without_budget_keeps_core`, `tie_rotates_by_seed_within_budget`, `entry_budget_accumulates_while_entrant_waits` (minimal only), `orbit_drawn_uniformly_from_candidates_outside_core`, `no_core_entry_during_inactivity_leak`, `leak_refills_emptied_core`, `seat_freed_by_exit_refills_with_equal_balance`, `exiting_candidate_does_not_enter_core`, `larger_entrant_waits_for_excess_over_freed_seat`. 6 emit no data: `orbit_draw_ignores_effective_balance`, `orbit_flag_deltas_scaled_inactivity_not`, `read_outside_held_epochs_fails`, `seat_freed_during_leak_refills_after_it`, `freed_seat_goes_to_any_tied_candidate`, `leak_banks_at_most_max_effective_balance` |
| `epoch_processing/test_process_justification_and_finalization.py` | A | `justification_and_finalization` | `orbit_target_votes_do_not_justify`, `core_justifies_without_orbit` |
| `epoch_processing/test_process_rewards_and_penalties.py` | A | `rewards_and_penalties` | `full_participation_pays_flag_share_of_base_reward`, `flag_rewards_weigh_previous_attesting_set`, `orbit_inactivity_penalty_not_scaled_in_leak` |
| `epoch_processing/test_process_seat_updates.py` | D | `seat_updates` | 16 cases gone |
| `epoch_processing/test_process_reserve_rewards.py` | D | `reserve_rewards` | 6 cases gone |
| `epoch_processing/test_process_exit_unseated_entrants.py` | D | `exit_unseated_entrants` | 3 cases gone |
| `epoch_processing/test_process_pending_deposits.py` | M | `pending_deposits` | renamed `new_validator_deposit_not_registered` → `new_validator_bls_named_deposit_gets_legacy_key`, `top_up_deposit_names_bls_pubkey` → `top_up_deposit_names_xmss_pubkey`, `repeat_deposit_to_new_unregistered_validator_is_top_up` → `repeat_deposit_to_new_legacy_validator_is_postponed`, `xmss_deposit_registers_entrant` → `xmss_deposit_creates_entrant`, `xmss_deposit_registered_key_not_registered_again` → `xmss_deposit_existing_key_tops_up`, `xmss_deposit_below_activation_balance_not_registered` → `xmss_deposit_below_activation_balance`; removed `top_up_to_refill_candidate_frozen_below_smallest`, `xmss_deposit_below_activation_balance_topped_up_not_registered`; kept `new_validator_deposit_consumes_churn`, `top_up_exited_validator_postponed`, `top_up_withdrawable_validator_applied_without_churn` |
| `epoch_processing/test_process_proposer_lookahead.py` | M | `proposer_lookahead` | `proposers_exclude_slashed_unregistered_and_unfinalized` → `proposers_exclude_slashed`; config `{"MAX_ACTIVE_VALIDATORS": 60, "PQ_FORK_EPOCH": 2}` → `{"ORBIT_SIZE": 0, "CORE_SIZE": 60, "PQ_FORK_EPOCH": 2}` |
| `epoch_processing/test_process_effective_balance_updates.py` | M | `effective_balance_updates` | `stored_cap_below_effective_balance`: expected effective balance `64 * ETH` → `2048 * ETH` (a stored cap below the default reads as the default) |
| `epoch_processing/test_process_preregistration_expiry.py` | M | `preregistration_expiry` | pubkey `index.to_bytes(32, "little")` → `index.to_bytes(36, "little")` |
| `block_processing/test_process_builder_deposit_request.py` | A | `builder_deposit_request` | 6 with data: `new_builder_gets_the_key_its_deposit_names`, `returning_builder_keeps_its_key_after_index_reuse`, `new_builder_with_all_zero_key`, `builder_deposit_matching_preregistration_consumes_it`, `builder_deposit_mismatching_preregistration_discarded`, `returning_builder_preregisters_against_front_run`; 3 without data (`yield "post", None` only): `builder_preregistration_stored`, `builder_preregistration_refuses_taken_keys`, `builder_preregistration_expires` |
| `block_processing/test_process_validator_pq_registration_request.py` | D | `validator_pq_registration_request` | 7 `late_registration*` cases gone; `process_validator_pq_registration_request` is now in `deprecate_functions` of `pysetup/spec_builders/pq.py` |
| `block_processing/test_process_attestation.py` | M | `attestation` | renamed `invalid_signature_of_unregistered_attester` → `invalid_signature_of_legacy_key_attester`; removed `registrations_out_of_index_order`; added `proposer_reward_scales_orbit_attester`, `proposer_reward_is_eighth_of_attesters_base_reward` (neither is `@always_bls`) |
| `block_processing/test_process_voluntary_exit_request.py` | M | `voluntary_exit_request` | removed `…_registrations_out_of_index_order`, `…_replaced_validator_with_churn`; renamed `…_unregistered_validator` → `…_legacy_key_validator`, `…_reserve_validator_with_churn` → `…_outside_attesting_set_with_churn` |
| `block_processing/test_process_withdrawal_request.py` | M | `withdrawal_request` | 10 → 7: `full_exit_request`, `full_exit_request_bls_pubkey_ignored` (was `…_xmss_pubkey_ignored`), `full_exit_request_unknown_pubkey`, `partial_withdrawal_request`, `outside_attesting_set_full_exit_with_churn`, `outside_attesting_set_partial_withdrawal`, `outside_attesting_set_full_exit_from_other_address_ignored`; removed `reserve_unregistered_full_exit_with_churn`, `reserve_scheduled_full_exit_with_churn`, `replaced_validator_full_exit_with_churn_until_it_leaves` |
| `block_processing/test_process_parent_execution_payload.py` | M | `parent_execution_payload` | `parent_payload_late_registration` → `parent_payload_late_registration_ignored`; other 12 names kept; `pq_data` `b"\x33" * 64` → `* 72`, builder `* 32` → `* 36`; pre-fork root now via `spec.compute_pre_fork_execution_requests_root(requests)` |
| `block_processing/test_process_proposer_slashing.py` | M | `proposer_slashing` | `slash_registered_reserve_proposer` → `slash_proposer_outside_attesting_set`, `invalid_reserve_proposer_unsigned_header` → `invalid_proposer_outside_attesting_set_unsigned_header` |
| `block_processing/test_process_consolidation_request.py` | M | `consolidation_request` | `switch_from_compounding_raises_cap` → `switch_from_compounding_is_ignored` |
| `block_processing/test_process_validator_preregistration_request.py` | M | `validator_preregistration_request` | removed `…_existing_validator_name`; `VALIDATOR_PREREGISTRATIONS_LIMIT` → `PREREGISTRATIONS_LIMIT` |
| `block_processing/test_process_deposit_request.py`, `…_withdrawals.py` | M | `deposit_request`, `withdrawals` | same case names; signature field `vrf_root + b"\x00" * 64` → `vrf_root + b"\x00" * 60`, `pubkey[16:]` → `pubkey[12:]` |
| `fork/test_pq_fork_top_n.py` → `fork/test_pq_fork_attesting_set.py` | R052 | `fork` | 8 → 12. By position: `fork_reserve_registered_and_unregistered` → `fork_registered_outside_core_and_unregistered_exited`, `fork_unregistered_scheduled_validator_has_no_seat` → `…_not_in_core`, `fork_activates_waiting_registered_validator_only_if_finalized` → `fork_waiting_registered_validator_keeps_waiting`, `fork_restarts_exit_queue_and_carries_consolidation_queue` → `fork_carries_exit_and_consolidation_queues`; new `fork_next_epoch_keeps_core_against_tied_activation`, `fork_next_epoch_keeps_core_against_larger_activation`, `fork_unregistered_exited_validator_keeps_exit`, `fork_orbits_drawn_per_epoch`; override `MAX_ACTIVE_VALIDATORS` → `CORE_SIZE` via `_with_config_overrides_emit({"CORE_SIZE": CAP}, emitted_fork=PQ)` |
| `fork/test_pq_fork_basic.py`, `fork/test_pq_fork_merge.py` | M | `fork` | `fork_unregistered_builder_keeps_payment` → `fork_unregistered_builder_payment_paid`; the other 16 + 6 names kept |
| `transition/test_transition.py` | M | `core` | `transition_with_reserve` → `transition_with_unregistered`, `transition_full_last_pre_fork_payload_with_late_registration` → `…_registration_ignored` |
| `sanity/test_blocks.py` | M | `blocks` | removed `reserve_paid_and_refilled_over_epochs`, `reserve_full_exit_then_attestations_same_epoch`; `reserve_proposes_blocks` → `outside_attesting_set_proposes_blocks` (config `{"CORE_SIZE": 32, "ORBIT_SIZE": 0, "PQ_FORK_EPOCH": 2, "CONSOLIDATION_CHURN_LIMIT_QUOTIENT": 2**40}`); kept `attestation_signatures_at_limit`, `invalid_attestation_signatures_over_limit`, `xmss_named_deposit_then_blocks` |
| `sanity/test_slots.py` | D | `slots` | 6 pq cases gone: `consolidation_into_reserve_target_below_effective_balance`, `unregistered_new_validators_exited_in_epoch_of_deposit`, `top_up_wins_seat_in_epoch_of_deposit`, `split_top_ups_book_final_balance`, `reward_crossing_increment_wins_seat`, `same_epoch_top_up_to_unregistered_new_validator` |
| `networking/test_gossip_beacon_attestation.py` (+ `__init__.py`) | A | `gossip_beacon_attestation` | 3 functions, **none emits vector data** (7.5) |
| `fork_choice/test_upgrade.py` | M | `upgrade` | comment only |
| `unittests/*` | — | none | A: `test_config_invariants.py`, `test_exited_builder_withdrawals.py`, `test_fork_choice_indices.py`, `test_weak_subjectivity.py`, `test_xmss_leaf_counter.py`; D: `test_reserve.py` (26 tests), `test_xmss_reserved_leaves.py`; M: 6 files |

Unchanged pq files: `block_processing/test_process_randao.py`, `fork_choice/test_payload_boost.py`.

Config keys overridden by pq/heze tests (they end up in each case's `config.yaml`). OLD: `MAX_ACTIVE_VALIDATORS` (53 uses), `PQ_FORK_EPOCH`, `HEZE_FORK_EPOCH`, `CONSOLIDATION_CHURN_LIMIT_QUOTIENT`, `MIN_VALIDATOR_WITHDRAWABILITY_DELAY`, `SHARD_COMMITTEE_PERIOD`. NEW: `CORE_SIZE` (35), `ORBIT_SIZE` (6), `CHURN_LIMIT_QUOTIENT_GLOAS` (2, unit tests only), plus the others; `MAX_ACTIVE_VALIDATORS` is gone. Typical values: `CORE_SIZE` 32 / 48 / 60, `ORBIT_SIZE` 0 / 2 / 3 / 4, `CONSOLIDATION_CHURN_LIMIT_QUOTIENT` 16 or `2**40`.

### 7.3 `T/heze/` and inherited tests whose pq behaviour changed

No file was added, removed or renamed outside `T/pq/` and `T/helpers/`. The `skip_*(spec)` call sites are identical at OLD and NEW; only the skip messages changed (`"pq: a waiting validator that did not register is exited"`, `"pq: activated validators join the attesting set later"`).

Heze (new functions, all `@with_all_phases_from_except(HEZE, [PQ])`, so Heze-only vectors):

- `heze/block_processing/test_process_builder_exit_request.py` → `builder_exit_request`: `process_builder_exit_request__swaps_last_pq_registration`.
- `heze/block_processing/test_process_parent_execution_payload.py` → `parent_execution_payload`: `…__full_exits_remove_pq_registrations`, `…__exit_and_consolidation_remove_pq_registrations` (minimal only), `…__builder_exits_remove_pq_registrations`.
- `heze/block_processing/test_process_withdrawal_request.py` → `withdrawal_request`: `…__full_exit_swaps_last_pq_registration`, `…__full_exit_removes_last_pq_registration`.
- `heze/sanity/test_blocks.py` → `blocks`: `proposer_slashing_and_voluntary_exits_remove_pq_registrations`.
- `heze/epoch_processing/test_process_pending_deposits.py`: `bls_withdrawal_credentials_top_up_valid_signature` `@with_heze_and_later` → `@with_all_phases_from_except(HEZE, [PQ])`.
- Every Heze test: `pq_data` sizes `64` → `72` (validator) and `32` → `36` (builder); consolidation-prefix test `b"\x00" * 15` → `b"\x00" * 23` (`PQ_CONSOLIDATION_PREFIX` `Bytes16()` → `Bytes24()`). `heze/…/test_process_validator_pq_registration_request.py` (29 tests) and `…builder_pq_registration_request.py` (9 tests) exclude PQ at both revisions.

Cases dropped from fork `pq` (decorator → `@with_all_phases_from_except(<FORK>, [PQ])`):

| file | handler | functions |
|---|---|---|
| `electra/epoch_processing/pending_deposits/test_apply_pending_deposit.py` | `pending_deposits` | `apply_pending_deposit_incorrect_sig_new_deposit`, `…_incorrect_sig_top_up`, `…_ineffective_deposit_with_bad_fork_version`, `…_key_validate_invalid_decompression`, `…_key_validate_invalid_identity`, `…_key_validate_invalid_not_on_curve`, `…_key_validate_invalid_subgroup`, `…_with_previous_fork_version`, `ineffective_deposit_with_current_fork_version` |
| `electra/epoch_processing/pending_deposits/test_process_pending_deposits.py` | `pending_deposits` | `process_pending_deposits_multiple_for_new_validator` |
| `gloas/block_processing/test_process_builder_deposit_request.py` | `builder_deposit_request` | `…__key_validate_invalid_decompression`, `…_invalid_identity`, `…_invalid_not_on_curve`, `…_invalid_subgroup`, `…__new_builder_invalid_sig`, `…__new_builder_replayed_validator_sig` |
| `gloas/block_processing/test_process_execution_payload_bid.py` | `execution_payload_bid` | `process_execution_payload_bid_invalid_signature` |
| `gloas/epoch_processing/test_process_pending_deposits.py` | `pending_deposits` | `process_pending_deposits__builder_deposit_domain` |
| `gloas/fork_choice/test_deposit_with_reorg.py` | `deposit_with_reorg` | `new_validator_deposit_with_multiple_epoch_transitions` |
| `gloas/light_client/test_single_merkle_proof.py` | `single_merkle_proof` | `execution_block_hash_merkle_proof` |
| `phase0/fast_confirmation/test_is_one_confirmed.py` | `is_one_confirmed` | 8 functions (`compute_committee_weight_between_slots_matches_fork_choice_weight_{across_epoch_boundary,full_epoch,inactive_in_balance_source}`, `is_one_confirmed_fails_recently_activated_validator_voting_in_empty_slot`, `is_one_confirmed_{fails,passes}_with_precise_committee_weight`, `is_one_confirmed_with_empty_slot_and_attester_in_two_consecutive_slots_{1,2}`) |
| `phase0/fast_confirmation/test_previous_epoch.py` | `previous_epoch` | `fcr_previous_epoch_{018,019,020,027,028,029,038,039,040,049,050,051,056,057,058,063,064,065,070,071,072,077,078,079}` |
| `phase0/fast_confirmation/test_reconfirmation.py`, `test_restart_gu.py`, `test_revert_finality.py` | `reconfirmation`, `restart_gu`, `revert_finality` | 1 + 4 + 2 functions |
| `phase0/fork_choice/test_on_block.py`, `test_reorg.py` | `on_block`, `reorg` | `pull_up_on_tick`; `delayed_justification_current_epoch`, `include_votes_another_empty_chain_{with,without}_enough_ffg_votes_current_epoch`, `simple_attempted_reorg_delayed_justification_current_epoch`, `simple_attempted_reorg_without_enough_ffg_votes` |

`is_post_pq` branches: removed from `electra/block_processing/test_process_consolidation_request.py` (`incorrect_same_source_target`, `switch_to_compounding_source_compounding_withdrawal_credential` no longer call `spec.set_max_effective_balance(…, spec.MAX_EFFECTIVE_BALANCE_PQ)`); added to `gloas/block_processing/test_process_parent_execution_payload.py` (`…__full_parent_with_execution_requests` adds the BLS-named `ConsolidationRequest` only `if not is_post_pq(spec)`), `gloas/block_processing/test_process_builder_deposit_request.py` (`…__new_builder_pubkey_is_validator` asserts `xmss_pubkeys[0]`), `phase0/networking/test_gossip_attester_slashing.py` (`…__reject_unsorted_indices_1/_2` expect reason `"indexed attestation 1 indices are not sorted and unique"` / `"indexed attestation 2 …"` at pq) and `phase0/unittests/validator/test_validator_unittest.py`.

Changes that also alter **Gloas** vectors: `gossip_execution_payload_bid__reject_invalid_signature` and `gossip_proposer_preferences__reject_invalid_signature` gained `@always_bls` (`meta.yaml: bls_setting: 1`); `gossip_execution_payload_envelope__reject_builder_index_mismatch` now sets `builder_index = spec.BuilderIndex(0 if bid_builder_index != 0 else 1)` and re-signs; `gossip_proposer_preferences__ignore_far_future_slot` builds with `valid_signature=False`; `gossip_beacon_block__valid_max_attestations` and `gloas/fork_choice/test_filter_node_tree_variants.py` use `get_max_attestations(spec)` (`MAX_ATTESTATIONS_PQ` at pq) instead of `spec.MAX_ATTESTATIONS_ELECTRA`. All other diffs under `capella|electra|fulu|gloas|phase0` are mechanical (`get_validators/get_balances/get_builders(spec, state)`, `get_balance(spec, state, i)`, `get_request_pubkey`, `get_pubkey_from_request`, `get_deposit_pubkey`, `get_placeholder_deposit_signature`).

### 7.4 Steps and files of the new / changed handlers

Every case directory also has `manifest.yaml` and `config.yaml`. `meta.yaml` appears only with `@always_bls` / `@never_bls` (`bls_setting`) or a `"meta"` yield.

| handler | call | files |
|---|---|---|
| `epoch_processing/attesting_set_update` | `process_attesting_set_update(state)` through `run_epoch_processing_with` | `pre_epoch.ssz_snappy`, `pre.ssz_snappy`, `post.ssz_snappy`, `post_epoch.ssz_snappy`; no `meta.yaml`. Same four files for the new pq cases of `justification_and_finalization`, `rewards_and_penalties`, `pending_deposits`, `proposer_lookahead` (states are mutated before the helper starts, so `pre_epoch`/`post_epoch` are present) |
| `operations/builder_deposit_request` (pq cases) | `spec.process_builder_deposit_request(state, request)` | `pre.ssz_snappy`, `builder_deposit_request.ssz_snappy`, `post.ssz_snappy`. Request: `BuilderDepositRequest(pubkey=spec.XMSS_DEPOSIT_PREFIX + pubkey, withdrawal_credentials=spec.BUILDER_WITHDRAWAL_PREFIX + b"\x00" * 11 + address, amount=spec.MIN_DEPOSIT_AMOUNT, signature=spec.BLSSignature())`. The function never raises in these cases, `post` is always present |
| `operations/voluntary_exit_request` | `spec.process_voluntary_exit_request(state, r)` | `pre`, `voluntary_exit_request.ssz_snappy`, `post` (always present); `VoluntaryExitRequest(pubkey=xmss_pubkeys[i])` (36 bytes) |
| `operations/withdrawal_request` (pq) | `spec.process_withdrawal_request(state, r)` | `pre`, `withdrawal_request.ssz_snappy`, `post`; `validator_pubkey = spec.XMSS_DEPOSIT_PREFIX + state.validators[i].pubkey` |
| `operations/attestation` | `spec.process_attestation(state, attestation, parent_slot)` | `pre`, `attestation.ssz_snappy`, `post` (absent if invalid), `meta.yaml: parent_slot` (+ `bls_setting: 1` on the 6 `@always_bls` cases of the pq file: `signatures_in_index_order_*`, `invalid_signatures_*`, `invalid_signature_of_legacy_key_attester`) |
| `fork/fork` | `upgrade_to_pq(pre)` | `pre.ssz_snappy` is a **Heze** `BeaconState` (`@with_phases(phases=[HEZE], other_phases=[PQ])`), `post.ssz_snappy` a pq state, `meta.yaml: {fork: pq}`; `config.yaml` carries `CORE_SIZE` for the 11 cases decorated `@_with_config_overrides_emit({"CORE_SIZE": CAP}, emitted_fork=PQ)` (10 of 12 in `test_pq_fork_attesting_set.py` with `CAP = 32`, 1 of 6 in `test_pq_fork_merge.py`) |
| `transition/core` | unchanged format | `ForkMeta(pre_fork_name=HEZE, post_fork_name=PQ, fork_epoch=2)`; each test only sets `{"PQ_FORK_EPOCH": fork_epoch}` through `spec_with_config_overrides` |

### 7.5 Test-format changes

`tests/formats/` has exactly one diff: `tests/formats/ssz_static/core.md` (the "Limit suite" section, plus the intro now naming the over-limit cases as the one invalid-encoding exception).

**`ssz_limit` suite** — implemented by `_template_ssz_limit_tests` / `_get_spec_bounded_lists` in `T/phase0/ssz_static/test_ssz_static.py` (the file's only removals are an import line):

- Applies to every fork in `TESTGEN_FORKS` whose spec module has a class with `issubclass(…, ProgressiveList | ProgressiveBitList)` and `LIMIT is not None`: that is Gloas, Heze and pq, not only pq. Generated for both `MINIMAL` and `MAINNET`.
- Excluded: lists whose encoding at `LIMIT + 1` default elements exceeds `MAX_LIMIT_CASE_BYTES = 16 * 1024 * 1024`. Only direct container fields count (`_is_bounded_list(field.annotation)`); `ByteList` types such as `XMSSSignatures` are not covered.
- Standalone list: runner `ssz_static`, handler = list type name, suite `ssz_limit`, cases `at_limit`, `over_limit`. Container field: handler = container name, cases `<field>_at_limit`, `<field>_over_limit`, other fields default.
- `at_limit`: `meta.yaml` (`valid: true`), `serialized.ssz_snappy`, `roots.yaml` (`root`), **no `value.yaml`**. `over_limit`: `meta.yaml` (`valid: false`), `serialized.ssz_snappy` only. Elements are defaults (`[ssz_type.ELEMENT_TYPE()] * count`, `[False] * count` for bit lists).
- Which types at pq (derived statically from the spec markdown and `deprecate_containers` of `pysetup/spec_builders/pq.py`, not by running the generator). Standalone handlers (22): `AggregationBits`, `Attestations` (`MAX_ATTESTATIONS_PQ` = 16), `AttesterSlashings` (1), `AttestingIndices`, `AttestingSetIndices` (`ATTESTING_SET_LIMIT` = 16384), `BlobKZGCommitments` (4096), `BuilderDepositRequests` (64), `BuilderExitRequests` (16), `BuilderPQRegistrationRequests` (1024), `BuilderPreregistrationRequests` (4), `CellsBitList` (4096), `ConsolidationRequests` (2), `DataColumn` (4096 cells, about 8 MiB), `Deposits` (`LIMIT = 0`: `at_limit` is the empty list, `over_limit` one `Deposit`), `KZGProofs` (4096), `ProposerSlashings` (16), `Transactions` (1048576 empty transactions, about 4 MiB), `ValidatorPQRegistrationRequests` (1024), `ValidatorPreregistrationRequests` (64), `VoluntaryExitRequests` (16), `WithdrawalRequests` (16), `Withdrawals` (4 minimal / 16 mainnet). `AggregationBits` / `AttestingIndices` limit = `MAX_VALIDATORS_PER_COMMITTEE * MAX_COMMITTEES_PER_SLOT` = 8192 minimal / 131072 mainnet.
- Container fields at pq: `Attestation.aggregation_bits`; `IndexedAttestation.attesting_indices`; `BeaconBlockBody.{proposer_slashings, attester_slashings, attestations}`; `ExecutionRequests.{withdrawals, consolidations, builder_deposits, builder_exits, validator_pq_registrations, builder_pq_registrations, validator_preregistrations, builder_preregistrations, voluntary_exits}`; `BeaconState.payload_expected_withdrawals`; `ExecutionPayload.{transactions, withdrawals}`; `ExecutionPayloadBid.blob_kzg_commitments`; `AttestingSet.{core, orbit}`; `DataColumnSidecar.{column, kzg_proofs}`; `PartialDataColumnSidecar.{cells_present_bitmap, partial_column, kzg_proofs}`; `PartialDataColumnPartsMetadata.{available, requests}`.
- Gloas additionally has standalone `BLSToExecutionChanges`, `VoluntaryExits`, `PayloadAttestations` and `BeaconBlockBody.{deposits, voluntary_exits, bls_to_execution_changes, payload_attestations}` (body fields that Heze / pq removed; the first three list types are in `deprecate_containers` of the pq builder), and lacks the Heze/pq request lists.

**`gossip_beacon_attestation`** — `T/pq/networking/test_gossip_beacon_attestation.py` adds `gossip_beacon_attestation__ignore_target_older_than_head_state_holds`, `…__valid_two_epochs_after_head_state`, `…__ignore_two_epochs_back_within_clock_disparity`. All three call `run_validate_gossip(...)` directly and end with `yield "post", None`: they yield no `topic`, `state`, `blocks` or `messages`, so they produce no vector data and there is no format change. They pin pyspec behaviour only: reasons `"attestation epoch is not current or previous epoch"` (target two epochs behind after 3 epochs) and `"attestation epoch is older than the head state's previous epoch"` (target = current − 2, checked at offsets `0` and `MAXIMUM_GOSSIP_CLOCK_DISPARITY` into the epoch), and `"valid"` for an attestation whose target is two epochs past the head state. The vector-producing tests remain those of `T/phase0/networking/test_gossip_beacon_attestation.py` (no diff; `@with_all_phases`): `meta.yaml` with `topic: beacon_attestation`, `blocks`, `messages` entries `{subnet_id, current_time_ms, message, expected}`, plus `state.ssz_snappy` and one file per block / message. At pq the message is a `SingleAttestation` whose `signature` is one `XMSSSignature` (`to_single_attestation`).

### 7.6 How a test state is built at pq

**Keys** (`T/helpers/keys.py`):

- `privkeys = [i + 1 for i in range(32 * 256 + 1)]`, `builder_privkeys = [2**15 + i + 1 for i in range(256)]`, BLS `pubkeys` / `builder_pubkeys` as before.
- `xmss_pubkeys.bin`: 32768 → 36864 bytes = 1024 keys × `xmss.PUBKEY_SIZE` (32 → 36), concatenated without header. `xmss_pubkeys[i]` is the XMSS key of `privkeys[i]`. Written by `scripts/gen_xmss_pubkeys.py` (no diff): `for seed in range(1, XMSS_KEY_COUNT + 1): f.write(xmss.SkToPk(seed))`, `XMSS_KEY_COUNT = 1024`. At NEW `SkToPk` returns the key of the **pruned** test key (7.7), so these are not the public keys of the full `2**32`-leaf keys of the same seeds. All 1024 are distinct; first key `7f8abc18ba616720b335e230cdc0f6c5610c5a4e7035c8023432693c29383b153524f149`.
- `xmss_builder_pubkeys = xmss_pubkeys[512:768]`; `xmss_privkey_of_builder_privkey = dict(zip(builder_privkeys, privkeys[512:768]))`, so builder `i` signs with XMSS seed `513 + i`.
- New lookups: `pubkey_to_privkey.update(zip(xmss_pubkeys, privkeys))`, `builder_pubkey_to_privkey.update(zip(xmss_builder_pubkeys, builder_privkeys))`, `bls_pubkey_to_xmss_pubkey`.
- New helpers: `get_request_pubkey(spec, pubkey)` (at pq `spec.Bytes48(spec.XMSS_DEPOSIT_PREFIX + xmss_pubkey)`, a known BLS test key is first mapped to its XMSS key, an unknown 48-byte key passes through), `get_pubkey_from_request` (`spec.XMSSPubkey(request_pubkey[12:])`), `get_deposit_pubkey` (`spec.compute_deposit_pubkey`). `XMSS_DEPOSIT_PREFIX` is `Bytes12()` (OLD `Bytes16()`).
- VRF placeholder trees: `VRF_TREE_DEPTH = 31` → `32`, `VRF_SUBTREE_DEPTH = 16`, hash `keccak` (32 bytes) → `vrf_hash(data) = shake_256(data).digest(36)`. Secret of a slot, the same for every validator: `vrf_hash(b"vrf secret" + slot.to_bytes(8, "little"))`. Leaf: `vrf_hash(b"VRF_LEAF" + get_vrf_secret(slot) + slot.to_bytes(8, "little"))` for `slot in range(2**16)`. Upper siblings: `vrf_hash(b"vrf node" + index.to_bytes(8, "little") + height.to_bytes(8, "little"))` for `height in range(16, 32)`. `get_vrf_root(index)` folds `node = vrf_hash(node + sibling)` from the subtree root. `get_vrf_proof(index, slot)` = `(secret, 16 subtree siblings, 16 upper siblings)` = 33 × 36 bytes (OLD 32 × 32). `apply_randao_reveal` sets `block.body.randao_reveal = spec.VRFProof(data=get_vrf_proof(proposer_index, block.slot))`.

**Mock validator / builder** (`T/helpers/genesis.py`):

```python
validator = spec.Validator(
    pubkey=xmss_pubkeys[i] if is_post_pq(spec) else active_pubkey,
    withdrawal_credentials=withdrawal_credentials, ...)
if is_post_pq(spec):
    validator.vrf_root = get_vrf_root(i)
```

- `withdrawal_credentials` unchanged: `spec.COMPOUNDING_WITHDRAWAL_PREFIX + b"\x00" * 11 + spec.sha256(withdrawal_pubkey)[12:]` if `balance > spec.MIN_ACTIVATION_BALANCE`, else `spec.BLS_WITHDRAWAL_PREFIX + spec.sha256(withdrawal_pubkey)[1:]`, with the BLS key `withdrawal_pubkey = pubkeys[((32 * 256) - 1 - i) % len(pubkeys)]`. The default state (`SLOTS_PER_EPOCH * 8` validators of `MAX_EFFECTIVE_BALANCE`: 64 minimal, 256 mainnet) therefore has `0x00` credentials.
- All four epochs `FAR_FUTURE_EPOCH`, then `activation_eligibility_epoch = activation_epoch = GENESIS_EPOCH` when `effective_balance >= activation_threshold`. `xmss_pubkeys[i]` raises for `i >= 1024` (OLD skipped registration beyond 1024).
- `spec.Builder(pubkey=xmss_builder_pubkeys[i] if is_post_pq(spec) else builder_pubkeys[i], execution_address=spec.ExecutionAddress(spec.sha256(builder_pubkeys[i])[12:]), balance=balance, deposit_epoch=0, withdrawable_epoch=spec.FAR_FUTURE_EPOCH)`: the address is still derived from the BLS builder key; `balance = 2 * spec.MIN_DEPOSIT_AMOUNT`; `builder_count=8`.
- OLD instead kept BLS keys in `Validator.pubkey` / `Builder.pubkey` and filled `state.validator_pq_registrations` (`ValidatorPQRegistration(validator_index=i, pq_data=xmss_pubkeys[i] + get_vrf_root(i))`) and `state.builder_pq_registrations`. Both lists no longer exist in the pq `BeaconState`.

**pq fields of the genesis state**:

```python
core = [index for index, validator in enumerate(state.validators)
        if validator.activation_epoch == spec.GENESIS_EPOCH]
for epoch in (spec.GENESIS_EPOCH, spec.GENESIS_EPOCH + 1):
    state.attesting_sets[epoch % spec.ATTESTING_SET_EPOCHS] = spec.AttestingSet(epoch=epoch, core=core)
```

- Every genesis-active validator is core for epochs 0 and 1, in index order, regardless of `CORE_SIZE` (tests with a smaller `CORE_SIZE` trim with `remove_from_attesting_sets`). `orbit` empty, `orbit_candidate_count = 0`. `attesting_sets[2]` stays the default `AttestingSet()` (its `epoch` is 0, so `get_attesting_set(state, 2)` asserts). `core_entry_balance`, `validator_preregistrations`, `builder_preregistrations` stay default. OLD: `state.attester_records` with `AttesterRecord(validator_index=index, attester_activation_epoch=GENESIS_EPOCH, attester_exit_epoch=FAR_FUTURE_EPOCH)`.
- This runs before `state.genesis_validators_root = spec.hash_tree_root(state.validators)`. No sync committees at pq (`if is_post_altair(spec) and not is_post_pq(spec)`).
- `state.ptc_window = initialize_ptc_window(spec, state)` (`T/helpers/gloas/state.py`, no diff): `SLOTS_PER_EPOCH` committees of `get_ptc_size(spec)` = `PTC_SIZE_PQ` zeros (8 minimal, 32 mainnet), then `spec.compute_ptc(state, slot)` for every slot of epochs `0 .. MIN_SEED_LOOKAHEAD`.
- `state.proposer_lookahead = initialize_proposer_lookahead(spec, state)` (no diff), set last: `spec.get_beacon_proposer_indices(state, epoch)` for epochs `0 .. MIN_SEED_LOOKAHEAD`.

**Helpers** — new `T/helpers/registry.py` (plain accessors: `get_validators`, `get_builders`, `get_balances`, `set_balances`, `append_validator`, `append_builder`, `set_validators`, `set_builders`; `get_balance` is now `get_balance(spec, state, index)`). New `T/helpers/pq/attesting_set.py` replaces `T/helpers/pq/reserve.py`:

- Gone: `get_attester_activation_epoch`, `get_attester_exit_epoch`, `remove_attester_record`, `set_attester_record`, `move_to_reserve`, `free_places`, `add_entrant`, `finalize_entry`.
- New: `NO_ORBIT = {"ORBIT_SIZE": 0}`, `advance_past_shard_committee_period` (bumps `state.slot` by `SHARD_COMMITTEE_PERIOD` epochs and rewrites the sets for `epoch - 1, epoch, epoch + 1` with the old core / orbit / `orbit_candidate_count`), `get_core`, `is_outside_core`, `get_outside_core`, `remove_from_attesting_sets`, `move_outside_attesting_set(spec, state, index, registered=True)` (compounding credentials `COMPOUNDING_WITHDRAWAL_PREFIX + b"\x00" * 11 + b"\x22" * 20`, removed from all sets; `registered=False` sets `pubkey = spec.compute_legacy_xmss_pubkey(pubkeys[index])`, `vrf_root = spec.compute_legacy_vrf_root(pubkeys[index])`).
- Kept: `set_fork_in_past`, `set_previous_participation`, `prepare_xmss_deposit` (signature `get_vrf_root(key_index) + b"\x00" * 60`, was `* 64`).
- `T/helpers/deposits.py`: at pq `build_deposit_data` returns `build_pq_deposit_data`: `spec.DepositData(pubkey=get_request_pubkey(spec, pubkey), withdrawal_credentials=…, amount=amount, signature=spec.Bytes96(vrf_root + bytes(60)))`, never BLS-signed; `get_placeholder_deposit_signature` is `spec.Bytes96()` at pq.
- `T/helpers/builders.py`: default builder pubkey `builder_index.to_bytes(pubkey_length, "little")` with `pubkey_length = len(state.builders[builder_index].pubkey)`.
- `T/helpers/builder_deposit_requests.py`: a new builder named by a legacy (BLS) key is expected withdrawable at `spec.get_current_epoch(state) + spec.config.MIN_BUILDER_WITHDRAWABILITY_DELAY` instead of `FAR_FUTURE_EPOCH`.
- `T/helpers/attestations.py`: new `get_attestation_subnet_count` (`ATTESTATION_SUBNET_COUNT_PQ`), `get_subnets_per_node` (`SUBNETS_PER_NODE_PQ`); `get_max_attestations` and `FCRTest.max_attestations` return `spec.MAX_ATTESTATIONS_PQ`.
- `T/helpers/pq/fork.py` `run_fork_test`: `builders`, `builder_pending_payments`, `builder_pending_withdrawals`, `pending_deposits` left the stable-field list; `post_validator.pubkey == registered[index][:36]`, `vrf_root == registered[index][36:]`, else the legacy derivations; unregistered validators get `exit_epoch == min(pre.exit_epoch, fork_epoch)` and `withdrawable_epoch == min(pre.withdrawable_epoch, fork_epoch + UNREGISTERED_VALIDATOR_WITHDRAWABILITY_DELAY)` (unchanged if slashed); core of `fork_epoch` and `fork_epoch + 1` = top `CORE_SIZE` registered active validators by `(-effective_balance, core_tie_rank, index)`, stored sorted by index; `orbit_candidate_count == len(others)`, `len(orbit) == min(len(others), ORBIT_SIZE)`; exit queue now carried (`earliest_exit_epoch`, `exit_balance_to_consume` equal to pre); PTC committees truncated to `PTC_SIZE_PQ`. `core_tie_rank` = first 8 bytes, little-endian, of `sha256(get_seed(state, epoch, DOMAIN_ORBIT) + index.to_bytes(8, "little"))`.

**Signing in tests** (`T/helpers/signatures.py`, no diff): `sign(spec, privkey, signing_root)` returns `spec.XMSSSignature(xmss.Sign(get_xmss_privkey(privkey), XMSS_TEST_LEAF_INDEX, signing_root))` with `XMSS_TEST_LEAF_INDEX = 2**15`: every test message (blocks, attestations, bids, envelopes, payload attestation messages, slashing headers) is signed at leaf 32768. `signing_root` is now 36 bytes (`compute_signing_root` returns `Bytes36(signing_root + Bytes4())`). Attestations: `sign_attestation` takes `participants = sorted(spec.get_attesting_indices(state, attestation))`, one signature per attester with `privkeys[validator_index]`, concatenated: `spec.XMSSSignatures(data=b"".join(…))`. Unsigned: `b"\x00" * spec.XMSS_SIGNATURE_SIZE * participant_count`. `compute_on_chain_aggregate` re-orders per-committee signatures by validator index. Invalid signature: `spec.XMSSSignature(b"\xff" * spec.XMSS_SIGNATURE_SIZE)`.

**Crypto switch** (`T/context.py`, no diff): no new metadata key. `bls_switch` sets both `bls.bls_active` and `xmss.xmss_active` (default `True`); `always_bls` → `meta.yaml: bls_setting: 1`, `never_bls` → `bls_setting: 2`. With XMSS off: `Sign` returns `STUB_SIGNATURE = b"\x11" * 1894`, `Verify` returns `True`, `SkToPk` returns `StubPk`, `LeafIndex` returns `2**32 - 1`.

### 7.7 `utils/xmss.py`, `utils/test_xmss.py`, `utils/xmss_kat.json`, `utils/ssz/bytes.py`

| item | OLD | NEW |
|---|---|---|
| `PUBKEY_SIZE` | `32` | `36` |
| `SIGNATURE_SIZE` | `2404` | `1894` (= `XMSS_SIGNATURE_SIZE`) |
| `SEED_SIZE` | `32` | `32` |
| `STUB_SIGNATURE` | `b"\x11" * 2404` | `b"\x11" * 1894` |
| import | `from hashlib import sha256` | `from hashlib import shake_256` |
| `_secret_key(seed)` (`@lru_cache(maxsize=256)`) | `leanpq.XmssSecretKey.from_seed(seed)` | `leanpq.XmssSecretKey.from_seed_pruned(seed, TEST_KEY_FIRST_LEAF, last_leaf)`, `last_leaf = TEST_KEY_FIRST_LEAF + TEST_KEY_LEAVES - 1` |
| new constants | — | `TEST_KEY_FIRST_LEAF = 2**15 - 2**9` (32256), `TEST_KEY_LEAVES = 2**10`; signable leaves 32256..33279 |
| `StubPk(SK)` | `sha256(b"XMSS stub pubkey" + _sk_to_seed(SK)).digest()` | `shake_256(b"XMSS stub pubkey" + _sk_to_seed(SK)).digest(PUBKEY_SIZE)` |

Unchanged functions: `only_with_xmss(alt_return=None)`; `_sk_to_seed(SK)` (`SK.to_bytes(SEED_SIZE, "big")` for an int, `bytes(SK)` otherwise: the secret key is the 32-byte seed, test seeds are small big-endian integers); `_verify(PK, message, signature)` = `leanpq.xmss_verify(bytes(PK), bytes(message), bytes(signature))`, `False` on `TypeError, ValueError, OverflowError, leanpq.LeanPqError`; `SkToPk(SK)` = `_secret_key(_sk_to_seed(SK)).public_key`; `Sign(SK, leaf_index, message)` = `_secret_key(…).sign(bytes(message), int(leaf_index))` (docstring added: "one of the leaves of a test key"); `LeafIndex(signature)` = `int.from_bytes(bytes(signature)[:4], "little")`; `Verify(PK, message, signature)`. `py_lean_pq` (imported as `leanpq`) calls in total: `XmssSecretKey.from_seed_pruned`, `.public_key`, `.sign`, `xmss_verify`, `LeanPqError`. The spec no longer calls `xmss.LeafIndex`: `XMSS_RESERVED_LEAVES` (`Uint64(2**15)`) and its check in `xmss_verify` were removed, yet comments in `xmss.py` and `signatures.py` still speak of reserved leaves.

`utils/test_xmss.py`: one change, `test_verify_wrong_message` uses `b"\x00" * 36` (was `* 32`). Tests: `test_verify`, `test_verify_wrong_message`, `test_verify_wrong_pubkey` (`xmss.StubPk(1)`), `test_verify_malformed_signature` (`SIGNATURE[:-1]`), `test_inactive_stubs`. The KAT is only verified, never re-signed; `seed` is not read.

`utils/xmss_kat.json` (5 keys, hex strings without `0x`; file 5087 → 4093 bytes, NEW ends with a newline):

| key | OLD | NEW |
|---|---|---|
| `seed` | 32 bytes `000102…1e1f` | 32 bytes `0b30557a9fc4e90e33587da2c7ec11365b80a5caef14395e83a8cdf2173c6186` (byte `i` = `(11 + 37*i) % 256`) |
| `leaf_index` | `1` | `2781052441` (= first 4 signature bytes `197ec3a5`, little-endian) |
| `message` | 32 bytes `2021…3e3f` | 36 bytes `030a11181f262d343b424950575e656c737a81888f969da4abb2b9c0c7ced5dce3eaf1f8` (byte `i` = `(3 + 7*i) % 256`) |
| `pubkey` | 32 bytes `3ae358d0…d622acf0` | 36 bytes `5b62cb84995802a82c180bfddc6a757afc932b531ee762d467c83e257a2bb0797524879e` |
| `signature` | 2404 bytes, starts `01000000` | 1894 bytes, starts `197ec3a5`, ends `62307703860a5fd8` |

`utils/ssz/bytes.py`: removed `Bytes16`, `Bytes64`; added `Bytes12`, `Bytes24`, `Bytes36`, `Bytes72`. `pysetup/md_to_spec.py` adds `"Bytes36"` to `SCALAR_BASE_CLASSES`; the Heze builder imports `Bytes24, Bytes36, Bytes72`, the pq builder `Bytes12` and `shake_256 as shake256_hash`.

### 7.8 What the Lighthouse harness must learn (`/home/daniel/CLionProjects/lighthouse_claude/testing/ef_tests`)

State of the harness: `Handler::run` in `src/handler.rs` skips `ForkName::Heze` entirely and runs `ForkName::Pq` only when the handler directory exists, and `check_all_files_accessed.py` excludes `"tests/.*/pq/.*"` and `"tests/.*/heze/.*"`. Consequence: a removed pq handler fails nothing, and a new pq handler or suite without a Rust runner is silently not run.

Rust runners whose pyspec handler is gone at pq:

| Rust | where | pyspec handler |
|---|---|---|
| `ReserveRewards` (`SinglePassConfig { reserve_rewards: true, .. }`), test `epoch_processing_reserve_rewards` | `src/cases/epoch_processing.rs`, `tests/tests.rs` | `reserve_rewards` |
| `SeatUpdates` (`process_seat_updates`), test `epoch_processing_seat_updates` | same | `seat_updates` |
| `ExitUnseatedEntrants` (`exit_unseated_entrants`), test `epoch_processing_exit_unseated_entrants` | same | `exit_unseated_entrants` |
| `impl Operation<E> for ValidatorPqRegistrationRequest` (`process_validator_pq_registration_request`), test `operations_validator_pq_registration_requests` | `src/cases/operations.rs` | `validator_pq_registration_request` (Heze-only now) |
| `EpochProcessing::is_enabled_for_fork` name list `reserve_rewards`, `seat_updates`, `exit_unseated_entrants`; re-exports `ExitUnseatedEntrants`, `ReserveRewards`, `SeatUpdates` | `src/cases/epoch_processing.rs`, `src/lib.rs` | — |
| `state.update_pq_registration_cache()` calls | `src/cases/epoch_processing.rs`, `src/cases/operations.rs` | tied to the removed `validator_pq_registrations` state field |

pyspec handlers / cases with no Rust counterpart:

- `epoch_processing/attesting_set_update`: needs an `EpochTransition` (`type_name!(…, "attesting_set_update")`), a `#[test]`, and a `pq_enabled` gate.
- `operations/builder_deposit_request` pq cases reuse `impl Operation<E> for BuilderDepositRequest`; they need `process_builder_deposit_request` with `XMSS_DEPOSIT_PREFIX` naming and `state.builder_preregistrations`. `operations_builder_deposit_requests` is `#[cfg(not(feature = "fake_crypto"))]`.
- `ssz_static` new types: `AttestingSet`, `BuilderPreregistration`, `BuilderPreregistrationRequest`. Removed at pq: `AttesterRecord` (`type_name!(AttesterRecord)`, test `attester_record`), `ValidatorPQRegistration` (`ValidatorPqRegistration`, test `validator_pq_registration`), `BuilderPQRegistration` (`BuilderPqRegistration`, test `builder_pq_registration`); the last two remain Heze types but are registered `pq_only()`. `ValidatorPQRegistrationRequest` and `BuilderPQRegistrationRequest` stay at pq with `pq_data` `Bytes72` / `Bytes36`. No type was renamed. Deprecated-container list of the pq builder gained `BuilderPQRegistration`, `BuilderPQRegistrations`, `Syncnets`, `ValidatorPQRegistration`, `ValidatorPQRegistrations`.
- Existing pq `ssz_static` runners whose layout changed: `Validator` (registered for all forks; `pubkey` 48 → 36 bytes plus new `vrf_root`), `Builder` (`gloas_and_later()`; `pubkey` 36 bytes), `BeaconState` (`SszStaticTHCHandler`), `BeaconBlockBodyPq` (`randao_reveal` 33 × `Bytes36`), `ExecutionRequestsPq` (width 9 → 10, order now `validator_preregistrations`, `builder_preregistrations`, `voluntary_exits`), `ValidatorPreregistration(Request)`, `VoluntaryExitRequest` (36-byte keys / roots), and every XMSS-signed type (2404 → 1894).
- Config: cases set `CORE_SIZE` / `ORBIT_SIZE`; `ChainSpec` / `Config` in `consensus/types/src/core/chain_spec.rs` only know `max_active_validators`.
- `src/cases/fork.rs` (`ForkTest`) builds its spec with `fork_name.make_genesis_spec(E::default_spec())` and never calls `load_config`, although 11 pq fork cases depend on the emitted `CORE_SIZE` override (same at OLD with `MAX_ACTIVE_VALIDATORS: 32`, visible in the OLD vector `fork/fork/pyspec_tests/fork_rank_cut_with_ties/config.yaml`). `src/cases/transition.rs`, `src/cases/rewards.rs` and `src/cases/gossip_validation.rs` do not call `load_config` either; the pq transition tests only override `PQ_FORK_EPOCH`, which `TransitionTest` takes from `meta.yaml`.
- Pre-existing gap: `fork_choice/upgrade` has no `ForkChoiceHandler::new("upgrade")` in `tests/tests.rs`.

**`ssz_limit` needs a new case type.** `Handler::run_for_fork` flattens every suite directory under a handler, and `load_from_dir_with_context` in `src/cases/ssz_static.rs` requires `roots.yaml`, `serialized.ssz_snappy` and `value.yaml`. An `at_limit` case has no `value.yaml`, an `over_limit` case neither `roots.yaml` nor `value.yaml`, so `SszStatic`, `SszStaticTHC` and `SszStaticWithSpec` hit `.expect("test should load")` for every container handler that gains the suite. At pq among the registered runners: `AttestationPq`, `IndexedAttestationPq`, `BeaconBlockBodyPq`, `ExecutionRequestsPq`, `BeaconState`, `ExecutionPayloadBid`, plus `AttestingSet` once added. The same applies to Gloas vectors regenerated from NEW (`BeaconBlockBodyGloas`, `ExecutionPayloadGloas`, `ExecutionRequestsGloas`, `DataColumnSidecarGloas`, …). Required: read `meta.yaml: valid` (absent = valid); for `valid: true` decode, compare `tree_hash_root` with `roots.yaml`, re-encode and compare bytes; for `valid: false` assert that decoding fails. The standalone list handlers (`Attestations`, `Transactions`, …) need a `TypeName` and a runner for bare list types, which do not exist.

### 7.9 pq unit tests that pin behaviour (`T/pq/unittests/`, no vectors)

- `test_config_invariants.py`: `spec.config.CORE_SIZE + spec.config.ORBIT_SIZE <= spec.ATTESTING_SET_LIMIT` and `spec.AttestingSetIndices.LIMIT == spec.ATTESTING_SET_LIMIT`; `SYNC_REWARD_WEIGHT == 0`, flag weights + `PROPOSER_WEIGHT` == `WEIGHT_DENOMINATOR` == 64, proposer denominator `(64 - 8) * 64 // 8 == 448`.
- `test_xmss_leaf_counter.py`: `spec.XMSSLeafCounter(next_leaf_index=spec.XMSS_KEY_LEAVES - 1)`; `get_next_xmss_leaf_index` returns the last leaf and advances to `XMSS_KEY_LEAVES` (`2**32`), a further call asserts. Replaces `test_xmss_reserved_leaves.py`.
- `test_exited_builder_withdrawals.py`: a builder with `withdrawable_epoch = current_epoch` and `MAX_WITHDRAWALS_PER_PAYLOAD + 2` pending withdrawals of `balance // (2 * queued)` each is paid exactly `balance` over repeated `process_withdrawals`; the builder sweep does not run while the queue fills the payload.
- `test_weak_subjectivity.py`: `compute_weak_subjectivity_period(state) == MIN_VALIDATOR_WITHDRAWABILITY_DELAY + SAFETY_DECAY * core_total // (2 * delta * 100)` with `delta = get_exit_churn_limit + get_activation_churn_limit // 3 + get_consolidation_churn_limit + get_core_entry_churn_limit`; the total is the core's stake, not core + orbit. Numeric case (minimal, `CHURN_LIMIT_QUOTIENT_GLOAS: 32768`, `CONSOLIDATION_CHURN_LIMIT_QUOTIENT: 512`): 32 core validators at 8192 ETH, 32 orbit at 32 ETH → exit 64 ETH, activation 64 ETH, consolidation 514 ETH, core entry 257 ETH (half the consolidation churn).
- `test_fork_choice_indices.py`: `get_fork_choice_indices(state) == set(CORE_J)` (core of the state's epoch only). Core-only also for `get_attestation_score`, `calculate_committee_fraction(state, 40) == total_core // SLOTS_PER_EPOCH * 40 // 100`, `get_current_target_score`, `compute_honest_ffg_support_for_current_target` (`max(0, score - weight_so_far // 100 * threshold) + (total - weight_so_far) // 100 * (100 - threshold)` over core stake), `will_current_target_be_justified`, `will_no_conflicting_checkpoint_be_justified`, `is_head_weak` (threshold `core_balance // SLOTS_PER_EPOCH * 20 // 100`; an orbit equivocator adds nothing), `get_node_support_between_slots`, `compute_committee_weight_between_slots` (a full epoch = core stake), `get_equivocation_score`.
- `test_max_effective_balance.py`: stored caps of 32, 2047, 2048 ETH all read as 2048 ETH; `test_switch_request_from_compounding_ignored`: `not spec.is_valid_switch_to_compounding_request(state, request)` and the state is unchanged. `add_validator_to_registry` takes `(state, pubkey, vrf_root, withdrawal_credentials, amount)`.
- `test_block_attestations.py`: patches `MAX_ATTESTATIONS_PQ` (was `MAX_ATTESTATIONS_ELECTRA`). `test_vrf_proof.py`: `spec.Bytes36(b"\x01" * 36)`. Serialization round trips: request type bytes `b"\x07"` (validator preregistration: 36 + 32 + 36 bytes) and `b"\x09"` (voluntary exit: 36 bytes).
- From the epoch / operations tests: orbit flag deltas are `delta * orbit_candidate_count // len(orbit)` (multiply before dividing; 8/3 in the leak test), inactivity penalties unscaled (`effective_balance * (score + 4) // (4 * 2**24)`); core flag weights `(15, 27, 14)` of 64; the proposer reward numerator uses `base_reward * orbit_candidate_count` for an orbit attester, denominator `(64 - 8) * 64 // 8`; core entry churn = half the consolidation churn; `state.core_entry_balance` accumulates one churn per update and resets to 0 on entry.

### 7.10 Not determinable from the test sources alone

- The exact `ssz_static` handler set and `ssz_limit` case list at pq / Gloas (7.5) are derived
  statically; the generator was not run.
- The KAT: resolved outside the pyspec, see section 2.3. It is leanVM's
  `crates/lean_xmss/tests/lean_xmss/known_answer.hex`; its public key has the full-range public
  parameter of the seed but a root over a made-up tree level, so it is verify-only. Its
  `leaf_index` 2781052441 lies outside the pruned test-key range 32,256..=33,279, so `xmss.Sign`
  cannot reproduce it either.
- The internal layout of a leanXMSS public key / signature is in section 2.1 (from the leanVM
  sources), not in the consensus-specs repository.
- Why the fast-confirmation / fork-choice cases of 7.3 were excluded from PQ is not stated in the
  diff. A plausible reading (not verified): they assert weights over all active validators or use
  activations mid-test, which the core-only weights and the entry budget change.
## 8. Unchanged but worth confirming

Things an implementer might assume changed with the rework, and did not (checked in the diff):

**Layouts and types**

- `BeaconBlockBody`: `active_fields(width=13, gaps=(1, 6, 7, 8, 9, 11))`, same seven fields.
- `BeaconState` indices 0..45 and index 48 (`validator_preregistrations`); gaps 8, 9, 10, 22, 23, 28.
- `Attestation` (`width=4`), `IndexedAttestation` (`width=3`), `SingleAttestation`,
  `PayloadAttestationMessage`, `Signed*` containers: same fields; `XMSSSignatures` limit formula
  `MAX_VALIDATORS_PER_COMMITTEE * MAX_COMMITTEES_PER_SLOT * XMSS_SIGNATURE_SIZE`.
- `ExecutionRequests` still contains `validator_pq_registrations` (5) and `builder_pq_registrations`
  (6), and `get_execution_requests_list` / `get_execution_requests` still encode/parse types
  `0x05` and `0x06`, although no PQ handler processes them.
- Request type bytes `0x07` (validator preregistration) and `0x09` (voluntary exit).
- The Heze state layout and `presets/*/heze.yaml`.

**Values**

- `MAX_ATTESTATION_SIGNATURES_PER_BLOCK` (mainnet 1024, minimal 128), although the attesting set
  shrank from 16,384 to 8,192.
- `MAX_EFFECTIVE_BALANCE_PQ` = 8,192 ETH; `compute_balance_weighted_selection` threshold on it.
- `PTC_SIZE_PQ` in **minimal** (8). Only mainnet went 128 → 32.
- `UNREGISTERED_VALIDATOR_WITHDRAWABILITY_DELAY` (16,384) still exists and is still used at the
  upgrade.
- `PREREGISTRATION_EXPIRY_EPOCHS`, `MAX_VOLUNTARY_EXIT_REQUESTS_PER_PAYLOAD`,
  `MAX_VALIDATOR_PREREGISTRATION_REQUESTS_PER_PAYLOAD`.
- `PQ_FORK_VERSION` / `PQ_FORK_EPOCH`.
- `ATTESTATION_SUBNET_COUNT` (64) is still the bit length of `Attnets`; only the count used for
  subnet computation changed.
- XMSS and VRF seeds are still 32 bytes.

**State transition**

- `is_active_validator`, `is_slashable_validator`, `slash_validator`: unchanged. A validator outside
  the attesting set is active, proposes, can be slashed.
- `get_eligible_validator_indices`: text identical (its input changed).
- `get_attestation_signature_count` and the assertion at the top of `process_operations`.
- `process_randao`: `mix = sha256(prev_randao + body.randao_reveal[0] + DOMAIN_RANDAO)`; the proof is
  checked for `get_beacon_proposer_index(state)` at `state.slot`; leaf index = slot.
- `process_execution_payload_bid`: identical (self-build: `amount == 0` and
  `signed_bid.signature == XMSSSignature()`).
- `process_voluntary_exit_request`: same four conditions; only the lookup changed.
- `process_preregistration_expiry`: same criterion
  (`compute_epoch_at_slot(state.latest_execution_payload_bid.slot) < expiry_epoch`).
- `process_parent_execution_payload`: same structure; a pre-fork full parent is still checked
  against the Heze `ExecutionRequests` root.
- Inactivity penalties are **not** scaled for the orbit; `process_slashings` is the inherited
  function.
- Signing domains of every message (`DOMAIN_BEACON_PROPOSER`, `DOMAIN_BEACON_ATTESTER` with the
  target epoch, `DOMAIN_PTC_ATTESTER`, `DOMAIN_BEACON_BUILDER`, `DOMAIN_PROPOSER_PREFERENCES`).
- Sync committees, `BLSToExecutionChange`, block-level voluntary exits and payload attestations in
  blocks stay removed; no aggregation.
- The upgrade still recomputes the proposer lookahead and truncates the PTC window; the
  consolidation queue is still carried (only the exit queue treatment changed).

**Fork choice**

- The whole upgrade machinery: `Store.pre_upgrade_block_states`, `upgrade_store_states`,
  `upgrade_state_for_fork_choice`, `update_checkpoints` storing the justified checkpoint state,
  `store_target_checkpoint_state`, `validate_on_attestation` rejecting `target.epoch < PQ_FORK_EPOCH`.
- `has_payload_vote_margin` (`score > len(votes) * PROPOSER_SCORE_BOOST // 100`) and its use in
  `should_extend_payload`.
- PTC thresholds from the length of the vote list (now defined in Gloas).
- `on_payload_attestation_message`: wire only, current slot only.
- PTC membership and PTC votes are not restricted to the core: `compute_ptc` draws from the slot's
  committees (core + orbit) by balance.

**Networking and validator**

- The set of removed topics; `beacon_block`'s signature-count `[REJECT]`; the `proposer_preferences`
  `[IGNORE]` for the upgrade epoch; `attester_slashing`'s count `[REJECT]` and the
  `MAX_ATTESTATION_SIGNATURES_PER_BLOCK // 2` split rule.
- `SingleAttestation` is still what is gossiped, still carries `committee_index`, and committees
  still exist (`get_beacon_committee`, `CommitteeBits`), now over core + orbit.
- Signature helper signatures `(privkey: Bytes32, leaf_index: Uint64)`.
- The leaf index is still the first 4 bytes (little-endian) of a signature, though the spec no
  longer reads it.
- No new gossip topic or API object was added for preregistrations or exits: they arrive only as
  execution requests.
## 9. Proposed work breakdown

Four sequential tasks. Each ends with `cargo check --release --workspace --all-targets` and
`make lint`, plus the listed spec-test runners on freshly generated minimal vectors (PQ_TODO,
"Spec test vectors": regenerate from `fc4c91a`, the old `tests/minimal/pq` vectors are all
invalid because every container with a key or signature changed size).

### Task 1: crypto, types, constants (no behaviour yet)

Goal: the tree compiles with the new shapes and `ssz_static` passes.

- `Cargo.toml` (root): `lean_xmss` rev → `c61a17c4349fc810cb3715cf6d7ae71a871da365`; `Cargo.lock`.
- `crypto/xmss/src/{lib.rs,lean.rs,fake.rs}`, `crypto/xmss/benches/benchmark.rs`: sizes 36 / 1894 /
  36; pruned keys (`from_seed_pruned(seed, first..=last)`, `leaf_indices`), sign-outside-range
  error, new cache format, removal of `prepare*` / `SUBTREE_LEAVES` / `public_parameter`; KAT as a
  verify-only test plus fresh pruned-key vectors (section 2.3).
- `consensus/types/src/core/{consts.rs,chain_spec.rs,eth_spec.rs,preset.rs}`,
  `consensus/types/presets/{mainnet,minimal}/pq.yaml`, `consensus/types/configs/{mainnet,minimal}.yaml`:
  everything in section 3 (incl. `DOMAIN_ORBIT`, fork-dependent participation weights,
  `ATTESTATION_SUBNET_COUNT_PQ`, `SUBNETS_PER_NODE_PQ`).
- `consensus/types/src/pq/`: `vrf.rs` (36-byte nodes, depth 32, SHAKE256, batched secrets),
  `signatures.rs` (36-byte message, no reserved-leaf check), `registration.rs` (`Bytes72`/`Bytes36`,
  prefixes 12 and 24, legacy derivations, `compute_deposit_pubkey`, `compute_deposit_vrf_root`),
  `preregistration.rs` (`VRFRoot`, builder preregistration containers), `voluntary_exit_request.rs`,
  delete `attester_record.rs`, add `AttestingSet` / `AttestingSetIndices` / `AttestingSets`;
  `leaf_schedule.rs` only as far as it stops compiling (its redesign is task 4).
- `consensus/types/src/validator/validator.rs`, `consensus/types/src/builder/builder.rs`: PQ shapes
  (`pubkey: XMSSPubkey`, `vrf_root`); this ripples into the pubkey cache
  (`types/src/state/pubkey_cache.rs`), `BeaconState` accessors and every `validator.pubkey` user on
  the PQ path. Decide early how to represent it (superstruct variant vs. a key enum).
- `consensus/types/src/state/beacon_state.rs`: PQ layout (section 4.2), remove
  `validator_pq_registrations`, `builder_pq_registrations`, `attester_records`,
  `pq_registration_cache` (`state/pq_registration_cache.rs`).
- `consensus/types/src/execution/execution_requests.rs` (+ `signed_execution_payload_envelope.rs`,
  `block/beacon_block_body.rs`): `ExecutionRequestsPq` field order and `builder_preregistrations`;
  `Attestations` limit 16 in the PQ body.
- `testing/ef_tests` (section 7.8): `ssz_static` runners for `AttestingSet`,
  `BuilderPreregistration`, `BuilderPreregistrationRequest`; drop `AttesterRecord`,
  `ValidatorPqRegistration`, `BuilderPqRegistration` from the pq-only list; `Validator` and
  `Builder` need a pq shape in the runner; a new case type for the `ssz_limit` suite
  (`meta.yaml: valid`, no `value.yaml`), without which every container handler that gains the
  suite fails at load ("test should load"), for Gloas vectors regenerated from the new revision as
  well; `CORE_SIZE` / `ORBIT_SIZE` in `Config`.

Acceptance: `ssz_static` for fork `pq` (with `fake_crypto`, as today), including the `ssz_limit`
suite if the harness learns it in this task; `cargo nextest run -p xmss`; the VRF unit tests in
`consensus/types`.

### Task 2: state transition

- `consensus/state_processing/src/per_block_processing/{pq.rs,process_operations.rs,xmss_signature_sets.rs,withdrawals.rs,verify_attester_slashing.rs}`:
  keys from the registry; deposit, builder deposit/exit, withdrawal and consolidation requests
  keyed by XMSS keys with the legacy rules; builder preregistrations; no registration requests;
  `get_attester_base_reward` in the proposer reward; the pre-fork requests root helper; remove the
  effective-balance-cap sweep.
- `consensus/state_processing/src/per_epoch_processing/{single_pass.rs,pq.rs,registry_updates.rs,altair/justification_and_finalization.rs}`,
  `common/update_progressive_balances_cache.rs`, `epoch_cache.rs`: core-only justification,
  modified flag deltas with orbit scaling, activations back, no reserve rewards / seats /
  frozen balances, `process_attesting_set_update` (and its ordering constraint, section 5.1.8),
  new `apply_pending_deposit`, builder preregistration expiry.
- `consensus/types/src/state/{beacon_state.rs,committee_cache.rs,progressive_balances_cache.rs}`:
  `get_active_validator_indices` / committees / `total_active_balance` from `attesting_sets`;
  `get_total_active_stake`, `get_total_core_balance`; proposer candidates = all active unslashed.
- `consensus/state_processing/src/{genesis.rs,upgrade/pq.rs}`, `beacon_node/genesis/src/{pq.rs,interop.rs}`:
  a PQ genesis writes keys into the registry and runs `initialize_attesting_sets`; the upgrade as
  in 5.2 if a real Heze is in scope.
- `consensus/types/src/state/beacon_state.rs::compute_weak_subjectivity_period`: PQ arm.

- `testing/ef_tests/src/cases/{epoch_processing.rs,operations.rs}`, `tests/tests.rs`, `src/lib.rs`:
  remove `ReserveRewards`, `SeatUpdates`, `ExitUnseatedEntrants`, the pq
  `ValidatorPqRegistrationRequest` operation and the `update_pq_registration_cache()` calls; add an
  `EpochTransition` named `attesting_set_update`; the pq cases of `builder_deposit_request`,
  `justification_and_finalization`, `rewards_and_penalties` run through existing handlers.
  `src/cases/{fork.rs,transition.rs,rewards.rs}` do not read the case `config.yaml`; the fork cases
  depend on a `CORE_SIZE` override.

Acceptance: `EF_TESTS_FORK=pq` runners `operations_*`, `epoch_processing_*` (incl. the new
`attesting_set_update`), `sanity_*`, `rewards`, `finality` (both `fake_crypto` and real XMSS, as in
PQ_TODO); `fork` and `transition` only with a real Heze. Because the handler skips a pq handler
whose directory is missing and `check_all_files_accessed.py` excludes `tests/.*/pq/.*`, also check
by hand that every directory under `tests/minimal/pq/{operations,epoch_processing}` has a runner.

### Task 3: fork choice, fast confirmation, networking, beacon node

- `consensus/proto_array/src/{justified_balances.rs,proto_array.rs}`, `consensus/fork_choice`:
  core-only balances, `is_head_weak` voter filter.
- `consensus/fast_confirmation/src/{lib.rs,balance_source.rs,slot_assignments.rs}`: core-only,
  committees from the head's ancestor, no whole-epoch shortcut, `get_core_participants_till_now`.
- `beacon_node/beacon_chain/src/{attestation_verification/pq.rs,block_verification.rs,payload_attestation_verification/,payload_envelope_verification/,historical_blocks.rs,single_attestation_pool.rs,block_production/pq.rs,block_production/pq_attestations.rs,attestation_rewards.rs,beacon_block_reward.rs}`:
  keys from the registry, new gossip order for attestations and attester slashings,
  `MAX_ATTESTATIONS_PQ`, envelope check order, backfill structure check, rewards with orbit
  scaling. Everything that asked "is this validator in the attesting set" via `attesting_set()`.
- `beacon_node/operation_pool`: base reward on `get_total_active_stake`, orbit scaling in max cover.
- `beacon_node/lighthouse_network`, `beacon_node/network`: one attestation subnet, always
  subscribed; `MetaData` without `syncnets`, `GetMetaData v4`, ENR without `syncnets`; RPC size
  limits that depend on the signature / proof sizes.
- `beacon_node/http_api`, `common/eth2`: `randao_reveal` is a 1,188-byte `VRFProof`; duties
  (attester duties only for members of the epoch's attesting set); validator objects with a
  36-byte key and `vrf_root`.
- `beacon_node/execution_layer`: request type `0x08`, PQ request ordering.

Acceptance: `fork_choice_*` (real crypto), `fast_confirmation` (`fake_crypto`), the gossip runners
(`gossip_beacon_block`, `gossip_beacon_attestation`, `gossip_attester_slashing`,
`gossip_proposer_slashing`, `gossip_payload_attestation_message`,
`gossip_execution_payload_envelope`, data columns) for fork `pq`; `store_tests::pq_*`; the HTTP API
test `pq_validator_endpoints`.

### Task 4: validator client, genesis tooling, simulation

- `validator_client/{signing_method/src/pq.rs,lighthouse_validator_store/src/{pq.rs,xmss_cache.rs,pq_tests.rs},slashing_protection,validator_services,initialized_validators}`,
  `consensus/types/src/pq/leaf_schedule.rs`: leaf management that works with pruned keys (range in
  the definition/keystore, counter persisted before signing), 36-byte messages, the new XMSS cache
  format, VRF proofs of 1,188 bytes, duties from the attesting set (attest only when in core or
  orbit; propose regardless), one subnet.
- `beacon_node/genesis/src/pq.rs`, `testing/simulator/src/pq_sim.rs`, `lcli` / local testnet
  scripts: interop keys as pruned keys over an agreed range; a genesis where
  `validators > CORE_SIZE` cannot be reached in a small simulation, so exercise the orbit with
  lowered `CORE_SIZE` / `ORBIT_SIZE` config values (PQ_TODO notes that no vector had a reserve with
  the old constants either; see section 7 for which new vectors do exercise an orbit).
- `PQ_TODO.md`: spec commit, stack table, measured timings.

Acceptance: `simulator pq-sim` (blocks every slot, attestations of core and orbit included,
finality on schedule, late node syncs), `cargo nextest run -p lighthouse_validator_store`,
`-p slashing_protection`, and the VC HTTP tests touched.
## Open questions

Likely upstream slips (implement as written, but worth raising):

1. **Minimal preset breaks a stated invariant.** The spec requires
   `MAX_ATTESTATION_SIGNATURES_PER_BLOCK >= 2 * (CORE_SIZE + ORBIT_SIZE) // SLOTS_PER_EPOCH`. On
   minimal that is `2 * 8192 // 8 = 2048`, but the preset value is 128 (`CORE_SIZE` and `ORBIT_SIZE`
   are config values, identical to mainnet). Harmless for the 64-validator test states; a
   minimal-preset network with more than 1,024 attesters per epoch could not include every vote.
   `test_config_invariants.py` does not check this.
2. **Builder exit requests ignore the key prefix.** `process_builder_exit_request` (and the
   "builder may exit" check of `validate_execution_payload_bid_gossip`) take
   `XMSSPubkey(request.pubkey[12:])` whatever the first 12 bytes are, while
   `process_withdrawal_request` and `process_consolidation_request` return early on
   `is_legacy_pubkey`. A request with a non-zero prefix therefore still matches a builder by its
   last 36 bytes (the source address must still match).
3. **Stale wording about reserved leaves.** `utils/xmss.py` and `test/helpers/signatures.py` still
   speak of reserved leaves and tests sign everything at leaf `2**15`, although
   `XMSS_RESERVED_LEAVES` and its check are gone. No effect on vectors.
4. **Deposit signature padding is not enforced.** The validator guide says the signature field is
   the VRF root "followed by 60 zero bytes"; the state transition reads only the first 36 bytes.
5. **Gap at `BeaconState` index 50** is explained only by a commit message ("leaving 50 free for
   aggregation_committee_window"), not by the spec text.

Ambiguities and decisions for the implementation:

6. **Key ranges.** A full leanXMSS key hashes 2^32 leaves ("hours on one core" per upstream), and a
   pruned key's public key depends on its `(first, last)` leaf range. The spec fixes a range only
   for its test keys (32,256..=33,279, signing at 32,768). Which range do interop / devnet keys
   use, and is it shared with the other clients and the genesis generator? This also decides the
   fate of Lighthouse's leaf schedule (`2^15 + epoch`, slot leaves from `2^15 + 2^29`), which no
   small pruned key can cover; a persisted counter as in `get_next_xmss_leaf_index` would.
7. **leanVM pin.** `c61a17c4349fc810cb3715cf6d7ae71a871da365` (`bindings-v0.23.0-beta.3`) is a
   prerelease reachable only through its tag and the branch `beta/0.23.0-beta.3`; the PR it comes
   from (#1076) is open and has later commits. Pin it now and re-pin when upstream releases 0.23.0?
8. **KAT is verify-only.** Its public key is not derivable from its seed (section 2.3). Is a
   verify-only KAT plus self-generated pruned-key vectors from `py-lean-pq` acceptable as the
   cross-check?
9. **Unspent core entry budget.** `compute_funded_core_entrants` returns a carry of 0 when every
   qualified entrant fits (or none is waiting), the unspent remainder when the next entrant does
   not fit, and `update_core` carries the whole (capped) budget during a leak. The code and the
   tests agree ("resets to 0 on entry"); noted because the prose ("the entry budget kept for waiting
   core entrants") is easy to read as "always carried".
10. **MetaData versions.** The spec adds `GetMetaData v4` without `syncnets` but does not say
    whether v3 stays served after the fork, nor how the 64-bit `Attnets` with "bit 0 only" should be
    treated by peer scoring / subnet discovery.
11. **Attestation gossip source state.** The spec reads committees from the head state advanced to
    the target epoch and IGNOREs a target older than the head state's previous epoch. Lighthouse
    resolves committees through its shuffling cache keyed by the attestation's chain. Mirror the
    spec exactly (needed if a vector pins the new IGNORE; the three new pq gossip tests emit no
    vector data) or keep the cache-based path where the two agree?
12. **`ssz_limit` at Lighthouse types.** The suite expects decoding to fail above a progressive
    list's `LIMIT` (for example 17 attestations in a PQ body). Whether Lighthouse's
    `ProgressiveList`-backed fields enforce those limits on decode was not checked; the exact
    handler list is only known once vectors are generated.
13. **Real Heze.** `fork`, `transition` and `fork_choice/upgrade` vectors need a Heze state with
    72-byte `pq_data`, the 24-byte consolidation prefix and swap-remove of registrations. PQ_TODO
    keeps Heze inert and PQ at genesis: is that still the scope?
14. **Excluded inherited cases.** About 45 fast-confirmation / fork-choice cases of earlier forks
    now exclude PQ without a stated reason (section 7.3). They cannot be used as regression tests
    at PQ.
15. **Existing devnet states.** `get_max_effective_balance` now treats a stored cap below 2,048 ETH
    as 2,048 ETH (was: any value from 32 ETH). Irrelevant for a fresh genesis, a behaviour change
    for any state produced under the old spec.
