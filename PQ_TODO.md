# PQ fork: status and remaining work

Working notes for the experimental `Pq` fork. Not for merging.

- **Spec:** `ethereum/consensus-specs` branch `pq-orbit`, commit
  `fc4c91add1d417ef6850d603e69fd7fadcd334a1` (its head on 2026-12-11), `specs/_features/pq`:
  XMSS signatures, no aggregation, a capped attesting set made of a "core" and an "orbit".
  The stack was first written against `c3bc148065df6c489758438de8de2c1a50321fed`, an earlier
  state of that branch from before it was squashed; the re-sync to the new commit is half done
  (see "Where things stand").
- **Base:** `unstable` at `b1a5f6cb` ("Remove FOCIL (#10751)"), since 2026-12-14. The stack was
  written on the head of that PR (`a596f52f`) before it merged.
- **Scope decisions:** PQ starts at genesis only (no live Heze→PQ transition). Heze stays an
  inert, never-activated fork; the Heze EIPs that PQ builds on are folded into the `Pq`
  variants. Measurement/telemetry from `pq-devnet-2` is left out. Exits and preregistrations
  need system contracts and are not needed for a devnet.
- **Working documents** (in this change, next to this file):
  `pq-notes/spec-resync/CHANGES.md` (old → new spec inventory with Rust locations and a work
  breakdown), `pq-notes/spec-resync/HANDOVER.md` (what re-sync tasks 1 and 2 left for tasks 3
  and 4, with the helper APIs they added), `pq-notes/spec-resync/VECTORS.md` with `gen.sh` and
  `install.sh` (how the test vectors were generated), `pq-notes/devnet/` (ethpandaops
  pq-devnet-2 facts, the plan and gap list for a 4-node local devnet, untested config files).

## Where things stand

Against the OLD spec commit (stack up to `rtqokuom`) everything worked end to end: all PQ
spec-test runners passed, a harness chain finalized, slashings, backfill and rewards worked,
`simulator pq-sim` ran beacon nodes and validator clients to finality, and the release check
and the three lint targets were clean.

The re-sync to `pq-orbit` is split into four tasks (`CHANGES.md` section 9):

1. **Crypto, types, constants, state layout: done** (`ukukulrp`).
2. **State transition: done** (`rvzxrtzt`). Every PQ vector under `ssz_static`, `operations`,
   `epoch_processing`, `sanity`, `rewards` and `finality` of the new commit passes, with
   `fake_crypto` and with real XMSS, and the Gloas vectors of the same runners still pass.
3. **Fork choice, fast confirmation, networking, beacon node: not started.**
4. **Validator client, genesis tooling, simulation: not started.**

Until task 3 lands, **a PQ beacon chain does not start**: `beacon_chain::ValidatorPubkeyCache`
decompresses every registry key as a BLS key, and a PQ validator is now named by 12 zero bytes
followed by its XMSS key. So `store_tests::pq_*`, the PQ HTTP API test and `pq-sim` are
expected to fail now, and the PQ `fork_choice`, `fast_confirmation` and `networking` vectors
of the new commit have not been run. The validator client compiles but still follows the old
key model.

Not run since the re-sync began: `make lint` (any target), `cargo check --release --workspace
--all-targets` (task 1 ran release checks of `beacon_chain`, `http_api`, `network` and
`ef_tests` only), `make test-release`, and every beacon-node or simulator test.

## The stack

Rows up to `rtqokuom` describe the implementation against the old spec commit; the two re-sync
changes rewrote parts of it (registrations, attester records, seat updates, reserve rewards,
the effective balance cap, reserved leaves and the XMSS tree cache are gone).

| Change | Content |
|---|---|
| `upvpsuwp` | `crypto/xmss` (leanXMSS wrapper, pinned to leanVM bindings v0.19.2); KAT against the pyspec's `py-lean-pq` 0.19.0; criterion bench |
| `oovvuxvp` | ERC-8517 seed derivation and ERC-8519 keystore (copy of `4117a4b8` from `pq-devnet-2`) |
| `vlqtmmkk` | `Pq` fork boilerplate after Heze |
| `qxksnpnt` | Constants, presets, config values, new leaf containers, VRF proof verification, `xmss_verify` |
| `qltnxmpt` | `BeaconStatePq` layout; PTC window of `PTC_SIZE_PQ`; spec-test harness runs PQ handlers whose vectors exist |
| `qtoktvsy` | Single-signature PQ containers (header, proposer slashing, single attestation, PTC message, bid, proposer preferences) |
| `kmuwyvov` | `Attestation`, `IndexedAttestation`, `AttesterSlashing` PQ variants |
| `vwunpown` | `ExecutionRequests`, `ExecutionPayloadEnvelope`, `SignedExecutionPayloadEnvelope` PQ variants |
| `ortotmwq` | `BeaconBlockBodyPq`, `SignedBeaconBlockPq`; fork PQ selects PQ types everywhere |
| `qnzxunvo` | These notes (bookmark `pq-fast`; immutable, so later note updates are a change at the top) |
| `wwvouxkk` | `xmss/no_verify`: accept every signature, as the pyspec with XMSS inactive; enabled by `fake_crypto` of state_processing and ef_tests |
| `slpskqyo` | `PqRegistrationCache` on the state; `get_active_validator_indices`, committees and total active balance are the attesting set; PQ proposer candidates; max effective balance from credentials |
| `rupvopos` | PQ block processing: XMSS signature sets in `BlockSignatureVerifier`, VRF RANDAO, bid, envelope signature, signature cap, PQ execution requests, sweep above the effective balance cap |
| `pzkstwrr` | PQ epoch processing: reserve rewards, no activations, XMSS deposits, seat updates, exit of unseated entrants, capped effective balances, preregistration expiry |
| `uuslquxo` | Spec-test harness: PQ operations and epoch handlers, `EF_TESTS_FORK` |
| `wsmxqnxr` | PQ genesis: `VrfTree`, `initialize_pq_genesis`, interop XMSS/VRF keys (`genesis::PqKeys`) |
| `pllkxptv` | Fork-choice justified balances and the fast-confirmation balance source count only the attesting set (`BeaconState::attesting_set`) |
| `wzotsvvw` | Fork choice: PTC thresholds from `PTC_SIZE_PQ`, `has_payload_vote_margin` in `should_extend_payload`; proto-array vote functions take the spec |
| `ulvnswsz` | Beacon chain: PQ block production (`block_production/pq.rs`, self-build, `types::RandaoReveal`), gossip/RPC block verification, envelope verification, engine API new-payload at PQ, unsigned bid in the data-availability code, harness signing |
| `tunlzyuz` | Beacon chain: `SingleAttestationPq` gossip verification, `SingleAttestationPool`, block packing (`block_production/pq_attestations.rs`), PTC votes with XMSS into fork choice; the harness attests and a PQ chain finalizes |
| `zxrxlllq` | Network and HTTP API: PQ pubsub types and topics, all-subnets policy, `GossipAttestationPq` work, block production v4 with a VRF proof, PQ pool endpoints, 4xx/501 for what PQ removes or lacks |
| `nortymwu` | Validator client: `types::pq::leaf_schedule`, `signed_leaves` in slashing protection, `PqSigner`, ERC-8519 definitions and loading, XMSS tree cache, PQ signing in `LighthouseValidatorStore`, startup wiring |
| `ysnkvkwz` | Validator client duty services at PQ; `insecure_interop_pq_signers` (config only); `simulator pq-sim` |
| `zqtmlzko` | Clippy fixes for the changes above |
| `pspxmros` | Spec-test harness: PQ `fork_choice`, `fast_confirmation` and `networking` runners |
| `zqqwmvlz` | Slashings at PQ: `VerifyOperation`, gossip and API verification, operation pool with trim-and-split, inclusion in blocks, the slashing gossip spec runners |
| `rtqokuom` | Backfill signature checks at PQ, block rewards, attestation rewards on the attesting set; two clippy fixes |
| `ukukulrp` | Re-sync task 1: leanXMSS 144-bit (leanVM bindings v0.23.0-beta.3), keys and VRF roots in the registry (`ValidatorPq` / `BuilderPq` encodings), SHAKE256 VRF tree, `attesting_sets`, new presets and configs; everything else adapted to compile; `ssz_static` with `ssz_limit` |
| `rvzxrtzt` | Re-sync task 2: state transition of the new spec (core and orbit, orbit reward scaling, core-only justification, new deposit and request rules, builder preregistrations, weak subjectivity period), PQ genesis attesting sets, spec-test harness |

## Resume here

### A. Re-sync task 3: fork choice, fast confirmation, networking, beacon node

Work list: `HANDOVER.md`, table "Task 3" and section "After task 2"; spec changes:
`CHANGES.md` 5.3, 5.4, 5.7. In short:

- [ ] `beacon_chain::ValidatorPubkeyCache` at PQ (the blocker above).
- [ ] Fork-choice weights and fast confirmation count the core only (today: core + orbit);
      `get_slot_committee` reads committees from the head's ancestor at the slot; the
      whole-epoch shortcut is removed.
- [ ] Attestation packing with `MAX_ATTESTATIONS_PQ`; attestation rewards, block rewards and
      the operation pool's max cover with the orbit scaling and the new weights;
      `validator_inclusion` and metrics report the whole-set target balance.
- [ ] `store` hdiff: validator diffs use the pre-PQ encoding and drop `vrf_root` for
      validators added since the snapshot.
- [ ] Networking: one attestation subnet for every node (`ATTESTATION_SUBNET_COUNT_PQ`,
      `SUBNETS_PER_NODE_PQ`), `MetaData` without `syncnets` and `GetMetaData v4`, the reordered
      attestation gossip rules with the new IGNORE, attester slashing structure checked before
      signatures, envelope signature after the consistency checks, Gloas backfill verification
      of envelopes.
- [ ] Harness signing with pruned keys (interop keys cover 4,096 slots).
- Acceptance: the PQ `fork_choice`, `fast_confirmation` and `networking` vectors (commands
  under "Spec test vectors"), `store_tests::pq_*` and `pq_validator_endpoints`:

```sh
cargo nextest run --release --features spec-minimal -p beacon_chain \
    --test beacon_chain_spec_minimal_tests --no-fail-fast -E 'test(/store_tests::pq_/)'
cargo nextest run --release --features spec-minimal -p http_api \
    --test bn_http_api_spec_minimal_tests --no-fail-fast -E 'test(/pq_validator_endpoints/)'
```

### B. Re-sync task 4: validator client, genesis tooling, simulation

Work list: `HANDOVER.md`, table "Task 4"; spec changes: `CHANGES.md` 5.5. In short:

- [ ] Signers are still keyed by the BLS pubkey, which no PQ state contains: key them by the
      registry name (prefix + XMSS key).
- [ ] Leaf use: the spec now suggests a plain leaf counter. The tree has a compacted schedule
      (`types::pq::leaf_schedule`: from leaf 2^15, 8 leaves per slot or epoch number) so that a
      pruned key can cover it; decide between the two. `signed_leaves` has no migration.
- [ ] Key ranges: an XMSS key is pruned to a leaf range and the public key depends on it.
      Key generation takes 20 ms for 2^10 leaves, 1.8 s for 2^16, 19.5 s for 2^20. Interop
      keys cover 4,096 slots (`genesis::INTEROP_XMSS_SLOTS`); keystore definitions need
      `xmss_leaves: { first, last }`. The range must match whatever builds the genesis.
- [ ] The keystore public key is 36 bytes, which departs from ERC-8519's schema. No key cache
      on disk (the tree cache of the old binding is gone).
- [ ] `pq-sim` with an orbit (it runs `core_size = n, orbit_size = 0` since task 1).
- [ ] The devnet gaps of section D.

### C. Then: checks and release tests

- [ ] `cargo check --release --workspace --all-targets`, `make lint`, `make lint-full`,
      `make lint-spec-minimal`, `cargo sort --workspace --check`.
- [ ] `make test-release` (the release tests of the workspace; requested, not run yet), the PQ
      suites above, `simulator pq-sim`, and one `basic-sim` run as a regression.
- [ ] Full suites of the other forks have never been run on this stack: only targeted Gloas
      regressions, the whole `fork_choice` crate and one `basic-sim` run (which logged 5 ERROR
      lines with no baseline).

### D. 4-node local devnet

Facts, plan, gap list and untested files: `pq-notes/devnet/README.md`. Summary:

- ethpandaops pq-devnet-2 (`ethpandaops/pq-devnets`): stock `ethereum/client-go:stable`,
  `ethereum-genesis-generator:pq`, mainnet preset, keys from a mnemonic (ERC-8517), Kurtosis
  branch `pq` of `ethereum-package`. That generator builds a state this tree cannot read.
- Recommended: build the genesis with Lighthouse itself (interop keys), run 4 × (geth + beacon
  node + validator client) with docker compose (`pq-notes/devnet/docker-compose.yaml`), use
  the generator only for the execution genesis. The local `ethereum-package` checkout stops
  at Fulu and cannot run it.
- [ ] G1: CLI flags for `insecure_interop_pq_signers` and its VRF tree depth (config only
      today), with `make cli-local`.
- [ ] G2: `lcli pq-testnet`: write `config.yaml`, `genesis.ssz`, the deposit contract block
      and per-node validator directories from the execution genesis block (about 300 lines).
- [ ] G3: starting from an external PQ `genesis.ssz` is untested.
- [ ] G4: Heze must be at epoch 0 next to PQ to build the genesis (`upgrade_to_pq` takes a
      Heze state), unlike the ethpandaops config (Heze never).
- [ ] G5: the Docker image lacks `lcli`; check the builder's Rust version against leanVM.
- [ ] G6: a real execution client has never run against this tree (it sends a third
      `custodyColumns` parameter with `engine_forkchoiceUpdatedV4`; `lcli mock-el` is a
      fallback).
- The config files name `MAX_ACTIVE_VALIDATORS`, which is now `CORE_SIZE` / `ORBIT_SIZE`.

### E. Carried over from before the re-sync

- [ ] Not done at PQ: the slasher, builder bids and proposer preferences (decoded and ignored
      on gossip, 501 on the API; production is self-build only), persistence of PQ proposer
      slashings (needs a database schema bump), keystore-based validators end to end, the
      keymanager API for PQ keys, exit and preregistration tooling.
- [ ] Block production lets slashings use at most half of the attestation-signature cap
      (`ATTESTER_SLASHING_SIGNATURES_DIVISOR`); the spec text reads as slashings first.
- [ ] `upgrade_to_pq` is structural only and leaves empty attesting sets
      (`initialize_attesting_sets` is ready to call). Real Heze is needed for the `fork`,
      `transition` and `fork_choice/upgrade` vectors.
- [ ] Two Gloas-inherited types decode over-limit encodings (`ProgressiveBitList`, milhouse
      `ProgressiveList`): 2 `ssz_limit` cases are skipped; 31 `ssz_static` handler directories
      have no runner (22 bare list types and 9 others).
- [ ] `check_all_files_accessed.py` still excludes `tests/.*/pq/.*`.

### F. To decide

- Which leaf range XMSS keys use (it fixes each public key; other clients and any genesis
  generator must agree), and schedule versus counter.
- The leanVM pin is a prerelease tag on an unmerged branch (`bindings-v0.23.0-beta.3`), the
  only revision whose known-answer file matches the spec; re-pin at the 0.23.0 release.
- Keystore format (36-byte public key versus ERC-8519).
- PQ keys on a network without a PQ fork load with a warning (`pq-devnet-2` failed startup).
- Spec-side findings worth raising upstream: 78 pyspec tests fail on `pq` at this commit (71
  on `assert attesting_set.epoch == epoch` in `get_attesting_set`, which leaves most
  consolidation-request and withdrawal-request tests without a vector); the minimal preset
  breaks the stated `MAX_ATTESTATION_SIGNATURES_PER_BLOCK` invariant; others in the "Open
  questions" of `CHANGES.md`.

## Spec test vectors

Generated locally from the spec commit (minimal preset): 8,808 cases in 11 runners, about 50
minutes. `testing/ef_tests/consensus-spec-tests` is a real, git-ignored directory in this
worktree: `tests/minimal/pq` holds the new vectors (with a `SPEC_COMMIT` file), every other
entry is a symlink into the `lighthouse` checkout, which still holds the vectors of the other
forks and the old PQ ones. `make` in `testing/ef_tests` wipes the directory: never run it
here. To regenerate, see `pq-notes/spec-resync/VECTORS.md` (`gen.sh` runs one runner at a
time with a time limit; `fast_confirmation` is the slow one).

`EF_TESTS_FORK=<fork>` restricts a run to one fork. `fake_crypto` runs the `bls_setting: 2`
cases, real crypto the `bls_setting: 1` cases; each mode is its own release build.

```sh
# Containers and state transition (pass on the new commit, both modes):
EF_TESTS_FORK=pq cargo nextest run --release -p ef_tests \
    --features "ef_tests,spec-minimal,fake_crypto" --no-fail-fast \
    -E 'test(/ssz_static::/) | test(/^(operations_|epoch_processing_|sanity_|rewards|finality)/)'

# Fast confirmation and gossip validation (fake_crypto), fork choice and gossip validation
# (real crypto): passed on the old commit, not run on the new one (task 3):
EF_TESTS_FORK=pq cargo nextest run --release -p ef_tests \
    --features "ef_tests,spec-minimal,fake_crypto" --no-fail-fast \
    -E 'test(/^(fast_confirmation|gossip_|get_custody_groups|compute_columns_for_custody_group)/)'
EF_TESTS_FORK=pq cargo nextest run --release -p ef_tests \
    --features "ef_tests,spec-minimal" --no-fail-fast \
    -E 'test(/^(fork_choice_|gossip_)/) and not test(/^fork_choice_compliance/)'
```

Runners that do not run at PQ: `fork`, `transition`, `fork_choice/upgrade` (need a real Heze),
`networking/gossip_execution_payload_bid` and `gossip_proposer_preferences` (no beacon-chain
side). `light_client`, `genesis` and `random` have no PQ vectors at this commit.

## Things to know

- Four upstream spec tests fail on the PR base without any of this work (`fork_upgrade`,
  `transition`, `gossip_execution_payload_bid`, `gossip_execution_payload_envelope`, all Gloas
  mainnet vectors, 95 cases).
- `eth2_network_config` does not compile on its own (`enr::CombinedKey` needs the `ed25519`
  feature); build it together with `lighthouse_network`. Pre-existing.
- The built-in mainnet and gnosis configs gained `PQ_FORK_VERSION` / `PQ_FORK_EPOCH`, because
  two config-equality tests require them.
- Many test files only compile in release (`cfg(not(debug_assertions))`); use
  `cargo check --release --workspace --all-targets` as well as the debug check.
- Lint with `make lint`; plain `cargo clippy -D warnings` trips on lints the Makefile allows.
- `types` dev-depends on `beacon_chain`, so building its unit tests builds the beacon chain.
  SHAKE256 is slow in debug builds (the VRF tree tests are sized for it).
- The Gloas `gossip_execution_payload_envelope` and `gossip_execution_payload_bid` runners fail
  on the local Gloas vectors, which look older than the code (two of the four runners above).
- `kurtosis enclave ls` starts the Kurtosis engine if none is running.
- The `target` directory holds two release builds of most of the client and is large (over
  50 GB); `target/pq-spec/` holds the spec checkout used for the vectors.

## Appendix: where `PqNotImplemented` lives

Run `grep -rn PqNotImplemented --include='*.rs' .` for exact lines. The list below was written
before the re-sync and has not been re-checked since. By area:

- **State transition:** only the BLS functions that are handed a PQ object
  (`signature_sets.rs`, and the BLS arms of `is_valid_indexed_attestation.rs` and
  `block_signature_verifier.rs`).
- **Beacon chain:** `naive_aggregation_pool.rs` (PQ attestations live in the single attestation
  pool), `execution_proof_verification/gossip_verified_execution_proof.rs`, the pre-Gloas
  production guard in `beacon_chain.rs`, a BLS-only harness helper in `test_utils.rs`.
- **Other node crates:** `operation_pool/src/{lib,attestation_storage}.rs` (PQ attestations),
  `slasher/src/*`, `http_api/src/utils.rs` (501 for bids and proposer preferences),
  `common/warp_utils/src/reject.rs` (the 501 rejection).
- **Validator client:** the defaults of the `ValidatorStore` trait, and the BLS methods of
  `LighthouseValidatorStore` that have a PQ counterpart (`randao_reveal`, `sign_attestations`,
  aggregate production).
- **Types:** light-client types (not planned: PQ has no light-client protocol), and
  `AttestationError::IncorrectStateVariant` on the BLS-only attestation helpers.
