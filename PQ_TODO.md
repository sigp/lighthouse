# PQ fork: status and remaining work

Working notes for the experimental `Pq` fork. Not for merging.

- **Spec:** `ethereum/consensus-specs` branch `pq-orbit`, commit
  `ff59f22885e060ff0ac2e9e54a54689ec109eb6e` (its head on 2026-12-15, committed
  2026-12-14T22:58Z), `specs/_features/pq`: XMSS signatures, no aggregation, a capped
  attesting set made of a "core" and an "orbit". The stack was first written against
  `c3bc148065df6c489758438de8de2c1a50321fed`, an earlier state of that branch from before it
  was squashed, then re-synced to `fc4c91a` (2026-12-11), from there to `db79612`
  (2026-12-14) and from there to `ff59f22` (2026-12-15). The branch moves fast (46 commits
  in the three days to `db79612`, 215 in the two days after): check it again before the next
  piece of work (`git fetch origin pq-orbit` in `target/pq-spec/consensus-specs`).
- **Base:** `unstable` at `b1a5f6cb` ("Remove FOCIL (#10751)"), since 2026-12-14. The stack was
  written on the head of that PR (`a596f52f`) before it merged.
- **Scope decisions:** PQ starts at genesis only (no live Heze→PQ transition). Heze stays an
  inert, never-activated fork; the Heze EIPs that PQ builds on are folded into the `Pq`
  variants. Measurement/telemetry from `pq-devnet-2` is left out. Exits and preregistrations
  need system contracts and are not needed for a devnet.
- **Working documents** (next to this file):
  `pq-notes/spec-resync/CHANGES.md` (`c3bc148` → `fc4c91a` spec inventory with Rust locations
  and a work breakdown), `pq-notes/spec-resync/DELTA-db79612.md` (`fc4c91a` → `db79612`: what
  changed, where it went, the new vectors), `pq-notes/spec-resync/DELTA-ff59f22.md` (the same
  for `db79612` → `ff59f22`), `pq-notes/spec-resync/HANDOVER.md` (what re-sync
  tasks 1 and 2 left for tasks 3 and 4, with the helper APIs they added),
  `pq-notes/spec-resync/VECTORS.md` with `gen.sh`, `regen.sh` and `install.sh` (how the test
  vectors are generated), `pq-notes/devnet/` (ethpandaops pq-devnet-2 facts, the plan and gap
  list for a 4-node local devnet, untested config files).

## Where things stand

Against the OLD spec commit (stack up to `rtqokuom`) everything worked end to end: all PQ
spec-test runners passed, a harness chain finalized, slashings, backfill and rewards worked,
`simulator pq-sim` ran beacon nodes and validator clients to finality, and the release check
and the three lint targets were clean.

The re-sync to `pq-orbit` is split into four tasks (`CHANGES.md` section 9):

1. **Crypto, types, constants, state layout: done** (`ukukulrp`).
2. **State transition: done** (`rvzxrtzt`).
3. **Fork choice, fast confirmation, networking, beacon node: done** but for the items under
   "Resume here", A (`onrwnptt`). The spec delta `fc4c91a` → `db79612` came first
   (`tvnpqqpq`), and redid parts of tasks 1 and 2. The delta `db79612` → `ff59f22`
   (`ysvynryz`, `DELTA-ff59f22.md`) changed the state transition and block production again.
4. **Validator client, genesis tooling, simulation: started** (`lkuyuzyo`, `pqzvwvxk`). The
   validator client finds its validators and their duties again, signs at the leaves of a
   leaf counter, and `pq-sim` passes, with an orbit. The decisions of section F were made on
   2026-12-14; what is left is under "Resume here", B. A 4-node devnet with geth runs and
   finalizes (section D).

A PQ beacon chain starts, finalizes, slashes, backfills and restarts again, and a simulated
PQ network of beacon nodes and validator clients runs to finality. What passes on
the vectors of `ff59f22` (minimal, commands under "Spec test vectors"; counts in
`DELTA-ff59f22.md`, "Results"):

- `ssz_static` (with `fake_crypto`, which its runners need) and `operations`,
  `epoch_processing`, `sanity`, `rewards`, `finality`, `random` (with `fake_crypto` and with
  real XMSS): every PQ handler.
- `fast_confirmation` (10 handlers, 191 cases, none skipped) and the gossip runners with
  `fake_crypto`; `fork_choice` (14 handlers; `upgrade` needs a real Heze), the gossip runners
  and `xmss/verify` (general preset, 8 cases) with real XMSS.
- The Gloas vectors of the state-transition runners, as a regression (at `db79612`; not run
  again at `ff59f22`).

And of the tests:

- `store_tests::pq_*` (11 tests, two new at `ff59f22`:
  `pq_blocks_limit_the_attestation_signatures_of_the_orbit` and
  `pq_attestation_two_epochs_after_the_head_block_is_verified`) and
  `pq_validator_endpoints`. They are in the `spec-minimal` test binary: `cargo nextest run
  --release --features spec-minimal -p beacon_chain --test beacon_chain_spec_minimal_tests
  -E 'test(/pq_/)'`.
- `cargo nextest run --release -p types -p operation_pool -p state_processing -p genesis
  -p fast_confirmation -p proto_array -p fork_choice -p lighthouse_network -p store` (824
  tests), and the `network` sync and service tests as `make test-network-gloas` runs them
  (122, `spec-minimal`; not run again at `ff59f22`).
- The validator client crates (`lighthouse_validator_store`, `validator_services`,
  `slashing_protection`, `initialized_validators`, `signing_method`, `validator_store`: 179
  tests together with `genesis`, after the leaf counter; build them together with `lighthouse_network`, see "Things to know").
- `simulator pq-sim` (`./target/release/simulator pq-sim -d info --log-dir <dir>`, about 5
  minutes): 2 beacon nodes with 20 validators each and a late node; 80% of the validators in
  the core, an orbit with a seat for half of the others. 64 blocks in 64 slots, every payload
  built on, the votes of all attesters included (284 of 283 expected), finality, the late
  node synced, no ERROR or CRIT line. It logs "Head is optimistic" and "Received unknown
  head / safe / finalized block hash" warnings from the mock execution layer; whether the
  simulations of the other forks log them too was not checked.
- `cargo check --workspace --all-targets`, the same with `--release`, the `spec-minimal`
  release targets of `beacon_chain`, `http_api` and `network`, `make lint`, `make lint-full`,
  `make lint-spec-minimal`, `cargo sort --workspace --check` (the last three before
  `lkuyuzyo`, `make lint` after it too).

- `make test-release` (2026-12-14 in the evening, with the leaf counter guard and the duty
  fix): all 1,928 tests passed, `web3signer_tests` included, which could not download
  Web3Signer in the run at `lkuyuzyo`.

Not run: the beacon-node suites of the other forks (`beacon_chain`, `http_api`, `network`
beyond the tests named above, `fork_choice` is run), `basic-sim`.

## The stack

Rows up to `rtqokuom` describe the implementation against the old spec commit; the re-sync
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
| `kplvwxzr` | Notes of 2026-12-11 (the notes change that was at the top then) |
| `tvnpqqpq` | Spec delta `fc4c91a` → `db79612` (`DELTA-db79612.md`): attestation signatures as a list, weights 15 / 26 / 15, the attester slashing caps and `MaxAttesterSlashingsPq`, slashings first in block production, the core in rank order with `compute_core_indices_and_update_churn`, `operations/builder_preregistration_request` runner |
| `onrwnptt` | Re-sync task 3: `ValidatorPubkeyCache` with XMSS-named validators; core-only fork choice and fast confirmation balances, shuffling source for old committees, no whole-epoch shortcut; block and attestation rewards with orbit scaling and PQ weights; one attestation subnet; `GetMetaData v4`, ENR without `syncnets`; attestation gossip order; envelope signature last; VRF roots in the store's validator diffs (`HDiff::V1`) |
| `lkuyuzyo` | Re-sync task 4, first part: `ValidatorStore::{registry_pubkey, voting_pubkey_of_registry_pubkey}`, with which the duties service asks the beacon node for a validator by its name in the registry and maps the duties it gets back to the public key the client knows the validator by; `pq-sim` with an orbit |
| `vzprtqzt` | Notes of 2026-12-14 (the notes change that was at the top then) |
| `pqzvwvxk` | Re-sync task 4, second part: a leaf counter in place of the leaf schedule (`SlashingDatabase::next_xmss_leaf`, `sign_pq` without a leaf, `types::pq::leaf_schedule` deleted, `BeaconChainHarness::sign_xmss`); interop keys over leaves `0..=2^15 - 1` (`genesis::INTEROP_XMSS_LEAVES`) |
| `knkkrron` | Notes of 2026-12-14 after the leaf counter (the notes change that was at the top then) |
| `lnyxsrxv` | Local devnet: `lcli pq-testnet`, the validator client flags for the interop signer, a test that reads a Pq genesis state back from SSZ, the compose files and script of `pq-notes/devnet` as they were run, with their README |
| `muxmnmzz` | A key signs only once its leaf counter is started: `SlashingDatabase::{start_xmss_leaf_counter, has_xmss_leaf_counter}`, `LighthouseValidatorStore::start_pq_leaf_counters`, `--xmss-leaf-counter-start` |
| `tpyqzxlm` | The validator client drops the attester duties that a re-org takes away (`duties_service::remove_stale_attester_duties`): found by the soak run |
| `wlmktsvr` | Local devnet: node 5 in the profile `late`, `start_pq_devnet.sh late` and `watch`, `VC_EXTRA_FLAGS`, the soak run in the README |
| `stlppowz` | Notes of 2026-12-14 after the devnet runs and the soak (the notes change that was at the top then) |
| `ysvynryz` | Spec delta `db79612` → `ff59f22` (`DELTA-ff59f22.md`): no `MAX_EFFECTIVE_BALANCE_PQ`, core entry charged by quorum drift with core members that stay until they exit, the orbit signature limit of a block in block processing and block production, validator deposit keys bound to the withdrawal credentials, BLS-named deposit requests ignored, the weak subjectivity weights; `xmss/verify` runner, `random` vectors; these notes |

## Resume here

### A. What is left of re-sync task 3

Done, see the row of `onrwnptt` above and `HANDOVER.md`, table "Task 3". Left:

- [ ] Harness and interop keys have 2^15 leaves (`genesis::INTEROP_XMSS_LEAVES`): leaf 0 and
      32,767 messages for each validator. One more fails: `XmssLeavesExhausted` in the
      validator client, a panic in the harness. Kept on purpose while interop is local
      (section F); a validator of a large network signs about one message an epoch, one of a
      small devnet proposes and sits on the payload timeliness committee far more often.
- [ ] The gossipsub scoring parameters still count 64 attestation subnets at PQ
      (`gossipsub_scoring_parameters.rs`): the one subnet gets a 64th of the weight, and its
      expected message rate is that of a 64th of the attesters. Nothing is penalized for
      it; it has not been tuned.
- [ ] The subnet service takes the attestation subnets of the fork at its start. A fork that
      changes them while the node runs (a live Heze → PQ upgrade) is not followed, and
      neither is the ENR, which has a `syncnets` field or not as of the fork at start.
- [ ] `validator_inclusion` and the progressive-balances metrics report the target balance
      and the total of the whole attesting set (core and orbit), which is participation, not
      what justifies (`*_core_target_attesting_balance()` against `get_total_core_balance`).
      Left as it is; decide whether the API should report the core.
- [ ] Attestation gossip reads committees from the chain of the target (the shuffling cache),
      not from the head state as the spec does. The two agree for the epochs that pass the
      epoch checks, so the spec's `[IGNORE]` for a target before the previous epoch of the
      head state cannot be reached; noted in `attestation_verification/pq.rs`.
- [ ] `GetMetaData v3` is still served and requested as a fallback after the fork; the spec
      does not say (`CHANGES.md`, open question 10).
- Not followed because Heze is inert: everything the deltas changed in `fork.md`, in Heze
  and in the fork choice of the upgrade (`DELTA-db79612.md`, `DELTA-ff59f22.md`). The Rust
  Heze types are those of `db79612` (`PQ_CONSOLIDATION_PREFIX`, no `slot` in
  `BuilderPqRegistration`).

### B. Re-sync task 4: validator client, genesis tooling, simulation

Work list: `HANDOVER.md`, table "Task 4" and "What task 4 must follow"; spec changes:
`CHANGES.md` 5.5 and `DELTA-db79612.md`. In short:

- [x] The beacon node knows a PQ validator by its name in the registry (prefix + XMSS key)
      only. The validator client keeps the public key it has for the validator (the BLS key
      of an interop validator, the registry name itself for an ERC-8519 keystore) and
      translates at the beacon API: `ValidatorStore::registry_pubkey` for the index lookup,
      `voting_pubkey_of_registry_pubkey` for the attester, PTC and proposer duties
      (`duties_service.rs`). Before the PQ fork the names are the BLS keys, unchanged.
- [x] `pq-sim` with an orbit (`CORE_PERCENT` 80, `ORBIT_PERCENT` 10).
- [x] Leaf use: a leaf counter, as the spec suggests (`get_next_xmss_leaf_index`). The
      slashing protection database is the counter (`SlashingDatabase::next_xmss_leaf`): a
      new message takes the leaf after the last row of its key in `signed_leaves`, in the
      transaction of its slashing check, and a message signed before keeps its leaf. The
      counter starts at leaf 1, or at the first leaf of the key if that is later; leaf 0 is
      for the registration. `types::pq::leaf_schedule` is deleted. Detail and the change in
      behaviour for messages that cannot be slashed: `HANDOVER.md`, "After the second part
      of task 4".
- [x] A key signs only once its leaf counter is started
      (`SlashingDatabase::{start_xmss_leaf_counter, has_xmss_leaf_counter}`, table
      `xmss_leaf_counters`; `NotSafe::XmssLeafCounterNotStarted`). At startup
      `LighthouseValidatorStore::start_pq_leaf_counters` starts the counters of the keys
      without one from their first leaf, but only if the Pq fork has not begun. After that a
      key that the database has no record of does not sign (one CRIT line at startup, one for
      each refused message) until `--xmss-leaf-counter-start <LEAF>` states where its counter
      starts. The flag also raises counters, never lowers them: it is the way to set a
      counter by hand. A key with rows in `signed_leaves` counts as started, so databases of
      before need nothing.
- [ ] What the guard does not catch: an older copy of the database (it has a record of the
      key, at a lower leaf), and a database created before the fork begins for keys that
      signed on another machine. The first needs the chain as a witness (the leaf of the last
      signature of a key that a block holds), which is not built.
- [ ] `--xmss-leaf-counter-start` is one value for every key of the client. A value per key
      (in the validator definition) is not built.
- [ ] Not done: the counter in the interchange format (an export of a validator with leaves
      is still refused), pruning of `signed_leaves` (one row per signature).
- [ ] `signed_leaves` of a database from before the re-sync (32-byte key check) is still not
      migrated; the counter itself needed no migration.
- [x] Key ranges, for now: interop keys keep 2^15 leaves, `0..=2^15 - 1`, while interop is
      local (it was `2^15..=2^16 - 1`, so the interop public keys changed). Key generation
      takes 20 ms for 2^10 leaves, 1.8 s for 2^16, 19.5 s for 2^20.
- [ ] Key ranges, later: the range for a network with other clients or another genesis
      generator (it must match whatever builds the genesis), and where the range of a
      keystore validator lives (today `xmss_leaves: { first, last }` in its definition).
- [x] The keystore keeps the 36-byte public key, which departs from ERC-8519's schema, as
      provisional.
- [ ] Raise on ERC-8519: the 36-byte key, and how the leaf range of a key is recorded.
- [ ] No key cache on disk (the tree cache of the old binding is gone).
- [ ] The delta's validator guide says the VRF seed is generated independently of the XMSS
      key: check the ERC-8517 derivation and the interop seeds against it.
- [ ] `beacon_committee_subscriptions` changes nothing at PQ (one subnet); the validator
      client still sends it.
- [x] The devnet gaps of section D that the compose route needs.

### C. Then: checks and release tests

- [x] `cargo check --release --workspace --all-targets`, `make lint`, `make lint-full`,
      `make lint-spec-minimal`, `cargo sort --workspace --check` (2026-12-14, after task 3;
      run them again after task 4).
- [x] After the leaf counter (`pqzvwvxk`, 2026-12-14): `cargo check --workspace
      --all-targets` in debug and release, the `spec-minimal` release targets, `make lint`,
      the two crate sets of "Where things stand" (822 and 179 tests), `store_tests::pq_*`
      (9), `pq_validator_endpoints`, and `simulator pq-sim` (64 blocks in 64 slots, votes of
      284 of 283 attesters, finalized epoch 6 at slot 64, no ERROR or CRIT line). Not run
      again: `make lint-full`, `make lint-spec-minimal`, `make test-release`.
- [x] With the leaf counter guard and the duty fix (2026-12-14 in the evening, next to the
      soak): `cargo check --workspace --all-targets` in debug and release, the `spec-minimal`
      release targets, `make lint`, `make lint-full`, `make lint-spec-minimal`, `make
      test-release` (1,928 passed), the two crate sets of "Where things stand" (816 without
      `genesis`, and 184 with it), `store_tests::pq_*` (9), the validator client CLI tests
      (79), and after the soak `simulator pq-sim` (64 blocks in 64 slots, votes of 284 of
      283 attesters, no ERROR or CRIT line; both validator clients started the leaf counters
      of their 20 keys before genesis).
- [x] After the delta to `ff59f22` (`ysvynryz`, 2026-12-15): the PQ spec-test runners in
      both modes (`DELTA-ff59f22.md`, "Results"), `cargo check --workspace --all-targets` in
      debug and release, the `spec-minimal` release targets, `make lint`, `cargo sort
      --workspace --check`, the two crate sets (824, and 335 with `lighthouse_network`),
      `store_tests::pq_*` (11), `pq_validator_endpoints`, `simulator pq-sim` (64 blocks in
      64 slots, votes of 284 of 283 attesters, no ERROR or CRIT line), `make test-release`
      (1,929 passed).
- [x] The whole battery on the state of `ysvynryz` (2026-12-15, at low priority next to the
      devnet run of section D), every step passed: `cargo fmt --check`, the three checks,
      `cargo sort`, `make lint`, `make lint-full`, `make lint-spec-minimal`; the PQ spec
      tests in both modes; the Gloas spec tests with `fake_crypto` (`ssz_static` and the
      state-transition runners, 131 test functions); `store_tests::pq_*` (11),
      `pq_validator_endpoints`; the two crate sets (824, 335); `make test-release` (1,929);
      `make test-network-gloas` (62 + 122 + 3), `make test-fork-choice-gloas` (40),
      `make test-op-pool-gloas` (32 + 10), `make test-http-api-gloas` (213 + 41),
      `make test-beacon-chain-gloas` (456 + 608); `simulator pq-sim` (64 blocks in 64 slots,
      votes of 284 of 283 attesters, no ERROR or CRIT line); `simulator basic-sim` (passed).
- [ ] `basic-sim` logged 4 ERROR lines, one event: four payload attestations posted to the
      HTTP API for a block the node did not know (`UnknownHeadBlock`, `http_api/src/beacon/
      pool.rs`, the BLS path of Gloas). Still no run of the base commit to compare with.
- [ ] Never run on this stack: the suites of the forks before Gloas (`make
      test-beacon-chain-fulu` and the like), `make test-debug`, `fallback-sim`.

### D. 4-node local devnet

**It runs** (2026-12-14, change `lnyxsrxv`): `pq-notes/devnet/start_pq_devnet.sh compose` starts
4 x (geth + beacon node + validator client) with docker compose, from a genesis that
`lcli pq-testnet` builds, and the network finalizes with stock `ethereum/client-go:stable`.
Runs, results, commands and health checks: `pq-notes/devnet/README.md` (status at the top,
gap states in section 5, commands in section 6).

- Two runs of 42 slots (minimal preset, 6 s slots): 64 validators all in the core, and 256
  validators with `CORE_SIZE=192 ORBIT_SIZE=32`. Both: justified epoch 4 and finalized epoch 3
  on all four nodes, no missed slot, every payload built on, the votes of the whole attesting
  set in the blocks, no WARN, ERROR or CRIT line after genesis.
- [x] G1: `--insecure-interop-pq-signers`, `--interop-pq-vrf-tree-depth` (validator client).
- [x] G2: `lcli pq-testnet` writes `config.yaml`, `genesis.ssz`, the deposit contract block
      and per-node validator directories; `--config-override KEY=VALUE`.
- [x] G3: a node starts from the written `genesis.ssz`; a test reads a Pq genesis state back
      from its encoding.
- [x] G4, for a Lighthouse-only network: Heze at epoch 0 next to Pq on the consensus side,
      no Bogota in the execution genesis. Open for interop with a config that has Heze never.
- [ ] G5: the image is built from the binaries of the host (`Dockerfile.host-binaries`). The
      root `Dockerfile` with `spec-minimal` and `lcli` has not been tried (builder Rust
      version against leanVM).
- [x] G6, for what a devnet does: geth takes the engine calls of this tree. Not exercised:
      deposits and execution requests, blobs, a re-org deeper than a block, checkpoint sync,
      a restart of geth.
- [x] A soak of two hours (1,200 slots, 256 validators with an orbit) with a restart of a
      validator client and of a beacon node, a node down for 3 epochs, a node that syncs from
      genesis, and a validator client that lost its database: 140 of 150 epochs full, the
      others are the disruptions, finality throughout. README, "The soak run".
- [x] A run on a new genesis at `ff59f22` (2026-12-15, 68 minutes, 256 validators,
      `CORE_SIZE=192 ORBIT_SIZE=32`, log in `target/pq-devnet/run-2026-12-15.log`): 85
      epochs, every block, all 224 votes in every epoch after the first (168 in epoch 0, as
      before), every payload built on, finality 2 epochs behind on all nodes, the geth nodes
      agree, no WARN, ERROR or CRIT line of Lighthouse after genesis. Node 5 synced 105
      slots from genesis in under 45 s. The core rotates: `core_entry_balance` and the cores
      follow the new budget (448 ETH of exit churn an epoch, 96 ETH for a swap of two 32 ETH
      validators): the core of epoch 11 differs from that of genesis in 25 validators.
- [x] The same run against the pyspec: the state of slot 72 and the blocks 73 to 89 of the
      devnet, replayed with `state_transition` of the pyspec under the devnet's config (real
      XMSS, two epoch transitions with core entries), give the state roots of the blocks.
      The script is not in the tree (it read the state and the blocks from the beacon API as
      SSZ and ran in the environment of `target/pq-spec/consensus-specs`).
- [x] Found by the soak and fixed: the validator client kept the attester duty of a validator
      that a re-org took out of the attesting set, and signed for a committee it was not in
      (`duties_service::remove_stale_attester_duties`). Not seen at work on a network yet.
- [ ] Longer than that: an interop key signs 32,767 messages, which is about 12 days at the
      rate of the soak (at most 1.5 leaves an epoch), and its VRF tree of depth 14 covers
      16,384 slots, 27 hours of 6 s slots: the VRF tree ends a devnet first.
- [ ] The Kurtosis route (`network_params_pq.yaml`, gaps K1 to K4) is untested.
- [ ] Interop with another client needs the keystore path and a shared key range (section F).

### E. Carried over from before the re-sync

- [ ] Not done at PQ: the slasher, builder bids and proposer preferences (decoded and ignored
      on gossip, 501 on the API; production is self-build only), persistence of PQ proposer
      slashings (needs a database schema bump), keystore-based validators end to end, the
      keymanager API for PQ keys, exit and preregistration tooling.
- [ ] `upgrade_to_pq` is structural only and leaves empty attesting sets
      (`initialize_attesting_sets` is ready to call). Real Heze is needed for the `fork`,
      `transition` and `fork_choice/upgrade` vectors.
- The data directory of the local devnet (`target/pq-devnet/data`) is that of the run of
  2026-12-15 at `ff59f22`. The one of the soak, of the state transition before, is kept as
  `target/pq-devnet/data.2026-12-14-soak` (8.7 GB, of no further use).
- [ ] Two Gloas-inherited types decode over-limit encodings (`ProgressiveBitList`, milhouse
      `ProgressiveList`): 2 `ssz_limit` cases are skipped; 32 `ssz_static` handler directories
      have no runner (23 bare list types, `XMSSSignatures` among them, and 9 others).
- [ ] `check_all_files_accessed.py` still excludes `tests/.*/pq/.*`.

### F. To decide

- Decided 2026-12-14: a leaf counter, not the schedule (done). Interop keys stay at 2^15
  leaves while interop is local. The keystore keeps the 36-byte public key as provisional,
  and the point is to be raised on the ERC.
- Still open: which leaf range XMSS keys use on a network with other clients (it fixes each
  public key; other clients and any genesis generator must agree).
- The leanVM pin is a prerelease tag on an unmerged branch (`bindings-v0.23.0-beta.3`), the
  only revision whose known-answer file matches the spec; re-pin at the 0.23.0 release.
- PQ keys on a network without a PQ fork load with a warning (`pq-devnet-2` failed startup).
- Spec-side findings worth raising upstream: 5 pyspec tests of `phase0/fast_confirmation` fail
  on `pq` at this commit (named in `DELTA-ff59f22.md`); no vector covers
  `MAX_ORBIT_ATTESTATION_SIGNATURES_PER_BLOCK` (unit tests only); the minimal preset breaks the stated
  `MAX_ATTESTATION_SIGNATURES_PER_BLOCK` invariant; others in the "Open questions" of
  `CHANGES.md`.

## Spec test vectors

Generated locally from the spec commit: 8,985 cases in 12 runners of the minimal preset and
the 8 `xmss/verify` cases of the general preset, about an hour with 6 workers.
`testing/ef_tests/consensus-spec-tests` is a real, git-ignored directory in this worktree:
`tests/minimal/pq` and `tests/general/pq` hold the vectors (with a `SPEC_COMMIT` file),
every other entry is a symlink into the `lighthouse` checkout, which still holds the
vectors of the other forks and the oldest PQ ones. `make` in `testing/ef_tests` wipes the
directory: never run it here. To regenerate at another commit: `target/pq-spec/regen.sh
<commit>` (a copy is in `pq-notes/spec-resync/`), then `install.sh`. `regen.sh` runs one
runner at a time through `gen.sh`, each with a time limit and a per-test limit;
`fast_confirmation` takes all but a few minutes of it (55 at `ff59f22`, next to release
builds). Watch it: runs have hung before. Its log is
`target/pq-spec/logs/<runner>.log`, and `logs/SUMMARY.txt` gets a line for each finished
runner. Detail: `pq-notes/spec-resync/VECTORS.md`, `DELTA-db79612.md` and
`DELTA-ff59f22.md`.

`EF_TESTS_FORK=<fork>` restricts a run to one fork. `fake_crypto` runs the `bls_setting: 2`
cases, real crypto the `bls_setting: 1` cases; each mode is its own release build.

```sh
# Containers and state transition (both modes):
EF_TESTS_FORK=pq cargo nextest run --release -p ef_tests \
    --features "ef_tests,spec-minimal,fake_crypto" --no-fail-fast \
    -E 'test(/ssz_static::/) | test(/^(operations_|epoch_processing_|sanity_|rewards|finality|random)/)'

# Fast confirmation and gossip validation (fake_crypto), fork choice and gossip validation
# (real crypto):
EF_TESTS_FORK=pq cargo nextest run --release -p ef_tests \
    --features "ef_tests,spec-minimal,fake_crypto" --no-fail-fast \
    -E 'test(/^(fast_confirmation|gossip_|get_custody_groups|compute_columns_for_custody_group)/)'
EF_TESTS_FORK=pq cargo nextest run --release -p ef_tests \
    --features "ef_tests,spec-minimal" --no-fail-fast \
    -E '(test(/^(fork_choice_|gossip_)/) and not test(/^fork_choice_compliance/)) | test(/^xmss_verify/)'
```

Runners that do not run at PQ: `fork`, `transition`, `fork_choice/upgrade` (need a real Heze),
`networking/gossip_execution_payload_bid` and `gossip_proposer_preferences` (no beacon-chain
side). `light_client` and `genesis` have no PQ vectors at this commit. The `fork` and
`transition` cases carry a `config.yaml` since `ff59f22`, which those runners do not read.

## Things to know

- Four upstream spec tests failed on the old base, PR 10751, without any of this work
  (`fork_upgrade`, `transition`, `gossip_execution_payload_bid`,
  `gossip_execution_payload_envelope`, all Gloas mainnet vectors, 95 cases). Not checked
  again on `unstable`.
- `eth2_network_config` does not compile on its own (`enr::CombinedKey` needs the `ed25519`
  feature); build it together with `lighthouse_network`. Pre-existing.
- The built-in mainnet and gnosis configs gained `PQ_FORK_VERSION` / `PQ_FORK_EPOCH`, because
  two config-equality tests require them.
- Many test files only compile in release (`cfg(not(debug_assertions))`); use
  `cargo check --release --workspace --all-targets` as well as the debug check. The
  `spec-minimal` test targets are not part of either: check them with
  `cargo check --release --features spec-minimal -p beacon_chain -p http_api -p network
  --all-targets` (the rebase onto `unstable` left one of them broken unnoticed).
- The `network` sync and service tests need `spec-minimal` and `FORK_NAME`, as in `make
  test-network-<fork>`; on the mainnet preset they fail at genesis with `InvalidIndicesCount`.
- Lint with `make lint`; plain `cargo clippy -D warnings` trips on lints the Makefile allows.
- `types` dev-depends on `beacon_chain`, so building its unit tests builds the beacon chain.
  SHAKE256 is slow in debug builds (the VRF tree tests are sized for it).
- The Gloas `gossip_execution_payload_envelope` and `gossip_execution_payload_bid` runners fail
  on the local Gloas vectors, which look older than the code (two of the four runners above).
- `kurtosis enclave ls` starts the Kurtosis engine if none is running.
- The `target` directory holds two release builds of most of the client and is large (over
  50 GB); `target/pq-spec/` held the spec checkout used for the vectors. **`target` was
  removed on 2026-12-14**, and `target/pq-spec/` with it: the spec checkout, the generated
  output and the logs are gone (the vectors installed under `testing/ef_tests` and the
  copies of `gen.sh`, `regen.sh` and `install.sh` in `pq-notes/spec-resync/` are not).
  The checkout is back (`git clone --filter=blob:none --branch pq-orbit --single-branch`
  into `target/pq-spec/consensus-specs`), and since the regeneration at `ff59f22` so are its
  Python environment (`make build`, which `regen.sh` runs), the three scripts, `out` and
  `logs`. `target/pq-spec/previous-install.<time>` is the tree with the vectors of `db79612`.
  Do not copy a script over the one in `target/pq-spec` while `regen.sh` runs: the shell
  reads a script as it goes, and the `gen.sh` that was running lost its last lines that way
  (`fork_choice` has no line in `logs/SUMMARY.txt`; its log is complete).
  `target/pq-devnet/data` is the data directory of the local devnet.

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
