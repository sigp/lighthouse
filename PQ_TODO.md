# PQ fork: status and remaining work

Working notes for the experimental `Pq` fork. Not for merging.

- **Spec:** `ethereum/consensus-specs` commit `c3bc148065df6c489758438de8de2c1a50321fed`,
  `specs/_features/pq` (XMSS signatures, no aggregation, capped attesting set).
- **Base:** sigp/lighthouse PR 10751 ("Remove FOCIL", head `a596f52f`). When it merges, rebase
  the stack onto `unstable` and it drops out.
- **Scope decisions:** PQ starts at genesis only (no live Heze→PQ transition). Heze stays an
  inert, never-activated fork; the Heze EIPs that PQ builds on (8015, 8365, 8483) are folded
  into the `Pq` variants. Measurement/telemetry from `pq-devnet-2` is left out. Stock geth with
  Gloas support is enough; exits and preregistrations need system contracts and are not needed
  for a devnet.

## The stack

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

State after the last change: PQ containers encode, decode, hash and store per the spec (all 79
SSZ container spec tests pass against the PQ vectors). Producing, signing, verifying and
processing PQ blocks returns `PqNotImplemented`. The authoritative list of what is stubbed is
`grep -rn PqNotImplemented --include='*.rs' .` (see the appendix for a map).

The last change (`ortotmwq`) was verified by the subagent that wrote it (workspace checks in
debug and release, `make lint`, the types, state_processing, execution_layer,
lighthouse_network, store and operation_pool suites, the full `beacon_chain` suite at
`FORK_NAME=gloas`); it was not re-run independently.

## Open items from the last change

- [ ] Run `make lint-full` and `make lint-spec-minimal`. `make lint` does not compile the
      release-only tests that were edited (`store_tests.rs`, `block_verification.rs`,
      state_processing `tests.rs`, http_api tests).
- [ ] Two non-PQ spec-test failures seen in a partial full run (minimal, fake_crypto) have no
      baseline: `altair/fast_confirmation/empty_slots` (1 of 5) and
      `electra/fast_confirmation/is_one_confirmed` (4 of 19). Check them on the parent change
      `vwunpown` or on the PR base to see whether they pre-date this stack.
- [ ] PQ vectors that fail to load: eight `pq/fast_confirmation/*` handlers cannot parse their
      attestation files (the fork-choice case loader does not decode `AttestationPq` at fork
      PQ), and `pq/operations/parent_execution_payload` cannot parse `pre.ssz_snappy`
      (`OffsetOutOfBounds`, unexplained: other PQ operations handlers load their pre-state).
- [ ] Block production and block rewards at PQ surface as HTTP 500; the headers endpoints return
      501. Give production a proper error once it exists.

Measured on this machine, single-threaded: XMSS verify 26 µs, sign 61 ms, key generation 0.6 s.
A full block of 1,024 attestation signatures verifies in about 27 ms serially, so no
verified-signature cache is needed. Signing is the constraint (validator client).

## Spec test vectors

Generated locally from the spec commit (minimal preset), copied to the git-ignored
`testing/ef_tests/consensus-spec-tests/tests/minimal/pq/`. `make` in `testing/ef_tests` wipes
that directory, so regenerate or keep a copy.

```sh
# In a checkout of the spec commit:
make build
uv run pytest -n 6 --dist=worksteal --fork=pq --preset=minimal --reftests \
    --reftests-output=<out> tests/core/pyspec/eth_consensus_specs
# Then copy <out>/minimal/pq to testing/ef_tests/consensus-spec-tests/tests/minimal/pq

# Container tests (need fake_crypto):
cargo nextest run --release -p ef_tests --features "ef_tests,spec-minimal,fake_crypto" \
    --no-fail-fast -E 'test(/ssz_static::/)'
```

Open points on the vectors:

- [ ] The generator ran for 1.5 h on its last 1% (tail of `fast_confirmation` / `fork_choice`)
      without output and was killed. It also printed one failure. Rerun those suites alone with
      `-k` to see whether they hang or are just slow, and what failed.
- [ ] Mainnet-preset vectors are not generated.
- [ ] `check_all_files_accessed.py` excludes `tests/.*/pq/.*`. Remove the exclusion once the
      state-transition tests run, so that unread PQ vectors are reported.
- [ ] Document vector generation in `testing/ef_tests/README.md`.

## Remaining work, in order

### 1. State transition (`consensus/state_processing`, `consensus/types`)

Acceptance: the PQ vectors under `operations`, `epoch_processing`, `sanity`, `rewards`,
`finality`. (`fork` and `transition` need a real Heze pre-state, see section 5.)

Registrations and signatures

- [ ] State-local registration cache: validator index ↔ XMSS key and VRF root, builder BLS key →
      XMSS key (`get_validator_xmss_pubkey`, `get_validator_vrf_root`,
      `get_builder_xmss_pubkey`, `is_registered_validator`). State-local because registrations
      can differ across branches until finalized.
- [ ] XMSS as a second signature-set kind in `BlockSignatureVerifier`, verified in parallel on
      the beacon processor's scoped rayon pool. Covers the block signature, proposer slashings,
      bid, envelope and indexed attestations.
- [ ] `is_valid_indexed_attestation`: length check `len(signature) == len(indices) * 2404`, then
      `xmss_verify` per index.
- [ ] `fake_crypto` for XMSS in spec tests must make verification pass, as the pyspec does when
      XMSS is inactive (stub signature `0x11…`). The xmss crate's current fake backend is a
      binding SHA-256 stand-in, which is a different thing.

Block processing

`per_block_processing` returns `PqNotImplemented` early for a PQ block. The PQ path that
replaces that return must not call `process_eth1_data`, `process_deposits` or
`process_sync_aggregate` (the earlier `!pq_enabled()` guards around them were removed as dead
code behind the early return).

- [ ] `process_randao`: `is_valid_vrf_proof` against the proposer's VRF root;
      mix = `sha256(prev_randao + secret + DOMAIN_RANDAO)`.
- [ ] `process_operations`: `MAX_ATTESTATION_SIGNATURES_PER_BLOCK` cap counting attester
      slashings; no exits, BLS changes, payload attestations, deposits.
- [ ] `process_proposer_slashing` and `verify_block_signature` with XMSS keys.
- [ ] `process_execution_payload_bid`: self-build requires the empty XMSS signature; builder bids
      verify against `get_builder_xmss_pubkey`.
- [ ] `apply_parent_execution_payload` / `process_parent_execution_payload` for
      `ExecutionRequestsPq`: validator PQ registration requests (late registration rules),
      validator preregistration requests, voluntary exit requests; builder PQ registration
      requests are no longer processed. `process_deposit_request` consumes a matching
      preregistration.
- [ ] `verify_execution_payload_envelope_signature` with XMSS.
- [ ] Withdrawal sweep uses `get_effective_balance_cap`.

Attesting set (largest consensus-risk item)

- [ ] `get_active_validator_indices` means the attesting set from `attester_records`
      (`is_attesting_validator`, `is_reserve_validator`, `has_seat`). Add a state cache over the
      records.
- [ ] Audit every direct `is_active_at` use and classify it as "attesting" or "active":
      `types/src/state/{beacon_state,committee_cache}.rs`,
      `state_processing/src/common/update_progressive_balances_cache.rs`,
      `per_epoch_processing/{single_pass,registry_updates,effective_balance_updates,epoch_processing_summary}.rs`,
      `per_block_processing/{process_operations,verify_exit}.rs`,
      `proto_array/src/justified_balances.rs`, `fast_confirmation/src/balance_source.rs`,
      `beacon_chain/src/{metrics,validator_monitor,validator_pubkey_cache}.rs`,
      `common/eth2/src/types.rs`.
- [ ] Same for users of total active balance: `epoch_cache.rs`,
      `justification_and_finalization.rs`, `beacon_chain/src/{attestation_rewards,beacon_block_reward,canonical_head,circuit_breaker}.rs`,
      `operation_pool/src/lib.rs`, `beacon_processor/src/scheduler/work_queue.rs`.
- [ ] `get_base_reward_per_increment` adds the reserve balance; `get_eligible_validator_indices`.
- [ ] `get_beacon_proposer_indices`: registered, unslashed, eligibility finalized.
- [ ] `compute_balance_weighted_selection` threshold `MAX_EFFECTIVE_BALANCE_PQ`
      (`BeaconState::compute_balance_weighted_selection`).
- [ ] `get_max_effective_balance` from bytes 1–2 of compounding credentials;
      `set_max_effective_balance`, `switch_to_compounding_validator`,
      `is_valid_switch_to_compounding_request`.

Epoch processing

- [ ] `process_reserve_rewards`.
- [ ] `process_registry_updates` without activations.
- [ ] `prune_attester_records`, `process_seat_updates` (`get_top_seat_candidates`,
      `get_seat_effective_balance`, `move_to_attesting_set`, `replace_attesting_validator`),
      `exit_unseated_entrants`.
- [ ] `apply_pending_deposit`: XMSS deposits (`XMSS_DEPOSIT_PREFIX`, VRF root from the signature
      field), no new `0x00` validators.
- [ ] `process_pending_consolidations` with `increase_frozen_effective_balance`.
- [ ] `process_effective_balance_updates` with the effective balance cap.
- [ ] `process_preregistration_expiry`.
- [ ] Exits and consolidations no longer remove registrations (nothing to do while Heze is
      inert; noted for when it is not).

Genesis and upgrade

- [ ] PQ genesis: interop keys (XMSS seed and VRF seed per validator), registrations, attester
      records for the top `MAX_ACTIVE_VALIDATORS`, proposer lookahead, PTC window. Also loading
      an external `genesis.ssz`.
- [ ] `upgrade_to_pq` is structural only (drops fields, empty new lists, truncates the PTC
      window). The spec's logic (`merge_consolidation_registrations`, `compute_validators`,
      `compute_attester_records`, lookahead, exit-queue reset) only matters with a real Heze.

Spec tests

- [ ] Wire the new PQ handlers: `validator_preregistration_request`, `voluntary_exit_request`,
      `validator_pq_registration_request`, `reserve_rewards`, `seat_updates`,
      `exit_unseated_entrants`, `preregistration_expiry`, and the rest under
      `tests/minimal/pq/{operations,epoch_processing}`.

### 2. Beacon node

- [ ] Gossip verification with XMSS: `SingleAttestationPq`, blocks (signature-count check
      before signature work), proposer and attester slashings (count cap on the topic), PTC
      messages, proposer preferences (ignore for the fork epoch unless genesis), bids, envelopes.
- [ ] Single-attestation pool keyed data → attester → signature; block packing per the spec's
      `compute_block_attestations` with the reward ordering; `AttestationPq` built from singles.
      Reference: `ProposalView` and credits in `pq-devnet-2`'s
      `block_production/pq/attestation_packing.rs`.
- [ ] Attester slashings trimmed to shared indices and split to at most 512 indices each.
- [ ] Block production at PQ: VRF proof from the validator client, self-build bid, envelope.
      Reference: `pq-devnet-2`'s `block_production/pq.rs`.
- [ ] Fork choice: PTC vote lists of `PTC_SIZE_PQ` (proto_array holds `E::PTCSize` bits),
      thresholds from the vote-list length, `has_payload_vote_margin` in
      `should_extend_payload`, PTC votes only from the wire with signature check, reject
      attestations with a target before the fork epoch, fast-confirmation filters on the
      attesting set.
- [ ] Engine API: `NewPayloadRequest::Pq` (currently `UnsupportedForkVariant`), EL responses
      carrying `ExecutionRequestsPq`.
- [ ] Networking: no aggregate, sync-committee, voluntary-exit, BLS-change or light-client
      topics at PQ; nodes with validators subscribe to all 64 attestation subnets and set all
      `attnets`; `syncnets` zero.
- [ ] HTTP API: headers endpoint shape for XMSS signatures, block production with a VRF proof,
      pool endpoints, duties without aggregator and sync duties, validator lookup through
      registrations (the registry still names validators by BLS key).
- [ ] Operation pool persistence, slasher ingestion and `AttesterSlashingPq` construction,
      historical backfill signature checks.
- [ ] Data-availability code still holds BLS-signed bids: `pending_payload_cache`, data column
      verification, `fetch_blobs::PartialHeaderOrBid`, `AvailableEnvelope::new`,
      `block_sidecar_coupling`. For a PQ block they return an error or `None`. Switch them to
      the unsigned `ExecutionPayloadBid` (the body types now have `execution_payload_bid()`)
      when PQ block import exists.
- [ ] Standalone gossip and HTTP messages still decode the BLS types at fork PQ: builder bids,
      single attestations, payload attestation messages, proposer preferences.

### 3. Validator client

Port from `pq-devnet-2` (`343c977b`) by file, minus the aggregation parts:
`signing_method/src/pq.rs`, `account_utils/src/pq_validator_definitions.rs`, the
`signed_leaves` table in `slashing_protection`,
`lighthouse_validator_store/src/{pq,pq_work,xmss_cache,xmss_cache_source,vrf_state}.rs`,
`validator_services/src/pq_duty.rs`, `beacon_node/genesis/src/pq.rs` (VRF tree).

- [ ] ERC-8519 keystore loading; XMSS key preparation and tree caches; sign on all cores.
- [ ] Leaf schedule: keep the deterministic one (attestation leaf `2^15 + epoch`, slot leaves
      above it) with the `signed_leaves` reservation committed before signing. The spec accepts
      any leaf at or above `2^15`.
- [ ] Signing: block, single attestation, PTC message, proposer preferences, envelope. RANDAO
      reveal is a VRF proof, not a signature.
- [ ] No aggregation and no sync-committee duties at PQ. Reserve validators propose but do not
      attest.
- [ ] The branch's VRF tree only populates the first 2^20 leaves (about 145 days at 12 s); fine
      for devnets.

### 4. Devnet tooling

- [ ] Genesis generation for a PQ-at-genesis network (in-tree or an updated generator; the
      ethpandaops `:pq` generator targets the older spec).
- [ ] Local testnet config with stock geth (see `scripts/local_testnet/pq-devnet-2/smoke.yaml`
      on `pq-devnet-2`); confirm that listing Heze at epoch 0 next to PQ is harmless.
- [ ] Simulator run; then interop with another client.

### 5. Deferred or to decide

- Real Heze (EIP-8015, EIP-8365, EIP-8483 as its own fork): needed for the `fork` and
  `transition` spec tests, for `fork_choice/test_upgrade`, and for any live transition.
- Tools for the reserved leaves: registration proof of possession (leaf 0), voluntary exit
  (leaf 1), preregistration (leaf 2). Need EL system contracts.
- Measurement/telemetry, behind a cargo feature if it comes back.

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

## Appendix: where `PqNotImplemented` lives

Run `grep -rn PqNotImplemented --include='*.rs' .` for exact lines. By area:

- **State transition:** `per_block_processing.rs`, `per_block_processing/{signature_sets,block_signature_verifier,is_valid_indexed_attestation,process_operations}.rs`,
  `envelope_processing.rs`.
- **Beacon chain:** `block_production/gloas.rs`, `block_verification.rs`, `beacon_chain.rs`,
  `payload_envelope_verification/{mod,gossip_verified_envelope,payload_notifier}.rs`,
  `historical_blocks.rs`, `naive_aggregation_pool.rs`, `beacon_block_reward.rs`,
  `execution_proof_verification/gossip_verified_execution_proof.rs`.
- **Other node crates:** `operation_pool/src/{lib,attestation_storage}.rs`,
  `network/src/network_beacon_processor/{gossip_methods,sync_methods}.rs`,
  `slasher/src/{lib,attester_record}.rs`, `common/warp_utils/src/reject.rs`.
- **Validator client:** `lighthouse_validator_store/src/lib.rs`, `validator_store/src/lib.rs`.
- **Types:** light-client types (not planned: PQ has no light-client protocol), and
  `AttestationError::IncorrectStateVariant` on the BLS-only attestation helpers (`sign`,
  `add_signature`, `aggregate`, `to_single_attestation_with_attester_index`).
- **Entry-point gates added with the body change:** `ensure_block_verification_implemented`
  (`beacon_chain/src/block_verification.rs`), `ensure_block_production_implemented`
  (`beacon_chain/src/beacon_chain.rs`), `ensure_bls_signed`
  (`state_processing/.../block_signature_verifier.rs`), and the early return in
  `per_block_processing`. Removing these is what "PQ works" means for each path.
- **Still selecting Gloas/BLS types by `gloas_enabled()`:** `beacon_chain/src/single_attestation.rs`,
  `SingleAttestation::to_indexed`, `slasher/src/database.rs`, `lighthouse_network` pubsub
  attestation decoding, `http_api/src/beacon/pool.rs`, and the ef-test decoders in
  `testing/ef_tests/src/cases/{fork_choice,gossip_validation}.rs`.
- **Tests that pin the current behaviour:** `store_tests::pq_state_advance_across_boundary` and
  `store_tests::pq_genesis_block_is_stored_and_pq_blocks_are_refused` assert that PQ block
  production, gossip verification, import and processing return `PqNotImplemented`. Update them
  as each path is implemented.
