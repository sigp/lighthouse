# PQ spec delta: `db79612` → `ff59f22` (`pq-orbit`)

`DELTA-db79612.md` describes the state before. The branch moved on by 215 commits in two days:
`ff59f22885e060ff0ac2e9e54a54689ec109eb6e` (2026-12-14T22:58:37Z) is the target now.
`db79612` is an ancestor of it, nothing was rewritten. Most of the commits are tests and
merges of test branches. This file lists what changes behaviour or encodings and where it
went in the Rust code.

## State transition and presets

| Spec | Was | Is | Rust |
|---|---|---|---|
| `MAX_EFFECTIVE_BALANCE_PQ`, `get_max_effective_balance`, `compute_balance_weighted_selection`, `bytes_to_uint16` | A cap of 8,192 ETH that compounding withdrawal credentials could choose in bytes 1 and 2; proposers and the PTC drawn against it | Removed: Electra's maximum effective balance everywhere, the three functions are those of the forks before | `ChainSpec::max_effective_balance_pq` and its `PqPreset` field are gone, `max_effective_balance_for_fork` has no Pq arm, `Validator::get_max_effective_balance` is the Electra one, `Validator::set_max_effective_balance` is deleted |
| `get_core_rank` | `MAX_EFFECTIVE_BALANCE_PQ - effective_balance` first | `MAX_EFFECTIVE_BALANCE_ELECTRA - effective_balance` first | `per_epoch_processing::pq::get_core_rank` |
| `get_core_entry_churn_limit` | `get_consolidation_churn_limit // 2` | `get_exit_churn_limit`, in units of quorum drift | `per_epoch_processing::pq::get_core_entry_churn_limit` (from the balances that epoch processing has just updated), `BeaconState::get_core_entry_churn_limit` |
| `compute_core_indices_and_update_churn` | Core validators left when they were no longer candidates, and their balance was added to the budget; an entrant cost its effective balance; a leak capped the carried budget | Core validators stay while active, slashed ones until their exit epoch; a departure adds no budget; an entrant costs its effective balance plus twice that of the core validator it displaces; a leak leaves `core_entry_balance` as it is | `per_epoch_processing::pq::compute_core_indices_and_update_churn` |
| `MAX_ORBIT_ATTESTATION_SIGNATURES_PER_BLOCK`, `get_orbit_attestation_signature_count` | none | preset: 256, minimal 32; `process_operations` asserts the count after the attestations | `ChainSpec::max_orbit_attestation_signatures_per_block`, `presets/*/pq.yaml`, `per_block_processing::pq::get_orbit_attestation_signature_count`, `BlockProcessingError::OrbitAttestationSignaturesLimitExceeded` |
| `compute_validator_deposit_pubkey`, `LEGACY_DEPOSIT_PUBKEY_DOMAIN` (`0x02`) | A validator deposit that names a BLS key was for `compute_legacy_xmss_pubkey(pubkey)` | It is for `shake256(pubkey + withdrawal_credentials + 0x02)`, so that an earlier deposit with other credentials cannot take the key. `compute_deposit_pubkey` is for builder deposits only | `types::compute_validator_deposit_pubkey`, used by `apply_pending_deposit_pq`, `single_pass.rs` (`PendingDepositsContext`), `is_pending_validator` and `process_deposit_request_pq` |
| `process_deposit_request` | A request that names a BLS key was queued for the legacy key | It is ignored, and its amount is not credited | `per_block_processing::pq::process_deposit_request_pq` |
| `compute_weak_subjectivity_period` | exit churn and core entry churn at weight 1 | exit churn at 2/3, as in Gloas; core entry churn at 1/3 | `compute_weak_subjectivity_period_pq` and its unit test |

The preset files are copies of the spec's again (`MAX_VOLUNTARY_EXIT_REQUESTS_PER_PAYLOAD`
moved to the end of the "Execution" block).

## Validator guide

- `group_single_attestations` skips a single attestation of an orbit validator once the block
  holds `MAX_ORBIT_ATTESTATION_SIGNATURES_PER_BLOCK` of them, so that after missed slots the
  rest of the block is left to the core: `block_production/pq_attestations.rs`. No vector
  covers the limit (the pyspec has unit tests only), so
  `store_tests::pq_blocks_limit_the_attestation_signatures_of_the_orbit` does: a chain with a
  limit of one, where the attestations of the orbit wait for later blocks, and a block that is
  invalid under a lower limit. Without the check in block production the test fails with
  `OrbitAttestationSignaturesLimitExceeded { count: 3, max: 1 }`.

## Unchanged

`p2p-interface.md` has no change. `fork-choice.md` changed tags and wrapping only.

## Not followed, because Heze stays inert (PQ starts at genesis)

- `fork.md`: the mass consolidation at the upgrade is removed (`PQ_CONSOLIDATION_PREFIX` and
  the six helpers), the finality filter moved into `get_validator_pq_registrations`,
  `compute_pending_deposits` drops XMSS-named deposits for unknown validators,
  `upgrade_to_pq` draws the PTC of the upgrade epoch and the next again.
  `initialize_attesting_sets` is stated to serve genesis too; the function did not change.
- Heze: `BuilderPQRegistration.slot`, no consolidation entries in
  `process_validator_pq_registration_request`. The Rust Heze types still have
  `PQ_CONSOLIDATION_PREFIX` and no `slot`.
- The new `config.yaml` of `fork` and `transition` cases: those runners do not run at PQ.

## Vectors

Regenerated at `ff59f22` with `regen.sh`, then `install.sh`. Three changes to the scripts:

- `regen.sh` also runs `random` (PQ has randomized block vectors now) and `xmss`.
- `gen.sh` takes `PRESET` (default `minimal`): the `xmss` vectors are of the `general`
  preset and are skipped under any other.
- `install.sh` also installs `out/general/pq` as a real directory `tests/general/pq`, next
  to symlinks to the other forks' general vectors.

8,985 cases in 12 runners of the minimal preset and 8 in the `xmss` runner of the general
preset, 486 MB. `fast_confirmation` took 55 minutes with 6 workers (release builds ran next
to it; the slowest test took 326 s of its 900 s limit), every other runner under 2 minutes.

| Runner | Handlers | Cases | pytest passed / failed / skipped |
|---|---:|---:|---|
| `ssz_static` | 84 | 7607 | 7607 / 0 / 4015 |
| `operations` | 16 | 445 | 445 / 0 / 284 |
| `epoch_processing` | 18 | 177 | 177 / 0 / 52 |
| `sanity` | 2 | 89 | 89 / 0 / 82 |
| `rewards` | 4 | 46 | 46 / 0 / 15 |
| `finality` | 1 | 5 | 5 / 0 / 0 |
| `networking` | 12 | 238 | 238 / 0 / 190 |
| `fork` | 1 | 38 | 38 / 0 / 175 |
| `transition` | 1 | 33 | 49 / 0 / 0 (33 end in `pq`) |
| `random` | 1 | 16 | 16 / 0 / 144 |
| `fork_choice` | 15 | 100 | 100 / 0 / 43 |
| `fast_confirmation` | 10 | 191 | 191 / 5 / 0 |
| `xmss` (general) | 1 | 8 | 8 / 0 / 0 |

Against `db79612`:

- No case directory is empty any more (9 were: the pyspec tests that yield nothing no longer
  emit a directory).
- `operations`: `attestation` 71 (was 68), `withdrawals` 86 (87: the case of the stored cap
  is gone), `deposit_request` has `bls_deposit_request_is_ignored` in place of
  `bls_deposit_request_ignores_preregistration`.
- `epoch_processing`: `attesting_set_update` 14 with data (was 10 of 16), with new cases for
  the displacement cost, the seat freed by an exit and the slashed core validator that stays;
  `pending_deposits` 49 (`new_validator_bls_named_deposits_other_credentials`);
  `preregistration_expiry` 6 (was 2: builders); `effective_balance_updates` 2 (was 3).
- `sanity`: `blocks` 71 (was 65: the signature limits over attestations and slashings, and
  `full_random_operations_2`), `slots` 18 (was 17).
- `networking`: `gossip_beacon_attestation` 34 (was 32), and
  `valid_two_epochs_after_head_state`, which had no data, has it now.
- `fork_choice`: `upgrade` 7 (was 6). `transition` 33 (was 7), with a `config.yaml` each.
- `fast_confirmation` 191 (was 153): the pyspec runs 35 inherited tests for PQ again.
- New: `random` (16), `xmss/verify` (8).

Five pyspec tests of `phase0/fast_confirmation` fail on `pq` at this commit and have no
vector (four failed at `db79612`, two of them are among these five):

| Test | Failing assertion |
|---|---|
| `test_ffg.py::test_will_current_target_be_justified_fails_with_new_validator_activated_in_head_state` | line 380, `assert not spec.will_current_target_be_justified(store)` |
| `test_is_one_confirmed.py::test_is_one_confirmed_fails_recently_activated_validator_voting_in_empty_slot` | line 1205, `assert not is_fork_choice_voter(..)` |
| `test_is_one_confirmed.py::test_is_one_confirmed_fails_inactive_attester_not_in_balance_source` | line 1720, two roots differ |
| `test_is_one_confirmed.py::test_is_one_confirmed_passes_inactive_non_attester_not_in_balance_source` | line 1803, two roots differ |
| `test_is_one_confirmed.py::test_compute_committee_weight_between_slots_matches_fork_choice_weight_inactive_in_balance_source` | line 2057, `assert not is_fork_choice_voter(..)` |

`test_will_no_conflicting_checkpoint_be_justified_fails_with_new_validator_activated_in_head_state`
passes now and has a vector.

`logs/SUMMARY.txt` has no line for `fork_choice`: its `gen.sh` was overwritten while it ran
and lost its last lines. Its pytest run finished (100 passed, 43 skipped).

## Harness

- New runner `xmss/verify` (`cases/xmss_verify.rs`, `XmssVerifyHandler`, test `xmss_verify`,
  real crypto only): 8 cases, the signature as raw bytes so that the wrong-length case
  decodes to "does not verify". All pass against leanXMSS, the case of a leaf past the range
  of the pyspec's test key included.
- `random` runs for PQ without a change: its directory exists now.
- The test genesis of the pyspec calls `initialize_attesting_sets` (a core of at most
  `CORE_SIZE` and an orbit), where it put every active validator in the core. Nothing in the
  harness depended on it.

- `gossip_beacon_attestation__valid_two_epochs_after_head_state` is skipped at PQ
  (`SPEC_ANCHOR_VOTE_CASES` in `cases/gossip_validation.rs`): its attestation votes for the
  anchor block that the pyspec builds for a state advanced without blocks, and the harness
  anchors such a state on a block of its own, with another root (`synthetic_anchor`, as
  upstream has it), so the vote is for a block the chain does not know and is ignored.
  What the vector is for is covered by
  `store_tests::pq_attestation_two_epochs_after_the_head_block_is_verified`, which passes.
- The six `fast_confirmation` cases that the harness skips because `fake_crypto` cannot
  aggregate a sync committee key run from Pq on, where there are no sync committees. One of
  them has a PQ vector, and it passes.

## Results (fork pq, vectors of `ff59f22`)

Commands as in `PQ_TODO.md`, "Spec test vectors".

- State transition (`operations`, `epoch_processing`, `sanity`, `rewards`, `finality`,
  `random`): 777 cases in 42 handlers, 0 failed, with `fake_crypto` and with real XMSS
  (`rewards/basic` `empty` skipped by the runner's rule for the genesis epoch).
- `ssz_static` with `fake_crypto`: every handler, the 2 known `ssz_limit` skips.
- `fast_confirmation` with `fake_crypto`: 191 cases in 10 handlers, 0 failed, none skipped.
- `fork_choice` with real XMSS: 93 cases in 14 handlers (`upgrade` does not run).
- Gossip runners and custody, in both modes: 164 cases, 0 failed, 8 skipped as known harness
  limitations (the one above, and the 7 of before).
- `xmss/verify` with real XMSS: 8 of 8.
- `store_tests::pq_*`: 11 of 11 (two new). `pq_validator_endpoints`. The two crate sets of
  `PQ_TODO.md`: 824 and 335 tests. `simulator pq-sim`: 64 blocks in 64 slots, the votes of
  284 of 283 attesters, no ERROR or CRIT line.
- `cargo check --workspace --all-targets` in debug and release, the `spec-minimal` release
  targets, `make lint`, `cargo sort --workspace --check`, `cargo fmt --all -- --check`.
- `make test-release`: all 1,929 tests passed.
