# `minimal/pq` reference vectors from consensus-specs `fc4c91a`

> The installed vectors are now those of `db79612`, generated with `regen.sh`:
> `DELTA-db79612.md`, section "Vectors", has their counts and what changed. This file
> describes the `fc4c91a` generation in detail (commands, failing tests, determinism, slow
> tests); its outputs are kept as `target/pq-spec/out.fc4c91a` and `logs.fc4c91a`.

- Spec: `ethereum/consensus-specs`, branch `pq-orbit`, commit
  `fc4c91add1d417ef6850d603e69fd7fadcd334a1` (2026-12-11T01:47:19Z).
- Generated 2026-12-11, fork `pq`, preset `minimal`: 8808 cases in 11 runners, 351 MB.
- Installed at `testing/ef_tests/consensus-spec-tests/tests/minimal/pq` (a real directory; the rest
  of that tree is symlinks into `/home/daniel/CLionProjects/lighthouse/testing/ef_tests/consensus-spec-tests`).
- 78 spec tests fail on `pq` at this commit and have no vector (list below). No test hangs: the
  slowest takes about 3 minutes.

## Files here

| Path | What |
|------|------|
| `consensus-specs/` | the spec checkout, detached at the commit, unmodified |
| `gen.sh` | runs one runner package with a wall-clock limit and a per-test limit |
| `report.py` | reads the junit files: `totals`, `failures`, `slow`, and `counts` / `compare` of vector trees |
| `install.sh` | builds the symlink tree and swaps it in (`--dry-run` only stages it) |
| `out/minimal/pq` | the generated vectors (the installed directory is a copy of it) |
| `out-check/minimal/pq` | a second, independent generation used for the determinism check |
| `logs/<label>.log`, `.xml` | pytest output and junit file of each run; `logs/SUMMARY.txt` has exit code and wall time |

## Commands that worked

```bash
cd target/pq-spec
git clone --filter=blob:none --no-checkout https://github.com/ethereum/consensus-specs consensus-specs
git -C consensus-specs checkout fc4c91add1d417ef6850d603e69fd7fadcd334a1
(cd consensus-specs && make build)   # uv sync --all-extras; python -m pysetup.generate_specs --all-forks; 28 s

# one run per runner package: gen.sh <label> <package directory name>
export WORKERS=4 WALL=45m TEST_TIMEOUT=900
./gen.sh ssz_static ssz_static
./gen.sh operations block_processing        # the package of the operations runner
./gen.sh epoch_processing epoch_processing
./gen.sh sanity sanity
./gen.sh rewards rewards
./gen.sh finality finality
./gen.sh networking networking
./gen.sh fork fork
./gen.sh transition transition
./gen.sh fork_choice fork_choice
./gen.sh fast_confirmation fast_confirmation    # needs more than 45 min on 4 workers, see below
./gen.sh fast_confirmation.rest fast_confirmation -k test_fcr_previous_epoch_107

./install.sh
```

`gen.sh` runs, from the spec checkout, for every directory named `<package>` below
`tests/core/pyspec/eth_consensus_specs/test` (unit tests excluded):

```bash
timeout --signal=INT --kill-after=120 $WALL \
  uv run --no-sync --with pytest-timeout pytest -p no:sugar -p no:cacheprovider \
    -n $WORKERS --dist=worksteal -v -rfEs --tb=short --durations=30 --durations-min=5 \
    --timeout=$TEST_TIMEOUT --junitxml=logs/<label>.xml \
    --fork=pq --preset=minimal --reftests --reftests-output=out <directories>
```

The repository's documented way is `make test reftests=true fork=pq preset=minimal [k=<name>]`.
It is the same pytest invocation over the whole test tree, but with `-n logical` (16 workers here),
no time limit and output to `consensus-specs/reftests`, so it was not used. `pytest-timeout` 2.4.0
comes from `uv run --with`; nothing is added to the spec's environment or lock file.

The runner of a test is the name of the package directory it lives in (`RUNNERS` in
`test/pytest_plugins/yield_generator.py`); `block_processing` maps to `operations`.

## What was generated

Wall times are for 4 workers. "Tests" counts pytest items of all forks in the package; an item is
skipped when it does not apply to `pq`.

| Runner | Handlers | Cases | Tests passed / failed / skipped | Wall time |
|--------|---------:|------:|---------------------------------|----------:|
| `ssz_static` | 83 | 7601 | 7601 / 0 / 4015 | 33 s |
| `operations` | 15 | 379 | 379 / 59 / 284 | 25 s |
| `epoch_processing` | 17 | 173 | 173 / 8 / 46 | 27 s |
| `sanity` | 2 | 75 | 75 / 6 / 86 | 35 s |
| `rewards` | 4 | 46 | 46 / 0 / 15 | 26 s |
| `finality` | 1 | 5 | 5 / 0 / 0 | 18 s |
| `networking` | 12 | 236 | 236 / 1 / 189 | 43 s |
| `fork` | 1 | 35 | 35 / 0 / 175 | 10 s |
| `transition` | 1 | 6 | 47 / 0 / 0 (only 6 end in `pq`) | 9 s |
| `fork_choice` | 15 | 99 | 99 / 0 / 43 | 170 s |
| `fast_confirmation` | 10 | 153 | 153 / 4 / 39 | 2701 s + 156 s (1892 s on 7 workers) |
| **Total** | **161** | **8808** | 78 failed | |

`genesis`, `light_client`, `random`, `merkle_proof` and `sync` were run too (8 s each): every test
is skipped for `pq` ("none of the recognized phases are executable"), so the fork has no such
vectors at this commit. `bls`, `kzg`, `shuffling` and `ssz_generic` belong to the `general` preset
and were not run.

Handlers and cases (`./report.py counts out/minimal/pq` prints this):

- `epoch_processing`: attesting_set_update 16, builder_pending_payments 7, effective_balance_updates 3,
  inactivity_updates 19, justification_and_finalization 10, participation_flag_updates 12,
  pending_consolidations 13, pending_deposits 47, pending_deposits_churn 4, preregistration_expiry 2,
  proposer_lookahead 5, ptc_window 1, randao_mixes_reset 1, registry_updates 10,
  rewards_and_penalties 18, slashings 4, slashings_reset 1
- `fast_confirmation`: basic 3, current_epoch 22, empty_slots 5, ffg 2, is_one_confirmed 19,
  previous_epoch 84, reconfirmation 2, restart_gu 2, revert_finality 6, variables 8
- `finality`: finality 5
- `fork`: fork 35
- `fork_choice`: ex_ante 3, filter_node_tree_variants 3, get_head 12, get_parent_payload_status 1,
  on_attestation 5, on_block 24, on_execution_payload_envelope 15, on_payload_attestation_message 6,
  payload_boost 9, payload_data_availability 3, payload_timeliness 3, reorg 3,
  should_apply_proposer_boost 4, upgrade 6, withholding 2
- `networking`: compute_columns_for_custody_group 5, get_custody_groups 11, gossip_attester_slashing 12,
  gossip_beacon_attestation 32, gossip_beacon_block 32, gossip_data_column_sidecar 12,
  gossip_execution_payload_bid 49, gossip_execution_payload_envelope 29,
  gossip_partial_data_column_sidecar 7, gossip_payload_attestation_message 13,
  gossip_proposer_preferences 25, gossip_proposer_slashing 9
- `operations`: attestation 68, attester_slashing 30, block_header 6, builder_deposit_request 31,
  builder_exit_request 7, consolidation_request 10, deposit_request 20, execution_payload_bid 19,
  parent_execution_payload 33, proposer_slashing 41, randao 2, validator_preregistration_request 5,
  voluntary_exit_request 11, withdrawal_request 9, withdrawals 87
- `rewards`: basic 11, inactivity_scores 12, leak 13, random 10
- `sanity`: blocks 58, slots 17
- `transition`: core 6
- `ssz_static`, 83 type handlers:
  - 2 cases each (the new list types): AggregationBits, Attestations, AttesterSlashings,
    AttestingIndices, AttestingSetIndices, BlobKZGCommitments, BuilderDepositRequests,
    BuilderExitRequests, BuilderPQRegistrationRequests, BuilderPreregistrationRequests, CellsBitList,
    ConsolidationRequests, DataColumn, Deposits, KZGProofs, ProposerSlashings, Transactions,
    ValidatorPQRegistrationRequests, ValidatorPreregistrationRequests, VoluntaryExitRequests,
    WithdrawalRequests, Withdrawals
  - 123 cases each: AttestationData, AttesterSlashing, BeaconBlock, BeaconBlockHeader, Builder,
    BuilderDepositRequest, BuilderExitRequest, BuilderPQRegistrationRequest, BuilderPendingPayment,
    BuilderPendingWithdrawal, BuilderPreregistration, BuilderPreregistrationRequest, Checkpoint,
    ConsolidationRequest, DataColumnsByRootIdentifier, Deposit, DepositData, DepositMessage,
    DepositRequest, Eth1Block, Eth1Data, ExecutionPayloadEnvelope, Fork, ForkData, HistoricalSummary,
    MatrixEntry, NewPayloadRequest, PartialDataColumnGroupID, PayloadAttestationData,
    PayloadAttestationMessage, PendingConsolidation, PendingDeposit, PendingPartialWithdrawal,
    PowBlock, ProposerPreferences, ProposerSlashing, SignedBeaconBlock, SignedBeaconBlockHeader,
    SignedExecutionPayloadBid, SignedExecutionPayloadEnvelope, SignedProposerPreferences,
    SigningData, SingleAttestation, Validator, ValidatorPQRegistrationRequest,
    ValidatorPreregistration, ValidatorPreregistrationRequest, VoluntaryExitRequest, Withdrawal,
    WithdrawalRequest
  - 125: Attestation, BeaconState, ExecutionPayloadBid, IndexedAttestation
  - 127: AttestingSet, DataColumnSidecar, ExecutionPayload, PartialDataColumnPartsMetadata
  - 129: BeaconBlockBody, PartialDataColumnSidecar
  - 141: ExecutionRequests

## Handlers that changed against the previous vectors

The previous `minimal/pq` vectors are still at the old location (`CHANGES.md` here names `c3bc148`
as the commit Lighthouse implemented until now). `./report.py compare <old pq dir> out/minimal/pq`
prints every difference. Handler directories that appeared or disappeared:

| Runner | Gone | New |
|--------|------|-----|
| `epoch_processing` | exit_unseated_entrants (3), reserve_rewards (6), seat_updates (16), historical_summaries_update (1, its only test fails now) | attesting_set_update (16) |
| `operations` | validator_pq_registration_request (7; its tests in `heze/block_processing` no longer run on `pq`) | |
| `fork_choice` | deposit_with_reorg (1, the spec excludes it for `pq` now) | |
| `light_client` | the whole runner: single_merkle_proof (1, the spec excludes it for `pq` now) | |
| `ssz_static` | AttesterRecord, BuilderPQRegistration, ValidatorPQRegistration | AttestingSet, BuilderPreregistration, BuilderPreregistrationRequest and the 22 list types with 2 cases each |

Case counts per runner, old to new: epoch_processing 199 to 173, fast_confirmation 184 to 153,
finality 5 to 5, fork 31 to 35, fork_choice 106 to 99, light_client 1 to 0, networking 234 to 236,
operations 448 to 379, rewards 46 to 46, sanity 89 to 75, ssz_static 7503 to 7601, transition 6 to 6.

Between the two commits the spec itself excluded tests for `pq`
(`@with_all_phases_from_except(..., [PQ])`): 39 in `phase0/fast_confirmation` (commit `b9f4367c7`,
"tests: adapt shared tests to the upstream key model") and `gloas/fork_choice/test_deposit_with_reorg.py`.

## Failing tests (no vector)

All 78 fail the same way in both generations (different worker counts, see Determinism), and
`electra/block_processing/test_process_withdrawal_request.py` fails the same way when run alone
without xdist, `--reftests` or `pytest-timeout`. So they fail in the spec at this commit, not
because of how they were run. Node ids are relative to `tests/core/pyspec/eth_consensus_specs/test/` and all
end in `[minimal]`. `./report.py failures` prints them with the failing line.

### 71 tests: `get_attesting_set` asserts `attesting_set.epoch == epoch`

`AssertionError` at `pq/minimal.py:8201`, reached through `get_active_validator_indices`
("[Modified in PQ]": it now returns the stored attesting set of the epoch). These tests move
`state.slot` forward by hand, so the ring `state.attesting_sets` (3 epochs) holds no set for the
epoch asked for.

- `electra/block_processing/test_process_consolidation_request.py` (28; called from the test body):
  `test_basic_consolidation_in_current_consolidation_epoch`,
  `test_basic_consolidation_with_excess_target_balance`,
  `test_basic_consolidation_in_new_consolidation_epoch`,
  `test_basic_consolidation_with_preexisting_churn`,
  `test_basic_consolidation_with_insufficient_preexisting_churn`,
  `test_basic_consolidation_with_compounding_credentials`, `test_consolidation_churn_limit_balance`,
  `test_basic_consolidation_source_has_less_than_max_effective_balance`,
  `test_basic_consolidation_target_has_less_than_min_activation_effective_balance`,
  `test_consolidation_balance_larger_than_churn_limit`,
  `test_consolidation_balance_through_two_churn_epochs`, `test_basic_switch_to_compounding`,
  `test_incorrect_same_source_target`, `test_incorrect_exceed_pending_consolidations_limit`,
  `test_incorrect_not_enough_consolidation_churn_available`, `test_incorrect_exited_source`,
  `test_incorrect_exited_target`, `test_incorrect_inactive_source`, `test_incorrect_inactive_target`,
  `test_incorrect_no_source_execution_withdrawal_credential`,
  `test_incorrect_target_with_bls_credential`, `test_incorrect_source_with_bls_credential`,
  `test_incorrect_target_with_eth1_credential`, `test_incorrect_source_address`,
  `test_incorrect_source_pubkey_is_target_pubkey`, `test_incorrect_unknown_source_pubkey`,
  `test_incorrect_unknown_target_pubkey`, `test_incorrect_source_has_pending_withdrawal`
- `electra/block_processing/test_process_withdrawal_request.py` (27; called from the test body):
  `test_basic_withdrawal_request`, `test_basic_withdrawal_request_with_first_validator`,
  `test_basic_withdrawal_request_with_compounding_credentials`,
  `test_basic_withdrawal_request_with_full_partial_withdrawal_queue`,
  `test_incorrect_source_address`, `test_incorrect_withdrawal_credential_prefix`,
  `test_on_withdrawal_request_initiated_exit_validator`, `test_unknown_pubkey`,
  `test_basic_partial_withdrawal_request`,
  `test_basic_partial_withdrawal_request_higher_excess_balance`,
  `test_basic_partial_withdrawal_request_lower_than_excess_balance`,
  `test_partial_withdrawal_request_with_pending_withdrawals`,
  `test_partial_withdrawal_request_with_pending_withdrawals_and_high_amount`,
  `test_partial_withdrawal_request_with_high_balance`,
  `test_partial_withdrawal_request_with_high_amount`,
  `test_partial_withdrawal_request_with_low_amount`, `test_partial_withdrawal_queue_full`,
  `test_no_compounding_credentials`, `test_no_excess_balance`,
  `test_pending_withdrawals_consume_all_excess_balance`, `test_insufficient_effective_balance`,
  `test_partial_withdrawal_incorrect_source_address`,
  `test_partial_withdrawal_incorrect_withdrawal_credential_prefix`,
  `test_partial_withdrawal_on_exit_initiated_validator`, `test_insufficient_balance`,
  `test_full_exit_request_has_partial_withdrawal`, `test_incorrect_inactive_validator`
- `phase0/block_processing/test_process_attestation.py` (4; via `get_committee_count_per_slot`):
  `test_invalid_incorrect_head_included_after_max_inclusion_slot`,
  `test_invalid_incorrect_head_and_target_included_after_max_inclusion_slot`,
  `test_invalid_incorrect_target_included_after_max_inclusion_slot`, `test_invalid_old_source_epoch`
- `phase0/sanity/test_blocks.py` (6): `test_high_proposer_index`, `test_historical_batch` (both in
  `process_justification_and_finalization` via `get_unslashed_participating_indices`),
  `test_full_random_operations_0` to `_3` (in the helper `get_random_proposer_slashings`)
- `phase0/epoch_processing/test_process_justification_and_finalization.py` (2; via
  `get_total_active_balance`): `test_123_ok_support`, `test_123_poor_support`
- `electra/epoch_processing/pending_deposits/test_process_pending_deposits.py` (2):
  `test_process_pending_deposits_withdrawable_validator`,
  `test_process_pending_deposits_withdrawable_validator_not_churned`
- `capella/epoch_processing/test_process_historical_summaries_update.py` (1):
  `test_historical_summaries_accumulator` (the only test of handler `historical_summaries_update`)
- `phase0/networking/test_gossip_beacon_attestation.py` (1; via `get_committee_count_per_slot`):
  `test_gossip_beacon_attestation__reject_epoch_mismatch`

### 7 tests: other assertions

| Node id | Error |
|---------|-------|
| `phase0/epoch_processing/test_process_registry_updates.py::test_add_to_activation_queue` | line 43, `assert spec.get_committee_assignment(state, spec.get_current_epoch(state), index) is None`: got an assignment `([0, 57, 38, 29], CommitteeIndex(0), Slot(21))` |
| `altair/epoch_processing/test_process_inactivity_updates.py::test_randomized_state_leaking` | line 414, `assert pre_score_for_exited_validator == post_score_for_exited_validator`: `31615 == 31614` |
| `phase0/epoch_processing/test_process_slashings.py::test_slashings_with_random_state` | `pq/minimal.py:6418` `compute_balance_weighted_selection`: `assert total > 0`, from `process_ptc_window` via `compute_ptc` |
| `phase0/fast_confirmation/test_ffg.py::test_will_no_conflicting_checkpoint_be_justified_fails_with_new_validator_activated_in_head_state` | line 230, `assert not spec.will_no_conflicting_checkpoint_be_justified(store)`: it returned `True` |
| `phase0/fast_confirmation/test_ffg.py::test_will_current_target_be_justified_fails_with_new_validator_activated_in_head_state` | line 399, `assert not spec.will_current_target_be_justified(store)`: it returned `True` |
| `phase0/fast_confirmation/test_is_one_confirmed.py::test_is_one_confirmed_fails_inactive_attester_not_in_balance_source` | line 1722, `assert spec.is_one_confirmed(store, head_state, block_b)`: it returned `False` |
| `phase0/fast_confirmation/test_is_one_confirmed.py::test_is_one_confirmed_passes_inactive_non_attester_not_in_balance_source` | line 1824, `assert not spec.is_one_confirmed(store, head_state, block_b)`: it returned `True` |

## Slow tests and the stall of the previous attempt

No test hung and the per-test limit (600 s, later 900 s) never fired. `./report.py slow 60` lists
the slow tests.

- `fast_confirmation` is the only slow runner: the 157 tests that run on `pq` take 12 826 s of test
  time (mean 82 s, 67 of them over 100 s). The slowest, measured in the 7-worker run:
  `test_ffg.py::test_will_current_target_be_justified_fails_with_new_validator_activated_in_head_state`
  246 s, `test_ffg.py::test_will_no_conflicting_checkpoint_be_justified_fails_with_new_validator_activated_in_head_state`
  236 s, the two failing `test_is_one_confirmed.py` tests 221 s and 216 s,
  `test_previous_epoch.py::test_fcr_previous_epoch_099` 210 s. `test_previous_epoch.py` (108 tests,
  84 of them run on `pq`) is most of the runner.
- On 4 workers the 45 min wall-clock limit cut the runner after 2701 s with 195 of 196 tests
  done; the one left, `test_previous_epoch.py::test_fcr_previous_epoch_107`, then took 148 s alone
  (label `fast_confirmation.rest`). On 7 workers the whole runner took 1892 s in one go
  (label `check.fast_confirmation`).
- `fork_choice` takes 603 s of test time; its slowest test is
  `phase0/fork_choice/test_on_block.py::test_justified_update_not_realized_finality`, 31 s.
  Outside these two runners no test takes more than 22 s.

The 1.5 hour stall at the end of the previous attempt did not recur, and what stalled then was not
identified: the old commit was not run again. Since then the spec has excluded 39
`fast_confirmation` tests and `deposit_with_reorg` for `pq`; whether the stall was in one of them
is not known.

## Determinism

Every runner was generated a second time into `out-check` with another worker count (1 worker for
operations, epoch_processing, sanity, rewards, networking, finality, fork and transition; 3 for
ssz_static and fork_choice; 7 for fast_confirmation). `diff -rq out/minimal/pq out-check/minimal/pq`
reports no difference, and the failing tests are the same. The installed directory equals
`out/minimal/pq` plus `SPEC_COMMIT`.

## Installation

`./install.sh` builds `stage/consensus-spec-tests` and swaps it in:

```
testing/ef_tests/consensus-spec-tests/                 real directory (ignored by version control)
    bls12-381-tests -> <old>/bls12-381-tests
    tests/
        general -> <old>/tests/general
        mainnet -> <old>/tests/mainnet
        minimal/
            altair, bellatrix, capella, deneb, electra, fulu, gloas, heze, phase0 -> <old>/tests/minimal/<fork>
            pq/                                        real directory, a copy of out/minimal/pq
                SPEC_COMMIT                            commit hash, commit date, generation date
                epoch_processing/ fast_confirmation/ finality/ fork/ fork_choice/ networking/
                operations/ rewards/ sanity/ ssz_static/ transition/
```

`<old>` is `/home/daniel/CLionProjects/lighthouse/testing/ef_tests/consensus-spec-tests`; nothing
below it was changed, and it still holds the previous `tests/minimal/pq`. Before the installation
`testing/ef_tests/consensus-spec-tests` was a symlink to `<old>`; to go back, delete the directory
and recreate that symlink.

Two things to know about the tree:

- `testing/ef_tests/check_all_files_accessed.py` walks the tree with `os.walk`, which does not
  enter symlinked directories, so it now only sees `tests/minimal/pq` (including `SPEC_COMMIT`).
- Never run `make` in `testing/ef_tests`: it wipes the vectors.

## Regenerating

1. For another commit: `git -C consensus-specs fetch origin && git -C consensus-specs checkout <commit>`,
   then `(cd consensus-specs && make build)`.
2. Remove `out/` and `logs/*.lock` (a label runs once; `FORCE=1` runs it again).
3. Run the `gen.sh` lines above. For `fast_confirmation` use `WORKERS=8 WALL=60m` so that it
   finishes in one run (1892 s measured on 7 workers); the `.rest` line is then not needed. If a
   run is cut by `WALL`, the tests without a `PASSED`/`FAILED`/`SKIPPED` line in its log are the
   ones to run again with `-k`.
4. `./report.py totals`, `./report.py failures` and `./report.py slow 60` summarise the runs;
   `./report.py compare testing/ef_tests/consensus-spec-tests/tests/minimal/pq out/minimal/pq`
   (from the repository root, with full paths) shows what changes.
5. `./install.sh`. An earlier tree installed by this script is moved to `previous-install.<time>`
   here, not deleted.
