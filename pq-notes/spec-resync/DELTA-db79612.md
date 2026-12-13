# PQ spec delta: `fc4c91a` → `db79612` (`pq-orbit`)

`CHANGES.md` inventories `c3bc148` → `fc4c91a`. The branch moved on by 46 commits before
re-sync task 3 started: `db79612ac83480ac57630f7dd2828418689a12c7` (2026-12-12) is the target
now. `fc4c91a` is an ancestor of it, nothing was rewritten. This file lists what changed and
where it went in the Rust code. Read it together with `CHANGES.md`, whose sections 5.3 and 5.4
it supersedes where they differ.

Most of the 46 commits re-tag changes with their EIPs (`PQ:EIP8558` for the attesting set,
`PQ:EIP8390` for the removal of sync committees), rewrap docstrings and rename sections.
What changes behaviour or encodings:

## Types, presets, state transition (re-sync tasks 1 and 2, done again)

| Spec | Was | Is | Rust |
|---|---|---|---|
| `XMSSSignatures` | `ByteList`, the signatures concatenated | `ProgressiveList[XMSSSignature]`, limit `MAX_VALIDATORS_PER_COMMITTEE * MAX_COMMITTEES_PER_SLOT` | `types::XmssSignatures<E>` is `ProgressiveVariableList<XmssSignature, MaxValidatorsPerSlot>`; `EthSpec::MaxXmssSignaturesBytes` and `split_xmss_signatures` are gone; `AttestationPq::signatures()` / `IndexedAttestationPq::signatures()` iterate references; JSON is a list of hex strings |
| `is_valid_indexed_attestation` | `len(signature) == len(indices) * XMSS_SIGNATURE_SIZE` | `len(signature) == len(indices)` | `is_valid_indexed_attestation.rs`, `xmss_signature_sets.rs` (`SignatureCountMismatch { signatures, indices }`) |
| Flag weights | source 15, target 27, head 14 | source 15, target 26, head 15 | `consts::pq` |
| `MAX_ATTESTER_SLASHING_SIGNATURES_PER_BLOCK` | none | preset: 128, minimal 64 | `ChainSpec::max_attester_slashing_signatures_per_block`, `presets/*/pq.yaml` |
| `MAX_ATTESTER_SLASHINGS_PQ`, `AttesterSlashings` limit | `MAX_ATTESTER_SLASHINGS_ELECTRA` (1) | preset: 64, minimal 32 | `EthSpec::MaxAttesterSlashingsPq`, `BeaconBlockBodyPq::attester_slashings`, `verify_operation_list_lengths` |
| `has_valid_signature_counts` | one cap in `process_operations` | both caps, shared by block processing and `beacon_block` gossip | `per_block_processing::pq::{verify_signature_counts, get_attester_slashing_signature_count}`, `BlockProcessingError::AttesterSlashingSignaturesLimitExceeded` |
| `AttestingSet.core` | sorted by validator index | in core rank order, best first | `AttestingSet` has private `core` / `orbit` with `new`, `core()`, `orbit()`, and `sorted_core()`, a lazily sorted copy that `is_core` searches |
| `update_core` and its seven helpers | staying core, qualified entrants, displaced validators | `compute_core_indices_and_update_churn`: target core is the top `CORE_SIZE` of the core and the non-exiting candidates, entrants are admitted in rank order while the budget lasts | `per_epoch_processing::pq::compute_core_indices_and_update_churn` |
| `compute_orbit` / `compute_attesting_set` | functions | `compute_orbit_indices`; the set is built inline | `BeaconState::{compute_orbit_indices, compute_attesting_set(epoch, core, spec)}` |
| `initialize_attesting_sets` | next epoch's core filtered by its candidates | next epoch keeps the core of the upgrade epoch as it is | `per_epoch_processing::pq::initialize_attesting_sets` |
| `process_justification_and_finalization` | inline | via `get_core_target_balance`, same result | no change |

Not followed, because Heze stays inert (PQ starts at genesis): `ValidatorPQRegistration.slot`
in Heze, `remove_unfinalized_registrations` and the rest of `fork.md`, and the fork-choice
machinery of the upgrade, which shrank to a lazy `get_checkpoint_state` and `get_head_state`.

## Fork choice, fast confirmation, networking, validator guide (re-sync task 3)

- `compute_honest_ffg_support_for_current_target` is the phase0 function again, with the total
  of the core: `compute_committee_weight_between_slots` and `compute_adversarial_weight` over
  the voters of `get_fork_choice_indices`. `get_core_participants_till_now` is gone. The Rust
  function already had that shape.
- `get_current_target_score` reads its voters with `get_fork_choice_indices` (same set).
- `attester_slashing` gossip: the cap is `MAX_ATTESTER_SLASHING_SIGNATURES_PER_BLOCK`, and the
  count check is `len(signature) != len(indices)`.
- `beacon_block` gossip: `has_valid_signature_counts`.
- `beacon_attestation` gossip: new `[IGNORE]` for a target epoch before `PQ_FORK_EPOCH`.
- `payload_attestation_message` gossip: `[REJECT]` for a slot before `PQ_FORK_EPOCH` (was
  Gloas).
- Validator guide: the proposer includes attester slashings first, up to
  `MAX_ATTESTER_SLASHINGS_PQ` of them with at most `MAX_ATTESTER_SLASHING_SIGNATURES_PER_BLOCK`
  signatures, split into slashings of at most half that many indices, and the attestations get
  the signatures left (`compute_block_attestations` takes the attester slashings). This settles
  the old open item "slashings use at most half of the attestation-signature cap":
  `ATTESTER_SLASHING_SIGNATURES_DIVISOR` is gone, `OperationPool::get_slashings_pq(state, spec)`
  applies the two limits.
- Validator guide, not acted on yet (task 4): a VRF seed is generated independently of the XMSS
  key; "the same signature bytes" must match for a cached verification (the single attestation
  pool already compares the signature).

## Vectors

Regenerated at `db79612` with `regen.sh` (it keeps the old `out` and `logs` as `out.fc4c91a`
and `logs.fc4c91a`, checks the commit out, rebuilds the pyspec and runs every runner through
`gen.sh`), then `install.sh`. 8,891 cases in 11 runners, 455 MB, about 45 minutes with 6
workers, of which `fast_confirmation` takes 41.

| Runner | Handlers | Cases | pytest passed / failed / skipped |
|---|---:|---:|---|
| `ssz_static` | 84 | 7607 | 7607 / 0 / 4015 |
| `operations` | 16 | 443 | 443 / 0 / 288 |
| `epoch_processing` | 18 | 175 | 175 / 0 / 52 |
| `sanity` | 2 | 82 | 82 / 0 / 88 |
| `rewards` | 4 | 46 | 46 / 0 / 15 |
| `finality` | 1 | 5 | 5 / 0 / 0 |
| `networking` | 12 | 236 | 236 / 0 / 190 |
| `fork` | 1 | 38 | 38 / 0 / 175 |
| `transition` | 1 | 7 | 48 / 0 / 0 (7 end in `pq`) |
| `fork_choice` | 15 | 99 | 99 / 0 / 43 |
| `fast_confirmation` | 10 | 153 | 153 / 4 / 39 |

Against `fc4c91a`: the 71 pyspec failures on `assert attesting_set.epoch == epoch` are fixed
upstream, so `consolidation_request` has 38 cases (was 10) and `withdrawal_request` 36 (was
9). New handler directories: `operations/builder_preregistration_request` (12 cases),
`epoch_processing/historical_summaries_update` (1), `ssz_static/XMSSSignatures` (a bare list
type, no runner, like the other 22). The only pyspec failures left are four in
`phase0/fast_confirmation` (`test_ffg.py`: the two `..._fails_with_new_validator_activated_in_head_state`
tests; `test_is_one_confirmed.py`: `..._inactive_attester_not_in_balance_source` and
`..._inactive_non_attester_not_in_balance_source`), which have no vector.

The detail of `VECTORS.md` (failing tests, determinism check, slow tests) is that of the
`fc4c91a` generation and was not redone.
