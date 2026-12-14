# Task 1 handover: what compiles with stand-in behaviour

Target spec: `ethereum/consensus-specs` `fc4c91add1d417ef6850d603e69fd7fadcd334a1` (`pq-orbit`).
Task 1 did crypto, types, constants and the state layout. Everything below compiles and is
honest about what it does, but is NOT what the new spec requires. Each entry: file, function,
what it does now, what the spec requires, which task should do it.

"Section" numbers refer to `target/pq-spec/CHANGES.md`.

## What tasks 2 to 4 can build on (API added in task 1)

- `xmss::XmssSecretKey::{from_seed_pruned(seed, first..=last), from_seed_bytes_pruned, leaf_indices,
  sign -> Err(LeafOutOfRange), cache_to_bytes, from_cache_bytes}`; `xmss::Error::{EmptyLeafRange,
  LeafOutOfRange}`. No `from_seed`, `prepare*`, `public_parameter`, `SUBTREE_LEAVES`, cache
  constants.
- `types::xmss_sign(&secret_key, signing_root: Hash256, leaf)` and `types::xmss_verify(&pubkey,
  signing_root: Hash256, &signature)`: the only two places that pad the 32-byte signing root to the
  36-byte XMSS message. No reserved-leaf rule.
- `types::{Bytes36, VrfRoot, VrfProof (33 x Bytes36), shake256(&[&[u8]]), compute_vrf_secret,
  compute_vrf_secret_batch, compute_vrf_leaf, hash_vrf_nodes, compute_vrf_proof_root,
  is_valid_vrf_proof, VrfTree}`.
- Deposit / legacy key helpers (`consensus/types/src/pq/registration.rs`): `is_legacy_pubkey`,
  `compute_legacy_xmss_pubkey`, `compute_legacy_vrf_root`, `compute_deposit_pubkey`,
  `compute_deposit_vrf_root(pubkey, signature)`, `xmss_deposit_pubkey` (XMSS key -> 48-byte name),
  `deposit_xmss_pubkey` (48-byte name -> `Option<XmssPublicKey>`), `pubkey_xmss_bytes`,
  `vrf_root_deposit_signature`.
- `Validator { pubkey: PublicKeyBytes, vrf_root: VrfRoot, .. }` for all forks in memory;
  `ValidatorPq` / `BuilderPq` are the Pq list elements (own SSZ / tree hash / JSON, `Deref` to
  `Validator` / `Builder`). `Validator::xmss_pubkey()`, `Builder::xmss_pubkey()`.
  At Pq, `validator.pubkey` MUST be `xmss_deposit_pubkey(&xmss_key)`: the Pq encodings drop the
  first 12 bytes of `pubkey` without looking at them.
- Views in `consensus/types/src/state/registry.rs`: `ValidatorsRef/Mut/Owned`, `ValidatorsIter`,
  `ValidatorsIterCow`, `ValidatorCow` (same methods as milhouse `AnyList*` / `Cow`),
  `BuildersRef/Mut/Iter`. `BeaconState::{validators, validators_mut, builders, builders_mut,
  set_builders_from_iter, set_validators_from_iter, get_validator_cow -> ValidatorCow}`.
- Attesting sets: container `AttestingSet<E> { epoch, core, orbit, orbit_candidate_count }` with
  `is_core(u64)`, `is_orbit(u64)`, `contains(u64)`, `len()`, `is_empty()`, `validator_indices() ->
  Vec<usize>` (sorted merge); `AttestingSetIndices<E>`; `AttestingValidators<'a, E>` (`Active(epoch)`
  before Pq, `Set(&AttestingSet)` from Pq) with `epoch()`, `contains(index, &validator)`,
  `is_core(index, &validator)`, `is_orbit(index)`.
  `BeaconState::{attesting_sets, attesting_sets_mut, core_entry_balance, core_entry_balance_mut,
  get_attesting_set(epoch), set_attesting_set(set), attesting_validators(epoch),
  get_attesting_candidates(epoch), get_total_active_stake(spec), get_total_core_balance(spec),
  get_active_validator_indices(_unchecked)}`; error `BeaconStateError::AttestingSetUnknown { epoch }`.
- `ChainSpec::{core_size, orbit_size, attestation_subnet_count_pq, subnets_per_node_pq,
  preregistrations_limit}`, `Domain::Orbit`, `EthSpec::{AttestingSetEpochs, AttestingSetLimit,
  MaxAttestationsPq, MaxBuilderPreregistrationRequestsPerPayload}`,
  `ForkName::{participation_flag_weights, sync_reward_weight}`, `consts::pq::*`.
- `types::xmss_schedule_leaves(slots)`, `genesis::{INTEROP_XMSS_SLOTS, interop_xmss_leaves}`
  (both replaced since, see "After the second part of task 4").

## Task 2 (state transition)

| # | File / function | Does now | Spec requires |
|---|---|---|---|
| 2.1 | `consensus/state_processing/src/per_epoch_processing/pq.rs::process_attesting_set_update` (called from `single_pass.rs` after `process_proposer_lookahead`, before `process_ptc_window`; flag `SinglePassConfig::attesting_set_update`) | Stand-in: set of epoch `current + MIN_SEED_LOOKAHEAD + 1` = core of the next epoch's set minus validators that are no longer attesting candidates; empty orbit, `orbit_candidate_count = 0`; nobody enters the core; `core_entry_balance` untouched | Section 5.1: `update_core` (entry budget, `get_core_entry_churn_limit`, `get_core_rank`, `get_core_entrants`, `is_core_entry_frozen`, `get_core_entry_budget`, `get_qualified_core_entrants`, `compute_funded_core_entrants`, `get_displaced_core_validators`, `compute_updated_core`), `compute_orbit` (`DOMAIN_ORBIT`, `ORBIT_SIZE`), `compute_attesting_set` |
| 2.2 | `consensus/state_processing/src/genesis.rs::initialize_pq_genesis` | Sets keys and VRF roots from `pq_data`; attesting sets of epochs 0 and 1 = same core (active unslashed validators, top `CORE_SIZE` by effective balance, ties by lowest index), no orbit. `core_entry_balance` stays 0 | `initialize_attesting_sets` / `compute_upgrade_attesting_set` (`fork.md`): core via `get_core_entrants` ranking (`get_core_rank` tie-break), orbit via `compute_orbit` |
| 2.3 | `per_epoch_processing/single_pass.rs` (rewards) | `is_active_previous/current_epoch` = membership in the attesting set (core or orbit) of that epoch; flag rewards unscaled; justification uses the progressive balances of the whole attesting set | Orbit rewards/penalties and the proposer reward for an orbit attestation scaled by `orbit_candidate_count / len(orbit)`; `process_justification_and_finalization` on the core only (`get_total_core_balance`); flag rewards weighed against the previous epoch's attesting set (sections 5.1, summary item 6) |
| 2.4 | Participation weights: `single_pass.rs` (`PARTICIPATION_FLAG_WEIGHTS`, line ~852), `per_block_processing/process_operations.rs` (~286, ~427), `per_epoch_processing/altair/rewards_and_penalties.rs`, `per_block_processing/altair/sync_committee.rs` | Use the Altair constants 14 / 26 / 14 and `SYNC_REWARD_WEIGHT` 2 | At Pq 15 / 27 / 14 and 0: use `ForkName::participation_flag_weights()` / `sync_reward_weight()` or `consts::pq::*` |
| 2.5 | `consensus/state_processing/src/epoch_cache.rs` (`PreEpochCache`, `EpochStake`, `initialize_epoch_cache`) and `per_epoch_processing/pq.rs::get_total_non_attesting_balance` | Base reward per increment from `max(total_active_balance, increment) + stake of active validators outside the attesting set` | `get_base_reward_per_increment` from `get_total_active_stake(state)` = `max(increment, all active stake)` (differs only if the attesting set has less than one increment); `get_attester_base_reward` in the proposer reward |
| 2.6 | `per_epoch_processing/pq.rs::apply_new_validator_deposit_pq` | Implements the new-validator branch of the spec's `apply_pending_deposit` (XMSS key from the deposit, VRF root from the signature field, legacy key + immediate exit for a BLS-named deposit, no signature check) | Done for that branch. NOT done: the lookup of an existing validator. `single_pass.rs` (~line 500) and `PendingDepositsContext::new` look validators up by `deposit.pubkey` as is; a BLS-named deposit must be looked up by `xmss_deposit_pubkey(&compute_deposit_pubkey(&deposit.pubkey))`, or a second validator with the same legacy key is created |
| 2.7 | `BeaconState::add_validator_to_registry(pubkey, withdrawal_credentials, amount, spec)` (types) | No `vrf_root` parameter: the new validator has `vrf_root = 0` until the caller sets it (as 2.6 does) | Spec's `add_validator_to_registry(state, pubkey, vrf_root, ..)`; decide whether to add the parameter |
| 2.8 | `per_block_processing/pq.rs::apply_parent_execution_payload_pq` | Registration requests are no longer processed. `requests.builder_preregistrations` are length-checked but NOT processed | `process_builder_preregistration_request`, `get_builder_preregistration`, `remove_builder_preregistration`; `process_preregistration_expiry` for builder preregistrations too (`per_epoch_processing/pq.rs::process_preregistration_expiry` only expires validator ones) |
| 2.9 | `per_block_processing/pq.rs::process_deposit_request_pq` | Preregistration check only for XMSS-named deposits; VRF root compared on 36 bytes | Spec uses `compute_deposit_pubkey(deposit_request.pubkey)` for the lookup (same result unless a preregistered key equals a legacy key) |
| 2.10 | `per_block_processing/process_operations.rs`: builder deposits / exits, withdrawal and consolidation requests; `per_block_processing/withdrawals.rs` | Unchanged Gloas logic keyed by the 48-byte field. The effective-balance-cap sweep was removed (inherited sweep) | Sections 5.1 "requests": XMSS-named keys (`pubkey[12:]`), BLS-named requests ignored, builder deposits against `builder_preregistrations`, no deposit signature checks, `is_pending_validator` on `compute_deposit_pubkey` |
| 2.11 | `per_block_processing/pq.rs::process_validator_preregistration_request` | Uses `preregistrations_limit`, checks "is a validator" through the pubkey cache name and pending deposits by equal 48-byte name | Spec's `is_pending_validator` compares `compute_deposit_pubkey(pending.pubkey)` (covers BLS-named pending deposits' legacy keys) |
| 2.12 | `consensus/state_processing/src/upgrade/pq.rs::upgrade_state_to_pq` | Structural only: every validator and builder gets the legacy XMSS key / VRF root of its BLS key (the inert Heze state has no registrations), empty attesting sets, `core_entry_balance = 0`, pubkey cache reset. No exits, no re-keyed pending deposits, no builder payment settlement, no `initialize_attesting_sets` | `fork.md` (section 5.2), only if a live Heze -> Pq transition ever becomes in scope |
| 2.13 | `BeaconState::compute_beacon_proposer_indices` / `get_proposer_candidate_indices_pq` (types) | Proposers drawn from `get_attesting_candidates(epoch)` (active, not slashed) | Matches the new spec; listed so that task 2 checks it against the vectors |
| 2.14 | `Validator::get_max_effective_balance` (types) | Lower bound of the credential-encoded cap is `MAX_EFFECTIVE_BALANCE_ELECTRA` | Matches the new spec; check against vectors |
| 2.15 | `testing/ef_tests` | Handlers `reserve_rewards`, `seat_updates`, `exit_unseated_entrants` (epoch processing) and `validator_pq_registration_request` (operations) deleted. No `attesting_set_update` handler, no `builder_preregistration_request` operation. `Config` overrides `CORE_SIZE` / `ORBIT_SIZE` load through `ChainSpec` config serde | Add `EpochTransition` + `#[test]` for `attesting_set_update` (section 7.8), the new operations, `load_config` in `cases/fork.rs` etc. |
| 2.16 | `testing/ef_tests/src/cases/ssz_static.rs` | `ssz_limit` suite is loaded and checked (`at_limit`: decode, root, re-encode; `over_limit`: must not decode) for container handlers. The standalone list handlers (`Attestations`, `AttestingSetIndices`, `Transactions`, ...) have no runner: their vectors are not read | Optional: runners for bare list types (section 7.8) |

## Task 3 (fork choice, fast confirmation, networking, beacon node)

| # | File / function | Does now | Spec requires |
|---|---|---|---|
| 3.0 | `beacon_node/beacon_chain/src/validator_pubkey_cache.rs::ValidatorPubkeyCache::import` (and `DatabasePubkey`) | BLOCKING for every beacon-chain test at Pq: decompresses each `validator.pubkey` as a BLS key. At Pq every validator is now named by `XMSS_DEPOSIT_PREFIX + XMSS key` (12 zero bytes first), which is not a BLS key, so the import fails with `InvalidValidatorPubkeyBytes` (real BLS) as soon as a Pq state is imported. Before, only XMSS-named deposits had this problem. `types::PubkeyCache` (bytes -> index) is fine | A cache that does not decompress the keys of Pq validators (no BLS key exists for them). Also check every lookup of a validator by BLS keypair in `test_utils.rs` (`validator_keypairs`), the HTTP API (`ValidatorId::PublicKey`) and the validator monitor: at Pq the 48-byte id is `xmss_deposit_pubkey(&xmss_key)` |
| 3.1 | `consensus/proto_array/src/justified_balances.rs::from_justified_state` | Counts the attesting set (core + orbit) of the state's current epoch via `state.attesting_validators(epoch)` | Core only (`AttestingValidators::is_core`), section 5.3 |
| 3.2 | `consensus/fast_confirmation/src/balance_source.rs` | Same: core + orbit of the current epoch | Core only (section 5.3) |
| 3.3 | `beacon_node/store/src/hdiff.rs::ValidatorsDiff` | Diff entries use the pre-Pq `Validator` SSZ (121 bytes), which has no `vrf_root`. A Pq validator that first appears in a diff is rebuilt with `vrf_root = 0`, and `y == x` now also compares `vrf_root` | A Pq-aware diff entry (or a second diff for VRF roots). Until then Pq states rebuilt from hdiffs can have a wrong state root when validators were added since the snapshot |
| 3.4 | `beacon_node/beacon_chain/src/attestation_rewards.rs` | Eligibility from `attesting_validators(previous_epoch)`; ideal rewards unscaled, Altair weights | Orbit scaling, Pq weights (with 2.3 / 2.4) |
| 3.5 | `beacon_node/beacon_chain/src/beacon_block_reward.rs`, `beacon_node/operation_pool/src/attestation.rs` | Altair `PARTICIPATION_FLAG_WEIGHTS`; `operation_pool/src/lib.rs` (~429) and `block_production/pq_attestations.rs` (~73) cap at `MaxAttestationsElectra` (8) | Pq weights; `MAX_ATTESTATIONS_PQ` (16, `E::MaxAttestationsPq`); orbit-scaled proposer reward |
| 3.6 | Networking: `ChainSpec::{attestation_subnet_count_pq, subnets_per_node_pq}` exist but nothing reads them; `MetaData` unchanged | One attestation subnet at Pq, `MetaData` without `syncnets`, `GetMetaData v4`, reordered attestation gossip validation (section 5.4) |
| 3.7 | `beacon_node/beacon_chain/src/test_utils.rs` (harness signing) | Signs along `types::pq::leaf_schedule` with interop keys over `genesis::interop_xmss_leaves()` (`INTEROP_XMSS_SLOTS = 4096` slots, 32,768 leaves, about 0.6 s of key generation per validator with real crypto). Signing past slot / epoch 4095 fails with `LeafOutOfRange` | Decide the range (timings in the task 1 report); task 4 replaces the schedule by a leaf counter |
| 3.8 | `beacon_node/beacon_chain/tests/store_tests.rs`, `beacon_node/http_api/tests/interactive_tests_minimal.rs` (release-only tests) | Compile. The reserved-leaf rejection cases were deleted. "Reserve" tests now set `core_size = n, orbit_size = 0` and rely on the stand-ins 2.1 / 2.2 (no orbit) | Rework with the real attesting sets |
| 3.9 | Comments in `beacon_node/beacon_chain/src/{block_verification, historical_blocks, attestation_verification/pq, payload_envelope_verification/gossip_verified_envelope, payload_attestation_verification/gossip_verified_payload_attestation, beacon_chain}.rs` | Still say "the key that the validator registered"; the code reads `state.get_validator_xmss_pubkey` etc., which now read the registry | Wording only |
| 3.10 | `get_slot_committee` from the head's ancestor, removal of the whole-epoch shortcut, envelope backfill verification, weak subjectivity period on the core | Not touched | Sections 5.3, 5.4, 5.7 |

## Task 4 (validator client, genesis tooling, simulation)

| # | File / function | Does now | Spec requires / to decide |
|---|---|---|---|
| 4.1 | `consensus/types/src/pq/leaf_schedule.rs` | Kept, but compacted so that it fits a pruned key: one region from leaf 2^15, 8 leaves per number `n`; slot `n` uses offsets 0, 2, 3, 4 and the attestation with target epoch `n` uses offset 1 (was: attestations at `2^15 + epoch`, slots at `2^15 + 2^29 + 8 * slot`). `xmss_schedule_leaves(slots)` gives the key range for the first `slots` slots and epochs | `XMSSLeafCounter` / `get_next_xmss_leaf_index` (validator guide): a plain counter, leaf 0 for the proof of possession. Redesign with the slashing-protection `signed_leaves` table |
| 4.2 | `validator_client/lighthouse_validator_store/src/pq.rs` | The on-disk XMSS tree cache (`xmss_cache.rs`, `Config::xmss_cache_dir`, `validator_client/src/config.rs::XMSS_CACHE_DIR`) and the bottom-tree `PreparationWindow` are deleted. `prepare_pq_keys` / `maintain_pq_keys` only expand the XMSS key (hashing all its leaves) and the VRF tree | New cache on `XmssSecretKey::{cache_to_bytes, from_cache_bytes}` if key generation at startup is too slow (2^20 leaves: about 20 s per key) |
| 4.3 | `validator_client/signing_method/src/pq.rs::PqSigner` | `new(identity, seeds, xmss_leaves, vrf_tree_depth)`, `from_seeds(seeds, xmss_leaves, vrf_tree_depth) -> Result`; `xmss_key_with` removed; `Error::ReservedXmssLeaf` removed | Leaf counter state |
| 4.4 | `common/account_utils/src/pq_validator_definitions.rs` | New optional `xmss_leaves: { first, last }` per definition; `initialized_validators` refuses an enabled definition without it (`Error::MissingPqXmssLeaves`). `validator_pubkey: Option<PublicKeyBytes>` (BLS name of a validator that registered before the fork) is still there | Every Pq validator is named by `XMSS_DEPOSIT_PREFIX + key`; decide where the leaf range of a key lives (keystore, definition, deposit tooling) |
| 4.5 | `crypto/eth2_keystore/src/pq.rs` | `PQ_PUBKEY_LEN = 36`: the keystore's `pubkey` is 72 hex characters. The ERC-8519 test vectors in `crypto/eth2_keystore/tests/pq.rs` carry the ERC's 32-byte key followed by 4 bytes | ERC-8519 pins 64 hex characters: align with whatever the ERC does for 36-byte keys |
| 4.6 | `beacon_node/genesis/src/pq.rs` | `PqKeys::from_seeds(xmss_seed, vrf_seed, xmss_leaves, vrf_tree_depth) -> Result`, `interop(..) -> Result`, `interop_pq_keys(..) -> Result`; interop range as in 3.7; `INTEROP_VRF_TREE_DEPTH = 14` unchanged | Interop / devnet key ranges, deposit tooling with `vrf_root_deposit_signature` |
| 4.7 | `testing/simulator/src/pq_sim.rs` | `spec.core_size = 80% of validators`, `spec.orbit_size = 0` in place of `max_active_validators` | Sim expectations once the orbit exists |
| 4.8 | `validator_client/src/lib.rs::install_interop_pq_signers` | Uses `genesis::interop_xmss_leaves()` | Follows 4.6 |
| 4.9 | Validator client identity: `initialized_validators` (PQ signers keyed by a `validator_pubkey`), `install_interop_pq_signers` (keyed by the BLS pubkey of the interop keypair), duty services | Signers are still attached to the BLS public key of the validator, and indices are looked up by that key | At Pq the registry (and so the beacon API) knows a validator only by `xmss_deposit_pubkey(&xmss_key)` = `PqValidatorIdentity::deposit_pubkey()`. With an interop Pq genesis the BLS key is in no state, so index lookups by BLS key find nothing and `pq-sim` validators get no duties until signers are keyed by the XMSS name |
| 4.10 | `validator_client/slashing_protection/src/slashing_database.rs` (`signed_leaves` table) | `CHECK(length(xmss_public_key) = 36)` (was 32). The table is only created if missing, so a database that already has the table with the 32-byte check rejects every leaf reservation; there is no migration | Migration or a note for operators once the leaf counter redesign settles the table |
| 4.11 | `validator_client/initialized_validators/src/pq_fixtures/erc8519-*.json` | The ERC-8519 vectors with their `pubkey` replaced by the leanXMSS key of the vector's seed over leaves `0..=15` (36 bytes; the keystore checksum does not cover `pubkey`). `crypto/eth2_keystore/tests/pq.rs` keeps the ERC's 32-byte key followed by `0a0b0c0d`, since that crate never derives the key | Follow the ERC once it defines 36-byte keys and how a key's leaf range is recorded |

## Gloas-inherited types found by the new `ssz_limit` suite (any task)

`testing/ef_tests/src/cases/ssz_static.rs::UNENFORCED_LIMIT_CASES` skips two over-limit cases as
known failures, because the Rust types decode a list longer than its spec limit:

- `Attestation.aggregation_bits` (`AttestationGloas` / `AttestationPq`): `ProgressiveBitList` has
  no bounded form (spec: `AggregationBits`, limit `MAX_VALIDATORS_PER_COMMITTEE *
  MAX_COMMITTEES_PER_SLOT`).
- `BeaconState.payload_expected_withdrawals` (Gloas, Heze, Pq): `milhouse::ProgressiveList<Withdrawal>`
  has no limit (spec: `Withdrawals`, limit `MAX_WITHDRAWALS_PER_PAYLOAD`).

Remove an entry from the list when its type enforces the limit; the case then has to pass.

## Not determinable in task 1 / checks left

- Only `ssz_static` was run against the new vectors (fork pq, minimal, `fake_crypto`: 52 handlers,
  6,432 cases, 6,430 passed, 2 skipped as the known failures above). Every other Pq runner is
  expected to fail until tasks 2 and 3.
- The release-only Pq tests of `beacon_chain` (`store_tests::pq_*`) and `http_api`
  (`pq_validator_endpoints`) compile but were not run; 3.0 stops them at harness start.
- `beacon_node/genesis` `interop::test::pq_interop_state` passes on the default (mainnet) preset:
  it now builds `2 * SLOTS_PER_EPOCH` validators, because with 16 validators the mainnet preset
  has slots without a committee, for which no PTC can be drawn. With `spec-minimal` that is the
  same 16 validators as before (not run in task 1). It covers the stand-ins 2.1 and 2.2 over 3
  epochs.
- `PQ_TODO.md` was not edited (per instructions); its description of the stack is that of the old
  spec.

## After task 2

Task 2 did the state transition (block processing, epoch processing, genesis) and the spec-test
runners `operations`, `epoch_processing`, `sanity`, `rewards`, `finality`. Results are at the
end of this section.

### Task 2 table: status

| # | Status |
|---|---|
| 2.1 | Done. `per_epoch_processing/pq.rs::{process_attesting_set_update, update_core, get_core_rank, get_core_entrants}` and private helpers (`get_core_entry_churn_limit`, `is_core_entry_frozen`, `get_core_entry_budget`, `get_qualified_core_entrants`, `compute_funded_core_entrants`); `BeaconState::{compute_orbit, compute_attesting_set}` (types) |
| 2.2 | Done. `per_epoch_processing/pq.rs::initialize_attesting_sets` (the spec's `initialize_attesting_sets` / `compute_upgrade_attesting_set`), called by `genesis.rs::initialize_pq_genesis` |
| 2.3 | Done. Flag deltas weighed against the previous epoch's attesting set, orbit rewards and penalties scaled per flag (`single_pass.rs`), proposer reward for an orbit attester scaled (`process_operations.rs::gloas::process_attestation` with `per_block_processing/pq.rs::get_attesters`), justification on the core only (`altair/justification_and_finalization.rs`, `ProgressiveBalancesCache` core target balances) |
| 2.4 | Done for the code that runs at Pq: `single_pass.rs`, `process_operations.rs::gloas`, `altair/rewards_and_penalties.rs::get_flag_weight(flag_index, fork_name)`. `altair/sync_committee.rs` still reads the Altair `SYNC_REWARD_WEIGHT`: a Pq block has no sync aggregate, so it never runs at Pq |
| 2.5 | Done. `epoch_cache.rs`: `PreEpochCache.total_active_stake`, `EpochStake { is_attesting, is_active }`; base reward from `max(increment, stake of every active validator)` at Pq. `get_total_non_attesting_balance` is deleted |
| 2.6 | Done. `per_epoch_processing/pq.rs::apply_pending_deposit_pq` is the whole spec function; `single_pass.rs::PendingDepositsContext` looks validators up by `xmss_deposit_pubkey(&compute_deposit_pubkey(&deposit.pubkey))` and knows the validators that earlier deposits of the same epoch create (a second deposit for a new legacy-key validator is postponed) |
| 2.7 | Done as a second function: `BeaconState::add_pq_validator_to_registry(&xmss_pubkey, vrf_root, withdrawal_credentials, amount, spec)`. `add_validator_to_registry` is unchanged |
| 2.8 | Done. `per_block_processing/pq.rs::{process_builder_preregistration_request, get_builder_preregistration, retain_builder_preregistrations}`; `process_preregistration_expiry` expires builder preregistrations too; the pre-fork parent check also requires no builder preregistrations |
| 2.9 | Done. `process_deposit_request_pq` uses `compute_deposit_pubkey` |
| 2.10 | Done. `per_block_processing/pq.rs::process_builder_deposit_request_pq`; `process_operations.rs`: withdrawal and consolidation requests that name a BLS key are ignored at Pq, builder exit requests take the key from the last 36 bytes, `is_valid_switch_to_compounding_request` has no Pq arm any more; `BeaconState::switch_to_compounding_validator` has no Pq arm; `queue_excess_active_balance` writes an all-zero signature field at Pq |
| 2.11 | Done. `per_block_processing/pq.rs::is_pending_validator` |
| 2.12 | NOT done (out of scope, Heze is inert): `upgrade/pq.rs::upgrade_state_to_pq` is still structural and leaves empty attesting sets. A state that comes out of it cannot be processed (`AttestingSetUnknown`). `initialize_attesting_sets` is ready to be called there |
| 2.13, 2.14 | Checked: the vectors pass with task 1's code |
| 2.15 | Done, see "Harness" below |
| 2.16 | Not done (optional): no runner for the bare list types of `ssz_static/ssz_limit` |

Also done, from section 9 "Task 2" of the inventory (this file lists it as 3.10): the Pq arm of
`BeaconState::compute_weak_subjectivity_period` (`compute_weak_subjectivity_period_pq`,
`BeaconState::get_core_entry_churn_limit`), with a unit test on the numbers of the pyspec test
`test_weak_subjectivity_period_counts_core_entry`. Nothing in the beacon node was changed for it.

### New and changed API

types:

- `AttestingSet::{counted_participation(validator_index: u64, flags) -> CountedParticipation,
  scale_orbit_amount(amount: u64) -> Result<u64, ArithError>}`. The second is the orbit factor
  `amount * orbit_candidate_count / len(orbit)`; it fails for an empty orbit, call it for orbit
  members only.
- `BeaconState::{compute_orbit(epoch, &orbit_candidates: &[usize], spec) -> Vec<u64>,
  compute_attesting_set(epoch, core: Vec<u64>, &candidates: &[usize], spec) -> AttestingSet<E>,
  counted_participation(validator_index: usize, epoch, flags) -> CountedParticipation,
  add_pq_validator_to_registry(..) -> usize, get_core_entry_churn_limit(spec) -> u64}`.
- `CountedParticipation { flags: ParticipationFlags, is_core: bool }`: the participation of a
  validator at an epoch as the progressive balances count it (no flag for a validator outside the
  attesting set of the epoch; `is_core` = its target vote justifies; before Pq the flags as they
  are and `is_core = true`).
- `ProgressiveBalancesCache`: `on_new_attestation(epoch, is_slashed, is_core, flag_index,
  effective_balance)`, `on_slashing(previous: CountedParticipation, current: CountedParticipation,
  effective_balance)`, `on_effective_balance_change(is_slashed, current: CountedParticipation, old,
  new)`; new `previous_epoch_core_target_attesting_balance()`,
  `current_epoch_core_target_attesting_balance()`; `EpochTotalBalances.core_target_balance`. The
  existing `*_target_attesting_balance()` are the whole attesting set (core + orbit): they are what
  rewards use, NOT what justifies at Pq.
- `compute_weak_subjectivity_period_pq(total_core_balance, exit_churn, activation_churn,
  consolidation_churn, core_entry_churn, spec)`.

state_processing:

- `per_epoch_processing::altair::process_justification_and_finalization(state, spec)`: new `spec`
  parameter (callers in `fork_choice.rs`, `attestation_rewards.rs`, the `unrealized_checkpoints`
  test and ef_tests are updated). At Pq it weighs the core target balances against
  `get_total_core_balance`, which walks the core of the current epoch on every call (fork choice
  calls it for every block).
- `per_epoch_processing::altair::rewards_and_penalties::get_flag_weight(flag_index, fork_name)`.
- `common::update_progressive_balances_cache::update_progressive_balances_on_attestation(state,
  epoch, flag_index, effective_balance, slashed, validator_is_core)`.
- `per_epoch_processing::pq`: `apply_pending_deposit_pq(state, &deposit, spec) ->
  Result<Option<usize>, _>` (replaces `apply_new_validator_deposit_pq`), `CoreRank = (u64, u64,
  u64)`, `get_core_rank(state, seed, validator_index, spec)`, `get_core_entrants(state, seed, &core,
  &candidates, spec) -> Vec<(CoreRank, u64)>`, `update_core(state, epoch, &candidates, spec) ->
  Vec<u64>`, `process_attesting_set_update(state, spec)`, `initialize_attesting_sets(state, spec)`,
  `process_preregistration_expiry(state)`. `seed` is `state.get_seed(epoch, Domain::Orbit, spec)`
  for the epoch the core is for.
- `per_block_processing::pq`: `Attester { base_reward, is_core }`, `get_attesters(state,
  target_epoch, attesting_indices) -> Vec<Attester>` (`base_reward` is the spec's
  `get_attester_base_reward`), `process_builder_deposit_request_pq`,
  `process_builder_preregistration_request`, `get_builder_preregistration`,
  `retain_builder_preregistrations`.
- `epoch_cache::EpochStake` is now a struct `{ is_attesting, is_active }`;
  `single_pass::ValidatorInfo` has `is_orbit_previous_epoch`.

### What tasks 3 and 4 must follow

- Membership: committees, `get_active_validator_indices`, the total active balance and every churn
  limit are over core + orbit of the epoch. The orbit is drawn anew for every epoch, so a validator
  can attest in one epoch and not in the next. The state holds the sets of the previous, current
  and next epoch; `process_attesting_set_update` at the end of epoch `N` writes the set of `N + 2`
  over that of `N - 1`. Duties for an epoch exist only once its set is in the state (same lookahead
  as the committees). Proposers are drawn from every active, unslashed validator, in the attesting
  set or not.
- Genesis (interop included): the genesis core is the first `CORE_SIZE` candidates by `get_core_rank`
  (balance, then the hash of the `DOMAIN_ORBIT` seed of epoch 0 and the index, then the index), not
  by lowest index; the sets of epochs 0 and 1 each have an orbit of up to `ORBIT_SIZE` of the
  others. Tests that set `core_size = n, orbit_size = 0` to get "the first n validators"
  (3.8, 4.7) get a seed-dependent core when balances tie. With equal balances and a full core,
  outsiders rotate into the core by rank as the entry budget (`core_entry_balance`, half the
  consolidation churn per epoch) allows.
- Rewards (3.4, `attestation_rewards.rs`): `get_flag_weight` there is already fork-aware and the
  base reward already uses `get_total_active_stake`; still wrong at Pq: `active_increments` must be
  the stake of the PREVIOUS epoch's attesting set (`max(increment, sum of effective balances of its
  core and orbit)`), and each flag reward and penalty of a previous-epoch orbit validator must be
  multiplied by `orbit_candidate_count / len(orbit)` after the per-flag division
  (`AttestingSet::scale_orbit_amount`). Inactivity penalties are not scaled.
- Proposer reward (3.5, `beacon_block_reward.rs`, `operation_pool/src/attestation.rs` max cover):
  use `per_block_processing::pq::get_attesters(state, data.target.epoch, indices)` for the base
  reward of each attester (scaled for the orbit) and `fork_name.participation_flag_weights()`.
- Justification / fork choice: `process_justification_and_finalization` is core-only now, so
  unrealized justification in fork choice follows without further change. 3.1 and 3.2 (justified
  balances, fast confirmation: core only) are untouched.
- `http_api/src/validator_inclusion.rs` and the metrics in `update_progressive_balances_cache.rs`
  still report the target balance of the whole attesting set; the justifying balance is
  `*_core_target_attesting_balance()` against `get_total_core_balance`.
- Slashing and anything else that calls into the progressive balances at Pq needs the attesting
  sets of the previous and current epoch in the state (`counted_participation`).
- Deposits: a validator is created through `add_pq_validator_to_registry`; lookups by a 48-byte
  request or deposit key go through `xmss_deposit_pubkey(&compute_deposit_pubkey(&key))` (deposits,
  builder deposits) or the raw 48 bytes after an `is_legacy_pubkey` rejection (withdrawal,
  consolidation requests).
- Cost to know about: `update_core` computes one SHA-256 per candidate outside the core in every
  epoch transition (the tie-break of `get_core_rank`), then sorts them; `compute_orbit` calls
  `compute_shuffled_index` once per orbit seat.

### Harness (`testing/ef_tests`)

- New `EpochTransition` `AttestingSetUpdate` (`epoch_processing_attesting_set_update`); new
  operation `BuilderDepositRequestPq` (`operations_builder_deposit_requests_pq`, runs with
  `fake_crypto` too; `BuilderDepositRequest` no longer runs for Pq). There is no
  `operations/builder_preregistration_request` vector directory, so no runner for it.
- `cases/rewards.rs` applies the case `config.yaml`.
- `cases/common.rs::testing_spec_with_config`: a Pq case whose `config.yaml` leaves the forks
  unscheduled (every `*_FORK_EPOCH` far in the future: pyspec's `spec_configured_state_test`, used
  by all `attesting_set_update` cases and by the `fork` cases) keeps the fork schedule of the
  testing spec (Pq from genesis). For such a case `process_parent_execution_payload` would take the
  post-fork branch where the pyspec takes the pre-fork one; no current case of the runners above
  depends on it. `cases/fork.rs` and `cases/transition.rs` still do not read `config.yaml`.
- `cases/epoch_processing.rs` builds the committee caches of the epochs whose attesting set the
  state holds: the `pre` states of the steps after `process_attesting_set_update` (`ptc_window`,
  `preregistration_expiry`) no longer hold the previous epoch's set.

### Results (fork pq, minimal, vectors of `fc4c91a`)

Commands (filter `F='test(/^(operations_|epoch_processing_|sanity_|rewards|finality)/)'`):

- `EF_TESTS_FORK=pq cargo nextest run --release -p ef_tests --features "ef_tests,spec-minimal,fake_crypto" --no-fail-fast --success-output immediate -E "$F"`
- the same without `fake_crypto` (real XMSS)
- the same with `EF_TESTS_FORK=gloas` and `fake_crypto` (regression of the shared code)

Both Pq runs: 39 handlers, 669 cases loaded, 0 failed. Per handler the same in both modes:
`operations`: attestation 68, attester_slashing 30, block_header 6, builder_deposit_request 28 (3
of the 31 directories hold no data), builder_exit_request 7, consolidation_request 10,
deposit_request 20, execution_payload_bid 19, parent_execution_payload 33, proposer_slashing 41,
randao 2, validator_preregistration_request 5, voluntary_exit_request 11, withdrawal_request 9,
withdrawals 87. `epoch_processing`: attesting_set_update 10 (6 of the 16 directories hold no data),
builder_pending_payments 7, effective_balance_updates 3, inactivity_updates 19,
justification_and_finalization 10, participation_flag_updates 12, pending_consolidations 13,
pending_deposits 47, pending_deposits_churn 4, preregistration_expiry 2, proposer_lookahead 5,
ptc_window 1, randao_mixes_reset 1, registry_updates 10, rewards_and_penalties 18, slashings 4,
slashings_reset 1. `sanity`: blocks 58, slots 17. `rewards`: basic 11 (10 passed, `empty` skipped
by the runner's rule for the genesis epoch, as for every fork), inactivity_scores 12, leak 13,
random 10. `finality` 5.

Skipped by `bls_setting` and counted in the numbers above: with `fake_crypto` the 53 cases marked
`bls_setting: 1` (attestation 11, attester_slashing 19, builder_deposit_request 1, deposit_request
2, execution_payload_bid 2, proposer_slashing 6, pending_deposits 8, sanity/blocks 4); with real
crypto the 6 cases marked `bls_setting: 2` (attestation 3, sanity/blocks 3).

Gloas regression (`fake_crypto`): 50 test functions pass; 38 handlers, 642 cases, 0 failed
(rewards/basic `empty` skipped as above).

Unit tests: `cargo nextest run -p genesis --features spec-minimal -E 'test(/pq/)'` and the same
without `spec-minimal`: 3 of 3 pass each (`pq_interop_state`, new `pq_interop_state_with_orbit`,
`interop_keys_are_deterministic_and_cached`); `-p types -E 'test(/weak_subjectivity|attesting_set/)'`
7 of 7. `cargo check --workspace --all-targets` and `cargo fmt --all -- --check` are clean.

Not covered by any vector or unit test: `process_builder_preregistration_request` (its three pyspec
tests emit no data), the cap of the frozen entry budget at `MAX_EFFECTIVE_BALANCE_PQ`, the
`MIN_VALIDATOR_WITHDRAWABILITY_DELAY = 0` branch of a second deposit for a new legacy-key validator.

## After task 3

Task 3 did fork choice, fast confirmation, networking and the beacon node, against the spec at
`db79612` (`DELTA-db79612.md` lists what changed since the commit this file was written for,
and what of tasks 1 and 2 was done again for it).

### Task 3 table: status

| # | Status |
|---|---|
| 3.0 | Done. `ValidatorPubkeyCache` holds no decompressed key for a validator that an XMSS public key names (`is_legacy_pubkey` tells), knows it by name and index, and stores the 48-byte name in the database where a BLS validator has its uncompressed key (the length tells the two apart, no schema change). `get_database_pubkey` feeds the database invariant check |
| 3.1 | Done. `JustifiedBalances::from_justified_state` gives a balance to the unslashed core only, which also gives `is_head_weak` its voter filter: the equivocating score is built from these balances |
| 3.2 | Done. `BalanceSourceData` counts the core only and says so (`counts_core_only`), which switches the whole-epoch shortcut of `compute_committee_weight_between_slots` off |
| 3.3 | Done. `HDiff::V1` is the diff to a Pq state: each entry of its validators diff is followed by the 36-byte VRF root (zero for an unchanged one). `V0` and its bytes are unchanged for the forks before |
| 3.4 | Done. `attestation_rewards.rs`: the participating balance of a flag is weighed against the stake of the previous epoch's attesting set, and the flag rewards and penalties of its orbit are scaled |
| 3.5 | Done for `beacon_block_reward.rs` (Pq weights, `pq::get_attesters` base rewards) and block packing (`MaxAttestationsPq`, slashings first within their two caps). The max cover of `operation_pool/src/attestation.rs` does not apply: Pq attestations are not in the operation pool |
| 3.6 | Done: `ChainSpec::{attestation_subnet_count_at_fork, subnets_per_node_at_fork, attestation_subnet_prefix_bits_at_fork}`; `SubnetId::compute_subnet` takes the count of the fork at the slot, `compute_attestation_subnets` takes the fork; the subnet service is on subnet 0 for good at Pq and ignores duty subscriptions; `MetaDataV4` is the wire form of `GetMetaData v4` (a peer's answer is kept as a `MetaDataV3` without `syncnets` bits); `build_enr` takes the fork and leaves `syncnets` out at Pq. Attestation gossip: seen check first, `[IGNORE]` before the fork. Not done: scoring parameters, a fork that changes the subnets while the node runs |
| 3.7 | NOT done: the key range is a decision of task 4 |
| 3.8 | Done. The rewards test has a core, an orbit of 4 of 8 candidates, and validators outside the set; the slashing tests follow the two caps; new `pq_fast_confirmation_runs_and_restarts` |
| 3.9 | Done |
| 3.10 | Done. Fast confirmation takes the committees of the epoch before the previous one from the window it built before, or from a shuffling source that the beacon chain loads (`FastConfirmationRule::{shuffling_source_needed, initial_shuffling_source_needed}`, `canonical_head.rs::load_fcr_shuffling_source`): the state of the last block of that epoch. The envelope signature is verified after the consistency checks (Gloas too). Backfill already checked the bid binding and the block hash (`verify_envelope_payload_hash`) and skips builders it cannot identify |

### New and changed API (task 3 and the delta)

- `AttestingSet`: `new(epoch, core, orbit, orbit_candidate_count)`, `core()`, `orbit()`,
  `sorted_core()`; the fields `core` and `orbit` are private. `core()` is in rank order.
- `BeaconState::compute_attesting_set(epoch, core, spec)` reads the candidates itself;
  `compute_orbit` is `compute_orbit_indices`.
- `per_epoch_processing::pq::compute_core_indices_and_update_churn(state, epoch, spec)` replaces
  `update_core`, `get_core_entrants` and the other helpers.
- `per_block_processing::pq::{verify_signature_counts, get_attester_slashing_signature_count}`.
- `OperationPool::get_slashings_pq(state, spec)` (no signature budget argument).
- `SubnetId::compute_attestation_subnets(node_id, fork_name, spec)`.
- `FastConfirmationRule::new(head_root, head_state, shuffling_source, ..)` and
  `on_fast_confirmation(.., head_state, shuffling_source, checkpoint_state, spec)`.
- `lighthouse_network::discovery::build_enr(.., next_fork_digest, fork_name, spec)`.
- `ValidatorsDiff::{compute, apply}` take `with_vrf_roots`.

### What task 4 must follow

- A validator is known to the beacon node by `xmss_deposit_pubkey(&xmss_key)` only, in the
  pubkey cache too: `ValidatorId::PublicKey` and every index lookup take that name.
- One attestation subnet: `compute_subnet` gives 0 for every Pq attestation, and a
  `beacon_committee_subscriptions` call changes nothing at Pq. The validator client can skip it.
- Attestations of the orbit count for rewards and not for fork choice. A simulation with
  `orbit_size > 0` (4.7) has validators that attest in one epoch and not in the next.
- Block production takes attester slashings first; with a pool full of them a block has
  `MAX_ATTESTATION_SIGNATURES_PER_BLOCK - MAX_ATTESTER_SLASHING_SIGNATURES_PER_BLOCK`
  signatures left for attestations.

## After the first part of task 4

| # | Status |
|---|---|
| 4.7 | Done. `pq_sim.rs`: `CORE_PERCENT` 80, `ORBIT_PERCENT` 10; the inclusion check counts core and orbit |
| 4.9 | Done by translating at the beacon API, not by re-keying the client: `ValidatorStore::registry_pubkey(voting_pubkey)` (from Pq on, for a validator with a PQ signer, `PqValidatorIdentity::deposit_pubkey()`) and its inverse `voting_pubkey_of_registry_pubkey`, which `LighthouseValidatorStore` answers from a map of its signers (`pq::Keys::registry_names`). `duties_service.rs` uses the first for `get_beacon_states_validator_id` and the second on the attester, PTC and proposer duties it downloads. Everything inside the client (slashing protection, doppelganger, definitions) keeps its key |
| 4.1 to 4.6, 4.8, 4.10, 4.11 | Not done: they wait for the decisions on leaf use, key ranges and the keystore format (`PQ_TODO.md`, section F) |

## After the second part of task 4 (the leaf counter)

Decided on 2026-12-14: a leaf counter as the spec suggests; interop keys stay at 2^15 leaves
while interop is local; the keystore keeps the 36-byte public key, provisionally.

| # | Status |
|---|---|
| 3.7 | Done. The harness has a leaf counter for each validator (`BeaconChainHarness::sign_xmss(validator_index, signing_root)`, in memory, from leaf 1; a message signed before keeps its leaf). `sign_xmss_at_slot`, `sign_xmss_attestation` and `sign_xmss_at_unscheduled_leaf` are gone. An interop key signs 2^15 - 1 messages; one more panics in the harness |
| 4.1 | Done. `consensus/types/src/pq/leaf_schedule.rs` is deleted (`XmssSlotLeaf`, `xmss_slot_leaf_index`, `xmss_attestation_leaf_index`, `xmss_schedule_leaves`, `XmssLeafIndexError`). The counter is `SlashingDatabase::next_xmss_leaf(txn, validator_pubkey, xmss_public_key, leaves, signing_root) -> Result<u32, NotSafe>`: the leaf that the key signed the message at, or else the leaf after the last row of the key in `signed_leaves` (not before the first of `leaves`), which it records; `NotSafe::XmssLeavesExhausted { last_leaf }` past the last of `leaves`. `NotSafe::ConflictingXmssLeaf` and `reserve_xmss_leaf` are gone. `LighthouseValidatorStore::sign_pq(validator_pubkey, signing_root, slashable)` takes the leaf in the transaction of the slashing check, from leaf 1 of the key or its first leaf if that is later (leaf 0 is the registration's) |
| 4.3 | Nothing to do: the counter state is in the slashing protection database, `PqSigner` is unchanged |
| 4.6, 4.8 | Done as decided. `genesis::INTEROP_XMSS_LEAVES = 2^15` (was `INTEROP_XMSS_SLOTS`); `interop_xmss_leaves()` is `0..=2^15 - 1` and no longer a `Result`. The interop public keys changed with the range (it was `2^15..=2^16 - 1`), and a key now has leaf 0 |
| 4.10 | The counter needs no migration: the table is as it was, with a new index `signed_leaves_signing_root (xmss_public_key, signing_root)` that is created if missing. A database with the 32-byte check of before the re-sync is still not migrated. Rows of a key from the time of the schedule are safe: the counter goes on after the last of them |
| 4.5, 4.11 | Kept as they are, as decided. To do: raise the 36-byte key and the leaf range of a key on ERC-8519 |
| 4.2, 4.4 | Open: a key cache on disk if startup gets slow with larger ranges; where the leaf range of a keystore validator lives (today `xmss_leaves` in the definition) |

What the counter changes in behaviour: a second, different message for a duty that cannot be
slashed (payload timeliness vote, proposer preferences, payload envelope) was refused when the
schedule gave both the same leaf; now it is another message at another leaf and is signed, as
the BLS path signs it. Blocks and attestations are still held back by slashing protection.
