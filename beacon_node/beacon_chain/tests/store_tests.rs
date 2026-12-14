#![cfg(not(debug_assertions))]
#![allow(clippy::result_large_err)]

use beacon_chain::attestation_verification::Error as AttnError;
use beacon_chain::block_verification_types::{LookupBlock, RangeSyncBlock};
use beacon_chain::builder::BeaconChainBuilder;
use beacon_chain::chain_config::FastConfirmationMode;
use beacon_chain::custody_context::CUSTODY_CHANGE_DA_EFFECTIVE_DELAY_SECONDS;
use beacon_chain::data_availability_checker::AvailableBlock;
use beacon_chain::historical_data_columns::HistoricalDataColumnError;
use beacon_chain::schema_change::migrate_schema;
use beacon_chain::test_utils::{
    AttestationStrategy, BeaconChainHarness, BlockStrategy, DiskHarnessType, get_kzg,
    mock_execution_layer_from_parts, test_spec,
};
use beacon_chain::test_utils::{
    SyncCommitteeStrategy, fork_name_from_env, generate_data_column_indices_rand_order,
};
use beacon_chain::{
    BeaconChain, BeaconChainError, BeaconChainTypes, BlockError, ChainConfig, ChainDumpSnapshot,
    NotifyExecutionLayer, ServerSentEventHandler, WhenSlotSkipped,
    beacon_proposer_cache::{
        compute_proposer_duties_from_head, ensure_state_can_determine_proposers_for_epoch,
    },
    custody_context::NodeCustodyType,
    historical_blocks::HistoricalBlockError,
    kzg_utils::{min_columns_for_reconstruction, reconstruct_blob_sidecars},
    migrate::MigratorConfig,
};
use bls::{Keypair, Signature, SignatureBytes};
use fixed_bytes::FixedBytesExtended;
use fork_choice::PayloadStatus;
use fork_choice::PayloadVerificationStatus;
use futures::StreamExt;
use logging::create_test_tracing_subscriber;
use maplit::hashset;
use rand::Rng;
use rand::SeedableRng;
use rand::rngs::StdRng;
use rand_xorshift::XorShiftRng;
use safe_arith::SafeArith;
use slot_clock::{SlotClock, TestingSlotClock};
use ssz::Encode;
use ssz_types::{ProgressiveVariableList, VariableList};
use state_processing::{BlockReplayer, state_advance::complete_state_advance};
use std::collections::HashMap;
use std::collections::HashSet;
use std::convert::TryInto;
use std::str::FromStr;
use std::sync::{Arc, LazyLock};
use std::time::Duration;
use store::database::interface::BeaconNodeBackend;
use store::invariants::InvariantViolation;
use store::metadata::{
    BLOB_INFO_KEY, BlobInfo, CURRENT_SCHEMA_VERSION, DATA_COLUMN_INFO_KEY, DATA_INFO_KEY,
    DataColumnInfo, DataInfo, STATE_UPPER_LIMIT_NO_RETAIN, SchemaVersion,
};
use store::{
    DBColumn, HotColdDB, StoreConfig, StoreOp,
    hdiff::HierarchyConfig,
    iter::{BlockRootsIterator, StateRootsIterator},
};
use store::{ItemStore, KeyValueStore};
use tempfile::{TempDir, tempdir};
use tracing::info;
use types::test_utils::test_arbitrary_instance;
use types::*;

// Should ideally be divisible by 3.
pub const LOW_VALIDATOR_COUNT: usize = 32;
pub const HIGH_VALIDATOR_COUNT: usize = 64;

// When set to true, cache any states fetched from the db.
pub const CACHE_STATE_IN_TESTS: bool = true;

/// A cached set of keys.
static KEYPAIRS: LazyLock<Vec<Keypair>> =
    LazyLock::new(|| types::test_utils::generate_deterministic_keypairs(HIGH_VALIDATOR_COUNT));

type E = Spec;
type TestHarness = BeaconChainHarness<DiskHarnessType<E>>;

/// Retrieve or reconstruct blobs for a given block root. This uses the block's epoch to determine
/// whether to retrieve blobs directly or reconstruct them from columns.
///
/// Returns `None` for Gloas blocks (which have no blob sidecar representation).
fn get_or_reconstruct_blobs<T: BeaconChainTypes>(
    chain: &BeaconChain<T>,
    block_root: &Hash256,
) -> Result<Option<BlobSidecarList<T::EthSpec>>, BeaconChainError> {
    let Some(block) = chain.store.get_blinded_block(block_root)? else {
        return Ok(None);
    };

    if block.fork_name_unchecked().gloas_enabled() {
        return Ok(None);
    }

    if chain.spec.is_peer_das_enabled_for_epoch(block.epoch()) {
        let fork_name = chain.spec.fork_name_at_epoch(block.epoch());
        if let Some(columns) = chain.store.get_data_columns(block_root, fork_name)? {
            let num_required_columns = min_columns_for_reconstruction::<T::EthSpec>();
            if columns.len() >= num_required_columns {
                reconstruct_blob_sidecars(&chain.kzg, columns, None, &block, &chain.spec)
                    .map(Some)
                    .map_err(BeaconChainError::FailedToReconstructBlobs)
            } else {
                Err(BeaconChainError::InsufficientColumnsToReconstructBlobs {
                    columns_found: columns.len(),
                })
            }
        } else {
            Ok(None)
        }
    } else {
        Ok(chain.get_blobs(block_root)?.blobs())
    }
}

fn get_store(db_path: &TempDir) -> Arc<HotColdDB<E, BeaconNodeBackend, BeaconNodeBackend>> {
    let store_config = StoreConfig {
        prune_payloads: false,
        ..StoreConfig::default()
    };
    get_store_generic(db_path, store_config, test_spec::<E>())
}

fn get_store_generic(
    db_path: &TempDir,
    config: StoreConfig,
    spec: ChainSpec,
) -> Arc<HotColdDB<E, BeaconNodeBackend, BeaconNodeBackend>> {
    create_test_tracing_subscriber();
    let hot_path = db_path.path().join("chain_db");
    let cold_path = db_path.path().join("freezer_db");
    let blobs_path = db_path.path().join("blobs_db");

    HotColdDB::open(
        &hot_path,
        &cold_path,
        &blobs_path,
        |_, _, _| Ok(()),
        config,
        spec.into(),
    )
    .expect("disk store should initialize")
}

fn get_harness(
    store: Arc<HotColdDB<E, BeaconNodeBackend, BeaconNodeBackend>>,
    validator_count: usize,
) -> TestHarness {
    // Most tests expect to retain historic states, so we use this as the default.
    let chain_config = ChainConfig {
        archive: true,
        ..ChainConfig::default()
    };
    get_harness_generic(
        store,
        validator_count,
        chain_config,
        NodeCustodyType::Fullnode,
    )
}

fn get_harness_import_all_data_columns(
    store: Arc<HotColdDB<E, BeaconNodeBackend, BeaconNodeBackend>>,
    validator_count: usize,
) -> TestHarness {
    // Most tests expect to retain historic states, so we use this as the default.
    let chain_config = ChainConfig {
        ignore_ws_check: true,
        archive: true,
        ..ChainConfig::default()
    };
    get_harness_generic(
        store,
        validator_count,
        chain_config,
        NodeCustodyType::Supernode,
    )
}

fn get_harness_generic(
    store: Arc<HotColdDB<E, BeaconNodeBackend, BeaconNodeBackend>>,
    validator_count: usize,
    chain_config: ChainConfig,
    node_custody_type: NodeCustodyType,
) -> TestHarness {
    let harness = TestHarness::builder(Spec::default())
        .spec(store.get_chain_spec().clone())
        .keypairs(KEYPAIRS[0..validator_count].to_vec())
        .fresh_disk_store(store)
        .mock_execution_layer()
        .chain_config(chain_config)
        .node_custody_type(node_custody_type)
        .build();
    harness.advance_slot();
    harness
}

/// Check that all database invariants hold.
///
/// Panics with a descriptive message if any invariant is violated.
fn check_db_invariants(harness: &TestHarness) {
    let result = harness
        .chain
        .check_database_invariants()
        .expect("invariant check should not error");

    assert!(
        result.is_ok(),
        "database invariant violations found:\n{:#?}",
        result.violations,
    );
}

fn get_states_descendant_of_block(
    store: &HotColdDB<E, BeaconNodeBackend, BeaconNodeBackend>,
    block_root: Hash256,
) -> Vec<(Hash256, Slot)> {
    let summaries = store.load_hot_state_summaries().unwrap();
    summaries
        .iter()
        .filter(|(_, s)| s.latest_block_root == block_root)
        .map(|(state_root, summary)| (*state_root, summary.slot))
        .collect()
}

/// Builds a `LightClientUpdate` for the given fork,
/// sets `signature_slot` to the provided `marker_slot` so tests can identify which update was returned.
/// Uses `test_arbitrary_instance` for all other fields.
fn make_light_client_update<E: EthSpec>(
    fork_name: ForkName,
    marker_slot: Slot,
) -> LightClientUpdate<E> {
    match fork_name {
        ForkName::Base => panic!("light client updates don't exist pre-Altair"),
        ForkName::Altair | ForkName::Bellatrix => {
            let mut update = test_arbitrary_instance::<LightClientUpdateAltair<E>>();
            update.signature_slot = marker_slot;
            LightClientUpdate::Altair(update)
        }
        ForkName::Capella => {
            let mut update = test_arbitrary_instance::<LightClientUpdateCapella<E>>();
            update.signature_slot = marker_slot;
            LightClientUpdate::Capella(update)
        }
        ForkName::Deneb => {
            let mut update = test_arbitrary_instance::<LightClientUpdateDeneb<E>>();
            update.signature_slot = marker_slot;
            LightClientUpdate::Deneb(update)
        }
        ForkName::Electra => {
            let mut update = test_arbitrary_instance::<LightClientUpdateElectra<E>>();
            update.signature_slot = marker_slot;
            LightClientUpdate::Electra(update)
        }
        ForkName::Fulu => {
            let mut update = test_arbitrary_instance::<LightClientUpdateFulu<E>>();
            update.signature_slot = marker_slot;
            LightClientUpdate::Fulu(update)
        }
        ForkName::Gloas | ForkName::Heze | ForkName::Pq => {
            let mut update = test_arbitrary_instance::<LightClientUpdateGloas<E>>();
            update.signature_slot = marker_slot;
            LightClientUpdate::Gloas(update)
        }
    }
}

#[tokio::test]
async fn light_client_bootstrap_test() {
    let spec = test_spec::<E>();
    let Some(_) = spec.altair_fork_epoch else {
        // No-op prior to Altair.
        return;
    };

    let db_path = tempdir().unwrap();
    let store = get_store_generic(&db_path, StoreConfig::default(), spec.clone());
    let harness = get_harness(store.clone(), LOW_VALIDATOR_COUNT);
    let all_validators = (0..LOW_VALIDATOR_COUNT).collect::<Vec<_>>();
    let num_initial_slots = E::slots_per_epoch() * 7;
    let slots: Vec<Slot> = (1..num_initial_slots).map(Slot::new).collect();

    let genesis_state = harness.get_current_state();
    harness
        .add_attested_blocks_at_slots_with_lc_data(
            genesis_state.clone(),
            &slots,
            &all_validators,
            None,
            SyncCommitteeStrategy::NoValidators,
        )
        .await;

    let finalized_checkpoint = harness
        .chain
        .canonical_head
        .cached_head()
        .finalized_checkpoint();

    let block_root = finalized_checkpoint.root;

    let (lc_bootstrap, _) = harness
        .chain
        .get_light_client_bootstrap(&block_root)
        .unwrap()
        .unwrap();

    let bootstrap_slot = match lc_bootstrap {
        LightClientBootstrap::Altair(lc_bootstrap) => lc_bootstrap.header.beacon.slot,
        LightClientBootstrap::Capella(lc_bootstrap) => lc_bootstrap.header.beacon.slot,
        LightClientBootstrap::Deneb(lc_bootstrap) => lc_bootstrap.header.beacon.slot,
        LightClientBootstrap::Electra(lc_bootstrap) => lc_bootstrap.header.beacon.slot,
        LightClientBootstrap::Fulu(lc_bootstrap) => lc_bootstrap.header.beacon.slot,
        LightClientBootstrap::Gloas(lc_bootstrap) => lc_bootstrap.header.beacon.slot,
    };

    assert_eq!(
        bootstrap_slot.epoch(E::slots_per_epoch()),
        finalized_checkpoint.epoch
    );
}

#[tokio::test]
async fn light_client_updates_test() {
    let spec = test_spec::<E>();
    let Some(_) = spec.altair_fork_epoch else {
        // No-op prior to Altair.
        return;
    };

    let num_final_blocks = E::slots_per_epoch() * 2;
    let db_path = tempdir().unwrap();
    let store = get_store_generic(&db_path, StoreConfig::default(), test_spec::<E>());
    let harness = get_harness(store.clone(), LOW_VALIDATOR_COUNT);
    let all_validators = (0..LOW_VALIDATOR_COUNT).collect::<Vec<_>>();
    let num_initial_slots = E::slots_per_epoch() * 10;
    let slots: Vec<Slot> = (1..num_initial_slots).map(Slot::new).collect();

    let genesis_state = harness.get_current_state();
    harness
        .add_attested_blocks_at_slots(genesis_state.clone(), &slots, &all_validators)
        .await;

    harness.advance_slot();
    harness
        .extend_chain_with_light_client_data(
            num_final_blocks as usize,
            BlockStrategy::OnCanonicalHead,
            AttestationStrategy::AllValidators,
        )
        .await;

    let current_state = harness.get_current_state();

    // calculate the sync period from the previous slot
    let sync_period = (current_state.slot() - Slot::new(1))
        .epoch(E::slots_per_epoch())
        .sync_committee_period(&spec)
        .unwrap();

    // fetch a range of light client updates. right now there should only be one light client update
    // in the db.
    let lc_updates = harness
        .chain
        .get_light_client_updates(sync_period, 100)
        .unwrap();

    assert_eq!(lc_updates.len(), 1);

    // Advance to the next sync committee period
    for _i in 0..(E::slots_per_epoch() * u64::from(spec.epochs_per_sync_committee_period)) {
        harness.advance_slot();
    }

    harness
        .extend_chain_with_light_client_data(
            num_final_blocks as usize,
            BlockStrategy::OnCanonicalHead,
            AttestationStrategy::AllValidators,
        )
        .await;

    // we should now have two light client updates in the db
    let lc_updates = harness
        .chain
        .get_light_client_updates(sync_period, 100)
        .unwrap();

    assert_eq!(lc_updates.len(), 2);
}

/// After a fork the finalized block is still from the previous fork. The finality update must
/// carry that block as a header upgraded to the next fork.
#[tokio::test]
async fn light_client_finality_update_across_next_fork() {
    let mut spec = test_spec::<E>();
    let Some(next_fork_name) = spec.fork_name_at_epoch(Epoch::new(0)).next_fork() else {
        return;
    };
    // The harness cannot produce the merge transition block, and light client does not support
    // Heze or Pq yet.
    if matches!(
        next_fork_name,
        ForkName::Bellatrix | ForkName::Heze | ForkName::Pq
    ) {
        return;
    }
    // The first update of a sync committee period is the best update for that period, so start
    // the period at the fork.
    let next_fork_epoch = spec.epochs_per_sync_committee_period;
    set_fork_epoch(&mut spec, next_fork_name, next_fork_epoch);

    let db_path = tempdir().unwrap();
    let store = get_store_generic(&db_path, StoreConfig::default(), spec);
    let harness = get_harness(store, LOW_VALIDATOR_COUNT);
    let all_validators = harness.get_all_validators();
    let next_fork_slot = next_fork_epoch.start_slot(E::slots_per_epoch());

    let slots: Vec<Slot> = (1..next_fork_slot.as_u64()).map(Slot::new).collect();
    harness
        .add_attested_blocks_at_slots(harness.get_current_state(), &slots, &all_validators)
        .await;

    harness.advance_slot();
    harness
        .extend_chain_with_light_client_data(
            E::slots_per_epoch() as usize,
            BlockStrategy::OnCanonicalHead,
            AttestationStrategy::AllValidators,
        )
        .await;

    let finality_update = harness
        .chain
        .light_client_server_cache
        .get_latest_finality_update()
        .expect("finality update exists");

    let finalized_checkpoint = harness.get_current_state().finalized_checkpoint();
    assert_eq!(
        finality_update.map_with_fork_name(|fork_name| fork_name),
        next_fork_name
    );
    assert!(finality_update.get_attested_header_slot() >= next_fork_slot);
    assert!(finalized_checkpoint.epoch < next_fork_epoch);
    assert_eq!(
        finality_update.get_finalized_header_root(),
        finalized_checkpoint.root
    );

    let sync_period = next_fork_epoch
        .sync_committee_period(&harness.chain.spec)
        .unwrap();
    let light_client_update = harness
        .chain
        .get_light_client_updates(sync_period, 1)
        .unwrap()
        .pop()
        .expect("light client update exists");
    assert_eq!(
        light_client_update.map_with_fork_name(|fork_name| fork_name),
        next_fork_name
    );
    assert!(light_client_update.finalized_header_slot() > Slot::new(0));
    assert!(light_client_update.finalized_header_slot() < next_fork_slot);
}

fn set_fork_epoch(spec: &mut ChainSpec, fork_name: ForkName, epoch: Epoch) {
    match fork_name {
        ForkName::Base => {}
        ForkName::Altair => spec.altair_fork_epoch = Some(epoch),
        ForkName::Bellatrix => spec.bellatrix_fork_epoch = Some(epoch),
        ForkName::Capella => spec.capella_fork_epoch = Some(epoch),
        ForkName::Deneb => spec.deneb_fork_epoch = Some(epoch),
        ForkName::Electra => spec.electra_fork_epoch = Some(epoch),
        ForkName::Fulu => spec.fulu_fork_epoch = Some(epoch),
        ForkName::Gloas => spec.gloas_fork_epoch = Some(epoch),
        ForkName::Heze => spec.heze_fork_epoch = Some(epoch),
        ForkName::Pq => spec.pq_fork_epoch = Some(epoch),
    }
}

/// Verifies that `get_light_client_updates` returns the full requested range
/// even when it crosses a sync committee period boundary after
/// switching to big-endian keys.
#[tokio::test]
async fn get_light_client_updates_crosses_256_period_boundary() {
    let spec = test_spec::<E>();
    if spec.altair_fork_epoch.is_none() {
        // No-op prior to Altair.
        return;
    }

    let db_path = tempdir().unwrap();
    let store = get_store_generic(&db_path, StoreConfig::default(), spec.clone());

    let below = 100u64;
    let cluster: Vec<u64> = (254..=260).collect();
    let above = 500u64;
    let all_periods: Vec<u64> = std::iter::once(below)
        .chain(cluster.iter().copied())
        .chain(std::iter::once(above))
        .collect();

    for &period in &all_periods {
        let epoch = period
            .safe_mul(spec.epochs_per_sync_committee_period.into())
            .unwrap();
        let fork_name = spec.fork_name_at_epoch(epoch.into());
        let update = make_light_client_update::<E>(fork_name, Slot::new(period));
        store.store_light_client_update(period, &update).unwrap();
    }

    let start_period = 254;
    let count = 5; // covers 254..=258, crossing the 256 boundary
    let fetched = store.get_light_client_updates(start_period, count).unwrap();

    let fetched_periods: Vec<u64> = fetched
        .iter()
        .map(|u| u.signature_slot().as_u64())
        .collect();

    assert_eq!(
        fetched_periods,
        (start_period..start_period + count).collect::<Vec<_>>(),
        "expected exactly periods 254..259 in order, got {fetched_periods:?}"
    );
}

#[tokio::test]
async fn full_participation_no_skips() {
    let num_blocks_produced = E::slots_per_epoch() * 5;
    let db_path = tempdir().unwrap();
    let store = get_store(&db_path);
    let harness = get_harness(store.clone(), LOW_VALIDATOR_COUNT);

    harness
        .extend_chain(
            num_blocks_produced as usize,
            BlockStrategy::OnCanonicalHead,
            AttestationStrategy::AllValidators,
        )
        .await;
    check_finalization(&harness, num_blocks_produced);
    check_split_slot(&harness, store);
    check_chain_dump(&harness, num_blocks_produced + 1);
    check_iterators(&harness);
    check_db_invariants(&harness);
}

#[tokio::test]
async fn fcr_restarts_after_finalization_without_head_change() {
    let db_path = tempdir().unwrap();
    let store = get_store(&db_path);
    let chain_config = ChainConfig {
        archive: false,
        fast_confirmation: FastConfirmationMode::Enabled,
        ..ChainConfig::default()
    };
    let harness = get_harness_generic(
        store.clone(),
        LOW_VALIDATOR_COUNT,
        chain_config.clone(),
        NodeCustodyType::Fullnode,
    );

    // Stop before an epoch transition, with a skipped slot at the checkpoint we will finalize.
    let slots_per_epoch = E::slots_per_epoch();
    let checkpoint_slot = Slot::new(3 * slots_per_epoch);
    let slots = (1..5 * slots_per_epoch)
        .map(Slot::new)
        .filter(|slot| *slot != checkpoint_slot)
        .collect::<Vec<_>>();
    harness
        .add_attested_blocks_at_slots(
            harness.get_current_state(),
            &slots,
            &harness.get_all_validators(),
        )
        .await;
    let old_head = harness.chain.canonical_head.cached_head();
    let old_split = store.get_split_slot();

    // Realize finality without importing a block, so after_new_head does not persist fork choice.
    harness.advance_slot();
    harness.chain.recompute_head_at_current_slot().await;
    let new_head = harness.chain.canonical_head.cached_head();
    assert_eq!(new_head.head_block_root(), old_head.head_block_root());
    assert!(store.get_split_slot() > old_split);
    assert_eq!(store.get_split_slot(), checkpoint_slot);

    // Suppress shutdown persistence, which would hide the regression (#10142), and reopen the DB
    // with empty caches so FCR must load its checkpoint state from disk.
    let slot_clock = harness.chain.slot_clock.clone();
    harness.chain.canonical_head.poison_fork_choice();
    drop(harness);
    drop(store);

    let resumed = TestHarness::builder(Spec::default())
        .default_spec()
        .keypairs(KEYPAIRS[0..LOW_VALIDATOR_COUNT].to_vec())
        .resumed_disk_store(get_store(&db_path))
        .testing_slot_clock(slot_clock)
        .mock_execution_layer()
        .chain_config(chain_config)
        .build();
    assert_eq!(
        resumed
            .chain
            .canonical_head
            .fast_confirmation
            .as_ref()
            .unwrap()
            .lock()
            .fcr
            .confirmed_root,
        new_head.finalized_checkpoint().root
    );
}

#[tokio::test]
async fn persisted_fork_choice_finalized_checkpoint_database_invariant() {
    let db_path = tempdir().unwrap();
    let store = get_store(&db_path);
    let harness = get_harness_generic(
        store.clone(),
        LOW_VALIDATOR_COUNT,
        ChainConfig {
            archive: true,
            epochs_per_migration: 2,
            ..ChainConfig::default()
        },
        NodeCustodyType::Fullnode,
    );
    let old_finalized_checkpoint = harness
        .chain
        .canonical_head
        .cached_head()
        .finalized_checkpoint();
    let old_fork_choice = harness.chain.persist_fork_choice_in_batch().unwrap();
    // Equality at genesis is valid, as is finality ahead of a deferred migration.
    check_db_invariants(&harness);
    harness
        .extend_chain(
            5 * E::slots_per_epoch() as usize,
            BlockStrategy::OnCanonicalHead,
            AttestationStrategy::AllValidators,
        )
        .await;
    let split_slot = store.get_split_slot();
    assert!(
        harness
            .chain
            .canonical_head
            .cached_head()
            .finalized_checkpoint()
            .epoch
            .start_slot(E::slots_per_epoch())
            > split_slot
    );
    check_db_invariants(&harness);

    // Only the persisted fork choice is stale; the live fork choice remains ahead of the split.
    store.hot_db.do_atomically(vec![old_fork_choice]).unwrap();
    let result = harness.chain.check_database_invariants().unwrap();
    assert!(
        matches!(
            result.violations.as_slice(),
            [InvariantViolation::ForkChoiceFinalizedCheckpointBehindSplit {
                finalized_checkpoint,
                split_slot: reported_split,
            }] if *finalized_checkpoint == old_finalized_checkpoint && *reported_split == split_slot
        ),
        "unexpected invariant violations: {:?}",
        result.violations
    );

    harness.chain.persist_fork_choice().unwrap();
    check_db_invariants(&harness);
}

#[tokio::test]
async fn randomised_skips() {
    let num_slots = E::slots_per_epoch() * 5;
    let mut num_blocks_produced = 0;
    let db_path = tempdir().unwrap();
    let store = get_store(&db_path);
    let harness = get_harness(store.clone(), LOW_VALIDATOR_COUNT);
    let rng = &mut XorShiftRng::from_seed([42; 16]);

    let mut head_slot = 0;

    for slot in 1..=num_slots {
        if rng.random_bool(0.8) {
            harness
                .extend_chain(
                    1,
                    BlockStrategy::ForkCanonicalChainAt {
                        previous_slot: Slot::new(head_slot),
                        first_slot: Slot::new(slot),
                    },
                    AttestationStrategy::AllValidators,
                )
                .await;
            harness.advance_slot();
            num_blocks_produced += 1;
            head_slot = slot;
        } else {
            harness.advance_slot();
        }
    }

    let state = &harness.chain.head_snapshot().beacon_state;

    assert_eq!(
        state.slot(),
        num_slots,
        "head should be at the current slot"
    );

    check_split_slot(&harness, store.clone());
    check_chain_dump(&harness, num_blocks_produced + 1);
    check_iterators(&harness);
    check_db_invariants(&harness);
}

#[tokio::test]
async fn long_skip() {
    let db_path = tempdir().unwrap();
    let store = get_store(&db_path);
    let harness = get_harness(store.clone(), LOW_VALIDATOR_COUNT);

    // Number of blocks to create in the first run, intentionally not falling on an epoch
    // boundary in order to check that the DB hot -> cold migration is capable of reaching
    // back across the skip distance, and correctly migrating those extra non-finalized states.
    let initial_blocks = E::slots_per_epoch() * 5 + E::slots_per_epoch() / 2;
    let skip_slots = E::slots_per_historical_root() as u64 * 8;
    // Create the minimum ~2.5 epochs of extra blocks required to re-finalize the chain.
    // Having this set lower ensures that we start justifying and finalizing quickly after a skip.
    let final_blocks = 2 * E::slots_per_epoch() + E::slots_per_epoch() / 2;

    harness
        .extend_chain(
            initial_blocks as usize,
            BlockStrategy::OnCanonicalHead,
            AttestationStrategy::AllValidators,
        )
        .await;

    check_finalization(&harness, initial_blocks);

    // 2. Skip slots
    for _ in 0..skip_slots {
        harness.advance_slot();
    }

    // 3. Produce more blocks, establish a new finalized epoch
    harness
        .extend_chain(
            final_blocks as usize,
            BlockStrategy::ForkCanonicalChainAt {
                previous_slot: Slot::new(initial_blocks),
                first_slot: Slot::new(initial_blocks + skip_slots + 1),
            },
            AttestationStrategy::AllValidators,
        )
        .await;

    check_finalization(&harness, initial_blocks + skip_slots + final_blocks);
    check_split_slot(&harness, store);
    check_chain_dump(&harness, initial_blocks + final_blocks + 1);
    check_iterators(&harness);
    check_db_invariants(&harness);
}

/// Go forward to the point where the genesis randao value is no longer part of the vector.
///
/// This implicitly checks that:
/// 1. The chunked vector scheme doesn't attempt to store an incorrect genesis value
/// 2. We correctly load the genesis value for all required slots
/// NOTE: this test takes about a minute to run
#[tokio::test]
async fn randao_genesis_storage() {
    let validator_count = 8;
    let db_path = tempdir().unwrap();
    let store = get_store(&db_path);
    let harness = get_harness(store.clone(), validator_count);

    let num_slots = E::slots_per_epoch() * (E::epochs_per_historical_vector() - 1) as u64;

    // Check we have a non-trivial genesis value
    let genesis_value = *harness
        .chain
        .head_snapshot()
        .beacon_state
        .get_randao_mix(Epoch::new(0))
        .expect("randao mix ok");
    assert!(!genesis_value.is_zero());

    harness
        .extend_chain(
            num_slots as usize - 1,
            BlockStrategy::OnCanonicalHead,
            AttestationStrategy::AllValidators,
        )
        .await;

    // Check that genesis value is still present
    assert!(
        harness
            .chain
            .head_snapshot()
            .beacon_state
            .randao_mixes()
            .iter()
            .any(|x| *x == genesis_value)
    );

    // Then upon adding one more block, it isn't
    harness.advance_slot();
    harness
        .extend_chain(
            1,
            BlockStrategy::OnCanonicalHead,
            AttestationStrategy::AllValidators,
        )
        .await;
    assert!(
        !harness
            .chain
            .head_snapshot()
            .beacon_state
            .randao_mixes()
            .iter()
            .any(|x| *x == genesis_value)
    );

    check_finalization(&harness, num_slots);
    check_split_slot(&harness, store);
    check_chain_dump(&harness, num_slots + 1);
    check_iterators(&harness);
}

// Check that closing and reopening a freezer DB restores the split slot to its correct value.
#[tokio::test]
async fn split_slot_restore() {
    let db_path = tempdir().unwrap();

    let split_slot = {
        let store = get_store(&db_path);
        let harness = get_harness(store.clone(), LOW_VALIDATOR_COUNT);

        let num_blocks = 4 * E::slots_per_epoch();

        harness
            .extend_chain(
                num_blocks as usize,
                BlockStrategy::OnCanonicalHead,
                AttestationStrategy::AllValidators,
            )
            .await;

        store.get_split_slot()
    };
    assert_ne!(split_slot, Slot::new(0));

    // Re-open the store
    let store = get_store(&db_path);

    assert_eq!(store.get_split_slot(), split_slot);
}

// Check attestation processing and `load_epoch_boundary_state` in the presence of a split DB.
// This is a bit of a monster test in that it tests lots of different things, but until they're
// tested elsewhere, this is as good a place as any.
#[tokio::test]
async fn epoch_boundary_state_attestation_processing() {
    let num_blocks_produced = E::slots_per_epoch() * 5;
    let db_path = tempdir().unwrap();
    let store = get_store(&db_path);
    let harness = get_harness(store.clone(), LOW_VALIDATOR_COUNT);

    let late_validators = vec![0, 1];
    let timely_validators = (2..LOW_VALIDATOR_COUNT).collect::<Vec<_>>();

    let mut late_attestations = vec![];

    for _ in 0..num_blocks_produced {
        harness
            .extend_chain(
                1,
                BlockStrategy::OnCanonicalHead,
                AttestationStrategy::SomeValidators(timely_validators.clone()),
            )
            .await;

        let head = harness.chain.head_snapshot();
        late_attestations.extend(harness.get_single_attestations(
            &AttestationStrategy::SomeValidators(late_validators.clone()),
            &head.beacon_state,
            head.beacon_state_root(),
            head.beacon_block_root,
            head.beacon_block.slot(),
        ));

        harness.advance_slot();
    }

    check_finalization(&harness, num_blocks_produced);
    check_split_slot(&harness, store.clone());
    check_chain_dump(&harness, num_blocks_produced + 1);
    check_iterators(&harness);

    let mut checked_pre_fin = false;

    for (attestation, subnet_id) in late_attestations.into_iter().flatten() {
        // load_epoch_boundary_state is idempotent!
        let block_root = attestation.data.beacon_block_root;
        let block = store
            .get_blinded_block(&block_root)
            .unwrap()
            .expect("block exists");
        // Use get_state as the state may be finalized by this point.
        let state_root = block.state_root();
        let mut epoch_boundary_state = store
            .get_state(&state_root, None, CACHE_STATE_IN_TESTS)
            .expect("no error")
            .unwrap_or_else(|| panic!("epoch boundary state should exist {:?}", state_root));
        let ebs_state_root = epoch_boundary_state.update_tree_hash_cache().unwrap();
        let mut ebs_of_ebs = store
            .get_state(&ebs_state_root, None, CACHE_STATE_IN_TESTS)
            .expect("no error")
            .unwrap_or_else(|| panic!("ebs of ebs should exist {ebs_state_root:?}"));
        ebs_of_ebs.apply_pending_mutations().unwrap();
        assert_eq!(epoch_boundary_state, ebs_of_ebs);

        // If the attestation is pre-finalization it should be rejected.
        let finalized_epoch = harness.finalized_checkpoint().epoch;

        let res = harness
            .chain
            .verify_unaggregated_attestation_for_gossip(&attestation, Some(subnet_id));

        let current_slot = harness.chain.slot().expect("should get slot");
        let expected_attestation_slot = attestation.data.slot;
        // Extra -1 to handle gossip clock disparity.
        let expected_earliest_permissible_slot = current_slot - E::slots_per_epoch() - 1;

        if expected_attestation_slot <= finalized_epoch.start_slot(E::slots_per_epoch())
            || expected_attestation_slot < expected_earliest_permissible_slot
        {
            checked_pre_fin = true;
            assert!(matches!(
                res.err().unwrap(),
                AttnError::PastSlot {
                    attestation_slot,
                    earliest_permissible_slot,
                }
                if attestation_slot == expected_attestation_slot && earliest_permissible_slot == expected_earliest_permissible_slot
            ));
        } else {
            res.expect("should have verified attetation");
        }
    }
    assert!(checked_pre_fin);
}

// Test that the `end_slot` for forwards block and state root iterators works correctly.
#[tokio::test]
async fn forwards_iter_block_and_state_roots_until() {
    let num_blocks_produced = E::slots_per_epoch() * 17;
    let db_path = tempdir().unwrap();
    let store = get_store(&db_path);
    let harness = get_harness(store.clone(), LOW_VALIDATOR_COUNT);

    let all_validators = &harness.get_all_validators();
    let (mut head_state, mut head_state_root) = harness.get_current_state_and_root();
    let head_block_root = harness.head_block_root();
    let mut block_roots = vec![head_block_root];
    let mut state_roots = vec![head_state_root];

    for slot in (1..=num_blocks_produced).map(Slot::from) {
        let (block_root, mut state) = harness
            .add_attested_block_at_slot(slot, head_state, all_validators)
            .await
            .unwrap();
        head_state_root = state.update_tree_hash_cache().unwrap();
        head_state = state;
        block_roots.push(block_root.into());
        state_roots.push(head_state_root);
    }

    check_finalization(&harness, num_blocks_produced);
    check_split_slot(&harness, store.clone());

    // The freezer upper bound slot is the point at which the hybrid forwards iterator behaviour
    // changes.
    let block_upper_bound = store
        .freezer_upper_bound_for_column(DBColumn::BeaconBlockRoots, Slot::new(0))
        .unwrap()
        .unwrap();
    assert!(block_upper_bound > 0);
    let state_upper_bound = store
        .freezer_upper_bound_for_column(DBColumn::BeaconStateRoots, Slot::new(0))
        .unwrap()
        .unwrap();
    assert!(state_upper_bound > 0);
    assert_eq!(state_upper_bound, block_upper_bound);

    let chain = &harness.chain;
    let head_state = harness.get_current_state();
    let head_slot = head_state.slot();
    assert_eq!(head_slot, num_blocks_produced);

    let test_range = |start_slot: Slot, end_slot: Slot| {
        let mut block_root_iter = chain
            .forwards_iter_block_roots_until(start_slot, end_slot)
            .unwrap();
        let mut state_root_iter = chain
            .forwards_iter_state_roots_until(start_slot, end_slot)
            .unwrap();

        for slot in (start_slot.as_u64()..=end_slot.as_u64()).map(Slot::new) {
            let block_root = block_roots[slot.as_usize()];
            assert_eq!(block_root_iter.next().unwrap().unwrap(), (block_root, slot));

            let (iter_state_root, iter_slot) = state_root_iter.next().unwrap().unwrap();
            assert_eq!(iter_slot, slot);

            let state_root = state_roots[slot.as_usize()];
            assert_eq!(iter_state_root, state_root);
        }
    };

    let split_slot = store.get_split_slot();
    assert_eq!(split_slot, block_upper_bound);

    test_range(Slot::new(0), split_slot);
    test_range(split_slot, split_slot);
    test_range(split_slot - 1, split_slot);
    test_range(Slot::new(0), split_slot - 1);
    test_range(Slot::new(0), head_state.slot());
}

#[tokio::test]
async fn block_replayer_hooks() {
    let db_path = tempdir().unwrap();
    let store = get_store(&db_path);
    let harness = get_harness(store.clone(), LOW_VALIDATOR_COUNT);
    let chain = &harness.chain;

    let block_slots = vec![1, 3, 5, 10, 11, 12, 13, 14, 31, 32, 33]
        .into_iter()
        .map(Slot::new)
        .collect::<Vec<_>>();
    let max_slot = *block_slots.last().unwrap();
    let all_slots = (0..=max_slot.as_u64()).map(Slot::new).collect::<Vec<_>>();

    let state = harness.get_current_state();
    let all_validators = harness.get_all_validators();
    let (_, _, end_block_root, mut end_state) = harness
        .add_attested_blocks_at_slots(state.clone(), &block_slots, &all_validators)
        .await;

    let blocks = store
        .load_blocks_to_replay(Slot::new(0), max_slot, end_block_root.into())
        .unwrap();

    let mut pre_slots = vec![];
    let mut post_slots = vec![];
    let mut pre_block_slots = vec![];
    let mut post_block_slots = vec![];

    let mut replay_state = BlockReplayer::<Spec>::new(state, &chain.spec)
        .pre_slot_hook(Box::new(|_, state| {
            pre_slots.push(state.slot());
            Ok(())
        }))
        .post_slot_hook(Box::new(|state, epoch_summary, is_skip_slot| {
            if is_skip_slot {
                assert!(!block_slots.contains(&state.slot()));
            } else {
                assert!(block_slots.contains(&state.slot()));
            }
            if state.slot() % E::slots_per_epoch() == 0 {
                assert!(epoch_summary.is_some());
            }
            post_slots.push(state.slot());
            Ok(())
        }))
        .pre_block_hook(Box::new(|state, block| {
            assert_eq!(state.slot(), block.slot());
            pre_block_slots.push(block.slot());
            Ok(())
        }))
        .post_block_hook(Box::new(|state, block| {
            assert_eq!(state.slot(), block.slot());
            post_block_slots.push(block.slot());
            Ok(())
        }))
        .apply_blocks(blocks, None)
        .unwrap()
        .into_state();

    // All but last slot seen by pre-slot hook
    assert_eq!(&pre_slots, all_slots.split_last().unwrap().1);
    // All but 0th slot seen by post-slot hook
    assert_eq!(&post_slots, all_slots.split_first().unwrap().1);
    // All blocks seen by both hooks
    assert_eq!(pre_block_slots, block_slots);
    assert_eq!(post_block_slots, block_slots);

    // States match.
    end_state.apply_pending_mutations().unwrap();
    replay_state.apply_pending_mutations().unwrap();
    end_state.drop_all_caches().unwrap();
    replay_state.drop_all_caches().unwrap();
    assert_eq!(end_state, replay_state);
}

#[tokio::test]
async fn delete_blocks_and_states() {
    let db_path = tempdir().unwrap();
    let store = get_store(&db_path);
    let harness = get_harness(store.clone(), LOW_VALIDATOR_COUNT);

    let unforked_blocks: u64 = 4 * E::slots_per_epoch();

    // Finalize an initial portion of the chain.
    let initial_slots: Vec<Slot> = (1..=unforked_blocks).map(Into::into).collect();
    let state = harness.get_current_state();
    let all_validators = harness.get_all_validators();
    harness
        .add_attested_blocks_at_slots(state, &initial_slots, &all_validators)
        .await;

    // Create a fork post-finalization.
    let two_thirds = (LOW_VALIDATOR_COUNT / 3) * 2;
    let honest_validators: Vec<usize> = (0..two_thirds).collect();
    let faulty_validators: Vec<usize> = (two_thirds..LOW_VALIDATOR_COUNT).collect();

    let fork_blocks = 2 * E::slots_per_epoch();

    let slot_u64: u64 = harness.get_current_slot().as_u64() + 1;

    let fork1_slots: Vec<Slot> = (slot_u64..(slot_u64 + fork_blocks))
        .map(Into::into)
        .collect();
    let fork2_slots: Vec<Slot> = (slot_u64 + 1..(slot_u64 + 1 + fork_blocks))
        .map(Into::into)
        .collect();

    let fork1_state = harness.get_current_state();
    let fork2_state = fork1_state.clone();
    let results = harness
        .add_blocks_on_multiple_chains(vec![
            (fork1_state, fork1_slots, honest_validators),
            (fork2_state, fork2_slots, faulty_validators),
        ])
        .await;

    let honest_head = results[0].2;
    let faulty_head = results[1].2;

    assert_ne!(honest_head, faulty_head, "forks should be distinct");
    assert_eq!(harness.head_slot(), unforked_blocks + fork_blocks);

    assert_eq!(
        harness.head_block_root(),
        Hash256::from(honest_head),
        "the honest chain should be the canonical chain",
    );

    let faulty_head_block = store
        .get_blinded_block(&faulty_head.into())
        .expect("no errors")
        .expect("faulty head block exists");

    let faulty_head_state = store
        .get_state(
            &faulty_head_block.state_root(),
            Some(faulty_head_block.slot()),
            CACHE_STATE_IN_TESTS,
        )
        .expect("no db error")
        .expect("faulty head state exists");

    // Delete faulty fork
    // Attempting to load those states should find them unavailable
    for (state_root, slot) in
        StateRootsIterator::new(&store, &faulty_head_state).map(Result::unwrap)
    {
        if slot <= unforked_blocks {
            break;
        }
        store.delete_state(&state_root, slot).unwrap();
        assert_eq!(
            store
                .get_state(&state_root, Some(slot), CACHE_STATE_IN_TESTS)
                .unwrap(),
            None
        );
    }

    // Double-deleting should also be OK (deleting non-existent things is fine)
    for (state_root, slot) in
        StateRootsIterator::new(&store, &faulty_head_state).map(Result::unwrap)
    {
        if slot <= unforked_blocks {
            break;
        }
        store.delete_state(&state_root, slot).unwrap();
    }

    // Deleting the blocks from the fork should remove them completely
    for (block_root, slot) in
        BlockRootsIterator::new(&store, &faulty_head_state).map(Result::unwrap)
    {
        if slot <= unforked_blocks + 1 {
            break;
        }
        store.delete_block(&block_root).unwrap();
        assert_eq!(store.get_blinded_block(&block_root).unwrap(), None);
    }

    // Deleting frozen states should do nothing
    let split_slot = store.get_split_slot();
    let finalized_states = harness
        .chain
        .forwards_iter_state_roots(Slot::new(0))
        .expect("should get iter")
        .map(Result::unwrap);

    for (state_root, slot) in finalized_states {
        if slot < split_slot {
            store.delete_state(&state_root, slot).unwrap();
        }
    }

    // After all that, the chain dump should still be OK
    check_chain_dump(&harness, unforked_blocks + fork_blocks + 1);
}

// Check that we never produce invalid blocks when there is deep forking that changes the shuffling.
// See https://github.com/sigp/lighthouse/issues/845
async fn multi_epoch_fork_valid_blocks_test(
    initial_blocks: usize,
    num_fork1_blocks_: usize,
    num_fork2_blocks_: usize,
    num_fork1_validators: usize,
) -> (TempDir, TestHarness, Hash256, Hash256) {
    let db_path = tempdir().unwrap();
    let store = get_store(&db_path);
    let validators_keypairs =
        types::test_utils::generate_deterministic_keypairs(LOW_VALIDATOR_COUNT);
    let harness = TestHarness::builder(Spec::default())
        .default_spec()
        .keypairs(validators_keypairs)
        .fresh_disk_store(store)
        .mock_execution_layer()
        .build();

    let num_fork1_blocks: u64 = num_fork1_blocks_.try_into().unwrap();
    let num_fork2_blocks: u64 = num_fork2_blocks_.try_into().unwrap();

    // Create the initial portion of the chain
    if initial_blocks > 0 {
        let initial_slots: Vec<Slot> = (1..=initial_blocks).map(Into::into).collect();
        let state = harness.get_current_state();
        let all_validators = harness.get_all_validators();
        harness
            .add_attested_blocks_at_slots(state, &initial_slots, &all_validators)
            .await;
    }

    assert!(num_fork1_validators <= LOW_VALIDATOR_COUNT);
    let fork1_validators: Vec<usize> = (0..num_fork1_validators).collect();
    let fork2_validators: Vec<usize> = (num_fork1_validators..LOW_VALIDATOR_COUNT).collect();

    let fork1_state = harness.get_current_state();
    let fork2_state = fork1_state.clone();

    let slot_u64: u64 = harness.get_current_slot().as_u64() + 1;
    let fork1_slots: Vec<Slot> = (slot_u64..(slot_u64 + num_fork1_blocks))
        .map(Into::into)
        .collect();
    let fork2_slots: Vec<Slot> = (slot_u64 + 1..(slot_u64 + 1 + num_fork2_blocks))
        .map(Into::into)
        .collect();

    let results = harness
        .add_blocks_on_multiple_chains(vec![
            (fork1_state, fork1_slots, fork1_validators),
            (fork2_state, fork2_slots, fork2_validators),
        ])
        .await;

    let head1 = results[0].2;
    let head2 = results[1].2;

    (db_path, harness, head1.into(), head2.into())
}

// This is the minimal test of block production with different shufflings.
#[tokio::test]
async fn block_production_different_shuffling_early() {
    let slots_per_epoch = E::slots_per_epoch() as usize;
    multi_epoch_fork_valid_blocks_test(
        slots_per_epoch - 2,
        slots_per_epoch + 3,
        slots_per_epoch + 3,
        LOW_VALIDATOR_COUNT / 2,
    )
    .await;
}

#[tokio::test]
async fn block_production_different_shuffling_long() {
    let slots_per_epoch = E::slots_per_epoch() as usize;
    multi_epoch_fork_valid_blocks_test(
        2 * slots_per_epoch - 2,
        3 * slots_per_epoch,
        3 * slots_per_epoch,
        LOW_VALIDATOR_COUNT / 2,
    )
    .await;
}

// Check that the op pool safely includes multiple attestations per block when necessary.
// This checks the correctness of the shuffling compatibility memoization.
#[tokio::test]
async fn multiple_attestations_per_block() {
    let db_path = tempdir().unwrap();
    let store = get_store(&db_path);
    let harness = get_harness(store, HIGH_VALIDATOR_COUNT);

    harness
        .extend_chain(
            E::slots_per_epoch() as usize * 3,
            BlockStrategy::OnCanonicalHead,
            AttestationStrategy::AllValidators,
        )
        .await;

    let head = harness.chain.head_snapshot();

    let committees_per_slot = head
        .beacon_state
        .get_committee_count_at_slot(head.beacon_state.slot())
        .unwrap();
    assert!(committees_per_slot > 1);

    for snapshot in harness.chain.chain_dump().unwrap() {
        let slot = snapshot.beacon_block.slot();
        let fork_name = harness.chain.spec.fork_name_at_slot::<E>(slot);

        if fork_name.electra_enabled() {
            assert_eq!(
                snapshot
                    .beacon_block
                    .as_ref()
                    .message()
                    .body()
                    .attestations_len() as u64,
                if slot <= 1 { 0 } else { 1 }
            );
        } else {
            assert_eq!(
                snapshot
                    .beacon_block
                    .as_ref()
                    .message()
                    .body()
                    .attestations_len() as u64,
                if slot <= 1 { 0 } else { committees_per_slot }
            );
        }
    }
}

#[tokio::test]
async fn shuffling_compatible_linear_chain() {
    let db_path = tempdir().unwrap();
    let store = get_store(&db_path);
    let harness = get_harness(store.clone(), LOW_VALIDATOR_COUNT);

    let head_block_root = harness
        .extend_chain(
            4 * E::slots_per_epoch() as usize,
            BlockStrategy::OnCanonicalHead,
            AttestationStrategy::AllValidators,
        )
        .await;

    check_shuffling_compatible(
        &harness,
        &get_state_for_block(&harness, head_block_root),
        head_block_root,
    );
}

#[tokio::test]
async fn shuffling_compatible_missing_pivot_block() {
    let db_path = tempdir().unwrap();
    let store = get_store(&db_path);
    let harness = get_harness(store.clone(), LOW_VALIDATOR_COUNT);

    // Skip the block at the end of the first epoch.
    harness
        .extend_chain(
            E::slots_per_epoch() as usize - 2,
            BlockStrategy::OnCanonicalHead,
            AttestationStrategy::AllValidators,
        )
        .await;
    harness.advance_slot();
    harness.advance_slot();
    let head_block_root = harness
        .extend_chain(
            2 * E::slots_per_epoch() as usize,
            BlockStrategy::OnCanonicalHead,
            AttestationStrategy::AllValidators,
        )
        .await;

    check_shuffling_compatible(
        &harness,
        &get_state_for_block(&harness, head_block_root),
        head_block_root,
    );
}

#[tokio::test]
async fn shuffling_compatible_simple_fork() {
    let slots_per_epoch = E::slots_per_epoch() as usize;
    let (db_path, harness, head1, head2) = multi_epoch_fork_valid_blocks_test(
        2 * slots_per_epoch,
        3 * slots_per_epoch,
        3 * slots_per_epoch,
        LOW_VALIDATOR_COUNT / 2,
    )
    .await;

    let head1_state = get_state_for_block(&harness, head1);
    let head2_state = get_state_for_block(&harness, head2);

    check_shuffling_compatible(&harness, &head1_state, head1);
    check_shuffling_compatible(&harness, &head1_state, head2);
    check_shuffling_compatible(&harness, &head2_state, head1);
    check_shuffling_compatible(&harness, &head2_state, head2);

    drop(db_path);
}

#[tokio::test]
async fn shuffling_compatible_short_fork() {
    let slots_per_epoch = E::slots_per_epoch() as usize;
    let (db_path, harness, head1, head2) = multi_epoch_fork_valid_blocks_test(
        2 * slots_per_epoch - 2,
        slots_per_epoch + 2,
        slots_per_epoch + 2,
        LOW_VALIDATOR_COUNT / 2,
    )
    .await;

    let head1_state = get_state_for_block(&harness, head1);
    let head2_state = get_state_for_block(&harness, head2);

    check_shuffling_compatible(&harness, &head1_state, head1);
    check_shuffling_compatible(&harness, &head1_state, head2);
    check_shuffling_compatible(&harness, &head2_state, head1);
    check_shuffling_compatible(&harness, &head2_state, head2);

    drop(db_path);
}

fn get_state_for_block(harness: &TestHarness, block_root: Hash256) -> BeaconState<E> {
    let head_block = harness
        .chain
        .store
        .get_blinded_block(&block_root)
        .unwrap()
        .unwrap();
    harness
        .chain
        .get_state(
            &head_block.state_root(),
            Some(head_block.slot()),
            CACHE_STATE_IN_TESTS,
        )
        .unwrap()
        .unwrap()
}

/// Check the invariants that apply to `shuffling_is_compatible`.
fn check_shuffling_compatible(
    harness: &TestHarness,
    head_state: &BeaconState<E>,
    head_block_root: Hash256,
) {
    for maybe_tuple in harness
        .chain
        .rev_iter_block_roots_from(head_block_root)
        .unwrap()
    {
        let (block_root, slot) = maybe_tuple.unwrap();

        // Would an attestation to `block_root` at the current epoch be compatible with the head
        // state's shuffling?
        let current_epoch_shuffling_is_compatible = harness.chain.shuffling_is_compatible(
            &block_root,
            head_state.current_epoch(),
            head_state,
        );

        // Check for consistency with the more expensive shuffling lookup.
        harness
            .chain
            .with_committee_cache(
                block_root,
                head_state.current_epoch(),
                |cached_shuffling, _| {
                    let committee_cache = cached_shuffling.committee_cache.as_ref();
                    let state_cache = head_state.committee_cache(RelativeEpoch::Current).unwrap();
                    // We used to check for false negatives here, but had to remove that check
                    // because `shuffling_is_compatible` does not guarantee their absence.
                    //
                    // See: https://github.com/sigp/lighthouse/issues/6269
                    if current_epoch_shuffling_is_compatible {
                        assert_eq!(
                            committee_cache,
                            state_cache.as_ref(),
                            "block at slot {slot}"
                        );
                    }
                    Ok(())
                },
            )
            .unwrap_or_else(|e| {
                // If the lookup fails then the shuffling must be invalid in some way, e.g. the
                // block with `block_root` is from a later epoch than `previous_epoch`.
                assert!(
                    !current_epoch_shuffling_is_compatible,
                    "block at slot {slot} has compatible shuffling at epoch {} \
                     but should be incompatible due to error: {e:?}",
                    head_state.current_epoch()
                );
            });

        // Similarly for the previous epoch
        let previous_epoch_shuffling_is_compatible = harness.chain.shuffling_is_compatible(
            &block_root,
            head_state.previous_epoch(),
            head_state,
        );
        harness
            .chain
            .with_committee_cache(
                block_root,
                head_state.previous_epoch(),
                |cached_shuffling, _| {
                    let committee_cache = cached_shuffling.committee_cache.as_ref();
                    let state_cache = head_state.committee_cache(RelativeEpoch::Previous).unwrap();
                    if previous_epoch_shuffling_is_compatible {
                        assert_eq!(committee_cache, state_cache.as_ref());
                    }
                    Ok(())
                },
            )
            .unwrap_or_else(|e| {
                // If the lookup fails then the shuffling must be invalid in some way, e.g. the
                // block with `block_root` is from a later epoch than `previous_epoch`.
                assert!(
                    !previous_epoch_shuffling_is_compatible,
                    "block at slot {slot} has compatible shuffling at epoch {} \
                     but should be incompatible due to error: {e:?}",
                    head_state.previous_epoch()
                );
            });

        // Targeting two epochs before the current epoch should always return false
        if head_state.current_epoch() >= 2 {
            assert!(!harness.chain.shuffling_is_compatible(
                &block_root,
                head_state.current_epoch() - 2,
                head_state
            ));
        }
    }
}

/// These tests check the consistency of:
///
/// - ProtoBlock::proposer_shuffling_root_for_child_block, and
/// - BeaconState::proposer_shuffling_decision_root{_at_epoch}
async fn proposer_shuffling_root_consistency_test(
    spec: ChainSpec,
    parent_slot: u64,
    child_slot: u64,
) {
    let child_slot = Slot::new(child_slot);
    let db_path = tempdir().unwrap();
    let store = get_store_generic(&db_path, Default::default(), spec.clone());
    let validators_keypairs =
        types::test_utils::generate_deterministic_keypairs(LOW_VALIDATOR_COUNT);
    let harness = TestHarness::builder(Spec::default())
        .spec(spec.into())
        .keypairs(validators_keypairs)
        .fresh_disk_store(store)
        .mock_execution_layer()
        .build();
    let spec = &harness.chain.spec;

    // Build chain out to parent block.
    let initial_slots: Vec<Slot> = (1..=parent_slot).map(Into::into).collect();
    let state = harness.get_current_state();
    let all_validators = harness.get_all_validators();
    let (_, _, parent_root, _) = harness
        .add_attested_blocks_at_slots(state, &initial_slots, &all_validators)
        .await;

    // Add the child block.
    let state = harness.get_current_state();
    let all_validators = harness.get_all_validators();
    let (_, _, child_root, child_block_state) = harness
        .add_attested_blocks_at_slots(state, &[child_slot], &all_validators)
        .await;

    let child_block_epoch = child_slot.epoch(E::slots_per_epoch());

    // Load parent block from fork choice.
    let fc_parent = harness
        .chain
        .canonical_head
        .fork_choice_read_lock()
        .get_block(&parent_root.into())
        .unwrap();

    // The proposer shuffling decision root computed using fork choice should equal the root
    // computed from the child state.
    let decision_root = fc_parent.proposer_shuffling_root_for_child_block(child_block_epoch, spec);

    assert_eq!(
        decision_root,
        child_block_state
            .proposer_shuffling_decision_root(child_root.into(), spec)
            .unwrap()
    );
    assert_eq!(
        decision_root,
        child_block_state
            .proposer_shuffling_decision_root_at_epoch(child_block_epoch, child_root.into(), spec)
            .unwrap()
    );

    // The passed block root argument should be irrelevant for all blocks except the genesis block.
    assert_eq!(
        decision_root,
        child_block_state
            .proposer_shuffling_decision_root(Hash256::ZERO, spec)
            .unwrap()
    );
    assert_eq!(
        decision_root,
        child_block_state
            .proposer_shuffling_decision_root_at_epoch(child_block_epoch, Hash256::ZERO, spec)
            .unwrap()
    );
}

#[tokio::test]
async fn proposer_shuffling_root_consistency_same_epoch() {
    let spec = test_spec::<E>();
    proposer_shuffling_root_consistency_test(
        spec,
        4 * E::slots_per_epoch(),
        5 * E::slots_per_epoch() - 1,
    )
    .await;
}

#[tokio::test]
async fn proposer_shuffling_root_consistency_next_epoch() {
    let spec = test_spec::<E>();
    proposer_shuffling_root_consistency_test(
        spec,
        4 * E::slots_per_epoch(),
        6 * E::slots_per_epoch() - 1,
    )
    .await;
}

#[tokio::test]
async fn proposer_shuffling_root_consistency_two_epochs() {
    let spec = test_spec::<E>();
    proposer_shuffling_root_consistency_test(
        spec,
        4 * E::slots_per_epoch(),
        7 * E::slots_per_epoch() - 1,
    )
    .await;
}

#[tokio::test]
async fn proposer_shuffling_root_consistency_at_fork_boundary() {
    let mut spec = ForkName::Electra.make_genesis_spec(E::default_spec());
    spec.fulu_fork_epoch = Some(Epoch::new(4));

    // Parent block in epoch prior to Fulu fork epoch, child block in Fulu fork epoch.
    proposer_shuffling_root_consistency_test(
        spec.clone(),
        3 * E::slots_per_epoch(),
        4 * E::slots_per_epoch(),
    )
    .await;

    // Parent block and child block in Fulu fork epoch.
    proposer_shuffling_root_consistency_test(
        spec.clone(),
        4 * E::slots_per_epoch(),
        4 * E::slots_per_epoch() + 1,
    )
    .await;

    // Parent block in Fulu fork epoch and child block in epoch after.
    proposer_shuffling_root_consistency_test(
        spec.clone(),
        4 * E::slots_per_epoch(),
        5 * E::slots_per_epoch(),
    )
    .await;

    // Parent block in epoch prior and child block in epoch after.
    proposer_shuffling_root_consistency_test(
        spec,
        3 * E::slots_per_epoch(),
        5 * E::slots_per_epoch(),
    )
    .await;
}

#[tokio::test]
#[allow(clippy::large_stack_frames)]
async fn proposer_shuffling_changing_with_lookahead() {
    let initial_blocks = E::slots_per_epoch() * 4 - 1;

    let spec = ForkName::Fulu.make_genesis_spec(E::default_spec());
    let db_path = tempdir().unwrap();
    let store = get_store_generic(&db_path, Default::default(), spec.clone());
    let validators_keypairs =
        types::test_utils::generate_deterministic_keypairs(LOW_VALIDATOR_COUNT);
    let harness = TestHarness::builder(Spec::default())
        .spec(spec.into())
        .keypairs(validators_keypairs)
        .fresh_disk_store(store)
        .mock_execution_layer()
        .build();
    let spec = &harness.chain.spec;

    // Start with some blocks, finishing with one slot before a new epoch.
    harness.advance_slot();
    harness
        .extend_chain(
            initial_blocks as usize,
            BlockStrategy::OnCanonicalHead,
            AttestationStrategy::AllValidators,
        )
        .await;

    let pre_deposit_state = harness.get_current_state();
    assert_eq!(pre_deposit_state.slot(), initial_blocks);
    let topup_block_slot = Slot::new(initial_blocks + 1);
    let validator_to_topup_index = 1;
    let validator_to_topup = pre_deposit_state
        .get_validator(validator_to_topup_index)
        .unwrap()
        .clone();

    // Craft a block with a deposit request and consolidation.
    // XXX: This is a really nasty way to do this, but we need better test facilities in
    // MockExecutionLayer to address this.
    let deposit_request: DepositRequest = DepositRequest {
        index: pre_deposit_state.eth1_deposit_index().unwrap(),
        pubkey: validator_to_topup.pubkey,
        withdrawal_credentials: validator_to_topup.withdrawal_credentials,
        amount: 63_000_000_000,
        signature: SignatureBytes::empty(),
    };

    let consolidation_request: ConsolidationRequest = ConsolidationRequest {
        source_address: validator_to_topup
            .get_execution_withdrawal_address(spec)
            .unwrap(),
        source_pubkey: validator_to_topup.pubkey,
        target_pubkey: validator_to_topup.pubkey,
    };

    let execution_requests = ExecutionRequestsElectra::<E> {
        deposits: VariableList::new(vec![deposit_request]).unwrap(),
        withdrawals: vec![].try_into().unwrap(),
        consolidations: VariableList::new(vec![consolidation_request]).unwrap(),
    };

    let mut block = Box::pin(harness.make_block_with_modifier(
        pre_deposit_state.clone(),
        topup_block_slot,
        |block| *block.body_mut().execution_requests_mut().unwrap() = execution_requests,
    ))
    .await
    .0;

    let Err(BlockError::StateRootMismatch {
        local: true_state_root,
        ..
    }) = harness
        .process_block(topup_block_slot, block.0.canonical_root(), block.clone())
        .await
    else {
        panic!("state root should not match due to pending deposits changes/etc");
    };
    let mut new_block = block.0.message_fulu().unwrap().clone();
    new_block.state_root = true_state_root;
    block.0 = Arc::new(harness.sign_beacon_block(new_block.into(), &pre_deposit_state));

    harness
        .process_block(topup_block_slot, block.0.canonical_root(), block.clone())
        .await
        .unwrap();

    // Advance two epochs to finalize the deposit and process it.
    // Start with just a single epoch advance so we can grab the state one epoch prior to where
    // we end up.
    harness.advance_slot();
    harness
        .extend_chain(
            E::slots_per_epoch() as usize,
            BlockStrategy::OnCanonicalHead,
            AttestationStrategy::AllValidators,
        )
        .await;

    // Grab the epoch start state. This is the state from which the proposers at the next epoch were
    // computed.
    let prev_epoch_state = harness.get_current_state();
    assert_eq!(prev_epoch_state.slot() % E::slots_per_epoch(), 0);

    // The deposit should be pending.
    let pending_deposits = prev_epoch_state.pending_deposits().unwrap();
    assert_eq!(pending_deposits.len(), 1, "{pending_deposits:?}");

    // Advance the 2nd epoch to finalize the deposit and process it.
    harness.advance_slot();
    harness
        .extend_chain(
            E::slots_per_epoch() as usize,
            BlockStrategy::OnCanonicalHead,
            AttestationStrategy::AllValidators,
        )
        .await;

    let current_epoch_state = harness.get_current_state();
    assert_eq!(current_epoch_state.slot() % E::slots_per_epoch(), 0);

    // Deposit is processed!
    let pending_deposits = current_epoch_state.pending_deposits().unwrap();
    assert_eq!(pending_deposits.len(), 0, "{pending_deposits:?}");

    let validator = current_epoch_state
        .get_validator(validator_to_topup_index)
        .unwrap();
    assert!(validator.has_compounding_withdrawal_credential(spec));
    assert_eq!(validator.effective_balance, 95_000_000_000);

    // The shuffling for the current epoch from `prev_epoch_state` should match the shuffling
    // for the current epoch from `current_epoch_state` because we should be correctly using the
    // stored lookahead.
    let current_epoch = current_epoch_state.current_epoch();
    let proposer_shuffling = prev_epoch_state
        .get_beacon_proposer_indices(current_epoch, spec)
        .unwrap();

    assert_eq!(
        proposer_shuffling,
        current_epoch_state
            .get_beacon_proposer_indices(current_epoch, spec)
            .unwrap()
    );

    // If we bypass the safety checks in `get_proposer_indices`, we should see that the shuffling
    // differs due to the effective balance change.
    let unsafe_get_proposer_indices = |state: &BeaconState<E>, epoch| -> Vec<usize> {
        let indices = state.get_active_validator_indices(epoch, spec).unwrap();
        let preimage = state.get_seed(epoch, Domain::BeaconProposer, spec).unwrap();
        epoch
            .slot_iter(E::slots_per_epoch())
            .map(|slot| {
                let mut preimage = preimage.to_vec();
                preimage.append(&mut int_to_bytes::int_to_bytes8(slot.as_u64()));
                let seed = ethereum_hashing::hash(&preimage);
                state.compute_proposer_index(&indices, &seed, spec).unwrap()
            })
            .collect()
    };

    // The unsafe function is correct when used with lookahead.
    assert_eq!(
        unsafe_get_proposer_indices(&prev_epoch_state, current_epoch),
        proposer_shuffling
    );

    // Computing the shuffling for current epoch without lookahead is WRONG.
    assert_ne!(
        unsafe_get_proposer_indices(&current_epoch_state, current_epoch),
        proposer_shuffling,
    );
}

#[tokio::test]
async fn proposer_duties_from_head_fulu() {
    let spec = ForkName::Fulu.make_genesis_spec(E::default_spec());

    let db_path = tempdir().unwrap();
    let store = get_store_generic(&db_path, Default::default(), spec.clone());
    let validators_keypairs =
        types::test_utils::generate_deterministic_keypairs(LOW_VALIDATOR_COUNT);
    let harness = TestHarness::builder(Spec::default())
        .spec(spec.into())
        .keypairs(validators_keypairs)
        .fresh_disk_store(store)
        .mock_execution_layer()
        .build();
    let spec = &harness.chain.spec;

    let initial_blocks = E::slots_per_epoch() * 3;

    // Build chain out to parent block.
    let initial_slots: Vec<Slot> = (1..=initial_blocks).map(Into::into).collect();
    let state = harness.get_current_state();
    let all_validators = harness.get_all_validators();
    let (_, _, head_block_root, head_state) = harness
        .add_attested_blocks_at_slots(state, &initial_slots, &all_validators)
        .await;

    // Compute the proposer duties at the next epoch from the head
    let next_epoch = head_state.next_epoch().unwrap();
    let (_indices, dependent_root, legacy_dependent_root, _, fork) =
        compute_proposer_duties_from_head(next_epoch, &harness.chain).unwrap();

    assert_eq!(
        dependent_root,
        head_state
            .proposer_shuffling_decision_root_at_epoch(next_epoch, head_block_root.into(), spec)
            .unwrap()
    );
    assert_ne!(dependent_root, legacy_dependent_root);
    assert_eq!(legacy_dependent_root, Hash256::from(head_block_root));
    assert_eq!(fork, head_state.fork());
}

fn get_gloas_harness(db_path: &TempDir, gloas_fork_epoch: Epoch) -> TestHarness {
    let mut spec = ForkName::Fulu.make_genesis_spec(E::default_spec());
    spec.gloas_fork_epoch = Some(gloas_fork_epoch);
    let store = get_store_generic(db_path, Default::default(), spec);
    get_harness(store, LOW_VALIDATOR_COUNT)
}

/// Test that we can compute the proposer shuffling for the Gloas fork epoch itself using lookahead
#[tokio::test]
async fn proposer_lookahead_gloas_fork_epoch() {
    let gloas_fork_epoch = Epoch::new(4);
    let db_path = tempdir().unwrap();
    let harness = get_gloas_harness(&db_path, gloas_fork_epoch);
    let spec = &harness.chain.spec;

    let initial_blocks = (gloas_fork_epoch - 1)
        .start_slot(E::slots_per_epoch())
        .as_u64();

    // Build chain out to parent block.
    let initial_slots: Vec<Slot> = (1..=initial_blocks).map(Into::into).collect();
    let state = harness.get_current_state();
    let all_validators = harness.get_all_validators();
    let (_, _, head_block_root, mut head_state) = harness
        .add_attested_blocks_at_slots(state, &initial_slots, &all_validators)
        .await;
    let head_state_root = head_state.canonical_root().unwrap();

    // Check that we have access to the next epoch shuffling according to
    // `ensure_state_can_determine_proposers_for_epoch`.
    ensure_state_can_determine_proposers_for_epoch(
        &mut head_state,
        head_state_root,
        gloas_fork_epoch,
        None,
        spec,
    )
    .unwrap();
    assert_eq!(head_state.current_epoch(), gloas_fork_epoch - 1);

    // Compute the proposer duties at the fork epoch from the head.
    let (indices, dependent_root, legacy_dependent_root, _, fork) =
        compute_proposer_duties_from_head(gloas_fork_epoch, &harness.chain).unwrap();

    assert_eq!(
        dependent_root,
        head_state
            .proposer_shuffling_decision_root_at_epoch(
                gloas_fork_epoch,
                head_block_root.into(),
                spec
            )
            .unwrap()
    );
    assert_ne!(dependent_root, legacy_dependent_root);
    assert_ne!(fork, head_state.fork());
    assert_eq!(fork, spec.fork_at_epoch(gloas_fork_epoch));

    // Build a block in the Gloas fork epoch and assert that the shuffling does not change.
    let gloas_slots = vec![gloas_fork_epoch.start_slot(E::slots_per_epoch())];
    let (_, _, _, _) = harness
        .add_attested_blocks_at_slots(head_state, &gloas_slots, &all_validators)
        .await;

    let (no_lookahead_indices, no_lookahead_dependent_root, _, _, no_lookahead_fork) =
        compute_proposer_duties_from_head(gloas_fork_epoch, &harness.chain).unwrap();

    assert_eq!(no_lookahead_indices, indices);
    assert_eq!(no_lookahead_dependent_root, dependent_root);
    assert_eq!(no_lookahead_fork, fork);
}

/// Build a chain from genesis to the first slot of end_epoch, activating Gloas at gloas_fork_epoch
///
/// Validators in to_slash are slashed by the last block, before end_epoch
async fn build_across_gloas_boundary(
    gloas_fork_epoch: Epoch,
    end_epoch: Epoch,
    to_slash: &[u64],
) -> BeaconState<E> {
    let db_path = tempdir().unwrap();
    let harness = get_gloas_harness(&db_path, gloas_fork_epoch);
    let all_validators = harness.get_all_validators();

    // Build the chain up to the last slot before end_epoch
    let last_slot = (end_epoch - 1).end_slot(E::slots_per_epoch());
    let pre_slots: Vec<Slot> = (1..last_slot.as_u64()).map(Into::into).collect();
    let state = harness.get_current_state();
    let (_, _, _, head_state) = harness
        .add_attested_blocks_at_slots(state, &pre_slots, &all_validators)
        .await;

    for &index in to_slash {
        harness.add_proposer_slashing(index).unwrap();
    }

    // The last block, before end_epoch applies the slashings
    // The first block of end_epoch triggers the transition that computes the end_epoch + 1 proposers
    let boundary_slots = [last_slot, last_slot + 1];
    let (_, _, _, head_state) = harness
        .add_attested_blocks_at_slots(head_state, &boundary_slots, &all_validators)
        .await;
    assert_eq!(head_state.current_epoch(), end_epoch);
    for &index in to_slash {
        assert!(head_state.get_validator(index as usize).unwrap().slashed);
    }
    head_state
}

#[tokio::test]
async fn proposer_lookahead_retains_slashed_proposer_across_gloas_boundary() {
    let gloas_fork_epoch = Epoch::new(4);
    let slots_per_epoch = E::slots_per_epoch() as usize;

    // Run with no slashings, to determine the proposers scheduled for the fork epoch
    let reference_state =
        build_across_gloas_boundary(gloas_fork_epoch, gloas_fork_epoch, &[]).await;
    let reference_lookahead = reference_state.proposer_lookahead().unwrap().to_vec();
    let (fork_epoch_proposers, _) = reference_lookahead.split_at(slots_per_epoch);

    // Slash a proposer scheduled for the fork epoch, avoiding its first-slot proposer
    let boundary_proposer = fork_epoch_proposers[0];
    let target = fork_epoch_proposers
        .iter()
        .copied()
        .find(|&index| index != boundary_proposer)
        .expect("fork epoch should have a proposer other than its first-slot proposer");

    let slashed_state =
        build_across_gloas_boundary(gloas_fork_epoch, gloas_fork_epoch, &[target]).await;
    let lookahead = slashed_state.proposer_lookahead().unwrap().to_vec();

    // The fork epoch's proposers were computed pre-fork and only carried forward.
    // The slashing must leave them unchanged, in particular retaining the slashed proposer
    assert!(
        lookahead[..slots_per_epoch].contains(&target),
        "pre-Gloas-computed proposers for the fork epoch must retain the slashed proposer"
    );
    assert_eq!(
        &lookahead[..slots_per_epoch],
        fork_epoch_proposers,
        "slashing must not alter the pre-Gloas-computed fork epoch proposers"
    );
}

#[tokio::test]
async fn proposer_lookahead_excludes_slashed_proposer_only_after_first_two_gloas_epochs() {
    let gloas_fork_epoch = Epoch::new(4);
    let slots_per_epoch = E::slots_per_epoch() as usize;

    // Run with no slashings, to determine the scheduled proposers on each side of the window
    let reference_state =
        build_across_gloas_boundary(gloas_fork_epoch, gloas_fork_epoch + 1, &[]).await;
    let reference_lookahead = reference_state.proposer_lookahead().unwrap().to_vec();
    let (pre_fork_proposers, post_fork_proposers) = reference_lookahead.split_at(slots_per_epoch);

    // Pick one proposer to slash on each side of the window, avoiding the boundary proposer
    let boundary_proposer = pre_fork_proposers[0];
    let pre_fork_target = pre_fork_proposers
        .iter()
        .copied()
        .find(|&index| index != boundary_proposer)
        .expect("pre-fork epoch should have a proposer other than the boundary proposer");
    let post_fork_target = post_fork_proposers
        .iter()
        .copied()
        .find(|&index| index != boundary_proposer && index != pre_fork_target)
        .expect("post-fork epoch should have a proposer distinct from the other targets");

    let slashed_state = build_across_gloas_boundary(
        gloas_fork_epoch,
        gloas_fork_epoch + 1,
        &[pre_fork_target, post_fork_target],
    )
    .await;
    let lookahead = slashed_state.proposer_lookahead().unwrap().to_vec();

    // The gloas_fork_epoch + 1 proposers were computed pre-fork and must be unchanged
    assert!(
        lookahead[..slots_per_epoch].contains(&pre_fork_target),
        "pre-fork-computed proposers must retain the slashed proposer"
    );
    assert_eq!(
        &lookahead[..slots_per_epoch],
        pre_fork_proposers,
        "slashing must not alter the pre-fork-computed proposers"
    );

    // The gloas_fork_epoch + 2 proposers were computed post-fork and must exclude their slashed one
    assert!(
        !lookahead[slots_per_epoch..].contains(&post_fork_target),
        "post-fork-computed proposers must exclude the slashed proposer"
    );
}

/// Ensure the harness can produce and import a chain across the Heze fork boundary
#[tokio::test]
async fn heze_block_production_across_boundary() {
    let gloas_fork_epoch = Epoch::new(1);
    let heze_fork_epoch = Epoch::new(2);
    let mut spec = ForkName::Fulu.make_genesis_spec(E::default_spec());
    spec.gloas_fork_epoch = Some(gloas_fork_epoch);
    spec.heze_fork_epoch = Some(heze_fork_epoch);

    let db_path = tempdir().unwrap();
    let store = get_store_generic(&db_path, Default::default(), spec.clone());
    let validators_keypairs =
        types::test_utils::generate_deterministic_keypairs(LOW_VALIDATOR_COUNT);
    let harness = TestHarness::builder(E::default())
        .spec(spec.into())
        .keypairs(validators_keypairs)
        .fresh_disk_store(store)
        .mock_execution_layer()
        .build();
    let all_validators = harness.get_all_validators();

    // Build through the first Heze epoch, ending at the first slot of the next epoch
    let last_slot = (heze_fork_epoch + 1).start_slot(E::slots_per_epoch());
    let slots: Vec<Slot> = (1..=last_slot.as_u64()).map(Into::into).collect();
    let state = harness.get_current_state();
    let (_, _, head_block_root, head_state) = harness
        .add_attested_blocks_at_slots(state, &slots, &all_validators)
        .await;

    assert_eq!(head_state.current_epoch(), heze_fork_epoch + 1);

    let head_block_root: Hash256 = head_block_root.into();
    let head_block = harness
        .chain
        .store
        .get_blinded_block(&head_block_root)
        .unwrap()
        .expect("head block should be stored");
    assert!(
        matches!(head_block, SignedBeaconBlock::Heze(_)),
        "the head block should be a Heze block"
    );
    assert!(
        harness
            .chain
            .get_payload_envelope(&head_block_root)
            .unwrap()
            .is_some(),
        "the Heze block's execution payload envelope should be stored"
    );
}

/// A harness of a chain that starts at Pq, on a disk store. Every validator registered the XMSS
/// key and the VRF root derived from its interop BLS key at genesis.
fn get_pq_harness(db_path: &TempDir) -> TestHarness {
    get_pq_harness_with_spec(db_path, ForkName::Pq.make_genesis_spec(E::default_spec()))
}

/// A harness as `get_pq_harness` builds it, with `spec`, which must start at Pq.
fn get_pq_harness_with_spec(db_path: &TempDir, spec: ChainSpec) -> TestHarness {
    let store = get_store_generic(db_path, Default::default(), spec.clone());
    let validators_keypairs =
        types::test_utils::generate_deterministic_keypairs(LOW_VALIDATOR_COUNT);
    TestHarness::builder(E::default())
        .spec(spec.into())
        .keypairs(validators_keypairs)
        .fresh_disk_store(store)
        .mock_execution_layer()
        .build()
}

/// Verifies a Pq block and its payload envelope as gossip does and imports both, then
/// recomputes the head.
async fn import_pq_block_and_envelope(
    harness: &TestHarness,
    block: Arc<SignedBeaconBlock<E>>,
    envelope: SignedExecutionPayloadEnvelope<E>,
) {
    use beacon_chain::AvailabilityProcessingStatus;
    use beacon_chain::payload_envelope_verification::EnvelopeSource;

    let block_root = block.canonical_root();
    let verified_block = harness
        .chain
        .verify_block_for_gossip(block.clone())
        .await
        .expect("should verify the Pq block for gossip");
    harness
        .chain
        .process_block(
            block_root,
            verified_block,
            NotifyExecutionLayer::Yes,
            BlockImportSource::Gossip,
            || Ok(()),
        )
        .await
        .expect("should import the Pq block");

    // The data columns of the blobs that the bid commits to, without which the payload is not
    // available.
    harness.process_gossip_columns(&block, None).await;

    let verified_envelope = harness
        .chain
        .verify_envelope_for_gossip(Arc::new(envelope), EnvelopeSource::Gossip)
        .await
        .expect("should verify the Pq envelope for gossip");
    let status = harness
        .chain
        .process_execution_payload_envelope(
            block_root,
            verified_envelope,
            NotifyExecutionLayer::Yes,
            BlockImportSource::Gossip,
            || Ok(()),
        )
        .await
        .expect("should import the Pq envelope");
    assert!(matches!(
        status,
        AvailabilityProcessingStatus::Imported(_, root) if root == block_root
    ));

    harness.chain.recompute_head_at_current_slot().await;
}

/// A chain that starts at Pq stores its Pq genesis block, and produces, verifies and imports Pq
/// blocks and their payload envelopes across epoch boundaries. The blocks carry the XMSS
/// signature and the VRF proof of their proposer, and the envelopes the XMSS signature of the
/// proposer that built them. No validator attests, so nothing is justified.
#[tokio::test]
async fn pq_chain_from_genesis_produces_and_imports_blocks() {
    let db_path = tempdir().unwrap();
    let harness = get_pq_harness(&db_path);

    // The genesis block is a Pq block, which the store reads back in blinded and in full form.
    let genesis_state = harness.get_current_state();
    assert!(matches!(genesis_state, BeaconState::Pq(_)));
    let genesis_block_root = harness.chain.genesis_block_root;
    let blinded_genesis_block = harness
        .chain
        .store
        .get_blinded_block(&genesis_block_root)
        .unwrap()
        .expect("genesis block should be stored");
    let genesis_block = harness
        .chain
        .store
        .get_full_block(&genesis_block_root)
        .unwrap()
        .expect("genesis block should be stored");
    assert!(matches!(genesis_block, SignedBeaconBlock::Pq(_)));
    assert_eq!(genesis_block.canonical_root(), genesis_block_root);
    assert_eq!(blinded_genesis_block, genesis_block.clone_as_blinded());
    assert_eq!(
        genesis_block
            .message()
            .body()
            .execution_payload_bid()
            .unwrap(),
        genesis_state.latest_execution_payload_bid().unwrap(),
        "the genesis block should commit to the bid of the genesis state"
    );
    assert_eq!(harness.head_block_root(), genesis_block_root);
    assert_eq!(
        genesis_state
            .get_attesting_set(genesis_state.current_epoch())
            .unwrap()
            .len(),
        LOW_VALIDATOR_COUNT,
        "every genesis validator should be in the attesting set"
    );

    // Two epochs and a slot, so that two epoch transitions are processed.
    let last_slot = Slot::new(2 * E::slots_per_epoch() + 1);
    let mut state = genesis_state;
    let mut block_roots = vec![];
    let mut payload_hashes = vec![];
    for slot in (1..=last_slot.as_u64()).map(Slot::new) {
        harness.set_current_slot(slot);
        let (block_contents, envelope, post_state) =
            harness.make_block_with_envelope(state, slot).await;
        let block = block_contents.0;
        let envelope = envelope.expect("a Pq block should be produced with its envelope");
        assert!(matches!(*block, SignedBeaconBlock::Pq(_)));
        assert!(matches!(envelope, SignedExecutionPayloadEnvelope::Pq(_)));

        // The block commits to the payload of its envelope, which builds on that of its parent.
        let bid = block.message().body().execution_payload_bid().unwrap();
        assert_eq!(bid.block_hash, envelope.block_hash());
        if let Some(parent_payload_hash) = payload_hashes.last() {
            assert_eq!(bid.parent_block_hash, *parent_payload_hash);
        }

        let block_root = block.canonical_root();
        import_pq_block_and_envelope(&harness, block, envelope.clone()).await;

        let head = harness.chain.canonical_head.cached_head();
        assert_eq!(head.head_block_root(), block_root);
        assert_eq!(head.head_payload_status(), PayloadStatus::Full);

        block_roots.push(block_root);
        payload_hashes.push(envelope.block_hash());
        state = post_state;
    }

    let head_state = harness.get_current_state();
    assert!(matches!(head_state, BeaconState::Pq(_)));
    assert_eq!(head_state.slot(), last_slot);
    assert_eq!(head_state.current_epoch(), Epoch::new(2));
    // The head block applied the payload of its parent, and commits to its own.
    assert_eq!(
        *head_state.latest_block_hash().unwrap(),
        payload_hashes[payload_hashes.len() - 2]
    );
    assert_eq!(
        head_state
            .latest_execution_payload_bid()
            .unwrap()
            .block_hash,
        payload_hashes[payload_hashes.len() - 1]
    );
    // The attesting set is unchanged: no validator entered or left.
    assert_eq!(
        head_state
            .get_attesting_set(head_state.current_epoch())
            .unwrap()
            .len(),
        LOW_VALIDATOR_COUNT
    );

    // The helpers of the harness that extend a chain work without attesters.
    let more_slots = [last_slot + 1, last_slot + 2];
    let (_, _, _, extended_state) = harness
        .add_attested_blocks_at_slots(state, &more_slots, &[])
        .await;
    assert_eq!(extended_state.slot(), last_slot + 2);
    assert_eq!(harness.head_slot(), last_slot + 2);

    // Every block and its envelope is stored.
    for block_root in block_roots {
        let block = harness
            .chain
            .store
            .get_blinded_block(&block_root)
            .unwrap()
            .expect("block should be stored");
        assert!(matches!(block, SignedBeaconBlock::Pq(_)));
        let envelope = harness
            .chain
            .get_payload_envelope(&block_root)
            .unwrap()
            .expect("envelope should be stored");
        assert!(matches!(envelope, SignedExecutionPayloadEnvelope::Pq(_)));
    }
}

/// Pq blocks and envelopes whose XMSS signature or VRF proof is not valid are rejected, at gossip
/// verification and at import.
#[tokio::test]
async fn pq_blocks_and_envelopes_with_invalid_signatures_are_rejected() {
    use beacon_chain::graffiti_calculator::GraffitiSettings;
    use beacon_chain::payload_envelope_verification::{EnvelopeError, EnvelopeSource};
    use beacon_chain::{BlockProductionError, InvalidSignature, ProduceBlockVerification};
    use eth2::types::BuilderConfig;
    use state_processing::BlockProcessingError;

    let db_path = tempdir().unwrap();
    let harness = get_pq_harness(&db_path);
    let spec = harness.spec.clone();

    // A first block, so that the blocks below have a parent with a payload.
    let slot = Slot::new(1);
    harness.set_current_slot(slot);
    let (block_contents, envelope, state) = harness
        .make_block_with_envelope(harness.get_current_state(), slot)
        .await;
    import_pq_block_and_envelope(&harness, block_contents.0, envelope.unwrap()).await;

    // A valid block and its envelope at the next slot.
    let slot = Slot::new(2);
    harness.set_current_slot(slot);
    let (block_contents, envelope, state) = harness.make_block_with_envelope(state, slot).await;
    let block = block_contents.0;
    let block_root = block.canonical_root();
    let proposer_index = block.message().proposer_index() as usize;
    let other_validator = (proposer_index + 1) % LOW_VALIDATOR_COUNT;
    let SignedExecutionPayloadEnvelope::Pq(envelope) = envelope.unwrap() else {
        panic!("a Pq block should be produced with a Pq envelope");
    };

    let message = Arc::unwrap_or_clone(block.clone()).into_message();
    let domain = spec.get_domain(
        slot.epoch(E::slots_per_epoch()),
        Domain::BeaconProposer,
        &state.fork(),
        state.genesis_validators_root(),
    );
    let signing_root = message.signing_root(domain);

    // The same block, signed by another validator.
    let signed_by_another = harness.sign_xmss(other_validator, signing_root);
    for signature in [signed_by_another] {
        let forged_block =
            Arc::new(SignedBeaconBlock::from_block_pq(message.clone(), signature).unwrap());
        assert_eq!(forged_block.canonical_root(), block_root);

        let gossip_error = harness
            .chain
            .verify_block_for_gossip(forged_block.clone())
            .await
            .expect_err("a block with an invalid proposer signature should not pass gossip");
        assert!(matches!(
            *gossip_error.error,
            BlockError::InvalidSignature(InvalidSignature::ProposerSignature)
        ));

        let lookup_error = harness
            .chain
            .process_block(
                block_root,
                LookupBlock::new(block_root, forged_block),
                NotifyExecutionLayer::Yes,
                BlockImportSource::Lookup,
                || Ok(()),
            )
            .await
            .expect_err("a block with an invalid proposer signature should not be imported");
        assert!(matches!(
            lookup_error,
            BlockError::InvalidSignature(InvalidSignature::ProposerSignature)
        ));
    }
    assert_ne!(harness.head_block_root(), block_root);

    // The valid block is imported. Its envelope with the signature of another validator is
    // rejected.
    let verified_block = harness
        .chain
        .verify_block_for_gossip(block.clone())
        .await
        .expect("should verify the Pq block for gossip");
    harness
        .chain
        .process_block(
            block_root,
            verified_block,
            NotifyExecutionLayer::Yes,
            BlockImportSource::Gossip,
            || Ok(()),
        )
        .await
        .expect("should import the Pq block");
    harness.process_gossip_columns(&block, None).await;

    let envelope_signing_root =
        envelope.signing_root(&state.fork(), state.genesis_validators_root(), &spec);
    let forged_envelope = SignedExecutionPayloadEnvelope::Pq(SignedExecutionPayloadEnvelopePq {
        message: envelope.message.clone(),
        signature: harness.sign_xmss(other_validator, envelope_signing_root),
    });
    let envelope_error = harness
        .chain
        .verify_envelope_for_gossip(Arc::new(forged_envelope), EnvelopeSource::Gossip)
        .await
        .expect_err("an envelope with an invalid signature should not pass gossip");
    assert!(matches!(envelope_error, EnvelopeError::BadSignature));

    let verified_envelope = harness
        .chain
        .verify_envelope_for_gossip(
            Arc::new(SignedExecutionPayloadEnvelope::Pq(envelope)),
            EnvelopeSource::Gossip,
        )
        .await
        .expect("should verify the Pq envelope for gossip");
    harness
        .chain
        .process_execution_payload_envelope(
            block_root,
            verified_envelope,
            NotifyExecutionLayer::Yes,
            BlockImportSource::Gossip,
            || Ok(()),
        )
        .await
        .expect("should import the Pq envelope");
    harness.chain.recompute_head_at_current_slot().await;
    assert_eq!(harness.head_block_root(), block_root);

    // A block whose RANDAO reveal is the VRF proof of its proposer for another slot. Production
    // refuses the reveal when asked to verify it.
    let slot = Slot::new(3);
    harness.set_current_slot(slot);
    let mut advanced_state = state.clone();
    complete_state_advance(&mut advanced_state, None, slot, None, &spec).unwrap();
    advanced_state.build_caches(&spec).unwrap();
    let proposer_index = advanced_state
        .get_beacon_proposer_index(slot, &spec)
        .unwrap();
    let parent_envelope = harness
        .chain
        .store
        .get_payload_envelope_summary(&block_root)
        .unwrap()
        .map(Arc::new);
    let reveal_of_another_slot =
        RandaoReveal::from(harness.pq_keys(proposer_index).vrf.proof(slot + 1).unwrap());
    let produce = |verification| {
        harness.chain.produce_block_on_state_gloas(
            advanced_state.clone(),
            None,
            block_root,
            PayloadStatus::Full,
            parent_envelope.clone(),
            slot,
            reveal_of_another_slot.clone(),
            GraffitiSettings::Unspecified,
            verification,
            BuilderConfig::empty(),
        )
    };
    assert!(matches!(
        produce(ProduceBlockVerification::VerifyRandao).await,
        Err(BlockProductionError::BlockProcessingError(
            BlockProcessingError::RandaoSignatureInvalid
        ))
    ));
    let (unsigned_block, post_state, ..) = produce(ProduceBlockVerification::NoVerification)
        .await
        .expect("should produce a block without verifying its RANDAO reveal");
    let block = Arc::new(harness.sign_beacon_block(unsigned_block, &post_state));
    let block_root = block.canonical_root();

    // Gossip verification only checks the proposer signature, which is valid.
    let verified_block = harness
        .chain
        .verify_block_for_gossip(block.clone())
        .await
        .expect("the proposer signature of the block is valid");
    let import_error = harness
        .chain
        .process_block(
            block_root,
            verified_block,
            NotifyExecutionLayer::Yes,
            BlockImportSource::Gossip,
            || Ok(()),
        )
        .await
        .expect_err("a block with an invalid VRF proof should not be imported");
    assert!(matches!(
        import_error,
        BlockError::InvalidSignature(InvalidSignature::BlockBodySignatures)
    ));

    let lookup_error = harness
        .chain
        .process_block(
            block_root,
            LookupBlock::new(block_root, block),
            NotifyExecutionLayer::Yes,
            BlockImportSource::Lookup,
            || Ok(()),
        )
        .await
        .expect_err("a block with an invalid VRF proof should not be imported");
    assert!(matches!(
        lookup_error,
        BlockError::InvalidSignature(InvalidSignature::BlockBodySignatures)
    ));
    assert_ne!(harness.head_block_root(), block_root);
}

/// A Pq chain whose attesting set attests in every slot, and whose payload timeliness
/// committees vote, justifies and finalizes: the single attestations are verified as on
/// gossip, packed into the blocks, and rewarded.
#[tokio::test]
async fn pq_chain_with_attestations_justifies_and_finalizes() {
    use state_processing::per_block_processing::pq::get_attestation_signature_count;

    let db_path = tempdir().unwrap();
    let harness = get_pq_harness(&db_path);
    let spec = harness.spec.clone();
    let all_validators = (0..LOW_VALIDATOR_COUNT).collect::<Vec<_>>();
    let slots_per_epoch = E::slots_per_epoch();

    let last_slot = Slot::new(6 * slots_per_epoch);
    let mut state = harness.get_current_state();
    let mut attesters_of_previous_slot = 0;
    let mut reward_epochs = 0;
    for slot in (1..=last_slot.as_u64()).map(Slot::new) {
        // At an epoch transition for which a whole epoch of attestations is in the chain, every
        // validator is rewarded: all of them are in the attesting set and attested.
        if slot % slots_per_epoch == 0 && slot.epoch(slots_per_epoch) >= 3 {
            let mut advanced_state = state.clone();
            complete_state_advance(&mut advanced_state, None, slot, None, &spec).unwrap();
            for validator_index in 0..LOW_VALIDATOR_COUNT {
                assert!(
                    advanced_state.get_balance(validator_index).unwrap()
                        > state.get_balance(validator_index).unwrap(),
                    "validator {validator_index} should be rewarded at slot {slot}"
                );
            }
            reward_epochs += 1;
        }

        let (block_root, block_contents, mut post_state) =
            harness.add_block_at_slot(slot, state).await.unwrap();
        let block = block_contents.0;
        let body = block.message().body();

        // The block holds the attestations of the previous slot, one signature for each
        // attester, within the limits.
        let signature_count = get_attestation_signature_count(body).unwrap();
        assert_eq!(
            signature_count, attesters_of_previous_slot,
            "the block at slot {slot} should carry the attestations of the previous slot"
        );
        assert!(signature_count as u64 <= spec.max_attestation_signatures_per_block);
        assert!(body.attestations_len() <= E::max_attestations_pq());
        for attestation in body.attestations() {
            let AttestationRef::Pq(attestation) = attestation else {
                panic!("a Pq block should carry Pq attestations");
            };
            assert_eq!(attestation.data.slot + 1, slot);
            assert_eq!(
                attestation.signature.len(),
                attestation.aggregation_bits.num_set_bits()
            );
        }

        let head = harness.chain.canonical_head.cached_head();
        assert_eq!(head.head_block_root(), Hash256::from(block_root));
        assert_eq!(head.head_payload_status(), PayloadStatus::Full);

        // The payload timeliness committee of the slot votes for the payload of the block.
        let payload_votes = harness.make_payload_attestation_messages_pq(
            &post_state,
            block_root.into(),
            slot,
            true,
            true,
        );
        assert!(!payload_votes.is_empty());
        for payload_vote in payload_votes {
            harness
                .import_payload_attestation_message_pq(payload_vote)
                .unwrap();
        }
        {
            let fork_choice = harness.chain.canonical_head.fork_choice_read_lock();
            assert!(fork_choice.ptc_votes_payload_timely(&block_root.into(), &spec));
            assert!(fork_choice.ptc_votes_data_available(&block_root.into(), &spec));
        }

        // The committees of the slot attest to the block.
        attesters_of_previous_slot = post_state
            .get_beacon_committees_at_slot(slot)
            .unwrap()
            .iter()
            .map(|beacon_committee| beacon_committee.committee.len())
            .sum();
        assert!(attesters_of_previous_slot > 0);
        let post_state_root = post_state.canonical_root().unwrap();
        harness.attest_block(
            &post_state,
            post_state_root,
            block_root,
            &block,
            &all_validators,
        );

        state = post_state;
    }
    assert_eq!(reward_epochs, 4);

    let head_state = harness.get_current_state();
    assert_eq!(head_state.slot(), last_slot);
    let justified_checkpoint = head_state.current_justified_checkpoint();
    let finalized_checkpoint = head_state.finalized_checkpoint();
    assert!(
        finalized_checkpoint.epoch >= 3,
        "the chain should finalize, finalized epoch is {}",
        finalized_checkpoint.epoch
    );
    assert!(justified_checkpoint.epoch > finalized_checkpoint.epoch);
    assert_eq!(harness.finalized_checkpoint(), finalized_checkpoint);
    // The attesting set is unchanged, and the pool only holds what a block can still include.
    assert_eq!(
        head_state
            .get_attesting_set(head_state.current_epoch())
            .unwrap()
            .len(),
        LOW_VALIDATOR_COUNT
    );
    assert!(
        harness
            .chain
            .single_attestation_pool
            .read()
            .num_signatures()
            <= 2 * LOW_VALIDATOR_COUNT
    );
}

/// Fast confirmation runs on a Pq chain, and is built again on it after a restart.
///
/// A Pq state holds the attesting sets of its previous, current and next epochs only. The
/// committees of the epoch before the previous one, which fast confirmation needs too, are
/// those it computed when that epoch was the previous one. After a restart it has none, and
/// reads them from the state of an ancestor of the head.
#[tokio::test]
async fn pq_fast_confirmation_runs_and_restarts() {
    use fast_confirmation::FastConfirmationRule;

    let db_path = tempdir().unwrap();
    let spec = ForkName::Pq.make_genesis_spec(E::default_spec());
    let chain_config = ChainConfig {
        fast_confirmation: FastConfirmationMode::Enabled,
        ..ChainConfig::default()
    };
    let keypairs = types::test_utils::generate_deterministic_keypairs(LOW_VALIDATOR_COUNT);
    let harness = TestHarness::builder(E::default())
        .spec(spec.clone().into())
        .keypairs(keypairs.clone())
        .fresh_disk_store(get_store_generic(
            &db_path,
            Default::default(),
            spec.clone(),
        ))
        .mock_execution_layer()
        .chain_config(chain_config.clone())
        .build();
    let all_validators = (0..LOW_VALIDATOR_COUNT).collect::<Vec<_>>();
    let slots_per_epoch = E::slots_per_epoch();
    let confirmed_root = |harness: &TestHarness| {
        harness
            .chain
            .canonical_head
            .fast_confirmation
            .as_ref()
            .expect("fast confirmation is enabled")
            .lock()
            .fcr
            .confirmed_root
    };
    let slot_of = |harness: &TestHarness, block_root: Hash256| {
        harness
            .chain
            .get_blinded_block(&block_root)
            .unwrap()
            .expect("the confirmed block is known")
            .slot()
    };

    // Every validator attests in every slot of four epochs.
    let restart_slot = Slot::new(4 * slots_per_epoch + 2);
    let mut state = harness.get_current_state();
    for slot in (1..=restart_slot.as_u64()).map(Slot::new) {
        let (block_root, block_contents, mut post_state) =
            harness.add_block_at_slot(slot, state).await.unwrap();
        let post_state_root = post_state.canonical_root().unwrap();
        harness.attest_block(
            &post_state,
            post_state_root,
            block_root,
            &block_contents.0,
            &all_validators,
        );
        state = post_state;
    }
    harness.chain.recompute_head_at_current_slot().await;

    // With every validator voting, blocks are confirmed long before they are finalized.
    let finalized_slot = harness
        .finalized_checkpoint()
        .epoch
        .start_slot(slots_per_epoch);
    let confirmed_slot_before_restart = slot_of(&harness, confirmed_root(&harness));
    assert!(
        confirmed_slot_before_restart > finalized_slot,
        "confirmed slot {confirmed_slot_before_restart}, finalized slot {finalized_slot}"
    );

    // The head state no longer holds the attesting set of the epoch before its previous one.
    let head_state = harness.get_current_state();
    assert_eq!(
        FastConfirmationRule::initial_shuffling_source_needed(&head_state).unwrap(),
        Some(head_state.previous_epoch() - 1)
    );
    assert!(
        head_state
            .get_attesting_set(head_state.previous_epoch() - 1)
            .is_err()
    );

    // Restart: the rule is built again, with the committees of that epoch read from a state of
    // an ancestor of the head.
    let slot_clock = harness.chain.slot_clock.clone();
    drop(harness);
    let resumed = TestHarness::builder(E::default())
        .spec(spec.clone().into())
        .keypairs(keypairs)
        .resumed_disk_store(get_store_generic(&db_path, Default::default(), spec))
        .testing_slot_clock(slot_clock)
        .mock_execution_layer()
        .chain_config(chain_config)
        .build();
    assert_eq!(resumed.head_slot(), restart_slot);

    // Fast confirmation runs on the restarted node, and confirms nothing before the finalized
    // checkpoint.
    resumed.chain.recompute_head_at_current_slot().await;
    let confirmed_slot = slot_of(&resumed, confirmed_root(&resumed));
    assert!(
        confirmed_slot >= finalized_slot,
        "confirmed slot {confirmed_slot}, finalized slot {finalized_slot}"
    );
}

/// Single attestations and payload timeliness votes of the Pq fork are rejected at gossip
/// verification if their XMSS signature is not valid or their validator is not in the
/// committee.
#[tokio::test]
async fn pq_attestations_and_payload_votes_with_invalid_signatures_are_rejected() {
    use beacon_chain::payload_attestation_verification::Error as PayloadAttnError;
    use beacon_chain::test_utils::PayloadAttestationImportError;

    let db_path = tempdir().unwrap();
    let harness = get_pq_harness(&db_path);
    let spec = harness.spec.clone();
    let all_validators = (0..LOW_VALIDATOR_COUNT).collect::<Vec<_>>();

    let slot = Slot::new(1);
    let (block_root, _, mut state) = harness
        .add_block_at_slot(slot, harness.get_current_state())
        .await
        .unwrap();
    let state_root = state.canonical_root().unwrap();

    /*
     * Single attestations.
     */
    let attestations =
        harness.make_single_attestations_pq(&all_validators, &state, state_root, block_root, slot);
    let (attestation, subnet_id) = attestations.first().cloned().unwrap();
    let attester = attestation.attester_index as usize;
    let committee = attestations
        .iter()
        .map(|(attestation, _)| attestation.attester_index as usize)
        .collect::<Vec<_>>();
    let outsider = (0..LOW_VALIDATOR_COUNT)
        .find(|validator_index| !committee.contains(validator_index))
        .unwrap();
    let target_epoch = attestation.data.target.epoch;
    let signing_root = attestation.data.signing_root(spec.get_domain(
        target_epoch,
        Domain::BeaconAttester,
        &spec.fork_at_epoch(target_epoch),
        harness.chain.genesis_validators_root,
    ));
    let verify = |attestation: &SingleAttestationPq, subnet_id: SubnetId| {
        harness
            .chain
            .verify_single_attestation_pq_for_gossip(attestation, Some(subnet_id))
            .map(|_| ())
    };

    // Signed by another validator.
    let mut signed_by_another = attestation.clone();
    signed_by_another.signature = harness.sign_xmss(outsider, signing_root);
    assert!(matches!(
        verify(&signed_by_another, subnet_id),
        Err(AttnError::InvalidSignature)
    ));

    // Signed for other data.
    let mut other_data = attestation.clone();
    other_data.data.source.root = Hash256::repeat_byte(0x42);
    assert!(matches!(
        verify(&other_data, subnet_id),
        Err(AttnError::InvalidSignature)
    ));

    // From a validator that is not in the committee, with its own valid signature.
    let mut from_outsider = attestation.clone();
    from_outsider.attester_index = outsider as u64;
    from_outsider.signature = harness.sign_xmss(outsider, signing_root);
    assert!(matches!(
        verify(&from_outsider, subnet_id),
        Err(AttnError::AttesterNotInCommittee { .. })
    ));

    // From a validator that does not exist.
    let mut from_unknown = attestation.clone();
    from_unknown.attester_index = LOW_VALIDATOR_COUNT as u64;
    assert!(matches!(
        verify(&from_unknown, subnet_id),
        Err(AttnError::ValidatorIndexTooHigh(_))
    ));

    // On another subnet.
    let other_subnet = SubnetId::new((*subnet_id + 1) % spec.attestation_subnet_count);
    assert!(matches!(
        verify(&attestation, other_subnet),
        Err(AttnError::InvalidSubnetId { .. })
    ));

    // None of these marked the attester as seen: its attestation is accepted, once.
    harness.process_single_attestations_pq(&[(attestation.clone(), subnet_id)]);
    assert!(matches!(
        verify(&attestation, subnet_id),
        Err(AttnError::PriorAttestationKnown { .. })
    ));
    let pool = harness.chain.single_attestation_pool.read();
    let pooled = pool.get(&attestation.data).unwrap();
    assert_eq!(
        pooled.signatures.keys().copied().collect::<Vec<_>>(),
        vec![attester as u64]
    );
    drop(pool);

    /*
     * Payload timeliness votes.
     */
    let payload_votes =
        harness.make_payload_attestation_messages_pq(&state, block_root.into(), slot, true, true);
    let payload_vote = payload_votes.first().cloned().unwrap();
    let ptc = state.get_ptc(slot, &spec).unwrap();
    let non_member = (0..LOW_VALIDATOR_COUNT)
        .find(|validator_index| !ptc.0.contains(validator_index))
        .unwrap();
    let vote_of_non_member =
        harness.make_payload_attestation_message_pq(non_member, payload_vote.data.clone());

    // Signed by another validator.
    let mut signed_by_another = payload_vote.clone();
    signed_by_another.signature = vote_of_non_member.signature.clone();
    assert!(matches!(
        harness.import_payload_attestation_message_pq(signed_by_another),
        Err(PayloadAttestationImportError::Verification(
            PayloadAttnError::InvalidSignature
        ))
    ));

    // Signed for the other vote.
    let mut other_vote = payload_vote.clone();
    other_vote.data.payload_present = false;
    assert!(matches!(
        harness.import_payload_attestation_message_pq(other_vote),
        Err(PayloadAttestationImportError::Verification(
            PayloadAttnError::InvalidSignature
        ))
    ));

    // From a validator that is not in the committee, with its own valid signature.
    assert!(matches!(
        harness.import_payload_attestation_message_pq(vote_of_non_member),
        Err(PayloadAttestationImportError::Verification(
            PayloadAttnError::NotInPTC { .. }
        ))
    ));

    // No vote was counted so far.
    let votes_are_timely = || {
        harness
            .chain
            .canonical_head
            .fork_choice_read_lock()
            .ptc_votes_payload_timely(&block_root.into(), &spec)
    };
    assert!(!votes_are_timely());

    // The votes of the members are accepted, once each.
    for payload_vote in payload_votes {
        harness
            .import_payload_attestation_message_pq(payload_vote)
            .unwrap();
    }
    assert!(votes_are_timely());
    assert!(matches!(
        harness.import_payload_attestation_message_pq(payload_vote),
        Err(PayloadAttestationImportError::Verification(
            PayloadAttnError::PriorPayloadAttestationMessageKnown { .. }
        ))
    ));
}

/// The proposers of the slots of the current epoch of `state`, from its first slot on.
fn proposers_of_current_epoch(state: &BeaconState<E>, spec: &ChainSpec) -> Vec<u64> {
    state
        .current_epoch()
        .slot_iter(E::slots_per_epoch())
        .map(|slot| state.get_beacon_proposer_index(slot, spec).unwrap() as u64)
        .collect()
}

/// The attesting indices of the two attestations of a Pq attester slashing.
fn pq_attester_slashing_indices(slashing: &AttesterSlashingPq<E>) -> (Vec<u64>, Vec<u64>) {
    (
        slashing.attestation_1.attesting_indices.to_vec(),
        slashing.attestation_2.attesting_indices.to_vec(),
    )
}

/// The Pq attester slashings of the block, which must carry no other.
fn pq_attester_slashings_of(block: &SignedBeaconBlock<E>) -> Vec<AttesterSlashingPq<E>> {
    block
        .message()
        .body()
        .attester_slashings()
        .map(|slashing| match slashing {
            AttesterSlashingRef::Pq(slashing) => slashing.clone(),
            _ => panic!("a Pq block should carry Pq attester slashings"),
        })
        .collect()
}

/// A proposer slashing and an attester slashing of the Pq fork are verified as on gossip, with
/// the XMSS signatures of the keys in the state, enter the operation pool and fork choice, and
/// are included in the next block, the attester slashing trimmed to the validators that it
/// still slashes. The validators end up slashed, and slashings that are not valid are rejected.
#[tokio::test]
async fn pq_slashings_are_verified_pooled_and_included() {
    use beacon_chain::observed_operations::ObservationOutcome;
    use fork_choice::ForkChoiceStore;
    use operation_pool::PersistedOperationPool;
    use state_processing::per_block_processing::errors::{
        AttesterSlashingInvalid, BlockOperationError, IndexedAttestationInvalid,
        ProposerSlashingInvalid,
    };
    use state_processing::per_block_processing::pq::get_attestation_signature_count;
    use store::StoreItem;

    let db_path = tempdir().unwrap();
    let harness = get_pq_harness(&db_path);
    let spec = harness.spec.clone();
    let chain = &harness.chain;

    let genesis_state = harness.get_current_state();
    let proposers = proposers_of_current_epoch(&genesis_state, &spec);

    // A first block. Its proposer equivocates: it signs a second header for the slot.
    let (_, block_contents, state) = harness
        .add_block_at_slot(Slot::new(1), genesis_state)
        .await
        .unwrap();
    let block = block_contents.0;
    let proposer = block.message().proposer_index();
    assert_eq!(proposer, proposers[1]);
    let proposer_slashing =
        harness.make_proposer_slashing_pq(block.signed_block_header_pq().unwrap());
    assert_eq!(
        proposer_slashing.signed_header_1.message.slot,
        proposer_slashing.signed_header_2.message.slot
    );
    assert_ne!(
        proposer_slashing.signed_header_1.signature.leaf_index(),
        proposer_slashing.signed_header_2.signature.leaf_index(),
        "the two headers must not be signed at one leaf"
    );

    // A double vote in epoch 0. The proposer and three others sign both attestations, and each
    // attestation has one more attester who signs it alone. The others propose no block of the
    // epoch, which a slashed validator cannot do.
    let others = (0..LOW_VALIDATOR_COUNT as u64)
        .filter(|validator_index| !proposers.contains(validator_index))
        .take(5)
        .collect::<Vec<_>>();
    let mut double_voters = vec![proposer, others[1], others[2], others[3]];
    double_voters.sort_unstable();
    let only_first_vote = others[0];
    let only_second_vote = others[4];
    let attester_slashing = harness.make_attester_slashing_pq(
        &[double_voters.clone(), vec![only_first_vote]].concat(),
        &[double_voters.clone(), vec![only_second_vote]].concat(),
        Epoch::new(0),
    );
    let leaves_of = |attestation: &IndexedAttestationPq<E>| {
        attestation
            .attesting_indices
            .iter()
            .copied()
            .zip(attestation.signatures().map(XmssSignature::leaf_index))
            .collect::<HashMap<_, _>>()
    };
    let leaves_1 = leaves_of(&attester_slashing.attestation_1);
    let leaves_2 = leaves_of(&attester_slashing.attestation_2);
    for validator_index in &double_voters {
        assert_ne!(
            leaves_1[validator_index], leaves_2[validator_index],
            "the two votes of a validator must not be signed at one leaf"
        );
    }

    let verify_proposer_slashing = |slashing: &ProposerSlashingPq| {
        chain.verify_proposer_slashing_pq_for_gossip(slashing.clone())
    };
    let verify_attester_slashing = |slashing: &AttesterSlashingPq<E>| {
        chain.verify_attester_slashing_for_gossip(AttesterSlashing::Pq(slashing.clone()))
    };

    /*
     * Proposer slashings that are not valid.
     */

    // The second header carries a signature of the proposer for another message.
    let mut bad_signature = proposer_slashing.clone();
    bad_signature.signed_header_2.signature = proposer_slashing.signed_header_1.signature.clone();
    assert!(matches!(
        verify_proposer_slashing(&bad_signature),
        Err(BeaconChainError::ProposerSlashingValidationError(
            BlockOperationError::Invalid(ProposerSlashingInvalid::BadProposal2Signature)
        ))
    ));

    // The headers name another validator, whose key did not sign them.
    let mut signed_by_another = proposer_slashing.clone();
    signed_by_another.signed_header_1.message.proposer_index = others[0];
    signed_by_another.signed_header_2.message.proposer_index = others[0];
    assert!(matches!(
        verify_proposer_slashing(&signed_by_another),
        Err(BeaconChainError::ProposerSlashingValidationError(
            BlockOperationError::Invalid(ProposerSlashingInvalid::BadProposal1Signature)
        ))
    ));

    // One header, twice.
    let mut identical_headers = proposer_slashing.clone();
    identical_headers.signed_header_2 = proposer_slashing.signed_header_1.clone();
    assert!(matches!(
        verify_proposer_slashing(&identical_headers),
        Err(BeaconChainError::ProposerSlashingValidationError(
            BlockOperationError::Invalid(ProposerSlashingInvalid::ProposalsIdentical)
        ))
    ));

    // A slashing with BLS signatures is not one of the Pq fork.
    assert!(matches!(
        chain.verify_proposer_slashing_for_gossip(harness.make_proposer_slashing(proposer)),
        Err(BeaconChainError::SlashingInconsistentWithFork(ForkName::Pq))
    ));

    /*
     * Attester slashings that are not valid.
     */

    // The first attester of the second attestation carries its signature of the first.
    let mut bad_signature = attester_slashing.clone();
    let first_signature_of_first_attestation = attester_slashing
        .attestation_1
        .signatures()
        .next()
        .unwrap()
        .clone();
    let mut signatures = attester_slashing.attestation_2.signature.to_vec();
    signatures[0] = first_signature_of_first_attestation.clone();
    bad_signature.attestation_2.signature = ProgressiveVariableList::new(signatures).unwrap();
    assert!(matches!(
        verify_attester_slashing(&bad_signature),
        Err(BeaconChainError::AttesterSlashingValidationError(
            BlockOperationError::Invalid(AttesterSlashingInvalid::IndexedAttestation2Invalid(
                BlockOperationError::Invalid(IndexedAttestationInvalid::BadSignature)
            ))
        ))
    ));

    // An attestation without the signature of its last attester.
    let mut missing_signature = attester_slashing.clone();
    let mut signatures = attester_slashing.attestation_1.signature.to_vec();
    signatures.pop();
    missing_signature.attestation_1.signature = ProgressiveVariableList::new(signatures).unwrap();
    assert!(matches!(
        verify_attester_slashing(&missing_signature),
        Err(BeaconChainError::AttesterSlashingValidationError(
            BlockOperationError::Invalid(AttesterSlashingInvalid::IndexedAttestation1Invalid(
                BlockOperationError::Invalid(
                    IndexedAttestationInvalid::SignatureCountMismatch { .. }
                )
            ))
        ))
    ));

    // The same vote twice is no double vote.
    let mut same_vote = attester_slashing.clone();
    same_vote.attestation_2 = attester_slashing.attestation_1.clone();
    assert!(matches!(
        verify_attester_slashing(&same_vote),
        Err(BeaconChainError::AttesterSlashingValidationError(
            BlockOperationError::Invalid(AttesterSlashingInvalid::NotSlashable)
        ))
    ));

    // An attester that is no validator, in the attestation that it alone signs.
    let mut unknown_attester = attester_slashing.clone();
    let mut indices = attester_slashing.attestation_1.attesting_indices.to_vec();
    indices.push(LOW_VALIDATOR_COUNT as u64);
    let mut signatures = attester_slashing.attestation_1.signature.to_vec();
    signatures.push(first_signature_of_first_attestation);
    unknown_attester.attestation_1.attesting_indices =
        ProgressiveVariableList::new(indices).unwrap();
    unknown_attester.attestation_1.signature = ProgressiveVariableList::new(signatures).unwrap();
    assert!(matches!(
        verify_attester_slashing(&unknown_attester),
        Err(BeaconChainError::AttesterSlashingValidationError(
            BlockOperationError::Invalid(AttesterSlashingInvalid::IndexedAttestation1Invalid(
                BlockOperationError::Invalid(IndexedAttestationInvalid::UnknownValidator(index))
            ))
        )) if index == LOW_VALIDATOR_COUNT as u64
    ));

    // More signatures than the attester slashings of a block can carry: the topic rejects the
    // slashing before it looks at any of them.
    let max_signatures = spec.max_attester_slashing_signatures_per_block;
    let mut too_many_signatures = attester_slashing.clone();
    too_many_signatures.attestation_1.attesting_indices =
        ProgressiveVariableList::new((0..max_signatures / 2 + 1).collect()).unwrap();
    too_many_signatures.attestation_2.attesting_indices =
        ProgressiveVariableList::new((0..max_signatures / 2).collect()).unwrap();
    assert!(matches!(
        verify_attester_slashing(&too_many_signatures),
        Err(BeaconChainError::AttesterSlashingSignaturesLimitExceeded { count, max })
            if count as u64 == max_signatures + 1 && max == max_signatures
    ));

    // A slashing with BLS signatures is not one of the Pq fork.
    assert!(matches!(
        chain.verify_attester_slashing_for_gossip(
            harness.make_attester_slashing(double_voters.clone())
        ),
        Err(BeaconChainError::SlashingInconsistentWithFork(ForkName::Pq))
    ));

    /*
     * The valid slashings are accepted once, and enter the pool and fork choice.
     */
    assert_eq!(chain.op_pool.num_proposer_slashings(), 0);
    assert_eq!(chain.op_pool.num_attester_slashings(), 0);

    let ObservationOutcome::New(verified_proposer_slashing) =
        verify_proposer_slashing(&proposer_slashing).unwrap()
    else {
        panic!("the proposer slashing should be new");
    };
    chain.import_proposer_slashing_pq(verified_proposer_slashing);
    assert!(matches!(
        verify_proposer_slashing(&proposer_slashing),
        Ok(ObservationOutcome::AlreadyKnown)
    ));

    let ObservationOutcome::New(verified_attester_slashing) =
        verify_attester_slashing(&attester_slashing).unwrap()
    else {
        panic!("the attester slashing should be new");
    };
    chain.import_attester_slashing(verified_attester_slashing);
    assert!(matches!(
        verify_attester_slashing(&attester_slashing),
        Ok(ObservationOutcome::AlreadyKnown)
    ));

    assert_eq!(
        chain.op_pool.get_all_proposer_slashings_pq(),
        vec![proposer_slashing.clone()]
    );
    assert!(chain.op_pool.get_all_proposer_slashings().is_empty());
    assert_eq!(
        chain.op_pool.get_all_attester_slashings(),
        vec![AttesterSlashing::Pq(attester_slashing.clone())]
    );
    assert_eq!(chain.op_pool.num_proposer_slashings(), 1);
    assert_eq!(chain.op_pool.num_attester_slashings(), 1);
    // Fork choice no longer counts the votes of the double voters.
    assert_eq!(
        chain
            .canonical_head
            .fork_choice_read_lock()
            .fc_store()
            .equivocating_indices()
            .iter()
            .copied()
            .collect::<Vec<_>>(),
        double_voters
    );

    // The pool persists the attester slashing, and not the proposer slashing.
    let persisted = PersistedOperationPool::from_operation_pool(&chain.op_pool);
    let restored = PersistedOperationPool::<E>::from_store_bytes(&persisted.as_store_bytes())
        .unwrap()
        .into_operation_pool()
        .unwrap();
    assert_eq!(
        restored.get_all_attester_slashings(),
        vec![AttesterSlashing::Pq(attester_slashing.clone())]
    );
    assert!(restored.get_all_proposer_slashings_pq().is_empty());

    /*
     * The next block includes both.
     */
    let parent_state = state.clone();
    let (_, block_contents, state) = harness
        .add_block_at_slot(Slot::new(2), state)
        .await
        .unwrap();
    let block = block_contents.0;
    let body = block.message().body();
    assert_eq!(
        body.proposer_slashings_pq().unwrap().to_vec(),
        vec![proposer_slashing.clone()]
    );

    // The proposer of the block is rewarded for each validator that the block slashes.
    let whistleblower_reward = |validator_index: u64| {
        parent_state
            .get_validator(validator_index as usize)
            .unwrap()
            .effective_balance
            / spec.whistleblower_reward_quotient_electra
    };
    let reward = assert_pq_block_reward(&harness, &block, &parent_state, &state);
    assert_eq!(reward.attestations, 0);
    assert_eq!(reward.proposer_slashings, whistleblower_reward(proposer));
    assert_eq!(
        reward.attester_slashings,
        double_voters
            .iter()
            .filter(|validator_index| **validator_index != proposer)
            .map(|validator_index| whistleblower_reward(*validator_index))
            .sum::<u64>()
    );
    // The attester slashing is trimmed to the validators that both attestations share, less
    // the proposer, whom the proposer slashing of the block slashes first.
    let attesters_to_slash = double_voters
        .iter()
        .copied()
        .filter(|validator_index| *validator_index != proposer)
        .collect::<Vec<_>>();
    let included = pq_attester_slashings_of(&block);
    assert_eq!(included.len(), 1);
    assert_eq!(
        pq_attester_slashing_indices(&included[0]),
        (attesters_to_slash.clone(), attesters_to_slash.clone())
    );
    assert_eq!(
        included[0].attestation_1.data,
        attester_slashing.attestation_1.data
    );
    assert_eq!(
        included[0].attestation_2.data,
        attester_slashing.attestation_2.data
    );
    assert_eq!(
        get_attestation_signature_count(body).unwrap(),
        2 * attesters_to_slash.len()
    );
    assert!(body.attester_slashings_len() <= E::max_attester_slashings_pq());

    // The block was imported, with every signature verified, and slashed the validators.
    assert_eq!(harness.head_slot(), Slot::new(2));
    let head_state = harness.get_current_state();
    for validator_index in 0..LOW_VALIDATOR_COUNT as u64 {
        assert_eq!(
            head_state
                .get_validator(validator_index as usize)
                .unwrap()
                .slashed,
            double_voters.contains(&validator_index),
            "validator {validator_index}"
        );
    }

    /*
     * The validators are no longer slashable.
     */
    chain
        .observed_proposer_slashings_pq
        .lock()
        .__reset_for_testing_only();
    chain
        .observed_attester_slashings
        .lock()
        .__reset_for_testing_only();
    assert!(matches!(
        verify_proposer_slashing(&proposer_slashing),
        Err(BeaconChainError::ProposerSlashingValidationError(
            BlockOperationError::Invalid(ProposerSlashingInvalid::ProposerNotSlashable(index))
        )) if index == proposer
    ));
    assert!(matches!(
        verify_attester_slashing(&attester_slashing),
        Err(BeaconChainError::AttesterSlashingValidationError(
            BlockOperationError::Invalid(AttesterSlashingInvalid::NoSlashableIndices)
        ))
    ));

    // The pool still holds the slashings, and the blocks that follow carry none. The next
    // block is that of the first proposer that is not slashed.
    assert_eq!(chain.op_pool.num_proposer_slashings(), 1);
    assert_eq!(chain.op_pool.num_attester_slashings(), 1);
    let next_slot = (3..E::slots_per_epoch())
        .find(|slot| proposers[*slot as usize] != proposer)
        .map(Slot::new)
        .unwrap();
    let (_, block_contents, _) = harness.add_block_at_slot(next_slot, state).await.unwrap();
    let block = block_contents.0;
    assert!(
        block
            .message()
            .body()
            .proposer_slashings_pq()
            .unwrap()
            .is_empty()
    );
    assert!(pq_attester_slashings_of(&block).is_empty());
}

/// The attester slashings and the attestations of a Pq block share its limit of attestation
/// signatures, of which the slashings have a limit of their own. A slashing with more
/// signatures than that is rejected on gossip, and accepted once trimmed to few enough of the
/// validators it slashes. The blocks then include the slashings first, as far as their limit
/// goes, and the attestations get the signatures that are left.
#[tokio::test]
async fn pq_attester_slashings_share_the_signature_limit_with_attestations() {
    use beacon_chain::observed_operations::ObservationOutcome;
    use operation_pool::trim_attester_slashing_pq;
    use state_processing::per_block_processing::pq::get_attestation_signature_count;

    // Four attestation signatures in a block: up to two for an attester slashing of one
    // validator, which leave room for half of the attestations of a slot, whose committee has
    // four members.
    const MAX_SIGNATURES: usize = 4;
    const MAX_SLASHING_SIGNATURES: usize = 2;

    let db_path = tempdir().unwrap();
    let mut spec = ForkName::Pq.make_genesis_spec(E::default_spec());
    spec.max_attestation_signatures_per_block = MAX_SIGNATURES as u64;
    spec.max_attester_slashing_signatures_per_block = MAX_SLASHING_SIGNATURES as u64;
    let harness = get_pq_harness_with_spec(&db_path, spec);
    let chain = &harness.chain;
    let all_validators = (0..LOW_VALIDATOR_COUNT).collect::<Vec<_>>();

    // The double voters are in the committees of slots that the chain below does not reach,
    // so they do not attest otherwise, and every committee below attests in full. They propose
    // no block of the epoch, which a slashed validator cannot do.
    let last_slot = Slot::new(4);
    let mut state = harness.get_current_state();
    state
        .build_committee_cache(RelativeEpoch::Current, &harness.spec)
        .unwrap();
    let proposers = proposers_of_current_epoch(&state, &harness.spec);
    let idle_validators = (last_slot.as_u64() + 1..E::slots_per_epoch())
        .flat_map(|slot| {
            state
                .get_beacon_committees_at_slot(Slot::new(slot))
                .unwrap()
                .iter()
                .flat_map(|beacon_committee| beacon_committee.committee.to_vec())
                .collect::<Vec<_>>()
        })
        .map(|validator_index| validator_index as u64)
        .filter(|validator_index| !proposers.contains(validator_index))
        .collect::<Vec<_>>();
    let mut double_voters = idle_validators[..2].to_vec();
    double_voters.sort_unstable();
    let only_first_vote = idle_validators[2];

    // Both attestations carry the signatures of the double voters, and the first a third one.
    let untrimmed_slashing = harness.make_attester_slashing_pq(
        &[double_voters.clone(), vec![only_first_vote]].concat(),
        &double_voters,
        Epoch::new(0),
    );
    assert!(matches!(
        chain.verify_attester_slashing_for_gossip(AttesterSlashing::Pq(untrimmed_slashing.clone())),
        Err(BeaconChainError::AttesterSlashingSignaturesLimitExceeded { count, max })
            if count == 5 && max == MAX_SLASHING_SIGNATURES as u64
    ));

    // Without the signature that slashes no one, the slashing still has more signatures than
    // the attester slashings of a block can carry.
    let both_double_voters =
        trim_attester_slashing_pq(&untrimmed_slashing, &double_voters).unwrap();
    assert_eq!(
        pq_attester_slashing_indices(&both_double_voters),
        (double_voters.clone(), double_voters.clone())
    );
    assert!(matches!(
        chain.verify_attester_slashing_for_gossip(AttesterSlashing::Pq(both_double_voters)),
        Err(BeaconChainError::AttesterSlashingSignaturesLimitExceeded { count, max })
            if count == 4 && max == MAX_SLASHING_SIGNATURES as u64
    ));

    // Split into a slashing for each double voter, it is within the limit.
    for double_voter in &double_voters {
        let attester_slashing =
            trim_attester_slashing_pq(&untrimmed_slashing, &[*double_voter]).unwrap();
        assert_eq!(
            pq_attester_slashing_indices(&attester_slashing),
            (vec![*double_voter], vec![*double_voter])
        );
        let ObservationOutcome::New(verified_attester_slashing) = chain
            .verify_attester_slashing_for_gossip(AttesterSlashing::Pq(attester_slashing))
            .unwrap()
        else {
            panic!("the attester slashing should be new");
        };
        chain.import_attester_slashing(verified_attester_slashing);
    }

    let mut slashed = vec![];
    let mut pending_attestations = 0;
    for slot in (1..=last_slot.as_u64()).map(Slot::new) {
        let (block_root, block_contents, mut post_state) =
            harness.add_block_at_slot(slot, state).await.unwrap();
        let block = block_contents.0;
        let body = block.message().body();

        // One double voter a block, while there is one: its two signatures are all that the
        // attester slashings of a block can carry, and half of the signatures of the block.
        let attester_slashings = pq_attester_slashings_of(&block);
        let slashing_signatures = if slashed.len() < double_voters.len() {
            assert_eq!(attester_slashings.len(), 1, "slot {slot}");
            let (indices_1, indices_2) = pq_attester_slashing_indices(&attester_slashings[0]);
            assert_eq!(indices_1.len(), 1, "slot {slot}");
            assert_eq!(indices_1, indices_2);
            assert!(double_voters.contains(&indices_1[0]));
            assert!(!slashed.contains(&indices_1[0]), "slot {slot}");
            slashed.push(indices_1[0]);
            2
        } else {
            assert!(attester_slashings.is_empty(), "slot {slot}");
            0
        };

        // The attestations take what is left, the limit being reached while more attestations
        // wait than the block has room for.
        let signature_count = get_attestation_signature_count(body).unwrap();
        let attestation_signatures = signature_count - slashing_signatures;
        assert_eq!(
            attestation_signatures,
            pending_attestations.min(MAX_SIGNATURES - slashing_signatures),
            "slot {slot}"
        );
        assert!(signature_count <= MAX_SIGNATURES);
        pending_attestations -= attestation_signatures;

        // The committee of the slot attests to the block.
        let attesters = post_state
            .get_beacon_committees_at_slot(slot)
            .unwrap()
            .iter()
            .map(|beacon_committee| beacon_committee.committee.len())
            .sum::<usize>();
        assert_eq!(attesters, MAX_SIGNATURES);
        pending_attestations += attesters;
        let post_state_root = post_state.canonical_root().unwrap();
        harness.attest_block(
            &post_state,
            post_state_root,
            block_root,
            &block,
            &all_validators,
        );

        state = post_state;
    }

    // Two blocks slashed one double voter each. The attestations got the signatures that the
    // slashings left, and all of them once no slashing was left.
    slashed.sort_unstable();
    assert_eq!(slashed, double_voters);
    let head_state = harness.get_current_state();
    assert_eq!(head_state.slot(), last_slot);
    for validator_index in 0..LOW_VALIDATOR_COUNT as u64 {
        assert_eq!(
            head_state
                .get_validator(validator_index as usize)
                .unwrap()
                .slashed,
            double_voters.contains(&validator_index),
            "validator {validator_index}"
        );
    }
}

/// The attestations of a Pq block carry at most `MAX_ORBIT_ATTESTATION_SIGNATURES_PER_BLOCK`
/// signatures of orbit validators. Block production includes the attestations of the core in
/// full and leaves those of the orbit that are over the limit for later blocks, and a block
/// with more of them is invalid.
#[tokio::test]
async fn pq_blocks_limit_the_attestation_signatures_of_the_orbit() {
    use state_processing::per_block_processing::pq::{
        get_attestation_signature_count, get_orbit_attestation_signature_count,
    };
    use state_processing::{
        BlockProcessingError, BlockSignatureStrategy, ConsensusContext, VerifyBlockRoot,
        per_block_processing,
    };

    // Half of the validators are in the orbit, two for a slot on average, of which a block
    // takes one.
    const ORBIT_SIZE: usize = LOW_VALIDATOR_COUNT / 2;
    const MAX_ORBIT_SIGNATURES: usize = 1;

    let db_path = tempdir().unwrap();
    let mut spec = ForkName::Pq.make_genesis_spec(E::default_spec());
    spec.core_size = (LOW_VALIDATOR_COUNT - ORBIT_SIZE) as u64;
    spec.orbit_size = ORBIT_SIZE as u64;
    spec.max_orbit_attestation_signatures_per_block = MAX_ORBIT_SIGNATURES as u64;
    let harness = get_pq_harness_with_spec(&db_path, spec.clone());
    let all_validators = (0..LOW_VALIDATOR_COUNT).collect::<Vec<_>>();

    // The slots of the first epoch after the genesis slot.
    let last_slot = Slot::new(E::slots_per_epoch() - 1);
    let mut state = harness.get_current_state();
    let mut core_attesters_of_previous_slot = 0;
    let mut pending_orbit_attestations = 0;
    let mut orbit_attestations_waited = false;
    let mut block_with_orbit_signature = None;
    for slot in (1..=last_slot.as_u64()).map(Slot::new) {
        let (block_root, block_contents, mut post_state) = harness
            .add_block_at_slot(slot, state.clone())
            .await
            .unwrap();
        let block = block_contents.0;
        let body = block.message().body();

        // The block carries the attestations of the core of the previous slot, and one of
        // those of the orbit that wait.
        let mut pre_state = state.clone();
        complete_state_advance(&mut pre_state, None, slot, None, &spec).unwrap();
        let orbit_signatures = get_orbit_attestation_signature_count(
            &pre_state,
            body,
            &mut ConsensusContext::new(slot),
        )
        .unwrap();
        assert_eq!(
            orbit_signatures,
            pending_orbit_attestations.min(MAX_ORBIT_SIGNATURES),
            "slot {slot}"
        );
        assert_eq!(
            get_attestation_signature_count(body).unwrap(),
            core_attesters_of_previous_slot + orbit_signatures,
            "slot {slot}"
        );
        pending_orbit_attestations -= orbit_signatures;
        orbit_attestations_waited |= pending_orbit_attestations > 0;
        if orbit_signatures > 0 {
            block_with_orbit_signature = Some((pre_state, block.clone()));
        }

        // The committee of the slot attests to the block.
        let attesting_set = post_state.get_attesting_set(Epoch::new(0)).unwrap().clone();
        let attesters = post_state
            .get_beacon_committees_at_slot(slot)
            .unwrap()
            .iter()
            .flat_map(|beacon_committee| beacon_committee.committee.to_vec())
            .collect::<Vec<_>>();
        let orbit_attesters = attesters
            .iter()
            .filter(|validator_index| attesting_set.is_orbit(**validator_index as u64))
            .count();
        core_attesters_of_previous_slot = attesters.len() - orbit_attesters;
        pending_orbit_attestations += orbit_attesters;
        let post_state_root = post_state.canonical_root().unwrap();
        harness.attest_block(
            &post_state,
            post_state_root,
            block_root,
            &block,
            &all_validators,
        );

        state = post_state;
    }
    assert!(
        orbit_attestations_waited,
        "the limit should have left attestations of the orbit for later blocks"
    );

    // With a lower limit, a block that the chain imported is invalid.
    let (mut pre_state, block) = block_with_orbit_signature.unwrap();
    let mut strict_spec = spec.clone();
    strict_spec.max_orbit_attestation_signatures_per_block = 0;
    assert!(matches!(
        per_block_processing(
            &mut pre_state,
            &block,
            BlockSignatureStrategy::NoVerification,
            VerifyBlockRoot::True,
            &mut ConsensusContext::new(block.slot()),
            &strict_spec,
        ),
        Err(BlockProcessingError::OrbitAttestationSignaturesLimitExceeded { count, max })
            if count == MAX_ORBIT_SIGNATURES && max == 0
    ));
}

/// An attestation whose target epoch is two epochs after that of the head block is valid on
/// gossip: its committee is that of the state of the head block processed to the target epoch.
/// This is what the spec vector `gossip_beacon_attestation__valid_two_epochs_after_head_state`
/// is for, which the gossip runner of the spec tests cannot build.
#[tokio::test]
async fn pq_attestation_two_epochs_after_the_head_block_is_verified() {
    let db_path = tempdir().unwrap();
    let harness = get_pq_harness(&db_path);
    let spec = harness.spec.clone();
    let all_validators = (0..LOW_VALIDATOR_COUNT).collect::<Vec<_>>();

    // A block in the first epoch, then none until the first slot of the epoch after the next.
    let state = harness.get_current_state();
    let (block_root, _, post_state) = harness
        .add_block_at_slot(Slot::new(1), state)
        .await
        .unwrap();
    let target_epoch = Epoch::new(2);
    let attestation_slot = target_epoch.start_slot(E::slots_per_epoch());
    harness.set_current_slot(attestation_slot);
    assert_eq!(
        harness.chain.canonical_head.cached_head().head_slot(),
        Slot::new(1)
    );

    let mut attestation_state = post_state;
    complete_state_advance(&mut attestation_state, None, attestation_slot, None, &spec).unwrap();
    attestation_state.build_caches(&spec).unwrap();
    let state_root = attestation_state.canonical_root().unwrap();
    let attestations = harness.make_single_attestations_pq(
        &all_validators,
        &attestation_state,
        state_root,
        block_root,
        attestation_slot,
    );
    assert!(!attestations.is_empty());
    for (attestation, subnet_id) in &attestations {
        assert_eq!(attestation.data.slot, attestation_slot);
        assert_eq!(attestation.data.target.epoch, target_epoch);
        assert_eq!(
            attestation.data.beacon_block_root,
            Hash256::from(block_root)
        );
        harness
            .chain
            .verify_single_attestation_pq_for_gossip(attestation, Some(*subnet_id))
            .expect("an attestation two epochs after the head block should be valid");
    }
}

/// Asserts that the reward of the Pq `block`, as the beacon chain computes it, is what its
/// proposer earned for what the block includes, and returns it.
///
/// `parent_state` is the post-state of the parent of the block, and `post_state` that of the
/// block. The parent must have a payload: the withdrawals of the block, which it applies
/// before it rewards its proposer, are then the expected withdrawals of `post_state`.
fn assert_pq_block_reward(
    harness: &TestHarness,
    block: &SignedBeaconBlock<E>,
    parent_state: &BeaconState<E>,
    post_state: &BeaconState<E>,
) -> eth2::types::StandardBlockReward {
    let proposer_index = block.message().proposer_index();
    let mut pre_state = parent_state.clone();
    complete_state_advance(&mut pre_state, None, block.slot(), None, &harness.spec).unwrap();

    let reward = harness
        .chain
        .compute_beacon_block_reward(block.message(), &mut pre_state.clone())
        .expect("should compute the reward of a Pq block");
    assert_eq!(reward.proposer_index, proposer_index);
    assert_eq!(reward.sync_aggregate, 0, "a Pq block has no sync aggregate");
    assert_eq!(
        reward.total,
        reward.attestations + reward.proposer_slashings + reward.attester_slashings
    );

    let withdrawn_from_proposer = post_state
        .payload_expected_withdrawals()
        .unwrap()
        .iter()
        .filter(|withdrawal| withdrawal.validator_index == proposer_index)
        .map(|withdrawal| withdrawal.amount)
        .sum::<u64>();
    let balance_before = pre_state.get_balance(proposer_index as usize).unwrap();
    let balance_after = post_state.get_balance(proposer_index as usize).unwrap();
    assert_eq!(
        reward.total,
        balance_after + withdrawn_from_proposer - balance_before,
        "the reward of the block at slot {} should be what its proposer earned",
        block.slot()
    );
    reward
}

/// The reward of a Pq block is what its proposer earns for the attestations that the block
/// includes. The attestation rewards of an epoch are those of its attesting set, with a base
/// reward that counts the stake of every active validator. Those of a validator of the orbit
/// are multiplied by the number of orbit candidates for each seat of the orbit, and so is what
/// the proposer earns for its attestation. A validator outside the attesting set earns
/// nothing.
#[tokio::test]
async fn pq_block_and_attestation_rewards_match_balance_changes() {
    use eth2::types::ValidatorId;

    let db_path = tempdir().unwrap();
    // The attesting set is a core that is smaller than the validator set, and an orbit with a
    // seat for half of the other validators. The rest do not attest.
    const ORBIT_CANDIDATE_COUNT: usize = 8;
    const ORBIT_SIZE: usize = 4;
    let core_size = LOW_VALIDATOR_COUNT - ORBIT_CANDIDATE_COUNT;
    let attesting_validator_count = core_size + ORBIT_SIZE;
    let mut spec = ForkName::Pq.make_genesis_spec(E::default_spec());
    spec.core_size = core_size as u64;
    spec.orbit_size = ORBIT_SIZE as u64;
    let harness = get_pq_harness_with_spec(&db_path, spec.clone());
    let all_validators = (0..LOW_VALIDATOR_COUNT).collect::<Vec<_>>();
    let slots_per_epoch = E::slots_per_epoch();

    // The attestations of `rewards_epoch` are rewarded at the end of the epoch after it.
    let rewards_epoch = Epoch::new(1);
    let last_slot = (rewards_epoch + 2).start_slot(slots_per_epoch);
    let mut state = harness.get_current_state();
    let mut state_before_transition = None;
    for slot in (1..=last_slot.as_u64()).map(Slot::new) {
        if slot == last_slot {
            state_before_transition = Some(state.clone());
        }
        let (block_root, block_contents, mut post_state) = harness
            .add_block_at_slot(slot, state.clone())
            .await
            .unwrap();
        let block = block_contents.0;

        // From the second block on, a block carries the attestations of the slot before it.
        let reward = assert_pq_block_reward(&harness, &block, &state, &post_state);
        assert_eq!(reward.total, reward.attestations);
        assert_eq!(
            reward.attestations > 0,
            slot > 1,
            "attestation reward of the block at slot {slot}"
        );

        let post_state_root = post_state.canonical_root().unwrap();
        harness.attest_block(
            &post_state,
            post_state_root,
            block_root,
            &block,
            &all_validators,
        );
        state = post_state;
    }

    // The epoch transition that rewards the attestations of `rewards_epoch`.
    let state_before_transition = state_before_transition.unwrap();
    let mut state_after_transition = state_before_transition.clone();
    complete_state_advance(&mut state_after_transition, None, last_slot, None, &spec).unwrap();
    let balance_change = |validator_index: usize| {
        state_after_transition.get_balance(validator_index).unwrap() as i64
            - state_before_transition
                .get_balance(validator_index)
                .unwrap() as i64
    };
    let attesting_validators = state_before_transition
        .get_active_validator_indices_unchecked(rewards_epoch)
        .unwrap();
    assert_eq!(attesting_validators.len(), attesting_validator_count);
    let attesting_set = state_before_transition
        .get_attesting_set(rewards_epoch)
        .unwrap();
    assert_eq!(attesting_set.core().len(), core_size);
    assert_eq!(attesting_set.orbit().len(), ORBIT_SIZE);
    assert_eq!(
        attesting_set.orbit_candidate_count,
        ORBIT_CANDIDATE_COUNT as u64
    );
    let other_validators = all_validators
        .iter()
        .copied()
        .filter(|validator_index| !attesting_validators.contains(validator_index))
        .collect::<Vec<_>>();
    assert_eq!(other_validators.len(), ORBIT_CANDIDATE_COUNT - ORBIT_SIZE);

    // The attestation rewards are those of the attesting set, and they are what the epoch
    // transition pays. Every attester voted in time for the source, the target and the head,
    // so each of the core earns the ideal reward of its effective balance, and each of the
    // orbit that reward for each of the orbit candidates that it stands for.
    let rewards = harness
        .chain
        .compute_attestation_rewards(rewards_epoch, vec![])
        .expect("should compute the attestation rewards of a Pq epoch");
    assert_eq!(
        rewards
            .total_rewards
            .iter()
            .map(|reward| reward.validator_index as usize)
            .collect::<Vec<_>>(),
        attesting_validators
    );
    for reward in &rewards.total_rewards {
        let validator_index = reward.validator_index as usize;
        let total = reward.head + reward.target + reward.source + reward.inactivity;
        assert!(total > 0, "validator {validator_index} should be rewarded");
        assert_eq!(
            total,
            balance_change(validator_index),
            "attestation reward of validator {validator_index}"
        );

        let effective_balance = state_before_transition
            .get_validator(validator_index)
            .unwrap()
            .effective_balance;
        let ideal_reward = rewards
            .ideal_rewards
            .iter()
            .find(|ideal_reward| ideal_reward.effective_balance == effective_balance)
            .expect("ideal reward of the effective balance");
        let orbit_factor = if attesting_set.is_orbit(validator_index as u64) {
            (ORBIT_CANDIDATE_COUNT / ORBIT_SIZE) as i64
        } else {
            assert!(attesting_set.is_core(validator_index as u64));
            1
        };
        assert_eq!(
            total,
            orbit_factor * (ideal_reward.head + ideal_reward.target + ideal_reward.source) as i64,
            "validator {validator_index} should earn the ideal reward"
        );
    }

    // A validator outside the attesting set earns nothing, and has no attestation reward.
    for &validator_index in &other_validators {
        assert_eq!(
            balance_change(validator_index),
            0,
            "validator {validator_index} outside the attesting set should not be paid"
        );
    }
    let rewards_of_others = harness
        .chain
        .compute_attestation_rewards(
            rewards_epoch,
            other_validators
                .iter()
                .map(|validator_index| ValidatorId::Index(*validator_index as u64))
                .collect(),
        )
        .unwrap();
    assert_eq!(
        rewards_of_others.total_rewards.len(),
        other_validators.len()
    );
    for reward in &rewards_of_others.total_rewards {
        assert_eq!(
            (reward.head, reward.target, reward.source, reward.inactivity),
            (0, 0, 0, 0),
            "validator {} outside the attesting set has no attestation reward",
            reward.validator_index
        );
    }
}

/// A node that starts from a checkpoint of a Pq chain backfills the blocks and the payload
/// envelopes before its anchor. Their XMSS signatures are verified against the keys that the
/// head state holds: a batch with a block or an envelope that another validator signed is
/// refused, and so is a batch with an envelope that carries a BLS signature.
#[tokio::test]
async fn pq_checkpoint_sync_backfills_blocks_and_envelopes() {
    use beacon_chain::payload_envelope_verification::AvailableEnvelope;

    // A node that stores every data column, as the one of `weak_subjectivity_sync_test`, so
    // that it has the columns that go with the envelopes of the backfilled blocks.
    let db_path = tempdir().unwrap();
    let full_store = get_store_generic(
        &db_path,
        StoreConfig::default(),
        ForkName::Pq.make_genesis_spec(E::default_spec()),
    );
    let harness = get_harness_import_all_data_columns(full_store, LOW_VALIDATOR_COUNT);
    let spec = harness.spec.clone();
    let genesis_validators_root = harness.chain.genesis_validators_root;

    // A chain with its full history, and a checkpoint in it: the block and the state at the
    // start of the second epoch.
    let genesis_state = harness.get_current_state();
    let checkpoint_slot = Slot::new(E::slots_per_epoch());
    let head_slot = checkpoint_slot + 2;
    let slots = (1..=head_slot.as_u64()).map(Slot::new).collect::<Vec<_>>();
    harness
        .add_attested_blocks_at_slots(genesis_state.clone(), &slots, &[])
        .await;
    let block_root_at = |slot: Slot| {
        harness
            .chain
            .block_root_at_slot(slot, WhenSlotSkipped::None)
            .unwrap()
            .expect("the chain has a block at every slot")
    };

    let wss_block_root = block_root_at(checkpoint_slot);
    let wss_block = harness
        .chain
        .store
        .get_full_block(&wss_block_root)
        .unwrap()
        .unwrap();
    let wss_state_root = harness
        .chain
        .state_root_at_slot(checkpoint_slot)
        .unwrap()
        .unwrap();
    let wss_state = harness
        .chain
        .store
        .get_state(&wss_state_root, Some(checkpoint_slot), CACHE_STATE_IN_TESTS)
        .unwrap()
        .unwrap();

    // A second chain that starts from the checkpoint, as `weak_subjectivity_sync_test` builds
    // it.
    let temp2 = tempdir().unwrap();
    let store = get_store_generic(&temp2, StoreConfig::default(), (*spec).clone());
    let mock = mock_execution_layer_from_parts(spec.clone(), harness.runtime.task_executor.clone());
    let slot_clock = TestingSlotClock::new(
        Slot::new(0),
        Duration::from_secs(harness.chain.genesis_time),
        spec.get_slot_duration(),
    );
    slot_clock.set_slot(harness.get_current_slot().as_u64());
    let (shutdown_tx, _shutdown_rx) = futures::channel::mpsc::channel(1);
    let beacon_chain =
        BeaconChainBuilder::<DiskHarnessType<E>>::new(Spec::default(), get_kzg(&spec))
            .chain_config(ChainConfig {
                // The mock EL produces synthetic execution block hashes which cannot survive a real
                // RLP block hash recompute.
                verify_envelope_payload_hash_on_cl: false,
                ..ChainConfig::default()
            })
            .store(store)
            .custom_spec(spec.clone())
            .task_executor(harness.chain.task_executor.clone())
            .weak_subjectivity_state(wss_state, wss_block, None, genesis_state)
            .unwrap()
            .store_migrator_config(MigratorConfig::default().blocking())
            .slot_clock(slot_clock)
            .shutdown_sender(shutdown_tx)
            .event_handler(Some(ServerSentEventHandler::new_with_capacity(1)))
            .execution_layer(Some(mock.el))
            .ordered_custody_column_indices(generate_data_column_indices_rand_order::<E>())
            .rng(Box::new(StdRng::seed_from_u64(42)))
            .build()
            .expect("should build a Pq chain from a checkpoint");
    assert_eq!(beacon_chain.store.get_oldest_block_slot(), checkpoint_slot);
    assert!(
        beacon_chain
            .store
            .get_blinded_block(&block_root_at(Slot::new(1)))
            .unwrap()
            .is_none(),
        "the chain should start without the blocks before its checkpoint"
    );

    // The blocks before the checkpoint with their envelopes, without the genesis block, and
    // the checkpoint block, which backfill imports again.
    let backfill_slots = (1..=checkpoint_slot.as_u64()).map(Slot::new);
    let blocks_to_backfill = backfill_slots
        .clone()
        .map(|slot| {
            let block_root = block_root_at(slot);
            let block = harness
                .chain
                .store
                .get_full_block(&block_root)
                .unwrap()
                .unwrap();
            harness.build_range_sync_block_from_store_blobs(Some(block_root), Arc::new(block))
        })
        .collect::<Vec<_>>();
    harness
        .chain
        .data_availability_checker
        .batch_verify_kzg_for_range_sync_blocks(&blocks_to_backfill)
        .expect("should verify kzg");

    let RangeSyncBlock::Gloas {
        block_root,
        block,
        envelope,
    } = blocks_to_backfill[0].clone()
    else {
        panic!("a Pq block is backfilled with its envelope");
    };
    let (envelope, columns) = envelope
        .expect("the payload of the block was revealed")
        .deconstruct();
    let SignedExecutionPayloadEnvelope::Pq(envelope) = Arc::unwrap_or_clone(envelope) else {
        panic!("the envelope of a Pq block is a Pq envelope");
    };
    let fork = spec.fork_at_epoch(block.epoch());
    let other_validator = (block.message().proposer_index() as usize + 1) % LOW_VALIDATOR_COUNT;
    let available_envelope = |envelope: SignedExecutionPayloadEnvelope<E>| {
        AvailableEnvelope::new(
            Arc::new(envelope),
            columns.clone(),
            block.message().body().execution_payload_bid().unwrap(),
            &harness.chain.custody_context,
        )
        .unwrap()
    };

    // The first block of the batch, signed by another validator.
    let message = Arc::unwrap_or_clone(block.clone()).into_message();
    let proposer_domain = spec.get_domain(
        block.epoch(),
        Domain::BeaconProposer,
        &fork,
        genesis_validators_root,
    );
    let forged_block = SignedBeaconBlock::from_block_pq(
        message.clone(),
        harness.sign_xmss(other_validator, message.signing_root(proposer_domain)),
    )
    .unwrap();
    assert_eq!(forged_block.canonical_root(), block_root);
    let mut batch_with_forged_block = blocks_to_backfill.clone();
    batch_with_forged_block[0] = RangeSyncBlock::Gloas {
        block_root,
        block: Arc::new(forged_block),
        envelope: Some(available_envelope(SignedExecutionPayloadEnvelope::Pq(
            envelope.clone(),
        ))),
    };

    // Its envelope, signed by another validator.
    let forged_envelope = SignedExecutionPayloadEnvelope::Pq(SignedExecutionPayloadEnvelopePq {
        message: envelope.message.clone(),
        signature: harness.sign_xmss(
            other_validator,
            envelope.signing_root(&fork, genesis_validators_root, &spec),
        ),
    });
    let mut batch_with_forged_envelope = blocks_to_backfill.clone();
    batch_with_forged_envelope[0] = RangeSyncBlock::Gloas {
        block_root,
        block: block.clone(),
        envelope: Some(available_envelope(forged_envelope)),
    };

    for invalid_batch in [batch_with_forged_block, batch_with_forged_envelope] {
        assert!(matches!(
            beacon_chain
                .import_historical_block_batch(invalid_batch)
                .unwrap_err(),
            HistoricalBlockError::InvalidSignature
        ));
        assert_eq!(beacon_chain.store.get_oldest_block_slot(), checkpoint_slot);
    }

    // Its envelope as one of the Gloas fork, whose signature is a BLS signature.
    let bls_envelope = SignedExecutionPayloadEnvelope::Gloas(SignedExecutionPayloadEnvelopeGloas {
        message: ExecutionPayloadEnvelopeGloas {
            payload: envelope.message.payload.clone(),
            execution_requests: ExecutionRequestsGloas::default(),
            builder_index: envelope.message.builder_index,
            beacon_block_root: envelope.message.beacon_block_root,
            parent_beacon_block_root: envelope.message.parent_beacon_block_root,
        },
        signature: Signature::empty(),
    });
    let mut batch_with_bls_envelope = blocks_to_backfill.clone();
    batch_with_bls_envelope[0] = RangeSyncBlock::Gloas {
        block_root,
        block: block.clone(),
        envelope: Some(available_envelope(bls_envelope)),
    };
    assert!(matches!(
        beacon_chain
            .import_historical_block_batch(batch_with_bls_envelope)
            .unwrap_err(),
        HistoricalBlockError::InvalidEnvelope { block_root: invalid_root, .. }
            if invalid_root == block_root
    ));
    assert_eq!(beacon_chain.store.get_oldest_block_slot(), checkpoint_slot);

    // The valid blocks are imported, in two batches from the checkpoint back to genesis.
    let batch_size = blocks_to_backfill.len() / 2;
    for batch in blocks_to_backfill.rchunks(batch_size) {
        assert_eq!(
            beacon_chain
                .import_historical_block_batch(batch.to_vec())
                .expect("should backfill a batch of Pq blocks"),
            batch.len()
        );
    }
    assert_eq!(beacon_chain.store.get_oldest_block_slot(), 0);
    // The same blocks again are ignored.
    assert_eq!(
        beacon_chain
            .import_historical_block_batch(blocks_to_backfill)
            .unwrap(),
        0
    );

    // Every backfilled block is stored with its envelope, under the root that the chain with
    // the full history has at its slot.
    for slot in backfill_slots {
        let block_root = block_root_at(slot);
        assert_eq!(
            beacon_chain
                .block_root_at_slot(slot, WhenSlotSkipped::None)
                .unwrap(),
            Some(block_root)
        );
        assert!(matches!(
            beacon_chain.store.get_blinded_block(&block_root).unwrap(),
            Some(SignedBeaconBlock::Pq(_))
        ));
        assert!(
            beacon_chain
                .store
                .payload_envelope_summary_exists(&block_root)
                .unwrap(),
            "the envelope of the block at slot {slot} should be stored"
        );
    }
    assert_eq!(
        beacon_chain
            .block_root_at_slot(Slot::new(0), WhenSlotSkipped::None)
            .unwrap(),
        Some(harness.chain.genesis_block_root)
    );
}

// Ensure blocks from abandoned forks are pruned from the Hot DB
#[tokio::test]
async fn prunes_abandoned_fork_between_two_finalized_checkpoints() {
    const HONEST_VALIDATOR_COUNT: usize = 32;
    const ADVERSARIAL_VALIDATOR_COUNT: usize = 16;
    const VALIDATOR_COUNT: usize = HONEST_VALIDATOR_COUNT + ADVERSARIAL_VALIDATOR_COUNT;
    let honest_validators: Vec<usize> = (0..HONEST_VALIDATOR_COUNT).collect();
    let adversarial_validators: Vec<usize> = (HONEST_VALIDATOR_COUNT..VALIDATOR_COUNT).collect();
    let db_path = tempdir().unwrap();
    let store = get_store(&db_path);
    let rig = get_harness(store.clone(), VALIDATOR_COUNT);
    let slots_per_epoch = rig.slots_per_epoch();
    let mut state = rig.get_current_state();

    let canonical_chain_slots: Vec<Slot> = (1..=rig.epoch_start_slot(1)).map(Slot::new).collect();
    let (canonical_chain_blocks_pre_finalization, _, _, new_state) = rig
        .add_attested_blocks_at_slots(state, &canonical_chain_slots, &honest_validators)
        .await;
    state = new_state;
    let canonical_chain_slot: u64 = rig.get_current_slot().into();

    let stray_slots: Vec<Slot> = (canonical_chain_slot + 1..rig.epoch_start_slot(2))
        .map(Slot::new)
        .collect();
    let current_state = rig.get_current_state();
    let (stray_blocks, stray_states, stray_head, _) = rig
        .add_attested_blocks_at_slots(current_state, &stray_slots, &adversarial_validators)
        .await;

    // Precondition: Ensure all stray_blocks blocks are still known
    for &block_hash in stray_blocks.values() {
        assert!(
            rig.block_exists(block_hash),
            "stray block {} should be still present",
            block_hash
        );
    }

    for (&slot, &state_hash) in &stray_states {
        assert!(
            rig.hot_state_exists(state_hash),
            "stray state {} at slot {} should be still present",
            state_hash,
            slot
        );
    }

    assert_eq!(rig.get_finalized_checkpoints(), hashset! {});

    rig.assert_knows_head(stray_head.into());

    // Trigger finalization
    let finalization_slots: Vec<Slot> = ((canonical_chain_slot + 1)
        ..=(canonical_chain_slot + slots_per_epoch * 5))
        .map(Slot::new)
        .collect();
    let (canonical_chain_blocks_post_finalization, _, _, _) = rig
        .add_attested_blocks_at_slots(state, &finalization_slots, &honest_validators)
        .await;

    // Postcondition: New blocks got finalized
    assert_eq!(
        rig.get_finalized_checkpoints(),
        hashset! {
            canonical_chain_blocks_pre_finalization[&rig.epoch_start_slot(1).into()],
            canonical_chain_blocks_post_finalization[&rig.epoch_start_slot(2).into()],
        },
    );

    // Postcondition: Ensure all stray_blocks blocks have been pruned
    for &block_hash in stray_blocks.values() {
        assert!(
            !rig.block_exists(block_hash),
            "abandoned block {block_hash:?} should have been pruned",
        );
        assert!(
            !rig.chain.store.blobs_exist(&block_hash.into()).unwrap(),
            "blobs for abandoned block {block_hash:?} should have been pruned"
        );
    }

    for (&slot, &state_hash) in &stray_states {
        assert!(
            !rig.hot_state_exists(state_hash),
            "stray state {} at slot {} should have been pruned",
            state_hash,
            slot
        );
        assert!(
            !rig.cold_state_exists(state_hash),
            "stray state {} at slot {} should have been pruned",
            state_hash,
            slot
        );
    }

    assert!(!rig.knows_head(&stray_head));

    check_db_invariants(&rig);
}

#[tokio::test]
async fn prunes_envelopes_finalized_as_empty() {
    check_prunes_envelopes_finalized_as_empty(true).await;
}

#[tokio::test]
async fn prunes_envelopes_finalized_as_empty_without_payload_pruning() {
    check_prunes_envelopes_finalized_as_empty(false).await;
}

/// Pruning must delete the columns of Gloas blocks older than a block whose payload was withheld,
/// and the columns of abandoned Gloas forks.
#[tokio::test]
async fn gloas_prune_data_columns_past_withheld_payload_and_forks() {
    let gloas_fork_epoch = Epoch::new(1);
    let db_path = tempdir().unwrap();
    let rig = get_gloas_harness(&db_path, gloas_fork_epoch);
    let store = rig.chain.store.clone();
    let spec = store.get_chain_spec().clone();
    assert!(spec.is_peer_das_scheduled());
    rig.execution_block_generator().set_min_blob_count(1);
    let validators = (0..LOW_VALIDATOR_COUNT).collect::<Vec<_>>();
    let withheld_slot = 14;
    let fork_slot = 20;
    let boundary = Epoch::new(4);
    let boundary_slot = boundary.start_slot(E::slots_per_epoch());

    let mut state = rig.get_current_state();
    let mut roots = vec![];
    let mut withheld_root = None;
    let mut fork_root = None;
    for slot in 1..=rig.epoch_start_slot(8) {
        rig.set_current_slot(Slot::new(slot));
        let parent_payload_status = if slot == withheld_slot + 1 {
            PayloadStatus::Empty
        } else {
            rig.chain.canonical_head.cached_head().head_payload_status()
        };

        if slot == fork_slot {
            let (contents, envelope, fork_state) = rig
                .make_block_with_envelope_on(state.clone(), Slot::new(slot), parent_payload_status)
                .await;
            let root = contents.0.canonical_root();
            let state_root = contents.0.state_root();
            rig.process_block(Slot::new(slot), root, contents)
                .await
                .unwrap();
            rig.process_envelope(root, envelope.unwrap(), &fork_state, state_root)
                .await;
            fork_root = Some(root);
        }

        let (contents, envelope, mut new_state) = rig
            .make_block_with_envelope_on(state, Slot::new(slot), parent_payload_status)
            .await;
        let block = &contents.0;
        let block_root = block.canonical_root();
        let block_hash = rig
            .process_block(Slot::new(slot), block_root, contents.clone())
            .await
            .unwrap();
        if slot == withheld_slot {
            withheld_root = Some(block_root);
        } else {
            if let Some(envelope) = envelope {
                rig.process_envelope(block_root, envelope, &new_state, block.state_root())
                    .await;
            }
        }
        let state_root = new_state.canonical_root().unwrap();
        rig.attest_block(&new_state, state_root, block_hash, block, &validators);
        rig.chain.recompute_head_at_current_slot().await;
        if slot != withheld_slot {
            roots.push((block_root, Slot::new(slot)));
        }
        state = new_state;
    }
    assert!(store.get_split_slot() > boundary_slot);
    let withheld_root = withheld_root.unwrap();
    let fork_root = fork_root.unwrap();
    assert!(
        store
            .get_data_column_keys(withheld_root)
            .unwrap()
            .is_empty()
    );
    assert!(store.get_blinded_block(&fork_root).unwrap().is_none());
    assert!(store.get_data_column_keys(fork_root).unwrap().is_empty());

    let older = roots
        .iter()
        .filter(|(_, slot)| *slot < boundary_slot)
        .collect::<Vec<_>>();
    assert!(older.iter().any(|(_, slot)| slot.as_u64() < withheld_slot));
    for (root, slot) in &older {
        assert!(
            !store.get_data_column_keys(*root).unwrap().is_empty(),
            "columns should be stored at slot {slot}"
        );
    }

    store.try_prune_blobs(true, boundary).unwrap();

    assert_eq!(store.get_data_info().oldest_data_slot, boundary_slot);
    for (root, slot) in &older {
        assert!(
            store.get_data_column_keys(*root).unwrap().is_empty(),
            "columns at slot {slot} should be pruned"
        );
    }
    let (newer_root, _) = roots
        .iter()
        .find(|(_, slot)| *slot >= boundary_slot)
        .unwrap();
    assert!(!store.get_data_column_keys(*newer_root).unwrap().is_empty());
}

/// Pruning must delete columns below an `oldest_data_slot` that was advanced without
/// deleting them.
#[tokio::test]
async fn gloas_prune_data_columns_below_advanced_oldest_slot() {
    let gloas_fork_epoch = Epoch::new(1);
    let db_path = tempdir().unwrap();
    let harness = get_gloas_harness(&db_path, gloas_fork_epoch);
    let store = harness.chain.store.clone();
    let spec = store.get_chain_spec().clone();
    assert!(spec.is_peer_das_scheduled());
    let boundary = Epoch::new(3);
    let boundary_slot = boundary.start_slot(E::slots_per_epoch());

    harness
        .extend_chain(
            (E::slots_per_epoch() * 8) as usize,
            BlockStrategy::OnCanonicalHead,
            AttestationStrategy::AllValidators,
        )
        .await;
    assert!(store.get_split_slot() > boundary_slot);

    let mut roots = vec![];
    for (block_root, slot) in harness
        .chain
        .forwards_iter_block_roots_until(Slot::new(1), boundary_slot - 1)
        .unwrap()
        .map(Result::unwrap)
    {
        let block = store.get_blinded_block(&block_root).unwrap().unwrap();
        if block.slot() == slot && block.num_expected_blobs() > 0 {
            roots.push((block_root, slot));
        }
    }
    assert!(
        roots
            .iter()
            .any(|(_, slot)| spec.fork_name_at_slot::<E>(*slot).gloas_enabled())
    );
    for (root, slot) in &roots {
        assert!(
            !store.get_data_column_keys(*root).unwrap().is_empty(),
            "columns should be stored at slot {slot}"
        );
    }

    let data_info_op = store
        .compare_and_set_data_info(
            store.get_data_info(),
            DataInfo {
                oldest_data_slot: boundary_slot,
            },
        )
        .unwrap();
    store
        .do_atomically_with_block_and_blobs_cache(vec![StoreOp::KeyValueOp(data_info_op)])
        .unwrap();

    // Advance past the marker so pruning runs and also removes the older columns.
    store.try_prune_blobs(true, Epoch::new(4)).unwrap();

    for (root, slot) in &roots {
        assert!(
            store.get_data_column_keys(*root).unwrap().is_empty(),
            "columns at slot {slot} should be pruned"
        );
    }
}

async fn check_prunes_envelopes_finalized_as_empty(prune_payloads: bool) {
    let spec = test_spec::<E>();
    if !spec.fork_name_at_slot::<E>(Slot::new(1)).gloas_enabled() {
        return;
    }

    let db_path = tempdir().unwrap();
    let store = get_store_generic(
        &db_path,
        StoreConfig {
            prune_payloads,
            ..StoreConfig::default()
        },
        spec,
    );
    let rig = get_harness(store.clone(), LOW_VALIDATOR_COUNT);
    rig.execution_block_generator().set_min_blob_count(1);
    let validators = (0..LOW_VALIDATOR_COUNT).collect::<Vec<_>>();
    let mut state = rig.get_current_state();
    let mut blocks: Vec<(Hash256, Slot, bool, Vec<ColumnIndex>)> = Vec::new();
    let mut checked_skipped_checkpoint = false;

    // Include consecutive EMPTY parents, a return to FULL, and EMPTY parents separated from
    // their children by skipped slots. Slots 8 and 16 are skipped checkpoints, and the EMPTY
    // parent of slot 48 must remain because it is still unfinalized.
    let empty_parent_slots = [4, 5, 10, 15, 18, 48];
    for slot in 1..=rig.epoch_start_slot(6) {
        if [3, 6, 8, 9, 16, 17].contains(&slot) {
            continue;
        }
        let parent_payload_status = if empty_parent_slots.contains(&slot) {
            PayloadStatus::Empty
        } else {
            rig.chain.canonical_head.cached_head().head_payload_status()
        };

        rig.set_current_slot(Slot::new(slot));
        let (contents, envelope, mut new_state) = rig
            .make_block_with_envelope_on(state, Slot::new(slot), parent_payload_status)
            .await;
        let block = &contents.0;
        let block_root = block.canonical_root();
        let block_hash = rig
            .process_block(Slot::new(slot), block_root, contents.clone())
            .await
            .unwrap();
        // Receive every envelope, including those that the next block will decline to build on.
        rig.process_envelope(
            block_root,
            envelope.expect("Gloas block should have an envelope"),
            &new_state,
            block.state_root(),
        )
        .await;

        let column_indices = store.get_data_column_keys(block_root).unwrap();
        assert!(
            !column_indices.is_empty(),
            "every received payload should have columns"
        );

        let state_root = new_state.canonical_root().unwrap();
        rig.attest_block(&new_state, state_root, block_hash, block, &validators);
        rig.chain.recompute_head_at_current_slot().await;

        let split = store.get_split_info();
        if split.slot > Slot::new(0) {
            assert!(
                store
                    .payload_envelope_summary_exists(&split.block_root)
                    .unwrap(),
                "the newest finalized block's summary must remain until its child finalizes"
            );
        }

        if slot == 18 {
            let parent_root = blocks.last().expect("slot 15 parent").0;
            assert_eq!(block.parent_root(), parent_root);
            // Model a skipped slot-16 finalized checkpoint while its slot-15 split block is
            // still present in fork choice. Restore the actual split before the next block.
            store.set_split(Slot::new(16), split.state_root, parent_root);
            let results = rig
                .chain
                .get_payload_envelopes(
                    vec![parent_root],
                    beacon_chain::payload_envelope_streamer::EnvelopeRequestSource::ByRange,
                )
                .collect::<Vec<_>>()
                .await;
            store.set_split(split.slot, split.state_root, split.block_root);
            assert_eq!(results.len(), 1);
            assert!(
                results[0].1.as_ref().as_ref().unwrap().is_none(),
                "the skipped-checkpoint split block is EMPTY and must not be served"
            );
            checked_skipped_checkpoint = true;
        }

        if let Some((parent_root, _, parent_payload_is_full, _)) = blocks.last_mut() {
            assert_eq!(block.parent_root(), *parent_root);
            *parent_payload_is_full = parent_payload_status == PayloadStatus::Full;
        }
        blocks.push((block_root, Slot::new(slot), true, column_indices));
        state = new_state;
    }

    let split_slot = store.get_split_slot();
    assert!(
        split_slot > Slot::new(18),
        "test blocks should be finalized"
    );
    assert!(checked_skipped_checkpoint);
    let mut empty_roots = Vec::new();
    for (block_root, slot, payload_is_full, column_indices) in blocks {
        assert!(store.get_blinded_block(&block_root).unwrap().is_some());
        let has_summary = store.payload_envelope_summary_exists(&block_root).unwrap();
        let has_body = store.payload_body_exists(&block_root).unwrap();
        let stored_column_indices = store.get_data_column_keys(block_root).unwrap();

        if slot < split_slot && !payload_is_full {
            empty_roots.push(block_root);
            assert!(
                !has_summary,
                "finalized EMPTY summary at {slot} should be pruned"
            );
            assert!(!has_body, "finalized EMPTY body at {slot} should be pruned");
            assert!(
                stored_column_indices.is_empty(),
                "finalized EMPTY columns at {slot} should be pruned"
            );
        } else {
            assert!(
                has_summary,
                "FULL or unfinalized summary at {slot} should remain"
            );
            assert_eq!(
                has_body,
                !prune_payloads || slot >= split_slot,
                "body retention at {slot} should follow payload pruning"
            );
            assert_eq!(
                stored_column_indices, column_indices,
                "FULL or unfinalized columns at {slot} should remain"
            );
        }
    }
    assert_eq!(empty_roots.len(), 5);

    // Before the split, the by-range streamer relies on pruning instead of fork choice to
    // filter EMPTY payloads. Removed summaries must prevent reconstruction from the EL.
    let results = rig
        .chain
        .get_payload_envelopes(
            empty_roots,
            beacon_chain::payload_envelope_streamer::EnvelopeRequestSource::ByRange,
        )
        .collect::<Vec<_>>()
        .await;
    assert_eq!(results.len(), 5);
    for (_, result) in results {
        assert!(result.as_ref().as_ref().unwrap().is_none());
    }
    check_db_invariants(&rig);
}

/// A missing finalized block must not abort hot DB pruning, otherwise every later prune would
/// fail on the same block.
#[tokio::test]
async fn payload_pruning_tolerates_missing_finalized_block() {
    let spec = test_spec::<E>();
    if !spec.fork_name_at_slot::<E>(Slot::new(1)).gloas_enabled() {
        return;
    }

    let db_path = tempdir().unwrap();
    let store = get_store_generic(
        &db_path,
        StoreConfig {
            prune_payloads: true,
            ..StoreConfig::default()
        },
        spec,
    );
    let rig = get_harness(store.clone(), LOW_VALIDATOR_COUNT);
    rig.extend_chain(
        E::slots_per_epoch() as usize,
        BlockStrategy::OnCanonicalHead,
        AttestationStrategy::AllValidators,
    )
    .await;

    let block_root_at = |slot: u64| {
        rig.chain
            .block_root_at_slot(Slot::new(slot), WhenSlotSkipped::None)
            .unwrap()
            .unwrap()
    };
    let missing_root = block_root_at(4);
    let pruned_root = block_root_at(3);
    assert!(store.payload_body_exists(&pruned_root).unwrap());
    store
        .do_atomically_with_block_and_blobs_cache(vec![StoreOp::DeleteBlock(missing_root)])
        .unwrap();

    rig.advance_slot();
    rig.extend_chain(
        E::slots_per_epoch() as usize * 4,
        BlockStrategy::OnCanonicalHead,
        AttestationStrategy::AllValidators,
    )
    .await;

    assert!(
        store.get_split_slot() > Slot::new(4),
        "missing block should be finalized"
    );
    assert!(
        !store.payload_body_exists(&pruned_root).unwrap(),
        "hot DB pruning should continue past the missing block"
    );
    assert!(
        store.payload_envelope_summary_exists(&pruned_root).unwrap(),
        "the parent of the missing block keeps its summary"
    );
}

/// Payload attribute withdrawals only need the parent's execution requests, which remain
/// available from the summary after the parent's payload body has been pruned.
#[tokio::test]
async fn payload_attribute_withdrawals_use_summary_after_body_pruning() {
    let spec = test_spec::<E>();
    if !spec.fork_name_at_slot::<E>(Slot::new(1)).gloas_enabled() {
        return;
    }

    let db_path = tempdir().unwrap();
    let store = get_store(&db_path);
    let rig = get_harness(store.clone(), LOW_VALIDATOR_COUNT);
    rig.extend_chain(
        4,
        BlockStrategy::OnCanonicalHead,
        AttestationStrategy::AllValidators,
    )
    .await;

    // Propose on the head's parent, so that the parent envelope is loaded from the store rather
    // than the cached head.
    let head = rig.chain.head_snapshot();
    let parent_root = head.beacon_block.parent_root();
    let parent_block = store.get_blinded_block(&parent_root).unwrap().unwrap();
    let params = fork_choice::ForkchoiceUpdateParameters {
        head_root: parent_root,
        head_hash: Some(parent_block.payload_bid_block_hash().unwrap()),
        justified_hash: None,
        finalized_hash: None,
    };
    let proposal_slot = head.beacon_block.slot() + 1;
    let expected = rig
        .chain
        .compute_withdrawals_for_payload_attributes(&params, proposal_slot)
        .unwrap();

    store
        .do_atomically_with_block_and_blobs_cache(vec![StoreOp::DeletePayload(parent_root)])
        .unwrap();
    assert!(!store.payload_body_exists(&parent_root).unwrap());

    let withdrawals = rig
        .chain
        .compute_withdrawals_for_payload_attributes(&params, proposal_slot)
        .unwrap();
    assert_eq!(withdrawals, expected);
}

#[tokio::test]
async fn payload_attribute_withdrawals_use_head_summary_after_restart() {
    let spec = test_spec::<E>();
    if !spec.fork_name_at_slot::<E>(Slot::new(1)).gloas_enabled() {
        return;
    }

    let db_path = tempdir().unwrap();
    let store = get_store(&db_path);
    let rig = get_harness(store.clone(), LOW_VALIDATOR_COUNT);
    rig.extend_chain(
        4,
        BlockStrategy::OnCanonicalHead,
        AttestationStrategy::AllValidators,
    )
    .await;

    let head = rig.chain.head_snapshot();
    let head_root = head.beacon_block_root;
    let params = fork_choice::ForkchoiceUpdateParameters {
        head_root,
        head_hash: Some(head.beacon_block.payload_bid_block_hash().unwrap()),
        justified_hash: None,
        finalized_hash: None,
    };
    let proposal_slot = head.beacon_block.slot() + 1;
    let expected = rig
        .chain
        .compute_withdrawals_for_payload_attributes(&params, proposal_slot)
        .unwrap();

    store
        .do_atomically_with_block_and_blobs_cache(vec![StoreOp::DeletePayload(head_root)])
        .unwrap();
    assert!(store.payload_envelope_summary_exists(&head_root).unwrap());
    assert!(!store.payload_body_exists(&head_root).unwrap());
    rig.chain.persist_fork_choice().unwrap();
    rig.chain.persist_op_pool().unwrap();

    let resumed = TestHarness::builder(Spec::default())
        .spec(store.get_chain_spec().clone())
        .keypairs(KEYPAIRS[0..LOW_VALIDATOR_COUNT].to_vec())
        .resumed_disk_store(store)
        .testing_slot_clock(rig.chain.slot_clock.clone())
        .execution_layer(rig.chain.execution_layer.clone())
        .chain_config(ChainConfig {
            archive: true,
            ..ChainConfig::default()
        })
        .build();
    assert!(resumed.chain.head_snapshot().execution_envelope.is_some());

    let withdrawals = resumed
        .chain
        .compute_withdrawals_for_payload_attributes(&params, proposal_slot)
        .unwrap();
    assert_eq!(withdrawals, expected);
}

#[tokio::test]
async fn gloas_payload_database_invariants() {
    for prune_payloads in [true, false] {
        let db_path = tempdir().unwrap();
        let store = get_store_generic(
            &db_path,
            StoreConfig {
                prune_payloads,
                block_cache_size: 64,
                ..StoreConfig::default()
            },
            ForkName::Gloas.make_genesis_spec(E::default_spec()),
        );
        let rig = get_harness(store.clone(), LOW_VALIDATOR_COUNT);
        rig.execution_block_generator().set_min_blob_count(1);
        let slot = Slot::new(1);
        let (contents, envelope, state) = rig
            .make_block_with_envelope(rig.get_current_state(), slot)
            .await;
        let block_root = contents.0.canonical_root();
        let block_state_root = contents.0.state_root();
        rig.process_block(slot, block_root, contents).await.unwrap();

        // A block whose envelope has not arrived needs neither a summary nor a body,
        // including when payload pruning is disabled.
        assert!(!store.payload_envelope_summary_exists(&block_root).unwrap());
        assert!(!store.payload_body_exists(&block_root).unwrap());
        check_db_invariants(&rig);

        let envelope = envelope.unwrap();
        rig.process_envelope(block_root, envelope.clone(), &state, block_state_root)
            .await;
        check_db_invariants(&rig);

        // The parent stays unfinalized and received, but its child selects it as EMPTY.
        // The summary requirement must not depend on payload canonicity.
        let child_slot = Slot::new(2);
        rig.set_current_slot(child_slot);
        let (child_contents, child_envelope, child_state) = rig
            .make_block_with_envelope_on(state, child_slot, PayloadStatus::Empty)
            .await;
        assert!(!child_contents.0.is_parent_block_full(envelope.block_hash()));
        let child_root = child_contents.0.canonical_root();
        let child_state_root = child_contents.0.state_root();
        rig.process_block(child_slot, child_root, child_contents)
            .await
            .unwrap();
        rig.process_envelope(
            child_root,
            child_envelope.unwrap(),
            &child_state,
            child_state_root,
        )
        .await;
        check_db_invariants(&rig);

        // A received payload still requires its columns while unfinalized, even if its child
        // selects it as EMPTY. The summary must continue to trigger the column invariant.
        let column = store
            .get_data_columns(&block_root, ForkName::Gloas)
            .unwrap()
            .unwrap()
            .first()
            .unwrap()
            .clone();
        let column_index = *column.index();
        assert!(
            store
                .get_data_column(&block_root, &column_index, ForkName::Gloas)
                .unwrap()
                .is_some()
        );
        store
            .do_atomically_with_block_and_blobs_cache(vec![StoreOp::DeleteDataColumns(
                block_root,
                vec![column_index],
                ForkName::Gloas,
            )])
            .unwrap();
        assert!(
            store
                .get_data_column(&block_root, &column_index, ForkName::Gloas)
                .unwrap()
                .is_none()
        );
        let result = rig.chain.check_database_invariants().unwrap();
        assert_eq!(result.violations.len(), 1, "{:#?}", result.violations);
        assert!(matches!(
            result.violations.first(),
            Some(InvariantViolation::DataColumnMissing {
                block_root: missing_root,
                slot: missing_slot,
                column_index: missing_index,
            }) if *missing_root == block_root && *missing_slot == slot && *missing_index == column_index
        ));
        store
            .do_atomically_with_block_and_blobs_cache(vec![StoreOp::PutDataColumns(
                block_root,
                vec![column],
            )])
            .unwrap();
        check_db_invariants(&rig);

        // Summary-only storage is valid even if the node now has payload pruning disabled.
        store
            .do_atomically_with_block_and_blobs_cache(vec![StoreOp::DeletePayload(block_root)])
            .unwrap();
        check_db_invariants(&rig);

        store
            .do_atomically_with_block_and_blobs_cache(vec![StoreOp::DeletePayloadWithSummary(
                block_root,
            )])
            .unwrap();
        let result = rig.chain.check_database_invariants().unwrap();
        assert_eq!(result.violations.len(), 1, "{:#?}", result.violations);
        assert!(matches!(
            result.violations.first(),
            Some(InvariantViolation::ForkChoicePayloadSummaryMissing {
                block_root: missing_root,
                slot: missing_slot,
            }) if *missing_root == block_root && *missing_slot == slot
        ));

        store
            .do_atomically_with_block_and_blobs_cache(vec![StoreOp::PutPayloadEnvelope(
                block_root,
                Arc::new(envelope),
            )])
            .unwrap();
        check_db_invariants(&rig);

        // Simulate corruption that leaves a body without its atomically written summary.
        store
            .hot_db
            .key_delete(DBColumn::PayloadSummary, block_root.as_slice())
            .unwrap();
        let result = rig.chain.check_database_invariants().unwrap();
        assert_eq!(result.violations.len(), 2, "{:#?}", result.violations);
        assert!(result.violations.iter().any(|violation| matches!(
            violation,
            InvariantViolation::ForkChoicePayloadSummaryMissing {
                block_root: missing_root,
                slot: missing_slot,
            } if *missing_root == block_root && *missing_slot == slot
        )));
        assert!(result.violations.iter().any(|violation| matches!(
            violation,
            InvariantViolation::PayloadBodyMissingSummary { block_root: missing_root }
                if *missing_root == block_root
        )));
    }
}

#[tokio::test]
async fn gloas_database_invariants_check_noncanonical_received_payloads() {
    let db_path = tempdir().unwrap();
    let store = get_store_generic(
        &db_path,
        StoreConfig::default(),
        ForkName::Gloas.make_genesis_spec(E::default_spec()),
    );
    let rig = get_harness(store.clone(), LOW_VALIDATOR_COUNT);
    rig.execution_block_generator().set_generate_blobs(false);
    let state = rig.get_current_state();
    let slot = Slot::new(1);
    let mut roots = Vec::new();
    for _ in 0..2 {
        let (contents, envelope, block_state) = rig
            .make_block_with_envelope_on(state.clone(), slot, PayloadStatus::Empty)
            .await;
        let block_root = contents.0.canonical_root();
        let state_root = contents.0.state_root();
        rig.process_block(slot, block_root, contents).await.unwrap();
        rig.process_envelope(block_root, envelope.unwrap(), &block_state, state_root)
            .await;
        roots.push(block_root);
    }
    assert_ne!(roots[0], roots[1]);
    check_db_invariants(&rig);

    let noncanonical_root = roots
        .into_iter()
        .find(|root| *root != rig.head_block_root())
        .unwrap();
    assert!(
        rig.chain
            .canonical_head
            .fork_choice_read_lock()
            .is_payload_received(&noncanonical_root)
    );
    store
        .do_atomically_with_block_and_blobs_cache(vec![StoreOp::DeletePayloadWithSummary(
            noncanonical_root,
        )])
        .unwrap();
    let result = rig.chain.check_database_invariants().unwrap();
    assert_eq!(result.violations.len(), 1, "{:#?}", result.violations);
    assert!(matches!(
        result.violations.first(),
        Some(InvariantViolation::ForkChoicePayloadSummaryMissing {
            block_root,
            slot: missing_slot,
        }) if *block_root == noncanonical_root && *missing_slot == slot
    ));
}

#[tokio::test]
async fn pre_gloas_database_invariants_require_execution_payloads() {
    let db_path = tempdir().unwrap();
    let store = get_store_generic(
        &db_path,
        StoreConfig {
            prune_payloads: false,
            ..StoreConfig::default()
        },
        ForkName::Bellatrix.make_genesis_spec(E::default_spec()),
    );
    let rig = get_harness(store.clone(), LOW_VALIDATOR_COUNT);
    rig.extend_chain(
        1,
        BlockStrategy::OnCanonicalHead,
        AttestationStrategy::AllValidators,
    )
    .await;
    check_db_invariants(&rig);
    let block_root = rig.head_block_root();
    let slot = rig.chain.head_snapshot().beacon_block.slot();
    store
        .do_atomically_with_block_and_blobs_cache(vec![StoreOp::DeleteExecutionPayload(block_root)])
        .unwrap();
    let result = rig.chain.check_database_invariants().unwrap();
    assert_eq!(result.violations.len(), 1, "{:#?}", result.violations);
    assert!(matches!(
        result.violations.first(),
        Some(InvariantViolation::ExecutionPayloadMissing {
            block_root: missing_root,
            slot: missing_slot,
        }) if *missing_root == block_root && *missing_slot == slot
    ));
}

#[tokio::test]
async fn prunes_payload_envelopes_from_multiple_pre_finalization_forks() {
    const CANONICAL_VALIDATOR_COUNT: usize = 32;
    const FORK_VALIDATOR_COUNT: usize = 16;
    const VALIDATOR_COUNT: usize = CANONICAL_VALIDATOR_COUNT + 2 * FORK_VALIDATOR_COUNT;

    let spec = test_spec::<E>();
    if !spec.fork_name_at_slot::<E>(Slot::new(1)).gloas_enabled() {
        return;
    }

    let canonical_validators: Vec<usize> = (0..CANONICAL_VALIDATOR_COUNT).collect();
    let fork_one_validators: Vec<usize> =
        (CANONICAL_VALIDATOR_COUNT..CANONICAL_VALIDATOR_COUNT + FORK_VALIDATOR_COUNT).collect();
    let fork_two_validators: Vec<usize> =
        (CANONICAL_VALIDATOR_COUNT + FORK_VALIDATOR_COUNT..VALIDATOR_COUNT).collect();
    let all_validators: Vec<usize> = (0..VALIDATOR_COUNT).collect();

    let db_path = tempdir().unwrap();
    let store = get_store_generic(&db_path, StoreConfig::default(), spec);
    let rig = get_harness(store.clone(), VALIDATOR_COUNT);

    let common_slots: Vec<Slot> = (1..=rig.epoch_start_slot(1)).map(Slot::new).collect();
    let (common_blocks, _, _, common_state) = rig
        .add_attested_blocks_at_slots(
            rig.get_current_state(),
            &common_slots,
            &canonical_validators,
        )
        .await;

    let branch_start = rig.epoch_start_slot(1) + 1;
    let branch_end = rig.epoch_start_slot(2);
    let branch_slots = |start| (start..branch_end).map(Slot::new).collect::<Vec<_>>();
    let mut branches = rig
        .add_blocks_on_multiple_chains(vec![
            (
                common_state.clone(),
                branch_slots(branch_start),
                canonical_validators,
            ),
            (
                common_state.clone(),
                branch_slots(branch_start + 1),
                fork_one_validators,
            ),
            (
                common_state,
                branch_slots(branch_start + 2),
                fork_two_validators,
            ),
        ])
        .await
        .into_iter();

    let (canonical_branch_blocks, _, canonical_head, canonical_state) = branches.next().unwrap();
    let (fork_one_blocks, _, fork_one_head, _) = branches.next().unwrap();
    let (fork_two_blocks, _, fork_two_head, _) = branches.next().unwrap();
    assert!(branches.next().is_none());
    assert_ne!(canonical_head, fork_one_head);
    assert_ne!(canonical_head, fork_two_head);
    assert_ne!(fork_one_head, fork_two_head);
    assert_eq!(canonical_state.finalized_checkpoint().epoch, Epoch::new(0));

    // Every block on every branch has a complete envelope prior to finalization.
    for block_hash in common_blocks
        .values()
        .chain(canonical_branch_blocks.values())
        .chain(fork_one_blocks.values())
        .chain(fork_two_blocks.values())
    {
        let block_root = (*block_hash).into();
        assert!(
            store
                .get_payload_envelope_summary(&block_root)
                .unwrap()
                .is_some(),
            "summary for pre-finalization block {block_root:?} should exist"
        );
        assert!(
            store.get_payload_body(&block_root).unwrap().is_some(),
            "payload for pre-finalization block {block_root:?} should exist"
        );
    }

    // Extend the canonical branch far enough to finalize every block from the forked region.
    let finalization_slots: Vec<Slot> = (branch_end..=rig.epoch_start_slot(6))
        .map(Slot::new)
        .collect();
    let (finalization_blocks, _, _, final_state) = rig
        .add_attested_blocks_at_slots(canonical_state, &finalization_slots, &all_validators)
        .await;
    let finalized_slot = final_state
        .finalized_checkpoint()
        .epoch
        .start_slot(E::slots_per_epoch());
    assert!(finalized_slot >= Slot::new(branch_end));

    // Canonical summaries remain available, but every payload body before finalization is pruned.
    for (&slot, block_hash) in common_blocks
        .iter()
        .chain(canonical_branch_blocks.iter())
        .chain(finalization_blocks.iter())
    {
        if slot >= finalized_slot {
            continue;
        }

        let block_root = (*block_hash).into();
        assert!(rig.block_exists(*block_hash));
        assert!(
            store
                .get_payload_envelope_summary(&block_root)
                .unwrap()
                .is_some(),
            "summary for finalized canonical block {block_root:?} should be retained"
        );
        assert!(
            store.get_payload_body(&block_root).unwrap().is_none(),
            "payload for finalized canonical block {block_root:?} should be pruned"
        );
        assert!(
            store
                .get_signed_payload_envelope(&block_root)
                .unwrap()
                .is_none()
        );
    }

    let (&pruned_slot, pruned_block_hash) = common_blocks
        .iter()
        .chain(canonical_branch_blocks.iter())
        .find(|(slot, _)| **slot < finalized_slot)
        .expect("canonical chain should contain a finalized block");
    let pruned_block_root: Hash256 = (*pruned_block_hash).into();
    let chain_dump = rig.chain.chain_dump_from_slot(pruned_slot).unwrap();
    let pruned_snapshot = chain_dump
        .iter()
        .find(|snapshot| snapshot.beacon_block_root == pruned_block_root)
        .expect("chain dump should include the finalized block");
    assert!(
        pruned_snapshot.execution_envelope.is_none(),
        "chain dump should represent a pruned envelope body as absent"
    );

    // Abandoned branches are removed completely, including their summaries and payload bodies.
    for block_hash in fork_one_blocks.values().chain(fork_two_blocks.values()) {
        let block_root = (*block_hash).into();
        assert!(!rig.block_exists(*block_hash));
        assert!(
            store
                .get_payload_envelope_summary(&block_root)
                .unwrap()
                .is_none(),
            "summary for abandoned block {block_root:?} should be pruned"
        );
        assert!(store.get_payload_body(&block_root).unwrap().is_none());
        assert!(
            store
                .get_signed_payload_envelope(&block_root)
                .unwrap()
                .is_none()
        );
    }

    check_db_invariants(&rig);
}

#[tokio::test]
async fn pruning_does_not_touch_abandoned_block_shared_with_canonical_chain() {
    const HONEST_VALIDATOR_COUNT: usize = 32;
    const ADVERSARIAL_VALIDATOR_COUNT: usize = 16;
    const VALIDATOR_COUNT: usize = HONEST_VALIDATOR_COUNT + ADVERSARIAL_VALIDATOR_COUNT;
    let honest_validators: Vec<usize> = (0..HONEST_VALIDATOR_COUNT).collect();
    let adversarial_validators: Vec<usize> = (HONEST_VALIDATOR_COUNT..VALIDATOR_COUNT).collect();
    let db_path = tempdir().unwrap();
    let store = get_store(&db_path);
    let rig = get_harness(store.clone(), VALIDATOR_COUNT);
    let slots_per_epoch = rig.slots_per_epoch();
    let state = rig.get_current_state();

    // Fill up 0th epoch
    let canonical_chain_slots_zeroth_epoch: Vec<Slot> =
        (1..rig.epoch_start_slot(1)).map(Slot::new).collect();
    let (_, _, _, state) = rig
        .add_attested_blocks_at_slots(
            state,
            &canonical_chain_slots_zeroth_epoch,
            &honest_validators,
        )
        .await;

    // Fill up 1st epoch
    let canonical_chain_slots_first_epoch: Vec<Slot> = (rig.epoch_start_slot(1)
        ..=rig.epoch_start_slot(1) + 1)
        .map(Slot::new)
        .collect();
    let (canonical_chain_blocks_first_epoch, _, shared_head, state) = rig
        .add_attested_blocks_at_slots(
            state.clone(),
            &canonical_chain_slots_first_epoch,
            &honest_validators,
        )
        .await;
    let canonical_chain_slot: u64 = rig.get_current_slot().into();

    let stray_chain_slots_first_epoch: Vec<Slot> = (rig.epoch_start_slot(1) + 2
        ..=rig.epoch_start_slot(1) + 2)
        .map(Slot::new)
        .collect();
    let (stray_blocks, stray_states, stray_head, _) = rig
        .add_attested_blocks_at_slots(
            state.clone(),
            &stray_chain_slots_first_epoch,
            &adversarial_validators,
        )
        .await;

    // Preconditions
    for &block_hash in stray_blocks.values() {
        assert!(
            rig.block_exists(block_hash),
            "stray block {} should be still present",
            block_hash
        );
    }

    for (&slot, &state_hash) in &stray_states {
        assert!(
            rig.hot_state_exists(state_hash),
            "stray state {} at slot {} should be still present",
            state_hash,
            slot
        );
    }

    let chain_dump = rig.chain.chain_dump().unwrap();
    assert_eq!(
        get_finalized_epoch_boundary_blocks(&chain_dump),
        vec![Hash256::zero().into()].into_iter().collect(),
    );

    assert!(get_blocks(&chain_dump).contains(&shared_head));

    // Trigger finalization
    let finalization_slots: Vec<Slot> = ((canonical_chain_slot + 1)
        ..=(canonical_chain_slot + slots_per_epoch * 5))
        .map(Slot::new)
        .collect();
    let (canonical_chain_blocks, _, _, _) = rig
        .add_attested_blocks_at_slots(state, &finalization_slots, &honest_validators)
        .await;

    // Postconditions
    assert_eq!(
        rig.get_finalized_checkpoints(),
        hashset! {
            canonical_chain_blocks_first_epoch[&rig.epoch_start_slot(1).into()],
            canonical_chain_blocks[&rig.epoch_start_slot(2).into()],
        },
    );

    for &block_hash in stray_blocks.values() {
        assert!(
            !rig.block_exists(block_hash),
            "stray block {} should have been pruned",
            block_hash,
        );
    }

    for (&slot, &state_hash) in &stray_states {
        assert!(
            !rig.hot_state_exists(state_hash),
            "stray state {} at slot {} should have been pruned",
            state_hash,
            slot
        );
        assert!(
            !rig.cold_state_exists(state_hash),
            "stray state {} at slot {} should have been pruned",
            state_hash,
            slot
        );
    }

    assert!(!rig.knows_head(&stray_head));
    let chain_dump = rig.chain.chain_dump().unwrap();
    assert!(get_blocks(&chain_dump).contains(&shared_head));

    check_db_invariants(&rig);
}

#[tokio::test]
async fn pruning_does_not_touch_blocks_prior_to_finalization() {
    const HONEST_VALIDATOR_COUNT: usize = 32;
    const ADVERSARIAL_VALIDATOR_COUNT: usize = 16;
    const VALIDATOR_COUNT: usize = HONEST_VALIDATOR_COUNT + ADVERSARIAL_VALIDATOR_COUNT;
    let honest_validators: Vec<usize> = (0..HONEST_VALIDATOR_COUNT).collect();
    let adversarial_validators: Vec<usize> = (HONEST_VALIDATOR_COUNT..VALIDATOR_COUNT).collect();
    let db_path = tempdir().unwrap();
    let store = get_store(&db_path);
    let rig = get_harness(store.clone(), VALIDATOR_COUNT);
    let slots_per_epoch = rig.slots_per_epoch();
    let mut state = rig.get_current_state();

    // Fill up 0th epoch with canonical chain blocks
    let zeroth_epoch_slots: Vec<Slot> = (1..=rig.epoch_start_slot(1)).map(Slot::new).collect();
    let (canonical_chain_blocks, _, _, new_state) = rig
        .add_attested_blocks_at_slots(state, &zeroth_epoch_slots, &honest_validators)
        .await;
    state = new_state;
    let canonical_chain_slot: u64 = rig.get_current_slot().into();

    // Fill up 1st epoch.  Contains a fork.
    let first_epoch_slots: Vec<Slot> = ((rig.epoch_start_slot(1) + 1)..(rig.epoch_start_slot(2)))
        .map(Slot::new)
        .collect();
    let (stray_blocks, stray_states, stray_head, _) = rig
        .add_attested_blocks_at_slots(state.clone(), &first_epoch_slots, &adversarial_validators)
        .await;

    // Preconditions
    for &block_hash in stray_blocks.values() {
        assert!(
            rig.block_exists(block_hash),
            "stray block {} should be still present",
            block_hash
        );
    }

    for (&slot, &state_hash) in &stray_states {
        assert!(
            rig.hot_state_exists(state_hash),
            "stray state {} at slot {} should be still present",
            state_hash,
            slot
        );
    }

    assert_eq!(rig.get_finalized_checkpoints(), hashset! {});

    // Trigger finalization
    let slots: Vec<Slot> = ((canonical_chain_slot + 1)
        ..=(canonical_chain_slot + slots_per_epoch * 4))
        .map(Slot::new)
        .collect();
    let (_, _, _, _) = rig
        .add_attested_blocks_at_slots(state, &slots, &honest_validators)
        .await;

    // Postconditions
    assert_eq!(
        rig.get_finalized_checkpoints(),
        hashset! {canonical_chain_blocks[&rig.epoch_start_slot(1).into()]},
    );

    for &block_hash in stray_blocks.values() {
        assert!(
            rig.block_exists(block_hash),
            "stray block {} should be still present",
            block_hash
        );
    }

    for (&slot, &state_hash) in &stray_states {
        assert!(
            rig.hot_state_exists(state_hash),
            "stray state {} at slot {} should be still present",
            state_hash,
            slot
        );
    }

    rig.assert_knows_head(stray_head.into());

    check_db_invariants(&rig);
}

#[tokio::test]
async fn prunes_fork_growing_past_youngest_finalized_checkpoint() {
    const HONEST_VALIDATOR_COUNT: usize = 32;
    const ADVERSARIAL_VALIDATOR_COUNT: usize = 16;
    const VALIDATOR_COUNT: usize = HONEST_VALIDATOR_COUNT + ADVERSARIAL_VALIDATOR_COUNT;
    let honest_validators: Vec<usize> = (0..HONEST_VALIDATOR_COUNT).collect();
    let adversarial_validators: Vec<usize> = (HONEST_VALIDATOR_COUNT..VALIDATOR_COUNT).collect();
    let db_path = tempdir().unwrap();
    let store = get_store(&db_path);
    let rig = get_harness(store.clone(), VALIDATOR_COUNT);
    let state = rig.get_current_state();

    // Fill up 0th epoch with canonical chain blocks
    let zeroth_epoch_slots: Vec<Slot> = (1..=rig.epoch_start_slot(1)).map(Slot::new).collect();
    let (canonical_blocks_zeroth_epoch, _, _, state) = rig
        .add_attested_blocks_at_slots(state, &zeroth_epoch_slots, &honest_validators)
        .await;

    // Fill up 1st epoch.  Contains a fork.
    let slots_first_epoch: Vec<Slot> = (rig.epoch_start_slot(1) + 1..rig.epoch_start_slot(2))
        .map(Into::into)
        .collect();
    let (stray_blocks_first_epoch, stray_states_first_epoch, _, stray_state) = rig
        .add_attested_blocks_at_slots(state.clone(), &slots_first_epoch, &adversarial_validators)
        .await;
    let (canonical_blocks_first_epoch, _, _, canonical_state) = rig
        .add_attested_blocks_at_slots(state, &slots_first_epoch, &honest_validators)
        .await;

    // Fill up 2nd epoch.  Extends both the canonical chain and the fork.
    let stray_slots_second_epoch: Vec<Slot> = (rig.epoch_start_slot(2)
        ..=rig.epoch_start_slot(2) + 1)
        .map(Into::into)
        .collect();
    let (stray_blocks_second_epoch, stray_states_second_epoch, stray_head, _) = rig
        .add_attested_blocks_at_slots(
            stray_state,
            &stray_slots_second_epoch,
            &adversarial_validators,
        )
        .await;

    // Precondition: Ensure all stray_blocks blocks are still known
    let stray_blocks: HashMap<Slot, SignedBeaconBlockHash> = stray_blocks_first_epoch
        .into_iter()
        .chain(stray_blocks_second_epoch.into_iter())
        .collect();

    let stray_states: HashMap<Slot, BeaconStateHash> = stray_states_first_epoch
        .into_iter()
        .chain(stray_states_second_epoch.into_iter())
        .collect();

    for &block_hash in stray_blocks.values() {
        assert!(
            rig.block_exists(block_hash),
            "stray block {} should be still present",
            block_hash
        );
    }

    for (&slot, &state_hash) in &stray_states {
        assert!(
            rig.hot_state_exists(state_hash),
            "stray state {} at slot {} should be still present",
            state_hash,
            slot
        );
    }

    // Precondition: Nothing is finalized yet
    assert_eq!(rig.get_finalized_checkpoints(), hashset! {},);

    rig.assert_knows_head(stray_head.into());

    // Trigger finalization
    let canonical_slots: Vec<Slot> = (rig.epoch_start_slot(2)..=rig.epoch_start_slot(6))
        .map(Into::into)
        .collect();
    let (canonical_blocks, _, _, _) = Box::pin(rig.add_attested_blocks_at_slots(
        canonical_state,
        &canonical_slots,
        &honest_validators,
    ))
    .await;

    // Postconditions
    let canonical_blocks: HashMap<Slot, SignedBeaconBlockHash> = canonical_blocks_zeroth_epoch
        .into_iter()
        .chain(canonical_blocks_first_epoch.into_iter())
        .chain(canonical_blocks.into_iter())
        .collect();

    // Postcondition: New blocks got finalized
    assert_eq!(
        rig.get_finalized_checkpoints(),
        hashset! {
            canonical_blocks[&rig.epoch_start_slot(1).into()],
            canonical_blocks[&rig.epoch_start_slot(2).into()],
        },
    );

    // Postcondition: Ensure all stray_blocks blocks have been pruned
    for &block_hash in stray_blocks.values() {
        assert!(
            !rig.block_exists(block_hash),
            "abandoned block {} should have been pruned",
            block_hash
        );
    }

    for (&slot, &state_hash) in &stray_states {
        assert!(
            !rig.hot_state_exists(state_hash),
            "stray state {} at slot {} should have been pruned",
            state_hash,
            slot
        );
        assert!(
            !rig.cold_state_exists(state_hash),
            "stray state {} at slot {} should have been pruned",
            state_hash,
            slot
        );
    }

    assert!(!rig.knows_head(&stray_head));

    check_db_invariants(&rig);
}

// This is to check if state outside of normal block processing are pruned correctly.
#[tokio::test]
async fn prunes_skipped_slots_states() {
    const HONEST_VALIDATOR_COUNT: usize = 32;
    const ADVERSARIAL_VALIDATOR_COUNT: usize = 16;
    const VALIDATOR_COUNT: usize = HONEST_VALIDATOR_COUNT + ADVERSARIAL_VALIDATOR_COUNT;
    let honest_validators: Vec<usize> = (0..HONEST_VALIDATOR_COUNT).collect();
    let adversarial_validators: Vec<usize> = (HONEST_VALIDATOR_COUNT..VALIDATOR_COUNT).collect();
    let db_path = tempdir().unwrap();
    let store = get_store(&db_path);
    let rig = get_harness(store.clone(), VALIDATOR_COUNT);
    let state = rig.get_current_state();

    let canonical_slots_zeroth_epoch: Vec<Slot> =
        (1..=rig.epoch_start_slot(1)).map(Into::into).collect();
    let (canonical_blocks_zeroth_epoch, _, _, canonical_state) = rig
        .add_attested_blocks_at_slots(
            state.clone(),
            &canonical_slots_zeroth_epoch,
            &honest_validators,
        )
        .await;

    let skipped_slot: Slot = (rig.epoch_start_slot(1) + 1).into();

    let stray_slots: Vec<Slot> = ((skipped_slot + 1).into()..rig.epoch_start_slot(2))
        .map(Into::into)
        .collect();
    let (stray_blocks, stray_states, _, stray_state) = rig
        .add_attested_blocks_at_slots(
            canonical_state.clone(),
            &stray_slots,
            &adversarial_validators,
        )
        .await;

    // Preconditions
    for &block_hash in stray_blocks.values() {
        assert!(
            rig.block_exists(block_hash),
            "stray block {} should be still present",
            block_hash
        );
    }

    for (&slot, &state_hash) in &stray_states {
        assert!(
            rig.hot_state_exists(state_hash),
            "stray state {} at slot {} should be still present",
            state_hash,
            slot
        );
    }

    assert_eq!(rig.get_finalized_checkpoints(), hashset! {},);

    // Make sure slots were skipped
    assert!(rig.is_skipped_slot(&stray_state, skipped_slot));
    {
        let state_hash = (*stray_state.get_state_root(skipped_slot).unwrap()).into();
        assert!(
            rig.hot_state_exists(state_hash),
            "skipped slot state {} should be still present",
            state_hash
        );
    }

    // Trigger finalization
    let canonical_slots: Vec<Slot> = ((skipped_slot + 1).into()..rig.epoch_start_slot(7))
        .map(Into::into)
        .collect();
    let (canonical_blocks_post_finalization, _, _, _) = rig
        .add_attested_blocks_at_slots(canonical_state, &canonical_slots, &honest_validators)
        .await;

    // Postconditions
    let canonical_blocks: HashMap<Slot, SignedBeaconBlockHash> = canonical_blocks_zeroth_epoch
        .into_iter()
        .chain(canonical_blocks_post_finalization.into_iter())
        .collect();
    assert_eq!(
        rig.get_finalized_checkpoints(),
        hashset! {
            canonical_blocks[&rig.epoch_start_slot(1).into()],
            canonical_blocks[&rig.epoch_start_slot(2).into()],
        },
    );

    for (&slot, &state_hash) in &stray_states {
        assert!(
            !rig.hot_state_exists(state_hash),
            "stray state {} at slot {} should have been pruned",
            state_hash,
            slot
        );
        assert!(
            !rig.cold_state_exists(state_hash),
            "stray state {} at slot {} should have been pruned",
            state_hash,
            slot
        );
    }

    assert!(rig.is_skipped_slot(&stray_state, skipped_slot));
    {
        let state_hash: BeaconStateHash =
            (*stray_state.get_state_root(skipped_slot).unwrap()).into();
        assert!(
            !rig.hot_state_exists(state_hash),
            "skipped slot {} state {} should have been pruned",
            skipped_slot,
            state_hash
        );
    }
}

// This is to check if state outside of normal block processing are pruned correctly.
#[tokio::test]
async fn finalizes_non_epoch_start_slot() {
    const HONEST_VALIDATOR_COUNT: usize = 32;
    const ADVERSARIAL_VALIDATOR_COUNT: usize = 16;
    const VALIDATOR_COUNT: usize = HONEST_VALIDATOR_COUNT + ADVERSARIAL_VALIDATOR_COUNT;
    let honest_validators: Vec<usize> = (0..HONEST_VALIDATOR_COUNT).collect();
    let adversarial_validators: Vec<usize> = (HONEST_VALIDATOR_COUNT..VALIDATOR_COUNT).collect();
    let db_path = tempdir().unwrap();
    let store = get_store(&db_path);
    let rig = get_harness(store.clone(), VALIDATOR_COUNT);
    let state = rig.get_current_state();

    let canonical_slots_zeroth_epoch: Vec<Slot> =
        (1..rig.epoch_start_slot(1)).map(Into::into).collect();
    let (canonical_blocks_zeroth_epoch, _, _, canonical_state) = rig
        .add_attested_blocks_at_slots(
            state.clone(),
            &canonical_slots_zeroth_epoch,
            &honest_validators,
        )
        .await;

    let skipped_slot: Slot = rig.epoch_start_slot(1).into();

    let stray_slots: Vec<Slot> = ((skipped_slot + 1).into()..rig.epoch_start_slot(2))
        .map(Into::into)
        .collect();
    let (stray_blocks, stray_states, _, stray_state) = rig
        .add_attested_blocks_at_slots(
            canonical_state.clone(),
            &stray_slots,
            &adversarial_validators,
        )
        .await;

    // Preconditions
    for &block_hash in stray_blocks.values() {
        assert!(
            rig.block_exists(block_hash),
            "stray block {} should be still present",
            block_hash
        );
    }

    for (&slot, &state_hash) in &stray_states {
        assert!(
            rig.hot_state_exists(state_hash),
            "stray state {} at slot {} should be still present",
            state_hash,
            slot
        );
    }

    assert_eq!(rig.get_finalized_checkpoints(), hashset! {});

    // Make sure slots were skipped
    assert!(rig.is_skipped_slot(&stray_state, skipped_slot));
    {
        let state_hash = (*stray_state.get_state_root(skipped_slot).unwrap()).into();
        assert!(
            rig.hot_state_exists(state_hash),
            "skipped slot state {} should be still present",
            state_hash
        );
    }

    // Trigger finalization
    let canonical_slots: Vec<Slot> = ((skipped_slot + 1).into()..rig.epoch_start_slot(7))
        .map(Into::into)
        .collect();
    let (canonical_blocks_post_finalization, _, _, _) = rig
        .add_attested_blocks_at_slots(canonical_state, &canonical_slots, &honest_validators)
        .await;

    // Postconditions
    let canonical_blocks: HashMap<Slot, SignedBeaconBlockHash> = canonical_blocks_zeroth_epoch
        .into_iter()
        .chain(canonical_blocks_post_finalization.into_iter())
        .collect();
    assert_eq!(
        rig.get_finalized_checkpoints(),
        hashset! {
            canonical_blocks[&(rig.epoch_start_slot(1)-1).into()],
            canonical_blocks[&rig.epoch_start_slot(2).into()],
        },
    );

    for (&slot, &state_hash) in &stray_states {
        assert!(
            !rig.hot_state_exists(state_hash),
            "stray state {} at slot {} should have been pruned",
            state_hash,
            slot
        );
        assert!(
            !rig.cold_state_exists(state_hash),
            "stray state {} at slot {} should have been pruned",
            state_hash,
            slot
        );
    }

    assert!(rig.is_skipped_slot(&stray_state, skipped_slot));
    {
        let state_hash: BeaconStateHash =
            (*stray_state.get_state_root(skipped_slot).unwrap()).into();
        assert!(
            !rig.hot_state_exists(state_hash),
            "skipped slot {} state {} should have been pruned",
            skipped_slot,
            state_hash
        );
    }

    check_db_invariants(&rig);
}

fn check_all_blocks_exist<'a>(
    harness: &TestHarness,
    blocks: impl Iterator<Item = &'a SignedBeaconBlockHash>,
) {
    for &block_hash in blocks {
        let block = harness.chain.get_blinded_block(&block_hash.into()).unwrap();
        assert!(
            block.is_some(),
            "expected block {:?} to be in DB",
            block_hash
        );
    }
}

fn check_all_states_exist<'a>(
    harness: &TestHarness,
    states: impl Iterator<Item = &'a BeaconStateHash>,
) {
    for &state_hash in states {
        let state = harness
            .chain
            .get_state(&state_hash.into(), None, CACHE_STATE_IN_TESTS)
            .unwrap();
        assert!(
            state.is_some(),
            "expected state {:?} to be in DB",
            state_hash,
        );
    }
}

// Check that none of the given states exist in the database.
fn check_no_states_exist<'a>(
    harness: &TestHarness,
    states: impl Iterator<Item = &'a BeaconStateHash>,
) {
    for &state_root in states {
        assert!(
            harness
                .chain
                .get_state(&state_root.into(), None, CACHE_STATE_IN_TESTS)
                .unwrap()
                .is_none(),
            "state {:?} should not be in the DB",
            state_root
        );
    }
}

// Check that none of the given blocks exist in the database.
fn check_no_blocks_exist<'a>(
    harness: &TestHarness,
    blocks: impl Iterator<Item = &'a SignedBeaconBlockHash>,
) {
    for &block_hash in blocks {
        let block = harness.chain.get_blinded_block(&block_hash.into()).unwrap();
        assert!(
            block.is_none(),
            "did not expect block {:?} to be in the DB",
            block_hash
        );
        assert!(
            !harness.chain.store.blobs_exist(&block_hash.into()).unwrap(),
            "blobs for abandoned block {block_hash:?} should have been pruned"
        );
    }
}

#[tokio::test]
async fn prune_single_block_fork() {
    let slots_per_epoch = E::slots_per_epoch();
    pruning_test(3 * slots_per_epoch, 1, slots_per_epoch, 0, 1).await;
}

#[tokio::test]
async fn prune_single_block_long_skip() {
    let slots_per_epoch = E::slots_per_epoch();
    pruning_test(
        2 * slots_per_epoch,
        1,
        2 * slots_per_epoch,
        2 * slots_per_epoch,
        1,
    )
    .await;
}

#[tokio::test]
async fn prune_shared_skip_states_mid_epoch() {
    let slots_per_epoch = E::slots_per_epoch();
    pruning_test(
        slots_per_epoch + slots_per_epoch / 2,
        1,
        slots_per_epoch,
        2,
        slots_per_epoch - 1,
    )
    .await;
}

#[tokio::test]
async fn prune_shared_skip_states_epoch_boundaries() {
    let slots_per_epoch = E::slots_per_epoch();
    Box::pin(pruning_test(
        slots_per_epoch - 1,
        1,
        slots_per_epoch,
        2,
        slots_per_epoch,
    ))
    .await;
    Box::pin(pruning_test(
        slots_per_epoch - 1,
        2,
        slots_per_epoch,
        1,
        slots_per_epoch,
    ))
    .await;
    Box::pin(pruning_test(
        2 * slots_per_epoch + slots_per_epoch / 2,
        slots_per_epoch / 2,
        slots_per_epoch,
        slots_per_epoch / 2 + 1,
        slots_per_epoch,
    ))
    .await;
    Box::pin(pruning_test(
        2 * slots_per_epoch + slots_per_epoch / 2,
        slots_per_epoch / 2,
        slots_per_epoch,
        slots_per_epoch / 2 + 1,
        slots_per_epoch,
    ))
    .await;
    Box::pin(pruning_test(
        2 * slots_per_epoch - 1,
        slots_per_epoch,
        1,
        0,
        2 * slots_per_epoch,
    ))
    .await;
}

/// Generic harness for pruning tests.
async fn pruning_test(
    // Number of blocks to start the chain with before forking.
    num_initial_blocks: u64,
    // Number of skip slots on the main chain after the initial blocks.
    num_canonical_skips: u64,
    // Number of blocks on the main chain after the skip, but before the finalisation-triggering
    // blocks.
    num_canonical_middle_blocks: u64,
    // Number of skip slots on the fork chain after the initial blocks.
    num_fork_skips: u64,
    // Number of blocks on the fork chain after the skips.
    num_fork_blocks: u64,
) {
    const VALIDATOR_COUNT: usize = 24;
    const VALIDATOR_SUPERMAJORITY: usize = (VALIDATOR_COUNT / 3) * 2;
    const HONEST_VALIDATOR_COUNT: usize = VALIDATOR_SUPERMAJORITY;

    let db_path = tempdir().unwrap();
    let store = get_store(&db_path);
    let harness = get_harness(store.clone(), VALIDATOR_COUNT);
    let honest_validators: Vec<usize> = (0..HONEST_VALIDATOR_COUNT).collect();
    let faulty_validators: Vec<usize> = (HONEST_VALIDATOR_COUNT..VALIDATOR_COUNT).collect();

    let slots = |start: Slot, num_blocks: u64| -> Vec<Slot> {
        (start.as_u64()..start.as_u64() + num_blocks)
            .map(Slot::new)
            .collect()
    };

    let start_slot = Slot::new(1);
    let divergence_slot = start_slot + num_initial_blocks;
    let state = harness.get_current_state();
    let (_, _, _, divergence_state) = harness
        .add_attested_blocks_at_slots(
            state,
            &slots(start_slot, num_initial_blocks)[..],
            &honest_validators,
        )
        .await;

    let mut chains = harness
        .add_blocks_on_multiple_chains(vec![
            // Canonical chain
            (
                divergence_state.clone(),
                slots(
                    divergence_slot + num_canonical_skips,
                    num_canonical_middle_blocks,
                ),
                honest_validators.clone(),
            ),
            // Fork chain
            (
                divergence_state.clone(),
                slots(divergence_slot + num_fork_skips, num_fork_blocks),
                faulty_validators,
            ),
        ])
        .await;
    let (_, _, _, canonical_state) = chains.remove(0);
    let (stray_blocks, stray_states, _, stray_head_state) = chains.remove(0);

    let stray_head_slot = divergence_slot + num_fork_skips + num_fork_blocks - 1;
    let stray_head_state_root = stray_states[&stray_head_slot];
    let stray_states = harness
        .chain
        .rev_iter_state_roots_from(stray_head_state_root.into(), &stray_head_state)
        .map(Result::unwrap)
        .map(|(state_root, _)| state_root.into())
        .collect::<HashSet<_>>();

    check_all_blocks_exist(&harness, stray_blocks.values());
    check_all_states_exist(&harness, stray_states.iter());

    let chain_dump = harness.chain.chain_dump().unwrap();
    assert_eq!(
        get_finalized_epoch_boundary_blocks(&chain_dump),
        vec![Hash256::zero().into()].into_iter().collect(),
    );

    // Trigger finalization
    let num_finalization_blocks = 4 * E::slots_per_epoch();
    let canonical_slot = divergence_slot + num_canonical_skips + num_canonical_middle_blocks;
    harness
        .add_attested_blocks_at_slots(
            canonical_state,
            &slots(canonical_slot, num_finalization_blocks),
            &honest_validators,
        )
        .await;

    // Check that finalization has advanced past the divergence slot.
    assert!(
        harness
            .finalized_checkpoint()
            .epoch
            .start_slot(E::slots_per_epoch())
            > divergence_slot
    );
    check_chain_dump(
        &harness,
        num_initial_blocks + num_canonical_middle_blocks + num_finalization_blocks + 1,
    );

    let all_canonical_states = harness
        .chain
        .forwards_iter_state_roots(Slot::new(0))
        .unwrap()
        .map(Result::unwrap)
        .map(|(state_root, _)| state_root.into())
        .collect::<HashSet<BeaconStateHash>>();

    check_all_states_exist(&harness, all_canonical_states.iter());
    check_no_states_exist(&harness, stray_states.difference(&all_canonical_states));
    check_no_blocks_exist(&harness, stray_blocks.values());

    check_db_invariants(&harness);
}

#[tokio::test]
async fn garbage_collect_temp_states_from_failed_block_on_finalization() {
    let db_path = tempdir().unwrap();

    let store = get_store(&db_path);
    let harness = get_harness(store.clone(), LOW_VALIDATOR_COUNT);

    let slots_per_epoch = E::slots_per_epoch();

    let mut genesis_state = harness.get_current_state();
    let genesis_state_root = genesis_state.update_tree_hash_cache().unwrap();
    let block_slot = Slot::new(2 * slots_per_epoch);
    let ((signed_block, _), state) = harness.make_block(genesis_state, block_slot).await;

    let mut block = (*signed_block).clone().into_message();
    let bad_block_parent_root = block.parent_root();

    // Mutate the block to make it invalid, and re-sign it.
    *block.state_root_mut() = Hash256::repeat_byte(0xff);
    let proposer_index = block.proposer_index() as usize;
    let block = Arc::new(
        block
            .sign(
                &harness.validator_keypairs[proposer_index].sk,
                &state.fork(),
                state.genesis_validators_root(),
                &harness.spec,
            )
            .unwrap(),
    );

    // The block should be rejected, but should store a bunch of temporary states.
    harness.set_current_slot(block_slot);
    harness
        .process_block_result((block, None))
        .await
        .unwrap_err();

    // The bad block parent root is the genesis block root. There's `block_slot - 1` temporary
    // states to remove + the genesis state = block_slot.
    assert_eq!(
        get_states_descendant_of_block(&store, bad_block_parent_root).len(),
        block_slot.as_usize(),
    );

    // Finalize the chain without the block, which should result in pruning of all temporary states.
    let blocks_required_to_finalize = 3 * slots_per_epoch;
    harness.advance_slot();
    harness
        .extend_chain(
            blocks_required_to_finalize as usize,
            BlockStrategy::OnCanonicalHead,
            AttestationStrategy::AllValidators,
        )
        .await;

    // Check that the finalization migration ran.
    assert_ne!(store.get_split_slot(), 0);

    // Check that temporary states have been pruned.
    assert_eq!(
        get_states_descendant_of_block(&store, bad_block_parent_root),
        // The genesis state is kept to support the HDiff grid
        vec![(genesis_state_root, Slot::new(0))],
        "get_states_descendant_of_block({bad_block_parent_root:?})"
    );

    check_db_invariants(&harness);
}

#[tokio::test]
async fn weak_subjectivity_sync_easy() {
    let num_initial_slots = E::slots_per_epoch() * 11;
    let checkpoint_slot = Slot::new(E::slots_per_epoch() * 9);
    let slots = (1..num_initial_slots).map(Slot::new).collect();
    weak_subjectivity_sync_test(slots, checkpoint_slot, None, true, false).await
}

#[tokio::test]
async fn weak_subjectivity_sync_single_block_batches() {
    let num_initial_slots = E::slots_per_epoch() * 11;
    let checkpoint_slot = Slot::new(E::slots_per_epoch() * 9);
    let slots = (1..num_initial_slots).map(Slot::new).collect();
    weak_subjectivity_sync_test(slots, checkpoint_slot, Some(1), true, false).await
}

#[tokio::test]
async fn weak_subjectivity_sync_unaligned_advanced_checkpoint() {
    let num_initial_slots = E::slots_per_epoch() * 11;
    let checkpoint_slot = Slot::new(E::slots_per_epoch() * 9);
    let slots = (1..num_initial_slots)
        .map(Slot::new)
        .filter(|&slot| {
            // Skip 3 slots leading up to the checkpoint slot.
            slot <= checkpoint_slot - 3 || slot > checkpoint_slot
        })
        .collect();
    weak_subjectivity_sync_test(slots, checkpoint_slot, None, true, false).await
}

#[tokio::test]
async fn weak_subjectivity_sync_unaligned_unadvanced_checkpoint() {
    let num_initial_slots = E::slots_per_epoch() * 11;
    let checkpoint_slot = Slot::new(E::slots_per_epoch() * 9 - 3);
    let slots = (1..num_initial_slots)
        .map(Slot::new)
        .filter(|&slot| {
            // Skip 3 slots after the checkpoint slot.
            slot <= checkpoint_slot || slot > checkpoint_slot + 3
        })
        .collect();
    weak_subjectivity_sync_test(slots, checkpoint_slot, None, true, false).await
}

// Regression test for https://github.com/sigp/lighthouse/issues/4817
// Skip 3 slots immediately after genesis, creating a gap between the genesis block and the first
// real block.
#[tokio::test]
async fn weak_subjectivity_sync_skips_at_genesis() {
    let start_slot = 4;
    let end_slot = E::slots_per_epoch() * 4;
    let slots = (start_slot..end_slot).map(Slot::new).collect();
    let checkpoint_slot = Slot::new(E::slots_per_epoch() * 2);
    weak_subjectivity_sync_test(slots, checkpoint_slot, None, true, false).await
}

// Checkpoint sync from the genesis state.
//
// This is a regression test for a bug we had involving the storage of the genesis state in the hot
// DB.
#[tokio::test]
async fn weak_subjectivity_sync_from_genesis() {
    let start_slot = 1;
    let end_slot = E::slots_per_epoch() * 2;
    let slots = (start_slot..end_slot).map(Slot::new).collect();
    let checkpoint_slot = Slot::new(0);
    weak_subjectivity_sync_test(slots, checkpoint_slot, None, true, false).await
}

// Test checkpoint sync without providing blobs - backfill should fetch them.
#[tokio::test]
async fn weak_subjectivity_sync_without_blobs() {
    let start_slot = 4;
    let end_slot = E::slots_per_epoch() * 4;
    let slots = (start_slot..end_slot).map(Slot::new).collect();
    let checkpoint_slot = Slot::new(E::slots_per_epoch() * 2);
    weak_subjectivity_sync_test(slots, checkpoint_slot, None, false, false).await
}

#[tokio::test]
async fn weak_subjectivity_sync_prunes_backfilled_payload_bodies() {
    let spec = test_spec::<E>();
    if !spec.fork_name_at_slot::<E>(Slot::new(1)).gloas_enabled() {
        return;
    }

    let end_slot = E::slots_per_epoch() * 4;
    let slots = (1..end_slot).map(Slot::new).collect();
    let checkpoint_slot = Slot::new(E::slots_per_epoch() * 2);
    weak_subjectivity_sync_test(slots, checkpoint_slot, None, true, true).await
}

// Ensures that an unaligned checkpoint sync (the block is older than the state)
// works correctly even when `prune_payloads` is enabled.
//
// Previously, the `HotColdDB` would refuse to load the execution payload for the
// anchor block because it was considered "pruned", causing the node to fail startup.
#[tokio::test]
async fn reproduction_unaligned_checkpoint_sync_pruned_payload() {
    let spec = test_spec::<E>();

    // Requires Execution Payloads.
    let Some(_) = spec.deneb_fork_epoch else {
        return;
    };

    // Create an unaligned checkpoint with a gap of 3 slots.
    let num_initial_slots = E::slots_per_epoch() * 11;
    let checkpoint_slot = Slot::new(E::slots_per_epoch() * 9 - 3);

    let slots = (1..num_initial_slots)
        .map(Slot::new)
        .filter(|&slot| slot <= checkpoint_slot || slot > checkpoint_slot + 3)
        .collect::<Vec<_>>();

    let temp1 = tempdir().unwrap();
    let full_store = get_store_generic(&temp1, StoreConfig::default(), spec.clone());

    let harness = get_harness_import_all_data_columns(full_store.clone(), LOW_VALIDATOR_COUNT);
    let all_validators = (0..LOW_VALIDATOR_COUNT).collect::<Vec<_>>();

    let genesis_state = harness.get_current_state();
    harness
        .add_attested_blocks_at_slots(genesis_state.clone(), &slots, &all_validators)
        .await;

    // Extract snapshot data from the harness.
    let wss_block_root = harness
        .chain
        .block_root_at_slot(checkpoint_slot, WhenSlotSkipped::Prev)
        .unwrap()
        .unwrap();
    let wss_block = harness
        .chain
        .store
        .get_full_block(&wss_block_root)
        .unwrap()
        .unwrap();

    let wss_state_root = harness
        .chain
        .state_root_at_slot(checkpoint_slot)
        .unwrap()
        .unwrap();

    // The test premise requires the anchor block to have a payload (or a payload bid in Gloas).
    assert!(
        wss_block.message().execution_payload().is_ok()
            || wss_block
                .message()
                .body()
                .signed_execution_payload_bid()
                .is_ok()
    );

    let wss_blobs_opt = get_or_reconstruct_blobs(&harness.chain, &wss_block_root).unwrap();

    let wss_state = full_store
        .get_state(&wss_state_root, Some(checkpoint_slot), CACHE_STATE_IN_TESTS)
        .unwrap()
        .unwrap();

    // Configure the client with `prune_payloads = true`.
    // This triggers the path where `try_get_full_block` must explicitly handle the anchor block.
    let temp2 = tempdir().unwrap();
    let store_config = StoreConfig {
        prune_payloads: true,
        ..StoreConfig::default()
    };

    let store = get_store_generic(&temp2, store_config, spec.clone());

    let slot_clock = TestingSlotClock::new(
        Slot::new(0),
        Duration::from_secs(harness.chain.genesis_time),
        spec.get_slot_duration(),
    );
    slot_clock.set_slot(harness.get_current_slot().as_u64());

    let chain_config = ChainConfig {
        archive: true,
        verify_envelope_payload_hash_on_cl: false,
        ..ChainConfig::default()
    };

    let trusted_setup = get_kzg(&spec);
    let (shutdown_tx, _shutdown_rx) = futures::channel::mpsc::channel(1);
    let mock = mock_execution_layer_from_parts(
        harness.spec.clone(),
        harness.runtime.task_executor.clone(),
    );
    let all_custody_columns = (0..spec.number_of_custody_groups).collect::<Vec<_>>();

    // Attempt to build the BeaconChain.
    // If the bug is present, this will panic with `MissingFullBlockExecutionPayloadPruned`.
    let beacon_chain =
        BeaconChainBuilder::<DiskHarnessType<E>>::new(Spec::default(), trusted_setup)
            .chain_config(chain_config)
            .store(store.clone())
            .custom_spec(spec.clone().into())
            .task_executor(harness.chain.task_executor.clone())
            .weak_subjectivity_state(
                wss_state,
                wss_block.clone(),
                wss_blobs_opt.clone(),
                genesis_state,
            )
            .unwrap()
            .store_migrator_config(MigratorConfig::default().blocking())
            .slot_clock(slot_clock)
            .shutdown_sender(shutdown_tx)
            .event_handler(Some(ServerSentEventHandler::new_with_capacity(1)))
            .execution_layer(Some(mock.el))
            .ordered_custody_column_indices(all_custody_columns)
            .rng(Box::new(StdRng::seed_from_u64(42)))
            .build();

    assert!(
        beacon_chain.is_ok(),
        "Beacon Chain failed to build. The anchor payload may have been incorrectly pruned. Error: {:?}",
        beacon_chain.err()
    );

    let chain = beacon_chain.as_ref().unwrap();
    let wss_block_slot = wss_block.slot();

    assert_ne!(
        wss_block_slot,
        chain.head_snapshot().beacon_state.slot(),
        "Test invalid: Checkpoint was aligned (Slot {} == Slot {}). The test did not trigger the unaligned edge case.",
        wss_block_slot,
        chain.head_snapshot().beacon_state.slot()
    );

    // In Gloas, the execution payload envelope is separate from the block and will be synced
    // from the network. We don't check for its existence here.
    if !wss_block.fork_name_unchecked().gloas_enabled() {
        let payload_exists = chain
            .store
            .execution_payload_exists(&wss_block_root)
            .unwrap_or(false);

        assert!(
            payload_exists,
            "Split block payload must exist in the new node's store after checkpoint sync"
        );
    }
}

/// Fetch the anchor (checkpoint) block and append it to a backfill batch, so the batch
/// exercises the anchor re-import path.
///
/// Deliberately not `async`: awaited futures fold their locals into the caller's stack frame,
/// and `weak_subjectivity_sync_test` is close to the `large_stack_frames` limit.
fn push_anchor_range_sync_block(
    harness: &TestHarness,
    anchor_block_root: Hash256,
    batch: &mut Vec<RangeSyncBlock<E>>,
) {
    let anchor_full_block = harness
        .chain
        .store
        .get_full_block(&anchor_block_root)
        .expect("should get anchor block")
        .expect("anchor block should exist");
    batch.push(harness.build_range_sync_block_from_store_blobs(
        Some(anchor_block_root),
        Arc::new(anchor_full_block),
    ));
}

/// Delete the anchor block's data columns. Returns `true` if any were deleted.
fn delete_anchor_columns(
    beacon_chain: &Arc<BeaconChain<DiskHarnessType<E>>>,
    anchor_block_root: Hash256,
) -> bool {
    let column_indices = beacon_chain
        .store
        .get_data_columns(&anchor_block_root, ForkName::Gloas)
        .unwrap()
        .unwrap_or_default()
        .iter()
        .map(|column| *column.index())
        .collect::<Vec<_>>();
    if column_indices.is_empty() {
        return false;
    }
    beacon_chain
        .store
        .do_atomically_with_block_and_blobs_cache(vec![StoreOp::DeleteDataColumns(
            anchor_block_root,
            column_indices,
            ForkName::Gloas,
        )])
        .unwrap();
    true
}

/// Assert that the anchor block's envelope and data columns are present in the store.
fn assert_anchor_data_restored(
    beacon_chain: &Arc<BeaconChain<DiskHarnessType<E>>>,
    anchor_block_root: Hash256,
) {
    assert!(
        beacon_chain
            .store
            .payload_envelope_summary_exists(&anchor_block_root)
            .unwrap(),
        "checkpoint block envelope summary must be present after anchor re-import"
    );
    assert_eq!(
        beacon_chain
            .store
            .payload_body_exists(&anchor_block_root)
            .unwrap(),
        !beacon_chain.store.get_config().prune_payloads,
        "checkpoint block payload body retention should match the pruning configuration"
    );
    let restored_columns = beacon_chain
        .store
        .get_data_columns(&anchor_block_root, ForkName::Gloas)
        .unwrap()
        .unwrap_or_default();
    assert!(
        !restored_columns.is_empty(),
        "checkpoint block columns must be restored by the anchor re-import"
    );
}

async fn weak_subjectivity_sync_test(
    slots: Vec<Slot>,
    checkpoint_slot: Slot,
    backfill_batch_size: Option<usize>,
    provide_blobs: bool,
    prune_payloads: bool,
) {
    // Build an initial chain on one harness, representing a synced node with full history.
    let num_final_blocks = E::slots_per_epoch() * 2;

    let temp1 = tempdir().unwrap();
    let full_store = get_store(&temp1);

    // TODO(das): Run a supernode so the node has full blobs stored.
    // This may not be required in the future if we end up implementing downloading checkpoint
    // blobs from p2p peers:
    // https://github.com/sigp/lighthouse/issues/6837
    let harness = get_harness_import_all_data_columns(full_store.clone(), LOW_VALIDATOR_COUNT);

    let all_validators = (0..LOW_VALIDATOR_COUNT).collect::<Vec<_>>();

    let genesis_state = harness.get_current_state();
    harness
        .add_attested_blocks_at_slots(genesis_state.clone(), &slots, &all_validators)
        .await;

    let wss_block_root = harness
        .chain
        .block_root_at_slot(checkpoint_slot, WhenSlotSkipped::Prev)
        .unwrap()
        .unwrap();
    let wss_block = harness
        .chain
        .store
        .get_full_block(&wss_block_root)
        .unwrap()
        .unwrap();
    let wss_state_root = harness
        .chain
        .state_root_at_slot(checkpoint_slot)
        .unwrap()
        .unwrap();
    let wss_blobs_opt = get_or_reconstruct_blobs(&harness.chain, &wss_block_root).unwrap();
    let wss_state = full_store
        .get_state(&wss_state_root, Some(checkpoint_slot), CACHE_STATE_IN_TESTS)
        .unwrap()
        .unwrap();
    let wss_state_slot = wss_state.slot();
    let wss_block_slot = wss_block.slot();

    // Add more blocks that advance finalization further.
    harness.advance_slot();
    harness
        .extend_chain(
            num_final_blocks as usize,
            BlockStrategy::OnCanonicalHead,
            AttestationStrategy::AllValidators,
        )
        .await;

    let (shutdown_tx, _shutdown_rx) = futures::channel::mpsc::channel(1);

    let temp2 = tempdir().unwrap();
    let store = get_store_generic(
        &temp2,
        StoreConfig {
            prune_payloads,
            ..StoreConfig::default()
        },
        test_spec::<E>(),
    );
    let spec = test_spec::<E>();

    let kzg = get_kzg(&spec);

    let mock = mock_execution_layer_from_parts(
        harness.spec.clone(),
        harness.runtime.task_executor.clone(),
    );

    // Initialise a new beacon chain from the finalized checkpoint.
    // The slot clock must be set to a time ahead of the checkpoint state.
    let slot_clock = TestingSlotClock::new(
        Slot::new(0),
        Duration::from_secs(harness.chain.genesis_time),
        spec.get_slot_duration(),
    );
    slot_clock.set_slot(harness.get_current_slot().as_u64());

    let chain_config = ChainConfig {
        // Set archive to true from the start in the genesis case. This makes
        // some of the later checks more uniform across the genesis/non-genesis cases.
        archive: checkpoint_slot == 0,
        // The mock EL produces synthetic execution block hashes which cannot survive a real
        // RLP block hash recompute.
        verify_envelope_payload_hash_on_cl: false,
        ..ChainConfig::default()
    };

    let beacon_chain = BeaconChainBuilder::<DiskHarnessType<E>>::new(Spec::default(), kzg)
        .chain_config(chain_config)
        .store(store.clone())
        .custom_spec(test_spec::<E>().into())
        .task_executor(harness.chain.task_executor.clone())
        .weak_subjectivity_state(
            wss_state,
            wss_block.clone(),
            if provide_blobs {
                wss_blobs_opt.clone()
            } else {
                None
            },
            genesis_state,
        )
        .unwrap()
        .store_migrator_config(MigratorConfig::default().blocking())
        .slot_clock(slot_clock)
        .shutdown_sender(shutdown_tx)
        .event_handler(Some(ServerSentEventHandler::new_with_capacity(1)))
        .execution_layer(Some(mock.el))
        .ordered_custody_column_indices(generate_data_column_indices_rand_order::<E>())
        .rng(Box::new(StdRng::seed_from_u64(42)))
        .build()
        .expect("should build");

    // Store the WSS envelope to simulate it arriving from network sync.
    // In production, the envelope would be synced from the network after checkpoint sync.
    if let Some(envelope) = harness
        .chain
        .store
        .get_signed_payload_envelope(&wss_block.canonical_root())
        .unwrap_or(None)
    {
        beacon_chain
            .store
            .put_payload_envelope(&wss_block.canonical_root(), &envelope)
            .unwrap();
    }

    let beacon_chain = Arc::new(beacon_chain);
    let wss_block_root = wss_block.canonical_root();
    let mut deleted_anchor_columns = false;

    // For Gloas, blobs aren't a standalone shape — the WSS data is the column sidecar set, which
    // `get_or_reconstruct_blobs` returns `None` for. Copy the WSS block's columns straight from
    // the source store so that the destination has them after checkpoint sync, matching what
    // network-driven WSS would produce in production.
    if wss_block.fork_name_unchecked().gloas_enabled()
        && let Ok(Some(source_columns)) = harness
            .chain
            .store
            .get_data_columns(&wss_block_root, ForkName::Gloas)
        && !source_columns.is_empty()
        && let Some(store_op) = beacon_chain.get_blobs_or_columns_store_op(
            wss_block_root,
            wss_block.slot(),
            beacon_chain::block_verification_types::AvailableBlockData::DataColumns(source_columns),
        )
    {
        beacon_chain
            .store
            .do_atomically_with_block_and_blobs_cache(vec![store_op])
            .unwrap();
    }

    let store_wss_block = harness
        .chain
        .get_block(&wss_block_root)
        .await
        .unwrap()
        .unwrap();
    // This test may break in the future if we no longer store the full checkpoint data columns.
    let store_wss_blobs_opt = get_or_reconstruct_blobs(&beacon_chain, &wss_block_root).unwrap();

    assert_eq!(store_wss_block, wss_block);
    // TODO(fulu): Remove this condition once #6760 (PeerDAS checkpoint sync) is merged.
    if !beacon_chain.spec.is_peer_das_scheduled() {
        assert_eq!(store_wss_blobs_opt, wss_blobs_opt);
    }

    // Store the WSS block's envelope in the new chain (required for Gloas forward sync).
    // The first forward block needs the checkpoint block's envelope to determine the parent's
    // Full state.
    if let Some(envelope) = harness
        .chain
        .store
        .get_signed_payload_envelope(&wss_block_root)
        .unwrap()
    {
        beacon_chain
            .store
            .put_payload_envelope(&wss_block_root, &envelope)
            .unwrap();

        // `from_anchor` doesn't mark the anchor's payload received, so do it here; otherwise the
        // first forward block (a FULL child of the anchor) would be rejected with `ParentUnknown`.
        beacon_chain
            .canonical_head
            .fork_choice_write_lock()
            .on_payload_envelope_received(
                wss_block_root,
                PayloadVerificationStatus::Verified,
                ExecutionBlockHash::zero(),
            )
            .unwrap();
    }

    // Apply blocks forward to reach head.
    let chain_dump = harness.chain.chain_dump().unwrap();
    let new_blocks = chain_dump
        .iter()
        .filter(|snapshot| snapshot.beacon_block.slot() > checkpoint_slot);

    for snapshot in new_blocks {
        let block_root = snapshot.beacon_block_root;
        let full_block = harness
            .chain
            .get_block(&snapshot.beacon_block_root)
            .await
            .unwrap()
            .unwrap();

        let slot = full_block.slot();
        let full_block_root = full_block.canonical_root();
        let state_root = full_block.state_root();

        info!(block_root = ?full_block_root, ?state_root, %slot, "Importing block from chain dump");
        beacon_chain.slot_clock.set_slot(slot.as_u64());
        Box::pin(beacon_chain.process_block(
            full_block_root,
            harness.build_range_sync_block_from_store_blobs(Some(block_root), Arc::new(full_block)),
            NotifyExecutionLayer::Yes,
            BlockImportSource::Lookup,
            || Ok(()),
        ))
        .await
        .unwrap();

        // Store the envelope, its columns, and apply to fork choice.
        if let Some(envelope) = &snapshot.execution_envelope {
            // Persist data columns for Gloas blocks. This mirrors what production does in
            // `import_available_execution_payload_envelope` and what the harness now does in
            // `process_envelope` — the WSS forward-sync loop bypasses both, so do it directly.
            let mut ops = vec![];
            let columns_block = beacon_chain
                .store
                .get_blinded_block(&block_root)
                .unwrap()
                .and_then(|b| beacon_chain.store.make_full_block(&block_root, b).ok());
            if let Some(full_block) = columns_block {
                let columns = beacon_chain::test_utils::generate_data_column_sidecars_from_block(
                    &full_block,
                    &beacon_chain.spec,
                );
                if !columns.is_empty()
                    && let Some(store_op) = beacon_chain.get_blobs_or_columns_store_op(
                        block_root,
                        full_block.slot(),
                        beacon_chain::block_verification_types::AvailableBlockData::DataColumns(
                            columns,
                        ),
                    )
                {
                    ops.push(store_op);
                }
            }
            ops.push(store::StoreOp::PutPayloadEnvelope(
                block_root,
                std::sync::Arc::new(envelope.as_ref().clone()),
            ));
            beacon_chain
                .store
                .do_atomically_with_block_and_blobs_cache(ops)
                .unwrap();

            // Update fork choice so head selection accounts for Full payload status.
            beacon_chain
                .canonical_head
                .fork_choice_write_lock()
                .on_payload_envelope_received(
                    block_root,
                    PayloadVerificationStatus::Verified,
                    ExecutionBlockHash::zero(),
                )
                .unwrap();
        }

        beacon_chain.recompute_head_at_current_slot().await;

        // Check that the new block's state can be loaded correctly.
        let mut state = beacon_chain
            .store
            .get_state(&state_root, Some(slot), CACHE_STATE_IN_TESTS)
            .unwrap()
            .unwrap();
        assert_eq!(state.update_tree_hash_cache().unwrap(), state_root);
    }

    if checkpoint_slot != 0 {
        // Forwards iterator from 0 should fail as we lack blocks (unless checkpoint slot is 0).
        assert!(matches!(
            beacon_chain.forwards_iter_block_roots(Slot::new(0)),
            Err(BeaconChainError::HistoricalBlockOutOfRange { .. })
        ));
    } else {
        assert_eq!(
            beacon_chain
                .forwards_iter_block_roots(Slot::new(0))
                .unwrap()
                .next()
                .unwrap()
                .unwrap(),
            (wss_block_root, Slot::new(0))
        );
    }

    // The checks in this block only make sense if some data is missing as a result of the
    // checkpoint sync, i.e. if we are not just checkpoint syncing from genesis.
    if checkpoint_slot != 0 {
        // Simulate processing of a `StatusMessage` with an older finalized epoch by calling
        // `block_root_at_slot` with an old slot for which we don't know the block root. It should
        // return `None` rather than erroring.
        if !prune_payloads {
            assert_eq!(
                beacon_chain
                    .block_root_at_slot(Slot::new(1), WhenSlotSkipped::None)
                    .unwrap(),
                None
            );

            // Simulate querying the API for a historic state that is unknown. It should also
            // return `None` rather than erroring.
            assert_eq!(beacon_chain.state_root_at_slot(Slot::new(1)).unwrap(), None);
        }

        // Supply blocks backwards to reach genesis. Omit the genesis block to check genesis handling.
        let historical_blocks = chain_dump[..wss_block.slot().as_usize()]
            .iter()
            .filter(|s| s.beacon_block.slot() != 0)
            .map(|s| s.beacon_block.clone())
            .collect::<Vec<_>>();

        let mut available_blocks = vec![];
        for blinded in historical_blocks {
            let block_root = blinded.canonical_root();
            let full_block = harness
                .chain
                .get_block(&block_root)
                .await
                .expect("should get block")
                .expect("should get block");

            let range_sync_block = harness
                .build_range_sync_block_from_store_blobs(Some(block_root), Arc::new(full_block));
            available_blocks.push(range_sync_block);
        }

        // Include the anchor block itself so the batch exercises the anchor re-import path,
        // which must restore the checkpoint block's envelope and columns.
        push_anchor_range_sync_block(&harness, wss_block_root, &mut available_blocks);

        harness
            .chain
            .data_availability_checker
            .batch_verify_kzg_for_range_sync_blocks(&available_blocks)
            .expect("should verify kzg");

        // Corrupt the signature on the 1st block to ensure that the backfill processor is checking
        // signatures correctly. Regression test for https://github.com/sigp/lighthouse/pull/5120.
        let mut batch_with_invalid_first_block = available_blocks.clone();
        batch_with_invalid_first_block[0] = match available_blocks[0].clone() {
            RangeSyncBlock::Base(first_block) => {
                let (block_root, block, data) = first_block.deconstruct();
                let mut corrupt_block = (*block).clone();
                *corrupt_block.signature_mut().unwrap() = Signature::empty();
                RangeSyncBlock::Base(
                    AvailableBlock::new(
                        block_root,
                        Arc::new(corrupt_block),
                        data,
                        &beacon_chain.custody_context,
                    )
                    .expect("available block"),
                )
            }
            RangeSyncBlock::Gloas {
                block_root,
                block,
                envelope,
            } => {
                let mut corrupt_block = (*block).clone();
                *corrupt_block.signature_mut().unwrap() = Signature::empty();
                RangeSyncBlock::Gloas {
                    block_root,
                    block: Arc::new(corrupt_block),
                    envelope,
                }
            }
        };

        // Importing the invalid batch should error.
        assert!(matches!(
            beacon_chain
                .import_historical_block_batch(batch_with_invalid_first_block)
                .unwrap_err(),
            HistoricalBlockError::InvalidSignature
        ));
        assert_eq!(beacon_chain.store.get_oldest_block_slot(), wss_block.slot());

        // Delete the checkpoint block's pre-seeded columns so that the anchor re-import below
        // is the only thing that can restore them. Regression test for the reveal-status
        // self-comparison dropping the anchor's envelope and columns during re-import.
        deleted_anchor_columns = wss_block.fork_name_unchecked().gloas_enabled()
            && delete_anchor_columns(&beacon_chain, wss_block_root);

        let batch_size = backfill_batch_size.unwrap_or(available_blocks.len());

        for batch in available_blocks.rchunks(batch_size) {
            let available_blocks_slots = batch
                .iter()
                .map(|block| (block.as_block().slot(), block.block_root()))
                .collect::<Vec<_>>();
            info!(
                ?available_blocks_slots,
                "wss_block_slot" = wss_block.slot().as_usize(),
                "Importing historical block batch"
            );

            // Importing the batch with valid signatures should succeed.
            beacon_chain
                .import_historical_block_batch(batch.to_vec())
                .unwrap();

            // We should be able to load the block root at the `oldest_block_slot`.
            //
            // This is a regression test for: https://github.com/sigp/lighthouse/issues/7690
            let oldest_block_imported = &batch[0];
            let (oldest_block_slot, oldest_block_root) = if oldest_block_imported
                .as_block()
                .parent_root()
                == beacon_chain.genesis_block_root
            {
                (Slot::new(0), beacon_chain.genesis_block_root)
            } else {
                available_blocks_slots[0]
            };
            assert_eq!(
                beacon_chain.store.get_oldest_block_slot(),
                oldest_block_slot
            );
            assert_eq!(
                beacon_chain
                    .block_root_at_slot(oldest_block_slot, WhenSlotSkipped::None)
                    .unwrap()
                    .unwrap(),
                oldest_block_root
            );

            // Resupplying the blocks should not fail, they can be safely ignored.
            beacon_chain
                .import_historical_block_batch(batch.to_vec())
                .unwrap();
        }
    }
    assert_eq!(beacon_chain.store.get_oldest_block_slot(), 0);

    // The anchor re-import must have restored the checkpoint block's columns (and stored its
    // envelope) rather than dropping them via the reveal-status self-comparison.
    if deleted_anchor_columns {
        assert_anchor_data_restored(&beacon_chain, wss_block_root);
    }

    if prune_payloads {
        for snapshot in chain_dump
            .iter()
            .filter(|snapshot| snapshot.beacon_block.slot() < wss_block_slot)
        {
            let Some(_) = &snapshot.execution_envelope else {
                continue;
            };
            let block_root = snapshot.beacon_block_root;
            assert!(
                beacon_chain
                    .store
                    .payload_envelope_summary_exists(&block_root)
                    .unwrap(),
                "backfilled envelope summary should be retained for {block_root:?}"
            );
            assert!(
                !beacon_chain.store.payload_body_exists(&block_root).unwrap(),
                "backfilled payload body should not be stored for {block_root:?}"
            );
        }
    }

    // Store envelopes for all historic blocks (needed for dumping the chain from the new node).
    for snapshot in chain_dump.iter() {
        let block_root = snapshot.beacon_block_root;
        if let Some(envelope) = &snapshot.execution_envelope {
            beacon_chain
                .store
                .put_payload_envelope(&block_root, envelope)
                .unwrap();
        }
    }

    // Sanity check for non-aligned WSS starts, to make sure the WSS block is persisted properly
    if wss_block_slot != wss_state_slot {
        let new_node_block_root_at_wss_block = beacon_chain
            .store
            .get_cold_block_root(wss_block_slot)
            .unwrap()
            .unwrap();
        info!(?new_node_block_root_at_wss_block, %wss_block_slot);
        assert_eq!(new_node_block_root_at_wss_block, wss_block.canonical_root());
    }

    // The forwards iterator should now match the original chain
    let forwards = beacon_chain
        .forwards_iter_block_roots(Slot::new(0))
        .unwrap()
        .map(Result::unwrap)
        .collect::<Vec<_>>();
    let expected = harness
        .chain
        .forwards_iter_block_roots(Slot::new(0))
        .unwrap()
        .map(Result::unwrap)
        .collect::<Vec<_>>();
    assert_eq!(forwards, expected);

    // All blocks can be loaded.
    let mut prev_block_root = Hash256::zero();
    for (block_root, slot) in beacon_chain
        .forwards_iter_block_roots(Slot::new(0))
        .unwrap()
        .map(Result::unwrap)
    {
        let block = store.get_blinded_block(&block_root).unwrap().unwrap();
        if block_root != prev_block_root {
            assert_eq!(block.slot(), slot);
        }

        // Prune_payloads is set to false in the default config, so the payload should exist
        if block.message().execution_payload().is_ok() {
            assert!(
                beacon_chain
                    .store
                    .execution_payload_exists(&block_root)
                    .unwrap(),
            );
        }

        prev_block_root = block_root;
    }

    // All states from the oldest state slot can be loaded.
    let (_, oldest_state_slot) = store.get_historic_state_limits();
    for (state_root, slot) in beacon_chain
        .forwards_iter_state_roots(oldest_state_slot)
        .unwrap()
        .map(Result::unwrap)
    {
        let mut state = store
            .get_state(&state_root, Some(slot), CACHE_STATE_IN_TESTS)
            .unwrap()
            .unwrap();
        assert_eq!(
            state_root,
            beacon_chain.state_root_at_slot(slot).unwrap().unwrap()
        );
        assert_eq!(state.slot(), slot);
        assert_eq!(state.canonical_root().unwrap(), state_root);
    }

    // Anchor slot is set to the WSS state slot, which is always epoch-aligned (the state is
    // advanced to an epoch boundary during checkpoint sync).
    let wss_aligned_slot = if wss_state_slot % E::slots_per_epoch() == 0 {
        wss_state_slot
    } else {
        (wss_state_slot.epoch(E::slots_per_epoch()) + Epoch::new(1))
            .start_slot(E::slots_per_epoch())
    };
    assert_eq!(store.get_anchor_info().anchor_slot, wss_aligned_slot);
    assert_eq!(
        store.get_anchor_info().state_upper_limit,
        if checkpoint_slot == 0 {
            Slot::new(0)
        } else {
            Slot::new(u64::MAX)
        }
    );
    info!(anchor = ?store.get_anchor_info(), "anchor pre");

    // Reconstruct states.
    store.clone().reconstruct_historic_states(None).unwrap();
    assert_eq!(store.get_anchor_info().anchor_slot, wss_aligned_slot);
    assert_eq!(store.get_anchor_info().state_upper_limit, Slot::new(0));

    // Check database invariants after full checkpoint sync + backfill + reconstruction.
    let result = beacon_chain
        .check_database_invariants()
        .expect("invariant check should not error");
    assert!(
        result.is_ok(),
        "database invariant violations:\n{:#?}",
        result.violations,
    );
}

// This test prunes data columns from epoch 0 and then tries to re-import them via
// the same code paths that custody backfill sync imports data columns
#[tokio::test]
async fn test_import_historical_data_columns_batch() {
    let fork_name = fork_name_from_env().unwrap_or(ForkName::Fulu);
    if !fork_name.fulu_enabled() {
        return;
    }
    let spec = fork_name.make_genesis_spec(E::default_spec());
    let db_path = tempdir().unwrap();
    let store = get_store_generic(&db_path, StoreConfig::default(), spec);
    let start_slot = Epoch::new(0).start_slot(E::slots_per_epoch()) + 1;
    let end_slot = Epoch::new(0).end_slot(E::slots_per_epoch());
    let cgc = 128;

    let harness = get_harness_import_all_data_columns(store.clone(), LOW_VALIDATOR_COUNT);

    harness
        .extend_chain(
            (E::slots_per_epoch() * 2) as usize,
            BlockStrategy::OnCanonicalHead,
            AttestationStrategy::AllValidators,
        )
        .await;
    harness.advance_slot();

    let block_root_and_slot = harness
        .chain
        .forwards_iter_block_roots_until(start_slot, end_slot)
        .unwrap();

    let mut data_columns_list = vec![];

    // Get all data columns for epoch 0
    for block_root_and_slot in block_root_and_slot {
        let (block_root, slot) = block_root_and_slot.unwrap();
        let fork_name = harness.spec.fork_name_at_slot::<E>(slot);
        let data_columns = harness
            .chain
            .store
            .get_data_columns(&block_root, fork_name)
            .unwrap();
        for data_column in data_columns.unwrap_or_default() {
            data_columns_list.push(data_column);
        }
    }

    assert!(!data_columns_list.is_empty());
    let block_roots_with_columns = data_columns_list
        .iter()
        .map(|data_column| data_column.block_root())
        .collect::<HashSet<_>>();

    harness
        .extend_chain(
            (E::slots_per_epoch() * 4) as usize,
            BlockStrategy::OnCanonicalHead,
            AttestationStrategy::AllValidators,
        )
        .await;

    harness.advance_slot();

    // Prune data columns
    harness
        .chain
        .store
        .try_prune_blobs(true, Epoch::new(2))
        .unwrap();

    let block_root_and_slot_iter = harness
        .chain
        .forwards_iter_block_roots_until(start_slot, end_slot)
        .unwrap();

    // Assert that data columns no longer exist for epoch 0
    for block_root_and_slot in block_root_and_slot_iter {
        let (block_root, slot) = block_root_and_slot.unwrap();
        let fork_name = harness.spec.fork_name_at_slot::<E>(slot);
        let data_columns = harness
            .chain
            .store
            .get_data_columns(&block_root, fork_name)
            .unwrap();
        assert!(data_columns.is_none())
    }

    // Re-import deleted data columns
    harness
        .chain
        .import_historical_data_column_batch(Epoch::new(0), data_columns_list, cgc)
        .unwrap();

    let block_root_and_slot_iter = harness
        .chain
        .forwards_iter_block_roots_until(start_slot, end_slot)
        .unwrap();

    // Assert that data columns now exist for epoch 0
    for block_root_and_slot in block_root_and_slot_iter {
        let (block_root, slot) = block_root_and_slot.unwrap();
        if block_roots_with_columns.contains(&block_root) {
            let fork_name = harness.spec.fork_name_at_slot::<E>(slot);
            let data_columns = harness
                .chain
                .store
                .get_data_columns(&block_root, fork_name)
                .unwrap();
            assert!(data_columns.is_some())
        };
    }
}

#[tokio::test]
async fn test_import_historical_data_columns_batch_invalid_kzg() {
    let fork_name = fork_name_from_env().unwrap_or(ForkName::Fulu);
    if !fork_name.fulu_enabled() {
        return;
    }
    let spec = fork_name.make_genesis_spec(E::default_spec());
    let db_path = tempdir().unwrap();
    let store = get_store_generic(&db_path, StoreConfig::default(), spec);
    let start_slot = Epoch::new(0).start_slot(E::slots_per_epoch()) + 1;
    let end_slot = Epoch::new(0).end_slot(E::slots_per_epoch());
    let cgc = 128;

    let harness = get_harness_import_all_data_columns(store.clone(), LOW_VALIDATOR_COUNT);

    harness
        .extend_chain(
            (E::slots_per_epoch() * 2) as usize,
            BlockStrategy::OnCanonicalHead,
            AttestationStrategy::AllValidators,
        )
        .await;
    harness.advance_slot();

    let mut data_columns_list = vec![];
    for block_root_and_slot in harness
        .chain
        .forwards_iter_block_roots_until(start_slot, end_slot)
        .unwrap()
    {
        let (block_root, slot) = block_root_and_slot.unwrap();
        let fork_name = harness.spec.fork_name_at_slot::<E>(slot);
        let data_columns = harness
            .chain
            .store
            .get_data_columns(&block_root, fork_name)
            .unwrap();
        data_columns_list.extend(data_columns.unwrap_or_default());
    }
    assert!(!data_columns_list.is_empty());

    let mut invalid_column = (*data_columns_list[0]).clone();
    match &mut invalid_column {
        DataColumnSidecar::Fulu(column) => column.column.get_mut(0).unwrap()[0] = 0x42,
        DataColumnSidecar::Gloas(column) => column.column.get_mut(0).unwrap()[0] = 0x42,
    }
    data_columns_list[0] = Arc::new(invalid_column);

    harness
        .extend_chain(
            (E::slots_per_epoch() * 4) as usize,
            BlockStrategy::OnCanonicalHead,
            AttestationStrategy::AllValidators,
        )
        .await;
    harness.advance_slot();

    harness
        .chain
        .store
        .try_prune_blobs(true, Epoch::new(2))
        .unwrap();

    let error = harness
        .chain
        .import_historical_data_column_batch(Epoch::new(0), data_columns_list, cgc)
        .unwrap_err();

    assert!(matches!(
        error,
        HistoricalDataColumnError::InvalidKzg { .. }
    ));
}

// This should verify that a data column sidecar containing mismatched block roots should fail to be imported.
// This also covers any test cases related to data columns with incorrect/invalid/mismatched block roots.
#[tokio::test]
async fn test_import_historical_data_columns_batch_mismatched_block_root() {
    let spec = ForkName::Fulu.make_genesis_spec(E::default_spec());
    let db_path = tempdir().unwrap();
    let store = get_store_generic(&db_path, StoreConfig::default(), spec);
    let start_slot = Slot::new(1);
    let end_slot = Slot::new(E::slots_per_epoch() * 2 - 1);
    let cgc = 128;

    let harness = get_harness_import_all_data_columns(store.clone(), LOW_VALIDATOR_COUNT);

    harness
        .extend_chain(
            (E::slots_per_epoch() * 2) as usize,
            BlockStrategy::OnCanonicalHead,
            AttestationStrategy::AllValidators,
        )
        .await;
    harness.advance_slot();

    let block_root_and_slot_iter = harness
        .chain
        .forwards_iter_block_roots_until(start_slot, end_slot)
        .unwrap();

    let mut data_columns_list = vec![];

    // Get all data columns from start_slot to end_slot
    // and mutate the data columns with an invalid block root
    for block_root_and_slot in block_root_and_slot_iter {
        let (block_root, slot) = block_root_and_slot.unwrap();
        let fork_name = harness.spec.fork_name_at_slot::<E>(slot);
        let data_columns = harness
            .chain
            .store
            .get_data_columns(&block_root, fork_name)
            .unwrap();

        for data_column in data_columns.unwrap_or_default() {
            let mut data_column = (*data_column).clone();
            if data_column.index() % 2 == 0 {
                data_column
                    .signed_block_header_mut()
                    .unwrap()
                    .message
                    .body_root = Hash256::ZERO;
            }

            data_columns_list.push(Arc::new(data_column));
        }
    }
    assert!(!data_columns_list.is_empty());

    harness
        .extend_chain(
            (E::slots_per_epoch() * 4) as usize,
            BlockStrategy::OnCanonicalHead,
            AttestationStrategy::AllValidators,
        )
        .await;

    harness.advance_slot();

    // Prune blobs
    harness
        .chain
        .store
        .try_prune_blobs(true, Epoch::new(2))
        .unwrap();

    let block_root_and_slot_iter = harness
        .chain
        .forwards_iter_block_roots_until(start_slot, end_slot)
        .unwrap();

    // Assert there are no columns between start_slot and end_slot
    for block_root_and_slot in block_root_and_slot_iter {
        let (block_root, slot) = block_root_and_slot.unwrap();
        let fork_name = harness.spec.fork_name_at_slot::<E>(slot);
        let data_columns = harness
            .chain
            .store
            .get_data_columns(&block_root, fork_name)
            .unwrap();
        assert!(data_columns.is_none())
    }

    // Attempt to import data columns with invalid block roots and expect a failure
    let error = harness
        .chain
        .import_historical_data_column_batch(
            start_slot.epoch(E::slots_per_epoch()),
            data_columns_list,
            cgc,
        )
        .unwrap_err();

    assert!(matches!(
        error,
        HistoricalDataColumnError::NoBlockFound { .. }
    ));
}

// This should verify that a data column sidecar associated to a block root that doesn't exist in the store cannot
// be imported.
#[tokio::test]
async fn test_import_historical_data_columns_batch_no_block_found() {
    if fork_name_from_env().is_some_and(|f| !f.fulu_enabled()) {
        return;
    };
    // TODO(Gloas): blocks don't have blob_kzg_commitments (blobs are in the execution payload envelope).
    if fork_name_from_env().is_some_and(|f| f.gloas_enabled()) {
        return;
    }

    let spec = test_spec::<E>();
    let db_path = tempdir().unwrap();
    let store = get_store_generic(&db_path, StoreConfig::default(), spec);
    let start_slot = Slot::new(1);
    let end_slot = Slot::new(E::slots_per_epoch() * 2 - 1);
    let cgc = 128;

    let harness = get_harness_import_all_data_columns(store.clone(), LOW_VALIDATOR_COUNT);

    harness
        .extend_chain(
            (E::slots_per_epoch() * 2) as usize,
            BlockStrategy::OnCanonicalHead,
            AttestationStrategy::AllValidators,
        )
        .await;
    harness.advance_slot();

    let block_root_and_slot_iter = harness
        .chain
        .forwards_iter_block_roots_until(start_slot, end_slot)
        .unwrap();

    let mut data_columns_list = vec![];

    for block_root_and_slot in block_root_and_slot_iter {
        let (block_root, slot) = block_root_and_slot.unwrap();
        let fork_name = harness.spec.fork_name_at_slot::<E>(slot);
        let data_columns = harness
            .chain
            .store
            .get_data_columns(&block_root, fork_name)
            .unwrap();

        for data_column in data_columns.unwrap_or_default() {
            let mut data_column = (*data_column).clone();
            data_column
                .signed_block_header_mut()
                .unwrap()
                .message
                .body_root = Hash256::ZERO;
            data_columns_list.push(Arc::new(data_column));
        }
    }

    assert!(!data_columns_list.is_empty());

    harness
        .extend_chain(
            (E::slots_per_epoch() * 4) as usize,
            BlockStrategy::OnCanonicalHead,
            AttestationStrategy::AllValidators,
        )
        .await;

    harness.advance_slot();

    harness
        .chain
        .store
        .try_prune_blobs(true, Epoch::new(2))
        .unwrap();

    let block_root_and_slot_iter = harness
        .chain
        .forwards_iter_block_roots_until(start_slot, end_slot)
        .unwrap();

    for block_root_and_slot in block_root_and_slot_iter {
        let (block_root, slot) = block_root_and_slot.unwrap();
        let fork_name = harness.spec.fork_name_at_slot::<E>(slot);
        let data_columns = harness
            .chain
            .store
            .get_data_columns(&block_root, fork_name)
            .unwrap();
        assert!(data_columns.is_none())
    }

    let error = harness
        .chain
        .import_historical_data_column_batch(Epoch::new(0), data_columns_list, cgc)
        .unwrap_err();

    assert!(matches!(
        error,
        HistoricalDataColumnError::NoBlockFound { .. }
    ));
}

/// Test that blocks and attestations that refer to states around an unaligned split state are
/// processed correctly.
#[tokio::test]
async fn process_blocks_and_attestations_for_unaligned_checkpoint() {
    let temp = tempdir().unwrap();
    let store = get_store(&temp);
    let chain_config = ChainConfig {
        archive: false,
        ..ChainConfig::default()
    };
    let harness = get_harness_generic(
        store.clone(),
        LOW_VALIDATOR_COUNT,
        chain_config,
        NodeCustodyType::Fullnode,
    );

    let all_validators = (0..LOW_VALIDATOR_COUNT).collect::<Vec<_>>();

    let finalized_epoch_start_slot = Slot::new(E::slots_per_epoch() * 4);
    let pre_skips = 1;
    let post_skips = 1;

    let split_slot = finalized_epoch_start_slot;

    // Build the chain up to the intended finalized epoch slot, with 1 skip before the split.
    let slots = (1..=finalized_epoch_start_slot.as_u64() - pre_skips)
        .map(Slot::new)
        .collect::<Vec<_>>();

    let genesis_state = harness.get_current_state();
    harness
        .add_attested_blocks_at_slots(genesis_state.clone(), &slots, &all_validators)
        .await;

    // Before the split slot becomes finalized, create two forking blocks that build on the split
    // block:
    //
    // - one that is invalid because it conflicts with finalization (slot <= finalized_slot)
    // - one that is valid because its slot is not finalized (slot > finalized_slot)
    //
    // Note: block verification uses finalized_checkpoint.epoch.start_slot() (==
    // finalized_epoch_start_slot) for the finalized slot check.
    let (unadvanced_split_state, unadvanced_split_state_root) =
        harness.get_current_state_and_root();

    let ((invalid_fork_block, _), _) = harness
        .make_block(unadvanced_split_state.clone(), finalized_epoch_start_slot)
        .await;
    let ((valid_fork_block, _), _) = harness
        .make_block(
            unadvanced_split_state.clone(),
            finalized_epoch_start_slot + 1,
        )
        .await;

    // Advance the chain so that the intended split slot is finalized.
    // Do not attest in the epoch boundary slot, to make attestation production later easier (no
    // equivocations).
    let finalizing_slot = finalized_epoch_start_slot + 2 * E::slots_per_epoch();
    for _ in 0..pre_skips + post_skips {
        harness.advance_slot();
    }
    harness.extend_to_slot(finalizing_slot - 1).await;
    Box::pin(harness.add_block_at_slot(finalizing_slot, harness.get_current_state()))
        .await
        .unwrap();

    // Check that the split slot is as intended.
    let split = store.get_split_info();
    assert_eq!(split.slot, split_slot);
    assert_eq!(split.block_root, valid_fork_block.parent_root());
    assert_ne!(split.state_root, unadvanced_split_state_root);

    let invalid_fork_lookup_block = LookupBlock::new(
        invalid_fork_block.canonical_root(),
        invalid_fork_block.clone(),
    );
    // Applying the invalid block should fail.
    let err = harness
        .chain
        .process_block(
            invalid_fork_lookup_block.block_root(),
            invalid_fork_lookup_block,
            NotifyExecutionLayer::Yes,
            BlockImportSource::Lookup,
            || Ok(()),
        )
        .await
        .unwrap_err();
    assert!(matches!(err, BlockError::WouldRevertFinalizedSlot { .. }));

    // Applying the valid block should succeed, but it should not become head.
    let valid_fork_lookup_block =
        LookupBlock::new(valid_fork_block.canonical_root(), valid_fork_block.clone());
    harness
        .chain
        .process_block(
            valid_fork_lookup_block.block_root(),
            valid_fork_lookup_block,
            NotifyExecutionLayer::Yes,
            BlockImportSource::Lookup,
            || Ok(()),
        )
        .await
        .unwrap();
    harness.chain.recompute_head_at_current_slot().await;
    assert_ne!(harness.head_block_root(), valid_fork_block.canonical_root());

    // Attestations to the split block in the next 2 epochs should be processed successfully.
    let attestation_start_slot = harness.get_current_slot();
    let attestation_end_slot = attestation_start_slot + 2 * E::slots_per_epoch();
    let (split_state_root, mut advanced_split_state) = harness
        .chain
        .store
        .get_advanced_hot_state(split.block_root, split.slot, split.state_root)
        .unwrap()
        .unwrap();
    complete_state_advance(
        &mut advanced_split_state,
        Some(split_state_root),
        attestation_start_slot,
        None,
        &harness.chain.spec,
    )
    .unwrap();
    advanced_split_state
        .build_caches(&harness.chain.spec)
        .unwrap();
    let advanced_split_state_root = advanced_split_state.update_tree_hash_cache().unwrap();
    for slot in (attestation_start_slot.as_u64()..attestation_end_slot.as_u64()).map(Slot::new) {
        let attestations = harness.make_attestations(
            &all_validators,
            &advanced_split_state,
            advanced_split_state_root,
            split.block_root.into(),
            slot,
        );
        harness.advance_slot();
        harness.process_attestations(attestations, &advanced_split_state);
    }
}

#[tokio::test]
async fn finalizes_after_resuming_from_db() {
    let validator_count = 16;
    let num_blocks_produced = Spec::slots_per_epoch() * 8;
    let first_half = num_blocks_produced / 2;

    let db_path = tempdir().unwrap();
    let store = get_store(&db_path);

    let harness = BeaconChainHarness::builder(Spec::default())
        .default_spec()
        .keypairs(KEYPAIRS[0..validator_count].to_vec())
        .fresh_disk_store(store.clone())
        .mock_execution_layer()
        .build();

    harness.advance_slot();

    harness
        .extend_chain(
            first_half as usize,
            BlockStrategy::OnCanonicalHead,
            AttestationStrategy::AllValidators,
        )
        .await;

    assert!(
        harness
            .chain
            .head_snapshot()
            .beacon_state
            .finalized_checkpoint()
            .epoch
            > 0,
        "the chain should have already finalized"
    );

    let latest_slot = harness.chain.slot().expect("should have a slot");

    harness
        .chain
        .persist_fork_choice()
        .expect("should persist fork choice");
    harness
        .chain
        .persist_op_pool()
        .expect("should persist the op pool");

    let original_chain = harness.chain;

    let resumed_harness = BeaconChainHarness::<DiskHarnessType<E>>::builder(Spec::default())
        .default_spec()
        .keypairs(KEYPAIRS[0..validator_count].to_vec())
        .resumed_disk_store(store)
        .testing_slot_clock(original_chain.slot_clock.clone())
        .execution_layer(original_chain.execution_layer.clone())
        .build();

    assert_chains_pretty_much_the_same(&original_chain, &resumed_harness.chain);

    // Set the slot clock of the resumed harness to be in the slot following the previous harness.
    //
    // This allows us to produce the block at the next slot.
    resumed_harness
        .chain
        .slot_clock
        .set_slot(latest_slot.as_u64() + 1);

    resumed_harness
        .extend_chain(
            (num_blocks_produced - first_half) as usize,
            BlockStrategy::OnCanonicalHead,
            AttestationStrategy::AllValidators,
        )
        .await;

    let state = &resumed_harness.chain.head_snapshot().beacon_state;
    assert_eq!(
        state.slot(),
        num_blocks_produced,
        "head should be at the current slot"
    );
    assert_eq!(
        state.current_epoch(),
        num_blocks_produced / Spec::slots_per_epoch(),
        "head should be at the expected epoch"
    );
    assert_eq!(
        state.current_justified_checkpoint().epoch,
        state.current_epoch() - 1,
        "the head should be justified one behind the current epoch"
    );
    assert_eq!(
        state.finalized_checkpoint().epoch,
        state.current_epoch() - 2,
        "the head should be finalized two behind the current epoch"
    );
}

// This test checks whether the schema downgrade from the latest version to some minimum supported
// version is correct. This is the easiest schema test to write without historic versions of
// Lighthouse on-hand, but has the disadvantage that the min version needs to be adjusted manually
// as old downgrades are deprecated.
async fn schema_downgrade_to_min_version(store_config: StoreConfig, archive: bool) {
    let num_blocks_produced = E::slots_per_epoch() * 4;
    let db_path = tempdir().unwrap();
    let spec = test_spec::<E>();
    let has_reached_gloas = spec
        .fork_name_at_slot::<E>(Slot::new(num_blocks_produced))
        .gloas_enabled();

    let chain_config = ChainConfig {
        archive,
        ..ChainConfig::default()
    };

    let store = get_store_generic(&db_path, store_config.clone(), spec.clone());
    let harness = get_harness_generic(
        store.clone(),
        LOW_VALIDATOR_COUNT,
        chain_config.clone(),
        NodeCustodyType::Fullnode,
    );

    harness
        .extend_chain(
            num_blocks_produced as usize,
            BlockStrategy::OnCanonicalHead,
            AttestationStrategy::AllValidators,
        )
        .await;

    let min_version = SchemaVersion(28);

    // Save the slot clock so that the new harness doesn't revert in time.
    let slot_clock = harness.chain.slot_clock.clone();

    // Close the database to ensure everything is written to disk.
    drop(store);
    drop(harness);

    // Re-open the store.
    let store = get_store_generic(&db_path, store_config, spec);

    // Downgrade. This is unsupported once the chain has reached Gloas.
    let downgrade_result =
        migrate_schema::<DiskHarnessType<E>>(store.clone(), CURRENT_SCHEMA_VERSION, min_version);
    if has_reached_gloas {
        downgrade_result.expect_err("schema downgrade after Gloas should fail");
        return;
    }
    downgrade_result.expect("schema downgrade to minimum version should work");

    // Upgrade back.
    migrate_schema::<DiskHarnessType<E>>(store.clone(), min_version, CURRENT_SCHEMA_VERSION)
        .expect("schema upgrade from minimum version should work");

    // Recreate the harness.
    let harness = BeaconChainHarness::builder(Spec::default())
        .default_spec()
        .chain_config(chain_config)
        .keypairs(KEYPAIRS[0..LOW_VALIDATOR_COUNT].to_vec())
        .testing_slot_clock(slot_clock)
        .resumed_disk_store(store.clone())
        .mock_execution_layer()
        .build();

    // Check chain dump for appropriate range depending on whether this is an archive node.
    let chain_dump_start_slot = if archive {
        Slot::new(0)
    } else {
        store.get_split_slot()
    };

    check_finalization(&harness, num_blocks_produced);
    check_split_slot(&harness, store.clone());
    check_chain_dump_from_slot(
        &harness,
        chain_dump_start_slot,
        num_blocks_produced + 1 - chain_dump_start_slot.as_u64(),
    );
    check_iterators_from_slot(&harness, chain_dump_start_slot);

    // Check that downgrading beyond the minimum version fails (bound is *tight*).
    let min_version_sub_1 = SchemaVersion(min_version.as_u64().checked_sub(1).unwrap());
    migrate_schema::<DiskHarnessType<E>>(store.clone(), CURRENT_SCHEMA_VERSION, min_version_sub_1)
        .expect_err("should not downgrade below minimum version");
}

// Schema upgrade/downgrade on an archive node where the optimised migration does apply due
// to the split state being aligned to a diff layer.
#[tokio::test]
async fn schema_downgrade_to_min_version_archive_node_grid_aligned() {
    // Need to use 3 as the hierarchy exponent to get diffs on every epoch boundary with minimal
    // spec.
    schema_downgrade_to_min_version(
        StoreConfig {
            hierarchy_config: HierarchyConfig::from_str("3,4,5").unwrap(),
            prune_payloads: false,
            ..StoreConfig::default()
        },
        true,
    )
    .await
}

// Schema upgrade/downgrade on an archive node where the optimised migration DOES NOT apply
// due to the split state NOT being aligned to a diff layer.
#[tokio::test]
async fn schema_downgrade_to_min_version_archive_node_grid_unaligned() {
    schema_downgrade_to_min_version(
        StoreConfig {
            hierarchy_config: HierarchyConfig::from_str("7").unwrap(),
            prune_payloads: false,
            ..StoreConfig::default()
        },
        true,
    )
    .await
}

// Schema upgrade/downgrade on a full node with a fairly normal per-epoch diff config.
#[tokio::test]
async fn schema_downgrade_to_min_version_full_node_per_epoch_diffs() {
    schema_downgrade_to_min_version(
        StoreConfig {
            hierarchy_config: HierarchyConfig::from_str("3,4,5").unwrap(),
            prune_payloads: false,
            ..StoreConfig::default()
        },
        false,
    )
    .await
}

// Schema upgrade/downgrade on a full node with dense per-slot diffs.
#[tokio::test]
async fn schema_downgrade_to_min_version_full_node_dense_diffs() {
    schema_downgrade_to_min_version(
        StoreConfig {
            hierarchy_config: HierarchyConfig::from_str("0,3,4,5").unwrap(),
            prune_payloads: false,
            ..StoreConfig::default()
        },
        true,
    )
    .await
}

#[tokio::test]
async fn light_client_update_schema_v30_migration() {
    let spec = test_spec::<E>();
    if spec.altair_fork_epoch.is_none() {
        // No-op prior to Altair.
        return;
    }

    let db_path = tempdir().unwrap();
    let store = get_store_generic(&db_path, StoreConfig::default(), spec.clone());

    // Write entries directly under the OLD little-endian key encoding, bypassing
    // store_light_client_update (which now writes big-endian keys) so we start from a
    // pre-migration state.
    let periods: Vec<u64> = (254..=260).collect();
    for &period in &periods {
        let epoch = period
            .safe_mul(spec.epochs_per_sync_committee_period.into())
            .unwrap();
        let fork_name = spec.fork_name_at_epoch(epoch.into());
        let update = make_light_client_update::<E>(fork_name, Slot::new(period));
        store
            .hot_db
            .put_bytes(
                DBColumn::LightClientUpdate,
                &period.to_le_bytes(),
                &update.as_ssz_bytes(),
            )
            .unwrap();
    }

    // Sanity check: with only LE keys in place, the BE-based getter shouldn't see them yet.
    assert!(store.get_light_client_update(254).unwrap().is_none());

    // Upgrade v29 -> v30.
    migrate_schema::<DiskHarnessType<E>>(store.clone(), SchemaVersion(29), SchemaVersion(30))
        .expect("schema upgrade to v30 should succeed");

    for &period in &periods {
        assert!(
            store
                .hot_db
                .get_bytes(DBColumn::LightClientUpdate, &period.to_le_bytes())
                .unwrap()
                .is_none(),
            "LE key for period {period} should have been removed by the migration"
        );
        let update = store
            .get_light_client_update(period)
            .unwrap()
            .unwrap_or_else(|| panic!("period {period} should be readable after migration"));
        assert_eq!(update.signature_slot().as_u64(), period);
    }

    // Range scan should now work correctly across the 256 boundary too.
    let fetched = store.get_light_client_updates(254, 5).unwrap();
    let fetched_periods: Vec<u64> = fetched
        .iter()
        .map(|u| u.signature_slot().as_u64())
        .collect();
    assert_eq!(fetched_periods, vec![254, 255, 256, 257, 258]);

    // Downgrade v30 -> v29, keys should revert to LE.
    migrate_schema::<DiskHarnessType<E>>(store.clone(), SchemaVersion(30), SchemaVersion(29))
        .expect("schema downgrade to v29 should succeed");

    for &period in &periods {
        assert!(
            store
                .hot_db
                .get_bytes(DBColumn::LightClientUpdate, &period.to_be_bytes())
                .unwrap()
                .is_none(),
            "BE key for period {period} should have been removed by the downgrade"
        );
        assert!(
            store
                .hot_db
                .get_bytes(DBColumn::LightClientUpdate, &period.to_le_bytes())
                .unwrap()
                .is_some(),
            "LE key for period {period} should be restored by the downgrade"
        );
    }
}

#[tokio::test]
async fn data_info_schema_v32_migration() {
    let mut spec = ForkName::Electra.make_genesis_spec(E::default_spec());
    let fulu_fork_epoch = Epoch::new(4);
    spec.fulu_fork_epoch = Some(fulu_fork_epoch);
    let fulu_fork_slot = fulu_fork_epoch.start_slot(E::slots_per_epoch());

    let db_path = tempdir().unwrap();
    let mut store = get_store_generic(&db_path, StoreConfig::default(), spec.clone());

    // Turn the store's on-disk layout into a pre-v32 one (legacy blob/data column markers,
    // schema v31, and optionally a stray unified marker) and reopen it. `get_store_generic`
    // opens with a no-op migration callback, exactly like the database manager, so the reopened
    // store's in-memory marker is the value `open()` establishes without running the migration.
    let reopen_at_v31 = |store: Arc<HotColdDB<E, BeaconNodeBackend, BeaconNodeBackend>>,
                         blob_slot: Slot,
                         column_slot: Slot,
                         data_slot: Option<Slot>| {
        store
            .hot_db
            .put(
                &BLOB_INFO_KEY,
                &BlobInfo {
                    oldest_blob_slot: Some(blob_slot),
                    blobs_db: true,
                },
            )
            .unwrap();
        store
            .hot_db
            .put(
                &DATA_COLUMN_INFO_KEY,
                &DataColumnInfo {
                    oldest_data_column_slot: Some(column_slot),
                },
            )
            .unwrap();
        match data_slot {
            Some(oldest_data_slot) => store
                .hot_db
                .put(&DATA_INFO_KEY, &DataInfo { oldest_data_slot })
                .unwrap(),
            None => store.hot_db.delete::<DataInfo>(&DATA_INFO_KEY).unwrap(),
        }
        store.store_schema_version(SchemaVersion(31)).unwrap();
        drop(store);
        get_store_generic(&db_path, StoreConfig::default(), spec.clone())
    };

    // Upgrade the store to v32 and check that the given marker was persisted and the legacy
    // keys removed.
    let upgrade_to_v32 = |store: &Arc<HotColdDB<E, BeaconNodeBackend, BeaconNodeBackend>>,
                          expected_data_slot: Slot| {
        migrate_schema::<DiskHarnessType<E>>(store.clone(), SchemaVersion(31), SchemaVersion(32))
            .expect("schema upgrade to v32 should succeed");
        assert_eq!(
            store
                .hot_db
                .get::<DataInfo>(&DATA_INFO_KEY)
                .unwrap()
                .unwrap()
                .oldest_data_slot,
            expected_data_slot
        );
        assert!(
            store
                .hot_db
                .get::<BlobInfo>(&BLOB_INFO_KEY)
                .unwrap()
                .is_none()
        );
        assert!(
            store
                .hot_db
                .get::<DataColumnInfo>(&DATA_COLUMN_INFO_KEY)
                .unwrap()
                .is_none()
        );
    };

    // Case 1: node retaining pre-Fulu blobs (e.g. blob pruning disabled). The blob marker is the
    // true low-water mark and must win the merge.
    let blob_slot = Slot::new(8);
    assert!(blob_slot < fulu_fork_slot);
    store = reopen_at_v31(store, blob_slot, fulu_fork_slot, None);
    // Without migrating, the in-memory marker stays at the uninitialized default. This is why
    // `lighthouse db prune-blobs` refuses to run on pre-v32 schemas.
    assert_eq!(store.get_data_info().oldest_data_slot, Slot::new(0));
    upgrade_to_v32(&store, blob_slot);
    assert_eq!(store.get_data_info().oldest_data_slot, blob_slot);

    // Downgrade splits the marker at the Fulu fork boundary.
    migrate_schema::<DiskHarnessType<E>>(store.clone(), SchemaVersion(32), SchemaVersion(31))
        .expect("schema downgrade to v31 should succeed");
    assert_eq!(
        store
            .hot_db
            .get::<BlobInfo>(&BLOB_INFO_KEY)
            .unwrap()
            .unwrap()
            .oldest_blob_slot,
        Some(blob_slot)
    );
    assert_eq!(
        store
            .hot_db
            .get::<DataColumnInfo>(&DATA_COLUMN_INFO_KEY)
            .unwrap()
            .unwrap()
            .oldest_data_column_slot,
        Some(fulu_fork_slot)
    );

    // Case 2: pruned node whose legacy blob marker froze at a post-Fulu slot (no blobs exist).
    // The data column marker is the true low-water mark and must win the merge.
    let stale_blob_slot = fulu_fork_slot + 16;
    let column_slot = fulu_fork_slot + 24;
    store = reopen_at_v31(store, stale_blob_slot, column_slot, None);
    assert_eq!(store.get_data_info().oldest_data_slot, Slot::new(0));
    upgrade_to_v32(&store, column_slot);

    // Case 3: pruned node whose final blob prune crossed the Fulu fork, advancing the blob
    // marker past the fork while leaving the data column marker stale at the fork slot (the
    // pre-v32 pruner only updated the blob marker in this case, despite deleting the columns
    // too). The blob marker is the true low-water mark and must win the merge.
    let advanced_blob_slot = fulu_fork_slot + 16;
    store = reopen_at_v31(store, advanced_blob_slot, fulu_fork_slot, None);
    assert_eq!(store.get_data_info().oldest_data_slot, Slot::new(0));
    upgrade_to_v32(&store, advanced_blob_slot);

    // Case 4: pre-v32 database that unexpectedly contains a unified marker. This cannot arise
    // in practice: the beacon node always migrates on startup, and `lighthouse db prune-blobs`
    // (the only other writer) refuses to run on pre-v32 schemas. The migration therefore
    // assumes no unified marker exists and re-derives it from the legacy keys.
    let stray_data_slot = fulu_fork_slot + 32;
    store = reopen_at_v31(store, stale_blob_slot, column_slot, Some(stray_data_slot));
    // `open()` loads an existing `DATA_INFO_KEY` regardless of the schema version.
    assert_eq!(store.get_data_info().oldest_data_slot, stray_data_slot);
    upgrade_to_v32(&store, column_slot);
}

#[tokio::test]
async fn payload_envelope_storage_body_encoding() {
    let db_path = tempdir().unwrap();
    let store = get_store_generic(&db_path, StoreConfig::default(), test_spec::<E>());
    let block_root = Hash256::repeat_byte(0x11);

    for payload in [
        ExecutionPayloadGloas::default(),
        ExecutionPayloadGloas {
            transactions: ProgressiveTransactions::new(vec![
                ProgressiveVariableList::new(vec![0x01, 0x02]).unwrap(),
                ProgressiveVariableList::new(vec![0x03]).unwrap(),
            ])
            .unwrap(),
            withdrawals: ProgressiveWithdrawals::<E>::new(vec![Withdrawal {
                index: 1,
                validator_index: 2,
                address: Address::repeat_byte(0x44),
                amount: 3,
            }])
            .unwrap(),
            block_access_list: BlockAccessList::new(vec![0x05, 0x06, 0x07]).unwrap(),
            ..Default::default()
        },
    ] {
        let envelope = SignedExecutionPayloadEnvelope::Gloas(SignedExecutionPayloadEnvelopeGloas {
            message: ExecutionPayloadEnvelopeGloas {
                payload,
                execution_requests: Default::default(),
                builder_index: 42,
                beacon_block_root: block_root,
                parent_beacon_block_root: Hash256::repeat_byte(0x33),
            },
            signature: Signature::empty(),
        });
        store.put_payload_envelope(&block_root, &envelope).unwrap();
        assert_eq!(
            store
                .hot_db
                .get_bytes(DBColumn::PayloadBody, block_root.as_slice())
                .unwrap(),
            Some(ExecutionPayloadBody::from(envelope.payload()).as_ssz_bytes())
        );
        assert_eq!(
            store.get_signed_payload_envelope(&block_root).unwrap(),
            Some(envelope)
        );
    }
}

#[tokio::test]
async fn payload_envelope_schema_v31_migration() {
    let db_path = tempdir().unwrap();
    let store = get_store_generic(&db_path, StoreConfig::default(), test_spec::<E>());
    let block_root = Hash256::repeat_byte(0x11);
    let envelope = SignedExecutionPayloadEnvelope::Gloas(SignedExecutionPayloadEnvelopeGloas {
        message: ExecutionPayloadEnvelopeGloas {
            payload: ExecutionPayloadGloas {
                block_hash: ExecutionBlockHash::repeat_byte(0x22),
                ..Default::default()
            },
            execution_requests: Default::default(),
            builder_index: 42,
            beacon_block_root: block_root,
            parent_beacon_block_root: Hash256::repeat_byte(0x33),
        },
        signature: Signature::empty(),
    });

    // Write the v30 full-envelope representation directly into `PayloadEnvelope`.
    store
        .hot_db
        .put_bytes(
            DBColumn::PayloadBody,
            block_root.as_slice(),
            &envelope.as_ssz_bytes(),
        )
        .unwrap();

    migrate_schema::<DiskHarnessType<E>>(store.clone(), SchemaVersion(30), SchemaVersion(31))
        .expect("schema upgrade to v31 should succeed");
    assert!(
        store
            .get_payload_envelope_summary(&block_root)
            .unwrap()
            .is_some()
    );
    assert_eq!(
        store.get_signed_payload_envelope(&block_root).unwrap(),
        Some(envelope.clone())
    );

    migrate_schema::<DiskHarnessType<E>>(store.clone(), SchemaVersion(31), SchemaVersion(30))
        .expect_err("schema downgrade after Gloas should fail");
    assert!(
        store
            .get_payload_envelope_summary(&block_root)
            .unwrap()
            .is_some()
    );
    assert_eq!(
        store.get_signed_payload_envelope(&block_root).unwrap(),
        Some(envelope)
    );
}

#[tokio::test]
async fn payload_envelope_schema_v31_migration_prunes_finalized_bodies() {
    check_payload_envelope_schema_v31_migration_pruning(true);
}

#[tokio::test]
async fn payload_envelope_schema_v31_migration_retains_bodies_without_pruning() {
    check_payload_envelope_schema_v31_migration_pruning(false);
}

#[tokio::test]
async fn payload_envelope_schema_v31_migration_discards_finalized_empty_envelopes() {
    for prune_payloads in [false, true] {
        for parent_payload_status in [PayloadStatus::Empty, PayloadStatus::Full] {
            let db_path = tempdir().unwrap();
            let store = get_store_generic(
                &db_path,
                StoreConfig {
                    prune_payloads,
                    ..StoreConfig::default()
                },
                ForkName::Gloas.make_genesis_spec(E::default_spec()),
            );
            let rig = get_harness(store.clone(), LOW_VALIDATOR_COUNT);

            let parent_slot = Slot::new(1);
            let (parent_contents, parent_envelope, parent_state) = rig
                .make_block_with_envelope(rig.get_current_state(), parent_slot)
                .await;
            let parent_root = parent_contents.0.canonical_root();
            let parent_state_root = parent_contents.0.state_root();
            rig.process_block(parent_slot, parent_root, parent_contents)
                .await
                .unwrap();
            let parent_envelope = parent_envelope.unwrap();
            rig.process_envelope(
                parent_root,
                parent_envelope.clone(),
                &parent_state,
                parent_state_root,
            )
            .await;

            let child_slot = Slot::new(4);
            rig.set_current_slot(child_slot);
            let (child_contents, _, mut child_state) = rig
                .make_block_with_envelope_on(parent_state, child_slot, parent_payload_status)
                .await;
            let child_root = child_contents.0.canonical_root();
            assert_eq!(
                child_contents
                    .0
                    .is_parent_block_full(parent_envelope.block_hash()),
                parent_payload_status == PayloadStatus::Full
            );
            rig.process_block(child_slot, child_root, child_contents)
                .await
                .unwrap();

            // Simulate a v30 database with skipped slots between parent and child, and a
            // skipped split slot after the child.
            store.set_split(
                Slot::new(5),
                child_state.canonical_root().unwrap(),
                child_root,
            );
            for skipped_slot in 2_u64..4 {
                store
                    .cold_db
                    .put_bytes(
                        DBColumn::BeaconBlockRoots,
                        &skipped_slot.to_be_bytes(),
                        parent_root.as_slice(),
                    )
                    .unwrap();
            }
            store
                .cold_db
                .put_bytes(
                    DBColumn::BeaconBlockRoots,
                    &child_slot.as_u64().to_be_bytes(),
                    child_root.as_slice(),
                )
                .unwrap();
            store
                .hot_db
                .key_delete(DBColumn::PayloadSummary, parent_root.as_slice())
                .unwrap();
            store
                .hot_db
                .put_bytes(
                    DBColumn::PayloadBody,
                    parent_root.as_slice(),
                    &parent_envelope.as_ssz_bytes(),
                )
                .unwrap();

            migrate_schema::<DiskHarnessType<E>>(
                store.clone(),
                SchemaVersion(30),
                SchemaVersion(31),
            )
            .expect("schema upgrade to v31 should succeed");

            let expect_summary = parent_payload_status == PayloadStatus::Full;
            let expect_body = expect_summary && !prune_payloads;
            assert_eq!(
                store.payload_envelope_summary_exists(&parent_root).unwrap(),
                expect_summary
            );
            assert_eq!(
                store.payload_body_exists(&parent_root).unwrap(),
                expect_body
            );
        }
    }
}

fn check_payload_envelope_schema_v31_migration_pruning(prune_payloads: bool) {
    let db_path = tempdir().unwrap();
    let store = get_store_generic(
        &db_path,
        StoreConfig {
            prune_payloads,
            ..StoreConfig::default()
        },
        test_spec::<E>(),
    );
    let split_slot = Slot::new(8);
    store.set_split(split_slot, Hash256::zero(), Hash256::zero());

    let envelopes = [0, 7, 8, 9].map(|slot| SignedExecutionPayloadEnvelopeGloas {
        message: ExecutionPayloadEnvelopeGloas {
            payload: ExecutionPayloadGloas {
                slot_number: Slot::new(slot),
                block_hash: ExecutionBlockHash::from_root(Hash256::from_low_u64_be(slot + 1)),
                transactions: ProgressiveTransactions::new(vec![
                    ProgressiveVariableList::new(vec![0x01, 0x02]).unwrap(),
                    ProgressiveVariableList::new(vec![0x03]).unwrap(),
                ])
                .unwrap(),
                withdrawals: ProgressiveWithdrawals::<E>::new(vec![Withdrawal {
                    index: 1,
                    validator_index: 2,
                    address: Address::repeat_byte(0x44),
                    amount: 3,
                }])
                .unwrap(),
                block_access_list: BlockAccessList::new(vec![0x05, 0x06, 0x07]).unwrap(),
                ..Default::default()
            },
            execution_requests: Default::default(),
            builder_index: 42,
            beacon_block_root: Hash256::from_low_u64_be(slot + 1),
            parent_beacon_block_root: Hash256::repeat_byte(0x33),
        },
        signature: Signature::empty(),
    });

    for envelope in &envelopes {
        store
            .hot_db
            .put_bytes(
                DBColumn::PayloadBody,
                envelope.message.beacon_block_root.as_slice(),
                &envelope.as_ssz_bytes(),
            )
            .unwrap();
    }

    migrate_schema::<DiskHarnessType<E>>(store.clone(), SchemaVersion(30), SchemaVersion(31))
        .expect("schema upgrade to v31 should succeed");

    for envelope in envelopes.map(SignedExecutionPayloadEnvelope::Gloas) {
        let block_root = envelope.beacon_block_root();
        let summary = store
            .get_payload_envelope_summary(&block_root)
            .unwrap()
            .expect("every migrated envelope should retain its summary");
        assert_eq!(
            summary.as_ssz_bytes(),
            SignedExecutionPayloadEnvelopeSummary::from(&envelope).as_ssz_bytes()
        );
        let retain_body = !prune_payloads || envelope.slot() >= split_slot;
        assert_eq!(
            store
                .hot_db
                .get_bytes(DBColumn::PayloadBody, block_root.as_slice())
                .unwrap(),
            retain_body.then(|| ExecutionPayloadBody::from(envelope.payload()).as_ssz_bytes())
        );
        assert_eq!(
            store
                .hot_db
                .key_exists(DBColumn::PayloadBody, block_root.as_slice())
                .unwrap(),
            retain_body,
            "unexpected body retention at slot {}",
            envelope.slot()
        );
        assert_eq!(
            store.get_signed_payload_envelope(&block_root).unwrap(),
            retain_body.then_some(envelope)
        );
    }
}

#[tokio::test]
async fn payload_envelope_schema_v31_downgrade_before_gloas() {
    let db_path = tempdir().unwrap();
    let store = get_store_generic(&db_path, StoreConfig::default(), test_spec::<E>());

    migrate_schema::<DiskHarnessType<E>>(store, SchemaVersion(31), SchemaVersion(30))
        .expect("schema downgrade before Gloas should succeed");
}

/// Check that blob pruning prunes blobs older than the data availability boundary.
#[tokio::test]
async fn deneb_prune_blobs_happy_case() {
    let db_path = tempdir().unwrap();
    let store = get_store(&db_path);

    if store.get_chain_spec().is_peer_das_scheduled() {
        // Blob pruning no longer needed since Fulu / PeerDAS
        return;
    }

    let Some(deneb_fork_epoch) = store.get_chain_spec().deneb_fork_epoch else {
        // No-op prior to Deneb.
        return;
    };
    let deneb_fork_slot = deneb_fork_epoch.start_slot(E::slots_per_epoch());

    let num_blocks_produced = E::slots_per_epoch() * 8;
    let harness = get_harness(store.clone(), LOW_VALIDATOR_COUNT);

    harness
        .extend_chain(
            num_blocks_produced as usize,
            BlockStrategy::OnCanonicalHead,
            AttestationStrategy::AllValidators,
        )
        .await;

    // Prior to manual pruning with an artifically low data availability boundary all blobs should
    // be stored.
    assert_eq!(store.get_data_info().oldest_data_slot, deneb_fork_slot);
    check_blob_existence(&harness, Slot::new(1), harness.head_slot(), true);

    // Trigger blob pruning of blobs older than epoch 2.
    let data_availability_boundary = Epoch::new(2);
    store
        .try_prune_blobs(true, data_availability_boundary)
        .unwrap();

    // Check oldest blob slot is updated accordingly and prior blobs have been deleted.
    let oldest_blob_slot = store.get_data_info().oldest_data_slot;
    assert_eq!(
        oldest_blob_slot,
        data_availability_boundary.start_slot(E::slots_per_epoch())
    );
    check_blob_existence(&harness, Slot::new(0), oldest_blob_slot - 1, false);
    check_blob_existence(&harness, oldest_blob_slot, harness.head_slot(), true);
}

/// Check that blob pruning does not prune without finalization.
#[tokio::test]
async fn deneb_prune_blobs_no_finalization() {
    let db_path = tempdir().unwrap();
    let store = get_store(&db_path);

    if store.get_chain_spec().is_peer_das_scheduled() {
        // Blob pruning no longer needed since Fulu / PeerDAS
        return;
    }

    let Some(deneb_fork_epoch) = store.get_chain_spec().deneb_fork_epoch else {
        // No-op prior to Deneb.
        return;
    };
    let deneb_fork_slot = deneb_fork_epoch.start_slot(E::slots_per_epoch());

    let initial_num_blocks = E::slots_per_epoch() * 5;
    let harness = get_harness(store.clone(), LOW_VALIDATOR_COUNT);

    // Finalize to epoch 3.
    harness
        .extend_chain(
            initial_num_blocks as usize,
            BlockStrategy::OnCanonicalHead,
            AttestationStrategy::AllValidators,
        )
        .await;

    // Extend the chain for another few epochs without attestations.
    let unfinalized_num_blocks = E::slots_per_epoch() * 3;
    harness.advance_slot();
    harness
        .extend_chain(
            unfinalized_num_blocks as usize,
            BlockStrategy::OnCanonicalHead,
            AttestationStrategy::SomeValidators(vec![]),
        )
        .await;

    // Finalization should be at epoch 3.
    let finalized_slot = Slot::new(E::slots_per_epoch() * 3);
    assert_eq!(harness.get_current_state().finalized_checkpoint().epoch, 3);
    assert_eq!(store.get_split_slot(), finalized_slot);

    // All blobs should still be available.
    assert_eq!(store.get_data_info().oldest_data_slot, deneb_fork_slot);
    check_blob_existence(&harness, Slot::new(0), harness.head_slot(), true);

    // Attempt blob pruning of blobs older than epoch 4, which is newer than finalization.
    let data_availability_boundary = Epoch::new(4);
    store
        .try_prune_blobs(true, data_availability_boundary)
        .unwrap();

    // Check oldest blob slot is only updated to finalization, and NOT to the DAB.
    let oldest_blob_slot = store.get_data_info().oldest_data_slot;
    assert_eq!(oldest_blob_slot, finalized_slot);
    check_blob_existence(&harness, Slot::new(0), finalized_slot - 1, false);
    check_blob_existence(&harness, finalized_slot, harness.head_slot(), true);
}

/// Check that blob pruning does not fail trying to prune across the fork boundary.
#[tokio::test]
async fn prune_blobs_across_fork_boundary() {
    // This test covers earlier forks and only need to be executed once.
    // Note: this test is quite expensive (building a chain to epoch 15) and we should revisit this
    if fork_name_from_env() != Some(ForkName::latest_stable()) {
        return;
    }

    let mut spec = ForkName::Capella.make_genesis_spec(E::default_spec());

    let deneb_fork_epoch = Epoch::new(4);
    spec.deneb_fork_epoch = Some(deneb_fork_epoch);
    let deneb_fork_slot = deneb_fork_epoch.start_slot(E::slots_per_epoch());

    let electra_fork_epoch = Epoch::new(8);
    spec.electra_fork_epoch = Some(electra_fork_epoch);

    let fulu_fork_epoch = Epoch::new(12);
    spec.fulu_fork_epoch = Some(fulu_fork_epoch);

    let db_path = tempdir().unwrap();
    let store = get_store_generic(&db_path, StoreConfig::default(), spec);

    let harness = get_harness(store.clone(), LOW_VALIDATOR_COUNT);
    harness.execution_block_generator().set_min_blob_count(1);

    let blocks_to_deneb_finalization = E::slots_per_epoch() * 7;
    let blocks_to_electra_finalization = E::slots_per_epoch() * 4;
    let blocks_to_fulu_finalization = E::slots_per_epoch() * 4;

    // Extend the chain to epoch 7
    // Finalize to epoch 5 (Deneb).
    harness
        .extend_chain(
            blocks_to_deneb_finalization as usize,
            BlockStrategy::OnCanonicalHead,
            AttestationStrategy::AllValidators,
        )
        .await;

    // Finalization should be at epoch 5 (Deneb).
    let finalized_epoch = Epoch::new(5);
    let finalized_slot = finalized_epoch.start_slot(E::slots_per_epoch());
    assert_eq!(
        harness.get_current_state().finalized_checkpoint().epoch,
        finalized_epoch
    );
    assert_eq!(store.get_split_slot(), finalized_slot);

    // All blobs should still be available.
    assert_eq!(store.get_data_info().oldest_data_slot, deneb_fork_slot);
    check_blob_existence(&harness, Slot::new(0), harness.head_slot(), true);

    // Attempt pruning with data availability epochs that precede the fork epoch.
    // No pruning should occur.
    assert!(deneb_fork_epoch < finalized_epoch);
    for data_availability_boundary in [Epoch::new(0), Epoch::new(3), deneb_fork_epoch] {
        store
            .try_prune_blobs(true, data_availability_boundary)
            .unwrap();

        // Check oldest data slot is not updated.
        assert_eq!(store.get_data_info().oldest_data_slot, deneb_fork_slot);
    }
    // All blobs should still be available.
    check_blob_existence(&harness, Slot::new(0), harness.head_slot(), true);

    // Prune one epoch past the fork.
    let pruned_slot = (deneb_fork_epoch + 1).start_slot(E::slots_per_epoch());
    store.try_prune_blobs(true, deneb_fork_epoch + 1).unwrap();
    assert_eq!(store.get_data_info().oldest_data_slot, pruned_slot);
    check_blob_existence(&harness, Slot::new(0), pruned_slot - 1, false);
    check_blob_existence(&harness, pruned_slot, harness.head_slot(), true);

    // Extend the chain to epoch 11
    // Finalize to epoch 9 (Electra)
    harness.advance_slot();
    harness
        .extend_chain(
            blocks_to_electra_finalization as usize,
            BlockStrategy::OnCanonicalHead,
            AttestationStrategy::AllValidators,
        )
        .await;

    // Finalization should be at epoch 9 (Electra).
    let finalized_epoch = Epoch::new(9);
    let finalized_slot = finalized_epoch.start_slot(E::slots_per_epoch());
    assert_eq!(
        harness.get_current_state().finalized_checkpoint().epoch,
        finalized_epoch
    );
    assert_eq!(store.get_split_slot(), finalized_slot);

    // All blobs since last pruning during Deneb should still be available.
    assert_eq!(store.get_data_info().oldest_data_slot, pruned_slot);

    let electra_first_slot = electra_fork_epoch.start_slot(E::slots_per_epoch());
    // Check that blobs exist from the pruned slot to electra
    check_blob_existence(&harness, pruned_slot, electra_first_slot - 1, true);

    // Trigger pruning on Electra
    let pruned_slot = (electra_fork_epoch + 1).start_slot(E::slots_per_epoch());

    store.try_prune_blobs(true, finalized_epoch).unwrap();
    assert_eq!(store.get_data_info().oldest_data_slot, finalized_slot);
    check_blob_existence(&harness, Slot::new(0), pruned_slot - 1, false);
    check_blob_existence(&harness, pruned_slot, harness.head_slot(), true);

    // Check that blobs have been pruned up to the pruned slot
    check_blob_existence(&harness, Slot::new(0), pruned_slot - 1, false);
    // Check that blobs exist from electra to the current head
    check_blob_existence(&harness, electra_first_slot, harness.head_slot(), true);

    // Extend the chain to epoch 15
    // Finalize to epoch 13 (Fulu)
    harness.advance_slot();
    harness
        .extend_chain(
            blocks_to_fulu_finalization as usize,
            BlockStrategy::OnCanonicalHead,
            AttestationStrategy::AllValidators,
        )
        .await;

    // Finalization should be at epoch 13 (Fulu).
    let finalized_epoch = Epoch::new(13);
    let finalized_slot = finalized_epoch.start_slot(E::slots_per_epoch());
    assert_eq!(
        harness.get_current_state().finalized_checkpoint().epoch,
        finalized_epoch
    );
    assert_eq!(store.get_split_slot(), finalized_slot);

    // All blobs since last pruning during Electra should still be available.
    assert_eq!(store.get_data_info().oldest_data_slot, pruned_slot);

    let fulu_first_slot = fulu_fork_epoch.start_slot(E::slots_per_epoch());
    // Check that blobs have been pruned up to the pruned slot
    check_blob_existence(&harness, Slot::new(0), pruned_slot - 1, false);
    // Check that blobs exist from the pruned slot to Fulu
    check_blob_existence(&harness, pruned_slot, fulu_first_slot - 1, true);
    // Check that blobs do not exist from Fulu to the current head
    check_blob_existence(&harness, fulu_first_slot, harness.head_slot(), false);

    // Attempt pruning with at different epochs. No pruning should occur for epochs
    // preceding Fulu, as we have already triggered pruning pre-Fulu. Pruning should occur
    // for epochs after Fulu.
    assert!(fulu_fork_epoch < finalized_epoch);
    for data_availability_boundary in [
        Epoch::new(7),
        electra_fork_epoch,
        Epoch::new(9),
        Epoch::new(11),
        fulu_fork_epoch,
        Epoch::new(15),
    ] {
        store
            .try_prune_blobs(true, data_availability_boundary)
            .unwrap();

        let oldest_slot = data_availability_boundary.start_slot(E::slots_per_epoch());

        if data_availability_boundary < fulu_fork_epoch {
            // Pre Fulu fork epochs
            // Check oldest data slot is not updated.
            assert!(store.get_data_info().oldest_data_slot >= oldest_slot);
            check_blob_existence(&harness, Slot::new(0), oldest_slot - 1, false);
            // Blobs should exist
            check_blob_existence(&harness, oldest_slot, harness.head_slot(), true);
        } else {
            // Fulu fork epochs
            // Pruning should have been triggered
            assert!(store.get_data_info().oldest_data_slot <= oldest_slot);
            // Blobs should not exist post-Fulu
            check_blob_existence(&harness, oldest_slot, harness.head_slot(), false);
            // Data columns should exist post-Fulu
            check_data_column_existence(&harness, oldest_slot, harness.head_slot(), true);
        };
    }
}

/// Check that blob pruning prunes blobs older than the data availability boundary with margin
/// applied.
#[tokio::test]
async fn deneb_prune_blobs_margin1() {
    deneb_prune_blobs_margin_test(1).await;
}

#[tokio::test]
async fn deneb_prune_blobs_margin3() {
    deneb_prune_blobs_margin_test(3).await;
}

#[tokio::test]
async fn deneb_prune_blobs_margin4() {
    deneb_prune_blobs_margin_test(4).await;
}

async fn deneb_prune_blobs_margin_test(margin: u64) {
    let config = StoreConfig {
        blob_prune_margin_epochs: margin,
        ..StoreConfig::default()
    };
    let db_path = tempdir().unwrap();
    let store = get_store_generic(&db_path, config, test_spec::<E>());

    if store.get_chain_spec().is_peer_das_scheduled() {
        // Blob pruning no longer needed since Fulu / PeerDAS
        return;
    }

    let Some(deneb_fork_epoch) = store.get_chain_spec().deneb_fork_epoch else {
        // No-op prior to Deneb.
        return;
    };
    let deneb_fork_slot = deneb_fork_epoch.start_slot(E::slots_per_epoch());

    let num_blocks_produced = E::slots_per_epoch() * 8;
    let harness = get_harness(store.clone(), LOW_VALIDATOR_COUNT);

    harness
        .extend_chain(
            num_blocks_produced as usize,
            BlockStrategy::OnCanonicalHead,
            AttestationStrategy::AllValidators,
        )
        .await;

    // Prior to manual pruning with an artifically low data availability boundary all blobs should
    // be stored.
    assert_eq!(store.get_data_info().oldest_data_slot, deneb_fork_slot);
    check_blob_existence(&harness, Slot::new(1), harness.head_slot(), true);

    // Trigger blob pruning of blobs older than epoch 6 - margin (6 is the minimum, due to
    // finalization).
    let data_availability_boundary = Epoch::new(6);
    let effective_data_availability_boundary =
        data_availability_boundary - store.get_config().blob_prune_margin_epochs;
    assert!(
        effective_data_availability_boundary > 0,
        "must be > 0 because epoch 0 won't get pruned alone"
    );
    store
        .try_prune_blobs(true, data_availability_boundary)
        .unwrap();

    // Check oldest blob slot is updated accordingly and prior blobs have been deleted.
    let oldest_blob_slot = store.get_data_info().oldest_data_slot;
    assert_eq!(
        oldest_blob_slot,
        effective_data_availability_boundary.start_slot(E::slots_per_epoch())
    );
    check_blob_existence(&harness, Slot::new(0), oldest_blob_slot - 1, false);
    check_blob_existence(&harness, oldest_blob_slot, harness.head_slot(), true);
}

/// Regression test for https://github.com/sigp/lighthouse/issues/10442.
///
/// On a checkpoint synced node that has data stored for every block back to the oldest block,
/// pruning must stop at the oldest block rather than trying to load its (missing) parent.
#[tokio::test]
async fn prune_blobs_stops_at_oldest_block() {
    let db_path = tempdir().unwrap();
    let store = get_store(&db_path);
    let spec = store.get_chain_spec().clone();

    if spec.deneb_fork_epoch.is_none() {
        // No-op prior to Deneb.
        return;
    }

    let harness = get_harness(store.clone(), LOW_VALIDATOR_COUNT);
    harness
        .extend_chain(
            (E::slots_per_epoch() * 8) as usize,
            BlockStrategy::OnCanonicalHead,
            AttestationStrategy::AllValidators,
        )
        .await;

    // Simulate checkpoint sync with backfill to `oldest_block_slot` by deleting the blocks prior
    // to it (except genesis).
    let oldest_block_slot = Epoch::new(1).start_slot(E::slots_per_epoch());
    let deleted_block_roots = harness
        .chain
        .forwards_iter_block_roots_until(Slot::new(1), oldest_block_slot - 1)
        .unwrap()
        .map(|result| result.unwrap().0)
        .collect::<Vec<_>>();
    for block_root in &deleted_block_roots {
        store.delete_block(block_root).unwrap();
    }
    let anchor = store.get_anchor_info();
    store
        .compare_and_set_anchor_info_with_write(
            anchor.clone(),
            store::AnchorInfo {
                oldest_block_slot,
                oldest_block_parent: *deleted_block_roots.last().unwrap(),
                ..anchor
            },
        )
        .unwrap();

    let data_availability_boundary = Epoch::new(4);
    store
        .try_prune_blobs(true, data_availability_boundary)
        .unwrap();

    let oldest_data_slot = store.get_data_info().oldest_data_slot;
    assert_eq!(
        oldest_data_slot,
        data_availability_boundary.start_slot(E::slots_per_epoch())
    );
    let check_data_existence: fn(&TestHarness, Slot, Slot, bool) = if spec.is_peer_das_scheduled() {
        check_data_column_existence
    } else {
        check_blob_existence
    };
    check_data_existence(&harness, oldest_block_slot, oldest_data_slot - 1, false);
    check_data_existence(&harness, oldest_data_slot, harness.head_slot(), true);
}

/// Check that there are blob sidecars (or not) at every slot in the range.
fn check_blob_existence(
    harness: &TestHarness,
    start_slot: Slot,
    end_slot: Slot,
    should_exist: bool,
) {
    let mut blobs_seen = 0;
    for (block_root, slot) in harness
        .chain
        .forwards_iter_block_roots_until(start_slot, end_slot)
        .unwrap()
        .map(Result::unwrap)
    {
        if let Some(blobs) = harness.chain.store.get_blobs(&block_root).unwrap().blobs() {
            assert!(should_exist, "blobs at slot {slot} exist but should not");
            blobs_seen += blobs.len();
        } else {
            // We don't actually store empty blobs, so unfortunately we can't assert anything
            // meaningful here (like asserting that the blob should not exist).
        }
    }
    if should_exist {
        assert_ne!(blobs_seen, 0, "expected non-zero number of blobs");
    }
}

/// Check that blob pruning prunes data columns older than the data availability boundary.
#[tokio::test]
async fn fulu_prune_data_columns_happy_case() {
    let db_path = tempdir().unwrap();
    let store = get_store(&db_path);

    if !store.get_chain_spec().is_peer_das_scheduled() {
        // No-op if PeerDAS not scheduled.
        return;
    }
    // TODO(Gloas): blocks don't have blob_kzg_commitments (blobs are in the execution payload envelope).
    if store.get_chain_spec().is_gloas_scheduled() {
        return;
    }
    let Some(fulu_fork_epoch) = store.get_chain_spec().fulu_fork_epoch else {
        // No-op prior to Fulu.
        return;
    };
    let fulu_fork_slot = fulu_fork_epoch.start_slot(E::slots_per_epoch());

    let num_blocks_produced = E::slots_per_epoch() * 8;
    let harness = get_harness(store.clone(), LOW_VALIDATOR_COUNT);

    harness
        .extend_chain(
            num_blocks_produced as usize,
            BlockStrategy::OnCanonicalHead,
            AttestationStrategy::AllValidators,
        )
        .await;

    // Prior to manual pruning with an artifically low data availability boundary all data columns
    // should be stored.
    assert_eq!(store.get_data_info().oldest_data_slot, fulu_fork_slot);
    check_data_column_existence(&harness, Slot::new(1), harness.head_slot(), true);

    // Trigger pruning of data columns older than epoch 2.
    let data_availability_boundary = Epoch::new(2);
    store
        .try_prune_blobs(true, data_availability_boundary)
        .unwrap();

    // Check oldest data column slot is updated accordingly and prior data columns have been
    // deleted.
    let oldest_data_column_slot = store.get_data_info().oldest_data_slot;
    assert_eq!(
        oldest_data_column_slot,
        data_availability_boundary.start_slot(E::slots_per_epoch())
    );
    check_data_column_existence(&harness, Slot::new(0), oldest_data_column_slot - 1, false);
    check_data_column_existence(&harness, oldest_data_column_slot, harness.head_slot(), true);
}

/// Check that blob pruning does not prune data columns without finalization.
#[tokio::test]
async fn fulu_prune_data_columns_no_finalization() {
    let db_path = tempdir().unwrap();
    let store = get_store(&db_path);

    if !store.get_chain_spec().is_peer_das_scheduled() {
        // No-op if PeerDAS not scheduled.
        return;
    }
    // TODO(Gloas): blocks don't have blob_kzg_commitments (blobs are in the execution payload envelope).
    if store.get_chain_spec().is_gloas_scheduled() {
        return;
    }
    let Some(fulu_fork_epoch) = store.get_chain_spec().fulu_fork_epoch else {
        // No-op prior to Fulu.
        return;
    };
    let fulu_fork_slot = fulu_fork_epoch.start_slot(E::slots_per_epoch());

    let initial_num_blocks = E::slots_per_epoch() * 5;
    let harness = get_harness(store.clone(), LOW_VALIDATOR_COUNT);

    // Finalize to epoch 3.
    harness
        .extend_chain(
            initial_num_blocks as usize,
            BlockStrategy::OnCanonicalHead,
            AttestationStrategy::AllValidators,
        )
        .await;

    // Extend the chain for another few epochs without attestations.
    let unfinalized_num_blocks = E::slots_per_epoch() * 3;
    harness.advance_slot();
    harness
        .extend_chain(
            unfinalized_num_blocks as usize,
            BlockStrategy::OnCanonicalHead,
            AttestationStrategy::SomeValidators(vec![]),
        )
        .await;

    // Finalization should be at epoch 3.
    let finalized_slot = Slot::new(E::slots_per_epoch() * 3);
    assert_eq!(harness.get_current_state().finalized_checkpoint().epoch, 3);
    assert_eq!(store.get_split_slot(), finalized_slot);

    // All data columns should still be available.
    assert_eq!(store.get_data_info().oldest_data_slot, fulu_fork_slot);
    check_data_column_existence(&harness, Slot::new(0), harness.head_slot(), true);

    // Attempt pruning of data columns older than epoch 4, which is newer than finalization.
    let data_availability_boundary = Epoch::new(4);
    store
        .try_prune_blobs(true, data_availability_boundary)
        .unwrap();

    // Check oldest data column slot is only updated to finalization, and NOT to the DAB.
    let oldest_data_column_slot = store.get_data_info().oldest_data_slot;
    assert_eq!(oldest_data_column_slot, finalized_slot);
    check_data_column_existence(&harness, Slot::new(0), finalized_slot - 1, false);
    check_data_column_existence(&harness, finalized_slot, harness.head_slot(), true);
}

/// Check that data column pruning does not fail trying to prune across the fork boundary.
#[tokio::test]
async fn fulu_prune_data_columns_fork_boundary() {
    let mut spec = ForkName::Electra.make_genesis_spec(E::default_spec());
    let fulu_fork_epoch = Epoch::new(4);
    spec.fulu_fork_epoch = Some(fulu_fork_epoch);
    let fulu_fork_slot = fulu_fork_epoch.start_slot(E::slots_per_epoch());

    let db_path = tempdir().unwrap();
    let store = get_store_generic(&db_path, StoreConfig::default(), spec);

    if !store.get_chain_spec().is_peer_das_scheduled() {
        // No-op if PeerDAS not scheduled.
        panic!("PeerDAS not scheduled");
        //return;
    }

    let harness = get_harness(store.clone(), LOW_VALIDATOR_COUNT);

    let num_blocks = E::slots_per_epoch() * 7;

    // Finalize to epoch 5.
    harness
        .extend_chain(
            num_blocks as usize,
            BlockStrategy::OnCanonicalHead,
            AttestationStrategy::AllValidators,
        )
        .await;

    // Finalization should be at epoch 5.
    let finalized_epoch = Epoch::new(5);
    let finalized_slot = finalized_epoch.start_slot(E::slots_per_epoch());
    assert_eq!(
        harness.get_current_state().finalized_checkpoint().epoch,
        finalized_epoch
    );
    assert_eq!(store.get_split_slot(), finalized_slot);

    // The oldest data slot starts at the Deneb fork slot (genesis for this spec), and all data
    // columns should be available.
    assert_eq!(store.get_data_info().oldest_data_slot, Slot::new(0));
    check_data_column_existence(&harness, Slot::new(0), harness.head_slot(), true);

    // Attempt pruning with data availability epochs that precede the fork epoch.
    // Pre-fork blobs may be pruned, but no data columns must be pruned.
    assert!(fulu_fork_epoch < finalized_epoch);
    for data_availability_boundary in [Epoch::new(0), Epoch::new(3), fulu_fork_epoch] {
        store
            .try_prune_blobs(true, data_availability_boundary)
            .unwrap();

        // Check the oldest data slot has not advanced past the fork slot.
        assert!(store.get_data_info().oldest_data_slot <= fulu_fork_slot);
    }
    // All data columns should still be available.
    check_data_column_existence(&harness, Slot::new(0), harness.head_slot(), true);

    // Prune one epoch past the fork.
    let pruned_slot = (fulu_fork_epoch + 1).start_slot(E::slots_per_epoch());
    store.try_prune_blobs(true, fulu_fork_epoch + 1).unwrap();
    assert_eq!(store.get_data_info().oldest_data_slot, pruned_slot);
    check_data_column_existence(&harness, Slot::new(0), pruned_slot - 1, false);
    check_data_column_existence(&harness, pruned_slot, harness.head_slot(), true);
}

#[tokio::test]
async fn test_column_da_boundary() {
    let mut spec = ForkName::Electra.make_genesis_spec(E::default_spec());
    let fulu_fork_epoch = Epoch::new(4);
    spec.fulu_fork_epoch = Some(fulu_fork_epoch);
    let db_path = tempdir().unwrap();
    let store = get_store_generic(&db_path, StoreConfig::default(), spec);

    if !store.get_chain_spec().is_peer_das_scheduled() {
        // No-op if PeerDAS not scheduled.
        panic!("PeerDAS not scheduled");
    }

    let harness = get_harness(store.clone(), LOW_VALIDATOR_COUNT);

    // The column da boundary should be the fulu fork epoch
    assert_eq!(
        harness
            .chain
            .custody_context
            .column_data_availability_boundary(),
        Some(fulu_fork_epoch)
    );
}

#[tokio::test]
async fn test_earliest_custodied_data_column_epoch() {
    let spec = ForkName::Fulu.make_genesis_spec(E::default_spec());
    let db_path = tempdir().unwrap();
    let store = get_store_generic(&db_path, StoreConfig::default(), spec);
    let custody_info_epoch = Epoch::new(4);

    if !store.get_chain_spec().is_peer_das_scheduled() {
        // No-op if PeerDAS not scheduled.
        panic!("PeerDAS not scheduled");
    }

    let harness = get_harness(store.clone(), LOW_VALIDATOR_COUNT);

    // earliest custody info is set to the last slot in `custody_info_epoch`
    harness
        .chain
        .update_data_column_custody_info(Some(custody_info_epoch.end_slot(E::slots_per_epoch())));

    // earliest custodied data column epoch should be `custody_info_epoch` + 1
    assert_eq!(
        harness.chain.earliest_custodied_data_column_epoch(),
        Some(custody_info_epoch + 1)
    );

    // earliest custody info is set to the first slot in `custody_info_epoch`
    harness
        .chain
        .update_data_column_custody_info(Some(custody_info_epoch.start_slot(E::slots_per_epoch())));

    // earliest custodied data column epoch should be `custody_info_epoch`
    assert_eq!(
        harness.chain.earliest_custodied_data_column_epoch(),
        Some(custody_info_epoch)
    );
}

/// Check that blob pruning prunes data columns older than the data availability boundary with
/// margin applied.
#[tokio::test]
async fn fulu_prune_data_columns_margin1() {
    fulu_prune_data_columns_margin_test(1).await;
}

#[tokio::test]
async fn fulu_prune_data_columns_margin3() {
    fulu_prune_data_columns_margin_test(3).await;
}

#[tokio::test]
async fn fulu_prune_data_columns_margin4() {
    fulu_prune_data_columns_margin_test(4).await;
}

async fn fulu_prune_data_columns_margin_test(margin: u64) {
    let config = StoreConfig {
        blob_prune_margin_epochs: margin,
        ..StoreConfig::default()
    };
    let db_path = tempdir().unwrap();
    let store = get_store_generic(&db_path, config, test_spec::<E>());

    if !store.get_chain_spec().is_peer_das_scheduled() {
        // No-op if PeerDAS not scheduled.
        return;
    }
    // TODO(Gloas): blocks don't have blob_kzg_commitments (blobs are in the execution payload envelope).
    if store.get_chain_spec().is_gloas_scheduled() {
        return;
    }
    let Some(fulu_fork_epoch) = store.get_chain_spec().fulu_fork_epoch else {
        // No-op prior to Fulu.
        return;
    };
    let fulu_fork_slot = fulu_fork_epoch.start_slot(E::slots_per_epoch());

    let num_blocks_produced = E::slots_per_epoch() * 8;
    let harness = get_harness(store.clone(), LOW_VALIDATOR_COUNT);

    harness
        .extend_chain(
            num_blocks_produced as usize,
            BlockStrategy::OnCanonicalHead,
            AttestationStrategy::AllValidators,
        )
        .await;

    // Prior to manual pruning with an artifically low data availability boundary all blobs should
    // be stored.
    assert_eq!(store.get_data_info().oldest_data_slot, fulu_fork_slot);
    check_data_column_existence(&harness, Slot::new(1), harness.head_slot(), true);

    // Trigger blob pruning of blobs older than epoch 6 - margin (6 is the minimum, due to
    // finalization).
    let data_availability_boundary = Epoch::new(6);
    let effective_data_availability_boundary =
        data_availability_boundary - store.get_config().blob_prune_margin_epochs;
    assert!(
        effective_data_availability_boundary > 0,
        "must be > 0 because epoch 0 won't get pruned alone"
    );
    store
        .try_prune_blobs(true, data_availability_boundary)
        .unwrap();

    // Check oldest blob slot is updated accordingly and prior blobs have been deleted.
    let oldest_data_column_slot = store.get_data_info().oldest_data_slot;
    assert_eq!(
        oldest_data_column_slot,
        effective_data_availability_boundary.start_slot(E::slots_per_epoch())
    );
    check_data_column_existence(&harness, Slot::new(0), oldest_data_column_slot - 1, false);
    check_data_column_existence(&harness, oldest_data_column_slot, harness.head_slot(), true);
}

/// Check that there are data column sidecars (or not) at every slot in the range.
fn check_data_column_existence(
    harness: &TestHarness,
    start_slot: Slot,
    end_slot: Slot,
    should_exist: bool,
) {
    let mut columns_seen = 0;
    for (block_root, slot) in harness
        .chain
        .forwards_iter_block_roots_until(start_slot, end_slot)
        .unwrap()
        .map(Result::unwrap)
    {
        let fork_name = harness.spec.fork_name_at_slot::<E>(slot);
        if let Some(columns) = harness
            .chain
            .store
            .get_data_columns(&block_root, fork_name)
            .unwrap()
        {
            assert!(should_exist, "columns at slot {slot} exist but should not");
            columns_seen += columns.len();
        } else {
            // We don't actually store empty columns, so unfortunately we can't assert anything
            // meaningful here (like asserting that the column should not exist).
        }
    }
    if should_exist {
        assert_ne!(columns_seen, 0, "expected non-zero number of columns");
    }
}

#[tokio::test]
async fn prune_historic_states() {
    let num_blocks_produced = E::slots_per_epoch() * 5;
    let db_path = tempdir().unwrap();
    let store = get_store(&db_path);
    let harness = get_harness(store.clone(), LOW_VALIDATOR_COUNT);
    let genesis_state_root = harness.chain.genesis_state_root;

    let genesis_state = harness
        .chain
        .get_state(&genesis_state_root, None, CACHE_STATE_IN_TESTS)
        .unwrap()
        .unwrap();

    harness
        .extend_chain(
            num_blocks_produced as usize,
            BlockStrategy::OnCanonicalHead,
            AttestationStrategy::AllValidators,
        )
        .await;

    // Check historical states are present.
    let first_epoch_state_roots = harness
        .chain
        .forwards_iter_state_roots(Slot::new(0))
        .unwrap()
        .take(E::slots_per_epoch() as usize)
        .map(Result::unwrap)
        .collect::<Vec<_>>();
    for &(state_root, slot) in &first_epoch_state_roots {
        assert!(
            store
                .get_state(&state_root, Some(slot), CACHE_STATE_IN_TESTS)
                .unwrap()
                .is_some()
        );
    }

    store
        .prune_historic_states(genesis_state_root, &genesis_state)
        .unwrap();

    // Check that anchor info is updated.
    let anchor_info = store.get_anchor_info();
    assert_eq!(anchor_info.state_lower_limit, 0);
    assert_eq!(anchor_info.state_upper_limit, STATE_UPPER_LIMIT_NO_RETAIN);

    // Ensure all epoch 0 states other than the genesis have been pruned.
    for &(state_root, slot) in &first_epoch_state_roots {
        assert_eq!(
            store
                .get_state(&state_root, Some(slot), CACHE_STATE_IN_TESTS)
                .unwrap()
                .is_some(),
            slot == 0
        );
    }

    // Run for another two epochs.
    let additional_blocks_produced = 2 * E::slots_per_epoch();
    harness
        .extend_slots(additional_blocks_produced as usize)
        .await;

    check_finalization(&harness, num_blocks_produced + additional_blocks_produced);
    check_split_slot(&harness, store);
}

// Test the function `get_ancestor_state_root` for slots prior to the split where we only have
// sparse summaries stored.
#[tokio::test]
async fn ancestor_state_root_prior_to_split() {
    let db_path = tempdir().unwrap();

    let spec = test_spec::<E>();

    let store_config = StoreConfig {
        prune_payloads: false,
        hierarchy_config: HierarchyConfig::from_str("5,7,8").unwrap(),
        ..StoreConfig::default()
    };
    let chain_config = ChainConfig {
        archive: false,
        ..ChainConfig::default()
    };

    let store = get_store_generic(&db_path, store_config, spec);
    let harness = get_harness_generic(
        store.clone(),
        LOW_VALIDATOR_COUNT,
        chain_config,
        NodeCustodyType::Fullnode,
    );

    // Produce blocks until we have passed through two full snapshot periods. This period length is
    // determined by the hierarchy config set above.
    let num_blocks = 2 * store
        .hierarchy
        .next_snapshot_slot(Slot::new(1))
        .unwrap()
        .as_u64();

    for num_blocks_so_far in 0..num_blocks {
        harness
            .extend_chain(
                1,
                BlockStrategy::OnCanonicalHead,
                AttestationStrategy::AllValidators,
            )
            .await;
        harness.advance_slot();

        // Check that `get_ancestor_state_root` can look up the grid-aligned ancestors of every hot
        // state, even at ancestor slots prior to the split.
        let head_state = harness.get_current_state();
        assert_eq!(head_state.slot().as_u64(), num_blocks_so_far + 1);

        let split_slot = store.get_split_slot();
        let anchor_slot = store.get_anchor_info().anchor_slot;

        for state_slot in (split_slot.as_u64()..=num_blocks_so_far).map(Slot::new) {
            for ancestor_slot in store
                .hierarchy
                .closest_layer_points(state_slot, anchor_slot)
            {
                // The function currently doesn't consider a state an ancestor of itself, so this
                // does not work.
                if ancestor_slot == state_slot {
                    continue;
                }
                let ancestor_state_root = store::hot_cold_store::get_ancestor_state_root(
                    &store,
                    &head_state,
                    ancestor_slot,
                )
                .unwrap_or_else(|e| {
                    panic!(
                        "get_ancestor_state_root failed for state_slot={state_slot}, \
                         ancestor_slot={ancestor_slot}, head_slot={}. error: {e:?}",
                        head_state.slot()
                    )
                });

                // Check state root correctness.
                assert_eq!(
                    store
                        .load_hot_state_summary(&ancestor_state_root)
                        .unwrap()
                        .unwrap_or_else(|| panic!(
                            "no summary found for {ancestor_state_root:?} (slot {ancestor_slot})"
                        ))
                        .slot,
                    ancestor_slot,
                )
            }
        }
    }

    // This test only makes sense if the split is non-zero by the end.
    assert_ne!(store.get_split_slot(), 0);
}

// Test that the chain operates correctly when the split state is stored as a ReplayFrom.
#[tokio::test]
async fn replay_from_split_state() {
    let db_path = tempdir().unwrap();

    let spec = test_spec::<E>();

    let store_config = StoreConfig {
        prune_payloads: false,
        hierarchy_config: HierarchyConfig::from_str("5").unwrap(),
        ..StoreConfig::default()
    };
    let chain_config = ChainConfig {
        archive: false,
        ..ChainConfig::default()
    };

    let store = get_store_generic(&db_path, store_config.clone(), spec.clone());
    let harness = get_harness_generic(
        store.clone(),
        LOW_VALIDATOR_COUNT,
        chain_config,
        NodeCustodyType::Fullnode,
    );

    // Produce blocks until we finalize epoch 3 which will not be stored as a snapshot.
    let num_blocks = 5 * E::slots_per_epoch() as usize;

    harness
        .extend_chain(
            num_blocks,
            BlockStrategy::OnCanonicalHead,
            AttestationStrategy::AllValidators,
        )
        .await;

    let split = store.get_split_info();
    let anchor_slot = store.get_anchor_info().anchor_slot;
    assert_eq!(split.slot, 3 * E::slots_per_epoch());
    assert_eq!(anchor_slot, 0);
    assert!(
        store
            .hierarchy
            .storage_strategy(split.slot, anchor_slot)
            .unwrap()
            .is_replay_from()
    );

    // Close the database and reopen it.
    drop(store);
    drop(harness);

    let store = get_store_generic(&db_path, store_config, spec);

    // Check that the split state is still accessible.
    assert_eq!(store.get_split_slot(), split.slot);
    let state = store
        .get_hot_state(&split.state_root, false)
        .unwrap()
        .expect("split state should be present");
    assert_eq!(state.slot(), split.slot);
}

/// Test that regular nodes filter and store only custody columns when processing blocks with data columns.
#[tokio::test]
async fn test_custody_column_filtering_regular_node() {
    // Skip test if PeerDAS is not scheduled
    if !test_spec::<E>().is_peer_das_scheduled() {
        return;
    }
    // TODO(Gloas): blocks don't have blob_kzg_commitments (blobs are in the execution payload envelope).
    if test_spec::<E>().is_gloas_scheduled() {
        return;
    }

    let db_path = tempdir().unwrap();
    let store = get_store(&db_path);
    let harness = get_harness(store.clone(), LOW_VALIDATOR_COUNT);

    // Generate a block with data columns
    harness.execution_block_generator().set_min_blob_count(1);
    let current_slot = harness.get_current_slot();
    let block_root = harness
        .extend_chain(
            1,
            BlockStrategy::OnCanonicalHead,
            AttestationStrategy::AllValidators,
        )
        .await;

    // Get custody columns for this epoch - regular nodes only store a subset
    let expected_custody_columns: HashSet<_> = harness
        .chain
        .custody_context
        .custody_columns_for_epoch(Some(current_slot.epoch(E::slots_per_epoch())))
        .iter()
        .copied()
        .collect();

    // Check what actually got stored in the database
    let stored_column_indices: HashSet<_> = store
        .get_data_column_keys(block_root)
        .expect("should get stored column keys")
        .into_iter()
        .collect();

    assert_eq!(
        stored_column_indices, expected_custody_columns,
        "Regular node should only store custody columns"
    );
}

/// Test that supernodes store all data columns when processing blocks with data columns.
#[tokio::test]
async fn test_custody_column_filtering_supernode() {
    // Skip test if PeerDAS is not scheduled
    if !test_spec::<E>().is_peer_das_scheduled() {
        return;
    }
    // TODO(Gloas): blocks don't have blob_kzg_commitments (blobs are in the execution payload envelope).
    if test_spec::<E>().is_gloas_scheduled() {
        return;
    }

    let db_path = tempdir().unwrap();
    let store = get_store(&db_path);
    let harness = get_harness_import_all_data_columns(store.clone(), LOW_VALIDATOR_COUNT);

    // Generate a block with data columns
    harness.execution_block_generator().set_min_blob_count(1);
    let block_root = harness
        .extend_chain(
            1,
            BlockStrategy::OnCanonicalHead,
            AttestationStrategy::AllValidators,
        )
        .await;

    // Supernodes are expected to store all data columns
    let expected_custody_columns: HashSet<_> = (0..E::number_of_columns() as u64).collect();

    // Check what actually got stored in the database
    let stored_column_indices: HashSet<_> = store
        .get_data_column_keys(block_root)
        .expect("should get stored column keys")
        .into_iter()
        .collect();

    assert_eq!(
        stored_column_indices, expected_custody_columns,
        "Supernode should store all custody columns"
    );
}

#[tokio::test]
async fn test_missing_columns_after_cgc_change() {
    let spec = test_spec::<E>();

    let num_validators = 8;

    let num_epochs_before_increase = 4;

    let harness = BeaconChainHarness::builder(E::default())
        .spec(spec.clone().into())
        .deterministic_keypairs(num_validators)
        .fresh_ephemeral_store()
        .mock_execution_layer()
        .build();

    let state = harness.chain.head_beacon_state_cloned();

    if !state.fork_name_unchecked().fulu_enabled() {
        return;
    }

    harness.advance_slot();
    harness
        .extend_chain(
            (E::slots_per_epoch() * num_epochs_before_increase) as usize,
            BlockStrategy::OnCanonicalHead,
            AttestationStrategy::AllValidators,
        )
        .await;

    let epoch_before_increase = Epoch::new(num_epochs_before_increase);

    let missing_columns = harness
        .chain
        .get_missing_columns_for_epoch(epoch_before_increase);

    // We should have no missing columns
    assert_eq!(missing_columns.len(), 0);

    let epoch_after_increase = Epoch::new(num_epochs_before_increase + 2);

    let cgc_change_slot = epoch_before_increase.end_slot(E::slots_per_epoch());
    harness
        .chain
        .custody_context
        .register_validators(vec![(1, 32_000_000_000 * 9)], cgc_change_slot);

    harness.advance_slot();
    harness
        .extend_chain(
            (E::slots_per_epoch() * 5) as usize,
            BlockStrategy::OnCanonicalHead,
            AttestationStrategy::AllValidators,
        )
        .await;

    // We should have missing columns from before the cgc increase
    let missing_columns = harness
        .chain
        .get_missing_columns_for_epoch(epoch_before_increase);

    assert!(!missing_columns.is_empty());

    // We should have no missing columns after the cgc increase
    let missing_columns = harness
        .chain
        .get_missing_columns_for_epoch(epoch_after_increase);

    assert!(missing_columns.is_empty());
}

#[tokio::test]
async fn test_safely_backfill_data_column_custody_info() {
    let spec = test_spec::<E>();

    let num_validators = 8;

    let start_epochs = 4;

    let harness = BeaconChainHarness::builder(E::default())
        .spec(spec.clone().into())
        .deterministic_keypairs(num_validators)
        .fresh_ephemeral_store()
        .mock_execution_layer()
        .build();

    let state = harness.chain.head_beacon_state_cloned();

    if !state.fork_name_unchecked().fulu_enabled() {
        return;
    }

    harness.advance_slot();
    harness
        .extend_chain(
            (E::slots_per_epoch() * start_epochs) as usize,
            BlockStrategy::OnCanonicalHead,
            AttestationStrategy::AllValidators,
        )
        .await;

    let epoch_before_increase = Epoch::new(start_epochs);
    let effective_delay_slots = CUSTODY_CHANGE_DA_EFFECTIVE_DELAY_SECONDS
        / harness.chain.spec.get_slot_duration().as_secs();

    let cgc_change_slot = epoch_before_increase.end_slot(E::slots_per_epoch());

    harness
        .chain
        .custody_context
        .register_validators(vec![(1, 32_000_000_000 * 16)], cgc_change_slot);

    let epoch_after_increase =
        (cgc_change_slot + effective_delay_slots).epoch(E::slots_per_epoch());

    harness.advance_slot();
    harness
        .extend_chain(
            (E::slots_per_epoch() * 5) as usize,
            BlockStrategy::OnCanonicalHead,
            AttestationStrategy::AllValidators,
        )
        .await;

    let head_slot = harness.chain.head().snapshot.beacon_block.slot();

    harness
        .chain
        .update_data_column_custody_info(Some(head_slot));

    // We can only safely update custody column info 1 epoch at a time
    // Skipping an epoch should return an error
    harness
        .chain
        .safely_backfill_data_column_custody_info(head_slot.epoch(E::slots_per_epoch()) - 2)
        .unwrap_err();

    // Iterate from the head epoch back to 0 and try to backfill data column custody info
    for epoch in (0..head_slot.epoch(E::slots_per_epoch()).into()).rev() {
        // This is an epoch before the cgc change took into effect, we shouldnt be able to update
        // without performing custody backfill sync
        if epoch <= epoch_after_increase.into() {
            harness
                .chain
                .safely_backfill_data_column_custody_info(Epoch::new(epoch))
                .unwrap_err();
        } else {
            // This is an epoch after the cgc change took into effect, we should be able to update
            // as long as we iterate epoch by epoch
            harness
                .chain
                .safely_backfill_data_column_custody_info(Epoch::new(epoch))
                .unwrap();
            let earliest_available_epoch = harness
                .chain
                .earliest_custodied_data_column_epoch()
                .unwrap();
            assert_eq!(Epoch::new(epoch), earliest_available_epoch);
        }
    }
}

/// Checks that two chains are the same, for the purpose of these tests.
///
/// Several fields that are hard/impossible to check are ignored (e.g., the store).
fn assert_chains_pretty_much_the_same<T: BeaconChainTypes>(a: &BeaconChain<T>, b: &BeaconChain<T>) {
    assert_eq!(a.spec, b.spec, "spec should be equal");
    assert_eq!(a.op_pool, b.op_pool, "op_pool should be equal");
    let a_head = a.head_snapshot();
    let b_head = b.head_snapshot();
    assert_eq!(
        a_head.beacon_block_root, b_head.beacon_block_root,
        "head block roots should be equal"
    );
    assert_eq!(
        a_head.beacon_block, b_head.beacon_block,
        "head blocks should be equal"
    );
    // Drop all caches to prevent them messing with the equality check.
    let mut a_head_state = a_head.beacon_state.clone();
    a_head_state.drop_all_caches().unwrap();
    let mut b_head_state = b_head.beacon_state.clone();
    b_head_state.drop_all_caches().unwrap();
    assert_eq!(a_head_state, b_head_state, "head states should be equal");
    assert_eq!(a.heads(), b.heads(), "heads() should be equal");
    assert_eq!(
        a.genesis_block_root, b.genesis_block_root,
        "genesis_block_root should be equal"
    );

    let slot = a.slot().unwrap();
    let spec = T::EthSpec::default_spec();
    assert!(
        a.canonical_head
            .fork_choice_write_lock()
            .get_head(slot, &spec)
            .unwrap()
            .root()
            == b.canonical_head
                .fork_choice_write_lock()
                .get_head(slot, &spec)
                .unwrap()
                .root(),
        "fork_choice heads should be equal"
    );
}

/// Check that the head state's slot matches `expected_slot`.
fn check_slot(harness: &TestHarness, expected_slot: u64) {
    let state = &harness.chain.head_snapshot().beacon_state;

    assert_eq!(
        state.slot(),
        expected_slot,
        "head should be at the current slot"
    );
}

/// Check that the chain has finalized under best-case assumptions, and check the head slot.
fn check_finalization(harness: &TestHarness, expected_slot: u64) {
    let state = &harness.chain.head_snapshot().beacon_state;

    check_slot(harness, expected_slot);

    assert_eq!(
        state.current_justified_checkpoint().epoch,
        state.current_epoch() - 1,
        "the head should be justified one behind the current epoch"
    );
    assert_eq!(
        state.finalized_checkpoint().epoch,
        state.current_epoch() - 2,
        "the head should be finalized two behind the current epoch"
    );
}

// ===================== Gloas Store Tests =====================

/// Test basic Gloas block + envelope storage and retrieval.
#[tokio::test]
async fn test_gloas_block_and_envelope_storage_no_skips() {
    test_gloas_block_and_envelope_storage_generic(32, vec![], false).await
}

#[tokio::test]
async fn test_gloas_block_and_envelope_storage_some_skips() {
    test_gloas_block_and_envelope_storage_generic(32, vec![2, 4, 5, 16, 23, 24, 25], false).await
}

#[tokio::test]
async fn test_gloas_block_and_envelope_storage_no_skips_w_cache() {
    test_gloas_block_and_envelope_storage_generic(32, vec![], true).await
}

#[tokio::test]
async fn test_gloas_block_and_envelope_storage_some_skips_w_cache() {
    test_gloas_block_and_envelope_storage_generic(32, vec![2, 4, 5, 16, 23, 24, 25], true).await
}

async fn test_gloas_block_and_envelope_storage_generic(
    num_slots: u64,
    skipped_slots: Vec<u64>,
    use_state_cache: bool,
) {
    if !fork_name_from_env().is_some_and(|f| f.gloas_enabled()) {
        return;
    }

    let db_path = tempdir().unwrap();
    let store_config = if !use_state_cache {
        StoreConfig {
            state_cache_size: new_non_zero_usize(1),
            ..StoreConfig::default()
        }
    } else {
        StoreConfig::default()
    };
    let spec = test_spec::<E>();
    let store = get_store_generic(&db_path, store_config, spec);
    let harness = get_harness(store.clone(), LOW_VALIDATOR_COUNT);
    let spec = &harness.chain.spec;

    let (genesis_state, genesis_state_root) = harness.get_current_state_and_root();
    let mut state = genesis_state;

    let mut block_roots = vec![];
    let mut stored_states = vec![(Slot::new(0), genesis_state_root)];

    for i in 1..=num_slots {
        let slot = Slot::new(i);
        harness.advance_slot();

        if skipped_slots.contains(&i) {
            complete_state_advance(&mut state, None, slot, None, spec)
                .expect("should be able to advance state to slot");

            let state_root = state.canonical_root().unwrap();
            store.put_state(&state_root, &state).unwrap();
            stored_states.push((slot, state_root));
        }

        let (block_contents, envelope, mut post_block_state) =
            harness.make_block_with_envelope(state, slot).await;
        let block_root = block_contents.0.canonical_root();

        // Process the block.
        harness
            .process_block(slot, block_root, block_contents)
            .await
            .unwrap();

        let state_root = post_block_state.update_tree_hash_cache().unwrap();
        stored_states.push((slot, state_root));

        // Process the envelope.
        let envelope = envelope.expect("Gloas block should have envelope");
        harness
            .process_envelope(block_root, envelope, &post_block_state, state_root)
            .await;

        block_roots.push(block_root);
        state = post_block_state;
    }

    // Verify block storage.
    for (i, block_root) in block_roots.iter().enumerate() {
        // Block can be loaded.
        assert!(
            store.get_blinded_block(block_root).unwrap().is_some(),
            "block at slot {} should be in DB",
            i + 1
        );

        // Envelope can be loaded.
        let loaded_envelope = store.get_signed_payload_envelope(block_root).unwrap();
        assert!(
            loaded_envelope.is_some(),
            "envelope at slot {} should be in DB",
            i + 1
        );
    }

    // Verify state storage.
    // Iterate in reverse order to frustrate the cache.
    for (slot, state_root) in stored_states.into_iter().rev() {
        println!("{slot}: {state_root:?}");
        let Some(mut loaded_state) = store
            .get_state(&state_root, Some(slot), CACHE_STATE_IN_TESTS)
            .unwrap()
        else {
            panic!("missing state at slot {slot} with root {state_root:?}");
        };
        assert_eq!(loaded_state.slot(), slot);
        assert_eq!(
            loaded_state.canonical_root().unwrap(),
            state_root,
            "slot = {slot}"
        );
    }
    check_db_invariants(&harness);
}

/// Test that Gloas block replay works without envelopes.
#[tokio::test]
async fn test_gloas_block_replay_with_envelopes() {
    if !fork_name_from_env().is_some_and(|f| f.gloas_enabled()) {
        return;
    }

    let db_path = tempdir().unwrap();
    let store = get_store(&db_path);
    let harness = get_harness(store.clone(), LOW_VALIDATOR_COUNT);

    let num_blocks = 16u64;
    let genesis_state = harness.get_current_state();
    let mut state = genesis_state.clone();

    let mut last_block_root = Hash256::zero();
    let mut states = HashMap::new();

    for i in 1..=num_blocks {
        let slot = Slot::new(i);
        harness.advance_slot();

        let (block_contents, envelope, mut block_state) =
            harness.make_block_with_envelope(state, slot).await;
        let block_root = block_contents.0.canonical_root();

        harness
            .process_block(slot, block_root, block_contents)
            .await
            .unwrap();

        let state_root = block_state.update_tree_hash_cache().unwrap();
        states.insert(slot, (state_root, block_state.clone()));

        let envelope = envelope.expect("Gloas block should have envelope");
        harness
            .process_envelope(block_root, envelope, &block_state, state_root)
            .await;

        last_block_root = block_root;
        state = block_state;
    }

    let end_slot = Slot::new(num_blocks);

    // Load blocks for replay.
    let blocks = store
        .load_blocks_to_replay(Slot::new(0), end_slot, last_block_root)
        .unwrap();
    assert!(!blocks.is_empty(), "should have blocks for replay");

    // Replay blocks and verify against the expected state.
    let mut replayed = BlockReplayer::<Spec>::new(genesis_state, store.get_chain_spec())
        .no_signature_verification()
        .minimal_block_root_verification()
        .apply_blocks(blocks, None)
        .expect("should replay blocks")
        .into_state();
    replayed.apply_pending_mutations().unwrap();

    let (_, mut expected) = states.get(&end_slot).unwrap().clone();
    expected.apply_pending_mutations().unwrap();

    replayed.drop_all_caches().unwrap();
    expected.drop_all_caches().unwrap();
    assert_eq!(
        replayed, expected,
        "replayed state should match stored state"
    );
    check_db_invariants(&harness);
}

/// Test the hot state hierarchy with Full states stored as ReplayFrom.
#[tokio::test]
async fn test_gloas_hot_state_hierarchy() {
    if !fork_name_from_env().is_some_and(|f| f.gloas_enabled()) {
        return;
    }

    let db_path = tempdir().unwrap();
    let store = get_store(&db_path);
    let harness = get_harness(store.clone(), LOW_VALIDATOR_COUNT);

    // Build enough blocks to span multiple epochs. With the minimal preset (8 slots/epoch),
    // 40 slots covers 5 epochs.
    let num_blocks = E::slots_per_epoch() * 5;
    let all_validators = (0..LOW_VALIDATOR_COUNT).collect::<Vec<_>>();

    let genesis_state = harness.get_current_state();

    // Use manual block building with envelopes for the first few blocks,
    // then use the standard attested-blocks path once we've verified envelope handling.
    let mut state = genesis_state;
    let mut last_block_root = Hash256::zero();

    for i in 1..=num_blocks {
        let slot = Slot::new(i);
        harness.advance_slot();

        let (block_contents, envelope, mut block_state) =
            harness.make_block_with_envelope(state.clone(), slot).await;
        let block_root = block_contents.0.canonical_root();
        let signed_block = block_contents.0.clone();

        harness
            .process_block(slot, block_root, block_contents)
            .await
            .unwrap();

        // Attest to the current block at its own slot (same-slot attestation).
        // In Gloas, same-slot attestations have index=0 and route to Pending in
        // fork choice, correctly propagating weight through the Full path.
        let state_root = block_state.update_tree_hash_cache().unwrap();
        harness.attest_block(
            &block_state,
            state_root,
            block_root.into(),
            &signed_block,
            &all_validators,
        );

        let envelope = envelope.expect("Gloas block should have envelope");
        harness
            .process_envelope(block_root, envelope, &block_state, state_root)
            .await;

        last_block_root = block_root;
        state = block_state;
    }

    // Head should be the block at slot 40 with full payload.
    let head = harness.chain.canonical_head.cached_head();
    assert_eq!(head.head_block_root(), last_block_root);
    assert_eq!(head.head_payload_status(), PayloadStatus::Full);

    // States at all slots on the canonical chain should be retrievable.
    for slot_num in 1..=num_blocks {
        let slot = Slot::new(slot_num);
        // Get the state root from the block at this slot via the state root iterator.
        let state_root = harness.chain.state_root_at_slot(slot).unwrap().unwrap();

        let mut loaded_state = store
            .get_state(&state_root, Some(slot), CACHE_STATE_IN_TESTS)
            .unwrap()
            .unwrap_or_else(|| panic!("missing state at {slot}/{state_root:?}"));
        assert_eq!(loaded_state.canonical_root().unwrap(), state_root);
    }

    // Verify chain dump and iterators work with Gloas states.
    check_chain_dump(&harness, num_blocks + 1);
    check_iterators(&harness);
    check_db_invariants(&harness);
}

/// Check that the HotColdDB's split_slot is equal to the start slot of the last finalized epoch.
fn check_split_slot(
    harness: &TestHarness,
    store: Arc<HotColdDB<E, BeaconNodeBackend, BeaconNodeBackend>>,
) {
    let split_slot = store.get_split_slot();
    assert_eq!(
        harness
            .chain
            .head_snapshot()
            .beacon_state
            .finalized_checkpoint()
            .epoch
            .start_slot(E::slots_per_epoch()),
        split_slot
    );
    assert_ne!(split_slot, 0);
}

/// Check that all the states in a chain dump have the correct tree hash.
fn check_chain_dump(harness: &TestHarness, expected_len: u64) {
    check_chain_dump_from_slot(harness, Slot::new(0), expected_len)
}

fn check_chain_dump_from_slot(harness: &TestHarness, from_slot: Slot, expected_len: u64) {
    let mut chain_dump = harness.chain.chain_dump_from_slot(from_slot).unwrap();

    assert_eq!(chain_dump.len() as u64, expected_len);

    for checkpoint in &mut chain_dump {
        // Check that the tree hash of the stored state is as expected
        assert_eq!(
            checkpoint.beacon_state_root(),
            checkpoint.beacon_state.update_tree_hash_cache().unwrap(),
            "tree hash of stored state is incorrect"
        );

        // Check that looking up the state root with no slot hint succeeds.
        // This tests the state root -> slot mapping.
        assert_eq!(
            harness
                .chain
                .store
                .get_state(&checkpoint.beacon_state_root(), None, CACHE_STATE_IN_TESTS)
                .expect("no error")
                .expect("state exists")
                .slot(),
            checkpoint.beacon_state.slot()
        );

        // Check presence of execution payload on disk.
        if harness.chain.spec.bellatrix_fork_epoch.is_some()
            && !harness.chain.spec.is_gloas_scheduled()
        {
            assert!(
                harness
                    .chain
                    .store
                    .execution_payload_exists(&checkpoint.beacon_block_root)
                    .unwrap(),
                "incorrect payload storage for block at slot {}: {:?}",
                checkpoint.beacon_block.slot(),
                checkpoint.beacon_block_root,
            );
        }
    }

    // Check the forwards block roots iterator against the chain dump
    let chain_dump_block_roots = chain_dump
        .iter()
        .map(|checkpoint| (checkpoint.beacon_block_root, checkpoint.beacon_block.slot()))
        .collect::<Vec<_>>();

    let mut forward_block_roots = harness
        .chain
        .forwards_iter_block_roots(from_slot)
        .expect("should get iter")
        .map(Result::unwrap)
        .collect::<Vec<_>>();

    // Drop the block roots for skipped slots.
    forward_block_roots.dedup_by_key(|(block_root, _)| *block_root);

    for i in 0..std::cmp::max(chain_dump_block_roots.len(), forward_block_roots.len()) {
        assert_eq!(
            chain_dump_block_roots[i],
            forward_block_roots[i],
            "split slot is {}",
            harness.chain.store.get_split_slot()
        );
    }
}

/// Check that every state from the canonical chain is in the database, and that the
/// reverse state and block root iterators reach genesis.
fn check_iterators(harness: &TestHarness) {
    check_iterators_from_slot(harness, Slot::new(0))
}

fn check_iterators_from_slot(harness: &TestHarness, slot: Slot) {
    let mut max_slot = None;
    for (state_root, slot) in harness
        .chain
        .forwards_iter_state_roots(slot)
        .expect("should get iter")
        .map(Result::unwrap)
    {
        assert!(
            harness
                .chain
                .store
                .get_state(&state_root, Some(slot), CACHE_STATE_IN_TESTS)
                .unwrap()
                .is_some(),
            "state {:?} from canonical chain should be in DB",
            state_root
        );
        max_slot = Some(slot);
    }
    // Assert that we reached the head.
    assert_eq!(max_slot, Some(harness.head_slot()));
    // Assert that the block root iterator reaches the head.
    assert_eq!(
        harness
            .chain
            .forwards_iter_block_roots(slot)
            .expect("should get iter")
            .last()
            .map(Result::unwrap)
            .map(|(_, slot)| slot),
        Some(harness.head_slot())
    );
}

/// Test that blocks with default (pre-merge) execution payloads and non-default (post-merge)
/// execution payloads can be produced, stored, and retrieved correctly through a merge transition.
///
/// Spec (see .claude/plans/8658.md):
///   - Bellatrix at epoch 0 (genesis), genesis has default execution payload header
///   - Slots 1-9: blocks have default (zeroed) execution payloads
///   - Slot 10: first block with a non-default execution payload (merge transition block)
///   - Slots 11-32+: non-default payloads, each with parent_hash == prev payload block_hash
///   - Chain must finalize past genesis
#[tokio::test]
async fn bellatrix_produce_and_store_payloads() {
    use beacon_chain::test_utils::{
        DEFAULT_ETH1_BLOCK_HASH, HARNESS_GENESIS_TIME, InteropGenesisBuilder,
    };
    use safe_arith::SafeArith;
    use state_processing::per_block_processing::is_merge_transition_complete;
    use tree_hash::TreeHash;

    let merge_slot = 10u64;
    let total_slots = 48u64;
    let spec = ForkName::Bellatrix.make_genesis_spec(E::default_spec());

    // Build genesis state with a default (zeroed) execution payload header so that
    // is_merge_transition_complete = false at genesis.
    let keypairs = KEYPAIRS[0..LOW_VALIDATOR_COUNT].to_vec();
    let genesis_state = InteropGenesisBuilder::default()
        .set_alternating_eth1_withdrawal_credentials()
        .set_opt_execution_payload_header(None)
        .build_genesis_state(
            &keypairs,
            HARNESS_GENESIS_TIME,
            Hash256::from_slice(DEFAULT_ETH1_BLOCK_HASH),
            &spec,
        )
        .unwrap();

    assert!(
        !is_merge_transition_complete(&genesis_state),
        "genesis should NOT have merge complete"
    );

    let db_path = tempdir().unwrap();
    let store = get_store_generic(
        &db_path,
        StoreConfig {
            prune_payloads: false,
            ..StoreConfig::default()
        },
        spec.clone(),
    );

    let chain_config = ChainConfig {
        archive: true,
        ..ChainConfig::default()
    };
    let harness = TestHarness::builder(Spec::default())
        .spec(store.get_chain_spec().clone())
        .keypairs(keypairs.clone())
        .fresh_disk_store(store.clone())
        .override_store_mutator(Box::new(move |builder: BeaconChainBuilder<_>| {
            builder
                .genesis_state(genesis_state)
                .expect("should set genesis state")
        }))
        .mock_execution_layer()
        .chain_config(chain_config)
        .build();

    harness
        .mock_execution_layer
        .as_ref()
        .unwrap()
        .server
        .all_payloads_valid();

    harness.advance_slot();

    // Phase 1: slots 1 to merge_slot-1 — blocks with default execution payloads.
    let mut state = harness.get_current_state();
    for slot_num in 1..merge_slot {
        let slot = Slot::new(slot_num);
        harness.advance_slot();
        harness
            .build_and_import_block_with_payload(
                &mut state,
                slot,
                ExecutionPayloadBellatrix::default(),
            )
            .await;
        state = harness.get_current_state();
    }

    // Phase 2: slot merge_slot — the merge transition block with a real payload.
    {
        let slot = Slot::new(merge_slot);
        harness.advance_slot();

        // Advance state to compute correct timestamp and randao.
        let mut pre_state = state.clone();
        complete_state_advance(&mut pre_state, None, slot, None, &harness.spec)
            .expect("should advance state");
        pre_state
            .build_caches(&harness.spec)
            .expect("should build caches");

        let timestamp = pre_state
            .genesis_time()
            .safe_add(
                slot.as_u64()
                    .safe_mul(harness.spec.get_slot_duration().as_secs())
                    .unwrap(),
            )
            .unwrap();
        let prev_randao = *pre_state.get_randao_mix(pre_state.current_epoch()).unwrap();

        let mut transition_payload = ExecutionPayloadBellatrix {
            parent_hash: ExecutionBlockHash::zero(),
            fee_recipient: Address::repeat_byte(42),
            receipts_root: Hash256::repeat_byte(42),
            state_root: Hash256::repeat_byte(43),
            logs_bloom: vec![0; 256].try_into().unwrap(),
            prev_randao,
            block_number: 1,
            gas_limit: 30_000_000,
            gas_used: 0,
            timestamp,
            extra_data: VariableList::empty(),
            base_fee_per_gas: Uint256::from(1u64),
            block_hash: ExecutionBlockHash::zero(),
            transactions: VariableList::empty(),
        };
        transition_payload.block_hash =
            ExecutionBlockHash::from_root(transition_payload.tree_hash_root());

        // Insert the transition payload into the mock EL so subsequent blocks can chain.
        {
            let mock_el = harness.mock_execution_layer.as_ref().unwrap();
            let mut block_gen = mock_el.server.execution_block_generator();
            block_gen.insert_block_without_checks(execution_layer::test_utils::Block::PoS(
                ExecutionPayload::Bellatrix(transition_payload.clone()),
            ));
        }

        harness
            .build_and_import_block_with_payload(&mut state, slot, transition_payload)
            .await;
        state = harness.get_current_state();

        assert!(
            is_merge_transition_complete(&state),
            "merge should be complete after slot {merge_slot}"
        );
    }

    // Phase 3: slots merge_slot+1 to total_slots — use harness with attestations.
    let post_merge_slots = (total_slots - merge_slot) as usize;
    harness.extend_slots(post_merge_slots).await;

    // ---- Verification: check all blocks in the store against plan invariants ----

    let mut prev_payload_block_hash: Option<ExecutionBlockHash> = None;

    for slot_num in 1..=total_slots {
        let slot = Slot::new(slot_num);
        let block_root = harness
            .chain
            .block_root_at_slot(slot, WhenSlotSkipped::Prev)
            .unwrap()
            .unwrap_or_else(|| panic!("missing block at slot {slot_num}"));
        let block = store
            .get_blinded_block(&block_root)
            .unwrap()
            .unwrap_or_else(|| panic!("block not in store at slot {slot_num}"));
        let payload = block
            .message()
            .body()
            .execution_payload()
            .expect("bellatrix block should have execution payload");

        if slot_num < merge_slot {
            // Slots 1 to merge_slot-1: payload must be default.
            assert!(
                payload.is_default_with_empty_roots(),
                "slot {slot_num} should have default payload"
            );
        } else if slot_num == merge_slot {
            // Merge transition block: first non-default payload.
            assert!(
                !payload.is_default_with_empty_roots(),
                "slot {slot_num} (merge) should have non-default payload"
            );
            prev_payload_block_hash = Some(payload.block_hash());
        } else {
            // Post-merge: non-default payload with valid parent_hash chain.
            assert!(
                !payload.is_default_with_empty_roots(),
                "slot {slot_num} should have non-default payload"
            );
            assert_eq!(
                payload.parent_hash(),
                prev_payload_block_hash.unwrap(),
                "slot {slot_num} payload parent_hash should chain from previous payload"
            );
            prev_payload_block_hash = Some(payload.block_hash());
        }
    }

    // Verify finalization.
    let finalized_epoch = harness
        .chain
        .canonical_head
        .cached_head()
        .finalized_checkpoint()
        .epoch;
    assert!(
        finalized_epoch > 0,
        "chain should have finalized past genesis"
    );
}

fn get_finalized_epoch_boundary_blocks(
    dump: &[ChainDumpSnapshot<Spec>],
) -> HashSet<SignedBeaconBlockHash> {
    dump.iter()
        .map(|checkpoint| checkpoint.beacon_state.finalized_checkpoint().root.into())
        .collect()
}

fn get_blocks(dump: &[ChainDumpSnapshot<Spec>]) -> HashSet<SignedBeaconBlockHash> {
    dump.iter()
        .map(|checkpoint| checkpoint.beacon_block_root.into())
        .collect()
}
