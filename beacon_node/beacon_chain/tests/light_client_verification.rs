use beacon_chain::light_client_finality_update_verification::{
    Error as FinalityError, VerifiedLightClientFinalityUpdate,
};
use beacon_chain::light_client_optimistic_update_verification::{
    Error as OptimisticError, VerifiedLightClientOptimisticUpdate,
};
use beacon_chain::test_utils::{BeaconChainHarness, EphemeralHarnessType, test_spec};
use beacon_chain::{BeaconChain, WhenSlotSkipped};
use bls::Keypair;
use slot_clock::SlotClock;
use std::sync::{Arc, LazyLock};
use std::time::Duration;
use types::{Epoch, Hash256, MinimalEthSpec, Slot, SyncAggregate};

type E = MinimalEthSpec;
const VALIDATOR_COUNT: usize = 32;

static KEYPAIRS: LazyLock<Vec<Keypair>> =
    LazyLock::new(|| types::test_utils::generate_deterministic_keypairs(VALIDATOR_COUNT));

fn get_harness() -> BeaconChainHarness<EphemeralHarnessType<E>> {
    let mut spec = test_spec::<E>();
    spec.altair_fork_epoch = Some(Epoch::new(0));
    spec.bellatrix_fork_epoch = Some(Epoch::new(0));
    let harness = BeaconChainHarness::builder(MinimalEthSpec)
        .spec(Arc::new(spec))
        .keypairs(KEYPAIRS.clone())
        .fresh_ephemeral_store()
        .mock_execution_layer()
        .build();
    harness.advance_slot();
    harness
}

fn sync_aggregate_with_bits(num_bits: usize) -> SyncAggregate<E> {
    let mut sync_aggregate = SyncAggregate::empty();
    for i in 0..num_bits {
        sync_aggregate.sync_committee_bits.set(i, true).unwrap();
    }
    sync_aggregate
}

fn seen_timestamp(chain: &BeaconChain<EphemeralHarnessType<E>>, sig_slot: u64) -> Duration {
    let sig_slot = Slot::new(sig_slot);
    let start_time = chain.slot_clock.start_of(sig_slot).unwrap();
    start_time + chain.spec.get_sync_message_due::<E>(sig_slot)
}

fn block_root_at(chain: &BeaconChain<EphemeralHarnessType<E>>, slot: Slot) -> Hash256 {
    chain
        .block_root_at_slot(slot, WhenSlotSkipped::None)
        .unwrap()
        .unwrap()
}

fn recompute(
    chain: &BeaconChain<EphemeralHarnessType<E>>,
    sig_slot: u64,
    attested_slot: u64,
    bits: usize,
) {
    let attested_root = block_root_at(chain, Slot::new(attested_slot));
    chain
        .light_client_server_cache
        .recompute_and_cache_updates(
            chain.store.clone(),
            Slot::new(sig_slot),
            &attested_root,
            &sync_aggregate_with_bits(bits),
            &chain.spec,
        )
        .unwrap();
}

#[tokio::test]
async fn finality_update_gossip_ignore_rules() {
    let harness = get_harness();
    let all_validators = harness.get_all_validators();
    let initial_slots: Vec<Slot> = (1..=36).map(Slot::new).collect();
    harness
        .add_attested_blocks_at_slots(harness.get_current_state(), &initial_slots, &all_validators)
        .await;
    let chain = &harness.chain;
    let cache = &chain.light_client_server_cache;

    // 1. First finality update for finalized slot 16 without supermajority (10/32).
    recompute(chain, 33, 32, 10);
    let u1 = cache.get_latest_finality_update().unwrap();
    assert_eq!(u1.get_finalized_header_slot(), Slot::new(16));
    assert!(
        VerifiedLightClientFinalityUpdate::verify(u1, chain, seen_timestamp(chain, 33)).is_ok()
    );

    // 2. Same finalized slot (16), higher attested slot (33), still non-supermajority (21/32 < 2/3): ignore.
    recompute(chain, 34, 33, 21);
    let u2 = cache.get_latest_finality_update().unwrap();
    assert!(matches!(
        VerifiedLightClientFinalityUpdate::verify(u2, chain, seen_timestamp(chain, 34)),
        Err(FinalityError::Ignore)
    ));

    // 3. Same finalized slot (16), upgrades to supermajority (22/32 > 2/3): accept.
    recompute(chain, 35, 34, 22);
    let u3 = cache.get_latest_finality_update().unwrap();
    assert!(
        VerifiedLightClientFinalityUpdate::verify(u3, chain, seen_timestamp(chain, 35)).is_ok()
    );

    // 4. Same finalized slot (16), another supermajority (25/32) at higher attested slot: ignore.
    recompute(chain, 36, 35, 25);
    let u4 = cache.get_latest_finality_update().unwrap();
    assert!(matches!(
        VerifiedLightClientFinalityUpdate::verify(u4, chain, seen_timestamp(chain, 36)),
        Err(FinalityError::Ignore)
    ));

    // 5. Higher finalized slot (24 > 16): accept even without supermajority.
    let next_slots: Vec<Slot> = (37..=42).map(Slot::new).collect();
    harness
        .add_attested_blocks_at_slots(harness.get_current_state(), &next_slots, &all_validators)
        .await;
    recompute(chain, 42, 41, 10);
    let u5 = cache.get_latest_finality_update().unwrap();
    assert_eq!(u5.get_finalized_header_slot(), Slot::new(24));
    assert!(
        VerifiedLightClientFinalityUpdate::verify(u5, chain, seen_timestamp(chain, 42)).is_ok()
    );
}

#[tokio::test]
async fn finality_update_ignores_lower_finalized_slot_with_higher_attested_slot() {
    let harness_high = get_harness();
    let all_validators = harness_high.get_all_validators();
    let slots_41: Vec<Slot> = (1..=41).map(Slot::new).collect();
    harness_high
        .add_attested_blocks_at_slots(harness_high.get_current_state(), &slots_41, &all_validators)
        .await;
    recompute(&harness_high.chain, 41, 40, 25);
    let u_high_fin = harness_high
        .chain
        .light_client_server_cache
        .get_latest_finality_update()
        .unwrap();
    assert_eq!(u_high_fin.get_finalized_header_slot(), Slot::new(24));
    assert_eq!(u_high_fin.get_attested_header_slot(), Slot::new(40));

    let harness_low = get_harness();
    let attested_slots: Vec<Slot> = (1..=36).map(Slot::new).collect();
    harness_low
        .add_attested_blocks_at_slots(
            harness_low.get_current_state(),
            &attested_slots,
            &all_validators,
        )
        .await;
    let unattested_slots: Vec<Slot> = (37..=42).map(Slot::new).collect();
    harness_low
        .add_attested_blocks_at_slots(harness_low.get_current_state(), &unattested_slots, &[])
        .await;
    recompute(&harness_low.chain, 42, 41, 25);
    let u_low_fin = harness_low
        .chain
        .light_client_server_cache
        .get_latest_finality_update()
        .unwrap();
    assert_eq!(u_low_fin.get_finalized_header_slot(), Slot::new(16));
    assert_eq!(u_low_fin.get_attested_header_slot(), Slot::new(41));

    harness_low
        .chain
        .light_client_server_cache
        .set_latest_broadcasted_finality_update(u_high_fin);
    assert!(matches!(
        VerifiedLightClientFinalityUpdate::verify(
            u_low_fin,
            &harness_low.chain,
            seen_timestamp(&harness_low.chain, 42),
        ),
        Err(FinalityError::Ignore)
    ));
}

#[tokio::test]
async fn optimistic_update_gossip_ignore_rules() {
    let harness = get_harness();
    let all_validators = harness.get_all_validators();
    let slots: Vec<Slot> = (1..=10).map(Slot::new).collect();
    harness
        .add_attested_blocks_at_slots(harness.get_current_state(), &slots, &all_validators)
        .await;
    let chain = &harness.chain;
    let cache = &chain.light_client_server_cache;

    // 1. First optimistic update for attested slot 9 at signature slot 10.
    recompute(chain, 10, 9, 10);
    let o1 = cache.get_latest_optimistic_update().unwrap();
    let o1_clone = o1.clone();
    assert_eq!(o1.get_slot(), Slot::new(9));
    assert!(
        VerifiedLightClientOptimisticUpdate::verify(o1, chain, seen_timestamp(chain, 10)).is_ok()
    );

    // 2. Same attested slot (9) at later signature slot (11): ignore.
    recompute(chain, 11, 9, 20);
    let o2 = cache.get_latest_optimistic_update().unwrap();
    assert!(matches!(
        VerifiedLightClientOptimisticUpdate::verify(o2, chain, seen_timestamp(chain, 11)),
        Err(OptimisticError::Ignore)
    ));

    // 3. Higher attested slot (10 > 9): accept.
    harness
        .add_attested_blocks_at_slots(
            harness.get_current_state(),
            &[Slot::new(11)],
            &all_validators,
        )
        .await;
    recompute(chain, 11, 10, 12);
    let o3 = cache.get_latest_optimistic_update().unwrap();
    assert_eq!(o3.get_slot(), Slot::new(10));
    assert!(
        VerifiedLightClientOptimisticUpdate::verify(o3, chain, seen_timestamp(chain, 11)).is_ok()
    );

    // 4. Strictly lower attested slot (9 < 10): ignore.
    assert!(matches!(
        VerifiedLightClientOptimisticUpdate::verify(o1_clone, chain, seen_timestamp(chain, 11)),
        Err(OptimisticError::Ignore)
    ));
}

#[tokio::test]
async fn should_broadcast_latest_finality_update_respects_forwarding_rules() {
    let harness = get_harness();
    let all_validators = harness.get_all_validators();
    let initial_slots: Vec<Slot> = (1..=36).map(Slot::new).collect();
    harness
        .add_attested_blocks_at_slots(harness.get_current_state(), &initial_slots, &all_validators)
        .await;
    let chain = &harness.chain;
    let cache = &chain.light_client_server_cache;

    recompute(chain, 33, 32, 10);
    let u1 = cache.should_broadcast_latest_finality_update().unwrap();
    assert_eq!(u1.get_finalized_header_slot(), Slot::new(16));
    assert!(cache.should_broadcast_latest_finality_update().is_none());

    // Another non-supermajority update for the same finalized slot must not broadcast or overwrite.
    recompute(chain, 34, 33, 21);
    assert!(cache.should_broadcast_latest_finality_update().is_none());
    assert_eq!(
        cache.get_latest_broadcasted_finality_update(),
        Some(u1.clone())
    );

    // Supermajority upgrade for the same finalized slot must broadcast and update cache.
    recompute(chain, 35, 34, 22);
    let u3 = cache.should_broadcast_latest_finality_update().unwrap();
    assert!(u3.sync_aggregate().has_supermajority());

    // Weak or duplicate updates must neither broadcast nor downgrade the recorded supermajority.
    recompute(chain, 36, 35, 10);
    assert!(cache.should_broadcast_latest_finality_update().is_none());
    assert!(!cache.try_record_broadcasted_finality_update(&u1));
    assert_eq!(cache.get_latest_broadcasted_finality_update(), Some(u3));
}

#[tokio::test]
async fn should_broadcast_latest_optimistic_update_respects_forwarding_rules() {
    let harness = get_harness();
    let all_validators = harness.get_all_validators();
    let slots: Vec<Slot> = (1..=10).map(Slot::new).collect();
    harness
        .add_attested_blocks_at_slots(harness.get_current_state(), &slots, &all_validators)
        .await;
    let chain = &harness.chain;
    let cache = &chain.light_client_server_cache;

    recompute(chain, 10, 9, 10);
    let o1 = cache.should_broadcast_latest_optimistic_update().unwrap();
    assert_eq!(o1.get_slot(), Slot::new(9));
    assert!(cache.should_broadcast_latest_optimistic_update().is_none());

    // Same attested slot with a new signature slot must not re-broadcast or overwrite.
    recompute(chain, 11, 9, 20);
    assert!(cache.should_broadcast_latest_optimistic_update().is_none());
    assert_eq!(
        cache.get_latest_broadcasted_optimistic_update(),
        Some(o1.clone())
    );

    // Higher attested slot broadcasts, and older updates cannot overwrite it.
    recompute(chain, 11, 10, 12);
    let o3 = cache.should_broadcast_latest_optimistic_update().unwrap();
    assert_eq!(o3.get_slot(), Slot::new(10));
    assert!(!cache.try_record_broadcasted_optimistic_update(&o1));
    assert_eq!(cache.get_latest_broadcasted_optimistic_update(), Some(o3));
}
