use super::*;
use crate::test_utils::BeaconChainHarness;
use state_processing::per_epoch_processing::builder_projection::project_builder_to_next_epoch;
use state_processing::state_advance::complete_state_advance;
use types::BuilderPendingPayment;

struct Fixture {
    harness: BeaconChainHarness<T>,
    bid: SignedExecutionPayloadBid<E>,
}

fn gloas_enabled() -> bool {
    fork_name_from_env().is_some_and(|fork| fork.gloas_enabled())
}

impl Fixture {
    /// Build a chain ending at the last slot of epoch 3. The transition into epoch 4 finalizes
    /// epoch 2, activating the genesis builders.
    async fn new(bid_offset: u64, cache_advanced_state: bool) -> Self {
        let harness = BeaconChainHarness::builder(E::default())
            .spec(Arc::new(test_spec::<E>()))
            .deterministic_keypairs(NUM_VALIDATORS)
            .genesis_builders(vec![0, 1], 32_000_000_000)
            .fresh_ephemeral_store()
            .mock_execution_layer()
            .build();
        let epoch_start = Slot::new(E::slots_per_epoch() * 4);
        Box::pin(harness.extend_to_slot(epoch_start - 1)).await;

        let chain = &harness.chain;
        let spec = &harness.spec;
        let bid_slot = epoch_start + bid_offset;
        let head = chain.canonical_head.cached_head();
        let head_state = &head.snapshot.beacon_state;
        let mut advanced = head_state.clone();
        complete_state_advance(&mut advanced, None, bid_slot, None, spec).unwrap();

        assert!(!head_state.is_active_builder(0, spec).unwrap());
        assert!(advanced.is_active_builder(0, spec).unwrap());

        if cache_advanced_state {
            let state_root = advanced.update_tree_hash_cache().unwrap();
            chain.store.put_state(&state_root, &advanced).unwrap();
        }
        let cached = chain
            .store
            .get_advanced_hot_state_from_cache(head.head_block_root(), bid_slot);
        let has_advanced = cached
            .as_ref()
            .is_some_and(|(_, state)| state.current_epoch() == advanced.current_epoch());
        assert_eq!(has_advanced, cache_advanced_state);

        let now =
            chain.slot_clock.start_of(bid_slot - 1).unwrap() + spec.get_payload_attestation_due();
        chain.slot_clock.set_current_time(now);

        let bid = harness.make_signed_gossip_bid(
            head_state,
            bid_slot,
            head.head_payload_status(),
            0,
            100,
        );
        chain
            .observed_execution_payloads
            .insert(bid.message.parent_block_hash, bid.message.gas_limit);

        Self::submit_preferences(&harness, &bid);
        Self { harness, bid }
    }

    fn verify(&self, bid: SignedExecutionPayloadBid<E>) -> Result<(), PayloadBidError> {
        self.harness
            .chain
            .verify_payload_bid_for_gossip(Arc::new(bid))
            .map(|_| ())
    }

    fn state(&self) -> BeaconState<E> {
        self.harness
            .chain
            .canonical_head
            .cached_head()
            .snapshot
            .beacon_state
            .clone()
    }

    fn submit_preferences(harness: &BeaconChainHarness<T>, bid: &SignedExecutionPayloadBid<E>) {
        let chain = &harness.chain;
        let spec = &harness.spec;
        let head = chain.canonical_head.cached_head();
        let head_state = &head.snapshot.beacon_state;
        let bid_slot = bid.message.slot;
        let mut advanced = head_state.clone();
        complete_state_advance(&mut advanced, None, bid_slot, None, spec).unwrap();

        let epoch = bid_slot.epoch(E::slots_per_epoch());
        let proposer = advanced.get_beacon_proposer_index(bid_slot, spec).unwrap();
        let dependent_root = head_state
            .proposer_shuffling_decision_root_at_epoch(epoch, head.head_block_root(), spec)
            .unwrap();
        let mut preferences = (*make_signed_preferences(
            bid_slot,
            proposer as u64,
            bid.message.fee_recipient,
            bid.message.gas_limit,
            dependent_root,
        ))
        .clone();
        let domain = spec.get_domain(
            epoch,
            Domain::ProposerPreferences,
            &spec.fork_at_epoch(epoch),
            advanced.genesis_validators_root(),
        );
        preferences.signature = harness.validator_keypairs[proposer]
            .sk
            .sign(preferences.message.signing_root(domain));
        chain
            .verify_proposer_preferences_for_gossip(Arc::new(preferences))
            .unwrap();
    }

    fn verify_with_state(
        &self,
        state: &BeaconState<E>,
        bid: &ExecutionPayloadBid<E>,
    ) -> Result<(), PayloadBidError> {
        let chain = &self.harness.chain;
        let spec = &self.harness.spec;
        let builder_pubkey = state.get_builder(bid.builder_index).unwrap().pubkey;
        let keypair = self
            .harness
            .validator_keypairs
            .iter()
            .find(|keypair| PublicKeyBytes::from(&keypair.pk) == builder_pubkey)
            .unwrap();
        let epoch = bid.slot.epoch(E::slots_per_epoch());
        let domain = spec.get_domain(
            epoch,
            Domain::BeaconBuilder,
            &spec.fork_at_epoch(epoch),
            state.genesis_validators_root(),
        );
        let signed = SignedExecutionPayloadBid {
            message: bid.clone(),
            signature: keypair.sk.sign(bid.signing_root(domain)),
        };

        let original = self.state();
        chain
            .canonical_head
            .testing_set_cached_head_state(state.clone());
        let result = self.verify(signed);
        chain.canonical_head.testing_set_cached_head_state(original);
        result
    }

    fn cache_advanced(&self, state: &BeaconState<E>, slot: Slot) {
        let mut advanced = state.clone();
        complete_state_advance(&mut advanced, None, slot, None, &self.harness.spec).unwrap();
        let root = advanced.update_tree_hash_cache().unwrap();
        self.harness
            .chain
            .store
            .put_state(&root, &advanced)
            .unwrap();
    }
}

fn edit_builder(state: &mut BeaconState<E>, edit: impl FnOnce(&mut types::Builder)) {
    edit(state.builders_mut().unwrap().get_mut(0).unwrap());
}

fn clear_progressive_cache(state: &mut BeaconState<E>) {
    *state.progressive_balances_cache_mut() = Default::default();
}

#[tokio::test]
async fn accepts_builder_activated_by_epoch_transition() {
    if !gloas_enabled() {
        return;
    }
    let fixture = Fixture::new(0, false).await;
    let state = fixture.state();
    assert!(project_builder_to_next_epoch(&state, 0, &fixture.harness.spec).is_ok());
    fixture.verify(fixture.bid.clone()).unwrap();
}

#[tokio::test]
async fn accepts_builder_activated_with_cached_advanced_state() {
    if !gloas_enabled() {
        return;
    }
    let fixture = Fixture::new(0, true).await;
    let mut state = fixture.state();
    clear_progressive_cache(&mut state);
    assert!(project_builder_to_next_epoch(&state, 0, &fixture.harness.spec).is_err());
    fixture
        .harness
        .chain
        .canonical_head
        .testing_set_cached_head_state(state);
    fixture.verify(fixture.bid.clone()).unwrap();
}

#[tokio::test]
async fn accepts_builder_activated_after_missed_epoch_start() {
    if !gloas_enabled() {
        return;
    }
    let fixture = Fixture::new(1, false).await;
    fixture.verify(fixture.bid.clone()).unwrap();
}

#[tokio::test]
async fn rejects_invalid_builders_across_epoch_transition() {
    if !gloas_enabled() {
        return;
    }
    let fixture = Fixture::new(0, false).await;

    let mut unknown = fixture.bid.clone();
    unknown.message.builder_index = 99;
    assert!(matches!(
        fixture.verify(unknown),
        Err(PayloadBidError::InvalidBuilder { builder_index: 99 })
    ));

    let mut bad_signature = fixture.bid.clone();
    bad_signature.signature = Signature::empty();
    assert!(matches!(
        fixture.verify(bad_signature),
        Err(PayloadBidError::BadSignature)
    ));

    let mut exited = fixture.state();
    edit_builder(&mut exited, |builder| {
        builder.withdrawable_epoch = Epoch::new(10)
    });
    assert!(matches!(
        fixture.verify_with_state(&exited, &fixture.bid.message),
        Err(PayloadBidError::InvalidBuilder { builder_index: 0 })
    ));

    let mut wrong_version = fixture.state();
    edit_builder(&mut wrong_version, |builder| {
        builder.version = PAYLOAD_BUILDER_VERSION + 1
    });
    assert!(matches!(
        fixture.verify_with_state(&wrong_version, &fixture.bid.message),
        Err(PayloadBidError::InvalidBuilderVersion {
            builder_index: 0,
            ..
        })
    ));

    // The transition into epoch 4 finalizes epoch 2. A builder is active only if its deposit
    // epoch is strictly before the finalized epoch.
    let mut inactive = fixture.state();
    edit_builder(&mut inactive, |builder| {
        builder.deposit_epoch = Epoch::new(2)
    });
    assert!(matches!(
        fixture.verify_with_state(&inactive, &fixture.bid.message),
        Err(PayloadBidError::InvalidBuilder { builder_index: 0 })
    ));

    fixture.verify(fixture.bid.clone()).unwrap();
}

#[tokio::test]
async fn builder_projection_matches_advanced_state() {
    if !gloas_enabled() {
        return;
    }
    let fixture = Fixture::new(0, false).await;
    let spec = &fixture.harness.spec;
    let mut state = fixture.state();
    let slots_per_epoch = E::slots_per_epoch() as usize;
    let quorum = state.get_total_active_balance().unwrap() / E::slots_per_epoch()
        * spec.builder_payment_threshold_numerator
        / spec.builder_payment_threshold_denominator;
    assert!(quorum > 0);

    for index in 0..2 * slots_per_epoch {
        *state
            .builder_pending_payments_mut()
            .unwrap()
            .get_mut(index)
            .unwrap() = BuilderPendingPayment::default();
    }

    let payments = [
        (0, 0, quorum - 1, 1_000_000_000),
        (1, 0, quorum, 2_000_000_000),
        (slots_per_epoch - 1, 0, quorum + 1, 3_000_000_000),
        (slots_per_epoch, 0, 0, 4_000_000_000),
        (2 * slots_per_epoch - 1, 0, quorum + 1, 5_000_000_000),
        (2, 1, quorum - 1, 6_000_000_000),
        (3, 1, quorum, 7_000_000_000),
    ];
    for (index, builder_index, weight, amount) in payments {
        *state
            .builder_pending_payments_mut()
            .unwrap()
            .get_mut(index)
            .unwrap() = BuilderPendingPayment {
            weight,
            withdrawal: BuilderPendingWithdrawal {
                fee_recipient: Address::ZERO,
                amount,
                builder_index,
            },
            proposer_index: 0,
        };
    }
    for (builder_index, amount) in [(0, 500_000_000), (1, 700_000_000)] {
        state
            .builder_pending_withdrawals_mut()
            .unwrap()
            .push(BuilderPendingWithdrawal {
                fee_recipient: Address::ZERO,
                amount,
                builder_index,
            })
            .unwrap();
    }

    let mut original = state.clone();
    let original_root = original.update_tree_hash_cache().unwrap();
    let mut advanced = state.clone();
    complete_state_advance(&mut advanced, None, fixture.bid.message.slot, None, spec).unwrap();

    for (builder_index, expected_pending) in [(0, 14_500_000_000), (1, 7_700_000_000)] {
        let projection = project_builder_to_next_epoch(&state, builder_index, spec).unwrap();
        assert_eq!(
            projection.finalized_epoch,
            advanced.finalized_checkpoint().epoch
        );
        assert_eq!(projection.pending_balance, expected_pending);
        assert_eq!(
            projection.pending_balance,
            advanced
                .get_pending_balance_to_withdraw_for_builder(builder_index)
                .unwrap()
        );
        assert_eq!(
            state
                .get_builder_bid_limit_with_pending_balance(
                    builder_index,
                    projection.pending_balance
                )
                .unwrap(),
            advanced.get_builder_bid_limit(builder_index).unwrap()
        );
        for amount in [0, 17_000_000_000, 17_500_000_000, 32_000_000_000] {
            assert_eq!(
                state
                    .can_builder_cover_bid_with_pending_balance(
                        builder_index,
                        amount,
                        projection.pending_balance,
                        spec
                    )
                    .unwrap(),
                advanced
                    .can_builder_cover_bid(builder_index, amount, spec)
                    .unwrap()
            );
        }
    }
    assert_eq!(
        state.update_tree_hash_cache().unwrap(),
        original_root,
        "projection must leave the state unchanged"
    );

    // Discarding the payment below quorum frees enough balance to cover this bid.
    let mut bid = fixture.bid.message.clone();
    let balance = state.get_builder(0).unwrap().balance;
    let available = balance - spec.min_deposit_amount - 14_500_000_000;
    bid.value = available;
    assert!(!state.can_builder_cover_bid(0, bid.value, spec).unwrap());
    fixture.verify_with_state(&state, &bid).unwrap();

    bid.value = available + 1;
    assert!(matches!(
        fixture.verify_with_state(&state, &bid),
        Err(PayloadBidError::BuilderCantCoverBid { .. })
    ));
}

#[tokio::test]
async fn projected_bid_limit_uses_released_payments() {
    if !gloas_enabled() {
        return;
    }
    let fixture = Fixture::new(0, false).await;
    let mut state = fixture.state();
    let balance = state.get_builder(0).unwrap().balance;
    // Leave one ETH available. The next epoch transition discards this payment because its
    // weight is below quorum.
    let current_pending = state
        .get_pending_balance_to_withdraw_for_builder(0)
        .unwrap();
    *state
        .builder_pending_payments_mut()
        .unwrap()
        .get_mut(0)
        .unwrap() = BuilderPendingPayment {
        weight: 0,
        withdrawal: BuilderPendingWithdrawal {
            fee_recipient: Address::ZERO,
            amount: balance - current_pending - 1_000_000_000,
            builder_index: 0,
        },
        proposer_index: 0,
    };
    assert_eq!(state.get_builder_bid_limit(0).unwrap(), 1);

    let chain = &fixture.harness.chain;
    let mut zero_bid = fixture.bid.clone();
    zero_bid.message.value = 0;
    chain
        .gossip_verified_payload_bid_cache
        .observe_bid(GossipVerifiedPayloadBid {
            signed_bid: Arc::new(zero_bid.clone()),
        });

    let mut missing_cache = state.clone();
    clear_progressive_cache(&mut missing_cache);
    assert!(matches!(
        fixture.verify_with_state(&missing_cache, &fixture.bid.message),
        Err(PayloadBidError::BuilderStateUnavailable { .. })
    ));

    let mut next_bid = zero_bid.message.clone();
    next_bid.value = 100;
    fixture.verify_with_state(&state, &next_bid).unwrap();

    let mut advanced = state.clone();
    complete_state_advance(
        &mut advanced,
        None,
        fixture.bid.message.slot,
        None,
        &fixture.harness.spec,
    )
    .unwrap();
    let limit = advanced.get_builder_bid_limit(0).unwrap();
    for _ in 2..limit {
        chain
            .gossip_verified_payload_bid_cache
            .observe_bid(GossipVerifiedPayloadBid {
                signed_bid: Arc::new(zero_bid.clone()),
            });
    }
    next_bid.value = 200;
    assert!(matches!(
        fixture.verify_with_state(&state, &next_bid),
        Err(PayloadBidError::BuilderBidLimitReached { limit: reached, .. }) if reached == limit
    ));
}

#[tokio::test]
async fn fallback_when_projection_caches_are_missing() {
    if !gloas_enabled() {
        return;
    }
    let fixture = Fixture::new(0, false).await;
    let spec = &fixture.harness.spec;

    let mut missing = fixture.state();
    clear_progressive_cache(&mut missing);

    let mut stale = fixture.state();
    stale
        .progressive_balances_cache_mut()
        .on_epoch_transition(spec)
        .unwrap();

    let mut bid = fixture.bid.message.clone();
    for state in [&missing, &stale] {
        assert!(project_builder_to_next_epoch(state, 0, spec).is_err());
        assert!(matches!(
            fixture.verify_with_state(state, &bid),
            Err(PayloadBidError::BuilderStateUnavailable { builder_index: 0 })
        ));

        let mut active = state.clone();
        active.finalized_checkpoint_mut().epoch = Epoch::new(1);
        fixture.verify_with_state(&active, &bid).unwrap();
        bid.value += 1;

        let mut exited = state.clone();
        edit_builder(&mut exited, |builder| {
            builder.withdrawable_epoch = Epoch::new(10)
        });
        assert!(matches!(
            fixture.verify_with_state(&exited, &bid),
            Err(PayloadBidError::InvalidBuilder { .. })
        ));

        let mut inactive = state.clone();
        edit_builder(&mut inactive, |builder| {
            builder.deposit_epoch = Epoch::new(2)
        });
        assert!(matches!(
            fixture.verify_with_state(&inactive, &bid),
            Err(PayloadBidError::InvalidBuilder { .. })
        ));
    }

    fixture.cache_advanced(&fixture.state(), fixture.bid.message.slot);
    for state in [&missing, &stale] {
        fixture.verify_with_state(state, &bid).unwrap();
        bid.value += 1;
    }
}

#[tokio::test]
async fn fallback_for_bid_more_than_one_epoch_ahead() {
    if !gloas_enabled() {
        return;
    }
    let fixture = Fixture::new(0, false).await;
    let state = fixture.state();
    let harness = &fixture.harness;
    let chain = &harness.chain;
    let bid_slot = fixture.bid.message.slot + 2 * E::slots_per_epoch();
    let now = chain.slot_clock.start_of(bid_slot - 1).unwrap()
        + harness.spec.get_payload_attestation_due();
    chain.slot_clock.set_current_time(now);

    let head = chain.canonical_head.cached_head();
    let signed =
        harness.make_signed_gossip_bid(&state, bid_slot, head.head_payload_status(), 0, 100);
    chain
        .observed_execution_payloads
        .insert(signed.message.parent_block_hash, signed.message.gas_limit);
    Fixture::submit_preferences(harness, &signed);
    let mut bid = signed.message;

    assert!(matches!(
        fixture.verify_with_state(&state, &bid),
        Err(PayloadBidError::BuilderStateUnavailable { builder_index: 0 })
    ));

    let mut active = state.clone();
    active.finalized_checkpoint_mut().epoch = Epoch::new(1);
    fixture.verify_with_state(&active, &bid).unwrap();
    bid.value += 1;

    let mut exited = state.clone();
    edit_builder(&mut exited, |builder| {
        builder.withdrawable_epoch = Epoch::new(10)
    });
    assert!(matches!(
        fixture.verify_with_state(&exited, &bid),
        Err(PayloadBidError::InvalidBuilder { .. })
    ));

    fixture.cache_advanced(&state, fixture.bid.message.slot);
    assert!(matches!(
        fixture.verify_with_state(&state, &bid),
        Err(PayloadBidError::BuilderStateUnavailable { builder_index: 0 })
    ));

    fixture.cache_advanced(&state, bid.slot - E::slots_per_epoch());
    fixture.verify_with_state(&state, &bid).unwrap();
    bid.value += 1;

    fixture.cache_advanced(&state, bid.slot);
    fixture.verify_with_state(&state, &bid).unwrap();
}
