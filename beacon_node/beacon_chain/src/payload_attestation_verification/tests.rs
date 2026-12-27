use std::sync::Arc;
use std::time::Duration;

use bls::Signature;
use slot_clock::{SlotClock, TestingSlotClock};
use types::{
    Domain, Epoch, EthSpec, ForkName, Hash256, PayloadAttestationData, PayloadAttestationMessage,
    SignedRoot, Slot, Spec,
};

use crate::{
    payload_attestation_verification::{
        Error as PayloadAttestationError,
        gossip_verified_payload_attestation::{
            GossipVerificationContext, VerifiedPayloadAttestationMessage,
        },
    },
    shuffling_cache::{BlockShufflingIds, CachedPTCs, ShufflingCache},
    test_utils::{
        BeaconChainHarness, EphemeralHarnessType, MakePayloadAttestationOptions,
        PayloadAttestationVote, fork_name_from_env, test_spec,
    },
};

type E = Spec;
type T = EphemeralHarnessType<E>;

const NUM_VALIDATORS: usize = 64;

struct TestContext {
    harness: BeaconChainHarness<T>,
    genesis_block_root: Hash256,
}

impl TestContext {
    fn new() -> Self {
        Self::with_validator_count(NUM_VALIDATORS)
    }

    fn with_validator_count(num_validators: usize) -> Self {
        let spec = Arc::new(test_spec::<E>());
        let slot_clock = TestingSlotClock::new(
            Slot::new(0),
            Duration::from_secs(0),
            spec.get_slot_duration(),
        );
        let harness = BeaconChainHarness::builder(E::default())
            .spec(spec)
            .deterministic_keypairs(num_validators)
            .fresh_ephemeral_store()
            .mock_execution_layer()
            .testing_slot_clock(slot_clock)
            .build();

        // Advance past genesis so `now_with_past_tolerance` doesn't underflow.
        harness
            .chain
            .slot_clock
            .set_current_time(harness.spec.get_slot_duration());
        let genesis_block_root = harness.chain.genesis_block_root;

        Self {
            harness,
            genesis_block_root,
        }
    }

    fn gossip_ctx(&self) -> GossipVerificationContext<'_, T> {
        self.harness.chain.payload_attestation_gossip_context()
    }

    fn ptc_members(&self, slot: Slot) -> Vec<usize> {
        let head = self.harness.chain.canonical_head.cached_head();
        let state = &head.snapshot.beacon_state;
        let ptc = state
            .get_ptc(slot, &self.harness.spec)
            .expect("should get PTC");
        ptc.0.to_vec()
    }

    fn sign_payload_attestation(
        &self,
        data: PayloadAttestationData,
        validator_index: u64,
    ) -> PayloadAttestationMessage {
        let head = self.harness.chain.canonical_head.cached_head();
        let state = &head.snapshot.beacon_state;
        let domain = self.harness.spec.get_domain(
            data.slot.epoch(E::slots_per_epoch()),
            Domain::PTCAttester,
            &state.fork(),
            state.genesis_validators_root(),
        );
        let message = data.signing_root(domain);
        let signature = self.harness.validator_keypairs[validator_index as usize]
            .sk
            .sign(message);
        PayloadAttestationMessage {
            validator_index,
            data,
            signature,
        }
    }
}

fn make_payload_attestation(
    slot: Slot,
    validator_index: u64,
    beacon_block_root: Hash256,
) -> PayloadAttestationMessage {
    PayloadAttestationMessage {
        validator_index,
        data: PayloadAttestationData {
            beacon_block_root,
            slot,
            payload_present: true,
            blob_data_available: true,
        },
        signature: Signature::empty(),
    }
}

#[test]
fn future_slot() {
    if !fork_name_from_env().is_some_and(|f| f.gloas_enabled()) {
        return;
    }
    let ctx = TestContext::new();
    let gossip = ctx.gossip_ctx();

    let future_slot = Slot::new(5);
    let msg = make_payload_attestation(future_slot, 0, ctx.genesis_block_root);
    let result = VerifiedPayloadAttestationMessage::new(msg, &gossip);
    assert!(matches!(
        result,
        Err(PayloadAttestationError::FutureSlot { .. })
    ));
}

#[test]
fn past_slot() {
    if !fork_name_from_env().is_some_and(|f| f.gloas_enabled()) {
        return;
    }
    let ctx = TestContext::new();
    ctx.harness.chain.slot_clock.set_slot(5);
    let gossip = ctx.gossip_ctx();

    let msg = make_payload_attestation(Slot::new(0), 0, ctx.genesis_block_root);
    let result = VerifiedPayloadAttestationMessage::new(msg, &gossip);
    assert!(matches!(
        result,
        Err(PayloadAttestationError::PastSlot { .. })
    ));
}

#[test]
fn unknown_head_block() {
    if !fork_name_from_env().is_some_and(|f| f.gloas_enabled()) {
        return;
    }
    let ctx = TestContext::new();
    let gossip = ctx.gossip_ctx();

    let unknown_root = Hash256::repeat_byte(0xff);
    let msg = make_payload_attestation(Slot::new(1), 0, unknown_root);
    let result = VerifiedPayloadAttestationMessage::new(msg, &gossip);
    assert!(
        matches!(
            result,
            Err(PayloadAttestationError::UnknownHeadBlock { .. })
        ),
        "expected UnknownHeadBlock, got: {:?}",
        result
    );
}

#[test]
fn block_not_at_slot() {
    if !fork_name_from_env().is_some_and(|f| f.gloas_enabled()) {
        return;
    }
    let ctx = TestContext::new();
    let gossip = ctx.gossip_ctx();

    // The genesis block is at slot 0, but the message claims slot 1. A PTC member assigned to an
    // empty slot must not attest, so this must be ignored (per consensus-specs #5281).
    let msg = make_payload_attestation(Slot::new(1), 0, ctx.genesis_block_root);
    let result = VerifiedPayloadAttestationMessage::new(msg, &gossip);
    assert!(
        matches!(result, Err(PayloadAttestationError::BlockNotAtSlot { .. })),
        "expected BlockNotAtSlot, got: {:?}",
        result
    );
}

#[test]
fn not_in_ptc() {
    if !fork_name_from_env().is_some_and(|f| f.gloas_enabled()) {
        return;
    }
    let ctx = TestContext::new();
    let gossip = ctx.gossip_ctx();
    let slot = Slot::new(0);

    let ptc_members = ctx.ptc_members(slot);
    let non_ptc_validator = (0..NUM_VALIDATORS as u64)
        .find(|&i| !ptc_members.contains(&(i as usize)))
        .expect("should find non-PTC validator");

    let msg = make_payload_attestation(slot, non_ptc_validator, ctx.genesis_block_root);
    let result = VerifiedPayloadAttestationMessage::new(msg, &gossip);
    assert!(matches!(
        result,
        Err(PayloadAttestationError::NotInPTC { .. })
    ));
}

#[test]
fn invalid_signature() {
    if !fork_name_from_env().is_some_and(|f| f.gloas_enabled()) {
        return;
    }
    let ctx = TestContext::new();
    let gossip = ctx.gossip_ctx();
    let slot = Slot::new(0);

    let ptc_members = ctx.ptc_members(slot);
    let validator_index = ptc_members[0] as u64;

    let msg = make_payload_attestation(slot, validator_index, ctx.genesis_block_root);
    let result = VerifiedPayloadAttestationMessage::new(msg, &gossip);
    assert!(matches!(
        result,
        Err(PayloadAttestationError::InvalidSignature)
    ));
}

#[test]
fn valid_payload_attestation() {
    if !fork_name_from_env().is_some_and(|f| f.gloas_enabled()) {
        return;
    }
    let ctx = TestContext::new();
    let gossip = ctx.gossip_ctx();
    let slot = Slot::new(0);

    let ptc_members = ctx.ptc_members(slot);
    let validator_index = ptc_members[0] as u64;

    let data = PayloadAttestationData {
        beacon_block_root: ctx.genesis_block_root,
        slot,
        payload_present: true,
        blob_data_available: true,
    };
    let msg = ctx.sign_payload_attestation(data, validator_index);
    let result = VerifiedPayloadAttestationMessage::new(msg, &gossip);
    assert!(
        result.is_ok(),
        "expected Ok, got: {:?}",
        result.unwrap_err()
    );
}

#[test]
fn duplicate_after_valid() {
    if !fork_name_from_env().is_some_and(|f| f.gloas_enabled()) {
        return;
    }
    let ctx = TestContext::new();
    let gossip = ctx.gossip_ctx();
    let slot = Slot::new(0);

    let ptc_members = ctx.ptc_members(slot);
    let validator_index = ptc_members[0] as u64;

    let data = PayloadAttestationData {
        beacon_block_root: ctx.genesis_block_root,
        slot,
        payload_present: true,
        blob_data_available: true,
    };

    let msg1 = ctx.sign_payload_attestation(data.clone(), validator_index);
    let result1 = VerifiedPayloadAttestationMessage::new(msg1, &gossip);
    assert!(
        result1.is_ok(),
        "first message should pass: {:?}",
        result1.unwrap_err()
    );

    let msg2 = ctx.sign_payload_attestation(data, validator_index);
    let result2 = VerifiedPayloadAttestationMessage::new(msg2, &gossip);
    assert!(matches!(
        result2,
        Err(PayloadAttestationError::PriorPayloadAttestationMessageKnown { .. })
    ));
}

#[tokio::test]
async fn harness_builds_and_imports_payload_attestation_messages() {
    if !fork_name_from_env().is_some_and(|f| f.gloas_enabled()) {
        return;
    }
    let ctx = TestContext::new();
    let slot = Slot::new(1);
    let beacon_block_root = ctx.harness.extend_to_slot(slot).await;
    let state = &ctx.harness.chain.head_snapshot().beacon_state;
    assert_eq!(state.slot(), slot);
    let ptc = state.get_ptc(slot, &ctx.harness.spec).unwrap();
    let mut ptc_weights = std::collections::HashMap::new();
    for validator_index in ptc.0.iter().copied() {
        *ptc_weights.entry(validator_index).or_insert(0usize) += 1;
    }
    let mut weights = ptc_weights.values().copied().collect::<Vec<_>>();
    weights.sort_unstable_by(|a, b| b.cmp(a));
    let [present_weight, absent_weight, ..] = weights[..] else {
        panic!("PTC should have at least two distinct validators");
    };
    let votes = vec![
        PayloadAttestationVote {
            validator_count: present_weight,
            payload_present: true,
            blob_data_available: true,
        },
        PayloadAttestationVote {
            validator_count: absent_weight,
            payload_present: false,
            blob_data_available: false,
        },
    ];

    let (messages, attesters) = ctx.harness.make_payload_attestation_messages_with_opts(
        &ctx.harness.get_all_validators(),
        state,
        beacon_block_root,
        slot,
        MakePayloadAttestationOptions {
            votes,
            fork: state.fork(),
        },
    );

    assert_eq!(messages.len(), attesters.len());
    assert_eq!(
        attesters
            .iter()
            .copied()
            .collect::<std::collections::HashSet<_>>()
            .len(),
        attesters.len()
    );
    assert_eq!(
        messages
            .iter()
            .filter(|message| message.data.payload_present && message.data.blob_data_available)
            .map(|message| ptc_weights[&(message.validator_index as usize)])
            .sum::<usize>(),
        present_weight
    );
    assert_eq!(
        messages
            .iter()
            .filter(|message| !message.data.payload_present && !message.data.blob_data_available)
            .map(|message| ptc_weights[&(message.validator_index as usize)])
            .sum::<usize>(),
        absent_weight
    );

    let pooled_bits = || -> usize {
        ctx.harness
            .chain
            .op_pool
            .get_all_payload_attestations(|data| {
                data.slot == slot && data.beacon_block_root == beacon_block_root
            })
            .iter()
            .map(|attestation| attestation.aggregation_bits.num_set_bits())
            .sum()
    };

    let bits_before = pooled_bits();
    ctx.harness
        .import_payload_attestation_messages(messages)
        .expect("payload attestation messages should import");

    let expected_bits: usize = attesters.iter().map(|v| ptc_weights[v]).sum();
    assert_eq!(pooled_bits(), bits_before + expected_bits);
}

#[tokio::test]
async fn harness_packs_payload_attestation_messages_by_ptc_weight() {
    if !fork_name_from_env().is_some_and(|f| f.gloas_enabled()) {
        return;
    }
    let ctx = TestContext::new();
    let slot = Slot::new(1);
    let beacon_block_root = ctx.harness.extend_to_slot(slot).await;
    let state = &ctx.harness.chain.head_snapshot().beacon_state;
    assert_eq!(state.slot(), slot);
    let ptc = state.get_ptc(slot, &ctx.harness.spec).unwrap();
    let mut ptc_weights = std::collections::HashMap::new();
    let mut ptc_validator_order = vec![];
    for validator_index in ptc.0.iter().copied() {
        if let Some(weight) = ptc_weights.get_mut(&validator_index) {
            *weight += 1;
        } else {
            ptc_weights.insert(validator_index, 1usize);
            ptc_validator_order.push(validator_index);
        }
    }
    let mut sorted_ptc_validators = ptc_validator_order
        .into_iter()
        .enumerate()
        .map(|(order, validator_index)| (validator_index, ptc_weights[&validator_index], order))
        .collect::<Vec<_>>();
    sorted_ptc_validators.sort_by(|(_, weight_a, order_a), (_, weight_b, order_b)| {
        weight_b.cmp(weight_a).then(order_a.cmp(order_b))
    });
    let first_weight = sorted_ptc_validators
        .first()
        .map(|(_, weight, _)| *weight)
        .expect("PTC should have at least one validator");
    assert!(first_weight > 1, "test requires a duplicate PTC member");
    let second_weight = sorted_ptc_validators
        .iter()
        .skip(1)
        .map(|(_, weight, _)| *weight)
        .next()
        .expect("PTC should have at least two distinct validators");
    let requested_weight = first_weight + second_weight;

    let (messages, attesters) = ctx.harness.make_payload_attestation_messages_with_opts(
        &ctx.harness.get_all_validators(),
        state,
        beacon_block_root,
        slot,
        MakePayloadAttestationOptions {
            votes: vec![PayloadAttestationVote {
                validator_count: requested_weight,
                payload_present: true,
                blob_data_available: true,
            }],
            fork: state.fork(),
        },
    );

    assert!(
        messages.len() < requested_weight,
        "duplicate PTC positions should pack into fewer messages"
    );
    assert_eq!(messages.len(), attesters.len());
    assert_eq!(
        attesters
            .iter()
            .map(|validator_index| ptc_weights[validator_index])
            .sum::<usize>(),
        requested_weight
    );
    assert!(
        attesters
            .iter()
            .any(|validator_index| ptc_weights[validator_index] > 1)
    );

    ctx.harness
        .import_payload_attestation_messages(messages)
        .expect("weighted payload attestation messages should import");
}

#[tokio::test]
async fn ptc_cache_is_primed_at_gloas_fork_boundary() {
    // Only run this test once, when FORK_NAME=gloas exactly.
    let mut spec = test_spec::<E>();
    if spec.fork_name_at_epoch(Epoch::new(0)) != ForkName::Gloas {
        return;
    }

    let gloas_fork_epoch = Epoch::new(2);
    spec.gloas_fork_epoch = Some(gloas_fork_epoch);
    assert_eq!(
        spec.fork_name_at_epoch(gloas_fork_epoch - 1),
        ForkName::Fulu
    );
    assert_eq!(spec.fork_name_at_epoch(gloas_fork_epoch), ForkName::Gloas);

    let slots_per_epoch = E::slots_per_epoch();
    let fork_boundary_slot = gloas_fork_epoch.start_slot(slots_per_epoch);
    let test_slots = (fork_boundary_slot.as_u64()
        ..fork_boundary_slot.as_u64() + slots_per_epoch * 2)
        .map(Slot::new);

    let harness = BeaconChainHarness::builder(E::default())
        .spec(Arc::new(spec))
        .deterministic_keypairs(NUM_VALIDATORS)
        .fresh_ephemeral_store()
        .mock_execution_layer()
        .build();

    for slot in test_slots {
        harness.extend_to_slot(slot).await;
        assert!(
            harness
                .chain
                .shuffling_cache
                .read()
                .check_gloas_ptcs_invariant(&harness.spec),
            "shuffling cache should satisfy the Gloas PTC invariant"
        );

        let head = harness.chain.canonical_head.cached_head();
        let state = &head.snapshot.beacon_state;
        if slot == fork_boundary_slot {
            let pre_fork_slot = slot - 1;
            assert!(state.get_ptc(pre_fork_slot, &harness.spec).is_err());
            let message = make_payload_attestation(pre_fork_slot, 0, Hash256::ZERO);
            assert!(matches!(
                harness.chain.verify_payload_attestation_message_for_gossip(message),
                Err(PayloadAttestationError::PreGloasSlot { slot }) if slot == pre_fork_slot
            ));
        }
        let ptc = state.get_ptc(slot, &harness.spec).expect("should get PTC");
        let validator_index = *ptc.0.first().expect("PTC should have a member") as u64;
        let data = PayloadAttestationData {
            beacon_block_root: head.head_block_root(),
            slot,
            payload_present: true,
            blob_data_available: true,
        };
        let domain = harness.spec.get_domain(
            data.slot.epoch(slots_per_epoch),
            Domain::PTCAttester,
            &state.fork(),
            state.genesis_validators_root(),
        );
        let signature = harness.validator_keypairs[validator_index as usize]
            .sk
            .sign(data.signing_root(domain));
        let msg = PayloadAttestationMessage {
            validator_index,
            data,
            signature,
        };

        if slot == fork_boundary_slot + 1 {
            // Simulate a competing branch that populated the attester cache with a
            // different PTC. The voted block's parent is already post-fork here.
            let ids = BlockShufflingIds::try_from_head(head.head_block_root(), state).unwrap();
            let mut stale = harness
                .chain
                .shuffling_cache
                .read()
                .get_shuffling_if_cached(&ids.current)
                .unwrap();
            let CachedPTCs::PostGloas(ptcs, _) = &mut stale.ptcs else {
                panic!("expected fork epoch PTCs");
            };
            ptcs.rotate_left(1);
            assert_ne!(stale.ptc_for_slot(slot).unwrap(), ptc);

            let mut cache = ShufflingCache::new(2, ids.clone());
            cache.insert_committee_cache(ids.current, stale);
            let cache = parking_lot::RwLock::new(cache);
            let ctx = GossipVerificationContext {
                shuffling_cache: &cache,
                ..harness.chain.payload_attestation_gossip_context()
            };
            let verified = VerifiedPayloadAttestationMessage::new(msg, &ctx).unwrap();
            assert_eq!(verified.ptc(), &ptc);
            let dependent_root = *state.get_block_root(fork_boundary_slot - 1).unwrap();
            assert!(
                cache
                    .read()
                    .contains(&types::AttestationShufflingId::from_components(
                        gloas_fork_epoch,
                        dependent_root,
                    ))
            );
            continue;
        }

        let result = harness
            .chain
            .verify_payload_attestation_message_for_gossip(msg);
        assert!(
            result.is_ok(),
            "expected PTC payload attestation to verify at slot {}, got: {:?}",
            slot,
            result.unwrap_err()
        );
    }
}

/// When the whole epoch before the Gloas fork is skipped, the last pre-fork block is also the
/// attester shuffling decision block for the fork epoch. The PTC must not be read from that
/// shared key (another branch may have filled it), so it is keyed by the voted block instead.
#[tokio::test]
async fn ptc_at_gloas_fork_after_skipped_epoch_uses_voted_block_key() {
    // Only run this test once, when FORK_NAME=gloas exactly.
    let mut spec = test_spec::<E>();
    if spec.fork_name_at_epoch(Epoch::new(0)) != ForkName::Gloas {
        return;
    }

    let gloas_fork_epoch = Epoch::new(2);
    spec.gloas_fork_epoch = Some(gloas_fork_epoch);

    let slots_per_epoch = E::slots_per_epoch();
    let fork_slot = gloas_fork_epoch.start_slot(slots_per_epoch);
    // Last slot of epoch 0. Every slot of epoch 1 (the last pre-fork epoch) is skipped.
    let last_pre_fork_slot = Slot::new(slots_per_epoch - 1);

    let harness = BeaconChainHarness::builder(E::default())
        .spec(Arc::new(spec))
        .deterministic_keypairs(NUM_VALIDATORS)
        .fresh_ephemeral_store()
        .mock_execution_layer()
        .build();

    let last_pre_fork_root = harness.extend_to_slot(last_pre_fork_slot).await;
    let (fork_block_hash, _, _) = harness
        .add_block_at_slot(fork_slot, harness.get_current_state())
        .await
        .expect("should import fork slot block");
    let fork_block_root: Hash256 = fork_block_hash.into();

    let head = harness.chain.canonical_head.cached_head();
    assert_eq!(head.head_block_root(), fork_block_root);
    let state = &head.snapshot.beacon_state;
    assert!(state.fork_name_unchecked().gloas_enabled());

    // The scenario under test: the last pre-fork block is the attester decision block.
    let ids = BlockShufflingIds::try_from_head(fork_block_root, state).unwrap();
    assert_eq!(ids.current.shuffling_epoch, gloas_fork_epoch);
    assert_eq!(ids.current.shuffling_decision_block, last_pre_fork_root);

    let ptc = state
        .get_ptc(fork_slot, &harness.spec)
        .expect("should get PTC");
    let validator_index = *ptc.0.first().expect("PTC should have a member") as u64;
    let data = PayloadAttestationData {
        beacon_block_root: fork_block_root,
        slot: fork_slot,
        payload_present: true,
        blob_data_available: true,
    };
    let domain = harness.spec.get_domain(
        gloas_fork_epoch,
        Domain::PTCAttester,
        &state.fork(),
        state.genesis_validators_root(),
    );
    let signature = harness.validator_keypairs[validator_index as usize]
        .sk
        .sign(data.signing_root(domain));
    let msg = PayloadAttestationMessage {
        validator_index,
        data,
        signature,
    };

    // Simulate a competing branch that filled the shared attester key with a different PTC.
    let mut stale = harness
        .chain
        .shuffling_cache
        .read()
        .get_shuffling_if_cached(&ids.current)
        .expect("fork epoch shuffling should be cached after block import");
    let CachedPTCs::PostGloas(ptcs, _) = &mut stale.ptcs else {
        panic!("expected fork epoch PTCs");
    };
    ptcs.rotate_left(1);
    assert_ne!(stale.ptc_for_slot(fork_slot).unwrap(), ptc);

    let mut cache = ShufflingCache::new(2, ids.clone());
    cache.insert_committee_cache(ids.current.clone(), stale);
    let cache = parking_lot::RwLock::new(cache);
    let ctx = GossipVerificationContext {
        shuffling_cache: &cache,
        ..harness.chain.payload_attestation_gossip_context()
    };

    let verified = VerifiedPayloadAttestationMessage::new(msg, &ctx)
        .expect("payload attestation should verify against the voted branch's PTC");
    assert_eq!(verified.ptc(), &ptc);

    let cache = cache.read();
    assert!(
        cache.contains(&types::AttestationShufflingId::from_components(
            gloas_fork_epoch,
            fork_block_root,
        ))
    );
    // The stale entry under the attester key must not have been used or replaced.
    assert_ne!(
        cache
            .get_shuffling_if_cached(&ids.current)
            .unwrap()
            .ptc_for_slot(fork_slot)
            .unwrap(),
        ptc
    );
}

/// Check that a payload attestation whose assigned slot is empty is ignored.
#[tokio::test]
async fn stale_head_empty_slot_payload_attestation_ignored() {
    if !fork_name_from_env().is_some_and(|f| f.gloas_enabled()) {
        return;
    }

    let slots_per_epoch = E::slots_per_epoch();
    // Head at epoch 1, message at epoch 5: 4 epochs of missed slots.
    let head_slot = Slot::new(slots_per_epoch);
    let missed_epochs = 4;
    let target_slot = Slot::new(slots_per_epoch * (1 + missed_epochs));

    // Given a chain with blocks through epoch 1, then a slot clock advanced 4 epochs without
    // producing blocks (simulating missed slots).
    let harness = BeaconChainHarness::builder(E::default())
        .default_spec()
        .deterministic_keypairs(64)
        .fresh_ephemeral_store()
        .mock_execution_layer()
        .build();
    harness.extend_to_slot(head_slot).await;
    harness.chain.slot_clock.set_slot(target_slot.as_u64());

    let head = harness.chain.canonical_head.cached_head();

    // When a payload attestation for empty target slot references a stale block root
    // it is ignored because target_slot != block.slot
    let data = PayloadAttestationData {
        beacon_block_root: head.head_block_root(),
        slot: target_slot,
        payload_present: true,
        blob_data_available: true,
    };
    let msg = PayloadAttestationMessage {
        validator_index: 0,
        data,
        signature: Signature::empty(),
    };

    let result = harness
        .chain
        .verify_payload_attestation_message_for_gossip(msg);
    assert!(
        matches!(result, Err(PayloadAttestationError::BlockNotAtSlot { .. })),
        "expected BlockNotAtSlot, got: {result:?}"
    );
}

/// Exercises payload attestation gossip verification for a non-canonical block whose PTC differs
/// from the canonical chain's PTC for the same slot.
#[tokio::test]
async fn side_chain_payload_attestation_uses_side_chain_ptc() {
    if !fork_name_from_env().is_some_and(|f| f.gloas_enabled()) {
        return;
    }

    let slots_per_epoch = E::slots_per_epoch();
    let fork_slot = Slot::new(slots_per_epoch);
    let target_slot = Slot::new(slots_per_epoch * 4);
    let target_epoch = target_slot.epoch(slots_per_epoch);

    let harness = BeaconChainHarness::builder(E::default())
        .default_spec()
        .deterministic_keypairs(NUM_VALIDATORS)
        .fresh_ephemeral_store()
        .mock_execution_layer()
        .build();

    // Build a common prefix through epoch 1.
    harness.extend_to_slot(fork_slot).await;
    let fork_state = harness.chain.head_snapshot().beacon_state.clone();

    // Build two branches for several epochs. The side chain skips its first slot, giving it
    // different RANDAO mixes and therefore a different PTC by the target slot. The canonical chain
    // is processed second and receives sub-finality attestations, so it remains the head without
    // finalizing past the side-chain fork point.
    let side_slots: Vec<_> = ((fork_slot + 2).as_u64()..=target_slot.as_u64())
        .map(Slot::new)
        .collect();
    let canonical_slots: Vec<_> = ((fork_slot + 1).as_u64()..=target_slot.as_u64())
        .map(Slot::new)
        .collect();
    let canonical_validators = (0..NUM_VALIDATORS / 2).collect::<Vec<_>>();

    let results = harness
        .add_blocks_on_multiple_chains(vec![
            (fork_state.clone(), side_slots, vec![]),
            (fork_state, canonical_slots, canonical_validators),
        ])
        .await;

    let side_head_root: Hash256 = results[0].2.into();
    let side_head_state = &results[0].3;
    let canonical_head_root: Hash256 = results[1].2.into();
    let canonical_head_state = &results[1].3;

    assert_ne!(side_head_root, canonical_head_root);
    assert_eq!(
        harness.chain.head_snapshot().beacon_block_root,
        canonical_head_root
    );

    let side_ptc = side_head_state
        .get_ptc(target_slot, &harness.spec)
        .expect("should get side-chain PTC");
    let canonical_ptc = canonical_head_state
        .get_ptc(target_slot, &harness.spec)
        .expect("should get canonical PTC");
    assert_ne!(
        side_ptc, canonical_ptc,
        "precondition: side-chain PTC should differ from canonical PTC"
    );

    let validator_index = side_ptc
        .0
        .iter()
        .copied()
        .find(|validator_index| !canonical_ptc.0.contains(validator_index))
        .expect("should find a validator in the side-chain PTC only")
        as u64;

    let domain = harness.spec.get_domain(
        target_epoch,
        Domain::PTCAttester,
        &side_head_state.fork(),
        side_head_state.genesis_validators_root(),
    );
    let data = PayloadAttestationData {
        beacon_block_root: side_head_root,
        slot: target_slot,
        payload_present: true,
        blob_data_available: true,
    };
    let message = data.signing_root(domain);
    let signature = harness.validator_keypairs[validator_index as usize]
        .sk
        .sign(message);
    let msg = PayloadAttestationMessage {
        validator_index,
        data,
        signature,
    };

    let verified = harness
        .chain
        .verify_payload_attestation_message_for_gossip(msg)
        .expect("side-chain payload attestation should verify");
    assert_eq!(verified.ptc(), &side_ptc);
}

/// Payload attestations for two competing branches, with PTCs that differ, are aggregated into
/// the op pool using the PTC from the shuffling cache. A block produced on top of each branch must
/// only pack that branch's aggregates, and those aggregates must pass full signature verification
/// against the branch's own state.
#[tokio::test]
async fn side_chain_payload_attestations_pack_into_valid_blocks() {
    if !fork_name_from_env().is_some_and(|f| f.gloas_enabled()) {
        return;
    }

    let slots_per_epoch = E::slots_per_epoch();
    let fork_slot = Slot::new(slots_per_epoch);
    let target_slot = Slot::new(slots_per_epoch * 4);
    let block_slot = target_slot + 1;
    // Enough validators for at least four distinct PTC members per slot on both presets.
    let num_validators = 512;

    let harness = BeaconChainHarness::builder(E::default())
        .default_spec()
        .deterministic_keypairs(num_validators)
        .fresh_ephemeral_store()
        .mock_execution_layer()
        .build();

    harness.extend_to_slot(fork_slot).await;
    let fork_state = harness.chain.head_snapshot().beacon_state.clone();

    let side_slots: Vec<_> = ((fork_slot + 2).as_u64()..=target_slot.as_u64())
        .map(Slot::new)
        .collect();
    let canonical_slots: Vec<_> = ((fork_slot + 1).as_u64()..=target_slot.as_u64())
        .map(Slot::new)
        .collect();
    let canonical_validators = (0..num_validators / 2).collect::<Vec<_>>();

    let results = harness
        .add_blocks_on_multiple_chains(vec![
            (fork_state.clone(), side_slots, vec![]),
            (fork_state, canonical_slots, canonical_validators),
        ])
        .await;

    let branches: Vec<(Hash256, types::BeaconState<E>)> = results
        .iter()
        .map(|result| (result.2.into(), result.3.clone()))
        .collect();
    let [(side_root, side_state), (canonical_root, canonical_state)] = &branches[..] else {
        panic!("expected two branches");
    };
    assert_ne!(side_root, canonical_root);
    assert_eq!(
        harness.chain.head_snapshot().beacon_block_root,
        *canonical_root
    );
    assert_ne!(
        side_state.get_ptc(target_slot, &harness.spec).unwrap(),
        canonical_state.get_ptc(target_slot, &harness.spec).unwrap(),
        "precondition: branches should have different PTCs"
    );

    // Every distinct PTC member votes, cycling through all four data combinations, so each branch
    // has four aggregates of different weight for the same slot and block root.
    let combos = [(true, true), (true, false), (false, true), (false, false)];
    let fork = harness
        .spec
        .fork_at_epoch(target_slot.epoch(slots_per_epoch));
    // Gossip accepts one message per validator per slot, so a validator sitting in both PTCs only
    // votes on the first branch. Track the PTC seats each branch's voters fill.
    harness.set_current_slot(target_slot);
    let mut voted = std::collections::HashSet::new();
    let mut expected_bits = vec![];
    for (root, state) in &branches {
        let ptc = state.get_ptc(target_slot, &harness.spec).unwrap();
        let members = ptc
            .0
            .iter()
            .copied()
            .filter(|validator_index| voted.insert(*validator_index))
            .collect::<Vec<_>>();
        assert!(
            members.len() >= 4,
            "each branch needs voters for all four combos"
        );
        expected_bits.push(
            ptc.0
                .iter()
                .filter(|validator_index| members.contains(validator_index))
                .count(),
        );
        let messages = members
            .iter()
            .enumerate()
            .map(|(i, &validator_index)| {
                let (payload_present, blob_data_available) = combos[i % combos.len()];
                let data = PayloadAttestationData {
                    beacon_block_root: *root,
                    slot: target_slot,
                    payload_present,
                    blob_data_available,
                };
                harness.make_payload_attestation_message(validator_index, data, &fork)
            })
            .collect::<Vec<_>>();
        harness
            .import_payload_attestation_messages(messages)
            .expect("branch payload attestations should import");
    }
    assert_eq!(harness.chain.op_pool.num_payload_attestations(), 8);

    for ((root, state), expected_bits) in branches.iter().zip(expected_bits) {
        let (block_contents, _envelope, _post_state) = harness
            .try_make_gloas_block_with_envelope_on(
                state.clone(),
                block_slot,
                proto_array::PayloadStatus::Empty,
            )
            .await
            .expect("block production should succeed");

        let block = &block_contents.0;
        let payload_attestations = block
            .message()
            .body()
            .payload_attestations()
            .expect("Gloas block should have payload attestations");
        assert_eq!(payload_attestations.len(), E::max_payload_attestations());
        assert!(
            payload_attestations
                .iter()
                .all(|att| att.data.beacon_block_root == *root && att.data.slot == target_slot)
        );
        let total_bits: usize = payload_attestations
            .iter()
            .map(|att| att.aggregation_bits.num_set_bits())
            .sum();
        assert_eq!(total_bits, expected_bits);
        let bit_counts = payload_attestations
            .iter()
            .map(|att| att.aggregation_bits.num_set_bits())
            .collect::<Vec<_>>();
        assert!(
            bit_counts.windows(2).all(|w| w[0] >= w[1]),
            "aggregates should be packed by participation: {bit_counts:?}"
        );

        // Full import verifies every payload attestation signature against the block's state.
        harness
            .process_block(block_slot, block.canonical_root(), block_contents.clone())
            .await
            .expect("block with branch payload attestations should import");
    }
}
