use std::sync::Arc;
use std::time::Duration;

use bls::{Keypair, PublicKeyBytes, Signature};
use ethereum_hashing::hash;
use fork_choice::ForkChoice;
use genesis::{generate_deterministic_keypairs, interop_genesis_state};
use kzg::KzgCommitment;
use slot_clock::{SlotClock, TestingSlotClock};
use ssz::Encode;
use ssz_types::ProgressiveVariableList;
use state_processing::genesis::genesis_block;
use store::{HotColdDB, StoreConfig, StoreOp};
use types::{
    Address, BeaconState, BuilderExitRequest, BuilderPendingWithdrawal, ChainSpec, Checkpoint,
    Domain, Epoch, EthSpec, ExecutionBlockHash, ExecutionPayloadBid, ExecutionPayloadBidGloas,
    ExecutionPayloadBidHeze, ExecutionPayloadBidRef, ExecutionPayloadEnvelope,
    ExecutionPayloadHeader, ExecutionPayloadHeaderFulu, ForkName, Hash256, InclusionList,
    InclusionListBits, InclusionListCommittee, ProgressiveTransactions, ProposerPreferences,
    RelativeEpoch, SignedBeaconBlock, SignedExecutionPayloadBid, SignedExecutionPayloadBidGloas,
    SignedExecutionPayloadBidHeze, SignedExecutionPayloadEnvelope, SignedInclusionList,
    SignedProposerPreferences, SignedRoot, Slot, Spec, consts::gloas::PAYLOAD_BUILDER_VERSION,
};

use crate::inclusion_list_store::InclusionListStore;
use crate::inclusion_list_verification::gossip_verified_inclusion_list::GossipVerifiedInclusionList;
use crate::{
    beacon_fork_choice_store::BeaconForkChoiceStore,
    beacon_snapshot::BeaconSnapshot,
    canonical_head::CanonicalHead,
    chain_config::FastConfirmationMode,
    observed_execution_payloads::ObservedExecutionPayloads,
    payload_bid_verification::{
        PayloadBidError,
        gossip_verified_bid::{
            GossipVerificationContext, GossipVerifiedPayloadBid, parent_payload_exits_builder,
            verify_bid_state_conditions,
        },
        payload_bid_cache::{BidParent, GossipVerifiedPayloadBidCache},
    },
    proposer_preferences_verification::{
        gossip_verified_proposer_preferences::GossipVerifiedProposerPreferences,
        proposer_preference_cache::GossipVerifiedProposerPreferenceCache,
    },
    test_utils::{EphemeralHarnessType, fork_name_from_env, test_spec},
};
use parking_lot::RwLock;
use proto_array::{Block as ProtoBlock, ExecutionStatus};
use state_processing::AllCaches;
use types::AttestationShufflingId;

type E = Spec;
type T = EphemeralHarnessType<E>;

/// Number of regular validators (must be >= min_genesis_active_validator_count for the minimal preset).
const NUM_VALIDATORS: usize = 64;
/// Number of builders to register.
const NUM_BUILDERS: usize = 4;
/// Balance given to each builder (min_deposit_amount + extra to cover bids in tests).
const BUILDER_BALANCE: u64 = 2_000_000_000;

struct TestContext {
    canonical_head: CanonicalHead<T>,
    observed_execution_payloads: ObservedExecutionPayloads,
    bid_cache: GossipVerifiedPayloadBidCache<E>,
    preferences_cache: GossipVerifiedProposerPreferenceCache,
    slot_clock: TestingSlotClock,
    keypairs: Vec<Keypair>,
    spec: ChainSpec,
    genesis_block_root: Hash256,
    inactive_builder_index: u64,
    store: crate::BeaconStore<T>,
    inclusion_list_store: RwLock<InclusionListStore<E>>,
}

fn builder_withdrawal_credentials(pubkey: &bls::PublicKey, spec: &ChainSpec) -> Hash256 {
    let fake_execution_address = &hash(&pubkey.as_ssz_bytes())[0..20];
    let mut credentials = [0u8; 32];
    credentials[0] = spec.builder_withdrawal_prefix_byte;
    credentials[12..].copy_from_slice(fake_execution_address);
    Hash256::from_slice(&credentials)
}

impl TestContext {
    fn new() -> Self {
        let spec = test_spec::<E>();
        let store = Arc::new(
            HotColdDB::open_ephemeral(StoreConfig::default(), Arc::new(spec.clone()))
                .expect("should open ephemeral store"),
        );

        let keypairs = generate_deterministic_keypairs(NUM_VALIDATORS);

        // Gloas replaces the execution payload header with a bid, so seed genesis with the last
        // pre-Gloas header and let the genesis upgrades convert it.
        let execution_payload_header = ExecutionPayloadHeader::Fulu(ExecutionPayloadHeaderFulu {
            block_hash: ExecutionBlockHash::repeat_byte(0x42),
            gas_limit: 30_000_000,
            ..Default::default()
        });
        let mut state = interop_genesis_state::<E>(
            &keypairs,
            0,
            Hash256::repeat_byte(0x42),
            Some(execution_payload_header),
            &spec,
        )
        .expect("should build genesis state");

        // Register builders in the builder registry.
        for keypair in keypairs.iter().take(NUM_BUILDERS) {
            let creds = builder_withdrawal_credentials(&keypair.pk, &spec);
            state
                .add_builder_to_registry(
                    PublicKeyBytes::from(keypair.pk.clone()),
                    PAYLOAD_BUILDER_VERSION,
                    creds,
                    BUILDER_BALANCE,
                    Slot::new(0),
                    &spec,
                )
                .expect("should register builder");
        }

        // Bump finalized checkpoint epoch so builders are considered active
        // (is_active_builder requires deposit_epoch < finalized_checkpoint.epoch).
        *state.finalized_checkpoint_mut() = Checkpoint {
            epoch: Epoch::new(1),
            root: Hash256::ZERO,
        };

        let inactive_keypair = &keypairs[NUM_BUILDERS];
        let inactive_creds = builder_withdrawal_credentials(&inactive_keypair.pk, &spec);
        let inactive_builder_index = state
            .add_builder_to_registry(
                PublicKeyBytes::from(inactive_keypair.pk.clone()),
                PAYLOAD_BUILDER_VERSION,
                inactive_creds,
                BUILDER_BALANCE,
                Slot::new(E::slots_per_epoch()),
                &spec,
            )
            .expect("should register inactive builder");

        let mut block = genesis_block(&state, &spec).expect("should build genesis block");
        *block.state_root_mut() = state
            .update_tree_hash_cache()
            .expect("should hash genesis state");
        let signed_block = SignedBeaconBlock::from_block(block, Signature::empty());
        let block_root = signed_block.canonical_root();

        state
            .build_all_caches(&spec)
            .expect("should build state caches");

        let snapshot = BeaconSnapshot::new(
            Arc::new(signed_block.clone()),
            None,
            block_root,
            state.clone(),
        );

        let fc_store = BeaconForkChoiceStore::get_forkchoice_store(store.clone(), snapshot.clone())
            .expect("should create fork choice store");
        let mut fork_choice =
            ForkChoice::from_anchor(fc_store, block_root, &signed_block, &state, None, &spec)
                .expect("should create fork choice");

        store
            .put_block(&block_root, signed_block.clone())
            .expect("should store genesis block");

        let head_node = fork_choice
            .get_head(Slot::new(0), &spec)
            .expect("should run get_head");

        let canonical_head = CanonicalHead::new(
            fork_choice,
            Arc::new(snapshot),
            head_node,
            FastConfirmationMode::Disabled,
            &store,
            &spec,
        )
        .unwrap();

        let observed_execution_payloads = ObservedExecutionPayloads::default();
        let genesis_bid = state
            .latest_execution_payload_bid()
            .expect("should have a Gloas payload bid");
        observed_execution_payloads
            .insert(genesis_bid.parent_block_hash(), genesis_bid.gas_limit());

        let slot_clock = TestingSlotClock::new(
            Slot::new(0),
            Duration::from_secs(0),
            spec.get_slot_duration(),
        );
        // Bids for slot 1 are valid from the payload attestation deadline of slot 0.
        slot_clock.set_current_time(spec.get_payload_attestation_due());

        let inclusion_list_store = RwLock::new(InclusionListStore::new(&spec));

        Self {
            canonical_head,
            observed_execution_payloads,
            bid_cache: GossipVerifiedPayloadBidCache::default(),
            preferences_cache: GossipVerifiedProposerPreferenceCache::default(),
            slot_clock,
            keypairs,
            spec,
            genesis_block_root: block_root,
            inactive_builder_index,
            store,
            inclusion_list_store,
        }
    }

    fn sign_bid(&self, bid: ExecutionPayloadBid<E>) -> Arc<SignedExecutionPayloadBid<E>> {
        let head = self.canonical_head.cached_head();
        let state = &head.snapshot.beacon_state;
        let bid_epoch = bid.slot().epoch(E::slots_per_epoch());
        let domain = self.spec.get_domain(
            bid_epoch,
            Domain::BeaconBuilder,
            &self.spec.fork_at_epoch(bid_epoch),
            state.genesis_validators_root(),
        );

        let message = bid.signing_root(domain);
        let signature = self.keypairs[bid.builder_index() as usize].sk.sign(message);

        match bid {
            ExecutionPayloadBid::Gloas(bid) => Arc::new(SignedExecutionPayloadBid::Gloas(
                SignedExecutionPayloadBidGloas {
                    message: bid,
                    signature,
                },
            )),
            ExecutionPayloadBid::Heze(bid) => Arc::new(SignedExecutionPayloadBid::Heze(
                SignedExecutionPayloadBidHeze {
                    message: bid,
                    signature,
                },
            )),
        }
    }

    fn gossip_ctx(&self) -> GossipVerificationContext<'_, T> {
        GossipVerificationContext {
            canonical_head: &self.canonical_head,
            observed_execution_payloads: &self.observed_execution_payloads,
            gossip_verified_payload_bid_cache: &self.bid_cache,
            gossip_verified_proposer_preferences_cache: &self.preferences_cache,
            slot_clock: &self.slot_clock,
            spec: &self.spec,
            store: &self.store,
            inclusion_list_store: &self.inclusion_list_store,
        }
    }

    fn expected_prev_randao(&self) -> Hash256 {
        let current_slot = self.slot_clock.now().expect("should read slot clock");
        let head = self.canonical_head.cached_head();
        *head
            .snapshot
            .beacon_state
            .get_randao_mix(current_slot.epoch(E::slots_per_epoch()))
            .expect("should read current epoch randao mix")
    }

    fn inclusion_list_committee(&self, slot: Slot) -> InclusionListCommittee<E> {
        let head = self.canonical_head.cached_head();
        head.snapshot
            .beacon_state
            .get_inclusion_list_committee(slot)
            .expect("should read the inclusion list committee for the slot")
    }

    fn execution_parent_hash(&self) -> ExecutionBlockHash {
        let head = self.canonical_head.cached_head();
        *head
            .snapshot
            .beacon_state
            .latest_block_hash()
            .expect("should have a Gloas execution block hash")
    }

    fn make_bid(
        &self,
        slot: Slot,
        builder_index: u64,
        fee_recipient: Address,
        gas_limit: u64,
        value: u64,
        parent_block_root: Hash256,
    ) -> ExecutionPayloadBid<E> {
        let parent_block_hash = self.execution_parent_hash();
        let prev_randao = self.expected_prev_randao();
        if self.spec.fork_name_at_slot::<E>(slot).heze_enabled() {
            ExecutionPayloadBid::Heze(ExecutionPayloadBidHeze {
                slot,
                builder_index,
                fee_recipient,
                gas_limit,
                value,
                parent_block_root,
                parent_block_hash,
                prev_randao,
                ..ExecutionPayloadBidHeze::default()
            })
        } else {
            ExecutionPayloadBid::Gloas(ExecutionPayloadBidGloas {
                slot,
                builder_index,
                fee_recipient,
                gas_limit,
                value,
                parent_block_root,
                parent_block_hash,
                prev_randao,
                ..ExecutionPayloadBidGloas::default()
            })
        }
    }

    fn make_signed_bid(
        &self,
        slot: Slot,
        builder_index: u64,
        fee_recipient: Address,
        gas_limit: u64,
        value: u64,
        parent_block_root: Hash256,
    ) -> Arc<SignedExecutionPayloadBid<E>> {
        let signature = Signature::empty();
        Arc::new(
            match self.make_bid(
                slot,
                builder_index,
                fee_recipient,
                gas_limit,
                value,
                parent_block_root,
            ) {
                ExecutionPayloadBid::Gloas(message) => {
                    SignedExecutionPayloadBid::Gloas(SignedExecutionPayloadBidGloas {
                        message,
                        signature,
                    })
                }
                ExecutionPayloadBid::Heze(message) => {
                    SignedExecutionPayloadBid::Heze(SignedExecutionPayloadBidHeze {
                        message,
                        signature,
                    })
                }
            },
        )
    }

    fn slot_1_proto_block(
        &self,
        root: Hash256,
        execution_payload_block_hash: ExecutionBlockHash,
    ) -> ProtoBlock {
        let shuffling_id = AttestationShufflingId {
            shuffling_epoch: Epoch::new(0),
            shuffling_decision_block: self.genesis_block_root,
        };
        ProtoBlock {
            slot: Slot::new(1),
            root,
            parent_root: Some(self.genesis_block_root),
            target_root: root,
            current_epoch_shuffling_id: shuffling_id.clone(),
            next_epoch_shuffling_id: shuffling_id,
            state_root: Hash256::ZERO,
            justified_checkpoint: Checkpoint {
                epoch: Epoch::new(0),
                root: self.genesis_block_root,
            },
            finalized_checkpoint: Checkpoint {
                epoch: Epoch::new(0),
                root: self.genesis_block_root,
            },
            execution_status: ExecutionStatus::irrelevant(),
            unrealized_justified_checkpoint: None,
            unrealized_finalized_checkpoint: None,
            execution_payload_parent_hash: Some(ExecutionBlockHash::zero()),
            execution_payload_block_hash: Some(execution_payload_block_hash),
            proposer_index: Some(0),
            payload_received: false,
        }
    }

    fn insert_non_canonical_block(&self) -> Hash256 {
        let fork_block_root = Hash256::repeat_byte(0xab);
        let mut fork_choice = self.canonical_head.fork_choice_write_lock();
        fork_choice
            .proto_array_mut()
            .process_block::<E>(
                self.slot_1_proto_block(fork_block_root, ExecutionBlockHash::repeat_byte(0xab)),
                Slot::new(1),
                &self.spec,
                Duration::from_secs(0),
            )
            .expect("should insert fork block");
        fork_block_root
    }

    fn put_envelope_with_builder_exit(
        &self,
        block_root: Hash256,
        builder_exit: BuilderExitRequest,
    ) {
        let mut envelope = ExecutionPayloadEnvelope::<E>::empty();
        envelope
            .execution_requests
            .builder_exits
            .push(builder_exit)
            .unwrap();
        self.store
            .put_payload_envelope(
                &block_root,
                &SignedExecutionPayloadEnvelope {
                    message: envelope,
                    signature: Signature::empty(),
                },
            )
            .expect("should store payload envelope");
    }
}

fn make_signed_preferences(
    proposal_slot: Slot,
    validator_index: u64,
    fee_recipient: Address,
    target_gas_limit: u64,
    dependent_root: Hash256,
) -> Arc<SignedProposerPreferences> {
    Arc::new(SignedProposerPreferences {
        message: ProposerPreferences {
            dependent_root,
            proposal_slot,
            validator_index,
            fee_recipient,
            target_gas_limit,
        },
        signature: Signature::empty(),
    })
}

fn inclusion_list_bits_for_validators(
    inclusion_list_committee: &InclusionListCommittee<E>,
    validator_indices: &[u64],
) -> InclusionListBits<E> {
    let mut inclusion_list_bits = InclusionListBits::<E>::new();

    for (position, validator_index) in inclusion_list_committee.iter().enumerate() {
        if validator_indices.contains(validator_index) {
            inclusion_list_bits
                .set(position, true)
                .expect("position within committee size");
        }
    }

    inclusion_list_bits
}

fn seed_inclusion_list(ctx: &TestContext, slot: Slot, validator_indices: &[u64], is_timely: bool) {
    let cached_head = ctx.canonical_head.cached_head();
    let head_state = &cached_head.snapshot.beacon_state;
    let relative_epoch =
        RelativeEpoch::from_epoch(head_state.current_epoch(), slot.epoch(E::slots_per_epoch()))
            .expect("inclusion list slot should be within one epoch of the head");
    let dependent_root = head_state
        .attester_shuffling_decision_root(cached_head.head_block_root(), relative_epoch)
        .expect("should compute attester shuffling decision root");

    for index in validator_indices {
        let signed_inclusion_list = SignedInclusionList {
            message: InclusionList {
                slot,
                validator_index: *index,
                dependent_root,
                // we're seeding empty inclusion lists since the execution payload bid verifications
                // focus only on the inclusion list bits
                transactions: ProgressiveTransactions::default(),
            },
            signature: Signature::empty(),
        };
        ctx.inclusion_list_store
            .write()
            .process_inclusion_list(GossipVerifiedInclusionList {
                signed_inclusion_list,
                is_timely,
            });
    }
}

fn seed_preferences(ctx: &TestContext, slot: Slot, fee_recipient: Address, gas_limit: u64) {
    // Key the preferences by the same dependent root that gossip verification will compute from
    // the head state, otherwise the lookup misses and verification returns `NoProposerPreferences`.
    let cached_head = ctx.canonical_head.cached_head();
    let head_state = &cached_head.snapshot.beacon_state;
    let dependent_root = head_state
        .proposer_shuffling_decision_root_at_epoch(
            slot.epoch(E::slots_per_epoch()),
            cached_head.head_block_root(),
            &ctx.spec,
        )
        .expect("should compute proposer shuffling decision root");
    let prefs = GossipVerifiedProposerPreferences {
        signed_preferences: make_signed_preferences(
            slot,
            0,
            fee_recipient,
            gas_limit,
            dependent_root,
        ),
    };
    ctx.preferences_cache.insert_preferences(prefs);
}

#[test]
fn no_proposer_preferences_for_slot() {
    if !fork_name_from_env().is_some_and(|f| f.gloas_enabled()) {
        return;
    }
    let ctx = TestContext::new();
    let gossip = ctx.gossip_ctx();
    let bid = ctx.make_signed_bid(
        Slot::new(1),
        0,
        Address::ZERO,
        30_000_000,
        100,
        ctx.genesis_block_root,
    );

    let result = GossipVerifiedPayloadBid::new(bid, &gossip);
    assert!(matches!(
        result,
        Err(PayloadBidError::NoProposerPreferences { .. })
    ));
}

#[test]
fn builder_bid_limit_reached() {
    if !fork_name_from_env().is_some_and(|f| f.gloas_enabled()) {
        return;
    }
    let ctx = TestContext::new();
    let gossip = ctx.gossip_ctx();
    let slot = Slot::new(1);
    seed_preferences(&ctx, slot, Address::ZERO, 30_000_000);

    let make_bid = |value| {
        ctx.sign_bid(ExecutionPayloadBid::Gloas(ExecutionPayloadBidGloas {
            slot,
            builder_index: 0,
            fee_recipient: Address::ZERO,
            gas_limit: 30_000_000,
            value,
            parent_block_root: ctx.genesis_block_root,
            parent_block_hash: ctx.execution_parent_hash(),
            prev_randao: ctx.expected_prev_randao(),
            ..ExecutionPayloadBidGloas::default()
        }))
    };

    // A 2 ETH builder may submit two bids for the same slot and parent.
    for value in [1, 2] {
        let result = GossipVerifiedPayloadBid::new(make_bid(value), &gossip);
        assert!(
            result.is_ok(),
            "bid under the limit should pass: {:?}",
            result.unwrap_err()
        );
    }

    let result = GossipVerifiedPayloadBid::new(make_bid(3), &gossip);
    assert!(matches!(
        result,
        Err(PayloadBidError::BuilderBidLimitReached {
            builder_index: 0,
            limit: 2,
            ..
        })
    ));
}

#[test]
fn builder_bid_limit_excludes_pending_withdrawals() {
    if !fork_name_from_env().is_some_and(|f| f.gloas_enabled()) {
        return;
    }
    let ctx = TestContext::new();
    let head = ctx.canonical_head.cached_head();
    let mut state = head.snapshot.beacon_state.clone();
    assert_eq!(state.get_builder_bid_limit(0).unwrap(), 2);

    let add_pending_withdrawal = |state: &mut BeaconState<E>, amount| {
        state
            .builder_pending_withdrawals_mut()
            .unwrap()
            .push(BuilderPendingWithdrawal {
                fee_recipient: Address::ZERO,
                amount,
                builder_index: 0,
            })
            .unwrap();
    };

    add_pending_withdrawal(&mut state, 1_000_000_000);
    assert_eq!(state.get_builder_bid_limit(0).unwrap(), 1);

    // Pending withdrawals above the balance give a limit of 0.
    add_pending_withdrawal(&mut state, 5_000_000_000);
    assert_eq!(state.get_builder_bid_limit(0).unwrap(), 0);
}

#[test]
fn same_builder_new_parent_tuple_not_blocked() {
    if !fork_name_from_env().is_some_and(|f| f.gloas_enabled()) {
        return;
    }
    let ctx = TestContext::new();
    let gossip = ctx.gossip_ctx();
    let slot = Slot::new(1);
    seed_preferences(&ctx, slot, Address::ZERO, 30_000_000);

    let bid = ctx.sign_bid(ctx.make_bid(
        slot,
        0,
        Address::ZERO,
        30_000_000,
        0,
        ctx.genesis_block_root,
    ));
    let result = GossipVerifiedPayloadBid::new(bid, &gossip);
    assert!(
        result.is_ok(),
        "first bid should pass: {:?}",
        result.unwrap_err()
    );

    // The same builder bids again at the same slot with a different parent tuple.
    // The bid limit is per (slot, parent_block_hash, parent_block_root), so this bid
    // gets past that check and fails later on the unknown parent root.
    let unknown_root = Hash256::repeat_byte(0xff);
    let bid_2 = ctx.make_signed_bid(slot, 0, Address::ZERO, 30_000_000, 0, unknown_root);
    let result_2 = GossipVerifiedPayloadBid::new(bid_2, &gossip);
    let err = result_2.expect_err("second bid should fail on the unknown parent root");
    assert!(
        matches!(err, PayloadBidError::ParentBlockRootUnknown { .. }),
        "expected ParentBlockRootUnknown (not BuilderBidLimitReached), got: {err:?}"
    );
}

#[test]
fn bid_value_below_cached() {
    if !fork_name_from_env().is_some_and(|f| f.gloas_enabled()) {
        return;
    }
    let ctx = TestContext::new();
    let gossip = ctx.gossip_ctx();
    let slot = Slot::new(1);
    seed_preferences(&ctx, slot, Address::ZERO, 30_000_000);

    let high_bid = GossipVerifiedPayloadBid {
        signed_bid: ctx.make_signed_bid(slot, 99, Address::ZERO, 30_000_000, 500, Hash256::ZERO),
    };
    ctx.bid_cache.observe_bid(high_bid);

    let low_bid = ctx.make_signed_bid(slot, 1, Address::ZERO, 30_000_000, 100, Hash256::ZERO);
    let result = GossipVerifiedPayloadBid::new(low_bid, &gossip);
    assert!(matches!(
        result,
        Err(PayloadBidError::BidValueBelowCached { .. })
    ));
}

#[test]
fn invalid_bid_slot() {
    if !fork_name_from_env().is_some_and(|f| f.gloas_enabled()) {
        return;
    }
    let ctx = TestContext::new();
    let gossip = ctx.gossip_ctx();
    let slot = Slot::new(5);
    seed_preferences(&ctx, slot, Address::ZERO, 30_000_000);

    let bid = ctx.make_signed_bid(
        slot,
        0,
        Address::ZERO,
        30_000_000,
        100,
        ctx.genesis_block_root,
    );
    let result = GossipVerifiedPayloadBid::new(bid, &gossip);
    assert!(matches!(
        result,
        Err(PayloadBidError::InvalidBidSlot { .. })
    ));
}

#[test]
fn inconsistent_fork() {
    // A Heze bid is only inconsistent with the slot's fork before Heze.
    if fork_name_from_env() != Some(ForkName::Gloas) {
        return;
    }
    let ctx = TestContext::new();
    let gossip = ctx.gossip_ctx();

    let bid = Arc::new(SignedExecutionPayloadBid::Heze(
        SignedExecutionPayloadBidHeze {
            message: ExecutionPayloadBidHeze {
                slot: Slot::new(1),
                ..ExecutionPayloadBidHeze::default()
            },
            signature: Signature::empty(),
        },
    ));
    let result = GossipVerifiedPayloadBid::new(bid, &gossip);
    assert!(matches!(result, Err(PayloadBidError::InconsistentFork(_))));
}

#[test]
fn inconsistent_fork_at_heze_boundary() {
    // A Gloas bid for the first Heze slot,
    // possible from a peer still on the Gloas topic.
    if fork_name_from_env() != Some(ForkName::Gloas) {
        return;
    }
    let mut ctx = TestContext::new();
    let heze_fork_epoch = Epoch::new(1);
    ctx.spec.heze_fork_epoch = Some(heze_fork_epoch);
    let gossip = ctx.gossip_ctx();

    let bid = ctx.sign_bid(ExecutionPayloadBid::Gloas(ExecutionPayloadBidGloas {
        slot: heze_fork_epoch.start_slot(E::slots_per_epoch()),
        gas_limit: 30_000_000,
        value: 100,
        parent_block_root: ctx.genesis_block_root,
        parent_block_hash: ctx.execution_parent_hash(),
        prev_randao: ctx.expected_prev_randao(),
        ..ExecutionPayloadBidGloas::default()
    }));
    let result = GossipVerifiedPayloadBid::new(bid, &gossip);
    assert!(matches!(result, Err(PayloadBidError::InconsistentFork(_))));
}

#[test]
fn fee_recipient_mismatch() {
    if !fork_name_from_env().is_some_and(|f| f.gloas_enabled()) {
        return;
    }
    let ctx = TestContext::new();
    let gossip = ctx.gossip_ctx();
    let slot = Slot::new(1);
    seed_preferences(&ctx, slot, Address::repeat_byte(0xaa), 30_000_000);

    let bid = ctx.make_signed_bid(
        slot,
        0,
        Address::ZERO,
        30_000_000,
        100,
        ctx.genesis_block_root,
    );
    let result = GossipVerifiedPayloadBid::new(bid, &gossip);
    assert!(matches!(result, Err(PayloadBidError::InvalidFeeRecipient)));
}

#[test]
fn gas_limit_mismatch() {
    if !fork_name_from_env().is_some_and(|f| f.gloas_enabled()) {
        return;
    }
    let ctx = TestContext::new();
    let gossip = ctx.gossip_ctx();
    let slot = Slot::new(1);
    seed_preferences(&ctx, slot, Address::ZERO, 30_000_000);

    let bid = ctx.sign_bid(ctx.make_bid(
        slot,
        0,
        Address::ZERO,
        50_000_000,
        100,
        ctx.genesis_block_root,
    ));
    let result = GossipVerifiedPayloadBid::new(bid, &gossip);
    assert!(matches!(result, Err(PayloadBidError::InvalidGasLimit)));
    assert_eq!(
        ctx.observed_execution_payloads
            .get_gas_limit(ctx.execution_parent_hash()),
        Some(30_000_000)
    );
}

#[test]
fn unknown_parent_execution_payload_is_ignored_before_signature() {
    if !fork_name_from_env().is_some_and(|f| f.gloas_enabled()) {
        return;
    }
    let mut ctx = TestContext::new();
    ctx.observed_execution_payloads = ObservedExecutionPayloads::default();
    let slot = Slot::new(1);
    seed_preferences(&ctx, slot, Address::ZERO, 30_000_000);

    // The signature is also invalid, but an unknown parent payload is an IGNORE condition and
    // must be returned before signature verification.
    let bid = ctx.make_signed_bid(
        slot,
        0,
        Address::ZERO,
        30_000_000,
        0,
        ctx.genesis_block_root,
    );
    let result = GossipVerifiedPayloadBid::new(bid, &ctx.gossip_ctx());
    assert!(matches!(
        result,
        Err(PayloadBidError::ParentExecutionPayloadUnknown { .. })
    ));
}

#[test]
fn block_hash_equals_parent_block_hash() {
    if !fork_name_from_env().is_some_and(|f| f.gloas_enabled()) {
        return;
    }
    let ctx = TestContext::new();
    let gossip = ctx.gossip_ctx();
    let slot = Slot::new(1);
    seed_preferences(&ctx, slot, Address::ZERO, 30_000_000);

    let mut bid = ctx.make_bid(
        slot,
        0,
        Address::ZERO,
        30_000_000,
        0,
        ctx.genesis_block_root,
    );
    *bid.block_hash_mut() = ctx.execution_parent_hash();
    let result = GossipVerifiedPayloadBid::new(ctx.sign_bid(bid), &gossip);
    assert!(matches!(
        result,
        Err(PayloadBidError::BlockHashEqualsParentBlockHash { .. })
    ));
}

fn exit_test_parent_root() -> Hash256 {
    Hash256::repeat_byte(0xcd)
}

fn exit_test_parent_payload_hash() -> ExecutionBlockHash {
    ExecutionBlockHash::repeat_byte(0xab)
}

fn exit_test_bid(parent_block_hash: ExecutionBlockHash) -> ExecutionPayloadBidGloas<E> {
    ExecutionPayloadBidGloas {
        builder_index: 0,
        parent_block_root: exit_test_parent_root(),
        parent_block_hash,
        ..ExecutionPayloadBidGloas::default()
    }
}

#[test]
fn parent_payload_exits_builder_on_matching_exit_request() {
    if !fork_name_from_env().is_some_and(|f| f.gloas_enabled()) {
        return;
    }
    let ctx = TestContext::new();
    let head = ctx.canonical_head.cached_head();
    let head_state = &head.snapshot.beacon_state;
    let builder = head_state.get_builder(0).expect("builder 0 should exist");
    let parent_block =
        ctx.slot_1_proto_block(exit_test_parent_root(), exit_test_parent_payload_hash());
    ctx.put_envelope_with_builder_exit(
        exit_test_parent_root(),
        BuilderExitRequest {
            source_address: builder.execution_address,
            pubkey: builder.pubkey,
        },
    );

    let bid = exit_test_bid(exit_test_parent_payload_hash());
    let result = parent_payload_exits_builder::<T>(
        ExecutionPayloadBidRef::Gloas(&bid),
        &parent_block,
        head_state,
        &ctx.store,
    );
    assert!(matches!(result, Ok(true)), "got: {result:?}");
}

#[test]
fn parent_payload_exit_from_other_address_does_not_exit_builder() {
    if !fork_name_from_env().is_some_and(|f| f.gloas_enabled()) {
        return;
    }
    let ctx = TestContext::new();
    let head = ctx.canonical_head.cached_head();
    let head_state = &head.snapshot.beacon_state;
    let builder = head_state.get_builder(0).expect("builder 0 should exist");
    let parent_block =
        ctx.slot_1_proto_block(exit_test_parent_root(), exit_test_parent_payload_hash());
    ctx.put_envelope_with_builder_exit(
        exit_test_parent_root(),
        BuilderExitRequest {
            source_address: Address::repeat_byte(0xee),
            pubkey: builder.pubkey,
        },
    );

    let bid = exit_test_bid(exit_test_parent_payload_hash());
    let result = parent_payload_exits_builder::<T>(
        ExecutionPayloadBidRef::Gloas(&bid),
        &parent_block,
        head_state,
        &ctx.store,
    );
    assert!(matches!(result, Ok(false)), "got: {result:?}");
}

#[test]
fn parent_payload_exit_check_skipped_when_bid_builds_on_empty_parent() {
    if !fork_name_from_env().is_some_and(|f| f.gloas_enabled()) {
        return;
    }
    let ctx = TestContext::new();
    let head = ctx.canonical_head.cached_head();
    let head_state = &head.snapshot.beacon_state;
    let parent_block =
        ctx.slot_1_proto_block(exit_test_parent_root(), exit_test_parent_payload_hash());

    let bid = exit_test_bid(ExecutionBlockHash::repeat_byte(0x11));
    let result = parent_payload_exits_builder::<T>(
        ExecutionPayloadBidRef::Gloas(&bid),
        &parent_block,
        head_state,
        &ctx.store,
    );
    assert!(matches!(result, Ok(false)), "got: {result:?}");
}

#[test]
fn parent_payload_exit_check_uses_summary_after_body_pruning() {
    if !fork_name_from_env().is_some_and(|f| f.gloas_enabled()) {
        return;
    }
    let ctx = TestContext::new();
    let head = ctx.canonical_head.cached_head();
    let head_state = &head.snapshot.beacon_state;
    let builder = head_state.get_builder(0).expect("builder 0 should exist");
    let parent_block =
        ctx.slot_1_proto_block(exit_test_parent_root(), exit_test_parent_payload_hash());
    ctx.put_envelope_with_builder_exit(
        exit_test_parent_root(),
        BuilderExitRequest {
            source_address: builder.execution_address,
            pubkey: builder.pubkey,
        },
    );
    ctx.store
        .do_atomically_with_block_and_blobs_cache(vec![StoreOp::DeletePayload(
            exit_test_parent_root(),
        )])
        .expect("should prune payload body");

    let bid = exit_test_bid(exit_test_parent_payload_hash());
    let result = parent_payload_exits_builder::<T>(
        ExecutionPayloadBidRef::Gloas(&bid),
        &parent_block,
        head_state,
        &ctx.store,
    );
    assert!(matches!(result, Ok(true)), "got: {result:?}");
}

#[test]
fn parent_payload_exit_check_needs_parent_envelope() {
    if !fork_name_from_env().is_some_and(|f| f.gloas_enabled()) {
        return;
    }
    let ctx = TestContext::new();
    let head = ctx.canonical_head.cached_head();
    let head_state = &head.snapshot.beacon_state;
    let parent_block =
        ctx.slot_1_proto_block(exit_test_parent_root(), exit_test_parent_payload_hash());

    let bid = exit_test_bid(exit_test_parent_payload_hash());
    let result = parent_payload_exits_builder::<T>(
        ExecutionPayloadBidRef::Gloas(&bid),
        &parent_block,
        head_state,
        &ctx.store,
    );
    assert!(
        matches!(
            result,
            Err(PayloadBidError::ParentExecutionPayloadUnknown { .. })
        ),
        "got: {result:?}"
    );
}

#[test]
fn execution_payment_nonzero() {
    if !fork_name_from_env().is_some_and(|f| f.gloas_enabled()) {
        return;
    }
    let ctx = TestContext::new();
    let gossip = ctx.gossip_ctx();
    let slot = Slot::new(1);
    seed_preferences(&ctx, slot, Address::ZERO, 30_000_000);

    let mut bid = ctx.make_bid(
        slot,
        0,
        Address::ZERO,
        30_000_000,
        0,
        ctx.genesis_block_root,
    );
    *bid.execution_payment_mut() = 42;
    let result = GossipVerifiedPayloadBid::new(ctx.sign_bid(bid), &gossip);
    assert!(matches!(
        result,
        Err(PayloadBidError::ExecutionPaymentNonZero { .. })
    ));
}

#[test]
fn unknown_builder_index() {
    if !fork_name_from_env().is_some_and(|f| f.gloas_enabled()) {
        return;
    }
    let ctx = TestContext::new();
    let gossip = ctx.gossip_ctx();
    let slot = Slot::new(1);
    seed_preferences(&ctx, slot, Address::ZERO, 30_000_000);

    // Use a builder_index that doesn't exist in the registry.
    let bid = ctx.make_signed_bid(
        slot,
        9999,
        Address::ZERO,
        30_000_000,
        100,
        ctx.genesis_block_root,
    );
    let result = GossipVerifiedPayloadBid::new(bid, &gossip);
    assert!(matches!(
        result,
        Err(PayloadBidError::InvalidBuilder {
            builder_index: 9999
        })
    ));
}

#[test]
fn inactive_builder() {
    if !fork_name_from_env().is_some_and(|f| f.gloas_enabled()) {
        return;
    }
    let ctx = TestContext::new();
    let gossip = ctx.gossip_ctx();
    let slot = Slot::new(1);
    seed_preferences(&ctx, slot, Address::ZERO, 30_000_000);

    let bid = ctx.make_signed_bid(
        slot,
        ctx.inactive_builder_index,
        Address::ZERO,
        30_000_000,
        100,
        ctx.genesis_block_root,
    );
    let result = GossipVerifiedPayloadBid::new(bid, &gossip);
    assert!(matches!(
        result,
        Err(PayloadBidError::InvalidBuilder { .. })
    ));
}

#[test]
fn builder_cant_cover_bid() {
    if !fork_name_from_env().is_some_and(|f| f.gloas_enabled()) {
        return;
    }
    let ctx = TestContext::new();
    let gossip = ctx.gossip_ctx();
    let slot = Slot::new(1);
    seed_preferences(&ctx, slot, Address::ZERO, 30_000_000);

    // Builder index 0 exists but bid value far exceeds their balance.
    let bid = ctx.make_signed_bid(
        slot,
        0,
        Address::ZERO,
        30_000_000,
        u64::MAX,
        ctx.genesis_block_root,
    );
    let result = GossipVerifiedPayloadBid::new(bid, &gossip);
    assert!(matches!(
        result,
        Err(PayloadBidError::BuilderCantCoverBid { .. })
    ));
}

// Regression guard for stale gossip bids: `verify_bid_state_conditions` is what bid selection
// re-runs against the production state so a gossip bid whose builder can no longer cover it is
// dropped, rather than winning selection and failing the whole block at `per_block_processing`. A
// coverable bid passes; the same bid at an uncoverable value is rejected.
#[test]
fn bid_state_conditions_reject_uncoverable_bid() {
    if !fork_name_from_env().is_some_and(|f| f.gloas_enabled()) {
        return;
    }
    let ctx = TestContext::new();
    let slot = Slot::new(1);
    let head = ctx.canonical_head.cached_head();
    let state = &head.snapshot.beacon_state;

    let coverable = ctx.make_signed_bid(
        slot,
        0,
        Address::ZERO,
        30_000_000,
        100,
        ctx.genesis_block_root,
    );
    assert!(verify_bid_state_conditions(coverable.message(), state, &ctx.spec).is_ok());

    let uncoverable = ctx.make_signed_bid(
        slot,
        0,
        Address::ZERO,
        30_000_000,
        u64::MAX,
        ctx.genesis_block_root,
    );
    assert!(matches!(
        verify_bid_state_conditions(uncoverable.message(), state, &ctx.spec),
        Err(PayloadBidError::BuilderCantCoverBid { .. })
    ));
}

#[test]
fn bid_state_conditions_reject_inactive_builder_before_coverage() {
    if !fork_name_from_env().is_some_and(|f| f.gloas_enabled()) {
        return;
    }
    let ctx = TestContext::new();
    let head = ctx.canonical_head.cached_head();
    let state = &head.snapshot.beacon_state;

    let bid = ctx.make_signed_bid(
        Slot::new(1),
        ctx.inactive_builder_index,
        Address::ZERO,
        30_000_000,
        u64::MAX,
        ctx.genesis_block_root,
    );
    assert!(matches!(
        verify_bid_state_conditions(bid.message(), state, &ctx.spec),
        Err(PayloadBidError::InvalidBuilder { .. })
    ));
}

#[test]
fn bid_state_conditions_reject_wrong_version_before_coverage() {
    if !fork_name_from_env().is_some_and(|f| f.gloas_enabled()) {
        return;
    }
    let ctx = TestContext::new();
    let head = ctx.canonical_head.cached_head();
    let mut state = head.snapshot.beacon_state.clone();

    let keypair = &ctx.keypairs[NUM_BUILDERS + 1];
    let builder_index = state
        .add_builder_to_registry(
            PublicKeyBytes::from(keypair.pk.clone()),
            PAYLOAD_BUILDER_VERSION + 1,
            builder_withdrawal_credentials(&keypair.pk, &ctx.spec),
            BUILDER_BALANCE,
            Slot::new(0),
            &ctx.spec,
        )
        .expect("should register builder");

    let bid = ctx.make_signed_bid(
        Slot::new(1),
        builder_index,
        Address::ZERO,
        30_000_000,
        u64::MAX,
        ctx.genesis_block_root,
    );
    assert!(matches!(
        verify_bid_state_conditions(bid.message(), &state, &ctx.spec),
        Err(PayloadBidError::InvalidBuilderVersion { .. })
    ));
}

#[test]
fn parent_block_root_unknown() {
    if !fork_name_from_env().is_some_and(|f| f.gloas_enabled()) {
        return;
    }
    let ctx = TestContext::new();
    let gossip = ctx.gossip_ctx();
    let slot = Slot::new(1);
    seed_preferences(&ctx, slot, Address::ZERO, 30_000_000);

    // Parent block root not in fork choice.
    let unknown_root = Hash256::repeat_byte(0xff);
    let bid = ctx.make_signed_bid(slot, 0, Address::ZERO, 30_000_000, 0, unknown_root);
    let result = GossipVerifiedPayloadBid::new(bid, &gossip);
    assert!(result.is_err(), "expected error, got Ok");
    let err = result.unwrap_err();
    assert!(
        matches!(err, PayloadBidError::ParentBlockRootUnknown { .. }),
        "expected ParentBlockRootUnknown, got: {err:?}"
    );
}

#[test]
fn parent_block_root_not_canonical() {
    if !fork_name_from_env().is_some_and(|f| f.gloas_enabled()) {
        return;
    }
    let ctx = TestContext::new();
    let gossip = ctx.gossip_ctx();
    // The non-canonical fork block is at slot 1, so use slot 2 to satisfy the `bid.slot > parent
    // block slot` rule and exercise the  bid descendant from parent check specifically.
    ctx.slot_clock.set_slot(1);
    ctx.slot_clock
        .advance_time(ctx.spec.get_payload_attestation_due());
    let slot = Slot::new(2);
    seed_preferences(&ctx, slot, Address::ZERO, 30_000_000);

    let fork_root = ctx.insert_non_canonical_block();
    let bid = ctx.make_signed_bid(slot, 0, Address::ZERO, 30_000_000, 0, fork_root);
    let result = GossipVerifiedPayloadBid::new(bid, &gossip);
    assert!(result.is_err(), "expected error, got Ok");
    let err = result.unwrap_err();
    assert!(
        matches!(err, PayloadBidError::BidNotCompatibleWithHead { .. }),
        "expected BidNotCompatibleWithHead, got: {err:?}"
    );
}

#[test]
fn bid_slot_not_after_parent() {
    if !fork_name_from_env().is_some_and(|f| f.gloas_enabled()) {
        return;
    }
    let ctx = TestContext::new();
    let gossip = ctx.gossip_ctx();
    // The genesis (parent) block is at slot 0, so a bid at slot 0 is not for a higher slot than
    // its parent and must be rejected.
    let slot = Slot::new(0);
    seed_preferences(&ctx, slot, Address::ZERO, 30_000_000);

    let bid = ctx.make_signed_bid(
        slot,
        0,
        Address::ZERO,
        30_000_000,
        0,
        ctx.genesis_block_root,
    );
    let result = GossipVerifiedPayloadBid::new(bid, &gossip);
    assert!(
        matches!(
            result,
            Err(PayloadBidError::BidNotDescendantOfParent { .. })
        ),
        "expected BidNotDescendantOfParent, got: {result:?}"
    );
}

#[test]
fn invalid_blob_kzg_commitments() {
    if !fork_name_from_env().is_some_and(|f| f.gloas_enabled()) {
        return;
    }
    let ctx = TestContext::new();
    let gossip = ctx.gossip_ctx();
    let slot = Slot::new(1);
    seed_preferences(&ctx, slot, Address::ZERO, 30_000_000);

    let max_blobs = ctx
        .spec
        .max_blobs_per_block(slot.epoch(E::slots_per_epoch())) as usize;
    let commitments: Vec<KzgCommitment> = (0..=max_blobs)
        .map(|_| KzgCommitment::empty_for_testing())
        .collect();

    let mut bid = ctx.make_bid(
        slot,
        0,
        Address::ZERO,
        30_000_000,
        0,
        ctx.genesis_block_root,
    );
    *bid.blob_kzg_commitments_mut() = ProgressiveVariableList::new(commitments).unwrap();
    let bid = ctx.sign_bid(bid);
    let result = GossipVerifiedPayloadBid::new(bid, &gossip);
    assert!(matches!(
        result,
        Err(PayloadBidError::InvalidBlobKzgCommitments { .. })
    ));
}

#[test]
fn bad_signature() {
    if !fork_name_from_env().is_some_and(|f| f.gloas_enabled()) {
        return;
    }
    let ctx = TestContext::new();
    let gossip = ctx.gossip_ctx();
    let slot = Slot::new(1);
    seed_preferences(&ctx, slot, Address::ZERO, 30_000_000);

    // All checks pass but signature is empty/invalid.
    let bid = ctx.make_signed_bid(
        slot,
        0,
        Address::ZERO,
        30_000_000,
        0,
        ctx.genesis_block_root,
    );
    let bid_parent = BidParent::from_bid(bid.message());
    let result = GossipVerifiedPayloadBid::new(bid, &gossip);
    assert!(matches!(result, Err(PayloadBidError::BadSignature)));
    assert_eq!(ctx.bid_cache.builder_bid_count(&slot, bid_parent, 0), 0);
    assert!(ctx.bid_cache.get_highest_bid(slot, bid_parent).is_none());
}

#[test]
fn valid_bid_after_empty_genesis_uses_parent_payload_gas_limit() {
    if !fork_name_from_env().is_some_and(|f| f.gloas_enabled()) {
        return;
    }
    let ctx = TestContext::new();
    let gossip = ctx.gossip_ctx();
    let slot = Slot::new(1);
    seed_preferences(&ctx, slot, Address::ZERO, 30_000_000);

    let bid = ctx.sign_bid(ctx.make_bid(
        slot,
        0,
        Address::ZERO,
        30_000_000,
        0,
        ctx.genesis_block_root,
    ));
    let result = GossipVerifiedPayloadBid::new(bid, &gossip);
    assert!(
        result.is_ok(),
        "expected Ok, got: {:?}",
        result.unwrap_err()
    );
}

#[test]
fn valid_bid_with_parent_in_previous_epoch() {
    if !fork_name_from_env().is_some_and(|fork| fork.gloas_enabled()) {
        return;
    }
    let epoch_start = E::slots_per_epoch();
    for (current_slot, bid_slot) in [
        (epoch_start - 1, epoch_start),
        (epoch_start, epoch_start),
        (epoch_start + 1, epoch_start + 1),
    ] {
        let ctx = TestContext::new();
        ctx.slot_clock.set_slot(current_slot);
        ctx.slot_clock
            .advance_time(ctx.spec.get_payload_attestation_due());
        let slot = Slot::new(bid_slot);
        seed_preferences(&ctx, slot, Address::ZERO, 30_000_000);
        let parent_state = &ctx.canonical_head.cached_head().snapshot.beacon_state;
        let prev_randao = *parent_state
            .get_randao_mix(parent_state.current_epoch())
            .unwrap();
        let bid = if ctx.spec.fork_name_at_slot::<E>(slot).heze_enabled() {
            ExecutionPayloadBid::Heze(ExecutionPayloadBidHeze {
                slot,
                builder_index: 0,
                fee_recipient: Address::ZERO,
                gas_limit: 30_000_000,
                parent_block_root: ctx.genesis_block_root,
                parent_block_hash: ctx.execution_parent_hash(),
                prev_randao,
                ..ExecutionPayloadBidHeze::default()
            })
        } else {
            ExecutionPayloadBid::Gloas(ExecutionPayloadBidGloas {
                slot,
                builder_index: 0,
                fee_recipient: Address::ZERO,
                gas_limit: 30_000_000,
                parent_block_root: ctx.genesis_block_root,
                parent_block_hash: ctx.execution_parent_hash(),
                prev_randao,
                ..ExecutionPayloadBidGloas::default()
            })
        };
        let bid = ctx.sign_bid(bid);
        let result = GossipVerifiedPayloadBid::new(bid, &ctx.gossip_ctx());
        assert!(
            result.is_ok(),
            "clock {current_slot}, bid {bid_slot}: {result:?}"
        );
    }
}

#[test]
fn two_builders_coexist_in_cache() {
    if !fork_name_from_env().is_some_and(|f| f.gloas_enabled()) {
        return;
    }
    let ctx = TestContext::new();
    let gossip = ctx.gossip_ctx();
    let slot = Slot::new(1);
    seed_preferences(&ctx, slot, Address::ZERO, 30_000_000);

    let bid_0 = ctx.sign_bid(ctx.make_bid(
        slot,
        0,
        Address::ZERO,
        30_000_000,
        0,
        ctx.genesis_block_root,
    ));
    let result_0 = GossipVerifiedPayloadBid::new(bid_0, &gossip);
    assert!(
        result_0.is_ok(),
        "builder 0 should pass: {:?}",
        result_0.unwrap_err()
    );

    // Builder 1 must bid strictly higher than builder 0's cached value.
    let bid_1 = ctx.sign_bid(ctx.make_bid(
        slot,
        1,
        Address::ZERO,
        30_000_000,
        1,
        ctx.genesis_block_root,
    ));
    let result_1 = GossipVerifiedPayloadBid::new(bid_1, &gossip);
    assert!(
        result_1.is_ok(),
        "builder 1 should pass: {:?}",
        result_1.unwrap_err()
    );

    // Both builders should be seen.
    let bid_parent = BidParent {
        parent_block_hash: ctx.execution_parent_hash(),
        parent_block_root: ctx.genesis_block_root,
    };
    assert_eq!(ctx.bid_cache.builder_bid_count(&slot, bid_parent, 0), 1);
    assert_eq!(ctx.bid_cache.builder_bid_count(&slot, bid_parent, 1), 1);

    let highest = ctx
        .bid_cache
        .get_highest_bid(slot, bid_parent)
        .expect("should have highest bid");
    assert_eq!(highest.message().value(), 1);
    assert_eq!(highest.message().builder_index(), 1);
}

#[test]
fn bid_equal_to_cached_value_rejected() {
    if !fork_name_from_env().is_some_and(|f| f.gloas_enabled()) {
        return;
    }
    let ctx = TestContext::new();
    let gossip = ctx.gossip_ctx();
    let slot = Slot::new(1);
    seed_preferences(&ctx, slot, Address::ZERO, 30_000_000);

    // Seed a cached bid with value 100.
    let high_bid = GossipVerifiedPayloadBid {
        signed_bid: ctx.make_signed_bid(
            slot,
            99,
            Address::ZERO,
            30_000_000,
            100,
            ctx.genesis_block_root,
        ),
    };
    ctx.bid_cache.observe_bid(high_bid);

    // Submit a bid with exactly the same value — should be rejected.
    let equal_bid = ctx.make_signed_bid(
        slot,
        1,
        Address::ZERO,
        30_000_000,
        100,
        ctx.genesis_block_root,
    );
    let result = GossipVerifiedPayloadBid::new(equal_bid, &gossip);
    assert!(matches!(
        result,
        Err(PayloadBidError::BidValueBelowCached {
            cached_value: 100,
            incoming_value: 100,
        })
    ));
}

#[test]
fn il_bits_inclusivity_checks_are_not_applied_for_gloas_bids() {
    if !fork_name_from_env().is_some_and(|f| f.gloas_enabled() && !f.heze_enabled()) {
        return;
    }
    let ctx = TestContext::new();
    let gossip = ctx.gossip_ctx();
    let slot = Slot::new(1);
    seed_preferences(&ctx, slot, Address::ZERO, 30_000_000);

    // a gloas bid carries no inclusion list bits, so it could never claim the stored list
    // the check would reject it at Heze, so `Ok` proves the check was not applied
    let inclusion_list_committee = ctx.inclusion_list_committee(slot - 1);
    seed_inclusion_list(&ctx, slot - 1, &[inclusion_list_committee[0]], true);

    let bid = ctx.sign_bid(ctx.make_bid(
        slot,
        0,
        Address::ZERO,
        30_000_000,
        0,
        ctx.genesis_block_root,
    ));
    let result = GossipVerifiedPayloadBid::new(bid, &gossip);
    assert!(
        result.is_ok(),
        "expected Ok, got: {:?}",
        result.unwrap_err()
    );
}

#[test]
fn bid_il_bits_not_inclusive() {
    if !fork_name_from_env().is_some_and(|f| f.heze_enabled()) {
        return;
    }
    let ctx = TestContext::new();
    let gossip = ctx.gossip_ctx();

    let bid_slot = Slot::new(1);
    let inclusion_list_slot = bid_slot - 1;
    let inclusion_list_committee = ctx.inclusion_list_committee(inclusion_list_slot);
    // committee positions repeat when a slot has fewer validators than the committee size
    let claimed_member = inclusion_list_committee[0];
    let unclaimed_member = *inclusion_list_committee
        .iter()
        .find(|index| **index != claimed_member)
        .unwrap();

    seed_inclusion_list(
        &ctx,
        inclusion_list_slot,
        &[claimed_member, unclaimed_member],
        true,
    );
    seed_preferences(&ctx, bid_slot, Address::ZERO, 30_000_000);

    let bid = ctx.sign_bid(ExecutionPayloadBid::Heze(ExecutionPayloadBidHeze {
        slot: bid_slot,
        builder_index: 0,
        fee_recipient: Address::ZERO,
        gas_limit: 30_000_000,
        value: 0,
        parent_block_root: ctx.genesis_block_root,
        parent_block_hash: ctx.execution_parent_hash(),
        prev_randao: ctx.expected_prev_randao(),
        // inclusion list bits vector only claims one of the two members we hold lists from
        inclusion_list_bits: inclusion_list_bits_for_validators(
            &inclusion_list_committee,
            &[claimed_member],
        ),
        ..ExecutionPayloadBidHeze::default()
    }));

    let result = GossipVerifiedPayloadBid::new(bid, &gossip);
    assert!(
        matches!(
            result,
            Err(PayloadBidError::InclusionListBitsNotInclusive { slot }) if slot == bid_slot
        ),
        "unexpected result: {result:?}"
    );
}

#[test]
fn bid_il_bits_are_inclusive() {
    if !fork_name_from_env().is_some_and(|f| f.heze_enabled()) {
        return;
    }
    let ctx = TestContext::new();
    let gossip = ctx.gossip_ctx();

    let bid_slot = Slot::new(1);
    let inclusion_list_slot = bid_slot - 1;
    let inclusion_list_committee = ctx.inclusion_list_committee(inclusion_list_slot);

    seed_inclusion_list(
        &ctx,
        inclusion_list_slot,
        &inclusion_list_committee[0..2],
        true,
    );
    seed_preferences(&ctx, bid_slot, Address::ZERO, 30_000_000);

    let bid = ctx.sign_bid(ExecutionPayloadBid::Heze(ExecutionPayloadBidHeze {
        slot: bid_slot,
        builder_index: 0,
        fee_recipient: Address::ZERO,
        gas_limit: 30_000_000,
        value: 0,
        parent_block_root: ctx.genesis_block_root,
        parent_block_hash: ctx.execution_parent_hash(),
        prev_randao: ctx.expected_prev_randao(),
        inclusion_list_bits: inclusion_list_bits_for_validators(
            &inclusion_list_committee,
            &inclusion_list_committee[0..2],
        ),
        ..ExecutionPayloadBidHeze::default()
    }));

    let result = GossipVerifiedPayloadBid::new(bid, &gossip);
    assert!(
        result.is_ok(),
        "expected Ok, got: {:?}",
        result.unwrap_err()
    );
}

#[test]
fn bid_il_bits_checked_against_slot_before_bid() {
    if !fork_name_from_env().is_some_and(|f| f.heze_enabled()) {
        return;
    }
    let ctx = TestContext::new();
    let gossip = ctx.gossip_ctx();

    let bid_slot = Slot::new(1);
    seed_preferences(&ctx, bid_slot, Address::ZERO, 30_000_000);

    // lists stored for the bid's own slot must not be consulted
    // the check looks at the slot preceding the bid's slot, which holds nothing in our case
    let inclusion_list_committee = ctx.inclusion_list_committee(bid_slot);
    seed_inclusion_list(&ctx, bid_slot, &inclusion_list_committee[..3], true);

    // the bid claims nothing, so it would fail against the seeded slot if that were consulted
    let bid = ctx.sign_bid(ExecutionPayloadBid::Heze(ExecutionPayloadBidHeze {
        slot: bid_slot,
        builder_index: 0,
        fee_recipient: Address::ZERO,
        gas_limit: 30_000_000,
        value: 0,
        parent_block_root: ctx.genesis_block_root,
        parent_block_hash: ctx.execution_parent_hash(),
        prev_randao: ctx.expected_prev_randao(),
        ..ExecutionPayloadBidHeze::default()
    }));

    let result = GossipVerifiedPayloadBid::new(bid, &gossip);
    assert!(
        result.is_ok(),
        "bid should pass, only the prior slot's lists are checked: {:?}",
        result.unwrap_err()
    );
}

#[test]
fn bid_il_bits_checks_consider_only_timely_inclusion_lists() {
    if !fork_name_from_env().is_some_and(|f| f.heze_enabled()) {
        return;
    }
    let ctx = TestContext::new();
    let gossip = ctx.gossip_ctx();

    let bid_slot = Slot::new(1);
    let inclusion_list_slot = bid_slot - 1;
    let inclusion_list_committee = ctx.inclusion_list_committee(inclusion_list_slot);

    // committee positions repeat when a slot has fewer validators than the committee size
    let timely_submitter = inclusion_list_committee[0];
    let late_submitter = *inclusion_list_committee
        .iter()
        .find(|index| **index != timely_submitter)
        .unwrap();

    seed_inclusion_list(&ctx, inclusion_list_slot, &[timely_submitter], true);
    seed_inclusion_list(&ctx, inclusion_list_slot, &[late_submitter], false);
    seed_preferences(&ctx, bid_slot, Address::ZERO, 30_000_000);

    let bid = ctx.sign_bid(ExecutionPayloadBid::Heze(ExecutionPayloadBidHeze {
        slot: bid_slot,
        builder_index: 0,
        fee_recipient: Address::ZERO,
        gas_limit: 30_000_000,
        value: 0,
        parent_block_root: ctx.genesis_block_root,
        parent_block_hash: ctx.execution_parent_hash(),
        prev_randao: ctx.expected_prev_randao(),
        // the bid only claims the bits of the validator that sent a timely inclusion list
        inclusion_list_bits: inclusion_list_bits_for_validators(
            &inclusion_list_committee,
            &[timely_submitter],
        ),
        ..ExecutionPayloadBidHeze::default()
    }));

    let result = GossipVerifiedPayloadBid::new(bid, &gossip);
    assert!(
        result.is_ok(),
        "expected Ok, got: {:?}",
        result.unwrap_err()
    );
}

#[test]
fn bid_il_bits_empty_claim_passes_against_empty_store() {
    if !fork_name_from_env().is_some_and(|f| f.heze_enabled()) {
        return;
    }
    let ctx = TestContext::new();
    let gossip = ctx.gossip_ctx();

    let bid_slot = Slot::new(1);
    seed_preferences(&ctx, bid_slot, Address::ZERO, 30_000_000);

    // nothing stored for the slot preceding the bid's slot and nothing claimed by the bid;
    // this is the situation of the first Heze bid at the fork boundary
    let bid = ctx.sign_bid(ExecutionPayloadBid::Heze(ExecutionPayloadBidHeze {
        slot: bid_slot,
        builder_index: 0,
        fee_recipient: Address::ZERO,
        gas_limit: 30_000_000,
        value: 0,
        parent_block_root: ctx.genesis_block_root,
        parent_block_hash: ctx.execution_parent_hash(),
        prev_randao: ctx.expected_prev_randao(),
        ..ExecutionPayloadBidHeze::default()
    }));

    let result = GossipVerifiedPayloadBid::new(bid, &gossip);
    assert!(
        result.is_ok(),
        "expected Ok, got: {:?}",
        result.unwrap_err()
    );
}

#[test]
fn bid_il_bits_claiming_more_than_stored_are_inclusive() {
    if !fork_name_from_env().is_some_and(|f| f.heze_enabled()) {
        return;
    }
    let ctx = TestContext::new();
    let gossip = ctx.gossip_ctx();

    let bid_slot = Slot::new(1);
    let inclusion_list_slot = bid_slot - 1;
    let inclusion_list_committee = ctx.inclusion_list_committee(inclusion_list_slot);

    seed_inclusion_list(
        &ctx,
        inclusion_list_slot,
        &inclusion_list_committee[0..2],
        true,
    );
    seed_preferences(&ctx, bid_slot, Address::ZERO, 30_000_000);

    // inclusivity is one-directional: the bid may claim members the node holds no list from
    let bid = ctx.sign_bid(ExecutionPayloadBid::Heze(ExecutionPayloadBidHeze {
        slot: bid_slot,
        builder_index: 0,
        fee_recipient: Address::ZERO,
        gas_limit: 30_000_000,
        value: 0,
        parent_block_root: ctx.genesis_block_root,
        parent_block_hash: ctx.execution_parent_hash(),
        prev_randao: ctx.expected_prev_randao(),
        inclusion_list_bits: inclusion_list_bits_for_validators(
            &inclusion_list_committee,
            &inclusion_list_committee,
        ),
        ..ExecutionPayloadBidHeze::default()
    }));

    let result = GossipVerifiedPayloadBid::new(bid, &gossip);
    assert!(
        result.is_ok(),
        "expected Ok, got: {:?}",
        result.unwrap_err()
    );
}

#[test]
fn bid_il_bits_check_at_heze_boundary() {
    // A bid for the first Heze slot, received during the last Gloas slot
    // The inclusion list slot is a Gloas slot, so the node holds no lists for it and the check passes
    if fork_name_from_env() != Some(ForkName::Gloas) {
        return;
    }
    let mut ctx = TestContext::new();
    let heze_fork_epoch = Epoch::new(1);
    ctx.spec.heze_fork_epoch = Some(heze_fork_epoch);
    let bid_slot = heze_fork_epoch.start_slot(E::slots_per_epoch());
    ctx.slot_clock.set_slot((bid_slot - 1).as_u64());
    seed_preferences(&ctx, bid_slot, Address::ZERO, 30_000_000);
    let gossip = ctx.gossip_ctx();

    let bid = ctx.sign_bid(ctx.make_bid(
        bid_slot,
        0,
        Address::ZERO,
        30_000_000,
        0,
        ctx.genesis_block_root,
    ));
    let result = GossipVerifiedPayloadBid::new(bid, &gossip);
    assert!(
        result.is_ok(),
        "expected Ok, got: {:?}",
        result.unwrap_err()
    );
}
