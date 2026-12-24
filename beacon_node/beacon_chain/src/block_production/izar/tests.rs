use super::*;
use crate::test_utils::{BeaconChainHarness, EphemeralHarnessType, HARNESS_GENESIS_TIME};
use state_processing::per_epoch_processing::izar::initialize_attesting_sets;
use types::{
    Domain, ForkName, MinimalEthSpec, SignedRoot, compute_vrf_proof_root,
    test_utils::izar::empty_izar_state_bytes, xmss_sign,
};
type E = MinimalEthSpec;
type H = BeaconChainHarness<EphemeralHarnessType<E>>;

/// Commit to deterministic leaves for the first 16 slots and use zero sibling roots above them.
fn vrf_proof(slot: Slot) -> VrfProof {
    use types::{Bytes40, compute_vrf_leaf, hash_vrf_nodes};
    let mut layer = (0..16)
        .map(|i| compute_vrf_leaf(&Bytes40::ZERO, i))
        .collect::<Vec<_>>();
    let mut proof = VrfProof::default();
    for level in 0..4 {
        proof[level + 1] = layer[(slot.as_usize() >> level) ^ 1];
        layer = layer
            .as_chunks::<2>()
            .0
            .iter()
            .map(|[left, right]| hash_vrf_nodes(left, right))
            .collect();
    }
    proof
}

fn genesis_harness() -> (H, Vec<xmss::XmssSecretKey>) {
    let mut spec = ForkName::Izar.make_genesis_spec(E::default_spec());
    spec.core_size = 16;
    spec.orbit_size = 16;
    let mut state = BeaconState::<E>::from_ssz_bytes(&empty_izar_state_bytes(), &spec).unwrap();
    let slot = Slot::new(1);
    let proof = vrf_proof(slot);
    let root = compute_vrf_proof_root(&proof, slot).unwrap();
    let keys = (1..=32)
        .map(|seed| xmss::XmssSecretKey::from_seed_pruned(&[seed; 32], 0..=31).unwrap())
        .collect::<Vec<_>>();
    for key in &keys {
        let index = state
            .add_izar_validator_to_registry(
                &key.public_key(),
                root,
                Hash256::ZERO,
                32_000_000_000,
                &spec,
            )
            .unwrap();
        let validator = state.get_validator_mut(index).unwrap();
        validator.activation_epoch = E::genesis_epoch();
        validator.activation_eligibility_epoch = E::genesis_epoch();
    }
    *state.fork_mut() = spec.fork_at_epoch(E::genesis_epoch());
    *state.genesis_time_mut() = HARNESS_GENESIS_TIME;
    *state.genesis_validators_root_mut() = state.update_validators_tree_hash_cache().unwrap();
    initialize_attesting_sets(&mut state, &spec).unwrap();
    let hash = execution_layer::test_utils::generate_genesis_block(Default::default(), 0)
        .unwrap()
        .block_hash;
    *state.latest_block_hash_mut().unwrap() = hash;
    let bid = state.latest_execution_payload_bid_mut().unwrap();
    bid.parent_block_hash = hash;
    // Use the v1.7.3 ssz_nil vector as an independent commitment for the first proposal.
    bid.execution_requests_root =
        "0x0b80410cfa53bcf5287d3c0fe0a5aed81982300c242b365a7bb2ee5af2a5c661"
            .parse()
            .unwrap();
    state.latest_block_header_mut().body_root =
        state_processing::genesis::genesis_block(&state, &spec)
            .unwrap()
            .body_root();
    let harness = H::builder(E::default())
        .spec(spec.clone().into())
        .deterministic_keypairs(keys.len())
        .node_custody_type(crate::custody_context::NodeCustodyType::Supernode)
        .genesis_state_ephemeral_store(state)
        .mock_execution_layer()
        .build();
    harness.advance_slot();
    (harness, keys)
}

#[tokio::test]
async fn proposer_preferences_gossip() {
    use crate::proposer_preferences_verification::ProposerPreferencesError;
    use types::{ProposerPreferences, SignedProposerPreferencesIzar};
    let (harness, keys) = genesis_harness();
    let chain = &harness.chain;
    let state = harness.get_current_state();
    let domain = chain.spec.get_domain(
        state.current_epoch(),
        Domain::ProposerPreferences,
        &state.fork(),
        state.genesis_validators_root(),
    );
    let proposal_slot = Slot::new(2);
    let index = state
        .get_beacon_proposer_index(proposal_slot, &chain.spec)
        .unwrap();
    let dependent_root = chain.canonical_head.cached_head().head_block_root();
    let message = ProposerPreferences {
        proposal_slot,
        validator_index: index as u64,
        dependent_root,
        fee_recipient: Default::default(),
        target_gas_limit: 30_000_000,
    };
    let mut signed = SignedProposerPreferencesIzar {
        message,
        signature: XmssSignature::empty(),
    };
    assert!(matches!(
        chain.verify_proposer_preferences_izar_for_gossip(Arc::new(signed.clone())),
        Err(ProposerPreferencesError::BadSignature)
    ));
    signed.signature = xmss_sign(&keys[index], signed.message.signing_root(domain), 0).unwrap();
    chain
        .verify_proposer_preferences_izar_for_gossip(Arc::new(signed.clone()))
        .unwrap();
    assert!(matches!(
        chain.verify_proposer_preferences_izar_for_gossip(Arc::new(signed)),
        Err(ProposerPreferencesError::AlreadySeen { .. })
    ));
}

#[tokio::test]
async fn proposer_slashing_gossip() {
    use crate::observed_operations::ObservationOutcome;
    use types::{BeaconBlockHeader, SignedBeaconBlockHeaderIzar};
    let (harness, keys) = genesis_harness();
    let chain = &harness.chain;
    let state = harness.get_current_state();
    let domain = chain.spec.get_domain(
        state.current_epoch(),
        Domain::BeaconProposer,
        &state.fork(),
        state.genesis_validators_root(),
    );
    let make_header = |leaf: u64| {
        let message = BeaconBlockHeader {
            slot: Slot::new(1),
            proposer_index: 0,
            parent_root: Hash256::ZERO,
            state_root: Hash256::ZERO,
            body_root: Hash256::repeat_byte(leaf as u8),
        };
        let signature = xmss_sign(&keys[0], message.signing_root(domain), leaf as _).unwrap();
        SignedBeaconBlockHeaderIzar { message, signature }
    };
    let slashing = ProposerSlashingIzar {
        signed_header_1: make_header(0),
        signed_header_2: make_header(1),
    };
    let mut forged = slashing.clone();
    forged.signed_header_2.signature = XmssSignature::empty();
    assert!(
        chain
            .verify_proposer_slashing_izar_for_gossip(forged)
            .is_err()
    );
    let ObservationOutcome::New(verified) = chain
        .verify_proposer_slashing_izar_for_gossip(slashing.clone())
        .unwrap()
    else {
        panic!("expected new slashing")
    };
    chain.import_proposer_slashing_izar(verified);
    assert_eq!(
        chain.op_pool.get_all_proposer_slashings_izar(),
        vec![slashing.clone()]
    );
    assert!(matches!(
        chain.verify_proposer_slashing_izar_for_gossip(slashing),
        Ok(ObservationOutcome::AlreadyKnown)
    ));
}

#[tokio::test]
async fn single_attestation_gossip() {
    use crate::attestation_verification::Error;
    use types::{AttestationData, Checkpoint, SingleAttestationIzar, SubnetId};
    let (harness, keys) = genesis_harness();
    let chain = &harness.chain;
    let slot = Slot::new(1);
    let head = chain.canonical_head.cached_head();
    let root = head.head_block_root();
    let state = &head.snapshot.beacon_state;
    let committee = state.get_beacon_committee(slot, 0).unwrap();
    let i = committee.committee[0];
    let data = AttestationData {
        slot,
        beacon_block_root: root,
        target: Checkpoint {
            root,
            epoch: E::genesis_epoch(),
        },
        ..Default::default()
    };
    let domain = chain.spec.get_domain(
        data.target.epoch,
        Domain::BeaconAttester,
        &state.fork(),
        state.genesis_validators_root(),
    );
    let signature = xmss_sign(&keys[i], data.signing_root(domain), 0).unwrap();
    let mut vote = SingleAttestationIzar {
        committee_index: 0,
        attester_index: i as u64,
        data,
        signature: XmssSignature::empty(),
    };
    assert!(matches!(
        chain.verify_single_attestation_izar_for_gossip(&vote, None),
        Err(Error::InvalidSignature)
    ));
    vote.signature = signature;
    assert!(matches!(
        chain.verify_single_attestation_izar_for_gossip(&vote, Some(SubnetId::from(u64::MAX))),
        Err(Error::InvalidSubnetId { .. })
    ));
    let verified = chain
        .verify_single_attestation_izar_for_gossip(&vote, None)
        .unwrap();
    chain.apply_attestation_to_fork_choice(&verified).unwrap();
    chain.add_to_single_attestation_pool(&verified);
    assert_eq!(chain.single_attestation_pool.read().num_signatures(), 1);
    assert!(matches!(
        chain.verify_single_attestation_izar_for_gossip(&vote, None),
        Err(Error::PriorAttestationKnown { .. })
    ));
}

#[tokio::test]
async fn reimport_local_block_and_envelope() {
    let (harness, keys) = genesis_harness();
    let expected = *harness.get_current_state().latest_block_hash().unwrap();
    assert!(matches!(
        harness
            .chain
            .check_genesis_execution_payload_is_correct()
            .await
            .unwrap(),
        crate::bellatrix_readiness::GenesisExecutionPayloadStatus::Correct(hash) if hash == expected
    ));
    make_and_import(&harness, &keys, Slot::new(1)).await;
}

async fn make_and_import(harness: &H, keys: &[xmss::XmssSecretKey], slot: Slot) -> Hash256 {
    harness.set_current_slot(slot);
    let base = ((slot.as_u64() - 1) * 3) as xmss::LeafIndex;
    let spec = harness.spec.clone();
    let proof = vrf_proof(slot);
    let mut pre = harness.get_current_state();
    complete_state_advance(&mut pre, None, slot, None, &spec).unwrap();
    pre.build_caches(&spec).unwrap();
    let parent_root = *pre.get_block_root(slot - 1).unwrap();
    let parent_envelope = harness
        .chain
        .store
        .get_payload_envelope_summary(&parent_root)
        .unwrap()
        .map(Arc::new);
    let status = harness
        .chain
        .canonical_head
        .cached_head()
        .head_payload_status();
    let (block, _, _, _, Some((envelope, _, _)), _) = harness
        .chain
        .produce_block_on_state_gloas(
            pre.clone(),
            None,
            parent_root,
            status,
            parent_envelope,
            slot,
            proof,
            GraffitiSettings::new(None, None),
            ProduceBlockVerification::VerifyRandao,
            eth2::types::BuilderConfig::empty(),
        )
        .await
        .unwrap()
    else {
        panic!("missing local envelope")
    };
    let key = &keys[block.to_ref().proposer_index() as usize];
    let domain = spec.get_domain(
        pre.current_epoch(),
        Domain::BeaconProposer,
        &pre.fork(),
        pre.genesis_validators_root(),
    );
    let signature = xmss_sign(key, block.signing_root(domain), base).unwrap();
    let signed = SignedBeaconBlock::from_block_izar(block, signature).unwrap();
    state_processing::per_block_processing(
        &mut pre,
        &signed,
        BlockSignatureStrategy::VerifyBulk,
        VerifyBlockRoot::True,
        &mut ConsensusContext::new(slot),
        &spec,
    )
    .unwrap();
    assert_eq!(pre.update_tree_hash_cache().unwrap(), signed.state_root());
    let ExecutionPayloadEnvelope::Izar(message) = Arc::unwrap_or_clone(envelope) else {
        panic!("wrong fork")
    };
    let domain = spec.get_domain(
        pre.current_epoch(),
        Domain::BeaconBuilder,
        &pre.fork(),
        pre.genesis_validators_root(),
    );
    let signature = xmss_sign(key, message.signing_root(domain), base + 1).unwrap();
    let signed_envelope =
        SignedExecutionPayloadEnvelope::Izar(SignedExecutionPayloadEnvelopeIzar {
            message,
            signature,
        });
    verify_execution_payload_envelope(
        &pre,
        &signed_envelope,
        VerifySignatures::True,
        signed.state_root(),
        &spec,
    )
    .unwrap();

    use crate::{
        AvailabilityProcessingStatus, BlockError, InvalidSignature, NotifyExecutionLayer,
        payload_envelope_verification::EnvelopeSource,
    };
    use types::BlockImportSource;

    let mut forged = signed.clone();
    let SignedBeaconBlock::Izar(block) = &mut forged else {
        unreachable!()
    };
    block.signature = XmssSignature::empty();
    let error = harness
        .chain
        .verify_block_for_gossip(Arc::new(forged))
        .await
        .expect_err("empty XMSS signature");
    assert!(matches!(
        *error.error,
        BlockError::InvalidSignature(InvalidSignature::ProposerSignature)
    ));

    let block = Arc::new(signed);
    let root = block.canonical_root();
    let verified = harness
        .chain
        .verify_block_for_gossip(block.clone())
        .await
        .unwrap();
    harness
        .chain
        .process_block(
            root,
            verified,
            NotifyExecutionLayer::Yes,
            BlockImportSource::Gossip,
            || Ok(()),
        )
        .await
        .unwrap();
    harness.process_gossip_columns(&block, None).await;
    let verified = harness
        .chain
        .verify_envelope_for_gossip(Arc::new(signed_envelope), EnvelopeSource::Gossip)
        .await
        .unwrap();
    let status = harness
        .chain
        .process_execution_payload_envelope(
            root,
            verified,
            NotifyExecutionLayer::Yes,
            BlockImportSource::Gossip,
            || Ok(()),
        )
        .await
        .unwrap();
    assert!(matches!(status,AvailabilityProcessingStatus::Imported(_, r) if r==root));
    harness.chain.recompute_head_at_current_slot().await;
    assert_eq!(
        harness.chain.canonical_head.cached_head().head_block_root(),
        root
    );

    use crate::payload_attestation_verification::Error;
    use types::{PayloadAttestationData, PayloadAttestationMessageIzar};
    let voter = pre.get_ptc(slot, &spec).unwrap().0[0];
    let data = PayloadAttestationData {
        slot,
        beacon_block_root: root,
        payload_present: true,
        blob_data_available: true,
    };
    let domain = spec.get_domain(
        pre.current_epoch(),
        Domain::PTCAttester,
        &pre.fork(),
        pre.genesis_validators_root(),
    );
    let mut vote = PayloadAttestationMessageIzar {
        data,
        validator_index: voter as u64,
        signature: XmssSignature::empty(),
    };
    let chain = &harness.chain;
    assert!(matches!(
        chain.verify_payload_attestation_message_izar_for_gossip(vote.clone()),
        Err(Error::InvalidSignature)
    ));
    vote.signature = xmss_sign(&keys[voter], vote.data.signing_root(domain), base + 2).unwrap();
    let verified = chain
        .verify_payload_attestation_message_izar_for_gossip(vote.clone())
        .unwrap();
    chain
        .apply_payload_attestation_message_izar_to_fork_choice(&verified)
        .unwrap();
    assert!(matches!(
        chain.verify_payload_attestation_message_izar_for_gossip(vote),
        Err(Error::PriorPayloadAttestationMessageKnown { .. })
    ));
    root
}

#[tokio::test]
async fn checkpoint_backfill_and_cold_reopen() {
    use crate::{
        ChainConfig, HistoricalBlockError, ServerSentEventHandler, WhenSlotSkipped,
        block_verification_types::RangeSyncBlock,
        builder::BeaconChainBuilder,
        migrate::MigratorConfig,
        payload_envelope_verification::AvailableEnvelope,
        test_utils::{
            DiskHarnessType, generate_data_column_indices_rand_order, get_kzg,
            mock_execution_layer_from_parts,
        },
    };
    use rand::{SeedableRng, rngs::StdRng};
    use slot_clock::{SlotClock, TestingSlotClock};
    use std::time::Duration;
    use store::{HotColdDB, StoreConfig, database::interface::BeaconNodeBackend};
    let (harness, keys) = genesis_harness();
    let spec = harness.spec.clone();
    let genesis_state = harness.get_current_state();
    let checkpoint_slot = Slot::new(E::slots_per_epoch());
    for slot in (1..=checkpoint_slot.as_u64() + 1).map(Slot::new) {
        make_and_import(&harness, &keys, slot).await;
    }
    let block_root_at = |slot| {
        harness
            .chain
            .block_root_at_slot(slot, WhenSlotSkipped::None)
            .unwrap()
            .unwrap()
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
        .get_state(&wss_state_root, Some(checkpoint_slot), true)
        .unwrap()
        .unwrap();

    // A second chain that starts from the checkpoint, as `weak_subjectivity_sync_test` builds
    // it.
    let directory = tempfile::tempdir().unwrap();
    let open = || -> Arc<HotColdDB<E, BeaconNodeBackend, BeaconNodeBackend>> {
        HotColdDB::open(
            &directory.path().join("chain"),
            &directory.path().join("freezer"),
            &directory.path().join("blobs"),
            |_, _, _| Ok(()),
            StoreConfig {
                prune_payloads: false,
                ..StoreConfig::default()
            },
            spec.clone(),
        )
        .unwrap()
    };
    let store = open();
    let mock = mock_execution_layer_from_parts(spec.clone(), harness.runtime.task_executor.clone());
    let slot_clock = TestingSlotClock::new(
        Slot::new(0),
        Duration::from_secs(harness.chain.genesis_time),
        spec.get_slot_duration(),
    );
    slot_clock.set_slot(harness.get_current_slot().as_u64());
    let (shutdown_tx, _shutdown_rx) = futures::channel::mpsc::channel(1);
    let beacon_chain = BeaconChainBuilder::<DiskHarnessType<E>>::new(E::default(), get_kzg(&spec))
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
        .expect("should build an Izar chain from a checkpoint");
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
        panic!("an Izar block is backfilled with its envelope");
    };
    let (envelope, columns) = envelope
        .expect("the payload of the block was revealed")
        .deconstruct();
    let SignedExecutionPayloadEnvelope::Izar(envelope) = Arc::unwrap_or_clone(envelope) else {
        panic!("the envelope of an Izar block is an Izar envelope");
    };

    let bid = block.message().body().execution_payload_bid().unwrap();
    let build_batch = |block, envelope| {
        let mut batch = blocks_to_backfill.clone();
        batch[0] = RangeSyncBlock::Gloas {
            block_root,
            block,
            envelope: Some(
                AvailableEnvelope::new(
                    Arc::new(SignedExecutionPayloadEnvelope::Izar(envelope)),
                    columns.clone(),
                    bid,
                    &harness.chain.custody_context,
                )
                .unwrap(),
            ),
        };
        batch
    };
    let mut bad_block = (*block).clone();
    let SignedBeaconBlock::Izar(ref mut signed) = bad_block else {
        panic!("expected Izar")
    };
    signed.signature = XmssSignature::empty();
    let mut bad_envelope = envelope.clone();
    bad_envelope.signature = XmssSignature::empty();
    for invalid_batch in [
        build_batch(Arc::new(bad_block), envelope),
        build_batch(block.clone(), bad_envelope),
    ] {
        assert!(matches!(
            beacon_chain
                .import_historical_block_batch(invalid_batch)
                .unwrap_err(),
            HistoricalBlockError::InvalidSignature
        ));
        assert_eq!(beacon_chain.store.get_oldest_block_slot(), checkpoint_slot);
    }
    // The valid blocks are imported, in two batches from the checkpoint back to genesis.
    let batch_size = blocks_to_backfill.len() / 2;
    for batch in blocks_to_backfill.rchunks(batch_size) {
        assert_eq!(
            beacon_chain
                .import_historical_block_batch(batch.to_vec())
                .expect("should backfill a batch of Izar blocks"),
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

    drop(beacon_chain);

    // Reopen the database to exclude hot caches from the historical reads.
    let reopened = open();
    for slot in backfill_slots {
        let root = block_root_at(slot);
        assert_eq!(
            reopened.get_full_block(&root).unwrap(),
            harness.chain.store.get_full_block(&root).unwrap()
        );
        assert_eq!(
            reopened
                .get_signed_payload_envelope(&root)
                .unwrap()
                .unwrap(),
            harness.chain.get_payload_envelope(&root).unwrap().unwrap()
        );
    }
}

/// Exercise the network-config loader and cold-start path against an independently built
/// Izar genesis. The external fixture need only contain config.yaml, genesis.ssz and
/// deposit_contract_block.txt. Validator keystores are not used by the node.
#[tokio::test]
#[ignore = "requires an external minimal Izar testnet"]
async fn external_izar_genesis() {
    use eth2_network_config::Eth2NetworkConfig;
    use ssz::Encode;
    use std::time::Duration;
    use types::RelativeEpoch;

    let dir = std::path::PathBuf::from(std::env::var_os("IZAR_TESTNET_DIR").unwrap());
    let network = Eth2NetworkConfig::load(dir.clone()).unwrap();
    let spec = network.chain_spec::<E>().unwrap();
    assert_eq!(spec.fork_name_at_epoch(E::genesis_epoch()), ForkName::Izar);
    let mut state = network
        .genesis_state::<E>(None, Duration::ZERO)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        state.as_ssz_bytes(),
        std::fs::read(dir.join("genesis.ssz")).unwrap()
    );
    let root = state.canonical_root().unwrap();
    let genesis_validators_root = state.genesis_validators_root();
    println!("state={root:?} validators={genesis_validators_root:?}");
    assert_eq!(
        state.update_validators_tree_hash_cache().unwrap(),
        genesis_validators_root
    );
    assert_eq!(state.slot(), spec.genesis_slot);
    let block = state_processing::genesis::genesis_block(&state, &spec).unwrap();
    assert_eq!(state.latest_block_header().body_root, block.body_root());
    let bid = state.latest_execution_payload_bid().unwrap();
    assert_eq!(bid.parent_block_hash, *state.latest_block_hash().unwrap());
    assert_eq!(
        bid.execution_requests_root,
        ExecutionRequestsIzar::<E>::default().tree_hash_root()
    );
    let mut recomputed = state.clone();
    initialize_attesting_sets(&mut recomputed, &spec).unwrap();
    for epoch in [E::genesis_epoch(), E::genesis_epoch() + 1] {
        let set = state.get_attesting_set(epoch).unwrap();
        println!("{epoch} core={:?} orbit={:?}", set.core(), set.orbit());
        assert_eq!(set, recomputed.get_attesting_set(epoch).unwrap());
    }
    state.build_caches(&spec).unwrap();
    let mut attesters = state
        .get_beacon_committees_at_epoch(RelativeEpoch::Current)
        .unwrap()
        .into_iter()
        .flat_map(|committee| committee.committee.iter().map(|index| *index as u64))
        .collect::<Vec<_>>();
    attesters.sort_unstable();
    let set = state.get_attesting_set(E::genesis_epoch()).unwrap();
    let mut assigned = set
        .core()
        .iter()
        .chain(set.orbit().iter())
        .copied()
        .collect::<Vec<_>>();
    assigned.sort_unstable();
    assert_eq!(attesters, assigned);
    let slot = state.slot() + 1;
    let proposer = state.get_beacon_proposer_index(slot, &spec).unwrap();
    let ptc = state.get_ptc(slot, &spec).unwrap();
    println!("{slot} proposer={proposer} ptc={ptc:?}");
    let harness = H::builder(E::default())
        .spec(spec.into())
        .deterministic_keypairs(state.validators().len())
        .node_custody_type(crate::custody_context::NodeCustodyType::Supernode)
        .genesis_state_ephemeral_store(state)
        .mock_execution_layer()
        .build();
    assert_eq!(harness.chain.head_snapshot().beacon_state_root(), root);
}

/// Run real Orbit construction and receive-side verification with the same exporter used by the
/// BN. The collector can be overridden to validate the emitted protobufs outside this process.
#[tokio::test]
#[ignore = "installs process-global recorder, run separately"]
async fn orbit_telemetry_observes_native_packing_and_verification() {
    use eth_telemetry::{Config, Protocol, Recorder, install_global, orbit};
    use std::time::Duration;

    use types::Epoch;
    let (harness, keys) = genesis_harness();
    let chain = &harness.chain;
    let spec = &harness.spec;
    let mut config = Config::new("http://127.0.0.1:1", "orbit-native", "test").unwrap();
    if let Ok(endpoint) = std::env::var("LIGHTHOUSE_ORBIT_TEST_COLLECTOR") {
        config.endpoint = endpoint.clone();
        config.settings.endpoint = endpoint;
        config.settings.protocol = Protocol::HttpProtobuf;
    }
    config.orbit_context_data = Some(serde_json::json!({
        "chain": {
            "genesis_validators_root": format!("{:#x}", chain.genesis_validators_root),
            "genesis_time_unix_seconds": chain.genesis_time,
            "slot_duration_ns": spec.get_slot_duration().as_nanos().to_string(),
        },
        "fork_digest": format!("0x{:08x}", u32::from_be_bytes(
            spec.compute_fork_digest(chain.genesis_validators_root, Epoch::new(0))
        )),
        "client_revision": "orbit-native-test", "instrumentation_revision": "orbit-native-test",
        "deployment_ref": "orbit-native-test",
        "clock": {
            "source_process_id": "initialized-at-start",
            "wall_resolution_ns": "1000", "monotonic_resolution_ns": "1",
            "monotonic_origin": "Recorder process start Instant",
        },
        "hooks": {
            "duty": {"status":"not_applicable", "description":"Beacon node only"},
            "packing": {"status":"available", "description":"Native proposal construction"},
            "verification": {"status":"available", "description":"Native local block verification"},
        },
        "signature_limits": {
            "total": spec.max_attestation_signatures_per_block,
            "orbit": spec.max_orbit_attestation_signatures_per_block,
            "attester_slashing": spec.max_attester_slashing_signatures_per_block,
            "xmss_signature_bytes": types::consts::pq::XMSS_SIGNATURE_SIZE,
        },
    }));
    let recorder = Recorder::start(config).unwrap();
    assert!(install_global(recorder.clone()).is_ok());
    for slot in (1..=3).map(Slot::new) {
        make_and_import(&harness, &keys, slot).await;
    }
    assert!(recorder.shutdown(Duration::from_secs(5)).await);
    for event in [orbit::PROPOSAL_ATTEMPT, orbit::BLOCK_VERIFICATION] {
        let (_, counts) = recorder
            .snapshot()
            .families
            .into_iter()
            .find(|(name, _)| *name == event)
            .unwrap();
        // Each slot also includes a rejected proposal with an invalid signature.
        let expected = if event == orbit::BLOCK_VERIFICATION {
            6
        } else {
            3
        };
        assert_eq!(counts.generated, expected, "{event}");
    }
}
