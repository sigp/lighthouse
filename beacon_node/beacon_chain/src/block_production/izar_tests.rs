use crate::{
    AvailabilityProcessingStatus, BeaconChainTypes, NotifyExecutionLayer, WhenSlotSkipped,
    block_verification_types::RangeSyncBlock,
    graffiti_calculator::GraffitiSettings,
    payload_envelope_verification::{AvailableEnvelope, EnvelopeSource},
    test_utils::{BeaconChainHarness, DiskHarnessType, EphemeralHarnessType, HARNESS_GENESIS_TIME},
};
use eth2::types::{BuilderConfig, BuilderEntry, RequestAuth, RequestAuthData, SignedRequestAuth};
use execution_layer::test_utils::generate_genesis_header;
use genesis::{DEFAULT_ETH1_BLOCK_HASH, InteropGenesisBuilder};
use lean_vrf::VrfKey;
use slashing_protection::SlashingDatabase;
use slot_clock::{SlotClock, TestingSlotClock};
use ssz::Encode;
use std::{collections::HashMap, path::Path, sync::Arc, time::Duration};
use store::{HotColdDB, database::interface::BeaconNodeBackend};
use types::{
    BeaconState, BlockImportSource, Bytes40, Bytes80, DataColumnSidecarList, Domain, Epoch,
    EthSpec, ForkName, ForkVersionDecode, Hash256, MinimalEthSpec, RelativeEpoch,
    SignedBeaconBlock, SignedExecutionPayloadEnvelope, SignedRoot, SingleAttestationIzar, Slot,
    SubnetId, ValidatorPqRegistration, xmss_ext::VrfProof, xmss_message,
};
use xmss::XmssSecretKey;
use xmss_leaf_counter::KeyLeaves;

type E = MinimalEthSpec;
type Harness = BeaconChainHarness<DiskHarnessType<E>>;
type CheckpointHarness = BeaconChainHarness<EphemeralHarnessType<E>>;

async fn import_envelope<T: BeaconChainTypes<EthSpec = E>>(
    harness: &BeaconChainHarness<T>,
    root: Hash256,
    envelope: Arc<SignedExecutionPayloadEnvelope<E>>,
) {
    let slot = envelope.slot();
    let verified = harness
        .chain
        .verify_envelope_for_gossip(envelope.clone(), EnvelopeSource::Http)
        .await
        .unwrap();
    let result = harness
        .chain
        .process_execution_payload_envelope(
            root,
            verified,
            NotifyExecutionLayer::Yes,
            BlockImportSource::HttpApi,
            || Ok(()),
        )
        .await
        .unwrap();
    assert_eq!(result, AvailabilityProcessingStatus::Imported(slot, root));
    assert!(harness.chain.envelope_is_known_to_fork_choice(&root));
    assert_eq!(
        harness.chain.get_payload_envelope(&root).unwrap().as_ref(),
        Some(envelope.as_ref())
    );
}

fn open_store(
    path: &Path,
    spec: Arc<types::ChainSpec>,
) -> Arc<HotColdDB<E, BeaconNodeBackend, BeaconNodeBackend>> {
    HotColdDB::open(
        &path.join("chain"),
        &path.join("freezer"),
        &path.join("blobs"),
        |_, _, _| Ok(()),
        store::StoreConfig::default(),
        spec,
    )
    .unwrap()
}

fn export_izar_transition(
    output: &Path,
    pre_state: &BeaconState<E>,
    post_state: &BeaconState<E>,
    signed: &SignedBeaconBlock<E>,
    envelope: &SignedExecutionPayloadEnvelope<E>,
    spec: &types::ChainSpec,
) {
    std::fs::create_dir_all(output).unwrap();
    std::fs::write(output.join("pre-izar.ssz"), pre_state.as_ssz_bytes()).unwrap();
    std::fs::write(output.join("post-izar.ssz"), post_state.as_ssz_bytes()).unwrap();
    std::fs::write(output.join("signed-block.ssz"), signed.as_ssz_bytes()).unwrap();
    std::fs::write(output.join("signed-envelope.ssz"), envelope.as_ssz_bytes()).unwrap();
    std::fs::write(
        output.join("config.json"),
        serde_json::to_vec_pretty(&types::Config::from_chain_spec::<E>(spec)).unwrap(),
    )
    .unwrap();
    eprintln!(
        "Exported Izar slot {} transition, block {:?}, state {:?}",
        signed.slot(),
        signed.canonical_root(),
        signed.state_root(),
    );
}

#[tokio::test]
async fn orb2_cold_start_from_reference_genesis() {
    use crate::bellatrix_readiness::GenesisExecutionPayloadStatus;
    use eth2_network_config::Eth2NetworkConfig;
    use std::fs;
    use typenum::Unsigned;

    // Load the same pinned Python state used by the epoch-32 transition test through
    // the production testnet-directory path, then initialize a fresh beacon database.
    let fixtures = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../testing/ef_tests/orb2-fixtures/epoch_32_reset");
    let dir = tempfile::tempdir().unwrap();
    let config = types::Config::from_chain_spec::<E>(&E::default_spec());
    let mut config = yaml_serde::to_value(config).unwrap();
    let overrides: yaml_serde::Mapping =
        yaml_serde::from_reader(fs::File::open(fixtures.join("config.yaml")).unwrap()).unwrap();
    config.as_mapping_mut().unwrap().extend(overrides);
    fs::write(
        dir.path().join("config.yaml"),
        yaml_serde::to_string(&config).unwrap(),
    )
    .unwrap();
    fs::write(dir.path().join("deposit_contract_block.txt"), "0").unwrap();
    let compressed = fs::read(fixtures.join("pre.ssz_snappy")).unwrap();
    let genesis_ssz = snap::raw::Decoder::new()
        .decompress_vec(&compressed)
        .unwrap();
    fs::write(dir.path().join("genesis.ssz"), &genesis_ssz).unwrap();

    let network = Eth2NetworkConfig::load(dir.path().to_owned()).unwrap();
    let spec = network.chain_spec::<E>().unwrap();
    let mut state = network
        .genesis_state::<E>(None, Duration::ZERO)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(state.as_ssz_bytes(), genesis_ssz);
    assert_eq!(state.slot(), spec.genesis_slot);
    assert_eq!(state.fork_name_unchecked(), ForkName::Izar);
    let state_root = state.canonical_root().unwrap();
    let execution_hash = *state.latest_block_hash().unwrap();
    let count = state.validators().len();
    let harness = CheckpointHarness::builder(E::default())
        .spec(Arc::new(spec))
        .deterministic_keypairs(count)
        .genesis_state_ephemeral_store(state)
        .mock_execution_layer()
        .build();
    assert_eq!(
        harness.chain.head_snapshot().beacon_state_root(),
        state_root
    );
    let current = harness.get_current_state();
    let next_slot = current.slot() + 1;
    assert!(
        current
            .get_beacon_proposer_index(next_slot, &harness.chain.spec)
            .unwrap()
            < count
    );
    let ptc = current.get_ptc(next_slot, &harness.chain.spec).unwrap();
    assert_eq!(ptc.0.len(), <E as EthSpec>::PtcSizeIzar::to_usize());
    // The independent state and the mock EL have distinct execution genesis blocks.
    assert!(matches!(
        harness.chain.check_genesis_execution_payload_is_correct().await.unwrap(),
        GenesisExecutionPayloadStatus::BlockHashMismatch { expected, got }
            if expected == execution_hash && got != expected
    ));
}

/// Exercise both proposal-local flag accounting and the flags inherited from different parents
/// using the integration test's first signed vote and a valid vote for a different head.
fn check_izar_vote_packing(
    state: &BeaconState<E>,
    spec: &types::ChainSpec,
    matching: &SingleAttestationIzar,
    other: &SingleAttestationIzar,
) {
    use operation_pool::OperationPool;
    use types::consts::altair::{TIMELY_SOURCE_FLAG_INDEX, TIMELY_TARGET_FLAG_INDEX};

    let pool_with = |first: &SingleAttestationIzar, second: &SingleAttestationIzar| {
        let pool = OperationPool::<E>::new();
        pool.insert_izar_attestation(first.clone());
        pool.insert_izar_attestation(second.clone());
        pool
    };
    let packed_heads = |pool: &OperationPool<E>, state: &BeaconState<E>| {
        pool.get_izar_attestations(state, spec)
            .unwrap()
            .into_iter()
            .map(|att| att.data.beacon_block_root)
            .collect::<Vec<_>>()
    };
    let set_credited_flags = |state: &mut BeaconState<E>, epoch: Epoch, flags: &[usize]| {
        let mut participation = state
            .get_epoch_participation_mut(epoch, state.previous_epoch(), state.current_epoch())
            .unwrap();
        let credited = participation
            .get_mut(matching.attester_index as usize)
            .unwrap();
        *credited = Default::default();
        for flag in flags {
            credited.add_flag(*flag).unwrap();
        }
    };
    let head = matching.data.beacon_block_root;
    let other_head = other.data.beacon_block_root;
    let other_first = pool_with(other, matching);
    let matching_first = pool_with(matching, other);
    // A late duplicate must not change the output order of existing data groups.
    matching_first.insert_izar_attestation(matching.clone());
    let mut fresh_parent = state.clone();
    state_processing::state_advance::complete_state_advance(
        &mut fresh_parent,
        None,
        matching.data.slot + 1,
        None,
        spec,
    )
    .unwrap();
    // The first vote can earn source and target; only the matching vote can earn head.
    assert_eq!(
        packed_heads(&other_first, &fresh_parent),
        [other_head, head]
    );
    assert_eq!(packed_heads(&matching_first, &fresh_parent), [head]);

    let epoch = matching.data.target.epoch;
    let mut partial_parent = fresh_parent.clone();
    set_credited_flags(
        &mut partial_parent,
        epoch,
        &[TIMELY_SOURCE_FLAG_INDEX, TIMELY_TARGET_FLAG_INDEX],
    );
    assert_eq!(packed_heads(&other_first, &partial_parent), [head]);
    assert_eq!(
        packed_heads(&other_first, &fresh_parent),
        [other_head, head]
    );

    let boundary = (epoch + 1).start_slot(E::slots_per_epoch());
    state_processing::state_advance::complete_state_advance(
        &mut fresh_parent,
        None,
        boundary,
        None,
        spec,
    )
    .unwrap();
    // Only target is still timely. At the boundary its credit belongs to the previous epoch.
    set_credited_flags(&mut fresh_parent, epoch + 1, &[TIMELY_TARGET_FLAG_INDEX]);
    assert_eq!(packed_heads(&matching_first, &fresh_parent), [head]);
    set_credited_flags(&mut fresh_parent, epoch + 1, &[]);
    set_credited_flags(&mut fresh_parent, epoch, &[TIMELY_TARGET_FLAG_INDEX]);
    assert!(packed_heads(&matching_first, &fresh_parent).is_empty());
}

#[tokio::test]
async fn izar_self_build_crosses_heze_on_two_nodes() {
    let fork_epoch = Epoch::new(1);
    let fork_slot = fork_epoch.start_slot(E::slots_per_epoch());
    let mut spec = ForkName::Heze.make_genesis_spec(E::default_spec());
    spec.izar_fork_epoch = Some(fork_epoch);
    spec.attester_slashings_disabled_epoch = fork_epoch + 1;
    let spec = Arc::new(spec);
    let builder_key = XmssSecretKey::from_seed_pruned(&[62; 32], 4).unwrap();
    let builder_pubkey = builder_key.public_key();
    let builder_dir = tempfile::tempdir().unwrap();
    let builder_history =
        SlashingDatabase::open_or_create(&builder_dir.path().join("leaves.sqlite")).unwrap();
    builder_history
        .register_xmss_key(&builder_pubkey, 1)
        .unwrap();

    const VALIDATOR_COUNT: usize = 8;
    let keys = (0..VALIDATOR_COUNT)
        .map(|index| {
            let xmss = XmssSecretKey::from_seed_pruned(&[17 + index as u8; 32], 5).unwrap();
            let vrf = VrfKey::pruned([24 + index as u8; 32], 0..=40).unwrap();
            (xmss, vrf)
        })
        .collect::<Vec<_>>();
    let bls_keys = types::test_utils::generate_deterministic_keypairs(VALIDATOR_COUNT);
    let mut genesis = InteropGenesisBuilder::default()
        .set_opt_execution_payload_header(generate_genesis_header(&spec))
        .build_genesis_state(
            &bls_keys,
            HARNESS_GENESIS_TIME,
            Hash256::from_slice(DEFAULT_ETH1_BLOCK_HASH),
            &spec,
        )
        .unwrap();
    let builder_bls_pubkey = bls::PublicKeyBytes::from(&bls_keys[0].pk);
    genesis
        .add_builder_to_registry(
            builder_bls_pubkey,
            types::consts::gloas::PAYLOAD_BUILDER_VERSION,
            Hash256::ZERO,
            96_000_000_000,
            Slot::new(0),
            &spec,
        )
        .unwrap();
    let BeaconState::Heze(heze) = &mut genesis else {
        panic!("expected Heze genesis")
    };
    heze.builder_pq_registrations
        .push(types::BuilderPqRegistration {
            builder_pubkey: builder_bls_pubkey,
            pq_data: Bytes40::from(builder_pubkey.to_bytes()),
            slot: Slot::new(0),
        })
        .unwrap();
    for (index, (key, vrf)) in keys.iter().enumerate() {
        let mut pq_data = [0; 80];
        pq_data[..40].copy_from_slice(key.public_key().as_bytes());
        pq_data[40..].copy_from_slice(&vrf.root());
        heze.validator_pq_registrations
            .push(ValidatorPqRegistration {
                validator_index: index as u64,
                pq_data: Bytes80::from(pq_data),
                target_index: index as u64,
                sweep_threshold: 32,
                slot: Slot::new(0),
            })
            .unwrap();
    }

    let slasher_dir = tempfile::tempdir().unwrap();
    let mut slasher_config = slasher::Config::new(slasher_dir.path().into());
    slasher_config.max_db_size_mbs = 16;
    let slasher = Arc::new(slasher::Slasher::open(slasher_config, spec.clone()).unwrap());
    let build = |path: &Path, slasher: Option<Arc<slasher::Slasher<E>>>| {
        let builder = Harness::builder(E::default())
            .spec(spec.clone())
            .keypairs(bls_keys.clone())
            .genesis_state_disk_store(open_store(path, spec.clone()), genesis.clone())
            .builders(Arc::new(builder_client::Builders::new(Arc::new(
                builder_client::BuilderHttpClient::new(None, false).unwrap(),
            ))))
            .mock_execution_layer()
            .mock_execution_layer_all_payloads_valid();
        if let Some(slasher) = slasher {
            builder
                .initial_mutator(Box::new(move |builder| builder.slasher(slasher)))
                .build()
        } else {
            builder.build()
        }
    };
    let producer_dir = tempfile::tempdir().unwrap();
    let peer_dir = tempfile::tempdir().unwrap();
    let producer = build(producer_dir.path(), Some(slasher.clone()));
    let peer = build(peer_dir.path(), None);
    // The independently signed block gets a fresh node and cannot affect the producer's chain.
    let independent = std::env::var_os("IZAR_INDEPENDENT_FIXTURES").map(|path| {
        let dir = tempfile::tempdir().unwrap();
        let harness = build(dir.path(), None);
        (std::path::PathBuf::from(path), dir, harness)
    });
    producer
        .execution_block_generator()
        .set_generate_blobs(false);
    peer.execution_block_generator().set_generate_blobs(false);
    let mut state = producer.get_current_state();
    let mut archive_envelopes = HashMap::new();

    for index in 1..fork_slot.as_u64() {
        let slot = Slot::new(index);
        let (root, contents, post_state) = producer.add_block_at_slot(slot, state).await.unwrap();
        let root = root.into();
        let envelope = Arc::new(producer.chain.get_payload_envelope(&root).unwrap().unwrap());
        archive_envelopes.insert(root, envelope.clone());
        for consumer in std::iter::once(&peer).chain(independent.iter().map(|(_, _, chain)| chain))
        {
            consumer
                .process_block(slot, root, contents.clone())
                .await
                .unwrap();
            import_envelope(consumer, root, envelope.clone()).await;
        }
        // Before Izar the block harness inserts the envelope into fork choice directly. Add the
        // observed gas limit a real pre-fork payload import records for the builder bid checks.
        producer
            .chain
            .observed_execution_payloads
            .insert(envelope.payload().block_hash, envelope.payload().gas_limit);
        state = post_state;
    }

    if let Some((path, _dir, consumer)) = independent {
        let signed = Arc::new(
            SignedBeaconBlock::<E>::from_ssz_bytes(
                &std::fs::read(path.join("signed-block.ssz")).unwrap(),
                &spec,
            )
            .unwrap(),
        );
        let envelope = Arc::new(
            SignedExecutionPayloadEnvelope::<E>::from_ssz_bytes_by_fork(
                &std::fs::read(path.join("signed-envelope.ssz")).unwrap(),
                ForkName::Izar,
            )
            .unwrap(),
        );
        assert_eq!(signed.slot(), fork_slot);
        assert_eq!(
            signed.parent_root(),
            consumer
                .chain
                .canonical_head
                .cached_head()
                .head_block_root()
        );
        let root = signed.canonical_root();
        let state_root = signed.state_root();
        consumer
            .process_block(fork_slot, root, (signed, None))
            .await
            .unwrap();
        import_envelope(&consumer, root, envelope).await;
        let mut post = consumer.get_current_state();
        assert_eq!(post.canonical_root().unwrap(), state_root);
        let expected = path.join("post-izar.ssz");
        if expected.is_file() {
            assert_eq!(post.as_ssz_bytes(), std::fs::read(expected).unwrap());
        }
        eprintln!("Lighthouse imported independent Izar block {root:?} with state {state_root:?}");
    }

    // Leave the second Izar block's payload unrevealed. The third proposal must use the
    // empty-parent branch, even with a skipped slot between the two block proposals.
    let deposit_request = types::ValidatorDepositRequest {
        pubkey: keys[0].0.public_key(),
        vrf_root: Bytes40::from(keys[0].1.root()),
        execution_address: types::Address::ZERO,
        max_effective_balance: spec.min_activation_balance,
        amount: spec.min_deposit_amount,
    };
    producer
        .execution_block_generator()
        .set_next_execution_requests(types::ExecutionRequests::Izar(
            types::ExecutionRequestsIzar {
                validator_deposits: vec![deposit_request.clone()].try_into().unwrap(),
                ..Default::default()
            },
        ));
    let stale_branch_key = XmssSecretKey::from_seed_pruned(&[91; 32], 5).unwrap();
    let mut leaves = [1; VALIDATOR_COUNT];
    let mut unrevealed_bid = None;
    let fixture_output = std::env::var_os("IZAR_TRANSITION_FIXTURES").map(std::path::PathBuf::from);
    let end_slot = (fork_epoch + 3).start_slot(E::slots_per_epoch());
    for slot in (fork_slot.as_u64()..=end_slot.as_u64())
        .map(Slot::new)
        .filter(|&slot| slot != fork_slot + 2)
    {
        let reveal = slot != fork_slot + 1;
        producer.set_current_slot(slot);
        peer.set_current_slot(slot);
        let mut advanced = producer.get_current_state();
        state_processing::state_advance::complete_state_advance(
            &mut advanced,
            None,
            slot,
            None,
            &spec,
        )
        .unwrap();
        let proposer = advanced.get_beacon_proposer_index(slot, &spec).unwrap();
        let (key, vrf) = &keys[proposer];
        let proof = VrfProof::new(
            vrf.proof(slot.as_u64() as u32)
                .unwrap()
                .into_iter()
                .map(Bytes40::from)
                .collect(),
        )
        .unwrap();
        let (block, post_state, _, _, contents, _) = Box::pin(producer.chain.produce_izar_block(
            slot,
            proof,
            GraffitiSettings::Unspecified,
            BuilderConfig::empty(),
        ))
        .await
        .unwrap();
        assert_eq!(block.proposer_index(), proposer as u64);
        let bid = block.body().execution_payload_bid().unwrap().clone();
        if slot == fork_slot + 1 {
            assert_eq!(block.body().attestations().count(), 1);
        }
        if slot == fork_slot + 3 {
            // The only pooled vote was credited in fork_slot + 1. The next slot was skipped.
            assert_eq!(block.body().attestations().count(), 0);
        }
        if let Some((unrevealed_root, unrevealed_hash, executed_ancestor)) = unrevealed_bid.take() {
            assert_eq!(block.parent_root(), unrevealed_root);
            assert_ne!(bid.parent_block_hash, unrevealed_hash);
            assert_eq!(bid.parent_block_hash, executed_ancestor);
        }
        assert!(
            block
                .body()
                .signed_execution_payload_bid()
                .unwrap()
                .has_self_build_signature()
        );
        let epoch = slot.epoch(E::slots_per_epoch());
        let domain = spec.get_domain(
            epoch,
            Domain::BeaconProposer,
            &post_state.fork(),
            post_state.genesis_validators_root(),
        );
        let signature = key
            .sign(&xmss_message(block.signing_root(domain)), leaves[proposer])
            .unwrap();
        leaves[proposer] += 1;
        let signed = Arc::new(SignedBeaconBlock::from_block(block, Arc::new(signature)).unwrap());
        let root = signed.canonical_root();

        for harness in [&producer, &peer] {
            harness
                .process_block(slot, root, (signed.clone(), None))
                .await
                .unwrap();
            assert_eq!(
                harness
                    .chain
                    .store
                    .get_blinded_block(&root)
                    .unwrap()
                    .unwrap()
                    .state_root(),
                signed.state_root()
            );
        }

        if !reveal {
            unrevealed_bid = Some((root, bid.block_hash, bid.parent_block_hash));
            assert!(
                producer
                    .chain
                    .get_payload_envelope(&root)
                    .unwrap()
                    .is_none()
            );
            continue;
        }

        let (envelope, _, _) = contents.expect("the local engine must build the payload");
        assert_eq!(envelope.payload().block_hash, bid.block_hash);
        let domain = spec.get_domain(
            epoch,
            Domain::BeaconBuilder,
            &post_state.fork(),
            post_state.genesis_validators_root(),
        );
        let signature = key
            .sign(
                &xmss_message(envelope.to_ref().signing_root(domain)),
                leaves[proposer],
            )
            .unwrap();
        leaves[proposer] += 1;
        let signed_envelope = Arc::new(
            SignedExecutionPayloadEnvelope::from_envelope(
                Arc::unwrap_or_clone(envelope),
                Arc::new(signature),
            )
            .unwrap(),
        );

        archive_envelopes.insert(root, signed_envelope.clone());
        for harness in [&producer, &peer] {
            import_envelope(harness, root, signed_envelope.clone()).await;
        }
        if slot == fork_slot {
            if let Some(output) = &fixture_output {
                export_izar_transition(
                    output,
                    &advanced,
                    &post_state,
                    &signed,
                    &signed_envelope,
                    &spec,
                );
                std::fs::write(output.join("pre-heze.ssz"), state.as_ssz_bytes()).unwrap();
            }
            let types::ExecutionRequestsRef::Izar(requests) = signed_envelope.execution_requests()
            else {
                panic!("mock execution endpoint returned the wrong request format");
            };
            assert_eq!(
                requests.validator_deposits.as_ref(),
                &[deposit_request.clone()]
            );
        }
        if slot == end_slot {
            let ptc = post_state.get_ptc(slot, &spec).unwrap();
            let data = producer
                .chain
                .produce_payload_attestation_data(slot)
                .unwrap();
            let domain = spec.get_domain(
                epoch,
                Domain::PTCAttester,
                &post_state.fork(),
                post_state.genesis_validators_root(),
            );
            for index in ptc
                .0
                .iter()
                .copied()
                .collect::<std::collections::BTreeSet<_>>()
            {
                let signature = keys[index]
                    .0
                    .sign(&xmss_message(data.signing_root(domain)), leaves[index])
                    .unwrap();
                leaves[index] += 1;
                let vote = types::PayloadAttestationMessageIzar {
                    validator_index: index as u64,
                    data: data.clone(),
                    signature,
                };
                for harness in [&producer, &peer] {
                    let verified = harness
                        .chain
                        .verify_izar_payload_attestation_for_gossip(vote.clone())
                        .unwrap();
                    harness
                        .chain
                        .apply_izar_payload_attestation_to_fork_choice(&verified)
                        .unwrap();
                }
            }
        }
        {
            let (index, duty) = (0..keys.len())
                .find_map(|index| {
                    let duty = post_state
                        .get_attestation_duties(index, RelativeEpoch::Current)
                        .unwrap()?;
                    (duty.slot == slot).then_some((index, duty))
                })
                .unwrap();
            let data = producer
                .chain
                .produce_unaggregated_attestation(slot, duty.index)
                .unwrap()
                .data()
                .clone();
            let domain = spec.get_domain(
                epoch,
                Domain::BeaconAttester,
                &post_state.fork(),
                post_state.genesis_validators_root(),
            );
            let signature = keys[index]
                .0
                .sign(&xmss_message(data.signing_root(domain)), leaves[index])
                .unwrap();
            leaves[index] += 1;
            let single = SingleAttestationIzar {
                committee_index: duty.index,
                attester_index: index as u64,
                data,
                signature,
            };
            if slot == fork_slot {
                let mut other_head = single.clone();
                other_head.data.beacon_block_root = Hash256::repeat_byte(0xab);
                other_head.signature = keys[index]
                    .0
                    .sign(
                        &xmss_message(other_head.data.signing_root(domain)),
                        leaves[index],
                    )
                    .unwrap();
                leaves[index] += 1;
                check_izar_vote_packing(&post_state, &spec, &single, &other_head);

                // Model a persisted candidate whose index belonged to a different key on its
                // original branch. The later valid vote must still earn the participant's place.
                let mut stale = single.clone();
                stale.signature = stale_branch_key
                    .sign(&xmss_message(stale.data.signing_root(domain)), index as u32)
                    .unwrap();
                producer.chain.op_pool.insert_izar_attestation(stale);
            }
            for harness in [&producer, &peer] {
                let verified = harness
                    .chain
                    .verify_izar_single_for_gossip(&single, SubnetId::from(0))
                    .unwrap();
                harness
                    .chain
                    .apply_izar_single_to_fork_choice(&verified)
                    .unwrap();
            }
            if slot == fork_slot
                || epoch.start_slot(E::slots_per_epoch()) == slot
                    && epoch == spec.attester_slashings_disabled_epoch
            {
                let mut conflicting = single.clone();
                conflicting.data.source.root = Hash256::repeat_byte(0xfd);
                conflicting.signature = keys[index]
                    .0
                    .sign(
                        &xmss_message(conflicting.data.signing_root(domain)),
                        leaves[index],
                    )
                    .unwrap();
                leaves[index] += 1;
                assert!(matches!(
                    producer
                        .chain
                        .verify_izar_single_for_gossip(&conflicting, SubnetId::from(0)),
                    Err(crate::attestation_verification::Error::PriorAttestationKnown { .. })
                ));
                slasher.process_queued(epoch).unwrap();
                let evidence = slasher
                    .get_attester_slashings()
                    .into_iter()
                    .find(|slashing| {
                        let first = slashing.attestation_1();
                        let second = slashing.attestation_2();
                        (first.data() == &single.data && second.data() == &conflicting.data)
                            || (first.data() == &conflicting.data && second.data() == &single.data)
                    })
                    .expect("slasher must detect both signed votes");
                let observed = producer.chain.verify_attester_slashing_for_gossip(evidence);
                if epoch < spec.attester_slashings_disabled_epoch {
                    observed.unwrap();
                } else {
                    assert!(matches!(
                        observed,
                        Err(crate::BeaconChainError::AttesterSlashingsDisabled)
                    ));
                }
            }
        }
    }

    let end_slot = end_slot + 1;
    let mut advanced = producer.get_current_state();
    state_processing::state_advance::complete_state_advance(
        &mut advanced,
        None,
        end_slot,
        None,
        &spec,
    )
    .unwrap();
    let proposer = advanced.get_beacon_proposer_index(end_slot, &spec).unwrap();
    let (key, vrf) = &keys[proposer];
    let proof = VrfProof::new(
        vrf.proof(end_slot.as_u64() as u32)
            .unwrap()
            .into_iter()
            .map(Bytes40::from)
            .collect(),
    )
    .unwrap();
    producer.set_current_slot(end_slot);
    peer.set_current_slot(end_slot);
    let (preview, _, _, _, payload, _) = Box::pin(producer.chain.produce_izar_block(
        end_slot,
        proof.clone(),
        GraffitiSettings::Unspecified,
        BuilderConfig::empty(),
    ))
    .await
    .unwrap();
    let (pending_envelope, _, _) = payload.unwrap();
    let epoch = end_slot.epoch(E::slots_per_epoch());
    let dependent_root = advanced
        .proposer_shuffling_decision_root_at_epoch(epoch, preview.parent_root(), &spec)
        .unwrap();
    let mut bid = preview.body().execution_payload_bid().unwrap().clone();
    bid.value = 1_000_000_000;
    bid.builder_index = 0;
    bid.fee_recipient = pending_envelope.payload().fee_recipient;
    let message = types::ProposerPreferences {
        dependent_root,
        proposal_slot: end_slot,
        validator_index: proposer as u64,
        fee_recipient: bid.fee_recipient,
        target_gas_limit: bid.gas_limit,
    };
    let domain = spec.get_domain(
        epoch,
        Domain::ProposerPreferences,
        &advanced.fork(),
        advanced.genesis_validators_root(),
    );
    let signature = key
        .sign(
            &xmss_message(message.signing_root(domain)),
            leaves[proposer],
        )
        .unwrap();
    leaves[proposer] += 1;
    producer
        .chain
        .verify_izar_preferences_for_gossip(Arc::new(types::SignedProposerPreferencesIzar {
            message: message.clone(),
            signature,
        }))
        .unwrap();

    let builder_domain = spec.get_domain(
        epoch,
        Domain::BeaconBuilder,
        &advanced.fork(),
        advanced.genesis_validators_root(),
    );
    let builder_leaf = builder_history
        .reserve_xmss_leaf(&builder_pubkey, KeyLeaves(16))
        .unwrap();
    let signature = builder_key
        .sign(
            &xmss_message(bid.signing_root(builder_domain)),
            builder_leaf,
        )
        .unwrap();
    let typed_bid = types::SignedExecutionPayloadBidIzar {
        message: bid.clone(),
        signature: Arc::new(signature),
    };

    let mut server = mockito::Server::new_async().await;
    let path = format!(
        "/eth/v1/builder/execution_payload_bid/{end_slot}/{:?}/{:?}/{}",
        bid.parent_block_hash,
        bid.parent_block_root,
        key.public_key(),
    );
    let bid_endpoint = server
        .mock("POST", path.as_str())
        .match_header("eth-consensus-version", "izar")
        .with_status(200)
        .with_header("content-type", "application/octet-stream")
        .with_body(typed_bid.as_ssz_bytes())
        .create_async()
        .await;
    let mut padded_builder_key = [0; 48];
    padded_builder_key[8..].copy_from_slice(builder_pubkey.as_bytes());
    let builder_allowlist_key = bls::PublicKeyBytes::deserialize(&padded_builder_key).unwrap();
    padded_builder_key[0] = 1;
    let invalid_allowlist_key = bls::PublicKeyBytes::deserialize(&padded_builder_key).unwrap();
    let gas_limit = producer
        .chain
        .observed_execution_payloads
        .get_gas_limit(bid.parent_block_hash)
        .unwrap();
    assert!(matches!(
        crate::payload_bid_verification::direct_verified_bid::verify_direct_bid(
            &typed_bid.clone().into(),
            end_slot,
            bid.parent_block_hash,
            bid.parent_block_root,
            gas_limit,
            &vec![invalid_allowlist_key].try_into().unwrap(),
            &message,
            &advanced,
            &spec,
        ),
        Err(
            crate::payload_bid_verification::PayloadBidError::UnexpectedBuilder {
                builder_index: 0
            }
        )
    ));
    let builder_config = BuilderConfig {
        builders: vec![BuilderEntry {
            url: server.url().parse().unwrap(),
            // The mock serves a signed bid without authenticating the incoming request.
            auth: SignedRequestAuth {
                message: RequestAuth {
                    data: RequestAuthData::new(b"test".to_vec()).unwrap(),
                    slot: end_slot,
                },
                signature: bls::Signature::empty(),
            },
            builder_pubkeys: vec![builder_allowlist_key].try_into().unwrap(),
            max_execution_payment: 0,
            min_bid: 0,
            builder_boost_factor: 100,
        }]
        .try_into()
        .unwrap(),
        ..BuilderConfig::empty()
    };
    let (block, post_state, _, _, local_payload, builder_url) =
        Box::pin(producer.chain.produce_izar_block(
            end_slot,
            proof,
            GraffitiSettings::Unspecified,
            builder_config,
        ))
        .await
        .unwrap();
    bid_endpoint.assert_async().await;
    assert!(local_payload.is_none());
    assert!(builder_url.is_some());
    assert_eq!(block.body().execution_payload_bid().unwrap(), &bid);

    let domain = spec.get_domain(
        epoch,
        Domain::BeaconProposer,
        &post_state.fork(),
        post_state.genesis_validators_root(),
    );
    let signature = key
        .sign(&xmss_message(block.signing_root(domain)), leaves[proposer])
        .unwrap();
    let signed = Arc::new(SignedBeaconBlock::from_block(block, Arc::new(signature)).unwrap());
    let root = signed.canonical_root();
    let mut envelope = Arc::unwrap_or_clone(pending_envelope);
    let types::ExecutionPayloadEnvelope::Izar(message) = &mut envelope else {
        panic!("expected Izar envelope");
    };
    message.builder_index = 0;
    message.beacon_block_root = root;
    let builder_leaf = builder_history
        .reserve_xmss_leaf(&builder_pubkey, KeyLeaves(16))
        .unwrap();
    let signature = builder_key
        .sign(
            &xmss_message(envelope.to_ref().signing_root(builder_domain)),
            builder_leaf,
        )
        .unwrap();
    let envelope = Arc::new(
        SignedExecutionPayloadEnvelope::from_envelope(envelope, Arc::new(signature)).unwrap(),
    );
    archive_envelopes.insert(root, envelope.clone());
    for harness in [&producer, &peer] {
        harness
            .process_block(end_slot, root, (signed.clone(), None))
            .await
            .unwrap();
        import_envelope(harness, root, envelope.clone()).await;
    }
    if let Some(output) = fixture_output {
        export_izar_transition(
            &output.join("external-builder"),
            &advanced,
            &post_state,
            &signed,
            &envelope,
            &spec,
        );
    }

    assert_eq!(
        producer
            .chain
            .canonical_head
            .cached_head()
            .head_block_root(),
        peer.chain.canonical_head.cached_head().head_block_root(),
    );
    assert_eq!(
        producer.get_current_state().canonical_root().unwrap(),
        peer.get_current_state().canonical_root().unwrap()
    );
    assert_eq!(
        producer.get_current_state().finalized_checkpoint(),
        peer.get_current_state().finalized_checkpoint()
    );

    let state_root = producer.get_current_state().canonical_root().unwrap();
    let finalized = producer.get_current_state().finalized_checkpoint();
    assert!(finalized.epoch >= fork_epoch, "{finalized:?}");
    let head = producer
        .chain
        .canonical_head
        .cached_head()
        .head_block_root();
    producer.chain.persist_fork_choice().unwrap();
    let restart_clock = producer.chain.slot_clock.clone();
    drop(producer);

    let restarted = Harness::builder(E::default())
        .spec(spec.clone())
        .keypairs(bls_keys.clone())
        .resumed_disk_store(open_store(producer_dir.path(), spec.clone()))
        .testing_slot_clock(restart_clock.clone())
        .mock_execution_layer()
        .build();
    assert_eq!(
        restarted
            .chain
            .canonical_head
            .cached_head()
            .head_block_root(),
        head
    );
    assert_eq!(
        restarted.get_current_state().canonical_root().unwrap(),
        state_root
    );
    assert_eq!(
        restarted.get_current_state().finalized_checkpoint(),
        finalized
    );
    let checkpoint_block = peer
        .chain
        .get_block(&finalized.root)
        .await
        .unwrap()
        .unwrap();
    let checkpoint_slot = finalized.epoch.start_slot(E::slots_per_epoch());
    assert_eq!(checkpoint_block.slot(), checkpoint_slot);
    let checkpoint_state = peer
        .chain
        .store
        .get_state(&checkpoint_block.state_root(), Some(checkpoint_slot), false)
        .unwrap()
        .unwrap();
    let checkpoint_clock = TestingSlotClock::new(
        Slot::new(0),
        Duration::from_secs(HARNESS_GENESIS_TIME),
        spec.get_slot_duration(),
    );
    checkpoint_clock.set_slot(checkpoint_slot.as_u64());
    let checkpoint = CheckpointHarness::builder(E::default())
        .spec(spec)
        .keypairs(bls_keys)
        .checkpoint_sync_ephemeral_store(checkpoint_state, checkpoint_block, genesis)
        .testing_slot_clock(checkpoint_clock)
        .mock_execution_layer()
        .mock_execution_layer_all_payloads_valid()
        .build();
    assert_eq!(
        checkpoint
            .chain
            .canonical_head
            .cached_head()
            .head_block_root(),
        finalized.root
    );
    let mut backfill = Vec::new();
    for slot in (1..=end_slot.as_u64()).map(Slot::new) {
        let Some(root) = peer
            .chain
            .block_root_at_slot(slot, WhenSlotSkipped::None)
            .unwrap()
        else {
            continue;
        };
        let block = Arc::new(peer.chain.get_block(&root).await.unwrap().unwrap());
        let envelope = archive_envelopes.get(&root).cloned().map(|envelope| {
            AvailableEnvelope::new(
                envelope,
                DataColumnSidecarList::default(),
                block.message().body().execution_payload_bid().unwrap(),
                &checkpoint.chain.custody_context,
            )
            .unwrap()
        });
        if slot <= checkpoint_slot {
            backfill.push(RangeSyncBlock::Gloas {
                block_root: root,
                block: block.clone(),
                envelope: envelope.clone(),
            });
        } else {
            checkpoint
                .process_block(slot, root, (block.clone(), None))
                .await
                .unwrap();
        }
        if slot >= checkpoint_slot
            && let Some(envelope) = envelope
        {
            checkpoint
                .chain
                .process_range_sync_envelope(envelope, root, block)
                .await
                .unwrap();
        }
    }
    assert!(
        checkpoint
            .chain
            .import_historical_block_batch(backfill)
            .unwrap()
            > 0
    );
    assert_eq!(
        checkpoint
            .chain
            .canonical_head
            .cached_head()
            .head_block_root(),
        head
    );
    assert_eq!(
        checkpoint.get_current_state().canonical_root().unwrap(),
        state_root
    );
    assert_eq!(
        checkpoint.get_current_state().finalized_checkpoint(),
        finalized
    );
    eprintln!(
        "Izar state root {state_root:?}, block root {head:?}, finalized checkpoint {finalized:?}"
    );
}
