//! Signing with real leanXMSS keys through the store: every message is signed at the next unused
//! leaf of its key, after the leaf is recorded, and a leaf signs one message only.

use super::*;
use account_utils::eth2_keystore::{PqAccountPath, PqRole};
use account_utils::validator_definitions::ValidatorDefinitions;
use signing_method::{PqIdentityError, PqSeeds, PqSigner, PqValidatorIdentity};
use slashing_protection::{InvalidAttestation, InvalidBlock};
use slot_clock::TestingSlotClock;
use std::ops::RangeInclusive;
use std::time::Duration;
use task_executor::test_utils::TestRuntime;
use tempfile::{TempDir, tempdir};
use types::{
    BlindedBeaconBlock, Checkpoint, ExecutionPayloadEnvelopeIzar, ForkName, Spec, XmssPublicKey,
    XmssSignature, is_valid_vrf_proof, xmss_verify,
};
use xmss::{LeafIndex, XmssSecretKey};
use zeroize::Zeroizing;

type E = Spec;
type Store = LighthouseValidatorStore<TestingSlotClock, E>;

const GENESIS_VALIDATORS_ROOT: Hash256 = Hash256::repeat_byte(0x42);
/// The validators of these tests have a RANDAO reveal for the first 64 slots.
const VRF_TREE_DEPTH: usize = 6;
const CURRENT_SLOT: u64 = 10;

struct Harness {
    store: Arc<Store>,
    spec: Arc<ChainSpec>,
    _validator_dir: TempDir,
    _runtime: TestRuntime,
}

fn seeds(byte: u8) -> PqSeeds {
    PqSeeds::new(
        Zeroizing::new([byte; 32]),
        Zeroizing::new([byte.wrapping_add(100); 32]),
    )
}

/// The leaves of the XMSS keys of these tests. Leaf 0 is that of the registration of a key,
/// so the first message of a key is signed at leaf 1.
fn xmss_leaves() -> RangeInclusive<LeafIndex> {
    0..=(1 << 10) - 1
}

/// The first leaf that the leaf counter of a key hands out.
const FIRST_LEAF: LeafIndex = 1;

/// The public key of the XMSS key of `seeds(byte)`.
fn xmss_public_key(byte: u8) -> XmssPublicKey {
    XmssSecretKey::from_seed_pruned(&[byte; 32], xmss_leaves())
        .unwrap()
        .public_key()
}

/// A signer whose XMSS key is expanded.
fn new_signer(byte: u8) -> Arc<PqSigner> {
    new_signer_over(byte, xmss_leaves())
}

/// A signer whose XMSS key, over `leaves`, is expanded.
fn new_signer_over(byte: u8, leaves: RangeInclusive<LeafIndex>) -> Arc<PqSigner> {
    Arc::new(PqSigner::from_seeds(seeds(byte), leaves, VRF_TREE_DEPTH).unwrap())
}

/// The name in the validator registry of a validator that registered its XMSS key before the
/// Izar fork: any 48 bytes with the top bit set, as a compressed BLS public key has.
fn registered_validator(byte: u8) -> PublicKeyBytes {
    let mut bytes = [byte; 48];
    bytes[0] |= 0x80;
    PublicKeyBytes::deserialize(&bytes).unwrap()
}

fn izar_spec() -> ChainSpec {
    ForkName::Izar.make_genesis_spec(E::default_spec())
}

fn slot_clock_at(slot: u64) -> TestingSlotClock {
    let slot_clock = TestingSlotClock::new(
        Slot::new(0),
        Duration::from_secs(0),
        Duration::from_secs(12),
    );
    slot_clock.set_slot(slot);
    slot_clock
}

/// A store whose XMSS keys have leaf counters, as those of a client that was started before
/// its keys signed.
async fn harness_with(
    spec: ChainSpec,
    validators: Vec<(PublicKeyBytes, Arc<PqSigner>)>,
    doppelganger_service: Option<Arc<DoppelgangerService>>,
) -> Harness {
    let harness = harness_without_leaf_counters(spec, validators, doppelganger_service).await;
    let counters = harness
        .store
        .start_izar_leaf_counters(Some(FIRST_LEAF))
        .unwrap();
    assert_eq!(counters.not_started, 0);
    harness
}

/// A store whose slashing protection database has no record of the XMSS keys.
async fn harness_without_leaf_counters(
    spec: ChainSpec,
    validators: Vec<(PublicKeyBytes, Arc<PqSigner>)>,
    doppelganger_service: Option<Arc<DoppelgangerService>>,
) -> Harness {
    let validator_dir = tempdir().unwrap();
    let mut initialized_validators = InitializedValidators::from_definitions(
        ValidatorDefinitions::open_or_create(validator_dir.path()).unwrap(),
        validator_dir.path().into(),
        Default::default(),
    )
    .await
    .unwrap();
    let slashing_protection =
        SlashingDatabase::open_or_create(&validator_dir.path().join("slashing.sqlite")).unwrap();
    for (validator_pubkey, signer) in &validators {
        initialized_validators
            .set_pq_signer(*validator_pubkey, signer.clone())
            .unwrap();
        slashing_protection
            .register_validator(*validator_pubkey)
            .unwrap();
    }

    let config = Config::default();
    let runtime = TestRuntime::default();
    let spec = Arc::new(spec);
    let store = Arc::new(LighthouseValidatorStore::new(
        initialized_validators,
        slashing_protection,
        GENESIS_VALIDATORS_ROOT,
        spec.clone(),
        doppelganger_service,
        slot_clock_at(CURRENT_SLOT),
        &config,
        runtime.task_executor.clone(),
    ));
    for (validator_index, (validator_pubkey, _)) in (0..).zip(&validators) {
        store.set_validator_index(validator_pubkey, validator_index);
    }
    Harness {
        store,
        spec,
        _validator_dir: validator_dir,
        _runtime: runtime,
    }
}

async fn izar_harness(validators: Vec<(PublicKeyBytes, Arc<PqSigner>)>) -> Harness {
    harness_with(izar_spec(), validators, None).await
}

impl Harness {
    fn domain(&self, domain: Domain, epoch: Epoch) -> Hash256 {
        self.spec.get_domain(
            epoch,
            domain,
            &self.spec.fork_at_epoch(epoch),
            GENESIS_VALIDATORS_ROOT,
        )
    }

    /// The leaf that the leaf counter of `signer` gives `signing_root`: the leaf of the message
    /// if the key signed it, the next unused leaf of the key, which is then used, otherwise.
    fn leaf_of(
        &self,
        validator_pubkey: PublicKeyBytes,
        signer: &PqSigner,
        signing_root: Hash256,
    ) -> Result<LeafIndex, NotSafe> {
        let slashing_protection = &self.store.slashing_protection;
        slashing_protection.with_transaction(|txn| {
            slashing_protection.next_xmss_leaf(
                txn,
                &validator_pubkey,
                &signer.xmss_public_key(),
                FIRST_LEAF..=LeafIndex::MAX,
                signing_root,
            )
        })
    }

    /// Whether no XMSS key has a leaf recorded: an export of every validator is refused
    /// otherwise.
    fn no_leaf_is_recorded(&self) -> bool {
        self.store
            .slashing_protection
            .export_all_interchange_info(GENESIS_VALIDATORS_ROOT)
            .is_ok()
    }

    async fn sign_block(
        &self,
        validator_pubkey: PublicKeyBytes,
        block: BlindedBeaconBlock<E>,
    ) -> Result<XmssSignature, Error> {
        let signed_block = self
            .store
            .sign_block(
                validator_pubkey,
                UnsignedBlock::Blinded(block),
                Slot::new(CURRENT_SLOT),
                None,
            )
            .await?;
        let SignedBlock::Blinded(signed_block) = signed_block else {
            panic!("a blinded block is signed as a blinded block");
        };
        Ok(signed_block.signature_izar().unwrap().clone())
    }

    async fn sign_attestations(
        &self,
        attestations: Vec<AttestationToSign>,
    ) -> Vec<SingleAttestationIzar> {
        self.store
            .sign_izar_attestations(attestations)
            .map(|batch| batch.unwrap())
            .concat()
            .await
    }
}

fn current_epoch() -> Epoch {
    Slot::new(CURRENT_SLOT).epoch(E::slots_per_epoch())
}

fn block(spec: &ChainSpec, slot: u64, state_root: u8) -> BlindedBeaconBlock<E> {
    let mut block = BlindedBeaconBlock::<E>::empty(spec);
    *block.slot_mut() = Slot::new(slot);
    *block.state_root_mut() = Hash256::repeat_byte(state_root);
    block
}

fn attestation_data(slot: u64, beacon_block_root: u8) -> AttestationData {
    let target_epoch = Slot::new(slot).epoch(E::slots_per_epoch());
    AttestationData {
        slot: Slot::new(slot),
        index: 0,
        beacon_block_root: Hash256::repeat_byte(beacon_block_root),
        source: Checkpoint {
            epoch: target_epoch.saturating_sub(1u64),
            root: Hash256::ZERO,
        },
        target: Checkpoint {
            epoch: target_epoch,
            root: Hash256::ZERO,
        },
    }
}

fn attestation_to_sign(pubkey: PublicKeyBytes, data: AttestationData) -> AttestationToSign {
    AttestationToSign {
        attester_index: 7,
        pubkey,
        committee_index: 3,
        data,
    }
}

fn payload_attestation_data(slot: Slot) -> PayloadAttestationData {
    PayloadAttestationData {
        beacon_block_root: Hash256::repeat_byte(1),
        slot,
        payload_present: true,
        blob_data_available: true,
    }
}

#[tokio::test]
async fn a_block_takes_the_next_leaf_and_is_signed_once_per_slot() {
    let (validator, signer) = (registered_validator(1), new_signer(1));
    let harness = izar_harness(vec![(validator, signer.clone())]).await;
    let slot = Slot::new(CURRENT_SLOT);
    let domain = harness.domain(Domain::BeaconProposer, current_epoch());

    // A block of a later slot is not signed, and nothing is recorded for it.
    assert_eq!(
        harness
            .sign_block(validator, block(&harness.spec, CURRENT_SLOT + 1, 1))
            .await,
        Err(Error::GreaterThanCurrentSlot {
            slot: slot + 1,
            current_slot: slot,
        })
    );
    assert!(harness.no_leaf_is_recorded());

    let first = block(&harness.spec, CURRENT_SLOT, 1);
    let signing_root = first.signing_root(domain);
    let signature = harness.sign_block(validator, first.clone()).await.unwrap();
    assert_eq!(signature.leaf_index(), FIRST_LEAF);
    assert!(xmss_verify(
        &signer.xmss_public_key(),
        signing_root,
        &signature
    ));
    assert_eq!(
        harness.leaf_of(validator, &signer, signing_root),
        Ok(FIRST_LEAF)
    );

    // The same block again gives the same signature, at the same leaf.
    assert_eq!(harness.sign_block(validator, first).await, Ok(signature));

    // Another block of the slot is a double proposal: it is refused and takes no leaf.
    let second = block(&harness.spec, CURRENT_SLOT, 2);
    assert!(matches!(
        harness.sign_block(validator, second).await,
        Err(Error::Slashable(NotSafe::InvalidBlock(
            InvalidBlock::DoubleBlockProposal(_)
        )))
    ));

    // The interchange format cannot carry the leaf counter, and the refused export leaves the
    // validator enabled.
    assert!(matches!(
        harness.store.export_slashing_protection_for_keys(&[validator]),
        Err(InterchangeError::XmssLeavesNotRepresentable(pubkey)) if pubkey == validator
    ));
    assert_eq!(
        harness.leaf_of(validator, &signer, signing_root),
        Ok(FIRST_LEAF)
    );
    // The next message of the key takes the leaf after that of the block.
    assert_eq!(
        harness.leaf_of(validator, &signer, Hash256::repeat_byte(0xfe)),
        Ok(FIRST_LEAF + 1)
    );
}

#[tokio::test]
async fn expiry_while_waiting_for_slashing_db_leaves_no_signing_records() {
    let (validator, signer) = (registered_validator(1), new_signer(1));
    let harness = izar_harness(vec![(validator, signer.clone())]).await;
    let clock = &harness.store.slot_clock;
    let (entered, locked) = tokio::sync::oneshot::channel();
    let (release, wait_to_release) = std::sync::mpsc::channel();
    let slashing_db = harness.store.slashing_protection.clone();
    let locker = tokio::task::spawn_blocking(move || {
        slashing_db
            .with_transaction::<_, NotSafe, _>(|_| {
                entered.send(()).unwrap();
                wait_to_release.recv().unwrap();
                Ok(())
            })
            .unwrap();
    });
    locked.await.unwrap();

    let expired_data = attestation_data(CURRENT_SLOT, 1);
    let expired = harness
        .store
        .sign_izar_attestation_data(validator, &expired_data);
    tokio::pin!(expired);
    assert!(futures::poll!(&mut expired).is_pending());
    clock.advance_slot();
    let slot = clock.now().unwrap();
    release.send(()).unwrap();
    locker.await.unwrap();

    assert!(matches!(
        expired.await,
        Err(Error::IzarDuty(
            validator_store::IzarDutyError::Expired { .. }
        ))
    ));
    assert!(harness.no_leaf_is_recorded());
    let fresh = harness
        .store
        .sign_izar_attestation_data(validator, &attestation_data(slot.as_u64(), 2))
        .await
        .unwrap();
    assert_eq!(fresh.leaf_index(), FIRST_LEAF);
}

#[tokio::test]
async fn attestations_take_the_next_leaf_and_are_signed_once_per_target_epoch() {
    let deposited_signer = new_signer(2);
    let validators = vec![
        (registered_validator(1), new_signer(1)),
        // A validator that deposited with its XMSS key is named by the key.
        (
            deposited_signer.identity().deposit_pubkey(),
            deposited_signer,
        ),
    ];
    let harness = izar_harness(validators.clone()).await;
    let data = attestation_data(CURRENT_SLOT, 1);
    let signing_root = data.signing_root(harness.domain(Domain::BeaconAttester, current_epoch()));

    let signed = harness
        .sign_attestations(
            validators
                .iter()
                .map(|(pubkey, _)| attestation_to_sign(*pubkey, data.clone()))
                .collect(),
        )
        .await;
    assert_eq!(signed.len(), 2);
    for (validator_pubkey, signer) in &validators {
        let attestation = signed
            .iter()
            .find(|attestation| {
                xmss_verify(
                    &signer.xmss_public_key(),
                    signing_root,
                    &attestation.signature,
                )
            })
            .expect("each validator signed the attestation");
        // Each key has a leaf counter of its own.
        assert_eq!(attestation.signature.leaf_index(), FIRST_LEAF);
        assert_eq!(attestation.data, data);
        assert_eq!(attestation.attester_index, 7);
        assert_eq!(attestation.committee_index, 3);
        assert_eq!(
            harness.leaf_of(*validator_pubkey, signer, signing_root),
            Ok(FIRST_LEAF)
        );
    }

    let (validator, signer) = &validators[0];
    // The same attestation is signed again, with the same signature.
    let again = harness
        .sign_attestations(vec![attestation_to_sign(*validator, data.clone())])
        .await;
    assert_eq!(again.len(), 1);
    assert!(signed.contains(&again[0]));

    // Another attestation with the same target is a double vote: it is left out of the batch.
    let double_vote = attestation_data(CURRENT_SLOT, 2);
    assert!(
        harness
            .sign_attestations(vec![attestation_to_sign(*validator, double_vote.clone())])
            .await
            .is_empty()
    );
    assert!(matches!(
        harness
            .store
            .sign_izar_attestation_data(*validator, &double_vote)
            .await,
        Err(Error::Slashable(NotSafe::InvalidAttestation(
            InvalidAttestation::DoubleVote(_)
        )))
    ));

    // An attestation whose target is not the epoch of its slot is not signed.
    let mut wrong_target = attestation_data(CURRENT_SLOT, 1);
    wrong_target.target.epoch += 1;
    assert!(matches!(
        harness
            .store
            .sign_izar_attestation_data(*validator, &wrong_target)
            .await,
        Err(Error::Middleware(_))
    ));

    // None of the refused attestations took a leaf: the next message of the key takes the leaf
    // after that of the attestation.
    assert_eq!(
        harness.leaf_of(*validator, signer, Hash256::repeat_byte(0xfe)),
        Ok(FIRST_LEAF + 1)
    );
}

#[tokio::test]
async fn every_message_of_a_key_takes_a_leaf_of_its_own() {
    let (validator, signer) = (registered_validator(1), new_signer(1));
    let harness = izar_harness(vec![(validator, signer.clone())]).await;
    let slot = Slot::new(CURRENT_SLOT);
    let public_key = signer.xmss_public_key();

    // A payload timeliness vote.
    let data = payload_attestation_data(slot);
    let signing_root = data.signing_root(harness.domain(Domain::PTCAttester, current_epoch()));
    let message = harness
        .store
        .sign_izar_payload_attestation(validator, data.clone())
        .await
        .unwrap();
    assert_eq!(message.validator_index, 0);
    assert_eq!(message.data, data);
    assert_eq!(message.signature.leaf_index(), FIRST_LEAF);
    assert!(xmss_verify(&public_key, signing_root, &message.signature));
    // The same vote again is the same message, at the same leaf.
    assert_eq!(
        harness
            .store
            .sign_izar_payload_attestation(validator, data.clone())
            .await,
        Ok(message)
    );
    // Another vote for the slot cannot be slashed. It is another message, so it is signed at
    // another leaf.
    let other_vote = PayloadAttestationData {
        payload_present: false,
        ..data
    };
    let other_message = harness
        .store
        .sign_izar_payload_attestation(validator, other_vote.clone())
        .await
        .unwrap();
    assert_eq!(other_message.signature.leaf_index(), FIRST_LEAF + 1);
    assert!(xmss_verify(
        &public_key,
        other_vote.signing_root(harness.domain(Domain::PTCAttester, current_epoch())),
        &other_message.signature
    ));

    // Proposer preferences, for a proposal of a later slot.
    let proposal_slot = slot + 3;
    let preferences = ProposerPreferences {
        dependent_root: Hash256::repeat_byte(2),
        proposal_slot,
        validator_index: 0,
        fee_recipient: Address::repeat_byte(3),
        target_gas_limit: 60_000_000,
    };
    let signing_root = preferences.signing_root(harness.domain(
        Domain::ProposerPreferences,
        proposal_slot.epoch(E::slots_per_epoch()),
    ));
    let signed_preferences = harness
        .store
        .sign_izar_proposer_preferences(validator, preferences.clone())
        .await
        .unwrap();
    assert_eq!(signed_preferences.message, preferences);
    assert_eq!(signed_preferences.signature.leaf_index(), FIRST_LEAF + 2);
    assert!(xmss_verify(
        &public_key,
        signing_root,
        &signed_preferences.signature
    ));

    // The envelope of a payload that the proposer built itself.
    let mut envelope = ExecutionPayloadEnvelopeIzar::<E>::empty();
    envelope.payload.slot_number = slot;
    let signing_root =
        envelope.signing_root(harness.domain(Domain::BeaconBuilder, current_epoch()));
    let signed_envelope = harness
        .store
        .sign_execution_payload_envelope(
            validator,
            ExecutionPayloadEnvelope::Izar(envelope.clone()),
        )
        .await
        .unwrap();
    let SignedExecutionPayloadEnvelope::Izar(signed_envelope) = signed_envelope else {
        panic!("an Izar envelope is signed as an Izar envelope");
    };
    assert_eq!(signed_envelope.message, envelope);
    assert_eq!(signed_envelope.signature.leaf_index(), FIRST_LEAF + 3);
    assert!(xmss_verify(
        &public_key,
        signing_root,
        &signed_envelope.signature
    ));

    // The block of the slot, and an attestation.
    let signature = harness
        .sign_block(validator, block(&harness.spec, CURRENT_SLOT, 1))
        .await
        .unwrap();
    assert_eq!(signature.leaf_index(), FIRST_LEAF + 4);
    let signature = harness
        .store
        .sign_izar_attestation_data(validator, &attestation_data(CURRENT_SLOT, 1))
        .await
        .unwrap();
    assert_eq!(signature.leaf_index(), FIRST_LEAF + 5);

    // A message that was signed before is still signed at the leaf it has.
    assert_eq!(
        harness
            .store
            .sign_izar_proposer_preferences(validator, preferences)
            .await,
        Ok(signed_preferences)
    );
}

#[tokio::test]
async fn a_key_without_a_leaf_counter_does_not_sign() {
    let (validator, signer) = (registered_validator(1), new_signer(1));
    let slot = Slot::new(CURRENT_SLOT);
    let vote = payload_attestation_data(slot);

    // The Izar fork has begun, and the database has no record of the key: it may have signed.
    let harness =
        harness_without_leaf_counters(izar_spec(), vec![(validator, signer.clone())], None).await;
    let store = &harness.store;
    assert_eq!(
        store.start_izar_leaf_counters(None),
        Ok(IzarLeafCounters {
            started: 0,
            not_started: 1
        })
    );
    assert_eq!(
        store
            .sign_izar_payload_attestation(validator, vote.clone())
            .await,
        Err(Error::Slashable(NotSafe::XmssLeafCounterNotStarted))
    );
    // A block that is not signed is not recorded as proposed either.
    assert_eq!(
        harness
            .sign_block(validator, block(&harness.spec, CURRENT_SLOT, 1))
            .await,
        Err(Error::Slashable(NotSafe::XmssLeafCounterNotStarted))
    );
    assert!(
        harness
            .store
            .slashing_protection
            .check_and_insert_block_proposal(
                &validator,
                &block(&harness.spec, CURRENT_SLOT, 2).block_header(),
                harness.domain(Domain::BeaconProposer, current_epoch()),
            )
            .is_ok()
    );

    // Whoever knows the leaves that the key has signed at states where its counter starts.
    assert_eq!(
        store.start_izar_leaf_counters(Some(40)),
        Ok(IzarLeafCounters {
            started: 1,
            not_started: 0
        })
    );
    let message = store
        .sign_izar_payload_attestation(validator, vote.clone())
        .await
        .unwrap();
    assert_eq!(message.signature.leaf_index(), 40);
    // The key keeps its counter: a later start without a leaf, or with a lower one, changes
    // nothing.
    for counter_start in [None, Some(FIRST_LEAF)] {
        assert_eq!(
            store.start_izar_leaf_counters(counter_start),
            Ok(IzarLeafCounters {
                started: 1,
                not_started: 0
            })
        );
    }
    let other_vote = PayloadAttestationData {
        payload_present: false,
        ..vote
    };
    let message = store
        .sign_izar_payload_attestation(validator, other_vote)
        .await
        .unwrap();
    assert_eq!(message.signature.leaf_index(), 41);

    // Neither pre-fork nor pre-genesis time proves a key has never signed.
    let mut spec = izar_spec();
    spec.izar_fork_epoch = Some(current_epoch() + 1);
    let harness = harness_without_leaf_counters(spec, vec![(validator, signer)], None).await;
    assert_eq!(
        harness.store.start_izar_leaf_counters(None),
        Ok(IzarLeafCounters {
            started: 0,
            not_started: 1
        })
    );
    harness.store.start_izar_leaf_counters(Some(1)).unwrap();
    let proposal_slot = (current_epoch() + 1).start_slot(E::slots_per_epoch());
    let signed_preferences = harness
        .store
        .sign_izar_proposer_preferences(
            validator,
            ProposerPreferences {
                dependent_root: Hash256::ZERO,
                proposal_slot,
                validator_index: 0,
                fee_recipient: Address::ZERO,
                target_gas_limit: 60_000_000,
            },
        )
        .await
        .unwrap();
    assert_eq!(signed_preferences.signature.leaf_index(), FIRST_LEAF);
}

#[tokio::test]
async fn a_key_signs_at_its_leaves_only_and_not_at_its_registration_leaf() {
    // A key over the registration leaf and two more, and a key over leaves that begin later.
    let (short_lived, short_lived_signer) = (registered_validator(1), new_signer_over(1, 0..=2));
    let (late, late_signer) = (registered_validator(2), new_signer_over(2, 40..=41));
    let harness = izar_harness(vec![
        (short_lived, short_lived_signer),
        (late, late_signer.clone()),
    ])
    .await;
    let slot = Slot::new(CURRENT_SLOT);
    let vote = |payload_present| PayloadAttestationData {
        payload_present,
        ..payload_attestation_data(slot)
    };
    let store = &harness.store;
    let leaf_of_vote = |validator, data| async move {
        store
            .sign_izar_payload_attestation(validator, data)
            .await
            .map(|message| message.signature.leaf_index())
    };

    assert_eq!(leaf_of_vote(short_lived, vote(true)).await, Ok(1));
    assert_eq!(leaf_of_vote(short_lived, vote(false)).await, Ok(2));
    // The key has no leaf left: it signs nothing new, and still signs again what it signed.
    let block_of_slot = block(&harness.spec, CURRENT_SLOT, 1);
    for _ in 0..2 {
        assert_eq!(
            harness.sign_block(short_lived, block_of_slot.clone()).await,
            Err(Error::Slashable(NotSafe::XmssLeavesExhausted {
                last_leaf: 2
            }))
        );
    }
    assert_eq!(leaf_of_vote(short_lived, vote(false)).await, Ok(2));
    // The block that was not signed is not in the slashing protection database either: its
    // record and its leaf are one transaction.
    assert_eq!(
        harness
            .store
            .slashing_protection
            .check_and_insert_block_proposal(
                &short_lived,
                &block(&harness.spec, CURRENT_SLOT, 2).block_header(),
                harness.domain(Domain::BeaconProposer, current_epoch()),
            ),
        Ok(Safe::Valid)
    );

    assert_eq!(leaf_of_vote(late, vote(true)).await, Ok(40));
    assert_eq!(leaf_of_vote(late, vote(false)).await, Ok(41));
    assert!(matches!(
        harness.sign_block(late, block_of_slot).await,
        Err(Error::Slashable(NotSafe::XmssLeavesExhausted {
            last_leaf: 41
        }))
    ));
    assert_eq!(late_signer.xmss_key().unwrap().leaf_indices(), 40..=41);
}

#[tokio::test]
async fn the_randao_reveal_is_the_vrf_proof_of_the_slot() {
    let (validator, signer) = (registered_validator(1), new_signer(1));
    let harness = izar_harness(vec![(validator, signer.clone())]).await;
    assert_eq!(harness.store.izar_vrf_root(&validator), None);

    let slot = Slot::new(CURRENT_SLOT);
    let proof = harness
        .store
        .randao_vrf_proof(validator, slot)
        .await
        .unwrap();
    let vrf_root = harness.store.izar_vrf_root(&validator).unwrap();
    assert_eq!(vrf_root, signer.vrf_root().unwrap());
    assert!(is_valid_vrf_proof(&proof, slot, vrf_root));
    assert!(!is_valid_vrf_proof(&proof, slot + 1, vrf_root));
    // A reveal is not a signature: it is the same however often it is asked for.
    assert_eq!(
        harness.store.randao_vrf_proof(validator, slot).await,
        Ok(proof)
    );

    // The tree of this validator has no leaf for slot 64.
    let unpopulated = Slot::new(1 << VRF_TREE_DEPTH);
    harness.store.slot_clock.set_slot(unpopulated.as_u64());
    assert_eq!(
        harness.store.randao_vrf_proof(validator, unpopulated).await,
        Err(Error::SpecificError(SigningError::VrfSlotNotPopulated {
            slot: unpopulated,
            populated_slots: 1 << VRF_TREE_DEPTH,
        }))
    );

    // The RANDAO reveal of an epoch of the Izar fork is not a BLS signature.
    assert_eq!(
        harness
            .store
            .randao_reveal(validator, current_epoch())
            .await,
        Err(Error::IzarNotImplemented)
    );
    // Nothing of this used a leaf of the XMSS key.
    assert!(harness.no_leaf_is_recorded());
}

/// From Izar on the validator registry, and so the beacon node, names a validator by
/// `XMSS_DEPOSIT_PREFIX` followed by its XMSS public key. The store translates between that
/// name and the public key that it knows the validator by, in both directions.
#[tokio::test]
async fn validators_are_named_by_their_xmss_keys_in_the_registry_from_izar_on() {
    // One validator that the store knows by another public key, and one that it knows by its
    // name in the registry, as a validator with an ERC-8519 keystore is.
    let (validator_1, signer_1) = (registered_validator(1), new_signer(1));
    let signer_2 = new_signer(2);
    let validator_2 = signer_2.identity().deposit_pubkey();
    let validators = vec![(validator_1, signer_1.clone()), (validator_2, signer_2)];
    let registry_name_1 = signer_1.identity().deposit_pubkey();
    assert_eq!(
        registry_name_1,
        types::xmss_deposit_pubkey(&xmss_public_key(1))
    );
    let stranger = types::xmss_deposit_pubkey(&xmss_public_key(3));

    let harness = izar_harness(validators.clone()).await;
    let store = &harness.store;
    assert_eq!(store.registry_pubkey(&validator_1), registry_name_1);
    assert_eq!(store.registry_pubkey(&validator_2), validator_2);
    assert_eq!(
        store.voting_pubkey_of_registry_pubkey(&registry_name_1),
        validator_1
    );
    assert_eq!(
        store.voting_pubkey_of_registry_pubkey(&validator_2),
        validator_2
    );
    // A name that is not of this store, and a BLS public key, are left as they are.
    assert_eq!(store.voting_pubkey_of_registry_pubkey(&stranger), stranger);
    assert_eq!(
        store.voting_pubkey_of_registry_pubkey(&validator_1),
        validator_1
    );
    assert_eq!(store.registry_pubkey(&stranger), stranger);

    // Before the Izar fork the registry names a validator by its BLS public key.
    let mut spec = izar_spec();
    spec.izar_fork_epoch = Some(current_epoch() + 1);
    let harness = harness_with(spec, validators, None).await;
    assert_eq!(harness.store.registry_pubkey(&validator_1), validator_1);
}

#[tokio::test]
async fn xmss_keys_do_not_sign_before_the_izar_fork() {
    let mut spec = izar_spec();
    let izar_fork_epoch = current_epoch() + 1;
    spec.izar_fork_epoch = Some(izar_fork_epoch);
    let (validator, signer) = (registered_validator(1), new_signer(1));
    let harness = harness_with(spec, vec![(validator, signer)], None).await;
    let slot = Slot::new(CURRENT_SLOT);

    assert!(
        harness
            .sign_attestations(vec![attestation_to_sign(
                validator,
                attestation_data(CURRENT_SLOT, 1)
            )])
            .await
            .is_empty()
    );
    assert!(matches!(
        harness
            .store
            .sign_izar_payload_attestation(validator, payload_attestation_data(slot))
            .await,
        Err(Error::Middleware(_))
    ));
    assert!(matches!(
        harness.store.randao_vrf_proof(validator, slot).await,
        Err(Error::Middleware(_))
    ));
    let mut envelope = ExecutionPayloadEnvelopeIzar::<E>::empty();
    envelope.payload.slot_number = slot;
    assert!(matches!(
        harness
            .store
            .sign_execution_payload_envelope(validator, ExecutionPayloadEnvelope::Izar(envelope))
            .await,
        Err(Error::Middleware(_))
    ));
    assert!(harness.no_leaf_is_recorded());

    assert!(matches!(
        harness
            .sign_block(validator, block(&izar_spec(), CURRENT_SLOT, 1))
            .await,
        Err(Error::UnsupportedBlockSignature)
    ));
    assert!(harness.no_leaf_is_recorded());

    // Proposer preferences for a proposal after the fork are signed before it.
    let proposal_slot = izar_fork_epoch.start_slot(E::slots_per_epoch());
    let signed_preferences = harness
        .store
        .sign_izar_proposer_preferences(
            validator,
            ProposerPreferences {
                dependent_root: Hash256::ZERO,
                proposal_slot,
                validator_index: 0,
                fee_recipient: Address::ZERO,
                target_gas_limit: 60_000_000,
            },
        )
        .await
        .unwrap();
    assert_eq!(signed_preferences.signature.leaf_index(), FIRST_LEAF);
}

#[tokio::test]
async fn only_a_validator_with_a_checked_key_that_may_sign_signs() {
    let (validator, signer) = (registered_validator(1), new_signer(1));
    // The identity names the key of other seeds.
    let claimed = xmss_public_key(9);
    let mismatched = registered_validator(2);
    let mismatched_signer = Arc::new(PqSigner::new(
        PqValidatorIdentity::new(claimed, None),
        seeds(3),
        xmss_leaves(),
        VRF_TREE_DEPTH,
    ));
    // The keystore is for another network.
    let deposit_chain_id = izar_spec().deposit_chain_id;
    let other_chain_id = deposit_chain_id + 1;
    let other_network = registered_validator(3);
    let other_network_signer = Arc::new(PqSigner::new(
        PqValidatorIdentity::new(
            XmssPublicKey::from([4; 40]),
            Some(PqAccountPath::new(other_chain_id, PqRole::Validator, 0).unwrap()),
        ),
        seeds(4),
        xmss_leaves(),
        VRF_TREE_DEPTH,
    ));
    let harness = izar_harness(vec![
        (validator, signer.clone()),
        (mismatched, mismatched_signer),
        (other_network, other_network_signer),
    ])
    .await;
    let data = payload_attestation_data(Slot::new(CURRENT_SLOT));
    let sign = |validator_pubkey| {
        harness
            .store
            .sign_izar_payload_attestation(validator_pubkey, data.clone())
    };

    assert!(matches!(
        sign(mismatched).await,
        Err(Error::SpecificError(SigningError::PqIdentity(
            PqIdentityError::PublicKeyMismatch { keystore, .. }
        ))) if keystore == claimed
    ));
    assert_eq!(harness.store.izar_xmss_public_key(&mismatched), None);
    assert_eq!(
        sign(other_network).await,
        Err(Error::SpecificError(SigningError::PqIdentity(
            PqIdentityError::WrongNetwork {
                keystore: other_chain_id,
                network: deposit_chain_id,
            }
        )))
    );
    let unknown = registered_validator(4);
    assert_eq!(sign(unknown).await, Err(Error::UnknownPubkey(unknown)));

    // A validator that is not registered with slashing protection signs nothing.
    let unregistered = registered_validator(5);
    harness
        .store
        .initialized_validators()
        .write()
        .set_pq_signer(unregistered, new_signer(5))
        .unwrap();
    harness.store.set_validator_index(&unregistered, 5);
    assert_eq!(
        sign(unregistered).await,
        Err(Error::Slashable(NotSafe::UnregisteredValidator(
            unregistered
        )))
    );

    // None of the refusals recorded a leaf.
    assert!(harness.no_leaf_is_recorded());

    assert!(sign(validator).await.is_ok());
    assert_eq!(
        harness.store.izar_xmss_public_key(&validator),
        Some(signer.xmss_public_key())
    );
    assert!(!harness.no_leaf_is_recorded());
}

#[tokio::test]
async fn doppelganger_protection_holds_back_every_xmss_signature() {
    let (validator, signer) = (registered_validator(1), new_signer(1));
    let doppelganger_service = Arc::new(DoppelgangerService::default());
    let harness = harness_with(
        izar_spec(),
        vec![(validator, signer)],
        Some(doppelganger_service.clone()),
    )
    .await;
    // Registered after the genesis epoch, the validator waits for doppelganger detection.
    doppelganger_service
        .register_new_validator(
            validator,
            &slot_clock_at(E::slots_per_epoch() * 2),
            E::slots_per_epoch(),
        )
        .unwrap();
    assert!(
        !harness
            .store
            .doppelganger_protection_allows_signing(validator)
    );

    let slot = Slot::new(CURRENT_SLOT);
    // A payload timeliness vote cannot be slashed, but two instances of a key each hand out
    // the leaves of the key, and two messages at one leaf expose the leaf.
    assert_eq!(
        harness
            .store
            .sign_izar_payload_attestation(validator, payload_attestation_data(slot))
            .await,
        Err(Error::DoppelgangerProtected(validator))
    );
    assert_eq!(
        harness.store.randao_vrf_proof(validator, slot).await,
        Err(Error::DoppelgangerProtected(validator))
    );
    assert_eq!(
        harness
            .sign_block(validator, block(&harness.spec, CURRENT_SLOT, 1))
            .await,
        Err(Error::DoppelgangerProtected(validator))
    );
    assert!(harness.no_leaf_is_recorded());
}

#[tokio::test]
async fn keys_are_prepared_ahead() {
    let validator = registered_validator(1);
    let claimed = xmss_public_key(1);
    // A signer as a keystore gives it: nothing is expanded.
    let signer = Arc::new(PqSigner::new(
        PqValidatorIdentity::new(claimed, None),
        seeds(1),
        xmss_leaves(),
        VRF_TREE_DEPTH,
    ));
    let harness = harness_with(izar_spec(), vec![(validator, signer.clone())], None).await;
    assert_eq!(harness.store.izar_xmss_public_key(&validator), None);

    // When validators are loaded: the XMSS key.
    harness.store.prepare_izar_keys().await;
    assert_eq!(
        harness.store.izar_xmss_public_key(&validator),
        Some(claimed)
    );
    assert_eq!(
        signer.expanded_xmss_key().unwrap().leaf_indices(),
        xmss_leaves()
    );

    // In the background: the VRF tree.
    assert_eq!(harness.store.izar_vrf_root(&validator), None);
    harness.store.maintain_izar_keys().await;
    assert_eq!(
        harness.store.izar_vrf_root(&validator),
        Some(signer.vrf_root().unwrap())
    );
}

/// Use only isolated throwaway test material. Never use keys from a live network with this test.
#[tokio::test]
#[ignore = "requires an external synthetic Izar testnet and exclusively assigned throwaway keys"]
async fn external_izar_signing_restart() {
    use eth2_network_config::Eth2NetworkConfig;
    use types::{MinimalEthSpec, xmss_deposit_pubkey};

    let dir = std::path::PathBuf::from(std::env::var_os("IZAR_TESTNET_DIR").unwrap());
    let package = std::path::PathBuf::from(std::env::var_os("IZAR_KEY_PACKAGE").unwrap());
    let network = Eth2NetworkConfig::load(dir).unwrap();
    let spec = network.chain_spec::<MinimalEthSpec>().unwrap();
    let genesis = network
        .genesis_state::<MinimalEthSpec>(None, Duration::ZERO)
        .await
        .unwrap()
        .unwrap();
    let slot = Slot::new(1);
    let index = genesis.get_beacon_proposer_index(slot, &spec).unwrap();
    let key = genesis.get_validator_xmss_pubkey(index).unwrap();
    let validator = xmss_deposit_pubkey(&key);
    let root = genesis.get_validator_vrf_root(index).unwrap();
    let dir = tempdir().unwrap();
    let database = dir.path().join("slashing.sqlite");
    let runtime = TestRuntime::default();
    for first_start in [true, false] {
        let initialized = InitializedValidators::from_definitions(
            ValidatorDefinitions::open_or_create(dir.path()).unwrap(),
            dir.path().into(),
            Default::default(),
        )
        .await
        .unwrap()
        .with_izar_package(&package, &genesis, &spec)
        .unwrap();
        assert_eq!(initialized.get_index(&validator), Some(index as u64));
        let protection = if first_start {
            let protection = SlashingDatabase::open_or_create(&database).unwrap();
            protection
                .register_validators(initialized.iter_voting_pubkeys())
                .unwrap();
            protection
        } else {
            SlashingDatabase::open(&database).unwrap()
        };
        let store = LighthouseValidatorStore::<_, MinimalEthSpec>::new(
            initialized,
            protection,
            genesis.genesis_validators_root(),
            Arc::new(spec.clone()),
            None,
            slot_clock_at(slot.as_u64()),
            &Config::default(),
            runtime.task_executor.clone(),
        );
        let counters = store
            .start_izar_leaf_counters(first_start.then_some(FIRST_LEAF))
            .unwrap();
        assert_eq!(counters.not_started, 0);
        assert!(counters.started > 0);
        let reveal = store.randao_vrf_proof(validator, slot).await.unwrap();
        assert!(is_valid_vrf_proof(&reveal, slot, root));
        let mut block = BlindedBeaconBlock::<MinimalEthSpec>::empty(&spec);
        *block.slot_mut() = slot;
        *block.proposer_index_mut() = index as u64;
        let BlindedBeaconBlock::Izar(izar) = &mut block else {
            panic!("expected Izar block");
        };
        izar.body.randao_reveal = reveal;
        let signed = store
            .sign_block(validator, UnsignedBlock::Blinded(block), slot, None)
            .await
            .unwrap();
        let SignedBlock::Blinded(signed) = signed else {
            panic!("expected blinded block");
        };
        assert_eq!(signed.signature_izar().unwrap().leaf_index(), FIRST_LEAF);
        if !first_start {
            let mut envelope = ExecutionPayloadEnvelopeIzar::<MinimalEthSpec>::empty();
            envelope.payload.slot_number = slot;
            envelope.beacon_block_root = signed.canonical_root();
            let signed = store
                .sign_execution_payload_envelope(
                    validator,
                    ExecutionPayloadEnvelope::Izar(envelope),
                )
                .await
                .unwrap();
            let SignedExecutionPayloadEnvelope::Izar(signed) = signed else {
                panic!("expected Izar envelope");
            };
            assert_eq!(signed.signature.leaf_index(), FIRST_LEAF + 1);
        }
    }
}
