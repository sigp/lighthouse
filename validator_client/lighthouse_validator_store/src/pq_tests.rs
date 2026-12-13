//! Signing with real leanXMSS keys through the store: every message is signed at the leaf of the
//! schedule, after the leaf is recorded, and a leaf signs one message only.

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
    BlindedBeaconBlock, Checkpoint, ExecutionPayloadEnvelopePq, ForkName, Spec, XmssPublicKey,
    XmssSignature, is_valid_vrf_proof, xmss_attestation_leaf_index, xmss_schedule_leaves,
    xmss_verify,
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

/// The leaves of the XMSS keys of these tests: those of the schedule for the first 1,024
/// slots and epochs.
fn xmss_leaves() -> RangeInclusive<LeafIndex> {
    xmss_schedule_leaves(1 << 10).unwrap()
}

/// The public key of the XMSS key of `seeds(byte)`.
fn xmss_public_key(byte: u8) -> XmssPublicKey {
    XmssSecretKey::from_seed_pruned(&[byte; 32], xmss_leaves())
        .unwrap()
        .public_key()
}

/// A signer whose XMSS key is expanded.
fn new_signer(byte: u8) -> Arc<PqSigner> {
    Arc::new(PqSigner::from_seeds(seeds(byte), xmss_leaves(), VRF_TREE_DEPTH).unwrap())
}

/// The name in the validator registry of a validator that registered its XMSS key before the
/// Pq fork: any 48 bytes with the top bit set, as a compressed BLS public key has.
fn registered_validator(byte: u8) -> PublicKeyBytes {
    let mut bytes = [byte; 48];
    bytes[0] |= 0x80;
    PublicKeyBytes::deserialize(&bytes).unwrap()
}

fn pq_spec() -> ChainSpec {
    ForkName::Pq.make_genesis_spec(E::default_spec())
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

async fn harness_with(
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

async fn pq_harness(validators: Vec<(PublicKeyBytes, Arc<PqSigner>)>) -> Harness {
    harness_with(pq_spec(), validators, None).await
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

    /// What the slashing protection database answers when `leaf_index` of `signer` is recorded
    /// for `signing_root`: `Ok(Safe::SameData)` if it already was.
    fn record_leaf(
        &self,
        validator_pubkey: PublicKeyBytes,
        signer: &PqSigner,
        leaf_index: LeafIndex,
        signing_root: Hash256,
    ) -> Result<Safe, NotSafe> {
        let slashing_protection = &self.store.slashing_protection;
        slashing_protection.with_transaction(|txn| {
            slashing_protection.reserve_xmss_leaf(
                txn,
                &validator_pubkey,
                &signer.xmss_public_key(),
                leaf_index,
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
        Ok(signed_block.signature_pq().unwrap().clone())
    }

    async fn sign_attestations(
        &self,
        attestations: Vec<AttestationToSign>,
    ) -> Vec<SingleAttestationPq> {
        self.store
            .sign_pq_attestations(attestations)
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
async fn a_block_is_signed_at_the_proposal_leaf_of_its_slot_and_once_per_slot() {
    let (validator, signer) = (registered_validator(1), new_signer(1));
    let harness = pq_harness(vec![(validator, signer.clone())]).await;
    let slot = Slot::new(CURRENT_SLOT);
    let leaf_index = xmss_slot_leaf_index(slot, XmssSlotLeaf::BlockProposal).unwrap();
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
    assert_eq!(signature.leaf_index(), leaf_index);
    assert!(xmss_verify(
        &signer.xmss_public_key(),
        signing_root,
        &signature
    ));
    assert_eq!(
        harness.record_leaf(validator, &signer, leaf_index, signing_root),
        Ok(Safe::SameData)
    );

    // The same block again gives the same signature.
    assert_eq!(harness.sign_block(validator, first).await, Ok(signature));

    // Another block of the slot is a double proposal, and would be a second message at the
    // leaf: it is refused and the record of the first block stays.
    let second = block(&harness.spec, CURRENT_SLOT, 2);
    assert!(matches!(
        harness.sign_block(validator, second).await,
        Err(Error::Slashable(NotSafe::InvalidBlock(
            InvalidBlock::DoubleBlockProposal(_)
        )))
    ));
    assert_eq!(
        harness.record_leaf(validator, &signer, leaf_index, signing_root),
        Ok(Safe::SameData)
    );

    // The interchange format cannot carry the record of the leaf, and the refused export
    // leaves the validator enabled.
    assert!(matches!(
        harness.store.export_slashing_protection_for_keys(&[validator]),
        Err(InterchangeError::XmssLeavesNotRepresentable(pubkey)) if pubkey == validator
    ));
    assert_eq!(
        harness.record_leaf(validator, &signer, leaf_index, signing_root),
        Ok(Safe::SameData)
    );
}

#[tokio::test]
async fn attestations_are_signed_at_the_leaf_of_their_target_epoch_and_once_per_epoch() {
    let deposited_signer = new_signer(2);
    let validators = vec![
        (registered_validator(1), new_signer(1)),
        // A validator that deposited with its XMSS key is named by the key.
        (
            deposited_signer.identity().deposit_pubkey(),
            deposited_signer,
        ),
    ];
    let harness = pq_harness(validators.clone()).await;
    let data = attestation_data(CURRENT_SLOT, 1);
    let leaf_index = xmss_attestation_leaf_index(current_epoch()).unwrap();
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
        assert_eq!(attestation.signature.leaf_index(), leaf_index);
        assert_eq!(attestation.data, data);
        assert_eq!(attestation.attester_index, 7);
        assert_eq!(attestation.committee_index, 3);
        assert_eq!(
            harness.record_leaf(*validator_pubkey, signer, leaf_index, signing_root),
            Ok(Safe::SameData)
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
            .sign_pq_attestation_data(*validator, &double_vote)
            .await,
        Err(Error::Slashable(NotSafe::InvalidAttestation(
            InvalidAttestation::DoubleVote(_)
        )))
    ));
    assert_eq!(
        harness.record_leaf(*validator, signer, leaf_index, signing_root),
        Ok(Safe::SameData)
    );

    // An attestation whose target is not the epoch of its slot is not signed, and the leaf of
    // its target epoch is not recorded.
    let mut wrong_target = attestation_data(CURRENT_SLOT, 1);
    wrong_target.target.epoch += 1;
    assert!(matches!(
        harness
            .store
            .sign_pq_attestation_data(*validator, &wrong_target)
            .await,
        Err(Error::Middleware(_))
    ));
    let wrong_target_root = wrong_target
        .signing_root(harness.domain(Domain::BeaconAttester, wrong_target.target.epoch));
    assert_eq!(
        harness.record_leaf(
            *validator,
            signer,
            xmss_attestation_leaf_index(wrong_target.target.epoch).unwrap(),
            wrong_target_root
        ),
        Ok(Safe::Valid)
    );
}

#[tokio::test]
async fn slot_messages_are_signed_at_their_leaves_and_once_per_slot() {
    let (validator, signer) = (registered_validator(1), new_signer(1));
    let harness = pq_harness(vec![(validator, signer.clone())]).await;
    let slot = Slot::new(CURRENT_SLOT);
    let public_key = signer.xmss_public_key();

    // A payload timeliness vote.
    let data = payload_attestation_data(slot);
    let leaf_index = xmss_slot_leaf_index(slot, XmssSlotLeaf::PayloadAttestation).unwrap();
    let signing_root = data.signing_root(harness.domain(Domain::PTCAttester, current_epoch()));
    let message = harness
        .store
        .sign_pq_payload_attestation(validator, data.clone())
        .await
        .unwrap();
    assert_eq!(message.validator_index, 0);
    assert_eq!(message.data, data);
    assert_eq!(message.signature.leaf_index(), leaf_index);
    assert!(xmss_verify(&public_key, signing_root, &message.signature));
    assert_eq!(
        harness
            .store
            .sign_pq_payload_attestation(validator, data.clone())
            .await,
        Ok(message)
    );
    let other_vote = PayloadAttestationData {
        payload_present: false,
        ..data
    };
    assert_eq!(
        harness
            .store
            .sign_pq_payload_attestation(validator, other_vote)
            .await,
        Err(Error::Slashable(NotSafe::ConflictingXmssLeaf(leaf_index)))
    );
    assert_eq!(
        harness.record_leaf(validator, &signer, leaf_index, signing_root),
        Ok(Safe::SameData)
    );

    // Proposer preferences, for a proposal of a later slot.
    let proposal_slot = slot + 3;
    let preferences = ProposerPreferences {
        dependent_root: Hash256::repeat_byte(2),
        proposal_slot,
        validator_index: 0,
        fee_recipient: Address::repeat_byte(3),
        target_gas_limit: 60_000_000,
    };
    let leaf_index =
        xmss_slot_leaf_index(proposal_slot, XmssSlotLeaf::ProposerPreferences).unwrap();
    let signing_root = preferences.signing_root(harness.domain(
        Domain::ProposerPreferences,
        proposal_slot.epoch(E::slots_per_epoch()),
    ));
    let signed_preferences = harness
        .store
        .sign_pq_proposer_preferences(validator, preferences.clone())
        .await
        .unwrap();
    assert_eq!(signed_preferences.message, preferences);
    assert_eq!(signed_preferences.signature.leaf_index(), leaf_index);
    assert!(xmss_verify(
        &public_key,
        signing_root,
        &signed_preferences.signature
    ));
    let other_preferences = ProposerPreferences {
        target_gas_limit: 30_000_000,
        ..preferences
    };
    assert!(matches!(
        harness
            .store
            .sign_pq_proposer_preferences(validator, other_preferences)
            .await,
        Err(Error::Slashable(NotSafe::ConflictingXmssLeaf(leaf))) if leaf == leaf_index
    ));

    // The envelope of a payload that the proposer built itself.
    let mut envelope = ExecutionPayloadEnvelopePq::<E>::empty();
    envelope.payload.slot_number = slot;
    let leaf_index = xmss_slot_leaf_index(slot, XmssSlotLeaf::PayloadEnvelope).unwrap();
    let signing_root =
        envelope.signing_root(harness.domain(Domain::BeaconBuilder, current_epoch()));
    let signed_envelope = harness
        .store
        .sign_execution_payload_envelope(validator, ExecutionPayloadEnvelope::Pq(envelope.clone()))
        .await
        .unwrap();
    let SignedExecutionPayloadEnvelope::Pq(signed_envelope) = signed_envelope else {
        panic!("a Pq envelope is signed as a Pq envelope");
    };
    assert_eq!(signed_envelope.message, envelope);
    assert_eq!(signed_envelope.signature.leaf_index(), leaf_index);
    assert!(xmss_verify(
        &public_key,
        signing_root,
        &signed_envelope.signature
    ));
    let mut other_envelope = envelope;
    other_envelope.beacon_block_root = Hash256::repeat_byte(9);
    assert!(matches!(
        harness
            .store
            .sign_execution_payload_envelope(
                validator,
                ExecutionPayloadEnvelope::Pq(other_envelope)
            )
            .await,
        Err(Error::Slashable(NotSafe::ConflictingXmssLeaf(leaf))) if leaf == leaf_index
    ));

    // The block of the slot has a leaf of its own, next to those of the other messages.
    assert!(
        harness
            .sign_block(validator, block(&harness.spec, CURRENT_SLOT, 1))
            .await
            .is_ok()
    );
}

#[tokio::test]
async fn the_randao_reveal_is_the_vrf_proof_of_the_slot() {
    let (validator, signer) = (registered_validator(1), new_signer(1));
    let harness = pq_harness(vec![(validator, signer.clone())]).await;
    assert_eq!(harness.store.pq_vrf_root(&validator), None);

    let slot = Slot::new(CURRENT_SLOT);
    let proof = harness
        .store
        .randao_vrf_proof(validator, slot)
        .await
        .unwrap();
    let vrf_root = harness.store.pq_vrf_root(&validator).unwrap();
    assert_eq!(vrf_root, signer.vrf_root());
    assert!(is_valid_vrf_proof(&proof, slot, vrf_root));
    assert!(!is_valid_vrf_proof(&proof, slot + 1, vrf_root));
    // A reveal is not a signature: it is the same however often it is asked for.
    assert_eq!(
        harness.store.randao_vrf_proof(validator, slot).await,
        Ok(proof)
    );

    // The tree of this validator has no leaf for slot 64.
    let unpopulated = Slot::new(1 << VRF_TREE_DEPTH);
    assert_eq!(
        harness.store.randao_vrf_proof(validator, unpopulated).await,
        Err(Error::SpecificError(SigningError::VrfSlotNotPopulated {
            slot: unpopulated,
            populated_slots: 1 << VRF_TREE_DEPTH,
        }))
    );

    // The RANDAO reveal of an epoch of the Pq fork is not a BLS signature.
    assert_eq!(
        harness
            .store
            .randao_reveal(validator, current_epoch())
            .await,
        Err(Error::PqNotImplemented)
    );
    // Nothing of this used a leaf of the XMSS key.
    assert!(harness.no_leaf_is_recorded());
}

/// From Pq on the validator registry, and so the beacon node, names a validator by
/// `XMSS_DEPOSIT_PREFIX` followed by its XMSS public key. The store translates between that
/// name and the public key that it knows the validator by, in both directions.
#[tokio::test]
async fn validators_are_named_by_their_xmss_keys_in_the_registry_from_pq_on() {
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

    let harness = pq_harness(validators.clone()).await;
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

    // Before the Pq fork the registry names a validator by its BLS public key.
    let mut spec = pq_spec();
    spec.pq_fork_epoch = Some(current_epoch() + 1);
    let harness = harness_with(spec, validators, None).await;
    assert_eq!(harness.store.registry_pubkey(&validator_1), validator_1);
}

#[tokio::test]
async fn xmss_keys_do_not_sign_before_the_pq_fork() {
    let mut spec = pq_spec();
    let pq_fork_epoch = current_epoch() + 1;
    spec.pq_fork_epoch = Some(pq_fork_epoch);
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
            .sign_pq_payload_attestation(validator, payload_attestation_data(slot))
            .await,
        Err(Error::Middleware(_))
    ));
    assert!(matches!(
        harness.store.randao_vrf_proof(validator, slot).await,
        Err(Error::Middleware(_))
    ));
    let mut envelope = ExecutionPayloadEnvelopePq::<E>::empty();
    envelope.payload.slot_number = slot;
    assert!(matches!(
        harness
            .store
            .sign_execution_payload_envelope(validator, ExecutionPayloadEnvelope::Pq(envelope))
            .await,
        Err(Error::Middleware(_))
    ));
    assert!(harness.no_leaf_is_recorded());

    // Proposer preferences for a proposal after the fork are signed before it.
    let proposal_slot = pq_fork_epoch.start_slot(E::slots_per_epoch());
    let signed_preferences = harness
        .store
        .sign_pq_proposer_preferences(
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
    assert_eq!(
        signed_preferences.signature.leaf_index(),
        xmss_slot_leaf_index(proposal_slot, XmssSlotLeaf::ProposerPreferences).unwrap()
    );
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
    let deposit_chain_id = pq_spec().deposit_chain_id;
    let other_chain_id = deposit_chain_id + 1;
    let other_network = registered_validator(3);
    let other_network_signer = Arc::new(PqSigner::new(
        PqValidatorIdentity::new(
            XmssPublicKey::from([4; 36]),
            Some(PqAccountPath::new(other_chain_id, PqRole::Validator, 0).unwrap()),
        ),
        seeds(4),
        xmss_leaves(),
        VRF_TREE_DEPTH,
    ));
    let harness = pq_harness(vec![
        (validator, signer.clone()),
        (mismatched, mismatched_signer),
        (other_network, other_network_signer),
    ])
    .await;
    let data = payload_attestation_data(Slot::new(CURRENT_SLOT));
    let sign = |validator_pubkey| {
        harness
            .store
            .sign_pq_payload_attestation(validator_pubkey, data.clone())
    };

    assert!(matches!(
        sign(mismatched).await,
        Err(Error::SpecificError(SigningError::PqIdentity(
            PqIdentityError::PublicKeyMismatch { keystore, .. }
        ))) if keystore == claimed
    ));
    assert_eq!(harness.store.pq_xmss_public_key(&mismatched), None);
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
        harness.store.pq_xmss_public_key(&validator),
        Some(signer.xmss_public_key())
    );
    assert!(!harness.no_leaf_is_recorded());
}

#[tokio::test]
async fn doppelganger_protection_holds_back_every_xmss_signature() {
    let (validator, signer) = (registered_validator(1), new_signer(1));
    let doppelganger_service = Arc::new(DoppelgangerService::default());
    let harness = harness_with(
        pq_spec(),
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
    // A payload timeliness vote cannot be slashed, but two instances of a key that sign two
    // votes at the leaf of the slot expose the leaf.
    assert_eq!(
        harness
            .store
            .sign_pq_payload_attestation(validator, payload_attestation_data(slot))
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
    let harness = harness_with(pq_spec(), vec![(validator, signer.clone())], None).await;
    assert_eq!(harness.store.pq_xmss_public_key(&validator), None);

    // When validators are loaded: the XMSS key.
    harness.store.prepare_pq_keys().await;
    assert_eq!(harness.store.pq_xmss_public_key(&validator), Some(claimed));
    assert_eq!(
        signer.expanded_xmss_key().unwrap().leaf_indices(),
        xmss_leaves()
    );

    // In the background: the VRF tree.
    assert_eq!(harness.store.pq_vrf_root(&validator), None);
    harness.store.maintain_pq_keys().await;
    assert_eq!(
        harness.store.pq_vrf_root(&validator),
        Some(signer.vrf_root())
    );
}
