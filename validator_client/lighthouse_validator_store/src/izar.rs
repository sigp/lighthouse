use crate::{Error, LighthouseValidatorStore};
use signing_method::XmssSigningMethod;
use slashing_protection::{NotSafe, Safe};
use slot_clock::SlotClock;
use std::sync::Arc;
use types::{
    AbstractExecPayload, AttestationData, BeaconBlock, Domain, Epoch, EthSpec,
    ExecutionPayloadEnvelope, Hash256, PayloadAttestationData, PayloadAttestationMessageIzar,
    ProposerPreferences, SignedBeaconBlock, SignedExecutionPayloadEnvelope,
    SignedProposerPreferencesIzar, SignedRoot, SingleAttestationIzar, Slot,
    consts::gloas::BUILDER_INDEX_SELF_BUILD,
    xmss_ext::{VrfProof, xmss_message},
};
use xmss::{XmssPublicKey, XmssSignature};
use xmss_leaf_counter::KeyLeaves;

/// Reserve leaf zero for the registration proof of possession. Interchange must declare a
/// higher floor if any additional one-off signatures have been made.
const FIRST_IZAR_DUTY_LEAF: u64 = 1;

enum SigningDuty {
    Proposal(Slot),
    Attestation { source: Epoch, target: Epoch },
    Other,
}

impl<T: SlotClock + 'static, E: EthSpec> LighthouseValidatorStore<T, E> {
    pub fn izar_voting_pubkeys(&self) -> Vec<XmssPublicKey> {
        self.validators
            .read()
            .iter_xmss_signing_methods()
            .map(|(key, _)| *key)
            .collect()
    }

    /// Check the existing XMSS key history before serving duties and enforce the local leaf floor.
    pub fn check_izar_slashing_protection(&self) -> Result<(), Error> {
        for (pubkey, method) in self.validators.read().iter_xmss_signing_methods() {
            let XmssSigningMethod::LocalKeystore { key, .. } = method.as_ref() else {
                continue;
            };
            let leaves = key.leaf_indices();
            let floor = FIRST_IZAR_DUTY_LEAF.max(u64::from(*leaves.start()));
            self.slashing_protection
                .with_transaction(|txn| {
                    let imported = self
                        .slashing_protection
                        .get_xmss_leaf_counter_in_txn(txn, pubkey)?;
                    let next = floor.max(imported);
                    if next > u64::from(*leaves.end()) {
                        return Err(NotSafe::XmssKeyOutOfLeaves(*pubkey));
                    }
                    if next > imported {
                        self.slashing_protection
                            .raise_xmss_leaf_counter_in_txn(txn, pubkey, next)?;
                    }
                    Ok(())
                })
                .map_err(Error::Slashable)?;
        }
        Ok(())
    }

    /// Warm the local key at its persisted next leaf. Release the database before computing any nodes.
    pub fn prepare_izar_signing_subtree(&self, pubkey: XmssPublicKey) -> Result<(), Error> {
        let method = self.izar_signing_method(&pubkey)?;
        if let XmssSigningMethod::LocalKeystore { key, .. } = method.as_ref() {
            let db = &self.slashing_protection;
            let next = db
                .with_transaction(|txn| db.get_xmss_leaf_counter_in_txn(txn, &pubkey))
                .map_err(Error::Slashable)?;
            if let Ok(leaf) = u32::try_from(next) {
                key.prepare_signing_subtree(leaf);
            }
        }
        Ok(())
    }

    fn izar_signing_method(&self, pubkey: &XmssPublicKey) -> Result<Arc<XmssSigningMethod>, Error> {
        self.validators
            .read()
            .xmss_signing_method(pubkey)
            .ok_or_else(|| Error::Middleware(format!("unknown Izar validator {pubkey:?}")))
    }

    fn izar_domain(&self, epoch: Epoch, domain: Domain) -> Result<Hash256, Error> {
        if !self.spec.fork_name_at_epoch(epoch).izar_enabled() {
            return Err(Error::Middleware(format!(
                "XMSS duty is before Izar at epoch {epoch}"
            )));
        }
        let fork = self.spec.fork_at_epoch(epoch);
        Ok(self
            .spec
            .get_domain(epoch, domain, &fork, self.genesis_validators_root))
    }

    fn izar_signature(
        &self,
        pubkey: XmssPublicKey,
        root: Hash256,
        duty: SigningDuty,
    ) -> Result<XmssSignature, Error> {
        let method = self.izar_signing_method(&pubkey)?;
        let XmssSigningMethod::LocalKeystore { key, .. } = method.as_ref() else {
            return Err(Error::Middleware(
                "an Izar duty requires the local signing method".into(),
            ));
        };

        let leaves = key.leaf_indices();
        let supported = KeyLeaves(u64::from(*leaves.end()) + 1);
        let db = &self.slashing_protection;
        let leaf = match duty {
            SigningDuty::Other => db
                .reserve_xmss_leaf(&pubkey, supported)
                .map_err(Error::Slashable)?,
            SigningDuty::Proposal(_) | SigningDuty::Attestation { .. } => db
                .with_transaction(|txn| {
                    let safe = match duty {
                        SigningDuty::Proposal(slot) => db.check_and_insert_block_signing_root_txn(
                            &pubkey,
                            slot,
                            root.into(),
                            txn,
                        ),
                        SigningDuty::Attestation { source, target } => db
                            .check_and_insert_attestation_signing_root(
                                &pubkey,
                                source,
                                target,
                                root.into(),
                                txn,
                            ),
                        SigningDuty::Other => unreachable!("handled above"),
                    }?;
                    if safe == Safe::SameData {
                        return Ok(None);
                    }
                    db.reserve_xmss_leaf_in_txn(txn, &pubkey, supported)
                        .map(Some)
                })
                .map_err(Error::Slashable)?
                .ok_or(Error::SameData)?,
        };

        key.sign(&xmss_message(root), leaf)
            .map_err(|error| Error::Middleware(format!("Izar signing failed: {error:?}")))
    }

    pub fn prove_izar_randao(&self, pubkey: XmssPublicKey, slot: Slot) -> Result<VrfProof, Error> {
        self.izar_domain(slot.epoch(E::slots_per_epoch()), Domain::Randao)?;
        let method = self.izar_signing_method(&pubkey)?;
        let XmssSigningMethod::LocalKeystore { vrf_key, .. } = method.as_ref() else {
            return Err(Error::Middleware(
                "an Izar RANDAO proof requires a local VRF key".into(),
            ));
        };
        let proof = u32::try_from(slot.as_u64())
            .ok()
            .and_then(|slot| vrf_key.proof(slot))
            .ok_or_else(|| {
                Error::Middleware(format!("slot {slot} is outside the VRF key range"))
            })?;
        VrfProof::new(proof.into_iter().map(types::Bytes40::from).collect())
            .map_err(|error| Error::Middleware(format!("invalid VRF proof length: {error:?}")))
    }

    pub fn sign_izar_proposal<P: AbstractExecPayload<E>>(
        &self,
        pubkey: XmssPublicKey,
        block: BeaconBlock<E, P>,
        current_slot: Slot,
    ) -> Result<SignedBeaconBlock<E, P>, Error> {
        let slot = block.slot();
        if slot > current_slot {
            return Err(Error::GreaterThanCurrentSlot { slot, current_slot });
        }
        if !matches!(block, BeaconBlock::Izar(_)) {
            return Err(Error::Middleware("expected an Izar proposal".into()));
        }
        let domain = self.izar_domain(block.epoch(), Domain::BeaconProposer)?;
        let signature = self.izar_signature(
            pubkey,
            block.signing_root(domain),
            SigningDuty::Proposal(slot),
        )?;
        SignedBeaconBlock::from_block(block, Arc::new(signature))
            .map_err(|error| Error::Middleware(format!("invalid Izar block variant: {error:?}")))
    }

    pub fn sign_izar_attestation(
        &self,
        pubkey: XmssPublicKey,
        attester_index: u64,
        committee_index: u64,
        data: AttestationData,
    ) -> Result<SingleAttestationIzar, Error> {
        let target = data.target.epoch;
        if target != data.slot.epoch(E::slots_per_epoch()) {
            return Err(Error::Middleware(
                "attestation target epoch does not match slot".into(),
            ));
        }
        let domain = self.izar_domain(target, Domain::BeaconAttester)?;
        let signature = self.izar_signature(
            pubkey,
            data.signing_root(domain),
            SigningDuty::Attestation {
                source: data.source.epoch,
                target,
            },
        )?;
        Ok(SingleAttestationIzar {
            committee_index,
            attester_index,
            data,
            signature,
        })
    }

    pub fn sign_izar_payload_attestation(
        &self,
        pubkey: XmssPublicKey,
        validator_index: u64,
        data: PayloadAttestationData,
    ) -> Result<PayloadAttestationMessageIzar, Error> {
        let domain =
            self.izar_domain(data.slot.epoch(E::slots_per_epoch()), Domain::PTCAttester)?;
        let signature =
            self.izar_signature(pubkey, data.signing_root(domain), SigningDuty::Other)?;
        Ok(PayloadAttestationMessageIzar {
            validator_index,
            data,
            signature,
        })
    }

    pub fn izar_graffiti(&self, pubkey: XmssPublicKey) -> Option<types::Graffiti> {
        self.validators
            .read()
            .validator_definitions()
            .iter()
            .find(|def| def.enabled && def.voting_public_key.as_xmss() == Some(&pubkey))
            .and_then(|def| def.graffiti.clone())
            .map(Into::into)
    }

    pub fn izar_builder_boost_factor(&self, pubkey: XmssPublicKey) -> Option<u64> {
        let validators = self.validators.read();
        let definition = validators
            .validator_definitions()
            .iter()
            .find(|def| def.enabled && def.voting_public_key.as_xmss() == Some(&pubkey))?;
        if definition.prefer_builder_proposals == Some(true) {
            return Some(u64::MAX);
        }
        definition.builder_boost_factor
    }

    pub fn izar_proposer_preferences(
        &self,
        pubkey: XmssPublicKey,
        validator_index: u64,
        proposal_slot: Slot,
        dependent_root: Hash256,
    ) -> Option<ProposerPreferences> {
        let validators = self.validators.read();
        let definition = validators
            .validator_definitions()
            .iter()
            .find(|def| def.enabled && def.voting_public_key.as_xmss() == Some(&pubkey))?;
        let fee_recipient =
            self.get_fee_recipient_defaulting(definition.suggested_fee_recipient)?;
        let epoch = proposal_slot.epoch(E::slots_per_epoch());
        let target_gas_limit = self.get_gas_limit_defaulting(definition.gas_limit, Some(epoch));
        Some(ProposerPreferences {
            dependent_root,
            proposal_slot,
            validator_index,
            fee_recipient,
            target_gas_limit,
        })
    }

    pub fn sign_izar_proposer_preferences(
        &self,
        pubkey: XmssPublicKey,
        message: ProposerPreferences,
    ) -> Result<SignedProposerPreferencesIzar, Error> {
        let epoch = message.proposal_slot.epoch(E::slots_per_epoch());
        if self.spec.izar_fork_epoch == Some(epoch) && epoch != E::genesis_epoch() {
            return Err(Error::Middleware(
                "Izar upgrade epoch does not have public preferences".into(),
            ));
        }
        let domain = self.izar_domain(epoch, Domain::ProposerPreferences)?;
        let signature =
            self.izar_signature(pubkey, message.signing_root(domain), SigningDuty::Other)?;
        Ok(SignedProposerPreferencesIzar { message, signature })
    }

    pub fn sign_izar_payload_envelope(
        &self,
        pubkey: XmssPublicKey,
        envelope: ExecutionPayloadEnvelope<E>,
    ) -> Result<SignedExecutionPayloadEnvelope<E>, Error> {
        let ExecutionPayloadEnvelope::Izar(ref message) = envelope else {
            return Err(Error::Middleware(
                "expected an Izar payload envelope".into(),
            ));
        };
        if message.builder_index != BUILDER_INDEX_SELF_BUILD {
            return Err(Error::Middleware(
                "validator signs only its self-built Izar envelope".into(),
            ));
        }
        let domain = self.izar_domain(
            envelope.slot().epoch(E::slots_per_epoch()),
            Domain::BeaconBuilder,
        )?;
        let signature = self.izar_signature(
            pubkey,
            envelope.to_ref().signing_root(domain),
            SigningDuty::Other,
        )?;
        SignedExecutionPayloadEnvelope::from_envelope(envelope, Arc::new(signature))
            .map_err(|error| Error::Middleware(format!("invalid Izar envelope variant: {error:?}")))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Config;
    use account_utils::validator_definitions::{CONFIG_FILENAME, ValidatorDefinitions};
    use initialized_validators::InitializedValidators;
    use slashing_protection::SlashingDatabase;
    use slot_clock::TestingSlotClock;
    use std::{fs, path::Path, time::Duration};
    use task_executor::test_utils::TestRuntime;
    use types::{BlockSignatureRef, ChainSpec, Checkpoint, ForkName, MinimalEthSpec};

    type E = MinimalEthSpec;

    const PUBKEY: &str =
        "0xe286c0b665d14c236e86e5bb44eecb2d059c40fb31264802dba2ecbe51cb73385e36bc95a8d91b54";
    const KEYSTORE: &str =
        include_str!("../../../crypto/eth2_keystore/tests/erc8519/validator-pruned.json");

    async fn initialized_store(
        dir: &Path,
        spec: &ChainSpec,
    ) -> LighthouseValidatorStore<TestingSlotClock, E> {
        let validators = InitializedValidators::from_definitions(
            ValidatorDefinitions::open(dir).unwrap(),
            dir.into(),
            initialized_validators::Config {
                allow_devnet_pruning: true,
                ..Default::default()
            },
            spec.deposit_chain_id,
        )
        .await
        .unwrap();
        let db = SlashingDatabase::open_or_create(&dir.join("slashing.sqlite")).unwrap();
        let clock = TestingSlotClock::new(Slot::new(0), Duration::ZERO, spec.get_slot_duration());
        let runtime = TestRuntime::default();
        LighthouseValidatorStore::new(
            validators,
            db,
            Hash256::ZERO,
            Arc::new(spec.clone()),
            None,
            clock,
            &Config::default(),
            runtime.task_executor.clone(),
        )
    }

    #[tokio::test]
    async fn izar_keystore_reserves_one_leaf_per_valid_duty_and_preserves_history() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("validator.json");
        fs::write(&path, KEYSTORE).unwrap();
        fs::write(dir.path().join(CONFIG_FILENAME), format!(
            "- enabled: true\n  voting_public_key: \"{PUBKEY}\"\n  type: local_keystore\n  voting_keystore_path: {}\n  voting_keystore_password: \"𝔱𝔢𝔰𝔱𝔭𝔞𝔰𝔰𝔴𝔬𝔯𝔡🔑\"\n",
            path.display(),
        )).unwrap();
        let pubkey: XmssPublicKey = PUBKEY.parse().unwrap();
        let mut spec = ForkName::Izar.make_genesis_spec(E::default_spec());
        spec.deposit_chain_id = 12345;
        let store = initialized_store(dir.path(), &spec).await;
        assert_eq!(store.izar_voting_pubkeys(), vec![pubkey]);
        assert!(store.check_izar_slashing_protection().is_err());
        store
            .slashing_protection
            .register_xmss_key(&pubkey, 0)
            .unwrap();
        store.check_izar_slashing_protection().unwrap();

        let epoch = Epoch::new(0);
        let slot = Slot::new(0);
        let data = AttestationData {
            slot,
            index: 0,
            beacon_block_root: Hash256::repeat_byte(2),
            source: Checkpoint {
                epoch,
                root: Hash256::repeat_byte(1),
            },
            target: Checkpoint {
                epoch,
                root: Hash256::repeat_byte(2),
            },
        };
        store.prepare_izar_signing_subtree(pubkey).unwrap();
        let single = store
            .sign_izar_attestation(pubkey, 0, 0, data.clone())
            .unwrap();
        assert_eq!(single.signature.leaf_index(), 1);
        let domain = store.izar_domain(epoch, Domain::BeaconAttester).unwrap();
        assert!(xmss::verify(
            &pubkey,
            &xmss_message(data.signing_root(domain)),
            &single.signature
        ));
        assert!(matches!(
            store.sign_izar_attestation(pubkey, 0, 0, data.clone()),
            Err(Error::SameData)
        ));
        let mut conflicting = data.clone();
        conflicting.beacon_block_root = Hash256::repeat_byte(3);
        assert!(matches!(
            store.sign_izar_attestation(pubkey, 0, 0, conflicting),
            Err(Error::Slashable(_))
        ));

        let block = BeaconBlock::<E>::empty(&spec);
        let proposal_domain = store.izar_domain(epoch, Domain::BeaconProposer).unwrap();
        let proposal_root = block.signing_root(proposal_domain);
        let signed = store.sign_izar_proposal(pubkey, block, slot).unwrap();
        let BlockSignatureRef::Xmss(signature) = signed.signature() else {
            panic!("Izar proposal must carry an XMSS signature");
        };
        assert_eq!(signature.leaf_index(), 2);
        assert!(xmss::verify(
            &pubkey,
            &xmss_message(proposal_root),
            signature
        ));

        let ptc_data = PayloadAttestationData {
            slot,
            beacon_block_root: data.beacon_block_root,
            payload_present: true,
            blob_data_available: true,
        };
        let ptc = store
            .sign_izar_payload_attestation(pubkey, 0, ptc_data.clone())
            .unwrap();
        assert_eq!(ptc.signature.leaf_index(), 3);
        let ptc_domain = store.izar_domain(epoch, Domain::PTCAttester).unwrap();
        assert!(xmss::verify(
            &pubkey,
            &xmss_message(ptc_data.signing_root(ptc_domain)),
            &ptc.signature
        ));
        assert!(matches!(
            store.sign_izar_payload_attestation(pubkey, 0, ptc_data),
            Err(Error::Slashable(NotSafe::XmssKeyOutOfLeaves(_)))
        ));
        assert!(store.prove_izar_randao(pubkey, Slot::new(7)).is_ok());
        assert!(store.prove_izar_randao(pubkey, Slot::new(8)).is_err());
        drop(store);

        let restarted = initialized_store(dir.path(), &spec).await;
        assert!(matches!(
            restarted.check_izar_slashing_protection(),
            Err(Error::Slashable(NotSafe::XmssKeyOutOfLeaves(_)))
        ));
    }
}
