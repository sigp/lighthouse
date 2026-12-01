use account_utils::validator_definitions::{PasswordStorage, ValidatorDefinition};
use bls::{AggregateSignature, PublicKeyBytes, Signature};
use builder_types::{RequestAuth, SignedRequestAuth};
use doppelganger_service::DoppelgangerService;
use eth2::types::PublishBlockRequest;
use futures::{Stream, StreamExt, future::join_all, stream};
use initialized_validators::InitializedValidators;
use logging::crit;
use parking_lot::{Mutex, RwLock};
use serde::{Deserialize, Serialize};
use signing_method::Error as SigningError;
use signing_method::{SignableMessage, SigningContext, SigningMethod};
use slashing_protection::{
    CheckSlashability, InterchangeError, NotSafe, Safe, SlashingDatabase, interchange::Interchange,
};
use slot_clock::SlotClock;
use std::marker::PhantomData;
use std::path::Path;
use std::sync::Arc;
use task_executor::TaskExecutor;
use tracing::{Instrument, debug, error, info, info_span, instrument, warn};
use types::{
    AbstractExecPayload, Address, AggregateAndProof, Attestation, AttestationData, BeaconBlock,
    BlindedPayload, ChainSpec, ContributionAndProof, Domain, Epoch, EthSpec,
    ExecutionPayloadEnvelopeGloas, Fork, FullPayload, Graffiti, Hash256, PayloadAttestationData,
    PayloadAttestationMessageGloas, ProposerPreferences, SelectionProof, SignedAggregateAndProof,
    SignedBeaconBlock, SignedContributionAndProof, SignedExecutionPayloadEnvelopeGloas,
    SignedProposerPreferencesGloas, SignedRoot, SignedValidatorRegistrationData,
    SignedVoluntaryExit, SingleAttestation, SingleAttestationElectra, Slot,
    SyncAggregatorSelectionData, SyncCommitteeContribution, SyncCommitteeMessage,
    SyncSelectionProof, SyncSubnetId, ValidatorRegistrationData, VoluntaryExit,
    graffiti::GraffitiString,
};
use validator_store::{
    AggregateAuthorization, AggregateToSign, AttestationToSign, ContributionToSign,
    DoppelgangerStatus, Error as ValidatorStoreError, ProposalData, SignedBlock, SyncMessageToSign,
    UnsignedBlock, ValidatorStore,
};

mod pq;
mod pq_work;
mod vrf_state;
mod xmss_cache;
mod xmss_cache_source;

pub type Error = ValidatorStoreError<SigningError>;

#[derive(Debug, Default, Clone, Serialize, Deserialize)]
pub struct Config {
    /// Fallback fee recipient address.
    pub fee_recipient: Option<Address>,
    /// Fallback gas limit.
    pub gas_limit: Option<u64>,
    /// Enable use of the blinded block endpoints during proposals.
    pub builder_proposals: bool,
    /// Enable slashing protection even while using web3signer keys.
    pub enable_web3signer_slashing_protection: bool,
    /// If true, Lighthouse will prefer builder proposals, if available.
    pub prefer_builder_proposals: bool,
    /// Specifies the boost factor, a percentage multiplier to apply to the builder's payload value.
    pub builder_boost_factor: Option<u64>,
    /// HTTP(S) URL, file URI, or local path to slot-zero VRF state records.
    pub vrf_state_url: Option<String>,
    /// Directory for validated VRF records.
    pub vrf_state_cache_dir: Option<std::path::PathBuf>,
    /// Directory for the local XMSS signing tree cache.
    pub xmss_cache_dir: Option<std::path::PathBuf>,
    /// Optional pregenerated leanXMSS tree cache artifact for the configured genesis keys.
    pub xmss_cache_url: Option<String>,
}

/// Number of epochs of slashing protection history to keep.
///
/// This acts as a maximum safe-guard against clock drift.
const SLASHING_PROTECTION_HISTORY_EPOCHS: u64 = 1;

pub use types::DEFAULT_GAS_LIMIT;

pub struct LighthouseValidatorStore<T, E> {
    validators: Arc<RwLock<InitializedValidators>>,
    slashing_protection: SlashingDatabase,
    slashing_protection_last_prune: Arc<Mutex<Epoch>>,
    genesis_validators_root: Hash256,
    spec: Arc<ChainSpec>,
    doppelganger_service: Option<Arc<DoppelgangerService>>,
    slot_clock: T,
    fee_recipient_process: Option<Address>,
    gas_limit: Option<u64>,
    builder_proposals: bool,
    enable_web3signer_slashing_protection: bool,
    prefer_builder_proposals: bool,
    builder_boost_factor: Option<u64>,
    task_executor: TaskExecutor,
    pq_keys: pq::Keys,
    _phantom: PhantomData<E>,
}

impl<T: SlotClock + 'static, E: EthSpec> LighthouseValidatorStore<T, E> {
    // All arguments are different types. Making the fields `pub` is undesired. A builder seems
    // unnecessary.
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        validators: InitializedValidators,
        slashing_protection: SlashingDatabase,
        genesis_validators_root: Hash256,
        spec: Arc<ChainSpec>,
        doppelganger_service: Option<Arc<DoppelgangerService>>,
        slot_clock: T,
        config: &Config,
        task_executor: TaskExecutor,
    ) -> Self {
        Self {
            validators: Arc::new(RwLock::new(validators)),
            slashing_protection,
            slashing_protection_last_prune: Arc::new(Mutex::new(Epoch::new(0))),
            genesis_validators_root,
            spec,
            doppelganger_service,
            slot_clock,
            fee_recipient_process: config.fee_recipient,
            gas_limit: config.gas_limit,
            builder_proposals: config.builder_proposals,
            enable_web3signer_slashing_protection: config.enable_web3signer_slashing_protection,
            prefer_builder_proposals: config.prefer_builder_proposals,
            builder_boost_factor: config.builder_boost_factor,
            task_executor,
            pq_keys: pq::Keys::new(config),
            _phantom: PhantomData,
        }
    }

    /// Register all local validators in doppelganger protection to try and prevent instances of
    /// duplicate validators operating on the network at the same time.
    ///
    /// This function has no effect if doppelganger protection is disabled.
    pub fn register_all_in_doppelganger_protection_if_enabled(&self) -> Result<(), String> {
        if let Some(doppelganger_service) = &self.doppelganger_service {
            for pubkey in self.validators.read().iter_voting_pubkeys() {
                doppelganger_service.register_new_validator(
                    *pubkey,
                    &self.slot_clock,
                    E::slots_per_epoch(),
                )?
            }
        }

        Ok(())
    }

    /// Returns `true` if doppelganger protection is enabled, or else `false`.
    pub fn doppelganger_protection_enabled(&self) -> bool {
        self.doppelganger_service.is_some()
    }

    pub fn initialized_validators(&self) -> Arc<RwLock<InitializedValidators>> {
        self.validators.clone()
    }

    /// Indicates if the `voting_public_key` exists in self and is enabled.
    pub fn has_validator(&self, voting_public_key: &PublicKeyBytes) -> bool {
        self.validators
            .read()
            .validator(voting_public_key)
            .is_some()
    }

    /// Insert a new validator to `self`, where the validator is represented by an EIP-2335
    /// keystore on the filesystem.
    #[allow(clippy::too_many_arguments)]
    pub async fn add_validator_keystore<P: AsRef<Path>>(
        &self,
        voting_keystore_path: P,
        password_storage: PasswordStorage,
        enable: bool,
        graffiti: Option<GraffitiString>,
        suggested_fee_recipient: Option<Address>,
        gas_limit: Option<u64>,
        builder_proposals: Option<bool>,
        builder_boost_factor: Option<u64>,
        prefer_builder_proposals: Option<bool>,
    ) -> Result<ValidatorDefinition, String> {
        let mut validator_def = ValidatorDefinition::new_keystore_with_password(
            voting_keystore_path,
            password_storage,
            graffiti,
            suggested_fee_recipient,
            gas_limit,
            builder_proposals,
            builder_boost_factor,
            prefer_builder_proposals,
        )
        .map_err(|e| format!("failed to create validator definitions: {:?}", e))?;

        validator_def.enabled = enable;

        self.add_validator(validator_def).await
    }

    /// Insert a new validator to `self`.
    ///
    /// This function includes:
    ///
    /// - Adding the validator definition to the YAML file, saving it to the filesystem.
    /// - Enabling the validator with the slashing protection database.
    /// - If `enable == true`, starting to perform duties for the validator.
    // FIXME: ignore this clippy lint until the validator store is refactored to use async locks
    #[allow(clippy::await_holding_lock)]
    pub async fn add_validator(
        &self,
        validator_def: ValidatorDefinition,
    ) -> Result<ValidatorDefinition, String> {
        let validator_pubkey = validator_def.voting_public_key.compress();

        self.slashing_protection
            .register_validator(validator_pubkey)
            .map_err(|e| format!("failed to register validator: {:?}", e))?;

        if let Some(doppelganger_service) = &self.doppelganger_service {
            doppelganger_service.register_new_validator(
                validator_pubkey,
                &self.slot_clock,
                E::slots_per_epoch(),
            )?;
        }

        self.validators
            .write()
            .add_definition_replace_disabled(validator_def.clone())
            .await
            .map_err(|e| format!("Unable to add definition: {:?}", e))?;

        Ok(validator_def)
    }

    /// Returns doppelganger statuses for all enabled validators.
    #[allow(clippy::needless_collect)] // Collect is required to avoid holding a lock.
    pub fn doppelganger_statuses(&self) -> Vec<DoppelgangerStatus> {
        // Collect all the pubkeys first to avoid interleaving locks on `self.validators` and
        // `self.doppelganger_service`.
        let pubkeys = self
            .validators
            .read()
            .iter_voting_pubkeys()
            .cloned()
            .collect::<Vec<_>>();

        pubkeys
            .into_iter()
            .map(|pubkey| {
                self.doppelganger_service
                    .as_ref()
                    .map(|doppelganger_service| doppelganger_service.validator_status(pubkey))
                    // Allow signing on all pubkeys if doppelganger protection is disabled.
                    .unwrap_or_else(|| DoppelgangerStatus::SigningEnabled(pubkey))
            })
            .collect()
    }

    fn fork(&self, epoch: Epoch) -> Fork {
        self.spec.fork_at_epoch(epoch)
    }

    /// Returns a `SigningMethod` for `validator_pubkey` *only if* that validator is considered safe
    /// by doppelganger protection.
    #[instrument(skip_all, level = "debug")]
    fn doppelganger_checked_signing_method(
        &self,
        validator_pubkey: PublicKeyBytes,
    ) -> Result<Arc<SigningMethod>, Error> {
        if self.doppelganger_protection_allows_signing(validator_pubkey) {
            self.validators
                .read()
                .signing_method(&validator_pubkey)
                .ok_or(Error::UnknownPubkey(validator_pubkey))
        } else {
            Err(Error::DoppelgangerProtected(validator_pubkey))
        }
    }

    /// Returns a `SigningMethod` for `validator_pubkey` regardless of that validators doppelganger
    /// protection status.
    ///
    /// ## Warning
    ///
    /// This method should only be used for signing non-slashable messages.
    fn doppelganger_bypassed_signing_method(
        &self,
        validator_pubkey: PublicKeyBytes,
    ) -> Result<Arc<SigningMethod>, Error> {
        self.validators
            .read()
            .signing_method(&validator_pubkey)
            .ok_or(Error::UnknownPubkey(validator_pubkey))
    }

    fn signing_context(&self, domain: Domain, signing_epoch: Epoch) -> SigningContext {
        if domain == Domain::VoluntaryExit {
            if self.spec.fork_name_at_epoch(signing_epoch).deneb_enabled() {
                // EIP-7044
                SigningContext {
                    domain,
                    epoch: signing_epoch,
                    fork: Fork {
                        previous_version: self.spec.capella_fork_version,
                        current_version: self.spec.capella_fork_version,
                        epoch: signing_epoch,
                    },
                    genesis_validators_root: self.genesis_validators_root,
                }
            } else {
                SigningContext {
                    domain,
                    epoch: signing_epoch,
                    fork: self.fork(signing_epoch),
                    genesis_validators_root: self.genesis_validators_root,
                }
            }
        } else {
            SigningContext {
                domain,
                epoch: signing_epoch,
                fork: self.fork(signing_epoch),
                genesis_validators_root: self.genesis_validators_root,
            }
        }
    }

    pub fn get_fee_recipient_defaulting(&self, fee_recipient: Option<Address>) -> Option<Address> {
        // If there's nothing in the file, try the process-level default value.
        fee_recipient.or(self.fee_recipient_process)
    }

    /// Returns the suggested_fee_recipient from `validator_definitions.yml` if any.
    /// This has been pulled into a private function so the read lock is dropped easily
    fn suggested_fee_recipient(&self, validator_pubkey: &PublicKeyBytes) -> Option<Address> {
        self.validators
            .read()
            .suggested_fee_recipient(validator_pubkey)
    }

    /// Returns the gas limit for the given public key. The priority order for fetching
    /// the gas limit is:
    ///
    /// 1. validator_definitions.yml
    /// 2. process level gas limit
    /// 3. `ChainSpec::default_gas_limit` at the current epoch: the gas limit schedule (EIP-8261)
    ///    from the Gloas fork, else `DEFAULT_GAS_LIMIT`
    pub fn get_gas_limit(&self, validator_pubkey: &PublicKeyBytes) -> u64 {
        self.get_gas_limit_defaulting(
            self.validators.read().gas_limit(validator_pubkey),
            self.current_epoch(),
        )
    }

    fn current_epoch(&self) -> Option<Epoch> {
        self.slot_clock
            .now()
            .map(|slot| slot.epoch(E::slots_per_epoch()))
    }

    fn get_gas_limit_defaulting(&self, gas_limit: Option<u64>, epoch: Option<Epoch>) -> u64 {
        // If there is a `gas_limit` in the validator definitions yaml
        // file, use that value. If there's nothing in the file, try the
        // process-level value.
        gas_limit.or(self.gas_limit).unwrap_or_else(|| {
            epoch.map_or(DEFAULT_GAS_LIMIT, |epoch| {
                self.spec.default_gas_limit(epoch)
            })
        })
    }

    fn proposal_data_with_epoch(
        &self,
        pubkey: &PublicKeyBytes,
        epoch: Option<Epoch>,
    ) -> Option<ProposalData> {
        self.validators
            .read()
            .validator(pubkey)
            .map(|validator| ProposalData {
                validator_index: validator.get_index(),
                fee_recipient: self
                    .get_fee_recipient_defaulting(validator.get_suggested_fee_recipient()),
                gas_limit: self.get_gas_limit_defaulting(validator.get_gas_limit(), epoch),
                builder_proposals: self
                    .get_builder_proposals_defaulting(validator.get_builder_proposals()),
            })
    }

    /// Returns a `bool` for the given public key that denotes whether this validator should use the
    /// builder API. The priority order for fetching this value is:
    ///
    /// 1. validator_definitions.yml
    /// 2. process level flag
    ///
    /// This function is currently only used in tests because in prod it is translated and combined
    /// with other flags into a builder boost factor (see `determine_builder_boost_factor`).
    pub fn get_builder_proposals_testing_only(&self, validator_pubkey: &PublicKeyBytes) -> bool {
        // If there is a `suggested_fee_recipient` in the validator definitions yaml
        // file, use that value.
        self.get_builder_proposals_defaulting(
            self.validators.read().builder_proposals(validator_pubkey),
        )
    }

    fn get_builder_proposals_defaulting(&self, builder_proposals: Option<bool>) -> bool {
        builder_proposals
            // If there's nothing in the file, try the process-level default value.
            .unwrap_or(self.builder_proposals)
    }

    /// Returns a `u64` for the given public key that denotes the builder boost factor. The priority order for fetching this value is:
    ///
    /// 1. validator_definitions.yml
    /// 2. process level flag
    ///
    /// This function is currently only used in tests because in prod it is translated and combined
    /// with other flags into a builder boost factor (see `determine_builder_boost_factor`).
    pub fn get_builder_boost_factor_testing_only(
        &self,
        validator_pubkey: &PublicKeyBytes,
    ) -> Option<u64> {
        self.validators
            .read()
            .builder_boost_factor(validator_pubkey)
            .or(self.builder_boost_factor)
    }

    /// Returns a `bool` for the given public key that denotes whether this validator should prefer a
    /// builder payload. The priority order for fetching this value is:
    ///
    /// 1. validator_definitions.yml
    /// 2. process level flag
    ///
    /// This function is currently only used in tests because in prod it is translated and combined
    /// with other flags into a builder boost factor (see `determine_builder_boost_factor`).
    pub fn get_prefer_builder_proposals_testing_only(
        &self,
        validator_pubkey: &PublicKeyBytes,
    ) -> bool {
        self.validators
            .read()
            .prefer_builder_proposals(validator_pubkey)
            .unwrap_or(self.prefer_builder_proposals)
    }

    pub fn import_slashing_protection(
        &self,
        interchange: Interchange,
    ) -> Result<(), InterchangeError> {
        self.slashing_protection
            .import_interchange_info(interchange, self.genesis_validators_root)?;
        Ok(())
    }

    /// Export slashing protection data while also disabling the given keys in the database.
    ///
    /// If any key is unknown to the slashing protection database it will be silently omitted
    /// from the result. It is the caller's responsibility to check whether all keys provided
    /// had data returned for them.
    pub fn export_slashing_protection_for_keys(
        &self,
        pubkeys: &[PublicKeyBytes],
    ) -> Result<Interchange, InterchangeError> {
        self.slashing_protection.with_transaction(|txn| {
            let known_pubkeys = pubkeys
                .iter()
                .filter_map(|pubkey| {
                    let validator_id = self
                        .slashing_protection
                        .get_validator_id_ignoring_status(txn, pubkey)
                        .ok()?;

                    Some(
                        self.slashing_protection
                            .update_validator_status(txn, validator_id, false)
                            .map(|()| *pubkey),
                    )
                })
                .collect::<Result<Vec<PublicKeyBytes>, _>>()?;
            self.slashing_protection.export_interchange_info_in_txn(
                self.genesis_validators_root,
                Some(&known_pubkeys),
                txn,
            )
        })
    }

    async fn sign_abstract_block<Payload: AbstractExecPayload<E>>(
        &self,
        validator_pubkey: PublicKeyBytes,
        block: BeaconBlock<E, Payload>,
        current_slot: Slot,
    ) -> Result<SignedBeaconBlock<E, Payload>, Error> {
        // Make sure the block slot is not higher than the current slot to avoid potential attacks.
        if block.slot() > current_slot {
            warn!(
                block_slot = block.slot().as_u64(),
                current_slot = current_slot.as_u64(),
                "Not signing block with slot greater than current slot"
            );
            return Err(Error::GreaterThanCurrentSlot {
                slot: block.slot(),
                current_slot,
            });
        }

        let signing_epoch = block.epoch();
        let signing_context = self.signing_context(Domain::BeaconProposer, signing_epoch);
        let domain_hash = signing_context.domain_hash(&self.spec);

        if block.to_ref().fork_name_unchecked() == types::ForkName::Pq {
            let signature = self
                .sign_pq(
                    validator_pubkey,
                    state_processing::pq::slot_leaf_index(
                        block.slot(),
                        state_processing::pq::LEAF_OFFSET_BEACON_PROPOSER,
                    )
                    .map_err(pq::pq_leaf_error)?,
                    block.signing_root(domain_hash),
                    None,
                    validator_store::DutyValidity::CurrentSlot(block.slot()),
                )
                .await?;
            validator_metrics::inc_counter_vec(
                &validator_metrics::SIGNED_BLOCKS_TOTAL,
                &[validator_metrics::SUCCESS],
            );
            return SignedBeaconBlock::from_block(block, signature)
                .map_err(|error| Error::Middleware(format!("{error:?}")));
        }

        let signing_method = self.doppelganger_checked_signing_method(validator_pubkey)?;

        // Check for slashing conditions.
        let slashing_status = if signing_method
            .requires_local_slashing_protection(self.enable_web3signer_slashing_protection)
        {
            self.slashing_protection.check_and_insert_block_proposal(
                &validator_pubkey,
                &block.block_header(),
                domain_hash,
            )
        } else {
            Ok(Safe::Valid)
        };

        match slashing_status {
            // We can safely sign this block without slashing.
            Ok(Safe::Valid) => {
                validator_metrics::inc_counter_vec(
                    &validator_metrics::SIGNED_BLOCKS_TOTAL,
                    &[validator_metrics::SUCCESS],
                );

                let signature = signing_method
                    .get_signature(
                        SignableMessage::BeaconBlock(&block),
                        signing_context,
                        &self.spec,
                        &self.task_executor,
                    )
                    .await?;
                SignedBeaconBlock::from_block(block, signature)
                    .map_err(|error| Error::Middleware(format!("{error:?}")))
            }
            Ok(Safe::SameData) => {
                warn!("Skipping signing of previously signed block");
                validator_metrics::inc_counter_vec(
                    &validator_metrics::SIGNED_BLOCKS_TOTAL,
                    &[validator_metrics::SAME_DATA],
                );
                Err(Error::SameData)
            }
            Err(NotSafe::UnregisteredValidator(pk)) => {
                warn!(
                    msg = "Carefully consider running with --init-slashing-protection (see --help)",
                    public_key = ?pk,
                    "Not signing block for unregistered validator"
                );
                validator_metrics::inc_counter_vec(
                    &validator_metrics::SIGNED_BLOCKS_TOTAL,
                    &[validator_metrics::UNREGISTERED],
                );
                Err(Error::Slashable(NotSafe::UnregisteredValidator(pk)))
            }
            Err(e) => {
                crit!(
                    error = ?e,
                    "Not signing slashable block"
                );
                validator_metrics::inc_counter_vec(
                    &validator_metrics::SIGNED_BLOCKS_TOTAL,
                    &[validator_metrics::SLASHABLE],
                );
                Err(Error::Slashable(e))
            }
        }
    }

    pub async fn sign_voluntary_exit(
        &self,
        validator_pubkey: PublicKeyBytes,
        voluntary_exit: VoluntaryExit,
    ) -> Result<SignedVoluntaryExit, Error> {
        let signing_epoch = voluntary_exit.epoch;
        let signing_context = self.signing_context(Domain::VoluntaryExit, signing_epoch);
        let signing_method = self.doppelganger_bypassed_signing_method(validator_pubkey)?;

        let signature = signing_method
            .get_signature::<E, BlindedPayload<E>>(
                SignableMessage::VoluntaryExit(&voluntary_exit),
                signing_context,
                &self.spec,
                &self.task_executor,
            )
            .await?;

        validator_metrics::inc_counter_vec(
            &validator_metrics::SIGNED_VOLUNTARY_EXITS_TOTAL,
            &[validator_metrics::SUCCESS],
        );

        Ok(SignedVoluntaryExit {
            message: voluntary_exit,
            signature,
        })
    }

    /// Sign AttestationData without performing any slashing protection checks.
    ///
    /// THIS METHOD IS DANGEROUS AND SHOULD ONLY BE USED INTERNALLY IMMEDIATELY PRIOR TO A
    /// SLASHING PROTECTION CHECK. See `slashing_protect_attestations`.
    ///
    /// This method DOES perform doppelganger protection checks.
    #[instrument(level = "debug", skip_all)]
    async fn sign_attestation_data_no_slashing_protection(
        &self,
        validator_pubkey: PublicKeyBytes,
        data: &AttestationData,
    ) -> Result<AggregateSignature, Error> {
        // Get the signing method and check doppelganger protection.
        let signing_method = self.doppelganger_checked_signing_method(validator_pubkey)?;

        // Sign the attestation data.
        let signing_epoch = data.target.epoch;
        let signing_context = self.signing_context(Domain::BeaconAttester, signing_epoch);

        let signature = signing_method
            .get_signature::<E, BlindedPayload<E>>(
                SignableMessage::AttestationData(data),
                signing_context,
                &self.spec,
                &self.task_executor,
            )
            .await?;

        Ok(AggregateSignature::from(&signature))
    }

    /// Provide slashing protection for `attestations`, safely updating the slashing protection DB.
    ///
    /// Return a vec of safe attestations which have passed slashing protection. Unsafe attestations
    /// will be dropped and result in warning logs.
    ///
    /// This method SKIPS slashing protection for web3signer validators that have slashing
    /// protection disabled at the Lighthouse layer. It is up to the user to ensure slashing
    /// protection is enabled in web3signer instead.
    #[instrument(level = "debug", skip_all)]
    fn slashing_protect_attestations(
        &self,
        attestations: Vec<(SingleAttestation, PublicKeyBytes)>,
    ) -> Result<Vec<SingleAttestation>, Error> {
        let mut safe_attestations = Vec::with_capacity(attestations.len());
        let mut attestations_to_check = Vec::with_capacity(attestations.len());

        // Split attestations into de-facto safe attestations (checked by web3signer's slashing
        // protection) and ones requiring checking against the slashing protection DB.
        //
        // All attestations are added to `attestation_to_check`, with skipped attestations having
        // `CheckSlashability::No`.
        for (attestation, validator_pubkey) in &attestations {
            let signing_method = self.doppelganger_checked_signing_method(*validator_pubkey)?;
            let signing_epoch = attestation.data().target.epoch;
            let signing_context = self.signing_context(Domain::BeaconAttester, signing_epoch);
            let domain_hash = signing_context.domain_hash(&self.spec);

            let check_slashability = if signing_method
                .requires_local_slashing_protection(self.enable_web3signer_slashing_protection)
            {
                CheckSlashability::Yes
            } else {
                CheckSlashability::No
            };
            attestations_to_check.push((
                attestation.data(),
                validator_pubkey,
                domain_hash,
                check_slashability,
            ));
        }

        // Batch check the attestations against the slashing protection DB while preserving the
        // order so we can zip the results against the original vec.
        //
        // If the DB transaction fails then we consider the entire batch slashable and discard it.
        let results = self
            .slashing_protection
            .check_and_insert_attestations(&attestations_to_check)
            .map_err(Error::Slashable)?;

        for ((attestation, validator_pubkey), slashing_status) in
            attestations.into_iter().zip(results.into_iter())
        {
            match slashing_status {
                Ok(Safe::Valid) => {
                    safe_attestations.push(attestation);
                    validator_metrics::inc_counter_vec(
                        &validator_metrics::SIGNED_ATTESTATIONS_TOTAL,
                        &[validator_metrics::SUCCESS],
                    );
                }
                Ok(Safe::SameData) => {
                    warn!("Skipping previously signed attestation");
                    validator_metrics::inc_counter_vec(
                        &validator_metrics::SIGNED_ATTESTATIONS_TOTAL,
                        &[validator_metrics::SAME_DATA],
                    );
                }
                Err(NotSafe::UnregisteredValidator(pk)) => {
                    warn!(
                        msg = "Carefully consider running with --init-slashing-protection (see --help)",
                        public_key = ?pk,
                        "Not signing attestation for unregistered validator"
                    );
                    validator_metrics::inc_counter_vec(
                        &validator_metrics::SIGNED_ATTESTATIONS_TOTAL,
                        &[validator_metrics::UNREGISTERED],
                    );
                }
                Err(e) => {
                    warn!(
                        slot = %attestation.data().slot,
                        block_root = ?attestation.data().beacon_block_root,
                        public_key = ?validator_pubkey,
                        error = ?e,
                        "Skipping signing of slashable attestation"
                    );
                    validator_metrics::inc_counter_vec(
                        &validator_metrics::SIGNED_ATTESTATIONS_TOTAL,
                        &[validator_metrics::SLASHABLE],
                    );
                }
            }
        }

        Ok(safe_attestations)
    }

    /// Signs an `AggregateAndProof` for a given validator.
    ///
    /// The resulting `SignedAggregateAndProof` is sent on the aggregation channel and cannot be
    /// modified by actors other than the signing validator.
    pub async fn produce_signed_aggregate_and_proof(
        &self,
        validator_pubkey: PublicKeyBytes,
        aggregator_index: u64,
        aggregate: Attestation<E>,
        selection_proof: SelectionProof,
    ) -> Result<SignedAggregateAndProof<E>, Error> {
        let signing_epoch = aggregate.data().target.epoch;
        let signing_context = self.signing_context(Domain::AggregateAndProof, signing_epoch);

        let message =
            AggregateAndProof::from_attestation(aggregator_index, aggregate, selection_proof)
                .map_err(|e| Error::Middleware(format!("{e:?}")))?;

        let signing_method = self.doppelganger_checked_signing_method(validator_pubkey)?;
        let signature = signing_method
            .get_signature::<E, BlindedPayload<E>>(
                SignableMessage::SignedAggregateAndProof(message.to_ref()),
                signing_context,
                &self.spec,
                &self.task_executor,
            )
            .await?;

        validator_metrics::inc_counter_vec(
            &validator_metrics::SIGNED_AGGREGATES_TOTAL,
            &[validator_metrics::SUCCESS],
        );

        SignedAggregateAndProof::from_aggregate_and_proof(message, signature)
            .map_err(|e| Error::Middleware(format!("{e:?}")))
    }

    pub async fn produce_sync_committee_signature(
        &self,
        slot: Slot,
        beacon_block_root: Hash256,
        validator_index: u64,
        validator_pubkey: &PublicKeyBytes,
    ) -> Result<SyncCommitteeMessage, Error> {
        let signing_epoch = slot.epoch(E::slots_per_epoch());
        let signing_context = self.signing_context(Domain::SyncCommittee, signing_epoch);

        // Bypass `with_validator_signing_method`: sync committee messages are not slashable.
        let signing_method = self.doppelganger_bypassed_signing_method(*validator_pubkey)?;

        let signature = signing_method
            .get_signature::<E, BlindedPayload<E>>(
                SignableMessage::SyncCommitteeSignature {
                    beacon_block_root,
                    slot,
                },
                signing_context,
                &self.spec,
                &self.task_executor,
            )
            .await
            .map_err(Error::SpecificError)?;

        validator_metrics::inc_counter_vec(
            &validator_metrics::SIGNED_SYNC_COMMITTEE_MESSAGES_TOTAL,
            &[validator_metrics::SUCCESS],
        );

        Ok(SyncCommitteeMessage {
            slot,
            beacon_block_root,
            validator_index,
            signature,
        })
    }

    pub async fn produce_signed_contribution_and_proof(
        &self,
        aggregator_index: u64,
        aggregator_pubkey: PublicKeyBytes,
        contribution: SyncCommitteeContribution<E>,
        selection_proof: SyncSelectionProof,
    ) -> Result<SignedContributionAndProof<E>, Error> {
        let signing_epoch = contribution.slot.epoch(E::slots_per_epoch());
        let signing_context = self.signing_context(Domain::ContributionAndProof, signing_epoch);

        // Bypass `with_validator_signing_method`: sync committee messages are not slashable.
        let signing_method = self.doppelganger_bypassed_signing_method(aggregator_pubkey)?;

        let message = ContributionAndProof {
            aggregator_index,
            contribution,
            selection_proof: selection_proof.into(),
        };

        let signature = signing_method
            .get_signature::<E, BlindedPayload<E>>(
                SignableMessage::SignedContributionAndProof(&message),
                signing_context,
                &self.spec,
                &self.task_executor,
            )
            .await
            .map_err(Error::SpecificError)?;

        validator_metrics::inc_counter_vec(
            &validator_metrics::SIGNED_SYNC_COMMITTEE_CONTRIBUTIONS_TOTAL,
            &[validator_metrics::SUCCESS],
        );

        Ok(SignedContributionAndProof { message, signature })
    }
}

impl<T: SlotClock + 'static, E: EthSpec> ValidatorStore for LighthouseValidatorStore<T, E> {
    type Error = SigningError;
    type E = E;

    /// Attempts to resolve the pubkey to a validator index.
    ///
    /// It may return `None` if the `pubkey` is:
    ///
    /// - Unknown.
    /// - Known, but with an unknown index.
    fn validator_index(&self, pubkey: &PublicKeyBytes) -> Option<u64> {
        self.validators.read().get_index(pubkey)
    }

    /// Returns all voting pubkeys for all enabled validators.
    ///
    /// The `filter_func` allows for filtering pubkeys based upon their `DoppelgangerStatus`. There
    /// are two primary functions used here:
    ///
    /// - `DoppelgangerStatus::only_safe`: only returns pubkeys which have passed doppelganger
    ///   protection and are safe-enough to sign messages.
    /// - `DoppelgangerStatus::ignored`: returns all the pubkeys from `only_safe` *plus* those still
    ///   undergoing protection. This is useful for collecting duties or other non-signing tasks.
    #[allow(clippy::needless_collect)] // Collect is required to avoid holding a lock.
    fn voting_pubkeys<I, F>(&self, filter_func: F) -> I
    where
        I: FromIterator<PublicKeyBytes>,
        F: Fn(DoppelgangerStatus) -> Option<PublicKeyBytes>,
    {
        // Collect all the pubkeys first to avoid interleaving locks on `self.validators` and
        // `self.doppelganger_service()`.
        let pubkeys = self
            .validators
            .read()
            .iter_voting_pubkeys()
            .cloned()
            .collect::<Vec<_>>();

        pubkeys
            .into_iter()
            .map(|pubkey| {
                self.doppelganger_service
                    .as_ref()
                    .map(|doppelganger_service| doppelganger_service.validator_status(pubkey))
                    // Allow signing on all pubkeys if doppelganger protection is disabled.
                    .unwrap_or_else(|| DoppelgangerStatus::SigningEnabled(pubkey))
            })
            .filter_map(filter_func)
            .collect()
    }

    /// Check if the `validator_pubkey` is permitted by the doppleganger protection to sign
    /// messages.
    fn doppelganger_protection_allows_signing(&self, validator_pubkey: PublicKeyBytes) -> bool {
        self.doppelganger_service
            .as_ref()
            // If there's no doppelganger service then we assume it is purposefully disabled and
            // declare that all keys are safe with regard to it.
            .is_none_or(|doppelganger_service| {
                doppelganger_service
                    .validator_status(validator_pubkey)
                    .only_safe()
                    .is_some()
            })
    }

    fn num_voting_validators(&self) -> usize {
        self.validators.read().num_enabled()
    }

    async fn load_pq_public_keys(&self, pubkeys: Vec<PublicKeyBytes>) {
        self.load_pq_keys(pubkeys).await;
    }

    fn pq_public_key(&self, pubkey: &PublicKeyBytes) -> Option<types::XmssPublicKey> {
        self.local_pq_public_key(pubkey)
    }

    fn pq_genesis_validators_root(&self) -> Option<Hash256> {
        Some(self.genesis_validators_root)
    }

    fn has_registered_pq_vrf_root(&self, pubkey: &PublicKeyBytes) -> bool {
        self.has_pq_vrf_root(pubkey)
    }

    fn register_pq_vrf_root(&self, pubkey: PublicKeyBytes, root: Hash256) -> bool {
        self.set_pq_vrf_root(pubkey, root)
    }

    fn set_pq_proposer_hints(&self, epoch: Epoch, duties: Vec<(Slot, PublicKeyBytes)>) {
        self.update_pq_proposer_hints(epoch, duties);
    }

    fn is_pq_proposer(&self, pubkey: &PublicKeyBytes, slot: Slot) -> Option<bool> {
        self.pq_proposer_hint(pubkey, slot)
    }

    async fn prepare_pq_vrf(&self, pubkey: PublicKeyBytes) {
        self.warm_pq_vrf(pubkey).await;
    }

    async fn randao_vrf_proof(
        &self,
        pubkey: PublicKeyBytes,
        slot: Slot,
    ) -> Result<types::VrfProof, Error> {
        self.pq_vrf_proof(pubkey, slot).await
    }

    fn graffiti(&self, validator_pubkey: &PublicKeyBytes) -> Option<Graffiti> {
        self.validators.read().graffiti(validator_pubkey)
    }

    /// Returns the fee recipient for the given public key. The priority order for fetching
    /// the fee recipient is:
    /// 1. validator_definitions.yml
    /// 2. process level fee recipient
    fn get_fee_recipient(&self, validator_pubkey: &PublicKeyBytes) -> Option<Address> {
        // If there is a `suggested_fee_recipient` in the validator definitions yaml
        // file, use that value.
        self.get_fee_recipient_defaulting(self.suggested_fee_recipient(validator_pubkey))
    }

    /// Translate the per validator and per process `builder_proposals`, `builder_boost_factor` and
    /// `prefer_builder_proposals` configurations to a boost factor, if available.
    ///
    /// Priority is given to per-validator values, and then if no preference is established by
    /// these the process-level defaults are used. For both types of config, the logic is the same:
    ///
    /// - If `prefer_builder_proposals` is true, set boost factor to `u64::MAX` to indicate a
    ///   preference for builder payloads.
    /// - If `builder_boost_factor` is a value other than None, return its value as the boost factor.
    /// - If `builder_proposals` is set to false, set boost factor to 0 to indicate a preference for
    ///   local payloads.
    /// - Else return `None` to indicate no preference between builder and local payloads.
    fn determine_builder_boost_factor(&self, validator_pubkey: &PublicKeyBytes) -> Option<u64> {
        let validator_prefer_builder_proposals = self
            .validators
            .read()
            .prefer_builder_proposals(validator_pubkey);

        if matches!(validator_prefer_builder_proposals, Some(true)) {
            return Some(u64::MAX);
        }

        let factor = self
            .validators
            .read()
            .builder_boost_factor(validator_pubkey)
            .or_else(|| {
                if matches!(
                    self.validators.read().builder_proposals(validator_pubkey),
                    Some(false)
                ) {
                    return Some(0);
                }
                None
            });

        factor
            .or_else(|| {
                if self.prefer_builder_proposals {
                    return Some(u64::MAX);
                }
                self.builder_boost_factor.or({
                    if !self.builder_proposals {
                        Some(0)
                    } else {
                        None
                    }
                })
            })
            // If builder boost factor is set to 100 it should be treated as None
            // to prevent unnecessary calculations that could lead to loss of information.
            .filter(|&factor| factor != 100)
    }

    async fn randao_reveal(
        &self,
        validator_pubkey: PublicKeyBytes,
        signing_epoch: Epoch,
    ) -> Result<Signature, Error> {
        let signing_method = self.doppelganger_checked_signing_method(validator_pubkey)?;
        let signing_context = self.signing_context(Domain::Randao, signing_epoch);

        let signature = signing_method
            .get_signature::<E, BlindedPayload<E>>(
                SignableMessage::RandaoReveal(signing_epoch),
                signing_context,
                &self.spec,
                &self.task_executor,
            )
            .await?;

        Ok(signature)
    }

    fn set_validator_index(&self, validator_pubkey: &PublicKeyBytes, index: u64) {
        self.initialized_validators()
            .write()
            .set_index(validator_pubkey, index);
    }

    async fn sign_block(
        &self,
        validator_pubkey: PublicKeyBytes,
        block: UnsignedBlock<E>,
        current_slot: Slot,
        _local_payload_root: Option<Hash256>,
    ) -> Result<SignedBlock<E>, Error> {
        match block {
            UnsignedBlock::Full(block) => {
                let (block, blobs) = block.deconstruct();
                self.sign_abstract_block(validator_pubkey, block, current_slot)
                    .await
                    .map(|block| {
                        SignedBlock::Full(PublishBlockRequest::new(Arc::new(block), blobs))
                    })
            }
            UnsignedBlock::Blinded(block) => self
                .sign_abstract_block(validator_pubkey, block, current_slot)
                .await
                .map(|block| SignedBlock::Blinded(Arc::new(block))),
        }
    }

    fn sign_attestations(
        self: &Arc<Self>,
        attestations: Vec<AttestationToSign>,
    ) -> impl Stream<Item = Result<Vec<SingleAttestation>, Error>> + Send {
        let store = self.clone();
        // Forks can only change at an epoch boundary. The attestation
        // service submits a batch for one slot.
        if attestations.first().is_some_and(|attestation| {
            store.spec.fork_name_at_epoch(attestation.data.target.epoch) == types::ForkName::Pq
        }) {
            return store
                .sign_pq_attestations(attestations)
                .map(Ok)
                .left_stream();
        }
        stream::once(async move {
            // Sign all attestations concurrently.
            let signing_futures =
                attestations
                    .iter()
                    .map(|AttestationToSign { pubkey, data, .. }| {
                        let pubkey = *pubkey;
                        let store = store.clone();
                        async move {
                            store
                                .sign_attestation_data_no_slashing_protection(pubkey, data)
                                .await
                        }
                    });

            // Execute all signing in parallel.
            let results: Vec<_> = join_all(signing_futures).await;

            // Collect successfully signed attestations and log errors.
            let mut signed_attestations = Vec::with_capacity(attestations.len());
            for (result, att) in results.into_iter().zip(attestations) {
                match result {
                    Ok(signature) => {
                        signed_attestations.push((
                            SingleAttestation::Electra(SingleAttestationElectra {
                                committee_index: att.committee_index,
                                attester_index: att.attester_index,
                                data: att.data,
                                signature,
                            }),
                            att.pubkey,
                        ));
                    }
                    Err(ValidatorStoreError::UnknownPubkey(pubkey)) => {
                        warn!(
                            info = "a validator may have recently been removed from this VC",
                            ?pubkey,
                            "Missing pubkey for attestation"
                        );
                    }
                    Err(e) => {
                        crit!(
                            error = ?e,
                            "Failed to sign attestation"
                        );
                    }
                }
            }

            if signed_attestations.is_empty() {
                return Ok(vec![]);
            }

            // Check slashing protection and insert into database. Use a dedicated blocking
            // thread to avoid clogging the async executor with blocking database I/O.
            let validator_store = store.clone();
            let safe_attestations = store
                .task_executor
                .spawn_blocking_handle(
                    move || validator_store.slashing_protect_attestations(signed_attestations),
                    "slashing_protect_attestations",
                )
                .ok_or(Error::ExecutorError)?
                .await
                .map_err(|_| Error::ExecutorError)??;
            Ok(safe_attestations)
        })
        .right_stream()
    }

    async fn sign_validator_registration_data(
        &self,
        validator_registration_data: ValidatorRegistrationData,
    ) -> Result<SignedValidatorRegistrationData, Error> {
        let domain_hash = self.spec.get_builder_application_domain();
        let signing_root = validator_registration_data.signing_root(domain_hash);

        let signing_method =
            self.doppelganger_bypassed_signing_method(validator_registration_data.pubkey)?;
        let signature = signing_method
            .get_signature_from_root::<E, BlindedPayload<E>>(
                SignableMessage::ValidatorRegistration(&validator_registration_data),
                signing_root,
                &self.task_executor,
                None,
            )
            .await?;

        validator_metrics::inc_counter_vec(
            &validator_metrics::SIGNED_VALIDATOR_REGISTRATIONS_TOTAL,
            &[validator_metrics::SUCCESS],
        );

        Ok(SignedValidatorRegistrationData {
            message: validator_registration_data,
            signature,
        })
    }

    /// Produces a `SelectionProof` for the `slot`, signed by with corresponding secret key to
    /// `validator_pubkey`.
    async fn produce_selection_proof(
        &self,
        validator_pubkey: PublicKeyBytes,
        slot: Slot,
    ) -> Result<SelectionProof, Error> {
        let signing_epoch = slot.epoch(E::slots_per_epoch());
        let signing_context = self.signing_context(Domain::SelectionProof, signing_epoch);

        // Bypass the `with_validator_signing_method` function.
        //
        // This is because we don't care about doppelganger protection when it comes to selection
        // proofs. They are not slashable and we need them to subscribe to subnets on the BN.
        //
        // As long as we disallow `SignedAggregateAndProof` then these selection proofs will never
        // be published on the network.
        let signing_method = self.doppelganger_bypassed_signing_method(validator_pubkey)?;

        let signature = signing_method
            .get_signature::<E, BlindedPayload<E>>(
                SignableMessage::SelectionProof(slot),
                signing_context,
                &self.spec,
                &self.task_executor,
            )
            .await
            .map_err(Error::SpecificError)?;

        validator_metrics::inc_counter_vec(
            &validator_metrics::SIGNED_SELECTION_PROOFS_TOTAL,
            &[validator_metrics::SUCCESS],
        );

        Ok(signature.into())
    }

    /// Produce a `SyncSelectionProof` for `slot` signed by the secret key of `validator_pubkey`.
    async fn produce_sync_selection_proof(
        &self,
        validator_pubkey: &PublicKeyBytes,
        slot: Slot,
        subnet_id: SyncSubnetId,
    ) -> Result<SyncSelectionProof, Error> {
        let signing_epoch = slot.epoch(E::slots_per_epoch());
        let signing_context =
            self.signing_context(Domain::SyncCommitteeSelectionProof, signing_epoch);

        // Bypass `with_validator_signing_method`: sync committee messages are not slashable.
        let signing_method = self.doppelganger_bypassed_signing_method(*validator_pubkey)?;

        validator_metrics::inc_counter_vec(
            &validator_metrics::SIGNED_SYNC_SELECTION_PROOFS_TOTAL,
            &[validator_metrics::SUCCESS],
        );

        let message = SyncAggregatorSelectionData {
            slot,
            subcommittee_index: subnet_id.into(),
        };

        let signature = signing_method
            .get_signature::<E, BlindedPayload<E>>(
                SignableMessage::SyncSelectionProof(&message),
                signing_context,
                &self.spec,
                &self.task_executor,
            )
            .await
            .map_err(Error::SpecificError)?;

        Ok(signature.into())
    }

    fn sign_aggregate_and_proofs(
        self: &Arc<Self>,
        aggregates: Vec<AggregateToSign<E>>,
    ) -> impl Stream<Item = Result<Vec<SignedAggregateAndProof<E>>, Error>> + Send {
        let store = self.clone();
        let count = aggregates.len();
        stream::once(async move {
            let signing_futures = aggregates.into_iter().map(
                |AggregateToSign {
                     pubkey,
                     aggregator_index,
                     aggregate,
                     authorization,
                 }| {
                    let store = store.clone();
                    async move {
                        let result = match authorization {
                            AggregateAuthorization::Bls(selection_proof) => {
                                store
                                    .produce_signed_aggregate_and_proof(
                                        pubkey,
                                        aggregator_index,
                                        aggregate,
                                        selection_proof,
                                    )
                                    .await
                            }
                            AggregateAuthorization::Pq(proof) => {
                                store
                                    .sign_pq_aggregate(pubkey, aggregator_index, aggregate, proof)
                                    .await
                            }
                        };
                        (pubkey, result)
                    }
                },
            );

            let results = join_all(signing_futures)
                .instrument(info_span!("sign_aggregates", count))
                .await;

            let mut signed = Vec::with_capacity(results.len());
            for (pubkey, result) in results {
                match result {
                    Ok(agg) => signed.push(agg),
                    Err(ValidatorStoreError::UnknownPubkey(pubkey)) => {
                        // A pubkey can be missing when a validator was recently
                        // removed via the API.
                        debug!(?pubkey, "Missing pubkey for aggregate");
                    }
                    Err(e) => {
                        crit!(error = ?e, pubkey = ?pubkey, "Failed to sign aggregate");
                    }
                }
            }
            Ok(signed)
        })
    }

    fn sign_sync_committee_signatures(
        self: &Arc<Self>,
        messages: Vec<SyncMessageToSign>,
    ) -> impl Stream<Item = Result<Vec<SyncCommitteeMessage>, Error>> + Send {
        let store = self.clone();
        let count = messages.len();
        stream::once(async move {
            let signing_futures = messages.into_iter().map(
                |SyncMessageToSign {
                     slot,
                     beacon_block_root,
                     validator_index,
                     pubkey,
                 }| {
                    let store = store.clone();
                    async move {
                        let result = store
                            .produce_sync_committee_signature(
                                slot,
                                beacon_block_root,
                                validator_index,
                                &pubkey,
                            )
                            .await;
                        (pubkey, validator_index, slot, result)
                    }
                },
            );

            let results = join_all(signing_futures)
                .instrument(info_span!("sign_sync_signatures", count))
                .await;

            let mut signed = Vec::with_capacity(results.len());
            for (_pubkey, validator_index, slot, result) in results {
                match result {
                    Ok(sig) => signed.push(sig),
                    Err(ValidatorStoreError::UnknownPubkey(pubkey)) => {
                        // A pubkey can be missing when a validator was recently
                        // removed via the API.
                        debug!(
                            ?pubkey,
                            validator_index,
                            %slot,
                            "Missing pubkey for sync committee signature"
                        );
                    }
                    Err(e) => {
                        crit!(
                            validator_index,
                            %slot,
                            error = ?e,
                            "Failed to sign sync committee signature"
                        );
                    }
                }
            }
            Ok(signed)
        })
    }

    fn sign_sync_committee_contributions(
        self: &Arc<Self>,
        contributions: Vec<ContributionToSign<E>>,
    ) -> impl Stream<Item = Result<Vec<SignedContributionAndProof<E>>, Error>> + Send {
        let store = self.clone();
        let count = contributions.len();
        stream::once(async move {
            let signing_futures = contributions.into_iter().map(
                |ContributionToSign {
                     aggregator_index,
                     aggregator_pubkey,
                     contribution,
                     selection_proof,
                 }| {
                    let store = store.clone();
                    let slot = contribution.slot;
                    async move {
                        let result = store
                            .produce_signed_contribution_and_proof(
                                aggregator_index,
                                aggregator_pubkey,
                                contribution,
                                selection_proof,
                            )
                            .await;
                        (slot, result)
                    }
                },
            );

            let results = join_all(signing_futures)
                .instrument(info_span!("sign_sync_contributions", count))
                .await;

            let mut signed = Vec::with_capacity(results.len());
            for (slot, result) in results {
                match result {
                    Ok(contribution) => signed.push(contribution),
                    Err(ValidatorStoreError::UnknownPubkey(pubkey)) => {
                        // A pubkey can be missing when a validator was recently
                        // removed via the API.
                        debug!(?pubkey, %slot, "Missing pubkey for sync contribution");
                    }
                    Err(e) => {
                        crit!(
                            %slot,
                            error = ?e,
                            "Unable to sign sync committee contribution"
                        );
                    }
                }
            }
            Ok(signed)
        })
    }

    /// Prune the slashing protection database so that it remains performant.
    ///
    /// This function will only do actual pruning periodically, so it should usually be
    /// cheap to call. The `first_run` flag can be used to print a more verbose message when pruning
    /// runs.
    fn prune_slashing_protection_db(&self, current_epoch: Epoch, first_run: bool) {
        // Attempt to prune every SLASHING_PROTECTION_HISTORY_EPOCHs, with a tolerance for
        // missing the epoch that aligns exactly.
        let mut last_prune = self.slashing_protection_last_prune.lock();
        if current_epoch / SLASHING_PROTECTION_HISTORY_EPOCHS
            <= *last_prune / SLASHING_PROTECTION_HISTORY_EPOCHS
        {
            return;
        }

        if first_run {
            info!(
                epoch = %current_epoch,
                msg = "pruning may take several minutes the first time it runs",
                "Pruning slashing protection DB"
            );
        } else {
            info!(epoch = %current_epoch, "Pruning slashing protection DB");
        }

        let _timer =
            validator_metrics::start_timer(&validator_metrics::SLASHING_PROTECTION_PRUNE_TIMES);

        let new_min_target_epoch = current_epoch.saturating_sub(SLASHING_PROTECTION_HISTORY_EPOCHS);
        let new_min_slot = new_min_target_epoch.start_slot(E::slots_per_epoch());

        let all_pubkeys: Vec<_> = self.voting_pubkeys(DoppelgangerStatus::ignored);

        if let Err(e) = self
            .slashing_protection
            .prune_all_signed_attestations(all_pubkeys.iter(), new_min_target_epoch)
        {
            error!(
                error = ?e,
                "Error during pruning of signed attestations"
            );
            return;
        }

        if let Err(e) = self
            .slashing_protection
            .prune_all_signed_blocks(all_pubkeys.iter(), new_min_slot)
        {
            error!(
                error = ?e,
                "Error during pruning of signed blocks"
            );
            return;
        }

        *last_prune = current_epoch;

        info!("Completed pruning of slashing protection DB");
    }

    /// Returns `ProposalData` for the provided `pubkey` if it exists in `InitializedValidators`.
    /// `ProposalData` fields include defaulting logic described in `get_fee_recipient_defaulting`,
    /// `get_gas_limit_defaulting`, and `get_builder_proposals_defaulting`.
    fn proposal_data(&self, pubkey: &PublicKeyBytes) -> Option<ProposalData> {
        self.proposal_data_with_epoch(pubkey, self.current_epoch())
    }

    fn proposal_data_at_epoch(
        &self,
        pubkey: &PublicKeyBytes,
        epoch: Epoch,
    ) -> Option<ProposalData> {
        self.proposal_data_with_epoch(pubkey, Some(epoch))
    }

    async fn sign_payload_attestation(
        &self,
        validator_pubkey: PublicKeyBytes,
        data: PayloadAttestationData,
    ) -> Result<PayloadAttestationMessageGloas, Error> {
        let signing_context =
            self.signing_context(Domain::PTCAttester, data.slot.epoch(E::slots_per_epoch()));

        let validator_index = self
            .validator_index(&validator_pubkey)
            .ok_or(ValidatorStoreError::UnknownPubkey(validator_pubkey))?;

        let signing_method = self.doppelganger_bypassed_signing_method(validator_pubkey)?;

        let signature = signing_method
            .get_signature::<E, FullPayload<E>>(
                SignableMessage::PayloadAttestationData(&data),
                signing_context,
                &self.spec,
                &self.task_executor,
            )
            .await
            .map_err(Error::SpecificError)?;

        Ok(PayloadAttestationMessageGloas {
            validator_index,
            data,
            signature,
        })
    }

    /// Sign an `ExecutionPayloadEnvelopeGloas` for Gloas (local building).
    /// The proposer acts as the builder and signs with the BeaconBuilder domain.
    async fn sign_execution_payload_envelope(
        &self,
        validator_pubkey: PublicKeyBytes,
        envelope: ExecutionPayloadEnvelopeGloas<E>,
    ) -> Result<SignedExecutionPayloadEnvelopeGloas<E>, Error> {
        let signing_context = self.signing_context(
            Domain::BeaconBuilder,
            envelope.slot().epoch(E::slots_per_epoch()),
        );

        // Execution payload envelope signing is not slashable, bypass doppelganger protection.
        let signing_method = self.doppelganger_bypassed_signing_method(validator_pubkey)?;

        let signature = signing_method
            .get_signature::<E, FullPayload<E>>(
                SignableMessage::ExecutionPayloadEnvelopeGloas(&envelope),
                signing_context,
                &self.spec,
                &self.task_executor,
            )
            .await
            .map_err(Error::SpecificError)?;

        Ok(SignedExecutionPayloadEnvelopeGloas {
            message: envelope,
            signature,
        })
    }

    async fn sign_proposer_preferences(
        &self,
        validator_pubkey: PublicKeyBytes,
        preferences: ProposerPreferences,
    ) -> Result<SignedProposerPreferencesGloas, Error> {
        let signing_context = self.signing_context(
            Domain::ProposerPreferences,
            preferences.proposal_slot.epoch(E::slots_per_epoch()),
        );

        let signing_method = self.doppelganger_bypassed_signing_method(validator_pubkey)?;

        let signature = signing_method
            .get_signature::<E, FullPayload<E>>(
                SignableMessage::ProposerPreferences(&preferences),
                signing_context,
                &self.spec,
                &self.task_executor,
            )
            .await
            .map_err(Error::SpecificError)?;

        Ok(SignedProposerPreferencesGloas {
            message: preferences,
            signature,
        })
    }

    async fn sign_pq_execution_payload_envelope(
        &self,
        pubkey: PublicKeyBytes,
        envelope: types::ExecutionPayloadEnvelopePq<E>,
    ) -> Result<types::SignedExecutionPayloadEnvelopePq<E>, Error> {
        use state_processing::pq::{LEAF_OFFSET_PAYLOAD_ENVELOPE, slot_leaf_index};
        let slot = envelope.payload.slot_number;
        let domain = self
            .signing_context(Domain::BeaconBuilder, slot.epoch(E::slots_per_epoch()))
            .domain_hash(&self.spec);
        let leaf =
            slot_leaf_index(slot, LEAF_OFFSET_PAYLOAD_ENVELOPE).map_err(pq::pq_leaf_error)?;
        let signature = self
            .sign_pq(
                pubkey,
                leaf,
                envelope.signing_root(domain),
                None,
                validator_store::DutyValidity::CurrentSlot(slot),
            )
            .await?;
        Ok(types::SignedExecutionPayloadEnvelopePq {
            message: envelope,
            signature,
        })
    }

    async fn sign_pq_payload_attestation(
        &self,
        pubkey: PublicKeyBytes,
        data: PayloadAttestationData,
    ) -> Result<types::PayloadAttestationMessagePq, Error> {
        use state_processing::pq::{LEAF_OFFSET_PTC_ATTESTER, slot_leaf_index};
        let validator_index = self
            .validator_index(&pubkey)
            .ok_or(Error::UnknownPubkey(pubkey))?;
        let domain = self
            .signing_context(Domain::PTCAttester, data.slot.epoch(E::slots_per_epoch()))
            .domain_hash(&self.spec);
        let leaf =
            slot_leaf_index(data.slot, LEAF_OFFSET_PTC_ATTESTER).map_err(pq::pq_leaf_error)?;
        let signature = self
            .sign_pq(
                pubkey,
                leaf,
                data.signing_root(domain),
                None,
                validator_store::DutyValidity::CurrentSlot(data.slot),
            )
            .await?;
        Ok(types::PayloadAttestationMessagePq {
            validator_index,
            data,
            signature,
        })
    }

    async fn sign_pq_proposer_preferences(
        &self,
        pubkey: PublicKeyBytes,
        message: ProposerPreferences,
    ) -> Result<types::SignedProposerPreferencesPq, Error> {
        use state_processing::pq::{LEAF_OFFSET_PROPOSER_PREFERENCES, slot_leaf_index};
        let slot = message.proposal_slot;
        let domain = self
            .signing_context(
                Domain::ProposerPreferences,
                slot.epoch(E::slots_per_epoch()),
            )
            .domain_hash(&self.spec);
        let leaf =
            slot_leaf_index(slot, LEAF_OFFSET_PROPOSER_PREFERENCES).map_err(pq::pq_leaf_error)?;
        let signature = self
            .sign_pq(
                pubkey,
                leaf,
                message.signing_root(domain),
                None,
                validator_store::DutyValidity::ThroughSlot(slot),
            )
            .await?;
        Ok(types::SignedProposerPreferencesPq { message, signature })
    }

    async fn sign_request_auth_v1(
        &self,
        validator_pubkey: PublicKeyBytes,
        request_auth_v1: RequestAuth,
    ) -> Result<SignedRequestAuth, Error> {
        let domain_hash = self.spec.get_request_auth_domain();
        let signing_root = request_auth_v1.signing_root(domain_hash);

        let signing_method = self.doppelganger_bypassed_signing_method(validator_pubkey)?;
        let signature = signing_method
            .get_signature_from_root::<E, BlindedPayload<E>>(
                SignableMessage::RequestAuth(&request_auth_v1),
                signing_root,
                &self.task_executor,
                None,
            )
            .await?;

        Ok(SignedRequestAuth {
            message: request_auth_v1,
            signature,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use account_utils::validator_definitions::ValidatorDefinitions;
    use bls::FixedBytesExtended;
    use slot_clock::TestingSlotClock;
    use std::time::Duration;
    use task_executor::test_utils::TestRuntime;
    use tempfile::{TempDir, tempdir};
    use types::{Epoch, GasLimitSchedule, GasLimitScheduleEntry, Spec};

    type E = Spec;

    const GLOAS_FORK_EPOCH: u64 = 4;
    const SCHEDULED_GAS_LIMIT: u64 = 70_000_000;
    const LATER_SCHEDULED_GAS_LIMIT: u64 = 80_000_000;
    const LATER_SCHEDULE_EPOCH: u64 = 6;

    fn gloas_spec_with_schedule(schedule: Vec<GasLimitScheduleEntry>) -> ChainSpec {
        let mut spec = E::default_spec();
        spec.gloas_fork_epoch = Some(Epoch::new(GLOAS_FORK_EPOCH));
        spec.gas_limit_schedule = GasLimitSchedule::new(schedule);
        spec
    }

    fn default_schedule() -> Vec<GasLimitScheduleEntry> {
        vec![
            GasLimitScheduleEntry {
                epoch: Epoch::new(GLOAS_FORK_EPOCH),
                gas_limit: SCHEDULED_GAS_LIMIT,
            },
            GasLimitScheduleEntry {
                epoch: Epoch::new(LATER_SCHEDULE_EPOCH),
                gas_limit: LATER_SCHEDULED_GAS_LIMIT,
            },
        ]
    }

    async fn build_store(
        spec: ChainSpec,
        process_gas_limit: Option<u64>,
        slot_clock: TestingSlotClock,
    ) -> (LighthouseValidatorStore<TestingSlotClock, E>, TempDir) {
        let validator_dir = tempdir().unwrap();
        let validator_defs = ValidatorDefinitions::open_or_create(validator_dir.path()).unwrap();
        let initialized_validators = InitializedValidators::from_definitions(
            validator_defs,
            validator_dir.path().into(),
            Default::default(),
        )
        .await
        .unwrap();
        let slashing_protection =
            SlashingDatabase::open_or_create(&validator_dir.path().join("slashing.sqlite"))
                .unwrap();
        let config = Config {
            gas_limit: process_gas_limit,
            ..Config::default()
        };
        let test_runtime = TestRuntime::default();
        let store = LighthouseValidatorStore::new(
            initialized_validators,
            slashing_protection,
            Hash256::zero(),
            Arc::new(spec),
            None,
            slot_clock,
            &config,
            test_runtime.task_executor.clone(),
        );
        (store, validator_dir)
    }

    fn slot_clock_at_epoch(epoch: u64) -> TestingSlotClock {
        let clock = TestingSlotClock::new(
            Slot::new(0),
            Duration::from_secs(0),
            Duration::from_secs(12),
        );
        clock.set_slot(Epoch::new(epoch).start_slot(E::slots_per_epoch()).as_u64());
        clock
    }

    #[tokio::test]
    async fn gas_limit_schedule_acts_as_default() {
        let spec = gloas_spec_with_schedule(default_schedule());
        let clock = slot_clock_at_epoch(0);
        let (store, _dir) = build_store(spec, None, clock.clone()).await;
        let pubkey = PublicKeyBytes::empty();

        // Before the Gloas fork the schedule is inactive.
        assert_eq!(store.get_gas_limit(&pubkey), DEFAULT_GAS_LIMIT);

        // At the Gloas fork the first schedule entry becomes the default.
        clock.set_slot(
            Epoch::new(GLOAS_FORK_EPOCH)
                .start_slot(E::slots_per_epoch())
                .as_u64(),
        );
        assert_eq!(store.get_gas_limit(&pubkey), SCHEDULED_GAS_LIMIT);

        // The default switches at the next entry's epoch without a restart.
        clock.set_slot(
            Epoch::new(LATER_SCHEDULE_EPOCH)
                .start_slot(E::slots_per_epoch())
                .as_u64(),
        );
        assert_eq!(store.get_gas_limit(&pubkey), LATER_SCHEDULED_GAS_LIMIT);
    }

    #[tokio::test]
    async fn configured_gas_limit_takes_precedence_over_schedule() {
        let spec = gloas_spec_with_schedule(default_schedule());
        let clock = slot_clock_at_epoch(GLOAS_FORK_EPOCH);
        let process_gas_limit = 100_000_000;
        let (store, _dir) = build_store(spec, Some(process_gas_limit), clock).await;

        assert_eq!(
            store.get_gas_limit(&PublicKeyBytes::empty()),
            process_gas_limit
        );
    }

    #[tokio::test]
    async fn gas_limit_schedule_uses_the_given_epoch_not_the_wall_clock() {
        let spec = gloas_spec_with_schedule(default_schedule());
        let clock = slot_clock_at_epoch(GLOAS_FORK_EPOCH - 1);
        let (store, _dir) = build_store(spec, None, clock).await;

        assert_eq!(
            store.get_gas_limit(&PublicKeyBytes::empty()),
            DEFAULT_GAS_LIMIT
        );
        assert_eq!(
            store.get_gas_limit_defaulting(None, Some(Epoch::new(GLOAS_FORK_EPOCH))),
            SCHEDULED_GAS_LIMIT
        );
        assert_eq!(
            store.get_gas_limit_defaulting(None, Some(Epoch::new(LATER_SCHEDULE_EPOCH))),
            LATER_SCHEDULED_GAS_LIMIT
        );
    }

    #[tokio::test]
    async fn empty_schedule_falls_back_to_default_gas_limit() {
        let spec = gloas_spec_with_schedule(vec![]);
        let clock = slot_clock_at_epoch(GLOAS_FORK_EPOCH);
        let (store, _dir) = build_store(spec, None, clock).await;

        assert_eq!(
            store.get_gas_limit(&PublicKeyBytes::empty()),
            DEFAULT_GAS_LIMIT
        );
    }
}
