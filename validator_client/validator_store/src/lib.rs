use bls::{PublicKeyBytes, Signature};
use builder_types::{RequestAuth, SignedRequestAuth};
use eth2::types::{FullBlockContents, PublishBlockRequest};
use futures::Stream;
use slashing_protection::NotSafe;
use std::fmt::Debug;
use std::future::Future;
use std::sync::Arc;
use types::{
    Address, Attestation, AttestationData, AttestationProof, BlindedBeaconBlock, Epoch, EthSpec,
    ExecutionPayloadEnvelopeGloas, ExecutionPayloadEnvelopePq, Graffiti, Hash256,
    PayloadAttestationData, PayloadAttestationMessageGloas, PayloadAttestationMessagePq,
    ProposerPreferences, SelectionProof, SignedAggregateAndProof, SignedBlindedBeaconBlock,
    SignedContributionAndProof, SignedExecutionPayloadEnvelopeGloas,
    SignedExecutionPayloadEnvelopePq, SignedProposerPreferencesGloas, SignedProposerPreferencesPq,
    SignedValidatorRegistrationData, SingleAttestation, Slot, SyncCommitteeContribution,
    SyncCommitteeMessage, SyncSelectionProof, SyncSubnetId, ValidatorRegistrationData, VrfProof,
    XmssPublicKey,
};

#[derive(Debug, PartialEq, Clone)]
pub enum Error<T> {
    DoppelgangerProtected(PublicKeyBytes),
    UnknownToDoppelgangerService(PublicKeyBytes),
    UnknownPubkey(PublicKeyBytes),
    Slashable(NotSafe),
    SameData,
    GreaterThanCurrentSlot {
        slot: Slot,
        current_slot: Slot,
    },
    SpecificError(T),
    ExecutorError,
    ExpiredDuty {
        slot: Slot,
        current_slot: Slot,
        deadline: Option<std::time::Duration>,
    },
    Middleware(String),
}

impl<T> From<T> for Error<T> {
    fn from(e: T) -> Self {
        Error::SpecificError(e)
    }
}

/// Local VC admission/publication policy, independent of consensus inclusion eligibility.
#[derive(Clone, Copy, Debug)]
pub enum DutyValidity {
    CurrentSlot(Slot),
    /// Keep the vote slot's identity while checking an explicit publication bound.
    PqAggregate {
        slot: Slot,
        deadline: std::time::Duration,
    },
    /// Proposer preferences may be signed ahead of their target slot.
    ThroughSlot(Slot),
}

impl DutyValidity {
    pub fn slot(self) -> Slot {
        match self {
            Self::CurrentSlot(slot) | Self::ThroughSlot(slot) | Self::PqAggregate { slot, .. } => {
                slot
            }
        }
    }

    pub fn check<E>(self, clock: &impl slot_clock::SlotClock) -> Result<(), Error<E>> {
        let now = clock
            .now_duration()
            .ok_or_else(|| Error::Middleware("Unable to read slot clock".into()))?;
        let current_slot = clock
            .slot_of(now)
            .ok_or_else(|| Error::Middleware("Unable to read slot clock".into()))?;
        let slot = self.slot();
        let expired = match self {
            Self::PqAggregate { deadline, .. } => now >= deadline,
            _ => current_slot > slot,
        };
        if expired {
            return Err(Error::ExpiredDuty {
                slot,
                current_slot,
                deadline: self.deadline(clock),
            });
        }
        if !matches!(self, Self::ThroughSlot(_)) && current_slot < slot {
            return Err(Error::GreaterThanCurrentSlot { slot, current_slot });
        }
        Ok(())
    }

    pub fn pq_aggregate<E>(
        slot: Slot,
        spec: &types::ChainSpec,
        clock: &impl slot_clock::SlotClock,
    ) -> Result<Self, Error<E>> {
        let deadline = clock
            .start_of(slot)
            .and_then(|start| start.checked_add(spec.get_pq_aggregate_publication_deadline()))
            .ok_or_else(|| Error::Middleware("Unable to read PQ aggregate deadline".into()))?;
        Ok(Self::PqAggregate { slot, deadline })
    }

    pub fn deadline(self, clock: &impl slot_clock::SlotClock) -> Option<std::time::Duration> {
        match self {
            Self::PqAggregate { deadline, .. } => Some(deadline),
            _ => self
                .slot()
                .as_u64()
                .checked_add(1)
                .and_then(|next| clock.start_of(Slot::new(next))),
        }
    }

    /// Bound an async wait, then recheck the wall clock at the work boundary.
    pub fn remaining<E>(
        self,
        clock: &impl slot_clock::SlotClock,
    ) -> Result<std::time::Duration, Error<E>> {
        self.check(clock)?;
        self.deadline(clock)
            .zip(clock.now_duration())
            .map(|(deadline, now)| deadline.saturating_sub(now))
            .ok_or_else(|| Error::Middleware("Unable to read duty deadline".into()))
    }
}

/// Input for batch attestation signing
pub struct AttestationToSign {
    pub attester_index: u64,
    pub pubkey: PublicKeyBytes,
    pub committee_index: u64,
    pub data: AttestationData,
}

/// Input for batch aggregate signing
pub struct AggregateToSign<E: EthSpec> {
    pub pubkey: PublicKeyBytes,
    pub aggregator_index: u64,
    pub aggregate: Attestation<E>,
    pub authorization: AggregateAuthorization<E>,
}

pub enum AggregateAuthorization<E: EthSpec> {
    Bls(SelectionProof),
    Pq(AttestationProof<E>),
}

/// Input for batch sync committee message signing
pub struct SyncMessageToSign {
    pub slot: Slot,
    pub beacon_block_root: Hash256,
    pub validator_index: u64,
    pub pubkey: PublicKeyBytes,
}

/// Input for batch sync committee contribution signing
pub struct ContributionToSign<E: EthSpec> {
    pub aggregator_index: u64,
    pub aggregator_pubkey: PublicKeyBytes,
    pub contribution: SyncCommitteeContribution<E>,
    pub selection_proof: SyncSelectionProof,
}

/// A helper struct, used for passing data from the validator store to services.
pub struct ProposalData {
    pub validator_index: Option<u64>,
    pub fee_recipient: Option<Address>,
    pub gas_limit: u64,
    pub builder_proposals: bool,
}

pub trait ValidatorStore: Send + Sync {
    type Error: Debug + Send + Sync;
    type E: EthSpec;

    /// Attempts to resolve the pubkey to a validator index.
    ///
    /// It may return `None` if the `pubkey` is:
    ///
    /// - Unknown.
    /// - Known, but with an unknown index.
    fn validator_index(&self, pubkey: &PublicKeyBytes) -> Option<u64>;

    /// Returns all voting pubkeys for all enabled validators.
    ///
    /// The `filter_func` allows for filtering pubkeys based upon their `DoppelgangerStatus`. There
    /// are two primary functions used here:
    ///
    /// - `DoppelgangerStatus::only_safe`: only returns pubkeys which have passed doppelganger
    ///   protection and are safe-enough to sign messages.
    /// - `DoppelgangerStatus::ignored`: returns all the pubkeys from `only_safe` *plus* those still
    ///   undergoing protection. This is useful for collecting duties or other non-signing tasks.
    fn voting_pubkeys<I, F>(&self, filter_func: F) -> I
    where
        I: FromIterator<PublicKeyBytes>,
        F: Fn(DoppelgangerStatus) -> Option<PublicKeyBytes>;

    /// Check if the `validator_pubkey` is permitted by the doppleganger protection to sign
    /// messages.
    fn doppelganger_protection_allows_signing(&self, validator_pubkey: PublicKeyBytes) -> bool;

    fn num_voting_validators(&self) -> usize;

    /// Derive the PQ identities of local keystores before requesting validator indices.
    fn load_pq_public_keys(
        &self,
        _pubkeys: Vec<PublicKeyBytes>,
    ) -> impl Future<Output = ()> + Send {
        std::future::ready(())
    }

    fn pq_public_key(&self, _pubkey: &PublicKeyBytes) -> Option<XmssPublicKey> {
        None
    }

    fn pq_genesis_validators_root(&self) -> Option<Hash256> {
        None
    }

    fn has_registered_pq_vrf_root(&self, _pubkey: &PublicKeyBytes) -> bool {
        true
    }

    fn register_pq_vrf_root(&self, _pubkey: PublicKeyBytes, _root: Hash256) -> bool {
        false
    }

    /// Replace preparation hints without blocking duty discovery on key preparation.
    fn is_pq_proposer(&self, _pubkey: &PublicKeyBytes, _slot: Slot) -> Option<bool> {
        None
    }

    fn set_pq_proposer_hints(&self, _epoch: Epoch, _duties: Vec<(Slot, PublicKeyBytes)>) {}

    fn prepare_pq_vrf(&self, _pubkey: PublicKeyBytes) -> impl Future<Output = ()> + Send {
        std::future::ready(())
    }

    fn randao_vrf_proof(
        &self,
        _validator_pubkey: PublicKeyBytes,
        _slot: Slot,
    ) -> impl Future<Output = Result<VrfProof, Error<Self::Error>>> + Send {
        std::future::ready(Err(Error::Middleware("PQ VRF signer unavailable".into())))
    }
    fn graffiti(&self, validator_pubkey: &PublicKeyBytes) -> Option<Graffiti>;

    /// Returns the fee recipient for the given public key. The priority order for fetching
    /// the fee recipient is:
    /// 1. validator_definitions.yml
    /// 2. process level fee recipient
    fn get_fee_recipient(&self, validator_pubkey: &PublicKeyBytes) -> Option<Address>;

    /// Translate the `builder_proposals`, `builder_boost_factor` and
    /// `prefer_builder_proposals` to a boost factor, if available.
    /// - If `prefer_builder_proposals` is true, set boost factor to `u64::MAX` to indicate a
    ///   preference for builder payloads.
    /// - If `builder_boost_factor` is a value other than None, return its value as the boost factor.
    /// - If `builder_proposals` is set to false, set boost factor to 0 to indicate a preference for
    ///   local payloads.
    /// - Else return `None` to indicate no preference between builder and local payloads.
    fn determine_builder_boost_factor(&self, validator_pubkey: &PublicKeyBytes) -> Option<u64>;

    fn randao_reveal(
        &self,
        validator_pubkey: PublicKeyBytes,
        signing_epoch: Epoch,
    ) -> impl Future<Output = Result<Signature, Error<Self::Error>>> + Send;

    fn set_validator_index(&self, validator_pubkey: &PublicKeyBytes, index: u64);

    /// Sign `block` and apply slashing protection.
    ///
    /// `local_payload_root` is the `hash_tree_root` of the locally built execution payload, `Some`
    /// only for a self-build Gloas bid in stateless block production mode. Lighthouse's store
    /// ignores it; distributed validator stores commit to it before the block is published.
    fn sign_block(
        &self,
        validator_pubkey: PublicKeyBytes,
        block: UnsignedBlock<Self::E>,
        current_slot: Slot,
        local_payload_root: Option<Hash256>,
    ) -> impl Future<Output = Result<SignedBlock<Self::E>, Error<Self::Error>>> + Send;

    /// Sign a batch of `attestations` and apply slashing protection to them.
    ///
    /// Returns a stream of batches of successfully signed `SingleAttestation`s. Each batch
    /// contains attestations that passed slashing protection.
    fn sign_attestations(
        self: &Arc<Self>,
        attestations: Vec<AttestationToSign>,
    ) -> impl Stream<Item = Result<Vec<SingleAttestation>, Error<Self::Error>>> + Send;

    fn sign_validator_registration_data(
        &self,
        validator_registration_data: ValidatorRegistrationData,
    ) -> impl Future<Output = Result<SignedValidatorRegistrationData, Error<Self::Error>>> + Send;

    /// Produces a `SelectionProof` for the `slot`, signed by with corresponding secret key to
    /// `validator_pubkey`.
    fn produce_selection_proof(
        &self,
        validator_pubkey: PublicKeyBytes,
        slot: Slot,
    ) -> impl Future<Output = Result<SelectionProof, Error<Self::Error>>> + Send;

    /// Produce a `SyncSelectionProof` for `slot` signed by the secret key of `validator_pubkey`.
    fn produce_sync_selection_proof(
        &self,
        validator_pubkey: &PublicKeyBytes,
        slot: Slot,
        subnet_id: SyncSubnetId,
    ) -> impl Future<Output = Result<SyncSelectionProof, Error<Self::Error>>> + Send;

    /// Sign a batch of aggregate and proofs and return results as a stream of batches.
    fn sign_aggregate_and_proofs(
        self: &Arc<Self>,
        aggregates: Vec<AggregateToSign<Self::E>>,
    ) -> impl Stream<Item = Result<Vec<SignedAggregateAndProof<Self::E>>, Error<Self::Error>>> + Send;

    /// Sign a batch of sync committee messages and return results as a stream of batches.
    fn sign_sync_committee_signatures(
        self: &Arc<Self>,
        messages: Vec<SyncMessageToSign>,
    ) -> impl Stream<Item = Result<Vec<SyncCommitteeMessage>, Error<Self::Error>>> + Send;

    /// Sign a batch of sync committee contributions and return results as a stream of batches.
    fn sign_sync_committee_contributions(
        self: &Arc<Self>,
        contributions: Vec<ContributionToSign<Self::E>>,
    ) -> impl Stream<Item = Result<Vec<SignedContributionAndProof<Self::E>>, Error<Self::Error>>> + Send;

    /// Prune the slashing protection database so that it remains performant.
    ///
    /// This function will only do actual pruning periodically, so it should usually be
    /// cheap to call. The `first_run` flag can be used to print a more verbose message when pruning
    /// runs.
    fn prune_slashing_protection_db(&self, current_epoch: Epoch, first_run: bool);

    /// Sign an `ExecutionPayloadEnvelopeGloas` for Gloas.
    fn sign_execution_payload_envelope(
        &self,
        validator_pubkey: PublicKeyBytes,
        envelope: ExecutionPayloadEnvelopeGloas<Self::E>,
    ) -> impl Future<
        Output = Result<SignedExecutionPayloadEnvelopeGloas<Self::E>, Error<Self::Error>>,
    > + Send;

    fn sign_pq_execution_payload_envelope(
        &self,
        _validator_pubkey: PublicKeyBytes,
        _envelope: ExecutionPayloadEnvelopePq<Self::E>,
    ) -> impl Future<Output = Result<SignedExecutionPayloadEnvelopePq<Self::E>, Error<Self::Error>>> + Send
    {
        std::future::ready(Err(Error::Middleware(
            "PQ envelope signer unavailable".into(),
        )))
    }

    /// Sign a `PayloadAttestationData` for the PTC.
    fn sign_payload_attestation(
        &self,
        validator_pubkey: PublicKeyBytes,
        data: PayloadAttestationData,
    ) -> impl Future<Output = Result<PayloadAttestationMessageGloas, Error<Self::Error>>> + Send;

    fn sign_pq_payload_attestation(
        &self,
        _validator_pubkey: PublicKeyBytes,
        _data: PayloadAttestationData,
    ) -> impl Future<Output = Result<PayloadAttestationMessagePq, Error<Self::Error>>> + Send {
        std::future::ready(Err(Error::Middleware("PQ PTC signer unavailable".into())))
    }

    /// Sign a `ProposerPreferences` message.
    fn sign_proposer_preferences(
        &self,
        validator_pubkey: PublicKeyBytes,
        preferences: ProposerPreferences,
    ) -> impl Future<Output = Result<SignedProposerPreferencesGloas, Error<Self::Error>>> + Send;

    fn sign_pq_proposer_preferences(
        &self,
        _validator_pubkey: PublicKeyBytes,
        _preferences: ProposerPreferences,
    ) -> impl Future<Output = Result<SignedProposerPreferencesPq, Error<Self::Error>>> + Send {
        std::future::ready(Err(Error::Middleware(
            "PQ proposer preferences signer unavailable".into(),
        )))
    }

    fn sign_request_auth_v1(
        &self,
        validator_pubkey: PublicKeyBytes,
        request_auth_v1: RequestAuth,
    ) -> impl Future<Output = Result<SignedRequestAuth, Error<Self::Error>>> + Send;

    /// Returns `ProposalData` for the provided `pubkey` if it exists in `InitializedValidators`.
    /// `ProposalData` fields include defaulting logic described in `get_fee_recipient_defaulting`,
    /// `get_gas_limit_defaulting`, and `get_builder_proposals_defaulting`.
    fn proposal_data(&self, pubkey: &PublicKeyBytes) -> Option<ProposalData>;

    /// Like `proposal_data`, with the gas limit schedule evaluated at `epoch`.
    fn proposal_data_at_epoch(&self, pubkey: &PublicKeyBytes, epoch: Epoch)
    -> Option<ProposalData>;
}

#[derive(Debug)]
pub enum UnsignedBlock<E: EthSpec> {
    Full(FullBlockContents<E>),
    Blinded(BlindedBeaconBlock<E>),
}

impl<E: EthSpec> UnsignedBlock<E> {
    /// The canonical root of this beacon block (identical for the full and blinded forms).
    ///
    /// This is the root of the block *this node produced*, which the local beacon node keys its
    /// pending payload-envelope cache by. It is not necessarily the block ultimately signed or
    /// published (e.g. under distributed validators).
    pub fn block_root(&self) -> Hash256 {
        match self {
            UnsignedBlock::Full(block) => block.block().canonical_root(),
            UnsignedBlock::Blinded(block) => block.canonical_root(),
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
pub enum SignedBlock<E: EthSpec> {
    Full(PublishBlockRequest<E>),
    Blinded(Arc<SignedBlindedBeaconBlock<E>>),
}

/// A wrapper around `PublicKeyBytes` which encodes information about the status of a validator
/// pubkey with regards to doppelganger protection.
#[derive(Debug, PartialEq)]
pub enum DoppelgangerStatus {
    /// Doppelganger protection has approved this for signing.
    ///
    /// This is because the service has waited some period of time to
    /// detect other instances of this key on the network.
    SigningEnabled(PublicKeyBytes),
    /// Doppelganger protection is still waiting to detect other instances.
    ///
    /// Do not use this pubkey for signing slashable messages!!
    ///
    /// However, it can safely be used for other non-slashable operations (e.g., collecting duties
    /// or subscribing to subnets).
    SigningDisabled(PublicKeyBytes),
    /// This pubkey is unknown to the doppelganger service.
    ///
    /// This represents a serious internal error in the program. This validator will be permanently
    /// disabled!
    UnknownToDoppelganger(PublicKeyBytes),
}

impl DoppelgangerStatus {
    /// Only return a pubkey if it is explicitly safe for doppelganger protection.
    ///
    /// If `Some(pubkey)` is returned, doppelganger has declared it safe for signing.
    ///
    /// ## Note
    ///
    /// "Safe" is only best-effort by doppelganger. There is no guarantee that a doppelganger
    /// doesn't exist.
    pub fn only_safe(self) -> Option<PublicKeyBytes> {
        match self {
            DoppelgangerStatus::SigningEnabled(pubkey) => Some(pubkey),
            DoppelgangerStatus::SigningDisabled(_) => None,
            DoppelgangerStatus::UnknownToDoppelganger(_) => None,
        }
    }

    /// Returns a key regardless of whether or not doppelganger has approved it. Such a key might be
    /// used for signing non-slashable messages, duties collection or other activities.
    ///
    /// If the validator is unknown to doppelganger then `None` will be returned.
    pub fn ignored(self) -> Option<PublicKeyBytes> {
        match self {
            DoppelgangerStatus::SigningEnabled(pubkey) => Some(pubkey),
            DoppelgangerStatus::SigningDisabled(pubkey) => Some(pubkey),
            DoppelgangerStatus::UnknownToDoppelganger(_) => None,
        }
    }

    /// Only return a pubkey if it will not be used for signing due to doppelganger detection.
    pub fn only_unsafe(self) -> Option<PublicKeyBytes> {
        match self {
            DoppelgangerStatus::SigningEnabled(_) => None,
            DoppelgangerStatus::SigningDisabled(pubkey) => Some(pubkey),
            DoppelgangerStatus::UnknownToDoppelganger(pubkey) => Some(pubkey),
        }
    }
}

#[cfg(test)]
mod pq_validity_tests {
    use super::*;
    use slot_clock::{ManualSlotClock, SlotClock};
    use std::time::Duration;

    #[test]
    fn expiry_is_slot_end_not_the_normal_attestation_trigger() {
        let clock = ManualSlotClock::new(Slot::new(0), Duration::ZERO, Duration::from_secs(12));
        let duty = DutyValidity::CurrentSlot(Slot::new(10));
        clock.set_current_time(Duration::from_millis(120_005));
        assert!(duty.check::<()>(&clock).is_ok());
        clock.set_current_time(Duration::from_millis(131_999));
        assert!(duty.check::<()>(&clock).is_ok());
        clock.set_slot(11);
        assert!(matches!(
            duty.check::<()>(&clock),
            Err(Error::ExpiredDuty { .. })
        ));
    }

    #[test]
    fn future_preferences_are_allowed_but_future_attestations_are_not() {
        let clock = ManualSlotClock::new(Slot::new(0), Duration::ZERO, Duration::from_secs(12));
        clock.set_slot(10);
        assert!(
            DutyValidity::ThroughSlot(Slot::new(12))
                .check::<()>(&clock)
                .is_ok()
        );
        assert!(matches!(
            DutyValidity::CurrentSlot(Slot::new(12)).check::<()>(&clock),
            Err(Error::GreaterThanCurrentSlot { .. })
        ));
        clock.set_slot(13);
        assert!(matches!(
            DutyValidity::ThroughSlot(Slot::new(12)).check::<()>(&clock),
            Err(Error::ExpiredDuty { .. })
        ));
    }
}
