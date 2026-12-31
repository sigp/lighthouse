use super::Error;
use crate::beacon_chain::BeaconStore;
use crate::canonical_head::CanonicalHead;
use crate::observed_attesters::ObservedPayloadAttesters;
use crate::shuffling_cache::{ShufflingCache, with_cached_shuffling_id};
use crate::validator_pubkey_cache::{HeadPubkeys, ValidatorPubkeyCache};
use crate::{BeaconChain, BeaconChainError, BeaconChainTypes, metrics};
use bls::AggregateSignature;
use educe::Educe;
use eth2::types::{EventKind, ForkVersionedResponse};
use parking_lot::RwLock;
use slot_clock::SlotClock;
use state_processing::builder_deposits_cache::OnboardBuildersCache;
use state_processing::per_block_processing::signature_sets::indexed_payload_attestation_signature_set_from_pubkeys;
use types::{
    AttestationShufflingId, ChainSpec, EthSpec, Hash256, IndexedPayloadAttestation, PTC,
    PayloadAttestationMessage, PayloadAttestationMessageIzar, Slot,
};

pub struct GossipVerificationContext<'a, T: BeaconChainTypes> {
    pub slot_clock: &'a T::SlotClock,
    pub spec: &'a ChainSpec,
    pub builder_onboarding_cache: Option<&'a OnboardBuildersCache>,
    pub observed_payload_attesters: &'a RwLock<ObservedPayloadAttesters<T::EthSpec>>,
    pub canonical_head: &'a CanonicalHead<T>,
    pub shuffling_cache: &'a RwLock<ShufflingCache<T::EthSpec>>,
    pub validator_pubkey_cache: &'a RwLock<ValidatorPubkeyCache<T>>,
    pub store: &'a BeaconStore<T>,
    pub genesis_validators_root: Hash256,
}

/// A `PayloadAttestationMessage` that has been verified for propagation on the gossip network.
#[derive(Educe)]
#[educe(Clone, Debug)]
pub struct VerifiedPayloadAttestationMessage<T: BeaconChainTypes> {
    payload_attestation_message: PayloadAttestationMessage,
    indexed_payload_attestation: IndexedPayloadAttestation<T::EthSpec>,
    ptc: PTC<T::EthSpec>,
}

impl<T: BeaconChainTypes> VerifiedPayloadAttestationMessage<T> {
    pub fn new(
        payload_attestation_message: PayloadAttestationMessage,
        ctx: &GossipVerificationContext<'_, T>,
    ) -> Result<Self, Error> {
        let slot = payload_attestation_message.data.slot;
        let validator_index = payload_attestation_message.validator_index;

        // [REJECT] The payload attestation's slot is at or after the Gloas fork.
        let fork = ctx.spec.fork_name_at_slot::<T::EthSpec>(slot);
        if !fork.gloas_enabled() {
            return Err(Error::PreGloasSlot { slot });
        }
        if fork.izar_enabled() {
            return Err(Error::WrongFork { slot });
        }

        // [IGNORE] `data.slot` is within the `MAXIMUM_GOSSIP_CLOCK_DISPARITY` allowance.
        verify_propagation_slot_range(ctx.slot_clock, slot, ctx.spec)?;

        // [IGNORE] There has been no other valid payload attestation message for this
        // validator index.
        if ctx
            .observed_payload_attesters
            .read()
            .validator_has_been_observed(slot, validator_index as usize)
            .map_err(BeaconChainError::from)?
        {
            return Err(Error::PriorPayloadAttestationMessageKnown {
                validator_index,
                slot,
            });
        }

        // [IGNORE] `data.beacon_block_root` has been seen
        // [REJECT] `data.beacon_block_root` passes validation.
        //
        // TODO(gloas): These two conditions are conflated. We need a status table to
        // differentiate between:
        // 1. Blocks we haven't seen (IGNORE), and
        // 2. Blocks we've seen that are invalid (REJECT).
        // Presently both cases return IGNORE.
        let beacon_block_root = payload_attestation_message.data.beacon_block_root;
        let fork_choice = ctx.canonical_head.fork_choice_read_lock();
        let block = fork_choice
            .get_block(&beacon_block_root)
            .ok_or(Error::UnknownHeadBlock { beacon_block_root })?;

        // [IGNORE] The block referenced by `data.beacon_block_root` is at slot `data.slot`, i.e.
        // the block has `block.slot == data.slot`. A PTC member assigned to an empty slot must not
        // attest, so ignore messages that reference an earlier block.
        if block.slot != slot {
            return Err(Error::BlockNotAtSlot {
                beacon_block_root,
                block_slot: block.slot,
                data_slot: slot,
            });
        }

        let message_epoch = slot.epoch(T::EthSpec::slots_per_epoch());
        // Fork-epoch PTCs depend on the last pre-Gloas block on the voted branch.
        // Two branches can share an attester shuffling but have different PTCs.
        let mut shuffling_id = block.current_epoch_shuffling_id.clone();
        if ctx.spec.gloas_fork_epoch == Some(message_epoch) && message_epoch.as_u64() > 0 {
            let fork_slot = message_epoch.start_slot(T::EthSpec::slots_per_epoch());
            let dependent_root = fork_choice
                .proto_array()
                .iter_block_roots(&beacon_block_root)
                .find(|(_, slot)| *slot < fork_slot)
                .map(|(root, _)| root)
                // If history is pruned or the entire preceding epoch was skipped,
                // avoid reusing a potentially stale entry under the attester key.
                .filter(|root| *root != shuffling_id.shuffling_decision_block)
                .unwrap_or(beacon_block_root);
            shuffling_id = AttestationShufflingId::from_components(message_epoch, dependent_root);
        }
        drop(fork_choice);

        let ptc = with_cached_shuffling_id(
            ctx.canonical_head,
            ctx.shuffling_cache,
            ctx.store,
            ctx.builder_onboarding_cache,
            ctx.spec,
            block,
            shuffling_id,
            |cached_shuffling, _| cached_shuffling.ptc_for_slot(slot),
        )?;

        // [REJECT] `validator_index` is within `get_ptc(state, data.slot)`.
        if !ptc.0.contains(&(validator_index as usize)) {
            return Err(Error::NotInPTC {
                validator_index,
                slot,
            });
        }

        // Build the indexed form for signature verification and downstream fork choice.
        let indexed_payload_attestation = IndexedPayloadAttestation {
            attesting_indices: vec![validator_index]
                .try_into()
                .map_err(|_| Error::UnknownValidatorIndex(validator_index))?,
            data: payload_attestation_message.data.clone(),
            signature: AggregateSignature::from(&payload_attestation_message.signature),
        };

        {
            // [REJECT] The signature is valid with respect to the `validator_index`.
            let pubkeys = HeadPubkeys::new(ctx.canonical_head, ctx.validator_pubkey_cache);
            let signature_set = indexed_payload_attestation_signature_set_from_pubkeys(
                |validator_index| pubkeys.get(validator_index),
                &indexed_payload_attestation.signature,
                &indexed_payload_attestation,
                ctx.genesis_validators_root,
                ctx.spec,
            )
            .map_err(|_| Error::UnknownValidatorIndex(validator_index))?;

            if !signature_set.verify() {
                return Err(Error::InvalidSignature);
            }
        }

        // Record that we have received a valid payload attestation message from this
        // validator. Double check with the write lock to handle race conditions.
        if ctx
            .observed_payload_attesters
            .write()
            .observe_validator(slot, validator_index as usize, ())
            .map_err(BeaconChainError::from)?
        {
            return Err(Error::PriorPayloadAttestationMessageKnown {
                validator_index,
                slot,
            });
        }

        Ok(Self {
            payload_attestation_message,
            indexed_payload_attestation,
            ptc,
        })
    }

    pub fn payload_attestation_message(&self) -> &PayloadAttestationMessage {
        &self.payload_attestation_message
    }

    pub fn indexed_payload_attestation(&self) -> &IndexedPayloadAttestation<T::EthSpec> {
        &self.indexed_payload_attestation
    }

    pub fn ptc(&self) -> &PTC<T::EthSpec> {
        &self.ptc
    }

    pub fn into_payload_attestation_message(self) -> PayloadAttestationMessage {
        self.payload_attestation_message
    }
}

/// An Izar payload vote verified against the state of its referenced block.
#[derive(Debug)]
pub struct VerifiedPayloadAttestationMessageIzar<E: EthSpec> {
    message: PayloadAttestationMessageIzar,
    ptc: PTC<E>,
}

impl<E: EthSpec> VerifiedPayloadAttestationMessageIzar<E> {
    pub fn message(&self) -> &PayloadAttestationMessageIzar {
        &self.message
    }

    pub fn ptc(&self) -> &PTC<E> {
        &self.ptc
    }
}

impl<T: BeaconChainTypes> BeaconChain<T> {
    pub fn verify_izar_payload_attestation_for_gossip(
        &self,
        message: PayloadAttestationMessageIzar,
    ) -> Result<VerifiedPayloadAttestationMessageIzar<T::EthSpec>, Error> {
        let slot = message.data.slot;
        let validator_index = message.validator_index;
        let beacon_block_root = message.data.beacon_block_root;
        if !self
            .spec
            .fork_name_at_slot::<T::EthSpec>(slot)
            .izar_enabled()
        {
            return Err(Error::WrongFork { slot });
        }
        if self
            .observed_payload_attesters
            .read()
            .validator_has_been_observed(slot, validator_index as usize)
            .map_err(BeaconChainError::from)?
        {
            return Err(Error::PriorPayloadAttestationMessageKnown {
                validator_index,
                slot,
            });
        }
        verify_propagation_slot_range(&self.slot_clock, slot, &self.spec)?;

        let block = self
            .canonical_head
            .fork_choice_read_lock()
            .get_block(&beacon_block_root)
            .ok_or(Error::UnknownHeadBlock { beacon_block_root })?;
        if block.slot != slot {
            return Err(Error::BlockNotAtSlot {
                beacon_block_root,
                block_slot: block.slot,
                data_slot: slot,
            });
        }
        let state = self
            .store
            .get_state(&block.state_root, Some(block.slot), true)
            .map_err(BeaconChainError::from)?
            .ok_or(BeaconChainError::MissingBeaconState(block.state_root))?;
        if validator_index as usize >= state.validators().len() {
            return Err(Error::UnknownValidatorIndex(validator_index));
        }
        let ptc = state
            .get_ptc(slot, &self.spec)
            .map_err(BeaconChainError::from)?;
        if !ptc.0.contains(&(validator_index as usize)) {
            return Err(Error::NotInPTC {
                validator_index,
                slot,
            });
        }
        if !message
            .verify_signature(&state, &self.spec)
            .map_err(BeaconChainError::from)?
        {
            return Err(Error::InvalidSignature);
        }
        if self
            .observed_payload_attesters
            .write()
            .observe_validator(slot, validator_index as usize, ())
            .map_err(BeaconChainError::from)?
        {
            return Err(Error::PriorPayloadAttestationMessageKnown {
                validator_index,
                slot,
            });
        }

        Ok(VerifiedPayloadAttestationMessageIzar { message, ptc })
    }

    pub fn payload_attestation_gossip_context(&self) -> GossipVerificationContext<'_, T> {
        GossipVerificationContext {
            slot_clock: &self.slot_clock,
            spec: &self.spec,
            builder_onboarding_cache: self.builder_onboarding_cache.as_deref(),
            observed_payload_attesters: &self.observed_payload_attesters,
            canonical_head: &self.canonical_head,
            shuffling_cache: &self.shuffling_cache,
            validator_pubkey_cache: &self.validator_pubkey_cache,
            store: &self.store,
            genesis_validators_root: self.genesis_validators_root,
        }
    }

    pub fn verify_payload_attestation_message_for_gossip(
        &self,
        payload_attestation_message: PayloadAttestationMessage,
    ) -> Result<VerifiedPayloadAttestationMessage<T>, Error> {
        metrics::inc_counter(&metrics::PAYLOAD_ATTESTATION_PROCESSING_REQUESTS);
        let _timer = metrics::start_timer(&metrics::PAYLOAD_ATTESTATION_GOSSIP_VERIFICATION_TIMES);

        let ctx = self.payload_attestation_gossip_context();
        VerifiedPayloadAttestationMessage::new(payload_attestation_message, &ctx).inspect(
            |verified| {
                metrics::inc_counter(&metrics::PAYLOAD_ATTESTATION_PROCESSING_SUCCESSES);

                if let Some(event_handler) = self.event_handler.as_ref()
                    && event_handler.has_payload_attestation_message_subscribers()
                {
                    let msg = verified.payload_attestation_message();
                    event_handler.register(EventKind::PayloadAttestationMessage(Box::new(
                        ForkVersionedResponse {
                            version: self.spec.fork_name_at_slot::<T::EthSpec>(msg.data.slot),
                            metadata: Default::default(),
                            data: msg.clone(),
                        },
                    )));
                }
            },
        )
    }
}

/// Verify that the `slot` is within the acceptable gossip propagation range, with reference
/// to the current slot of the clock.
///
/// Accounts for `MAXIMUM_GOSSIP_CLOCK_DISPARITY`.
fn verify_propagation_slot_range<S: SlotClock>(
    slot_clock: &S,
    message_slot: Slot,
    spec: &ChainSpec,
) -> Result<(), Error> {
    let current_time = slot_clock
        .now_duration()
        .ok_or(BeaconChainError::UnableToReadSlot)?;
    let earliest_permissible_time = slot_clock
        .start_of(message_slot)
        .ok_or(BeaconChainError::UnableToReadSlot)?
        .saturating_sub(spec.maximum_gossip_clock_disparity());
    let latest_permissible_time = slot_clock
        .start_of(message_slot.saturating_add(1u64))
        .ok_or(BeaconChainError::UnableToReadSlot)?
        .saturating_add(spec.maximum_gossip_clock_disparity());

    if current_time < earliest_permissible_time {
        return Err(Error::FutureSlot { message_slot });
    }

    if current_time > latest_permissible_time {
        return Err(Error::PastSlot { message_slot });
    }

    Ok(())
}
