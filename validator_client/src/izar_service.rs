use crate::{ProductionValidatorClient, ValidatorStore};
use beacon_node_fallback::{ApiTopic, BeaconNodeFallback};
use builder_store::BuilderStore;
use doppelganger_service::DoppelgangerService;
use eth_telemetry::orbit::{Duty, DutyOutcome, DutyScheduler};
use eth2::{
    BeaconNodeHttpClient,
    types::{
        DutiesResponse, GraffitiPolicy, ProduceBlockV4Response, ProposerData, PublishBlockRequest,
        SignedExecutionPayloadEnvelopeContents, StateId, ValidatorId,
    },
};
use parking_lot::RwLock;
use slot_clock::{SlotClock, SystemTimeSlotClock};
use std::{collections::HashMap, sync::Arc, time::Duration};
use tracing::{debug, error, info, warn};
use tree_hash::TreeHash;
use types::{
    BeaconBlock, ChainSpec, Epoch, EthSpec, ForkName, Graffiti, Hash256, ProposerPreparationData,
    SignedProposerPreferencesIzar, Slot, ValidatorPubkey, consts::gloas::BUILDER_INDEX_SELF_BUILD,
};
use validator_services::block_service::ProposerFallback;

type IndexCache = RwLock<HashMap<ValidatorPubkey, u64>>;

/// The V4 request asks for the full local payload. An external builder supplies its own envelope.
fn validate_proposal<E: EthSpec>(
    response: &ProduceBlockV4Response<E>,
    slot: Slot,
    proposer_index: u64,
) -> Result<(), &'static str> {
    let BeaconBlock::Izar(block) = response.block() else {
        return Err("received a pre-Izar block");
    };
    if block.slot != slot || block.proposer_index != proposer_index {
        return Err("block does not match the proposer duty");
    }
    let bid = &block.body.signed_execution_payload_bid.message;
    if bid.slot != slot || bid.parent_block_root != block.parent_root {
        return Err("bid does not match the block slot and parent");
    }
    match response {
        ProduceBlockV4Response::BlockOnly(_) if bid.builder_index == BUILDER_INDEX_SELF_BUILD => {
            Err("missing the requested self-built envelope")
        }
        ProduceBlockV4Response::BlockOnly(_) => Ok(()),
        ProduceBlockV4Response::BlockAndEnvelope(contents) => {
            let envelope = &contents.execution_payload_envelope;
            if bid.builder_index != BUILDER_INDEX_SELF_BUILD
                || envelope.builder_index() != BUILDER_INDEX_SELF_BUILD
                || envelope.fork_name_unchecked() != ForkName::Izar
                || envelope.slot() != slot
                || envelope.parent_beacon_block_root() != block.parent_root
                || envelope.payload().block_hash != bid.block_hash
                || envelope.payload().parent_hash != bid.parent_block_hash
                || envelope.payload().prev_randao != bid.prev_randao
                || envelope.payload().gas_limit != bid.gas_limit
                || envelope.execution_requests().tree_hash_root() != bid.execution_requests_root
                || envelope.beacon_block_root() != contents.block.canonical_root()
            {
                return Err("self-built envelope does not match the proposed block and bid");
            }
            Ok(())
        }
    }
}

struct PendingPreference {
    signed: SignedProposerPreferencesIzar,
    published: bool,
}

struct IzarService<E: EthSpec> {
    spec: Arc<ChainSpec>,
    clock: SystemTimeSlotClock,
    store: Arc<ValidatorStore<E>>,
    beacon_nodes: Arc<BeaconNodeFallback<SystemTimeSlotClock>>,
    proposer_nodes: ProposerFallback<SystemTimeSlotClock>,
    configured_builders: BuilderStore,
    disable_attesting: bool,
    graffiti: Option<Graffiti>,
    graffiti_policy: Option<GraffitiPolicy>,
    preferences: tokio::sync::Mutex<HashMap<(Slot, Hash256, ValidatorPubkey), PendingPreference>>,
    scheduled: parking_lot::Mutex<HashMap<(Slot, ValidatorPubkey, u64), Arc<Duty>>>,
    indices: Arc<IndexCache>,
    safety: Option<Arc<DoppelgangerService<ValidatorPubkey>>>,
}

pub fn start<E: EthSpec>(client: &ProductionValidatorClient<E>) -> Result<(), String> {
    let spec = client.context.eth2_config.spec.clone();
    let Some(fork_epoch) = spec.izar_fork_epoch else {
        return Ok(());
    };
    let indices = Arc::new(IndexCache::default());
    let safety = if client.doppelganger_service.is_some() {
        let service = Arc::new(DoppelgangerService::default());
        let indices = indices.clone();
        service.clone().start_with_index_lookup(
            client.context.clone(),
            client.duties_service.beacon_nodes.clone(),
            client.slot_clock.clone(),
            move |key| indices.read().get(&key).copied(),
        )?;
        Some(service)
    } else {
        None
    };
    let service = Arc::new(IzarService {
        spec,
        clock: client.slot_clock.clone(),
        store: client.validator_store.clone(),
        beacon_nodes: client.duties_service.beacon_nodes.clone(),
        proposer_nodes: client.block_service.proposer_fallback(),
        configured_builders: client.configured_builders.clone(),
        disable_attesting: client.config.disable_attesting,
        graffiti: client.config.graffiti,
        graffiti_policy: client.config.graffiti_policy,
        preferences: tokio::sync::Mutex::default(),
        scheduled: parking_lot::Mutex::default(),
        indices,
        safety,
    });
    // Register configured keys now so a validator client already running at the fork can
    // perform the same detection process as a pre-fork validator.
    service.local_keys()?;
    let executor = client.context.executor.clone();
    let duty_executor = executor.clone();
    executor.spawn(
        async move {
            let _scheduler = DutyScheduler::start();
            let fork_slot = fork_epoch.start_slot(E::slots_per_epoch());
            let mut last_slot = None;
            loop {
                if let Some(slot) = service.clock.now() {
                    if slot >= fork_slot && last_slot != Some(slot) {
                        last_slot = Some(slot);
                        match service.local_keys() {
                            Ok(keys) if !keys.is_empty() => {
                                let service = service.clone();
                                duty_executor.spawn(
                                    async move { service.run_slot(slot, &keys).await },
                                    "izar_slot_duties",
                                );
                            }
                            Ok(_) => {}
                            Err(error) => error!(%error, "Unable to start Izar duties"),
                        }
                    } else if slot < fork_slot
                        && let Err(error) = service.local_keys()
                    {
                        error!(%error, "Unable to register Izar keys");
                    }
                }

                let delay = service
                    .clock
                    .duration_to_next_slot()
                    .unwrap_or_else(|| service.clock.slot_duration());
                tokio::time::sleep(delay).await;
            }
        },
        "izar_validator_service",
    );
    Ok(())
}

impl<E: EthSpec> IzarService<E> {
    fn local_keys(&self) -> Result<Vec<ValidatorPubkey>, String> {
        let keys = self
            .store
            .izar_voting_pubkeys()
            .into_iter()
            .map(ValidatorPubkey::Xmss)
            .collect::<Vec<_>>();
        if let Some(safety) = &self.safety {
            for key in keys.iter().copied().filter(|key| !safety.contains(*key)) {
                safety.register_new_validator(key, &self.clock, E::slots_per_epoch())?;
            }
        }
        Ok(keys)
    }

    fn can_sign(&self, key: ValidatorPubkey, keys: &[ValidatorPubkey]) -> bool {
        keys.contains(&key)
            && self
                .safety
                .as_ref()
                .is_none_or(|safety| safety.can_sign(key))
    }

    async fn run_slot(&self, slot: Slot, keys: &[ValidatorPubkey]) {
        let proposed = self.propose(slot, keys);
        let voted = async {
            let indices = match self.validator_indices(slot, keys).await {
                Ok(indices) => indices,
                Err(error) => {
                    debug!(%slot, ?error, "Izar validator indices unavailable");
                    return;
                }
            };
            if indices.is_empty() || self.disable_attesting {
                return;
            }
            let (attestation, payload) = tokio::join!(
                self.attest(slot, keys, &indices),
                self.attest_payload(slot, keys, &indices),
            );
            if let Err(error) = attestation {
                error!(%slot, %error, "Izar attestation duty failed");
            }
            if let Err(error) = payload {
                error!(%slot, %error, "Izar payload attestation duty failed");
            }
        };
        let preferences = self.publish_preferences(slot, keys);
        let (proposal, (), ()) = tokio::join!(proposed, voted, preferences);
        if let Err(error) = proposal {
            error!(%slot, %error, "Izar proposal duty failed");
        }
    }

    async fn proposer_duties(
        &self,
        epoch: Epoch,
        keys: &[ValidatorPubkey],
    ) -> Result<DutiesResponse<Vec<ProposerData<ValidatorPubkey>>>, String> {
        let response = self
            .beacon_nodes
            .first_success(|node| async move {
                let response = node
                    .get_validator_duties_proposer_v2_by_fork(epoch)
                    .await
                    .map_err(|error| format!("{error:?}"))?;
                if response.execution_optimistic == Some(true) {
                    return Err("proposer duties are execution optimistic".to_string());
                }
                Ok(response)
            })
            .await
            .map_err(|error| error.to_string())?;
        if eth_telemetry::orbit_global().is_some()
            && let Some(now) = self.clock.now()
        {
            let mut scheduled = self.scheduled.lock();
            scheduled.retain(|&(slot, key, index), duty| {
                if slot < now {
                    if !duty.started()
                        && let Some(deadline) = self.clock.start_of(slot.saturating_add(1u64))
                    {
                        duty.finish(DutyOutcome::Missed(deadline));
                    }
                    return false;
                }
                if slot.epoch(E::slots_per_epoch()) == epoch
                    && !duty.started()
                    && !response
                        .data
                        .iter()
                        .any(|d| d.slot == slot && d.pubkey == key && d.validator_index == index)
                {
                    duty.finish(DutyOutcome::Cancelled("other"));
                    return false;
                }
                true
            });
            for d in response.data.iter().filter(|d| {
                d.slot >= now && d.slot != self.spec.genesis_slot && keys.contains(&d.pubkey)
            }) {
                if let std::collections::hash_map::Entry::Vacant(entry) =
                    scheduled.entry((d.slot, d.pubkey, d.validator_index))
                    && let Some(duty) = Duty::schedule(
                        d.slot.as_u64(),
                        d.validator_index,
                        self.clock.start_of(d.slot),
                    )
                {
                    entry.insert(duty);
                }
            }
        }
        Ok(response)
    }

    async fn publish_preferences(&self, slot: Slot, keys: &[ValidatorPubkey]) {
        let Ok(mut pending) = self.preferences.try_lock() else {
            return;
        };
        pending.retain(|(proposal_slot, _, _), _| *proposal_slot >= slot);
        let current_epoch = slot.epoch(E::slots_per_epoch());
        for epoch in [current_epoch, current_epoch + 1] {
            if self.spec.izar_fork_epoch == Some(epoch) && epoch != 0 {
                continue;
            }
            let Ok(response) = self.proposer_duties(epoch, keys).await else {
                continue;
            };
            let dependent_root = response.dependent_root;
            for duty in response.data.into_iter().filter(|duty| duty.slot > slot) {
                let Some(pubkey) = duty
                    .pubkey
                    .as_xmss()
                    .filter(|_| self.can_sign(duty.pubkey, keys))
                else {
                    continue;
                };
                let Some(message) = self.store.izar_proposer_preferences(
                    *pubkey,
                    duty.validator_index,
                    duty.slot,
                    dependent_root,
                ) else {
                    continue;
                };
                let identity = (duty.slot, dependent_root, duty.pubkey);
                let preference = match pending.entry(identity) {
                    std::collections::hash_map::Entry::Occupied(entry) => entry.into_mut(),
                    std::collections::hash_map::Entry::Vacant(entry) => {
                        let signed = match self
                            .store
                            .sign_izar_proposer_preferences(*pubkey, message)
                        {
                            Ok(signed) => signed,
                            Err(error) => {
                                error!(slot = %duty.slot, ?error, "Unable to sign Izar proposer preferences");
                                continue;
                            }
                        };
                        entry.insert(PendingPreference {
                            signed,
                            published: false,
                        })
                    }
                };
                if preference.published {
                    continue;
                }
                let signed = &preference.signed;
                match self
                    .beacon_nodes
                    .first_success(|node| async move {
                        node.post_validator_izar_preferences(std::slice::from_ref(signed))
                            .await
                    })
                    .await
                {
                    Ok(()) => preference.published = true,
                    Err(error) => {
                        debug!(slot = %duty.slot, %error, "Izar proposer preferences pending")
                    }
                }
            }
        }
    }

    async fn validator_indices(
        &self,
        slot: Slot,
        keys: &[ValidatorPubkey],
    ) -> Result<Vec<u64>, String> {
        // Izar consumes a different validator registry from Heze. Re-resolve these indices from
        // the selected node, including after a branch change in the fork epoch.
        let keys = keys.to_vec();
        let fork_slot = self
            .spec
            .izar_fork_epoch
            .filter(|epoch| slot.epoch(E::slots_per_epoch()) == *epoch)
            .map(|epoch| epoch.start_slot(E::slots_per_epoch()));
        let indices = self
            .beacon_nodes
            .first_success(|node| {
                let keys = keys.clone();
                async move {
                    let ids: Vec<_> = keys.iter().copied().map(ValidatorId::from).collect();
                    let mut response = node
                        .post_beacon_states_validators(StateId::Head, Some(ids.clone()), None)
                        .await
                        .map_err(|error| format!("{error:?}"))?;
                    if let Some(fork_slot) = fork_slot
                        && response.as_ref().is_none_or(|r| r.data.is_empty())
                    {
                        response = node
                            .post_beacon_states_validators(
                                StateId::Slot(fork_slot),
                                Some(ids),
                                None,
                            )
                            .await
                            .map_err(|error| format!("{error:?}"))?;
                    }
                    let Some(response) = response else {
                        return Ok::<_, String>(HashMap::new());
                    };
                    if response.execution_optimistic == Some(true) {
                        return Err("validator registry is execution optimistic".into());
                    }
                    Ok(response
                        .data
                        .into_iter()
                        .map(|entry| (entry.validator.to_ref().pubkey(), entry.index))
                        .filter(|(key, _)| keys.contains(key))
                        .collect::<HashMap<_, _>>())
                }
            })
            .await
            .map_err(|error| error.to_string())?;
        let safe = indices
            .iter()
            .filter_map(|(&key, &index)| self.can_sign(key, &keys).then_some(index))
            .collect();
        *self.indices.write() = indices;
        Ok(safe)
    }

    async fn wait_for_slot_offset(&self, slot: Slot, offset: Duration) -> bool {
        let Some(start) = self.clock.start_of(slot) else {
            return false;
        };
        let Some(now) = self.clock.now_duration() else {
            return false;
        };
        tokio::time::sleep((start + offset).saturating_sub(now)).await;
        self.clock.now() == Some(slot)
    }

    async fn propose(&self, slot: Slot, keys: &[ValidatorPubkey]) -> Result<(), String> {
        if slot == self.spec.genesis_slot {
            return Ok(());
        }
        let epoch = slot.epoch(E::slots_per_epoch());
        let response = self.proposer_duties(epoch, keys).await?;
        let Some(duty) = response.data.into_iter().find(|duty| duty.slot == slot) else {
            return Ok(());
        };
        let Some(pubkey) = duty
            .pubkey
            .as_xmss()
            .filter(|_| self.can_sign(duty.pubkey, keys))
        else {
            return Ok(());
        };
        let observation = if eth_telemetry::orbit_global().is_some() {
            self.scheduled
                .lock()
                .get(&(slot, duty.pubkey, duty.validator_index))
                .cloned()
        } else {
            None
        };
        let observation = observation.as_deref();
        if let Some(duty) = observation {
            duty.start();
        }
        let proof = self
            .store
            .prove_izar_randao(*pubkey, slot)
            .inspect_err(|_| {
                if let Some(duty) = observation {
                    duty.finish(DutyOutcome::Failed("signing"));
                }
            })
            .map_err(|error| format!("{error:?}"))?;
        let preparation = self
            .store
            .izar_proposer_preferences(*pubkey, duty.validator_index, slot, response.dependent_root)
            .map(|preferences| ProposerPreparationData {
                validator_index: duty.validator_index,
                fee_recipient: preferences.fee_recipient,
            });
        let graffiti = self.store.izar_graffiti(*pubkey).or(self.graffiti);
        let graffiti_policy = self.graffiti_policy;
        let (builder_config, direct_builders) = self
            .configured_builders
            .p2p_builder_config(duty.pubkey, self.store.izar_builder_boost_factor(*pubkey));
        // The builder API requires a BLS signature from the proposer named in the request path.
        // An Izar duty identifies an XMSS proposer and has no compatible request auth format.
        if direct_builders > 0 {
            warn!(
                %slot,
                %pubkey,
                direct_builders,
                "Skipping direct builders for Izar proposal because builder request auth requires BLS"
            );
        }
        let builder_config = &builder_config;
        let (production, metadata) = self
            .proposer_nodes
            .request_proposers_last(|node| {
                let proof = proof.clone();
                let preparation = preparation.clone();
                async move {
                    if let Some(preparation) = preparation
                        && let Err(error) = node
                            .post_validator_prepare_beacon_proposer(&[preparation])
                            .await
                    {
                        debug!(%slot, ?error, "Izar proposer preparation failed");
                    }
                    if let Some(duty) = observation {
                        duty.requested();
                    }
                    let result = node
                        .post_validator_blocks_izar::<E>(
                            slot,
                            &proof,
                            builder_config,
                            graffiti.as_ref(),
                            graffiti_policy,
                        )
                        .await
                        .map_err(|error| format!("{error:?}"))?;
                    validate_proposal(&result.0, slot, duty.validator_index)?;
                    Ok::<_, String>(result)
                }
            })
            .await
            .inspect_err(|_| {
                if let Some(duty) = observation {
                    duty.finish(DutyOutcome::Failed("construction"));
                }
            })
            .map_err(|error| error.to_string())?;
        if self.clock.now() != Some(slot) {
            if let (Some(duty), Some(deadline)) =
                (observation, self.clock.start_of(slot.saturating_add(1u64)))
            {
                duty.finish(DutyOutcome::Missed(deadline));
            }
            return Err("proposal slot elapsed during block production".into());
        }

        let (block, envelope) = match production {
            ProduceBlockV4Response::BlockOnly(block) => (block, None),
            ProduceBlockV4Response::BlockAndEnvelope(contents) => (
                contents.block,
                Some((
                    contents.execution_payload_envelope,
                    contents.kzg_proofs,
                    contents.blobs,
                )),
            ),
        };
        let signed = self
            .store
            .sign_izar_proposal(*pubkey, block, slot)
            .inspect_err(|_| {
                if let Some(duty) = observation {
                    duty.finish(DutyOutcome::Failed("signing"));
                }
            })
            .map_err(|error| format!("{error:?}"))?;
        if let Some(duty) = observation {
            duty.signed_output_produced();
            if let Some((envelope, _, _)) = &envelope {
                duty.signed(format!("{:#x}", envelope.beacon_block_root()));
            }
        }
        let block = Arc::new(PublishBlockRequest::Block(Arc::new(signed)));
        self.proposer_nodes
            .request_proposers_first(|node| {
                let block = block.clone();
                let builder = metadata.builder_url.as_deref();
                async move {
                    if let Some(duty) = observation {
                        duty.submitted();
                    }
                    node.post_beacon_blocks_v2_ssz(&block, None, builder)
                        .await
                        .map(|_| ())
                }
            })
            .await
            .inspect_err(|_| {
                if let Some(duty) = observation {
                    duty.finish(DutyOutcome::Unresolved("interrupted"));
                }
            })
            .map_err(|error| error.to_string())?;
        if let Some(duty) = observation {
            // An HTTP acceptance cannot establish whole-object GossipSub publication in the BN.
            duty.finish(DutyOutcome::Unresolved("interrupted"));
        }

        if let Some((envelope, kzg_proofs, blobs)) = envelope {
            let signed_execution_payload_envelope = self
                .store
                .sign_izar_payload_envelope(*pubkey, envelope)
                .map_err(|error| format!("{error:?}"))?;
            let contents = Arc::new(SignedExecutionPayloadEnvelopeContents {
                signed_execution_payload_envelope,
                kzg_proofs,
                blobs,
            });
            self.proposer_nodes
                .request_proposers_first(|node| {
                    let contents = contents.clone();
                    async move {
                        node.post_beacon_execution_payload_envelope_contents_ssz(
                            &contents,
                            ForkName::Izar,
                            None,
                        )
                        .await
                    }
                })
                .await
                .map_err(|error| error.to_string())?;
        }
        info!(%slot, "Published Izar block");
        Ok(())
    }

    async fn attest(
        &self,
        slot: Slot,
        keys: &[ValidatorPubkey],
        indices: &[u64],
    ) -> Result<(), String> {
        if !self
            .wait_for_slot_offset(slot, self.spec.get_attestation_due::<E>(slot))
            .await
        {
            return Ok(());
        }
        let epoch = slot.epoch(E::slots_per_epoch());
        let (node, response) = self
            .beacon_nodes
            .first_success(|node| async move {
                let response = node
                    .post_validator_duties_attester_by_fork(epoch, indices)
                    .await
                    .map_err(|error| format!("{error:?}"))?;
                if response.execution_optimistic == Some(true) {
                    return Err("attester duties are execution optimistic".into());
                }
                Ok::<_, String>((node, response))
            })
            .await
            .map_err(|error| error.to_string())?;
        let mut singles = Vec::new();
        let mut data_by_committee = HashMap::<_, types::AttestationData>::new();
        for duty in response.data.into_iter().filter(|duty| duty.slot == slot) {
            let Some(pubkey) = duty
                .pubkey
                .as_xmss()
                .filter(|_| self.can_sign(duty.pubkey, keys))
            else {
                continue;
            };
            let data = match data_by_committee.get(&duty.committee_index) {
                Some(data) => data.clone(),
                None => {
                    let data = node
                        .get_validator_attestation_data_ssz(slot, duty.committee_index)
                        .await
                        .map_err(|error| format!("{error:?}"))?;
                    if !duty.match_attestation_data::<E>(&data, &self.spec) {
                        return Err("received attestation data for the wrong slot".into());
                    }
                    data_by_committee.insert(duty.committee_index, data.clone());
                    data
                }
            };
            match self.store.sign_izar_attestation(
                *pubkey,
                duty.validator_index,
                duty.committee_index,
                data,
            ) {
                Ok(single) => singles.push(single),
                Err(error) => {
                    error!(%slot, index = duty.validator_index, ?error, "Unable to sign Izar attestation")
                }
            }
        }
        if !singles.is_empty() {
            let signed = singles.as_slice();
            self.beacon_nodes
                .request(ApiTopic::Attestations, |node| async move {
                    node.post_beacon_pool_attestations_v2_izar(signed).await
                })
                .await
                .map_err(|error| error.to_string())?;
            info!(%slot, count = singles.len(), "Published Izar attestations");
        }
        Ok(())
    }

    async fn attest_payload(
        &self,
        slot: Slot,
        keys: &[ValidatorPubkey],
        indices: &[u64],
    ) -> Result<(), String> {
        if !self
            .wait_for_slot_offset(slot, self.spec.get_payload_attestation_due())
            .await
        {
            return Ok(());
        }
        let epoch = slot.epoch(E::slots_per_epoch());
        let (node, response) = self
            .beacon_nodes
            .first_success(|node: BeaconNodeHttpClient| async move {
                let response = node
                    .post_validator_duties_ptc_by_fork(epoch, indices)
                    .await
                    .map_err(|error| format!("{error:?}"))?;
                if response.execution_optimistic == Some(true) {
                    return Err("PTC duties are execution optimistic".into());
                }
                Ok::<_, String>((node, response))
            })
            .await
            .map_err(|error| error.to_string())?;
        let mut duties = response
            .data
            .into_iter()
            .filter(|duty| duty.slot == slot)
            .peekable();
        if duties.peek().is_none() {
            return Ok(());
        }
        let Some(datum) = node
            .get_validator_payload_attestation_data(slot)
            .await
            .map_err(|error| format!("{error:?}"))?
        else {
            return Ok(());
        };
        let data = datum.into_data();
        if data.slot != slot || self.clock.now() != Some(slot) {
            return Err("received payload attestation data for the wrong slot".into());
        }
        let mut messages = Vec::new();
        for duty in duties {
            let Some(pubkey) = duty
                .pubkey
                .as_xmss()
                .filter(|_| self.can_sign(duty.pubkey, keys))
            else {
                continue;
            };
            match self.store.sign_izar_payload_attestation(
                *pubkey,
                duty.validator_index,
                data.clone(),
            ) {
                Ok(message) => messages.push(message),
                Err(error) => {
                    error!(%slot, index = duty.validator_index, ?error, "Unable to sign Izar payload attestation")
                }
            }
        }
        if !messages.is_empty() {
            let signed = messages.as_slice();
            self.beacon_nodes
                .first_success(|node| async move {
                    node.post_beacon_pool_payload_attestations_izar(signed)
                        .await
                })
                .await
                .map_err(|error| error.to_string())?;
            info!(%slot, count = messages.len(), "Published Izar payload attestations");
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use eth2::types::BlockAndEnvelope;
    use types::{
        ExecutionPayloadEnvelope, ExecutionPayloadEnvelopeIzar, ExecutionRequestsIzar,
        MinimalEthSpec,
    };

    #[test]
    fn proposal_checks_self_built_contents_before_signing() {
        type E = MinimalEthSpec;
        let spec = ForkName::Izar.make_genesis_spec(E::default_spec());
        let mut block = BeaconBlock::<E>::empty(&spec);
        let BeaconBlock::Izar(izar) = &mut block else {
            panic!("expected Izar");
        };
        let requests = ExecutionRequestsIzar::<E>::default();
        let bid = &mut izar.body.signed_execution_payload_bid.message;
        bid.builder_index = BUILDER_INDEX_SELF_BUILD;
        bid.execution_requests_root = requests.tree_hash_root();
        let slot = block.slot();
        assert!(
            validate_proposal(&ProduceBlockV4Response::BlockOnly(block.clone()), slot, 0).is_err()
        );
        let envelope = ExecutionPayloadEnvelopeIzar {
            payload: Default::default(),
            execution_requests: requests,
            builder_index: BUILDER_INDEX_SELF_BUILD,
            beacon_block_root: block.canonical_root(),
            parent_beacon_block_root: block.parent_root(),
        };
        let mut contents = BlockAndEnvelope {
            block,
            execution_payload_envelope: ExecutionPayloadEnvelope::Izar(envelope),
            kzg_proofs: Default::default(),
            blobs: Default::default(),
        };
        let validate = |contents: &BlockAndEnvelope<E>| {
            validate_proposal(
                &ProduceBlockV4Response::BlockAndEnvelope(contents.clone()),
                slot,
                0,
            )
        };
        assert_eq!(validate(&contents), Ok(()));
        let ExecutionPayloadEnvelope::Izar(envelope) = &mut contents.execution_payload_envelope
        else {
            unreachable!()
        };
        envelope.beacon_block_root = Hash256::repeat_byte(1);
        assert!(validate(&contents).is_err());
        let BeaconBlock::Izar(block) = &mut contents.block else {
            unreachable!()
        };
        block
            .body
            .signed_execution_payload_bid
            .message
            .builder_index = 1;
        assert!(validate(&contents).is_err());
        assert_eq!(
            validate_proposal(&ProduceBlockV4Response::BlockOnly(contents.block), slot, 0),
            Ok(())
        );
    }
}
