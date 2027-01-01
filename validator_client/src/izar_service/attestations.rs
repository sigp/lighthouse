use super::{IzarService, blocking_sign};
use beacon_node_fallback::{
    ApiTopic, BeaconNodeFallback, beacon_head_monitor::head_event_or_deadline,
};
use eth2::{BeaconNodeHttpClient, types::AttesterData};
use futures::{Stream, StreamExt, stream};
use slot_clock::SlotClock;
use std::{collections::HashSet, sync::Arc, time::Duration};
use tokio::{
    sync::Semaphore,
    time::{Instant, timeout_at},
};
use tracing::{debug, error, info};
use types::{AttestationData, EthSpec, Hash256, Slot, ValidatorPubkey};

/// Both kinds of votes and overlapping slots share one limit on in-flight blocking work.
pub(super) struct VoteWorkers {
    count: usize,
    permits: Arc<Semaphore>,
}

impl VoteWorkers {
    pub(super) fn new(count: usize) -> Self {
        Self {
            count,
            permits: Arc::new(Semaphore::new(count)),
        }
    }

    fn sign<'a, D, V, F>(
        &'a self,
        slot: Slot,
        duties: impl Iterator<Item = (u64, D)> + Send + 'a,
        sign: F,
    ) -> impl Stream<Item = Vec<V>> + Send + 'a
    where
        D: Send + 'static,
        V: Send + 'static,
        F: Fn(u64, D) -> Result<V, lighthouse_validator_store::Error> + Clone + Send + 'static,
    {
        stream::iter(duties)
            .map(move |(index, duty)| {
                let permits = self.permits.clone();
                let sign = sign.clone();
                async move {
                    let permit = permits.acquire_owned().await.ok()?;
                    let result = blocking_sign(move || {
                        let _permit = permit;
                        sign(index, duty)
                    })
                    .await;
                    match result {
                        Ok(vote) => Some(vote),
                        Err(error) => {
                            error!(%slot, index, %error, "Unable to sign Izar vote");
                            None
                        }
                    }
                }
            })
            .buffer_unordered(self.count)
            .filter_map(std::future::ready)
            .ready_chunks(self.count)
    }
}

// A validator may lose doppelganger clearance while its vote is waiting for a worker.
fn check_voter(
    safety: Option<&doppelganger_service::DoppelgangerService<ValidatorPubkey>>,
    key: ValidatorPubkey,
) -> Result<(), lighthouse_validator_store::Error> {
    if safety.is_some_and(|service| !service.can_sign(key)) {
        return Err(lighthouse_validator_store::Error::Middleware(format!(
            "doppelganger protection is blocking Izar validator {key}"
        )));
    }
    Ok(())
}

async fn publish_vote_batches<V, F, Fut>(
    slot: Slot,
    batches: impl Stream<Item = Vec<V>>,
    publish: F,
) -> usize
where
    F: Fn(Vec<V>) -> Fut,
    Fut: Future<Output = Result<(), String>>,
{
    // Bound simultaneous HTTP requests. A slow POST or a cold key need not hold ready votes.
    batches
        .map(|batch| {
            let count = batch.len();
            let request = publish(batch);
            async move {
                match request.await {
                    Ok(()) => count,
                    Err(error) => {
                        error!(%slot, count, %error, "Unable to publish Izar votes");
                        0
                    }
                }
            }
        })
        .buffer_unordered(4)
        .fold(0, |published, count| std::future::ready(published + count))
        .await
}

async fn attestation_inputs<E: EthSpec>(
    node: BeaconNodeHttpClient,
    slot: Slot,
    indices: &[u64],
    expected_root: Option<Hash256>,
) -> Result<Option<(Vec<AttesterData<ValidatorPubkey>>, AttestationData)>, String> {
    let epoch = slot.epoch(E::slots_per_epoch());
    let response = node
        .post_validator_duties_attester_by_fork(epoch, indices)
        .await
        .map_err(|error| format!("{error:?}"))?;
    if response.execution_optimistic == Some(true) {
        return Err("attester duties are execution optimistic".into());
    }
    let duties: Vec<_> = response
        .data
        .into_iter()
        .filter(|duty| duty.slot == slot)
        .collect();
    if duties.is_empty() {
        return Ok(None);
    }

    // Post-Electra every committee signs the same datum. The committee index is on the single.
    let data = node
        .get_validator_attestation_data_ssz(slot, 0)
        .await
        .map_err(|error| format!("{error:?}"))?;
    if data.slot != slot || data.target.epoch != epoch {
        return Err("attestation data does not match the requested slot and epoch".into());
    }
    if expected_root.is_some_and(|root| root != data.beacon_block_root) {
        return Err("attestation data does not match the head event".into());
    }
    Ok(Some((duties, data)))
}

async fn attestation_inputs_at_head_or_deadline<E: EthSpec, T: SlotClock>(
    nodes: &BeaconNodeFallback<T>,
    clock: &T,
    slot: Slot,
    indices: &[u64],
    offset: Duration,
) -> Result<Option<(Vec<AttesterData<ValidatorPubkey>>, AttestationData)>, String> {
    let Some(now) = clock.now_duration() else {
        return Ok(None);
    };
    let Some(due) = clock
        .start_of(slot)
        .and_then(|start| start.checked_add(offset))
    else {
        return Ok(None);
    };
    if clock.slot_of(now) != Some(slot) {
        return Ok(None);
    }
    let deadline = Instant::now() + due.saturating_sub(now);
    // Subscribe first so a head arriving during the cache lookup is also observed.
    let mut heads = nodes.subscribe_to_head_events();
    let early = async {
        let event = match nodes.cached_head_at_slot(slot).await {
            Some(head) => head,
            None => {
                head_event_or_deadline(
                    &mut heads,
                    clock,
                    deadline.saturating_duration_since(Instant::now()),
                )
                .await?
            }
        };
        if event.slot != slot {
            return None;
        }
        nodes
            .run_on_candidate_index(event.beacon_node_index, |node| {
                attestation_inputs::<E>(node, slot, indices, Some(event.beacon_block_root))
            })
            .await
            .inspect_err(|error| debug!(%slot, ?error, "Unable to attest on early Izar head"))
            .ok()
    };
    if Instant::now() < deadline
        && let Ok(Some(inputs)) = timeout_at(deadline, early).await
    {
        Ok(inputs)
    } else {
        tokio::time::sleep_until(deadline).await;
        if clock.now() != Some(slot) {
            return Ok(None);
        }
        nodes
            .first_success(|node| attestation_inputs::<E>(node, slot, indices, None))
            .await
            .map_err(|error| error.to_string())
    }
}

impl<E: EthSpec> IzarService<E> {
    pub(super) async fn attest(
        &self,
        slot: Slot,
        keys: &HashSet<ValidatorPubkey>,
        indices: &[u64],
    ) -> Result<(), String> {
        let Some((duties, data)) = attestation_inputs_at_head_or_deadline::<E, _>(
            &self.beacon_nodes,
            &self.clock,
            slot,
            indices,
            self.spec.get_attestation_due::<E>(slot),
        )
        .await?
        else {
            return Ok(());
        };
        let votes = duties.into_iter().filter_map(|duty| {
            let key = duty
                .pubkey
                .as_xmss()
                .filter(|_| keys.contains(&duty.pubkey))?;
            Some((duty.validator_index, (*key, duty.committee_index)))
        });
        let store = self.store.clone();
        let safety = self.safety.clone();
        let batches = self
            .vote_workers
            .sign(slot, votes, move |index, (key, committee)| {
                check_voter(safety.as_deref(), ValidatorPubkey::Xmss(key))?;
                store.sign_izar_attestation(key, index, committee, data.clone())
            });
        let count = publish_vote_batches(slot, batches, |batch| async move {
            self.beacon_nodes
                .request(ApiTopic::Attestations, |node| {
                    let batch = &batch;
                    async move { node.post_beacon_pool_attestations_v2_izar(batch).await }
                })
                .await
                .map_err(|error| error.to_string())
        })
        .await;
        if count > 0 {
            info!(%slot, count, "Published Izar attestations");
        }
        Ok(())
    }

    pub(super) async fn attest_payload(
        &self,
        slot: Slot,
        keys: &HashSet<ValidatorPubkey>,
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
        let votes = duties.filter_map(|duty| {
            let key = duty
                .pubkey
                .as_xmss()
                .filter(|_| keys.contains(&duty.pubkey))?;
            Some((duty.validator_index, *key))
        });
        let store = self.store.clone();
        let safety = self.safety.clone();
        let batches = self.vote_workers.sign(slot, votes, move |index, key| {
            check_voter(safety.as_deref(), ValidatorPubkey::Xmss(key))?;
            store.sign_izar_payload_attestation(key, index, data.clone())
        });
        let count = publish_vote_batches(slot, batches, |batch| async move {
            self.beacon_nodes
                .first_success(|node| {
                    let batch = &batch;
                    async move { node.post_beacon_pool_payload_attestations_izar(batch).await }
                })
                .await
                .map_err(|error| error.to_string())
        })
        .await;
        if count > 0 {
            info!(%slot, count, "Published Izar payload attestations");
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests;
