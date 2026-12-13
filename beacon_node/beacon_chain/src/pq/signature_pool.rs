use super::{
    measurement::{Job, ns, proof_id},
    prover_scheduler::{Attempt, Window},
};
use crate::{BeaconChain, BeaconChainError, BeaconChainTypes, metrics};
use operation_pool::CompactIndexedAttestationPq;
use serde_json::json;
use slot_clock::SlotClock;
use ssz::ProgressiveBitList;
use state_processing::pq;
use std::{
    collections::{BTreeMap, BTreeSet},
    sync::Arc,
    time::Duration,
};
use tracing::debug;
use tree_hash::TreeHash;
use types::{
    AttestationData, AttestationPq, BeaconState, ChainSpec, EthSpec, Hash256, SingleAttestationPq,
    Slot, XmssSignature,
};

type Key = (Slot, Hash256, u64);

#[derive(Clone)]
pub(super) struct CommitteeInputs {
    data: AttestationData,
    committee_index: u64,
    committee_len: usize,
    signatures: BTreeMap<usize, (u64, XmssSignature, Duration)>,
}

#[derive(Default)]
pub(crate) struct SignaturePool {
    raw: BTreeMap<Key, Arc<CommitteeInputs>>,
    seen: BTreeSet<Key>,
}

impl SignaturePool {
    pub(crate) fn prune(&mut self, now: Slot) {
        self.raw.retain(|(slot, _, _), _| *slot >= now);
        self.seen.retain(|(slot, _, _)| *slot >= now);
    }

    pub(super) fn insert<E: EthSpec>(
        &mut self,
        now: Slot,
        received_at: Duration,
        attestation: &SingleAttestationPq,
        bits: &ProgressiveBitList,
    ) -> Option<usize> {
        self.prune(now);
        let slot = attestation.data.slot;
        let committee = attestation.committee_index;
        if slot < now || committee as usize >= E::max_committees_per_slot_pq() {
            return None;
        }
        let position = bits.iter().position(|bit| bit)?;
        let key = (slot, attestation.data.tree_hash_root(), committee);
        if !self.raw.contains_key(&key) {
            if self.seen.contains(&key) {
                return None;
            }
            let first_key = (slot, Hash256::ZERO, 0);
            let max_groups = 4;
            if self
                .seen
                .range(first_key..)
                .take_while(|(entry_slot, _, _)| *entry_slot == slot)
                .filter(|(_, _, index)| *index == committee)
                .take(max_groups)
                .count()
                == max_groups
            {
                return None;
            }
        }
        self.seen.insert(key);
        let inputs = self.raw.entry(key).or_insert_with(|| {
            Arc::new(CommitteeInputs {
                data: attestation.data.clone(),
                committee_index: committee,
                committee_len: bits.len(),
                signatures: BTreeMap::new(),
            })
        });
        if inputs.committee_len != bits.len() || inputs.signatures.contains_key(&position) {
            return None;
        }
        Arc::make_mut(inputs).signatures.insert(
            position,
            (
                attestation.attester_index,
                attestation.signature.clone(),
                received_at,
            ),
        );
        self.best(slot, committee)
            .map(|(_, inputs)| inputs.signatures.len())
    }

    pub(super) fn best(&self, slot: Slot, committee: u64) -> Option<(Key, &Arc<CommitteeInputs>)> {
        self.raw
            .range((slot, Hash256::ZERO, 0)..)
            .take_while(|((entry_slot, _, _), _)| *entry_slot == slot)
            .filter(|((_, _, index), _)| *index == committee)
            .max_by_key(|(_, inputs)| inputs.signatures.len())
            .map(|(key, inputs)| (*key, inputs))
    }

    // Keep collecting for later aggregator positions. Each job reads an immutable cutoff view.
    fn best_at(
        &self,
        slot: Slot,
        committee: u64,
        cutoff: Duration,
    ) -> Option<(Key, Arc<CommitteeInputs>)> {
        let (key, inputs) = self
            .raw
            .iter()
            .filter(|((entry_slot, _, index), _)| *entry_slot == slot && *index == committee)
            .max_by_key(|(_, inputs)| {
                inputs
                    .signatures
                    .values()
                    .filter(|(_, _, received)| *received <= cutoff)
                    .count()
            })?;
        let mut inputs = (**inputs).clone();
        inputs
            .signatures
            .retain(|_, (_, _, received)| *received <= cutoff);
        (!inputs.signatures.is_empty()).then(|| (*key, Arc::new(inputs)))
    }
}

impl<T: BeaconChainTypes> BeaconChain<T> {
    pub(crate) fn insert_pq_signature(
        &self,
        attestation: &SingleAttestationPq,
        bits: &ProgressiveBitList,
    ) {
        let Some(provers) = &self.pq_provers else {
            return;
        };
        let Some(now) = self.slot_clock.now_duration() else {
            return;
        };
        let Some(slot) = self.slot_clock.slot_of(now) else {
            return;
        };
        let vote_slot = attestation.data.slot;
        let committee = attestation.committee_index;
        let debug_window = self
            .config
            .pq_aggregate_all
            .then(|| {
                Some((
                    self.pq_committee_window(vote_slot)?,
                    self.pq_committee_publish_until(vote_slot)?,
                ))
            })
            .flatten();
        // Retain bounded current-slot inputs even before a local duty is discovered. A reorg
        // or delayed subscription can then use the correct pre-cutoff snapshot instead of
        // collecting after its cutoff. Only subscribed/verified gossip reaches this pool.
        // Raw inputs expire on the next slot; verified near-future gossip can also be
        // retained within the gossip clock disparity. Each committee has at most four
        // vote-data groups and one signature per validated position per group.
        let last_position = types::consts::pq::AGGREGATORS_PER_COMMITTEE.saturating_sub(1);
        let Some(last_window) = self.pq_committee_window_at(vote_slot, last_position) else {
            return;
        };
        if now >= last_window.start {
            return;
        }
        provers
            .scheduler
            .accept_committee_input(now, vote_slot, committee, debug_window);
        if let Some(priority) =
            self.pq_signatures
                .lock()
                .insert::<T::EthSpec>(slot, now, attestation, bits)
        {
            provers
                .scheduler
                .committee_changed(now, vote_slot, committee, priority);
        }
    }

    pub(super) fn pq_committee_window(
        &self,
        slot: Slot,
    ) -> Option<super::prover_scheduler::Window> {
        self.pq_committee_window_at(slot, 0)
    }

    pub(super) fn pq_committee_window_at(&self, slot: Slot, position: u64) -> Option<Window> {
        let start = self.slot_clock.start_of(slot)?;
        Some(Window {
            start: start.saturating_add(self.spec.get_pq_aggregation_cutoff(position)),
            end: start.saturating_add(self.spec.get_pq_aggregate_due(position)),
        })
    }

    pub(super) fn pq_committee_publish_until(&self, slot: Slot) -> Option<Duration> {
        self.slot_clock
            .start_of(slot)?
            .checked_add(self.spec.get_pq_aggregate_publication_deadline())
    }

    pub fn pq_aggregate(
        &self,
        slot: Slot,
        data_root: Hash256,
        committee: u64,
        position: u64,
        validator_index: Option<u64>,
    ) -> Option<Arc<CompactIndexedAttestationPq<T::EthSpec>>> {
        self.pq_provers.as_ref()?.scheduler.committee_result(
            || self.slot_clock.now_duration(),
            (slot, committee, position),
            data_root,
            validator_index,
        )
    }

    pub async fn wait_for_pq_aggregate(
        &self,
        slot: Slot,
        data_root: Hash256,
        committee: u64,
        position: u64,
        validator_index: Option<u64>,
    ) {
        if let Some(provers) = &self.pq_provers {
            provers
                .scheduler
                .wait_for_committee_result(
                    || self.slot_clock.now_duration(),
                    (slot, committee, position),
                    data_root,
                    validator_index,
                )
                .await;
        }
    }

    pub(super) fn prove_pq_committee(
        &self,
        job: Attempt,
        slot: Slot,
        committee: u64,
        position: u64,
        trace: &Job<T::EthSpec>,
    ) -> Result<(), BeaconChainError> {
        let Some(provers) = &self.pq_provers else {
            return Ok(());
        };
        let input = if job.experiment().is_some() {
            self.pq_measurement
                .committee_input(job, slot, committee)
                .map(|input| (None, input))
        } else {
            self.pq_signatures
                .lock()
                .best_at(slot, committee, job.cutoff())
                .map(|(key, inputs)| (Some(key), inputs))
        };
        if job.experiment().is_none()
            && let Some(recorder) = pq_measurement::global()
        {
            let collected = recorder.point();
            let signers = input
                .as_ref()
                .map_or(0, |(_, input)| input.signatures.len());
            pq_measurement::duty::details(
                &pq_measurement::duty::committee_key(slot.as_u64(), committee, position),
                json!({
                    "collection_closed":collected,"available_signers":signers,"selected_signers":signers
                }),
            );
        }
        let Some((key, input)) = input else {
            if job.experiment().is_none() {
                pq_measurement::duty::complete(
                    &pq_measurement::duty::committee_key(slot.as_u64(), committee, position),
                    "no_inputs",
                    "no_inputs",
                    None,
                );
            }
            trace.emit(
                "job_outcome",
                "no_inputs",
                self.slot_clock.now_duration().unwrap_or_default(),
                || json!({}),
            );
            provers.scheduler.skip(job);
            return Ok(());
        };
        let mut state = self.head_beacon_state_cloned();
        state.build_all_committee_caches(&self.spec)?;
        let (attestation, indices, statement, signatures) = input.prepare(&state, &self.spec)?;
        let Some(now) = self.slot_clock.now_duration() else {
            return Ok(());
        };
        // Several local aggregators may have identical cutoff inputs. Reuse our own
        // completed proof, while keeping each position's independent broadcast time.
        let data_root = key.map(|(_, root, _)| root);
        // Only advertise accepted scheduler inputs. The immutable ordered committee
        // and signer mask come from exactly the state used by prepare() above.
        let prepared_for_wap = || {
            if super::covering_enabled::<T::EthSpec>(&self.spec)
                && data_root.is_some()
                && let Ok(members) = state.get_beacon_committee(slot, committee)
            {
                provers.scheduler.prepared_for_wap(
                    job,
                    &attestation,
                    super::assignment_hash(members.committee),
                );
            }
        };
        if let Some(data_root) = data_root
            && provers.scheduler.reuse_committee_result(
                now,
                job,
                data_root,
                &attestation,
                &statement,
            )
        {
            prepared_for_wap();
            trace.emit(
                "candidate_ready",
                "reused",
                now,
                || json!({"committee": committee, "aggregator_position": position}),
            );
            return Ok(());
        }
        let Some(active) =
            provers
                .scheduler
                .start_committee(|| self.slot_clock.now_duration(), job, data_root)
        else {
            return Ok(());
        };
        prepared_for_wap();
        trace.emit("experiment_selected", "selected", now, || {
            use tree_hash::TreeHash;
            json!({
                "committee": committee, "aggregator_position": position, "signature_count": signatures.len(),
                "committee_size": input.committee_len,
                "unique_claims": statement.pubkeys.len(),
                "vote_data_root": input.data.tree_hash_root(),
            })
        });
        let _timer = metrics::start_timer(&metrics::PQ_PROVE_SECONDS);
        metrics::observe(&metrics::PQ_PROVE_SIGNERS, signatures.len() as f64);
        let common = pq_measurement::global().and_then(|_| {
            self.common_committee_plan(
                job,
                slot,
                committee,
                position,
                input.committee_len,
                state.get_committee_count_at_slot(slot).ok()? as u64,
                signatures.len(),
            )
        });
        let proof = active
            .run_observed(
                trace,
                job.experiment(),
                || self.slot_clock.now_duration(),
                || {
                    provers
                        .aggregate
                        .prove(std::slice::from_ref(&statement), &[signatures])
                },
            )
            .map_err(BeaconChainError::PqProverError)?;
        metrics::observe(&metrics::PQ_PROOF_BYTES, proof.len() as f64);
        let Some(now) = self.slot_clock.now_duration() else {
            return Ok(());
        };
        let discard = |now| {
            let deadline = if job.experiment().is_some() {
                self.pq_committee_window_at(slot, position)
                    .map(|window| window.end)
            } else {
                self.pq_committee_publish_until(slot)
            };
            if let Some(common) = &common {
                let expired = deadline.is_some_and(|deadline| now >= deadline);
                common.discard(
                    if expired {
                        "discarded_late"
                    } else {
                        "cancelled"
                    },
                    if expired { "deadline" } else { "reorg" },
                );
            }
            metrics::inc_counter(&metrics::PQ_PROOF_DEADLINE_MISSES);
            debug!(%slot, committee, "Discarded an expired or reassigned PQ committee proof");
            trace.emit("job_outcome", "expired_or_reassigned", now, || json!({}));
        };
        if !provers.scheduler.committee_result_is_current(now, job) {
            discard(now);
            return Ok(());
        }
        if let Some(experiment) = job.experiment() {
            let verify_start = std::time::Instant::now();
            let valid = provers
                .aggregate
                .verify(std::slice::from_ref(&statement), &proof)
                .inspect_err(|_| {
                    if let Some(common) = &common {
                        common.discard("failed", "backend_error");
                    }
                })
                .map_err(BeaconChainError::PqProverError)?;
            let verification = verify_start.elapsed();
            trace.latency("verification", verification);
            let verified_at = self.slot_clock.now_duration().unwrap_or(now);
            if !valid
                || !provers
                    .scheduler
                    .committee_result_is_current(verified_at, job)
            {
                if let Some(common) = &common {
                    if !valid {
                        common.discard("failed", "invalid");
                    } else {
                        common.discard("cancelled", "other");
                    }
                }
                trace.emit(
                    "job_outcome",
                    if valid {
                        "expired_or_reassigned"
                    } else {
                        "invalid_proof"
                    },
                    verified_at,
                    || json!({}),
                );
                return Ok(());
            }
            self.pq_measurement
                .committee_completed(slot, committee, experiment);
            if let Some(common) = &common {
                common.ready("committee");
            }
            trace.emit("candidate_ready", "ready", verified_at, || {
                json!({
                    "committee": committee, "private": true, "claims": statement.pubkeys.len(),
                    "verification_duration_ns": ns(verification),
                    "proof_id": proof_id(proof.as_bytes()),
                })
            });
            return Ok(());
        }
        let aggregate = Arc::new(CompactIndexedAttestationPq {
            attestation,
            attesting_indices: indices,
            statement,
            proof: proof.into_bytes().try_into().inspect_err(|_| {
                if let Some(common) = &common {
                    common.discard("failed", "invalid");
                }
            })?,
        });
        let mut pool_changed = false;
        let installed = provers.scheduler.save_committee_result(
            || self.slot_clock.now_duration(),
            job,
            Arc::clone(&aggregate),
            |now| {
                // Keep the scheduler lock ahead of the operation pool while installing. No
                // operation pool guard is held when notifying the scheduler below.
                let current_epoch = self
                    .slot_clock
                    .slot_of(now)
                    .unwrap_or(slot)
                    .epoch(T::EthSpec::slots_per_epoch());
                pool_changed = self
                    .op_pool
                    .insert_pq_attestation(current_epoch, Arc::clone(&aggregate));
                if let Some(common) = &common
                    && let Some(operation) = common.ready("committee")
                {
                    pq_measurement::duty::remember_result(&aggregate.proof, operation);
                }
            },
        );
        if !installed {
            discard(self.slot_clock.now_duration().unwrap_or(now));
            return Ok(());
        }
        if pool_changed {
            provers.scheduler.aggregate_changed();
        }
        let publication_id = trace.detailed().then(|| proof_id(&aggregate.proof));
        trace.emit(
            "candidate_ready",
            "ready",
            self.slot_clock.now_duration().unwrap_or(now),
            || {
                json!({
                    "committee": committee, "proof_id": publication_id,
                    "verification_policy": "backend_claims",
                })
            },
        );
        Ok(())
    }
}

impl CommitteeInputs {
    #[cfg(test)]
    pub(super) fn signature_count(&self) -> usize {
        self.signatures.len()
    }

    fn prepare<E: EthSpec>(
        &self,
        state: &BeaconState<E>,
        spec: &ChainSpec,
    ) -> Result<
        (
            AttestationPq<E>,
            Vec<u64>,
            pq_prover::Statement,
            Vec<XmssSignature>,
        ),
        BeaconChainError,
    > {
        let committee = state.get_beacon_committee(self.data.slot, self.committee_index)?;
        if committee.committee.len() != self.committee_len {
            return Err(types::BeaconStateError::InvalidBitfield.into());
        }
        let mut aggregation_bits = ProgressiveBitList::with_capacity(self.committee_len);
        let mut committee_bits = types::CommitteeBitsPq::<E>::default();
        committee_bits.set(self.committee_index as usize, true)?;
        let mut indices = Vec::new();
        let mut signatures = Vec::new();
        for (&position, (index, signature, _)) in &self.signatures {
            if committee.committee.get(position).copied() == Some(*index as usize) {
                aggregation_bits.set(position, true)?;
                indices.push(*index);
                signatures.push(signature.clone());
            }
        }
        if signatures.is_empty() {
            return Err(types::BeaconStateError::EmptyCommittee.into());
        }
        let statement = pq::attestation_statement(state, &self.data, &indices, spec)?;
        Ok((
            AttestationPq {
                aggregation_bits,
                committee_bits,
                data: self.data.clone(),
            },
            indices,
            statement,
            signatures,
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use types::{Checkpoint, Spec};

    fn attestation(slot: Slot, index: u64, root: Hash256) -> SingleAttestationPq {
        SingleAttestationPq {
            committee_index: 0,
            attester_index: index,
            data: AttestationData {
                slot,
                index: 0,
                beacon_block_root: root,
                source: Checkpoint::default(),
                target: Checkpoint::default(),
            },
            signature: XmssSignature::empty(),
        }
    }

    #[test]
    fn staggered_cutoffs_keep_late_signatures_for_later_positions() {
        let mut pool = SignaturePool::default();
        let slot = Slot::new(3);
        let mut bits = ProgressiveBitList::with_capacity(2);
        bits.set(0, true).unwrap();
        let first = attestation(slot, 123, Hash256::ZERO);
        assert_eq!(
            pool.insert::<Spec>(slot, Duration::from_secs(4), &first, &bits),
            Some(1)
        );
        assert_eq!(
            pool.insert::<Spec>(slot, Duration::from_secs(4), &first, &bits),
            None
        );
        let early = pool.best_at(slot, 0, Duration::from_secs(5)).unwrap().1;
        bits.set(0, false).unwrap();
        bits.set(1, true).unwrap();
        let late = attestation(slot, 124, Hash256::ZERO);
        assert_eq!(
            pool.insert::<Spec>(slot, Duration::from_secs(6), &late, &bits),
            Some(2)
        );
        assert_eq!(early.signatures.len(), 1);
        assert_eq!(
            pool.best_at(slot, 0, Duration::from_secs(5))
                .unwrap()
                .1
                .signatures
                .len(),
            1
        );
        assert_eq!(
            pool.best_at(slot, 0, Duration::from_secs(6))
                .unwrap()
                .1
                .signatures
                .len(),
            2
        );
    }

    #[test]
    fn late_and_reassigned_duties_use_only_their_cutoff_inputs() {
        use crate::pq::prover_scheduler::{ProverScheduler, Window};
        let mut pool = SignaturePool::default();
        let scheduler = Arc::new(ProverScheduler::<Spec>::default());
        let slot = Slot::new(3);
        let mut bits = ProgressiveBitList::with_capacity(2);
        bits.set(0, true).unwrap();
        pool.insert::<Spec>(
            slot,
            Duration::from_millis(40_000),
            &attestation(slot, 0, Hash256::ZERO),
            &bits,
        );
        bits.set(0, false).unwrap();
        bits.set(1, true).unwrap();
        pool.insert::<Spec>(
            slot,
            Duration::from_millis(41_200),
            &attestation(slot, 1, Hash256::ZERO),
            &bits,
        );
        // Position zero is first learned after its cutoff, but has pre-cutoff inputs.
        scheduler.replace(
            Duration::from_millis(41_300),
            BTreeMap::from([(
                (slot, 0, 0),
                (
                    Window {
                        start: Duration::from_millis(40_800),
                        end: Duration::from_millis(43_200),
                    },
                    Duration::from_millis(57_000),
                    0,
                ),
            )]),
            BTreeMap::new(),
            0,
        );
        let old = scheduler.next(Duration::from_millis(41_300)).unwrap();
        assert_eq!(
            pool.best_at(slot, 0, old.cutoff())
                .unwrap()
                .1
                .signatures
                .len(),
            1
        );
        // A new head assigns position one. Its later cutoff admits the second signature.
        scheduler.head_changed(None);
        scheduler.replace(
            Duration::from_millis(41_500),
            BTreeMap::from([(
                (slot, 0, 1),
                (
                    Window {
                        start: Duration::from_millis(41_400),
                        end: Duration::from_millis(43_800),
                    },
                    Duration::from_millis(57_000),
                    0,
                ),
            )]),
            BTreeMap::new(),
            1,
        );
        assert!(
            scheduler
                .start(Duration::from_millis(41_500), old)
                .is_none()
        );
        let new = scheduler.next(Duration::from_millis(41_500)).unwrap();
        assert_eq!(
            pool.best_at(slot, 0, new.cutoff())
                .unwrap()
                .1
                .signatures
                .len(),
            2
        );
        pool.prune(slot + 1);
        assert!(pool.best_at(slot, 0, new.cutoff()).is_none());
    }

    // The reference prover computes a real XMSS proof. Only its return time is controlled.
    #[cfg(all(feature = "spec-minimal", not(debug_assertions)))]
    #[tokio::test]
    async fn committee_publication_accepts_authenticated_previous_slot_proof() {
        use crate::test_utils::{BeaconChainHarness, EphemeralHarnessType};
        use pq_prover::{Error, Proof, ProverBackend, ReferenceBackend, Statement};
        use slot_clock::ManualSlotClock;
        use types::{
            AggregateAndProof, AggregateAndProofPq, Attestation, Domain, ForkName, MinimalEthSpec,
            SignedAggregateAndProof, SignedAggregateAndProofPq, SignedRoot,
        };

        struct DelayAfterProof {
            clock: ManualSlotClock,
            ready_at: Duration,
        }
        impl ProverBackend for DelayAfterProof {
            fn name(&self) -> &'static str {
                ReferenceBackend.name()
            }
            fn prove(
                &self,
                claims: &[Statement],
                signatures: &[Vec<XmssSignature>],
            ) -> Result<Proof, Error> {
                let result = ReferenceBackend.prove(claims, signatures);
                self.clock.set_current_time(self.ready_at);
                result
            }
            fn merge(&self, children: &[(Vec<Statement>, Proof)]) -> Result<Proof, Error> {
                ReferenceBackend.merge(children)
            }
            fn verify(&self, claims: &[Statement], proof: &Proof) -> Result<bool, Error> {
                ReferenceBackend.verify(claims, proof)
            }
        }

        type E = MinimalEthSpec;
        let spec = Arc::new(ForkName::Pq.make_genesis_spec(E::default_spec()));
        let mut harness = BeaconChainHarness::<EphemeralHarnessType<E>>::builder(E::default())
            .spec(Arc::clone(&spec))
            .deterministic_keypairs((2 * E::slots_per_epoch()) as usize)
            .fresh_ephemeral_store()
            .mock_execution_layer()
            .build();
        let slot = Slot::new(0);
        let ready_at =
            harness.chain.slot_clock.start_of(slot + 1).unwrap() + Duration::from_millis(100);
        let clock = harness.chain.slot_clock.clone();
        Arc::get_mut(&mut harness.chain)
            .unwrap()
            .pq_provers
            .as_mut()
            .unwrap()
            .aggregate = Arc::new(DelayAfterProof { clock, ready_at });

        let chain = &harness.chain;
        let state = harness.get_current_state();
        let committee = state.get_beacon_committee(slot, 0).unwrap();
        let aggregator = |position| {
            committee
                .committee
                .iter()
                .copied()
                .find(|index| {
                    pq::aggregator_position(&state, slot, 0, *index as u64).unwrap()
                        == Some(position)
                })
                .unwrap()
        };
        let validator = aggregator(0);
        let covering_validator = aggregator(1);
        assert_ne!(validator, covering_validator);
        let Attestation::Pq(attestation) = chain.produce_unaggregated_attestation(slot, 0).unwrap()
        else {
            panic!("expected PQ aggregate data");
        };
        let index = committee.committee[0];
        let statement =
            pq::attestation_statement(&state, &attestation.data, &[index as u64], &spec).unwrap();
        let single = SingleAttestationPq {
            committee_index: 0,
            attester_index: index as u64,
            data: attestation.data,
            signature: harness.sign_pq_test_message(
                index,
                statement.leaf_index,
                Hash256::from(statement.message),
            ),
        };
        let mut bits = attestation.aggregation_bits;
        bits.set(0, true).unwrap();
        let scheduler = &chain.pq_provers.as_ref().unwrap().scheduler;
        let window = chain.pq_committee_window_at(slot, 0).unwrap();
        let deadline = chain.pq_committee_publish_until(slot).unwrap();
        let collected_at = window.start - Duration::from_millis(1);
        scheduler.replace(
            collected_at,
            BTreeMap::from([((slot, 0, 0), (window, deadline, validator as u64))]),
            BTreeMap::new(),
            scheduler.head_revision(),
        );
        chain.slot_clock.set_current_time(collected_at);
        chain.insert_pq_signature(&single, &bits);
        chain.slot_clock.set_current_time(window.start);
        let job = scheduler.next(window.start).unwrap();
        let trace = chain.pq_measurement.job(job, window.start);
        chain.prove_pq_committee(job, slot, 0, 0, &trace).unwrap();

        assert_eq!(chain.slot_clock.now_duration(), Some(ready_at));
        let root = single.data.tree_hash_root();
        let result = chain
            .pq_aggregate(slot, root, 0, 0, Some(validator as u64))
            .unwrap();
        assert!(Arc::ptr_eq(
            &result,
            &chain
                .pq_aggregate(slot, root, 0, 0, Some(validator as u64))
                .unwrap()
        ));
        assert!(
            chain
                .pq_aggregate(slot, root, 0, 1, Some(validator as u64))
                .is_none()
        );
        let domain = spec.get_domain(
            state.current_epoch(),
            Domain::AggregateAndProof,
            &state.fork(),
            state.genesis_validators_root(),
        );
        let leaf = pq::slot_leaf_index(slot, pq::LEAF_OFFSET_AGGREGATE_AND_PROOF).unwrap();
        let sign = |aggregator_index| {
            let message = AggregateAndProof::Pq(AggregateAndProofPq {
                aggregator_index: aggregator_index as u64,
                aggregate: result.attestation.clone(),
                proof: result.proof.clone(),
            });
            let signature =
                harness.sign_pq_test_message(aggregator_index, leaf, message.signing_root(domain));
            let AggregateAndProof::Pq(message) = message else {
                unreachable!()
            };
            SignedAggregateAndProof::Pq(SignedAggregateAndProofPq { message, signature })
        };
        let covering = sign(covering_validator);
        let verified = chain
            .verify_aggregated_attestation_for_gossip(&covering)
            .unwrap();
        chain.add_to_block_inclusion_pool(verified).unwrap();
        assert_eq!(chain.op_pool.pq_attestation_candidates(slot).len(), 1);
        // The late local result has a different, eligible aggregator identity. The
        // covering proof must stop it before publication independently of duplicate identity.
        assert!(matches!(
            chain.verify_aggregated_attestation_for_gossip(&sign(validator)),
            Err(crate::attestation_verification::Error::AttestationSupersetKnown(_))
        ));
        chain.slot_clock.set_current_time(deadline);
        assert!(
            chain
                .pq_aggregate(slot, root, 0, 0, Some(validator as u64))
                .is_none()
        );
    }

    #[test]
    fn raw_signatures_bound_distinct_data_per_slot() {
        let mut pool = SignaturePool::default();
        let slot = Slot::new(3);
        let mut bits = ProgressiveBitList::with_capacity(1);
        bits.set(0, true).unwrap();
        let capacity = 4;
        for root in 0..=capacity {
            let hash = Hash256::with_last_byte(root as u8);
            pool.insert::<Spec>(
                slot,
                Duration::ZERO,
                &attestation(slot, root as u64, hash),
                &bits,
            );
        }
        assert_eq!(pool.raw.len(), capacity);
        pool.prune(slot + 3);
        assert!(pool.raw.is_empty());
    }
}
