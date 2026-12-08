use super::{CHILDREN, Point, intake::Candidate};
use pq_prover::{Proof, ProverBackend};
use serde::Serialize;
use std::{
    collections::HashSet,
    time::{Duration, Instant},
};
use typenum::Unsigned;
use types::{EthSpec, Hash256, Slot};

#[derive(Serialize)]
struct Input {
    id: u64,
    vote_slot: Slot,
    committee: u64,
    beacon_block_root: Hash256,
    attestation_data_index: u64,
    message: Hash256,
    leaf_index: u64,
    proof_bytes: usize,
    committee_members: usize,
    signers: usize,
    observed: Point,
}

#[derive(Serialize)]
struct Workload {
    class: &'static str,
    raw_signatures: usize,
    input_claim_occurrences: usize,
    unique_claims: usize,
    distinct_signing_roots: usize,
    distinct_validator_indices: usize,
    distinct_pubkeys: usize,
    distinct_leaves: usize,
    total_committee_members: usize,
    input_proof_bytes: usize,
}

#[derive(Serialize)]
pub(super) struct Outcome {
    pub outcome: &'static str,
    pub worker_started: Point,
    first_input_observed: Option<Point>,
    last_input_observed: Option<Point>,
    merge_started: Option<Point>,
    merge_returned: Option<Point>,
    verify_started: Option<Point>,
    verify_returned: Option<Point>,
    verifier_result: Option<bool>,
    output_proof_bytes: Option<usize>,
    output_fits_attestation_proof: Option<bool>,
    error: Option<String>,
    inputs: Vec<Input>,
    workload: Workload,
    #[serde(skip)]
    pub elapsed: Duration,
}

impl Outcome {
    pub fn success(&self) -> bool {
        self.outcome == "success"
    }
}

pub(super) fn merge<E: EthSpec>(
    backend: &dyn ProverBackend,
    selection: Vec<(u64, Candidate<E>)>,
    committees_per_slot: u64,
    origin: Instant,
) -> Outcome {
    let start = Instant::now();
    let worker_started = Point::now(origin);
    let inputs: Vec<_> = selection
        .iter()
        .map(|(committee, candidate)| {
            let entry = &candidate.entry;
            Input {
                id: candidate.id,
                vote_slot: entry.attestation.data.slot,
                committee: *committee,
                beacon_block_root: entry.attestation.data.beacon_block_root,
                attestation_data_index: entry.attestation.data.index,
                message: Hash256::from(entry.statement.message),
                leaf_index: entry.statement.leaf_index,
                proof_bytes: entry.proof.len(),
                committee_members: entry.attestation.aggregation_bits.len(),
                signers: entry.statement.pubkeys.len(),
                observed: candidate.observed,
            }
        })
        .collect();
    let workload = {
        let unique_claims = selection
            .iter()
            .flat_map(|(_, candidate)| {
                let statement = &candidate.entry.statement;
                statement
                    .pubkeys
                    .iter()
                    .map(|key| (key.as_bytes(), &statement.message))
            })
            .collect::<HashSet<_>>()
            .len();
        let distinct_pubkeys = selection
            .iter()
            .flat_map(|(_, candidate)| {
                candidate
                    .entry
                    .statement
                    .pubkeys
                    .iter()
                    .map(|key| key.as_bytes())
            })
            .collect::<HashSet<_>>()
            .len();
        let distinct_validator_indices = selection
            .iter()
            .flat_map(|(_, candidate)| candidate.entry.attesting_indices.iter().copied())
            .collect::<HashSet<_>>()
            .len();
        let input_claim_occurrences = inputs.iter().map(|input| input.signers).sum();
        let member_target = 2048 / committees_per_slot.max(1) as usize;
        let full_participation = inputs
            .iter()
            .all(|input| input.signers == input.committee_members);
        let class = if !full_participation {
            "live_partial"
        } else if inputs.len() == CHILDREN
            && inputs
                .iter()
                .all(|input| input.committee_members == member_target)
            && unique_claims == CHILDREN * member_target
        {
            "nominal_full"
        } else {
            "live_full_other_workload"
        };
        Workload {
            class,
            raw_signatures: 0,
            input_claim_occurrences,
            unique_claims,
            distinct_signing_roots: inputs
                .iter()
                .map(|input| input.message)
                .collect::<HashSet<_>>()
                .len(),
            distinct_validator_indices,
            distinct_pubkeys,
            distinct_leaves: inputs
                .iter()
                .map(|input| input.leaf_index)
                .collect::<HashSet<_>>()
                .len(),
            total_committee_members: inputs.iter().map(|input| input.committee_members).sum(),
            input_proof_bytes: inputs.iter().map(|input| input.proof_bytes).sum(),
        }
    };
    let first_input_observed = inputs
        .iter()
        .map(|input| input.observed)
        .min_by_key(|point| point.mono_ns);
    let last_input_observed = inputs
        .iter()
        .map(|input| input.observed)
        .max_by_key(|point| point.mono_ns);
    let children = selection
        .into_iter()
        .map(|(_, candidate)| {
            let entry = &candidate.entry;
            (
                vec![entry.statement.clone()],
                Proof::from_bytes(entry.proof.to_vec()),
            )
        })
        .collect::<Vec<_>>();
    let mut result = Outcome {
        outcome: "merge_failed",
        worker_started,
        first_input_observed,
        last_input_observed,
        merge_started: Some(Point::now(origin)),
        merge_returned: None,
        verify_started: None,
        verify_returned: None,
        verifier_result: None,
        output_proof_bytes: None,
        output_fits_attestation_proof: None,
        error: None,
        inputs,
        workload,
        elapsed: Duration::ZERO,
    };
    let proof = backend.merge(&children);
    result.merge_returned = Some(Point::now(origin));
    match proof {
        Err(error) => result.error = Some(error.to_string().chars().take(240).collect()),
        Ok(proof) => {
            result.output_proof_bytes = Some(proof.len());
            result.output_fits_attestation_proof =
                Some(proof.len() <= E::MaxStarkProofSize::to_usize());
            let statements = children
                .into_iter()
                .flat_map(|(statements, _)| statements)
                .collect::<Vec<_>>();
            result.verify_started = Some(Point::now(origin));
            let verified = backend.verify(&statements, &proof);
            result.verify_returned = Some(Point::now(origin));
            match verified {
                Ok(valid) => {
                    result.verifier_result = Some(valid);
                    result.outcome = if valid { "success" } else { "output_invalid" };
                }
                Err(error) => {
                    result.outcome = "verification_failed";
                    result.error = Some(error.to_string().chars().take(240).collect());
                }
            }
        }
    }
    result.elapsed = start.elapsed();
    result
}
