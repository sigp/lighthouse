use super::{Error, ProofSource};
use crate::beacon_chain::BeaconStore;
use crate::canonical_head::CanonicalHead;
use crate::data_column_verification::load_gloas_payload_bid;
use crate::execution_proof_verification::observed_execution_proofs::{
    ObservedExecutionProofs, ProofObservation,
};
use crate::shuffling_cache::{ShufflingCache, with_cached_shuffling};
use crate::validator_pubkey_cache::{HeadPubkeys, ValidatorPubkeyCache};
use crate::{BeaconChain, BeaconChainError, BeaconChainTypes};
use parking_lot::RwLock;
use proof_engine::{ProofEngine, ProofVerificationOutcome};
use state_processing::builder_deposits_cache::OnboardBuildersCache;
use state_processing::per_block_processing::deneb::kzg_commitment_to_versioned_hash;
use std::sync::Arc;
use tree_hash::TreeHash;
use types::execution::{
    ExecutionProof, ExecutionProofEnvelope, NewPayloadRequest, PublicInput,
    STATELESS_INPUT_SCHEMA_ID, SignedExecutionProofEnvelope, VersionedHashes,
};
use types::{
    ChainSpec, Domain, EthSpec, Hash256, SignedExecutionPayloadEnvelope, SignedRoot, Slot,
};

pub struct GossipVerificationContext<'a, T: BeaconChainTypes> {
    pub chain: &'a Arc<BeaconChain<T>>,
    pub canonical_head: &'a CanonicalHead<T>,
    pub observed_execution_proofs: &'a RwLock<ObservedExecutionProofs>,
    pub validator_pubkey_cache: &'a RwLock<ValidatorPubkeyCache<T>>,
    pub shuffling_cache: &'a RwLock<ShufflingCache<T::EthSpec>>,
    pub store: &'a BeaconStore<T>,
    pub proof_engine: &'a Option<Arc<ProofEngine>>,
    pub builder_onboarding_cache: Option<&'a OnboardBuildersCache>,
    pub spec: &'a ChainSpec,
    pub genesis_validators_root: Hash256,
    pub source: ProofSource,
}

/// A `SignedExecutionProofEnvelope` that has been verified for propagation on the gossip network.
pub struct GossipVerifiedExecutionProof {
    pub proof: Arc<SignedExecutionProofEnvelope>,
    pub block_slot: Slot,
}

impl GossipVerifiedExecutionProof {
    pub async fn new<T: BeaconChainTypes>(
        proof: Arc<SignedExecutionProofEnvelope>,
        ctx: &GossipVerificationContext<'_, T>,
    ) -> Result<Self, Error> {
        // [REJECT] `proof.proof_data` is non-empty. The `MAX_PROOF_SIZE` upper bound is enforced
        // structurally by the SSZ type at decode.
        if proof.message.proof_data.is_empty() {
            return Err(Error::EmptyProofData);
        }

        // [DEVIATION] The sidecar decides which proof types are supported.

        let proof_root = proof.message.tree_hash_root();
        let block_root = proof.beacon_block_root();
        let proof_type = proof.proof_type();
        let validator_index = proof.validator_index;

        // [IGNORE] The referenced beacon block is known. Its slot determines the fork for the
        // signing domain.
        let proto_block = ctx
            .canonical_head
            .fork_choice_read_lock()
            .get_block(&block_root)
            .ok_or(Error::UnknownBlockRoot {
                beacon_block_root: block_root,
            })?;
        let block_slot = proto_block.slot;

        // [IGNORE] Deduplication rules, checked before any expensive work.
        match ctx
            .observed_execution_proofs
            .read()
            .check(
                proof_root,
                block_root,
                proof_type,
                validator_index,
                block_slot,
            )
            .map_err(Error::from)?
        {
            // These bytes were seen but their type is not valid yet, so the engine never accepted
            // them. An HTTP resubmission is a retry and has to reach the engine again.
            ProofObservation::ProofAlreadySeen => match ctx.source {
                ProofSource::Gossip => return Err(Error::ProofAlreadySeen),
                ProofSource::Http => {}
            },
            ProofObservation::ValidProofAlreadyKnown => return Err(Error::ValidProofAlreadyKnown),
            ProofObservation::DuplicateFromValidator => {
                return Err(Error::DuplicateFromValidator { validator_index });
            }
            ProofObservation::New => {}
        }

        // [REJECT] The validator is active at the epoch of the referenced block. The committee
        // cache is keyed by the block's shuffling id, so proofs for blocks on non-canonical
        // forks are judged against their own fork's active set without loading a state.
        let block_epoch = block_slot.epoch(T::EthSpec::slots_per_epoch());
        let is_active = with_cached_shuffling(
            ctx.canonical_head,
            ctx.shuffling_cache,
            ctx.store,
            ctx.builder_onboarding_cache,
            ctx.spec,
            block_root,
            block_epoch,
            |cached_shuffling, _| {
                Ok::<_, Error>(
                    cached_shuffling
                        .committee_cache
                        .shuffled_position(validator_index as usize)
                        .is_some(),
                )
            },
        )?;
        if !is_active {
            return Err(Error::ValidatorNotActive { validator_index });
        }

        // [REJECT] The signature is valid with respect to the validator's public key.
        let fork_name = ctx.spec.fork_name_at_slot::<T::EthSpec>(block_slot);
        let domain = ctx.spec.compute_domain(
            Domain::ExecutionProof,
            ctx.spec.fork_version_for_name(fork_name),
            ctx.genesis_validators_root,
        );
        let signing_root = proof.message.signing_root(domain);
        {
            let pubkeys = HeadPubkeys::new(ctx.canonical_head, ctx.validator_pubkey_cache);
            let pubkey = pubkeys
                .get(validator_index as usize)
                .ok_or(Error::UnknownValidatorIndex(validator_index))?;
            if !proof.signature.verify(&pubkey, signing_root) {
                return Err(Error::InvalidSignature);
            }
        }

        // [IGNORE] The payload this proof is about is available. Reads the store and merkleizes a
        // payload, so it runs on the blocking pool.
        let chain = ctx.chain.clone();
        let signed_proof = proof.clone();
        let execution_proof = ctx
            .chain
            .spawn_blocking_handle(
                move || get_execution_proof(&chain, &signed_proof.message, block_root),
                "get_execution_proof",
            )
            .await
            .map_err(|e| Error::BeaconChainError(Box::new(e)))??;

        // Only record the validator's attempt after the signature binds `validator_index`;
        // recording earlier would let unauthenticated messages suppress honest provers.
        if !ctx
            .observed_execution_proofs
            .write()
            .observe_signature_verified_proof(
                proof_root,
                block_root,
                proof_type,
                validator_index,
                block_slot,
            )
            .map_err(Error::from)?
        {
            // Lost a race against a concurrent copy of the same proof.
            match ctx.source {
                ProofSource::Gossip => return Err(Error::ProofAlreadySeen),
                ProofSource::Http => {}
            }
        }

        // [REJECT] The proof verifies via the proof engine.
        //
        // Proof verification is a fast crypto check against a localhost sidecar (and may be
        // embedded in-process in the future), so awaiting it here does not hold up the processor
        // significantly.
        let proof_engine = ctx.proof_engine.as_ref().ok_or(Error::ProofEngineMissing)?;
        match proof_engine
            .verify_execution_proof(&execution_proof)
            .await
            .map_err(Error::ProofEngine)?
        {
            ProofVerificationOutcome::Invalid => return Err(Error::InvalidProof),
            ProofVerificationOutcome::Valid => {}
        }

        ctx.observed_execution_proofs
            .write()
            .observe_valid_proof(block_root, proof_type);
        Ok(Self { proof, block_slot })
    }
}

impl<T: BeaconChainTypes> BeaconChain<T> {
    pub fn execution_proof_gossip_verification_context(
        self: &Arc<Self>,
        source: ProofSource,
    ) -> GossipVerificationContext<'_, T> {
        GossipVerificationContext {
            chain: self,
            canonical_head: &self.canonical_head,
            observed_execution_proofs: &self.observed_execution_proofs,
            validator_pubkey_cache: &self.validator_pubkey_cache,
            shuffling_cache: &self.shuffling_cache,
            store: &self.store,
            proof_engine: &self.proof_engine,
            builder_onboarding_cache: self.builder_onboarding_cache.as_deref(),
            spec: &self.spec,
            genesis_validators_root: self.genesis_validators_root,
            source,
        }
    }

    pub async fn verify_execution_proof_for_gossip(
        self: &Arc<Self>,
        proof: Arc<SignedExecutionProofEnvelope>,
        source: ProofSource,
    ) -> Result<GossipVerifiedExecutionProof, Error> {
        GossipVerifiedExecutionProof::new(
            proof,
            &self.execution_proof_gossip_verification_context(source),
        )
        .await
    }
}

/// Spec helper `get_execution_proof`.
///
/// TODO(EIP8025): add cache of result of the hash. The root is the same for every proof of a
/// block, so it is recomputed on each gossip hop.
fn get_execution_proof<T: BeaconChainTypes>(
    chain: &BeaconChain<T>,
    proof_envelope: &ExecutionProofEnvelope,
    block_root: Hash256,
) -> Result<ExecutionProof, Error> {
    let payload_envelope = chain
        .store
        .get_signed_payload_envelope(&block_root)
        .map_err(|e| Error::BeaconChainError(Box::new(e.into())))?
        .ok_or(Error::PayloadUnavailable {
            beacon_block_root: block_root,
        })?;
    // Commitments live on the bid, not the envelope.
    let bid = load_gloas_payload_bid(block_root, chain)
        .map_err(|e| Error::BeaconChainError(Box::new(e)))?
        .ok_or(Error::UnknownBlockRoot {
            beacon_block_root: block_root,
        })?;

    let versioned_hashes = VersionedHashes::<T::EthSpec>::new(
        bid.blob_kzg_commitments
            .iter()
            .map(kzg_commitment_to_versioned_hash)
            .collect(),
    )
    .map_err(|e| Error::BeaconChainError(Box::new(BeaconChainError::SszTypesError(e))))?;

    let new_payload_request_root = match payload_envelope {
        SignedExecutionPayloadEnvelope::Gloas(envelope) => NewPayloadRequest::<T::EthSpec> {
            execution_payload: envelope.message.payload,
            versioned_hashes,
            parent_beacon_block_root: envelope.message.parent_beacon_block_root,
            execution_requests: envelope.message.execution_requests,
        }
        .tree_hash_root(),
        SignedExecutionPayloadEnvelope::Izar(envelope) => {
            types::execution::NewPayloadRequestIzar::<T::EthSpec> {
                execution_payload: envelope.message.payload,
                versioned_hashes,
                parent_beacon_block_root: envelope.message.parent_beacon_block_root,
                execution_requests: envelope.message.execution_requests,
            }
            .tree_hash_root()
        }
    };
    Ok(ExecutionProof {
        proof_data: proof_envelope.proof_data.clone(),
        proof_type: proof_envelope.proof_type,
        public_input: PublicInput {
            new_payload_request_root,
            successful_validation: true,
            chain_id: chain.spec.deposit_chain_id,
            schema_id: STATELESS_INPUT_SCHEMA_ID,
        },
    })
}
