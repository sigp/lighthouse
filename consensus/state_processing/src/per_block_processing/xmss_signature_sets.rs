//! The XMSS signatures of the Pq fork, as `XmssSignatureSet`s that can be verified in
//! parallel. The counterpart of `signature_sets` for the objects that carry XMSS signatures.
//!
//! Public keys come from the registrations of the state, through its Pq registration cache
//! (see `BeaconState::update_pq_registration_cache`). A validator or builder that did not
//! register has the zero key, which no signature verifies against.

use super::signature_sets::{Error, Result};
use rayon::prelude::*;
use std::borrow::Cow;
use tree_hash::TreeHash;
use types::{
    AbstractExecPayload, BeaconState, BeaconStateError, ChainSpec, Domain, EthSpec, Fork, Hash256,
    IndexedAttestationPq, ProposerSlashingPq, SignedBeaconBlock, SignedBeaconBlockHeaderPq,
    SignedExecutionPayloadBidPq, SignedExecutionPayloadEnvelopePq, SignedRoot, SigningData,
    XmssPublicKey, XmssSignature, consts::gloas::BUILDER_INDEX_SELF_BUILD, xmss_verify,
};

/// An XMSS `signature` of `message` to verify against `pubkey`.
#[derive(Debug, Clone, PartialEq)]
pub struct XmssSignatureSet<'a> {
    pub pubkey: XmssPublicKey,
    pub message: Hash256,
    pub signature: Cow<'a, XmssSignature>,
}

impl<'a> XmssSignatureSet<'a> {
    pub fn new(pubkey: XmssPublicKey, message: Hash256, signature: &'a XmssSignature) -> Self {
        Self {
            pubkey,
            message,
            signature: Cow::Borrowed(signature),
        }
    }

    pub fn owned(pubkey: XmssPublicKey, message: Hash256, signature: XmssSignature) -> Self {
        Self {
            pubkey,
            message,
            signature: Cow::Owned(signature),
        }
    }

    /// Whether the signature is valid, at a leaf that is not reserved (the spec's
    /// `xmss_verify`).
    #[must_use]
    pub fn verify(&self) -> bool {
        xmss_verify(&self.pubkey, self.message, &self.signature)
    }
}

/// Whether every one of `sets` is valid.
///
/// The signatures are verified in parallel, on the rayon pool that the caller runs in.
#[must_use]
pub fn verify_xmss_signature_sets(sets: &[XmssSignatureSet<'_>]) -> bool {
    sets.par_iter().all(XmssSignatureSet::verify)
}

/// A signature set that is valid if the Pq block was signed by the expected block producer.
pub fn block_proposal_xmss_signature_set<'a, E, Payload>(
    state: &BeaconState<E>,
    signed_block: &'a SignedBeaconBlock<E, Payload>,
    block_root: Option<Hash256>,
    verified_proposer_index: Option<u64>,
    spec: &ChainSpec,
) -> Result<XmssSignatureSet<'a>>
where
    E: EthSpec,
    Payload: AbstractExecPayload<E>,
{
    // Verify that the `SignedBeaconBlock` instantiation matches the fork at `signed_block.slot()`.
    signed_block
        .fork_name(spec)
        .map_err(Error::InconsistentBlockFork)?;

    let block = signed_block.message();

    let proposer_index = if let Some(proposer_index) = verified_proposer_index {
        proposer_index
    } else {
        state.get_beacon_proposer_index(block.slot(), spec)? as u64
    };
    if proposer_index != block.proposer_index() {
        return Err(Error::IncorrectBlockProposer {
            block: block.proposer_index(),
            local_shuffling: proposer_index,
        });
    }

    Ok(XmssSignatureSet::new(
        state.get_validator_xmss_pubkey(proposer_index as usize)?,
        block_proposal_signing_root(
            signed_block,
            block_root,
            &state.fork(),
            state.genesis_validators_root(),
            spec,
        ),
        signed_block.signature_pq()?,
    ))
}

/// A signature set that is valid if the Pq block was signed with `pubkey`.
///
/// Unlike `block_proposal_xmss_signature_set`, this does not check that the proposer of the
/// block is the one of the shuffling, and it reads no state: the caller supplies the XMSS key
/// that the proposer registered. It should only be used if no suitable `BeaconState` is
/// available.
pub fn block_proposal_xmss_signature_set_from_parts<'a, E, Payload>(
    signed_block: &'a SignedBeaconBlock<E, Payload>,
    block_root: Option<Hash256>,
    pubkey: XmssPublicKey,
    fork: &Fork,
    genesis_validators_root: Hash256,
    spec: &ChainSpec,
) -> Result<XmssSignatureSet<'a>>
where
    E: EthSpec,
    Payload: AbstractExecPayload<E>,
{
    // Verify that the `SignedBeaconBlock` instantiation matches the fork at `signed_block.slot()`.
    signed_block
        .fork_name(spec)
        .map_err(Error::InconsistentBlockFork)?;

    Ok(XmssSignatureSet::new(
        pubkey,
        block_proposal_signing_root(
            signed_block,
            block_root,
            fork,
            genesis_validators_root,
            spec,
        ),
        signed_block.signature_pq()?,
    ))
}

/// The root that the proposer of `signed_block` signs. `block_root` is the root of the block,
/// if the caller knows it.
fn block_proposal_signing_root<E, Payload>(
    signed_block: &SignedBeaconBlock<E, Payload>,
    block_root: Option<Hash256>,
    fork: &Fork,
    genesis_validators_root: Hash256,
    spec: &ChainSpec,
) -> Hash256
where
    E: EthSpec,
    Payload: AbstractExecPayload<E>,
{
    let block = signed_block.message();
    let domain = spec.get_domain(
        block.slot().epoch(E::slots_per_epoch()),
        Domain::BeaconProposer,
        fork,
        genesis_validators_root,
    );
    if let Some(root) = block_root {
        SigningData {
            object_root: root,
            domain,
        }
        .tree_hash_root()
    } else {
        block.signing_root(domain)
    }
}

/// A signature set that is valid if `pubkey` signed the Pq `signed_header`.
fn block_header_xmss_signature_set<'a, E: EthSpec>(
    state: &BeaconState<E>,
    signed_header: &'a SignedBeaconBlockHeaderPq,
    pubkey: XmssPublicKey,
    spec: &ChainSpec,
) -> XmssSignatureSet<'a> {
    let domain = spec.get_domain(
        signed_header.message.slot.epoch(E::slots_per_epoch()),
        Domain::BeaconProposer,
        &state.fork(),
        state.genesis_validators_root(),
    );
    let message = signed_header.message.signing_root(domain);

    XmssSignatureSet::new(pubkey, message, &signed_header.signature)
}

/// Two signature sets, one for each header of the Pq `proposer_slashing`.
pub fn proposer_slashing_xmss_signature_sets<'a, E: EthSpec>(
    state: &BeaconState<E>,
    proposer_slashing: &'a ProposerSlashingPq,
    spec: &ChainSpec,
) -> Result<(XmssSignatureSet<'a>, XmssSignatureSet<'a>)> {
    let proposer_index = proposer_slashing.signed_header_1.message.proposer_index as usize;
    let pubkey = state.get_validator_xmss_pubkey(proposer_index)?;

    Ok((
        block_header_xmss_signature_set(state, &proposer_slashing.signed_header_1, pubkey, spec),
        block_header_xmss_signature_set(state, &proposer_slashing.signed_header_2, pubkey, spec),
    ))
}

/// One signature set for each attesting index of the Pq `indexed_attestation`.
///
/// Returns `Error::XmssSignatureCountMismatch` unless the attestation carries exactly one
/// signature for each index, in which case it is invalid.
pub fn indexed_attestation_xmss_signature_sets<E: EthSpec>(
    state: &BeaconState<E>,
    indexed_attestation: &IndexedAttestationPq<E>,
    spec: &ChainSpec,
) -> Result<Vec<XmssSignatureSet<'static>>> {
    let indices = &indexed_attestation.attesting_indices;
    let count_mismatch = || Error::XmssSignatureCountMismatch {
        signature_bytes: indexed_attestation.signature.len(),
        indices: indices.len(),
    };
    let signatures = indexed_attestation
        .signatures()
        .ok_or_else(count_mismatch)?;
    if signatures.len() != indices.len() {
        return Err(count_mismatch());
    }

    let domain = spec.get_domain(
        indexed_attestation.data.target.epoch,
        Domain::BeaconAttester,
        &state.fork(),
        state.genesis_validators_root(),
    );
    let message = indexed_attestation.data.signing_root(domain);

    indices
        .iter()
        .zip(signatures)
        .map(|(&validator_index, signature)| {
            Ok(XmssSignatureSet::owned(
                state.get_validator_xmss_pubkey(validator_index as usize)?,
                message,
                signature,
            ))
        })
        .collect()
}

/// A signature set that is valid if the builder of the Pq `signed_execution_payload_bid`
/// signed it.
///
/// Returns `None` for a self-build, whose signature must be empty instead, see
/// `process_execution_payload_bid_pq`.
pub fn execution_payload_bid_xmss_signature_set<'a, E: EthSpec>(
    state: &BeaconState<E>,
    signed_execution_payload_bid: &'a SignedExecutionPayloadBidPq<E>,
    spec: &ChainSpec,
) -> Result<Option<XmssSignatureSet<'a>>> {
    let execution_payload_bid = &signed_execution_payload_bid.message;
    let builder_index = execution_payload_bid.builder_index;
    if builder_index == BUILDER_INDEX_SELF_BUILD {
        return Ok(None);
    }

    let bid_epoch = execution_payload_bid.slot.epoch(E::slots_per_epoch());
    let bid_fork = spec.fork_at_epoch(bid_epoch);
    let domain = spec.get_domain(
        bid_epoch,
        Domain::BeaconBuilder,
        &bid_fork,
        state.genesis_validators_root(),
    );
    let message = execution_payload_bid.signing_root(domain);
    let pubkey = state
        .get_builder_xmss_pubkey(builder_index)
        .map_err(|_| Error::BuilderUnknown(builder_index))?;

    Ok(Some(XmssSignatureSet::new(
        pubkey,
        message,
        &signed_execution_payload_bid.signature,
    )))
}

/// A signature set that is valid if the Pq `signed_envelope` was signed by its builder, or by
/// the proposer of the block for a self-build (the spec's
/// `verify_execution_payload_envelope_signature`).
pub fn execution_payload_envelope_xmss_signature_set<'a, E: EthSpec>(
    state: &BeaconState<E>,
    signed_envelope: &'a SignedExecutionPayloadEnvelopePq<E>,
    spec: &ChainSpec,
) -> Result<XmssSignatureSet<'a>> {
    let envelope = &signed_envelope.message;
    let builder_index = envelope.builder_index;
    let pubkey = if builder_index == BUILDER_INDEX_SELF_BUILD {
        let proposer_index = state.latest_block_header().proposer_index as usize;
        state.get_validator_xmss_pubkey(proposer_index)?
    } else {
        state
            .get_builder_xmss_pubkey(builder_index)
            .map_err(|_| Error::BuilderUnknown(builder_index))?
    };

    // Ensure the state's epoch matches the message's epoch before determining the fork.
    let envelope_epoch = envelope.slot().epoch(E::slots_per_epoch());
    if envelope_epoch != state.current_epoch() {
        return Err(BeaconStateError::SignedEnvelopeIncorrectEpoch {
            state_epoch: state.current_epoch(),
            envelope_epoch,
        }
        .into());
    }

    let domain = spec.get_domain(
        envelope_epoch,
        Domain::BeaconBuilder,
        &state.fork(),
        state.genesis_validators_root(),
    );
    let message = envelope.signing_root(domain);

    Ok(XmssSignatureSet::new(
        pubkey,
        message,
        &signed_envelope.signature,
    ))
}
