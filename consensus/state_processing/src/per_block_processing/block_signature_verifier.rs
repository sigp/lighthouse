#![allow(clippy::arithmetic_side_effects)]

use super::izar::is_valid_randao_reveal_izar;
use super::signature_sets::{Error as SignatureSetError, *};
use super::xmss_signature_sets::{
    XmssSignatureSet, block_proposal_xmss_signature_set, execution_payload_bid_xmss_signature_set,
    indexed_attestation_xmss_signature_sets, proposer_slashing_xmss_signature_sets,
    verify_xmss_signature_sets,
};
use crate::per_block_processing::errors::{
    AttestationInvalid, BlockOperationError, PayloadAttestationInvalid,
};
use crate::{ConsensusContext, ContextError};
use bls::{PublicKey, PublicKeyBytes, SignatureSet, verify_signature_sets};
use rayon::prelude::*;
use std::borrow::Cow;
use std::ops::Range;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::{Instant, SystemTime};
use types::{
    AbstractExecPayload, AttestationRef, AttesterSlashingRef, BeaconState, BeaconStateError,
    ChainSpec, EthSpec, Hash256, IndexedAttestationIzar, IndexedAttestationRef, SignedBeaconBlock,
};

pub type Result<T> = std::result::Result<T, Error>;

#[derive(Debug, PartialEq)]
pub enum Error {
    /// All public keys were found but signature verification failed. The block is invalid.
    SignatureInvalid,
    /// An attestation in the block was invalid. The block is invalid.
    AttestationValidationError(BlockOperationError<AttestationInvalid>),
    /// A payload attestation in the block was invalid. The block is invalid.
    PayloadAttestationValidationError(BlockOperationError<PayloadAttestationInvalid>),
    /// There was an error attempting to read from a `BeaconState`. Block
    /// validity was not determined.
    BeaconStateError(BeaconStateError),
    /// The `BeaconBlock` has a `proposer_index` that does not match the index we computed locally.
    ///
    /// The block is invalid.
    IncorrectBlockProposer { block: u64, local_shuffling: u64 },
    /// Failed to load a signature set. The block may be invalid or we failed to process it.
    SignatureSetError(SignatureSetError),
    /// Error related to the consensus context, likely the proposer index or block root calc.
    ContextError(ContextError),
}

impl From<BeaconStateError> for Error {
    fn from(e: BeaconStateError) -> Error {
        Error::BeaconStateError(e)
    }
}

impl From<ContextError> for Error {
    fn from(e: ContextError) -> Error {
        Error::ContextError(e)
    }
}

impl From<SignatureSetError> for Error {
    fn from(e: SignatureSetError) -> Error {
        match e {
            // Make a special distinction for `IncorrectBlockProposer` since it indicates an
            // invalid block, not an internal error.
            SignatureSetError::IncorrectBlockProposer {
                block,
                local_shuffling,
            } => Error::IncorrectBlockProposer {
                block,
                local_shuffling,
            },
            e => Error::SignatureSetError(e),
        }
    }
}

impl From<BlockOperationError<AttestationInvalid>> for Error {
    fn from(e: BlockOperationError<AttestationInvalid>) -> Error {
        Error::AttestationValidationError(e)
    }
}

impl From<BlockOperationError<PayloadAttestationInvalid>> for Error {
    fn from(e: BlockOperationError<PayloadAttestationInvalid>) -> Error {
        Error::PayloadAttestationValidationError(e)
    }
}

/// Reads the BLS signatures and keys from a `SignedBeaconBlock`, storing them as a `Vec<SignatureSet>`.
///
/// This allows for optimizations related to batch BLS operations (see the
/// `Self::verify_entire_block(..)` function).
///
/// The signatures of an Izar block are XMSS signatures, which are stored as `XmssSignatureSet`s
/// and verified in parallel. Their public keys are read from the validator and builder records
/// of the state, not through `get_pubkey`. The RANDAO reveal of an Izar block is a VRF proof, which
/// is checked when it is included.
pub struct BlockSignatureVerifier<'a, E, F, D>
where
    E: EthSpec,
    F: Fn(usize) -> Option<Cow<'a, PublicKey>> + Clone,
    D: Fn(&'a PublicKeyBytes) -> Option<Cow<'a, PublicKey>>,
{
    get_pubkey: F,
    decompressor: D,
    state: &'a BeaconState<E>,
    spec: &'a ChainSpec,
    sets: ParallelSignatureSets<'a>,
}

/// Native evidence for one block within the existing short-circuiting XMSS batch.
#[derive(Default)]
pub struct OrdinaryXmssStats {
    pub input: Option<usize>,
    pub started: Option<(SystemTime, Instant)>,
    pub finished: Option<(SystemTime, Instant)>,
    pub comparable: bool,
    range: Range<usize>,
    fresh: AtomicUsize,
    failed: AtomicBool,
}

impl OrdinaryXmssStats {
    pub fn fresh(&self) -> usize {
        self.fresh.load(Ordering::Relaxed)
    }

    pub fn invalid(&self) -> bool {
        self.failed.load(Ordering::Relaxed)
    }
}

#[derive(Default)]
pub struct ParallelSignatureSets<'a> {
    sets: Vec<SignatureSet<'a>>,
    /// The XMSS signatures of an Izar block.
    xmss_sets: Vec<XmssSignatureSet<'a>>,
    /// Set for an Izar block, which has no BLS signature: `sets` is then empty, which is valid.
    izar: bool,
    /// Set if an Izar block was found invalid while its signatures were included: its RANDAO
    /// reveal is not the VRF proof of its proposer, or one of its attestations does not carry
    /// one signature for each attester. Verification then fails, as for an invalid signature.
    invalid: bool,
}

impl<'a> From<Vec<SignatureSet<'a>>> for ParallelSignatureSets<'a> {
    fn from(sets: Vec<SignatureSet<'a>>) -> Self {
        Self {
            sets,
            xmss_sets: Vec::new(),
            izar: false,
            invalid: false,
        }
    }
}

impl<'a, E, F, D> BlockSignatureVerifier<'a, E, F, D>
where
    E: EthSpec,
    F: Fn(usize) -> Option<Cow<'a, PublicKey>> + Clone,
    D: Fn(&'a PublicKeyBytes) -> Option<Cow<'a, PublicKey>>,
{
    /// Create a new verifier without any included signatures. See the `include...` functions to
    /// add signatures, and the `verify`
    pub fn new(
        state: &'a BeaconState<E>,
        get_pubkey: F,
        decompressor: D,
        spec: &'a ChainSpec,
    ) -> Self {
        Self {
            get_pubkey,
            decompressor,
            state,
            spec,
            sets: ParallelSignatureSets::default(),
        }
    }

    /// Verify all* the signatures in the given `SignedBeaconBlock`, returning `Ok(())` if the signatures
    /// are valid.
    ///
    /// * : _Does not verify any signatures in `block.body.deposits`. A block is still valid if it
    ///   contains invalid signatures on deposits._
    ///
    /// See `Self::verify` for more detail.
    pub fn verify_entire_block<Payload: AbstractExecPayload<E>>(
        state: &'a BeaconState<E>,
        get_pubkey: F,
        decompressor: D,
        block: &'a SignedBeaconBlock<E, Payload>,
        ctxt: &mut ConsensusContext<E>,
        spec: &'a ChainSpec,
    ) -> Result<()> {
        let mut verifier = Self::new(state, get_pubkey, decompressor, spec);
        verifier.include_all_signatures(block, ctxt)?;
        verifier.verify()
    }

    /// Includes all signatures on the block (except the deposit signatures) for verification.
    pub fn include_all_signatures<Payload: AbstractExecPayload<E>>(
        &mut self,
        block: &'a SignedBeaconBlock<E, Payload>,
        ctxt: &mut ConsensusContext<E>,
    ) -> Result<()> {
        self.include_all_signatures_observed(block, ctxt, None)
    }

    pub fn include_all_signatures_observed<Payload: AbstractExecPayload<E>>(
        &mut self,
        block: &'a SignedBeaconBlock<E, Payload>,
        ctxt: &mut ConsensusContext<E>,
        ordinary: Option<&mut OrdinaryXmssStats>,
    ) -> Result<()> {
        let block_root = Some(ctxt.get_current_block_root(block)?);
        let verified_proposer_index =
            Some(ctxt.get_proposer_index_from_epoch_state(self.state, self.spec)?);

        self.include_block_proposal(block, block_root, verified_proposer_index)?;
        self.include_all_signatures_except_proposal_observed(block, ctxt, ordinary)?;

        Ok(())
    }

    /// Includes all signatures on the block (except the deposit signatures and the proposal
    /// signature) for verification.
    ///
    /// For an Izar block these are the XMSS signatures of its proposer slashings, attester
    /// slashings, attestations and bid, and its RANDAO reveal is checked right away.
    pub fn include_all_signatures_except_proposal<Payload: AbstractExecPayload<E>>(
        &mut self,
        block: &'a SignedBeaconBlock<E, Payload>,
        ctxt: &mut ConsensusContext<E>,
    ) -> Result<()> {
        self.include_all_signatures_except_proposal_observed(block, ctxt, None)
    }

    pub fn include_all_signatures_except_proposal_observed<Payload: AbstractExecPayload<E>>(
        &mut self,
        block: &'a SignedBeaconBlock<E, Payload>,
        ctxt: &mut ConsensusContext<E>,
        ordinary: Option<&mut OrdinaryXmssStats>,
    ) -> Result<()> {
        let verified_proposer_index =
            Some(ctxt.get_proposer_index_from_epoch_state(self.state, self.spec)?);

        if block.fork_name_unchecked().izar_enabled() {
            self.sets.izar = true;
            // Bound the work before allocating signature sets or running any XMSS verification.
            if super::izar::verify_signature_counts(block.message().body(), self.spec).is_err() {
                self.sets.invalid = true;
                return Ok(());
            }
            self.include_randao_reveal(block, verified_proposer_index)?;
            self.include_proposer_slashings(block)?;
            self.include_attester_slashings(block)?;
            if let Some(ordinary) = ordinary {
                let start = self.sets.xmss_sets.len();
                ordinary.started = Some((SystemTime::now(), Instant::now()));
                let mut input = 0usize;
                self.include_attestations_inner(block, ctxt, Some(&mut input))?;
                ordinary.input = Some(input);
                ordinary.range = start..self.sets.xmss_sets.len();
            } else {
                self.include_attestations(block, ctxt)?;
            }
            self.include_execution_payload_bid(block)?;
            return Ok(());
        }

        self.include_randao_reveal(block, verified_proposer_index)?;
        self.include_proposer_slashings(block)?;
        self.include_attester_slashings(block)?;
        self.include_attestations(block, ctxt)?;
        // Deposits are not included because they can legally have invalid signatures.
        self.include_exits(block)?;
        self.include_sync_aggregate(block)?;
        self.include_bls_to_execution_changes(block)?;
        self.include_execution_payload_bid(block)?;
        self.include_payload_attestations(block, ctxt)?;

        Ok(())
    }

    /// Includes the block signature for `self.block` for verification.
    pub fn include_block_proposal<Payload: AbstractExecPayload<E>>(
        &mut self,
        block: &'a SignedBeaconBlock<E, Payload>,
        block_root: Option<Hash256>,
        verified_proposer_index: Option<u64>,
    ) -> Result<()> {
        if block.fork_name_unchecked().izar_enabled() {
            self.sets.izar = true;
            let set = block_proposal_xmss_signature_set(
                self.state,
                block,
                block_root,
                verified_proposer_index,
                self.spec,
            )?;
            self.sets.xmss_sets.push(set);
            return Ok(());
        }

        let set = block_proposal_signature_set(
            self.state,
            self.get_pubkey.clone(),
            block,
            block_root,
            verified_proposer_index,
            self.spec,
        )?;
        self.sets.push(set);
        Ok(())
    }

    /// Includes the randao signature for `self.block` for verification.
    ///
    /// The RANDAO reveal of an Izar block is a VRF proof, not a signature. It is checked here, and
    /// `Self::verify` fails if it is not valid.
    pub fn include_randao_reveal<Payload: AbstractExecPayload<E>>(
        &mut self,
        block: &'a SignedBeaconBlock<E, Payload>,
        verified_proposer_index: Option<u64>,
    ) -> Result<()> {
        if let Ok(randao_reveal) = block.message().body().randao_reveal_izar() {
            let proposer_index = if let Some(proposer_index) = verified_proposer_index {
                proposer_index
            } else {
                self.state
                    .get_beacon_proposer_index(block.slot(), self.spec)? as u64
            };
            // The state need not have been advanced to the slot of the block.
            if !is_valid_randao_reveal_izar(
                self.state,
                proposer_index,
                block.slot(),
                randao_reveal,
            )? {
                self.sets.invalid = true;
            }
            return Ok(());
        }

        let set = randao_signature_set(
            self.state,
            self.get_pubkey.clone(),
            block.message(),
            verified_proposer_index,
            self.spec,
        )?;
        self.sets.push(set);
        Ok(())
    }

    /// Includes all signatures in `self.block.body.proposer_slashings` for verification.
    pub fn include_proposer_slashings<Payload: AbstractExecPayload<E>>(
        &mut self,
        block: &'a SignedBeaconBlock<E, Payload>,
    ) -> Result<()> {
        if let Ok(proposer_slashings) = block.message().body().proposer_slashings_izar() {
            for proposer_slashing in proposer_slashings.iter() {
                let (set_1, set_2) = proposer_slashing_xmss_signature_sets(
                    self.state,
                    proposer_slashing,
                    self.spec,
                )?;
                self.sets.xmss_sets.push(set_1);
                self.sets.xmss_sets.push(set_2);
            }
            return Ok(());
        }

        let proposer_slashings = block.message().body().proposer_slashings()?;

        self.sets.sets.reserve(proposer_slashings.len() * 2);

        proposer_slashings.iter().try_for_each(|proposer_slashing| {
            let (set_1, set_2) = proposer_slashing_signature_set(
                self.state,
                self.get_pubkey.clone(),
                proposer_slashing,
                self.spec,
            )?;

            self.sets.push(set_1);
            self.sets.push(set_2);

            Ok(())
        })
    }

    /// Includes all signatures in `self.block.body.attester_slashings` for verification.
    pub fn include_attester_slashings<Payload: AbstractExecPayload<E>>(
        &mut self,
        block: &'a SignedBeaconBlock<E, Payload>,
    ) -> Result<()> {
        self.sets
            .sets
            .reserve(block.message().body().attester_slashings_len() * 2);

        block
            .message()
            .body()
            .attester_slashings()
            .try_for_each(|attester_slashing| {
                if let AttesterSlashingRef::Izar(attester_slashing) = attester_slashing {
                    for indexed_attestation in [
                        &attester_slashing.attestation_1,
                        &attester_slashing.attestation_2,
                    ] {
                        self.include_indexed_attestation_izar(indexed_attestation)?;
                    }
                    return Ok(());
                }

                let (set_1, set_2) = attester_slashing_signature_sets(
                    self.state,
                    self.get_pubkey.clone(),
                    attester_slashing,
                    self.spec,
                )?;

                self.sets.push(set_1);
                self.sets.push(set_2);

                Ok(())
            })
    }

    /// Includes the XMSS signature of each attester of the Izar `indexed_attestation`.
    ///
    /// An attestation that does not carry one signature for each attester is invalid, and
    /// `Self::verify` fails.
    fn include_indexed_attestation_izar(
        &mut self,
        indexed_attestation: &IndexedAttestationIzar<E>,
    ) -> Result<()> {
        match indexed_attestation_xmss_signature_sets(self.state, indexed_attestation, self.spec) {
            Ok(signature_sets) => self.sets.xmss_sets.extend(signature_sets),
            Err(SignatureSetError::XmssSignatureCountMismatch { .. }) => {
                self.sets.invalid = true;
            }
            Err(e) => return Err(e.into()),
        }
        Ok(())
    }

    /// Includes all signatures in `self.block.body.attestations` for verification.
    pub fn include_attestations<Payload: AbstractExecPayload<E>>(
        &mut self,
        block: &'a SignedBeaconBlock<E, Payload>,
        ctxt: &mut ConsensusContext<E>,
    ) -> Result<()> {
        self.include_attestations_inner(block, ctxt, None)
    }

    fn include_attestations_inner<Payload: AbstractExecPayload<E>>(
        &mut self,
        block: &'a SignedBeaconBlock<E, Payload>,
        ctxt: &mut ConsensusContext<E>,
        mut input: Option<&mut usize>,
    ) -> Result<()> {
        self.sets
            .sets
            .reserve(block.message().body().attestations_len());

        block
            .message()
            .body()
            .attestations()
            .try_for_each(|attestation| {
                if let (Some(input), AttestationRef::Izar(pq)) = (input.as_deref_mut(), attestation)
                {
                    *input = input.saturating_add(pq.signature.len());
                }
                let indexed_attestation = ctxt.get_indexed_attestation(self.state, attestation)?;

                if let IndexedAttestationRef::Izar(indexed_attestation) = indexed_attestation {
                    return self.include_indexed_attestation_izar(indexed_attestation);
                }

                self.sets.push(indexed_attestation_signature_set(
                    self.state,
                    self.get_pubkey.clone(),
                    attestation
                        .signature()
                        .map_err(|_| BeaconStateError::IncorrectStateVariant)?,
                    indexed_attestation,
                    self.spec,
                )?);
                Ok(())
            })
    }

    /// Includes all signatures in `self.block.body.payload_attestations` for verification.
    pub fn include_payload_attestations<Payload: AbstractExecPayload<E>>(
        &mut self,
        block: &'a SignedBeaconBlock<E, Payload>,
        ctxt: &mut ConsensusContext<E>,
    ) -> Result<()> {
        let Ok(payload_attestations) = block.message().body().payload_attestations() else {
            // Nothing to do pre-Gloas.
            return Ok(());
        };

        self.sets.sets.reserve(payload_attestations.len());

        payload_attestations
            .iter()
            .try_for_each(|payload_attestation| {
                let indexed_payload_attestation = ctxt.get_indexed_payload_attestation(
                    self.state,
                    payload_attestation,
                    self.spec,
                )?;

                self.sets.push(indexed_payload_attestation_signature_set(
                    self.state,
                    self.get_pubkey.clone(),
                    &payload_attestation.signature,
                    indexed_payload_attestation,
                    self.spec,
                )?);
                Ok(())
            })
    }

    /// Includes all signatures in `self.block.body.voluntary_exits` for verification.
    pub fn include_exits<Payload: AbstractExecPayload<E>>(
        &mut self,
        block: &'a SignedBeaconBlock<E, Payload>,
    ) -> Result<()> {
        let Ok(voluntary_exits) = block.message().body().voluntary_exits() else {
            // An Izar block has no voluntary exits.
            return Ok(());
        };

        self.sets.sets.reserve(voluntary_exits.len());

        voluntary_exits.iter().try_for_each(|exit| {
            let exit = exit_signature_set(self.state, self.get_pubkey.clone(), exit, self.spec)?;

            self.sets.push(exit);

            Ok(())
        })
    }

    /// Include the signature of the block's sync aggregate (if it exists) for verification.
    pub fn include_sync_aggregate<Payload: AbstractExecPayload<E>>(
        &mut self,
        block: &'a SignedBeaconBlock<E, Payload>,
    ) -> Result<()> {
        if let Ok(sync_aggregate) = block.message().body().sync_aggregate()
            && let Some(signature_set) = sync_aggregate_signature_set(
                &self.decompressor,
                sync_aggregate,
                block.slot(),
                block.parent_root(),
                self.state,
                self.spec,
            )?
        {
            self.sets.push(signature_set);
        }
        Ok(())
    }

    /// Include the signature of the block's BLS to execution changes for verification.
    pub fn include_bls_to_execution_changes<Payload: AbstractExecPayload<E>>(
        &mut self,
        block: &'a SignedBeaconBlock<E, Payload>,
    ) -> Result<()> {
        // To improve performance we might want to decompress the withdrawal pubkeys in parallel.
        if let Ok(bls_to_execution_changes) = block.message().body().bls_to_execution_changes() {
            for bls_to_execution_change in bls_to_execution_changes {
                self.sets.push(bls_execution_change_signature_set(
                    self.state,
                    bls_to_execution_change,
                    self.spec,
                )?);
            }
        }
        Ok(())
    }

    /// Include the signature of the block's execution payload bid.
    pub fn include_execution_payload_bid<Payload: AbstractExecPayload<E>>(
        &mut self,
        block: &'a SignedBeaconBlock<E, Payload>,
    ) -> Result<()> {
        if let Ok(signed_execution_payload_bid) =
            block.message().body().signed_execution_payload_bid_izar()
        {
            if let Some(signature_set) = execution_payload_bid_xmss_signature_set(
                self.state,
                signed_execution_payload_bid,
                self.spec,
            )? {
                self.sets.xmss_sets.push(signature_set);
            }
            return Ok(());
        }

        if let Ok(signed_execution_payload_bid) =
            block.message().body().signed_execution_payload_bid()
        {
            // TODO(gloas): if we implement a global builder pubkey cache we need to inject it here
            if let Some(signature_set) = execution_payload_bid_signature_set(
                self.state,
                |builder_index| get_builder_pubkey_from_state(self.state, builder_index),
                signed_execution_payload_bid,
                self.spec,
            )? {
                self.sets.push(signature_set);
            }
        }
        Ok(())
    }

    /// Verify all the signatures that have been included in `self`, returning `true` if and only if
    /// all the signatures are valid.
    ///
    /// See `ParallelSignatureSets::verify` for more info.
    pub fn verify(self) -> Result<()> {
        self.verify_observed(&mut [])
    }

    pub fn verify_observed(self, ordinary: &mut [OrdinaryXmssStats]) -> Result<()> {
        if self.sets.verify_observed(ordinary) {
            Ok(())
        } else {
            Err(Error::SignatureInvalid)
        }
    }
}

impl<'a> ParallelSignatureSets<'a> {
    pub fn push(&mut self, set: SignatureSet<'a>) {
        self.sets.push(set);
    }

    /// Verify all the signatures that have been included in `self`, returning `true` if and only if
    /// all the signatures are valid.
    ///
    /// ## Notes
    ///
    /// Signature validation will take place in accordance to the [Faster verification of multiple
    /// BLS signatures](https://ethresear.ch/t/fast-verification-of-multiple-bls-signatures/5407)
    /// optimization proposed by Vitalik Buterin.
    ///
    /// It is not possible to know exactly _which_ signature is invalid here, just that
    /// _at least one_ was invalid.
    ///
    /// Blst library spreads the signature verification work across multiple available cores, so
    /// this function is already parallelized.
    ///
    /// The XMSS signatures of an Izar block are verified in parallel on the rayon pool that the
    /// caller runs in.
    #[must_use]
    pub fn verify(self) -> bool {
        self.verify_observed(&mut [])
    }

    fn verify_observed(self, ordinary: &mut [OrdinaryXmssStats]) -> bool {
        if self.invalid {
            return false;
        }
        // A block before Izar always has a BLS signature, and no signature set is not valid.
        let bls_valid = if self.izar && self.sets.is_empty() {
            true
        } else {
            verify_signature_sets(self.sets.iter())
        };
        if !bls_valid {
            return false;
        }
        if ordinary.is_empty() {
            return verify_xmss_signature_sets(&self.xmss_sets);
        }
        if let [stats] = ordinary {
            stats.comparable = stats.range.len() == self.xmss_sets.len();
        }
        let result = self.xmss_sets.par_iter().enumerate().all(|(index, set)| {
            // The native set order, worker pool and short-circuit behaviour are unchanged.
            // Use the already contiguous per-block ordinary ranges to attribute begun positions.
            let range_index = ordinary.partition_point(|stats| stats.range.end <= index);
            let stats = ordinary
                .get(range_index)
                .filter(|stats| stats.range.contains(&index));
            if let Some(stats) = stats {
                stats.fresh.fetch_add(1, Ordering::Relaxed);
            }
            let valid = set.verify();
            if let (false, Some(stats)) = (valid, stats) {
                stats.failed.store(true, Ordering::Relaxed);
            }
            valid
        });
        if let [stats] = ordinary
            && stats.comparable
        {
            stats.finished = Some((SystemTime::now(), Instant::now()));
        }
        result
    }
}
