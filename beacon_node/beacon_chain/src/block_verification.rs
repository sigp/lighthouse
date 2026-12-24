//! Provides `SignedBeaconBlock` verification logic.
//!
//! Specifically, it provides the following:
//!
//! - Verification for gossip blocks (i.e., should we gossip some block from the network).
//! - Verification for normal blocks (e.g., some block received on the RPC during a parent lookup).
//! - Verification for chain segments (e.g., some chain of blocks received on the RPC during a
//!   sync).
//!
//! The primary source of complexity here is that we wish to avoid doing duplicate work as a block
//! moves through the verification process. For example, if some block is verified for gossip, we
//! do not wish to re-verify the block proposal signature or re-hash the block. Or, if we've
//! verified the signatures of a block during a chain segment import, we do not wish to verify each
//! signature individually again.
//!
//! The incremental processing steps (e.g., signatures verified but not the state transition) is
//! represented as a sequence of wrapper-types around the block. There is a linear progression of
//! types, starting at a `SignedBeaconBlock` and finishing with a `Fully VerifiedBlock` (see
//! diagram below).
//!
//! ```ignore
//!           START
//!             |
//!             ▼
//!     SignedBeaconBlock
//!             |
//!             |---------------
//!             |              |
//!             |              ▼
//!             |      GossipVerifiedBlock
//!             |              |
//!             |---------------
//!             |
//!             ▼
//!    SignatureVerifiedBlock
//!             |
//!             ▼
//!    ExecutionPendingBlock
//!             |
//!           await
//!             |
//!             ▼
//!            END
//!
//! ```

// Ignore this lint for `BlockSlashInfo` which is of comparable size to the non-error types it is
// returned alongside.
#![allow(clippy::result_large_err)]

use crate::beacon_snapshot::PreProcessingSnapshot;
use crate::block_verification_types::{AsBlock, BlockImportData, LookupBlock, RangeSyncBlock};
use crate::data_availability_checker::{
    AvailabilityCheckError, AvailableBlock, AvailableBlockData, MaybeAvailableBlock,
    verify_columns_against_block,
};
use crate::data_column_verification::GossipDataColumnError;
use crate::execution_payload::{
    NotifyExecutionLayer, PayloadNotifier, validate_execution_payload_for_gossip,
};
use crate::kzg_utils::blobs_to_data_column_sidecars;
use crate::observed_block_producers::SeenBlock;
use crate::payload_envelope_verification::EnvelopeError;
use crate::validator_monitor::HISTORIC_EPOCHS as VALIDATOR_MONITOR_HISTORIC_EPOCHS;
use crate::validator_pubkey_cache::ValidatorPubkeyCache;
use crate::{
    BeaconChain, BeaconChainError, BeaconChainTypes,
    beacon_chain::{BeaconForkChoice, ForkChoiceError},
    metrics,
};
use bls::{PublicKey, PublicKeyBytes};
use educe::Educe;
use eth_telemetry::orbit::Verification as OrbitVerification;
use eth2::types::{BlockGossip, EventKind};
use execution_layer::PayloadStatus;
pub use fork_choice::{AttestationFromBlock, ParentImportStatus, PayloadVerificationStatus};
use metrics::TryExt;
use parking_lot::RwLockReadGuard;
use proto_array::{Block as ProtoBlock, PayloadBlockHash};
use safe_arith::ArithError;
use slot_clock::SlotClock;
use ssz::Encode;
use ssz_derive::{Decode, Encode};
use state_processing::per_block_processing::errors::IntoWithIndex;
use state_processing::per_block_processing::{
    izar::{
        verify_execution_request_list_lengths_izar, verify_gossip_signature_lengths,
        verify_signature_counts,
    },
    process_operations::verify_operation_list_lengths,
    verify_execution_request_list_lengths,
};
use state_processing::{
    AllCaches, BlockProcessingError, BlockSignatureStrategy, ConsensusContext,
    GloasVerificationContext, SlotProcessingError, VerifyBlockRoot,
    block_signature_verifier::{
        BlockSignatureVerifier, Error as BlockSignatureVerifierError, OrdinaryXmssStats,
    },
    builder_deposits_cache::OnboardBuildersCache,
    per_block_processing, per_slot_processing,
    state_advance::partial_state_advance,
};
use std::borrow::Cow;
use std::fmt::Debug;
use std::fs;
use std::io::Write;
use std::sync::Arc;
use store::{Error as DBError, KeyValueStore};
use strum::{AsRefStr, IntoStaticStr};
use task_executor::JoinHandle;
use tracing::{Instrument, Span, debug, debug_span, error, info_span, instrument};
use types::{
    BeaconBlockRef, BeaconState, BeaconStateError, BlobsList, ChainSpec, ColumnIndex,
    DataColumnSidecarList, Epoch, EthSpec, ExecutionBlockHash, FullPayload, Hash256,
    InconsistentFork, KzgProofs, RelativeEpoch, SignedBeaconBlock, SignedBeaconBlockHeader, Slot,
    XmssPublicKey, data::DataColumnSidecarError,
};

/// Maximum block slot number. Block with slots bigger than this constant will NOT be processed.
const MAXIMUM_BLOCK_SLOT_NUMBER: u64 = 4_294_967_296; // 2^32

/// If true, everytime a block is processed the pre-state, post-state and block are written to SSZ
/// files in the temp directory.
///
/// Only useful for testing.
const WRITE_BLOCK_PROCESSING_SSZ: bool = cfg!(feature = "write_ssz_files");

/// Returned when a block was not verified. A block is not verified for two reasons:
///
/// - The block is malformed/invalid (indicated by all results other than `BeaconChainError`.
/// - We encountered an error whilst trying to verify the block (a `BeaconChainError`).
#[derive(Debug, AsRefStr, IntoStaticStr)]
pub enum BlockError {
    /// The parent block was unknown.
    ///
    /// ## Peer scoring
    ///
    /// It's unclear if this block is valid, but it cannot be processed without already knowing
    /// its parent.
    ParentUnknown {
        parent_root: Hash256,
        parent_block_hash: Option<ExecutionBlockHash>,
    },
    /// The block slot is greater than the present slot.
    ///
    /// ## Peer scoring
    ///
    /// Assuming the local clock is correct, the peer has sent an invalid message.
    FutureSlot {
        present_slot: Slot,
        block_slot: Slot,
    },
    /// The block state_root does not match the generated state.
    ///
    /// ## Peer scoring
    ///
    /// The peer has incompatible state transition logic and is faulty.
    StateRootMismatch {
        block: Hash256,
        local: Hash256,
    },
    /// The block was a genesis block, these blocks cannot be re-imported.
    GenesisBlock,
    /// The slot is finalized, no need to import.
    ///
    /// ## Peer scoring
    ///
    /// It's unclear if this block is valid, but this block is for a finalized slot and is
    /// therefore useless to us.
    WouldRevertFinalizedSlot {
        block_slot: Slot,
        finalized_slot: Slot,
    },
    /// The block conflicts with finalization, no need to propagate.
    ///
    /// ## Peer scoring
    ///
    /// It's unclear if this block is valid, but it conflicts with finality and shouldn't be
    /// imported.
    NotFinalizedDescendant {
        block_parent_root: Hash256,
    },
    /// Block is already known and valid, no need to re-import.
    ///
    /// ## Peer scoring
    ///
    /// The block is valid and we have already imported a block with this hash.
    DuplicateFullyImported(Hash256),
    /// Block has already been seen on gossip but has not necessarily finished being imported.
    ///
    /// ## Peer scoring
    ///
    /// The block could be valid, or invalid. We don't know.
    DuplicateImportStatusUnknown(Hash256),
    /// The block slot exceeds the MAXIMUM_BLOCK_SLOT_NUMBER.
    ///
    /// ## Peer scoring
    ///
    /// We set a very, very high maximum slot number and this block exceeds it. There's no good
    /// reason to be sending these blocks, they're from future slots.
    ///
    /// The block is invalid and the peer is faulty.
    BlockSlotLimitReached,
    /// The `BeaconBlock` has a `proposer_index` that does not match the index we computed locally.
    ///
    /// ## Peer scoring
    ///
    /// The block is invalid and the peer is faulty.
    IncorrectBlockProposer {
        block: u64,
        local_shuffling: u64,
    },
    /// The `block.proposal_index` is not known.
    ///
    /// ## Peer scoring
    ///
    /// The block is invalid and the peer is faulty.
    UnknownValidator(u64),
    /// A signature in the block is invalid
    ///
    /// ## Peer scoring
    ///
    /// The block is invalid and the peer is faulty.
    InvalidSignature(InvalidSignature),
    /// The provided block is not from a later slot than its parent.
    ///
    /// ## Peer scoring
    ///
    /// The block is invalid and the peer is faulty.
    BlockIsNotLaterThanParent {
        block_slot: Slot,
        parent_slot: Slot,
    },
    /// At least one block in the chain segment did not have it's parent root set to the root of
    /// the prior block.
    ///
    /// ## Peer scoring
    ///
    /// The chain of blocks is invalid and the peer is faulty.
    NonLinearParentRoots,
    /// The slots of the blocks in the chain segment were not strictly increasing. I.e., a child
    /// had lower slot than a parent.
    ///
    /// ## Peer scoring
    ///
    /// The chain of blocks is invalid and the peer is faulty.
    NonLinearSlots,
    /// The block failed the specification's `per_block_processing` function, it is invalid.
    ///
    /// ## Peer scoring
    ///
    /// The block is invalid and the peer is faulty.
    PerBlockProcessingError(BlockProcessingError),
    /// There was an error whilst processing the block. It is not necessarily invalid.
    ///
    /// ## Peer scoring
    ///
    /// We were unable to process this block due to an internal error. It's unclear if the block is
    /// valid.
    BeaconChainError(Box<BeaconChainError>),
    /// There was an error whilst verifying weak subjectivity. This block conflicts with the
    /// configured weak subjectivity checkpoint and was not imported.
    ///
    /// ## Peer scoring
    ///
    /// The block is invalid and the peer is faulty.
    WeakSubjectivityConflict,
    /// The block has the wrong structure for the fork at `block.slot`.
    ///
    /// ## Peer scoring
    ///
    /// The block is invalid and the peer is faulty.
    InconsistentFork(InconsistentFork),
    /// There was an error while validating the ExecutionPayload
    ///
    /// ## Peer scoring
    ///
    /// See `ExecutionPayloadError` for scoring information
    ExecutionPayloadError(ExecutionPayloadError),
    /// The block references an parent block which has an execution payload which was found to be
    /// invalid.
    ///
    /// ## Peer scoring
    ///
    /// The peer sent us an invalid block, we must penalise harshly.
    /// If it's actually our fault (e.g. our execution node database is corrupt) we have bigger
    /// problems to worry about than losing peers, and we're doing the network a favour by
    /// disconnecting.
    ParentExecutionPayloadInvalid {
        parent_root: Hash256,
    },
    /// This is a known invalid block that was listed in Lighthouses configuration.
    /// At the moment this error is only relevant as part of the Holesky network recovery efforts.
    KnownInvalidExecutionPayload(Hash256),
    /// The block is a slashable equivocation from the proposer.
    ///
    /// ## Peer scoring
    ///
    /// Honest peers shouldn't forward more than 1 equivocating block from the same proposer, so
    /// we penalise them with a mid-tolerance error.
    Slashable,
    /// The block and blob together failed validation.
    ///
    /// ## Peer scoring
    ///
    /// This error implies that the block satisfied all block validity conditions except consistency
    /// with the corresponding blob that we received over gossip/rpc. This is because availability
    /// checks are always done after all other checks are completed.
    /// This implies that either:
    /// 1. The block proposer is faulty
    /// 2. We received the blob over rpc and it is invalid (inconsistent w.r.t the block).
    /// 3. It is an internal error
    ///
    /// For all these cases, we cannot penalize the peer that gave us the block.
    ///
    /// TODO: We may need to penalize the peer that gave us a potentially invalid rpc blob.
    /// https://github.com/sigp/lighthouse/issues/4546
    AvailabilityCheck(AvailabilityCheckError),
    /// An internal error has occurred when processing the block or sidecars.
    ///
    /// ## Peer scoring
    ///
    /// We were unable to process this block due to an internal error. It's unclear if the block is
    /// valid.
    InternalError(String),
    /// The number of kzg commitments in the block exceed the max allowed blobs per block for
    /// the block's epoch.
    ///
    /// ## Peer scoring
    ///
    /// This block is invalid and the peer should be penalised.
    InvalidBlobCount {
        max_blobs_at_epoch: usize,
        block: usize,
    },
    /// The bid's parent_block_root does not match the block's parent_root.
    ///
    /// ## Peer scoring
    ///
    /// The block is invalid and the peer should be penalized.
    BidParentRootMismatch {
        bid_parent_root: Hash256,
        block_parent_root: Hash256,
    },
    /// The bid builds on an empty parent but does not match the expected empty block hash.
    ///
    /// ## Peer scoring
    ///
    /// The block is invalid and the peer should be penalized.
    EmptyParentPayloadHashMismatch {
        bid_parent_block_hash: ExecutionBlockHash,
        parent_latest_block_hash: ExecutionBlockHash,
    },
    /// The slot of a Gloas data column sidecar does not match the slot of its bid.
    ///
    /// ## Peer scoring
    ///
    /// The column is invalid and the peer that served `column_index` should be penalized.
    DataColumnSlotMismatch {
        column_index: ColumnIndex,
        block_slot: Slot,
        data_column_slot: Slot,
    },
    EnvelopeError(Box<EnvelopeError>),
}

/// The XMSS public key of the validator at `validator_index`, as the head state has it.
///
/// Gossip verification checks the signatures of Izar messages against the head state, as the
/// spec does. A validator that another branch created is not seen until that branch is the
/// head.
pub(crate) fn head_xmss_pubkey<T: BeaconChainTypes>(
    chain: &BeaconChain<T>,
    validator_index: u64,
) -> Result<XmssPublicKey, BlockError> {
    let head = chain.canonical_head.cached_head();
    let state = &head.snapshot.beacon_state;
    if validator_index as usize >= state.validators().len() {
        return Err(BlockError::UnknownValidator(validator_index));
    }
    state
        .get_validator_xmss_pubkey(validator_index as usize)
        .map_err(|e| BlockError::BeaconChainError(Box::new(e.into())))
}

/// Wraps the `BlockError` with the root of the block being computed to avoid
/// computing it again on error.
#[derive(Debug)]
pub struct BlockErrorWithRoot {
    /// Absent when the verification task fails without returning a computed root.
    /// Note: We should return the root in almost all cases.
    /// Only runtime failures can be returned without it.
    pub block_root: Option<Hash256>,
    pub error: Box<BlockError>,
}

impl BlockErrorWithRoot {
    pub fn into_block_error(self) -> BlockError {
        *self.error
    }
}

impl From<BeaconChainError> for BlockErrorWithRoot {
    fn from(error: BeaconChainError) -> Self {
        Self {
            block_root: None,
            error: Box::new(error.into()),
        }
    }
}

/// Which specific signature(s) are invalid in a SignedBeaconBlock
#[derive(Debug)]
pub enum InvalidSignature {
    // The outer signature in a SignedBeaconBlock
    ProposerSignature,
    // One or more signatures in BeaconBlockBody
    BlockBodySignatures,
    // One or more signatures in SignedBeaconBlock
    Unknown,
}

impl From<AvailabilityCheckError> for BlockError {
    fn from(e: AvailabilityCheckError) -> Self {
        Self::AvailabilityCheck(e)
    }
}

/// Returned when block validation failed due to some issue verifying
/// the execution payload.
#[derive(Debug, IntoStaticStr)]
pub enum ExecutionPayloadError {
    /// Error occurred during engine_executePayload
    ///
    /// ## Peer scoring
    ///
    /// Some issue with our configuration, do not penalize peer
    RequestFailed(execution_layer::Error),
    /// The execution engine returned INVALID for the payload
    ///
    /// ## Peer scoring
    ///
    /// The block is invalid and the peer is faulty
    RejectedByExecutionEngine { status: PayloadStatus },
    /// The execution payload timestamp does not match the slot
    ///
    /// ## Peer scoring
    ///
    /// The block is invalid and the peer is faulty
    InvalidPayloadTimestamp { expected: u64, found: u64 },
    /// The `TERMINAL_BLOCK_HASH` is set, but the block has not reached the
    /// `TERMINAL_BLOCK_HASH_ACTIVATION_EPOCH`.
    ///
    /// ## Peer scoring
    ///
    /// The block is invalid and the peer sent us a block that passes gossip propagation conditions,
    /// but is invalid upon further verification.
    InvalidActivationEpoch {
        activation_epoch: Epoch,
        epoch: Epoch,
    },
    /// The execution node is syncing but we fail the conditions for optimistic sync
    ///
    /// ## Peer scoring
    ///
    /// The peer is not necessarily invalid.
    UnverifiedNonOptimisticCandidate,
}

impl ExecutionPayloadError {
    pub fn penalize_peer(&self) -> bool {
        // This match statement should never have a default case so that we are
        // always forced to consider here whether or not to penalize a peer when
        // we add a new error condition.
        match self {
            // The peer has nothing to do with this error, do not penalize them.
            ExecutionPayloadError::RequestFailed(_) => false,
            // An honest optimistic node may propagate blocks which are rejected by an EE, do not
            // penalize them.
            ExecutionPayloadError::RejectedByExecutionEngine { .. } => false,
            // This is a trivial gossip validation condition, there is no reason for an honest peer
            // to propagate a block with an invalid payload time stamp.
            ExecutionPayloadError::InvalidPayloadTimestamp { .. } => true,
            // This condition is checked *after* gossip propagation, therefore penalizing gossip
            // peers for this block would be unfair. There may be an argument to penalize RPC
            // blocks, since even an optimistic node shouldn't verify this block. We will remove the
            // penalties for all block imports to keep things simple.
            ExecutionPayloadError::InvalidActivationEpoch { .. } => false,
            // Do not penalize the peer since it's not their fault that *we're* optimistic.
            ExecutionPayloadError::UnverifiedNonOptimisticCandidate => false,
        }
    }
}

impl From<execution_layer::Error> for ExecutionPayloadError {
    fn from(e: execution_layer::Error) -> Self {
        ExecutionPayloadError::RequestFailed(e)
    }
}

impl From<ExecutionPayloadError> for BlockError {
    fn from(e: ExecutionPayloadError) -> Self {
        BlockError::ExecutionPayloadError(e)
    }
}

impl From<InconsistentFork> for BlockError {
    fn from(e: InconsistentFork) -> Self {
        BlockError::InconsistentFork(e)
    }
}

impl std::fmt::Display for BlockError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{:?}", self)
    }
}

impl From<BlockSignatureVerifierError> for BlockError {
    fn from(e: BlockSignatureVerifierError) -> Self {
        match e {
            // Make a special distinction for `IncorrectBlockProposer` since it indicates an
            // invalid block, not an internal error.
            BlockSignatureVerifierError::IncorrectBlockProposer {
                block,
                local_shuffling,
            } => BlockError::IncorrectBlockProposer {
                block,
                local_shuffling,
            },
            e => BlockError::BeaconChainError(
                BeaconChainError::BlockSignatureVerifierError(e).into(),
            ),
        }
    }
}

impl From<BeaconChainError> for BlockError {
    fn from(e: BeaconChainError) -> Self {
        BlockError::BeaconChainError(e.into())
    }
}

impl From<BeaconStateError> for BlockError {
    fn from(e: BeaconStateError) -> Self {
        BlockError::BeaconChainError(BeaconChainError::BeaconStateError(e).into())
    }
}

impl From<SlotProcessingError> for BlockError {
    fn from(e: SlotProcessingError) -> Self {
        BlockError::BeaconChainError(BeaconChainError::SlotProcessingError(e).into())
    }
}

impl From<DBError> for BlockError {
    fn from(e: DBError) -> Self {
        BlockError::BeaconChainError(BeaconChainError::DBError(e).into())
    }
}

impl From<ArithError> for BlockError {
    fn from(e: ArithError) -> Self {
        BlockError::BeaconChainError(BeaconChainError::ArithError(e).into())
    }
}

/// Stores information about verifying a payload against an execution engine.
#[derive(Debug, PartialEq, Clone, Encode, Decode)]
pub struct PayloadVerificationOutcome {
    pub payload_verification_status: PayloadVerificationStatus,
}

/// The set of errors that can occur while notifying the execution layer of a new payload.
///
/// This is deliberately narrow: notifying the EL can only fail in these two ways. The type is
/// shared by both the pre-Gloas block import path and the Gloas payload envelope path so that
/// neither pipeline has to borrow the other's error enum. It converts cleanly into both
/// [`BlockError`] and [`EnvelopeError`](crate::payload_envelope_verification::EnvelopeError) at the
/// point where the verification handle is consumed.
#[derive(Debug)]
pub enum PayloadVerificationError {
    /// The execution payload was rejected by, or could not be sent to, the execution engine.
    ExecutionPayloadError(ExecutionPayloadError),
    /// An internal error occurred while notifying the execution layer.
    BeaconChainError(Box<BeaconChainError>),
}

impl From<ExecutionPayloadError> for PayloadVerificationError {
    fn from(e: ExecutionPayloadError) -> Self {
        PayloadVerificationError::ExecutionPayloadError(e)
    }
}

impl From<BeaconChainError> for PayloadVerificationError {
    fn from(e: BeaconChainError) -> Self {
        PayloadVerificationError::BeaconChainError(Box::new(e))
    }
}

impl From<BeaconStateError> for PayloadVerificationError {
    fn from(e: BeaconStateError) -> Self {
        PayloadVerificationError::BeaconChainError(Box::new(BeaconChainError::BeaconStateError(e)))
    }
}

impl From<PayloadVerificationError> for BlockError {
    fn from(e: PayloadVerificationError) -> Self {
        match e {
            PayloadVerificationError::ExecutionPayloadError(e) => {
                BlockError::ExecutionPayloadError(e)
            }
            PayloadVerificationError::BeaconChainError(e) => BlockError::BeaconChainError(e),
        }
    }
}

/// Information about invalid blocks which might still be slashable despite being invalid.
#[allow(clippy::enum_variant_names)]
pub enum BlockSlashInfo<TErr> {
    /// The block is invalid, but its proposer signature wasn't checked.
    SignatureNotChecked(SignedBeaconBlockHeader, TErr),
    /// The block's proposer signature is invalid, so it will never be slashable.
    SignatureInvalid(TErr),
    /// The signature is valid but the attestation is invalid in some other way.
    SignatureValid(SignedBeaconBlockHeader, TErr),
    /// The block has no BLS-signed header, which is what the slasher takes: it is an Izar block,
    /// whose header carries an XMSS signature.
    NoBlsSignedHeader(TErr),
}

impl BlockSlashInfo<BlockError> {
    pub fn from_early_error_block(header: SignedBeaconBlockHeader, e: BlockError) -> Self {
        match e {
            BlockError::InvalidSignature(InvalidSignature::ProposerSignature) => {
                BlockSlashInfo::SignatureInvalid(e)
            }
            // `InvalidSignature` could indicate any signature in the block, so we want
            // to recheck the proposer signature alone.
            _ => BlockSlashInfo::SignatureNotChecked(header, e),
        }
    }

    /// Builds the slash info of `error` with the BLS-signed header of `block`.
    ///
    /// The header is only computed here, on an error path: computing it involves some hashing
    /// and takes ~13ms, which we DO NOT want to do on the hot path of block processing (prior to
    /// sending newPayload pre-Gloas).
    ///
    /// An Izar block has no BLS-signed header: its error is kept and nothing is given to the
    /// slasher.
    fn with_header_of<E: EthSpec>(
        block: &SignedBeaconBlock<E>,
        error: BlockError,
        slash_info: impl FnOnce(SignedBeaconBlockHeader, BlockError) -> Self,
    ) -> Self {
        match block.signed_block_header() {
            Ok(header) => slash_info(header, error),
            Err(_) => BlockSlashInfo::NoBlsSignedHeader(error),
        }
    }
}

impl BlockSlashInfo<GossipDataColumnError> {
    pub fn from_early_error_data_column(
        header: SignedBeaconBlockHeader,
        e: GossipDataColumnError,
    ) -> Self {
        match e {
            GossipDataColumnError::ProposalSignatureInvalid => BlockSlashInfo::SignatureInvalid(e),
            // `InvalidSignature` could indicate any signature in the block, so we want
            // to recheck the proposer signature alone.
            _ => BlockSlashInfo::SignatureNotChecked(header, e),
        }
    }
}

/// Process invalid blocks to see if they are suitable for the slasher.
///
/// If no slasher is configured, this is a no-op.
pub(crate) fn process_block_slash_info<T: BeaconChainTypes, TErr: BlockBlobError>(
    chain: &BeaconChain<T>,
    slash_info: BlockSlashInfo<TErr>,
) -> TErr {
    if let Some(slasher) = chain.slasher.as_ref() {
        let (verified_header, error) = match slash_info {
            BlockSlashInfo::SignatureNotChecked(header, e) => {
                if verify_header_signature::<_, TErr>(chain, &header).is_ok() {
                    (header, e)
                } else {
                    return e;
                }
            }
            BlockSlashInfo::SignatureInvalid(e) | BlockSlashInfo::NoBlsSignedHeader(e) => return e,
            BlockSlashInfo::SignatureValid(header, e) => (header, e),
        };

        slasher.accept_block_header(verified_header);
        error
    } else {
        match slash_info {
            BlockSlashInfo::SignatureNotChecked(_, e)
            | BlockSlashInfo::SignatureInvalid(e)
            | BlockSlashInfo::SignatureValid(_, e)
            | BlockSlashInfo::NoBlsSignedHeader(e) => e,
        }
    }
}

/// Verify all signatures (except deposit signatures) on all blocks in the `chain_segment`. If all
/// signatures are valid, the `chain_segment` is mapped to a `Vec<SignatureVerifiedBlock>` that can
/// later be transformed into a `ExecutionPendingBlock` without re-checking the signatures. If any
/// signature in the block is invalid, an `Err` is returned (it is not possible to known _which_
/// signature was invalid).
///
/// Also performs kzg verification on columns if they exist.
/// ## Errors
///
/// The given `chain_segment` must contain only blocks from the same epoch, otherwise an error
/// will be returned.
#[instrument(skip_all)]
pub fn signature_verify_chain_segment<T: BeaconChainTypes>(
    mut chain_segment: Vec<(Hash256, RangeSyncBlock<T::EthSpec>)>,
    chain: &BeaconChain<T>,
) -> Result<Vec<SignatureVerifiedBlock<T>>, BlockError> {
    if chain_segment.is_empty() {
        return Ok(vec![]);
    }

    let mut orbit = (eth_telemetry::orbit_global().is_some()
        && chain_segment
            .first()
            .is_some_and(|(_, block)| block.as_block().fork_name_unchecked().izar_enabled()))
    .then(|| {
        let observations = chain_segment
            .iter()
            .map(|(root, block)| {
                OrbitVerification::new(block.slot().as_u64(), || Some(format!("{root:#x}")), None)
            })
            .collect::<Vec<_>>();
        let stats = (0..observations.len())
            .map(|_| OrdinaryXmssStats::default())
            .collect::<Vec<_>>();
        (observations, stats)
    });
    let (first_root, first_block) = chain_segment.remove(0);
    let (mut parent, first_block) = load_parent(first_block, chain).inspect_err(|error| {
        if let (BlockError::ParentUnknown { .. }, Some((observations, _))) = (error, orbit.as_mut())
        {
            for observation in observations.iter_mut().flatten() {
                observation.deferred();
            }
        }
    })?;
    let slot = first_block.slot();
    chain_segment.insert(0, (first_root, first_block));

    let highest_slot = chain_segment
        .last()
        .map(|(_, block)| block.slot())
        .unwrap_or_else(|| slot);

    let state = cheap_state_advance_to_obtain_committees::<_, BlockError>(
        &mut parent.pre_state,
        parent.beacon_state_root,
        highest_slot,
        chain.builder_onboarding_cache.as_deref(),
        &chain.spec,
    )?;

    let mut signature_verified_blocks = Vec::with_capacity(chain_segment.len());

    for (block_root, block) in chain_segment {
        let consensus_context =
            ConsensusContext::new(block.slot()).set_current_block_root(block_root);
        // This gets columns from the block for pre-gloas and from the envelope for
        // post gloas.
        if let Some(columns) = block.data_columns() {
            verify_columns_against_block(&chain.kzg, block.as_block(), &columns)?;
        }
        let (available_block, _envelope) = block.into_available_block()?;
        signature_verified_blocks.push(SignatureVerifiedBlock {
            block: MaybeAvailableBlock::Available(available_block),
            block_root,
            parent: None,
            consensus_context,
        });
    }

    // verify signatures
    let pubkey_cache = get_validator_pubkey_cache(chain)?;
    let mut signature_verifier = get_signature_verifier(&state, &pubkey_cache, &chain.spec);
    for (index, svb) in signature_verified_blocks.iter_mut().enumerate() {
        let stats = orbit.as_mut().and_then(|(_, stats)| stats.get_mut(index));
        signature_verifier.include_all_signatures_observed(
            svb.block.as_block(),
            &mut svb.consensus_context,
            stats,
        )?;
    }
    let signature_result = if let Some((observations, stats)) = orbit.as_mut() {
        let result = signature_verifier.verify_observed(stats);
        for (observation, stats) in observations.iter_mut().zip(stats) {
            finish_orbit_verification(observation.as_mut(), stats, result.is_ok());
        }
        result
    } else {
        signature_verifier.verify()
    };
    if signature_result.is_err() {
        return Err(BlockError::InvalidSignature(InvalidSignature::Unknown));
    }

    drop(pubkey_cache);

    if let Some(signature_verified_block) = signature_verified_blocks.first_mut() {
        signature_verified_block.parent = Some(parent);
    }

    Ok(signature_verified_blocks)
}

/// A wrapper around a `SignedBeaconBlock` that indicates it has been approved for re-gossiping on
/// the p2p network.
#[derive(Educe)]
#[educe(Debug(bound(T: BeaconChainTypes)))]
pub struct GossipVerifiedBlock<T: BeaconChainTypes> {
    pub block: Arc<SignedBeaconBlock<T::EthSpec>>,
    pub block_root: Hash256,
    #[educe(Debug(ignore))]
    orbit: Option<Box<OrbitVerification>>,
    parent: Option<PreProcessingSnapshot<T::EthSpec>>,
    consensus_context: ConsensusContext<T::EthSpec>,
}

/// A wrapper around a `SignedBeaconBlock` that indicates that all signatures (except the deposit
/// signatures) have been verified.
pub struct SignatureVerifiedBlock<T: BeaconChainTypes> {
    block: MaybeAvailableBlock<T::EthSpec>,
    block_root: Hash256,
    parent: Option<PreProcessingSnapshot<T::EthSpec>>,
    consensus_context: ConsensusContext<T::EthSpec>,
}

/// Used to await the result of executing payload with an EE.
pub type PayloadVerificationHandle =
    JoinHandle<Option<Result<PayloadVerificationOutcome, PayloadVerificationError>>>;

/// A wrapper around a `SignedBeaconBlock` that indicates that this block is fully verified and
/// ready to import into the `BeaconChain`. The validation includes:
///
/// - Parent is known
/// - Signatures
/// - State root check
/// - Block processing
///
/// Note: a `ExecutionPendingBlock` is not _forever_ valid to be imported, it may later become invalid
/// due to finality or some other event. A `ExecutionPendingBlock` should be imported into the
/// `BeaconChain` immediately after it is instantiated.
pub struct ExecutionPendingBlock<T: BeaconChainTypes> {
    pub block: MaybeAvailableBlock<T::EthSpec>,
    pub import_data: BlockImportData<T::EthSpec>,
    pub payload_verification_handle: PayloadVerificationHandle,
}

pub trait IntoGossipVerifiedBlock<T: BeaconChainTypes>: Sized {
    fn into_gossip_verified_block(
        self,
        chain: &BeaconChain<T>,
    ) -> Result<GossipVerifiedBlock<T>, BlockError>;
    fn inner_block(&self) -> Arc<SignedBeaconBlock<T::EthSpec>>;
}

impl<T: BeaconChainTypes> IntoGossipVerifiedBlock<T> for GossipVerifiedBlock<T> {
    fn into_gossip_verified_block(
        self,
        _chain: &BeaconChain<T>,
    ) -> Result<GossipVerifiedBlock<T>, BlockError> {
        Ok(self)
    }
    fn inner_block(&self) -> Arc<SignedBeaconBlock<T::EthSpec>> {
        self.block_cloned()
    }
}

impl<T: BeaconChainTypes> IntoGossipVerifiedBlock<T> for Arc<SignedBeaconBlock<T::EthSpec>> {
    fn into_gossip_verified_block(
        self,
        chain: &BeaconChain<T>,
    ) -> Result<GossipVerifiedBlock<T>, BlockError> {
        GossipVerifiedBlock::new(self, chain).map_err(BlockErrorWithRoot::into_block_error)
    }

    fn inner_block(&self) -> Arc<SignedBeaconBlock<T::EthSpec>> {
        self.clone()
    }
}

pub fn build_blob_data_column_sidecars<T: BeaconChainTypes>(
    chain: &BeaconChain<T>,
    block: &SignedBeaconBlock<T::EthSpec, FullPayload<T::EthSpec>>,
    blobs: BlobsList<T::EthSpec>,
    kzg_cell_proofs: KzgProofs<T::EthSpec>,
) -> Result<DataColumnSidecarList<T::EthSpec>, DataColumnSidecarError> {
    // Only attempt to build data columns if blobs is non empty to avoid skewing the metrics.
    if blobs.is_empty() {
        return Ok(vec![]);
    }

    let mut timer = metrics::start_timer_vec(
        &metrics::DATA_COLUMN_SIDECAR_COMPUTATION,
        &[&blobs.len().to_string()],
    );
    let blob_refs = blobs.iter().collect::<Vec<_>>();
    let sidecars = blobs_to_data_column_sidecars(
        &blob_refs,
        kzg_cell_proofs.to_vec(),
        block,
        &chain.kzg,
        &chain.spec,
    )
    .discard_timer_on_break(&mut timer)?;
    drop(timer);
    Ok(sidecars)
}

/// Implemented on types that can be converted into a `ExecutionPendingBlock`.
///
/// Used to allow functions to accept blocks at various stages of verification.
pub trait IntoExecutionPendingBlock<T: BeaconChainTypes>: Sized {
    #[instrument(skip_all, level = "debug")]
    fn into_execution_pending_block(
        self,
        block_root: Hash256,
        chain: &Arc<BeaconChain<T>>,
        notify_execution_layer: NotifyExecutionLayer,
    ) -> Result<ExecutionPendingBlock<T>, BlockError> {
        self.into_execution_pending_block_slashable(block_root, chain, notify_execution_layer)
            .inspect(|execution_pending| {
                // Supply valid block to slasher, which takes BLS-signed headers: an Izar block has
                // none.
                if let Some(slasher) = chain.slasher.as_ref()
                    && let Ok(header) = execution_pending.block.signed_block_header()
                {
                    slasher.accept_block_header(header);
                }
            })
            .map_err(|slash_info| process_block_slash_info::<_, BlockError>(chain, slash_info))
    }

    /// Convert the block to fully-verified form while producing data to aid checking slashability.
    fn into_execution_pending_block_slashable(
        self,
        block_root: Hash256,
        chain: &Arc<BeaconChain<T>>,
        notify_execution_layer: NotifyExecutionLayer,
    ) -> Result<ExecutionPendingBlock<T>, BlockSlashInfo<BlockError>>;

    fn block(&self) -> &SignedBeaconBlock<T::EthSpec>;
    fn block_cloned(&self) -> Arc<SignedBeaconBlock<T::EthSpec>>;
}

impl<T: BeaconChainTypes> GossipVerifiedBlock<T> {
    /// Instantiates `Self`, a wrapper that indicates the given `block` is safe to be re-gossiped
    /// on the p2p network.
    ///
    /// Returns an error if the block is invalid, or if the block was unable to be verified.
    pub fn new(
        block: Arc<SignedBeaconBlock<T::EthSpec>>,
        chain: &BeaconChain<T>,
    ) -> Result<Self, BlockErrorWithRoot> {
        Self::new_observed(block, chain, None)
    }

    #[instrument(name = "verify_gossip_block", skip_all, fields(block_root = tracing::field::Empty))]
    pub(crate) fn new_observed(
        block: Arc<SignedBeaconBlock<T::EthSpec>>,
        chain: &BeaconChain<T>,
        cl_processing: Option<eth_telemetry::Reference>,
    ) -> Result<Self, BlockErrorWithRoot> {
        // If the block is valid for gossip we don't supply it to the slasher here because
        // we assume it will be transformed into a fully verified block. We *do* need to supply
        // it to the slasher if an error occurs, because that's the end of this block's journey,
        // and it could be a repeat proposal (a likely cause for slashing!).
        //
        // The slasher takes BLS-signed headers. An Izar block has none, so nothing of it is supplied.
        let header = block.signed_block_header().ok();
        // The `SignedBeaconBlock` and `SignedBeaconBlockHeader` have the same canonical root,
        // but it's way quicker to calculate root of the header since the hash of the tree rooted
        // at `BeaconBlockBody` is already computed in the header.
        let block_root = header
            .as_ref()
            .map_or_else(|| block.canonical_root(), get_block_header_root);
        Span::current().record("block_root", block_root.to_string());
        let mut orbit = if block.fork_name_unchecked().izar_enabled() {
            OrbitVerification::new(
                block.slot().as_u64(),
                || Some(format!("{block_root:#x}")),
                cl_processing,
            )
        } else {
            None
        };
        Self::new_without_slasher_checks(block, block_root, chain)
            .map(|mut verified| {
                verified.orbit = orbit.take().map(Box::new);
                verified
            })
            .map_err(|e| match header {
                Some(header) => process_block_slash_info::<_, BlockError>(
                    chain,
                    BlockSlashInfo::from_early_error_block(header, e),
                ),
                None => e,
            })
            .map_err(|error| {
                if let Some(observation) = orbit.as_mut() {
                    match error {
                        BlockError::ParentUnknown { .. } | BlockError::FutureSlot { .. } => {
                            observation.deferred()
                        }
                        BlockError::DuplicateImportStatusUnknown(_)
                        | BlockError::DuplicateFullyImported(_) => observation.ignore(),
                        _ => {}
                    }
                }
                BlockErrorWithRoot {
                    block_root: Some(block_root),
                    error: Box::new(error),
                }
            })
    }

    /// As for new, but doesn't pass the block to the slasher.
    fn new_without_slasher_checks(
        block: Arc<SignedBeaconBlock<T::EthSpec>>,
        block_root: Hash256,
        chain: &BeaconChain<T>,
    ) -> Result<Self, BlockError> {
        // Ensure the block is the correct structure for the fork at `block.slot()`.
        block
            .fork_name(&chain.spec)
            .map_err(BlockError::InconsistentFork)?;

        // Do not gossip or process blocks from future slots.
        let present_slot_with_tolerance = chain
            .slot_clock
            .now_with_future_tolerance(chain.spec.maximum_gossip_clock_disparity())
            .ok_or(BeaconChainError::UnableToReadSlot)?;
        if block.slot() > present_slot_with_tolerance {
            return Err(BlockError::FutureSlot {
                present_slot: present_slot_with_tolerance,
                block_slot: block.slot(),
            });
        }

        // Do not gossip blocks that claim to contain more blobs than the max allowed
        // at the given block epoch.
        if let Some(blob_kzg_commitments_len) = block.message().blob_kzg_commitments_len() {
            let max_blobs_at_epoch = chain
                .spec
                .max_blobs_per_block(block.slot().epoch(T::EthSpec::slots_per_epoch()))
                as usize;
            if blob_kzg_commitments_len > max_blobs_at_epoch {
                return Err(BlockError::InvalidBlobCount {
                    max_blobs_at_epoch,
                    block: blob_kzg_commitments_len,
                });
            }
        }

        if let Ok(parent_execution_requests) = block.message().body().parent_execution_requests() {
            verify_operation_list_lengths(block.message().body())
                .map_err(BlockError::PerBlockProcessingError)?;
            verify_execution_request_list_lengths(parent_execution_requests)
                .map_err(BlockError::PerBlockProcessingError)?;
        }

        // [New in Izar] The same for the Izar lists, and the attestation signatures of the block,
        // those of its attester slashings included, are within the limit. No SSZ type bounds
        // their number, so it is checked before any signature is verified.
        if let Ok(parent_execution_requests) =
            block.message().body().parent_execution_requests_izar()
        {
            verify_operation_list_lengths(block.message().body())
                .map_err(BlockError::PerBlockProcessingError)?;
            verify_execution_request_list_lengths_izar(parent_execution_requests)
                .map_err(BlockError::PerBlockProcessingError)?;
            verify_signature_counts(block.message().body(), &chain.spec)
                .map_err(BlockError::PerBlockProcessingError)?;
            verify_gossip_signature_lengths(block.message().body())
                .map_err(BlockError::PerBlockProcessingError)?;
        }

        // Do not gossip a block from a finalized slot.
        check_block_against_finalized_slot(block.message(), block_root, chain)?;

        // Check if the block is already known. We know it is post-finalization, so it is
        // sufficient to check the fork choice.
        //
        // In normal operation this isn't necessary, however it is useful immediately after a
        // reboot if the `observed_block_producers` cache is empty. In that case, without this
        // check, we will load the parent and state from disk only to find out later that we
        // already know this block.
        let fork_choice_read_lock = chain.canonical_head.fork_choice_read_lock();
        if fork_choice_read_lock.contains_block(&block_root) {
            return Err(BlockError::DuplicateFullyImported(block_root));
        }

        // Do not process a block that is known to be invalid.
        chain.check_invalid_block_roots(block_root)?;

        // Do not process a block that doesn't descend from the finalized root.
        //
        // We check this *before* we load the parent so that we can return a more detailed error.
        let block = check_block_is_finalized_checkpoint_or_descendant(
            chain,
            &fork_choice_read_lock,
            block,
        )?;

        let block_epoch = block.slot().epoch(T::EthSpec::slots_per_epoch());
        let (parent_block, block) =
            verify_parent_block_and_envelope_are_known::<T>(&fork_choice_read_lock, block)?;

        if let Ok(bid) = block.message().body().execution_payload_bid() {
            // [New in Gloas]: Verify bid.parent_block_root matches block.parent_root.
            if bid.parent_block_root != block.message().parent_root() {
                return Err(BlockError::BidParentRootMismatch {
                    bid_parent_root: bid.parent_block_root,
                    block_parent_root: block.message().parent_root(),
                });
            }

            // [New in Gloas:EIP7732]
            // [REJECT] If the parent is not full, the bid builds on the parent's execution head.
            //
            // A pre-Gloas parent embeds its payload, so both hashes are that payload's hash, which
            // the Gloas upgrade sets as `latest_block_hash`.
            if let PayloadBlockHash::Hash(parent_full_payload_hash) = parent_block.block_hash()
                && !block.is_parent_block_full(parent_full_payload_hash)
                && let PayloadBlockHash::Hash(parent_latest_block_hash) =
                    parent_block.head_payload_block_hash(proto_array::PayloadStatus::Empty)
                && bid.parent_block_hash != parent_latest_block_hash
            {
                return Err(BlockError::EmptyParentPayloadHashMismatch {
                    bid_parent_block_hash: bid.parent_block_hash,
                    parent_latest_block_hash,
                });
            }
        }

        drop(fork_choice_read_lock);

        // Track the number of skip slots between the block and its parent.
        metrics::set_gauge(
            &metrics::GOSSIP_BEACON_BLOCK_SKIPPED_SLOTS,
            block
                .slot()
                .as_u64()
                .saturating_sub(1)
                .saturating_sub(parent_block.slot.into()) as i64,
        );

        // Paranoid check to prevent propagation of blocks that don't form a legitimate chain.
        //
        // This is not in the spec, but @protolambda tells me that the majority of other clients are
        // already doing it. For reference:
        //
        // https://github.com/ethereum/eth2.0-specs/pull/2196
        if parent_block.slot >= block.slot() {
            return Err(BlockError::BlockIsNotLaterThanParent {
                block_slot: block.slot(),
                parent_slot: parent_block.slot,
            });
        }

        let proposer_shuffling_decision_block =
            parent_block.proposer_shuffling_root_for_child_block(block_epoch, &chain.spec);

        let block_slot = block.slot();
        let mut opt_parent = None;
        let proposer = chain.with_proposer_cache::<_, BlockError>(
            proposer_shuffling_decision_block,
            block_epoch,
            |proposers| proposers.get_slot::<T::EthSpec>(block_slot),
            || {
                // The proposer index was *not* cached and we must load the parent in order to
                // determine the proposer index.
                let (mut parent, _) = load_parent(block.clone(), chain)?;
                let parent_state_root = if let Some(state_root) = parent.beacon_state_root {
                    state_root
                } else {
                    // This is potentially a little inefficient, although we are likely to need
                    // the state's hash eventually (if the block is valid), and we are also likely
                    // to already have the hash cached (if fetched from the state cache).
                    parent.pre_state.canonical_root()?
                };
                let parent_state = parent.pre_state.clone();
                opt_parent = Some(parent);
                Ok((parent_state_root, parent_state))
            },
        )?;
        let expected_proposer = proposer.index;
        let fork = proposer.fork;

        let signature_is_valid = if block.fork_name_unchecked().izar_enabled() {
            // [Modified in Izar] The block carries the XMSS signature of its proposer, checked
            // against the key of the proposer, as the head state has it.
            let pubkey = head_xmss_pubkey(chain, block.message().proposer_index())?;
            block.verify_signature_izar(
                Some(block_root),
                &pubkey,
                &fork,
                chain.genesis_validators_root,
                &chain.spec,
            )
        } else {
            let pubkeys = chain.head_pubkeys();
            let pubkey = pubkeys
                .get(block.message().proposer_index() as usize)
                .ok_or_else(|| BlockError::UnknownValidator(block.message().proposer_index()))?;
            block.verify_signature(
                Some(block_root),
                &pubkey,
                &fork,
                chain.genesis_validators_root,
                &chain.spec,
            )
        };

        if !signature_is_valid {
            return Err(BlockError::InvalidSignature(
                InvalidSignature::ProposerSignature,
            ));
        }

        chain
            .observed_slashable
            .write()
            .observe_slashable(block.slot(), block.message().proposer_index(), block_root)
            .map_err(|e| BlockError::BeaconChainError(Box::new(e.into())))?;
        // Now the signature is valid, store the proposal so we don't accept another from this
        // validator and slot.
        //
        // It's important to double-check that the proposer still hasn't been observed so we don't
        // have a race-condition when verifying two blocks simultaneously.
        let seen_block = chain
            .observed_block_producers
            .write()
            .observe_proposal(block_root, block.message())
            .map_err(|e| BlockError::BeaconChainError(Box::new(e.into())))?;

        if matches!(seen_block, SeenBlock::Slashable) {
            return Err(BlockError::Slashable);
        }

        if block.message().proposer_index() != expected_proposer as u64 {
            return Err(BlockError::IncorrectBlockProposer {
                block: block.message().proposer_index(),
                local_shuffling: expected_proposer as u64,
            });
        }

        // [New in Gloas]: Skip payload validation checks. The payload now arrives separately
        // via `ExecutionPayloadEnvelope`.
        if !chain
            .spec
            .fork_name_at_slot::<T::EthSpec>(block.slot())
            .gloas_enabled()
        {
            validate_execution_payload_for_gossip(&parent_block, block.message(), chain)?;
        }

        // The proposal is stored before the two checks above, so a block that failed them is seen
        // as a duplicate when it is received again. Report it as known only after it has passed
        // them, so that it fails with the same error as the first time.
        if matches!(seen_block, SeenBlock::Duplicate) {
            return Err(BlockError::DuplicateImportStatusUnknown(block_root));
        }

        // Beacon API block_gossip events
        if let Some(event_handler) = chain.event_handler.as_ref()
            && event_handler.has_block_gossip_subscribers()
        {
            event_handler.register(EventKind::BlockGossip(Box::new(BlockGossip {
                slot: block.slot(),
                block: block_root,
            })));
        }

        // Having checked the proposer index and the block root we can cache them.
        let consensus_context = ConsensusContext::new(block.slot())
            .set_current_block_root(block_root)
            .set_proposer_index(block.as_block().message().proposer_index());

        Ok(Self {
            block,
            block_root,
            parent: opt_parent,
            consensus_context,
            orbit: None,
        })
    }

    pub fn block_root(&self) -> Hash256 {
        self.block_root
    }

    pub fn defer_orbit_verification(&mut self) {
        if let Some(orbit) = &mut self.orbit {
            orbit.defer_for_reprocessing();
        }
    }
}

impl<T: BeaconChainTypes> IntoExecutionPendingBlock<T> for GossipVerifiedBlock<T> {
    /// Completes verification of the wrapped `block`.
    #[instrument(
        name = "gossip_block_into_execution_pending_block_slashable",
        level = "debug"
        skip_all,
    )]
    fn into_execution_pending_block_slashable(
        self,
        block_root: Hash256,
        chain: &Arc<BeaconChain<T>>,
        notify_execution_layer: NotifyExecutionLayer,
    ) -> Result<ExecutionPendingBlock<T>, BlockSlashInfo<BlockError>> {
        let execution_pending =
            SignatureVerifiedBlock::from_gossip_verified_block_check_slashable(self, chain)?;
        execution_pending.into_execution_pending_block_slashable(
            block_root,
            chain,
            notify_execution_layer,
        )
    }

    fn block(&self) -> &SignedBeaconBlock<T::EthSpec> {
        self.block.as_block()
    }

    fn block_cloned(&self) -> Arc<SignedBeaconBlock<T::EthSpec>> {
        self.block.clone()
    }
}

impl<T: BeaconChainTypes> SignatureVerifiedBlock<T> {
    /// Instantiates `Self`, a wrapper that indicates that all signatures (except the deposit
    /// signatures) are valid  (i.e., signed by the correct public keys).
    ///
    /// Returns an error if the block is invalid, or if the block was unable to be verified.
    pub fn new(
        block: MaybeAvailableBlock<T::EthSpec>,
        block_root: Hash256,
        chain: &BeaconChain<T>,
    ) -> Result<Self, BlockError> {
        let mut orbit = if block.as_block().fork_name_unchecked().izar_enabled() {
            OrbitVerification::new(
                block.slot().as_u64(),
                || Some(format!("{block_root:#x}")),
                None,
            )
        } else {
            None
        };
        // Ensure the block is the correct structure for the fork at `block.slot()`.
        block
            .as_block()
            .fork_name(&chain.spec)
            .map_err(BlockError::InconsistentFork)?;

        // Check whether the block is a banned block prior to loading the parent.
        chain.check_invalid_block_roots(block_root)?;

        let (mut parent, block) = load_parent(block, chain).inspect_err(|error| {
            if let (Some(orbit), BlockError::ParentUnknown { .. }) = (orbit.as_mut(), error) {
                orbit.deferred();
            }
        })?;

        let state = cheap_state_advance_to_obtain_committees::<_, BlockError>(
            &mut parent.pre_state,
            parent.beacon_state_root,
            block.slot(),
            chain.builder_onboarding_cache.as_deref(),
            &chain.spec,
        )?;

        let pubkey_cache = get_validator_pubkey_cache(chain)?;

        let mut signature_verifier = get_signature_verifier(&state, &pubkey_cache, &chain.spec);

        let mut consensus_context =
            ConsensusContext::new(block.slot()).set_current_block_root(block_root);

        let mut stats = orbit.is_some().then(OrdinaryXmssStats::default);
        signature_verifier.include_all_signatures_observed(
            block.as_block(),
            &mut consensus_context,
            stats.as_mut(),
        )?;
        let result = signature_verifier.verify_observed(stats.as_mut_slice());
        if let Some(stats) = &stats {
            finish_orbit_verification(orbit.as_mut(), stats, result.is_ok());
        }

        if result.is_ok() {
            Ok(Self {
                consensus_context,
                block,
                block_root,
                parent: Some(parent),
            })
        } else {
            // Re-verify the proposer signature in isolation to attribute fault
            let proposer_signature_is_valid =
                if block.as_block().fork_name_unchecked().izar_enabled() {
                    let pubkey = state
                        .get_validator_xmss_pubkey(block.message().proposer_index() as usize)
                        .map_err(|e| BlockError::BeaconChainError(Box::new(e.into())))?;
                    block.as_block().verify_signature_izar(
                        Some(block_root),
                        &pubkey,
                        &state.fork(),
                        chain.genesis_validators_root,
                        &chain.spec,
                    )
                } else {
                    let pubkey = pubkey_cache
                        .get_for_state(&state, block.message().proposer_index() as usize)
                        .ok_or_else(|| {
                            BlockError::UnknownValidator(block.message().proposer_index())
                        })?;
                    block.as_block().verify_signature(
                        Some(block_root),
                        &pubkey,
                        &state.fork(),
                        chain.genesis_validators_root,
                        &chain.spec,
                    )
                };
            if proposer_signature_is_valid {
                // Proposer signature is valid, the invalid signature must be in the body
                Err(BlockError::InvalidSignature(
                    InvalidSignature::BlockBodySignatures,
                ))
            } else {
                Err(BlockError::InvalidSignature(
                    InvalidSignature::ProposerSignature,
                ))
            }
        }
    }

    /// As for `new` above but producing `BlockSlashInfo`.
    pub fn check_slashable(
        block: MaybeAvailableBlock<T::EthSpec>,
        block_root: Hash256,
        chain: &BeaconChain<T>,
    ) -> Result<Self, BlockSlashInfo<BlockError>> {
        let arc_block = block.block_cloned();
        Self::new(block, block_root, chain).map_err(|e| {
            BlockSlashInfo::with_header_of(&arc_block, e, BlockSlashInfo::from_early_error_block)
        })
    }

    /// Finishes signature verification on the provided `GossipVerifedBlock`. Does not re-verify
    /// the proposer signature.
    #[instrument(skip_all, level = "debug")]
    pub fn from_gossip_verified_block(
        from: GossipVerifiedBlock<T>,
        chain: &BeaconChain<T>,
    ) -> Result<Self, BlockError> {
        let mut orbit = from.orbit;
        if let Some(orbit) = &mut orbit {
            orbit.begin_reprocessing_if_deferred();
        }
        let (mut parent, block) = if let Some(parent) = from.parent {
            (parent, from.block)
        } else {
            load_parent(from.block, chain).inspect_err(|error| {
                if let (Some(orbit), BlockError::ParentUnknown { .. }) = (orbit.as_mut(), error) {
                    orbit.deferred();
                }
            })?
        };

        let state = cheap_state_advance_to_obtain_committees::<_, BlockError>(
            &mut parent.pre_state,
            parent.beacon_state_root,
            block.slot(),
            chain.builder_onboarding_cache.as_deref(),
            &chain.spec,
        )?;

        let pubkey_cache = get_validator_pubkey_cache(chain)?;

        let mut signature_verifier = get_signature_verifier(&state, &pubkey_cache, &chain.spec);

        // Gossip verification has already checked the proposer index. Use it to check the RANDAO
        // signature.
        let mut consensus_context = from.consensus_context;
        let mut stats = orbit.is_some().then(OrdinaryXmssStats::default);
        signature_verifier.include_all_signatures_except_proposal_observed(
            block.as_ref(),
            &mut consensus_context,
            stats.as_mut(),
        )?;

        let result = info_span!("signature_verify")
            .in_scope(|| signature_verifier.verify_observed(stats.as_mut_slice()));
        if let Some(stats) = &stats {
            finish_orbit_verification(orbit.as_deref_mut(), stats, result.is_ok());
        }
        match result {
            Ok(_) => {
                // gloas blocks are always available.
                let maybe_available = if chain
                    .spec
                    .fork_name_at_slot::<T::EthSpec>(block.slot())
                    .gloas_enabled()
                {
                    MaybeAvailableBlock::Available(
                        AvailableBlock::new(
                            from.block_root,
                            block,
                            AvailableBlockData::NoData,
                            &chain.custody_context,
                        )
                        .map_err(BlockError::AvailabilityCheck)?,
                    )
                } else {
                    MaybeAvailableBlock::AvailabilityPending {
                        block_root: from.block_root,
                        block,
                    }
                };
                Ok(Self {
                    block: maybe_available,
                    block_root: from.block_root,
                    parent: Some(parent),
                    consensus_context,
                })
            }
            Err(_) => Err(BlockError::InvalidSignature(
                InvalidSignature::BlockBodySignatures,
            )),
        }
    }

    /// Same as `from_gossip_verified_block` but producing slashing-relevant data as well.
    pub fn from_gossip_verified_block_check_slashable(
        from: GossipVerifiedBlock<T>,
        chain: &BeaconChain<T>,
    ) -> Result<Self, BlockSlashInfo<BlockError>> {
        let block = from.block.clone();
        Self::from_gossip_verified_block(from, chain).map_err(|e| {
            // Lazily create the header from the block in case of error. Computing the header
            // involves some hashing and takes ~13ms which we DO NOT want to do on the hot path of
            // block processing (prior to sending newPayload pre-Gloas).
            BlockSlashInfo::with_header_of(&block, e, BlockSlashInfo::from_early_error_block)
        })
    }

    pub fn block_root(&self) -> Hash256 {
        self.block_root
    }

    pub fn slot(&self) -> Slot {
        self.block.slot()
    }
}

impl<T: BeaconChainTypes> IntoExecutionPendingBlock<T> for SignatureVerifiedBlock<T> {
    /// Completes verification of the wrapped `block`.
    #[instrument(
        name = "sig_verified_block_into_execution_pending_block_slashable",
        level = "debug"
        skip_all,
    )]
    fn into_execution_pending_block_slashable(
        self,
        block_root: Hash256,
        chain: &Arc<BeaconChain<T>>,
        notify_execution_layer: NotifyExecutionLayer,
    ) -> Result<ExecutionPendingBlock<T>, BlockSlashInfo<BlockError>> {
        let arc_block = self.block.block_cloned();
        let (parent, block) = if let Some(parent) = self.parent {
            (parent, self.block)
        } else {
            load_parent(self.block, chain).map_err(|e| {
                BlockSlashInfo::with_header_of(&arc_block, e, BlockSlashInfo::SignatureValid)
            })?
        };

        ExecutionPendingBlock::from_signature_verified_components(
            block,
            block_root,
            parent,
            self.consensus_context,
            chain,
            notify_execution_layer,
        )
        .map_err(|e| BlockSlashInfo::with_header_of(&arc_block, e, BlockSlashInfo::SignatureValid))
    }

    fn block(&self) -> &SignedBeaconBlock<T::EthSpec> {
        self.block.as_block()
    }

    fn block_cloned(&self) -> Arc<SignedBeaconBlock<T::EthSpec>> {
        self.block.block_cloned()
    }
}

impl<T: BeaconChainTypes> IntoExecutionPendingBlock<T> for RangeSyncBlock<T::EthSpec> {
    /// Verifies the `SignedBeaconBlock` by first transforming it into a `SignatureVerifiedBlock`
    /// and then using that implementation of `IntoExecutionPendingBlock` to complete verification.
    #[instrument(
        name = "range_sync_block_into_execution_pending_block_slashable",
        level = "debug"
        skip_all,
    )]
    fn into_execution_pending_block_slashable(
        self,
        block_root: Hash256,
        chain: &Arc<BeaconChain<T>>,
        notify_execution_layer: NotifyExecutionLayer,
    ) -> Result<ExecutionPendingBlock<T>, BlockSlashInfo<BlockError>> {
        // Perform an early check to prevent wasting time on irrelevant blocks.
        let arc_block = self.block_cloned();
        let signature_not_checked =
            |e| BlockSlashInfo::with_header_of(&arc_block, e, BlockSlashInfo::SignatureNotChecked);
        let block_root = check_block_relevancy(self.as_block(), block_root, chain)
            .map_err(signature_not_checked)?;

        let (available_block, _envelope) = self
            .into_available_block()
            .map_err(|e| signature_not_checked(BlockError::AvailabilityCheck(e)))?;
        chain
            .data_availability_checker
            .verify_kzg_for_available_block(&available_block)
            .map_err(|e| signature_not_checked(BlockError::AvailabilityCheck(e)))?;
        let maybe_available_block = MaybeAvailableBlock::Available(available_block);
        SignatureVerifiedBlock::check_slashable(maybe_available_block, block_root, chain)?
            .into_execution_pending_block_slashable(block_root, chain, notify_execution_layer)
    }

    fn block(&self) -> &SignedBeaconBlock<T::EthSpec> {
        self.as_block()
    }

    fn block_cloned(&self) -> Arc<SignedBeaconBlock<T::EthSpec>> {
        self.block_cloned()
    }
}

impl<T: BeaconChainTypes> IntoExecutionPendingBlock<T> for LookupBlock<T::EthSpec> {
    /// Verifies the `SignedBeaconBlock` by first transforming it into a `SignatureVerifiedBlock`
    /// and then using that implementation of `IntoExecutionPendingBlock` to complete verification.
    #[instrument(
        name = "lookup_block_into_execution_pending_block_slashable",
        level = "debug"
        skip_all,
    )]
    fn into_execution_pending_block_slashable(
        self,
        block_root: Hash256,
        chain: &Arc<BeaconChain<T>>,
        notify_execution_layer: NotifyExecutionLayer,
    ) -> Result<ExecutionPendingBlock<T>, BlockSlashInfo<BlockError>> {
        // Perform an early check to prevent wasting time on irrelevant blocks.
        let block_root =
            check_block_relevancy(self.as_block(), block_root, chain).map_err(|e| {
                BlockSlashInfo::with_header_of(
                    self.as_block(),
                    e,
                    BlockSlashInfo::SignatureNotChecked,
                )
            })?;

        let maybe_available_block = MaybeAvailableBlock::AvailabilityPending {
            block_root,
            block: self.block_cloned(),
        };

        SignatureVerifiedBlock::check_slashable(maybe_available_block, block_root, chain)?
            .into_execution_pending_block_slashable(block_root, chain, notify_execution_layer)
    }

    fn block(&self) -> &SignedBeaconBlock<T::EthSpec> {
        self.as_block()
    }

    fn block_cloned(&self) -> Arc<SignedBeaconBlock<T::EthSpec>> {
        self.block_cloned()
    }
}

impl<T: BeaconChainTypes> ExecutionPendingBlock<T> {
    /// Instantiates `Self`, a wrapper that indicates that the given `block` is fully valid. See
    /// the struct-level documentation for more information.
    ///
    /// Note: this function does not verify block signatures, it assumes they are valid. Signature
    /// verification must be done upstream (e.g., via a `SignatureVerifiedBlock`
    ///
    /// Returns an error if the block is invalid, or if the block was unable to be verified.
    #[instrument(skip_all, level = "debug", fields(?block_root))]
    pub fn from_signature_verified_components(
        block: MaybeAvailableBlock<T::EthSpec>,
        block_root: Hash256,
        parent: PreProcessingSnapshot<T::EthSpec>,
        mut consensus_context: ConsensusContext<T::EthSpec>,
        chain: &Arc<BeaconChain<T>>,
        notify_execution_layer: NotifyExecutionLayer,
    ) -> Result<Self, BlockError> {
        chain
            .observed_slashable
            .write()
            .observe_slashable(block.slot(), block.message().proposer_index(), block_root)
            .map_err(|e| BlockError::BeaconChainError(Box::new(e.into())))?;

        chain
            .observed_block_producers
            .write()
            .observe_proposal(block_root, block.message())
            .map_err(|e| BlockError::BeaconChainError(Box::new(e.into())))?;

        let fork_choice = chain.canonical_head.fork_choice_read_lock();
        match fork_choice.get_parent_import_status(block.as_block()) {
            ParentImportStatus::Imported(parent) => {
                let payload_invalid = match block.as_block().payload_bid_parent_block_hash() {
                    // Post-Gloas the bid names the payload this block builds on. A child of the
                    // parent's `EMPTY` node builds on an older payload, not the parent's own.
                    Ok(block_hash) => fork_choice.is_invalid(block_hash),
                    // Pre-Gloas a block builds on its parent's payload.
                    Err(_) => match parent.block_hash() {
                        PayloadBlockHash::Hash(block_hash) => fork_choice.is_invalid(block_hash),
                        PayloadBlockHash::PreMerge => false,
                    },
                };
                if payload_invalid {
                    return Err(BlockError::ParentExecutionPayloadInvalid {
                        parent_root: block.parent_root(),
                    });
                }
            }
            ParentImportStatus::UnknownBlock | ParentImportStatus::UnknownPayload => {
                return Err(BlockError::ParentUnknown {
                    parent_root: block.parent_root(),
                    parent_block_hash: block.as_block().payload_bid_parent_block_hash().ok(),
                });
            }
        }
        drop(fork_choice);

        /*
         *  Perform cursory checks to see if the block is even worth processing.
         */
        check_block_relevancy(block.as_block(), block_root, chain)?;

        // Define a future that will verify the execution payload with an execution engine.
        //
        // We do this as early as possible so that later parts of this function can run in parallel
        // with the payload verification.
        let payload_notifier = PayloadNotifier::new(
            chain.clone(),
            block.block_cloned(),
            &parent.pre_state,
            notify_execution_layer,
        )?;
        let payload_verification_future = async move {
            let chain = payload_notifier.chain.clone();
            let block = payload_notifier.block.clone();

            // The specification declares that this should be run *inside* `per_block_processing`,
            // however we run it here to keep `per_block_processing` pure (i.e., no calls to external
            // servers).
            if let Some(started_execution) = chain.slot_clock.now_duration() {
                chain.block_times_cache.write().set_time_started_execution(
                    block_root,
                    block.slot(),
                    started_execution,
                );
            }
            let payload_verification_status = payload_notifier.notify_new_payload().await?;

            Ok(PayloadVerificationOutcome {
                payload_verification_status,
            })
        };
        // Spawn the payload verification future as a new task, but don't wait for it to complete.
        // The `payload_verification_future` will be awaited later to ensure verification completed
        // successfully.
        let payload_verification_handle = chain
            .task_executor
            .spawn_handle(
                payload_verification_future
                    .instrument(debug_span!("execution_payload_verification")),
                "execution_payload_verification",
            )
            .ok_or(BeaconChainError::RuntimeShutdown)?;

        /*
         * Advance the given `parent.beacon_state` to the slot of the given `block`.
         */

        let catchup_timer = metrics::start_timer(&metrics::BLOCK_PROCESSING_CATCHUP_STATE);

        let mut state = parent.pre_state;

        // The block must have a higher slot than its parent.
        if block.slot() <= parent.beacon_block.slot() {
            return Err(BlockError::BlockIsNotLaterThanParent {
                block_slot: block.slot(),
                parent_slot: parent.beacon_block.slot(),
            });
        }

        // Perform a sanity check on the pre-state.
        let parent_slot = parent.beacon_block.slot();
        if state.slot() < parent_slot || state.slot() > block.slot() {
            return Err(BeaconChainError::BadPreState {
                parent_root: parent.beacon_block_root,
                parent_slot,
                block_root,
                block_slot: block.slot(),
                state_slot: state.slot(),
            }
            .into());
        }

        // Transition the parent state to the block slot.
        //
        // It is important to note that we're using a "pre-state" here, one that has potentially
        // been advanced one slot forward from `parent.beacon_block.slot`.
        let mut summaries = vec![];

        let distance = block.slot().as_u64().saturating_sub(state.slot().as_u64());
        for _ in 0..distance {
            let state_root = if parent.beacon_block.slot() == state.slot() {
                // If it happens that `pre_state` has *not* already been advanced forward a single
                // slot, then there is no need to compute the state root for this
                // `per_slot_processing` call since that state root is already stored in the parent
                // block.
                parent.beacon_block.state_root()
            } else {
                // This is a new state we've reached, so stage it for storage in the DB.
                // Computing the state root here is time-equivalent to computing it during slot
                // processing, but we get early access to it.
                let state_root = state.update_tree_hash_cache()?;

                // Store the state immediately. States are ONLY deleted on finalization pruning, so
                // we won't have race conditions where we should have written a state and didn't.
                let state_already_exists =
                    chain.store.load_hot_state_summary(&state_root)?.is_some();

                if state_already_exists {
                    // If the state exists, we do not need to re-write it.
                } else {
                    // Recycle store codepath to create a state summary and store the state / diff
                    let mut ops = vec![];
                    chain.store.store_hot_state(&state_root, &state, &mut ops)?;
                    chain.store.hot_db.do_atomically(ops)?;
                };

                state_root
            };

            if let Some(summary) = per_slot_processing(
                &mut state,
                Some(state_root),
                GloasVerificationContext::from_cache(chain.builder_onboarding_cache.as_deref()),
                &chain.spec,
            )? {
                // Expose Prometheus metrics.
                if let Err(e) = summary.observe_metrics() {
                    error!(
                        src = "block_verification",
                        error = ?e,
                        "Failed to observe epoch summary metrics"
                    );
                }
                summaries.push(summary);
            }
        }
        metrics::stop_timer(catchup_timer);

        let block_slot = block.slot();
        let state_current_epoch = state.current_epoch();

        // If the block is sufficiently recent, notify the validator monitor.
        if let Some(slot) = chain.slot_clock.now() {
            let epoch = slot.epoch(T::EthSpec::slots_per_epoch());
            if block_slot.epoch(T::EthSpec::slots_per_epoch())
                + VALIDATOR_MONITOR_HISTORIC_EPOCHS as u64
                >= epoch
            {
                let validator_monitor = chain.validator_monitor.read();
                // Update the summaries in a separate loop to `per_slot_processing`. This protects
                // the `validator_monitor` lock from being bounced or held for a long time whilst
                // performing `per_slot_processing`.
                for (i, summary) in summaries.iter().enumerate() {
                    let epoch = state_current_epoch - Epoch::from(summaries.len() - i);
                    if let Err(e) =
                        validator_monitor.process_validator_statuses(epoch, summary, &chain.spec)
                    {
                        error!(
                            error = ?e,
                            "Failed to process validator statuses"
                        );
                    }
                }
            }
        }

        /*
         * Build the committee caches on the state.
         */

        let committee_timer = metrics::start_timer(&metrics::BLOCK_PROCESSING_COMMITTEE);

        state.build_all_committee_caches(&chain.spec)?;

        metrics::stop_timer(committee_timer);

        /*
         * Perform `per_block_processing` on the block and state, returning early if the block is
         * invalid.
         */

        write_state(&format!("state_pre_block_{}", block_root), &state);
        write_block(block.as_block(), block_root);

        let core_timer = metrics::start_timer(&metrics::BLOCK_PROCESSING_CORE);

        if let Err(err) = per_block_processing(
            &mut state,
            block.as_block(),
            // Signatures were verified earlier in this function.
            BlockSignatureStrategy::NoVerification,
            VerifyBlockRoot::True,
            &mut consensus_context,
            &chain.spec,
        ) {
            match err {
                // Capture `BeaconStateError` so that we can easily distinguish between a block
                // that's invalid and one that caused an internal error.
                BlockProcessingError::BeaconStateError(e) => return Err(e.into()),
                other => return Err(BlockError::PerBlockProcessingError(other)),
            }
        };

        metrics::stop_timer(core_timer);

        /*
         * Calculate the state root of the newly modified state
         */

        let state_root_timer = metrics::start_timer(&metrics::BLOCK_PROCESSING_STATE_ROOT);

        let state_root = state.update_tree_hash_cache()?;

        metrics::stop_timer(state_root_timer);

        write_state(&format!("state_post_block_{}", block_root), &state);

        /*
         * Check to ensure the state root on the block matches the one we have calculated.
         */

        if block.state_root() != state_root {
            return Err(BlockError::StateRootMismatch {
                block: block.state_root(),
                local: state_root,
            });
        }

        /*
         * Apply the block's attestations to fork choice.
         *
         * We're running in parallel with the payload verification at this point, so this is
         * free real estate.
         */
        let current_slot = chain.slot()?;
        let mut fork_choice = chain.canonical_head.fork_choice_write_lock();

        // Register each attester slashing in the block with fork choice.
        for attester_slashing in block.message().body().attester_slashings() {
            fork_choice.on_attester_slashing(attester_slashing);
        }

        // Register each attestation in the block with fork choice.
        for (i, attestation) in block.message().body().attestations().enumerate() {
            let indexed_attestation = consensus_context
                .get_indexed_attestation(&state, attestation)
                .map_err(|e| BlockError::PerBlockProcessingError(e.into_with_index(i)))?;

            match fork_choice.on_attestation(
                current_slot,
                indexed_attestation,
                AttestationFromBlock::True,
                &chain.spec,
            ) {
                Ok(()) => Ok(()),
                // Ignore invalid attestations whilst importing attestations from a block. The
                // block might be very old and therefore the attestations useless to fork choice.
                Err(ForkChoiceError::InvalidAttestation(_)) => Ok(()),
                Err(e) => Err(BlockError::BeaconChainError(Box::new(e.into()))),
            }?;
        }

        // Register each payload attestation in the block with fork choice.
        if let Ok(payload_attestations) = block.message().body().payload_attestations() {
            for (i, payload_attestation) in payload_attestations.iter().enumerate() {
                let indexed_payload_attestation = consensus_context
                    .get_indexed_payload_attestation(&state, payload_attestation, &chain.spec)
                    .map_err(|e| BlockError::PerBlockProcessingError(e.into_with_index(i)))?;

                let ptc = state
                    .get_ptc(indexed_payload_attestation.data.slot, &chain.spec)
                    .map_err(|e| BlockError::BeaconChainError(Box::new(e.into())))?;

                // Ignore invalid payload attestations from blocks (same as
                // regular attestations — the block may be old).
                if let Err(e) = fork_choice.on_payload_attestation(
                    current_slot,
                    &indexed_payload_attestation.data,
                    &indexed_payload_attestation.attesting_indices,
                    AttestationFromBlock::True,
                    &ptc.0,
                ) && !matches!(e, ForkChoiceError::InvalidPayloadAttestation(_))
                {
                    return Err(BlockError::BeaconChainError(Box::new(e.into())));
                }
            }
        }
        drop(fork_choice);

        Ok(Self {
            block,
            import_data: BlockImportData {
                block_root,
                state,
                parent_block: parent.beacon_block,
                consensus_context,
            },
            payload_verification_handle,
        })
    }
}

/// Returns `Ok(())` if the block is later than the finalized slot on `chain`.
///
/// Returns an error if the block is earlier or equal to the finalized slot, or there was an error
/// verifying that condition.
fn check_block_against_finalized_slot<T: BeaconChainTypes>(
    block: BeaconBlockRef<'_, T::EthSpec>,
    block_root: Hash256,
    chain: &BeaconChain<T>,
) -> Result<(), BlockError> {
    // The finalized checkpoint is being read from fork choice, rather than the cached head.
    //
    // Fork choice has the most up-to-date view of finalization and there's no point importing a
    // block which conflicts with the fork-choice view of finalization.
    let finalized_slot = chain
        .canonical_head
        .cached_head()
        .finalized_checkpoint()
        .epoch
        .start_slot(T::EthSpec::slots_per_epoch());

    if block.slot() <= finalized_slot {
        chain.pre_finalization_block_rejected(block_root);
        Err(BlockError::WouldRevertFinalizedSlot {
            block_slot: block.slot(),
            finalized_slot,
        })
    } else {
        Ok(())
    }
}

/// Returns `Ok(block)` if the block descends from the finalized root.
///
/// ## Warning
///
/// Taking a lock on the `chain.canonical_head.fork_choice` might cause a deadlock here.
pub fn check_block_is_finalized_checkpoint_or_descendant<
    T: BeaconChainTypes,
    B: AsBlock<T::EthSpec>,
>(
    chain: &BeaconChain<T>,
    fork_choice: &BeaconForkChoice<T>,
    block: B,
) -> Result<B, BlockError> {
    // If we have a split block newer than finalization then we also ban blocks which are not
    // descended from that split block. It's important not to try checking `is_descendant` if
    // finality is ahead of the split and the split block has been pruned, as `is_descendant` will
    // return `false` in this case.
    let finalized_slot = fork_choice
        .finalized_checkpoint()
        .epoch
        .start_slot(T::EthSpec::slots_per_epoch());
    let split = chain.store.get_split_info();
    let is_descendant_from_split_block = split.slot == 0
        || split.slot <= finalized_slot
        || fork_choice.is_descendant(split.block_root, block.parent_root());

    if fork_choice.is_finalized_checkpoint_or_descendant(block.parent_root())
        && is_descendant_from_split_block
    {
        Ok(block)
    } else {
        // If fork choice does *not* consider the parent to be a descendant of the finalized block,
        // then there are two more cases:
        //
        // 1. We have the parent stored in our database. Because fork-choice has confirmed the
        //    parent is *not* in our post-finalization DAG, all other blocks must be either
        //    pre-finalization or conflicting with finalization.
        // 2. The parent is unknown to us, we probably want to download it since it might actually
        //    descend from the finalized root.
        if chain
            .store
            .block_exists(&block.parent_root())
            .map_err(|e| BlockError::BeaconChainError(Box::new(e.into())))?
        {
            Err(BlockError::NotFinalizedDescendant {
                block_parent_root: block.parent_root(),
            })
        } else {
            Err(BlockError::ParentUnknown {
                parent_root: block.parent_root(),
                parent_block_hash: block.as_block().payload_bid_parent_block_hash().ok(),
            })
        }
    }
}

/// Performs simple, cheap checks to ensure that the block is relevant to be imported.
///
/// `Ok(block_root)` is returned if the block passes these checks and should progress with
/// verification (viz., it is relevant).
///
/// Returns an error if the block fails one of these checks (viz., is not relevant) or an error is
/// experienced whilst attempting to verify.
pub fn check_block_relevancy<T: BeaconChainTypes>(
    signed_block: &SignedBeaconBlock<T::EthSpec>,
    block_root: Hash256,
    chain: &BeaconChain<T>,
) -> Result<Hash256, BlockError> {
    let block = signed_block.message();

    let present_slot = chain.slot()?;

    // Do not process blocks from the future.
    if block.slot() > present_slot {
        return Err(BlockError::FutureSlot {
            present_slot,
            block_slot: block.slot(),
        });
    }

    // Do not re-process the genesis block.
    if block.slot() == 0 {
        return Err(BlockError::GenesisBlock);
    }

    // This is an artificial (non-spec) restriction that provides some protection from overflow
    // abuses.
    if block.slot() >= MAXIMUM_BLOCK_SLOT_NUMBER {
        return Err(BlockError::BlockSlotLimitReached);
    }

    // Do not process a block from a finalized slot.
    check_block_against_finalized_slot(block, block_root, chain)?;

    // Check if the block is already known. We know it is post-finalization, so it is
    // sufficient to check the fork choice.
    if chain
        .canonical_head
        .fork_choice_read_lock()
        .contains_block(&block_root)
    {
        return Err(BlockError::DuplicateFullyImported(block_root));
    }

    Ok(block_root)
}

/// Returns the canonical root of the given `block`.
///
/// Use this function to ensure that we report the block hashing time Prometheus metric.
pub fn get_block_root<E: EthSpec>(block: &SignedBeaconBlock<E>) -> Hash256 {
    let block_root_timer = metrics::start_timer(&metrics::BLOCK_PROCESSING_BLOCK_ROOT);

    let block_root = block.canonical_root();

    metrics::stop_timer(block_root_timer);

    block_root
}

/// Returns the canonical root of the given `block_header`.
///
/// Use this function to ensure that we report the block hashing time Prometheus metric.
pub fn get_block_header_root(block_header: &SignedBeaconBlockHeader) -> Hash256 {
    let block_root_timer = metrics::start_timer(&metrics::BLOCK_HEADER_PROCESSING_BLOCK_ROOT);

    let block_root = block_header.message.canonical_root();

    metrics::stop_timer(block_root_timer);

    block_root
}

/// Verify the parent block — and, for a post-Gloas FULL child, the parent payload — are known to
/// fork choice; both missing cases return `ParentUnknown`.
#[allow(clippy::type_complexity)]
fn verify_parent_block_and_envelope_are_known<T: BeaconChainTypes>(
    fork_choice_read_lock: &BeaconForkChoice<T>,
    block: Arc<SignedBeaconBlock<T::EthSpec>>,
) -> Result<(ProtoBlock, Arc<SignedBeaconBlock<T::EthSpec>>), BlockError> {
    match fork_choice_read_lock.get_parent_import_status(&block) {
        ParentImportStatus::Imported(parent) => Ok((parent, block)),
        ParentImportStatus::UnknownBlock | ParentImportStatus::UnknownPayload => {
            Err(BlockError::ParentUnknown {
                parent_root: block.parent_root(),
                parent_block_hash: block.payload_bid_parent_block_hash().ok(),
            })
        }
    }
}

/// Load the parent snapshot (block and state) of the given `block`.
///
/// Returns `Err(BlockError::ParentUnknown)` if the parent is not found, or if an error occurs
/// whilst attempting the operation.
#[allow(clippy::type_complexity)]
#[instrument(skip_all, level = "debug", fields(parent_root = %block.parent_root()))]
fn load_parent<T: BeaconChainTypes, B: AsBlock<T::EthSpec>>(
    block: B,
    chain: &BeaconChain<T>,
) -> Result<(PreProcessingSnapshot<T::EthSpec>, B), BlockError> {
    // Reject any block if its parent is not known to fork choice.
    //
    // A block that is not in fork choice is either:
    //
    //  - Not yet imported: we should reject this block because we should only import a child
    //  after its parent has been fully imported.
    //  - Pre-finalized: if the parent block is _prior_ to finalization, we should ignore it
    //  because it will revert finalization. Note that the finalized block is stored in fork
    //  choice, so we will not reject any child of the finalized block (this is relevant during
    //  genesis).
    if !chain
        .canonical_head
        .fork_choice_read_lock()
        .is_parent_imported(block.as_block())
    {
        return Err(BlockError::ParentUnknown {
            parent_root: block.parent_root(),
            parent_block_hash: block.as_block().payload_bid_parent_block_hash().ok(),
        });
    }

    let _db_read_span = debug_span!("block_processing_db_read").entered();
    let db_read_timer = metrics::start_timer(&metrics::BLOCK_PROCESSING_DB_READ);

    let result = {
        // Load the block's parent block from the database, returning invalid if that block is not
        // found.
        //
        // We don't return a DBInconsistent error here since it's possible for a block to
        // exist in fork choice but not in the database yet. In such a case we simply
        // indicate that we don't yet know the parent.
        let root = block.parent_root();
        let parent_block = chain
            .get_blinded_block(&block.parent_root())
            .map_err(|e| BlockError::BeaconChainError(Box::new(e)))?
            .ok_or_else(|| {
                // Return a `MissingBeaconBlock` error instead of a `ParentUnknown` error since
                // we've already checked fork choice for this block.
                //
                // It's an internal error if the block exists in fork choice but not in the
                // database.
                BlockError::from(BeaconChainError::MissingBeaconBlock(block.parent_root()))
            })?;

        // Load the parent block's state from the database, returning an error if it is not found.
        // It is an error because if we know the parent block we should also know the parent state.
        // Retrieve any state that is advanced through to at most `block.slot()`: this is
        // particularly important if `block` descends from the finalized/split block, but at a slot
        // prior to the finalized slot (which is invalid and inaccessible in our DB schema).
        //
        let (parent_state_root, state) = chain
            .store
            .get_advanced_hot_state(root, block.slot(), parent_block.state_root())?
            .ok_or_else(|| {
                BeaconChainError::DBInconsistent(
                    format!("Missing state for parent block {root:?}",),
                )
            })?;

        if !state.all_caches_built() {
            debug!(
                block_slot = %block.slot(),
                state_slot = %state.slot(),
                "Parent state lacks built caches"
            );
        }

        if block.slot() != state.slot() {
            debug!(
                block_slot = %block.slot(),
                state_slot = %state.slot(),
                "Parent state is not advanced"
            );
        }

        let beacon_state_root = if state.slot() == parent_block.slot() {
            // Sanity check.
            if parent_state_root != parent_block.state_root() {
                return Err(BeaconChainError::DBInconsistent(format!(
                    "Parent state at slot {} has the wrong state root: {:?} != {:?}",
                    state.slot(),
                    parent_state_root,
                    parent_block.state_root()
                ))
                .into());
            }
            Some(parent_block.state_root())
        } else {
            None
        };

        Ok((
            PreProcessingSnapshot {
                beacon_block: parent_block,
                beacon_block_root: root,
                pre_state: state,
                beacon_state_root,
            },
            block,
        ))
    };

    metrics::stop_timer(db_read_timer);

    result
}

/// This trait is used to unify `BlockError` and `GossipBlobError`.
pub trait BlockBlobError: From<BeaconStateError> + From<BeaconChainError> + Debug {
    fn not_later_than_parent_error(block_slot: Slot, state_slot: Slot) -> Self;
    fn unknown_validator_error(validator_index: u64) -> Self;
    fn proposer_signature_invalid() -> Self;
}

impl BlockBlobError for BlockError {
    fn not_later_than_parent_error(block_slot: Slot, parent_slot: Slot) -> Self {
        BlockError::BlockIsNotLaterThanParent {
            block_slot,
            parent_slot,
        }
    }

    fn unknown_validator_error(validator_index: u64) -> Self {
        BlockError::UnknownValidator(validator_index)
    }

    fn proposer_signature_invalid() -> Self {
        BlockError::InvalidSignature(InvalidSignature::ProposerSignature)
    }
}

impl BlockBlobError for GossipDataColumnError {
    fn not_later_than_parent_error(data_column_slot: Slot, parent_slot: Slot) -> Self {
        GossipDataColumnError::IsNotLaterThanParent {
            data_column_slot,
            parent_slot,
        }
    }

    fn unknown_validator_error(validator_index: u64) -> Self {
        GossipDataColumnError::UnknownValidator(validator_index)
    }

    fn proposer_signature_invalid() -> Self {
        GossipDataColumnError::ProposalSignatureInvalid
    }
}

/// Performs a cheap (time-efficient) state advancement so the committees and proposer shuffling for
/// `slot` can be obtained from `state`.
///
/// The state advancement is "cheap" since it does not generate state roots. As a result, the
/// returned state might be holistically invalid but the committees/proposers will be correct (since
/// they do not rely upon state roots).
///
/// If the given `state` can already serve the `slot`, the committees will be built on the `state`
/// and `Cow::Borrowed(state)` will be returned. Otherwise, the state will be cloned, cheaply
/// advanced and then returned as a `Cow::Owned`. The end result is that the given `state` is never
/// mutated to be invalid (in fact, it is never changed beyond a simple committee cache build).
#[instrument(skip_all, fields(?state_root_opt, %block_slot), level = "debug")]
pub fn cheap_state_advance_to_obtain_committees<'a, E: EthSpec, Err: BlockBlobError>(
    state: &'a mut BeaconState<E>,
    state_root_opt: Option<Hash256>,
    block_slot: Slot,
    builder_onboarding_cache: Option<&OnboardBuildersCache>,
    spec: &ChainSpec,
) -> Result<Cow<'a, BeaconState<E>>, Err> {
    let block_epoch = block_slot.epoch(E::slots_per_epoch());

    if state.current_epoch() == block_epoch {
        // Build both the current and previous epoch caches, as the previous epoch caches are
        // useful for verifying attestations in blocks from the current epoch.
        state.build_committee_cache(RelativeEpoch::Previous, spec)?;
        state.build_committee_cache(RelativeEpoch::Current, spec)?;

        Ok(Cow::Borrowed(state))
    } else if state.slot() > block_slot {
        Err(Err::not_later_than_parent_error(block_slot, state.slot()))
    } else {
        let mut state = state.clone();
        let target_slot = block_epoch.start_slot(E::slots_per_epoch());

        // Advance the state into the same epoch as the block. Use the "partial" method since state
        // roots are not important for proposer/attester shuffling.
        partial_state_advance(
            &mut state,
            state_root_opt,
            target_slot,
            builder_onboarding_cache,
            spec,
        )
        .map_err(BeaconChainError::from)?;

        state.build_committee_cache(RelativeEpoch::Previous, spec)?;
        state.build_committee_cache(RelativeEpoch::Current, spec)?;

        Ok(Cow::Owned(state))
    }
}

/// Obtains a read-locked `ValidatorPubkeyCache` from the `chain`.
#[instrument(skip(chain), level = "debug")]
pub fn get_validator_pubkey_cache<T: BeaconChainTypes>(
    chain: &BeaconChain<T>,
) -> Result<RwLockReadGuard<'_, ValidatorPubkeyCache<T>>, BeaconChainError> {
    Ok(chain.validator_pubkey_cache.read())
}

fn finish_orbit_verification(
    observation: Option<&mut OrbitVerification>,
    stats: &OrdinaryXmssStats,
    valid: bool,
) {
    if let Some(observation) = observation {
        observation.set_times(stats.started, stats.finished);
        observation.close(
            stats.input,
            stats.fresh(),
            stats.invalid(),
            valid,
            stats.comparable,
        );
    }
}

/// Produces an _empty_ `BlockSignatureVerifier`.
///
/// The signature verifier is empty because it does not yet have any of this block's signatures
/// added to it. Use `Self::apply_to_signature_verifier` to apply the signatures.
#[allow(clippy::type_complexity)]
fn get_signature_verifier<'a, T: BeaconChainTypes>(
    state: &'a BeaconState<T::EthSpec>,
    validator_pubkey_cache: &'a ValidatorPubkeyCache<T>,
    spec: &'a ChainSpec,
) -> BlockSignatureVerifier<
    'a,
    T::EthSpec,
    impl Fn(usize) -> Option<Cow<'a, PublicKey>> + Clone,
    impl Fn(&'a PublicKeyBytes) -> Option<Cow<'a, PublicKey>>,
> {
    // The pubkey cache only holds finalized validators, so it can lag behind `state`. Keys for
    // validators beyond the end of the cache are read from `state`, and validators that are not in
    // `state` are rejected.
    let get_pubkey =
        move |validator_index| validator_pubkey_cache.get_for_state(state, validator_index);

    // Use the cached key if `pk_bytes` belongs to a cached validator, otherwise decompress it.
    let decompressor =
        move |pk_bytes: &'a PublicKeyBytes| validator_pubkey_cache.get_or_decompress(pk_bytes);

    BlockSignatureVerifier::new(state, get_pubkey, decompressor, spec)
}

/// Verify that `header` was signed with a valid signature from its proposer.
///
/// Return `Ok(())` if the signature is valid, and an `Err` otherwise.
pub fn verify_header_signature<T: BeaconChainTypes, Err: BlockBlobError>(
    chain: &BeaconChain<T>,
    header: &SignedBeaconBlockHeader,
) -> Result<(), Err> {
    let pubkeys = chain.head_pubkeys();
    let proposer_pubkey = pubkeys
        .get(header.message.proposer_index as usize)
        .ok_or(Err::unknown_validator_error(header.message.proposer_index))?;
    let fork = chain
        .spec
        .fork_at_epoch(header.message.slot.epoch(T::EthSpec::slots_per_epoch()));

    if header.verify_signature::<T::EthSpec>(
        &proposer_pubkey,
        &fork,
        chain.genesis_validators_root,
        &chain.spec,
    ) {
        Ok(())
    } else {
        Err(Err::proposer_signature_invalid())
    }
}

fn write_state<E: EthSpec>(prefix: &str, state: &BeaconState<E>) {
    if WRITE_BLOCK_PROCESSING_SSZ {
        let mut state = state.clone();
        let Ok(root) = state.canonical_root() else {
            error!("Unable to hash state for writing");
            return;
        };
        let filename = format!("{}_slot_{}_root_{}.ssz", prefix, state.slot(), root);
        let mut path = std::env::temp_dir().join("lighthouse");
        let _ = fs::create_dir_all(path.clone());
        path = path.join(filename);

        match fs::File::create(path.clone()) {
            Ok(mut file) => {
                let _ = file.write_all(&state.as_ssz_bytes());
            }
            Err(e) => error!(
                ?path,
                error = ?e,
                "Failed to log state"
            ),
        }
    }
}

fn write_block<E: EthSpec>(block: &SignedBeaconBlock<E>, root: Hash256) {
    if WRITE_BLOCK_PROCESSING_SSZ {
        let filename = format!("block_slot_{}_root{}.ssz", block.slot(), root);
        let mut path = std::env::temp_dir().join("lighthouse");
        let _ = fs::create_dir_all(path.clone());
        path = path.join(filename);

        match fs::File::create(path.clone()) {
            Ok(mut file) => {
                let _ = file.write_all(&block.as_ssz_bytes());
            }
            Err(e) => error!(
                ?path,
                error = ?e,
                "Failed to log block"
            ),
        }
    }
}
