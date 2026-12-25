use crate::block_verification::{BlockSlashInfo, process_block_slash_info};
use crate::data_availability_checker::MissingCellsError;
use crate::kzg_utils::{
    reconstruct_data_columns, validate_data_columns_with_commitments, validate_full_data_columns,
    validate_partial_data_columns,
};
use crate::observed_block_producers::Error as ObservedBlockProducersError;
use crate::observed_data_sidecars::{
    Error as ObservedDataSidecarsError, ObservationKey, ObservationStrategy, Observe,
};
use crate::{BeaconChain, BeaconChainError, BeaconChainTypes, metrics};
use educe::Educe;
use fork_choice::ProtoBlock;
use kzg::{Error as KzgError, Kzg};
use proto_array::Block;
use slot_clock::{SlotClock, timestamp_now};
use ssz_derive::Encode;
use ssz_types::VariableList;
use std::iter;
use std::marker::PhantomData;
use std::sync::Arc;
use std::time::Duration;
use store::DatabaseBlock;
use superstruct::superstruct;
use tracing::{debug, instrument};
use tree_hash::TreeHash;
use types::data::{
    ColumnIndex, PartialDataColumn, PartialDataColumnFulu, PartialDataColumnGloas,
    PartialDataColumnHeader, PartialDataColumnRef, PartialDataColumnSidecarError,
    PartialDataColumnSidecarFulu, PartialDataColumnSidecarRef,
};
use types::{
    BeaconStateError, ChainSpec, DataColumnSidecar, DataColumnSubnetId, Epoch, EthSpec, Hash256,
    KzgCommitment, PartialDataColumnView, SignedBeaconBlockHeader, SignedExecutionPayloadBid, Slot,
};

/// An error occurred while validating a gossip data column.
#[derive(Debug)]
pub enum GossipDataColumnError {
    /// Internal logic error: the column sidecar variant does not match the expected fork.
    /// This is not a peer fault and should not be used to penalize peers.
    InvalidVariant,
    /// There was an error whilst processing the data column. It is not known if it is
    /// valid or invalid.
    ///
    /// ## Peer scoring
    ///
    /// We were unable to process this data column due to an internal error. It's
    /// unclear if the data column is valid.
    BeaconChainError(Box<BeaconChainError>),
    /// The proposal signature in invalid.
    ///
    /// ## Peer scoring
    ///
    /// The data column is invalid and the peer is faulty.
    ProposalSignatureInvalid,
    /// The proposal_index corresponding to data column.beacon_block_root is not known.
    ///
    /// ## Peer scoring
    ///
    /// The data column is invalid and the peer is faulty.
    UnknownValidator(u64),
    /// The provided data column is not from a later slot than its parent.
    ///
    /// ## Peer scoring
    ///
    /// The data column is invalid and the peer is faulty.
    IsNotLaterThanParent {
        data_column_slot: Slot,
        parent_slot: Slot,
    },
    /// The kzg verification failed.
    ///
    /// ## Peer scoring
    ///
    /// The data column sidecar is invalid and the peer is faulty.
    InvalidKzgProof(kzg::Error),
    /// The column mismatches the cached (possibly partial) column.
    /// This is equivalent to failed kzg verification.
    ///
    /// ## Peer scoring
    ///
    /// The data column sidecar is invalid and the peer is faulty.
    MismatchesCachedColumn,
    /// The column was gossiped over an incorrect subnet.
    ///
    /// ## Peer scoring
    ///
    /// The column is invalid or the peer is faulty.
    InvalidSubnetId { received: u64, expected: u64 },
    /// The column sidecar is from a slot that is later than the current slot (with respect to the
    /// gossip clock disparity).
    ///
    /// ## Peer scoring
    ///
    /// Assuming the local clock is correct, the peer has sent an invalid message.
    FutureSlot {
        message_slot: Slot,
        latest_permissible_slot: Slot,
    },
    /// The sidecar corresponds to a slot older than the finalized head slot.
    ///
    /// ## Peer scoring
    ///
    /// It's unclear if this column is valid, but this column is for a finalized slot and is
    /// therefore useless to us.
    PastFinalizedSlot {
        column_slot: Slot,
        finalized_slot: Slot,
    },
    /// The pubkey cache timed out.
    ///
    /// ## Peer scoring
    ///
    /// The column sidecar may be valid, this is an internal error.
    PubkeyCacheTimeout,
    /// The proposer index specified in the sidecar does not match the locally computed
    /// proposer index.
    ///
    /// ## Peer scoring
    ///
    /// The column is invalid and the peer is faulty.
    ProposerIndexMismatch { sidecar: usize, local: usize },
    /// The provided columns's parent block is unknown.
    ///
    /// ## Peer scoring
    ///
    /// We cannot process the columns without validating its parent, the peer isn't necessarily faulty.
    ParentUnknown { parent_root: Hash256, slot: Slot },
    /// The block referenced by the data column is unknown.
    ///
    /// ## Peer scoring
    ///
    /// We cannot process the column without the referenced block, the peer isn't necessarily faulty.
    BlockRootUnknown { block_root: Hash256, slot: Slot },
    /// The data column slot does not match its referenced block slot.
    ///
    /// ## Peer scoring
    ///
    /// The column sidecar is invalid and the peer is faulty.
    BlockSlotMismatch {
        block_slot: Slot,
        data_column_slot: Slot,
    },
    /// The column conflicts with finalization, no need to propagate.
    ///
    /// ## Peer scoring
    ///
    /// It's unclear if this column is valid, but it conflicts with finality and shouldn't be
    /// imported.
    NotFinalizedDescendant { block_parent_root: Hash256 },
    /// Invalid kzg commitment inclusion proof
    ///
    /// ## Peer scoring
    ///
    /// The column sidecar is invalid and the peer is faulty
    InvalidInclusionProof,
    /// A column has already been seen for the given observation key and index.
    ///
    /// ## Peer scoring
    ///
    /// The peer isn't faulty, but we do not forward it over gossip.
    PriorKnown {
        observation_key: ObservationKey,
        index: ColumnIndex,
    },
    /// A column has already been processed from non-gossip source and have not yet been seen on
    /// the gossip network.
    /// This column should be accepted and forwarded over gossip.
    PriorKnownUnpublished,
    /// Data column index must be between 0 and `NUMBER_OF_COLUMNS` (exclusive).
    ///
    /// ## Peer scoring
    ///
    /// The column sidecar is invalid and the peer is faulty
    InvalidColumnIndex(u64),
    /// Data column not expected for a block with empty kzg commitments.
    ///
    /// ## Peer scoring
    ///
    /// The column sidecar is invalid and the peer is faulty
    UnexpectedDataColumn,
    /// The column or block is from the wrong fork for the column's slot.
    ///
    /// ## Peer scoring
    ///
    /// The column sidecar is invalid and the peer is faulty
    ForkMismatch,
    /// The data column length must be equal to the number of commitments, otherwise the
    /// sidecar is invalid.
    ///
    /// ## Peer scoring
    ///
    /// The column sidecar is invalid and the peer is faulty
    InconsistentCommitmentsLength {
        cells_len: usize,
        commitments_len: usize,
    },
    /// The data column length must be equal to the number of proofs, otherwise the
    /// sidecar is invalid.
    ///
    /// ## Peer scoring
    ///
    /// The column sidecar is invalid and the peer is faulty
    InconsistentProofsLength { cells_len: usize, proofs_len: usize },
    /// The number of KZG commitments exceeds the maximum number of blobs allowed for the fork. The
    /// sidecar is invalid.
    ///
    /// ## Peer scoring
    /// The column sidecar is invalid and the peer is faulty
    MaxBlobsPerBlockExceeded {
        max_blobs_per_block: usize,
        commitments_len: usize,
    },

    /// An internal error occurred.
    ///
    /// ## Peer scoring
    /// This is an internal issue, the peer isn't at fault.
    InternalError(String),
}

impl From<BeaconChainError> for GossipDataColumnError {
    fn from(e: BeaconChainError) -> Self {
        GossipDataColumnError::BeaconChainError(e.into())
    }
}

impl From<BeaconStateError> for GossipDataColumnError {
    fn from(e: BeaconStateError) -> Self {
        GossipDataColumnError::BeaconChainError(BeaconChainError::BeaconStateError(e).into())
    }
}

impl From<ObservedBlockProducersError> for GossipDataColumnError {
    fn from(e: ObservedBlockProducersError) -> Self {
        // This error can occur in certain race conditions, where an epoch is finalized after the
        // finalization check but before the observation.
        if let ObservedBlockProducersError::FinalizedBlock {
            slot,
            finalized_slot,
        } = e
        {
            GossipDataColumnError::PastFinalizedSlot {
                column_slot: slot,
                finalized_slot,
            }
        } else {
            GossipDataColumnError::BeaconChainError(Box::new(e.into()))
        }
    }
}

impl From<MissingCellsError> for GossipDataColumnError {
    fn from(e: MissingCellsError) -> Self {
        match e {
            // A mismatch against a cached column is equivalent KZG verification failure (peer is
            // faulty).
            MissingCellsError::MismatchesCachedColumn => {
                GossipDataColumnError::MismatchesCachedColumn
            }
            MissingCellsError::UnexpectedError(e) => GossipDataColumnError::InternalError(format!(
                "An unexpected error occurred while calculating missing cells: {e:?}"
            )),
        }
    }
}

#[derive(Debug)]
pub enum GossipPartialDataColumnError {
    GossipDataColumnError(GossipDataColumnError),
    /// Partial messages are disabled and we can not validate them.
    ///
    /// ## Peer scoring
    /// A peer sent us a partial message even though we did not advertize support for it, penalize
    /// it
    PartialColumnsDisabled,
    /// There was an unexpected error while performing an operation on the partial data column.
    InternalError(PartialDataColumnSidecarError),
    /// The partial data column does not contain a header, and we do not have it cached.
    ///
    /// ## Peer scoring
    /// The peer SHOULD send us the header on the first partial message, but is not required to.
    /// Still, the peer incorrectly assumed that we have the header, and sent us data we can not
    /// process due to that. Penalize it slightly.
    MissingHeader,
    /// The partial data column header does not match the valid one we have already cached.
    ///
    /// ## Peer scoring
    /// The column sidecar is invalid and the peer is faulty
    HeaderMismatches,
    /// The partial data column header block root does not match the group id.
    ///
    /// ## Peer scoring
    /// The column sidecar is invalid and the peer is faulty
    HeaderIncorrectRoot {
        group_id: Hash256,
        header_hash: Hash256,
    },
    /// The group ID's slot does not match the block identified by the group ID's block root.
    ///
    /// ## Peer scoring
    /// The column sidecar is invalid and the peer is faulty
    IncorrectSlot {
        group_id_slot: Slot,
        block_slot: Slot,
    },
    /// The partial message has neither a header nor cells.
    ///
    /// ## Peer scoring
    /// The column sidecar is invalid and the peer is faulty
    EmptyMessage,
    /// The partial message has a count of proofs anc/or cells that is inconsistent with the bitmap.
    ///
    /// ## Peer scoring
    /// The column sidecar is invalid and the peer is faulty
    InconsistentPresentCount {
        bitmap_num_set: usize,
        cells_len: usize,
        proofs_len: usize,
    },
    /// The partial message has a bitmap length that is inconsistent with the number of commitments.
    ///
    /// ## Peer scoring
    /// The column sidecar is invalid and the peer is faulty
    InconsistentCommitmentsLength {
        bitmap_len: usize,
        commitments_len: usize,
    },
    /// The partial data column header conflicts with another block root that we observed for its
    /// slot and proposer. Such headers are ignored, as an equivocating proposer could otherwise
    /// make us fetch blobs from the EL and fill the partial assembler for any number of them. Only
    /// the first conflicting header is verified, later ones are ignored without verifying them.
    ///
    /// ## Peer scoring
    /// The peer is not penalized: honest peers may disagree on which header they saw first, and
    /// forward a header that conflicts with the one we know.
    SlashableHeader,
}

impl From<GossipDataColumnError> for GossipPartialDataColumnError {
    fn from(e: GossipDataColumnError) -> Self {
        GossipPartialDataColumnError::GossipDataColumnError(e)
    }
}

impl From<BeaconChainError> for GossipPartialDataColumnError {
    fn from(e: BeaconChainError) -> Self {
        GossipDataColumnError::from(e).into()
    }
}

impl From<BeaconStateError> for GossipPartialDataColumnError {
    fn from(e: BeaconStateError) -> Self {
        GossipDataColumnError::from(e).into()
    }
}

/// Payload bid for a column's block, carried from gossip verification so it enters the cache with
/// the columns rather than via a separate lookup.
#[derive(Debug, Clone)]
pub enum ColumnBid<E: EthSpec> {
    PreGloas,
    Bid(Arc<SignedExecutionPayloadBid<E>>),
}

/// A wrapper around a `DataColumnSidecar` that indicates it has been approved for re-gossiping on
/// the p2p network.
#[derive(Debug, Clone)]
pub struct GossipVerifiedDataColumn<T: BeaconChainTypes, O: ObservationStrategy = Observe> {
    block_root: Hash256,
    data_column: KzgVerifiedDataColumn<T::EthSpec>,
    bid: ColumnBid<T::EthSpec>,
    _phantom: PhantomData<O>,
}

impl<T: BeaconChainTypes, O: ObservationStrategy> GossipVerifiedDataColumn<T, O> {
    pub fn new(
        column_sidecar: Arc<DataColumnSidecar<T::EthSpec>>,
        subnet_id: DataColumnSubnetId,
        chain: &BeaconChain<T>,
    ) -> Result<Self, GossipDataColumnError> {
        let (data_column, bid) = match column_sidecar.as_ref() {
            DataColumnSidecar::Fulu(column_sidecar_fulu) => {
                let header = &column_sidecar_fulu.signed_block_header;
                // We only process slashing info if the gossip verification failed
                // since we do not process the data column any further in that case.
                let data_column = validate_data_column_sidecar_for_gossip_fulu::<T, O>(
                    column_sidecar.clone(),
                    subnet_id,
                    chain,
                )
                .map_err(|e| {
                    process_block_slash_info::<_, GossipDataColumnError>(
                        chain,
                        BlockSlashInfo::from_early_error_data_column(header.clone(), e),
                    )
                })?;
                (data_column, ColumnBid::PreGloas)
            }
            DataColumnSidecar::Gloas(_) => {
                let (data_column, bid) = validate_data_column_sidecar_for_gossip_gloas::<T, O>(
                    column_sidecar.clone(),
                    subnet_id,
                    chain,
                )?;
                (data_column, ColumnBid::Bid(bid))
            }
        };

        Ok(GossipVerifiedDataColumn {
            block_root: column_sidecar.block_root(),
            data_column,
            bid,
            _phantom: PhantomData,
        })
    }

    /// Create a `GossipVerifiedDataColumn` from `DataColumnSidecar` for block production ONLY.
    /// When publishing a block constructed locally, the EL will have already verified the cell proofs.
    /// When publishing a block constructed externally, there will be no columns here.
    pub fn new_for_block_publishing(
        column_sidecar: Arc<DataColumnSidecar<T::EthSpec>>,
        chain: &BeaconChain<T>,
    ) -> Result<Self, GossipDataColumnError> {
        let bid = match column_sidecar.as_ref() {
            DataColumnSidecar::Fulu(data_column_fulu) => {
                verify_data_column_sidecar_with_commitments_len(
                    &column_sidecar,
                    data_column_fulu.kzg_commitments.len(),
                    &chain.spec,
                )?;
                ColumnBid::PreGloas
            }
            DataColumnSidecar::Gloas(_) => {
                let bid = load_gloas_payload_bid(column_sidecar.block_root(), chain)
                    .map_err(bid_lookup_error)?
                    .ok_or(GossipDataColumnError::BlockRootUnknown {
                        block_root: column_sidecar.block_root(),
                        slot: column_sidecar.slot(),
                    })?;
                verify_data_column_sidecar_with_commitments_len(
                    &column_sidecar,
                    bid.message.blob_kzg_commitments.len(),
                    &chain.spec,
                )?;
                ColumnBid::Bid(bid)
            }
        };

        // Check if the data column is already in the DA checker cache. This happens when data columns
        // are made available through the `engine_getBlobs` method.  If it exists in the cache, we know
        // it has already passed the gossip checks, even though this particular instance hasn't been
        // seen / published on the gossip network yet (passed the `verify_is_unknown_sidecar` check above).
        // In this case, we should accept it for gossip propagation.
        verify_is_unknown_sidecar(chain, &column_sidecar)?;

        // Check if this column contains any cells not already in the cache. If all cells are
        // already cached, reject as `PriorKnownUnpublished` to avoid redundant processing.
        match missing_cells_for_column_sidecar(chain, &column_sidecar)? {
            Some(_) => Ok(Self {
                block_root: column_sidecar.block_root(),
                data_column: KzgVerifiedDataColumn::from_execution_verified(column_sidecar),
                bid,
                _phantom: Default::default(),
            }),
            None => {
                if O::observe() {
                    observe_gossip_data_column(&column_sidecar, chain)?;
                }
                Err(GossipDataColumnError::PriorKnownUnpublished)
            }
        }
    }

    /// Create a `GossipVerifiedDataColumn` from `DataColumnSidecar` for testing ONLY.
    pub fn __new_for_testing(
        column_sidecar: Arc<DataColumnSidecar<T::EthSpec>>,
        bid: ColumnBid<T::EthSpec>,
    ) -> Self {
        Self {
            block_root: column_sidecar.block_root(),
            data_column: KzgVerifiedDataColumn::__new_for_testing(column_sidecar),
            bid,
            _phantom: Default::default(),
        }
    }

    pub(crate) fn bid(&self) -> &ColumnBid<T::EthSpec> {
        &self.bid
    }

    pub fn as_data_column(&self) -> &DataColumnSidecar<T::EthSpec> {
        self.data_column.as_data_column()
    }

    /// This is cheap as we're calling clone on an Arc
    pub fn clone_data_column(&self) -> Arc<DataColumnSidecar<T::EthSpec>> {
        self.data_column.clone_data_column()
    }

    pub fn block_root(&self) -> Hash256 {
        self.block_root
    }

    pub fn slot(&self) -> Slot {
        self.data_column.data.slot()
    }

    pub fn index(&self) -> ColumnIndex {
        *self.data_column.data.index()
    }

    pub fn into_inner(self) -> KzgVerifiedDataColumn<T::EthSpec> {
        self.data_column
    }
}

/// Wrapper over a `DataColumnSidecar` for which we have completed kzg verification.
#[derive(Debug, Educe, Clone)]
#[educe(PartialEq, Eq)]
pub struct KzgVerifiedDataColumn<E: EthSpec> {
    data: Arc<DataColumnSidecar<E>>,
    seen_timestamp: Duration,
}

impl<E: EthSpec> KzgVerifiedDataColumn<E> {
    /// Mark a data column as KZG verified. Caller must ONLY use this on columns constructed
    /// from EL blobs.
    pub fn from_execution_verified(data_column: Arc<DataColumnSidecar<E>>) -> Self {
        Self {
            data: data_column,
            seen_timestamp: timestamp_now(),
        }
    }

    /// Create a `KzgVerifiedDataColumn` from `DataColumnSidecar` for testing ONLY.
    pub(crate) fn __new_for_testing(data_column: Arc<DataColumnSidecar<E>>) -> Self {
        Self {
            data: data_column,
            seen_timestamp: timestamp_now(),
        }
    }

    pub fn from_batch_with_scoring(
        data_columns: Vec<Arc<DataColumnSidecar<E>>>,
        kzg: &Kzg,
    ) -> Result<Vec<Self>, (Option<ColumnIndex>, KzgError)> {
        let seen_timestamp = timestamp_now();
        verify_kzg_for_data_column_list(data_columns.iter(), kzg)?;
        Ok(data_columns
            .into_iter()
            .map(|column| Self {
                data: column,
                seen_timestamp,
            })
            .collect())
    }

    pub fn from_batch_with_scoring_and_commitments(
        data_columns: Vec<Arc<DataColumnSidecar<E>>>,
        kzg_commitments: &[KzgCommitment],
        kzg: &Kzg,
    ) -> Result<Vec<Self>, (Option<ColumnIndex>, KzgError)> {
        let _timer = metrics::start_timer(&metrics::KZG_VERIFICATION_DATA_COLUMN_BATCH_TIMES);
        let seen_timestamp = timestamp_now();
        validate_data_columns_with_commitments(
            kzg,
            data_columns.iter().map(|c| (c, kzg_commitments)),
        )?;
        Ok(data_columns
            .into_iter()
            .map(|column| Self {
                data: column,
                seen_timestamp,
            })
            .collect())
    }

    pub fn to_data_column(self) -> Arc<DataColumnSidecar<E>> {
        self.data
    }
    pub fn as_data_column(&self) -> &DataColumnSidecar<E> {
        &self.data
    }
    /// This is cheap as we're calling clone on an Arc
    pub fn clone_data_column(&self) -> Arc<DataColumnSidecar<E>> {
        self.data.clone()
    }

    pub fn index(&self) -> ColumnIndex {
        *self.data.index()
    }
}

/// Partial data column for which we have completed kzg verification.
///
/// This is a fork-specific superstruct mirroring [`KzgVerifiedCustodyPartialDataColumn`]: the
/// [`Fulu`](KzgVerifiedPartialDataColumnFulu) and [`Gloas`](KzgVerifiedPartialDataColumnGloas)
/// variants hold the corresponding `Arc<PartialDataColumnFulu>` / `Arc<PartialDataColumnGloas>`.
#[superstruct(
    variants(Fulu, Gloas),
    variant_attributes(derive(Debug, Clone, Educe), educe(PartialEq, Eq)),
    ref_attributes(derive(Debug))
)]
#[derive(Debug, Clone, Educe)]
#[educe(PartialEq, Eq)]
pub struct KzgVerifiedPartialDataColumn<E: EthSpec> {
    #[superstruct(only(Fulu), partial_getter(rename = "data_fulu"))]
    data: Arc<PartialDataColumnFulu<E>>,
    #[superstruct(only(Gloas), partial_getter(rename = "data_gloas"))]
    data: Arc<PartialDataColumnGloas<E>>,
    latest_cell_timestamp: Duration,
}

impl<E: EthSpec> KzgVerifiedPartialDataColumn<E> {
    /// Mark a partial data column as KZG verified. Caller must ONLY use this on columns constructed
    /// from EL blobs.
    ///
    /// The column is taken by value and moved straight into its fork-specific variant, so there is
    /// no intermediate `Arc<PartialDataColumn>` to allocate and immediately unwrap.
    pub fn from_execution_verified(data_column: PartialDataColumn<E>) -> Self {
        let latest_cell_timestamp = timestamp_now();
        match data_column {
            PartialDataColumn::Fulu(data) => KzgVerifiedPartialDataColumnFulu {
                data: Arc::new(data),
                latest_cell_timestamp,
            }
            .into(),
            PartialDataColumn::Gloas(data) => KzgVerifiedPartialDataColumnGloas {
                data: Arc::new(data),
                latest_cell_timestamp,
            }
            .into(),
        }
    }

    /// Create a `KzgVerifiedPartialDataColumn` for testing ONLY.
    pub(crate) fn __new_for_testing(data_column: PartialDataColumn<E>) -> Self {
        Self::from_execution_verified(data_column)
    }

    pub fn index(&self) -> ColumnIndex {
        match self {
            Self::Fulu(column) => column.data.index,
            Self::Gloas(column) => column.data.index,
        }
    }
}

/// Wrapper over a `PartialDataColumnHeader` for which we have completed gossip verification.
#[derive(Debug, Educe, Clone)]
#[educe(PartialEq, Eq)]
pub struct GossipVerifiedPartialDataColumnHeader<E: EthSpec> {
    header: Arc<PartialDataColumnHeader<E>>,
    previously_cached: bool,
}

impl<E: EthSpec> GossipVerifiedPartialDataColumnHeader<E> {
    pub fn new<T: BeaconChainTypes<EthSpec = E>>(
        group_id: Hash256,
        header: PartialDataColumnHeader<E>,
        chain: &BeaconChain<T>,
    ) -> Result<Self, GossipPartialDataColumnError> {
        let column_slot = header.slot();
        if chain
            .spec
            .fork_name_at_slot::<E>(column_slot)
            .gloas_enabled()
        {
            return Err(GossipDataColumnError::ForkMismatch.into());
        }
        if header.kzg_commitments.is_empty() {
            return Err(GossipDataColumnError::UnexpectedDataColumn.into());
        }
        verify_commitments_len_within_max_blobs(
            header.kzg_commitments.len(),
            column_slot.epoch(E::slots_per_epoch()),
            &chain.spec,
        )?;

        let header_hash = header.signed_block_header.message.canonical_root();
        if group_id != header_hash {
            return Err(GossipPartialDataColumnError::HeaderIncorrectRoot {
                group_id,
                header_hash,
            });
        }

        verify_sidecar_not_from_future_slot(chain, column_slot)?;
        verify_slot_greater_than_latest_finalized_slot(chain, column_slot)?;

        // Every header is slashable once conflicting block roots are known for this slot and
        // proposer. Ignore the header before the more expensive checks, so that a flood of such
        // headers is cheap. This is not done for a single known block root: the first conflicting
        // header has to be verified, so that an invalid one is rejected and a valid one is observed
        // as an equivocation below.
        let proposer_index = header.signed_block_header.message.proposer_index;
        if chain
            .observed_slashable
            .read()
            .has_equivocation(column_slot, proposer_index)
        {
            return Err(GossipPartialDataColumnError::SlashableHeader);
        }

        verify_partial_column_header_inclusion_proof(&header)?;
        let parent_block = verify_parent_block_and_finalized_descendant(
            header.signed_block_header.message.parent_root,
            column_slot,
            chain,
        )?;
        verify_slot_higher_than_parent(&parent_block, column_slot)?;
        verify_proposer_and_signature(&header.signed_block_header, &parent_block, chain)?;

        // Do not cache a header that conflicts with a block root we already observed for this slot
        // and proposer. Each cached header makes us fetch blobs from the EL and republish, and a
        // proposer can sign any number of headers for its slot.
        let slashable = chain
            .observed_slashable
            .write()
            .observe_slashable(column_slot, proposer_index, header_hash)
            .map_err(GossipDataColumnError::from)?;
        if slashable {
            return Err(GossipPartialDataColumnError::SlashableHeader);
        }

        let header = Arc::new(header);

        // Cache the valid header
        let Some(assembler) = chain.data_availability_checker.partial_assembler() else {
            return Err(GossipPartialDataColumnError::PartialColumnsDisabled);
        };
        // Only cache the header if the block data is not already imported. This avoids
        // reintroducing (and regossiping) headers of already available blocks.
        let newly_cached = if !chain.is_block_data_imported(group_id) {
            assembler.init(group_id, header.clone())
        } else {
            false
        };

        Ok(Self {
            header,
            previously_cached: !newly_cached,
        })
    }

    pub fn new_from_cached(header: Arc<PartialDataColumnHeader<E>>) -> Self {
        Self {
            header,
            previously_cached: true,
        }
    }

    pub fn was_cached(&self) -> bool {
        self.previously_cached
    }

    pub fn as_header(&self) -> &PartialDataColumnHeader<E> {
        &self.header
    }

    pub fn into_header(self) -> Arc<PartialDataColumnHeader<E>> {
        self.header
    }
}

pub type CustodyDataColumnList<E> =
    VariableList<CustodyDataColumn<E>, <E as EthSpec>::NumberOfColumns>;

/// Data column that we must custody
#[derive(Debug, Educe, Clone, Encode)]
#[educe(PartialEq, Eq, Hash(bound(E: EthSpec)))]
#[ssz(struct_behaviour = "transparent")]
pub struct CustodyDataColumn<E: EthSpec> {
    data: Arc<DataColumnSidecar<E>>,
}

impl<E: EthSpec> CustodyDataColumn<E> {
    /// Mark a column as custody column. Caller must ensure that our current custody requirements
    /// include this column
    pub fn from_asserted_custody(data: Arc<DataColumnSidecar<E>>) -> Self {
        Self { data }
    }

    pub fn into_inner(self) -> Arc<DataColumnSidecar<E>> {
        self.data
    }
    pub fn as_data_column(&self) -> &Arc<DataColumnSidecar<E>> {
        &self.data
    }
    /// This is cheap as we're calling clone on an Arc
    pub fn clone_arc(&self) -> Arc<DataColumnSidecar<E>> {
        self.data.clone()
    }
    pub fn index(&self) -> u64 {
        *self.data.index()
    }
}

/// Data column that we must custody and has completed kzg verification.
/// Wraps a full `DataColumnSidecar`.
#[derive(Debug, Educe, Clone)]
#[educe(PartialEq, Eq)]
pub struct KzgVerifiedCustodyDataColumn<E: EthSpec> {
    data: Arc<DataColumnSidecar<E>>,
    seen_timestamp: Duration,
}

impl<E: EthSpec> KzgVerifiedCustodyDataColumn<E> {
    /// Mark a column as custody column. Caller must ensure that our current custody requirements
    /// include this column
    pub fn from_asserted_custody(kzg_verified: KzgVerifiedDataColumn<E>) -> Self {
        Self {
            seen_timestamp: kzg_verified.seen_timestamp,
            data: kzg_verified.to_data_column(),
        }
    }

    pub fn reconstruct_columns(
        kzg: &Kzg,
        partial_set_of_columns: Vec<Arc<DataColumnSidecar<E>>>,
        kzg_commitments: &[KzgCommitment],
        spec: &ChainSpec,
    ) -> Result<Vec<KzgVerifiedCustodyDataColumn<E>>, KzgError> {
        let all_data_columns =
            reconstruct_data_columns(kzg, partial_set_of_columns, kzg_commitments, spec)?;

        let seen_timestamp = timestamp_now();

        Ok(all_data_columns
            .into_iter()
            .map(|data| {
                KzgVerifiedCustodyDataColumn::from_asserted_custody(KzgVerifiedDataColumn {
                    data,
                    seen_timestamp,
                })
            })
            .collect::<Vec<_>>())
    }

    pub fn into_inner(self) -> Arc<DataColumnSidecar<E>> {
        self.data
    }

    pub fn as_data_column(&self) -> &DataColumnSidecar<E> {
        &self.data
    }
    pub fn clone_arc(&self) -> Arc<DataColumnSidecar<E>> {
        self.data.clone()
    }
    pub fn index(&self) -> ColumnIndex {
        *self.data.index()
    }

    pub fn seen_timestamp(&self) -> Duration {
        self.seen_timestamp
    }
}

/// Partial data column that we must custody and has completed kzg verification.
///
/// This is a fork-specific superstruct: the
/// [`Fulu`](KzgVerifiedCustodyPartialDataColumnFulu) and
/// [`Gloas`](KzgVerifiedCustodyPartialDataColumnGloas) variants hold the corresponding
/// `Arc<PartialDataColumnFulu>` / `Arc<PartialDataColumnGloas>`. Construct one via
/// [`Self::from_asserted_custody`].
#[superstruct(
    variants(Fulu, Gloas),
    variant_attributes(derive(Debug, Clone, Educe), educe(PartialEq, Eq)),
    ref_attributes(derive(Debug))
)]
#[derive(Debug, Clone, Educe)]
#[educe(PartialEq, Eq)]
pub struct KzgVerifiedCustodyPartialDataColumn<E: EthSpec> {
    #[superstruct(only(Fulu), partial_getter(rename = "data_fulu"))]
    data: Arc<PartialDataColumnFulu<E>>,
    #[superstruct(only(Gloas), partial_getter(rename = "data_gloas"))]
    data: Arc<PartialDataColumnGloas<E>>,
    latest_cell_timestamp: Duration,
}

impl<E: EthSpec> KzgVerifiedCustodyPartialDataColumn<E> {
    /// Mark a partial column as a custody column. Caller must ensure that our current custody
    /// requirements include this column.
    ///
    /// The result is a fork-specific variant holding the concrete `Arc<PartialDataColumnFulu>` /
    /// `Arc<PartialDataColumnGloas>`.
    pub fn from_asserted_custody(kzg_verified: KzgVerifiedPartialDataColumn<E>) -> Self {
        match kzg_verified {
            KzgVerifiedPartialDataColumn::Fulu(column) => {
                KzgVerifiedCustodyPartialDataColumnFulu::from_asserted_custody(column).into()
            }
            KzgVerifiedPartialDataColumn::Gloas(column) => {
                KzgVerifiedCustodyPartialDataColumnGloas::from_asserted_custody(column).into()
            }
        }
    }

    /// Return the Fulu variant, or `None` if this is a Gloas column.
    pub fn into_fulu(self) -> Option<KzgVerifiedCustodyPartialDataColumnFulu<E>> {
        match self {
            Self::Fulu(column) => Some(column),
            Self::Gloas(_) => None,
        }
    }

    /// Return the Gloas variant, or `None` if this is a Fulu column.
    pub fn into_gloas(self) -> Option<KzgVerifiedCustodyPartialDataColumnGloas<E>> {
        match self {
            Self::Gloas(column) => Some(column),
            Self::Fulu(_) => None,
        }
    }
}

impl<E: EthSpec> KzgVerifiedCustodyPartialDataColumnFulu<E> {
    /// Mark a verified Fulu partial as a custody column. Caller must check custody first.
    pub(crate) fn from_asserted_custody(column: KzgVerifiedPartialDataColumnFulu<E>) -> Self {
        Self {
            data: column.data,
            latest_cell_timestamp: column.latest_cell_timestamp,
        }
    }

    pub fn into_inner(self) -> Arc<PartialDataColumnFulu<E>> {
        self.data
    }

    pub fn sidecar(&self) -> PartialDataColumnSidecarRef<'_, E> {
        PartialDataColumnSidecarRef::Fulu(&self.data.sidecar)
    }

    pub fn index(&self) -> ColumnIndex {
        self.data.index
    }

    /// Merge two verified partial data columns.
    ///
    /// Each column must be internally consistent. Additionally, the columns to be merged must have
    /// the same block root and index.
    /// An error is returned if the columns are internally inconsistent or incompatible for merging.
    ///
    /// If both columns contain the same cell, the cell from `self` is used - however, as they are
    /// KZG verified, they will be the same.
    pub fn merge(&self, other: &Self) -> Result<Self, PartialDataColumnSidecarError> {
        let self_sidecar = &self.data.sidecar;
        let other_sidecar = &other.data.sidecar;

        // Check that each sidecar is internally consistent by checking the lengths.
        PartialDataColumnSidecarRef::Fulu(self_sidecar).verify_len()?;
        PartialDataColumnSidecarRef::Fulu(other_sidecar).verify_len()?;
        if self.data.block_root != other.data.block_root || self.data.index != other.data.index {
            return Err(PartialDataColumnSidecarError::ConflictingData);
        }
        if self_sidecar.cells_present_bitmap.len() != other_sidecar.cells_present_bitmap.len() {
            return Err(PartialDataColumnSidecarError::DifferingLengths {
                lhs_len: self_sidecar.cells_present_bitmap.len(),
                rhs_len: other_sidecar.cells_present_bitmap.len(),
            });
        }

        let new_bitmap = self_sidecar
            .cells_present_bitmap
            .union(&other_sidecar.cells_present_bitmap);
        let len = new_bitmap.num_set_bits();
        let mut new_column = Vec::with_capacity(len);
        let mut new_proofs = Vec::with_capacity(len);
        let mut self_iter = self_sidecar
            .column
            .iter()
            .zip(self_sidecar.kzg_proofs.iter());
        let mut other_iter = other_sidecar
            .column
            .iter()
            .zip(other_sidecar.kzg_proofs.iter());

        for presence_bits in self_sidecar
            .cells_present_bitmap
            .iter()
            .zip(other_sidecar.cells_present_bitmap.iter())
        {
            match presence_bits {
                (false, false) => {}
                (true, other) => {
                    let (cell, proof) = self_iter
                        .next()
                        .ok_or(PartialDataColumnSidecarError::UnexpectedBounds)?;
                    new_column.push(cell.clone());
                    new_proofs.push(*proof);
                    if other {
                        other_iter
                            .next()
                            .ok_or(PartialDataColumnSidecarError::UnexpectedBounds)?;
                    }
                }
                (false, true) => {
                    let (cell, proof) = other_iter
                        .next()
                        .ok_or(PartialDataColumnSidecarError::UnexpectedBounds)?;
                    new_column.push(cell.clone());
                    new_proofs.push(*proof);
                }
            }
        }

        Ok(Self {
            data: Arc::new(PartialDataColumnFulu {
                block_root: self.data.block_root,
                index: self.data.index,
                sidecar: PartialDataColumnSidecarFulu {
                    cells_present_bitmap: new_bitmap,
                    column: new_column
                        .try_into()
                        .map_err(|_| PartialDataColumnSidecarError::UnexpectedBounds)?,
                    kzg_proofs: new_proofs
                        .try_into()
                        .map_err(|_| PartialDataColumnSidecarError::UnexpectedBounds)?,
                    header: if self_sidecar.header.is_some() {
                        self_sidecar.header.clone()
                    } else {
                        other_sidecar.header.clone()
                    },
                },
            }),
            latest_cell_timestamp: self.latest_cell_timestamp.max(other.latest_cell_timestamp),
        })
    }

    pub fn try_clone_full(
        &self,
        header: &PartialDataColumnHeader<E>,
    ) -> Option<KzgVerifiedCustodyDataColumn<E>> {
        self.data
            .try_clone_full(header)
            .map(|data| KzgVerifiedCustodyDataColumn {
                data: Arc::new(data),
                seen_timestamp: self.latest_cell_timestamp,
            })
    }

    /// Try to convert the partial data column into a full one, returning None if the conversion
    /// fails.
    /// May clone the column if the Arc cannot be unwrapped.
    pub fn try_into_full(
        self,
        header: &PartialDataColumnHeader<E>,
    ) -> Option<KzgVerifiedCustodyDataColumn<E>> {
        match Arc::try_unwrap(self.data) {
            Ok(data) => data.try_into_full(header),
            Err(data) => data.try_clone_full(header),
        }
        .map(|data| KzgVerifiedCustodyDataColumn {
            data: Arc::new(data),
            seen_timestamp: self.latest_cell_timestamp,
        })
    }
}

impl<E: EthSpec> KzgVerifiedCustodyPartialDataColumnGloas<E> {
    /// Mark a verified Gloas partial as a custody column. Caller must check custody first.
    pub(crate) fn from_asserted_custody(column: KzgVerifiedPartialDataColumnGloas<E>) -> Self {
        Self {
            data: column.data,
            latest_cell_timestamp: column.latest_cell_timestamp,
        }
    }

    /// Re-wrap a partial column from the cache. Its cells were verified on the way in, and
    /// `PendingColumn` keeps no timestamps, so this stamps the current time.
    pub(crate) fn from_cached(data: Arc<PartialDataColumnGloas<E>>) -> Self {
        Self {
            data,
            latest_cell_timestamp: timestamp_now(),
        }
    }

    pub fn into_inner(self) -> Arc<PartialDataColumnGloas<E>> {
        self.data
    }

    pub fn sidecar(&self) -> PartialDataColumnSidecarRef<'_, E> {
        PartialDataColumnSidecarRef::Gloas(&self.data.sidecar)
    }

    pub fn index(&self) -> ColumnIndex {
        self.data.index
    }
}

/// Complete kzg verification for a `DataColumnSidecar`.
///
/// Returns an error if the kzg verification check fails.
#[instrument(skip_all, level = "debug")]
pub fn verify_kzg_for_data_column<E: EthSpec>(
    data_column: Arc<DataColumnSidecar<E>>,
    cells_to_verify: PartialDataColumnView<E>,
    kzg: &Kzg,
    seen_timestamp: Duration,
) -> Result<KzgVerifiedDataColumn<E>, (Option<ColumnIndex>, KzgError)> {
    let _timer = metrics::start_timer(&metrics::KZG_VERIFICATION_DATA_COLUMN_SINGLE_TIMES);
    let Ok(kzg_commitments) = data_column.kzg_commitments() else {
        return Err((
            Some(*data_column.index()),
            KzgError::InconsistentArrayLength("todo(gloas)".to_string()),
        ));
    };
    validate_partial_data_columns(
        kzg,
        iter::once((*data_column.index(), cells_to_verify)),
        kzg_commitments,
    )?;
    Ok(KzgVerifiedDataColumn {
        data: data_column,
        seen_timestamp,
    })
}

#[instrument(skip_all, level = "debug")]
pub fn verify_kzg_for_data_column_with_commitments<E: EthSpec>(
    data_column: Arc<DataColumnSidecar<E>>,
    cells_to_verify: PartialDataColumnView<E>,
    kzg_commitments: &[KzgCommitment],
    kzg: &Kzg,
    seen_timestamp: Duration,
) -> Result<KzgVerifiedDataColumn<E>, (Option<ColumnIndex>, KzgError)> {
    let _timer = metrics::start_timer(&metrics::KZG_VERIFICATION_DATA_COLUMN_SINGLE_TIMES);
    validate_partial_data_columns(
        kzg,
        iter::once((*data_column.index(), cells_to_verify)),
        kzg_commitments,
    )?;
    Ok(KzgVerifiedDataColumn {
        data: data_column,
        seen_timestamp,
    })
}

/// Verify the missing cells in a partial column. Skipped cells match previously verified cache entries.
///
/// Returns an error if the kzg verification check fails.
#[instrument(skip_all, level = "debug")]
fn verify_kzg_for_partial_data_column<T: BeaconChainTypes>(
    data_column: PartialDataColumnRef<'_, T::EthSpec>,
    kzg_commitments: &[KzgCommitment],
    chain: &BeaconChain<T>,
) -> Result<(), GossipPartialDataColumnError> {
    let _timer = metrics::start_timer(&metrics::KZG_VERIFICATION_DATA_COLUMN_SINGLE_TIMES);
    let column_index = *data_column.index();

    // Dedup against the store the partial will be merged into: Fulu partials live in the DA
    // checker's assembler, Gloas partials in the pending payload cache.
    let missing_cells_result = match &data_column {
        PartialDataColumnRef::Fulu(_) => chain
            .data_availability_checker
            .missing_cells_for_partial_column_sidecar(data_column),
        PartialDataColumnRef::Gloas(_) => chain
            .pending_payload_cache
            .missing_cells_for_partial_column_sidecar(data_column),
    };
    let cells_to_verify = match missing_cells_result {
        Ok(Some(cells_to_verify)) => cells_to_verify,
        Ok(None) => return Err(GossipDataColumnError::PriorKnownUnpublished.into()),
        Err(e) => return Err(GossipDataColumnError::from(e).into()),
    };

    validate_partial_data_columns(
        &chain.kzg,
        iter::once((column_index, cells_to_verify)),
        kzg_commitments,
    )
    .map_err(|(_, e)| GossipDataColumnError::InvalidKzgProof(e))?;

    Ok(())
}

/// Complete kzg verification for a list of `DataColumnSidecar`s.
/// Returns an error for the first `DataColumnSidecar`s that fails kzg verification.
///
/// Note: This function should be preferred over calling `verify_kzg_for_data_column`
/// in a loop since this function kzg verifies a list of data columns more efficiently.
pub fn verify_kzg_for_data_column_list<'a, E: EthSpec, I>(
    data_column_iter: I,
    kzg: &'a Kzg,
) -> Result<(), (Option<ColumnIndex>, KzgError)>
where
    I: Iterator<Item = &'a Arc<DataColumnSidecar<E>>> + Clone,
{
    let _timer = metrics::start_timer(&metrics::KZG_VERIFICATION_DATA_COLUMN_BATCH_TIMES);
    validate_full_data_columns(kzg, data_column_iter)?;
    Ok(())
}

#[instrument(
    skip_all,
    name = "validate_data_column_sidecar_for_gossip",
    level = "debug"
)]
pub fn validate_data_column_sidecar_for_gossip_fulu<T: BeaconChainTypes, O: ObservationStrategy>(
    data_column: Arc<DataColumnSidecar<T::EthSpec>>,
    subnet: DataColumnSubnetId,
    chain: &BeaconChain<T>,
) -> Result<KzgVerifiedDataColumn<T::EthSpec>, GossipDataColumnError> {
    let DataColumnSidecar::Fulu(data_column_fulu) = data_column.as_ref() else {
        return Err(GossipDataColumnError::InvalidVariant);
    };

    let column_slot = data_column.slot();
    if chain
        .spec
        .fork_name_at_slot::<T::EthSpec>(column_slot)
        .gloas_enabled()
    {
        return Err(GossipDataColumnError::ForkMismatch);
    }

    verify_data_column_sidecar_with_commitments_len(
        &data_column,
        data_column_fulu.kzg_commitments.len(),
        &chain.spec,
    )?;
    verify_index_matches_subnet(&data_column, subnet, &chain.spec)?;
    verify_sidecar_not_from_future_slot(chain, column_slot)?;
    verify_slot_greater_than_latest_finalized_slot(chain, column_slot)?;
    verify_is_unknown_sidecar(chain, &data_column)?;
    // These checks must run before the DA checker cache lookup below: a cache hit may only compare
    // cells and proofs, not the header or inclusion proof, and returns `PriorKnownUnpublished`,
    // which causes the sidecar to be propagated.
    verify_column_inclusion_proof(&data_column)?;
    let parent_block = verify_parent_block_and_finalized_descendant(
        data_column_fulu.block_parent_root(),
        column_slot,
        chain,
    )?;
    verify_slot_higher_than_parent(&parent_block, column_slot)?;
    verify_proposer_and_signature(&data_column_fulu.signed_block_header, &parent_block, chain)?;

    // Check if the data column is already in the DA checker cache. This happens when data columns
    // are made available through the `engine_getBlobs` method and/or partial messages have arrived.
    let Some(cells_to_kzg_verify) = chain
        .data_availability_checker
        .missing_cells_for_column_sidecar(&data_column)
        .map_err(GossipDataColumnError::from)?
    else {
        // Observe this data column so we don't process it again.
        if O::observe() {
            observe_gossip_data_column(&data_column, chain)?;
        }
        return Err(GossipDataColumnError::PriorKnownUnpublished);
    };

    let kzg_verified = verify_kzg_for_data_column(
        data_column.clone(),
        cells_to_kzg_verify,
        &chain.kzg,
        chain.slot_clock.now_duration().unwrap_or_default(),
    )
    .map_err(|(_, e)| GossipDataColumnError::InvalidKzgProof(e))?;

    chain
        .observed_slashable
        .write()
        .observe_slashable(
            column_slot,
            data_column_fulu.block_proposer_index(),
            data_column.block_root(),
        )
        .map_err(GossipDataColumnError::from)?;

    if O::observe() {
        observe_gossip_data_column(&data_column, chain)?;
    }

    Ok(kzg_verified)
}

/// A KZG-verified Gloas data column paired with the slot-checked bid it was validated against.
type ValidatedGloasColumn<E> = (KzgVerifiedDataColumn<E>, Arc<SignedExecutionPayloadBid<E>>);

#[instrument(
    skip_all,
    name = "validate_data_column_sidecar_for_gossip_gloas",
    level = "debug"
)]
pub fn validate_data_column_sidecar_for_gossip_gloas<
    T: BeaconChainTypes,
    O: ObservationStrategy,
>(
    data_column: Arc<DataColumnSidecar<T::EthSpec>>,
    subnet: DataColumnSubnetId,
    chain: &BeaconChain<T>,
) -> Result<ValidatedGloasColumn<T::EthSpec>, GossipDataColumnError> {
    let DataColumnSidecar::Gloas(_) = data_column.as_ref() else {
        return Err(GossipDataColumnError::InvalidVariant);
    };

    let column_slot = data_column.slot();

    if *data_column.index() >= T::EthSpec::number_of_columns() as u64 {
        return Err(GossipDataColumnError::InvalidColumnIndex(
            *data_column.index(),
        ));
    }
    verify_index_matches_subnet(&data_column, subnet, &chain.spec)?;
    verify_sidecar_not_from_future_slot(chain, column_slot)?;
    verify_slot_greater_than_latest_finalized_slot(chain, column_slot)?;
    verify_is_unknown_sidecar(chain, &data_column)?;

    let bid = load_gloas_payload_bid(data_column.block_root(), chain)
        .map_err(bid_lookup_error)?
        .ok_or(GossipDataColumnError::BlockRootUnknown {
            block_root: data_column.block_root(),
            slot: column_slot,
        })?;
    if bid.message.slot != column_slot {
        return Err(GossipDataColumnError::BlockSlotMismatch {
            block_slot: bid.message.slot,
            data_column_slot: column_slot,
        });
    }
    let kzg_commitments = &bid.message.blob_kzg_commitments;
    verify_data_column_sidecar_with_commitments_len(
        &data_column,
        kzg_commitments.len(),
        &chain.spec,
    )?;

    let Some(cells_to_kzg_verify) = missing_cells_for_column_sidecar(chain, &data_column)? else {
        // Observe this data column so we don't process it again.
        if O::observe() {
            observe_gossip_data_column(&data_column, chain)?;
        }
        return Err(GossipDataColumnError::PriorKnownUnpublished);
    };

    let kzg = &chain.kzg;
    let seen_timestamp = chain.slot_clock.now_duration().unwrap_or_default();
    let kzg_verified = verify_kzg_for_data_column_with_commitments(
        data_column.clone(),
        cells_to_kzg_verify,
        kzg_commitments,
        kzg,
        seen_timestamp,
    )
    .map_err(|(_, e)| GossipDataColumnError::InvalidKzgProof(e))?;

    if O::observe() {
        observe_gossip_data_column(&data_column, chain)?;
    }

    Ok((kzg_verified, bid))
}

#[instrument(skip_all, level = "debug")]
pub fn validate_partial_data_column_sidecar_for_gossip<T: BeaconChainTypes>(
    column: Box<PartialDataColumn<T::EthSpec>>,
    chain: &BeaconChain<T>,
    seen_timestamp: Duration,
) -> PartialColumnVerificationResult<T::EthSpec> {
    match *column {
        PartialDataColumn::Fulu(fulu) => validate_partial_data_column_sidecar_for_gossip_fulu(
            Box::new(fulu),
            chain,
            seen_timestamp,
        ),
        PartialDataColumn::Gloas(gloas) => validate_partial_data_column_sidecar_for_gossip_gloas(
            Box::new(gloas),
            chain,
            seen_timestamp,
        ),
    }
}

fn validate_partial_data_column_sidecar_for_gossip_fulu<T: BeaconChainTypes>(
    mut column: Box<PartialDataColumnFulu<T::EthSpec>>,
    chain: &BeaconChain<T>,
    seen_timestamp: Duration,
) -> PartialColumnVerificationResult<T::EthSpec> {
    let block_root = column.block_root;

    // Remove the header (if any) to avoid wasted memory.
    let header = column.sidecar.header.take();

    let header = if let Some(header) = header {
        // Header was sent, so it is required to be valid
        match chain.verify_partial_data_column_header_for_gossip(block_root, header) {
            Ok(verified) => verified,
            Err(err) => {
                return PartialColumnVerificationResult::Err(err);
            }
        }
    } else {
        // If there was no header, there must be at least one cell.
        if column.sidecar.column.is_empty() {
            return PartialColumnVerificationResult::Err(
                GossipPartialDataColumnError::EmptyMessage,
            );
        }

        let Some(assembler) = chain.data_availability_checker.partial_assembler() else {
            return PartialColumnVerificationResult::Err(
                GossipPartialDataColumnError::PartialColumnsDisabled,
            );
        };

        // There is no header, so we check if we have a cached one to use
        let Some(header) = assembler
            .get_header(&block_root)
            .map(GossipVerifiedPartialDataColumnHeader::new_from_cached)
        else {
            return PartialColumnVerificationResult::Err(
                GossipPartialDataColumnError::MissingHeader,
            );
        };

        header
    };

    // A message that only carries a header has no cells to verify. The structure check above
    // ensures that there are no cells or proofs if no bits are set.
    if column.sidecar.cells_present_bitmap.num_set_bits() == 0 {
        return PartialColumnVerificationResult::HeaderOnly(header);
    }

    match validate_partial_data_column_common(
        PartialDataColumnRef::Fulu(&column),
        header.as_header().kzg_commitments.as_ref(),
        chain,
    ) {
        Ok(()) => PartialColumnVerificationResult::Ok(GossipVerifiedPartialDataColumn::PreGloas {
            column: KzgVerifiedPartialDataColumnFulu {
                data: Arc::new(*column),
                latest_cell_timestamp: seen_timestamp,
            },
            header,
        }),
        Err(err) => PartialColumnVerificationResult::ErrWithValidHeader { err, header },
    }
}

fn validate_partial_data_column_sidecar_for_gossip_gloas<T: BeaconChainTypes>(
    column: Box<PartialDataColumnGloas<T::EthSpec>>,
    chain: &BeaconChain<T>,
    seen_timestamp: Duration,
) -> PartialColumnVerificationResult<T::EthSpec> {
    let block_root = column.block_root;
    let slot = column.slot;

    // While these checks are not required by the spec since we cross-check with the bid, we retain
    // them to avoid potentially expensive bid lookups.
    if let Err(e) = verify_sidecar_not_from_future_slot(chain, slot)
        .and_then(|()| verify_slot_greater_than_latest_finalized_slot(chain, slot))
    {
        return PartialColumnVerificationResult::Err(e.into());
    }

    // The bid carries the commitments. Return the same bid after verification so partial-column
    // processing does not need to look it up again.
    let bid = match load_gloas_payload_bid(block_root, chain) {
        Ok(Some(bid)) => bid,
        Ok(None) => {
            // Block not known, trigger lookup.
            return PartialColumnVerificationResult::Err(
                GossipDataColumnError::BlockRootUnknown { block_root, slot }.into(),
            );
        }
        Err(e) => {
            return PartialColumnVerificationResult::Err(bid_lookup_error(e).into());
        }
    };

    if slot != bid.message.slot {
        return PartialColumnVerificationResult::Err(GossipPartialDataColumnError::IncorrectSlot {
            group_id_slot: slot,
            block_slot: bid.message.slot,
        });
    }

    // A Gloas partial column has no header to take, so it must always carry at least one cell.
    if column.sidecar.column.is_empty() {
        return PartialColumnVerificationResult::Err(GossipPartialDataColumnError::EmptyMessage);
    }

    match validate_partial_data_column_common(
        PartialDataColumnRef::Gloas(&column),
        bid.message.blob_kzg_commitments.as_ref(),
        chain,
    ) {
        Ok(()) => PartialColumnVerificationResult::Ok(GossipVerifiedPartialDataColumn::PostGloas {
            column: KzgVerifiedPartialDataColumnGloas {
                data: Arc::new(*column),
                latest_cell_timestamp: seen_timestamp,
            },
            bid,
        }),
        Err(err) => PartialColumnVerificationResult::Err(err),
    }
}

/// Shared structural + KZG checks for partial data columns, agnostic to which fork the
/// commitments came from (Fulu header vs Gloas bid).
fn validate_partial_data_column_common<T: BeaconChainTypes>(
    column: PartialDataColumnRef<'_, T::EthSpec>,
    kzg_commitments: &[KzgCommitment],
    chain: &BeaconChain<T>,
) -> Result<(), GossipPartialDataColumnError> {
    // The number of cells and proofs must match the population count of the bitmap.
    let bitmap_num_set = column.sidecar().cells_present_bitmap().num_set_bits();
    let cells_len = column.sidecar().column().len();
    let proofs_len = column.sidecar().kzg_proofs().len();
    if bitmap_num_set != cells_len || bitmap_num_set != proofs_len {
        return Err(GossipPartialDataColumnError::InconsistentPresentCount {
            bitmap_num_set,
            cells_len,
            proofs_len,
        });
    }

    let bitmap_len = column.sidecar().cells_present_bitmap().len();
    let commitments_len = kzg_commitments.len();
    if bitmap_len != commitments_len {
        return Err(
            GossipPartialDataColumnError::InconsistentCommitmentsLength {
                bitmap_len,
                commitments_len,
            },
        );
    }

    // We do not have to check block related data here, as we create the verifiable column from a
    // gossip accepted block.
    verify_kzg_for_partial_data_column(column, kzg_commitments, chain)
}

/// A gossip-verified partial column paired with the header or bid used to verify it.
pub enum GossipVerifiedPartialDataColumn<E: EthSpec> {
    /// Pre-Gloas partials use the Fulu column format and a gossip-verified header.
    PreGloas {
        column: KzgVerifiedPartialDataColumnFulu<E>,
        header: GossipVerifiedPartialDataColumnHeader<E>,
    },
    /// Gloas and later partials use the Gloas column format and their beacon block's bid.
    PostGloas {
        column: KzgVerifiedPartialDataColumnGloas<E>,
        bid: Arc<SignedExecutionPayloadBid<E>>,
    },
}

impl<E: EthSpec> GossipVerifiedPartialDataColumn<E> {
    /// Borrow the verified partial column without its header or bid.
    pub fn as_partial_column(&self) -> PartialDataColumnRef<'_, E> {
        match self {
            Self::PreGloas { column, .. } => PartialDataColumnRef::Fulu(&column.data),
            Self::PostGloas { column, .. } => PartialDataColumnRef::Gloas(&column.data),
        }
    }

    /// Return the slot from the verified header or bid.
    pub fn slot(&self) -> Slot {
        match self {
            Self::PreGloas { header, .. } => header.as_header().slot(),
            Self::PostGloas { bid, .. } => bid.message.slot,
        }
    }

    /// Return the verified header for pre-Gloas partials.
    pub fn header(&self) -> Option<&GossipVerifiedPartialDataColumnHeader<E>> {
        match self {
            Self::PreGloas { header, .. } => Some(header),
            Self::PostGloas { .. } => None,
        }
    }
}

/// The result of a `validate_partial_data_column_sidecar_for_gossip` call.
pub enum PartialColumnVerificationResult<E: EthSpec> {
    /// Verification succeeded with the paired header or bid.
    Ok(GossipVerifiedPartialDataColumn<E>),
    /// The message carries a valid Fulu header and no cells, so there is no column to process.
    /// Gloas has no equivalent because its partial columns have no header.
    HeaderOnly(GossipVerifiedPartialDataColumnHeader<E>),
    /// Verification of the column failed, but the Fulu header is valid. Gloas has no equivalent
    /// because its bid arrives independently of the partial column.
    ErrWithValidHeader {
        err: GossipPartialDataColumnError,
        header: GossipVerifiedPartialDataColumnHeader<E>,
    },
    /// Verification of the column or its commitments-source failed.
    Err(GossipPartialDataColumnError),
}

fn verify_commitments_len_within_max_blobs(
    commitments_len: usize,
    epoch: Epoch,
    spec: &ChainSpec,
) -> Result<(), GossipDataColumnError> {
    let max_blobs_per_block = spec.max_blobs_per_block(epoch) as usize;
    if commitments_len > max_blobs_per_block {
        return Err(GossipDataColumnError::MaxBlobsPerBlockExceeded {
            max_blobs_per_block,
            commitments_len,
        });
    }
    Ok(())
}

fn verify_data_column_sidecar_with_commitments_len<E: EthSpec>(
    data_column: &DataColumnSidecar<E>,
    commitments_len: usize,
    spec: &ChainSpec,
) -> Result<(), GossipDataColumnError> {
    if *data_column.index() >= E::number_of_columns() as u64 {
        return Err(GossipDataColumnError::InvalidColumnIndex(
            *data_column.index(),
        ));
    }

    if commitments_len == 0 {
        return Err(GossipDataColumnError::UnexpectedDataColumn);
    }

    let cells_len = data_column.column().len();
    let proofs_len = data_column.kzg_proofs().len();
    verify_commitments_len_within_max_blobs(commitments_len, data_column.epoch(), spec)?;

    if cells_len != commitments_len {
        return Err(GossipDataColumnError::InconsistentCommitmentsLength {
            cells_len,
            commitments_len,
        });
    }

    if cells_len != proofs_len {
        return Err(GossipDataColumnError::InconsistentProofsLength {
            cells_len,
            proofs_len,
        });
    }

    Ok(())
}

/// Resolves the Gloas payload bid for `block_root` from the `pending_payload_cache`, the
/// `early_attester_cache`, or the on-disk store (in that order).
///
/// Pure read: must not write to `pending_payload_cache`. A bid is cached only with the component
/// it was validated against, so inserting one here, before that check, would be a bug.
///
/// The store fallback is a synchronous disk read, so this must be called from a blocking
/// context, never directly on the async runtime.
pub(crate) fn load_gloas_payload_bid<T: BeaconChainTypes>(
    block_root: Hash256,
    chain: &BeaconChain<T>,
) -> Result<Option<Arc<SignedExecutionPayloadBid<T::EthSpec>>>, BeaconChainError> {
    if let Some(bid) = chain.pending_payload_cache.get_bid(&block_root) {
        return Ok(Some(bid));
    }

    let bid = if let Some(block) = chain.early_attester_cache.get_block(block_root) {
        Arc::new(
            block
                .message()
                .body()
                .signed_execution_payload_bid()
                .map_err(BeaconChainError::BeaconStateError)?
                .clone(),
        )
    } else {
        match chain
            .store
            .try_get_full_block(&block_root)
            .map_err(BeaconChainError::DBError)?
        {
            Some(DatabaseBlock::Full(block)) => Arc::new(
                block
                    .message()
                    .body()
                    .signed_execution_payload_bid()
                    .map_err(BeaconChainError::BeaconStateError)?
                    .clone(),
            ),
            Some(DatabaseBlock::Blinded(block)) => Arc::new(
                block
                    .message()
                    .body()
                    .signed_execution_payload_bid()
                    .map_err(BeaconChainError::BeaconStateError)?
                    .clone(),
            ),
            None => {
                return Ok(None);
            }
        }
    };

    Ok(Some(bid))
}

/// Maps an error from `load_gloas_payload_bid` for a Gloas column. A block from before Gloas has
/// no bid, so its lookup fails with `IncorrectStateVariant`. The block is from the wrong fork.
fn bid_lookup_error(e: BeaconChainError) -> GossipDataColumnError {
    match e {
        BeaconChainError::BeaconStateError(BeaconStateError::IncorrectStateVariant) => {
            GossipDataColumnError::ForkMismatch
        }
        e => e.into(),
    }
}

fn missing_cells_for_column_sidecar<'a, T: BeaconChainTypes>(
    chain: &'_ BeaconChain<T>,
    data_column: &'a DataColumnSidecar<T::EthSpec>,
) -> Result<Option<PartialDataColumnView<'a, T::EthSpec>>, GossipDataColumnError> {
    let result = if chain
        .spec
        .fork_name_at_slot::<T::EthSpec>(data_column.slot())
        .gloas_enabled()
    {
        chain
            .pending_payload_cache
            .missing_cells_for_column_sidecar(data_column)
    } else {
        chain
            .data_availability_checker
            .missing_cells_for_column_sidecar(data_column)
    };

    result.map_err(GossipDataColumnError::from)
}

/// Verify that `column_sidecar` is not yet known, i.e. this is the first time `column_sidecar` has been received for the tuple:
/// `(block_header.slot, block_header.proposer_index, column_sidecar.index)`
fn verify_is_unknown_sidecar<T: BeaconChainTypes>(
    chain: &BeaconChain<T>,
    column_sidecar: &DataColumnSidecar<T::EthSpec>,
) -> Result<(), GossipDataColumnError> {
    if let Some(observation_key) = chain
        .observed_column_sidecars
        .read()
        .observation_key_is_known(column_sidecar)
        .map_err(|e: ObservedDataSidecarsError| {
            GossipDataColumnError::BeaconChainError(Box::new(e.into()))
        })?
    {
        return Err(GossipDataColumnError::PriorKnown {
            observation_key,
            index: *column_sidecar.index(),
        });
    }
    Ok(())
}

fn verify_column_inclusion_proof<E: EthSpec>(
    data_column: &DataColumnSidecar<E>,
) -> Result<(), GossipDataColumnError> {
    let _timer = metrics::start_timer(&metrics::DATA_COLUMN_SIDECAR_INCLUSION_PROOF_VERIFICATION);

    let DataColumnSidecar::Fulu(data_column_fulu) = data_column else {
        return Err(GossipDataColumnError::InvalidVariant);
    };

    if !data_column_fulu.verify_inclusion_proof() {
        return Err(GossipDataColumnError::InvalidInclusionProof);
    }

    Ok(())
}

fn verify_partial_column_header_inclusion_proof<E: EthSpec>(
    header: &PartialDataColumnHeader<E>,
) -> Result<(), GossipDataColumnError> {
    let _timer = metrics::start_timer(&metrics::DATA_COLUMN_SIDECAR_INCLUSION_PROOF_VERIFICATION);
    if !header.verify_inclusion_proof() {
        return Err(GossipDataColumnError::InvalidInclusionProof);
    }

    Ok(())
}

fn verify_slot_higher_than_parent(
    parent_block: &Block,
    data_column_slot: Slot,
) -> Result<(), GossipDataColumnError> {
    if parent_block.slot >= data_column_slot {
        return Err(GossipDataColumnError::IsNotLaterThanParent {
            data_column_slot,
            parent_slot: parent_block.slot,
        });
    }
    Ok(())
}

pub(crate) fn verify_parent_block_and_finalized_descendant<T: BeaconChainTypes>(
    block_parent_root: Hash256,
    slot: Slot,
    chain: &BeaconChain<T>,
) -> Result<ProtoBlock, GossipDataColumnError> {
    let fork_choice = chain.canonical_head.fork_choice_read_lock();

    if let Some(parent_block) = fork_choice.get_block(&block_parent_root) {
        return Ok(parent_block);
    }

    // `get_block` omits non-finalized nodes; check proto-array and the DB so a known conflicting
    // parent becomes `NotFinalizedDescendant` rather than `ParentUnknown`.
    if fork_choice.proto_array_contains_block(&block_parent_root)
        || chain
            .store
            .block_exists(&block_parent_root)
            .map_err(|e| GossipDataColumnError::BeaconChainError(Box::new(e.into())))?
    {
        return Err(GossipDataColumnError::NotFinalizedDescendant { block_parent_root });
    }

    Err(GossipDataColumnError::ParentUnknown {
        parent_root: block_parent_root,
        slot,
    })
}

fn verify_proposer_and_signature<T: BeaconChainTypes>(
    signed_block_header: &SignedBeaconBlockHeader,
    parent_block: &ProtoBlock,
    chain: &BeaconChain<T>,
) -> Result<(), GossipDataColumnError> {
    let column_slot = signed_block_header.message.slot;
    let slots_per_epoch = T::EthSpec::slots_per_epoch();
    let column_epoch = column_slot.epoch(slots_per_epoch);
    let block_root = signed_block_header.message.tree_hash_root();
    let block_parent_root = signed_block_header.message.parent_root;

    let proposer_shuffling_root =
        parent_block.proposer_shuffling_root_for_child_block(column_epoch, &chain.spec);

    let proposer = chain.with_proposer_cache(
        proposer_shuffling_root,
        column_epoch,
        |proposers| proposers.get_slot::<T::EthSpec>(column_slot),
        || {
            debug!(
                %block_root,
                "Proposer shuffling cache miss for column verification"
            );
            // We assume that the `Pending` state has the same shufflings as a `Full` state
            // for the same block. Analysis: https://hackmd.io/@dapplion/gloas_dependant_root
            chain
                .store
                .get_advanced_hot_state(block_parent_root, column_slot, parent_block.state_root)
                .map_err(|e| GossipDataColumnError::BeaconChainError(Box::new(e.into())))?
                .ok_or_else(|| {
                    GossipDataColumnError::BeaconChainError(Box::new(
                        BeaconChainError::DBInconsistent(format!(
                            "Missing state for parent block {block_parent_root:?}",
                        )),
                    ))
                })
        },
    )?;
    let proposer_index = proposer.index;
    let fork = proposer.fork;

    // Signature verify the signed block header.
    let signature_is_valid = {
        let pubkeys = chain.head_pubkeys();

        let pubkey = pubkeys
            .get(proposer_index)
            .ok_or_else(|| GossipDataColumnError::UnknownValidator(proposer_index as u64))?;
        signed_block_header.verify_signature::<T::EthSpec>(
            &pubkey,
            &fork,
            chain.genesis_validators_root,
            &chain.spec,
        )
    };

    if !signature_is_valid {
        return Err(GossipDataColumnError::ProposalSignatureInvalid);
    }

    let column_proposer_index = signed_block_header.message.proposer_index;
    if proposer_index != column_proposer_index as usize {
        return Err(GossipDataColumnError::ProposerIndexMismatch {
            sidecar: column_proposer_index as usize,
            local: proposer_index,
        });
    }

    Ok(())
}

fn verify_index_matches_subnet<E: EthSpec>(
    data_column: &DataColumnSidecar<E>,
    subnet: DataColumnSubnetId,
    spec: &ChainSpec,
) -> Result<(), GossipDataColumnError> {
    let expected_subnet = DataColumnSubnetId::from_column_index(*data_column.index(), spec);
    if expected_subnet != subnet {
        return Err(GossipDataColumnError::InvalidSubnetId {
            received: subnet.into(),
            expected: expected_subnet.into(),
        });
    }
    Ok(())
}

fn verify_slot_greater_than_latest_finalized_slot<T: BeaconChainTypes>(
    chain: &BeaconChain<T>,
    column_slot: Slot,
) -> Result<(), GossipDataColumnError> {
    let latest_finalized_slot = chain
        .head()
        .finalized_checkpoint()
        .epoch
        .start_slot(T::EthSpec::slots_per_epoch());
    if column_slot <= latest_finalized_slot {
        return Err(GossipDataColumnError::PastFinalizedSlot {
            column_slot,
            finalized_slot: latest_finalized_slot,
        });
    }
    Ok(())
}

fn verify_sidecar_not_from_future_slot<T: BeaconChainTypes>(
    chain: &BeaconChain<T>,
    column_slot: Slot,
) -> Result<(), GossipDataColumnError> {
    let latest_permissible_slot = chain
        .slot_clock
        .now_with_future_tolerance(chain.spec.maximum_gossip_clock_disparity())
        .ok_or(BeaconChainError::UnableToReadSlot)?;
    if column_slot > latest_permissible_slot {
        return Err(GossipDataColumnError::FutureSlot {
            message_slot: column_slot,
            latest_permissible_slot,
        });
    }
    Ok(())
}

pub fn observe_gossip_data_column<T: BeaconChainTypes>(
    data_column_sidecar: &DataColumnSidecar<T::EthSpec>,
    chain: &BeaconChain<T>,
) -> Result<(), GossipDataColumnError> {
    // Pre-gloas: Now the signature is valid, store the proposal so we don't accept another data column sidecar
    // with the same `ColumnIndex`.
    // Post-gloas: The block associated with the sidecar has already been imported into fork choice. Store the
    // columns `beacon_block_root` so we don't accept another data column sidecar with the same `ColumnIndex`.
    // It's important to double-check that the `Observationkey` still
    // hasn't been observed so we don't have a race-condition when verifying two sidecars
    // simultaneously.
    //
    // Note: If this DataColumnSidecar goes on to fail full verification, we do not evict it from the
    // seen_cache as alternate data_column_sidecars for the same identifier can still be retrieved over
    // rpc. Evicting them from this cache would allow faster propagation over gossip. So we
    // allow retrieval of potentially valid sidecars over rpc, but try to punish the proposer for
    // signing invalid messages. Issue for more background
    // https://github.com/ethereum/consensus-specs/issues/3261
    if let Some(observation_key) = chain
        .observed_column_sidecars
        .write()
        .observe_sidecar(data_column_sidecar)
        .map_err(|e: ObservedDataSidecarsError| {
            GossipDataColumnError::BeaconChainError(Box::new(e.into()))
        })?
    {
        return Err(GossipDataColumnError::PriorKnown {
            observation_key,
            index: *data_column_sidecar.index(),
        });
    }
    Ok(())
}

#[cfg(test)]
mod test {
    use crate::data_column_verification::{
        GossipDataColumnError, GossipPartialDataColumnError, GossipVerifiedDataColumn,
        GossipVerifiedPartialDataColumnHeader, KzgVerifiedCustodyPartialDataColumnFulu,
        PartialColumnVerificationResult, load_gloas_payload_bid,
        validate_data_column_sidecar_for_gossip_fulu,
        validate_data_column_sidecar_for_gossip_gloas,
        validate_partial_data_column_sidecar_for_gossip,
    };
    use crate::observed_data_sidecars::Observe;
    use crate::test_utils::{
        AttestationStrategy, BeaconChainHarness, BlockStrategy, EphemeralHarnessType, NumBlobs,
        fork_name_from_env, generate_rand_block_and_data_columns, test_spec,
    };
    use bls::Signature;
    use eth2::types::BlobsBundle;
    use execution_layer::test_utils::generate_blobs;
    use kzg::KzgProof;
    use ssz::BitList;
    use ssz_types::{ProgressiveVariableList, VariableList};
    use std::sync::Arc;
    use std::time::UNIX_EPOCH;
    use types::{
        BeaconBlock, BlockImportSource, Cell, CellBitmap, DataColumnSidecar, DataColumnSidecarFulu,
        DataColumnSidecarGloas, DataColumnSubnetId, Epoch, EthSpec, ForkName, Hash256,
        KzgCommitment, PartialDataColumn, PartialDataColumnFulu, PartialDataColumnGloas,
        PartialDataColumnHeader, PartialDataColumnSidecarFulu, PartialDataColumnSidecarGloas,
        SignedBeaconBlock, Slot, Spec, test_utils::test_unstructured,
    };

    type E = Spec;

    /// Build a gossip-validation harness at `fork`'s genesis, advanced one slot. Harness setup is
    /// slow, so each test builds one and reuses it across checks.
    fn gossip_harness(fork: ForkName) -> BeaconChainHarness<EphemeralHarnessType<E>> {
        let spec = fork.make_genesis_spec(E::default_spec());
        let harness = BeaconChainHarness::builder(E::default())
            .spec(spec.into())
            .deterministic_keypairs(64)
            .fresh_ephemeral_store()
            .mock_execution_layer()
            .build();
        harness.advance_slot();
        harness
    }

    /// The commitments-length gossip checks (no commitments → `UnexpectedDataColumn`, over-max →
    /// `MaxBlobsPerBlockExceeded`) are shared by both forks; only the commitments *source* differs
    /// (Fulu reads them off the sidecar, Gloas off the bid). Each fork's test runs them against
    /// both gossip entry points: the per-fork validator and the block-publishing constructor.
    #[tokio::test]
    async fn test_validate_data_column_sidecar_for_gossip_fulu() {
        let harness = gossip_harness(ForkName::Fulu);

        let verify_gossip = |column_sidecar: DataColumnSidecar<E>| {
            let subnet =
                DataColumnSubnetId::from_column_index(*column_sidecar.index(), &harness.spec);
            validate_data_column_sidecar_for_gossip_fulu::<_, Observe>(
                Arc::new(column_sidecar),
                subnet,
                &harness.chain,
            )
        };
        empty_commitments_fail_validation(&harness, &verify_gossip).await;
        commitments_exceeding_max_fail_validation(&harness, &verify_gossip).await;

        let verify_publishing = |column_sidecar: DataColumnSidecar<E>| {
            GossipVerifiedDataColumn::<_>::new_for_block_publishing(
                column_sidecar.into(),
                &harness.chain,
            )
        };
        empty_commitments_fail_validation(&harness, &verify_publishing).await;
        commitments_exceeding_max_fail_validation(&harness, &verify_publishing).await;
    }

    /// See [`test_validate_data_column_sidecar_for_gossip_fulu`]. Gloas additionally requires the
    /// column's block root to resolve to a known bid.
    #[tokio::test]
    async fn test_validate_data_column_sidecar_for_gossip_gloas() {
        let harness = gossip_harness(ForkName::Gloas);

        let verify_gossip = |column_sidecar: DataColumnSidecar<E>| {
            let subnet =
                DataColumnSubnetId::from_column_index(*column_sidecar.index(), &harness.spec);
            validate_data_column_sidecar_for_gossip_gloas::<_, Observe>(
                Arc::new(column_sidecar),
                subnet,
                &harness.chain,
            )
        };
        empty_commitments_fail_validation(&harness, &verify_gossip).await;
        commitments_exceeding_max_fail_validation(&harness, &verify_gossip).await;
        gloas_column_with_unknown_block_root_is_rejected(&harness, &verify_gossip);

        let verify_publishing = |column_sidecar: DataColumnSidecar<E>| {
            GossipVerifiedDataColumn::<_>::new_for_block_publishing(
                column_sidecar.into(),
                &harness.chain,
            )
        };
        empty_commitments_fail_validation(&harness, &verify_publishing).await;
        commitments_exceeding_max_fail_validation(&harness, &verify_publishing).await;
        gloas_column_with_unknown_block_root_is_rejected(&harness, &verify_publishing);

        gloas_column_slot_mismatch_is_rejected(&harness, &verify_gossip);
    }

    /// A column whose fork does not match is rejected with `ForkMismatch`: a Fulu column or partial
    /// header at a Gloas slot, and a Gloas column or partial column whose block is a Fulu block.
    #[tokio::test]
    async fn column_from_wrong_fork_is_rejected() {
        let mut spec = ForkName::Fulu.make_genesis_spec(E::default_spec());
        spec.gloas_fork_epoch = Some(Epoch::new(1));
        let harness = BeaconChainHarness::builder(E::default())
            .spec(spec.into())
            .deterministic_keypairs(64)
            .fresh_ephemeral_store()
            .mock_execution_layer()
            .build();
        harness.advance_slot();
        let gloas_slot = Epoch::new(1).start_slot(E::slots_per_epoch());

        let verify_gossip = |column_sidecar: DataColumnSidecar<E>| {
            let subnet =
                DataColumnSubnetId::from_column_index(*column_sidecar.index(), &harness.spec);
            validate_data_column_sidecar_for_gossip_fulu::<_, Observe>(
                Arc::new(column_sidecar),
                subnet,
                &harness.chain,
            )
        };

        let fulu_column = column_sidecar_with_commitment_count(&harness, 1).await;
        let err = verify_gossip(fulu_column.clone()).err();
        assert!(
            !matches!(err, Some(GossipDataColumnError::ForkMismatch)),
            "column at a Fulu slot got {err:?}"
        );

        let DataColumnSidecar::Fulu(mut column_at_gloas_slot) = fulu_column else {
            panic!("expected a Fulu column");
        };
        column_at_gloas_slot.signed_block_header.message.slot = gloas_slot;
        let err = verify_gossip(DataColumnSidecar::Fulu(column_at_gloas_slot)).err();
        assert!(
            matches!(err, Some(GossipDataColumnError::ForkMismatch)),
            "expected ForkMismatch, got {err:?}"
        );

        let (block_root, header) = add_block_and_header(&harness).await;
        let result = GossipVerifiedPartialDataColumnHeader::new(
            block_root,
            PartialDataColumnHeader::clone(&header),
            &*harness.chain,
        );
        assert!(
            !matches!(
                result,
                Err(GossipPartialDataColumnError::GossipDataColumnError(
                    GossipDataColumnError::ForkMismatch
                ))
            ),
            "header at a Fulu slot got {result:?}"
        );

        let mut header_at_gloas_slot = PartialDataColumnHeader::clone(&header);
        header_at_gloas_slot.signed_block_header.message.slot = gloas_slot;
        let result = GossipVerifiedPartialDataColumnHeader::new(
            block_root,
            header_at_gloas_slot,
            &*harness.chain,
        );
        assert!(
            matches!(
                result,
                Err(GossipPartialDataColumnError::GossipDataColumnError(
                    GossipDataColumnError::ForkMismatch
                ))
            ),
            "expected ForkMismatch, got {result:?}"
        );

        // A Gloas column, full or partial, whose block is a Fulu block.
        let fulu_root = harness
            .extend_chain(
                1,
                BlockStrategy::OnCanonicalHead,
                AttestationStrategy::AllValidators,
            )
            .await;
        harness.set_current_slot(gloas_slot);
        let column = empty_gloas_sidecar(gloas_slot, fulu_root);
        let subnet = DataColumnSubnetId::from_column_index(*column.index(), &harness.spec);
        let err = validate_data_column_sidecar_for_gossip_gloas::<_, Observe>(
            Arc::new(column),
            subnet,
            &harness.chain,
        )
        .err();
        assert!(
            matches!(err, Some(GossipDataColumnError::ForkMismatch)),
            "expected ForkMismatch, got {err:?}"
        );
        let result = validate_partial_data_column_sidecar_for_gossip(
            Box::new(gloas_partial_column(fulu_root, gloas_slot, 1)),
            &harness.chain,
            UNIX_EPOCH.elapsed().unwrap(),
        );
        assert!(
            matches!(
                result,
                PartialColumnVerificationResult::Err(
                    GossipPartialDataColumnError::GossipDataColumnError(
                        GossipDataColumnError::ForkMismatch
                    )
                )
            ),
            "expected ForkMismatch for the partial column"
        );
    }

    #[tokio::test]
    async fn test_load_gloas_payload_bid_disk_fallback() {
        let spec = ForkName::Gloas.make_genesis_spec(E::default_spec());
        let harness = BeaconChainHarness::builder(E::default())
            .spec(spec.into())
            .deterministic_keypairs(64)
            .fresh_ephemeral_store()
            .mock_execution_layer()
            .build();

        let mut u = test_unstructured();
        let (block, _columns) = generate_rand_block_and_data_columns::<E>(
            ForkName::Gloas,
            NumBlobs::Number(0),
            &mut u,
            &harness.spec,
        )
        .unwrap();
        let block_root = block.canonical_root();
        let expected_bid = block
            .message()
            .body()
            .signed_execution_payload_bid()
            .unwrap()
            .clone();

        // Put the block on disk only, so the bid can only be found via the store fallback.
        harness.chain.store.put_block(&block_root, block).unwrap();
        assert!(
            harness
                .chain
                .pending_payload_cache
                .get_bid(&block_root)
                .is_none()
        );
        assert!(
            !harness
                .chain
                .early_attester_cache
                .contains_block(block_root)
        );

        let bid = load_gloas_payload_bid(block_root, &harness.chain)
            .unwrap()
            .expect("bid should be loaded from the store");
        assert_eq!(*bid, expected_bid);

        // Pure read: resolving a bid from the store must NOT insert it into the cache.
        assert!(
            harness
                .chain
                .pending_payload_cache
                .get_bid(&block_root)
                .is_none()
        );

        // An unknown block root yields no bid.
        assert!(
            load_gloas_payload_bid(Hash256::repeat_byte(0x42), &harness.chain)
                .unwrap()
                .is_none()
        );
    }

    /// A column for a block/bid carrying no commitments is rejected with `UnexpectedDataColumn`.
    async fn empty_commitments_fail_validation<D>(
        harness: &BeaconChainHarness<EphemeralHarnessType<E>>,
        verify_fn: &impl Fn(DataColumnSidecar<E>) -> Result<D, GossipDataColumnError>,
    ) {
        let column_sidecar = column_sidecar_with_commitment_count(harness, 0).await;
        let err = verify_fn(column_sidecar).err();
        assert!(
            matches!(err, Some(GossipDataColumnError::UnexpectedDataColumn)),
            "expected UnexpectedDataColumn, got {err:?}"
        );
    }

    /// A column whose commitment count exceeds `max_blobs_per_block` is rejected with
    /// `MaxBlobsPerBlockExceeded`.
    async fn commitments_exceeding_max_fail_validation<D>(
        harness: &BeaconChainHarness<EphemeralHarnessType<E>>,
        verify_fn: &impl Fn(DataColumnSidecar<E>) -> Result<D, GossipDataColumnError>,
    ) {
        let epoch = harness.get_current_slot().epoch(E::slots_per_epoch());
        let max_blobs_per_block = harness.spec.max_blobs_per_block(epoch) as usize;
        let column_sidecar =
            column_sidecar_with_commitment_count(harness, max_blobs_per_block + 1).await;
        let err = verify_fn(column_sidecar).err();
        assert!(
            matches!(
                err,
                Some(GossipDataColumnError::MaxBlobsPerBlockExceeded { .. })
            ),
            "expected MaxBlobsPerBlockExceeded, got {err:?}"
        );
    }

    /// A Gloas column whose block root has no known bid (pending payload cache, early-attester
    /// cache, or store) is rejected with `BlockRootUnknown`: columns must not be accepted before
    /// the block carrying the bid arrives. Fulu has no analogue, as it reads the commitments off
    /// the sidecar itself.
    fn gloas_column_with_unknown_block_root_is_rejected<D>(
        harness: &BeaconChainHarness<EphemeralHarnessType<E>>,
        verify_fn: &impl Fn(DataColumnSidecar<E>) -> Result<D, GossipDataColumnError>,
    ) {
        let column_sidecar = empty_gloas_sidecar(harness.get_current_slot(), Hash256::random());
        let err = verify_fn(column_sidecar).err();
        assert!(
            matches!(err, Some(GossipDataColumnError::BlockRootUnknown { .. })),
            "expected BlockRootUnknown, got {err:?}"
        );
    }

    /// A Gloas column whose slot differs from its bid's slot is rejected with `BlockSlotMismatch`.
    fn gloas_column_slot_mismatch_is_rejected<D>(
        harness: &BeaconChainHarness<EphemeralHarnessType<E>>,
        verify_fn: &impl Fn(DataColumnSidecar<E>) -> Result<D, GossipDataColumnError>,
    ) {
        harness.advance_slot();
        let bid_slot = Slot::new(1);
        let column_slot = harness.get_current_slot();
        assert_ne!(bid_slot, column_slot);
        let block_root = Hash256::random();
        let commitment = generate_blobs::<E>(1, ForkName::Gloas)
            .unwrap()
            .0
            .commitments[0];
        insert_gloas_bid(harness, block_root, bid_slot, vec![commitment]);
        let err = verify_fn(empty_gloas_sidecar(column_slot, block_root)).err();
        assert!(
            matches!(
                err,
                Some(GossipDataColumnError::BlockSlotMismatch { block_slot, data_column_slot })
                    if block_slot == bid_slot && data_column_slot == column_slot
            ),
            "expected BlockSlotMismatch, got {err:?}"
        );
    }

    /// Register the fork-appropriate commitments source for `num_commitments` blobs and return a
    /// column sidecar (index 0) the validator will check against that count: Fulu carries the
    /// commitments on the sidecar itself, next to the header and inclusion proof of a block
    /// produced with the same commitments; Gloas registers a bid carrying them in the pending
    /// payload cache. Either way the sidecar's own cells are left empty, as the commitments-length
    /// checks run before the cells are inspected.
    async fn column_sidecar_with_commitment_count(
        harness: &BeaconChainHarness<EphemeralHarnessType<E>>,
        num_commitments: usize,
    ) -> DataColumnSidecar<E> {
        let slot = harness.get_current_slot();
        let fork = harness
            .spec
            .fork_name_at_epoch(slot.epoch(E::slots_per_epoch()));
        let commitment = generate_blobs::<E>(1, fork).unwrap().0.commitments[0];
        let commitments = vec![commitment; num_commitments];

        if fork.gloas_enabled() {
            let block_root = Hash256::random();
            insert_gloas_bid(harness, block_root, slot, commitments);
            empty_gloas_sidecar(slot, block_root)
        } else {
            let state = harness.get_current_state();
            let ((block, _blobs_opt), _state) = harness
                .make_block_with_modifier(state, slot, |block| {
                    *block.body_mut().blob_kzg_commitments_mut().unwrap() =
                        commitments.clone().try_into().unwrap();
                })
                .await;
            DataColumnSidecar::Fulu(DataColumnSidecarFulu {
                index: 0,
                column: vec![].try_into().unwrap(),
                kzg_commitments: commitments.try_into().unwrap(),
                kzg_proofs: vec![].try_into().unwrap(),
                signed_block_header: block.signed_block_header(),
                kzg_commitments_inclusion_proof: block
                    .message()
                    .body()
                    .kzg_commitments_merkle_proof()
                    .unwrap(),
            })
        }
    }

    /// An empty Gloas column sidecar (index 0, no cells) for `block_root` at `slot`.
    fn empty_gloas_sidecar(slot: Slot, block_root: Hash256) -> DataColumnSidecar<E> {
        DataColumnSidecar::Gloas(DataColumnSidecarGloas {
            index: 0,
            column: ProgressiveVariableList::empty(),
            kzg_proofs: ProgressiveVariableList::empty(),
            slot,
            beacon_block_root: block_root,
        })
    }

    #[tokio::test]
    async fn test_partial_message_verification_fulu() {
        let spec = if fork_name_from_env().is_some() {
            Arc::new(test_spec::<E>())
        } else {
            Arc::new(ForkName::Fulu.make_genesis_spec(E::default_spec()))
        };

        // Only run these tests if columns are enabled.
        if !spec.is_fulu_scheduled() {
            return;
        }
        // Gloas and Heze are not supported yet.
        if spec.is_gloas_scheduled() || spec.is_heze_scheduled() {
            return;
        }

        let harness = BeaconChainHarness::builder(E::default())
            .spec(spec)
            .deterministic_keypairs(64)
            .fresh_ephemeral_store()
            .mock_execution_layer()
            .build();

        partial_empty_message_without_cells_returns_error(&harness).await;
        partial_header_only_message_is_valid(&harness).await;
        partial_inconsistent_present_count_returns_error(&harness).await;
        partial_inconsistent_max_count_returns_error(&harness).await;
        partial_header_with_empty_commitments_fails(&harness).await;
        partial_header_root_mismatch_fails(&harness).await;
        partial_header_with_invalid_inclusion_proof_fails(&harness).await;
        partial_header_equivocation_is_ignored(&harness).await;
    }

    /// Build a block containing 1 blob and pre-cache the header in the partial assembler.
    async fn add_block_and_header(
        harness: &BeaconChainHarness<EphemeralHarnessType<E>>,
    ) -> (types::Hash256, Arc<PartialDataColumnHeader<E>>) {
        harness.advance_slot();
        // Generate a block with 1 blob so we have valid data columns.
        let fork = harness
            .spec
            .fork_name_at_epoch(harness.get_current_slot().epoch(E::slots_per_epoch()));
        let BlobsBundle::<E> {
            commitments,
            proofs: _,
            blobs: _,
        } = generate_blobs(1, fork).unwrap().0;

        let slot = harness.get_current_slot();
        let state = harness.get_current_state();
        let ((block, _blobs_opt), _state) = harness
            .make_block_with_modifier(state, slot, |block| {
                *block.body_mut().blob_kzg_commitments_mut().unwrap() =
                    vec![commitments[0]].try_into().unwrap();
            })
            .await;

        let block_root = block.canonical_root();
        let header: PartialDataColumnHeader<E> = block.as_ref().try_into().unwrap();
        let header = Arc::new(header);

        // Pre-cache the header in the partial assembler so headerless partials can be verified.
        harness
            .chain
            .data_availability_checker
            .partial_assembler()
            .unwrap()
            .init(block_root, header.clone());

        (block_root, header)
    }

    async fn partial_empty_message_without_cells_returns_error(
        harness: &BeaconChainHarness<EphemeralHarnessType<E>>,
    ) {
        let (block_root, header) = add_block_and_header(harness).await;

        // Create a headerless partial with no cells — should trigger EmptyMessage.
        let num_commitments = header.kzg_commitments.len();
        let empty_bitmap =
            BitList::<<E as EthSpec>::MaxBlobCommitmentsPerBlock>::with_capacity(num_commitments)
                .unwrap();

        let column: PartialDataColumn<E> = PartialDataColumnFulu {
            block_root,
            index: 0,
            sidecar: PartialDataColumnSidecarFulu {
                cells_present_bitmap: empty_bitmap,
                column: vec![].try_into().unwrap(),
                kzg_proofs: vec![].try_into().unwrap(),
                header: None.into(),
            },
        }
        .into();

        let result = validate_partial_data_column_sidecar_for_gossip(
            Box::new(column),
            &harness.chain,
            UNIX_EPOCH.elapsed().unwrap(),
        );
        assert!(
            matches!(
                result,
                PartialColumnVerificationResult::Err(GossipPartialDataColumnError::EmptyMessage)
            ),
            "Expected EmptyMessage"
        );
    }

    async fn partial_header_only_message_is_valid(
        harness: &BeaconChainHarness<EphemeralHarnessType<E>>,
    ) {
        let (block_root, header) = add_block_and_header(harness).await;

        // The bitmap length is only checked against the commitments when cells are present, so use
        // a length that does not match.
        let empty_bitmap = BitList::<<E as EthSpec>::MaxBlobCommitmentsPerBlock>::with_capacity(
            header.kzg_commitments.len() + 1,
        )
        .unwrap();

        let column: PartialDataColumn<E> = PartialDataColumnFulu {
            block_root,
            index: 0,
            sidecar: PartialDataColumnSidecarFulu {
                cells_present_bitmap: empty_bitmap,
                column: vec![].try_into().unwrap(),
                kzg_proofs: vec![].try_into().unwrap(),
                header: Some((*header).clone()).into(),
            },
        }
        .into();

        let result = validate_partial_data_column_sidecar_for_gossip(
            Box::new(column),
            &harness.chain,
            UNIX_EPOCH.elapsed().unwrap(),
        );
        assert!(
            matches!(result, PartialColumnVerificationResult::HeaderOnly(_)),
            "Expected HeaderOnly"
        );
    }

    async fn partial_inconsistent_present_count_returns_error(
        harness: &BeaconChainHarness<EphemeralHarnessType<E>>,
    ) {
        let (block_root, header) = add_block_and_header(harness).await;

        // Create a bitmap that says 2 bits are set, but only provide 1 cell/proof.
        let num_commitments = header.kzg_commitments.len();
        let mut bitmap =
            BitList::<<E as EthSpec>::MaxBlobCommitmentsPerBlock>::with_capacity(num_commitments)
                .unwrap();
        bitmap.set(0, true).unwrap();

        let column: PartialDataColumn<E> = PartialDataColumnFulu {
            block_root,
            index: 0,
            sidecar: PartialDataColumnSidecarFulu {
                cells_present_bitmap: bitmap,
                column: vec![types::Cell::<E>::default()].try_into().unwrap(),
                // Provide 2 proofs but only 1 cell ← mismatch with popcount=1
                kzg_proofs: vec![types::KzgProof::empty(), types::KzgProof::empty()]
                    .try_into()
                    .unwrap(),
                header: None.into(),
            },
        }
        .into();

        let result = validate_partial_data_column_sidecar_for_gossip(
            Box::new(column),
            &harness.chain,
            UNIX_EPOCH.elapsed().unwrap(),
        );
        assert!(
            matches!(
                result,
                PartialColumnVerificationResult::ErrWithValidHeader {
                    err: GossipPartialDataColumnError::InconsistentPresentCount { .. },
                    ..
                }
            ),
            "Expected InconsistentPresentCount"
        );
    }

    async fn partial_inconsistent_max_count_returns_error(
        harness: &BeaconChainHarness<EphemeralHarnessType<E>>,
    ) {
        let (block_root, _header) = add_block_and_header(harness).await;

        // Create a bitmap with length different from the number of commitments in the header.
        // Header has 1 commitment, but we use a bitmap with capacity 3.
        let mut bitmap =
            BitList::<<E as EthSpec>::MaxBlobCommitmentsPerBlock>::with_capacity(3).unwrap();
        bitmap.set(0, true).unwrap();

        let column: PartialDataColumn<E> = PartialDataColumnFulu {
            block_root,
            index: 0,
            sidecar: PartialDataColumnSidecarFulu {
                cells_present_bitmap: bitmap,
                column: vec![types::Cell::<E>::default()].try_into().unwrap(),
                kzg_proofs: vec![types::KzgProof::empty()].try_into().unwrap(),
                header: None.into(),
            },
        }
        .into();

        let result = validate_partial_data_column_sidecar_for_gossip(
            Box::new(column),
            &harness.chain,
            UNIX_EPOCH.elapsed().unwrap(),
        );
        assert!(
            matches!(
                result,
                PartialColumnVerificationResult::ErrWithValidHeader {
                    err: GossipPartialDataColumnError::InconsistentCommitmentsLength { .. },
                    ..
                }
            ),
            "Expected InconsistentMaxCount"
        );
    }

    async fn partial_header_with_empty_commitments_fails(
        harness: &BeaconChainHarness<EphemeralHarnessType<E>>,
    ) {
        let slot = harness.get_current_slot();
        let state = harness.get_current_state();
        let ((block, _), _) = harness
            .make_block_with_modifier(state, slot, |block| {
                *block.body_mut().blob_kzg_commitments_mut().unwrap() = vec![].try_into().unwrap();
            })
            .await;

        let block_root = block.canonical_root();
        let header: PartialDataColumnHeader<E> = block.as_ref().try_into().unwrap();
        assert!(header.kzg_commitments.is_empty());

        let result =
            GossipVerifiedPartialDataColumnHeader::new(block_root, header, &*harness.chain);
        assert!(
            matches!(
                result,
                Err(GossipPartialDataColumnError::GossipDataColumnError(
                    GossipDataColumnError::UnexpectedDataColumn
                ))
            ),
            "Expected UnexpectedDataColumn, got: {result:?}"
        );
    }

    async fn partial_header_root_mismatch_fails(
        harness: &BeaconChainHarness<EphemeralHarnessType<E>>,
    ) {
        let (_block_root, header) = add_block_and_header(harness).await;

        // Use a wrong group_id (not matching the header's block root)
        let wrong_root = types::Hash256::repeat_byte(0xff);
        let header = PartialDataColumnHeader::clone(&header);

        let result =
            GossipVerifiedPartialDataColumnHeader::new(wrong_root, header, &*harness.chain);
        assert!(
            matches!(
                result,
                Err(GossipPartialDataColumnError::HeaderIncorrectRoot { .. })
            ),
            "Expected HeaderIncorrectRoot, got: {result:?}"
        );
    }

    async fn partial_header_with_invalid_inclusion_proof_fails(
        harness: &BeaconChainHarness<EphemeralHarnessType<E>>,
    ) {
        let (block_root, header) = add_block_and_header(harness).await;

        // Corrupt the inclusion proof
        let mut header = PartialDataColumnHeader::clone(&header);
        header.kzg_commitments_inclusion_proof[0] = types::Hash256::repeat_byte(0xaa);

        let result =
            GossipVerifiedPartialDataColumnHeader::new(block_root, header, &*harness.chain);
        assert!(
            matches!(
                result,
                Err(GossipPartialDataColumnError::GossipDataColumnError(
                    GossipDataColumnError::InvalidInclusionProof
                ))
            ),
            "Expected InvalidInclusionProof, got: {result:?}"
        );
    }

    /// A proposer can sign any number of headers for its slot. Only the first one may be cached, as
    /// each cached header triggers a blob fetch from the EL.
    async fn partial_header_equivocation_is_ignored(
        harness: &BeaconChainHarness<EphemeralHarnessType<E>>,
    ) {
        harness.advance_slot();
        let slot = harness.get_current_slot();
        let fork = harness
            .spec
            .fork_name_at_epoch(slot.epoch(E::slots_per_epoch()));
        let commitment = generate_blobs::<E>(1, fork).unwrap().0.commitments[0];

        // Validly signed headers of the same proposer and slot, with distinct block roots.
        let mut headers = vec![];
        for graffiti_byte in 1..=3 {
            let ((block, _), _) = harness
                .make_block_with_modifier(harness.get_current_state(), slot, |block| {
                    *block.body_mut().blob_kzg_commitments_mut().unwrap() =
                        vec![commitment].try_into().unwrap();
                    *block.body_mut().graffiti_mut() = types::Graffiti::from([graffiti_byte; 32]);
                })
                .await;
            let header: PartialDataColumnHeader<E> = block.as_ref().try_into().unwrap();
            headers.push((block.canonical_root(), header));
        }

        let chain = &harness.chain;
        let assembler = chain.data_availability_checker.partial_assembler().unwrap();

        let (first_root, first_header) = headers.remove(0);
        let verified =
            GossipVerifiedPartialDataColumnHeader::new(first_root, first_header.clone(), chain)
                .expect("the first header should be valid");
        assert!(!verified.was_cached(), "the first header is newly cached");
        assert!(assembler.get_header(&first_root).is_some());

        let proposer_index = first_header.signed_block_header.message.proposer_index;
        let is_first_slashable = || {
            chain
                .observed_slashable
                .read()
                .is_slashable(slot, proposer_index, first_root)
                .unwrap()
        };

        // An invalid conflicting header is still rejected, and is not observed as an equivocation.
        let (second_root, second_header) = headers.remove(0);
        let mut invalid_header = second_header.clone();
        invalid_header.signed_block_header.signature = bls::Signature::empty();
        let result = GossipVerifiedPartialDataColumnHeader::new(second_root, invalid_header, chain);
        assert!(
            matches!(
                result,
                Err(GossipPartialDataColumnError::GossipDataColumnError(
                    GossipDataColumnError::ProposalSignatureInvalid
                ))
            ),
            "Expected ProposalSignatureInvalid, got: {result:?}"
        );
        assert!(!is_first_slashable());

        // The first valid conflicting header is verified and observed as an equivocation. Any
        // further one is ignored without being verified.
        let (third_root, mut third_header) = headers.remove(0);
        third_header.signed_block_header.signature = bls::Signature::empty();
        for (block_root, header) in [(second_root, second_header), (third_root, third_header)] {
            let result = GossipVerifiedPartialDataColumnHeader::new(block_root, header, chain);
            assert!(
                matches!(result, Err(GossipPartialDataColumnError::SlashableHeader)),
                "Expected SlashableHeader, got: {result:?}"
            );
            assert!(
                assembler.get_header(&block_root).is_none(),
                "a conflicting header must not be cached"
            );
            assert!(is_first_slashable());
        }

        // The first header remains usable for as long as it is cached.
        let cached = chain
            .verify_partial_data_column_header_for_gossip(first_root, first_header.clone())
            .expect("the cached header should be accepted");
        assert!(cached.was_cached());

        // It is slashable as well if it has to be verified again.
        let result = GossipVerifiedPartialDataColumnHeader::new(first_root, first_header, chain);
        assert!(
            matches!(result, Err(GossipPartialDataColumnError::SlashableHeader)),
            "Expected SlashableHeader, got: {result:?}"
        );
    }

    /// The Gloas partial-column gossip validator sources commitments from the bid in the pending
    /// payload cache (Fulu instead carries/looks up a header). These checks exercise the Gloas-only
    /// pre-KZG branches: unknown bid, slot mismatch against the bid, and the empty-message guard.
    #[tokio::test]
    async fn test_partial_message_verification_gloas() {
        let spec = Arc::new(ForkName::Gloas.make_genesis_spec(E::default_spec()));
        let harness = BeaconChainHarness::builder(E::default())
            .spec(spec)
            .deterministic_keypairs(64)
            .fresh_ephemeral_store()
            .mock_execution_layer()
            .build();
        harness.extend_to_slot(Slot::new(2)).await;

        gloas_partial_slot_mismatch_returns_error(&harness).await;
    }

    /// Build a Gloas partial column carrying `present_cells` cells. Cell contents are irrelevant for
    /// the pre-KZG checks under test.
    fn gloas_partial_column(
        block_root: Hash256,
        slot: Slot,
        present_cells: usize,
    ) -> PartialDataColumn<E> {
        let mut bitmap = CellBitmap::<E>::with_capacity(present_cells.max(1)).unwrap();
        for i in 0..present_cells {
            bitmap.set(i, true).unwrap();
        }
        let column: ProgressiveVariableList<_, _> = ProgressiveVariableList::new(
            (0..present_cells).map(|_| Cell::<E>::default()).collect(),
        )
        .unwrap();
        let kzg_proofs: ProgressiveVariableList<_, _> =
            ProgressiveVariableList::new((0..present_cells).map(|_| KzgProof::empty()).collect())
                .unwrap();
        PartialDataColumnGloas {
            block_root,
            slot,
            index: 0,
            sidecar: PartialDataColumnSidecarGloas {
                cells_present_bitmap: bitmap,
                column,
                kzg_proofs,
            },
        }
        .into()
    }

    /// Register a Gloas bid for `block_root` at `slot`, carrying `commitments`, in the chain's
    /// pending payload cache. A bid only enters the cache with a component, here its block.
    fn insert_gloas_bid(
        harness: &BeaconChainHarness<EphemeralHarnessType<E>>,
        block_root: Hash256,
        slot: Slot,
        commitments: Vec<KzgCommitment>,
    ) {
        let mut block = BeaconBlock::<E>::empty(&harness.spec);
        let block_gloas = block.as_gloas_mut().expect("should be a Gloas block");
        block_gloas.slot = slot;
        let bid = &mut block_gloas.body.signed_execution_payload_bid.message;
        bid.slot = slot;
        bid.blob_kzg_commitments = ProgressiveVariableList::new(commitments).unwrap();
        harness.chain.pending_payload_cache.insert_block(
            block_root,
            Arc::new(SignedBeaconBlock::from_block(block, Signature::empty())),
            BlockImportSource::Gossip,
        );
    }

    async fn gloas_partial_slot_mismatch_returns_error(
        harness: &BeaconChainHarness<EphemeralHarnessType<E>>,
    ) {
        // A real imported block, whose bid resolves via load_gloas_payload_bid.
        let head = harness.chain.head_snapshot();
        let block_root = head.beacon_block_root;
        let bid_slot = head
            .beacon_block
            .message()
            .body()
            .signed_execution_payload_bid()
            .unwrap()
            .slot();
        // A column slot that differs from the bid's but still passes the finalized/future gates.
        let column_slot = if bid_slot == Slot::new(1) {
            Slot::new(2)
        } else {
            Slot::new(1)
        };
        let column = gloas_partial_column(block_root, column_slot, 1);
        let result = validate_partial_data_column_sidecar_for_gossip(
            Box::new(column),
            &harness.chain,
            UNIX_EPOCH.elapsed().unwrap(),
        );
        assert!(
            matches!(
                result,
                PartialColumnVerificationResult::Err(
                    GossipPartialDataColumnError::IncorrectSlot { .. }
                )
            ),
            "Expected IncorrectSlot"
        );
    }

    // -- merge tests --

    fn make_cell(marker: u8) -> Cell<E> {
        let mut cell = Cell::<E>::default();
        cell[0] = marker;
        cell
    }

    fn make_partial_with_marker(
        total_blobs: usize,
        present_indices: &[usize],
        marker_base: u8,
    ) -> KzgVerifiedCustodyPartialDataColumnFulu<E> {
        let mut bitmap = CellBitmap::<E>::with_capacity(total_blobs).unwrap();
        for &idx in present_indices {
            bitmap.set(idx, true).unwrap();
        }

        let column: VariableList<_, _> = present_indices
            .iter()
            .map(|&idx| make_cell(marker_base.wrapping_add(idx as u8)))
            .collect::<Vec<_>>()
            .try_into()
            .unwrap();
        let proofs: VariableList<_, _> = present_indices
            .iter()
            .map(|_| KzgProof::empty())
            .collect::<Vec<_>>()
            .try_into()
            .unwrap();

        KzgVerifiedCustodyPartialDataColumnFulu {
            data: Arc::new(PartialDataColumnFulu {
                block_root: Default::default(),
                index: 0,
                sidecar: PartialDataColumnSidecarFulu {
                    cells_present_bitmap: bitmap,
                    column,
                    kzg_proofs: proofs,
                    header: None.into(),
                },
            }),
            latest_cell_timestamp: Default::default(),
        }
    }

    fn make_partial(
        total_blobs: usize,
        present_indices: &[usize],
    ) -> KzgVerifiedCustodyPartialDataColumnFulu<E> {
        make_partial_with_marker(total_blobs, present_indices, 0)
    }

    #[test]
    fn merge_disjoint_partials() {
        let a = make_partial(6, &[0, 2]);
        let b = make_partial(6, &[1, 3]);
        let merged = a.merge(&b).unwrap();
        assert_eq!(merged.sidecar().column().len(), 4);
        assert_eq!(merged.sidecar().kzg_proofs().len(), 4);
        for i in 0..4 {
            assert!(merged.sidecar().cells_present_bitmap().get(i).unwrap());
        }
        assert!(!merged.sidecar().cells_present_bitmap().get(4).unwrap());
    }

    #[test]
    fn merge_overlapping_partials_prefers_self() {
        let a = make_partial_with_marker(4, &[0, 1], 0);
        let b = make_partial_with_marker(4, &[1, 2], 100);
        let merged = a.merge(&b).unwrap();
        assert_eq!(merged.sidecar().column().len(), 3);
        // Cell at bitmap index 1 is the second cell in the merged column.
        // It should come from `a` (marker_base=0, so marker=0+1=1), not `b` (marker=100+1=101).
        assert_eq!(merged.sidecar().column().as_slice()[1][0], 1);
    }

    #[test]
    fn merge_with_empty_other() {
        let a = make_partial(4, &[0, 2]);
        let b = make_partial(4, &[]);
        let merged = a.merge(&b).unwrap();
        assert_eq!(merged.sidecar().column().len(), 2);
        assert_eq!(
            merged.sidecar().cells_present_bitmap(),
            a.sidecar().cells_present_bitmap()
        );
    }

    fn column_parent_check_harness(
        validator_count: usize,
    ) -> BeaconChainHarness<EphemeralHarnessType<E>> {
        let harness = BeaconChainHarness::builder(E::default())
            .spec(test_spec::<E>().into())
            .deterministic_keypairs(validator_count)
            .fresh_ephemeral_store()
            .mock_execution_layer()
            .chain_config(ChainConfig {
                archive: true,
                ..ChainConfig::default()
            })
            .build();
        harness.advance_slot();
        harness
    }

    /// Parent known in proto-array but pruned from the DB must be `NotFinalizedDescendant`.
    ///
    /// Calls the helper directly: gossip verifies the inclusion proof before this check.
    #[tokio::test]
    async fn rejects_column_parent_known_in_proto_array_but_absent_from_db() {
        use super::verify_parent_block_and_finalized_descendant;
        use crate::test_utils::ABANDONED_FORK_VALIDATOR_COUNT;

        let harness = column_parent_check_harness(ABANDONED_FORK_VALIDATOR_COUNT);
        let stray_root = harness.non_finalized_parent_in_proto_array_not_db().await;
        let slot = harness.chain.slot().expect("should read slot");

        let err = verify_parent_block_and_finalized_descendant(stray_root, slot, &harness.chain)
            .expect_err("should reject proto-array-known non-finalized parent");

        assert!(
            matches!(
                err,
                GossipDataColumnError::NotFinalizedDescendant { block_parent_root }
                if block_parent_root == stray_root
            ),
            "expected NotFinalizedDescendant, got {err:?}"
        );
    }

    /// Parent known in the DB but absent from proto-array must be `NotFinalizedDescendant`.
    ///
    /// Also checks that a random unknown root remains `ParentUnknown`.
    #[tokio::test]
    async fn rejects_column_parent_known_in_db_but_absent_from_proto_array() {
        use super::verify_parent_block_and_finalized_descendant;

        let harness = column_parent_check_harness(32);
        let db_parent = harness.non_finalized_parent_in_db_not_proto_array().await;
        let unknown_root = Hash256::repeat_byte(0xab);
        let slot = harness.chain.slot().expect("should read slot");

        let err = verify_parent_block_and_finalized_descendant(db_parent, slot, &harness.chain)
            .expect_err("should reject DB-known non-finalized parent");
        assert!(
            matches!(
                err,
                GossipDataColumnError::NotFinalizedDescendant { block_parent_root }
                if block_parent_root == db_parent
            ),
            "expected NotFinalizedDescendant, got {err:?}"
        );

        let err = verify_parent_block_and_finalized_descendant(unknown_root, slot, &harness.chain)
            .expect_err("truly unknown parent should stay ParentUnknown");
        assert!(
            matches!(
                err,
                GossipDataColumnError::ParentUnknown { parent_root, .. }
                if parent_root == unknown_root
            ),
            "expected ParentUnknown, got {err:?}"
        );
    }
}
