//! This module implements an optimisation to fetch blobs via JSON-RPC from the EL.
//! If a blob has already been seen in the public mempool, then it is often unnecessary to wait for
//! it to arrive on P2P gossip. This PR uses a new JSON-RPC method (`engine_getBlobsV1`) which
//! allows the CL to load the blobs quickly from the EL's blob pool.
//!
//! Once the node fetches the blobs from EL, it then publishes the remaining blobs that it hasn't seen
//! on P2P gossip to the network. From PeerDAS onwards, together with the increase in blob count,
//! broadcasting blobs requires a much higher bandwidth, and is only done by high capacity
//! supernodes.

mod fetch_blobs_beacon_adapter;
#[cfg(test)]
mod tests;

use crate::data_column_verification::{
    KzgVerifiedCustodyDataColumn, KzgVerifiedCustodyPartialDataColumn, KzgVerifiedPartialDataColumn,
};
#[cfg_attr(test, double)]
use crate::fetch_blobs::fetch_blobs_beacon_adapter::FetchBlobsBeaconAdapter;
use crate::kzg_utils::blobs_to_partial_data_columns;
use crate::observed_data_sidecars::ObservationKey;
use crate::{
    AvailabilityProcessingStatus, BeaconChain, BeaconChainError, BeaconChainTypes, BlockError,
    metrics,
};
use execution_layer::Error as ExecutionLayerError;
use execution_layer::json_structures::{
    BlobAndProofV2, BlobAndProofV3, BlobCellsAndProofsV1, ColumnIndexTooHighError,
    CustodyColumnsBitArray,
};
use metrics::{TryExt, inc_counter};
#[cfg(test)]
use mockall_double::double;
use ssz_types::{ProgressiveVariableList, VariableList};
use state_processing::per_block_processing::deneb::kzg_commitment_to_versioned_hash;
use std::sync::Arc;
use std::time::Instant;
use tracing::{debug, error, instrument, warn};
use types::data::{
    BlobSidecarError, CellBitmap, ColumnIndex, DataColumnSidecarError, PartialDataColumn,
    PartialDataColumnFulu, PartialDataColumnGloas, PartialDataColumnHeader,
    PartialDataColumnSidecarFulu, PartialDataColumnSidecarGloas,
};
use types::{
    AbstractExecPayload, BeaconStateError, EthSpec, Hash256, KzgCommitment, ListRef,
    SignedBeaconBlock, SignedExecutionPayloadBid, Slot, VersionedHash,
};

/// The source of the KZG commitments for a block's partial data columns.
///
/// This enum lives during the transitional period of Fulu and Gloas support for partial messages.
/// After Gloas has been activated on all supported networks, it can be removed in favour of the bid
/// only. It is a CL-internal dispatch wrapper (not a spec/wire type — it has no SSZ or tree-hash
/// representation), so it lives in `beacon_chain` rather than `consensus/types`.
#[derive(Debug, Clone)]
pub enum PartialHeaderOrBid<E: EthSpec> {
    PartialHeader(Arc<PartialDataColumnHeader<E>>),
    Bid(Arc<SignedExecutionPayloadBid<E>>),
}

impl<E: EthSpec> PartialHeaderOrBid<E> {
    /// Extract the commitments source from a block: the execution payload bid if the block is
    /// post-Gloas, otherwise the partial data column header. Returns `None` for blocks that carry
    /// neither (e.g. the header cannot be built, or the block predates blob commitments).
    pub fn try_from_block<P: AbstractExecPayload<E>>(
        block: &SignedBeaconBlock<E, P>,
    ) -> Option<Self> {
        if let Ok(bid) = block.message().body().signed_execution_payload_bid() {
            Some(PartialHeaderOrBid::Bid(Arc::new(
                bid.clone_as_signed_execution_payload_bid(),
            )))
        } else {
            PartialDataColumnHeader::try_from(block)
                .ok()
                .map(|h| PartialHeaderOrBid::PartialHeader(Arc::new(h)))
        }
    }

    pub fn kzg_commitments(&self) -> ListRef<'_, KzgCommitment, E::MaxBlobCommitmentsPerBlock> {
        match self {
            PartialHeaderOrBid::PartialHeader(header) => ListRef::Basic(&header.kzg_commitments),
            PartialHeaderOrBid::Bid(bid) => {
                ListRef::Progressive(bid.message().blob_kzg_commitments())
            }
        }
    }

    pub fn slot(&self) -> Slot {
        match self {
            PartialHeaderOrBid::PartialHeader(header) => header.slot(),
            PartialHeaderOrBid::Bid(bid) => bid.slot(),
        }
    }
}

#[derive(Debug)]
pub enum FetchEngineBlobError {
    BeaconStateError(BeaconStateError),
    BeaconChainError(Box<BeaconChainError>),
    BlobProcessingError(BlockError),
    BlobSidecarError(BlobSidecarError),
    DataColumnSidecarError(DataColumnSidecarError),
    ExecutionLayerMissing,
    InternalError(String),
    KzgError(kzg::Error),
    RequestFailed(ExecutionLayerError),
    RuntimeShutdown,
    TokioJoin(tokio::task::JoinError),
}

/// Fetches blobs from the EL mempool and processes them as data columns. It also broadcasts
/// unseen data columns to the network, using the supplied `publish_fn`.
#[instrument(skip_all)]
pub async fn fetch_and_process_engine_blobs<T: BeaconChainTypes>(
    chain: Arc<BeaconChain<T>>,
    block_root: Hash256,
    header_or_bid: PartialHeaderOrBid<T::EthSpec>,
    custody_columns: &[ColumnIndex],
    publish_fn: impl Fn(Vec<KzgVerifiedCustodyDataColumn<T::EthSpec>>) + Send + 'static,
) -> Result<Option<AvailabilityProcessingStatus>, FetchEngineBlobError> {
    fetch_and_process_engine_blobs_inner(
        FetchBlobsBeaconAdapter::new(chain),
        block_root,
        header_or_bid,
        custody_columns,
        publish_fn,
    )
    .await
}

/// Internal implementation of fetch blobs, which uses `FetchBlobsBeaconAdapter` instead of
/// `BeaconChain` for better testability.
async fn fetch_and_process_engine_blobs_inner<T: BeaconChainTypes>(
    chain_adapter: FetchBlobsBeaconAdapter<T>,
    block_root: Hash256,
    header_or_bid: PartialHeaderOrBid<T::EthSpec>,
    custody_columns: &[ColumnIndex],
    publish_fn: impl Fn(Vec<KzgVerifiedCustodyDataColumn<T::EthSpec>>) + Send + 'static,
) -> Result<Option<AvailabilityProcessingStatus>, FetchEngineBlobError> {
    let versioned_hashes = header_or_bid
        .kzg_commitments()
        .iter()
        .map(kzg_commitment_to_versioned_hash)
        .collect::<Vec<_>>();
    if versioned_hashes.is_empty() {
        debug!("Fetch blobs not triggered - none required");
        return Ok(None);
    };

    debug!(
        num_expected_blobs = versioned_hashes.len(),
        "Fetching blobs from the EL"
    );

    if chain_adapter
        .spec()
        .is_peer_das_enabled_for_epoch(header_or_bid.slot().epoch(T::EthSpec::slots_per_epoch()))
    {
        // `engine_getBlobsV4` lets us request only the columns we custody and assemble partial
        // columns directly from the cells the EL returns. It supports both the Fulu partial-header
        // path and the Gloas bid path; we fall back to V2/V3 only when the EL lacks the capability.
        if chain_adapter.supports_get_blobs_v4().await? {
            fetch_and_process_blobs_v4(
                chain_adapter,
                block_root,
                header_or_bid,
                versioned_hashes,
                custody_columns,
                publish_fn,
            )
            .await
        } else {
            fetch_and_process_blobs_v2_or_v3(
                chain_adapter,
                block_root,
                header_or_bid,
                versioned_hashes,
                custody_columns,
                publish_fn,
            )
            .await
        }
    } else {
        Err(FetchEngineBlobError::InternalError(
            "fetch blobs v1 no longer supported".to_owned(),
        ))
    }
}

#[instrument(skip_all)]
pub async fn fetch_engine_blob_availability<T: BeaconChainTypes>(
    chain: Arc<BeaconChain<T>>,
    header_or_bid: &PartialHeaderOrBid<T::EthSpec>,
) -> Result<Option<CellBitmap<T::EthSpec>>, FetchEngineBlobError> {
    fetch_engine_blob_availability_inner(FetchBlobsBeaconAdapter::new(chain), header_or_bid).await
}

async fn fetch_engine_blob_availability_inner<T: BeaconChainTypes>(
    chain_adapter: FetchBlobsBeaconAdapter<T>,
    header_or_bid: &PartialHeaderOrBid<T::EthSpec>,
) -> Result<Option<CellBitmap<T::EthSpec>>, FetchEngineBlobError> {
    let versioned_hashes = header_or_bid
        .kzg_commitments()
        .iter()
        .map(kzg_commitment_to_versioned_hash)
        .collect::<Vec<_>>();
    if versioned_hashes.is_empty() {
        debug!("Fetch blobs not triggered - none required");
        return Ok(None);
    };
    let num_expected_blobs = versioned_hashes.len();

    if !chain_adapter.supports_has_blobs().await? {
        return Ok(None);
    }
    debug!(num_expected_blobs, "Fetching blob availability from the EL");

    inc_counter(&metrics::BEACON_ENGINE_HAS_BLOBS_REQUESTS_TOTAL);
    // The caller drops this future if the blob fetch finishes first. A drop timer would then record
    // the time until that drop as a request duration, so only observe requests that returned.
    let request_start = Instant::now();
    let response = chain_adapter.has_blobs(versioned_hashes).await;
    metrics::observe_duration(
        &metrics::BEACON_ENGINE_HAS_BLOBS_REQUEST_DURATION_SECONDS,
        request_start.elapsed(),
    );
    let blobs = response?;

    let Some(blobs) = blobs else {
        debug!(num_expected_blobs, "engine_hasBlobs returned null");
        inc_counter(&metrics::HAS_BLOBS_FROM_EL_MISS_TOTAL);
        return Ok(None);
    };

    if num_expected_blobs != blobs.len() {
        error!(
            num_expected_blobs,
            len = blobs.len(),
            "engine_hasBlobs: Blob len mismatch"
        );
        return Ok(None);
    }

    let mut bitmap = CellBitmap::<T::EthSpec>::with_capacity(num_expected_blobs).map_err(|_| {
        FetchEngineBlobError::InternalError(
            "num_expected_blobs is bounded by MaxBlobCommitmentsPerBlock".to_string(),
        )
    })?;
    for (idx, present) in blobs.into_iter().enumerate() {
        bitmap.set(idx, present).map_err(|_| {
            FetchEngineBlobError::InternalError("idx is bounded by bitmap.len()".to_string())
        })?
    }

    Ok(Some(bitmap))
}

#[instrument(skip_all, level = "debug")]
async fn fetch_and_process_blobs_v2_or_v3<T: BeaconChainTypes>(
    chain_adapter: FetchBlobsBeaconAdapter<T>,
    block_root: Hash256,
    header_or_bid: PartialHeaderOrBid<T::EthSpec>,
    versioned_hashes: Vec<VersionedHash>,
    custody_columns_indices: &[ColumnIndex],
    publish_fn: impl Fn(Vec<KzgVerifiedCustodyDataColumn<T::EthSpec>>) + Send + 'static,
) -> Result<Option<AvailabilityProcessingStatus>, FetchEngineBlobError> {
    let num_expected_blobs = versioned_hashes.len();

    metrics::observe(&metrics::BLOBS_FROM_EL_EXPECTED, num_expected_blobs as f64);

    let get_blobs_v3 = chain_adapter.supports_get_blobs_v3().await?;
    let response = if get_blobs_v3 {
        debug!(num_expected_blobs, "Fetching available blobs from the EL");
        // Track request count and duration for standardized metrics
        inc_counter(&metrics::BEACON_ENGINE_GET_BLOBS_V3_REQUESTS_TOTAL);
        let _timer =
            metrics::start_timer(&metrics::BEACON_ENGINE_GET_BLOBS_V3_REQUEST_DURATION_SECONDS);

        chain_adapter
            .get_blobs_v3(versioned_hashes)
            .await
            .inspect_err(|_| {
                inc_counter(&metrics::BLOBS_FROM_EL_ERROR_TOTAL);
            })?
    } else {
        debug!(num_expected_blobs, "Fetching all blobs from the EL");

        // Track request count and duration for standardized metrics
        inc_counter(&metrics::BEACON_ENGINE_GET_BLOBS_V2_REQUESTS_TOTAL);
        let _timer =
            metrics::start_timer(&metrics::BEACON_ENGINE_GET_BLOBS_V2_REQUEST_DURATION_SECONDS);

        let response = chain_adapter
            .get_blobs_v2(versioned_hashes)
            .await
            .inspect_err(|_| {
                inc_counter(&metrics::BLOBS_FROM_EL_ERROR_TOTAL);
            })?;

        // Track successful response
        inc_counter(&metrics::BEACON_ENGINE_GET_BLOBS_V2_RESPONSES_TOTAL);

        response.map(|vec| vec.into_iter().map(Some).collect())
    };

    let Some(blobs_and_proofs) = response else {
        debug!(num_expected_blobs, "No blobs fetched from the EL");
        inc_counter(&metrics::BLOBS_FROM_EL_MISS_TOTAL);
        return Ok(None);
    };

    let num_fetched_blobs = blobs_and_proofs.iter().filter(|opt| opt.is_some()).count();
    metrics::observe(&metrics::BLOBS_FROM_EL_RECEIVED, num_fetched_blobs as f64);

    if num_fetched_blobs != num_expected_blobs {
        if !get_blobs_v3 {
            // This scenario is not supposed to happen if the EL is spec compliant.
            // It should either return all requested blobs or none, but NOT partial responses.
            // If we attempt to compute columns with partial blobs, we'd end up with invalid columns.
            warn!(
                num_fetched_blobs,
                num_expected_blobs, "The EL did not return all requested blobs"
            );
            inc_counter(&metrics::BLOBS_FROM_EL_MISS_TOTAL);
            return Ok(None);
        } else {
            inc_counter(&metrics::BEACON_ENGINE_GET_BLOBS_V3_PARTIAL_RESPONSES_TOTAL);
            debug!(
                num_fetched_blobs,
                num_expected_blobs, "Blobs partially received from the EL"
            );
        }
    } else {
        debug!(num_fetched_blobs, "All blobs received from the EL");
        inc_counter(&metrics::BLOBS_FROM_EL_HIT_TOTAL);
        if get_blobs_v3 {
            inc_counter(&metrics::BEACON_ENGINE_GET_BLOBS_V3_COMPLETE_RESPONSES_TOTAL);
        }
    }

    if chain_adapter.is_block_data_imported(block_root) {
        // Avoid computing columns if they have already been imported.
        debug!(
            info = "columns have already been imported",
            "Ignoring EL blobs response"
        );
        return Ok(None);
    }

    let chain_adapter = Arc::new(chain_adapter);
    let custody_columns_to_import = compute_custody_columns_to_import(
        &chain_adapter,
        block_root,
        &header_or_bid,
        blobs_and_proofs,
        custody_columns_indices,
    )
    .await?;

    if custody_columns_to_import.is_empty() {
        debug!(
            info = "No new data columns to import",
            "Ignoring EL blobs response"
        );
        return Ok(None);
    }

    let availability_processing_status = import_custody_partial_columns(
        &chain_adapter,
        block_root,
        &header_or_bid,
        custody_columns_to_import,
        publish_fn,
    )
    .await?;

    Ok(Some(availability_processing_status))
}

/// Merge the deduplicated custody partial columns into the appropriate fork-specific cache, publish
/// any newly-completed columns, and return the resulting availability status.
///
/// This is the shared tail for both the V2/V3 and V4 fetch-blobs paths. The Fulu (partial-header)
/// path goes through the [`PartialDataColumnAssembler`](crate::partial_data_column_assembler), while
/// the Gloas (bid) path goes through the [`PendingPayloadCache`](crate::pending_payload_cache).
async fn import_custody_partial_columns<T: BeaconChainTypes>(
    chain_adapter: &Arc<FetchBlobsBeaconAdapter<T>>,
    block_root: Hash256,
    header_or_bid: &PartialHeaderOrBid<T::EthSpec>,
    custody_columns_to_import: Vec<KzgVerifiedPartialDataColumn<T::EthSpec>>,
    publish_fn: impl Fn(Vec<KzgVerifiedCustodyDataColumn<T::EthSpec>>) + Send + 'static,
) -> Result<AvailabilityProcessingStatus, FetchEngineBlobError> {
    let slot = header_or_bid.slot();
    match header_or_bid {
        PartialHeaderOrBid::PartialHeader(header) => {
            let custody_columns_to_import: Vec<_> = custody_columns_to_import
                .into_iter()
                .filter_map(|column| {
                    KzgVerifiedCustodyPartialDataColumn::from_asserted_custody(column).into_fulu()
                })
                .collect();
            let full_columns = match chain_adapter.partial_assembler() {
                Some(assembler) => {
                    // Initialize the partial assembler with the columns from the engine and return
                    // any full columns for publishing.
                    assembler
                        .merge_partials(block_root, custody_columns_to_import, header.clone())
                        .ok_or_else(|| {
                            FetchEngineBlobError::InternalError(
                                "Failed to merge partials into assembler".to_string(),
                            )
                        })?
                        .full_columns
                }
                None => {
                    // Partial columns are disabled, so let's try to directly convert the columns we
                    // got from the EL into full columns.
                    custody_columns_to_import
                        .into_iter()
                        .filter_map(|col| col.try_into_full(header))
                        .collect()
                }
            };

            if !full_columns.is_empty() {
                // Publish complete columns
                publish_fn(full_columns.clone());

                chain_adapter
                    .process_engine_blobs_fulu(slot, block_root, full_columns)
                    .await
            } else {
                Ok(AvailabilityProcessingStatus::MissingComponents(
                    slot, block_root,
                ))
            }
        }
        PartialHeaderOrBid::Bid(bid) => {
            let custody_columns_to_import: Vec<_> = custody_columns_to_import
                .into_iter()
                .filter_map(|column| {
                    KzgVerifiedCustodyPartialDataColumn::from_asserted_custody(column).into_gloas()
                })
                .collect();
            // Merge partials into the pending payload cache and return any full columns for
            // publishing.
            let (availability, merge_result) = chain_adapter
                .pending_payload_cache()
                .merge_partial_data_columns(block_root, &custody_columns_to_import, bid)
                .map_err(|e| {
                    FetchEngineBlobError::InternalError(format!(
                        "Failed to merge partials into pending payload cache: {e:?}"
                    ))
                })?;
            // Publish complete columns
            if !merge_result.full_columns.is_empty() {
                publish_fn(merge_result.full_columns);
            }

            chain_adapter
                .process_payload_envelope_availability(slot, availability)
                .await
        }
    }
}

/// EIP-8070 `engine_getBlobsV4` path: request only the columns we custody from
/// the EL and assemble `PartialDataColumn`s directly from the cells it returns,
/// skipping the local KZG-cell derivation that V2/V3 require.
///
/// Works for both the Fulu (partial-header) and Gloas (bid) paths; the fork-specific assembly and
/// import happen in [`build_partial_columns_from_v4_response`] and [`import_custody_partial_columns`].
#[instrument(skip_all, level = "debug")]
async fn fetch_and_process_blobs_v4<T: BeaconChainTypes>(
    chain_adapter: FetchBlobsBeaconAdapter<T>,
    block_root: Hash256,
    header_or_bid: PartialHeaderOrBid<T::EthSpec>,
    versioned_hashes: Vec<VersionedHash>,
    custody_columns_indices: &[ColumnIndex],
    publish_fn: impl Fn(Vec<KzgVerifiedCustodyDataColumn<T::EthSpec>>) + Send + 'static,
) -> Result<Option<AvailabilityProcessingStatus>, FetchEngineBlobError> {
    let num_expected_blobs = versioned_hashes.len();

    metrics::observe(&metrics::BLOBS_FROM_EL_EXPECTED, num_expected_blobs as f64);
    inc_counter(&metrics::BEACON_ENGINE_GET_BLOBS_V4_REQUESTS_TOTAL);
    let _timer =
        metrics::start_timer(&metrics::BEACON_ENGINE_GET_BLOBS_V4_REQUEST_DURATION_SECONDS);

    let bitarray = CustodyColumnsBitArray::try_from(custody_columns_indices).map_err(
        |ColumnIndexTooHighError(idx)| {
            FetchEngineBlobError::InternalError(format!(
                "Column index {} is too high for the getBlobsV4 bitmap",
                idx
            ))
        },
    )?;

    debug!(
        num_expected_blobs,
        num_columns = custody_columns_indices.len(),
        "Fetching blob cells from the EL via V4"
    );

    let response = chain_adapter
        .get_blobs_v4(versioned_hashes, bitarray)
        .await
        .inspect_err(|_| {
            inc_counter(&metrics::BLOBS_FROM_EL_ERROR_TOTAL);
        })?;

    let Some(response) = response else {
        warn!(
            num_expected_blobs,
            "engine_getBlobsV4 returned null, EL might be syncing"
        );
        inc_counter(&metrics::BLOBS_FROM_EL_ERROR_TOTAL);
        return Ok(None);
    };

    if response.len() != num_expected_blobs {
        warn!(
            response_len = response.len(),
            num_expected_blobs, "engine_getBlobsV4 returned the wrong number of blob entries"
        );
        inc_counter(&metrics::BLOBS_FROM_EL_ERROR_TOTAL);
        return Ok(None);
    }

    // Count present (non-null) cells across the response.
    let total_cells_expected = num_expected_blobs.saturating_mul(custody_columns_indices.len());
    let total_cells_present: usize = response
        .iter()
        .flatten()
        .flat_map(|cells_and_proofs| cells_and_proofs.blob_cells.iter())
        .filter(|c| c.is_some())
        .count();

    if total_cells_present == 0 {
        debug!(num_expected_blobs, "No cells fetched from the EL");
        inc_counter(&metrics::BLOBS_FROM_EL_MISS_TOTAL);
        return Ok(None);
    } else if total_cells_present == total_cells_expected {
        debug!(total_cells_present, "All requested cells received from EL");
        inc_counter(&metrics::BLOBS_FROM_EL_HIT_TOTAL);
        inc_counter(&metrics::BEACON_ENGINE_GET_BLOBS_V4_COMPLETE_RESPONSES_TOTAL);
    } else {
        debug!(
            total_cells_present,
            total_cells_expected, "Cells partially received from the EL"
        );
        inc_counter(&metrics::BEACON_ENGINE_GET_BLOBS_V4_PARTIAL_RESPONSES_TOTAL);
    }

    if chain_adapter.is_block_data_imported(block_root) {
        debug!(
            info = "columns have already been imported",
            "Ignoring EL blobs response"
        );
        return Ok(None);
    }

    let chain_adapter = Arc::new(chain_adapter);
    let custody_columns_to_import = build_partial_columns_from_v4_response(
        &chain_adapter,
        block_root,
        &header_or_bid,
        response,
        custody_columns_indices,
    )
    .await?;

    if custody_columns_to_import.is_empty() {
        debug!(
            info = "No new data columns to import",
            "Ignoring EL blobs response"
        );
        return Ok(None);
    }

    let availability_processing_status = import_custody_partial_columns(
        &chain_adapter,
        block_root,
        &header_or_bid,
        custody_columns_to_import,
        publish_fn,
    )
    .await?;

    Ok(Some(availability_processing_status))
}

/// Group the per-blob cells/proofs returned by `engine_getBlobsV4` into one `PartialDataColumn` per
/// custody column index.
///
/// Builds the Fulu or Gloas partial-column variant depending on `header_or_bid`, then dedupes
/// against columns we've already observed on gossip or cached in the data availability checker. The
/// returned columns are known to be custody columns (we only request custody indices from the EL),
/// but are wrapped in [`KzgVerifiedPartialDataColumn`] so the shared
/// [`import_custody_partial_columns`] tail can assert custody and split by fork.
async fn build_partial_columns_from_v4_response<T: BeaconChainTypes>(
    chain_adapter: &Arc<FetchBlobsBeaconAdapter<T>>,
    block_root: Hash256,
    header_or_bid: &PartialHeaderOrBid<T::EthSpec>,
    response: Vec<Option<BlobCellsAndProofsV1<T::EthSpec>>>,
    custody_columns_indices: &[ColumnIndex],
) -> Result<Vec<KzgVerifiedPartialDataColumn<T::EthSpec>>, FetchEngineBlobError> {
    let num_blobs = response.len();
    let num_columns = custody_columns_indices.len();
    let slot = header_or_bid.slot();
    let mut sorted_column_indices = custody_columns_indices.to_vec();
    sorted_column_indices.sort_unstable();

    let mut custody_columns: Vec<KzgVerifiedPartialDataColumn<T::EthSpec>> =
        Vec::with_capacity(num_columns);
    for (col_pos, &column_index) in sorted_column_indices.iter().enumerate() {
        let mut bitmap = CellBitmap::<T::EthSpec>::with_capacity(num_blobs).map_err(|_| {
            FetchEngineBlobError::InternalError("failed to allocate cell bitmap".to_string())
        })?;
        let mut cells = Vec::with_capacity(num_blobs);
        let mut proofs = Vec::with_capacity(num_blobs);

        for (blob_idx, blob) in response.iter().enumerate() {
            let Some(blob) = blob else {
                continue;
            };
            let cell = blob.blob_cells.get(col_pos).and_then(|c| c.as_ref());
            let proof = blob.proofs.get(col_pos).and_then(|p| p.as_ref());

            match (cell, proof) {
                (Some(cell), Some(proof)) => {
                    bitmap.set(blob_idx, true).map_err(|_| {
                        FetchEngineBlobError::InternalError("unexpected oob bitmap set".to_string())
                    })?;
                    cells.push(cell.0.clone());
                    proofs.push(*proof);
                }
                (Some(_), None) => {
                    return Err(FetchEngineBlobError::InternalError(
                        "engine_getBlobsV4 entry has a cell but no proof".to_string(),
                    ));
                }
                (None, Some(_)) => {
                    return Err(FetchEngineBlobError::InternalError(
                        "engine_getBlobsV4 entry has a proof but no cell".to_string(),
                    ));
                }
                (None, None) => {}
            }
        }
        if cells.is_empty() {
            continue;
        }

        // The cells and proofs are fork-independent; only the wrapping partial-column variant
        // differs (Gloas carries the slot in the partial and omits the inline header).
        let partial = match header_or_bid {
            PartialHeaderOrBid::PartialHeader(_) => {
                let column = VariableList::try_from(cells).map_err(|_| {
                    FetchEngineBlobError::InternalError("unexpectedly many cells".to_string())
                })?;
                let kzg_proofs = VariableList::try_from(proofs).map_err(|_| {
                    FetchEngineBlobError::InternalError("unexpectedly many proofs".to_string())
                })?;

                PartialDataColumn::Fulu(PartialDataColumnFulu {
                    block_root,
                    index: column_index,
                    sidecar: PartialDataColumnSidecarFulu::<T::EthSpec> {
                        cells_present_bitmap: bitmap,
                        column,
                        kzg_proofs,
                        header: None.into(),
                    },
                })
            }
            PartialHeaderOrBid::Bid(_) => {
                let column = ProgressiveVariableList::new(cells).map_err(|e| {
                    FetchEngineBlobError::InternalError(format!("invalid cells list: {e:?}"))
                })?;
                let kzg_proofs = ProgressiveVariableList::new(proofs).map_err(|e| {
                    FetchEngineBlobError::InternalError(format!("invalid proofs list: {e:?}"))
                })?;

                PartialDataColumn::Gloas(PartialDataColumnGloas {
                    block_root,
                    slot,
                    index: column_index,
                    sidecar: PartialDataColumnSidecarGloas::<T::EthSpec> {
                        cells_present_bitmap: bitmap,
                        column,
                        kzg_proofs,
                    },
                })
            }
        };
        custody_columns.push(KzgVerifiedPartialDataColumn::from_execution_verified(
            partial,
        ));
    }

    // Dedupe against gossip-observed columns.
    let observation_key = match header_or_bid {
        PartialHeaderOrBid::PartialHeader(header) => ObservationKey::new_proposer_key(
            header.signed_block_header.message.proposer_index,
            header.slot(),
        ),
        PartialHeaderOrBid::Bid(bid) => {
            ObservationKey::new_block_root_key(block_root, bid.message().slot())
        }
    };
    if let Some(observed_columns) =
        chain_adapter.data_column_known_for_observation_key(observation_key)
    {
        custody_columns.retain(|col| !observed_columns.contains(&col.index()));
    }

    // Dedupe against DA-checker-cached columns.
    if let Some(known_columns) = chain_adapter.cached_data_column_indexes(&block_root, slot) {
        custody_columns.retain(|col| !known_columns.contains(&col.index()));
    }

    Ok(custody_columns)
}

/// Offload the data column computation to a blocking task to avoid holding up the async runtime.
async fn compute_custody_columns_to_import<T: BeaconChainTypes>(
    chain_adapter: &Arc<FetchBlobsBeaconAdapter<T>>,
    block_root: Hash256,
    header_or_bid: &PartialHeaderOrBid<T::EthSpec>,
    blobs_and_proofs: Vec<BlobAndProofV3<T::EthSpec>>,
    custody_columns_indices: &[ColumnIndex],
) -> Result<Vec<KzgVerifiedPartialDataColumn<T::EthSpec>>, FetchEngineBlobError> {
    let kzg = chain_adapter.kzg().clone();
    let spec = chain_adapter.spec().clone();
    let chain_adapter_cloned = chain_adapter.clone();
    let custody_columns_indices = custody_columns_indices.to_vec();
    let header_or_bid = header_or_bid.clone();
    chain_adapter
        .executor()
        .spawn_blocking_handle(
            move || {
                let mut timer = metrics::start_timer_vec(
                    &metrics::DATA_COLUMN_SIDECAR_COMPUTATION,
                    &[&blobs_and_proofs.len().to_string()],
                );

                let blob_and_proof_refs = blobs_and_proofs
                    .iter()
                    .map(|option| {
                        option
                            .as_ref()
                            .map(|BlobAndProofV2 { blob, proofs }| (blob, proofs.as_ref()))
                    })
                    .collect::<Vec<_>>();
                let data_columns_result = blobs_to_partial_data_columns(
                    block_root,
                    blob_and_proof_refs,
                    &header_or_bid,
                    &kzg,
                    &spec,
                )
                .discard_timer_on_break(&mut timer);
                drop(timer);

                // This filtering ensures we only import and publish the custody columns.
                // `DataAvailabilityChecker` requires a strict match on custody columns count to
                // consider a block available.
                let mut custody_columns = data_columns_result
                    .map(|data_columns| {
                        data_columns
                            .into_iter()
                            .filter(|col| custody_columns_indices.contains(col.index()))
                            .map(KzgVerifiedPartialDataColumn::from_execution_verified)
                            .collect::<Vec<_>>()
                    })
                    .map_err(FetchEngineBlobError::DataColumnSidecarError)?;

                // Only consider columns that are not already observed on gossip.
                let observation_key = match &header_or_bid {
                    PartialHeaderOrBid::PartialHeader(header) => ObservationKey::new_proposer_key(
                        header.signed_block_header.message.proposer_index,
                        header.slot(),
                    ),
                    PartialHeaderOrBid::Bid(bid) => {
                        ObservationKey::new_block_root_key(block_root, bid.slot())
                    }
                };

                if let Some(observed_columns) =
                    chain_adapter_cloned.data_column_known_for_observation_key(observation_key)
                {
                    custody_columns.retain(|col| !observed_columns.contains(&col.index()));
                    if custody_columns.is_empty() {
                        return Ok(vec![]);
                    }
                }

                // Only consider columns that are not already known to data availability.
                if let Some(known_columns) = chain_adapter_cloned
                    .cached_data_column_indexes(&block_root, header_or_bid.slot())
                {
                    custody_columns.retain(|col| !known_columns.contains(&col.index()));
                    if custody_columns.is_empty() {
                        return Ok(vec![]);
                    }
                }

                Ok(custody_columns)
            },
            "compute_custody_columns_to_import",
        )
        .ok_or(FetchEngineBlobError::RuntimeShutdown)?
        .await
        .map_err(FetchEngineBlobError::TokioJoin)?
}
