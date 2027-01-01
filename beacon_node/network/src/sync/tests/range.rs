//! Range sync tests for `BlocksByRange`, `BlobsByRange`, `DataColumnsByRange`.
//!
//! Tests follow the pattern from `lookups.rs`:
//! ```ignore
//! async fn test_name() {
//!     let mut r = TestRig::default();
//!     r.setup_xyz().await;
//!     r.simulate(SimulateConfig::happy_path()).await;
//!     r.assert_range_sync_completed();
//! }
//! ```
//!
//! Rules:
//! - Tests must be succinct and readable (3-10 lines per test body)
//! - All complex logic lives in helpers (setup, SimulateConfig, assert)
//! - Test bodies must not manually grab requests, send SyncMessages, or do anything overly specific
//! - All tests use `simulate()` if they need peers to fulfill requests
//! - Extend `SimulateConfig` for new range-specific behaviors
//! - Extend `simulate()` to support by_range methods

use super::lookups::SimulateConfig;
use super::*;
use crate::status::ToStatusMessage;
use crate::sync::{
    SyncMessage, block_sidecar_coupling::CouplingError, manager::SLOT_IMPORT_TOLERANCE,
    network_context::RpcResponseError, range_sync::RangeSyncType,
};
use lighthouse_network::{
    PeerId, SyncInfo, SyncStatus,
    rpc::{
        RPCError, RequestType,
        methods::{DataColumnsByRangeRequest, StatusMessageV2},
    },
    service::api_types::{
        CustodyBackFillBatchRequestId, CustodyBackfillBatchId, DataColumnsByRangeRequestId,
        DataColumnsByRangeRequester,
    },
};
use std::collections::{HashMap, HashSet};
use types::{DataColumnSubnetId, Epoch, EthSpec, ForkName, Hash256, Slot, Spec as E};

const SLOTS_PER_EPOCH: usize = E::SLOTS_PER_EPOCH;

impl TestRig {
    /// The sync info of a peer that requires a head sync: it has our finalized checkpoint, but an
    /// unknown head beyond the import tolerance.
    fn head_remote_info(&self) -> SyncInfo {
        let local_info = self.local_info();
        SyncInfo {
            head_root: Hash256::random(),
            head_slot: local_info.head_slot + 1 + Slot::new(SLOT_IMPORT_TOLERANCE as u64),
            ..local_info
        }
    }

    fn add_head_peer(&mut self) -> PeerId {
        let remote_info = self.head_remote_info();
        self.add_supernode_peer(remote_info)
    }

    fn finalized_remote_info_advanced_by(&self, advanced_epochs: Epoch) -> SyncInfo {
        let local_info = self.local_info();
        let finalized_epoch = local_info.finalized_epoch + advanced_epochs;
        SyncInfo {
            finalized_epoch,
            finalized_root: Hash256::random(),
            head_slot: finalized_epoch.start_slot(E::slots_per_epoch()),
            head_root: Hash256::random(),
            earliest_available_slot: Some(Slot::new(0)),
        }
    }

    fn local_info(&self) -> SyncInfo {
        let StatusMessageV2 {
            fork_digest: _,
            finalized_root,
            finalized_epoch,
            head_root,
            head_slot,
            earliest_available_slot,
        } = self.harness.chain.status_message().status_v2();
        SyncInfo {
            head_slot,
            head_root,
            finalized_epoch,
            finalized_root,
            earliest_available_slot: Some(earliest_available_slot),
        }
    }

    fn add_fullnode_peer(&mut self, remote_info: SyncInfo) -> PeerId {
        let peer_id = self.new_connected_peer();
        self.send_sync_message(SyncMessage::AddPeer(peer_id, remote_info));
        peer_id
    }

    fn add_supernode_peer(&mut self, remote_info: SyncInfo) -> PeerId {
        let peer_id = self.new_connected_supernode_peer();
        self.send_sync_message(SyncMessage::AddPeer(peer_id, remote_info));
        peer_id
    }

    /// Add a supernode peer whose metadata is received before its status is processed: sync knows
    /// its custody subnets, but the peer has no sync status yet.
    fn add_supernode_peer_awaiting_status(&mut self) -> PeerId {
        let peer_id = self.new_connected_supernode_peer();
        self.network_globals
            .peers
            .write()
            .update_sync_status(&peer_id, SyncStatus::Unknown);
        self.send_sync_message(SyncMessage::UpdatedPeerCgc(peer_id));
        peer_id
    }

    /// The status of a peer that is synced with respect to our chain is processed.
    fn add_synced_status(&mut self, peer_id: PeerId) {
        let remote_info = self.local_info();
        self.send_sync_message(SyncMessage::AddPeer(peer_id, remote_info));
    }

    /// The status of a peer that is advanced with respect to our chain and requires a head sync
    /// is processed.
    fn add_head_status(&mut self, peer_id: PeerId) {
        let remote_info = self.head_remote_info();
        self.send_sync_message(SyncMessage::AddPeer(peer_id, remote_info));
    }

    fn add_fullnode_peers(&mut self, remote_info: SyncInfo, peer_count: usize) {
        for _ in 0..peer_count {
            let peer = self.new_connected_peer();
            self.send_sync_message(SyncMessage::AddPeer(peer, remote_info.clone()));
        }
    }

    fn assert_state(&self, state: RangeSyncType) {
        assert_eq!(
            self.sync_manager
                .range_sync_state()
                .expect("State is ok")
                .expect("Range should be syncing, there are no chains")
                .0,
            state,
            "not expected range sync state"
        );
    }

    fn assert_no_chains_exist(&self) {
        if let Some(chain) = self.sync_manager.get_range_sync_chains().unwrap() {
            panic!("There still exists a chain {chain:?}");
        }
    }

    /// Number of `BlocksByRange` requests sent for the batch starting at `start_slot`.
    fn blocks_by_range_requests_from(&self, start_slot: u64) -> usize {
        self.requests
            .iter()
            .filter(|(request, _)| {
                if let RequestType::BlocksByRange(req) = request {
                    *req.start_slot() == start_slot
                } else {
                    false
                }
            })
            .count()
    }

    fn assert_no_failed_chains(&mut self) {
        assert_eq!(
            self.sync_manager.__range_failed_chains(),
            Vec::<Hash256>::new(),
            "Expected no failed chains"
        )
    }

    // -- Setup helpers --

    /// Head sync: peers whose finalized root/epoch match ours (known to fork choice),
    /// but whose head is ahead. Only head chain is created.
    async fn setup_head_sync(&mut self) {
        self.build_chain(SLOTS_PER_EPOCH).await;
        self.add_head_peer();
        self.assert_state(RangeSyncType::Head);
    }

    /// Finalized sync: peers whose finalized epoch is advanced and head == finalized start slot.
    /// Returns the remote SyncInfo (needed for blacklist tests).
    async fn setup_finalized_sync(&mut self) -> SyncInfo {
        let advanced_epochs = 5;
        self.build_chain(advanced_epochs * SLOTS_PER_EPOCH).await;
        let remote_info = self.finalized_remote_info_advanced_by((advanced_epochs as u64).into());
        self.add_fullnode_peers(remote_info.clone(), 100);
        self.add_supernode_peer(remote_info.clone());
        self.assert_state(RangeSyncType::Finalized);
        remote_info
    }

    /// Finalized-to-head: peers whose finalized is advanced AND head is beyond finalized.
    /// After finalized sync completes, head chains are created from awaiting_head_peers.
    async fn setup_finalized_and_head_sync(&mut self) {
        let finalized_epochs = 5;
        let head_epochs = 7;
        self.build_chain(head_epochs * SLOTS_PER_EPOCH).await;
        let local_info = self.local_info();
        let finalized_epoch = local_info.finalized_epoch + Epoch::new(finalized_epochs as u64);
        let head_slot = Slot::new((head_epochs * SLOTS_PER_EPOCH) as u64);
        let remote_info = SyncInfo {
            finalized_epoch,
            finalized_root: Hash256::random(),
            head_slot,
            head_root: Hash256::random(),
            earliest_available_slot: None,
        };
        self.add_fullnode_peers(remote_info.clone(), 100);
        self.add_supernode_peer(remote_info);
        self.assert_state(RangeSyncType::Finalized);
    }

    /// Finalized sync with only 1 fullnode peer (insufficient custody coverage).
    /// Returns remote_info to pass to `add_remaining_finalized_peers`.
    async fn setup_finalized_sync_insufficient_peers(&mut self) -> SyncInfo {
        let advanced_epochs = 5;
        self.build_chain(advanced_epochs * SLOTS_PER_EPOCH).await;
        let remote_info = self.finalized_remote_info_advanced_by((advanced_epochs as u64).into());
        self.add_fullnode_peer(remote_info.clone());
        self.assert_state(RangeSyncType::Finalized);
        remote_info
    }

    /// Finalized sync where local node already has blocks up to `local_epochs`.
    /// Triggers optimistic start: the chain tries to download a batch at the local head
    /// epoch concurrently with sequential processing from the start.
    async fn setup_finalized_sync_with_local_head(&mut self, local_epochs: usize) {
        let target_epochs = local_epochs + 3; // target beyond local head
        self.build_chain(target_epochs * SLOTS_PER_EPOCH).await;
        self.import_blocks_up_to_slot((local_epochs * SLOTS_PER_EPOCH) as u64)
            .await;
        let remote_info = self.finalized_remote_info_advanced_by((target_epochs as u64).into());
        self.add_fullnode_peers(remote_info.clone(), 100);
        self.add_supernode_peer(remote_info);
        self.assert_state(RangeSyncType::Finalized);
    }

    /// Add enough peers to cover all custody columns (same chain as insufficient setup)
    fn add_remaining_finalized_peers(&mut self, remote_info: SyncInfo) {
        self.add_fullnode_peers(remote_info.clone(), 100);
        self.add_supernode_peer(remote_info);
    }

    // -- Assert helpers --

    /// Assert range sync completed: chains created and removed, all blocks ingested,
    /// finalized epoch advanced, no penalties, no leftover events.
    fn assert_range_sync_completed(&mut self) {
        self.assert_successful_range_sync();
        self.assert_no_failed_chains();
        assert_eq!(
            self.head_slot(),
            self.max_known_slot(),
            "Head slot should match the last built block (all blocks ingested)"
        );
        assert!(
            self.finalized_epoch() > types::Epoch::new(0),
            "Finalized epoch should have advanced past genesis, got {}",
            self.finalized_epoch()
        );
        self.assert_no_penalties();
        self.assert_empty_network();
        self.assert_empty_processor();
    }

    /// Assert head sync completed (no finalization expected for short ranges)
    fn assert_head_sync_completed(&mut self) {
        self.assert_successful_range_sync();
        self.assert_no_failed_chains();
        assert_eq!(
            self.head_slot(),
            self.max_known_slot(),
            "Head slot should match the last built block (all blocks ingested)"
        );
        self.assert_no_penalties();
    }

    /// Assert chain was removed and peers received faulty_chain penalty
    fn assert_range_sync_chain_failed(&mut self) {
        self.assert_no_chains_exist();
        assert!(
            self.penalties.iter().any(|p| p.msg == "faulty_chain"),
            "Expected faulty_chain penalty, got {:?}",
            self.penalties
        );
    }

    /// Assert range sync removed chains (e.g., all peers disconnected)
    fn assert_range_sync_chain_removed(&mut self) {
        self.assert_no_chains_exist();
    }

    /// Assert a new peer with a blacklisted root is ignored, without being disconnected
    fn assert_peer_ignored(&mut self, remote_info: SyncInfo) {
        let new_peer = self.add_supernode_peer(remote_info);
        assert!(
            self.pop_received_network_event(|ev| match ev {
                NetworkMessage::GoodbyePeer { peer_id, .. } if *peer_id == new_peer => Some(()),
                _ => None,
            })
            .is_err(),
            "Peer with blacklisted root should not be disconnected"
        );
        self.assert_no_chains_exist();
    }

    async fn assert_custody_backfill_peer_failure_cleans_up_request(&mut self) {
        self.build_chain(1).await;
        self.import_blocks_up_to_slot(1).await;
        let good_peer = self.new_connected_supernode_peer();
        let bad_peer = self.new_connected_supernode_peer();
        let columns = self
            .network_blocks_by_slot
            .get(&Slot::new(1))
            .and_then(|block| block.data_columns())
            .expect("slot 1 should have data columns");
        let mut columns = columns.iter();
        let good_column = columns
            .next()
            .expect("slot 1 should have two columns")
            .clone();
        let good_column_index = *good_column.index();
        let missing_column_index = *columns
            .next()
            .expect("slot 1 should have two columns")
            .index();

        let batch_request_id = CustodyBackFillBatchRequestId {
            id: 999,
            batch_id: CustodyBackfillBatchId {
                epoch: Epoch::new(0),
                run_id: 1,
            },
        };
        let good_request_id = DataColumnsByRangeRequestId {
            id: 1000,
            parent_request_id: DataColumnsByRangeRequester::CustodyBackfillSync(batch_request_id),
            peer: good_peer,
        };
        let bad_request_id = DataColumnsByRangeRequestId {
            id: 1001,
            parent_request_id: DataColumnsByRangeRequester::CustodyBackfillSync(batch_request_id),
            peer: bad_peer,
        };

        let context = self.sync_manager.network_context();
        context.insert_test_custody_backfill_entry(
            batch_request_id,
            vec![
                (good_request_id, vec![good_column_index]),
                (bad_request_id, vec![missing_column_index]),
            ],
        );
        assert_eq!(context.custody_backfill_batch_request_count(), 1);

        let pending_response = context.custody_backfill_data_columns_response(
            batch_request_id,
            good_request_id,
            Ok(vec![good_column]),
        );
        assert!(pending_response.is_none());
        assert_eq!(context.custody_backfill_batch_request_count(), 1);

        let response = context.custody_backfill_data_columns_response(
            batch_request_id,
            bad_request_id,
            Ok(vec![]),
        );

        assert!(
            matches!(
                response,
                Some(Err(RpcResponseError::BlockComponentCouplingError(
                    CouplingError::DataColumnPeerFailure { .. }
                )))
            ),
            "expected DataColumnPeerFailure, got {response:?}",
        );
        assert_eq!(context.custody_backfill_batch_request_count(), 0);
    }

    fn assert_custody_backfill_requests_have_disjoint_columns(&mut self) {
        // Force one peer per column so we exercise multi-peer requests.
        let column_a = 0_u64;
        let column_b = 1_u64;
        let peer_a = self.new_connected_supernode_peer();
        let peer_b = self.new_connected_supernode_peer();
        let subnet_a = DataColumnSubnetId::from_column_index(column_a, &self.harness.spec);
        let subnet_b = DataColumnSubnetId::from_column_index(column_b, &self.harness.spec);
        self.network_globals
            .peers
            .write()
            .__set_custody_subnets(&peer_a, HashSet::from([subnet_a]))
            .expect("peer_a should exist");
        self.network_globals
            .peers
            .write()
            .__set_custody_subnets(&peer_b, HashSet::from([subnet_b]))
            .expect("peer_b should exist");

        let peers: HashSet<_> = [peer_a, peer_b].into_iter().collect();
        let columns = vec![column_a, column_b];
        let request = DataColumnsByRangeRequest {
            start_slot: 0,
            count: SLOTS_PER_EPOCH as u64,
            columns: columns.clone(),
        };
        let batch_id = CustodyBackfillBatchId {
            epoch: Epoch::new(0),
            run_id: 1,
        };

        {
            let context = self.sync_manager.network_context();
            context
                .custody_backfill_data_columns_batch_request(
                    request.clone(),
                    batch_id,
                    &peers,
                    &HashSet::new(),
                )
                .expect("should find custody peers and send requests");
            assert_eq!(context.custody_backfill_batch_request_count(), 1);
        }

        let mut columns_by_peer = HashMap::new();
        while let Ok((peer_id, req)) = self.pop_received_network_event(|ev| match ev {
            NetworkMessage::SendRequest {
                peer_id,
                request: RequestType::DataColumnsByRange(req),
                ..
            } => Some((*peer_id, req.clone())),
            _ => None,
        }) {
            assert_eq!(req.start_slot, request.start_slot);
            assert_eq!(req.count, request.count);
            assert!(
                peers.contains(&peer_id),
                "request sent to unexpected peer {peer_id}"
            );
            assert!(
                columns_by_peer.insert(peer_id, req.columns).is_none(),
                "duplicate request to peer {peer_id}"
            );
        }

        assert_eq!(
            columns_by_peer.len(),
            2,
            "expected one request per custody peer, got {columns_by_peer:?}"
        );
        assert_eq!(
            columns_by_peer.get(&peer_a),
            Some(&vec![column_a]),
            "peer_a should only be asked for column {column_a}"
        );
        assert_eq!(
            columns_by_peer.get(&peer_b),
            Some(&vec![column_b]),
            "peer_b should only be asked for column {column_b}"
        );

        let union: HashSet<_> = columns_by_peer
            .values()
            .flat_map(|c| c.iter().copied())
            .collect();
        let expected: HashSet<_> = columns.into_iter().collect();
        assert_eq!(
            union, expected,
            "union of requested columns must match input"
        );
    }

    fn assert_custody_backfill_selects_peers_by_request_columns_not_sampling(&mut self) {
        let epoch = Epoch::new(0);
        let sampling_columns = self
            .harness
            .chain
            .custody_context
            .sampling_columns_for_epoch(epoch);
        let custody_columns = self
            .harness
            .chain
            .custody_context
            .custody_columns_for_epoch(None);

        assert!(
            sampling_columns.len() > custody_columns.len(),
            "test requires sampling > custody (got sampling={}, custody={})",
            sampling_columns.len(),
            custody_columns.len()
        );

        let request_columns: Vec<_> = custody_columns.iter().copied().take(2).collect();
        assert_eq!(
            request_columns.len(),
            2,
            "expected at least two custody columns"
        );

        let request_column_set: HashSet<_> = request_columns.iter().copied().collect();
        let sampling_only_without_peers = sampling_columns
            .iter()
            .copied()
            .filter(|column| !request_column_set.contains(column))
            .collect::<Vec<_>>();
        assert!(
            !sampling_only_without_peers.is_empty(),
            "expected sampling-only columns with no peers"
        );

        // Peers only for requested columns; sampling-only columns have none.
        let mut peers = HashSet::new();
        for &column in &request_columns {
            let peer = self.new_connected_supernode_peer();
            let subnet = DataColumnSubnetId::from_column_index(column, &self.harness.spec);
            self.network_globals
                .peers
                .write()
                .__set_custody_subnets(&peer, HashSet::from([subnet]))
                .expect("peer should exist");
            peers.insert(peer);
        }

        let request = DataColumnsByRangeRequest {
            start_slot: 0,
            count: SLOTS_PER_EPOCH as u64,
            columns: request_columns.clone(),
        };
        let batch_id = CustodyBackfillBatchId { epoch, run_id: 1 };

        {
            let context = self.sync_manager.network_context();
            context
                .custody_backfill_data_columns_batch_request(
                    request,
                    batch_id,
                    &peers,
                    &HashSet::new(),
                )
                .unwrap_or_else(|e| {
                    panic!(
                        "should succeed with peers only for request columns; \
                         sampling-only columns without peers were {sampling_only_without_peers:?}: {e:?}"
                    )
                });
            assert_eq!(context.custody_backfill_batch_request_count(), 1);
        }

        let mut requested_columns = HashSet::new();
        while let Ok(req) = self.pop_received_network_event(|ev| match ev {
            NetworkMessage::SendRequest {
                request: RequestType::DataColumnsByRange(req),
                ..
            } => Some(req.clone()),
            _ => None,
        }) {
            for column in req.columns {
                assert!(
                    request_column_set.contains(&column),
                    "must not request sampling-only column {column}"
                );
                requested_columns.insert(column);
            }
        }
        assert_eq!(requested_columns, request_column_set);
    }
}

// ============================================================================================
//  Tests
// ============================================================================================

/// Head sync: single peer slightly ahead → download batches → all blocks ingested.
#[tokio::test]
async fn head_sync_completes() {
    let mut r = TestRig::default();
    r.setup_head_sync().await;
    r.simulate(SimulateConfig::happy_path()).await;
    r.assert_head_sync_completed();
    r.assert_head_slot(SLOTS_PER_EPOCH as u64);
}

/// Peers with advanced finalized AND head beyond finalized. Finalized sync completes first,
/// then head chains are created from awaiting_head_peers to sync the remaining gap.
#[tokio::test]
async fn finalized_to_head_transition() {
    let mut r = TestRig::default();
    r.setup_finalized_and_head_sync().await;
    r.simulate(SimulateConfig::happy_path()).await;
    r.assert_range_sync_completed();
    r.assert_head_slot(7 * SLOTS_PER_EPOCH as u64);
}

/// Finalized sync happy path: all batches download and process, head advances to target,
/// finalized epoch advances past genesis.
#[tokio::test]
async fn finalized_sync_completes() {
    let mut r = TestRig::default();
    r.setup_finalized_sync().await;
    r.simulate(SimulateConfig::happy_path()).await;
    r.assert_range_sync_completed();
    r.assert_head_slot(5 * SLOTS_PER_EPOCH as u64);
}

/// First BlocksByRange request gets an RPC error. Batch retries from another peer,
/// sync completes with no penalties (RPC errors are not penalized).
#[tokio::test]
async fn batch_rpc_error_retries() {
    let mut r = TestRig::default();
    r.setup_finalized_sync().await;
    r.simulate(SimulateConfig::happy_path().return_rpc_error(RPCError::UnsupportedProtocol))
        .await;
    r.assert_range_sync_completed();
}

/// Peer returns zero blocks for a BlocksByRange request. Batch retries, sync completes.
#[tokio::test]
async fn batch_peer_returns_empty_then_succeeds() {
    let mut r = TestRig::default();
    r.setup_finalized_sync().await;
    r.simulate(SimulateConfig::happy_path().with_no_range_blocks_n_times(1))
        .await;
    r.assert_successful_range_sync();
}

/// Peer returns zero columns for a DataColumnsByRange request. Batch retries, sync completes.
/// Only exercises column logic on fulu+.
#[tokio::test]
async fn batch_peer_returns_no_columns_then_succeeds() {
    let mut r = TestRig::default();
    r.setup_finalized_sync().await;
    r.simulate(SimulateConfig::happy_path().with_no_range_columns_n_times(1))
        .await;
    r.assert_successful_range_sync();
}

/// Peer returns columns with indices it wasn't asked for → UnrequestedIndex verify error.
/// Batch retries from another peer, sync completes.
#[tokio::test]
async fn batch_peer_returns_wrong_column_indices_then_succeeds() {
    let mut r = TestRig::default();
    r.setup_finalized_sync().await;
    r.simulate(SimulateConfig::happy_path().with_wrong_range_column_indices_n_times(1))
        .await;
    r.assert_successful_range_sync();
}

/// Peer returns columns from a slot outside the requested range → UnrequestedSlot verify error.
/// Batch retries from another peer, sync completes.
#[tokio::test]
async fn batch_peer_returns_wrong_column_slots_then_succeeds() {
    let mut r = TestRig::default();
    r.setup_finalized_sync().await;
    r.simulate(SimulateConfig::happy_path().with_wrong_range_column_slots_n_times(1))
        .await;
    r.assert_successful_range_sync();
}

/// PeerDAS: peer returns only half the requested columns. Block-sidecar coupling detects
/// missing columns → CouplingError::DataColumnPeerFailure → retry_partial_batch from other peers.
#[tokio::test]
async fn batch_peer_returns_partial_columns_then_succeeds() {
    let mut r = TestRig::default();
    if !r.fork_name.fulu_enabled() {
        return;
    }
    r.setup_finalized_sync().await;
    r.simulate(SimulateConfig::happy_path().with_partial_range_columns_n_times(1))
        .await;
    r.assert_successful_range_sync();
}

/// Batch processing returns NonFaultyFailure (e.g. transient error). Batch goes back to
/// AwaitingDownload, retries without penalty, sync completes.
#[tokio::test]
async fn batch_non_faulty_failure_retries() {
    let mut r = TestRig::default();
    r.setup_finalized_sync().await;
    r.simulate(SimulateConfig::happy_path().with_range_non_faulty_failures(1))
        .await;
    r.assert_range_sync_completed();
}

/// A peer keeps serving a segment whose parent roots do not chain. `NonLinearParentRoots` is
/// attributable, so the batch is penalized and gives up after MAX_BATCH_PROCESSING_ATTEMPTS (3)
/// instead of redownloading without bound.
#[tokio::test]
async fn batch_gapped_blocks_penalized_and_bounded() {
    let mut r = TestRig::default();
    r.setup_finalized_sync().await;
    r.simulate(SimulateConfig::happy_path().with_gapped_range_blocks_n_times(20))
        .await;
    assert_eq!(r.blocks_by_range_requests_from(0), 3);
    r.assert_range_sync_chain_failed();
}

/// Batch processing returns FaultyFailure once. Peer penalized with "faulty_batch",
/// batch redownloaded from a different peer, sync completes.
#[tokio::test]
async fn batch_faulty_failure_redownloads() {
    let mut r = TestRig::default();
    r.setup_finalized_sync().await;
    r.simulate(SimulateConfig::happy_path().with_range_faulty_failures(1))
        .await;
    r.assert_successful_range_sync();
    r.assert_penalties_of_type("faulty_batch");
}

/// Batch processing fails MAX_BATCH_PROCESSING_ATTEMPTS (3) times with FaultyFailure.
/// Chain removed, all peers penalized with "faulty_chain".
#[tokio::test]
async fn batch_max_failures_removes_chain() {
    let mut r = TestRig::default();
    r.setup_finalized_sync().await;
    r.simulate(SimulateConfig::happy_path().with_range_faulty_failures(3))
        .await;
    r.assert_range_sync_chain_failed();
}

/// Chain fails via max faulty retries → finalized root added to failed_chains LRU.
/// A new peer advertising the same finalized root does not start a chain, and stays connected.
#[tokio::test]
async fn failed_chain_blacklisted() {
    let mut r = TestRig::default();
    let remote_info = r.setup_finalized_sync().await;
    r.simulate(SimulateConfig::happy_path().with_range_faulty_failures(3))
        .await;
    r.assert_range_sync_chain_failed();
    r.assert_peer_ignored(remote_info);
}

/// All peers disconnect before any request is fulfilled → chain removed (EmptyPeerPool).
#[tokio::test]
async fn all_peers_disconnect_removes_chain() {
    let mut r = TestRig::default();
    r.setup_finalized_sync().await;
    r.simulate(SimulateConfig::happy_path().with_disconnect_after_range_requests(0))
        .await;
    r.assert_range_sync_chain_removed();
}

/// Peers disconnect after 1 request is served. Remaining in-flight responses arrive
/// for a chain that no longer exists — verified as a no-op (no crash).
#[tokio::test]
async fn late_response_for_removed_chain() {
    let mut r = TestRig::default();
    r.setup_finalized_sync().await;
    r.simulate(SimulateConfig::happy_path().with_disconnect_after_range_requests(1))
        .await;
    r.assert_range_sync_chain_removed();
}

/// Execution engine goes offline at sync start. Batch responses complete but processing
/// is paused. After 2 responses, EE comes back online, queued batches process, sync completes.
#[tokio::test]
async fn ee_offline_then_online_resumes_sync() {
    let mut r = TestRig::default();
    r.setup_finalized_sync().await;
    r.simulate(SimulateConfig::happy_path().with_ee_offline_for_n_range_responses(2))
        .await;
    r.assert_range_sync_completed();
}

/// Local node already has blocks up to epoch 3. Finalized sync starts targeting epoch 6.
/// The chain uses optimistic start: downloads a batch at the local head epoch concurrently
/// with sequential processing from the start. All blocks ingested.
#[tokio::test]
async fn finalized_sync_with_local_head_partial() {
    let mut r = TestRig::default();
    r.setup_finalized_sync_with_local_head(3).await;
    r.simulate(SimulateConfig::happy_path()).await;
    r.assert_range_sync_completed();
}

/// Local node has all blocks except the last one. Finalized sync only needs to fill the
/// final gap. Tests optimistic start where local head is near the target.
#[tokio::test]
async fn finalized_sync_with_local_head_near_target() {
    let mut r = TestRig::default();
    let target_epochs = 5;
    let local_slots = (target_epochs * SLOTS_PER_EPOCH) - 1; // all blocks except last
    r.build_chain(target_epochs * SLOTS_PER_EPOCH).await;
    r.import_blocks_up_to_slot(local_slots as u64).await;
    let remote_info = r.finalized_remote_info_advanced_by((target_epochs as u64).into());
    r.add_fullnode_peers(remote_info.clone(), 100);
    r.add_supernode_peer(remote_info);
    r.assert_state(RangeSyncType::Finalized);
    r.simulate(SimulateConfig::happy_path()).await;
    r.assert_range_sync_completed();
    r.assert_head_slot((target_epochs * SLOTS_PER_EPOCH) as u64);
}

/// PeerDAS only: single fullnode peer doesn't cover all custody columns → no requests sent.
/// Once enough fullnodes + a supernode arrive, sync proceeds and completes.
#[tokio::test]
async fn not_enough_custody_peers_then_peers_arrive() {
    let mut r = TestRig::default();
    if !r.fork_name.fulu_enabled() {
        return;
    }
    let remote_info = r.setup_finalized_sync_insufficient_peers().await;
    r.assert_empty_network();
    r.add_remaining_finalized_peers(remote_info);
    r.simulate(SimulateConfig::happy_path()).await;
    r.assert_range_sync_completed();
}

/// This is a regression test for the following race condition scenario:
/// 1. A node is connected to 3 supernode peers: peer 1 is synced, & peer 2 and 3 are advanced.
/// 2. No metadata has been received yet (i.e. no custody info), so the node cannot start data
///    column range sync yet.
/// 3. Now peer 1 sends the CGC via metadata response, we now have one peer on all custody subnets,
///    BUT not on the finalized syncing chain.
/// 4. The node tries to `send_batch` but fails repeatedly with `NoPeers`, as there's no peer
///    that is able to serve columns for the advanced epochs. The chain is removed after 5 failed attempts.
/// 5. Now peer 2 & 3 send CGC updates, BUT because there's no syncing chain, nothing happens -
///    sync is stuck until finding new peers.
///
/// The expected behaviour in this scenario should be:
/// 4. not finding suitable peers, chain is kept and batch remains in AwaitingDownload
/// 5. finalized sync should resume as soon as CGC updates are received from peer 2 or 3.
#[tokio::test]
async fn finalized_sync_not_enough_custody_peers_resume_after_peer_cgc_update() {
    let mut r = TestRig::default();
    if !r.fork_name.fulu_enabled() {
        return;
    }

    // GIVEN: the node is connected to 3 supernode peers:
    let advanced_epochs: usize = 2;
    let sync_epochs = advanced_epochs + 3;
    let sync_slots = sync_epochs * SLOTS_PER_EPOCH - 1;
    r.build_chain(sync_slots).await;
    r.harness.set_current_slot(Slot::new(sync_slots as u64 + 1));

    // Peer 1 is synced (same finalized epoch), but its earliest available slot means it
    // cannot serve the batches needed for this sync.
    let peer_1 = r.new_connected_supernode_peer_no_metadata_custody_subnet();
    let mut remote_info = r.local_info().clone();
    remote_info.earliest_available_slot = Some(Slot::new(sync_slots as u64));
    r.send_sync_message(SyncMessage::AddPeer(peer_1, remote_info));

    // Peer 2 is advanced (local finalized epoch + 2)
    let peer_2 = r.new_connected_supernode_peer_no_metadata_custody_subnet();
    let remote_info = r.finalized_remote_info_advanced_by((advanced_epochs as u64).into());
    r.send_sync_message(SyncMessage::AddPeer(peer_2, remote_info.clone()));
    // We expect a finalized chain to be created with peer 2, but no requests sent out yet due to missing custody info.
    r.assert_state(RangeSyncType::Finalized);
    r.assert_empty_network();

    // Peer 3 is connected and advanced
    let peer_3 = r.new_connected_supernode_peer_no_metadata_custody_subnet();
    r.send_sync_message(SyncMessage::AddPeer(peer_3, remote_info));
    // We are still in finalized sync state (now with peer 3 added)
    r.assert_state(RangeSyncType::Finalized);

    for (i, p) in [peer_1, peer_2, peer_3].iter().enumerate() {
        let peer_idx = i + 1;
        r.log(&format!("Peer {peer_idx}: {p:?}"));
    }

    // WHEN: peer 1 sends its CGC via metadata response
    let all_custody_subnets = (0..r.harness.spec.data_column_sidecar_subnet_count)
        .map(|i| i.into())
        .collect::<HashSet<_>>();
    r.send_peer_cgc_update_to_sync(&peer_1, all_custody_subnets.clone());

    // We still don't have any peers on the syncing chain with custody columns (only peer 1)
    // The node won't send the batch and will remain in the finalized sync state (this was failing before!)
    r.assert_state(RangeSyncType::Finalized);
    r.assert_empty_network();

    // Now we receive peer 2 & 3's CGC updates, the node will resume syncing from these two peers
    r.send_peer_cgc_update_to_sync(&peer_2, all_custody_subnets.clone());
    r.send_peer_cgc_update_to_sync(&peer_3, all_custody_subnets);

    r.simulate(SimulateConfig::happy_path()).await;
    r.assert_range_sync_completed();
}

/// PeerDAS only: regression test for a custody peer whose metadata is received before its status
/// is processed.
/// 1. A finalized chain waits for peers on all sampling subnets.
/// 2. The metadata of a supernode peer is received. The peer has no sync status yet, so it is not
///    considered a good custody peer and the chain keeps waiting.
/// 3. The status of the peer is processed. The peer is synced, so it does not join the chain, but
///    the chain must resume as there now is a good peer on all sampling subnets.
#[tokio::test]
async fn not_enough_custody_peers_resume_after_synced_peer_status() {
    let mut r = TestRig::default();
    if !r.fork_name.fulu_enabled() {
        return;
    }
    r.setup_finalized_sync_insufficient_peers().await;
    let peer = r.add_supernode_peer_awaiting_status();
    r.assert_empty_network();
    r.add_synced_status(peer);
    r.simulate(SimulateConfig::happy_path()).await;
    r.assert_range_sync_completed();
}

/// PeerDAS only: same as `not_enough_custody_peers_resume_after_synced_peer_status`, but the peer
/// is advanced. It requires a head sync, which waits for the finalized sync to complete, so the
/// peer does not join the finalized chain either and the chain must still resume.
#[tokio::test]
async fn not_enough_custody_peers_resume_after_head_peer_status() {
    let mut r = TestRig::default();
    if !r.fork_name.fulu_enabled() {
        return;
    }
    r.setup_finalized_sync_insufficient_peers().await;
    let peer = r.add_supernode_peer_awaiting_status();
    r.assert_empty_network();
    r.add_head_status(peer);
    r.simulate(SimulateConfig::happy_path()).await;
    r.assert_range_sync_completed();
}

#[tokio::test]
async fn custody_backfill_entry_cleaned_up_on_peer_failure() {
    let mut r = TestRig::default();
    if r.fork_name != ForkName::Fulu {
        return;
    }
    r.assert_custody_backfill_peer_failure_cleans_up_request()
        .await;
}

/// Custody backfill sends each peer only its assigned columns.
#[tokio::test]
async fn custody_backfill_requests_have_disjoint_columns() {
    let mut r = TestRig::default();
    if r.fork_name != ForkName::Fulu {
        return;
    }
    r.assert_custody_backfill_requests_have_disjoint_columns();
}

/// Custody backfill selects peers using request.columns, not sampling columns.
#[tokio::test]
async fn custody_backfill_selects_peers_by_request_columns_not_sampling() {
    let mut r = TestRig::default();
    if r.fork_name != ForkName::Fulu {
        return;
    }
    r.assert_custody_backfill_selects_peers_by_request_columns_not_sampling();
}
