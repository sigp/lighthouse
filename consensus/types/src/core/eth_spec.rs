use std::{
    fmt::{self, Debug},
    str::FromStr,
};

use safe_arith::{ArithError, SafeArith};
use serde::{Deserialize, Serialize};
use typenum::{
    U0, U1, U2, U4, U6, U8, U16, U17, U24, U32, U48, U64, U96, U128, U256, U512, U625, U1024,
    U2048, U4096, U8192, U16384, U65536, U131072, U262144, U1048576, U16777216, U33554432,
    U134217728, U1073741824, U1099511627776, UInt, Unsigned, bit::B0,
};

use crate::core::{ChainSpec, Epoch};

type U5000 = UInt<UInt<UInt<U625, B0>, B0>, B0>; // 625 * 8 = 5000

const MAINNET: &str = "mainnet";
const MINIMAL: &str = "minimal";
pub const GNOSIS: &str = "gnosis";

/// Used to identify one of the `EthSpec` instances defined here.
#[derive(Copy, Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum EthSpecId {
    Mainnet,
    Minimal,
    Gnosis,
}

impl FromStr for EthSpecId {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            MAINNET => Ok(EthSpecId::Mainnet),
            MINIMAL => Ok(EthSpecId::Minimal),
            GNOSIS => Ok(EthSpecId::Gnosis),
            _ => Err(format!("Unknown eth spec: {}", s)),
        }
    }
}

impl fmt::Display for EthSpecId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let s = match self {
            EthSpecId::Mainnet => MAINNET,
            EthSpecId::Minimal => MINIMAL,
            EthSpecId::Gnosis => GNOSIS,
        };
        write!(f, "{}", s)
    }
}

pub trait EthSpec: 'static + Default + Sync + Send + Clone + Debug + PartialEq + Eq {
    /*
     * Constants
     */
    type GenesisEpoch: Unsigned + Clone + Sync + Send + Debug + PartialEq;
    type JustificationBitsLength: Unsigned + Clone + Sync + Send + Debug + PartialEq + Default;
    type SubnetBitfieldLength: Unsigned + Clone + Sync + Send + Debug + PartialEq + Default;
    /*
     * Misc
     */
    type MaxValidatorsPerCommittee: Unsigned + Clone + Sync + Send + Debug + PartialEq + Eq;
    type MaxValidatorsPerSlot: Unsigned + Clone + Sync + Send + Debug + PartialEq + Eq;
    type MaxCommitteesPerSlot: Unsigned + Clone + Sync + Send + Debug + PartialEq + Eq;
    /*
     * Time parameters
     */
    type SlotsPerEpoch: Unsigned + Clone + Sync + Send + Debug + PartialEq;
    type EpochsPerEth1VotingPeriod: Unsigned + Clone + Sync + Send + Debug + PartialEq;
    type SlotsPerHistoricalRoot: Unsigned + Clone + Sync + Send + Debug + PartialEq;
    /*
     * State list lengths
     */
    type EpochsPerHistoricalVector: Unsigned + Clone + Sync + Send + Debug + PartialEq;
    type EpochsPerSlashingsVector: Unsigned + Clone + Sync + Send + Debug + PartialEq;
    type HistoricalRootsLimit: Unsigned + Clone + Sync + Send + Debug + PartialEq;
    type ValidatorRegistryLimit: Unsigned + Clone + Sync + Send + Debug + PartialEq;
    /*
     * Max operations per block
     */
    type MaxProposerSlashings: Unsigned + Clone + Sync + Send + Debug + PartialEq;
    type MaxAttesterSlashings: Unsigned + Clone + Sync + Send + Debug + PartialEq;
    type MaxAttestations: Unsigned + Clone + Sync + Send + Debug + PartialEq;
    type MaxDeposits: Unsigned + Clone + Sync + Send + Debug + PartialEq;
    type MaxVoluntaryExits: Unsigned + Clone + Sync + Send + Debug + PartialEq;
    /*
     * New in Altair
     */
    type SyncCommitteeSize: Unsigned + Clone + Sync + Send + Debug + PartialEq;
    /// The number of `sync_committee` subnets.
    type SyncCommitteeSubnetCount: Unsigned + Clone + Sync + Send + Debug + PartialEq;
    /*
     * New in Bellatrix
     */
    type MaxBytesPerTransaction: Unsigned + Clone + Sync + Send + Debug + PartialEq;
    type MaxTransactionsPerPayload: Unsigned + Clone + Sync + Send + Debug + PartialEq;
    type BytesPerLogsBloom: Unsigned + Clone + Sync + Send + Debug + PartialEq;
    type GasLimitDenominator: Unsigned + Clone + Sync + Send + Debug + PartialEq;
    type MinGasLimit: Unsigned + Clone + Sync + Send + Debug + PartialEq;
    type MaxExtraDataBytes: Unsigned + Clone + Sync + Send + Debug + PartialEq;
    /*
     * New in Capella
     */
    type MaxBlsToExecutionChanges: Unsigned + Clone + Sync + Send + Debug + PartialEq;
    type MaxWithdrawalsPerPayload: Unsigned + Clone + Sync + Send + Debug + PartialEq;
    /*
     * New in Deneb
     */
    type MaxBlobCommitmentsPerBlock: Unsigned + Clone + Sync + Send + Debug + PartialEq + Unpin;
    type FieldElementsPerBlob: Unsigned + Clone + Sync + Send + Debug + PartialEq;
    type BytesPerFieldElement: Unsigned + Clone + Sync + Send + Debug + PartialEq;
    type KzgCommitmentInclusionProofDepth: Unsigned + Clone + Sync + Send + Debug + PartialEq;
    /*
     * New in Fulu
     */
    type FieldElementsPerCell: Unsigned + Clone + Sync + Send + Debug + PartialEq;
    type FieldElementsPerExtBlob: Unsigned + Clone + Sync + Send + Debug + PartialEq;
    type KzgCommitmentsInclusionProofDepth: Unsigned + Clone + Sync + Send + Debug + PartialEq;
    type CellsPerExtBlob: Unsigned + Clone + Sync + Send + Debug + PartialEq;
    type NumberOfColumns: Unsigned + Clone + Sync + Send + Debug + PartialEq;
    type ProposerLookaheadSlots: Unsigned + Clone + Sync + Send + Debug + PartialEq;
    /*
     * Derived values (set these CAREFULLY)
     */
    /// The length of the `{previous,current}_epoch_attestations` lists.
    ///
    /// Must be set to `MaxAttestations * SlotsPerEpoch`
    // NOTE: we could safely instantiate these by using type-level arithmetic, but doing
    // so adds ~25s to the time required to type-check this crate
    type MaxPendingAttestations: Unsigned + Clone + Sync + Send + Debug + PartialEq;
    /// The length of `eth1_data_votes`.
    ///
    /// Must be set to `EpochsPerEth1VotingPeriod * SlotsPerEpoch`
    type SlotsPerEth1VotingPeriod: Unsigned + Clone + Sync + Send + Debug + PartialEq;
    /// The size of `sync_subcommittees`.
    ///
    /// Must be set to `SyncCommitteeSize / SyncCommitteeSubnetCount`.
    type SyncSubcommitteeSize: Unsigned + Clone + Sync + Send + Debug + PartialEq;

    /// The total length of a blob in bytes.
    ///
    /// Must be set to `BytesPerFieldElement * FieldElementsPerBlob`.
    type BytesPerBlob: Unsigned + Clone + Sync + Send + Debug + PartialEq;

    /// The total length of a data column in bytes.
    ///
    /// Must be set to `BytesPerFieldElement * FieldElementsPerCell`.
    type BytesPerCell: Unsigned + Clone + Sync + Send + Debug + PartialEq;

    /// The maximum number of cell commitments per block
    ///
    /// FieldElementsPerExtBlob * MaxBlobCommitmentsPerBlock
    type MaxCellsPerBlock: Unsigned + Clone + Sync + Send + Debug + PartialEq;

    /*
     * New in Electra
     */
    type PendingDepositsLimit: Unsigned + Clone + Sync + Send + Debug + PartialEq;
    type PendingPartialWithdrawalsLimit: Unsigned + Clone + Sync + Send + Debug + PartialEq;
    type PendingConsolidationsLimit: Unsigned + Clone + Sync + Send + Debug + PartialEq;
    type MaxConsolidationRequestsPerPayload: Unsigned + Clone + Sync + Send + Debug + PartialEq;
    type MaxDepositRequestsPerPayload: Unsigned + Clone + Sync + Send + Debug + PartialEq;
    type MaxAttesterSlashingsElectra: Unsigned + Clone + Sync + Send + Debug + PartialEq;
    type MaxAttestationsElectra: Unsigned + Clone + Sync + Send + Debug + PartialEq;
    type MaxWithdrawalRequestsPerPayload: Unsigned + Clone + Sync + Send + Debug + PartialEq;
    type MaxPendingDepositsPerEpoch: Unsigned + Clone + Sync + Send + Debug + PartialEq;

    /*
     * New in Gloas
     */
    type PTCSize: Unsigned + Clone + Sync + Send + Debug + PartialEq;
    type PtcWindowLength: Unsigned + Clone + Sync + Send + Debug + PartialEq;
    type MaxPayloadAttestations: Unsigned + Clone + Sync + Send + Debug + PartialEq;
    type BuilderPendingPaymentsLimit: Unsigned + Clone + Sync + Send + Debug + PartialEq;
    type MaxBuildersPerWithdrawalsSweep: Unsigned + Clone + Sync + Send + Debug + PartialEq;
    type MaxBuilderDepositRequestsPerPayload: Unsigned + Clone + Sync + Send + Debug + PartialEq;
    type MaxBuilderExitRequestsPerPayload: Unsigned + Clone + Sync + Send + Debug + PartialEq;

    /*
     * New in Pq
     */
    type MaxCommitteesPerSlotPq: Unsigned + Clone + Sync + Send + Debug + PartialEq + Eq;
    type MaxAttestationsPq: Unsigned + Clone + Sync + Send + Debug + PartialEq;
    type MaxStarkProofSize: Unsigned + Clone + Sync + Send + Debug + PartialEq + Eq;
    type MaxValidatorPreregistrationRequestsPerPayload: Unsigned
        + Clone
        + Sync
        + Send
        + Debug
        + PartialEq;
    type MaxBuilderPreregistrationRequestsPerPayload: Unsigned
        + Clone
        + Sync
        + Send
        + Debug
        + PartialEq;
    type MaxVoluntaryExitRequestsPerPayload: Unsigned + Clone + Sync + Send + Debug + PartialEq;
    /// The length of `aggregation_committee_window`.
    ///
    /// Must be set to `(MIN_SEED_LOOKAHEAD + 2) * SlotsPerEpoch`
    type AggregationCommitteeWindowLength: Unsigned + Clone + Sync + Send + Debug + PartialEq;
    // [New in Pq:EIP8529]
    type TotalProofChunks: Unsigned + Clone + Sync + Send + Debug + PartialEq + Eq;
    type ProofChunkInclusionProofDepth: Unsigned + Clone + Sync + Send + Debug + PartialEq + Eq;
    /// Must be set to `MAX_STARK_PROOF_SIZE // TOTAL_PROOF_CHUNKS`.
    type MaxProofChunkSize: Unsigned + Clone + Sync + Send + Debug + PartialEq + Eq;

    /*
     * New in Heze
     */
    type InclusionListCommitteeSize: Unsigned + Clone + Sync + Send + Debug + PartialEq;

    fn default_spec() -> ChainSpec;

    fn spec_name() -> EthSpecId;

    fn genesis_epoch() -> Epoch {
        Epoch::new(Self::GenesisEpoch::to_u64())
    }

    /// Return the number of committees per slot.
    ///
    /// Note: the number of committees per slot is constant in each epoch, and depends only on
    /// the `active_validator_count` during the slot's epoch.
    ///
    /// Spec v0.12.1
    fn get_committee_count_per_slot(
        active_validator_count: usize,
        spec: &ChainSpec,
    ) -> Result<usize, ArithError> {
        Self::get_committee_count_per_slot_with(
            active_validator_count,
            spec.max_committees_per_slot,
            spec.target_committee_size,
        )
    }

    /// PQ count for the requested vote/duty epoch, independent of the state's current epoch.
    fn get_pq_committee_count_per_slot(
        active_validator_count: usize,
        epoch: Epoch,
        spec: &ChainSpec,
    ) -> Result<usize, ArithError> {
        if !spec.x_committee_counts.is_empty() {
            let stage = (epoch.as_u64() / 8) % spec.x_committee_counts.len() as u64;
            // Setup validation bounds counts by the preset. Never fall back to ordinary
            // geometry when rotation is enabled, including if the active set later changes.
            return spec
                .x_committee_counts
                .get(stage as usize)
                .map(|&count| count as usize)
                .ok_or(ArithError::Overflow);
        }
        Self::get_committee_count_per_slot_with(
            active_validator_count,
            spec.x_max_committee_count_per_slot,
            spec.target_committee_size,
        )
    }

    fn get_committee_count_per_slot_with(
        active_validator_count: usize,
        max_committees_per_slot: usize,
        target_committee_size: usize,
    ) -> Result<usize, ArithError> {
        let slots_per_epoch = Self::SlotsPerEpoch::to_usize();

        Ok(std::cmp::max(
            1,
            std::cmp::min(
                max_committees_per_slot,
                active_validator_count
                    .safe_div(slots_per_epoch)?
                    .safe_div(target_committee_size)?,
            ),
        ))
    }

    /// Returns the minimum number of validators required for this spec.
    ///
    /// This is the _absolute_ minimum, the number required to make the chain operate in the most
    /// basic sense. This count is not required to provide any security guarantees regarding
    /// decentralization, entropy, etc.
    fn minimum_validator_count() -> usize {
        Self::SlotsPerEpoch::to_usize()
    }

    /// Returns the `SLOTS_PER_EPOCH` constant for this specification.
    ///
    /// Spec v0.12.1
    fn slots_per_epoch() -> u64 {
        Self::SlotsPerEpoch::to_u64()
    }

    /// Returns the `SLOTS_PER_HISTORICAL_ROOT` constant for this specification.
    ///
    /// Spec v0.12.1
    fn slots_per_historical_root() -> usize {
        Self::SlotsPerHistoricalRoot::to_usize()
    }

    /// Returns the `EPOCHS_PER_HISTORICAL_VECTOR` constant for this specification.
    ///
    /// Spec v0.12.1
    fn epochs_per_historical_vector() -> usize {
        Self::EpochsPerHistoricalVector::to_usize()
    }

    /// Returns the `SLOTS_PER_ETH1_VOTING_PERIOD` constant for this specification.
    ///
    /// Spec v0.12.1
    fn slots_per_eth1_voting_period() -> usize {
        Self::SlotsPerEth1VotingPeriod::to_usize()
    }

    /// Returns the `SYNC_COMMITTEE_SIZE` constant for this specification.
    fn sync_committee_size() -> usize {
        Self::SyncCommitteeSize::to_usize()
    }

    /// Returns the `SYNC_COMMITTEE_SIZE / SyncCommitteeSubnetCount`.
    fn sync_subcommittee_size() -> usize {
        Self::SyncSubcommitteeSize::to_usize()
    }

    /// Returns the `MAX_BYTES_PER_TRANSACTION` constant for this specification.
    fn max_bytes_per_transaction() -> usize {
        Self::MaxBytesPerTransaction::to_usize()
    }

    /// Returns the `MAX_TRANSACTIONS_PER_PAYLOAD` constant for this specification.
    fn max_transactions_per_payload() -> usize {
        Self::MaxTransactionsPerPayload::to_usize()
    }

    /// Returns the `MAX_EXTRA_DATA_BYTES` constant for this specification.
    fn max_extra_data_bytes() -> usize {
        Self::MaxExtraDataBytes::to_usize()
    }

    /// Returns the `BYTES_PER_LOGS_BLOOM` constant for this specification.
    fn bytes_per_logs_bloom() -> usize {
        Self::BytesPerLogsBloom::to_usize()
    }

    /// Returns the `MAX_BLS_TO_EXECUTION_CHANGES` constant for this specification.
    fn max_bls_to_execution_changes() -> usize {
        Self::MaxBlsToExecutionChanges::to_usize()
    }

    /// Returns the `MAX_WITHDRAWALS_PER_PAYLOAD` constant for this specification.
    fn max_withdrawals_per_payload() -> usize {
        Self::MaxWithdrawalsPerPayload::to_usize()
    }

    /// Returns the `MAX_BLOB_COMMITMENTS_PER_BLOCK` constant for this specification.
    fn max_blob_commitments_per_block() -> usize {
        Self::MaxBlobCommitmentsPerBlock::to_usize()
    }

    /// Returns the `FIELD_ELEMENTS_PER_BLOB` constant for this specification.
    fn field_elements_per_blob() -> usize {
        Self::FieldElementsPerBlob::to_usize()
    }

    /// Returns the `FIELD_ELEMENTS_PER_EXT_BLOB` constant for this specification.
    fn field_elements_per_ext_blob() -> usize {
        Self::FieldElementsPerExtBlob::to_usize()
    }

    /// Returns the `FIELD_ELEMENTS_PER_CELL` constant for this specification.
    fn field_elements_per_cell() -> usize {
        Self::FieldElementsPerCell::to_usize()
    }

    /// Returns the `BYTES_PER_BLOB` constant for this specification.
    fn bytes_per_blob() -> usize {
        Self::BytesPerBlob::to_usize()
    }

    /// Returns the `BYTES_PER_CELL` constant for this specification.
    fn bytes_per_cell() -> usize {
        Self::BytesPerCell::to_usize()
    }

    /// Returns the `KZG_COMMITMENT_INCLUSION_PROOF_DEPTH` preset for this specification.
    fn kzg_proof_inclusion_proof_depth() -> usize {
        Self::KzgCommitmentInclusionProofDepth::to_usize()
    }

    fn kzg_commitments_tree_depth() -> usize {
        // Depth of the subtree rooted at `blob_kzg_commitments` in the `BeaconBlockBody`
        // is equal to depth of the ssz List max size + 1 for the length mixin
        Self::max_blob_commitments_per_block()
            .next_power_of_two()
            .ilog2()
            .safe_add(1)
            .expect("The log of max_blob_commitments_per_block can not overflow") as usize
    }

    fn block_body_tree_depth() -> usize {
        Self::kzg_proof_inclusion_proof_depth()
            .safe_sub(Self::kzg_commitments_tree_depth())
            .expect("Preset values are not configurable and never result in non-positive block body depth")
    }

    /// Returns the `PENDING_DEPOSITS_LIMIT` constant for this specification.
    fn pending_deposits_limit() -> usize {
        Self::PendingDepositsLimit::to_usize()
    }

    /// Returns the `PENDING_PARTIAL_WITHDRAWALS_LIMIT` constant for this specification.
    fn pending_partial_withdrawals_limit() -> usize {
        Self::PendingPartialWithdrawalsLimit::to_usize()
    }

    /// Returns the `PENDING_CONSOLIDATIONS_LIMIT` constant for this specification.
    fn pending_consolidations_limit() -> usize {
        Self::PendingConsolidationsLimit::to_usize()
    }

    /// Returns the `BUILDER_PENDING_PAYMENTS_LIMIT` constant for this specification.
    fn builder_pending_payments_limit() -> usize {
        Self::BuilderPendingPaymentsLimit::to_usize()
    }

    /// Returns the `MAX_CONSOLIDATION_REQUESTS_PER_PAYLOAD` constant for this specification.
    fn max_consolidation_requests_per_payload() -> usize {
        Self::MaxConsolidationRequestsPerPayload::to_usize()
    }

    /// Returns the `MAX_DEPOSIT_REQUESTS_PER_PAYLOAD` constant for this specification.
    fn max_deposit_requests_per_payload() -> usize {
        Self::MaxDepositRequestsPerPayload::to_usize()
    }

    /// Returns the `MAX_ATTESTER_SLASHINGS_ELECTRA` constant for this specification.
    fn max_attester_slashings_electra() -> usize {
        Self::MaxAttesterSlashingsElectra::to_usize()
    }

    /// Returns the `MAX_ATTESTATIONS_ELECTRA` constant for this specification.
    fn max_attestations_electra() -> usize {
        Self::MaxAttestationsElectra::to_usize()
    }

    /// Returns the `MAX_WITHDRAWAL_REQUESTS_PER_PAYLOAD` constant for this specification.
    fn max_withdrawal_requests_per_payload() -> usize {
        Self::MaxWithdrawalRequestsPerPayload::to_usize()
    }

    /// Returns the `MAX_PENDING_DEPOSITS_PER_EPOCH` constant for this specification.
    fn max_pending_deposits_per_epoch() -> usize {
        Self::MaxPendingDepositsPerEpoch::to_usize()
    }

    fn kzg_commitments_inclusion_proof_depth() -> usize {
        Self::KzgCommitmentsInclusionProofDepth::to_usize()
    }

    fn cells_per_ext_blob() -> usize {
        Self::CellsPerExtBlob::to_usize()
    }

    fn number_of_columns() -> usize {
        Self::NumberOfColumns::to_usize()
    }

    fn proposer_lookahead_slots() -> usize {
        Self::ProposerLookaheadSlots::to_usize()
    }

    /// Returns the `PTCSize` constant for this specification.
    fn ptc_size() -> usize {
        Self::PTCSize::to_usize()
    }

    /// Returns the `PtcWindowLength` constant for this specification.
    fn ptc_window_length() -> usize {
        Self::PtcWindowLength::to_usize()
    }

    /// Returns the `MaxPayloadAttestations` constant for this specification.
    fn max_payload_attestations() -> usize {
        Self::MaxPayloadAttestations::to_usize()
    }

    /// Returns the `MaxBuildersPerWithdrawalsSweep` constant for this specification.
    fn max_builders_per_withdrawals_sweep() -> usize {
        Self::MaxBuildersPerWithdrawalsSweep::to_usize()
    }

    /// Returns the `MAX_BUILDER_DEPOSIT_REQUESTS_PER_PAYLOAD` constant for this specification.
    fn max_builder_deposit_requests_per_payload() -> usize {
        Self::MaxBuilderDepositRequestsPerPayload::to_usize()
    }

    /// Returns the `MAX_BUILDER_EXIT_REQUESTS_PER_PAYLOAD` constant for this specification.
    fn max_builder_exit_requests_per_payload() -> usize {
        Self::MaxBuilderExitRequestsPerPayload::to_usize()
    }

    /// Returns the `MAX_SIGNED_AGGREGATE_AND_PROOF_SIZE` constant for this specification.
    fn max_signed_aggregate_and_proof_size() -> usize;

    /// Returns the `MAX_ATTESTER_SLASHING_SIZE` constant for this specification.
    fn max_attester_slashing_size() -> usize;

    /// Returns the `MAX_SIGNED_EXECUTION_PAYLOAD_BID_SIZE` constant for this specification.
    fn max_signed_execution_payload_bid_size() -> usize;

    /// Returns the `MAX_SIGNED_EXECUTION_PAYLOAD_BID_SIZE_HEZE` constant for this specification.
    fn max_signed_execution_payload_bid_size_heze() -> usize;

    /// Returns the `MAX_COMMITTEES_PER_SLOT_PQ` constant for this specification.
    fn max_committees_per_slot_pq() -> usize {
        Self::MaxCommitteesPerSlotPq::to_usize()
    }

    /// Returns the `MAX_ATTESTATIONS_PQ` constant for this specification.
    fn max_attestations_pq() -> usize {
        Self::MaxAttestationsPq::to_usize()
    }

    /// Returns the `MAX_STARK_PROOF_SIZE` constant for this specification.
    fn max_stark_proof_size() -> usize {
        Self::MaxStarkProofSize::to_usize()
    }

    /// Returns the `MAX_VALIDATOR_PREREGISTRATION_REQUESTS_PER_PAYLOAD` constant for this
    /// specification.
    fn max_validator_preregistration_requests_per_payload() -> usize {
        Self::MaxValidatorPreregistrationRequestsPerPayload::to_usize()
    }

    /// Returns the `MAX_BUILDER_PREREGISTRATION_REQUESTS_PER_PAYLOAD` constant for this
    /// specification.
    fn max_builder_preregistration_requests_per_payload() -> usize {
        Self::MaxBuilderPreregistrationRequestsPerPayload::to_usize()
    }

    /// Returns the `MAX_VOLUNTARY_EXIT_REQUESTS_PER_PAYLOAD` constant for this specification.
    fn max_voluntary_exit_requests_per_payload() -> usize {
        Self::MaxVoluntaryExitRequestsPerPayload::to_usize()
    }

    /// Returns the length of the `aggregation_committee_window` for this specification.
    fn aggregation_committee_window_length() -> usize {
        Self::AggregationCommitteeWindowLength::to_usize()
    }

    /// Returns the `TOTAL_PROOF_CHUNKS` constant for this specification.
    fn total_proof_chunks() -> usize {
        Self::TotalProofChunks::to_usize()
    }

    /// Returns the `PROOF_CHUNK_INCLUSION_PROOF_DEPTH` constant for this specification.
    fn proof_chunk_inclusion_proof_depth() -> usize {
        Self::ProofChunkInclusionProofDepth::to_usize()
    }

    /// Returns the `MAX_PROOF_CHUNK_SIZE` constant for this specification.
    fn max_proof_chunk_size() -> usize {
        Self::MaxProofChunkSize::to_usize()
    }

    /// Returns the `MAX_SIGNED_AGGREGATE_AND_PROOF_SIZE_PQ` constant for this specification.
    fn max_signed_aggregate_and_proof_size_pq() -> usize;

    /// Returns the `MAX_SIGNED_AGGREGATE_HEADER_SIZE` constant for this specification: the bound
    /// of a `SignedAggregateAndProof`, less the proof and its offset, plus the root that commits
    /// to the chunks of the proof.
    fn max_signed_aggregate_header_size() -> usize {
        Self::max_signed_aggregate_and_proof_size_pq()
            .saturating_sub(Self::max_stark_proof_size())
            .saturating_sub(ssz::BYTES_PER_LENGTH_OFFSET)
            .saturating_add(32)
    }

    /// Returns the `MAX_ATTESTER_SLASHING_SIZE_PQ` constant for this specification.
    fn max_attester_slashing_size_pq() -> usize;

    /// Returns the `MAX_SIGNED_EXECUTION_PAYLOAD_BID_SIZE_PQ` constant for this specification.
    fn max_signed_execution_payload_bid_size_pq() -> usize;

    /// Returns the `MAX_SIGNED_INCLUSION_LIST_SIZE` constant for this specification.
    fn max_signed_inclusion_list_size() -> usize;

    /// Returns the `PAYLOAD_TIMELY_THRESHOLD` constant (PTC_SIZE / 2).
    fn payload_timely_threshold() -> usize {
        Self::PTCSize::to_usize() / 2
    }

    /// Returns the `DATA_AVAILABILITY_TIMELY_THRESHOLD` constant (PTC_SIZE / 2).
    fn data_availability_timely_threshold() -> usize {
        Self::PTCSize::to_usize() / 2
    }

    /// Returns the `INCLUSION_LIST_COMMITTEE_SIZE` constant for this specification.
    fn inclusion_list_committee_size() -> usize {
        Self::InclusionListCommitteeSize::to_usize()
    }
}

/// Macro to inherit some type values from another EthSpec.
#[macro_export]
macro_rules! params_from_eth_spec {
    ($spec_ty:ty { $($ty_name:ident),+ }) => {
        $(type $ty_name = <$spec_ty as EthSpec>::$ty_name;)+
    }
}

/// Ethereum Foundation specifications.
#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
#[derive(Clone, PartialEq, Eq, Debug, Default, Serialize, Deserialize)]
pub struct MainnetEthSpec;

impl EthSpec for MainnetEthSpec {
    type JustificationBitsLength = U4;
    type SubnetBitfieldLength = U64;
    type MaxValidatorsPerCommittee = U2048;
    type MaxCommitteesPerSlot = U64;
    type MaxValidatorsPerSlot = U131072;
    type GenesisEpoch = U0;
    type SlotsPerEpoch = U32;
    type EpochsPerEth1VotingPeriod = U64;
    type SlotsPerHistoricalRoot = U8192;
    type EpochsPerHistoricalVector = U65536;
    type EpochsPerSlashingsVector = U8192;
    type HistoricalRootsLimit = U16777216;
    type ValidatorRegistryLimit = U1099511627776;
    type BuilderPendingPaymentsLimit = U64; // 2 * SLOTS_PER_EPOCH = 2 * 32 = 64
    type MaxProposerSlashings = U16;
    type MaxAttesterSlashings = U2;
    type MaxAttestations = U128;
    type MaxDeposits = U16;
    type MaxVoluntaryExits = U16;
    type SyncCommitteeSize = U512;
    type SyncCommitteeSubnetCount = U4;
    type MaxBytesPerTransaction = U1073741824; // 1,073,741,824
    type MaxTransactionsPerPayload = U1048576; // 1,048,576
    type BytesPerLogsBloom = U256;
    type GasLimitDenominator = U1024;
    type MinGasLimit = U5000;
    type MaxExtraDataBytes = U32;
    type MaxBlobCommitmentsPerBlock = U4096;
    type BytesPerFieldElement = U32;
    type FieldElementsPerBlob = U4096;
    type FieldElementsPerCell = U64;
    type FieldElementsPerExtBlob = U8192;
    type BytesPerBlob = U131072;
    type BytesPerCell = U2048;
    type MaxCellsPerBlock = U33554432;
    type KzgCommitmentInclusionProofDepth = U17;
    type KzgCommitmentsInclusionProofDepth = U4; // inclusion of the whole list of commitments
    type CellsPerExtBlob = U128;
    type NumberOfColumns = U128;
    type ProposerLookaheadSlots = U64; // Derived from (MIN_SEED_LOOKAHEAD + 1) * SLOTS_PER_EPOCH
    type SyncSubcommitteeSize = U128; // 512 committee size / 4 sync committee subnet count
    type MaxPendingAttestations = U4096; // 128 max attestations * 32 slots per epoch
    type SlotsPerEth1VotingPeriod = U2048; // 64 epochs * 32 slots per epoch
    type MaxBlsToExecutionChanges = U16;
    type MaxWithdrawalsPerPayload = U16;
    type PendingDepositsLimit = U134217728;
    type PendingPartialWithdrawalsLimit = U134217728;
    type PendingConsolidationsLimit = U262144;
    type MaxConsolidationRequestsPerPayload = U2;
    type MaxDepositRequestsPerPayload = U8192;
    type MaxAttesterSlashingsElectra = U1;
    type MaxAttestationsElectra = U8;
    type MaxWithdrawalRequestsPerPayload = U16;
    type MaxPendingDepositsPerEpoch = U16;
    type PTCSize = U512;
    type PtcWindowLength = U96; // (2 + MIN_SEED_LOOKAHEAD) * SLOTS_PER_EPOCH
    type MaxPayloadAttestations = U4;
    type MaxBuildersPerWithdrawalsSweep = U16384;
    type MaxBuilderDepositRequestsPerPayload = U64;
    type MaxBuilderExitRequestsPerPayload = U16;
    type MaxCommitteesPerSlotPq = U16;
    type MaxAttestationsPq = U16;
    type MaxStarkProofSize = U1048576;
    type MaxValidatorPreregistrationRequestsPerPayload = U64;
    type MaxBuilderPreregistrationRequestsPerPayload = U4;
    type MaxVoluntaryExitRequestsPerPayload = U16;
    type AggregationCommitteeWindowLength = U96; // (2 + MIN_SEED_LOOKAHEAD) * SLOTS_PER_EPOCH
    type TotalProofChunks = U64;
    type ProofChunkInclusionProofDepth = U6;
    type MaxProofChunkSize = U16384;
    type InclusionListCommitteeSize = U16;

    fn default_spec() -> ChainSpec {
        ChainSpec::mainnet()
    }

    fn spec_name() -> EthSpecId {
        EthSpecId::Mainnet
    }

    fn max_signed_aggregate_and_proof_size() -> usize {
        16829
    }

    fn max_attester_slashing_size() -> usize {
        2097616
    }

    fn max_signed_execution_payload_bid_size() -> usize {
        196932
    }

    fn max_signed_execution_payload_bid_size_heze() -> usize {
        196934
    }

    fn max_signed_aggregate_and_proof_size_pq() -> usize {
        1055231
    }

    fn max_attester_slashing_size_pq() -> usize {
        2621720
    }

    fn max_signed_execution_payload_bid_size_pq() -> usize {
        199240
    }

    fn max_signed_inclusion_list_size() -> usize {
        41112
    }
}

/// Ethereum Foundation minimal spec, as defined in the eth2.0-specs repo.
#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
#[derive(Clone, PartialEq, Eq, Debug, Default, Serialize, Deserialize)]
pub struct MinimalEthSpec;

impl EthSpec for MinimalEthSpec {
    type MaxCommitteesPerSlot = U4;
    type MaxValidatorsPerSlot = U8192;
    type SlotsPerEpoch = U8;
    type EpochsPerEth1VotingPeriod = U4;
    type SlotsPerHistoricalRoot = U64;
    type EpochsPerHistoricalVector = U64;
    type EpochsPerSlashingsVector = U64;
    type SyncCommitteeSize = U32;
    type SyncSubcommitteeSize = U8; // 32 committee size / 4 sync committee subnet count
    type MaxPendingAttestations = U1024; // 128 max attestations * 8 slots per epoch
    type SlotsPerEth1VotingPeriod = U32; // 4 epochs * 8 slots per epoch
    type MaxWithdrawalsPerPayload = U4;
    type FieldElementsPerBlob = U4096;
    type BytesPerBlob = U131072;
    type MaxBlobCommitmentsPerBlock = U4096;
    type KzgCommitmentInclusionProofDepth = U17;
    type PendingPartialWithdrawalsLimit = U64;
    type PendingConsolidationsLimit = U64;
    type FieldElementsPerCell = U64;
    type FieldElementsPerExtBlob = U8192;
    type MaxCellsPerBlock = U33554432;
    type BytesPerCell = U2048;
    type KzgCommitmentsInclusionProofDepth = U4;
    type CellsPerExtBlob = U128;
    type NumberOfColumns = U128;
    type ProposerLookaheadSlots = U16; // Derived from (MIN_SEED_LOOKAHEAD + 1) * SLOTS_PER_EPOCH
    type BuilderPendingPaymentsLimit = U16; // 2 * SLOTS_PER_EPOCH = 2 * 8 = 16
    type PTCSize = U16;
    type PtcWindowLength = U24; // (2 + MIN_SEED_LOOKAHEAD) * SLOTS_PER_EPOCH
    type MaxBuildersPerWithdrawalsSweep = U16;
    type MaxCommitteesPerSlotPq = U4;
    type AggregationCommitteeWindowLength = U24; // (2 + MIN_SEED_LOOKAHEAD) * SLOTS_PER_EPOCH

    params_from_eth_spec!(MainnetEthSpec {
        JustificationBitsLength,
        SubnetBitfieldLength,
        SyncCommitteeSubnetCount,
        MaxValidatorsPerCommittee,
        GenesisEpoch,
        HistoricalRootsLimit,
        ValidatorRegistryLimit,
        MaxProposerSlashings,
        MaxAttesterSlashings,
        MaxAttestations,
        MaxDeposits,
        MaxVoluntaryExits,
        MaxBytesPerTransaction,
        MaxTransactionsPerPayload,
        BytesPerLogsBloom,
        GasLimitDenominator,
        MinGasLimit,
        MaxExtraDataBytes,
        MaxBlsToExecutionChanges,
        BytesPerFieldElement,
        PendingDepositsLimit,
        MaxPendingDepositsPerEpoch,
        MaxConsolidationRequestsPerPayload,
        MaxAttesterSlashingsElectra,
        MaxAttestationsElectra,
        MaxDepositRequestsPerPayload,
        MaxWithdrawalRequestsPerPayload,
        MaxPayloadAttestations,
        MaxBuilderDepositRequestsPerPayload,
        MaxBuilderExitRequestsPerPayload,
        MaxAttestationsPq,
        MaxStarkProofSize,
        MaxValidatorPreregistrationRequestsPerPayload,
        MaxBuilderPreregistrationRequestsPerPayload,
        MaxVoluntaryExitRequestsPerPayload,
        TotalProofChunks,
        ProofChunkInclusionProofDepth,
        MaxProofChunkSize,
        InclusionListCommitteeSize
    });

    fn default_spec() -> ChainSpec {
        ChainSpec::minimal()
    }

    fn spec_name() -> EthSpecId {
        EthSpecId::Minimal
    }

    fn max_signed_aggregate_and_proof_size() -> usize {
        1462
    }

    fn max_attester_slashing_size() -> usize {
        131536
    }

    fn max_signed_execution_payload_bid_size() -> usize {
        196932
    }

    fn max_signed_execution_payload_bid_size_heze() -> usize {
        196934
    }

    fn max_signed_aggregate_and_proof_size_pq() -> usize {
        1052158
    }

    fn max_attester_slashing_size_pq() -> usize {
        2228504
    }

    fn max_signed_execution_payload_bid_size_pq() -> usize {
        199240
    }

    fn max_signed_inclusion_list_size() -> usize {
        41112
    }
}

/// Gnosis Beacon Chain specifications.
#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
#[derive(Clone, PartialEq, Eq, Debug, Default, Serialize, Deserialize)]
pub struct GnosisEthSpec;

impl EthSpec for GnosisEthSpec {
    type JustificationBitsLength = U4;
    type SubnetBitfieldLength = U64;
    type MaxValidatorsPerCommittee = U2048;
    type MaxCommitteesPerSlot = U64;
    type MaxValidatorsPerSlot = U131072;
    type GenesisEpoch = U0;
    type SlotsPerEpoch = U16;
    type EpochsPerEth1VotingPeriod = U64;
    type SlotsPerHistoricalRoot = U8192;
    type EpochsPerHistoricalVector = U65536;
    type EpochsPerSlashingsVector = U8192;
    type HistoricalRootsLimit = U16777216;
    type ValidatorRegistryLimit = U1099511627776;
    type BuilderPendingPaymentsLimit = U32; // 2 * SLOTS_PER_EPOCH = 2 * 16 = 32
    type MaxProposerSlashings = U16;
    type MaxAttesterSlashings = U2;
    type MaxAttestations = U128;
    type MaxDeposits = U16;
    type MaxVoluntaryExits = U16;
    type SyncCommitteeSize = U512;
    type SyncCommitteeSubnetCount = U4;
    type MaxBytesPerTransaction = U1073741824; // 1,073,741,824
    type MaxTransactionsPerPayload = U1048576; // 1,048,576
    type BytesPerLogsBloom = U256;
    type GasLimitDenominator = U1024;
    type MinGasLimit = U5000;
    type MaxExtraDataBytes = U32;
    type SyncSubcommitteeSize = U128; // 512 committee size / 4 sync committee subnet count
    type MaxPendingAttestations = U2048; // 128 max attestations * 16 slots per epoch
    type SlotsPerEth1VotingPeriod = U1024; // 64 epochs * 16 slots per epoch
    type MaxBlsToExecutionChanges = U16;
    type MaxWithdrawalsPerPayload = U8;
    type MaxBlobCommitmentsPerBlock = U4096;
    type FieldElementsPerBlob = U4096;
    type BytesPerFieldElement = U32;
    type BytesPerBlob = U131072;
    type KzgCommitmentInclusionProofDepth = U17;
    type PendingDepositsLimit = U134217728;
    type PendingPartialWithdrawalsLimit = U134217728;
    type PendingConsolidationsLimit = U262144;
    type MaxConsolidationRequestsPerPayload = U2;
    type MaxDepositRequestsPerPayload = U8192;
    type MaxAttesterSlashingsElectra = U1;
    type MaxAttestationsElectra = U8;
    type MaxWithdrawalRequestsPerPayload = U16;
    type MaxPendingDepositsPerEpoch = U16;
    type FieldElementsPerCell = U64;
    type FieldElementsPerExtBlob = U8192;
    type MaxCellsPerBlock = U33554432;
    type BytesPerCell = U2048;
    type KzgCommitmentsInclusionProofDepth = U4;
    type CellsPerExtBlob = U128;
    type NumberOfColumns = U128;
    type ProposerLookaheadSlots = U32; // Derived from (MIN_SEED_LOOKAHEAD + 1) * SLOTS_PER_EPOCH
    type PTCSize = U512;
    type PtcWindowLength = U48; // (2 + MIN_SEED_LOOKAHEAD) * SLOTS_PER_EPOCH
    type MaxPayloadAttestations = U2;
    type MaxBuildersPerWithdrawalsSweep = U16384;
    type MaxBuilderDepositRequestsPerPayload = U64;
    type MaxBuilderExitRequestsPerPayload = U16;
    type MaxCommitteesPerSlotPq = U16;
    type MaxAttestationsPq = U16;
    type MaxStarkProofSize = U1048576;
    type MaxValidatorPreregistrationRequestsPerPayload = U64;
    type MaxBuilderPreregistrationRequestsPerPayload = U4;
    type MaxVoluntaryExitRequestsPerPayload = U16;
    type AggregationCommitteeWindowLength = U48; // (2 + MIN_SEED_LOOKAHEAD) * SLOTS_PER_EPOCH
    type TotalProofChunks = U64;
    type ProofChunkInclusionProofDepth = U6;
    type MaxProofChunkSize = U16384;
    type InclusionListCommitteeSize = U16;

    fn default_spec() -> ChainSpec {
        ChainSpec::gnosis()
    }

    fn spec_name() -> EthSpecId {
        EthSpecId::Gnosis
    }

    fn max_signed_aggregate_and_proof_size() -> usize {
        16829
    }

    fn max_attester_slashing_size() -> usize {
        2097616
    }

    fn max_signed_execution_payload_bid_size() -> usize {
        196932
    }

    fn max_signed_execution_payload_bid_size_heze() -> usize {
        196934
    }

    fn max_signed_aggregate_and_proof_size_pq() -> usize {
        1055231
    }

    fn max_attester_slashing_size_pq() -> usize {
        2621720
    }

    fn max_signed_execution_payload_bid_size_pq() -> usize {
        199240
    }

    fn max_signed_inclusion_list_size() -> usize {
        41112
    }
}

#[cfg(test)]
mod test {
    use crate::{EthSpec, GnosisEthSpec, MainnetEthSpec, MinimalEthSpec, Spec};
    use typenum::Unsigned;

    fn assert_valid_spec<E: EthSpec>() {
        let spec = E::default_spec();
        E::kzg_commitments_tree_depth();
        E::block_body_tree_depth();
        assert!(E::MaxValidatorsPerSlot::to_i32() >= E::MaxValidatorsPerCommittee::to_i32());
        assert_eq!(
            E::proposer_lookahead_slots(),
            (spec.min_seed_lookahead.as_usize() + 1) * E::slots_per_epoch() as usize
        );
        assert_eq!(
            E::ptc_window_length(),
            (spec.min_seed_lookahead.as_usize() + 2) * E::slots_per_epoch() as usize,
            "PtcWindowLength must equal (2 + MIN_SEED_LOOKAHEAD) * SLOTS_PER_EPOCH"
        );
        assert_eq!(
            E::aggregation_committee_window_length(),
            (spec.min_seed_lookahead.as_usize() + 2) * E::slots_per_epoch() as usize,
            "AggregationCommitteeWindowLength must equal (2 + MIN_SEED_LOOKAHEAD) * SLOTS_PER_EPOCH"
        );
        assert_eq!(
            E::max_proof_chunk_size(),
            E::max_stark_proof_size() / E::total_proof_chunks(),
            "MaxProofChunkSize must equal MAX_STARK_PROOF_SIZE // TOTAL_PROOF_CHUNKS"
        );
        assert_eq!(
            1 << E::proof_chunk_inclusion_proof_depth(),
            E::total_proof_chunks(),
            "ProofChunkInclusionProofDepth must equal log2(TOTAL_PROOF_CHUNKS)"
        );
    }

    #[test]
    fn mainnet_spec() {
        assert_valid_spec::<MainnetEthSpec>();
    }
    #[test]
    fn minimal_spec() {
        assert_valid_spec::<MinimalEthSpec>();
    }
    #[test]
    fn gnosis_spec() {
        assert_valid_spec::<GnosisEthSpec>();
    }

    /// Whichever preset was compiled in must be a valid one.
    #[test]
    fn compiled_spec() {
        assert_valid_spec::<Spec>();
    }
}
