pub mod altair {
    pub const TIMELY_SOURCE_FLAG_INDEX: usize = 0;
    pub const TIMELY_TARGET_FLAG_INDEX: usize = 1;
    pub const TIMELY_HEAD_FLAG_INDEX: usize = 2;
    pub const TIMELY_SOURCE_WEIGHT: u64 = 14;
    pub const TIMELY_TARGET_WEIGHT: u64 = 26;
    pub const TIMELY_HEAD_WEIGHT: u64 = 14;
    pub const SYNC_REWARD_WEIGHT: u64 = 2;
    pub const PROPOSER_WEIGHT: u64 = 8;
    pub const WEIGHT_DENOMINATOR: u64 = 64;
    pub const SYNC_COMMITTEE_SUBNET_COUNT: u64 = 4;
    pub const TARGET_AGGREGATORS_PER_SYNC_SUBCOMMITTEE: u64 = 16;

    pub const PARTICIPATION_FLAG_WEIGHTS: [u64; NUM_FLAG_INDICES] = [
        TIMELY_SOURCE_WEIGHT,
        TIMELY_TARGET_WEIGHT,
        TIMELY_HEAD_WEIGHT,
    ];

    pub const NUM_FLAG_INDICES: usize = 3;
}
pub mod bellatrix {
    pub const BASIS_POINTS: u64 = 10_000;
}
pub mod deneb {
    pub use kzg::VERSIONED_HASH_VERSION_KZG;
}
pub mod gloas {
    pub const BUILDER_INDEX_SELF_BUILD: u64 = u64::MAX;
    pub const BUILDER_INDEX_FLAG: u64 = 1 << 40;

    /// Version for an execution payload builder.
    pub const PAYLOAD_BUILDER_VERSION: u8 = 0;

    // Fork choice constants
    pub type PayloadStatus = u8;
    pub const PAYLOAD_STATUS_EMPTY: PayloadStatus = 0;
    pub const PAYLOAD_STATUS_FULL: PayloadStatus = 1;
    pub const PAYLOAD_STATUS_PENDING: PayloadStatus = 2;

    pub const ATTESTATION_TIMELINESS_INDEX: usize = 0;
    pub const PTC_TIMELINESS_INDEX: usize = 1;
    pub const NUM_BLOCK_TIMELINESS_DEADLINES: usize = 2;
}

/// Post-quantum signature and VRF parameters of Izar.
pub mod pq {
    /// Reallocate the two sync committee reward points to source and head (EIP-8390).
    pub const PARTICIPATION_FLAG_WEIGHTS: [u64; super::altair::NUM_FLAG_INDICES] =
        [15, super::altair::TIMELY_TARGET_WEIGHT, 15];

    pub const XMSS_DEPOSIT_PREFIX: [u8; 8] = [0; 8];
    pub const XMSS_SIGNATURE_SIZE: usize = xmss::XMSS_SIGNATURE_BYTES_LEN;
    pub const XMSS_KEY_LEAVES: u64 = 1 << 32;
    pub const VRF_TREE_DEPTH: usize = 32;
    pub const VRF_LEAF_DOMAIN: &[u8] = b"VRF_LEAF";
}
