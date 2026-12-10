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
/// Constants of the PQ fork, and of the EIP-8483 registrations of Heze that it builds on.
pub mod pq {
    /// The size of a leanXMSS signature, which carries the index of the leaf it was made at.
    pub const XMSS_SIGNATURE_SIZE: usize = xmss::XMSS_SIGNATURE_BYTES_LEN;
    /// The leaves below this one are reserved for the messages that system contracts verify:
    /// the proof of possession of a registration at leaf 0, the voluntary exit at leaf 1 and
    /// the preregistration at leaf 2. No signature at a reserved leaf is accepted by the
    /// beacon chain.
    pub const XMSS_RESERVED_LEAVES: u64 = 1 << 15;

    /// The depth of the Merkle tree under a validator's VRF root, with one leaf for each slot.
    pub const VRF_TREE_DEPTH: usize = 31;
    pub const VRF_LEAF_DOMAIN: &[u8] = b"VRF_LEAF";
    pub const VRF_SECRET_DOMAIN: &[u8] = b"VRF_SECRET";

    /// A deposit for a new validator names this prefix followed by its XMSS public key. No
    /// compressed BLS public key starts with it.
    pub const XMSS_DEPOSIT_PREFIX: [u8; 16] = [0; 16];
    /// Validator PQ data that starts with this prefix names, in its remaining 48 bytes, the BLS
    /// public key of a validator to consolidate into at the upgrade.
    pub const PQ_CONSOLIDATION_PREFIX: [u8; 16] = [0; 16];

    // Execution layer triggered requests
    pub const VALIDATOR_PQ_REGISTRATION_REQUEST_TYPE: u8 = 0x05;
    pub const BUILDER_PQ_REGISTRATION_REQUEST_TYPE: u8 = 0x06;
    pub const VALIDATOR_PREREGISTRATION_REQUEST_TYPE: u8 = 0x07;
    pub const VOLUNTARY_EXIT_REQUEST_TYPE: u8 = 0x09;
}
