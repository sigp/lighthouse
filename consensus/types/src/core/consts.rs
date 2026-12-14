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
    /// The number of leaves of a leanXMSS key that signs at every leaf.
    pub const XMSS_KEY_LEAVES: u64 = 1 << 32;

    // Incentivization weights. Sync committees are removed, so their weight moves to the
    // source and head flags; the weights sum to `WEIGHT_DENOMINATOR`.
    pub const TIMELY_SOURCE_WEIGHT: u64 = 15;
    pub const TIMELY_TARGET_WEIGHT: u64 = 26;
    pub const TIMELY_HEAD_WEIGHT: u64 = 15;
    pub const SYNC_REWARD_WEIGHT: u64 = 0;
    pub const PARTICIPATION_FLAG_WEIGHTS: [u64; super::altair::NUM_FLAG_INDICES] = [
        TIMELY_SOURCE_WEIGHT,
        TIMELY_TARGET_WEIGHT,
        TIMELY_HEAD_WEIGHT,
    ];

    /// The depth of the Merkle tree under a validator's VRF root, with one leaf for each slot.
    pub const VRF_TREE_DEPTH: usize = 32;
    pub const VRF_LEAF_DOMAIN: &[u8] = b"VRF_LEAF";
    pub const VRF_SECRET_DOMAIN: &[u8] = b"VRF_SECRET";
    /// The number of VRF secrets derived from one SHAKE256 output stream.
    pub const VRF_SECRET_BATCH_SIZE: u64 = 1 << 10;

    /// A deposit or request names an XMSS public key by this prefix followed by the key. No
    /// compressed BLS public key starts with it.
    pub const XMSS_DEPOSIT_PREFIX: [u8; 12] = [0; 12];
    /// Appended to a BLS public key to derive the XMSS public key of a validator or builder
    /// that has none.
    pub const LEGACY_XMSS_PUBKEY_DOMAIN: u8 = 0x00;
    /// Appended to a BLS public key to derive the VRF root of a validator that has none.
    pub const LEGACY_VRF_ROOT_DOMAIN: u8 = 0x01;
    /// Appended to a BLS public key and withdrawal credentials to derive the XMSS public key of
    /// the validator that a deposit naming the BLS public key is for.
    pub const LEGACY_DEPOSIT_PUBKEY_DOMAIN: u8 = 0x02;
    /// Validator PQ data that starts with this prefix names, in its remaining 48 bytes, the BLS
    /// public key of a validator to consolidate into at the upgrade.
    pub const PQ_CONSOLIDATION_PREFIX: [u8; 24] = [0; 24];

    // Execution layer triggered requests
    pub const VALIDATOR_PQ_REGISTRATION_REQUEST_TYPE: u8 = 0x05;
    pub const BUILDER_PQ_REGISTRATION_REQUEST_TYPE: u8 = 0x06;
    pub const VALIDATOR_PREREGISTRATION_REQUEST_TYPE: u8 = 0x07;
    pub const BUILDER_PREREGISTRATION_REQUEST_TYPE: u8 = 0x08;
    pub const VOLUNTARY_EXIT_REQUEST_TYPE: u8 = 0x09;
}
