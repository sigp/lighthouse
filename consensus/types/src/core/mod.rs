pub mod consts;

mod application_domain;
mod chain_spec;
mod config_and_preset;
mod enr_fork_id;
mod eth_spec;
mod execution_block_hash;
mod graffiti;
mod list_ref;
mod non_zero_usize;
mod preset;
mod relative_epoch;
mod signing_data;
mod slot_data;
#[macro_use]
mod slot_epoch_macros;
mod slot_epoch;
mod spec;
#[cfg(feature = "sqlite")]
mod sqlite;

pub use application_domain::{APPLICATION_DOMAIN_BUILDER, ApplicationDomain};
pub use chain_spec::{
    BlobParameters, BlobSchedule, ChainSpec, Config, DEFAULT_GAS_LIMIT, Domain, EpochSchedule,
    GasLimitSchedule, GasLimitScheduleEntry,
};
pub use config_and_preset::{
    ConfigAndPreset, ConfigAndPresetDeneb, ConfigAndPresetElectra, ConfigAndPresetFulu,
    ConfigAndPresetGloas, ConfigAndPresetHeze, ConfigAndPresetPq, get_extra_fields,
};
pub use enr_fork_id::EnrForkId;
pub use eth_spec::{EthSpec, EthSpecId, GNOSIS, GnosisEthSpec, MainnetEthSpec, MinimalEthSpec};
pub use execution_block_hash::ExecutionBlockHash;
pub use graffiti::{GRAFFITI_BYTES_LEN, Graffiti, GraffitiString};
pub use list_ref::ListRef;
pub use non_zero_usize::new_non_zero_usize;
pub use preset::{
    AltairPreset, BasePreset, BellatrixPreset, CapellaPreset, DenebPreset, ElectraPreset,
    FuluPreset, GloasPreset, HezePreset, PqPreset,
};
pub use relative_epoch::{Error as RelativeEpochError, RelativeEpoch};
pub use signing_data::{SignedRoot, SigningData};
pub use slot_data::SlotData;
pub use slot_epoch::{Epoch, Slot};
pub use spec::Spec;

#[cfg(test)]
pub(crate) use chain_spec::{
    max_blobs_by_root_request_common, max_data_columns_by_root_request_common,
};

pub type Hash256 = alloy_primitives::B256;
/// A vector of 36 bytes (the spec's `Bytes36`), the size of the nodes of a VRF tree.
pub type Bytes36 = alloy_primitives::FixedBytes<36>;
pub type Uint256 = alloy_primitives::U256;
pub type Hash64 = alloy_primitives::B64;
pub type Address = alloy_primitives::Address;
pub type VersionedHash = Hash256;
pub type MerkleProof = Vec<Hash256>;

/// Extension trait for `Hash256` to allow us to implement additional methods on it.
pub trait Hash256Ext {
    fn short(&self) -> ShortenedHash<'_>;
}

impl Hash256Ext for Hash256 {
    fn short(&self) -> ShortenedHash<'_> {
        ShortenedHash(self)
    }
}

pub struct ShortenedHash<'a>(&'a Hash256);

impl<'a> std::fmt::Display for ShortenedHash<'a> {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        let hash: &[u8; 32] = self.0.as_ref();
        write!(
            f,
            // Format as hex, padded to 2 digits per byte.
            // This outputs a consistent "0x1234...abcd" format.
            "0x{:02x}{:02x}…{:02x}{:02x}",
            hash[0], hash[1], hash[30], hash[31]
        )
    }
}
