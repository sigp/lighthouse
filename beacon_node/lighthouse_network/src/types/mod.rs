mod globals;
mod partial;
mod pubsub;
mod subnet;
mod topics;
pub(crate) use topics::{BEACON_ATTESTATION_PREFIX, PAYLOAD_ATTESTATION};

use ssz_types::BitVector;
use types::EthSpec;

pub type EnrAttestationBitfield<E> = BitVector<<E as EthSpec>::SubnetBitfieldLength>;
pub type EnrSyncCommitteeBitfield<E> = BitVector<<E as EthSpec>::SyncCommitteeSubnetCount>;

pub type Enr = enr::Enr<enr::CombinedKey>;

pub use eth2::lighthouse::sync_state::{BackFillState, CustodyBackFillState, SyncState};
pub use globals::NetworkGlobals;
pub use partial::HeaderSentSet;
pub use partial::{OutgoingPartialColumnFulu, OutgoingPartialColumnGloas};
pub use pubsub::{PubsubMessage, PubsubPartialMessage, SnappyTransform, decode_partial};
pub use subnet::{Subnet, SubnetDiscovery};
pub use topics::{
    GossipEncoding, GossipKind, GossipTopic, TopicConfig, all_topics_at_fork,
    core_topics_to_subscribe, is_fork_non_core_topic, is_removed_in_izar, subnet_from_topic_hash,
};
