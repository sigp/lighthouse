use libp2p::gossipsub::{IdentTopic as Topic, TopicHash};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use strum::AsRefStr;
use typenum::Unsigned;
use types::{
    ChainSpec, EthSpec,
    attestation::SubnetId,
    data::{DataColumnSubnetId, all_data_column_sidecar_subnets_from_spec},
    fork::ForkName,
    sync_committee::SyncSubnetId,
};

use crate::{NetworkConfig, Subnet};

/// The gossipsub topic names.
// These constants form a topic name of the form /TOPIC_PREFIX/TOPIC/ENCODING_POSTFIX
// For example /eth2/beacon_block/ssz
pub const TOPIC_PREFIX: &str = "eth2";
pub const SSZ_SNAPPY_ENCODING_POSTFIX: &str = "ssz_snappy";
pub const BEACON_BLOCK_TOPIC: &str = "beacon_block";
pub const BEACON_AGGREGATE_AND_PROOF_TOPIC: &str = "beacon_aggregate_and_proof";
pub const BEACON_ATTESTATION_PREFIX: &str = "beacon_attestation_";
pub const DATA_COLUMN_SIDECAR_PREFIX: &str = "data_column_sidecar_";
pub const VOLUNTARY_EXIT_TOPIC: &str = "voluntary_exit";
pub const PROPOSER_SLASHING_TOPIC: &str = "proposer_slashing";
pub const ATTESTER_SLASHING_TOPIC: &str = "attester_slashing";
pub const SIGNED_CONTRIBUTION_AND_PROOF_TOPIC: &str = "sync_committee_contribution_and_proof";
pub const SYNC_COMMITTEE_PREFIX_TOPIC: &str = "sync_committee_";
pub const BLS_TO_EXECUTION_CHANGE_TOPIC: &str = "bls_to_execution_change";
pub const EXECUTION_PAYLOAD: &str = "execution_payload";
pub const EXECUTION_PAYLOAD_BID: &str = "execution_payload_bid";
pub const PAYLOAD_ATTESTATION: &str = "payload_attestation_message";
pub const PROPOSER_PREFERENCES: &str = "proposer_preferences";
pub const EXECUTION_PROOF: &str = "execution_proof";
pub const LIGHT_CLIENT_FINALITY_UPDATE: &str = "light_client_finality_update";
pub const LIGHT_CLIENT_OPTIMISTIC_UPDATE: &str = "light_client_optimistic_update";

#[derive(Debug)]
pub struct TopicConfig {
    pub enable_light_client_server: bool,
    pub enable_execution_proof: bool,
    pub subscribe_all_subnets: bool,
    pub sampling_subnets: HashSet<DataColumnSubnetId>,
}

/// Returns all the topics the node should subscribe at `fork_name`
pub fn core_topics_to_subscribe<E: EthSpec>(
    fork_name: ForkName,
    opts: &TopicConfig,
    spec: &ChainSpec,
) -> Vec<GossipKind> {
    let mut topics = vec![
        GossipKind::BeaconBlock,
        GossipKind::BeaconAggregateAndProof,
        GossipKind::VoluntaryExit,
        GossipKind::ProposerSlashing,
        GossipKind::AttesterSlashing,
    ];

    // [Modified in Izar] The attestation subnets are those of the fork: one from Izar on.
    if opts.subscribe_all_subnets {
        for i in 0..spec.attestation_subnet_count_at_fork(fork_name) {
            topics.push(GossipKind::Attestation(i.into()));
        }
    }

    if fork_name.altair_enabled() {
        topics.push(GossipKind::SignedContributionAndProof);

        if opts.subscribe_all_subnets {
            for i in 0..E::SyncCommitteeSubnetCount::to_u64() {
                topics.push(GossipKind::SyncCommitteeMessage(i.into()));
            }
        }

        if opts.enable_light_client_server {
            topics.push(GossipKind::LightClientFinalityUpdate);
            topics.push(GossipKind::LightClientOptimisticUpdate);
        }
    }

    if fork_name.capella_enabled() {
        topics.push(GossipKind::BlsToExecutionChange);
    }

    if fork_name.fulu_enabled() {
        for subnet in &opts.sampling_subnets {
            topics.push(GossipKind::DataColumnSidecar(*subnet));
        }
    }

    if fork_name.gloas_enabled() {
        topics.push(GossipKind::ExecutionPayload);
        topics.push(GossipKind::ExecutionPayloadBid);
        topics.push(GossipKind::PayloadAttestation);
        topics.push(GossipKind::ProposerPreferences);
        if opts.enable_execution_proof {
            topics.push(GossipKind::ExecutionProof);
        }
    }

    // [Modified in Izar] The topics of the messages that only BLS can sign are removed.
    if fork_name.izar_enabled() {
        topics.retain(|kind| !is_removed_in_izar(kind));
    }

    topics
}

/// Whether the topic of `kind` is removed in Izar: there is no aggregation, voluntary exits are
/// execution requests, and sync committees, the light client protocol and `BLSToExecutionChange`
/// are removed.
pub fn is_removed_in_izar(kind: &GossipKind) -> bool {
    match kind {
        GossipKind::BeaconAggregateAndProof
        | GossipKind::VoluntaryExit
        | GossipKind::SignedContributionAndProof
        | GossipKind::SyncCommitteeMessage(_)
        | GossipKind::BlsToExecutionChange
        | GossipKind::LightClientFinalityUpdate
        | GossipKind::LightClientOptimisticUpdate => true,
        GossipKind::BeaconBlock
        | GossipKind::DataColumnSidecar(_)
        | GossipKind::Attestation(_)
        | GossipKind::ProposerSlashing
        | GossipKind::AttesterSlashing
        | GossipKind::ExecutionPayload
        | GossipKind::PayloadAttestation
        | GossipKind::ExecutionPayloadBid
        | GossipKind::ProposerPreferences
        | GossipKind::ExecutionProof => false,
    }
}

/// Returns true if a given non-core `GossipTopic` MAY be subscribe at this fork.
///
/// For example: the `Attestation` topic is not subscribed as a core topic if
/// subscribe_all_subnets = false` but we may subscribe to it outside of a fork
/// boundary if the node is an aggregator.
pub fn is_fork_non_core_topic(topic: &GossipTopic, fork_name: ForkName) -> bool {
    match topic.kind() {
        // Node may be aggregator of attestation and sync_committee_message topics for all known
        // forks before Izar. From Izar on there are no sync committees.
        GossipKind::Attestation(_) => true,
        GossipKind::SyncCommitteeMessage(_) => !fork_name.izar_enabled(),
        // All these topics are core-only
        GossipKind::BeaconBlock
        | GossipKind::BeaconAggregateAndProof
        | GossipKind::DataColumnSidecar(_)
        | GossipKind::VoluntaryExit
        | GossipKind::ProposerSlashing
        | GossipKind::AttesterSlashing
        | GossipKind::SignedContributionAndProof
        | GossipKind::BlsToExecutionChange
        | GossipKind::ExecutionPayload
        | GossipKind::ExecutionPayloadBid
        | GossipKind::PayloadAttestation
        | GossipKind::ProposerPreferences
        | GossipKind::ExecutionProof
        | GossipKind::LightClientFinalityUpdate
        | GossipKind::LightClientOptimisticUpdate => false,
    }
}

pub fn all_topics_at_fork<E: EthSpec>(fork: ForkName, spec: &ChainSpec) -> Vec<GossipKind> {
    // Compute the worst case of all forks
    let sampling_subnets = HashSet::from_iter(all_data_column_sidecar_subnets_from_spec(spec));
    let opts = TopicConfig {
        enable_light_client_server: true,
        enable_execution_proof: true,
        subscribe_all_subnets: true,
        sampling_subnets,
    };
    core_topics_to_subscribe::<E>(fork, &opts, spec)
}

/// A gossipsub topic which encapsulates the type of messages that should be sent and received over
/// the pubsub protocol and the way the messages should be encoded.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq, Hash)]
pub struct GossipTopic {
    /// The encoding of the topic.
    encoding: GossipEncoding,
    /// The fork digest of the topic,
    pub fork_digest: [u8; 4],
    /// The kind of topic.
    kind: GossipKind,
}

/// Enum that brings these topics into the rust type system.
// NOTE: There is intentionally no unknown type here. We only allow known gossipsub topics.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq, Hash, AsRefStr)]
#[strum(serialize_all = "snake_case")]
pub enum GossipKind {
    /// Topic for publishing beacon blocks.
    BeaconBlock,
    /// Topic for publishing aggregate attestations and proofs.
    BeaconAggregateAndProof,
    /// Topic for publishing DataColumnSidecars.
    DataColumnSidecar(DataColumnSubnetId),
    /// Topic for publishing raw attestations on a particular subnet.
    #[strum(serialize = "beacon_attestation")]
    Attestation(SubnetId),
    /// Topic for publishing voluntary exits.
    VoluntaryExit,
    /// Topic for publishing block proposer slashings.
    ProposerSlashing,
    /// Topic for publishing attester slashings.
    AttesterSlashing,
    /// Topic for publishing partially aggregated sync committee signatures.
    SignedContributionAndProof,
    /// Topic for publishing unaggregated sync committee signatures on a particular subnet.
    #[strum(serialize = "sync_committee")]
    SyncCommitteeMessage(SyncSubnetId),
    /// Topic for validator messages which change their withdrawal address.
    BlsToExecutionChange,
    /// Topic for signed execution payload envelopes.
    ExecutionPayload,
    /// Topic for payload attestation messages.
    PayloadAttestation,
    /// Topic for signed execution payload bids.
    ExecutionPayloadBid,
    /// Topic for signed proposer preferences.
    ProposerPreferences,
    /// Topic for EIP-8025 execution proofs.
    ExecutionProof,
    /// Topic for publishing finality updates for light clients.
    LightClientFinalityUpdate,
    /// Topic for publishing optimistic updates for light clients.
    LightClientOptimisticUpdate,
}

impl GossipKind {
    pub fn use_partial_messages(&self, config: &NetworkConfig) -> bool {
        match self {
            GossipKind::DataColumnSidecar(_) => config.enable_partial_columns,
            _ => false,
        }
    }
}

impl std::fmt::Display for GossipKind {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            GossipKind::Attestation(subnet_id) => write!(f, "beacon_attestation_{}", **subnet_id),
            GossipKind::SyncCommitteeMessage(subnet_id) => {
                write!(f, "sync_committee_{}", **subnet_id)
            }
            GossipKind::DataColumnSidecar(column_subnet_id) => {
                write!(f, "{}{}", DATA_COLUMN_SIDECAR_PREFIX, **column_subnet_id)
            }
            x => f.write_str(x.as_ref()),
        }
    }
}

/// The known encoding types for gossipsub messages.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq, Hash, Default)]
pub enum GossipEncoding {
    /// Messages are encoded with SSZSnappy.
    #[default]
    SSZSnappy,
}

impl GossipTopic {
    pub fn new(kind: GossipKind, encoding: GossipEncoding, fork_digest: [u8; 4]) -> Self {
        GossipTopic {
            encoding,
            fork_digest,
            kind,
        }
    }

    /// Returns the encoding type for the gossipsub topic.
    pub fn encoding(&self) -> &GossipEncoding {
        &self.encoding
    }

    /// Returns a mutable reference to the fork digest of the gossipsub topic.
    pub fn digest(&mut self) -> &mut [u8; 4] {
        &mut self.fork_digest
    }

    /// Returns the kind of message expected on the gossipsub topic.
    pub fn kind(&self) -> &GossipKind {
        &self.kind
    }

    pub fn decode(topic: &str) -> Result<Self, String> {
        let topic_parts: Vec<&str> = topic.split('/').collect();
        if topic_parts.len() == 5 && topic_parts[1] == TOPIC_PREFIX {
            let digest_bytes = hex::decode(topic_parts[2])
                .map_err(|e| format!("Could not decode fork_digest hex: {}", e))?;

            if digest_bytes.len() != 4 {
                return Err(format!(
                    "Invalid gossipsub fork digest size: {}",
                    digest_bytes.len()
                ));
            }

            let mut fork_digest = [0; 4];
            fork_digest.copy_from_slice(&digest_bytes);

            let encoding = match topic_parts[4] {
                SSZ_SNAPPY_ENCODING_POSTFIX => GossipEncoding::SSZSnappy,
                _ => return Err(format!("Unknown encoding: {}", topic)),
            };
            let kind = match topic_parts[3] {
                BEACON_BLOCK_TOPIC => GossipKind::BeaconBlock,
                BEACON_AGGREGATE_AND_PROOF_TOPIC => GossipKind::BeaconAggregateAndProof,
                SIGNED_CONTRIBUTION_AND_PROOF_TOPIC => GossipKind::SignedContributionAndProof,
                VOLUNTARY_EXIT_TOPIC => GossipKind::VoluntaryExit,
                PROPOSER_SLASHING_TOPIC => GossipKind::ProposerSlashing,
                ATTESTER_SLASHING_TOPIC => GossipKind::AttesterSlashing,
                BLS_TO_EXECUTION_CHANGE_TOPIC => GossipKind::BlsToExecutionChange,
                EXECUTION_PAYLOAD => GossipKind::ExecutionPayload,
                EXECUTION_PAYLOAD_BID => GossipKind::ExecutionPayloadBid,
                PAYLOAD_ATTESTATION => GossipKind::PayloadAttestation,
                PROPOSER_PREFERENCES => GossipKind::ProposerPreferences,
                EXECUTION_PROOF => GossipKind::ExecutionProof,
                LIGHT_CLIENT_FINALITY_UPDATE => GossipKind::LightClientFinalityUpdate,
                LIGHT_CLIENT_OPTIMISTIC_UPDATE => GossipKind::LightClientOptimisticUpdate,
                topic => match subnet_topic_index(topic) {
                    Some(kind) => kind,
                    None => return Err(format!("Unknown topic: {}", topic)),
                },
            };

            return Ok(GossipTopic {
                encoding,
                fork_digest,
                kind,
            });
        }

        Err(format!("Unknown topic: {}", topic))
    }

    pub fn subnet_id(&self) -> Option<Subnet> {
        match self.kind() {
            GossipKind::Attestation(subnet_id) => Some(Subnet::Attestation(*subnet_id)),
            GossipKind::SyncCommitteeMessage(subnet_id) => Some(Subnet::SyncCommittee(*subnet_id)),
            GossipKind::DataColumnSidecar(subnet_id) => Some(Subnet::DataColumn(*subnet_id)),
            _ => None,
        }
    }
}

impl From<GossipTopic> for Topic {
    fn from(topic: GossipTopic) -> Topic {
        Topic::new(topic)
    }
}

impl From<GossipTopic> for String {
    fn from(topic: GossipTopic) -> String {
        // Use the `Display` implementation below.
        topic.to_string()
    }
}

impl std::fmt::Display for GossipTopic {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let encoding = match self.encoding {
            GossipEncoding::SSZSnappy => SSZ_SNAPPY_ENCODING_POSTFIX,
        };

        let kind = match self.kind {
            GossipKind::BeaconBlock => BEACON_BLOCK_TOPIC.into(),
            GossipKind::BeaconAggregateAndProof => BEACON_AGGREGATE_AND_PROOF_TOPIC.into(),
            GossipKind::VoluntaryExit => VOLUNTARY_EXIT_TOPIC.into(),
            GossipKind::ProposerSlashing => PROPOSER_SLASHING_TOPIC.into(),
            GossipKind::AttesterSlashing => ATTESTER_SLASHING_TOPIC.into(),
            GossipKind::Attestation(index) => format!("{}{}", BEACON_ATTESTATION_PREFIX, *index,),
            GossipKind::SignedContributionAndProof => SIGNED_CONTRIBUTION_AND_PROOF_TOPIC.into(),
            GossipKind::SyncCommitteeMessage(index) => {
                format!("{}{}", SYNC_COMMITTEE_PREFIX_TOPIC, *index)
            }
            GossipKind::DataColumnSidecar(column_subnet_id) => {
                format!("{}{}", DATA_COLUMN_SIDECAR_PREFIX, *column_subnet_id)
            }
            GossipKind::BlsToExecutionChange => BLS_TO_EXECUTION_CHANGE_TOPIC.into(),
            GossipKind::ExecutionPayload => EXECUTION_PAYLOAD.into(),
            GossipKind::PayloadAttestation => PAYLOAD_ATTESTATION.into(),
            GossipKind::ExecutionPayloadBid => EXECUTION_PAYLOAD_BID.into(),
            GossipKind::ProposerPreferences => PROPOSER_PREFERENCES.into(),
            GossipKind::ExecutionProof => EXECUTION_PROOF.into(),
            GossipKind::LightClientFinalityUpdate => LIGHT_CLIENT_FINALITY_UPDATE.into(),
            GossipKind::LightClientOptimisticUpdate => LIGHT_CLIENT_OPTIMISTIC_UPDATE.into(),
        };
        write!(
            f,
            "/{}/{}/{}/{}",
            TOPIC_PREFIX,
            hex::encode(self.fork_digest),
            kind,
            encoding
        )
    }
}

impl From<Subnet> for GossipKind {
    fn from(subnet_id: Subnet) -> Self {
        match subnet_id {
            Subnet::Attestation(s) => GossipKind::Attestation(s),
            Subnet::SyncCommittee(s) => GossipKind::SyncCommitteeMessage(s),
            Subnet::DataColumn(s) => GossipKind::DataColumnSidecar(s),
        }
    }
}

// helper functions

/// Get subnet id from an attestation subnet topic hash.
pub fn subnet_from_topic_hash(topic_hash: &TopicHash) -> Option<Subnet> {
    GossipTopic::decode(topic_hash.as_str()).ok()?.subnet_id()
}

// Determines if the topic name is of an indexed topic.
fn subnet_topic_index(topic: &str) -> Option<GossipKind> {
    if let Some(index) = topic.strip_prefix(BEACON_ATTESTATION_PREFIX) {
        return Some(GossipKind::Attestation(SubnetId::new(
            index.parse::<u64>().ok()?,
        )));
    } else if let Some(index) = topic.strip_prefix(SYNC_COMMITTEE_PREFIX_TOPIC) {
        return Some(GossipKind::SyncCommitteeMessage(SyncSubnetId::new(
            index.parse::<u64>().ok()?,
        )));
    } else if let Some(index) = topic.strip_prefix(DATA_COLUMN_SIDECAR_PREFIX) {
        return Some(GossipKind::DataColumnSidecar(DataColumnSubnetId::new(
            index.parse::<u64>().ok()?,
        )));
    }
    None
}

#[cfg(test)]
mod tests {
    use super::GossipKind::*;
    use super::*;
    use types::{Epoch, Spec as E};

    const GOOD_FORK_DIGEST: &str = "e1925f3b";
    const BAD_PREFIX: &str = "tezos";
    const BAD_FORK_DIGEST: &str = "e1925f3b4b";
    const BAD_ENCODING: &str = "rlp";
    const BAD_KIND: &str = "blocks";

    fn topics() -> Vec<String> {
        let mut topics = Vec::new();
        let fork_digest: [u8; 4] = [1, 2, 3, 4];
        for encoding in [GossipEncoding::SSZSnappy].iter() {
            for kind in [
                BeaconBlock,
                BeaconAggregateAndProof,
                SignedContributionAndProof,
                Attestation(SubnetId::new(42)),
                SyncCommitteeMessage(SyncSubnetId::new(42)),
                VoluntaryExit,
                ProposerSlashing,
                AttesterSlashing,
            ]
            .iter()
            {
                topics.push(GossipTopic::new(kind.clone(), encoding.clone(), fork_digest).into());
            }
        }
        topics
    }

    fn create_topic(prefix: &str, fork_digest: &str, kind: &str, encoding: &str) -> String {
        format!("/{}/{}/{}/{}", prefix, fork_digest, kind, encoding)
    }

    #[test]
    fn test_decode() {
        for topic in topics().iter() {
            assert!(GossipTopic::decode(topic.as_str()).is_ok());
        }
    }

    #[test]
    fn test_decode_malicious() {
        let bad_prefix_str = create_topic(
            BAD_PREFIX,
            GOOD_FORK_DIGEST,
            BEACON_BLOCK_TOPIC,
            SSZ_SNAPPY_ENCODING_POSTFIX,
        );
        assert!(GossipTopic::decode(bad_prefix_str.as_str()).is_err());

        let bad_digest_str = create_topic(
            TOPIC_PREFIX,
            BAD_FORK_DIGEST,
            BEACON_BLOCK_TOPIC,
            SSZ_SNAPPY_ENCODING_POSTFIX,
        );
        assert!(GossipTopic::decode(bad_digest_str.as_str()).is_err());

        let bad_kind_str = create_topic(
            TOPIC_PREFIX,
            GOOD_FORK_DIGEST,
            BAD_KIND,
            SSZ_SNAPPY_ENCODING_POSTFIX,
        );
        assert!(GossipTopic::decode(bad_kind_str.as_str()).is_err());

        let bad_encoding_str = create_topic(
            TOPIC_PREFIX,
            GOOD_FORK_DIGEST,
            BEACON_BLOCK_TOPIC,
            BAD_ENCODING,
        );
        assert!(GossipTopic::decode(bad_encoding_str.as_str()).is_err());

        // Extra parts
        assert!(
            GossipTopic::decode("/eth2/e1925f3b/beacon_block/ssz_snappy/yolo").is_err(),
            "should have exactly 5 parts"
        );
        // Empty string
        assert!(GossipTopic::decode("").is_err());
        // Empty parts
        assert!(GossipTopic::decode("////").is_err());
    }

    #[test]
    fn test_subnet_from_topic_hash() {
        let topic_hash = TopicHash::from_raw("/eth2/e1925f3b/beacon_block/ssz_snappy");
        assert!(subnet_from_topic_hash(&topic_hash).is_none());

        let topic_hash = TopicHash::from_raw("/eth2/e1925f3b/beacon_attestation_42/ssz_snappy");
        assert_eq!(
            subnet_from_topic_hash(&topic_hash),
            Some(Subnet::Attestation(SubnetId::new(42)))
        );

        let topic_hash = TopicHash::from_raw("/eth2/e1925f3b/sync_committee_42/ssz_snappy");
        assert_eq!(
            subnet_from_topic_hash(&topic_hash),
            Some(Subnet::SyncCommittee(SyncSubnetId::new(42)))
        );
    }

    #[test]
    fn test_as_str_ref() {
        assert_eq!("beacon_block", BeaconBlock.as_ref());
        assert_eq!(
            "beacon_aggregate_and_proof",
            BeaconAggregateAndProof.as_ref()
        );
        assert_eq!(
            "beacon_attestation",
            Attestation(SubnetId::new(42)).as_ref()
        );

        assert_eq!(
            "sync_committee",
            SyncCommitteeMessage(SyncSubnetId::new(42)).as_ref()
        );
        assert_eq!("voluntary_exit", VoluntaryExit.as_ref());
        assert_eq!("proposer_slashing", ProposerSlashing.as_ref());
        assert_eq!("attester_slashing", AttesterSlashing.as_ref());
    }

    fn get_spec() -> ChainSpec {
        let mut spec = E::default_spec();
        spec.altair_fork_epoch = Some(Epoch::new(1));
        spec.bellatrix_fork_epoch = Some(Epoch::new(2));
        spec.capella_fork_epoch = Some(Epoch::new(3));
        spec.deneb_fork_epoch = Some(Epoch::new(4));
        spec.electra_fork_epoch = Some(Epoch::new(5));
        spec.fulu_fork_epoch = Some(Epoch::new(6));
        spec
    }

    fn get_sampling_subnets() -> HashSet<DataColumnSubnetId> {
        HashSet::new()
    }

    fn get_topic_config(sampling_subnets: &HashSet<DataColumnSubnetId>) -> TopicConfig {
        TopicConfig {
            enable_light_client_server: false,
            enable_execution_proof: false,
            subscribe_all_subnets: false,
            sampling_subnets: sampling_subnets.clone(),
        }
    }

    #[test]
    fn base_topics_are_always_active() {
        let spec = get_spec();
        let s = get_sampling_subnets();
        let topic_config = get_topic_config(&s);
        for fork in ForkName::list_all() {
            assert!(
                core_topics_to_subscribe::<E>(fork, &topic_config, &spec,)
                    .contains(&GossipKind::BeaconBlock)
            );
        }
    }

    #[test]
    fn izar_removes_the_topics_of_bls_only_messages() {
        let spec = get_spec();
        let s = HashSet::from_iter([1, 2].map(DataColumnSubnetId::new));
        let mut topic_config = get_topic_config(&s);
        topic_config.enable_light_client_server = true;
        topic_config.subscribe_all_subnets = true;
        let topics = core_topics_to_subscribe::<E>(ForkName::Izar, &topic_config, &spec);

        for removed in [
            GossipKind::BeaconAggregateAndProof,
            GossipKind::VoluntaryExit,
            GossipKind::SignedContributionAndProof,
            GossipKind::SyncCommitteeMessage(0.into()),
            GossipKind::BlsToExecutionChange,
            GossipKind::LightClientFinalityUpdate,
            GossipKind::LightClientOptimisticUpdate,
        ] {
            assert!(!topics.contains(&removed), "Should not contain {removed:?}");
            assert!(is_removed_in_izar(&removed));
        }
        for kept in [
            GossipKind::BeaconBlock,
            GossipKind::ProposerSlashing,
            GossipKind::AttesterSlashing,
            GossipKind::Attestation(0.into()),
            GossipKind::DataColumnSidecar(1.into()),
            GossipKind::ExecutionPayload,
            GossipKind::ExecutionPayloadBid,
            GossipKind::PayloadAttestation,
            GossipKind::ProposerPreferences,
        ] {
            assert!(topics.contains(&kept), "Should contain {kept:?}");
            assert!(!is_removed_in_izar(&kept));
        }

        // There is one attestation subnet from Izar on.
        assert_eq!(spec.attestation_subnet_count_at_fork(ForkName::Izar), 1);
        assert_eq!(
            topics
                .iter()
                .filter(|kind| matches!(kind, GossipKind::Attestation(_)))
                .count(),
            1
        );
        assert_eq!(
            core_topics_to_subscribe::<E>(ForkName::Heze, &topic_config, &spec)
                .iter()
                .filter(|kind| matches!(kind, GossipKind::Attestation(_)))
                .count() as u64,
            spec.attestation_subnet_count
        );

        // A sync committee subnet is not subscribed to outside of the core topics either.
        let sync_topic = GossipTopic::new(
            GossipKind::SyncCommitteeMessage(0.into()),
            GossipEncoding::SSZSnappy,
            [0; 4],
        );
        assert!(is_fork_non_core_topic(&sync_topic, ForkName::Heze));
        assert!(!is_fork_non_core_topic(&sync_topic, ForkName::Izar));
    }

    #[test]
    fn columns_are_subscribed_in_peerdas() {
        let spec = get_spec();
        let s = HashSet::from_iter([0.into()]);
        let topic_config = get_topic_config(&s);
        assert!(
            core_topics_to_subscribe::<E>(ForkName::Fulu, &topic_config, &spec)
                .contains(&GossipKind::DataColumnSidecar(0.into()))
        );
    }

    #[test]
    fn test_core_topics_to_subscribe() {
        let spec = get_spec();
        let s = HashSet::from_iter([1, 2].map(DataColumnSubnetId::new));
        let mut topic_config = get_topic_config(&s);
        topic_config.enable_light_client_server = true;
        // The last fork before Izar, which removes several of these topics.
        let latest_fork = ForkName::Heze;
        let topics = core_topics_to_subscribe::<E>(latest_fork, &topic_config, &spec);

        let mut expected_topics = vec![
            GossipKind::BeaconBlock,
            GossipKind::BeaconAggregateAndProof,
            GossipKind::VoluntaryExit,
            GossipKind::ProposerSlashing,
            GossipKind::AttesterSlashing,
            GossipKind::SignedContributionAndProof,
            GossipKind::LightClientFinalityUpdate,
            GossipKind::LightClientOptimisticUpdate,
            GossipKind::BlsToExecutionChange,
        ];
        for subnet in s {
            expected_topics.push(GossipKind::DataColumnSidecar(subnet));
        }
        // Need to check all the topics exist in an order independent manner
        for expected_topic in expected_topics {
            assert!(
                topics.contains(&expected_topic),
                "Should contain {:?}",
                expected_topic
            );
        }
    }
}
