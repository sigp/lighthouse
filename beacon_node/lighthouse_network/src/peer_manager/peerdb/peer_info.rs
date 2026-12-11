use super::client::Client;
use super::score::{PeerAction, Score, ScoreState};
use super::sync_status::SyncStatus;
use crate::discovery::Eth2Enr;
use crate::{rpc::MetaData, types::Subnet};
use PeerConnectionStatus::*;
use discv5::Enr;
use eth2::types::{PeerDirection, PeerState};
use libp2p::core::multiaddr::{Multiaddr, Protocol};
use serde::{
    Serialize,
    ser::{SerializeStruct, Serializer},
};
use smallvec::SmallVec;
use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use std::time::Instant;
use strum::AsRefStr;
use types::{DataColumnSubnetId, EthSpec, Slot};

/// Information about a given connected peer.
#[derive(Clone, Debug, Serialize)]
#[serde(bound = "E: EthSpec")]
pub struct PeerInfo<E: EthSpec> {
    /// The peers reputation
    pub(crate) score: Score,
    /// Client managing this peer
    client: Client,
    /// Connection status of this peer
    connection_status: PeerConnectionStatus,
    /// The known listening addresses of this peer. This is given by identify and can be arbitrary
    /// (including local IPs).
    listening_addresses: Vec<Multiaddr>,
    /// These are the multiaddrs we have physically seen and is what we use for banning/un-banning
    /// peers.
    seen_multiaddrs: HashSet<Multiaddr>,
    /// The current syncing state of the peer. The state may be determined after it's initial
    /// connection.
    sync_status: SyncStatus,
    /// The ENR subnet bitfield of the peer. This may be determined after it's initial
    /// connection.
    meta_data: Option<MetaData<E>>,
    /// Subnets the peer is subscribed to via gossipsub, along with the fork digests of the topics
    /// it is subscribed through. A peer is subscribed to the same subnet on several fork digests
    /// around fork boundaries.
    #[serde(serialize_with = "serialize_subnets")]
    subnets: HashMap<Subnet, SmallVec<[[u8; 4]; 2]>>,
    /// Subnets the peer is connected to, requesting partial messages.
    partial_message_subnets: HashSet<Subnet>,
    /// This is computed from either metadata or the ENR, and contains the subnets that the peer
    /// is *assigned* to custody, rather than *connected* to (different to `self.subnets`).
    /// Note: Another reason to keep this separate to `self.subnets` is an upcoming change to
    /// decouple custody requirements from the actual subnets, i.e. changing this to `custody_groups`.
    custody_subnets: HashSet<DataColumnSubnetId>,
    /// The time we would like to retain this peer. After this time, the peer is no longer
    /// necessary.
    #[serde(skip)]
    min_ttl: Option<Instant>,
    /// Is the peer a trusted peer.
    pub(crate) is_trusted: bool,
    /// Direction of the first connection of the last (or current) connected session with this peer.
    /// None if this peer was never connected.
    connection_direction: Option<ConnectionDirection>,
    /// The enr of the peer, if known.
    enr: Option<Enr>,
}

impl<E: EthSpec> Default for PeerInfo<E> {
    fn default() -> PeerInfo<E> {
        PeerInfo {
            score: Score::default(),
            client: Client::default(),
            connection_status: Default::default(),
            listening_addresses: Vec::new(),
            seen_multiaddrs: HashSet::new(),
            subnets: HashMap::new(),
            partial_message_subnets: HashSet::new(),
            custody_subnets: HashSet::new(),
            sync_status: SyncStatus::Unknown,
            meta_data: None,
            min_ttl: None,
            is_trusted: false,
            connection_direction: None,
            enr: None,
        }
    }
}

impl<E: EthSpec> PeerInfo<E> {
    /// Return a PeerInfo struct for a trusted peer.
    pub fn trusted_peer_info() -> Self {
        PeerInfo {
            score: Score::max_score(),
            is_trusted: true,
            ..Default::default()
        }
    }

    /// Returns if the peer is subscribed to a given `Subnet` from the metadata attnets/syncnets field.
    /// Also returns true if the peer is assigned to custody a given data column `Subnet` computed from the metadata `custody_group_count` field or ENR `cgc` field.
    pub fn on_subnet_metadata(&self, subnet: &Subnet) -> bool {
        if let Some(meta_data) = &self.meta_data {
            match subnet {
                Subnet::Attestation(id) => {
                    return meta_data.attnets().get(**id as usize).unwrap_or(false);
                }
                Subnet::SyncCommittee(id) => {
                    return meta_data
                        .syncnets()
                        .is_ok_and(|s| s.get(**id as usize).unwrap_or(false));
                }
                Subnet::DataColumn(subnet_id) => {
                    return self.is_assigned_to_custody_subnet(subnet_id);
                }
            }
        }
        false
    }

    /// Obtains the client of the peer.
    pub fn client(&self) -> &Client {
        &self.client
    }

    /// Returns the listening addresses of the Peer.
    pub fn listening_addresses(&self) -> &Vec<Multiaddr> {
        &self.listening_addresses
    }

    /// Returns the connection direction for the peer.
    pub fn connection_direction(&self) -> Option<&ConnectionDirection> {
        self.connection_direction.as_ref()
    }

    /// Returns true if this is an incoming ipv4 connection.
    pub fn is_incoming_ipv4_connection(&self) -> bool {
        self.seen_multiaddrs.iter().any(|multiaddr| {
            multiaddr
                .iter()
                .any(|protocol| matches!(protocol, libp2p::core::multiaddr::Protocol::Ip4(_)))
        })
    }

    /// Returns true if this is an incoming ipv6 connection.
    pub fn is_incoming_ipv6_connection(&self) -> bool {
        self.seen_multiaddrs.iter().any(|multiaddr| {
            multiaddr
                .iter()
                .any(|protocol| matches!(protocol, libp2p::core::multiaddr::Protocol::Ip6(_)))
        })
    }

    /// Returns the sync status of the peer.
    pub fn sync_status(&self) -> &SyncStatus {
        &self.sync_status
    }

    /// Returns the metadata for the peer if currently known.
    pub fn meta_data(&self) -> Option<&MetaData<E>> {
        self.meta_data.as_ref()
    }

    /// Returns whether the peer is a trusted peer or not.
    pub fn is_trusted(&self) -> bool {
        self.is_trusted
    }

    /// The time a peer is expected to be useful until for an attached validator. If this is set to
    /// None, the peer is not required for any upcoming duty.
    pub fn min_ttl(&self) -> Option<&Instant> {
        self.min_ttl.as_ref()
    }

    /// The ENR of the peer if it is known.
    pub fn enr(&self) -> Option<&Enr> {
        self.enr.as_ref()
    }

    /// An iterator over all the subnets this peer is subscribed to.
    pub fn subnets(&self) -> impl Iterator<Item = &Subnet> {
        self.subnets.keys()
    }

    /// Returns the long-lived subnets the peer claims through its metadata or ENR, whether or not
    /// it is subscribed to them. See `subscribed_long_lived_subnets` for the latter.
    pub fn long_lived_subnets(&self) -> Vec<Subnet> {
        let mut long_lived_subnets = Vec::new();
        // Check the meta_data
        if let Some(meta_data) = self.meta_data.as_ref() {
            for subnet in 0..=meta_data.attnets().highest_set_bit().unwrap_or(0) {
                if meta_data.attnets().get(subnet).unwrap_or(false) {
                    long_lived_subnets.push(Subnet::Attestation((subnet as u64).into()));
                }
            }

            if let Ok(syncnet) = meta_data.syncnets() {
                for subnet in 0..=syncnet.highest_set_bit().unwrap_or(0) {
                    if syncnet.get(subnet).unwrap_or(false) {
                        long_lived_subnets.push(Subnet::SyncCommittee((subnet as u64).into()));
                    }
                }
            }
        } else if let Some(enr) = self.enr.as_ref() {
            if let Ok(attnets) = enr.attestation_bitfield::<E>() {
                for subnet in 0..=attnets.highest_set_bit().unwrap_or(0) {
                    if attnets.get(subnet).unwrap_or(false) {
                        long_lived_subnets.push(Subnet::Attestation((subnet as u64).into()));
                    }
                }
            }

            if let Ok(syncnets) = enr.sync_committee_bitfield::<E>() {
                for subnet in 0..=syncnets.highest_set_bit().unwrap_or(0) {
                    if syncnets.get(subnet).unwrap_or(false) {
                        long_lived_subnets.push(Subnet::SyncCommittee((subnet as u64).into()));
                    }
                }
            }
        }

        long_lived_subnets.extend(
            self.custody_subnets
                .iter()
                .map(|&id| Subnet::DataColumn(id)),
        );

        long_lived_subnets
    }

    /// Returns the long-lived subnets the peer is actually subscribed to.
    ///
    /// Peers claim long-lived subnets through their metadata or ENR, but nothing forces them to
    /// subscribe to the corresponding gossipsub topics. This returns the claimed subnets that the
    /// peer is also subscribed to via gossipsub, which is what makes a peer useful on a subnet.
    /// Subnets a peer is subscribed to without claiming them are not included, as these
    /// subscriptions are short-lived.
    pub fn subscribed_long_lived_subnets(&self) -> Vec<Subnet> {
        let mut subnets = self.long_lived_subnets();
        subnets.retain(|subnet| self.on_subnet_gossipsub(subnet));
        subnets
    }

    /// Returns if the peer is subscribed to a given `Subnet` from the gossipsub subscriptions.
    pub fn on_subnet_gossipsub(&self, subnet: &Subnet) -> bool {
        self.subnets.contains_key(subnet)
    }

    /// Returns if the peer is assigned to a given `DataColumnSubnetId`.
    pub fn is_assigned_to_custody_subnet(&self, subnet: &DataColumnSubnetId) -> bool {
        self.custody_subnets.contains(subnet)
    }

    /// Returns an iterator on this peer's custody subnets
    pub fn custody_subnets_iter(&self) -> impl Iterator<Item = &DataColumnSubnetId> {
        self.custody_subnets.iter()
    }

    /// Returns true if the peer is subscribed to at least one of the long-lived subnets it claims.
    pub fn has_long_lived_subnet(&self) -> bool {
        self.long_lived_subnets()
            .iter()
            .any(|subnet| self.on_subnet_gossipsub(subnet))
    }

    /// Returns the seen addresses of the peer.
    pub fn seen_multiaddrs(&self) -> impl Iterator<Item = &Multiaddr> + '_ {
        self.seen_multiaddrs.iter()
    }

    /// Returns a list of seen IP addresses for the peer.
    pub fn seen_ip_addresses(&self) -> impl Iterator<Item = IpAddr> + '_ {
        self.seen_multiaddrs.iter().filter_map(|multiaddr| {
            multiaddr.iter().find_map(|protocol| {
                match protocol {
                    Protocol::Ip4(ip) => Some(ip.into()),
                    Protocol::Ip6(ip) => Some(ip.into()),
                    _ => None, // Only care for IP addresses
                }
            })
        })
    }

    /// Returns the connection status of the peer.
    pub fn connection_status(&self) -> &PeerConnectionStatus {
        &self.connection_status
    }

    /// Reports if this peer has some future validator duty in which case it is valuable to keep it.
    pub fn has_future_duty(&self) -> bool {
        self.min_ttl.is_some_and(|i| i >= Instant::now())
    }

    /// Returns score of the peer.
    pub fn score(&self) -> &Score {
        &self.score
    }

    /// Returns the state of the peer based on the score.
    pub(crate) fn score_state(&self) -> ScoreState {
        self.score.state()
    }

    /// Returns true if the gossipsub score is sufficient.
    pub fn is_good_gossipsub_peer(&self) -> bool {
        self.score.is_good_gossipsub_peer()
    }

    /* Peer connection status API */

    /// Checks if the status is connected.
    pub fn is_connected(&self) -> bool {
        matches!(
            self.connection_status,
            PeerConnectionStatus::Connected { .. }
        )
    }

    /// Checks if the peer is synced or advanced.
    pub fn is_synced_or_advanced(&self) -> bool {
        matches!(
            self.sync_status,
            SyncStatus::Synced { .. } | SyncStatus::Advanced { .. }
        )
    }

    /// Checks if the peer is synced or advanced, and has data available for the given slot.
    pub fn is_synced_or_advanced_with_available_slot(&self, slot: Slot) -> bool {
        match &self.sync_status {
            SyncStatus::Synced { info } | SyncStatus::Advanced { info } => info.has_slot(slot),
            SyncStatus::IrrelevantPeer | SyncStatus::Behind { .. } | SyncStatus::Unknown => false,
        }
    }

    /// Checks if the status is connected.
    pub fn is_dialing(&self) -> bool {
        matches!(self.connection_status, PeerConnectionStatus::Dialing { .. })
    }

    /// The peer is either connected or in the process of being dialed.
    pub fn is_connected_or_dialing(&self) -> bool {
        self.is_connected() || self.is_dialing()
    }

    /// Checks if the connection status is banned. This can lag behind the score state
    /// temporarily.
    pub fn is_banned(&self) -> bool {
        matches!(self.connection_status, PeerConnectionStatus::Banned { .. })
    }

    /// Checks if the peer's score is banned.
    pub fn score_is_banned(&self) -> bool {
        matches!(self.score.state(), ScoreState::Banned)
    }

    /// Checks if the status is disconnected.
    pub fn is_disconnected(&self) -> bool {
        matches!(self.connection_status, Disconnected { .. })
    }

    /// Checks if the peer is outbound-only
    pub fn is_outbound_only(&self) -> bool {
        matches!(self.connection_status, Connected {n_in, n_out, ..} if n_in == 0 && n_out > 0)
    }

    /// Returns the number of connections with this peer.
    pub fn connections(&self) -> (u8, u8) {
        match self.connection_status {
            Connected { n_in, n_out, .. } => (n_in, n_out),
            _ => (0, 0),
        }
    }

    /* Mutable Functions */

    /// Updates the sync status. Returns true if the status was changed.
    // VISIBILITY: Both the peer manager the network sync is able to update the sync state of a peer
    pub fn update_sync_status(&mut self, sync_status: SyncStatus) -> bool {
        self.sync_status.update(sync_status)
    }

    /// Sets the client of the peer.
    // VISIBILITY: The peer manager is able to set the client
    pub(in crate::peer_manager) fn set_client(&mut self, client: Client) {
        self.client = client
    }

    /// Replaces the current listening addresses with those specified, returning the current
    /// listening addresses.
    // VISIBILITY: The peer manager is able to set the listening addresses
    pub(in crate::peer_manager) fn set_listening_addresses(
        &mut self,
        listening_addresses: Vec<Multiaddr>,
    ) -> Vec<Multiaddr> {
        std::mem::replace(&mut self.listening_addresses, listening_addresses)
    }

    /// Sets an explicit value for the meta data.
    // VISIBILITY: The peer manager is able to adjust the meta_data
    pub(in crate::peer_manager) fn set_meta_data(&mut self, meta_data: MetaData<E>) {
        self.meta_data = Some(meta_data);
    }

    /// Sets the connection status of the peer.
    pub(super) fn set_connection_status(&mut self, connection_status: PeerConnectionStatus) {
        self.connection_status = connection_status
    }

    pub(in crate::peer_manager) fn set_custody_subnets(
        &mut self,
        custody_subnets: HashSet<DataColumnSubnetId>,
    ) {
        self.custody_subnets = custody_subnets
    }

    /// Sets the ENR of the peer if one is known.
    pub(super) fn set_enr(&mut self, enr: Enr) {
        self.enr = Some(enr)
    }

    /// Sets the time that the peer is expected to be needed until for an attached validator duty.
    pub(super) fn set_min_ttl(&mut self, min_ttl: Instant) {
        self.min_ttl = Some(min_ttl)
    }

    /// Adds a known subnet for the peer, subscribed to through the topic with the given fork
    /// digest.
    pub(super) fn insert_subnet(
        &mut self,
        subnet: Subnet,
        fork_digest: [u8; 4],
        supports_partials: bool,
    ) {
        let fork_digests = self.subnets.entry(subnet).or_default();
        if !fork_digests.contains(&fork_digest) {
            fork_digests.push(fork_digest);
        }
        if supports_partials {
            self.partial_message_subnets.insert(subnet);
        }
    }

    /// Removes the subscription to the topic of a subnet with the given fork digest from the peer.
    ///
    /// The peer remains on the subnet if it is still subscribed to it through another fork digest.
    pub(super) fn remove_subnet(&mut self, subnet: &Subnet, fork_digest: [u8; 4]) {
        if let Some(fork_digests) = self.subnets.get_mut(subnet) {
            fork_digests.retain(|digest| *digest != fork_digest);
            if fork_digests.is_empty() {
                self.subnets.remove(subnet);
                self.partial_message_subnets.remove(subnet);
            }
        }
    }

    /// Removes all subnets from the peer.
    pub(super) fn clear_subnets(&mut self) {
        self.subnets.clear();
        self.partial_message_subnets.clear()
    }

    /// Applies decay rates to a non-trusted peer's score.
    pub(super) fn score_update(&mut self) {
        if !self.is_trusted {
            self.score.update()
        }
    }

    /// Apply peer action to a non-trusted peer's score.
    // VISIBILITY: The peer manager is able to modify the score of a peer.
    pub(in crate::peer_manager) fn apply_peer_action_to_score(&mut self, peer_action: PeerAction) {
        if !self.is_trusted {
            self.score.apply_peer_action(peer_action)
        }
    }

    /// Updates the gossipsub score with a new score. Optionally ignore the gossipsub score.
    pub(super) fn update_gossipsub_score(&mut self, new_score: f64, ignore: bool) {
        self.score.update_gossipsub_score(new_score, ignore);
    }

    #[cfg(test)]
    /// Resets the peers score.
    pub fn reset_score(&mut self) {
        self.score.test_reset();
    }

    /// Modifies the status to Dialing
    /// Returns an error if the current state is unexpected.
    pub(super) fn set_dialing_peer(&mut self) -> Result<(), &'static str> {
        match &mut self.connection_status {
            Connected { .. } => return Err("Dialing connected peer"),
            Dialing { .. } => return Err("Dialing an already dialing peer"),
            Disconnecting { .. } => return Err("Dialing a disconnecting peer"),
            Disconnected { .. } | Banned { .. } | Unknown => {}
        }
        self.connection_status = Dialing {
            since: Instant::now(),
        };
        Ok(())
    }

    /// Modifies the status to Connected and increases the number of incoming
    /// connections by one
    pub(super) fn connect_incoming(&mut self, multiaddr: Multiaddr) {
        self.seen_multiaddrs.insert(multiaddr.clone());

        match &mut self.connection_status {
            Connected { n_in, .. } => *n_in += 1,
            Disconnected { .. }
            | Banned { .. }
            | Dialing { .. }
            | Disconnecting { .. }
            | Unknown => {
                self.connection_status = Connected {
                    n_in: 1,
                    n_out: 0,
                    multiaddr,
                };
                self.connection_direction = Some(ConnectionDirection::Incoming);
            }
        }
    }

    /// Modifies the status to Connected and increases the number of outgoing
    /// connections by one
    pub(super) fn connect_outgoing(&mut self, multiaddr: Multiaddr) {
        self.seen_multiaddrs.insert(multiaddr.clone());
        match &mut self.connection_status {
            Connected { n_out, .. } => *n_out += 1,
            Disconnected { .. }
            | Banned { .. }
            | Dialing { .. }
            | Disconnecting { .. }
            | Unknown => {
                self.connection_status = Connected {
                    n_in: 0,
                    n_out: 1,
                    multiaddr,
                };
                self.connection_direction = Some(ConnectionDirection::Outgoing);
            }
        }
    }

    #[cfg(test)]
    /// Add an f64 to a non-trusted peer's score abiding by the limits.
    pub fn add_to_score(&mut self, score: f64) {
        if !self.is_trusted {
            self.score.test_add(score)
        }
    }

    #[cfg(test)]
    pub fn set_gossipsub_score(&mut self, score: f64) {
        self.score.set_gossipsub_score(score);
    }
}

/// Serializes the subscribed subnets as a list, omitting the fork digests.
fn serialize_subnets<S: Serializer>(
    subnets: &HashMap<Subnet, SmallVec<[[u8; 4]; 2]>>,
    serializer: S,
) -> Result<S::Ok, S::Error> {
    serializer.collect_seq(subnets.keys())
}

/// Connection Direction of connection.
#[derive(Debug, Clone, Copy, Serialize, AsRefStr)]
#[strum(serialize_all = "snake_case")]
pub enum ConnectionDirection {
    /// The connection was established by a peer dialing us.
    Incoming,
    /// The connection was established by us dialing a peer.
    Outgoing,
}

impl From<ConnectionDirection> for PeerDirection {
    fn from(direction: ConnectionDirection) -> Self {
        match direction {
            ConnectionDirection::Incoming => PeerDirection::Inbound,
            ConnectionDirection::Outgoing => PeerDirection::Outbound,
        }
    }
}

/// Connection Status of the peer.
#[derive(Debug, Clone, Default)]
pub enum PeerConnectionStatus {
    /// The peer is connected.
    Connected {
        /// The multiaddr that we are connected via.
        multiaddr: Multiaddr,
        /// number of incoming connections.
        n_in: u8,
        /// number of outgoing connections.
        n_out: u8,
    },
    /// The peer is being disconnected.
    Disconnecting {
        // After the disconnection the peer will be considered banned.
        to_ban: bool,
    },
    /// The peer has disconnected.
    Disconnected {
        /// last time the peer was connected or discovered.
        since: Instant,
    },
    /// The peer has been banned and is disconnected.
    Banned {
        /// moment when the peer was banned.
        since: Instant,
    },
    /// We are currently dialing this peer.
    Dialing {
        /// time since we last communicated with the peer.
        since: Instant,
    },
    /// The connection status has not been specified.
    #[default]
    Unknown,
}

/// Serialization for http requests.
impl Serialize for PeerConnectionStatus {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut s = serializer.serialize_struct("connection_status", 6)?;
        match self {
            Connected {
                n_in,
                n_out,
                multiaddr,
            } => {
                s.serialize_field("multiaddr", multiaddr)?;
                s.serialize_field("status", "connected")?;
                s.serialize_field("connections_in", n_in)?;
                s.serialize_field("connections_out", n_out)?;
                s.serialize_field("last_seen", &0)?;
                s.end()
            }
            Disconnecting { .. } => {
                s.serialize_field("status", "disconnecting")?;
                s.serialize_field("connections_in", &0)?;
                s.serialize_field("connections_out", &0)?;
                s.serialize_field("last_seen", &0)?;
                s.end()
            }
            Disconnected { since } => {
                s.serialize_field("status", "disconnected")?;
                s.serialize_field("connections_in", &0)?;
                s.serialize_field("connections_out", &0)?;
                s.serialize_field("last_seen", &since.elapsed().as_secs())?;
                s.serialize_field("banned_ips", &Vec::<IpAddr>::new())?;
                s.end()
            }
            Banned { since } => {
                s.serialize_field("status", "banned")?;
                s.serialize_field("connections_in", &0)?;
                s.serialize_field("connections_out", &0)?;
                s.serialize_field("last_seen", &since.elapsed().as_secs())?;
                s.end()
            }
            Dialing { since } => {
                s.serialize_field("status", "dialing")?;
                s.serialize_field("connections_in", &0)?;
                s.serialize_field("connections_out", &0)?;
                s.serialize_field("last_seen", &since.elapsed().as_secs())?;
                s.end()
            }
            Unknown => {
                s.serialize_field("status", "unknown")?;
                s.serialize_field("connections_in", &0)?;
                s.serialize_field("connections_out", &0)?;
                s.serialize_field("last_seen", &0)?;
                s.end()
            }
        }
    }
}

impl From<PeerConnectionStatus> for PeerState {
    fn from(status: PeerConnectionStatus) -> Self {
        match status {
            Connected { .. } => PeerState::Connected,
            Dialing { .. } => PeerState::Connecting,
            Disconnecting { .. } => PeerState::Disconnecting,
            Disconnected { .. } | Banned { .. } | Unknown => PeerState::Disconnected,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rpc::MetaDataV3;
    use crate::types::Subnet;
    use types::{DataColumnSubnetId, Spec};

    type E = Spec;

    fn create_test_peer_info() -> PeerInfo<E> {
        PeerInfo::default()
    }

    #[test]
    fn test_has_long_lived_subnet_empty_custody_subnets() {
        let peer_info = create_test_peer_info();
        // peer has no custody subnets or subscribed to any subnets hence return false
        assert!(!peer_info.has_long_lived_subnet());
    }

    #[test]
    fn test_has_long_lived_subnet_empty_subnets_with_custody_subnets() {
        let mut peer_info = create_test_peer_info();
        peer_info.custody_subnets.insert(DataColumnSubnetId::new(1));
        peer_info.custody_subnets.insert(DataColumnSubnetId::new(2));
        // Peer has custody subnets but isn't subscribed to any hence return false
        assert!(!peer_info.has_long_lived_subnet());
    }

    #[test]
    fn test_has_long_lived_subnet_subscribed_to_custody_subnets() {
        let mut peer_info = create_test_peer_info();
        peer_info.custody_subnets.insert(DataColumnSubnetId::new(1));
        peer_info.custody_subnets.insert(DataColumnSubnetId::new(2));
        peer_info.custody_subnets.insert(DataColumnSubnetId::new(3));

        peer_info.insert_subnet(
            Subnet::DataColumn(DataColumnSubnetId::new(1)),
            [0; 4],
            false,
        );
        peer_info.insert_subnet(
            Subnet::DataColumn(DataColumnSubnetId::new(2)),
            [0; 4],
            false,
        );
        // Missing DataColumnSubnetId::new(3) - but peer is subscribed to some custody subnets
        // Peer is subscribed to any custody subnets - return true
        assert!(peer_info.has_long_lived_subnet());
    }

    #[test]
    fn test_long_lived_subnets_require_subscription_to_claimed_subnets() {
        let attestation_subnet = Subnet::Attestation(1.into());
        let sync_subnet = Subnet::SyncCommittee(2.into());
        let custody_subnet = Subnet::DataColumn(DataColumnSubnetId::new(3));

        let mut attnets = crate::types::EnrAttestationBitfield::<E>::new();
        attnets.set(1, true).unwrap();
        let mut syncnets = crate::types::EnrSyncCommitteeBitfield::<E>::new();
        syncnets.set(2, true).unwrap();

        let mut peer_info = create_test_peer_info();
        peer_info.set_meta_data(MetaData::V3(MetaDataV3 {
            seq_number: 0,
            attnets,
            syncnets,
            custody_group_count: 0,
        }));
        peer_info.custody_subnets.insert(DataColumnSubnetId::new(3));

        // The peer claims subnets of every kind, but is not subscribed to any of them.
        assert_eq!(peer_info.long_lived_subnets().len(), 3);
        assert!(peer_info.subscribed_long_lived_subnets().is_empty());
        assert!(!peer_info.has_long_lived_subnet());

        // Subscriptions to subnets the peer does not claim are short-lived.
        peer_info.insert_subnet(Subnet::Attestation(5.into()), [0; 4], false);
        peer_info.insert_subnet(Subnet::SyncCommittee(0.into()), [0; 4], false);
        assert!(peer_info.subscribed_long_lived_subnets().is_empty());
        assert!(!peer_info.has_long_lived_subnet());

        // Each claimed subnet counts once the peer is subscribed to it.
        for (subscribed, subnet) in [attestation_subnet, sync_subnet, custody_subnet]
            .into_iter()
            .enumerate()
        {
            peer_info.insert_subnet(subnet, [0; 4], false);
            let subscribed_subnets = peer_info.subscribed_long_lived_subnets();
            assert_eq!(subscribed_subnets.len(), subscribed + 1);
            assert!(subscribed_subnets.contains(&subnet));
            assert!(peer_info.has_long_lived_subnet());
        }
    }

    #[test]
    fn test_subnet_subscriptions_are_tracked_per_fork_digest() {
        let mut peer_info = create_test_peer_info();
        let subnet = Subnet::DataColumn(DataColumnSubnetId::new(1));
        let old_fork_digest = [0; 4];
        let new_fork_digest = [1; 4];

        // The peer subscribes to the topics of the next fork ahead of the fork.
        peer_info.insert_subnet(subnet, old_fork_digest, false);
        peer_info.insert_subnet(subnet, new_fork_digest, false);
        assert!(peer_info.on_subnet_gossipsub(&subnet));

        // Unsubscribing from the topic of the old fork must keep the peer on the subnet.
        peer_info.remove_subnet(&subnet, old_fork_digest);
        assert!(peer_info.on_subnet_gossipsub(&subnet));
        assert_eq!(peer_info.subnets().count(), 1);

        // Unsubscribing from a topic the peer is not subscribed to changes nothing.
        peer_info.remove_subnet(&subnet, old_fork_digest);
        assert!(peer_info.on_subnet_gossipsub(&subnet));

        peer_info.remove_subnet(&subnet, new_fork_digest);
        assert!(!peer_info.on_subnet_gossipsub(&subnet));
        assert_eq!(peer_info.subnets().count(), 0);
    }
}
