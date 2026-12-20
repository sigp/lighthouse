use crate::task_spawner::TaskSpawner;
use beacon_chain::{BeaconChain, BeaconChainTypes};
use eth2::types::EndpointVersion;
use lighthouse_network::PubsubMessage;
use lighthouse_network::rpc::methods::MetaData;
use network::{NetworkMessage, ValidatorSubscriptionMessage};
use parking_lot::RwLock;
use std::sync::Arc;
use tokio::sync::mpsc::{Sender, UnboundedSender};
use types::{ChainSpec, EthSpec, ForkName, Slot};
use warp::Rejection;
use warp::filters::BoxedFilter;

pub type ResponseFilter = BoxedFilter<(warp::reply::Response,)>;
pub type AnyVersionFilter = BoxedFilter<(EndpointVersion,)>;
pub type EthV1Filter = BoxedFilter<()>;
pub type ChainFilter<T> = BoxedFilter<(Arc<BeaconChain<T>>,)>;
pub type NotWhileSyncingFilter = BoxedFilter<(Result<(), Rejection>,)>;
pub type TaskSpawnerFilter<T> = BoxedFilter<(TaskSpawner<<T as BeaconChainTypes>::EthSpec>,)>;
pub type ValidatorSubscriptionTxFilter = BoxedFilter<(Sender<ValidatorSubscriptionMessage>,)>;
pub type NetworkTxFilter<T> =
    BoxedFilter<(UnboundedSender<NetworkMessage<<T as BeaconChainTypes>::EthSpec>>,)>;
pub type OptionalConsensusVersionHeaderFilter = BoxedFilter<(Option<ForkName>,)>;
pub type ConsensusVersionHeaderFilter = BoxedFilter<(ForkName,)>;

/// Rejects a request for `what` with a bad request if the Pq fork is active at `slot`.
///
/// Pq removes what only BLS can sign: aggregation, sync committees and the light client
/// protocol, and the voluntary exit and BLS to execution change operations.
pub fn reject_if_removed_in_pq<T: BeaconChainTypes>(
    chain: &BeaconChain<T>,
    slot: Slot,
    what: &str,
) -> Result<(), Rejection> {
    if chain
        .spec
        .fork_name_at_slot::<T::EthSpec>(slot)
        .pq_enabled()
    {
        return Err(warp_utils::reject::custom_bad_request(format!(
            "{what} are removed in the {} fork",
            ForkName::Pq
        )));
    }
    Ok(())
}

/// Rejects a request for `what` with a bad request if the Pq fork is active at the current
/// slot, see [`reject_if_removed_in_pq`].
pub fn reject_if_removed_in_pq_now<T: BeaconChainTypes>(
    chain: &BeaconChain<T>,
    what: &str,
) -> Result<(), Rejection> {
    match chain.slot() {
        Ok(slot) => reject_if_removed_in_pq(chain, slot, what),
        // The slot clock reads before genesis: there is no fork to speak of yet.
        Err(_) => Ok(()),
    }
}

/// Whether the Pq fork is active at the current slot. It is not before genesis, when the slot
/// clock does not read.
pub fn pq_enabled_now<T: BeaconChainTypes>(chain: &BeaconChain<T>) -> bool {
    chain.slot().is_ok_and(|slot| {
        chain
            .spec
            .fork_name_at_slot::<T::EthSpec>(slot)
            .pq_enabled()
    })
}

/// Rejects a request for `what` as not implemented if the Pq fork is active at the current slot.
///
/// The beacon chain does not verify the builder bids and the proposer preferences of the Pq
/// fork, which carry XMSS signatures. The node takes none of them, so that no message with a
/// BLS signature goes out on a topic of the Pq fork.
pub fn reject_if_not_implemented_in_pq_now<T: BeaconChainTypes>(
    chain: &BeaconChain<T>,
    what: &str,
) -> Result<(), Rejection> {
    if pq_enabled_now(chain) {
        return Err(warp_utils::reject::pq_not_implemented(format!(
            "{what} in the {} fork",
            ForkName::Pq
        )));
    }
    Ok(())
}

pub fn from_meta_data<E: EthSpec>(
    meta_data: &RwLock<MetaData<E>>,
    spec: &ChainSpec,
) -> eth2::types::MetaData {
    let meta_data = meta_data.read();
    let format_hex = |bytes: &[u8]| format!("0x{}", hex::encode(bytes));

    let seq_number = *meta_data.seq_number();
    let attnets = format_hex(&meta_data.attnets().clone().into_bytes());
    let syncnets = format_hex(
        &meta_data
            .syncnets()
            .cloned()
            .unwrap_or_default()
            .into_bytes(),
    );

    if spec.is_peer_das_scheduled() {
        eth2::types::MetaData::V3(eth2::types::MetaDataV3 {
            seq_number,
            attnets,
            syncnets,
            custody_group_count: meta_data.custody_group_count().cloned().unwrap_or_default(),
        })
    } else {
        eth2::types::MetaData::V2(eth2::types::MetaDataV2 {
            seq_number,
            attnets,
            syncnets,
        })
    }
}

/// Publish a message to the libp2p pubsub network.
pub fn publish_pubsub_message<E: EthSpec>(
    network_tx: &UnboundedSender<NetworkMessage<E>>,
    message: PubsubMessage<E>,
) -> Result<(), warp::Rejection> {
    publish_network_message(
        network_tx,
        NetworkMessage::Publish {
            messages: vec![message],
        },
    )
}

/// Publish a message to the libp2p pubsub network.
pub fn publish_pubsub_messages<E: EthSpec>(
    network_tx: &UnboundedSender<NetworkMessage<E>>,
    messages: Vec<PubsubMessage<E>>,
) -> Result<(), warp::Rejection> {
    publish_network_message(network_tx, NetworkMessage::Publish { messages })
}

/// Publish a message to the libp2p network.
pub fn publish_network_message<E: EthSpec>(
    network_tx: &UnboundedSender<NetworkMessage<E>>,
    message: NetworkMessage<E>,
) -> Result<(), warp::Rejection> {
    publish_network_message_with_root(network_tx, message, None, false)
}

/// Preserve the canonical root already computed by the block submission path.
pub(crate) fn publish_network_message_with_root<E: EthSpec>(
    network_tx: &UnboundedSender<NetworkMessage<E>>,
    message: NetworkMessage<E>,
    block_root: Option<types::Hash256>,
    locally_proposed: bool,
) -> Result<(), warp::Rejection> {
    let message = network::observe_api_publication(message, block_root, locally_proposed);
    network_tx.send(message).map_err(|mut e| {
        network::service::refuse_vote_publications(&mut e.0);
        warp_utils::reject::custom_server_error(format!(
            "unable to publish to network channel: {}",
            e
        ))
    })
}
