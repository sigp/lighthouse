use super::*;
use crate::rpc::{
    HandlerErr, RPC, RPCError, RPCReceived, RequestType, RpcErrorResponse, RpcResponse,
    RpcSuccessResponse,
    codec::{SSZSnappyInboundCodec, SSZSnappyOutboundCodec},
    methods::{MetadataRequest, OldBlocksByRangeRequest, OldBlocksByRangeRequestV2},
    outbound::OutboundRequestContainer,
    protocol::{Encoding, ProtocolId, RPCProtocol, SupportedProtocol},
};
use crate::service::utils::{build_transport, instrument_stream_transport};
use bytes::BytesMut;
use futures::{StreamExt, task::noop_waker_ref};
use libp2p::core::{OutboundUpgrade, muxing::StreamMuxerBox, upgrade};
use libp2p::identity::Keypair;
use libp2p::swarm::{Swarm, SwarmEvent};
use libp2p::{Multiaddr, SwarmBuilder, Transport, noise, tcp};
use std::{collections::VecDeque, marker::PhantomData, time::Duration};
use strum::IntoEnumIterator;
use tokio_util::codec::Encoder;
use types::{
    BeaconBlock, BeaconBlockBase, EmptyBlock, EthSpec, ForkContext, Hash256, MainnetEthSpec,
    SignedBeaconBlock, Slot,
};

fn rpc_io() -> RpcIo {
    RpcIo::new(Protocol::iter().map(|protocol| <&'static str>::from(protocol)))
}

#[test]
fn method_keys_are_the_closed_registry_and_versions_share_a_counter() {
    let mut actual: Vec<_> = Protocol::iter().map(<&'static str>::from).collect();
    actual.sort_unstable();
    assert_eq!(
        actual,
        [
            "beacon_blocks_by_head",
            "beacon_blocks_by_range",
            "beacon_blocks_by_root",
            "blob_sidecars_by_range",
            "blob_sidecars_by_root",
            "data_column_sidecars_by_range",
            "data_column_sidecars_by_root",
            "execution_payload_envelopes_by_range",
            "execution_payload_envelopes_by_root",
            "goodbye",
            "light_client_bootstrap",
            "light_client_finality_update",
            "light_client_optimistic_update",
            "light_client_updates_by_range",
            "metadata",
            "ping",
            "status",
        ]
    );
    let counters = rpc_io();
    for versions in [
        &[SupportedProtocol::StatusV1, SupportedProtocol::StatusV2][..],
        &[
            SupportedProtocol::BlocksByRangeV1,
            SupportedProtocol::BlocksByRangeV2,
        ],
        &[
            SupportedProtocol::BlocksByRootV1,
            SupportedProtocol::BlocksByRootV2,
        ],
        &[
            SupportedProtocol::MetaDataV1,
            SupportedProtocol::MetaDataV2,
            SupportedProtocol::MetaDataV3,
        ],
    ] {
        let first = CountingStream::new((), Some(&counters), versions[0].protocol());
        for version in versions {
            let selected = CountingStream::new((), Some(&counters), version.protocol());
            assert!(Arc::ptr_eq(
                first.bytes.as_ref().unwrap(),
                selected.bytes.as_ref().unwrap()
            ));
        }
    }
}

#[derive(Default)]
struct ScriptedIo {
    reads: VecDeque<Poll<io::Result<usize>>>,
    writes: VecDeque<Poll<io::Result<usize>>>,
    fail_flush: bool,
}

impl AsyncRead for ScriptedIo {
    fn poll_read(
        mut self: Pin<&mut Self>,
        _: &mut Context<'_>,
        buf: &mut [u8],
    ) -> Poll<io::Result<usize>> {
        let result = self.reads.pop_front().unwrap();
        if let Poll::Ready(Ok(bytes)) = result {
            buf[..bytes].fill(0xff);
        }
        result
    }

    fn poll_read_vectored(
        mut self: Pin<&mut Self>,
        _: &mut Context<'_>,
        _: &mut [IoSliceMut<'_>],
    ) -> Poll<io::Result<usize>> {
        self.reads.pop_front().unwrap()
    }
}

impl AsyncWrite for ScriptedIo {
    fn poll_write(
        mut self: Pin<&mut Self>,
        _: &mut Context<'_>,
        _: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.writes.pop_front().unwrap()
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        _: &mut Context<'_>,
        _: &[IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        self.writes.pop_front().unwrap()
    }

    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.fail_flush {
            Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()))
        } else {
            Poll::Ready(Ok(()))
        }
    }

    fn poll_close(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

#[test]
fn short_io_survives_later_errors_and_close() {
    let steps = || {
        [
            Poll::Pending,
            Poll::Ready(Ok(3)),
            Poll::Ready(Ok(5)),
            Poll::Ready(Err(io::ErrorKind::ConnectionReset.into())),
            Poll::Ready(Ok(0)),
        ]
    };
    let counters = rpc_io();
    let protocol = Protocol::Status;
    let mut stream = CountingStream::new(
        ScriptedIo {
            reads: steps().into(),
            writes: steps().into(),
            fail_flush: true,
        },
        Some(&counters),
        protocol,
    );
    let mut stream = Pin::new(&mut stream);
    let cx = &mut Context::from_waker(noop_waker_ref());
    let mut first = [0; 16];
    let mut second = [0; 16];
    let mut rx = [IoSliceMut::new(&mut first), IoSliceMut::new(&mut second)];
    let tx = [IoSlice::new(&[0; 16]), IoSlice::new(&[0; 16])];
    assert!(stream.as_mut().poll_read_vectored(cx, &mut rx).is_pending());
    assert!(stream.as_mut().poll_write_vectored(cx, &tx).is_pending());
    assert!(matches!(
        stream.as_mut().poll_read(cx, &mut [0; 16]),
        Poll::Ready(Ok(3))
    ));
    assert!(matches!(
        stream.as_mut().poll_write(cx, &[0; 16]),
        Poll::Ready(Ok(3))
    ));
    assert!(matches!(
        stream.as_mut().poll_read_vectored(cx, &mut rx),
        Poll::Ready(Ok(5))
    ));
    assert!(matches!(
        stream.as_mut().poll_write_vectored(cx, &tx),
        Poll::Ready(Ok(5))
    ));
    assert!(matches!(
        stream.as_mut().poll_read(cx, &mut [0; 16]),
        Poll::Ready(Err(_))
    ));
    assert!(matches!(
        stream.as_mut().poll_write(cx, &[0; 16]),
        Poll::Ready(Err(_))
    ));
    assert!(matches!(
        stream.as_mut().poll_read(cx, &mut [0; 16]),
        Poll::Ready(Ok(0))
    ));
    assert!(matches!(
        stream.as_mut().poll_write(cx, &[0; 16]),
        Poll::Ready(Ok(0))
    ));
    assert!(matches!(
        stream.as_mut().poll_flush(cx),
        Poll::Ready(Err(_))
    ));
    assert!(matches!(
        stream.as_mut().poll_close(cx),
        Poll::Ready(Ok(()))
    ));
    let bytes = counters.method(protocol as usize).unwrap();
    assert_eq!(bytes.get(Direction::Rx), 8);
    assert_eq!(bytes.get(Direction::Tx), 8);
}

type E = MainnetEthSpec;

fn fork_context() -> Arc<ForkContext> {
    Arc::new(ForkContext::new::<E>(
        Slot::new(0),
        Hash256::ZERO,
        &E::default_spec(),
    ))
}

#[tokio::test]
async fn upgrades_keep_a_transferred_prefix_when_rpc_fails() {
    use libp2p::core::InboundUpgrade;

    let counters = rpc_io();
    let fork_context = fork_context();
    let max_rpc_size = fork_context.spec.max_payload_size as usize;
    let metadata = OutboundRequestContainer {
        req: RequestType::<E>::MetaData(MetadataRequest::new_v1()),
        fork_context: fork_context.clone(),
        max_rpc_size,
        bandwidth: Some(counters.clone()),
    };
    assert!(
        metadata
            .upgrade_outbound(
                ScriptedIo::default(),
                ProtocolId::new(SupportedProtocol::MetaDataV1, Encoding::SSZSnappy)
            )
            .await
            .is_ok()
    );
    assert_eq!(
        counters
            .method(Protocol::MetaData as usize)
            .unwrap()
            .get(Direction::Tx),
        0
    );

    let request = OutboundRequestContainer {
        req: range_request(),
        fork_context: fork_context.clone(),
        max_rpc_size,
        bandwidth: Some(counters.clone()),
    };
    let protocol = ProtocolId::new(SupportedProtocol::BlocksByRangeV1, Encoding::SSZSnappy);
    assert!(
        request
            .upgrade_outbound(
                ScriptedIo {
                    writes: [
                        Poll::Ready(Ok(3)),
                        Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()))
                    ]
                    .into(),
                    ..ScriptedIo::default()
                },
                protocol.clone()
            )
            .await
            .is_err()
    );

    let inbound = RPCProtocol::<E> {
        fork_context,
        max_rpc_size,
        enable_light_client_server: false,
        bandwidth: Some(counters.clone()),
        phantom: PhantomData,
    };
    assert!(
        inbound
            .upgrade_inbound(
                ScriptedIo {
                    reads: [
                        Poll::Ready(Ok(1)),
                        Poll::Ready(Err(io::ErrorKind::ConnectionReset.into()))
                    ]
                    .into(),
                    ..ScriptedIo::default()
                },
                protocol
            )
            .await
            .is_err()
    );
    let bytes = counters.method(Protocol::BlocksByRange as usize).unwrap();
    assert_eq!(bytes.get(Direction::Rx), 1);
    assert_eq!(bytes.get(Direction::Tx), 3);
}

fn range_request() -> RequestType<E> {
    RequestType::BlocksByRange(OldBlocksByRangeRequest::V2(OldBlocksByRangeRequestV2 {
        start_slot: 0,
        count: 3,
        step: 1,
    }))
}

#[derive(Clone, Copy)]
enum Network {
    Yamux,
    Mplex,
    Quic,
}

fn swarm(
    network: Network,
    mplex_only: bool,
    stream: Arc<IoBytes>,
    rpc: RpcIo,
    fork_context: Arc<ForkContext>,
) -> Swarm<RPC<usize, E>> {
    let key = Keypair::generate_secp256k1();
    let transport = if mplex_only {
        tcp::tokio::Transport::new(tcp::Config::default())
            .upgrade(upgrade::Version::V1)
            .authenticate(noise::Config::new(&key).unwrap())
            .multiplex(libp2p_mplex::Config::new())
            .map(|(peer, muxer), _| (peer, StreamMuxerBox::new(muxer)))
            .boxed()
    } else {
        build_transport(
            key.clone(),
            matches!(network, Network::Quic),
            matches!(network, Network::Mplex),
        )
        .unwrap()
    };
    // Ordinary scrape metrics are disabled, as permitted by the telemetry selector.
    let transport = instrument_stream_transport(transport, stream);
    let mut behavior = RPC::new(fork_context, false, None, None, 0);
    behavior.set_bandwidth(rpc);
    SwarmBuilder::with_existing_identity(key)
        .with_tokio()
        .with_other_transport(|_| transport)
        .unwrap()
        .with_behaviour(|_| behavior)
        .unwrap()
        .with_swarm_config(|cfg| cfg.with_idle_connection_timeout(Duration::from_secs(10)))
        .build()
}

async fn check_transport(network: Network) {
    let sender_stream = Arc::new(IoBytes::default());
    let receiver_stream = Arc::new(IoBytes::default());
    let sender_rpc = rpc_io();
    let receiver_rpc = rpc_io();
    let fork_context = fork_context();
    let max_rpc_size = fork_context.spec.max_payload_size as usize;
    let mut sender = swarm(
        network,
        false,
        sender_stream.clone(),
        sender_rpc.clone(),
        fork_context.clone(),
    );
    let mut receiver = swarm(
        network,
        matches!(network, Network::Mplex),
        receiver_stream.clone(),
        receiver_rpc.clone(),
        fork_context.clone(),
    );
    let listen_addr: Multiaddr = if matches!(network, Network::Quic) {
        "/ip4/127.0.0.1/udp/0/quic-v1"
    } else {
        "/ip4/127.0.0.1/tcp/0"
    }
    .parse()
    .unwrap();
    receiver.listen_on(listen_addr).unwrap();
    let protocol = ProtocolId::new(SupportedProtocol::BlocksByRangeV2, Encoding::SSZSnappy);
    let negotiation_size = (b"/multistream/1.0.0\n".len() + 1 + protocol.as_ref().len() + 2) as u64;

    let request = range_request();
    let block = Arc::new(
        SignedBeaconBlock::from_block(
            BeaconBlock::Base(BeaconBlockBase::<E>::empty(&fork_context.spec)),
            bls::Signature::empty(),
        )
        .unwrap(),
    );
    let chunk = RpcResponse::Success(RpcSuccessResponse::BlocksByRange(block));
    let error = RpcResponse::Error(RpcErrorResponse::ServerError, "partial range".into());
    let mut encoded = BytesMut::new();
    SSZSnappyOutboundCodec::new(protocol.clone(), max_rpc_size, fork_context.clone())
        .encode(request.clone(), &mut encoded)
        .unwrap();
    let request_bytes = encoded.len() as u64;
    let mut codec = SSZSnappyInboundCodec::new(protocol, max_rpc_size, fork_context);
    codec.encode(chunk.clone(), &mut encoded).unwrap();
    let chunk_bytes = encoded.len() as u64;
    codec.encode(error.clone(), &mut encoded).unwrap();
    let response_bytes = 2 * chunk_bytes + encoded.len() as u64;

    let mut responses = 0;
    loop {
        tokio::select! {
            event = receiver.select_next_some() => match event {
                SwarmEvent::NewListenAddr { address, .. } => sender.dial(address).unwrap(),
                SwarmEvent::Behaviour(event) => {
                    if let Ok(RPCReceived::Request(id, RequestType::BlocksByRange(_))) = event.message {
                        let peer = receiver.behaviour_mut();
                        peer.send_response(id, chunk.clone()).unwrap();
                        peer.send_response(id, chunk.clone()).unwrap();
                        peer.send_response(id, error.clone()).unwrap();
                    }
                }
                _ => {}
            },
            event = sender.select_next_some() => match event {
                SwarmEvent::ConnectionEstablished { peer_id, .. } => {
                    sender.behaviour_mut().send_request(peer_id, 0, request.clone());
                }
                SwarmEvent::Behaviour(event) => match event.message {
                    Ok(RPCReceived::Response(0, RpcSuccessResponse::BlocksByRange(_))) => responses += 1,
                    Err(HandlerErr::Outbound { id: 0, error: RPCError::ErrorResponse(RpcErrorResponse::ServerError, _), .. }) => break,
                    other => panic!("unexpected RPC event: {other:?}"),
                },
                _ => {}
            },
        }
    }
    assert_eq!(responses, 2);
    let sender = sender_rpc.method(Protocol::BlocksByRange as usize).unwrap();
    let receiver = receiver_rpc
        .method(Protocol::BlocksByRange as usize)
        .unwrap();
    assert_eq!(sender.get(Direction::Rx), response_bytes);
    assert_eq!(sender.get(Direction::Tx), request_bytes);
    assert_eq!(receiver.get(Direction::Rx), request_bytes);
    assert_eq!(receiver.get(Direction::Tx), response_bytes);
    assert_eq!(
        sender_stream.get(Direction::Rx),
        response_bytes + negotiation_size
    );
    assert_eq!(
        sender_stream.get(Direction::Tx),
        request_bytes + negotiation_size
    );
    assert_eq!(
        receiver_stream.get(Direction::Rx),
        request_bytes + negotiation_size
    );
    assert_eq!(
        receiver_stream.get(Direction::Tx),
        response_bytes + negotiation_size
    );
}

#[tokio::test]
async fn counts_actual_tcp_yamux_bytes() {
    tokio::time::timeout(Duration::from_secs(10), check_transport(Network::Yamux))
        .await
        .unwrap();
}

#[tokio::test]
async fn counts_actual_tcp_mplex_bytes() {
    tokio::time::timeout(Duration::from_secs(10), check_transport(Network::Mplex))
        .await
        .unwrap();
}

#[tokio::test]
async fn counts_actual_quic_bytes() {
    tokio::time::timeout(Duration::from_secs(10), check_transport(Network::Quic))
        .await
        .unwrap();
}
