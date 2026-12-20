use std::time::Duration;

use futures::{StreamExt, channel::oneshot};
use libp2p_core::{
    Endpoint, Transport,
    transport::{DialOpts, ListenerId, PortUse},
};
use libp2p_quic as quic;

#[tokio::test]
async fn close_implies_flush() {
    let (alice, bob) = connected_peers().await;

    libp2p_muxer_test_harness::close_implies_flush(alice, bob).await;
}

#[tokio::test]
async fn read_after_close() {
    let (alice, bob) = connected_peers().await;

    libp2p_muxer_test_harness::read_after_close(alice, bob).await;
}

async fn connected_peers() -> (quic::Connection, quic::Connection) {
    let mut dialer = new_transport().boxed();
    let mut listener = new_transport().boxed();

    listener
        .listen_on(
            ListenerId::next(),
            "/ip4/127.0.0.1/udp/0/quic-v1".parse().unwrap(),
        )
        .unwrap();
    let listen_address = listener.next().await.unwrap().into_new_address().unwrap();

    let (dialer_conn_sender, dialer_conn_receiver) = oneshot::channel();
    let (listener_conn_sender, listener_conn_receiver) = oneshot::channel();

    tokio::spawn(async move {
        let (upgrade, _) = listener.next().await.unwrap().into_incoming().unwrap();

        tokio::spawn(async move {
            let (_, connection) = upgrade.await.unwrap();

            let _ = listener_conn_sender.send(connection);
        });

        loop {
            listener.next().await;
        }
    });
    let dial_fut = dialer
        .dial(
            listen_address,
            DialOpts {
                role: Endpoint::Dialer,
                port_use: PortUse::Reuse,
            },
        )
        .unwrap();
    tokio::spawn(async move {
        let connection = dial_fut.await.unwrap().1;

        let _ = dialer_conn_sender.send(connection);
    });

    tokio::spawn(async move {
        loop {
            dialer.next().await;
        }
    });

    futures::future::try_join(dialer_conn_receiver, listener_conn_receiver)
        .await
        .unwrap()
}

fn new_transport() -> quic::tokio::Transport {
    let keypair = libp2p_identity::Keypair::generate_ed25519();
    let mut config = quic::Config::new(&keypair);
    config.handshake_timeout = Duration::from_secs(1);

    quic::tokio::Transport::new(config)
}

#[tokio::test]
async fn first_copy_acknowledges_open_stream_after_flush() {
    use std::{pin::Pin, task::Poll};

    use futures::{AsyncReadExt, AsyncWrite, AsyncWriteExt, future::poll_fn};
    use libp2p_core::muxing::{StreamMuxerBox, StreamMuxerExt};
    use libp2p_write_ack as write_ack;

    let (alice, bob) = connected_peers().await;
    let rtt = alice.rtt_observer();
    let mut alice = StreamMuxerBox::new(alice);
    assert!(rtt.is_alive());
    assert!(rtt.rtt().is_some());
    let mut bob = StreamMuxerBox::new(bob);
    let mut outbound = poll_fn(|cx| alice.poll_outbound_unpin(cx)).await.unwrap();

    // The entire fixture fits in the local transport buffer. Poll write, flush and the marker
    // together so the QUIC driver's task cannot process an ACK between these operations.
    let block = vec![42; 1_100_000];
    let completion = poll_fn(|cx| {
        let written = Pin::new(&mut outbound).poll_write(cx, &block);
        assert!(matches!(written, Poll::Ready(Ok(n)) if n == block.len()));
        let (flushed, completion) = write_ack::capture(|| Pin::new(&mut outbound).poll_flush(cx));
        assert!(matches!(flushed, Poll::Ready(Ok(()))));
        let mut completion = completion.expect("boxed QUIC substream supplied a marker");
        assert!(completion.as_mut().poll(cx).is_pending());
        Poll::Ready(completion)
    })
    .await;

    // The marker resolves without FIN or any reads by the remote application.
    tokio::time::timeout(Duration::from_secs(4), completion)
        .await
        .expect("acknowledgement deadline")
        .expect("transport successfully acknowledged the full copy");
    let mut inbound = poll_fn(|cx| bob.poll_inbound_unpin(cx)).await.unwrap();
    let mut received = vec![0; block.len()];
    inbound.read_exact(&mut received).await.unwrap();
    assert_eq!(received, block);

    // A second RPC can use the same stream after the first completion.
    outbound.write_all(b"next").await.unwrap();
    let mut next = [0; 4];
    inbound.read_exact(&mut next).await.unwrap();
    assert_eq!(&next, b"next");
    assert!(rtt.rtt().is_some());
    drop(alice);
    assert!(!rtt.is_alive());
    assert!(rtt.rtt().is_none());
}
