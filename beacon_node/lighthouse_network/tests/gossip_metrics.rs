#![cfg(test)]
use crate::common;
use lighthouse_network::types::{GossipEncoding, GossipKind, GossipTopic};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::runtime::Runtime;
use types::{DataColumnSubnetId, ForkName, SubnetId};

fn env<T: std::str::FromStr>(name: &str, default: T) -> T {
    std::env::var(name)
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(default)
}

#[test]
#[ignore = "drives two real gossipsub nodes and exports eth.cl.gossip.* to OTEL_EXPORTER_OTLP_METRICS_ENDPOINT"]
fn gossip_metrics_from_real_hooks() {
    let seconds = env("GOSSIP_HARNESS_SECS", 20u64);
    let period = Duration::from_micros(env("GOSSIP_HARNESS_PERIOD_US", 2000u64));
    let spinners = env("GOSSIP_HARNESS_CPU_THREADS", 0usize);
    let rt = Arc::new(Runtime::new().unwrap());
    let spec = Arc::new(common::spec_with_all_forks_enabled());
    rt.block_on(async {
        pq_measurement::client::start_families(
            "bn",
            "gossip-harness",
            format!("0x{:064x}", 0),
            0,
            Duration::from_secs(12),
            "harness",
            None,
            false,
            false,
            true,
            false,
            pq_measurement::client::AggregateTransports::default(),
        )
        .unwrap();
        let (mut sender, mut receiver) = common::build_node_pair(
            Arc::downgrade(&rt),
            ForkName::Pq,
            spec.clone(),
            common::Protocol::Tcp,
            true,
            None,
        )
        .await;
        let digest = common::fork_context(ForkName::Pq, &spec).current_fork_digest();
        let kinds = [
            (GossipKind::Attestation(SubnetId::new(0)), 230),
            (GossipKind::BeaconAggregateAndProof, 600),
            (GossipKind::BeaconBlock, 90_000),
            (GossipKind::ExecutionPayload, 40_000),
            (GossipKind::DataColumnSidecar(DataColumnSubnetId::new(5)), 20_000),
            (GossipKind::PayloadAttestation, 180),
        ];
        let topics = kinds
            .iter()
            .map(|(kind, size)| {
                let topic = GossipTopic::new(kind.clone(), GossipEncoding::default(), digest);
                sender.subscribe(topic.clone());
                receiver.subscribe(topic.clone());
                (topic, *size)
            })
            .collect::<Vec<_>>();
        let warmup = tokio::time::sleep(Duration::from_secs(3));
        tokio::pin!(warmup);
        loop {
            tokio::select! {
                _ = sender.next_event() => {}
                _ = receiver.next_event() => {}
                _ = &mut warmup => break,
            }
        }
        let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let load = (0..spinners)
            .map(|_| {
                let stop = stop.clone();
                std::thread::spawn(move || {
                    let mut x = 0u64;
                    while !stop.load(std::sync::atomic::Ordering::Relaxed) {
                        x = std::hint::black_box(x.wrapping_mul(6364136223846793005).wrapping_add(1));
                    }
                })
            })
            .collect::<Vec<_>>();
        let mut published = vec![0u64; topics.len()];
        let mut tick = tokio::time::interval(period);
        let end = Instant::now() + Duration::from_secs(seconds);
        let mut n = 0u64;
        while Instant::now() < end {
            tokio::select! {
                _ = sender.next_event() => {}
                _ = receiver.next_event() => {}
                _ = tick.tick() => {
                    let index = (n as usize) % topics.len();
                    let (topic, size) = &topics[index];
                    let size = if index >= 2 && n % 10 != index as u64 { 0 } else { *size };
                    if size > 0 {
                        let mut data = vec![0u8; size];
                        data[..8].copy_from_slice(&n.to_le_bytes());
                        for (i, b) in data.iter_mut().enumerate().skip(8) {
                            *b = (i as u64).wrapping_mul(n | 1).wrapping_shr(7) as u8;
                        }
                        if sender.gossipsub_mut().publish(lighthouse_network::Topic::from(topic.clone()), data).is_ok() {
                            published[index] += 1;
                        }
                    }
                    n += 1;
                }
            }
        }
        let drain = tokio::time::sleep(Duration::from_secs(2));
        tokio::pin!(drain);
        loop {
            tokio::select! {
                _ = sender.next_event() => {}
                _ = receiver.next_event() => {}
                _ = &mut drain => break,
            }
        }
        stop.store(true, std::sync::atomic::Ordering::Relaxed);
        for thread in load {
            thread.join().unwrap();
        }
        drop(sender);
        drop(receiver);
        let recorder = pq_measurement::bandwidth_global().unwrap();
        assert!(recorder.shutdown(Duration::from_secs(5)).await);
        for ((topic, _), count) in topics.iter().zip(published) {
            println!("published {count} {topic}");
            assert!(
                count > 0,
                "no successful publications for {topic}; idle metrics alone do not validate gossip hooks"
            );
        }
    });
}
