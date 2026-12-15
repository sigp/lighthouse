use super::Direction;
use opentelemetry::{
    KeyValue,
    metrics::{AsyncInstrument, Meter, ObservableCounter},
};
use serde_json::{Value, json};
use std::sync::{
    Arc,
    atomic::{AtomicU64, Ordering},
};

const DIRECTIONS: [(Direction, &str); 2] =
    [(Direction::Rx, "receive"), (Direction::Tx, "transmit")];

#[derive(Debug, Default)]
pub struct IoBytes {
    received: AtomicU64,
    transmitted: AtomicU64,
}

impl IoBytes {
    pub fn add(&self, direction: Direction, bytes: usize) {
        if bytes == 0 {
            return;
        }
        self.counter(direction)
            .fetch_add(bytes as u64, Ordering::Relaxed);
    }

    pub fn get(&self, direction: Direction) -> u64 {
        self.counter(direction).load(Ordering::Relaxed)
    }

    fn counter(&self, direction: Direction) -> &AtomicU64 {
        match direction {
            Direction::Rx => &self.received,
            Direction::Tx => &self.transmitted,
        }
    }
}

#[derive(Clone, Debug)]
pub struct RpcIo {
    methods: Arc<[(&'static str, Arc<IoBytes>)]>,
}

impl RpcIo {
    /// The caller supplies the fixed consensus protocol names in index order.
    pub fn new(methods: impl IntoIterator<Item = &'static str>) -> Self {
        Self {
            methods: methods
                .into_iter()
                .map(|method| (method, Arc::new(IoBytes::default())))
                .collect(),
        }
    }

    pub fn method(&self, index: usize) -> Option<Arc<IoBytes>> {
        self.methods.get(index).map(|(_, bytes)| bytes.clone())
    }
}

#[derive(Default)]
pub struct P2pBandwidth {
    pub stream: Option<Arc<IoBytes>>,
    pub rpc: Option<RpcIo>,
}

impl P2pBandwidth {
    pub(super) fn install(
        self,
        meter: &Meter,
        context: &mut Value,
    ) -> impl Iterator<Item = ObservableCounter<u64>> {
        let stream = self.stream.map(|counts| {
            context["stream_io"] = json!({
                "rx": {
                    "status": "observed",
                    "hook": "Lighthouse CountingMuxer stream successful reads before multistream-select, TCP (Yamux or Mplex) and QUIC when enabled",
                    "dispatch_before_hook": "transport receive and decrypted mux stream buffering until local read"
                },
                "tx": {
                    "status": "observed",
                    "hook": "Lighthouse CountingMuxer stream accepted writes before multistream-select, TCP (Yamux or Mplex) and QUIC when enabled",
                    "dispatch_before_hook": "protocol queues and encoding before local mux stream acceptance"
                }
            });
            let attributes = DIRECTIONS.map(|(_, name)| [KeyValue::new("network.io.direction", name)]);
            meter
                .u64_observable_counter("eth.cl.p2p.stream.io")
                .with_unit("By")
                .with_description("Bytes delivered to reads and accepted from writes at decrypted P2P streams")
                .with_callback(move |observer| {
                    for ((direction, _), attributes) in DIRECTIONS.iter().zip(&attributes) {
                        observe_bytes(observer, counts.get(*direction), attributes);
                    }
                })
                .build()
        });

        let rpc = self.rpc.map(|rpc| {
            context["rpc_io"] = json!({
                "rx": {
                    "hook": "Lighthouse RPC inbound/outbound upgrade stream successful reads after multistream-select and before the SSZ-Snappy codec",
                    "dispatch_before_hook": "transport receive and decrypted mux stream buffering until local read"
                },
                "tx": {
                    "hook": "Lighthouse RPC inbound/outbound upgrade stream accepted writes after multistream-select and below the SSZ-Snappy codec",
                    "dispatch_before_hook": "RPC response or request handling and codec framing before local mux stream acceptance"
                },
                "methods": rpc.methods.iter().map(|(method, _)| json!({
                    "method": method, "rx": "observed", "tx": "observed"
                })).collect::<Vec<_>>()
            });
            let series: Vec<_> = rpc.methods.iter().flat_map(|(method, bytes)| {
                DIRECTIONS.map(|(direction, name)| {
                    (
                        bytes.clone(),
                        direction,
                        [KeyValue::new("eth.cl.p2p.rpc.method", *method), KeyValue::new("network.io.direction", name)],
                    )
                })
            }).collect();
            meter
                .u64_observable_counter("eth.cl.p2p.rpc.io")
                .with_unit("By")
                .with_description("Framed consensus peer Req/Resp bytes by selected method")
                .with_callback(move |observer| {
                    for (bytes, direction, attributes) in &series {
                        observe_bytes(observer, bytes.get(*direction), attributes);
                    }
                })
                .build()
        });
        stream.into_iter().chain(rpc)
    }
}

pub(super) fn observe_bytes(
    observer: &dyn AsyncInstrument<u64>,
    bytes: u64,
    attributes: &[KeyValue],
) {
    // OTLP has a signed integer field. The SDK would otherwise encode an out-of-range count as zero.
    if i64::try_from(bytes).is_ok() {
        observer.observe(bytes, attributes);
    }
}
