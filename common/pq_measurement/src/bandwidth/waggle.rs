use super::{Direction, IoBytes};
use opentelemetry::{
    KeyValue,
    metrics::{Meter, ObservableCounter},
};
use serde_json::{Value, json};
use std::sync::OnceLock;

static WAGGLE: OnceLock<WaggleIo> = OnceLock::new();
const COMPONENTS: [&str; 3] = ["pieces", "pieces_metadata", "object_id"];
const DIRECTIONS: [(Direction, &str); 2] =
    [(Direction::Rx, "receive"), (Direction::Tx, "transmit")];
pub const REVISION: &str = "ebff8e8fbd5be980d02ed6be82ecf95cc6ebb0d8";

#[derive(Default)]
pub struct WaggleIo {
    io: [IoBytes; 3],
    entries: IoBytes,
}

impl WaggleIo {
    pub fn active() -> Option<&'static Self> {
        WAGGLE.get()
    }

    pub fn observe(&self, direction: Direction, pieces: usize, metadata: usize, object_id: usize) {
        for (component, bytes) in self.io.iter().zip([pieces, metadata, object_id]) {
            component.add(direction, bytes);
        }
        self.entries.add(direction, 1);
    }

    pub(super) fn install(
        meter: &Meter,
        context: &mut Value,
        active: bool,
    ) -> Vec<ObservableCounter<u64>> {
        let capability = |hook, dispatch| {
            json!({
                "status": if active { "observed" } else { "not_applicable" },
                "hook": if active { hook } else { "Waggle aggregate topics absent from configured forks" },
                "dispatch_before_hook": if active { dispatch } else { "none" },
            })
        };
        context["waggle_io"] = json!({
            "category": "aggregate",
            "protocol": "/waggle/1.0",
            "network_library_revision": REVISION,
            "rx": capability("Waggle Outbound::poll after ObjectPieces decode before TopicEvent::Pieces delivery", "substream read and outer protobuf decoding"),
            "tx": capability("WOOF Aggregate::observe_sent after successful PieceSender::try_send of pieces and after PieceSender::update_metadata of metadata that replaces none unsent", "object encoding and peer selection before successful queue admission; Waggle writes metadata with the next pieces of its object or as an entry of its own, so entries and object_id bytes are an upper bound"),
        });
        if !active {
            return Vec::new();
        }
        let counts = WAGGLE.get_or_init(Self::default);
        let bytes_attributes = DIRECTIONS.map(|(_, name)| {
            COMPONENTS.map(|component| {
                [
                    KeyValue::new("eth.cl.waggle.category", "aggregate"),
                    KeyValue::new("eth.cl.waggle.component", component),
                    KeyValue::new("network.io.direction", name),
                ]
            })
        });
        let entry_attributes = DIRECTIONS.map(|(_, name)| {
            [
                KeyValue::new("eth.cl.waggle.category", "aggregate"),
                KeyValue::new("network.io.direction", name),
            ]
        });
        vec![
            meter
                .u64_observable_counter("eth.cl.waggle.io")
                .with_unit("By")
                .with_description("Encoded Waggle ObjectPieces field-value bytes")
                .with_callback(move |observer| {
                    for ((direction, _), attributes) in
                        DIRECTIONS.into_iter().zip(&bytes_attributes)
                    {
                        for (counter, attr) in counts.io.iter().zip(attributes) {
                            if let Ok(value) = i64::try_from(counter.get(direction)) {
                                observer.observe(value as u64, attr);
                            }
                        }
                    }
                })
                .build(),
            meter
                .u64_observable_counter("eth.cl.waggle.messages")
                .with_unit("{message}")
                .with_description("Waggle ObjectPieces entries")
                .with_callback(move |observer| {
                    for ((direction, _), attr) in DIRECTIONS.into_iter().zip(&entry_attributes) {
                        if let Ok(value) = i64::try_from(counts.entries.get(direction)) {
                            observer.observe(value as u64, attr);
                        }
                    }
                })
                .build(),
        ]
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encoded_values_and_entries_have_independent_counts() {
        let counters = WaggleIo::default();
        for (pieces, metadata, id) in [
            (1, 0, 48),
            (0, 2, 48),
            (3, 4, 48),
            (0, 0, 48),
            (0, 0, 0),
            (3, 4, 48),
        ] {
            counters.observe(Direction::Rx, pieces, metadata, id);
        }
        counters.observe(Direction::Tx, 5, 6, 48);
        assert_eq!(
            counters.io.each_ref().map(|v| v.get(Direction::Rx)),
            [7, 10, 240]
        );
        assert_eq!(
            counters.io.each_ref().map(|v| v.get(Direction::Tx)),
            [5, 6, 48]
        );
        assert_eq!(counters.entries.get(Direction::Rx), 6);
        assert_eq!(counters.entries.get(Direction::Tx), 1);
    }
}
