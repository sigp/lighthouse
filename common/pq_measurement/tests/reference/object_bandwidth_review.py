"""Replay SDK captures from the object-window regressions with the published reader."""

import argparse
import copy
import json
from pathlib import Path
import sys

WALL = 1_700_000_000_000_000_000
SECOND = 1_000_000_000
TOPIC = "/eth2/01020304/beacon_aggregate_and_proof/ssz_snappy"
EVENT = "eth.cl.traffic_object_bytes"
IDENTITY = ("schema_version", "event_seq", "node_id", "service_name", "process_id", "context_id", "mode")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--spec-root", type=Path, required=True)
    parser.add_argument("--capture-dir", type=Path, required=True)
    parser.add_argument("--sdk-context", type=Path, required=True)
    args = parser.parse_args()
    sys.path.insert(0, str(args.spec_root / "tools"))

    from object_bandwidth import cohort_deadline, covered_bytes, native_key, read_object_windows
    from opentelemetry.proto.collector.logs.v1.logs_service_pb2 import ExportLogsServiceRequest
    from otlp import decode

    sdk_context, = json.loads(args.sdk_context.read_text())
    result = {}
    for case in ("shutdown", "clock-forward", "clock-backward", "queue"):
        context = copy.deepcopy(sdk_context)
        records = [
            row
            for path in sorted((args.capture_dir / case).glob("*.pb"))
            for row in decode(ExportLogsServiceRequest.FromString(path.read_bytes()))
            if row["event_name"] == EVENT
        ]
        assert records, case
        context.update({name: records[0][name] for name in IDENTITY if name != "event_seq"})
        context["event_seq"] = max(row["event_seq"] for row in records) + 1
        context["data"]["genesis_time_unix_ns"] = str(WALL)
        context["data"]["slot_duration_ns"] = str(SECOND)
        objects = context["data"]["protocol_io"]["gossipsub"]["tx"]["objects"]
        objects["followup_ns"] = str(SECOND)

        windows = read_object_windows([*records, *records], [context])
        segment = (context["process_id"], context["context_id"], "gossipsub", "transmit")

        def covered(number, start, end):
            row = {"kind": "aggregate", "topic": TOPIC, "native_id": "0x" + number.to_bytes(8, "little").hex()}
            key = native_key(context, "gossipsub", row, objects["kinds"]["aggregate"])
            return covered_bytes(windows, segment, key, start, end, ("owned_frames",))

        complete = sum(window["complete"] for window in windows.values())
        if case == "shutdown":
            assert complete == 1
            assert covered(1, WALL, WALL + SECOND) == 13
            assert covered(2, WALL, WALL + SECOND) == 0
            assert covered(2, WALL, WALL + 2 * SECOND) is None
            assert max(key[-1] for key in windows) == WALL + 1_900_000_000
        elif case == "queue":
            assert complete == 0
            assert covered(1, WALL, WALL + SECOND) is None
            assert covered(2, WALL, WALL + SECOND) is None
        else:
            deadline = cohort_deadline(context, "gossipsub", "transmit", last_origin_slot=4)
            assert deadline == WALL + 6 * SECOND
            assert covered(1, WALL + 4 * SECOND, deadline) == 21
            assert covered(2, WALL + 4 * SECOND, deadline) == 0
            assert covered(2, WALL + SECOND, deadline) is None
        result[case] = {"records": len(records), "windows": len(windows), "complete": complete}

    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
