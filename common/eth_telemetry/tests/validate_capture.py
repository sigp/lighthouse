#!/usr/bin/env python3
"""Validate records captured from the real exporter against the pinned measurement spec.

Usage:
  ETH_TELEMETRY_CL_CAPTURE=cl.json ETH_TELEMETRY_BANDWIDTH_CAPTURE=bw.json \\
      cargo nextest run -p eth_telemetry
  python3 -I validate_capture.py <pq-measurement-spec checkout> --cl cl.json --bandwidth bw.json

The spec checkout must be at the commit named in `cl::INSTRUMENTATION_REVISION`. Needs the
`jsonschema` package. Runs the spec's own schema and reference checks; it certifies shape and
locally checkable invariants, not hook placement or clock accuracy.
"""
import argparse
import json
import sys
from collections import Counter
from pathlib import Path


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('spec', type=Path)
    parser.add_argument('--cl', type=Path)
    parser.add_argument('--bandwidth', type=Path)
    parser.add_argument('--orbit', type=Path)
    args = parser.parse_args()
    sys.path.insert(0, str(args.spec.resolve() / 'tools'))
    if args.cl:
        import cl
        import readiness
        records = json.loads(args.cl.read_text())
        for record in records:
            cl.check(record)
        result = readiness.check_readiness_sequence(records)
        print('cl:', len(records), 'records', dict(Counter(r['event_name'] for r in records)), result)
    if args.orbit:
        import validate_orbit
        records = json.loads(args.orbit.read_text())
        orbit_records = [r for r in records if r['event_name'].startswith('eth.orbit.')]
        for record in orbit_records:
            validate_orbit.check_record(record)
        result = validate_orbit.check_sequence(records)
        print('orbit:', len(orbit_records), 'records', result)
    if args.bandwidth:
        import bandwidth
        records = json.loads(args.bandwidth.read_text())
        print('bandwidth:', len(records), 'records', bandwidth.check_sequence(records))


if __name__ == '__main__':
    main()
