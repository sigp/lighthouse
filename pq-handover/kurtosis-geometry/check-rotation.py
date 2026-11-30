#!/usr/bin/env python3
"""Check actual committee assignments on the 128-validator local smoke test."""

import argparse
from datetime import datetime, timezone
import json
import sys
import time
import urllib.error
import urllib.request
from collections import Counter


def read_api(base, path):
    with urllib.request.urlopen(base.rstrip("/") + path, timeout=15) as response:
        return json.load(response)["data"]


def check_committees(base, root, epoch):
    committees = read_api(base, f"/eth/v1/beacon/states/{root}/committees?epoch={epoch}")
    expected = (4, 2, 1)[(epoch // 8) % 3]
    per_slot = Counter(int(committee["slot"]) for committee in committees)
    if set(per_slot) != set(range(epoch * 8, (epoch + 1) * 8)):
        raise ValueError(f"Epoch {epoch}: not all eight slots have committees: {per_slot}")
    if any(count != expected for count in per_slot.values()):
        raise ValueError(f"Epoch {epoch}: expected {expected} committees per slot, got {per_slot}")
    sizes = {len(committee["validators"]) for committee in committees}
    if sizes != {128 // (8 * expected)}:
        raise ValueError(f"Epoch {epoch}: unexpected committee sizes {sizes}")
    validators = [validator for committee in committees for validator in committee["validators"]]
    if len(validators) != 128 or len(set(validators)) != 128:
        raise ValueError(f"Epoch {epoch}: expected each of 128 validators exactly once")
    return expected, next(iter(sizes))


def inspect(base):
    # Pin queries to one head root so a boundary cannot mix two states.
    header = read_api(base, "/eth/v1/beacon/headers/head")
    root = header["header"]["message"]["state_root"]
    slot = int(header["header"]["message"]["slot"])
    epoch = slot // 8
    expected, size = check_committees(base, root, epoch)
    lookahead = ""
    if epoch % 8 == 7:
        next_count, next_size = check_committees(base, root, epoch + 1)
        lookahead = (f" next_epoch={epoch + 1} next_committees/slot={next_count}"
                     f" next_validators/committee={next_size}")
    finality = read_api(base, f"/eth/v1/beacon/states/{root}/finality_checkpoints")
    finalized = int(finality["finalized"]["epoch"])
    timestamp = datetime.now(timezone.utc).isoformat(timespec="seconds")
    print(f"{timestamp} slot={slot:4} epoch={epoch:3} committees/slot={expected} "
          f"validators/committee={size:2} finalized={finalized}{lookahead}", flush=True)
    return epoch, finalized


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("url", help="Beacon HTTP endpoint, e.g. http://127.0.0.1:32780")
    parser.add_argument("--watch", action="store_true", help="Watch through epoch 24 (one complete cycle)")
    parser.add_argument("--timeout", type=float, default=1800, help="Maximum watch duration in seconds")
    args = parser.parse_args()
    spec = read_api(args.url, "/eth/v1/config/spec")
    if int(spec["SLOTS_PER_EPOCH"]) != 8:
        raise ValueError("This checker requires the minimal preset (eight slots per epoch)")
    if [int(count) for count in spec.get("X_COMMITTEE_COUNTS", [])] != [4, 2, 1]:
        raise ValueError("Config API must export X_COMMITTEE_COUNTS=[4, 2, 1]")
    if int(spec.get("X_MAX_COMMITTEE_COUNT_PER_SLOT", 0)) != 4:
        raise ValueError("Config API must export X_MAX_COMMITTEE_COUNT_PER_SLOT=4")
    deadline = time.monotonic() + args.timeout
    observed = set()
    while True:
        epoch, finalized = inspect(args.url)
        stage = (epoch // 8) % 3
        observed.add(stage)
        if not args.watch:
            return
        if epoch >= 24 and stage == 0 and observed == {0, 1, 2} and finalized >= 16:
            print("PASS: observed all three geometries, a return to the first stage, "
                  "and finalization through the second transition.")
            return
        if time.monotonic() >= deadline:
            raise TimeoutError(f"Timed out; observed rotation stages {sorted(observed)}")
        time.sleep(12)


if __name__ == "__main__":
    try:
        main()
    except (ValueError, TimeoutError, urllib.error.URLError, KeyError) as error:
        sys.exit(f"Rotation check failed: {error}")
