#!/usr/bin/env python3
"""Verify a provisioned Kurtosis Izar devnet. No keys, transactions or genesis generation."""

import argparse
import json
import subprocess
import time
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen

REQUESTS = {
    "deposits", "withdrawals", "consolidations", "builder_deposits", "builder_exits",
    "validator_pq_registrations", "builder_pq_registrations",
}


def require(condition, message):
    if not condition:
        raise ValueError(message)


def assignments(value):
    indices = set()
    for group in value.split(","):
        first, _, last = group.partition("-")
        low, high = int(first), int(last or first)
        require(0 <= low <= high, "bad validator assignment")
        indices.update(range(low, high + 1))
    return indices


def bits(value):
    require(value.startswith("0x"), "expected SSZ bitfield")
    return int.from_bytes(bytes.fromhex(value[2:]), "little")


def signers(vote, committees):
    selected = bits(vote["committee_bits"])
    members = []
    while selected:
        mask = selected & -selected
        members.extend(committees[mask.bit_length() - 1])
        selected ^= mask
    # ProgressiveBitlist includes a termination bit after the final committee member.
    aggregate = bits(vote["aggregation_bits"])
    require(aggregate.bit_length() == len(members) + 1, "wrong aggregation bit length")
    voters = {index for pos, index in enumerate(members) if aggregate & (1 << pos)}
    require(len(voters) == len(vote["signature"]) > 0, "invalid XMSS signature count")
    return voters


def kurtosis(*args):
    return subprocess.check_output(["kurtosis", *args], text=True, timeout=90).strip()


def endpoint(args, service, port):
    value = kurtosis("port", "print", args.enclave, service, port)
    return (value if "://" in value else f"http://{value}").rstrip("/")


def request(url, payload=None):
    data = None if payload is None else json.dumps(payload).encode()
    headers = {"Accept": "application/json", "Content-Type": "application/json"}
    with urlopen(Request(url, data=data, headers=headers), timeout=10) as response:
        return json.load(response)


def get(node, route):
    return request(f"{node}/eth/v1/{route}")["data"]


def head(node):
    status = get(node, "node/syncing")
    if status["is_syncing"] or status.get("is_optimistic") or status.get("el_offline"):
        raise ConnectionError(f"not fully synced: {status}")
    return int(status["head_slot"])


def finality(node):
    checkpoint = get(node, "beacon/states/head/finality_checkpoints")["finalized"]
    return int(checkpoint["epoch"]), checkpoint["root"]


def common_checkpoint(nodes, after):
    checkpoints = [finality(node) for node in nodes]
    epochs = {epoch for epoch, _ in checkpoints}
    if len(epochs) != 1 or min(epochs) <= after:
        return None
    require(len(set(checkpoints)) == 1, f"conflicting finalized roots: {checkpoints}")
    return checkpoints[0]


def wait_until(deadline, operation):
    last = None
    while time.monotonic() < deadline:
        try:
            result = operation()
            if result:
                return result
        except (OSError, URLError, subprocess.CalledProcessError) as error:
            last = error
        time.sleep(3)
    raise TimeoutError(f"no progress before timeout, last transient failure: {last}")


def canonical_block(nodes, slot):
    headers = []
    for node in nodes:
        try:
            header = get(node, f"beacon/headers/{slot}")
        except HTTPError as error:
            if error.code != 404:
                raise
            continue
        require(header["canonical"], f"non-canonical header on {node} at {slot}")
        headers.append(header)
    if not headers:
        return None
    if len(headers) != len(nodes):
        # A newly syncing node may not have completed backfill. Don't count
        # a skipped slot until all nodes agree it is empty.
        raise ConnectionError(f"partial header availability at {slot}")
    header = headers[0]
    require(all(other["root"] == header["root"] for other in headers), f"diverged at {slot}")
    block = request(f"{nodes[0]}/eth/v2/beacon/blocks/{header['root']}")
    require(block["version"].lower() == "izar" and not block.get("execution_optimistic"),
            f"expected verified Izar block at {slot}")
    message = block["data"]["message"]
    require(int(message["slot"]) == slot, "unexpected slot")
    require(REQUESTS == message["body"]["parent_execution_requests"].keys(),
            "expected the seven v1.7.3 Izar request fields")
    return message


def committees_at(nodes, slot):
    # A pruned node can serve the finalized block but no longer have its state.
    # All endpoints have already agreed on the finalized checkpoint.
    for node in nodes:
        try:
            return get(node, f"beacon/states/{slot}/committees?slot={slot}")
        except HTTPError as error:
            if error.code != 404:
                raise
    raise ConnectionError(f"no node has committee history for slot {slot}")


def voters(nodes, block, cache, first_slot):
    included = set()
    for vote in block["body"]["attestations"]:
        slot = int(vote["data"]["slot"])
        if slot < first_slot:
            continue  # The vote predates this lifecycle phase even if included later.
        if slot not in cache:
            committees = committees_at(nodes, slot)
            cache[slot] = {int(row["index"]): list(map(int, row["validators"]))
                           for row in committees if int(row["slot"]) == slot}
        included.update(signers(vote, cache[slot]))
    return included


def observe(args, services, after, deadline, start_slot):
    nodes = [endpoint(args, service, args.rest_port) for service in services]
    versions = [get(node, "node/version")["version"] for node in nodes]
    require("lighthouse" in versions[0].lower() and "teku" in versions[1].lower(), versions)
    if len(nodes) > 2:
        require("lighthouse" in versions[2].lower(), versions)
    epoch_sizes = set()
    for node in nodes:
        genesis = get(node, "beacon/genesis")
        require(genesis["genesis_validators_root"] == args.genesis_root, "wrong genesis")
        spec = get(node, "config/spec")
        require(int(spec["IZAR_FORK_EPOCH"]) == 0, "expected an Izar genesis")
        epoch_sizes.add(int(spec["SLOTS_PER_EPOCH"]))
    require(len(epoch_sizes) == 1, "clients disagree on slots per epoch")
    slots = epoch_sizes.pop()
    print(json.dumps({"versions": versions, "genesis": genesis, "slots_per_epoch": slots}), flush=True)
    proposers, attesters, cache = set(), set(), {}
    assigned = [args.lighthouse_validators, args.teku_validators]
    cursor = start_slot

    def sample():
        nonlocal cursor
        heads = [head(node) for node in nodes]
        checkpoint = common_checkpoint(nodes, after)
        if not checkpoint or max(heads) - min(heads) > 2:
            return None
        epoch, root = checkpoint
        stop = epoch * slots
        if cursor is None:
            cursor = max(1, stop - 2 * slots)
        while cursor < stop:
            block = canonical_block(nodes, cursor)
            if block:
                proposers.add(int(block["proposer_index"]))
                attesters.update(voters(nodes, block, cache, start_slot or 0))
            cursor += 1
        if not all(proposers & group and attesters & group for group in assigned):
            print(f"Waiting for both assignments in finalized blocks through slot {stop - 1}", flush=True)
            return None
        print(json.dumps({"epoch": epoch, "root": root, "heads": heads,
                          "proposers": [sorted(group & proposers) for group in assigned],
                          "attesters": [sorted(group & attesters) for group in assigned]}), flush=True)
        return epoch, max(heads) + 1, nodes, slots

    return wait_until(deadline, sample)



def delayed_operations(nodes, slots, deadline):
    """Observe the externally submitted, authorized requests on a 256-epoch network."""
    for node in nodes:
        require(int(get(node, "config/spec")["SHARD_COMMITTEE_PERIOD"]) == 256,
                "delayed scenarios require a 256-epoch committee period")
    cursor = 256 * slots
    pending = {"full_exit", "partial_withdrawal", "consolidation"}

    def scan():
        nonlocal cursor
        checkpoint = common_checkpoint(nodes, 256)
        if not checkpoint:
            return False
        while cursor < checkpoint[0] * slots and pending:
            block = canonical_block(nodes, cursor)
            if block:
                requests = block["body"]["parent_execution_requests"]
                included = {
                    "full_exit" if int(op["amount"]) == 0 else "partial_withdrawal"
                    for op in requests["withdrawals"]
                }
                if any(op["source_pubkey"] != op["target_pubkey"] for op in requests["consolidations"]):
                    included.add("consolidation")
                for kind in sorted(pending & included):
                    print(json.dumps({"slot": cursor, "included_request": kind}), flush=True)
                    pending.remove(kind)
            cursor += 1
        return not pending

    wait_until(deadline, scan)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("enclave")
    parser.add_argument("--lighthouse", default="cl-1-lighthouse-geth")
    parser.add_argument("--teku", default="cl-2-teku-geth")
    parser.add_argument("--checkpoint", default="cl-3-lighthouse-geth")
    parser.add_argument("--rest-port", default="http")
    parser.add_argument("--genesis-root", required=True, help="genesis_validators_root")
    parser.add_argument("--lighthouse-validators", type=assignments, required=True)
    parser.add_argument("--teku-validators", type=assignments, required=True)
    parser.add_argument("--timeout", type=int, default=1200, help="seconds per phase")
    parser.add_argument("--restart", action="store_true",
                        help="restart the named Lighthouse BN in this disposable enclave")
    parser.add_argument("--start-checkpoint", action="store_true",
                        help="start a provisioned, stopped, fresh checkpoint-sync service")
    parser.add_argument("--el", action="append", default=[], help="execution service, repeat for each node")
    parser.add_argument("--rpc-port", default="rpc")
    parser.add_argument("--delayed-operations", action="store_true",
                        help="wait for finalized partial withdrawals, consolidations and full exits after 256 epochs")
    args = parser.parse_args()
    require(not (args.lighthouse_validators & args.teku_validators), "signer assignments overlap")
    require(len({args.lighthouse, args.teku, args.checkpoint}) == 3, "duplicate service names")
    services = [args.lighthouse, args.teku]

    def run(after=0, start_slot=None):
        deadline = time.monotonic() + args.timeout
        return wait_until(deadline, lambda: observe(args, services, after, deadline, start_slot))

    epoch, slot, nodes, slots = run()
    for service in args.el:
        url = endpoint(args, service, args.rpc_port)
        for method in ("web3_clientVersion", "eth_chainId"):
            response = request(url, {"jsonrpc": "2.0", "id": 1, "method": method, "params": []})
            print(json.dumps({"service": service, method: response["result"]}), flush=True)
            if method == "eth_chainId":
                require(int(response["result"], 16) == int(get(nodes[0], "config/spec")["DEPOSIT_CHAIN_ID"]),
                        "EL and CL chain IDs differ")
    if args.restart:
        kurtosis("service", "stop", args.enclave, args.lighthouse)
        kurtosis("service", "start", args.enclave, args.lighthouse)
        epoch, slot, nodes, _ = run(epoch, slot)
    if args.start_checkpoint:
        kurtosis("service", "start", args.enclave, args.checkpoint)
        services.append(args.checkpoint)
        _, _, nodes, _ = run(epoch, slot)
        wait_until(time.monotonic() + args.timeout, lambda: canonical_block(nodes, 0))
    if args.delayed_operations:
        delayed_operations(nodes, slots, time.monotonic() + args.timeout)


if __name__ == "__main__":
    main()
