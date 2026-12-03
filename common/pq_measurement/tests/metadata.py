"""Semantic checks beyond JSON Schema; no proof verification or committee inference."""

from lifecycle import check_summary

MAX_RECORDED_BITS = 2048
SUMMARY_EVENTS = {"pq.aggregate_processed", "pq.aggregate_publication"}


def require(condition, message):
    if not condition:
        raise ValueError(message)


def bit_positions(bits):
    """Return exposed SSZ data positions; None denotes explicit unavailable data."""
    if "missing" in bits:
        return None
    length = bits["bit_length"]
    raw = bytes.fromhex(bits["ssz"][2:])
    require(0 <= length <= MAX_RECORDED_BITS, "bitlist exceeds telemetry bound")
    require(len(raw) == length // 8 + 1, "bitlist serialized length mismatch")
    delimiter = 1 << (length % 8)
    require(raw[-1] & delimiter != 0, "missing SSZ delimiter")
    require(raw[-1] < delimiter * 2, "nonzero unused bits above delimiter")
    return {i for i in range(length) if raw[i // 8] & (1 << (i % 8))}


def check_metadata(record):
    """Call after schema validation. Invalid cryptography is not a telemetry error."""
    if record["event_name"] not in SUMMARY_EVENTS:
        return
    data = record["data"]
    publication = record["event_name"] == "pq.aggregate_publication"
    result = data["result"] if publication else data
    if publication:
        check_summary(record, [data.get("handoff", {}), data["invoked"], result.get("at", {})])
    else:
        check_summary(record, [data["submitted"], data["admission"].get("at", {}),
                               data["started"], data["finished"]])
        if "mono_ns" in data["usable"]:
            check_summary(record, [data["usable"]])
    if data["metadata_status"] != "decoded":
        return
    vote, sizes = data["vote"], data["sizes"]
    bits = vote["aggregation_bits"]
    positions = bit_positions(bits)
    signers = vote["signers"]
    if isinstance(signers, int) and "bit_length" in bits:
        require(signers <= bits["bit_length"], "signer count exceeds bit length")
    if positions is not None and isinstance(signers, int):
        require(signers == len(positions), "signer count does not match bitlist popcount")
    trusted_shape = (
        result.get("outcome") == "accepted"
        or data.get("pool_outcome") in {"inserted", "already_available"}
    )
    if trusted_shape:
        require(vote["committee_index"] != {"missing": "invalid_committee_bits"},
                "accepted/usable aggregate has invalid committee bits")
        if "members" in vote["committee"] and "bit_length" in bits:
            require(vote["committee"]["members"] == bits["bit_length"],
                    "accepted/usable aggregate committee length mismatch")
    # A decoded message rejected for a length mismatch retains its actual values.
    if isinstance(sizes["ssz_bytes"], int):
        if isinstance(sizes["proof_bytes"], int):
            require(sizes["proof_bytes"] <= sizes["ssz_bytes"], "proof exceeds whole SSZ size")
        if positions is not None:
            require(len(bytes.fromhex(bits["ssz"][2:])) <= sizes["ssz_bytes"],
                    "bitlist exceeds whole SSZ size")


def known_leaves(value, path=()):
    """Retain known bit_length even when bytes exceed the bound; omit missing tags."""
    if isinstance(value, dict):
        result = {}
        for key, child in value.items():
            if key != "missing":
                result.update(known_leaves(child, path + (key,)))
        return result
    return {path: value}


def check_metadata_sequence(records):
    """Check observed joins only; absent receipts/contexts remain coverage gaps.

    Committee state is attempt-dependent and compressed sizes are path-dependent.
    Neither is forced equal across observers. Unresolved refs are counted, not filled
    from a different collector. No arbitrary row selection resolves conflicts.
    """
    contexts, receipts, messages, logical_records = {}, {}, {}, {}
    missing_receipt_ids = unresolved_receipts = unresolved_contexts = 0
    deduplicated = []
    for record in records:
        key = (record["process_id"], record["event_seq"])
        if key in logical_records:
            require(logical_records[key] == record, "conflicting export-retry identity")
            continue
        logical_records[key] = record
        deduplicated.append(record)
        if record["event_name"] == "pq.context":
            ckey = (record["process_id"], record["context_id"])
            require(ckey not in contexts or contexts[ckey] == record["data"], "context conflict")
            contexts[ckey] = record["data"]
        if record["event_name"] == "pq.aggregate_received":
            ref = record["data"]["attempt"]
            rkey = (ref["process_id"], ref["id"])
            require(rkey not in receipts, "repeated first-receipt attempt")
            receipts[rkey] = record["data"]["message"]
    for record in deduplicated:
        if record["event_name"] not in SUMMARY_EVENTS:
            continue
        check_metadata(record)
        data = record["data"]
        if record["event_name"] == "pq.aggregate_processed":
            ref = data["receipt_attempt"]
            if "missing" in ref:
                missing_receipt_ids += 1
            else:
                rkey = (ref["process_id"], ref["id"])
                if rkey in receipts:
                    require(receipts[rkey] == data["message"], "reprocessing receipt/message mismatch")
                else:
                    unresolved_receipts += 1
        context = contexts.get((record["process_id"], record["context_id"]))
        if context is None:
            unresolved_contexts += 1
            continue
        if data["metadata_status"] != "decoded" or "gossip_id" not in data["message"]:
            continue
        key = (context["network"], context["genesis_root"], context["genesis_unix_ns"],
               data["message"]["topic"], data["message"]["gossip_id"])
        immutable = {k: v for k, v in data["vote"].items() if k != "committee"}
        immutable["sizes"] = {k: data["sizes"][k] for k in ("ssz_bytes", "proof_bytes")}
        leaves = known_leaves(immutable)
        previous = messages.setdefault(key, {})
        for field, value in leaves.items():
            require(field not in previous or previous[field] == value,
                    f"conflicting immutable metadata: {'.'.join(field)}")
            previous[field] = value
    return {"message_keys": len(messages), "unresolved_receipts": unresolved_receipts,
            "unresolved_contexts": unresolved_contexts, "missing_receipt_ids": missing_receipt_ids}
