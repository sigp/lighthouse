"""Semantic checks beyond JSON Schema; no proof verification or committee inference."""

from lifecycle import check_summary

MAX_RECORDED_BITS = 2048
PIECE_NOT_RETAINED = 2**32 - 1
SUMMARY_EVENTS = {"pq.aggregate_processed", "pq.aggregate_publication"}
RECEIVE_EVENTS = {"pq.aggregate_received", "pq.aggregate_receive_incomplete"}
IDENTITY_FIELDS = {"gossipsub": "gossip_message_id", "waggle": "woof_header_root"}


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


def check_receive_progress(data, occurrence):
    tracker = data["tracking"]["process_id"]
    ready = data["reconstruction_ready"]
    if "mono_ns" in ready:
        require(ready["process_id"] == tracker, "Readiness clock is not the tracker")
        if occurrence["process_id"] == tracker:
            require(int(ready["mono_ns"]) <= int(occurrence["mono_ns"]), "Readiness follows receive closure")
    if data.get("reason") == "assembly_error":
        require(ready.get("missing") != "not_reached", "Assembly failure requires reachable readiness")
    progress = data.get("waggle_progress")
    if progress is None:
        return
    header = progress["header_ready"]
    first = progress["first_valid_piece"]
    offsets = [offset for offset in progress["piece_offsets_us"] if offset != PIECE_NOT_RETAINED]
    require(("mono_ns" in first) == bool(offsets), "First retained piece and vector disagree")
    require(not offsets or min(offsets) == 0, "First retained piece offset must be zero")
    require(not offsets or header.get("missing") != "not_reached", "Retained pieces require a validated header")
    all_retained = len(offsets) == len(progress["piece_offsets_us"])
    if "received" in data or "mono_ns" in ready or data.get("reason") == "assembly_error":
        require(all_retained, "Readiness or reconstruction requires all indexed pieces")
    elif ready.get("missing") == "not_reached":
        require(not all_retained, "All indexed pieces imply readiness")
    points = [value for value in (header, first, ready) if "mono_ns" in value]
    require(all(value["process_id"] == tracker for value in points), "Piece progress clock is not the tracker")
    times = [int(value["mono_ns"]) for value in points]
    require(times == sorted(times), "Reversed piece progress boundaries")
    end = ready if "mono_ns" in ready else occurrence
    if end["process_id"] == tracker:
        end_ns = int(end["mono_ns"])
        require(not times or times[-1] <= end_ns, "Piece progress follows receive closure")
    if offsets:
        last_piece_lower_ns = int(first["mono_ns"]) + max(offsets) * 1000
        if "mono_ns" in ready:
            require(last_piece_lower_ns <= int(ready["mono_ns"]) < last_piece_lower_ns + 1000,
                    "Readiness disagrees with final retained piece offset")
        elif occurrence["process_id"] == tracker:
            require(last_piece_lower_ns <= int(occurrence["mono_ns"]), "Piece offset follows receive closure")


def check_metadata(record):
    """Call after schema validation. Invalid cryptography is not a telemetry error."""
    event, data = record["event_name"], record["data"]
    if event in RECEIVE_EVENTS:
        occurrence = data["received"] if event == "pq.aggregate_received" else data["terminal"]
        require(record["timestamp_unix_ns"] == occurrence["unix_ns"], "Source event time differs from occurrence")
        if data["message"]["transport"] == "waggle":
            check_receive_progress(data, occurrence)
    if event == "pq.aggregate_receive_incomplete":
        require(data["terminal"]["process_id"] == data["tracking"]["process_id"] == record["process_id"],
                "Incomplete receive observation is not local to the tracker")
    if event not in SUMMARY_EVENTS:
        return
    publication = record["event_name"] == "pq.aggregate_publication"
    result = data["result"] if publication else data
    if publication:
        start = [data.get("handoff", {}), data["invoked"]]
        check_summary(record, [*start, result.get("at", {})], [*start, data["origin_dispatch"]],
                      [data.get("handoff", {}), data.get("handoff_admission", {}).get("at", {})])
        if result["outcome"] in {"suppressed", "duplicate_suppressed"}:
            require("mono_ns" not in data["origin_dispatch"], "Suppressed publication cannot have origin dispatch")
    else:
        check_summary(record, [data["submitted"], data["admission"].get("at", {}),
                               data["started"], data["finished"]])
        if "mono_ns" in data["usable"]:
            check_summary(record, [data["usable"]])
    if data["metadata_status"] != "decoded":
        return
    vote, sizes = data["vote"], data["sizes"]
    if data["message"]["transport"] == "waggle":
        if "slot" in data["message"] and isinstance(vote["slot"], int):
            require(vote["slot"] == data["message"]["slot"], "WOOF object slot conflicts with decoded vote")
        for field in ("ssz_bytes", "compressed_payload_bytes"):
            require(sizes[field] == {"missing": "not_exposed"}, f"WOOF has no whole GossipSub {field}")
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


def aggregate_key(context, message):
    """Return the typed native identity under a resolved process context."""
    if context is None:
        return None
    transport = message["transport"]
    rule = context["aggregate_transports"].get(transport)
    require(rule is not None, "Aggregate transport is missing from its context")
    if "missing" in message:
        return None
    native_id = message[IDENTITY_FIELDS[transport]]
    if transport == "waggle":
        native_id = (message["slot"], message["aggregator_index"], native_id)
    return (context["network"], context["genesis_root"], context["genesis_unix_ns"],
            message["topic"], transport, rule["identity_rule"], native_id)


def check_metadata_sequence(records):
    """Check observed joins only; absent receipts/contexts remain coverage gaps.

    Committee state is attempt-dependent and compressed sizes are path-dependent.
    Neither is forced equal across observers. Unresolved refs stay unresolved.
    """
    contexts, receipts, messages, logical_records = {}, {}, {}, {}
    missing_receipt_ids = unresolved_receipts = 0
    for record in records:
        key = (record["process_id"], record["event_seq"])
        if key in logical_records:
            require(logical_records[key] == record, "conflicting export-retry identity")
            continue
        logical_records[key] = record
        if record["event_name"] == "pq.context":
            ckey = (record["process_id"], record["context_id"])
            require(ckey not in contexts or contexts[ckey] == record["data"], "context conflict")
            contexts[ckey] = record["data"]

    def resolve(record):
        return contexts.get((record["process_id"], record["context_id"]))

    context_events = RECEIVE_EVENTS | SUMMARY_EVENTS
    unresolved_contexts = sum(
        row["event_name"] in context_events and resolve(row) is None for row in logical_records.values()
    )
    received_keys, tracker_closures = set(), set()
    for record in logical_records.values():
        event, data = record["event_name"], record["data"]
        if event not in RECEIVE_EVENTS:
            continue
        check_metadata(record)
        context = resolve(record)
        identity = aggregate_key(context, data["message"])
        if "tracking" in data:
            track = (data["tracking"]["process_id"], data["tracking"]["id"])
            require(track not in tracker_closures, "Repeated receive tracker closure")
            tracker_closures.add(track)
        if context is not None:
            transport = context["aggregate_transports"][data["message"]["transport"]]
            if event == "pq.aggregate_receive_incomplete":
                require(transport["incomplete_receive"]["coverage"] == "observed",
                        "Incomplete receive conflicts with declared coverage")
            if "reconstruction_ready" in data and transport["reconstruction"]["coverage"] == "not_exposed":
                require(data["reconstruction_ready"].get("missing") == "not_exposed",
                        "Reconstruction readiness conflicts with declared coverage")
            if "waggle_progress" in data:
                hook = transport["piece_progress"]
                require(hook["coverage"] == "observed" and hook["format"] == data["waggle_progress"]["format"],
                        "Piece progress conflicts with declared coverage or format")
        if event == "pq.aggregate_receive_incomplete":
            continue
        ref = data["attempt"]
        rkey = (ref["process_id"], ref["id"])
        require(rkey not in receipts, "repeated first-receipt attempt")
        if identity is not None:
            first = (record["process_id"], identity)
            require(first not in received_keys, "repeated first complete receipt")
            received_keys.add(first)
        receipts[rkey] = (data["message"], identity, data["received"])

    require(not tracker_closures.intersection(receipts), "Tracker used as a complete receipt ID")
    for record in logical_records.values():
        event, data = record["event_name"], record["data"]
        context = resolve(record)
        if event == "pq.duty_completed":
            for message in data.get("reused_messages", []):
                aggregate_key(context, message)
        if event not in SUMMARY_EVENTS:
            continue
        check_metadata(record)
        identity = aggregate_key(context, data["message"])
        if event == "pq.aggregate_processed":
            ref = data["receipt_attempt"]
            if "missing" in ref:
                missing_receipt_ids += 1
            else:
                rkey = (ref["process_id"], ref["id"])
                require(rkey not in tracker_closures, "Retry references a receive tracker")
                if rkey in receipts:
                    message, received_identity, received = receipts[rkey]
                    require(message == data["message"], "reprocessing receipt/message mismatch")
                    if received_identity is not None and identity is not None:
                        require(received_identity == identity, "reprocessing receipt/identity scope mismatch")
                    # Submission may already have dispatched a reconstruction/decode worker.
                    # Compare only full-object validation and production availability here.
                    check_summary(record, [received, data["started"], data["finished"]],
                                  [received, data["usable"]])
                else:
                    unresolved_receipts += 1
        if data["metadata_status"] != "decoded" or identity is None:
            continue
        immutable = {k: v for k, v in data["vote"].items() if k != "committee"}
        immutable["sizes"] = {k: data["sizes"][k] for k in ("ssz_bytes", "proof_bytes")}
        leaves = known_leaves(immutable)
        previous = messages.setdefault(identity, {})
        for field, value in leaves.items():
            require(field not in previous or previous[field] == value,
                    f"conflicting immutable metadata: {'.'.join(field)}")
            previous[field] = value
    return {"message_keys": len(messages), "unresolved_receipts": unresolved_receipts,
            "unresolved_contexts": unresolved_contexts, "missing_receipt_ids": missing_receipt_ids}
