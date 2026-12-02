# Pinned CL checks from pq-measurement-spec 31f70ac (registry 0.6.0).
"""CL lifecycle semantic checks; neither signature verification nor a production router."""
import json
from pathlib import Path
from jsonschema import Draft202012Validator, FormatChecker

ROOT = Path(__file__).resolve().parent / "fixtures"
SCHEMA = json.loads((ROOT / 'cl.schema.json').read_text())
VALIDATOR = Draft202012Validator(SCHEMA, format_checker=FormatChecker())
EVENTS = set(SCHEMA['properties']['event_name']['enum'])


def require(ok, message):
    if not ok:
        raise ValueError(message)


def point(value):
    return 'mono_ns' in value


def check(record):
    """Validate exact shape and locally checkable source/identity/order invariants."""
    VALIDATOR.validate(record)
    data = record['data']
    pid = record['process_id']
    name = record['event_name']
    if name == 'eth.cl.context':
        require(data['clock']['source_process_id'] == pid, 'Source clock is not the emitter')
        for v in [data['chain']['slot_duration_ns'], data['clock']['wall_resolution_ns'], data['clock']['monotonic_resolution_ns']]:
            require(int(v) > 0, 'Clock/slot duration must be positive')
        kinds = [c['object_kind'] for c in data['coverage']]
        require(len(kinds) == len(set(kinds)), 'Duplicate coverage kind')
        return
    for key in ['publication', 'attempt', 'receipt', 'stage_id', 'related_receipt', 'related_attempt']:
        if key in data and 'process_id' in data[key]:
            require(data[key]['process_id'] == pid, 'Cross-process local reference')
    if name.endswith('received') and data['source'] == 'replay':
        require(record['mode'] == 'replay', 'Replay delivery must be marked replay')
    obj = data.get('object', {})
    if 'builder_index' in obj:
        require(int(obj['builder_index']) <= 18446744073709551615, 'Builder index exceeds uint64')
    if 'kind' in obj:
        require(obj['kind'] == data['object_kind'], 'Object kind mismatch')
    points = [v for v in data.values() if isinstance(v, dict) and point(v)]
    points += [v for v in data.get('readiness', {}).values() if isinstance(v, dict) and point(v)]
    for p in points:
        require(p['process_id'] == pid, 'Mixed source clock origins')
    terminal = data.get('terminal', data.get('received', data.get('observed')))
    require(record['timestamp_unix_ns'] == terminal['unix_ns'], 'Source event time differs from occurrence')
    require(all(int(p['mono_ns']) <= int(terminal['mono_ns']) for p in points), 'Point later than summary terminal')
    ordered = ['handoff', 'invoked', 'returned', 'terminal'] if name.endswith('published') else ['admitted', 'decode_started', 'decode_finished', 'validation_started', 'validation_finished', 'terminal']
    observed = [int(data[k]['mono_ns']) for k in ordered if k in data and point(data[k])]
    require(observed == sorted(observed), 'Reversed monotonic boundaries')
    if name.endswith('published'):
        require(data['object'] != {'missing':'not_decoded'}, 'Publication already has a signed object')
        if data['role'] != 'originator':
            require(data['origin'] == {'basis':'unknown'}, 'Non-originator must not claim origin evidence')
    if name.endswith('processed'):
        readiness = data['readiness']
        if data['object_kind'] == 'beacon_block':
            require(readiness['payload_available'] == {'missing':'not_applicable'}, 'Block is not its envelope')
            require(readiness['execution_validated'] == {'missing':'not_applicable'}, 'Block EL status is not envelope EL status')
            require(readiness['execution_status'] == 'not_applicable', 'Block EL status is not applicable')
        if readiness['execution_status'] in {'valid','invalid','syncing','accepted'}:
            require(point(readiness['execution_validated']), 'EL status requires observed response')
        if point(readiness['execution_validated']):
            require(readiness['execution_status'] in {'valid','invalid','syncing','accepted'}, 'EL response requires status')
        if data['outcome'] == 'decode_error':
            require(data['object'] == {'missing':'not_decoded'}, 'Decode failure cannot claim decoded identity')
            require(not point(data['validation_started']) and not point(data['validation_finished']), 'Decode failure cannot claim validation execution')


def check_sequence(records):
    """Allow reordering/retry replay; reject conflicting identity and count unresolved joins."""
    seen, contexts, receipts, attempts, publications, stages = {}, {}, {}, {}, {}, {}
    unique = []
    for record in records:
        check(record)
        key = (record['process_id'], record['event_seq'])
        if key in seen:
            require(seen[key] == record, 'Conflicting export retry')
            continue
        seen[key] = record
        unique.append(record)
        d = record['data']
        name = record['event_name']
        if name == 'eth.cl.context':
            k = (record['process_id'], record['context_id'])
            require(k not in contexts or contexts[k]['data'] == d, 'Mutable CL context')
            contexts[k] = record
        table, field = (receipts, 'receipt') if name.endswith('received') else (attempts, 'attempt') if name.endswith('processed') else (publications,'publication') if name.endswith('published') else (stages,'stage_id') if name.endswith('object_stage') else (None,None)
        if table is not None:
            k = (d[field]['process_id'], d[field]['id'])
            require(k not in table, 'Reused lifecycle ID')
            table[k] = record
    result = {'unresolved_contexts':0, 'unresolved_receipts':0}
    objects_by_message = {}
    resolved_by_receipt = {}
    for r in unique:
        d = r['data']; name = r['event_name']
        ctx = contexts.get((r['process_id'],r['context_id']))
        if ctx is None:
            result['unresolved_contexts'] += 1
        elif name != 'eth.cl.context':
            coverage = next((c for c in ctx['data']['coverage'] if c['object_kind'] == d['object_kind']), None)
            require(coverage is not None, 'Object outside declared coverage')
            if name.endswith('received'):
                require(d['source'] in coverage['receive_sources'], 'Source outside declared coverage')
            if name.endswith('published'):
                require(d['role'] in coverage['publication_roles'], 'Role outside declared coverage')
        if ctx is not None and 'kind' in d.get('object', {}) and 'gossip_id' in d.get('message', {}):
            chain = ctx['data']['chain']; message = d['message']; obj = d['object']
            key = (chain['genesis_validators_root'], chain['genesis_time_unix_seconds'], ctx['data']['protocol'], ctx['data']['gossip_id_rule'], message['topic'], message['gossip_id'])
            known = objects_by_message.setdefault(key, {})
            for field, value in obj.items():
                if isinstance(value, dict):
                    continue  # An explicit root gap is not a conflicting root.
                require(field not in known or known[field] == value, 'Conflicting object identity for network message')
                known[field] = value
        if name.endswith('processed'):
            rec = receipts.get((d['receipt']['process_id'],d['receipt']['id']))
            if rec is None:
                result['unresolved_receipts'] += 1
                continue
            require(rec['context_id'] == r['context_id'], 'Receipt context changed')
            require(rec['data']['object_kind'] == d['object_kind'], 'Receipt kind mismatch')
            receipt_key = (d['receipt']['process_id'], d['receipt']['id'])
            if 'gossip_id' in d['message']:
                resolved = resolved_by_receipt.setdefault(receipt_key, d['message'])
                require(resolved == d['message'], 'Conflicting resolved IDs for one receipt')
            original_message = rec['data']['message']
            require(original_message == d['message'] or (original_message == {'missing':'not_exposed'} and 'gossip_id' in d['message']), 'Known receipt message changed')
            received = int(rec['data']['received']['mono_ns'])
            require(int(d['terminal']['mono_ns']) >= received, 'Terminal before receipt')
            for k in ['admitted','decode_started','decode_finished','validation_started','validation_finished']:
                if point(d[k]):
                    require(int(d[k]['mono_ns']) >= received, 'Processing before receipt')
    return result
