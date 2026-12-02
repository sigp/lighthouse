# Pinned readiness checks from pq-measurement-spec 31f70ac.
"""Additional stage-reference checks; not source-hook or clock-accuracy certification."""
from cl_metadata import check_sequence, require


def compatible_object(left, right):
    for key in left.keys() & right.keys():
        if isinstance(left[key], dict) or isinstance(right[key], dict):
            continue  # Explicit unavailable roots do not resolve identity.
        require(left[key] == right[key], 'Conflicting stage object identity')


def check_readiness_sequence(records):
    result = check_sequence(records)
    result.update(unresolved_stage_receipts=0, unresolved_stage_attempts=0)
    unique = {(r['process_id'], r['event_seq']): r for r in records}
    contexts, receipts, attempts = {}, {}, {}
    for r in unique.values():
        d = r['data']
        if r['event_name'] == 'eth.cl.context':
            contexts[(r['process_id'], r['context_id'])] = r
        if r['event_name'] == 'eth.cl.object_received':
            receipts[(r['process_id'], d['receipt']['id'])] = r
        if r['event_name'] == 'eth.cl.object_processed':
            attempts[(r['process_id'], d['attempt']['id'])] = r
    hook_for_stage = {'import': 'import', 'data_availability': 'payload_available', 'execution': 'execution_validation'}
    for r in unique.values():
        if r['event_name'] != 'eth.cl.object_stage':
            continue
        d = r['data']
        ctx = contexts.get((r['process_id'], r['context_id']))
        if ctx:
            coverage = next(c for c in ctx['data']['coverage'] if c['object_kind'] == d['object_kind'])
            require(coverage['hooks'][hook_for_stage[d['stage']]]['status'] == 'available', 'Stage contradicts hook coverage')
        for key, table, counter, time_key in [
            ('related_receipt', receipts, 'unresolved_stage_receipts', 'received'),
            ('related_attempt', attempts, 'unresolved_stage_attempts', 'admitted'),
        ]:
            link = d[key]
            if 'missing' in link:
                continue
            target = table.get((link['process_id'], link['id']))
            if target is None:
                result[counter] += 1
                continue
            td = target['data']
            require(target['node_id'] == r['node_id'], 'Stage linked to another node identity')
            require(td['object_kind'] == d['object_kind'], 'Stage reference kind mismatch')
            require(int(d['observed']['mono_ns']) >= int(td[time_key]['mono_ns']), 'Stage precedes its cause')
            if 'gossip_id' in td['message'] and 'gossip_id' in d['message']:
                require(td['message'] == d['message'], 'Stage reference message conflict')
            if 'object' in td:
                compatible_object(td['object'], d['object'])
            target_ctx = contexts.get((target['process_id'], target['context_id']))
            if ctx and target_ctx:
                require(ctx['data']['chain'] == target_ctx['data']['chain'], 'Stage reference network conflict')
            if key == 'related_attempt' and 'id' in d['related_receipt']:
                require(td['receipt'] == d['related_receipt'], 'Stage receipt and attempt disagree')
    return result
