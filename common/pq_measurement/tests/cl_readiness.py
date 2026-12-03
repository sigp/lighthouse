# Pinned readiness checks from pq-measurement-spec efdd060, tools/readiness.py.
"""Additional stage-reference checks; not source-hook or clock-accuracy certification."""
from cl_metadata import check_sequence, point, require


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
            ('related_attempt', attempts, 'unresolved_stage_attempts', 'submitted'),
        ]:
            link = d[key]
            if 'missing' in link:
                continue
            target = table.get((link['process_id'], link['id']))
            if target is None:
                result[counter] += 1
                continue
            td = target['data']
            if not point(td[time_key]):
                continue
            require(int(d['observed']['mono_ns']) >= int(td[time_key]['mono_ns']), 'Stage precedes its cause')
    return result
