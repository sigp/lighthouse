"""Check recorded summary occurrence and local ordering."""
from reference.cl_lifecycle import require


def point(value):
    return 'mono_ns' in value


def check_summary(record, boundaries, *other_chains):
    """Check each ordered chain independently up to the same closure."""
    closed = record['data']['closed']['at']
    require(closed['process_id'] == record['process_id'], 'Closure clock is not the emitter')
    require(record['timestamp_unix_ns'] == closed['unix_ns'], 'Source event time differs from occurrence')
    for chain in (boundaries, *other_chains):
        clocks = {}
        for value in (*chain, closed):
            if point(value):
                process = value['process_id']
                now = int(value['mono_ns'])
                require(now >= clocks.get(process, now), 'Reversed monotonic boundaries')
                clocks[process] = now
