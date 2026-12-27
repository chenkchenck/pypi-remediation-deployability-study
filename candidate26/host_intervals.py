"""Non-overlapping engineering timings. No extrapolation to package outcomes."""
from math import isfinite

def partition(row):
    t=row['host_intervals']
    watch=row['parent_watch']
    boundaries=[
        ('anchor_setup',t['begin']),
        ('client_create_and_prepare',t['ready']),
        ('start_until_observed',row['monitor_started_at']),
        ('admission_checks',t['checks_begin']),
        ('release_to_exit_observation',row['released_at']),
        ('client_finalize',row['exit_observed_at']),
        ('parent_check',t['client_end']),
        ('recovery_recheck',watch['after']['end']),
        ('anchor_finalize',watch['close']['end']),
        ('end',t['end'])]
    values=[v for _,v in boundaries]
    if not all(type(v) in (int,float) and isfinite(v) and v>=0 for v in values) or values!=sorted(values):
        raise ValueError('invalid host timeline')
    if not (t['begin']<=row['anchor_before']['t']<=watch['before']['end']<=t['ready']
            and t['checks_begin']<=row['admitted_at']<=row['release_requested_at']<=row['released_at']
            and t['client_end']<=row['parent_end']['t']<=watch['after']['start']<=watch['after']['end']
            and watch['close']['end']<=row['anchor_after']['t']<=t['end']):
        raise ValueError('host timeline conflict')
    return {key:b-a for (key,a),(_,b) in zip(boundaries,boundaries[1:])}


def review_sequence(rows):
    """Reject gaps in the accounting fields or parallel use of a runner."""
    from math import fsum
    previous=None
    totals={}
    for row in rows:
        parts=partition(row)
        if row['host_seconds']!=parts or any(type(v) is not float for v in row['host_seconds'].values()):
            raise ValueError('host cost mismatch')
        t=row['host_intervals']
        if previous is not None and previous>t['begin']:
            raise ValueError('overlapping host intervals')
        previous=t['end']
        for key,seconds in parts.items():
            totals.setdefault(key,[]).append(seconds)
    return {k:fsum(v) for k,v in totals.items()}
