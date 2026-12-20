"""Diagnostic sidecar for the admitted host pathway. Never an approval."""
import base64
import hashlib
import json
from admission26 import check_limits
from event_bounds import bounds, count, EVENTS
from measurement import postflight
from exit_evidence import observations
from scope26 import validate_mount


def require(ok, reason):
    if not ok:
        raise ValueError(reason)


def digest(obj):
    encoded = json.dumps(obj, sort_keys=True, separators=(',', ':'), allow_nan=False).encode()
    return hashlib.sha256(encoded).hexdigest()


def check_peak(record):
    require(record['memory_read_order']=='current_then_peak_v1','memory read order')
    sequence = [record['admission_metrics'],record['before_release']['sample']['metrics']]
    sequence.extend(row['metrics'] for row in record['samples'])
    def count_bytes(raw):
        require(type(raw) is str and raw.isascii() and raw.isdecimal()
                and str(int(raw))==raw,'memory bytes')
        return int(raw)
    previous=0
    for metrics in sequence:
        peak=count_bytes(metrics['memory.peak'])
        require(peak>=previous and peak>=count_bytes(metrics['memory.current']),'leaf peak')
        previous=peak
    parent=[count_bytes(record[k]['counters']['memory.peak']) for k in ('parent_start','parent_end')]
    require(parent[1]>=max(parent[0],previous),'parent peak')
    # The anchor also contributes to parent usage. Never use it as a leaf measurement.


def review_stage(record, cleanup):
    result = postflight(record)
    flags = set(result['signals'])
    windows = {}
    invalid = result['measurement_validity'] == 'invalid'
    try:
        validate_mount(record['hierarchy'])
        require(record['monitor_status'] == 'sampled_missing_terminal', 'monitor')
        require(record['terminal_events'] == 'INCONCLUSIVE', 'unsupported_terminal')
        from docker_exit import verified
        require(verified(record['state']) and verified(record['attached_exit'])
                and record['state']==record['attached_exit'] and type(record['attach_status']) is int
                and record['state']['ExitCode'] == record['attach_status'], 'attach_exit')
        for name in ('stdout', 'stderr'):
            raw = base64.b64decode(record[name+'_b64'], validate=True)
            require(hashlib.sha256(raw).hexdigest() == record[name+'_sha256'] and
                    raw.decode('utf8') == record[name], 'log_mismatch')
        check_limits(record['admission_metrics'])
        check_peak(record)
        samples = record['samples']
        for sample in samples:
            metrics=sample['metrics']
            require(all(metrics[k]==record['admission_metrics'][k] for k in
                        ('memory.max','memory.swap.max','cpu.max','pids.max')), 'limit_drift')
            for field,event in EVENTS:
                count(metrics,field,event)
        start = record['monitor_started_at']
        require(record['parent_start']['t'] < start <= record['admitted_at'] <= record['released_at']
                <= start+record['elapsed'] <= record['exit_observed_at'] <= record['parent_end']['t'], 'monitor_clock')
        require(samples and all(x['leaf_inode'] == record['leaf_inode'] and
                record['released_at'] <= start+x['t'] <= start+record['elapsed'] for x in samples), 'sample_binding')
        times = [x['t'] for x in samples]
        require(times == sorted(set(times)), 'sample_order')
        if 'read_errno' in record:
            prior = record['state_at_read_loss']
            require(type(record['read_errno']) is int and record['read_errno'] in (2,3,19) and
                    start+times[-1] <= record['read_failed_at'] <= record['state_observed_at'] <= start+record['elapsed']
                    and verified(prior) and prior==record['state']
                    and all(prior[k] == record['state'][k] for k in ('StartedAt','FinishedAt','ExitCode','OOMKilled')),
                    'ambiguous_read_loss')
            flags.add('leaf_read_loss')
        else:
            require(not {'state_at_read_loss','read_failed_at','state_observed_at'} & record.keys(), 'lost_errno')
        observed = bounds(dict(record, cleanup=cleanup))
        require(record.get('admission_probe') is True, 'missing admission')
        evidence = result['event_floor'] = observations(record)
        for key, event_info in evidence['counters'].items():
            if event_info['first_positive'] in ('early','metrics','reap'):
                flags.add('late_observed_'+key)
            if event_info['signal'] == 'observed':
                invalid = True
        for field, event in EVENTS:
            require(count(record['admission_metrics'], field, event) == 0, 'bootstrap_event')
            first = count(samples[0]['metrics'], field, event)
            last = observed['counts'][event]['leaf_last']
            upper = observed['counts'][event]['parent_increment']
            floor = evidence['counters'][event]
            windows[event] = dict(through_first=first, sampled_increment=last-first,
                                  late_increment=floor['observed_minimum']-last,
                                  unresolved_upper=floor['unresolved_parent_delta'])
            if windows[event]['unresolved_upper']:
                flags.add('unattributed_'+event)
            if event == 'oom_kill' and record['state']['OOMKilled'] and not upper:
                flags.add('oom_conflict')
                invalid = True
    except (ValueError, KeyError, TypeError, IndexError, AttributeError) as exc:
        invalid = True
        flags.add('evidence_invalid')
        result['evidence_error'] = str(exc)
    if record.get('cancel_signal'):
        flags.add('cancelled')
        invalid = True
    return dict(result, signals=sorted(flags), event_windows=windows, execution_id=record.get('execution_id'),
                raw_record_sha256=digest(record), measurement_validity='invalid' if invalid else 'INCONCLUSIVE',
                rule='admission-diagnostic-v4')


def summarize(cell, stages):
    rows = cell['records']
    require(cell['synthetic'] is True and cell['attempt']=='1', 'scope')
    require([r['stage'] for r in rows] == stages and len(stages) == len(set(stages)) == 9, 'stages')
    for key in ('container','execution_id','parent','anchor'):
        require(len({r[key] for r in rows}) == len(rows), 'reused '+key)
    previous = 0
    for r in rows:
        require(all(r[k]==cell[k] for k in ('commit','run_id','attempt','image','fingerprint','synthetic'))
                and r['python_version']==cell['key'][1], 'cell identity')
        require(r['anchor_before']['t'] > previous, 'overlap')
        previous = r['anchor_after']['t']
    checks = [review_stage(r,cell['cleanup']) for r in rows]
    invalid = any(r['measurement_validity']=='invalid' for r in checks)
    return dict(scope='synthetic',cell_sha256=digest(cell),key=cell['key'],run_id=cell['run_id'],
                commit=cell['commit'],attempt=cell['attempt'],stages=checks,
                measurement_validity='invalid' if invalid else 'INCONCLUSIVE',
                installation_endpoint=None,import_endpoint=None,production_eligible=False)
