"""Diagnostic sidecar for the admitted host pathway. Never an approval."""
import base64
import hashlib
import json
from admission26 import check_limits
from event_bounds import bounds, count, EVENTS, fields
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


def drain_observation(record, reap=False):
    """Bound a read to the depopulated leaf, without extrapolating to deletion."""
    watch,name,empty,end=(('reap_watch','reap_peak','empty_at_reap','finished') if reap else
                          ('leaf_watch','drain_peak','observed_empty','sampled'))
    w=record[watch]
    if name not in record:
        return 'not_recorded'
    p=record[name]
    ids={'leaf_inode','container','execution_id'}
    require(w['status']==empty and
            all(type(p[k]) is type(record[k]) and p[k]==record[k]==w[k] for k in ids),
            'drain identity')
    require(all(type(p[k]) in (int,float) for k in ('started','finished')) and
            w[end]<=p['started']<=p['finished']<=record['parent_end']['t'],
            'drain clock')
    fields=ids|{'started','finished','status'}
    if p['status']=='unavailable':
        require(set(p)==fields|{'errno'} and type(p['errno']) is int
                and p['errno'] in (2,3,19),'drain loss')
        return 'unavailable'
    require(p['status']=='observed' and set(p)==fields|{'raw'},'drain fields')
    raw=p['raw']
    require(type(raw) is str and raw.isascii() and raw.isdecimal()
            and str(int(raw))==raw,'drain encoding')
    peak=int(raw)
    require(0<peak<=int(record['parent_end']['counters']['memory.peak'])
            and peak>=int(record['before_release']['sample']['metrics']['memory.peak']),
            'drain bounds')
    # scope26.sample stamps completion, not start. An overlapping read
    # cannot be ordered. Serialized samples begin after the previous stamp.
    previous=record['released_at']
    for sample in record['samples']:
        finished=record['monitor_started_at']+sample['t']
        value=int(sample['metrics']['memory.peak'])
        if finished<p['started']:
            require(value<=peak,'post-drain peak below completed sample')
        if p['finished']<previous:
            require(peak<=value,'sample peak below completed drain')
        previous=finished
    return 'observed'


def memory_envelope(record):
    """Parent interval is an upper bound. A max charge can succeed after reclaim."""
    from parent_watch import review_recorded
    review_recorded(record)
    name='memory.events'
    start,end=[fields(record[k]['counters'][name]) for k in ('parent_start','parent_end')]
    watch=record['parent_watch']
    local=[fields(watch[k]['raw'][name+'.local']) for k in ('before','after')]
    anchors=[fields(record[k]['counters'][name]) for k in ('anchor_before','anchor_after')]
    snapshots=[record['admission_metrics'],record['before_release']['sample']['metrics']]
    snapshots.extend(x['metrics'] for x in record['samples'])
    leaf=[fields(x[name]) for x in snapshots]
    for phase in ('early','metrics'):
        if name in record['leaf_watch'].get(phase,{}):
            leaf.append(fields(record['leaf_watch'][phase][name]))
    reap=record['reap_watch'].get('raw',{})
    if 'memory' in reap:
        leaf.append(fields(reap['memory']))
    require('max' in start and all(x.keys()==start.keys() for x in [end,*local,*anchors,*leaf]),
            'memory inventory')
    out={}
    for event in ('max','high','oom_group_kill'):
        if event not in start:
            continue
        total=end[event]-start[event]
        own=local[1][event]-local[0][event]
        require(0<=own<=total and anchors[0][event]==anchors[1][event],
                'memory attribution')
        floor=max(x[event] for x in leaf)
        require(floor<=total-own,'memory exceeds descendants')
        out[event]=dict(parent_increment=total,parent_local=own,leaf_minimum=floor,
                        unattributed=total-own-floor)
    return out


def review_stage(record, cleanup):
    return _review_stage(record, lambda: bounds(dict(record, cleanup=cleanup)))


def check_cold_transition(record):
    """Stop the synthetic cold path before the next stage, without certifying the cell."""
    from event_bounds import stage_bounds
    from pipeline_export import verify_admission
    require(record['synthetic'] is True and record['production_eligible'] is False
            and record['attempt']=='1' and record['admission_probe'] is True, 'cold scope')
    require(record.get('failure_category') is None and not record.get('network_denied_events')
            and not record.get('timeout') and 'cancel_signal' not in record, 'cold anomaly')
    review = _review_stage(record, lambda: stage_bounds(record))
    require(review['observed_exit']==0 and review['measurement_validity']=='INCONCLUSIVE'
            and set(review['signals']) <= {'leaf_terminal_unproven','leaf_read_loss'},
            'cold host evidence')
    verify_admission(record)


def _review_stage(record, read_bounds):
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
        observed = read_bounds()
        require(record.get('admission_probe') is True, 'missing admission')
        evidence = result['event_floor'] = observations(record)
        require('run_id' not in record or 'parent_watch' in record,'missing parent monitor')
        if 'parent_watch' in record:
            pressure=result['memory_envelope']=memory_envelope(record)
            for event,counts in pressure.items():
                for key in ('parent_local','leaf_minimum','unattributed'):
                    if counts[key]:
                        flags.add('memory_'+event+'_'+key)
                        invalid=True
        require(record.get("peak_protocol")=="post-drain-v1","peak protocol")
        status=drain_observation(record)
        require(status!="not_recorded" or record["leaf_watch"]["status"]!="observed_empty",
                "missing drain peak")
        second=drain_observation(record,True)
        require(second!="not_recorded" or record["reap_watch"]["status"]!="empty_at_reap",
                "missing reap peak")
        result.update(drain_peak_status=status,reap_peak_status=second)
        if status==second=="observed":
            a,b=record["drain_peak"],record["reap_peak"]
            for first,last in ((a,b),(b,a)):
                if first["finished"]<last["started"]:
                    require(int(first["raw"])<=int(last["raw"]),"peak regression")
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
                rule='admission-diagnostic-v6')


def check_fixture_report(rows, key):
    """Reparse the admitted offline fixture only. Real targets have a different plan."""
    from report_guard import LIMIT, decode
    versions = {'3.11': '24.0', '3.12': '25.0.1', '3.13': '26.2.2'}
    version = key[1]
    require(version in versions and key == ['synthetic-fixture', version, 'linux/amd64'], 'fixture key')
    require([i for i,r in enumerate(rows) if any(k.startswith('report') for k in r)] == [4],
            'report placement')
    row = rows[4]
    require(row['stage'] == 'dependency_resolution' and
            row['execution_id'] == 'fixture-'+version+'-dependency_resolution', 'resolution identity')
    fields = {'report_b64','report_directory','report_sha256','report'}
    require({k for k in row if k.startswith('report')} == fields, 'report inventory')
    directory = row['report_directory']
    require(type(directory) is list and len(directory)==2 and
            all(type(i) is int and i>0 for i in directory), 'report directory')
    data = base64.b64decode(row['report_b64'], validate=True)
    require(0<len(data)<LIMIT and hashlib.sha256(data).hexdigest()==row['report_sha256'], 'report digest')
    target = dict(canonical_name='fixture', canonical_version='1',
                  artifact_filename='fixture-1-py3-none-any.whl',
                  artifact_sha256='921c97e25521a06404038c2712fac80266a90e990304ab8b6b83b52e8995dc4a')
    doc = decode(data,target,version)
    require(digest(doc)==digest(row['report']), 'parser disagreement')
    require(doc['pip_version']==versions[version], 'fixture pip')
    require(len(doc['install'])==1 and doc['install'][0]['is_yanked'] is False, 'fixture closure')


def summarize(cell, stages):
    rows = cell['records']
    require(cell['synthetic'] is True and cell['attempt']=='1', 'scope')
    require([r['stage'] for r in rows] == stages and len(stages) == len(set(stages)) == 9, 'stages')
    for key in ('container','execution_id','parent','anchor'):
        require(len({r[key] for r in rows}) == len(rows), 'reused '+key)
    check_fixture_report(rows, cell['key'])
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
