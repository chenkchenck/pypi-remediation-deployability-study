"""Host observations through cgroup deletion. Never certify a terminal state."""
import errno
import math
from admission26 import check_limits
from event_bounds import EVENTS, fields, unsigned


def require(value, name):
    if not value:
        raise ValueError(name)


def continuity(r, w):
    # A failed file read may leave an ordered prefix of whole files. It may
    # never remove individual counters from a successfully read file.
    points = [r['admission_metrics'],r['before_release']['sample']['metrics']]
    points.extend(x['metrics'] for x in r['samples'])
    for file in ('memory.events','pids.events'):
        start,end = [fields(r[k]['counters'][file]) for k in ('parent_start','parent_end')]
        series = [fields(p[file]) for p in points]
        series.extend(fields(w[p][file]) for p in ('early','metrics') if file in w.get(p,{}))
        require(all(row.keys()==start.keys() for row in [end,*series]),'event inventory drift')
        for key in start:
            values = [row[key] for row in series]
            require(values==sorted(values),'event rollback')
            require(values[-1]<=end[key]-start[key],'event exceeds parent')
    initial = fields(w['initial'])
    for field in ('initial','empty_before','empty_after'):
        if field in w:
            value = fields(w[field])
            require(value.keys()==initial.keys() and value['populated']==int(field=='initial')
                    and value.get('frozen',0)==0,'population or freeze state')


def compare_reap(r, second):
    """Order only disjoint windows. A partial read still preserves complete files."""
    if not second:
        return
    reap = r['reap_watch']
    end = reap.get('finished', reap.get('failed_at'))
    leaf = r['leaf_watch']
    windows = []
    previous = r['released_at']
    for sample in r['samples']:
        completion = r['monitor_started_at'] + sample['t']
        windows.append((previous, completion, sample['metrics']))
        previous = completion
    if leaf.get('early'):
        windows.append((leaf['woke'], leaf.get('early_at', leaf.get('failed_at')), leaf['early']))
    if leaf.get('metrics'):
        windows.append((leaf['drained'], leaf.get('sampled', leaf.get('failed_at')), leaf['metrics']))
    for start, stop, data in windows:
        if stop < reap['woke']:
            earlier = True
        elif end < start:
            earlier = False
        else:
            continue
        for file in second.keys() & data.keys():
            counters = fields(data[file])
            low, high = (counters, second[file]) if earlier else (second[file], counters)
            require(all(value <= high[key] for key, value in low.items()), 'reap counter rollback')


def observations(r):
    w = r['leaf_watch']
    b = r['before_release']
    require(all(w[k] == r[k] and type(w[k]) is type(r[k])
                for k in ('container', 'execution_id', 'leaf_inode')), 'watch identity')
    require(b['status'] == 'verified' and b['inode'] == r['leaf_inode']
            and b['pid'] == r['bootstrap_pid'] and type(b['pid']) is int and b['pid'] > 1,
            'bootstrap identity')
    check_limits(b['sample']['metrics'])
    continuity(r,w)
    times = [r['admitted_at'], w['armed'], b['started'],
             r['monitor_started_at'] + b['sample']['t'], b['finished'], r['release_requested_at']]
    require(times[-1] <= r['released_at'], 'release clock')
    state = w['status']
    require(state in ('observed_empty', 'unavailable', 'no_notification', 'unresolved_pids'),
            'watch failure')
    keys = {'container','execution_id','leaf_inode','initial','status','armed'}
    if state != 'no_notification':
        keys.update(('woke','mask'))
        times.append(w['woke'])
        require(type(w['mask']) is int and w['mask'] in (2,10,18,26), 'poll')
    if 'empty_before' in w:
        keys.update(('empty_before','early'))
        require('woke' in w, 'missing notification')
        require(set(w['early']) in (set(), {'memory.events'}, {'memory.events','pids.events'}),
                'early sequence')
        if len(w['early']) == 2:
            keys.update(('early_at','pending'))
            times.append(w['early_at'])
            require(type(w['pending']) is list and len(w['pending']) <= 100, 'pending size')
            # The hundredth positive read returns unresolved_pids without
            # another syscall. A later read failure cannot occur on this path.
            require((len(w['pending']) == 100) == (state == 'unresolved_pids'), 'poll limit')
            for item in w['pending']:
                require(set(item)=={'pids','at'} and 0 < unsigned(item['pids']) <= 128
                        and item['at'] > times[-1], 'pending pid')
                times.append(item['at'])
    if 'drained' in w:
        keys.update(('drained','metrics'))
        require('pending' in keys and len(w['pending']) < 100, 'drain sequence')
        times.append(w['drained'])
        files = ('memory.events','pids.events','pids.current')
        data = w['metrics']
        require(set(data) == set(files[:len(data)]) and
                ('pids.current' not in data or data['pids.current'] == '0'), 'drain fields')
    if state == 'observed_empty':
        keys.update(('empty_after','sampled'))
        require('drained' in w and len(w['metrics']) == 3
                and 'empty_after' in w, 'incomplete observation')
        times.append(w['sampled'])
    elif state == 'unavailable':
        keys.update(('failed_at','errno','error'))
        require(type(w['errno']) is int and w['errno'] in (errno.ENODEV,errno.ESRCH,errno.ENOENT)
                and type(w['error']) is str and w['error'], 'loss evidence')
        times.append(w['failed_at'])
    elif state == 'unresolved_pids':
        require('drained' not in w and len(w['pending']) == 100, 'unresolved drain')
    require(set(w) == keys, 'watch fields')
    times.append(r['parent_end']['t'])
    require(all(type(t) in (float, int) and math.isfinite(t) and t >= 0 for t in times)
            and times == sorted(times), 'watch chronology')

    from reap_evidence import validate
    second = validate(r)
    compare_reap(r, second)
    result = {}
    for field, event in EVENTS:
        require(fields(b['sample']['metrics'][field])[event] == 0, 'pre-release event')
        values = [('sample', fields(x['metrics'][field])[event]) for x in r['samples']]
        for phase in ('early','metrics'):
            if field in w.get(phase, {}):
                values.append((phase, fields(w[phase][field])[event]))
        high = r['parent_delta'][event]
        readings = [v for _,v in values]
        require(readings and readings == sorted(readings) and readings[-1] <= high, 'counter order')
        if state == 'observed_empty':
            require(readings[-1] == high, 'parent disagreement')
        # Read windows may overlap. Do not impose a fictitious ordering.
        if field in second:
            other = second[field][event]
            if r['reap_watch']['status']=='empty_at_reap':
                require(other == high, 'reap disagreement')
            if other > readings[-1]:
                readings.append(other)
                values.append(('reap',other))
        first = next((p for p,n in values if n), None)
        result[event] = dict(first_positive=first, observed_minimum=readings[-1],
                             unresolved_parent_delta=high-readings[-1],
                             signal='observed' if first else 'possible' if high else 'not_observed')
    return dict(execution_id=r['execution_id'], counters=result, terminal_read=state,
                measurement_validity='INCONCLUSIVE', production_eligible=False)
