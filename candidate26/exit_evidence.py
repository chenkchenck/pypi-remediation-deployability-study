"""Host observations through cgroup deletion. Never certify a terminal state."""
import errno
import math
from admission26 import check_limits
from event_bounds import EVENTS, count


def require(value, name):
    if not value:
        raise ValueError(name)


def counters(metrics, file, event):
    for line in metrics[file].splitlines():
        _, value = line.split()
        require(value.isascii() and value.isdecimal(), 'counter encoding')
    return count(metrics, file, event)


def observations(r):
    w = r['leaf_watch']
    b = r['before_release']
    require(all(w[k] == r[k] and type(w[k]) is type(r[k])
                for k in ('container', 'execution_id', 'leaf_inode')), 'watch identity')
    require(b['status'] == 'verified' and b['inode'] == r['leaf_inode']
            and b['pid'] == r['bootstrap_pid'] and type(b['pid']) is int and b['pid'] > 1,
            'bootstrap identity')
    check_limits(b['sample']['metrics'])
    require(counters(w, 'initial', 'populated') == 1, 'initial population')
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
        require(type(w['mask']) is int and w['mask'] & 2 and not w['mask'] & 32, 'poll')
    if 'empty_before' in w:
        keys.update(('empty_before','early'))
        require('woke' in w and counters(w, 'empty_before','populated') == 0, 'still populated')
        require(set(w['early']) in (set(), {'memory.events'}, {'memory.events','pids.events'}),
                'early sequence')
        if len(w['early']) == 2:
            keys.update(('early_at','pending'))
            times.append(w['early_at'])
            require(type(w['pending']) is list and len(w['pending']) <= 100, 'pending size')
            for item in w['pending']:
                require(item['pids'].isdecimal() and 0 < int(item['pids']) <= 128
                        and item['at'] > times[-1], 'pending pid')
                times.append(item['at'])
    if 'drained' in w:
        keys.update(('drained','metrics'))
        require('pending' in keys and len(w['pending']) < 100, 'drain sequence')
        times.append(w['drained'])
        fields = ('memory.events','pids.events','pids.current')
        data = w['metrics']
        require(set(data) == set(fields[:len(data)]) and
                ('pids.current' not in data or data['pids.current'] == '0'), 'drain fields')
    if state == 'observed_empty':
        keys.update(('empty_after','sampled'))
        require('drained' in w and len(w['metrics']) == 3
                and counters(w, 'empty_after','populated') == 0, 'incomplete observation')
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

    result = {}
    for field, event in EVENTS:
        require(counters(b['sample']['metrics'],field,event) == 0, 'pre-release event')
        values = [('sample', counters(x['metrics'],field,event)) for x in r['samples']]
        for phase in ('early','metrics'):
            if field in w.get(phase, {}):
                values.append((phase, counters(w[phase],field,event)))
        high = r['parent_delta'][event]
        readings = [v for _,v in values]
        require(readings and readings == sorted(readings) and readings[-1] <= high, 'counter order')
        if state == 'observed_empty':
            require(readings[-1] == high, 'parent disagreement')
        first = next((p for p,n in values if n), None)
        result[event] = dict(first_positive=first, observed_minimum=readings[-1],
                             unresolved_parent_delta=high-readings[-1],
                             signal='observed' if first else 'possible' if high else 'not_observed')
    return dict(execution_id=r['execution_id'], counters=result, terminal_read=state,
                measurement_validity='INCONCLUSIVE', production_eligible=False)
