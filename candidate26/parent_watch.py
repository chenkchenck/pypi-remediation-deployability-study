"""Pin the surviving host cgroup across a stage. No leaf-terminal inference."""
import os
import time
from contextlib import contextmanager, ExitStack

from scope26 import hierarchy, validate_mount

FIELDS = ('cgroup.stat', 'cgroup.procs', 'pids.current', 'memory.events',
          'memory.events.local', 'pids.events')
EVENTS = (('memory.events', 'oom'), ('memory.events', 'oom_kill'), ('pids.events', 'max'))


def require(ok, reason):
    if not ok:
        raise ValueError(reason)


def fields(text):
    rows = [line.split() for line in text.splitlines()]
    require(rows and all(len(row) == 2 and row[1].isascii() and row[1].isdecimal()
                         for row in rows), 'counter encoding')
    values = dict(rows)
    require(len(rows) == len(values), 'duplicate counter')
    return {k: int(v) for k, v in values.items()}


def identity(fd):
    stat = os.fstat(fd)
    return [stat.st_dev, stat.st_ino]


def snapshot(root, directory, descriptors):
    start = time.monotonic()
    mount = hierarchy()
    stat = root.stat(follow_symlinks=False)
    require(identity(directory) == [stat.st_dev, stat.st_ino], 'parent replaced')
    raw = {}
    for name, fd in descriptors.items():
        data = os.pread(fd, 4096, 0)
        require(len(data) < 4096 and (data.endswith(b'\n') or
                (name == 'cgroup.procs' and not data)), 'short parent read')
        raw[name] = data.decode('ascii')
    return dict(start=start, end=time.monotonic(), mount=mount, parent=identity(directory),
                files={k: identity(fd) for k, fd in descriptors.items()}, raw=raw)


def check_point(point, reference):
    validate_mount(point['mount'])
    dev, ino = point['parent']
    require(type(dev) is int and type(ino) is int and ino == reference['inode'], 'parent inode')
    raw = point['raw']
    require(set(raw) == set(point['files']) == set(FIELDS), 'file inventory')
    ids = list(point['files'].values())
    require(all(type(d) is int and d == dev and type(i) is int and i > 0 for d,i in ids)
            and len({ino, *(i for _,i in ids)}) == len(ids)+1, 'file identity')
    counts = fields(raw['cgroup.stat'])
    require(counts['nr_descendants'] == 1 and raw['cgroup.procs'] == ''
            and raw['pids.current'] == '1\n' and reference['counters']['pids.current'] == '1',
            'surviving tasks')
    for name, event in EVENTS:
        require(fields(raw[name])[event] == fields(reference['counters'][name])[event],
                'parent reading conflict')
    local = fields(raw['memory.events.local'])
    require(local['oom'] == local['oom_kill'] == 0, 'local parent event')


def verify(record):
    watch = record['parent_watch']
    before, after = watch['before'], watch['after']
    pre, post = record['parent_start'], record['parent_end']
    require(watch['execution_id'] == record['execution_id'] and watch['parent'] == record['parent']
            and watch['anchor'] == record['anchor'], 'stage binding')
    check_point(before, pre)
    check_point(after, post)
    require(all(before[k] == after[k] for k in ('mount','parent','files')), 'parent continuity')
    require(pre['t'] <= before['start'] <= before['end'] < post['t'] <= after['start'] <= after['end']
            <= record['anchor_after']['t'], 'parent chronology')
    if record.get('admission_probe') is True:
        require(before['end'] < record['admitted_at'] <= record['released_at'] < post['t']
                and record['hierarchy'] == before['mount'], 'admission span')
    require(record['removed'] is True and pre['children'] == post['children'] ==
            ['docker-'+record['anchor']+'.scope'], 'teardown')
    for name,event in EVENTS:
        delta = fields(after['raw'][name])[event] - fields(before['raw'][name])[event]
        require(delta >= 0 and type(record['parent_delta'][event]) is int
                and record['parent_delta'][event] == delta, 'parent delta')
    require('recovery' in watch and 'close' in watch, 'missing recovery')
    require(recovery_state(record) == watch['recovery_state'], 'recovery state')
    require(watch['close']['end'] <= record['anchor_after']['t'], 'late close')
    # Dying groups have no live processes but may still hold resources.
    return dict(interval='parent_only', leaf_terminal='INCONCLUSIVE', production_eligible=False,
                dying_after=fields(after['raw']['cgroup.stat'])['nr_dying_descendants'])


@contextmanager
def observe_parent(root, record):
    watch = record['parent_watch'] = dict(parent=record['parent'], anchor=record['anchor'],
                                           execution_id=record['execution_id'], status='opening')
    with ExitStack() as stack:
        def opened(name, flags=0, directory=None):
            fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | flags, dir_fd=directory)
            stack.callback(os.close, fd)
            return fd
        try:
            directory = opened(root, os.O_DIRECTORY)
            descriptors = {k: opened(k, directory=directory) for k in FIELDS}
            watch['before'] = snapshot(root, directory, descriptors)
            check_point(watch['before'], record['parent_start'])
            require(dying(watch['before']) == 0, 'dirty baseline')
            watch['status'] = 'armed'
            yield lambda: snapshot(root, directory, descriptors)
            watch['result'] = verify(record)
            watch['status'] = 'recorded'
        except BaseException as exc:
            watch.update(status='incomplete', error_type=type(exc).__name__, errno=getattr(exc,'errno',None))
            raise


def dying(point):
    return fields(point['raw']['cgroup.stat'])['nr_dying_descendants']


def settle(record, read):
    """Poll only after removal. Keep the immediate snapshot even on timeout."""
    watch = record['parent_watch']
    point = watch['after']
    samples = watch['recovery'] = []
    for delay in (.01, .02, .04, .08, .12, .13):
        if not dying(point) or time.monotonic() - watch['after']['end'] >= .4:
            break
        time.sleep(delay)
        point = read()
        samples.append(point)
    # Independent reread even on the fast path. No inference about a lost leaf.
    watch['close'] = read()
    watch['recovery_state'] = recovery_state(record)


def recovery_state(record):
    watch = record['parent_watch']
    require(dying(watch['before']) == 0, 'dirty baseline')
    baseline = fields(watch['before']['raw']['cgroup.stat'])
    controllers = {k for k in baseline if k.startswith('nr_dying_subsys_')}
    if 'run_id' in record:
        require({'nr_dying_subsys_memory', 'nr_dying_subsys_cpu', 'nr_dying_subsys_pids'}
                <= controllers, 'missing controller accounting')
    require(all(baseline[k] == 0 for k in controllers), 'dirty controller baseline')
    last = watch['after']
    samples = watch['recovery']
    require(type(samples) is list and len(samples) <= 6, 'recovery count')
    # One isolated leaf was removed. Controller teardown can lag process
    # exit. Any inconsistent snapshot is insufficient evidence of recovery.
    for point in [last, *samples, watch['close']]:
        stats = fields(point['raw']['cgroup.stat'])
        require(stats.keys() == baseline.keys(), 'controller inventory drift')
        require(all(stats[k] <= stats['nr_dying_descendants'] <= 1 for k in controllers),
                'controller teardown conflict')
    for point in [*samples, watch['close']]:
        require(last['end'] <= point['start'] <= point['end'], 'recovery chronology')
        require(all(last[k] == point[k] for k in ('mount','parent','files')), 'recovery identity')
        check_point(point, record['parent_end'])
        require(dying(point) <= dying(last) <= 1, 'new descendant')
        for name in ('memory.events','memory.events.local','pids.events'):
            require(fields(last['raw'][name]) == fields(point['raw'][name]), 'late event')
        last = point
    return 'pending' if dying(last) else 'parent_reclaimed'


def review_recorded(record):
    """Recompute persisted parent evidence. Dying groups do not imply live tasks."""
    watch = record['parent_watch']
    require(watch['status'] == 'recorded' and 'error_type' not in watch, 'parent monitor incomplete')
    derived = verify(record)
    saved = watch['result']
    require(saved == derived and all(type(saved[k]) is type(v) for k,v in derived.items()),
            'parent review drift')
    for name in ('memory.events','pids.events'):
        before, after = (fields(watch[k]['raw'][name]) for k in ('before','after'))
        require(before.keys() == after.keys() and all(after[k] >= n for k,n in before.items()),
                'parent counter reset')
        for point, ref in ((before,'parent_start'),(after,'parent_end')):
            require(point == fields(record[ref]['counters'][name]), 'parent counter drift')
    closing = fields(watch['close']['raw']['cgroup.stat'])
    return dict(derived, recovery_state=watch['recovery_state'],
                dying_at_close=closing['nr_dying_descendants'],
                dying_controllers={k.removeprefix('nr_dying_subsys_'):v for k,v in closing.items()
                                   if k.startswith('nr_dying_subsys_')})
