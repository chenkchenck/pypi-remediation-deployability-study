"""Runner-local interlock for trusted offline fault exercises, never authorization."""
from contextlib import contextmanager
from pathlib import Path
import os
import time
import hashlib
import json
import re
import math

from cell26 import allocated
from volume_guard import claim, save
from stage_review import require


def folder():
    return Path(os.environ['RUNNER_TEMP'])/'stage2-volumes'


def digest(data):
    return hashlib.sha256(data).hexdigest()


def binding(cell):
    guard = cell['volume_guard']
    b = guard['binding']
    require(guard['status']=='held' and cell['synthetic'] is True and
            re.fullmatch('[a-f0-9]{32}', b['id']) and b == dict(
                id=b['id'], run=os.environ['GITHUB_RUN_ID'], attempt='1',
                commit=os.environ['GITHUB_SHA'], job='evidence', execution=None, cell=cell['key'])
            and cell['run_id']==b['run'] and cell['commit']==b['commit']
            and cell['attempt']==b['attempt'], 'offline binding')
    rows = cell['records']
    require(cell['cleanup'] is True and cell['detached'] is True and rows and
            all(r['removed'] is True and r['anchor_removed'] is True and
                r['forced_offline'] is True and r['parent_watch']['status']=='recorded'
                and 'cancel_signal' not in r and not r.get('timeout') for r in rows), 'offline cleanup')
    ids = [r['execution_id'] for r in rows]
    require(len(ids)==len(set(ids)) and all(re.fullmatch('[0-9a-f]{32}', x) for x in ids), 'offline IDs')
    return b, ids


@contextmanager
def exercise(cell, path, review):
    try:
        with claim(cell):
            with allocated(cell) as root:
                yield root
            b, ids = binding(cell)
            raw = save(path, cell)
            require(digest(path.read_bytes())==raw, 'raw drift')
            diagnostic = review(cell)
            audit = save(path.with_suffix('.audit.json'),dict(diagnostic,archive_sha256=raw))
            save(folder()/(b['id']+'.capture.json'), dict(binding=b, executions=ids,
                 start_sha256=cell['volume_guard']['start_sha256'], filename=path.name,
                 raw_sha256=raw, audit_sha256=audit, at=time.monotonic()))
        guard = cell['volume_guard']
        end = folder()/(b['id']+'.end.json')
        require(guard['status']=='released' and not os.path.lexists(folder()/'active.json')
                and digest(end.read_bytes())==guard['end_sha256'], 'release incomplete')
        verify_one(path)
    except BaseException as exc:
        save(path.with_suffix('.incomplete.json'),dict(cell,failure=repr(exc),complete=False))
        raise


def canonical(data):
    value = json.loads(data)
    require(json.dumps(value, sort_keys=True, allow_nan=False).encode()==data, 'receipt encoding')
    return value


def verify_one(path):
    side = path.with_suffix('.audit.json')
    require(all(p.is_file() and not p.is_symlink() for p in (path,side)), 'raw file')
    raw = path.read_bytes()
    cell = canonical(raw)
    b, ids = binding(cell)
    prefix = b['id']+'.'
    def read(tag):
        p = folder()/(prefix+tag+'.json')
        require(p.is_file() and not p.is_symlink(), 'missing receipt')
        return p.read_bytes()
    start = read('start')
    a, cap, end = map(canonical,(start,read('capture'),read('end')))
    require(set(a)=={'binding','opened'} and
            set(cap)=={'binding','executions','start_sha256','filename','raw_sha256','audit_sha256','at'} and
            set(end)=={'binding','start_sha256','decision','closed','path','recovered','loop'}, 'receipt fields')
    require(a['binding']==cap['binding']==end['binding']==b and
            digest(start)==cell['volume_guard']['start_sha256']==cap['start_sha256']==end['start_sha256']
            and cap['executions']==ids and cap['filename']==path.name and cap['raw_sha256']==digest(raw)
            and cap['audit_sha256']==digest(path.with_suffix('.audit.json').read_bytes()), 'receipt drift')
    require(end['decision']=='clean' and end['loop']==cell['loop'] and end['path']==cell['quarantine']
            and end['recovered']==cell['host_recovered'], 'release drift')
    clock = [a['opened']]
    for r in cell['records']:
        clock.extend([r['anchor_boot'][0]['at'],r['anchor_after']['t']])
    clock.extend([cap['at'],end['closed']])
    require(all(type(t) in (float,int) and math.isfinite(t) and t>=0 for t in clock)
            and all(x<y for x,y in zip(clock,clock[1:])), 'receipt clock')
    return prefix, clock[0], clock[-1]


def verify_all(paths):
    expected = set()
    last = -1
    for path in paths:
        prefix, opened, last_time = verify_one(path)
        require(opened>last, 'volume overlap')
        last = last_time
        expected.update(prefix+x+'.json' for x in ('start','capture','end'))
    require(expected and {p.name for p in folder().iterdir()}==expected,'volume inventory')
