"""Host evidence collected before releasing the synthetic command."""
from pathlib import Path
import time
from runtime26 import METRICS


def hierarchy():
    lines = [line for line in Path('/proc/self/mountinfo').read_text().splitlines()
             if line.split()[4] == '/sys/fs/cgroup']
    if len(lines) != 1:
        raise RuntimeError('ambiguous cgroup mount')
    validate_mount(lines[0])
    return lines[0]


def validate_mount(line):
    before, after = line.split(' - ')
    fields = before.split()
    kind, source, options = after.split()
    if fields[3:5] != ['/', '/sys/fs/cgroup'] or kind != 'cgroup2':
        raise ValueError('cgroup root')
    if {'memory_localevents', 'pids_localevents'} & set(options.split(',')):
        raise ValueError('local-only counters')


def runtime_contract(info, root, *, network='none'):
    config = info['Config']
    host = info['HostConfig']
    if (config['User'] != '65534:65534' or host['NetworkMode'] != network
            or not host['ReadonlyRootfs'] or host['Privileged'] or host['CapAdd']
            or host['CapDrop'] != ['ALL'] or host['IpcMode'] != 'none'
            or 'no-new-privileges' not in host['SecurityOpt']):
        raise ValueError('Docker isolation')
    expected = {'/tmp': 'tmp', '/mnt/stage2_report': 'report', '/mnt/site': 'site'}
    seen = set()
    for mount in info['Mounts']:
        dest = mount['Destination']
        if dest in seen or mount['Type'] != 'bind' or mount['Propagation'] != 'rprivate':
            raise ValueError('mount identity')
        seen.add(dest)
        if dest in expected:
            if mount['Source'] != str(root / expected[dest]):
                raise ValueError('volume identity')
        elif mount['RW'] or dest not in {'/mnt/cache', '/mnt/offline_cache'}:
            raise ValueError('unexpected mount')
    if not expected.keys() <= seen:
        raise ValueError('missing mount')
    return {k: host[k] for k in ('NetworkMode','ReadonlyRootfs','Privileged','CapAdd',
                                 'CapDrop','IpcMode','SecurityOpt','CgroupParent')}


def sample(leaf, inode, started):
    if leaf.stat().st_ino != inode:
        raise RuntimeError('leaf replaced')
    metrics = {name:(leaf/name).read_text().strip() for name in [*METRICS,'memory.swap.max']}
    if leaf.stat().st_ino != inode:
        raise RuntimeError('leaf replaced')
    if (metrics['memory.max'],metrics['memory.swap.max'],metrics['pids.max'],metrics['cpu.max']) != (
            '4294967296','0','128','200000 100000'):
        raise RuntimeError('resource drift')
    return dict(t=time.monotonic()-started,metrics=metrics)
