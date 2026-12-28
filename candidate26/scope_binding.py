"""Host-side path expectations. Never infer a kernel layout from a result row."""
from dataclasses import dataclass
import re


def require(ok, reason):
    if not ok:
        raise ValueError(reason)


@dataclass(frozen=True)
class Scope:
    driver: str
    parent: str

    def __post_init__(self):
        pattern = {'systemd': r'study[0-9a-f]{32}\.slice',
                   'cgroupfs': r'stage2[A-Za-z0-9]{8}'}.get(self.driver)
        require(pattern and re.fullmatch(pattern, self.parent), 'scope namespace')

    def leaf(self, cid):
        require(re.fullmatch('[0-9a-f]{64}', cid), 'container id')
        return 'docker-' + cid + '.scope' if self.driver == 'systemd' else cid

    def path(self, cid):
        return '/' + self.parent + '/' + self.leaf(cid)

    def bind(self, cid, membership, inode):
        require(membership == '0::' + self.path(cid), 'cgroup membership')
        require(type(inode) is int and inode > 0, 'cgroup inode')
        return (self.driver, self.parent, cid, inode)

    def check_joined(self, row):
        # Preserve the existing anchored systemd policy. A private backend
        # requires its own independently pinned supervisor observation.
        require(self.driver == 'systemd', 'joined driver')
        require(row['parent'] == self.parent, 'joined parent')
        cid, anchor = row['container'], row['anchor']
        require(cid != anchor, 'anchor collision')
        key = self.bind(cid, '0::' + row['cgroup'], row['leaf_inode'])
        for point in ('anchor_ready', 'anchor_final'):
            obs = row[point]
            require(obs['container'] == anchor, 'anchor id')
            self.bind(anchor, obs['path'], obs['inode'])
            require(obs['inode'] == row['anchor_before']['inode'] != key[-1], 'anchor inode')
        for point in ('parent_start', 'parent_end'):
            require(row[point]['children'] == [self.leaf(anchor)], 'parent children')
            require(row[point]['inode'] == row['parent_watch']['before']['parent'][1], 'parent inode')
        require(row['parent_watch']['execution_id'] == row['execution_id'], 'execution binding')
        require(row['before_release']['inode'] == key[-1], 'release inode')
        require(all(row[k]['container'] == cid and row[k]['leaf_inode'] == key[-1]
                    and row[k]['execution_id'] == row['execution_id']
                    for k in ('leaf_watch', 'reap_watch')), 'watch binding')
        return key

    def check_private(self, row, start, first, peer):
        require(self.driver == 'cgroupfs', 'private driver')
        cid = row['id']
        require(row['host']['CgroupParent'] == '/' + self.parent, 'private parent')
        require(row['peer']['before'] == row['peer']['after'] == peer, 'manager binding')
        opening = start['opening']
        group = opening['snapshot']['group']
        require(start['args'][-2:] == ['start', cid] and first['id'] == cid, 'runtime id')
        require(group == row['start']['group'] == first['snapshot']['group']
                and first['before'] == [opening['parent'], group], 'runtime inode')
        require(opening['init']['pid'] == row['pid'] and opening['init']['birth'] == row['birth'],
                'init identity')
        return self.bind(cid, row['membership'], group[1])


def host_preflight(record):
    """Reject unsupported Docker backends before reserving a volume.

    This is a prerequisite only. Per-stage membership, pinned inodes and
    controller limits must still be checked against live host observations.
    """
    from runtime26 import cmd
    from scope26 import hierarchy
    proof = record['host_preflight'] = {'status':'incomplete'}
    if record.get('key',[]) and record['key'][0]=='synthetic-private':
        import os,stat
        from pathlib import Path
        base=Path(__file__).resolve().parent
        require(record.get('synthetic') is True and record.get('production_eligible') is False
                and os.getuid()==0 and os.environ.get('GITHUB_JOB')=='trial'
                and re.fullmatch(r'/var/tmp/stage2[A-Za-z0-9]{8}',str(base))
                and os.environ.get('RUNNER_TEMP')==str(base/'out'),'private fixture')
        sock=base/'runtime/d.sock'
        require(sock.resolve(strict=True)==sock and stat.S_ISSOCK(sock.lstat().st_mode)
                and sock.lstat().st_uid==0,'private socket')
        proof['docker']=cmd('/usr/bin/docker','--host=unix://'+str(sock),'info','--format',
                            '{{.CgroupDriver}} {{.CgroupVersion}} {{.KernelVersion}}')
        proof['mount']=hierarchy()
        require(proof['docker'].split()==['cgroupfs','2',os.uname().release],'private backend')
        proof.update(status='synthetic_private_only',socket=str(sock))
        return
    proof['docker'] = cmd('docker','info','--format',
                          '{{.CgroupDriver}} {{.CgroupVersion}} {{.KernelVersion}}')
    proof['mount'] = hierarchy()
    check_host(proof)
    proof['status'] = 'supported_backend'


def check_host(proof):
    from scope26 import validate_mount
    fields = proof['docker'].split()
    require(len(fields)==3 and fields[:2]==['systemd','2'], 'unsupported Docker cgroup backend')
    validate_mount(proof['mount'])


def verify_cell_host(cell):
    proof=cell['host_preflight']
    check_host(proof)
    require(proof['status']=='supported_backend' and cell['records'] and
            all(row['hierarchy']==proof['mount']==row['parent_watch']['before']['mount']
                for row in cell['records']), 'host hierarchy drift')
