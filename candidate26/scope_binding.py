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
