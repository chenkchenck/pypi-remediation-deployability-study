import hashlib
import tempfile
import unittest
from pathlib import Path

import offline_snapshot as snapshot


class Snapshot(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.folder = Path(tmp.name).resolve() / 'offline'
        self.folder.mkdir()
        self.folder.chmod(0o755)
        self.addCleanup(self.folder.chmod, 0o755)
        self.data = {'a.whl': b'a', 'b.whl': b'b'}
        self.pins = {k: hashlib.sha256(v).hexdigest() for k,v in self.data.items()}

    def test_copy_and_mutation(self):
        src = self.folder.parent / 'a.whl'
        src.write_bytes(b'a')
        sizes = snapshot.seal(self.folder, self.pins, dict(self.data, **{'a.whl':src.read_bytes()}))
        src.write_bytes(b'x')
        self.assertEqual(snapshot.verify(self.folder,self.pins,sizes), self.pins)
        file = self.folder / 'a.whl'
        file.chmod(0o644)
        file.write_bytes(b'x')
        file.chmod(0o444)
        with self.assertRaisesRegex(ValueError,'identity'):
            snapshot.verify(self.folder,self.pins,sizes)

    def test_reject_before_publication(self):
        for key in ('../escape.whl','a.whl.sha256','a.whl'):
            with self.assertRaises(ValueError):
                snapshot.seal(self.folder,{key:self.pins['a.whl']},
                              {key:b'x' if key=='a.whl' else b'a'})
            self.assertFalse(list(self.folder.iterdir()))

    def test_stage_binding(self):
        rows = []
        from paired import STAGES
        for i in range(9):
            mounts = {'/mnt/cache':'/quota/inputs'}
            if i not in (4,5):
                mounts['/mnt/offline_cache'] = '/quota/empty' if i<4 else '/quota/offline'
            pins = self.pins if i>=6 else {}
            rows.append(dict(stage=STAGES[i],cache_sources=mounts,offline_before=pins,offline_after=pins,
                             launch=[f'--volume={v}:{k}:ro' for k,v in mounts.items()]))
            binds = dict(mounts, **{'/tmp':'/quota/tmp','/mnt/site':'/quota/site',
                                    '/mnt/stage2_report':'/quota/report'})
            writable = {d:d not in mounts and not (i == 7 and d == "/mnt/site") for d in binds}
            lines = [f"1 0 7:2 /{Path(src).name} {d} {'rw' if writable[d] else 'ro'},nosuid,nodev - ext4 /dev/loop2 rw"
                     for d,src in binds.items()]
            rows[-1].update(quota_device='7:2', expected_loop='7:2',
                namespace_before_release=dict(lines=lines,writable=writable),
                mounts=[dict(Source=src,Destination=d,Type='bind',RW=writable[d],Propagation='rprivate')
                        for d,src in binds.items()])
        snapshot.review(rows,STAGES,self.pins,'7:2')
        import copy
        for src,dst in [('7:2','7:3'),('/offline ','/proxy/files '),('ro,','rw,'),('ext4','tmpfs')]:
            bad = copy.deepcopy(rows)
            lines = bad[6]['namespace_before_release']['lines']
            lines[1] = lines[1].replace(src,dst)
            with self.assertRaisesRegex(ValueError,'namespace bind identity'):
                snapshot.review(bad,STAGES,self.pins,'7:2')
        for attack in ('extra','missing','substitute','device'):
            bad = copy.deepcopy(rows)
            lines = bad[6]['namespace_before_release']['lines']
            if attack == 'extra':
                lines.append(lines[1].replace('/mnt/offline_cache ', '/mnt/offline_cache/sub '))
            elif attack == 'missing':
                lines.pop(1)
            elif attack == 'substitute':
                bad[6]['mounts'][1]['Source']='/quota/proxy/files'
            else:
                bad[6]['quota_device']='7:4'
            with self.assertRaises(ValueError):
                snapshot.review(bad,STAGES,self.pins,'7:2')
        for idx, change in [(0,dict(offline_before=self.pins)),(6,dict(offline_after={})),
                            (7,dict(launch=[rows[7]['launch'][0],'--volume=/quota/proxy/files:/mnt/offline_cache:ro'])),
                            (8,dict(cache_sources=rows[0]['cache_sources']))]:
            bad = rows.copy()
            bad[idx] = dict(rows[idx],**change)
            with self.assertRaises(ValueError):
                snapshot.review(bad,STAGES,self.pins,'7:2')
