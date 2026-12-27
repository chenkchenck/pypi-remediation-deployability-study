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
        for i in range(9):
            mounts = {'/mnt/cache':'/quota/inputs'}
            if i not in (4,5):
                mounts['/mnt/offline_cache'] = '/quota/empty' if i<4 else '/quota/offline'
            pins = self.pins if i>=6 else {}
            rows.append(dict(stage=i,cache_sources=mounts,offline_before=pins,offline_after=pins,
                             launch=[f'--volume={v}:{k}:ro' for k,v in mounts.items()]))
        snapshot.review(rows,range(9),self.pins)
        for idx, change in [(0,dict(offline_before=self.pins)),(6,dict(offline_after={})),
                            (7,dict(launch=[rows[7]['launch'][0],'--volume=/quota/proxy/files:/mnt/offline_cache:ro'])),
                            (8,dict(cache_sources=rows[0]['cache_sources']))]:
            bad = rows.copy()
            bad[idx] = dict(rows[idx],**change)
            with self.assertRaises(ValueError):
                snapshot.review(bad,range(9),self.pins)
