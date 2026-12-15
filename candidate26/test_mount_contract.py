import tempfile
import unittest
from pathlib import Path

from scope26 import runtime_contract


class CacheAdmission(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve()
        self.src = self.root / 'inputs'
        self.src.mkdir()
        self.caches = {'/mnt/cache': str(self.src)}
        self.mounts = [
            dict(Destination=d, Source=str(self.root / src), RW=rw, Type='bind', Propagation='rprivate')
            for d, src, rw in [('/tmp','tmp',True),('/mnt/site','site',True),
                               ('/mnt/stage2_report','report',True),('/mnt/cache','inputs',False)]
        ]
        self.info = dict(Config=dict(User='65534:65534'), Mounts=self.mounts,
            HostConfig=dict(NetworkMode='none', ReadonlyRootfs=True, Privileged=False, CapAdd=None,
                            CapDrop=['ALL'], IpcMode='none', SecurityOpt=['no-new-privileges'], CgroupParent='x'))

    def check(self, stage='install'):
        runtime_contract(self.info, self.root, stage=stage, caches=self.caches)

    def test_control_and_import(self):
        self.check()
        with self.assertRaisesRegex(ValueError,'mount contract'):
            self.check('import_smoke_test')
        self.mounts[1]['RW'] = False
        self.check('import_smoke_test')

    def test_swapped_source(self):
        self.mounts[-1]['Source'] = str(self.root)
        with self.assertRaisesRegex(ValueError,'mount contract'):
            self.check()

    def test_unplanned_readonly(self):
        self.caches.clear()
        with self.assertRaisesRegex(ValueError,'mount identity'):
            self.check()

    def test_missing_cache(self):
        self.mounts.pop()
        with self.assertRaisesRegex(ValueError,'missing mount'):
            self.check()

    def test_cache_link(self):
        alias = self.root / 'alias'
        alias.symlink_to(self.src)
        self.caches['/mnt/cache'] = self.mounts[-1]['Source'] = str(alias)
        with self.assertRaisesRegex(ValueError,'cache directory'):
            self.check()

    def test_wrong_mode(self):
        for value in (True, 0, None):
            self.mounts[-1]['RW'] = value
            with self.subTest(mode=value), self.assertRaisesRegex(ValueError,'mount contract'):
                self.check()
