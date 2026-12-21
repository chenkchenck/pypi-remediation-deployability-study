import unittest
from pathlib import Path
from layout import parent,leaf
class Layout(unittest.TestCase):
    def test_isolation(self):
        base=Path('/var/tmp/stage2ABCDEFGH')
        cid='c'*64
        for driver in ('systemd','cgroupfs'):
            path=leaf(base,driver,cid)
            self.assertEqual(path.parent.parent,Path('/sys/fs/cgroup'))
            self.assertEqual(path.name,cid if driver=='cgroupfs' else 'docker-'+cid+'.scope')
            self.assertNotEqual(path,leaf(Path('/var/tmp/stage2XYZ12345'),driver,cid))
            with self.assertRaisesRegex(ValueError,'container id'):leaf(base,driver,'../'+cid)
            with self.assertRaisesRegex(ValueError,'namespace'):leaf(Path('/var/tmp/other'),driver,cid)
        with self.assertRaisesRegex(ValueError,'driver'):parent(base,'auto')
