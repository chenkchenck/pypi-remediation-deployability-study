import json,subprocess,sys,tempfile,unittest
from pathlib import Path
import offline_plan as op

class Offline(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        with tempfile.TemporaryDirectory() as tmp:
            dest=Path(tmp)/'plan'
            subprocess.run([sys.executable,'-B',str(Path(__file__).with_name('make_plan.py')),str(dest)],check=True)
            cls.raw=dest.read_bytes()
            cls.plan=op.load(cls.raw)

    def test_command_change(self):
        with self.assertRaisesRegex(ValueError,'plan digest'):
            op.load(self.raw.replace(b'evidence_archival_ready',b'changed'))

    def test_inputs(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp)
            for k in ('cache','offline_cache'):(root/k).mkdir()
            expected=op.provision(root,self.plan)
            self.assertEqual(op.verify_inputs(root,expected),expected)
            leaf=next((root/'offline_cache').iterdir())
            leaf.unlink()
            with self.assertRaisesRegex(ValueError,'fixture inputs'):op.verify_inputs(root,expected)
            leaf.symlink_to(next((root/'cache').iterdir()))
            with self.assertRaisesRegex(ValueError,'fixture file'):op.verify_inputs(root,expected)

    def test_cross_version(self):
        for version in op.IMAGES:
            with tempfile.TemporaryDirectory() as tmp:
                dest=Path(tmp)/'plan'
                subprocess.run([sys.executable,'-B',str(Path(__file__).with_name('make_plan.py')),str(dest),version],check=True)
                raw=dest.read_bytes()
                self.assertEqual(op.load(raw,version)['image'],op.IMAGES[version])
                for other in op.IMAGES.keys()-{version}:
                    with self.assertRaisesRegex(ValueError,'plan digest'):op.load(raw,other)
