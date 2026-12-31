import os,sys,tempfile,subprocess,unittest
from unittest.mock import patch
from pathlib import Path
sys.path.append(str(Path(__file__).resolve().parents[1]))
import cold_source as cs

class Source(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.blobs=cs.build()

    def setUp(self):
        tmp=tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.src=Path(tmp.name)/'src'
        cs.materialize(self.src,self.blobs,cs.PIN)
        self.addCleanup((self.src/'stage2_framework').chmod,0o755)
        self.addCleanup(self.src.chmod,0o755)

    def test_import(self):
        script="""import sys
sys.path.insert(0,sys.argv[1])
import isolated_transfer,cold_sidecar,stage2_framework.layer_b_proxy
assert cold_sidecar.private_client is isolated_transfer.client
"""
        subprocess.run([sys.executable,'-ISB','-c',script,str(self.src)],check=True,timeout=10)
        self.assertEqual(cs.build(),self.blobs)
        cs.verify_tree(self.src,cs.PIN)

    def test_substitution(self):
        import cold_launch
        blobs=dict(self.blobs)
        blobs['cold_sidecar.py']=b'raise SystemExit(0)'
        with patch.object(cold_launch,'preflight') as preflight:
            with self.assertRaisesRegex(ValueError,'source pin'):
                cold_launch.exercise(*([None]*11),blobs)
            preflight.assert_not_called()

    def test_late_mutation(self):
        p=self.src/'isolated_transfer.py'
        p.chmod(0o644)
        with self.assertRaisesRegex(ValueError,'source metadata'):cs.verify_tree(self.src,cs.PIN)
        p.write_bytes(p.read_bytes()+b' ')
        p.chmod(0o444)
        with self.assertRaisesRegex(ValueError,'source pin'):cs.verify_tree(self.src,cs.PIN)

    def test_alias(self):
        os.link(self.src/'cold_review.py',self.src.parent/'other')
        with self.assertRaisesRegex(ValueError,'source metadata'):cs.verify_tree(self.src,cs.PIN)

    def test_extra(self):
        self.src.chmod(0o755)
        (self.src/'__pycache__').mkdir()
        self.src.chmod(0o555)
        with self.assertRaisesRegex(ValueError,'source member'):cs.verify_tree(self.src,cs.PIN)

    def test_archived_pin(self):
        inventory=cs.manifest(self.blobs)
        bound=dict(private_sources=inventory)
        self.assertEqual(cs.review_sources(bound),dict(pin=cs.PIN,stage_seconds=180,pair_seconds=600))
        for replacement in ({},dict(inventory,extra=[0,'0'*64]),
                            dict(inventory,**{'isolated_transfer.py':[10,'0'*64]})):
            with self.assertRaisesRegex(ValueError,'archived source pin'):
                cs.review_sources(dict(private_sources=replacement))
        with patch('isolated_transfer.PAIR_SECONDS',400),self.assertRaisesRegex(ValueError,'pair timing policy'):
            cs.review_sources(bound)
