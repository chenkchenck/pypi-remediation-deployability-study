import unittest
from paired import plan,identity

class Paired(unittest.TestCase):
    def test_covered(self):
        cases=list(plan())
        self.assertEqual(len(set(name for name,_,_ in cases)),21)
        self.assertEqual(sum(len(stages) for _,_,stages in cases),69)
        for v in ('3.11','3.12','3.13'):
            self.assertEqual(sum(len(s) for _,p,s in cases if p==v),23)

    def test_binding(self):
        r=dict(synthetic=True,admission_probe=True,execution_id='e',container='c',parent='p',anchor='a',
               run_id='2',attempt='1',commit='x',image='i',python_version='3.12',fingerprint='h')
        pins={k:r[k] for k in ('run_id','attempt','commit','image','python_version','fingerprint')}
        seen=set()
        identity(r,pins,seen)
        with self.assertRaisesRegex(ValueError,'reused identity'):
            identity(r,pins,seen)
        for k in [*pins,'synthetic','admission_probe']:
            with self.subTest(field=k),self.assertRaisesRegex(ValueError,'identity'):
                identity(dict(r,**{k:False}),pins,set())


class TransferInventory(unittest.TestCase):
    def test_joined_subdirectories(self):
        import json,tempfile
        from pathlib import Path
        from unittest.mock import patch
        from paired import inventory,VERSIONS
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp)
            for name,_,_ in plan():
                path=root/name
                path.parent.mkdir(exist_ok=True)
                path.write_bytes(b'{}')
            for i,v in enumerate(VERSIONS):
                (root/'admitted'/(v+'.diagnostic.json')).write_bytes(b'{}')
                uid=str(i)*32
                folder=root/'joined'/uid
                folder.mkdir()
                (folder.parent/(v+'.json')).write_text(json.dumps(dict(cell_id=uid,key=['synthetic',v])))
            with patch('pipeline_export.verify_transfers',return_value={'0':'hash'}) as verify:
                files,pins=inventory(root)
                self.assertEqual((len(files),len(pins),verify.call_count),(24,3,3))
                orphan=folder.parent/('f'*32)
                orphan.mkdir()
                with self.assertRaisesRegex(ValueError,'orphan transfer'):inventory(root)
                orphan.rmdir()
                orphan.symlink_to(folder)
                with self.assertRaisesRegex(ValueError,'member'):inventory(root)
                orphan.unlink()
                folder.rmdir()
                with self.assertRaisesRegex(ValueError,'transfer owner'):inventory(root)
