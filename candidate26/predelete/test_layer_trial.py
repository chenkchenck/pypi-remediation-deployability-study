import unittest
from pathlib import Path
from layer_trial import mount_identity,inner

class Layers(unittest.TestCase):
    def test_identity(self):
        line='30 12 7:1 / /fresh/data rw,nosuid,nodev - ext4 /dev/loop1 rw'
        def verify(rows):return mount_identity(rows,Path('/fresh/data'),'7:1')
        self.assertEqual(verify([line]),line)
        for changed in [[],[line,line],[line,line.replace('data','data/left')],[line.replace('7:1','7:2')],
                        [line.replace('ext4','tmpfs')],[line.replace('nosuid','exec')],[line.replace('rw','rw,noexec')]]:
            with self.subTest(changed=changed),self.assertRaises(ValueError):verify(changed)
    def test_reject_out_of_scope(self):
        with self.assertRaises(ValueError):inner(Path('/tmp'),None,None)
    def test_host_only_cache(self):
        import hashlib,json,tempfile
        from stage_probe import materialize
        digest=lambda x:hashlib.sha256(x).hexdigest()
        meta=json.dumps(dict(abi=dict(header_sha256=digest(b'header')),reader_sha256=digest(b'bin')))
        with tempfile.TemporaryDirectory() as d:
            root=Path(d)
            for h,b in [(b'bad',b'bin'),(b'header',b'bad')]:
                with self.assertRaises(ValueError):materialize((meta,h,b),root,{})
                self.assertFalse(list(root.iterdir()))
            cache=(meta,b'header',b'bin')
            info={'run':'fixed'}
            materialize(cache,root,info)
            self.assertEqual(info['run'],'fixed')
            self.assertEqual((root/'reader').stat().st_mode&0o777,0o500)
            with self.assertRaises(FileExistsError):materialize(cache,root,info)
