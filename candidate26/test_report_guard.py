import base64
import hashlib
import json
import os
from pathlib import Path
import tempfile
import unittest
from report_guard import before,collect,decode,NAME


class Report(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root=Path(tmp.name)
        self.file=self.root/NAME
        self.r={}
        before(self.root,self.r)
        h=hashlib.sha256(b'fixture').hexdigest()
        self.target=dict(canonical_name='example',canonical_version='1',artifact_filename='example.whl',artifact_sha256=h)
        self.item=dict(requested=True,is_direct=True,metadata=dict(name='example',version='1'),
                       download_info=dict(url='file:///mnt/cache/example.whl',archive_info=dict(hashes=dict(sha256=h))))
        self.doc=dict(version='1',pip_version='24',install=[self.item],
                      environment=dict(python_version='3.11',platform_machine='x86_64',platform_system='Linux',
                                       implementation_name='cpython'))

    def read(self):
        return collect(self.root,self.r,self.target,'3.11')

    def test_positive(self):
        raw=json.dumps(self.doc).encode()
        self.file.write_bytes(raw)
        self.assertEqual(self.read(),raw)
        self.assertEqual(self.r['report_sha256'],hashlib.sha256(raw).hexdigest())
        self.assertEqual(base64.b64decode(self.r['report_b64']),raw)

    def test_stale(self):
        self.file.write_text('stale')
        with self.assertRaisesRegex(ValueError,'stale'):before(self.root,{})

    def test_file_type(self):
        with self.assertRaisesRegex(ValueError,'inventory'):self.read()
        self.file.symlink_to('missing')
        with self.assertRaises(OSError):self.read()
        self.file.unlink()
        os.mkfifo(self.file)
        with self.assertRaisesRegex(ValueError,'report type'):self.read()

    def test_wrong_directory(self):
        self.r['report_directory'][1]+=1
        with self.assertRaisesRegex(ValueError,'directory identity'):self.read()

    def test_invalid_report(self):
        for value in [b'{"install":[],"install":[]}',b'{"score":1e999}',b'{}',b'not json']:
            self.file.write_bytes(value)
            with self.assertRaises(ValueError):self.read()
            self.assertTrue(self.r['measurement_tool_error'])
            self.assertEqual(base64.b64decode(self.r['report_b64']),value)

    def test_target(self):
        for items in [[],[self.item]*2,[dict(self.item,requested=1)],[dict(self.item,is_direct=False)]]:
            with self.assertRaises(ValueError):decode(json.dumps(dict(self.doc,install=items)).encode(),self.target,'3.11')
        for k in self.target:
            with self.subTest(k=k),self.assertRaises(ValueError):
                decode(json.dumps(self.doc).encode(),dict(self.target,**{k:'wrong'}),'3.11')
        with self.assertRaisesRegex(ValueError,'platform'):
            decode(json.dumps(self.doc).encode(),self.target,'3.12')
