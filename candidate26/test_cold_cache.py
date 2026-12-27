import base64
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import cold_cache
from cache_admission import publish
from index_evidence import digest


class Handoff(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root=Path(tmp.name)
        self.entries=cold_cache.layout()
        self.first=next(iter(self.entries))
        self.objects={}
        self.side={}
        for name,url in self.entries.items():
            path=self.root/name
            path.parent.mkdir(exist_ok=True)
            data=self.objects[url]=url.encode()
            pin=dict(group=path.parent.name,filename=path.name,size=len(data),sha256=digest(data))
            publish(path,url,pin,data)
            path.chmod(0o644)
            self.side[name]=base64.b64encode((self.root/(name+'.sha256')).read_bytes()).decode()
        self.owner=patch.object(cold_cache,'PROXY_UID',os.geteuid())
        self.owner.start()
        self.addCleanup(self.owner.stop)
        self.before=cold_cache.inventory(self.root)
        self.payloads=cold_cache.after_stop(self.root,self.before)

    def test_transfer(self):
        result=cold_cache.review(self.payloads,self.side,self.objects)
        self.assertEqual(set(result),set(self.entries))
        for name,url in self.entries.items():
            self.assertEqual(result[name]['sha256'],digest(self.objects[url]))

    def test_swap(self):
        path=self.root/self.first
        copy=self.root/'other'
        copy.write_bytes(path.read_bytes())
        copy.chmod(0o644)
        copy.replace(path)
        with self.assertRaisesRegex(ValueError,'cache changed'):
            cold_cache.after_stop(self.root,self.before)

    def test_owner(self):
        with patch.object(cold_cache,'PROXY_UID',os.geteuid()+1),self.assertRaisesRegex(ValueError,'cache member'):
            cold_cache.inventory(self.root)

    def test_extra(self):
        (self.root/'files'/'extra').touch()
        with self.assertRaisesRegex(ValueError,'cache inventory'):
            cold_cache.after_stop(self.root,self.before)

    def test_missing(self):
        (self.root/(self.first+'.sha256')).unlink()
        with self.assertRaisesRegex(ValueError,'cache inventory'):
            cold_cache.after_stop(self.root,self.before)

    def test_link(self):
        path=self.root/self.first
        path.unlink()
        path.symlink_to('/dev/null')
        with self.assertRaisesRegex(ValueError,'cache member'):
            cold_cache.after_stop(self.root,self.before)

    def test_mixed(self):
        other=list(self.entries)[1]
        for p,s,reason in [
            ({},self.side,'cache evidence inventory'),
            (self.payloads|{self.first:self.payloads[other]},self.side,'cache body mismatch'),
            (self.payloads,self.side|{self.first:self.side[other]},'cache source mismatch')]:
            with self.subTest(reason=reason),self.assertRaisesRegex(ValueError,reason):
                cold_cache.review(p,s,self.objects)
