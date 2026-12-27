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


class Offline(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.folder=Path(tmp.name).resolve()
        self.folder.chmod(0o755)
        self.addCleanup(self.folder.chmod,0o755)
        body=b'synthetic wheel bytes'
        pin=digest(body)
        url='https://example.invalid/a.whl'
        patcher=patch('cold_cache.pinned',return_value=(url,len(body),pin))
        patcher.start()
        self.addCleanup(patcher.stop)
        raw=base64.b64encode(body).decode()
        deps=[dict(filename='a.whl',sha256=pin)]
        records=[dict(stage='dependency_'+s,execution_id=s,removed=True,anchor_removed=True)
                 for s in ('resolution','acquisition')]
        records[0].update(frozen_dependencies=deps,report_sha256='test')
        self.cell=dict(proxy_removed=True,synthetic=True,production_eligible=False,
            cell_id='control',commit='test',run_id='test',attempt='1',image='test',fingerprint='test',
            records=records,review=dict(selected=deps),cache_payloads={'files/a.whl':raw},
            evidence={'report/downloads/a.whl':raw},
            cache_review={'files/a.whl':dict(source=url,sha256=pin,bytes=len(body),sidecar_sha256='test')})

    def test_before_write(self):
        import copy
        for key,value,reason in [('proxy_removed',False,'scope'),('production_eligible',True,'scope'),
                ('cache_payloads',{'files/a.whl':'WA=='},'bytes'),
                ('evidence',{'report/downloads/a.whl':'WA=='},'bytes'),
                ('review',dict(selected=[]),'selection')]:
            with self.subTest(key=key),self.assertRaisesRegex(ValueError,'offline '+reason):
                cold_cache.stage_offline(self.folder,self.cell|{key:value})
        for key,value in [('anchor_removed',False),('removed',False),('execution_id','resolution')]:
            cell=copy.deepcopy(self.cell)
            cell['records'][1][key]=value
            with self.assertRaisesRegex(ValueError,'offline stage'):
                cold_cache.stage_offline(self.folder,cell)
        self.assertEqual(list(self.folder.iterdir()),[])
        (self.folder/'extra').touch()
        with self.assertRaisesRegex(ValueError,'offline directory'):
            cold_cache.stage_offline(self.folder,self.cell)

    def test_readonly(self):
        receipt=cold_cache.stage_offline(self.folder,self.cell)
        self.assertIs(receipt['production_eligible'],False)
        f=self.folder/'a.whl'
        f.chmod(0o644)
        with self.assertRaisesRegex(ValueError,'offline identity'):
            cold_cache.verify_offline(self.folder,receipt)
        f.write_bytes(b'X'+f.read_bytes()[1:])
        f.chmod(0o444)
        with self.assertRaisesRegex(ValueError,'offline identity'):
            cold_cache.verify_offline(self.folder,receipt)
        self.folder.chmod(0o755)
        f.unlink()
        f.symlink_to('/dev/null')
        self.folder.chmod(0o555)
        with self.assertRaisesRegex(ValueError,'offline identity'):
            cold_cache.verify_offline(self.folder,receipt)
