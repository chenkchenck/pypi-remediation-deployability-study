import base64
import hashlib
import io
import json
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest.mock import patch
import cold_archive as a


class Archive(unittest.TestCase):
    def setUp(self):
        self.commit='a'*40
        self.run=dict(repository=dict(id=a.REPO),head_repository=dict(id=a.REPO),id=10,head_sha=self.commit,
                      head_branch=a.BRANCH,event='push',path='.github/workflows/onefile.yml',
                      status='completed',conclusion='success',run_attempt=1)
        self.meta=dict(id=20,name='bounded-onefile',workflow_run=dict(id=10,head_sha=self.commit,
                       head_branch=a.BRANCH,repository_id=a.REPO,head_repository_id=a.REPO))
        self.data={}
        def encode(x):return json.dumps(x).encode()
        for n,(group,v) in enumerate((g,v) for g in a.GROUPS for v in a.IMAGES):
            key=f'{n:032x}'
            b=dict(id=key,run='10',commit=self.commit,attempt='1',job='internal',execution=key,cell=None)
            start=encode(dict(binding=b,opened=10*n+1))
            sha=hashlib.sha256(start).hexdigest()
            actions=['network_denied','fetched_and_cached','cache_hit']+['cache_hit']*(group=='onefile')
            ctx=dict(execution_id=key,run_id='10',target_id='test',python_version=v,stage='dependency_acquisition')
            log=b'\n'.join(encode(dict(ctx,action=x)) for x in actions)
            r=dict(ctx,volume_guard=dict(binding=b,status='held',start_sha256=sha),image=a.IMAGES[v],
                   fingerprint=a.fingerprint,commit=self.commit,attempt='1',synthetic=True,production_eligible=False,
                   network_id='net',proxy_id='peer',cleanup=True,detached=True,network_removed=True,
                   proxy_removed=True,network_requested_at=n*10+2,network_removed_at=n*10+3,
                   removed=True,anchor_removed=True,state=dict(ExitCode=0,OOMKilled=False),parent_delta={'max':0,'oom':0,'oom_kill':0},
                   audit={'executions/'+key+'.jsonl':base64.b64encode(log).decode()},
                   loop='7:1',quarantine='path',host_recovered=[1,2])
            ids=[key]
            if group=='cold-probe':
                ids=[key+str(i) for i in range(10)]
                r['records']=[dict(execution_id=i) for i in ids]
            raw=encode(r)
            prefix='stage2-volumes/'+key+'.'
            self.data[group+'/'+v+'.json']=raw
            self.data[prefix+'start.json']=start
            self.data[prefix+'capture.json']=encode(dict(binding=b,start_sha256=sha,filename=v+'.json',
                    executions=ids,raw_sha256=hashlib.sha256(raw).hexdigest(),network='net',proxy='peer',at=n*10+4))
            self.data[prefix+'end.json']=encode(dict(binding=b,start_sha256=sha,closed=n*10+5,
                    decision='clean',loop='7:1',path='path',recovered=[1,2]))

    def test_identity(self):
        a.identity(self.run,self.meta,self.commit,10,20)
        for key,value in [('run_attempt',2),('head_sha','b'*40),('id',99),('event','pull_request')]:
            with self.assertRaisesRegex(ValueError,'run identity'):
                a.identity(self.run|{key:value},self.meta,self.commit,10,20)
        with self.assertRaisesRegex(ValueError,'artifact origin'):
            a.identity(self.run,self.meta|dict(workflow_run=self.meta['workflow_run']|dict(id=77)),self.commit,10,20)

    def check(self,drift=False):
        buf=io.BytesIO()
        with zipfile.ZipFile(buf,'w') as z:
            for k,v in self.data.items():z.writestr(k,v)
        blob=buf.getvalue()
        meta=dict(size_in_bytes=len(blob),digest='sha256:'+hashlib.sha256(blob).hexdigest())
        with tempfile.TemporaryDirectory() as td,patch('cold_archive.verify_all') as verify,patch('cold_archive.review_transfers') as transfer,patch('cold_archive.review_resources') as resources:
            root=Path(td)
            a.unpack(blob[::-1] if drift else blob,meta,root)
            a.inspect(root,self.commit,10)
            self.assertEqual(transfer.call_count,6)
            self.assertEqual(resources.call_count,6)
            verify.assert_called_once()

    def test_inventory(self):
        self.check()
        with self.assertRaisesRegex(ValueError,'official digest'):self.check(True)
        self.data['../escape']=self.data.pop('metadata/3.11.json')
        with self.assertRaisesRegex(ValueError,'archive member'):self.check()
        del self.data['../escape']
        with self.assertRaisesRegex(ValueError,'archive inventory'):self.check()

    def test_internal_drift(self):
        self.data['cold-probe/3.11.json']+=b' '
        with self.assertRaisesRegex(ValueError,'volume receipt'):self.check()

    def test_cross_version(self):
        k='cold-probe/3.12.json'
        self.data[k]=self.data[k].replace(b'000000000000000000000000000000070',b'000000000000000000000000000000060')
        with self.assertRaisesRegex(ValueError,'execution reuse'):self.check()

    def test_empty_or_partial_counters_with_rebound_capture(self):
        path='onefile/3.11.json'
        row=json.loads(self.data[path])
        seal='stage2-volumes/'+row['volume_guard']['binding']['id']+'.capture.json'
        cap=json.loads(self.data[seal])
        for delta in ({},{'max':0},{'max':False,'oom':0,'oom_kill':0}):
            raw=json.dumps(dict(row,parent_delta=delta)).encode()
            self.data[path]=raw
            self.data[seal]=json.dumps(dict(cap,raw_sha256=hashlib.sha256(raw).hexdigest())).encode()
            with self.subTest(delta=delta),self.assertRaisesRegex(ValueError,'client state'):
                self.check()
