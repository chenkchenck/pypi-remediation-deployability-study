import unittest,tempfile,shutil,os,sys,json,time
from pathlib import Path
from unittest.mock import patch
import journal as j
class Order(unittest.TestCase):
    def setUp(self):
        t=tempfile.TemporaryDirectory()
        self.addCleanup(t.cleanup)
        self.base=Path(t.name)
        self.cid='a'*64
        self.out=self.base/'out'
        self.out.mkdir()
        (self.base/'expected').write_text(self.cid)
        self.root=self.base/'scope'/self.cid
        self.root.mkdir(parents=True)
        self.group=j.status(self.root)[1]
        self.d=self.out/self.cid
        self.args=[['--root','/test','delete'],['--root','/test','delete','--force']]
        self.pins=dict(args=self.args,runtime=j.digest(sys.executable),exe='/shim',sha='a'*64)
        self.pins['parent']=dict(pid=2,start=1,exe='/shim',sha='a'*64,cid=self.cid)
        self.calls=0
        self.start=time.monotonic_ns()
    def invoke(self,slot,rc=0):
        def fake():
            self.calls+=1
            if self.root.exists():self.root.rmdir()
            return rc
        def sample(root,row):
            row.update(group=self.group,begin=time.monotonic_ns(),end=time.monotonic_ns())
        with patch.object(j,'sample',sample),patch.object(j,'caller',return_value=self.pins['parent'].copy()):
            return j.record(self.base,self.root,self.args[slot-1]+[self.cid],sys.executable,fake,time.monotonic_ns())
    def check(self):
        return j.replay(self.out,self.cid,self.group,self.start,time.monotonic_ns(),self.pins)[1]
    def test_sequence(self):
        for slot in (1,2):
            self.invoke(slot)
            self.assertEqual(self.check(),dict(callbacks=slot,terminal='INCONCLUSIVE',production_eligible=False))
        self.invoke(2)
        self.assertEqual(self.calls,3)
        with self.assertRaisesRegex(ValueError,'count'):self.check()
    def test_delegate_error(self):
        self.assertEqual(self.invoke(1,137),137)
        with self.assertRaisesRegex(ValueError,'delegate failed'):self.check()
    def test_disk_error(self):
        with patch.object(j,'persist',side_effect=OSError(28,'full')):self.invoke(1)
        self.assertEqual(self.calls,1)
        with self.assertRaisesRegex(ValueError,'incomplete'):self.check()
    def test_missing_caller(self):
        with patch.object(j,'digest',side_effect=ProcessLookupError()):self.invoke(1)
        self.assertEqual(self.calls,1)
        with self.assertRaisesRegex(ValueError,'identity'):self.check()
    def test_mutations(self):
        self.invoke(1)
        self.invoke(2)
        self.check()
        for key,value,reason in [('entered',self.start,'overlap'),('before',[None,None],'repeat'),
              ('snapshot',{},'repeat'),('id','b'*64,'identity'),('runtime','0'*64,'host pin'),
              ('caller',dict(exe='/unknown'),'host pin'),('caller',dict(self.pins['parent'],pid=99),'parent mismatch'),('caller',dict(self.pins['parent'],start=22),'parent mismatch'),('args',['delete',self.cid],'invocation')]:
            with self.subTest(key=key):
                f=self.d/'2'/'entry'
                raw=f.read_bytes()
                f.write_text(json.dumps(dict(json.loads(raw),**{key:value})))
                with self.assertRaisesRegex(ValueError,reason):self.check()
                f.write_bytes(raw)
        (self.d/'1'/'result').unlink()
        with self.assertRaisesRegex(ValueError,'incomplete'):self.check()
    def test_recreated(self):
        self.invoke(1)
        self.root.mkdir()
        self.invoke(2)
        with self.assertRaisesRegex(ValueError,'repeat'):self.check()
    def test_late(self):
        self.invoke(1)
        end=time.monotonic_ns()
        self.invoke(2)
        with self.assertRaisesRegex(ValueError,'overlap'):j.replay(self.out,self.cid,self.group,self.start,end,self.pins)
    def test_concurrent_claim(self):
        from concurrent.futures import ThreadPoolExecutor
        from threading import Barrier
        rendezvous=Barrier(2,timeout=3)
        samples=[]
        def sample(root,row):
            samples.append(root)
            row.update(group=self.group,begin=time.monotonic_ns(),end=time.monotonic_ns())
        def delegate():
            rendezvous.wait()
            try:self.root.rmdir()
            except FileNotFoundError:pass
            return 0
        with patch.object(j,'sample',sample),patch.object(j,'caller',return_value=self.pins['parent'].copy()),ThreadPoolExecutor(2) as pool:
            jobs=[pool.submit(j.record,self.base,self.root,self.args[1]+[self.cid],sys.executable,delegate,time.monotonic_ns()) for _ in range(2)]
            self.assertEqual([job.result() for job in jobs],[0,0])
        self.assertEqual(samples,[self.root])
        self.pins['args']=[self.args[1],self.args[1]]
        with self.assertRaisesRegex(ValueError,'overlap'):self.check()
    def test_wrong_target_cleanup(self):
        (self.base/'expected').write_text('b'*64)
        self.invoke(1)
        self.assertEqual(self.calls,1)
        with self.assertRaisesRegex(ValueError,'journal loss'):self.check()

    def test_start_binding(self):
        self.pins['prefix']=self.args[0][:-1]
        del self.pins['args']
        self.invoke(1)
        self.invoke(2)
        self.check()
        self.pins['prefix']=['--root','/foreign']
        with self.assertRaisesRegex(ValueError,'invocation'):self.check()

    def test_late_change_same_count(self):
        self.pins['peer']={}
        self.invoke(1)
        self.invoke(2)
        receipt=self.check()
        self.assertEqual(receipt,self.check())
        for path in sorted(self.d.glob('*/*')):
            with self.subTest(path=path):
                saved=path.read_bytes()
                try:
                    path.write_bytes(saved+b' ')
                    other=self.check()
                    self.assertEqual(receipt['callbacks'],other['callbacks'])
                    self.assertNotEqual(receipt['callback_sha256'],other['callback_sha256'])
                finally:path.write_bytes(saved)
