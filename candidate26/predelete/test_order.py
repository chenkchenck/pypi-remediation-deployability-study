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
    def capture(self,root,row):
        from snapshot import ORDER
        raw={'cgroup.events':'populated 0\nfrozen 0','cpu.stat':'usage_usec 4\nuser_usec 3\nsystem_usec 1\nnr_periods 2\nnr_throttled 0',
             'memory.events':'oom 0\noom_kill 0\nmax 0\nlow 0\nhigh 0','pids.events':'max 0',
             'memory.peak':'4096','pids.current':'0'}
        row.update(group=self.group,begin=time.monotonic_ns())
        row['entries']=[[k,[1,ORDER.index(k)+1],raw[k],time.monotonic_ns()] for k in ORDER]
        row['end']=time.monotonic_ns()
        if getattr(self,'fault',None) and (self.d/'1'/'entry').exists():
            raise OSError(self.fault,'terminal fault')
    def invoke(self,slot,rc=0):
        def fake():
            self.calls+=1
            if self.root.exists():self.root.rmdir()
            return rc
        with patch.object(j,'sample',self.capture),patch.object(j,'caller',return_value=self.pins['parent'].copy()):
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
    def test_tail_fault(self):
        for n in (19,2,3,5):
            with self.subTest(errno=n):
                self.fault=n
                self.invoke(1)
                self.assertEqual(self.calls,1)
                self.assertFalse(self.root.exists())
                self.assertEqual(json.loads((self.d/'1/result').read_bytes())['tail']['errno'],n)
                with self.assertRaisesRegex(ValueError,'terminal read missing'):self.check()
                shutil.rmtree(self.d)
                self.root.mkdir()
                self.group=j.status(self.root)[1]
                self.calls=0

    def test_period(self):
        self.invoke(1)
        f=self.d/'1/result'
        raw=f.read_bytes()
        for field,value,reason in [('nr_periods 2','nr_periods 3',None),
            ('nr_periods 2','nr_periods 1','period range'),
            ('nr_periods 2','nr_periods 900','period range'),
            ('nr_periods 2','other 2','period inventory'),
            ('nr_throttled 0','nr_throttled 1','tail drift cpu.stat')]:
            doc=json.loads(raw)
            cpu=doc['tail']['entries'][5]
            cpu[2]=cpu[2].replace(field,value)
            f.write_text(json.dumps(doc))
            if reason:
                with self.assertRaisesRegex(ValueError,reason):self.check()
            else:self.check()

    def test_tail_mutations(self):
        self.invoke(1)
        self.check()
        f=self.d/'1/result'
        raw=f.read_bytes()
        for alter,reason in [(lambda b:b.pop('tail'),'terminal read missing'),
              (lambda b:b['tail']['entries'][4].__setitem__(2,'8192'),'tail drift memory.peak'),
              (lambda b:b['tail']['entries'][5].__setitem__(2,'usage_usec 5\nuser_usec 4\nsystem_usec 1\nnr_periods 2\nnr_throttled 0'),'tail drift cpu.stat'),
              (lambda b:b['tail']['entries'][1].__setitem__(2,'1'),'tail tasks'),
              (lambda b:b['tail']['entries'][1].__setitem__(1,[1,123]),'tail identity'),
              (lambda b:b['tail'].update(end=b['begin']),'tail boundary')]:
            b=json.loads(raw)
            alter(b)
            f.write_text(json.dumps(b))
            with self.assertRaisesRegex(ValueError,reason):self.check()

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
            import threading
            samples.append((root,threading.get_ident()))
            self.capture(root,row)
        def delegate():
            rendezvous.wait()
            try:self.root.rmdir()
            except FileNotFoundError:pass
            return 0
        with patch.object(j,'sample',sample),patch.object(j,'caller',return_value=self.pins['parent'].copy()),ThreadPoolExecutor(2) as pool:
            jobs=[pool.submit(j.record,self.base,self.root,self.args[1]+[self.cid],sys.executable,delegate,time.monotonic_ns()) for _ in range(2)]
            self.assertEqual([job.result() for job in jobs],[0,0])
        self.assertEqual([p for p,_ in samples],[self.root,self.root])
        self.assertEqual(len({tid for _,tid in samples}),1)
        self.assertNotIn('tail',json.loads((self.d/'2/result').read_bytes()))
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
