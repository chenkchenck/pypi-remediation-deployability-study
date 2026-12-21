from snapshot import *
import unittest,tempfile,copy
from pathlib import Path
class Probe(unittest.TestCase):
    def setUp(self):
        d=tempfile.TemporaryDirectory()
        self.addCleanup(d.cleanup)
        self.p=Path(d.name)
        self.a={}; self.b={}
        for live,trace in [(1,self.a),(0,self.b)]:
            for k,v in zip(ORDER[:6],[f'populated {live}\nfrozen 0',str(live),'low 0\nhigh 0\nmax 0\noom 0\noom_kill 0','max 0','1024','usage_usec 10\nuser_usec 6\nsystem_usec 4']):
                (self.p/k).write_text(v+'\n')
            sample(self.p,trace)
        self.opts=dict(last_cpu=10,last_peak=1024,parent_delta=dict(oom=0,oom_kill=0,max=0),docker_oom=False)
    def test_normal(self):
        self.assertFalse(validate(self.a,self.b,**self.opts)['production_eligible'])
    def test_oom(self):
        for i in (2,6):self.b['entries'][i][2]=self.b['entries'][i][2].replace('oom 0','oom 1').replace('oom_kill 0','oom_kill 1')
        self.opts['parent_delta'].update(oom=1,oom_kill=1)
        with self.assertRaisesRegex(ValueError,'OOM disagreement'):validate(self.a,self.b,**self.opts)
        self.opts['docker_oom']=True
        self.assertTrue(validate(self.a,self.b,**self.opts)['consistent'])
    def test_mutations(self):
        for index,key,value,reason in [(8,2,'1','drift'),(5,1,[0,0],'file replaced'),(3,2,'max 1','drift'),(4,2,'1','rollback'),(4,3,0,'clock'),(2,2,'oom 0','inventory')]:
            bad=copy.deepcopy(self.b)
            bad['entries'][index][key]=value
            with self.subTest(reason=reason),self.assertRaisesRegex(ValueError,reason):validate(self.a,bad,**self.opts)
    def test_loss(self):
        (self.p/'cpu.stat').unlink()
        trace={}
        with self.assertRaises(FileNotFoundError):sample(self.p,trace)
        self.assertEqual(len(trace['entries']),5)
        with self.assertRaisesRegex(ValueError,'read order'):validate(self.a,trace,**self.opts)
        with self.assertRaisesRegex(ValueError,'preserve'):sample(self.p,trace)
    def test_pre_release_pressure(self):
        for k in ('high','max','oom','oom_kill'):
            a,b=copy.deepcopy((self.a,self.b))
            for trace in (a,b):
                for i in (2,6):trace['entries'][i][2]=trace['entries'][i][2].replace(k+' 0',k+' 1')
            with self.subTest(event=k),self.assertRaisesRegex(ValueError,'pre-release event'):
                validate(a,b,**self.opts)
    def test_pressure_namespaces(self):
        before=counters(self.a)
        after=copy.deepcopy(before)
        after['memory.events']['max']=1
        for i in (2,6):self.b['entries'][i][2]=self.b['entries'][i][2].replace('max 0','max 1')
        span=event_span(self.a,self.b,before,after)
        self.assertEqual(span['memory.events']['max'],1)
        self.assertEqual(span['pids.events']['max'],0)
        after['pids.events']['max']=1
        with self.assertRaisesRegex(ValueError,'parent disagreement pids'):
            event_span(self.a,self.b,before,after)
        after['pids.events']['max']=False
        with self.assertRaisesRegex(ValueError,'parent encoding'):
            event_span(self.a,self.b,before,after)
        del after['pids.events']['max']
        with self.assertRaisesRegex(ValueError,'event inventory'):
            event_span(self.a,self.b,before,after)
