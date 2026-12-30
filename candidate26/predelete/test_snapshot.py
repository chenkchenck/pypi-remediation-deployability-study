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
    def test_component_rollback_with_stable_total(self):
        for user,system in ((5,5),(7,3)):
            with self.subTest(user=user), self.assertRaisesRegex(ValueError,'CPU rollback'):
                bad=copy.deepcopy(self.b)
                bad['entries'][5][2]=f'usage_usec 10\nuser_usec {user}\nsystem_usec {system}'
                validate(self.a,bad,**self.opts)

    def test_exit_replay(self):
        span=counters(self.b)
        self.assertEqual(exit_verdict(self.a,self.b,span,False),
                         dict(consistent=True,terminal='INCONCLUSIVE',production_eligible=False))
        with self.assertRaisesRegex(ValueError,'OOM disagreement'):
            exit_verdict(self.a,self.b,span,True)
        bad=copy.deepcopy(self.a)
        bad['entries'][5][2]=bad['entries'][5][2].replace('usage_usec 10','usage_usec 11')
        with self.assertRaisesRegex(ValueError,'CPU rollback'):
            exit_verdict(bad,self.b,span,False)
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

    def test_prestart(self):
        early=copy.deepcopy(self.a)
        start=copy.deepcopy(self.a)
        start['begin']=early['end']+1
        parent=[7,90]
        opening=dict(snapshot=early,parent=parent,init=dict(pid=44,birth=70,threads=[44]))
        counts=counters(early)
        prev=dict(parent=parent,counts=counts)
        def check(previous=None):
            check_start(opening,start,early['begin']-1,counts,previous,44,70)
        check()
        check(prev)
        opening['init']['threads']=[44,45,46]
        for i in (1,8):early['entries'][i][2]='3'
        check(prev)
        opening['init']['birth']=71
        with self.assertRaisesRegex(ValueError,'init identity'):check()
        opening['init']['birth']=70
        opening['init']['threads']=[44,45,45]
        with self.assertRaisesRegex(ValueError,'init identity'):check()
        opening['init']['threads']=[44]
        for i in (1,8):early['entries'][i][2]='1'
        with self.assertRaisesRegex(ValueError,'between cases'):check(dict(prev,parent=[7,91]))
        with self.assertRaisesRegex(ValueError,'between cases'):check(dict(prev,counts={}))
        counts['pids.events']['max']=1
        with self.assertRaisesRegex(ValueError,'dirty initial'):check()
        counts['pids.events']['max']=0
        for i,key,bad,reason in [(0,1,[7,1],'prestart file'),(4,2,'1025','rollback'),(1,2,'0','PID')]:
            old=early['entries'][i][key]
            early['entries'][i][key]=bad
            with self.assertRaisesRegex(ValueError,reason):check()
            early['entries'][i][key]=old
        for i in (3,7):early['entries'][i][2]='max 1'
        with self.assertRaisesRegex(ValueError,'pre-release event'):check()

    def test_scope_close(self):
        from trial import close_scope,parent_counts
        parent=[self.p.stat().st_dev,self.p.stat().st_ino]
        (self.p/'cgroup.procs').write_text('')
        path=self.p/'absent'
        counts=parent_counts(self.p)
        close_scope(path,parent,counts)
        with self.assertRaisesRegex(ValueError,'post-removal event'):close_scope(path,parent,{})
        (self.p/'cgroup.procs').write_text('123')
        with self.assertRaisesRegex(ValueError,'occupied'):close_scope(path,parent,counts)
        path.mkdir()
        with self.assertRaisesRegex(ValueError,'identity'):close_scope(path,parent,counts)
