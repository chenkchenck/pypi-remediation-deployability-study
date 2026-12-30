from snapshot import charge_review,charge_point
import copy,unittest,tempfile
from pathlib import Path

class Charges(unittest.TestCase):
    def test_local_and_missing(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)
            for k,v in [('memory.current','1'),('memory.peak','2'),
                        ('cgroup.stat','nr_descendants 0\nnr_dying_descendants 0'),
                        ('memory.stat','anon 1\nfile 0\nkernel 0')]:
                (p/k).write_text(v+'\n')
            def check(a,files):
                return charge_review(a,a['group'],0,a['end']+1,files)
            point=charge_point(p)
            files={}
            self.assertIsNone(check(point,files)['memory.stat.local'])
            (p/'memory.stat.local').write_text('anon 0\nfile 0\nkernel 1\n')
            a=charge_point(p)
            with self.assertRaisesRegex(ValueError,'replacement'):check(a,files)
            self.assertEqual(check(a,{})['memory.stat.local']['kernel'],1)
            for index,value,reason in [(1,'0\n','rollback'),(2,'nr_descendants 0\n','fields'),(3,'file 0\nfile 0\n','field')]:
                b=copy.deepcopy(a)
                b['reads'][index][2]=value
                with self.assertRaisesRegex(ValueError,reason):check(b,{})
            a['reads'].pop()
            with self.assertRaisesRegex(ValueError,'coverage'):check(a,{})

    def test_exclusive_teardown(self):
        from snapshot import check_teardown
        def point(n,d,peak):
            return {'cgroup.stat':dict(nr_descendants=n,nr_dying_descendants=d,
                    nr_dying_subsys_memory=d,nr_dying_subsys_cpu=0,nr_dying_subsys_pids=0),
                    'memory.peak':[peak,peak]}
        h={k:[point(1,0,12),point(0,0,9)] for k in ('init','release','delete')}
        h.update(before=point(0,0,0),after=point(0,1,12))
        self.assertEqual(check_teardown(h,12,9),1)
        for phase in ('before','init','release','delete','after'):
            for controller in ('memory','cpu','pids'):
                for value in (None,2,-1,True):
                    changed=copy.deepcopy(h)
                    target=changed[phase]
                    stat=(target[0] if isinstance(target,list) else target)['cgroup.stat']
                    key='nr_dying_subsys_'+controller
                    if value is None:del stat[key]
                    else:stat[key]=value
                    with self.subTest(phase=phase,key=key,value=value),self.assertRaisesRegex(
                            ValueError,'controller teardown evidence'):
                        check_teardown(changed,12,9)
        h['after']=point(0,0,12)
        self.assertEqual(check_teardown(h,12,9),0)
        for k,i,bad,reason in [('before',None,point(0,1,0),'dying'),
                               ('init',0,point(2,0,12),'live'),
                               ('release',1,point(0,-1,9),'dying'),
                               ('delete',1,point(0,0,10),'rollback'),
                               ('after',None,point(1,0,12),'live'),
                               ('after',None,point(0,2,12),'dying'),
                               ('after',None,point(0,0,13),'drift')]:
            a=copy.deepcopy(h)
            if i is None:a[k]=bad
            else:a[k][i]=bad
            with self.subTest(k=k,i=i,reason=reason),self.assertRaisesRegex(ValueError,reason):
                check_teardown(a,12,9)

    def test_peak_survives_phase_transition(self):
        from snapshot import check_intervals
        h={phase:[{'memory.peak':[12,12]},{'memory.peak':[9,9]}]
           for phase in ('init','release')}
        snap={'entries':[None]*4+[['memory.peak',None,'9',0]]}
        pair={'reads':[None,[None,None,None,12]]}
        check_intervals(h,snap,snap,pair,pair)
        for phase in h:
            for i,scope in enumerate(('parent','leaf')):
                changed=copy.deepcopy(h)
                changed[phase][i]['memory.peak'][-1]+=1
                with self.subTest(phase=phase,scope=scope),self.assertRaisesRegex(ValueError,scope+' peak lost'):
                    check_intervals(changed,snap,snap,pair,pair)

class ControllerIds(unittest.TestCase):
    def test_cross_reader(self):
        from snapshot import check_controller_ids
        traces=[dict(group=[7,n],entries=[['memory.peak',[7,n+1]],['cpu.stat',[7,n+2]]])
                for n in (10,20)]
        files=[{'memory.peak':[7,n+1],'cgroup.stat':[7,n+3]} for n in (10,20)]
        check_controller_ids(traces,files)
        for inode in (10,12,22,23,True):
            test=copy.deepcopy(files)
            test[0]['cgroup.stat']=[7,inode]
            with self.subTest(inode=inode),self.assertRaisesRegex(ValueError,'controller identity'):
                check_controller_ids(traces,test)
