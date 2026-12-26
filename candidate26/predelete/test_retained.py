import copy,unittest
from snapshot import ORDER,retained_check
from layout import stage_name

def trace(start,group,peak,cpu):
    fields={'memory.peak':str(peak),'cpu.stat':f'usage_usec {cpu}\nuser_usec {cpu}\nsystem_usec 0',
            'pids.current':'0','memory.events':'low 0\nhigh 0\nmax 0\noom 0\noom_kill 0',
            'pids.events':'max 0','cgroup.events':'populated 0\nfrozen 0'}
    return dict(begin=start,end=start+12,group=[31,group],
                entries=[[k,[31,group+1+ORDER.index(k)],fields[k],start+i+1] for i,k in enumerate(ORDER)])

class Retained(unittest.TestCase):
    def setUp(self):
        self.events={'memory.events':dict(low=0,high=0,max=0,oom=0,oom_kill=0),'pids.events':dict(max=0)}
        self.args=trace(1,10,0,0),trace(60,10,8192,51),trace(30,20,4096,50),self.events
    def test_late_change(self):
        result=retained_check(*self.args)
        self.assertEqual((result['peak_difference'],result['cpu_difference']),(4096,1))
        self.assertFalse(result['production_eligible'])
        self.assertEqual(result['terminal'],'INCONCLUSIVE')
    def test_counter_identity(self):
        for rows,idx,source,reason in [
                ((0,1),4,(0,5),'file alias'),((2,),4,(2,5),'file alias'),
                ((2,),6,(2,5),'file replacement'),((2,),4,(0,4),'scope alias')]:
            args=copy.deepcopy(self.args)
            for i in rows:
                args[i]['entries'][idx][1]=args[source[0]]['entries'][source[1]][1]
            with self.subTest(rows=rows,reason=reason),self.assertRaisesRegex(ValueError,reason):
                retained_check(*args)

    def test_scope(self):
        for s in ('','..','a'*31,'../'+'a'*29,None):
            with self.assertRaisesRegex(ValueError,'stage identity'):stage_name(s)
    def test_reject(self):
        for k,n,val,reason in [(0,4,'1024','peak'),(1,4,'1','peak'),(1,1,'1','drift'),
            (1,3,'max 1','drift'),(0,5,'usage_usec 1\nuser_usec 1\nsystem_usec 0','initial CPU'),
            (1,5,'usage_usec 1\nuser_usec 1\nsystem_usec 0','retained CPU')]:
            args=copy.deepcopy(self.args)
            args[k]['entries'][n][2]=val
            with self.subTest(reason=reason),self.assertRaisesRegex(ValueError,reason):retained_check(*args)
        for k in (3,7):self.args[1]['entries'][k][2]='max 1'
        with self.assertRaisesRegex(ValueError,'retained events'):retained_check(*self.args)

class Peak(unittest.TestCase):
    def test_domains(self):
        import tempfile
        from pathlib import Path
        from snapshot import peak_pair,peak_chain
        with tempfile.TemporaryDirectory() as d:
            parent=Path(d)
            root=parent/'leaf'
            root.mkdir()
            for path,n in [(parent,8192),(root,4096)]:
                for name in ('memory.peak','memory.current'):
                    (path/name).write_text(str(n)+'\n')
            traces=[peak_pair(root) for _ in range(3)]
            groups=traces[0]['groups']
            end=dict(begin=traces[-1]['end']+1,group=groups[0],entries=[None]*5)
            end['entries'][4]=['memory.peak',traces[-1]['reads'][1][1],'8192',end['begin']]
            self.assertEqual(peak_chain(groups,traces,end),[[[8192,8192],[4096,4096]]]*3)
            for i,val,reason in [(0,groups[1],'file'),(1,[0,1],'file'),(2,'cpu.stat','file'),(3,1,'rollback'),(4,0,'time')]:
                bad=copy.deepcopy(traces)
                bad[-1]['reads'][1][i]=val
                with self.subTest(i=i),self.assertRaisesRegex(ValueError,reason):peak_chain(groups,bad,end)
            (root/'memory.peak').unlink()
            with self.assertRaises(FileNotFoundError):peak_pair(root)

class Aggregate(unittest.TestCase):
    def test_prior_pressure(self):
        from trial import cumulative
        def counters(n):return {'memory.events':dict(max=n*15,oom_kill=n),'pids.events':dict(max=n)}
        def row(start,delta):
            return dict(outer_before=dict(parent=[1,2],counts=counters(start)),
                        event_span=counters(delta),end=counters(delta),outer_after=counters(start+delta),
                        closed=dict(parent=[1,2],counts=counters(start+delta)))
        rows=[row(0,1),row(1,0)]
        self.assertEqual(cumulative(rows),counters(1))
        for key,reason in [('outer_before','outer history'),('closed','outer sum')]:
            bad=copy.deepcopy(rows)
            bad[1][key]['counts']=counters(0)
            with self.assertRaisesRegex(ValueError,reason):cumulative(bad)
        rows[1]['event_span']=counters(1)
        with self.assertRaisesRegex(ValueError,'stage counters'):cumulative(rows)

class PhaseBinding(unittest.TestCase):
    def test_bracket(self):
        from snapshot import bound_peaks
        groups=[[31,10],[31,20]]
        refs=[trace(n,20,4096,1) for n in (1,41,81)]
        tail=trace(121,20,4096,1)
        after=trace(161,10,8192,1)
        pairs=[]
        for ref in refs:
            begin=ref['end']+1
            reads=[]
            for i in range(8):
                side=int(2<=i<6)
                name=('memory.current','memory.peak')[i%2]
                file=[31,groups[side][1]+4+i%2]
                reads.append([groups[side],file,name,4096 if side else 8192,begin+i])
            pairs.append(dict(groups=groups,reads=reads,begin=begin,end=begin+8))
        args=(groups,pairs,after,refs,70,tail)
        self.assertEqual(bound_peaks(*args),[[[8192,8192],[4096,4096]]]*3)
        for reason,change in [
            ('peak phase',lambda a:a[3][1].update(end=60)),
            ('peak leaf identity',lambda a:a[3][0]['entries'][4].__setitem__(1,[31,27])),
            ('peak tail',lambda a:a[5]['entries'][4].__setitem__(2,'0')),
            ('leaf regression',lambda a:a[3][2]['entries'][4].__setitem__(2,'0')),
            ('current exceeds peak',lambda a:a[1][1]['reads'][0].__setitem__(3,8193)),
            ('peak lifetime',lambda a:a[3][2].update(begin=70))]:
            bad=copy.deepcopy(args)
            change(bad)
            with self.subTest(reason=reason),self.assertRaisesRegex(ValueError,reason):
                bound_peaks(*bad)
