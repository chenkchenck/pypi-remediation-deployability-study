import base64
import hashlib
import unittest
from stage_review import review_stage


class Review(unittest.TestCase):
    def setUp(self):
        m={'memory.current':'4096','memory.peak':'8192','memory.events':'oom 0\noom_kill 0','pids.events':'max 0','pids.current':'1',
           'memory.max':'4294967296','memory.swap.max':'0','cpu.max':'200000 100000','pids.max':'128'}
        def snapshot(t,inode):
            return dict(t=t,inode=inode,children=[] if inode==2 else ['docker-a.scope'],counters=dict(m))
        state=dict(Status='exited',Running=False,Pid=0,ExitCode=0,OOMKilled=False,Error='',Paused=False,Restarting=False,Dead=False,StartedAt='2026-01-01T00:00:00Z',FinishedAt='2026-01-01T00:00:01Z')
        self.r=dict(peak_protocol='post-drain-v1',memory_read_order='current_then_peak_v1',stage='build_and_installation',execution_id='fixture',samples=[dict(t=1,leaf_inode=3,metrics=dict(m))],
            parent='slice',container='b',anchor='a',cgroup='/slice/docker-b.scope',leaf_inode=3,
            anchor_before=snapshot(1,2),anchor_after=snapshot(10,2),parent_start=snapshot(2,1),parent_end=snapshot(9,1),
            observed_delta={'memory.events.oom':0,'memory.events.oom_kill':0,'pids.events.max':0},
            parent_delta=dict(oom=0,oom_kill=0,max=0),removed=True,anchor_removed=True,state=state,
            monitor_status='sampled_missing_terminal',terminal_events='INCONCLUSIVE',payload_released=True,
            admitted_at=3.5,released_at=3.8,monitor_started_at=3,elapsed=3,exit_observed_at=7,attach_status=0,
            admission_metrics=m,hierarchy='22 1 0:31 / /sys/fs/cgroup rw - cgroup2 cgroup rw',
            read_errno=19,attached_exit=dict(state),state_at_read_loss=dict(state),read_failed_at=5,state_observed_at=5.5)
        self.r.update(admission_probe=True, bootstrap_pid=321, release_requested_at=3.75,
            before_release=dict(status='verified',pid=321,inode=3,started=3.6,finished=3.7,
                                sample=dict(t=.65,metrics=dict(m))),
            leaf_watch=dict(container='b',execution_id='fixture',leaf_inode=3,initial='populated 1',
                            status='no_notification',armed=3.55))
        identity=dict(pid=321,leaf_inode=3,container='b',execution_id='fixture')
        self.r.update(exit_barrier=dict(identity,armed=3.56),
            reap_watch=dict(identity,initial='populated 1',armed=3.57,status='no_hup',
                finished=7.5,production_eligible=False,inodes={'memory.events':4,
                'pids.events':5,'pids.current':6,'cgroup.events':7}))
        for name in ('stdout','stderr'):
            self.r[name]=name
            self.r[name+'_b64']=base64.b64encode(name.encode()).decode()
            self.r[name+'_sha256']=hashlib.sha256(name.encode()).hexdigest()

    def test_no_outcome(self):
        result=review_stage(self.r,True)
        self.assertEqual(result['measurement_validity'],'INCONCLUSIVE')
        self.assertIsNone(result['installation_endpoint'])
        self.assertIsNone(result['import_endpoint'])

    def test_stripped_peak_protocol(self):
        del self.r['peak_protocol']
        review=review_stage(self.r,True)
        self.assertEqual(review['measurement_validity'],'invalid')
        self.assertEqual(review['evidence_error'],'peak protocol')

    def test_snapshot_disagreement(self):
        for key in ("attached_exit","state","state_at_read_loss"):
            with self.subTest(key=key):
                r=dict(self.r,**{key:dict(self.r[key],Paused=True)})
                self.assertEqual(review_stage(r,True)["measurement_validity"],"invalid")
        del self.r["attached_exit"]
        self.assertEqual(review_stage(self.r,True)["measurement_validity"],"invalid")

    def test_conflicts(self):
        for key,bad in [('stdout','changed'),('stderr_b64',''),('terminal_events','PASS'),('monitor_status','failed'),
                        ('read_errno',5),('state_at_read_loss',dict(self.r['state'],Running=True)),('exit_observed_at',1),
                        ('samples',[]),('cancel_signal',2),('admission_metrics',dict(self.r['admission_metrics'],**{'memory.swap.max':'1'}))]:
            with self.subTest(key=key):
                self.assertEqual(review_stage(dict(self.r,**{key:bad}),True)['measurement_validity'],'invalid')
        self.assertEqual(review_stage(self.r,False)['measurement_validity'],'invalid')

    def test_gap(self):
        self.r['parent_delta']['max']=1
        self.r['parent_end']['counters']['pids.events']='max 1'
        r=review_stage(self.r,True)
        self.assertIn('unattributed_max',r['signals'])
        self.assertEqual(r['event_windows']['max']['unresolved_upper'],1)
        self.assertEqual(r['measurement_validity'],'INCONCLUSIVE')

    def late(self):
        self.r['parent_delta']['max']=1
        self.r['parent_end']['counters']['pids.events']='max 1'
        self.r['leaf_watch'].update(status='unavailable',mask=10,woke=5,empty_before='populated 0',
            early={'memory.events':'oom 0\noom_kill 0','pids.events':'max 1'},
            early_at=5.01,pending=[],failed_at=5.1,errno=19,error='ENODEV')

    def test_late_event(self):
        self.late()
        out=review_stage(self.r,True)
        self.assertIn('late_observed_max',out['signals'])
        self.assertNotIn('unattributed_max',out['signals'])
        self.assertEqual(out['event_windows']['max']['late_increment'],1)
        self.assertEqual(out['measurement_validity'],'invalid')
        self.assertIsNone(out['installation_endpoint'])
        self.assertEqual(out['event_floor']['measurement_validity'],'INCONCLUSIVE')

    def test_watch_deletion(self):
        for k in ('admission_probe','before_release','leaf_watch'):
            row=dict(self.r)
            del row[k]
            self.assertEqual(review_stage(row,True)['measurement_validity'],'invalid')

    def test_bad_loss(self):
        self.late()
        for k,bad in [('armed',3.8),('errno',5),('execution_id','other'),('failed_at',4),
                      ('status','observed_empty'),('empty_after','populated 0')]:
            row=dict(self.r,leaf_watch=dict(self.r['leaf_watch'],**{k:bad}))
            self.assertIn('evidence_invalid',review_stage(row,True)['signals'])

    def test_partial_read(self):
        self.late()
        w=self.r['leaf_watch']
        del w['early_at'],w['pending'],w['early']['pids.events']
        out=review_stage(self.r,True)
        self.assertEqual(out['event_floor']['counters']['max']['signal'],'possible')
        self.assertEqual(out['measurement_validity'],'INCONCLUSIVE')

    def test_compound(self):
        self.late()
        self.r.update(timeout=True,measurement_tool_error=True,stderr='ENOSPC')
        self.r['stderr_b64']=base64.b64encode(b'ENOSPC').decode()
        self.r['stderr_sha256']=hashlib.sha256(b'ENOSPC').hexdigest()
        out=review_stage(self.r,True)
        self.assertTrue({'ENOSPC','timeout','measurement_tool_error','late_observed_max'}<=set(out['signals']))
        self.assertEqual(out['measurement_validity'],'invalid')


    def test_read_sequence(self):
        from scope26 import read_metrics, METRICS
        from pathlib import Path
        from unittest.mock import patch
        calls=[]
        def read(path):
            calls.append(path.name)
            return '4096' if path.name=='memory.current' else '8192'
        with patch.object(Path,'read_text',read):
            data=read_metrics(Path('/fixture'))
        self.assertEqual(calls[:2],['memory.current','memory.peak'])
        self.assertEqual(len(set(calls)),len(calls))
        self.assertEqual(set(data),set(METRICS)|{'memory.swap.max'})

    def test_memory_contradiction(self):
        from copy import deepcopy
        for label in ('order','missing','counter_reset','above_peak','parent','syntax'):
            row=deepcopy(self.r)
            metrics=row['samples'][0]['metrics']
            if label=='order':del row['memory_read_order']
            if label=='missing':del metrics['memory.peak']
            if label=='counter_reset':metrics['memory.peak']='4096'
            if label=='above_peak':metrics['memory.current']='12288'
            if label=='parent':row['parent_end']['counters']['memory.peak']='4096'
            if label=='syntax':metrics['memory.current']='-1'
            result=review_stage(row,True)
            self.assertEqual(result['measurement_validity'],'invalid',label)
            self.assertIn('evidence_invalid',result['signals'])

    def test_last_pending_read_must_end_poll(self):
        self.late()
        w=self.r['leaf_watch']
        w['pending']=[dict(at=5.011+i*.0001,pids='1') for i in range(99)]
        def check(status):
            out=review_stage(self.r,True)
            self.assertEqual(out['event_floor']['terminal_read'],status)
            self.assertIn('late_observed_max',out['signals'])
            self.assertIsNone(out['installation_endpoint'])
        check('unavailable')
        w['pending'].append(dict(at=5.03,pids='1'))
        self.assertIn('evidence_invalid',review_stage(self.r,True)['signals'])
        w['status']='unresolved_pids'
        for k in ('errno','error','failed_at'):
            del w[k]
        check('unresolved_pids')
        w['pending'].pop()
        self.assertIn('evidence_invalid',review_stage(self.r,True)['signals'])

class Drain(unittest.TestCase):
    def test_boundaries(self):
        from stage_review import drain_observation
        ident=dict(container='b',execution_id='e',leaf_inode=321)
        row=dict(ident,released_at=4,monitor_started_at=3,samples=[],
                 leaf_watch=dict(ident,status='observed_empty',sampled=6),
                 before_release={'sample':{'metrics':{'memory.peak':'4096'}}},
                 parent_end={'t':9,'counters':{'memory.peak':'16384'}})
        self.assertEqual(drain_observation(row),'not_recorded')
        p=dict(ident,status='observed',started=7,finished=8,raw='8192')
        row['drain_peak']=p
        self.assertEqual(drain_observation(row),'observed')
        def point(t,value):
            return dict(t=t,metrics={'memory.peak':str(value)})
        for sequence in ([point(3,12288)],[point(5.1,4096),point(5.2,4096)]):
            with self.assertRaisesRegex(ValueError,'peak below completed'):
                drain_observation(dict(row,samples=sequence))
        for value in (4096,12288):
            self.assertEqual(drain_observation(dict(row,samples=[point(4.5,value)])),'observed')
        for bad in [dict(container='x'),dict(execution_id='other'),dict(leaf_inode=2),
                    dict(started=5),dict(finished=10),dict(finished=6),dict(status='PASS'),
                    dict(raw='１２'),dict(raw='04096'),dict(raw='1'),dict(raw='16385'),
                    dict(errno=19)]:
            with self.subTest(bad=bad),self.assertRaises(ValueError):
                drain_observation(dict(row,drain_peak=dict(p,**bad)))
        for code in (2,3,19,5):
            row['drain_peak']=dict(ident,status='unavailable',started=7,finished=8,errno=code)
            if code==5:
                with self.assertRaises(ValueError): drain_observation(row)
            else:
                self.assertEqual(drain_observation(row),'unavailable')

class ParentPressure(unittest.TestCase):
    def test_run_requires_parent(self):
        fixture=Review()
        fixture.setUp()
        self.assertEqual(review_stage(dict(fixture.r,run_id='123'),True)['evidence_error'],
                         'missing parent monitor')

    def test_pressure_attribution(self):
        from unittest.mock import patch
        from stage_review import memory_envelope
        def metrics(maximum):
            return {'memory.events':f'oom 0\noom_kill 0\nmax {maximum}'}
        def point(maximum):
            return dict(raw={'memory.events.local':metrics(maximum)['memory.events']})
        zero=dict(counters=metrics(0))
        r=dict(parent_start=zero,parent_end=dict(counters=metrics(4)),
               anchor_before=zero,anchor_after=zero,parent_watch=dict(before=point(0),after=point(1)),
               admission_metrics=metrics(0),before_release=dict(sample=dict(metrics=metrics(0))),
               samples=[dict(metrics=metrics(1))],leaf_watch={},reap_watch=dict(raw=dict(memory=metrics(2)['memory.events'])))
        with patch('parent_watch.review_recorded'):
            self.assertEqual(memory_envelope(r)['max'],dict(parent_increment=4,parent_local=1,
                             leaf_minimum=2,unattributed=1))
            r['parent_watch']['after']=point(3)
            with self.assertRaisesRegex(ValueError,'exceeds descendants'):memory_envelope(r)
            r['anchor_after']=dict(counters=metrics(1))
            with self.assertRaisesRegex(ValueError,'memory attribution'):memory_envelope(r)
