import base64
import hashlib
import unittest
from stage_review import review_stage


class Review(unittest.TestCase):
    def setUp(self):
        m={'memory.events':'oom 0\noom_kill 0','pids.events':'max 0','pids.current':'1',
           'memory.max':'4294967296','memory.swap.max':'0','cpu.max':'200000 100000','pids.max':'128'}
        def snapshot(t,inode):
            return dict(t=t,inode=inode,children=[] if inode==2 else ['docker-a.scope'],counters=dict(m))
        state=dict(Status='exited',Running=False,Pid=0,ExitCode=0,OOMKilled=False,Error='',StartedAt='a',FinishedAt='b')
        self.r=dict(stage='build_and_installation',execution_id='fixture',samples=[dict(t=1,leaf_inode=3,metrics=dict(m))],
            parent='slice',container='b',anchor='a',cgroup='/slice/docker-b.scope',leaf_inode=3,
            anchor_before=snapshot(1,2),anchor_after=snapshot(10,2),parent_start=snapshot(2,1),parent_end=snapshot(9,1),
            observed_delta={'memory.events.oom':0,'memory.events.oom_kill':0,'pids.events.max':0},
            parent_delta=dict(oom=0,oom_kill=0,max=0),removed=True,anchor_removed=True,state=state,
            monitor_status='sampled_missing_terminal',terminal_events='INCONCLUSIVE',payload_released=True,
            admitted_at=3.5,released_at=3.8,monitor_started_at=3,elapsed=3,exit_observed_at=7,attach_status=0,
            admission_metrics=m,hierarchy='22 1 0:31 / /sys/fs/cgroup rw - cgroup2 cgroup rw',
            read_errno=19,state_at_read_loss=dict(state),read_failed_at=5,state_observed_at=5.5)
        for name in ('stdout','stderr'):
            self.r[name]=name
            self.r[name+'_b64']=base64.b64encode(name.encode()).decode()
            self.r[name+'_sha256']=hashlib.sha256(name.encode()).hexdigest()

    def test_no_outcome(self):
        result=review_stage(self.r,True)
        self.assertEqual(result['measurement_validity'],'INCONCLUSIVE')
        self.assertIsNone(result['installation_endpoint'])
        self.assertIsNone(result['import_endpoint'])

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
