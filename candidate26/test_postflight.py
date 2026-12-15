import unittest
from measurement import postflight
from runtime26 import deltas

class Gate(unittest.TestCase):
    def setUp(self):
        m={'memory.events':'oom 1\noom_kill 1','pids.events':'max 1','pids.current':'1',
           'memory.max':'4294967296','cpu.max':'200000 100000','pids.max':'128'}
        rows=[dict(metrics=m)]
        self.r=dict(stage='build_and_installation',samples=rows,observed_delta=deltas(rows),
            parent='a',container='b',cgroup='/a/docker-b.scope',leaf_inode=1,
            parent_delta=dict(oom=1,oom_kill=1,max=1),removed=True,anchor_removed=True,
            state=dict(Status='exited',Running=False,Pid=0,ExitCode=137,OOMKilled=False,Error=''))

    def test_initial(self):
        d=postflight(self.r)
        self.assertTrue({'initial_oom_kill','initial_max','termination_without_oom_proof'}<=set(d['signals']))
        self.assertNotIn('runtime_confirmed_oom',d['signals'])
        self.assertIsNone(d['installation_endpoint'])

    def test_combination(self):
        self.r['state']['OOMKilled']=True
        d=postflight(dict(self.r,timeout=True,stderr='No space left on device',measurement_tool_error=True))
        self.assertTrue({'runtime_confirmed_oom','ENOSPC','timeout','measurement_tool_error'}<=set(d['signals']))
        self.assertEqual(d['measurement_validity'],'invalid')

    def test_missing(self):
        for change in [dict(samples=[]),dict(cgroup='other'),dict(anchor_removed=False),dict(observed_delta={})]:
            self.assertEqual(postflight(dict(self.r,**change))['measurement_validity'],'invalid')

    def test_claim(self):
        self.assertEqual(postflight(dict(self.r,terminal_events='PASS'))['measurement_validity'],'INCONCLUSIVE')

    def test_ambiguous_tail(self):
        for bad in (False, -1, 0, 1.0):
            delta=dict(self.r['parent_delta'],oom_kill=bad)
            result=postflight(dict(self.r,parent_delta=delta))
            self.assertIn('monitor_incomplete',result['signals'])
            self.assertEqual(result['measurement_validity'],'invalid')

    def test_symbolic_space(self):
        for stream in ('stdout','stderr'):
            result=postflight(dict(self.r,**{stream:"ENOSPC: '/tmp/build'"}))
            self.assertIn('ENOSPC',result['signals'])
            self.assertIn('termination_without_oom_proof',result['signals'])
            self.assertIsNone(result['installation_endpoint'])
        result=postflight(dict(self.r,stdout='NOT_ENOSPC'))
        self.assertNotIn('ENOSPC',result['signals'])
