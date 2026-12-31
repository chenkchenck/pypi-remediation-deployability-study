import sys,unittest
from pathlib import Path
sys.path.append(str(Path(__file__).resolve().parents[1]))
from pressure import programs,verify,NAMES
from ancestry import expected_cases
from receipt_diagnostics import project

def control(name):
    oom=name=='oom'
    pid=name=='pids'
    code=0 if pid else 137
    mem=dict(oom=int(oom),oom_kill=int(oom),max=13 if oom else 0,low=0,high=0,oom_group_kill=0,sock_throttled=0)
    return dict(production=False,synthetic=True,stage=name,execution_id='e'*32,attached=code,
                state=dict(Running=False,Pid=0,Status='exited',Error='',ExitCode=code,OOMKilled=oom),
                event_span={'memory.events':mem,'pids.events':{'max':int(pid)}},
                stdout='limit 127\n' if pid else '',stderr='',host_available_kib=8*1024**2,
                retained=dict(terminal='INCONCLUSIVE',production_eligible=False))

class Pressure(unittest.TestCase):
    def test_plan(self):
        self.assertEqual(tuple(programs()),NAMES)
        self.assertEqual(expected_cases('--closed-pressure'),expected_cases('--closed-nine')+NAMES)
        self.assertFalse(set(NAMES)&set(expected_cases('--cold-nine')))
    def test_controls(self):
        for name in NAMES:
            row=control(name)
            verify(row)
            d=project(row)
            self.assertEqual('runtime_confirmed_oom' in d['flags'],name=='oom')
            self.assertEqual('termination_without_oom_proof' in d['flags'],name=='exit137')
            self.assertEqual('kernel_pid_limit' in d['flags'],name=='pids')
    def test_mutations(self):
        for name in NAMES:
            for key in ('production','timeout','monitor_error'):
                with self.subTest(case=name,key=key),self.assertRaisesRegex(ValueError,'pressure scope|pressure classification'):
                    verify(dict(control(name),**{key:True}))
            row=control(name)
            row['state']['OOMKilled']=name!='oom'
            with self.assertRaisesRegex(ValueError,'pressure outcome'):verify(row)
            row=control(name)
            row['event_span']['pids.events']['max']+=1
            with self.assertRaisesRegex(ValueError,'pressure counters'):verify(row)
        for field in ('oom','oom_kill','max'):
            row=control('oom')
            row['event_span']['memory.events'][field]=0
            with self.assertRaisesRegex(ValueError,'pressure counters'):verify(row)
        with self.assertRaisesRegex(ValueError,'host memory'):verify(dict(control('oom'),host_available_kib=1))
        with self.assertRaisesRegex(ValueError,'pressure outcome'):verify(dict(control('pids'),stdout='limit 127'))
