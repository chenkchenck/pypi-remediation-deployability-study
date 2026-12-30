import sys,unittest
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from receipt_diagnostics import project

class Projection(unittest.TestCase):
    def setUp(self):
        self.row=dict(stage='dependency_resolution',execution_id='test',
            state=dict(Running=False,ExitCode=0,Status='exited',Error='',Pid=0,OOMKilled=False),
            attached=0,stdout='',stderr='',event_span={'pids.events':dict(max=1),
            'memory.events':dict(oom=0,oom_kill=0,max=0)},
            retained=dict(terminal='INCONCLUSIVE',production_eligible=False))
    def test_zero_pid(self):
        rec=project(self.row)
        self.assertIn('kernel_pid_limit',rec['flags'])
        self.assertIsNone(rec['installation_endpoint'])
        self.assertIsNone(rec['import_endpoint'])
        self.assertEqual(rec['measurement_validity'],'review')
    def test_compound(self):
        r=self.row
        r.update(attached=137,timeout=True,monitor_error=True,stderr='ENOSPC\nerror: metadata-generation-failed')
        r['state'].update(ExitCode=137)
        flags=project(r)['flags']
        self.assertIn('termination_without_oom_proof',flags)
        self.assertNotIn('runtime_confirmed_oom',flags)
        r['state']['OOMKilled']=True
        with self.assertRaisesRegex(ValueError,'runtime disagreement'):project(r)
        r['event_span']['memory.events'].update(oom=1,oom_kill=1)
        self.assertTrue({'runtime_confirmed_oom','ENOSPC','build_hook_failure_evidence',
                         'timeout','monitor_error','kernel_pid_limit','terminal_unresolved'}<=set(project(r)['flags']))
    def test_terminal_override(self):
        self.row['retained']['terminal']='PASS'
        with self.assertRaisesRegex(ValueError,'terminal override'):project(self.row)

    def test_zero_exit_with_failure_category(self):
        self.row['event_span']['pids.events']['max']=0
        for category in ('infrastructure_error','measurement_tool_error','unknown','resource_limit','cache_incomplete'):
            with self.subTest(category=category):
                result=project(dict(self.row,failure_category=category))
                self.assertEqual(result['raw']['original_category'],category)
                self.assertIn('reported_failure_category',result['flags'])
                self.assertIsNone(result['installation_endpoint'])
                self.assertIsNone(result['import_endpoint'])

    def test_timeout_does_not_replace_category(self):
        for category in (None,'timeout','measurement_tool_error','infrastructure_error'):
            with self.subTest(category=category):
                result=project(dict(self.row,failure_category=category,timeout=True))
                self.assertEqual(result['raw']['original_category'],category)
                self.assertEqual(result['flags'].count('timeout'),1)
                self.assertEqual(result['raw']['measurement_validity'],'review')

    def test_malformed_diagnostic(self):
        for fields in (dict(timeout=0),dict(failure_category=False),dict(failure_category=' ')):
            with self.subTest(fields=fields),self.assertRaises(ValueError):
                project(dict(self.row,**fields))
