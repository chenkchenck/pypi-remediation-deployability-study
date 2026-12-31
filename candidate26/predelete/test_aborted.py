import sys,unittest
from pathlib import Path
from unittest.mock import patch
sys.path.append(str(Path(__file__).resolve().parents[1]))
import trial
from receipt_diagnostics import project

class Aborted(unittest.TestCase):
    def setUp(self):
        self.row=dict(stage='artifact_acquisition',start={},baseline={},end={},
            state=dict(Running=False,Pid=0,Status='exited',Error='',ExitCode=0,OOMKilled=False))
        self.span={'pids.events':{'max':0}}
        trial.record_output(self.row,b'ok',b'',0)
    def check(self,reason=None,exception=ValueError):
        with patch.object(trial,'event_span',return_value=self.span),patch.object(trial,'exit_verdict',return_value={'terminal':'INCONCLUSIVE'}):
            if not reason:
                trial.assess_exit(self.row,{},False)
                self.assertNotIn('interrupted',self.row)
                self.assertIn('verdict',self.row)
                return
            with self.assertRaisesRegex(exception,reason):trial.assess_exit(self.row,{},False)
        self.assertNotIn('verdict',self.row)
        self.assertEqual(self.row['event_span'],self.span)
        self.assertIs(self.row['interrupted']['production_eligible'],False)
        with self.assertRaisesRegex(ValueError,'interrupted stage'):project(self.row)
    def test_normal(self):self.check()
    def test_deadline_even_exit_zero(self):
        self.row['timeout']=True
        self.check('stage deadline',TimeoutError)
    def test_bad_encoding(self):
        self.row.pop('stdout')
        trial.record_output(self.row,b'\xff',b'err',0)
        self.assertEqual(self.row['stdout_b64'],'/w==')
        self.assertEqual(self.row['stderr'],'err')
        self.check('stream evidence')
    def test_pid(self):
        self.span['pids.events']['max']=1
        self.check('PID control')
    def test_nonzero(self):
        self.row['attached']=self.row['state']['ExitCode']=137
        self.check('runtime')
    def test_combined(self):
        self.row['timeout']=True
        self.span['pids.events']['max']=1
        self.row['state'].update(OOMKilled=True,ExitCode=137)
        self.row['attached']=137
        self.check('stage deadline',TimeoutError)
        self.assertTrue(self.row['state']['OOMKilled'])
    def test_abort_projection(self):
        from receipt_diagnostics import aborted
        self.row.update(timeout=True,execution_id='x',stderr='ENOSPC',retained=dict(terminal='INCONCLUSIVE',production_eligible=False))
        self.span['pids.events']['max']=1
        self.span['memory.events']=dict(oom=1,oom_kill=1,max=2)
        self.row['state'].update(OOMKilled=True,ExitCode=137)
        self.row['attached']=137
        self.check('stage deadline',TimeoutError)
        out=aborted(self.row)
        self.assertTrue({'ENOSPC','timeout','runtime_confirmed_oom','kernel_pid_limit','interrupted'}<=set(out['flags']))
        self.assertIsNone(out['installation_endpoint'])
        self.assertIsNone(out['import_endpoint'])
        self.assertIs(out['production_eligible'],False)
    def test_abort_disk(self):
        import diskprobe,os
        root=Path.cwd()
        d=root.stat().st_dev
        volume=dict(loop=f'{os.major(d)}:{os.minor(d)}')
        diskprobe.abort_space(root,volume,self.row)
        self.assertEqual(self.row['abort_space']['status'],'observed')
        with patch.object(diskprobe,'space',side_effect=OSError('unavailable')):
            diskprobe.abort_space(root,volume,self.row)
            self.assertEqual(self.row['abort_space']['status'],'incomplete')
            self.assertNotIn('free',self.row['abort_space'])
        diskprobe.abort_space(root,dict(loop='wrong'),self.row)
        self.assertEqual(self.row['abort_space']['error'],'abort mount drift')
