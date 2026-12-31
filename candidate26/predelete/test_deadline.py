import json,sys,unittest,subprocess,copy
from pathlib import Path
from unittest.mock import Mock,patch
sys.path.append(str(Path(__file__).resolve().parents[1]))
from diskprobe import wait_attached
from deadline import verify,NAME,NS
from ancestry import expected_cases

class Deadline(unittest.TestCase):
    def setUp(self):
        self.row=dict(id='d'*64,stage=NAME,synthetic=True,production=False,released=1,pid=42,
                      checked=181*NS,attached=137,event_span={'memory.events':{'oom_kill':0}},
                      state=dict(Pid=0,Running=False,Status='exited',ExitCode=137,OOMKilled=False,Error=''))
        self.out=b'deadline-ready\n',b'deadline-stderr\n'
        self.p=Mock()
        self.p.communicate.side_effect=[subprocess.TimeoutExpired('attach',180,*self.out),self.out]
        self.before=dict(Id=self.row['id'],State=dict(Running=True,Pid=42))
        self.cmd=Mock(side_effect=[json.dumps([self.before]),self.row['id']])

    def test_stop(self):
        self.assertEqual(expected_cases('--closed-deadline'),expected_cases('--closed-nine')+(NAME,))
        with patch('diskprobe.time.monotonic_ns',side_effect=range(180*NS+1,180*NS+5)):
            out,err=wait_attached(self.p,self.row,self.cmd,180)
        self.row.update(stdout=out.decode(),stderr=err.decode())
        self.assertEqual(self.cmd.call_args.args,('kill','--signal=KILL',self.row['id']))
        verify(self.row)
        for path,key,value,reason in [
            ('deadline','seconds',179,'deadline order'),('deadline','observed_ns',100,'deadline order'),
            ('forced_signal','ack','foreign','termination binding'),('state','OOMKilled',True,'termination conflict'),
            ('state','Pid',42,'termination conflict'),('deadline','partial_err','YmFk','deadline logs'),
            ('','stdout','missing','deadline logs'),('','timeout',False,'deadline scope')]:
            row=copy.deepcopy(self.row)
            (row[path] if path else row)[key]=value
            with self.subTest(key=key),self.assertRaisesRegex(ValueError,reason):verify(row)
    def test_no_foreign_kill(self):
        cmd=Mock(return_value=json.dumps([dict(self.before,Id='other')]))
        with self.assertRaisesRegex(ValueError,'mismatch'):wait_attached(self.p,self.row,cmd,180)
        self.assertEqual(cmd.call_count,1)
        self.assertIn('monitor_error',self.row)
        self.assertNotIn('forced_signal',self.row)
    def test_pid_changed(self):
        self.before["State"]["Pid"]=43
        cmd=Mock(return_value=json.dumps([self.before]))
        with self.assertRaisesRegex(ValueError,"PID mismatch"):wait_attached(self.p,self.row,cmd,180)
        self.assertEqual(cmd.call_count,1)
        self.assertNotIn("forced_signal",self.row)
    def test_drain_failure(self):
        self.p.communicate.side_effect=[subprocess.TimeoutExpired('attach',180,*self.out),(b'',b'')]
        with self.assertRaisesRegex(ValueError,'output loss'):wait_attached(self.p,self.row,self.cmd,180)
        self.assertTrue(self.row['deadline']['partial_out'])
    def test_normal(self):
        self.p.communicate.side_effect=[self.out]
        self.assertEqual(wait_attached(self.p,self.row,self.cmd,180),self.out)
        self.cmd.assert_not_called()
        self.assertNotIn('timeout',self.row)
