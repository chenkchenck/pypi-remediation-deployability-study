import errno,json,unittest
from pathlib import Path
from unittest.mock import MagicMock,patch
import runtime26 as rt

class LaunchLoss(unittest.TestCase):
    def run_case(self,code=errno.ENODEV,*,live=False,foreign=False,change=False,empty=False):
        cid='a'*64
        parent='study'+'b'*32+'.slice'
        self.row=dict(image='frozen')
        self.trace=[]
        state=dict(Status='exited',Pid=0,Running=False,Paused=False,Restarting=False,
                   Dead=False,Error='',ExitCode=0,OOMKilled=False,
                   StartedAt='2026-01-01T00:00:00Z',FinishedAt='2026-01-01T00:00:01Z')
        def inspect(*args):
            first='inspect' not in self.trace
            self.trace.append('inspect')
            self.assertEqual(args,('docker','inspect',cid))
            now=dict(state,Status='running',Running=True,Pid=11) if first and live else state
            if not first and change:now=dict(now,ExitCode=137)
            return json.dumps([dict(Id=cid,Config=dict(Image='frozen'),State=now,
                  HostConfig=dict(CgroupParent='other' if foreign and first else parent))])
        launch=MagicMock()
        launch.__enter__.return_value=launch
        launch.poll.return_value=launch.returncode=0
        waiter=MagicMock()
        waiter.poll.return_value=None
        launch.wait.side_effect=waiter.wait.side_effect=lambda **kw:self.trace.append('wait') or 0
        rows=dict(zip(rt.METRICS,[str(rt.policy['memory']),'4','1','oom 0\noom_kill 0',
                      '200000 100000','usage_usec 7',str(rt.policy['pids']),'1','max 0']))
        values=[] if empty else list(rows.values())
        with patch.object(rt.sp,'Popen',side_effect=[launch,waiter]),patch.object(rt,'cmd',inspect), \
             patch.object(Path,'exists',return_value=False),patch.object(Path,'stat',return_value=MagicMock(st_ino=13)), \
             patch.object(Path,'read_text',side_effect=values+[OSError(code,'gone')]), \
             patch.object(rt,'space',return_value=[9,10]),patch.object(rt.time,'sleep'):
            rt.launch_observed(cid,parent,Path('/fixture'),self.row,180)
    def test_immediate(self):
        for code in (errno.ENOENT,errno.ENODEV,errno.ESRCH):
            with self.subTest(code=code):
                self.run_case(code)
                self.assertEqual(self.trace[0],'inspect')
                self.assertEqual(self.row['read_errno'],code)
                self.assertEqual(self.row['terminal_events'],'INCONCLUSIVE')
                self.assertLessEqual(self.row['read_failed_at'],self.row['state_observed_at'])
                self.assertEqual(self.row['state_at_read_loss'],self.row['waited_exit'])
    def test_live_then_exit(self):
        with self.assertRaisesRegex(RuntimeError,'ambiguous monitor loss'):self.run_case(live=True)
        self.assertEqual(self.row['monitor_status'],'failed')
    def test_identity(self):
        with self.assertRaisesRegex(RuntimeError,'scope binding'):self.run_case(foreign=True)
    def test_change(self):
        with self.assertRaisesRegex(RuntimeError,'runtime changed'):self.run_case(change=True)
    def test_empty(self):
        with self.assertRaisesRegex(RuntimeError,'no effective limit sample'):self.run_case(empty=True)
    def test_other_error(self):
        with self.assertRaises(OSError) as raised:self.run_case(errno.EIO)
        self.assertEqual(raised.exception.errno,errno.EIO)
        self.assertEqual(self.row['monitor_status'],'failed')
