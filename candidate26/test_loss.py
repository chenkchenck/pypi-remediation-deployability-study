import base64
import errno
import hashlib
import json
import unittest
from pathlib import Path
from unittest.mock import MagicMock,patch
from cell26 import capture_logs,require_removed
import admission26 as admission


class LifecycleLoss(unittest.TestCase):
    def simulate(self,code, *, empty=False,foreign=False,live=False,changed=False,pre_error=None):
        record=self.record=dict(synthetic=True,image='pinned',leaf_inode=22,hierarchy='cg2',
                                cgroup='/fixture',admitted_at=1)
        end=dict(Status='exited',Running=False,Pid=0,Error='',Paused=False,Restarting=False,Dead=False,StartedAt='2026-01-01T00:00:00Z',FinishedAt='2026-01-01T00:00:01Z',
                 ExitCode=0,OOMKilled=False)
        early=dict(end,Running=live,Pid=11 if live else 0,ExitCode=1 if changed else 0)
        def inspect(state,cid):
            return json.dumps([dict(State=state,Id=cid,Config=dict(Image='pinned'))])
        metrics={'memory.events':'oom 0\noom_kill 0','pids.events':'max 0'}
        steps=[] if empty else [dict(t=.01,metrics=metrics)]
        steps.append(OSError(code,'race'))
        attach=self.attach=MagicMock()
        attach.__enter__.return_value=attach
        attach.poll.return_value=None
        attach.wait.return_value=0
        with patch.object(admission.subprocess,'Popen',return_value=attach), \
             patch.object(admission,'cmd',side_effect=['running',inspect(early,'bad' if foreign else 'cid'),inspect(end,'cid')]), \
             patch.object(admission,'admit_process'),patch.object(admission,'hierarchy',return_value='cg2'), \
             patch.object(admission,'before_release',side_effect=pre_error), \
             patch.object(admission,'sample',side_effect=steps),patch.object(admission,'space',return_value=[1,2]), \
             patch.object(admission.time,'sleep'):
            admission.start('cid','parent',Path('/fixture'),record,180)

    def test_pre_release_denial(self):
        with self.assertRaisesRegex(RuntimeError,'admission gap'):
            self.simulate(errno.ENODEV,pre_error=RuntimeError('admission gap'))
        self.attach.stdin.write.assert_not_called()
        self.assertFalse(self.record['payload_released'])
        self.attach.kill.assert_called_once()

    def test_exit(self):
        for code in (errno.ENODEV,errno.ESRCH,errno.ENOENT):
            self.simulate(code)
            r=self.record
            self.assertEqual(r['read_errno'],code)
            self.assertEqual(r['terminal_events'],'INCONCLUSIVE')
            self.assertEqual(r['samples'][0]['leaf_inode'],22)
            self.assertLessEqual(r['read_failed_at'],r['state_observed_at'])
            self.assertLessEqual(r['state_observed_at'],r['exit_observed_at'])

    def test_live(self):
        with self.assertRaisesRegex(RuntimeError,'ambiguous'):
            self.simulate(errno.ENODEV,live=True)

    def test_empty(self):
        with self.assertRaisesRegex(RuntimeError,'missing payload'):
            self.simulate(errno.ENOENT,empty=True)

    def test_identity(self):
        with self.assertRaisesRegex(RuntimeError,'identity'):
            self.simulate(errno.ESRCH,foreign=True)

    def test_changed(self):
        with self.assertRaisesRegex(RuntimeError,'runtime changed'):
            self.simulate(errno.ENODEV,changed=True)

    def test_io(self):
        with self.assertRaises(OSError):
            self.simulate(errno.EIO)

    def test_children(self):
        require_removed(dict(records=[dict(container='a',removed=True,anchor='b',anchor_removed=True)]))
        for bad in [dict(container='a'),dict(anchor='b'),dict(parent='p',anchor_removed=1)]:
            r=dict(records=[bad])
            with self.assertRaisesRegex(RuntimeError,'quarantine'):
                require_removed(r)
            self.assertFalse(r['cleanup'])

    def test_bytes(self):
        logs=MagicMock(stdout=b'a\r\nb',stderr=b'bad\xff')
        r={}
        with patch('cell26.sp.run',return_value=logs):
            capture_logs('cid',r)
        self.assertEqual(r['stdout'],'a\r\nb')
        self.assertEqual(base64.b64decode(r['stderr_b64']),logs.stderr)
        self.assertEqual(hashlib.sha256(logs.stderr).hexdigest(),r['stderr_sha256'])
        self.assertTrue(r['measurement_tool_error'])
