import errno
import os
from pathlib import Path
import select
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from exit_barrier import ExitBarrier
from reap_watch import ReapWatch,observe,FILES


class Reap(unittest.TestCase):
    def setUp(self):
        d=tempfile.TemporaryDirectory()
        self.addCleanup(d.cleanup)
        self.leaf=Path(d.name)
        (self.leaf/"memory.peak").write_text("12288")
        for name,data in zip(FILES,['populated 1','oom 1\noom_kill 1','max 1','0']):
            (self.leaf/name).write_text(data+'\n')
        self.p=subprocess.Popen([sys.executable,'-I','-S','-B','-c','import os;os.read(0,1)'],
                                stdin=subprocess.PIPE)
        self.addCleanup(self.p.wait)
        self.addCleanup(self.p.stdin.close)
        self.r=dict(execution_id='fixture',container='cid',bootstrap_pid=self.p.pid,
                    leaf_inode=self.leaf.stat().st_ino)
        b=ExitBarrier(self.r)
        self.addCleanup(b.close)
        self.w=ReapWatch(self.leaf,self.r,b)

    def test_reaped_only(self):
        self.w.start()
        self.p.stdin.close()
        # WNOWAIT observes the dead child without acknowledging it.
        os.waitid(os.P_PID,self.p.pid,os.WEXITED|os.WNOWAIT)
        self.assertEqual(self.w.out['status'],'armed')
        (self.leaf/'cgroup.events').write_text('populated 0\n')
        self.p.wait(timeout=3)
        self.w.finish()
        self.assertEqual(self.w.out['mask'],select.POLLHUP)
        self.assertEqual(self.w.out['status'],'empty_at_reap')
        self.assertEqual(self.r["reap_peak"]["raw"],"12288")
        self.assertEqual(self.w.out['raw']['pids'],'max 1')
        self.assertFalse(self.w.out['production_eligible'])

    def test_live_does_not_imply_empty(self):
        self.w.start()
        self.w.finish()
        self.assertEqual(self.w.out['status'],'no_hup')
        self.assertNotIn('raw',self.w.out)

    def test_unrecovered(self):
        self.w.start()
        self.p.stdin.close()
        self.p.wait(timeout=3)
        self.w.finish()
        self.assertEqual(self.w.out['status'],'still_accounted')

    def test_wrong_group(self):
        self.w.out['leaf_inode']+=1
        with self.assertRaisesRegex(RuntimeError,'admission'):self.w.start()
        with self.assertRaisesRegex(RuntimeError,'failure'):self.w.finish()

    def test_io(self):
        self.w.start()
        with patch('reap_watch.read',side_effect=OSError(errno.EIO,'io')):
            self.p.stdin.close()
            self.p.wait(timeout=3)
            with self.assertRaisesRegex(RuntimeError,'failure'):self.w.finish()

    def test_partial(self):
        self.w.start()
        with patch('reap_watch.read',side_effect=['populated 0','0','oom 1\noom_kill 1',OSError(errno.ENODEV,'lost')]):
            self.p.stdin.close()
            self.p.wait(timeout=3)
            self.w.finish()
        self.assertEqual(self.w.out['status'],'unavailable')
        self.assertIn('memory',self.w.out['raw'])
        self.assertNotIn('pids',self.w.out['raw'])
        self.assertNotIn('finished',self.w.out)
