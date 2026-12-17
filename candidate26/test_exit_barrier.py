import unittest,subprocess,sys
from exit_barrier import ExitBarrier

class Barrier(unittest.TestCase):
    def test_real_host_exit(self):
        with subprocess.Popen([sys.executable,'-I','-B','-c','import sys;sys.stdin.buffer.read(1)'],
                              stdin=subprocess.PIPE) as p:
            record=dict(container='c',execution_id='e',leaf_inode=12,bootstrap_pid=p.pid)
            w=record['leaf_watch']=dict(record,status='observed_empty')
            try:
                b=ExitBarrier(record)
                self.addCleanup(b.close)
                self.assertFalse(b.drained(record))
                p.stdin.close()
                self.assertEqual(p.wait(timeout=3),0)
                for status in ['unavailable','armed','no_notification','unresolved_pids']:
                    w['status']=status
                    self.assertFalse(b.drained(record))
                w.update(status='observed_empty',leaf_inode=13)
                with self.assertRaisesRegex(RuntimeError,'identity'):b.drained(record)
                w['leaf_inode']=12
                self.assertTrue(b.drained(record))
                self.assertLessEqual(b.evidence['armed'],b.evidence['observed'])
            finally:
                if p.poll() is None:p.kill()
