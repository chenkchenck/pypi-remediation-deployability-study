import select,tempfile,unittest
from pathlib import Path
from unittest.mock import Mock
from pid_signal import Wakeup

class Signal(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root=Path(tmp.name)
        (self.root/'pids.events').write_text('max 0\n')
        self.r=dict(leaf_inode=self.root.stat().st_ino,execution_id='e',container='c',
                    admission_metrics={'pids.events':'max 0'})

    def make(self):
        w=Wakeup(self.root,self.r)
        self.addCleanup(w.close)
        w.poll=Mock()
        return w

    def test_poll(self):
        w=self.make()
        w.poll.poll.return_value=[]
        w.wait({'pids.current':'1'})
        w.poll.poll.assert_called_with(20)
        w.poll.poll.return_value=[(w.fd,select.POLLPRI|select.POLLERR)]
        w.wait({'pids.current':'67'})
        w.poll.poll.assert_called_with(1)
        self.assertEqual(w.out['short_waits'],1)
        self.assertNotIn('max',w.out)
        self.assertNotIn('observed_delta',self.r)

    def test_closed(self):
        w=self.make()
        w.poll.poll.return_value=[(w.fd,select.POLLNVAL)]
        with self.assertRaises(RuntimeError):w.wait({'pids.current':'1'})

    def test_bootstrap(self):
        (self.root/'pids.events').write_text('max 1')
        with self.assertRaisesRegex(RuntimeError,'bootstrap'):self.make()

    def test_wrong_inode(self):
        self.r['leaf_inode']+=1
        with self.assertRaisesRegex(RuntimeError,'identity'):self.make()
