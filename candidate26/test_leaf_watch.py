import errno
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
from leaf_watch import Watch,FILES,populated


class Leaf(unittest.TestCase):
    def setUp(self):
        temp=tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        root=Path(temp.name)
        for name in FILES:
            (root/name).write_text('populated 1')
        self.w=Watch(root,dict(container='c',leaf_inode=root.stat().st_ino,execution_id='e'))

    def invoke(self,values):
        import threading
        gate=threading.Event()
        with patch('leaf_watch.select.poll') as poll,patch('leaf_watch.read',side_effect=['populated 1',*values]):
            poll.return_value.poll.side_effect=lambda _:gate.wait(1) and [(3,10)]
            self.w.start()
            gate.set()
            self.w.thread.join(2)
            self.w.finish()
        return self.w.out

    def test_short(self):
        res=self.invoke(['populated 0','oom 1\noom_kill 1','max 1','0','populated 0'])
        self.assertEqual(res['status'],'observed_empty')
        self.assertEqual(res['metrics']['pids.events'],'max 1')

    def test_disappear(self):
        for code in (errno.ENOENT,errno.ENODEV,errno.ESRCH):
            with self.subTest(code=code):
                w=self.w
                self.w=Watch(w.leaf,w.record)
                res=self.invoke(['populated 0',OSError(code,'gone')])
                self.assertEqual(res['status'],'unavailable')
                self.assertNotIn('sampled',res)

    def test_io_failure(self):
        with self.assertRaisesRegex(RuntimeError,'watch failure'):
            self.invoke([OSError(errno.EIO,'io')])

    def test_reentry(self):
        with self.assertRaisesRegex(RuntimeError,'watch failure'):
            self.invoke(['populated 0','oom 0','max 0','0','populated 1'])

    def test_identity(self):
        self.w.out['leaf_inode']+=1
        with self.assertRaisesRegex(RuntimeError,'admission'):
            self.w.start()

    def test_duplicate(self):
        with self.assertRaises(ValueError):
            populated('populated 0\npopulated 1')
