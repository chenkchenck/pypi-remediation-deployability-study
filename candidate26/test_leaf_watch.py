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
        (root/'memory.peak').write_text('8192')
        self.w=Watch(root,dict(container='c',leaf_inode=root.stat().st_ino,execution_id='e'))

    def invoke(self,values):
        import threading
        gate=threading.Event()
        with patch('leaf_watch.select.poll') as poll,patch('leaf_watch.read',side_effect=['populated 1',*values,'8192']):
            poll.return_value.poll.side_effect=lambda _:gate.wait(1) and [(3,10)]
            self.w.start()
            gate.set()
            self.w.thread.join(2)
            self.w.finish()
        return self.w.out

    def test_short(self):
        res=self.invoke(['populated 0','oom 1\noom_kill 1','max 1','0','oom 1\noom_kill 1','max 1','0','populated 0'])
        self.assertEqual(res['status'],'observed_empty')
        self.assertEqual(res['metrics']['pids.events'],'max 1')
        self.assertEqual(self.w.record['drain_peak']['raw'],'8192')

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
            self.invoke(['populated 0','oom 0','max 0','0','oom 0','max 0','0','populated 1'])

    def test_identity(self):
        self.w.out['leaf_inode']+=1
        with self.assertRaisesRegex(RuntimeError,'admission'):
            self.w.start()

    def test_duplicate(self):
        with self.assertRaises(ValueError):
            populated('populated 0\npopulated 1')

    def test_pending_pid(self):
        res=self.invoke(['populated 0','oom 0','max 0','1','0','oom 0\noom_kill 0','max 0','0','populated 0'])
        self.assertEqual(res['status'],'observed_empty')
        self.assertEqual(res['pending'][0]['pids'],'1')
        self.assertLessEqual(res['pending'][0]['at'],res['drained'])

    def test_not_drained(self):
        res=self.invoke(['populated 0','oom 0','max 0']+['1']*100)
        self.assertEqual(res['status'],'unresolved_pids')
        self.assertNotIn('sampled',res)
        self.assertNotIn('metrics',res)

    def test_disappeared_pending(self):
        res=self.invoke(['populated 0','oom 0','max 0','1',OSError(errno.ENODEV,'gone')])
        self.assertEqual(res['status'],'unavailable')
        self.assertEqual(len(res['pending']),1)
        self.assertNotIn('sampled',res)

    def test_partial_provisional(self):
        res=self.invoke(['populated 0','oom 1\noom_kill 1',OSError(errno.ENODEV,'gone')])
        self.assertEqual(res['status'],'unavailable')
        self.assertEqual(res['early'],{'memory.events':'oom 1\noom_kill 1'})
        self.assertNotIn('early_at',res)
        self.assertNotIn('metrics',res)

    def test_provisional_not_final(self):
        res=self.invoke(['populated 0','oom 1\noom_kill 1','max 0','1',OSError(errno.ENOENT,'gone')])
        self.assertEqual(res['status'],'unavailable')
        self.assertIn('early_at',res)
        self.assertNotIn('metrics',res)


class DrainWindow(unittest.TestCase):
    def observe(self, pending, step):
        from leaf_watch import capture
        out={}
        values=['populated 0','oom 0','max 0',*pending,'0','oom 0','max 0','0','populated 0']
        with patch('leaf_watch.read',side_effect=values), \
             patch('leaf_watch.time.monotonic',side_effect=[step*i for i in range(120)]), \
             patch('leaf_watch.time.sleep') as pause:
            capture(dict(zip(FILES,range(len(FILES)))),out)
        self.assertEqual([x['pids'] for x in out['pending']],pending)
        return out,pause.call_count

    def test_rapid_drain(self):
        out,pauses=self.observe(['3','2','1'],.000001)
        self.assertEqual(pauses,0)
        self.assertEqual(out['status'],'observed_empty')

    def test_count_bound(self):
        out,pauses=self.observe(['1']*100,.000001)
        self.assertEqual(pauses,84)
        self.assertEqual(out['status'],'unresolved_pids')
        self.assertNotIn('sampled',out)

    def test_time_bound(self):
        out,pauses=self.observe(['1']*2,.00011)
        self.assertEqual(pauses,2)
        self.assertEqual(out['status'],'observed_empty')


class Scheduling(unittest.TestCase):
    """A deterministic clock reproduces the lost-kernfs window; no real sleeps."""

    def simulate(self, disappear):
        from leaf_watch import capture
        out = {}
        ticks = 0
        def clock():
            return ticks / 1_000_000
        def pause(delay):
            nonlocal ticks
            # Model a scheduler turn taking 40 us even with no requested delay.
            ticks += 40 + round(delay * 1_000_000)
        def read_file(name):
            nonlocal ticks
            ticks += 2
            if ticks >= disappear:
                raise OSError(errno.ENODEV, 'gone')
            if name=='pids.current':
                return '1' if ticks<60 else '0'
            return {'memory.events':'oom 1\noom_kill 1','pids.events':'max 1',
                    'cgroup.events':'populated 0'}[name]
        with patch('leaf_watch.read', side_effect=read_file), \
             patch('leaf_watch.time.monotonic',side_effect=clock), \
             patch('leaf_watch.time.sleep',side_effect=pause):
            try:
                capture({k:k for k in FILES},out)
            except OSError as exc:
                self.assertEqual(exc.errno,errno.ENODEV)
        return out

    def test_early_scheduler_turn(self):
        w=self.simulate(160)
        self.assertEqual(w.get('status'),'observed_empty')
        self.assertEqual(len(w['pending']),17)
        self.assertEqual(w['metrics']['memory.events'],'oom 1\noom_kill 1')
        self.assertEqual(w['metrics']['pids.events'],'max 1')

    def test_real_loss_still_incomplete(self):
        w=self.simulate(50)
        self.assertNotIn('sampled',w)
        self.assertNotIn('metrics',w)
        self.assertEqual(w['early']['pids.events'],'max 1')

    def test_backoff_preserves_cpu_and_read_caps(self):
        from leaf_watch import capture
        for step,yields in ((.000001,16),(.00011,0)):
            with self.subTest(step=step):
                out={}
                with patch('leaf_watch.read', side_effect=['populated 0','oom 0','max 0']+['1']*100), \
                     patch('leaf_watch.time.monotonic',side_effect=[step*i for i in range(120)]), \
                     patch('leaf_watch.time.sleep') as pause:
                    capture(dict(zip(FILES,range(len(FILES)))),out)
                self.assertEqual([call.args[0] for call in pause.call_args_list],
                                 [0]*yields+[.0002]*(100-(16 if yields else 0)-yields))
                self.assertEqual(out['status'],'unresolved_pids')
                self.assertEqual(len(out['pending']),100)

class PostDrain(unittest.TestCase):
    def test_loss_does_not_discard_events(self):
        from leaf_watch import after_drain
        for code in (errno.ENODEV,errno.ESRCH,errno.ENOENT,errno.EIO):
            r=dict(leaf_inode=3,container='x',execution_id='z',leaf_watch={'status':'observed_empty'})
            with patch('leaf_watch.read',side_effect=OSError(code,'gone')):
                if code==errno.EIO:
                    with self.assertRaises(OSError): after_drain(4,r)
                else:
                    after_drain(4,r)
                    self.assertEqual(r['drain_peak']['errno'],code)
                    self.assertNotIn('raw',r['drain_peak'])
                    self.assertEqual(r['leaf_watch']['status'],'observed_empty')
