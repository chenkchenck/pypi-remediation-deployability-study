import tempfile
import time
import unittest
from pathlib import Path
from admission26 import before_release, METRICS


class BeforeRelease(unittest.TestCase):
    def setUp(self):
        d = tempfile.TemporaryDirectory()
        self.addCleanup(d.cleanup)
        self.leaf = Path(d.name)
        data = dict.fromkeys(METRICS, '0')
        data.update({'memory.max':'4294967296','memory.swap.max':'0','cpu.max':'200000 100000',
                     'pids.current':'1','pids.max':'128','cgroup.procs':'321',
                     'memory.events':'low 0\nhigh 0\nmax 0\noom 0\noom_kill 0','pids.events':'max 0'})
        for name,value in data.items():
            (self.leaf/name).write_text(value)
        self.start = time.monotonic()
        ident = dict(leaf_inode=self.leaf.stat().st_ino, container='id', execution_id='key')
        self.r = dict(ident, parent_start=dict(counters=data), bootstrap_pid=321,admitted_at=self.start,
                      leaf_watch=dict(ident,status='armed',armed=time.monotonic()))

    def run_check(self):
        before_release(self.leaf,self.r,self.start)

    def test_ok(self):
        self.run_check()
        self.assertEqual(self.r['before_release']['status'],'verified')
        self.assertNotIn('samples',self.r)

    def test_resource_event(self):
        for value in ('max 1','max 1\nmax 0','max -1'):
            (self.leaf/'pids.events').write_text(value)
            with self.subTest(value=value), self.assertRaises(ValueError):
                self.run_check()
            self.assertEqual(self.r['before_release']['status'],'checking')

    def test_extra_process(self):
        (self.leaf/'cgroup.procs').write_text('321\n322')
        with self.assertRaisesRegex(RuntimeError,'identity'):
            self.run_check()

    def test_lost_arm(self):
        for k,bad in [('status','unavailable'),('container','alien'),('armed',0)]:
            original=self.r['leaf_watch'][k]
            self.r['leaf_watch'][k]=bad
            with self.subTest(key=k), self.assertRaisesRegex(RuntimeError,'watch'):
                self.run_check()
            self.r['leaf_watch'][k]=original

    def test_read_loss(self):
        (self.leaf/'memory.events').unlink()
        with self.assertRaises(FileNotFoundError):
            self.run_check()

    def test_all_pressure_before_release(self):
        original=(self.leaf/'memory.events').read_text()
        for key in ('low','high','max'):
            (self.leaf/'memory.events').write_text(original.replace(key+' 0',key+' 1'))
            with self.assertRaisesRegex(ValueError,'initial resource event'):self.run_check()
            self.assertEqual(self.r['before_release']['status'],'checking')
        (self.leaf/'memory.events').write_text(original.replace('high 0\n',''))
        with self.assertRaisesRegex(ValueError,'inventory drift'):self.run_check()
