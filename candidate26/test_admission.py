import unittest
from admission26 import check_limits, wrap

class Admission(unittest.TestCase):
    def test_contract(self):
        metrics = {"cpu.max":"200000 100000", "memory.max":"4294967296", "memory.swap.max":"0",
                   "pids.max":"128", "pids.current":"1", "memory.events":"oom 0\noom_kill 0",
                   "pids.events":"max 0"}
        check_limits(metrics)
        for key in metrics:
            with self.subTest(key=key), self.assertRaises((KeyError, ValueError)):
                check_limits({**metrics, key:"max"})
        for event in ["oom 1\noom_kill 0","oom 0\noom_kill 1"]:
            with self.assertRaisesRegex(ValueError, "initial resource"):
                check_limits({**metrics, "memory.events":event})

    def test_scope(self):
        with self.assertRaises(PermissionError):
            wrap([], {"synthetic": False})

    def test_hierarchy(self):
        from scope26 import validate_mount
        line = '22 1 0:31 / /sys/fs/cgroup rw - cgroup2 cgroup rw'
        validate_mount(line)
        for option in ('memory_localevents', 'pids_localevents'):
            with self.assertRaisesRegex(ValueError, 'local-only'):
                validate_mount(line + ',' + option)
        with self.assertRaisesRegex(ValueError, 'root'):
            validate_mount(line.replace('cgroup2','cgroup'))
