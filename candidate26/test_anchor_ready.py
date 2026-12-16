import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
import anchor_ready as ar


class Anchor(unittest.TestCase):
    def setUp(self):
        d=tempfile.TemporaryDirectory()
        self.addCleanup(d.cleanup)
        self.leaf=Path(d.name)
        self.record=dict(anchor='a',parent='b',image='img')
        for file,value in [('cgroup.procs','17'),('cgroup.threads','17'),('pids.current','1'),
                           ('memory.events','oom 0\noom_kill 0'),('pids.events','max 0')]:
            (self.leaf/file).write_text(value)
        self.info=dict(State=dict(Pid=17,StartedAt='start',Running=True),Id='a',Config=dict(Image='img'),
                       HostConfig=dict(CgroupParent='b'),RestartCount=0,Path='python',
                       Args=['-I','-S','-B','-c',ar.PROGRAM])
        self.lines=['',ar.MARKER]
        def command(*args):
            if args[1]=='logs':return self.lines.pop(0)
            self.assertEqual(args,('docker','inspect','a'))
            return json.dumps([self.info])
        (self.leaf/'membership').write_text('0::/b/docker-a.scope')
        for m in (patch('anchor_ready.cmd',side_effect=command),
                  patch('anchor_ready.Path',return_value=self.leaf/'membership'),
                  patch('anchor_ready.time.sleep')):
            m.start()
            self.addCleanup(m.stop)

    def wait(self):
        ar.wait_ready(self.leaf,self.record)

    def test_ready(self):
        self.wait()
        ar.observe(self.leaf,self.record,'anchor_final')
        self.assertEqual(self.record['anchor_ready']['pid'],17)
        self.assertEqual(len(self.record['anchor_boot']),2)

    def test_extra_task_after_marker(self):
        (self.leaf/'pids.current').write_text('2')
        with self.assertRaisesRegex(ValueError,'anchor not alone'):self.wait()
        self.assertEqual(self.record['anchor_ready']['members']['pids.current'],'2')

    def test_thread(self):
        (self.leaf/'cgroup.threads').write_text('17\n18')
        with self.assertRaisesRegex(ValueError,'anchor not alone'):self.wait()

    def test_startup_event(self):
        (self.leaf/'memory.events').write_text('oom 1\noom_kill 0')
        with self.assertRaisesRegex(ValueError,'anchor startup event'):self.wait()

    def test_changed(self):
        self.wait()
        self.info['State']['StartedAt']='different'
        with self.assertRaisesRegex(ValueError,'anchor changed'):
            ar.observe(self.leaf,self.record,'anchor_final')

    def test_absent(self):
        self.lines=['']*20
        with self.assertRaisesRegex(TimeoutError,'not ready'):self.wait()

    def test_wrong_marker(self):
        self.lines=['unexpected']
        with self.assertRaisesRegex(ValueError,'marker'):self.wait()

    def test_restart(self):
        self.info['RestartCount']=1
        with self.assertRaisesRegex(ValueError,'anchor runtime'):self.wait()
