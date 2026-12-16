import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch
from volume_guard import claim, detached, loop_device


class Volumes(unittest.TestCase):
    def setUp(self):
        td = tempfile.TemporaryDirectory()
        self.addCleanup(td.cleanup)
        self.root = Path(td.name)
        self.folder = self.root/'stage2-volumes'
        self.active = self.folder/'active.json'
        env = patch.dict(os.environ, RUNNER_TEMP=td.name, GITHUB_SHA='fake', GITHUB_RUN_ID='7',
                         GITHUB_RUN_ATTEMPT='1', GITHUB_JOB='fixture')
        env.start()
        self.addCleanup(env.stop)
        self.r = dict(execution_id='cell', cleanup=True, detached=True, loop='7:0',
                      quarantine='fixture', host_recovered=[100,20])

    def blocked(self):
        with self.assertRaisesRegex(RuntimeError,'prior volume'):
            with claim({}):self.fail('reused')

    def test_success_serial(self):
        for _ in range(2):
            r=self.r.copy()
            with claim(r):
                self.blocked()
                start=self.active.read_bytes()
            guard=r['volume_guard']
            key=guard['binding']['id']
            self.assertEqual(guard['status'],'released')
            self.assertEqual((self.folder/(key+'.start.json')).read_bytes(),start)
            receipt=(self.folder/(key+'.end.json')).read_bytes()
            self.assertEqual(hashlib.sha256(receipt).hexdigest(),guard['end_sha256'])
            self.assertEqual(json.loads(receipt)['start_sha256'],hashlib.sha256(start).hexdigest())
            self.assertFalse(self.active.exists())
        self.assertEqual(len(list(self.folder.iterdir())),4)

    def test_sigkill(self):
        code="""from volume_guard import claim
import os,signal
with claim({}):os.kill(os.getpid(),signal.SIGKILL)
"""
        proc=subprocess.run([sys.executable,'-B','-c',code],cwd=Path(__file__).parent,timeout=5)
        self.assertEqual(proc.returncode,-9)
        self.blocked()

    def test_cancel(self):
        with claim(self.r):
            self.r['records']=[dict(cancel_signal=15)]
        self.assertEqual(self.r['volume_guard']['status'],'cancelled')
        self.blocked()

    def test_failed_cleanup(self):
        with self.assertRaisesRegex(RuntimeError,'unconfirmed'):
            with claim(self.r):
                self.r['cleanup']=False
        self.blocked()

    def test_detach_unknown(self):
        with self.assertRaisesRegex(RuntimeError,'unconfirmed'):
            with claim(self.r):
                self.r['detached']=None
        self.blocked()

    def test_monitor_failure(self):
        with self.assertRaises(OSError):
            with claim(self.r):
                raise OSError('read failed')
        self.blocked()

    def test_storage_failure(self):
        with patch('volume_guard.os.fsync',side_effect=[None,None,None,None,OSError('archive')]):
            with self.assertRaises(OSError):
                with claim(self.r):pass
        self.blocked()

    def test_tamper(self):
        with self.assertRaisesRegex(RuntimeError,'marker changed'):
            with claim(self.r):
                self.active.write_text('fake')
        self.blocked()

    def test_symlink(self):
        self.folder.symlink_to(self.root,target_is_directory=True)
        with self.assertRaises(PermissionError):
            with claim(self.r):self.fail()

    def test_loop(self):
        dev=self.root.stat().st_dev
        key=f'{os.major(dev)}:{os.minor(dev)}'
        path=self.root/key/'loop/backing_file'
        path.parent.mkdir(parents=True)
        path.write_text('sample\n')
        self.assertEqual(loop_device(self.root,'sample',self.root),key)
        with self.assertRaisesRegex(RuntimeError,'wrong loop'):
            loop_device(self.root,'foreign',self.root)
        with patch('volume_guard.time.sleep'),self.assertRaisesRegex(RuntimeError,'still attached'):
            detached(key,self.root)
        path.unlink()
        self.assertTrue(detached(key,self.root))
        with self.assertRaisesRegex(RuntimeError,'sysfs unavailable'):
            detached(key,self.root/'missing')
