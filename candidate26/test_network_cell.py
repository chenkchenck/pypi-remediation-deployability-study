import json
import os
from contextlib import contextmanager
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import network_cell as nc
from volume_guard import claim


class NetworkLifecycle(unittest.TestCase):
    def setUp(self):
        folder=tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root=Path(folder.name)
        self.out=self.root/'3.11.json'
        self.name='fixture26-'+'4'*32
        self.cell=dict(synthetic=True,production_eligible=False,execution_id='4'*32,
                       removed=True,anchor_removed=True,proxy_removed=True,proxy_id='a'*64,
                       parent_watch=dict(status='recorded'))
        self.commands=[]
        self.failure=None
        @contextmanager
        def disk(r):
            try:
                yield self.root
            finally:
                r.update(cleanup=True,detached=True,host_recovered=[10**10,1000],
                         quarantine='scratch',loop='7:1')
        def command(*args):
            self.assertTrue((self.root/'stage2-volumes/active.json').exists())
            self.commands.append(args[2])
            if self.failure==args[2]:
                raise RuntimeError('docker failure')
            if args[2]=='create':
                self.assertEqual(args[3:],('--internal',self.name))
                return 'b'*64
            if args[2]=='ls' and self.failure=='residual':
                return 'b'*64
            return ''
        for m in (patch.dict(os.environ,RUNNER_TEMP=folder.name,GITHUB_RUN_ID='22',
                              GITHUB_SHA='fixture',GITHUB_RUN_ATTEMPT='1',GITHUB_JOB='fixture'),
                  patch.object(nc,'cmd',side_effect=command),patch.object(nc,'allocated',disk)):
            m.start()
            self.addCleanup(m.stop)

    def attempt(self):
        def review(r):
            self.assertTrue(r['network_removed'] and r['cleanup'])
            if self.failure=='review':raise RuntimeError('review failed')
        with nc.isolated(self.cell,self.name,self.out,review):
            if self.failure=='monitor':raise RuntimeError('monitor error')

    def blocked(self):
        with self.assertRaisesRegex(RuntimeError,'prior volume'):
            with claim({}):self.fail()
        self.assertFalse(json.loads((self.root/'3.11.incomplete.json').read_bytes())['complete'])

    def test_success(self):
        self.attempt()
        self.assertEqual(self.commands,['create','rm','ls'])
        guard=self.cell['volume_guard']
        self.assertEqual(guard['status'],'released')
        folder=nc.directory()
        self.assertFalse((folder/'active.json').exists())
        key=guard['binding']['id']
        start,capture,end=[json.loads((folder/(key+'.'+s+'.json')).read_bytes())
                           for s in ('start','capture','end')]
        self.assertLess(start['opened'],self.cell['network_requested_at'])
        self.assertLess(self.cell['network_removed_at'],capture['at'])
        self.assertLess(capture['at'],end['closed'])
        self.assertEqual(capture['raw_sha256'],nc.hashlib.sha256(self.out.read_bytes()).hexdigest())

    def test_early_error(self):
        self.failure='monitor'
        with self.assertRaisesRegex(RuntimeError,'monitor error'):self.attempt()
        self.assertEqual(self.commands,['create','rm','ls'])
        self.blocked()

    def test_create_error(self):
        self.failure='create'
        with self.assertRaisesRegex(RuntimeError,'docker failure'):self.attempt()
        self.assertEqual(self.commands,['create'])
        self.blocked()

    def test_remove_error(self):
        self.failure='rm'
        with self.assertRaisesRegex(RuntimeError,'docker failure'):self.attempt()
        self.blocked()

    def test_residual(self):
        self.failure='residual'
        with self.assertRaisesRegex(RuntimeError,'residual network'):self.attempt()
        self.blocked()

    def test_review_error(self):
        self.failure='review'
        with self.assertRaisesRegex(RuntimeError,'review failed'):self.attempt()
        self.blocked()

    def test_archive_error(self):
        original=nc.save
        def fail(path,entry):
            if path.name.endswith('.capture.json'):raise OSError('receipt lost')
            return original(path,entry)
        with patch.object(nc,'save',side_effect=fail),self.assertRaisesRegex(OSError,'receipt lost'):
            self.attempt()
        self.blocked()

    def test_proxy(self):
        self.cell['proxy_removed']=False
        with self.assertRaisesRegex(RuntimeError,'incomplete teardown'):self.attempt()
        self.blocked()

    def test_scope(self):
        self.cell['synthetic']=False
        with self.assertRaisesRegex(RuntimeError,'synthetic network'):self.attempt()
        self.assertFalse(self.commands)
