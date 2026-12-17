from contextlib import contextmanager
import json
import os
from pathlib import Path
import tempfile
import time
import unittest
from unittest.mock import patch

import offline_receipt as o


class OfflineReceipt(unittest.TestCase):
    def setUp(self):
        td = tempfile.TemporaryDirectory()
        self.addCleanup(td.cleanup)
        self.root = Path(td.name)
        self.path = self.root/'case.json'
        e = patch.dict(os.environ,RUNNER_TEMP=td.name,GITHUB_RUN_ID='7',GITHUB_SHA='c',
                       GITHUB_RUN_ATTEMPT='1',GITHUB_JOB='evidence')
        e.start()
        self.addCleanup(e.stop)
        @contextmanager
        def fake(cell):
            try:
                yield self.root
            finally:
                cell.update(cleanup=True,detached=True,loop='7:1',quarantine='path',host_recovered=[99,12])
        m=patch.object(o,'allocated',fake)
        m.start()
        self.addCleanup(m.stop)

    def record(self,path=None,**changes):
        cell=dict(synthetic=True,run_id='7',attempt='1',commit='c',key=['case','3.11','linux/amd64'])
        with o.exercise(cell,path or self.path,lambda c:dict(status='INCONCLUSIVE')):
            row=dict(forced_offline=True,removed=True,anchor_removed=True,parent_watch=dict(status='recorded'),
                     anchor_boot=[dict(at=time.monotonic())],execution_id='a'*32)
            row['anchor_after']=dict(t=time.monotonic())
            row.update(changes)
            cell['records']=[row]
        return cell

    def test_two(self):
        p=self.root/'next.json'
        self.record()
        self.record(p)
        o.verify_all([self.path,p])
        with self.assertRaisesRegex(ValueError,'overlap'):
            o.verify_all([p,self.path])
        with self.assertRaisesRegex(ValueError,'inventory'):
            o.verify_all([self.path])

    def test_missing_or_modified(self):
        self.record()
        for p in [self.path,self.root/'case.audit.json',*o.folder().glob('*.json')]:
            with self.subTest(p=p):
                good=p.read_bytes()
                x=json.loads(good)
                if p.name.endswith('.end.json'): x['decision']='cancelled'
                elif p.name.endswith('.capture.json'): x['executions']=[]
                else:x['extra']=1
                p.write_text(json.dumps(x))
                with self.assertRaises(ValueError):
                    o.verify_all([self.path])
                p.write_bytes(good)
        next(o.folder().glob('*.end.json')).unlink()
        with self.assertRaisesRegex(ValueError,'missing receipt'):
            o.verify_all([self.path])

    def test_capture_failed(self):
        save=o.save
        def fail(path,data):
            if path.name.endswith('.capture.json'):raise OSError('no space')
            return save(path,data)
        with patch.object(o,'save',fail),self.assertRaisesRegex(OSError,'no space'):
            self.record()
        self.assertTrue(self.path.exists())
        self.assertTrue((self.root/'case.incomplete.json').exists())
        self.assertTrue((o.folder()/'active.json').exists())
        with self.assertRaisesRegex(RuntimeError,'prior volume'):
            self.record(self.root/'next.json')

    def test_cancel(self):
        with self.assertRaisesRegex(ValueError,'offline cleanup'):
            self.record(cancel_signal='TERM')
        self.assertTrue((o.folder()/'active.json').exists())
        self.assertFalse(list(o.folder().glob('*.end.json')))
