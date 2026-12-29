import tempfile,unittest
from pathlib import Path
from cold_sidecar import manifest
from transfer_host import Windows


class Host(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root=Path(tmp.name).resolve()
        for name in ['requests','responses','control']:
            (self.root/'handoff'/name).mkdir(parents=True)
        self.ids=[dict(target_id='synthetic-'+'a'*32,execution_id=k*32,run_id='7',
                       stage=stage,python_version='3.13') for k,stage in
                  zip('bc',('dependency_resolution','dependency_acquisition'))]
        self.doc=manifest('a'*32,self.ids)
        self.host=Windows(self.root,self.doc)
        self.ctx=self.host.control/'context'

    def test_abort(self):
        with self.assertRaises(InterruptedError),self.host.phase(self.doc,self.ids[0]):
            self.assertTrue(self.ctx.exists())
            for path in (self.ctx,self.host.control/"control.json"):
                self.assertEqual(path.stat().st_mode & 0o777,0o444)
            raise InterruptedError()
        self.assertFalse(self.ctx.exists())
        with self.assertRaisesRegex(ValueError,'phase order'),self.host.phase(self.doc,self.ids[0]):
            self.fail()
        with self.assertRaisesRegex(ValueError,'fresh control'):
            Windows(self.root,self.doc)

    def test_skip(self):
        with self.assertRaisesRegex(ValueError,'phase order'),self.host.phase(self.doc,self.ids[1]):
            self.fail()
        with self.assertRaisesRegex(ValueError,'unfinished phases'):
            self.host.finish(self.doc,[])

    def test_context_replacement(self):
        with self.assertRaisesRegex(ValueError,'context replaced'),self.host.phase(self.doc,self.ids[0]):
            tmp=self.ctx.with_suffix('.new')
            tmp.write_bytes(self.ctx.read_bytes())
            tmp.replace(self.ctx)
        self.assertFalse(self.ctx.exists())

    def test_drop(self):
        with self.assertRaisesRegex(ValueError,'phase coverage'),self.host.phase(self.doc,self.ids[0]):
            pass
        self.assertFalse(self.ctx.exists())
        self.assertEqual(self.host.index,-1)

    def test_changed_volume(self):
        q=self.host.paths[0]
        q.rename(q.with_suffix('.old'))
        q.mkdir()
        with self.assertRaisesRegex(ValueError,'control identity'),self.host.phase(self.doc,self.ids[0]):
            self.fail()
