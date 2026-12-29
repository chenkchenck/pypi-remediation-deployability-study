import os,tempfile,unittest
from pathlib import Path
from concurrent.futures import ThreadPoolExecutor
from unittest.mock import Mock,patch
from cold_sidecar import manifest
from request_window import Window
import isolated_transfer as t


class Transfer(unittest.TestCase):
    def setUp(self):
        temp=tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        root=Path(temp.name)
        self.q,self.p,self.ctx=root/'q',root/'p',root/'context'
        self.q.mkdir()
        self.p.mkdir()
        cell='a'*32
        ids=[dict(target_id='synthetic-'+cell,execution_id=k*32,run_id='7',
                  stage=stage,python_version='3.13') for k,stage in
             zip('bc',('dependency_resolution','dependency_acquisition'))]
        self.doc=manifest(cell,ids)
        self.context=dict(ids[0],active=True,window_start_utc='2026-01-01T00:00:00Z')
        self.ctx.write_bytes(t.canonical(self.context))
        w=Window(self.ctx,root/'journal','fixture')
        self.addCleanup(t.BOUND.reset,t.BOUND.set(w))
        self.raw=t.ticket(self.doc,0,self.context,w.key['connection'])
        self.get=t.client(self.q,self.p,self.doc,self.fail)
        self.transport=Mock(side_effect=RuntimeError('upstream stopped'))

    def serve(self,i=0):
        t.serve_one(self.q,self.p,self.ctx,self.doc,i,self.transport)

    def test_route(self):
        for url,media in [(t.INDEX+'x',t.MEDIA),(t.INDEX,'wrong')]:
            with self.assertRaisesRegex(ValueError,'route'),self.get(url,media,timeout=1):
                self.fail()
        self.assertFalse(list(self.q.iterdir()))

    def test_preplay(self):
        (self.p/'0.done').write_bytes(b'{}')
        with self.assertRaisesRegex(ValueError,'preexisting'),self.get(*t.ROUTES[0],timeout=1):
            self.fail()
        self.assertFalse(list(self.q.iterdir()))

    def test_context(self):
        for ctx in (dict(self.context,run_id='8'),dict(self.context,active=False),self.context):
            with self.assertRaisesRegex(ValueError,'window'):
                t.ticket(self.doc,2 if ctx is self.context else 0,ctx,'d'*32)

    def test_changed_request(self):
        (self.q/'0').write_bytes(self.raw+b' ')
        with self.assertRaisesRegex(ValueError,'binding'):self.serve()
        self.transport.assert_not_called()

    def test_fifo(self):
        os.mkfifo(self.q/'0')
        with self.assertRaisesRegex(ValueError,'transfer file'):self.serve()

    def test_order(self):
        (self.q/'1').write_bytes(t.ticket(self.doc,1,self.context,'e'*32))
        with self.assertRaises(FileNotFoundError):self.serve(1)
        self.transport.assert_not_called()

    def test_competing_workers_and_interruption(self):
        (self.q/'0').write_bytes(self.raw)
        with ThreadPoolExecutor(2) as pool:
            errors=[type(f.exception()) for f in [pool.submit(self.serve) for _ in range(2)]]
        self.assertCountEqual(errors,[RuntimeError,FileExistsError])
        with self.assertRaises(FileExistsError):self.serve()
        self.transport.assert_called_once()
        self.assertFalse((self.p/'0.done').exists())

    def test_corrupt_reply(self):
        def respond(_):
            (self.p/'0.claim').write_bytes(self.raw)
            (self.p/'0.body').write_bytes(b'changed')
            (self.p/'0.done').write_bytes(t.canonical(dict(request=t.digest(self.raw),body=t.digest(b'original'))))
        with patch.object(t.time,'sleep',respond),self.assertRaisesRegex(ValueError,'reply binding'),self.get(*t.ROUTES[0],timeout=1):
            self.fail()

    def test_interrupted_worker(self):
        from multiprocessing import get_context
        import signal,time
        root=self.q.parent
        body=t.canonical(self.doc)
        (root/'control.json').write_bytes(body)
        pin=t.digest(body)
        (self.q/'0').write_bytes(self.raw)

        def stall(_):
            (root/'started').touch()
            time.sleep(10)
            raise AssertionError('unexpected continuation')

        def worker():
            with patch('cold_control.restricted_transport',stall):
                t.serve_cell(self.q,self.p,root,pin)

        child=get_context('fork').Process(target=worker)
        child.start()
        try:
            until=time.monotonic()+3
            while not (root/'started').exists() and child.is_alive() and time.monotonic()<until:
                time.sleep(.01)
            self.assertTrue((root/'started').exists())
            self.assertEqual((self.p/'0.claim').read_bytes(),self.raw)
        finally:
            if child.is_alive():child.kill()
            child.join(3)
        self.assertEqual(child.exitcode,-signal.SIGKILL)
        with patch('cold_control.restricted_transport',self.transport):
            with self.assertRaisesRegex(ValueError,'nonempty response directory'):
                t.serve_cell(self.q,self.p,root,pin)
        self.transport.assert_not_called()
        self.assertEqual({p.name for p in self.p.iterdir()},{'worker','0.claim'})

    def test_manifest_pin(self):
        root=self.q.parent
        (root/'control.json').write_bytes(t.canonical(self.doc))
        with self.assertRaisesRegex(ValueError,'host manifest pin'):
            t.serve_cell(self.q,self.p,root,'0'*64)
        self.assertFalse(list(self.p.iterdir()))
