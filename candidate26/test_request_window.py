import json,os,tempfile,unittest
from pathlib import Path
import request_window as w


class WindowTest(unittest.TestCase):
    def setUp(self):
        t=tempfile.TemporaryDirectory()
        self.addCleanup(t.cleanup)
        self.ctx=Path(t.name)/'context'
        self.log=Path(t.name)/'log'
        self.fields=dict(stage='dependency_resolution',execution_id='a'*32,target_id='id',
                         python_version='3.12',run_id='123',active=True,window_start_utc='time')
        self.ctx.write_bytes(w.canonical(self.fields))

    def begin(self):
        return w.Window(self.ctx,self.log,'10.0.0.2')

    def test_shift(self):
        for changes in (dict(stage='dependency_acquisition'),dict(execution_id='b'*32),
                        dict(run_id='999'),dict(window_start_utc='later')):
            with self.subTest(changes=changes):
                self.ctx.write_bytes(w.canonical(self.fields))
                conn=self.begin()
                self.ctx.write_bytes(w.canonical(dict(self.fields,**changes)))
                e={}
                with self.assertRaisesRegex(ValueError,'context drift'):conn.associate(e)
                self.assertEqual(e,{})

    def test_aba(self):
        conn=self.begin()
        new=self.ctx.with_suffix('.new')
        new.write_bytes(self.ctx.read_bytes())
        os.replace(new,self.ctx)
        with self.assertRaisesRegex(ValueError,'context drift'):conn.current()

    def test_inactive(self):
        for value in (False,1,'true'):
            self.ctx.write_bytes(w.canonical(dict(self.fields,active=value)))
            with self.assertRaisesRegex(ValueError,'active context'):self.begin()
        self.assertEqual([json.loads(line)['phase'] for line in self.log.read_bytes().splitlines()],['invalid']*3)

    def test_duplicates(self):
        self.ctx.write_bytes(self.ctx.read_bytes()[:-1]+b',"active":true}')
        with self.assertRaisesRegex(ValueError,'duplicate context field'):self.begin()

    def test_order(self):
        conn=self.begin()
        e={}
        self.assertEqual(conn.associate(e),{k:self.fields[k] for k in w.FIELDS})
        with self.assertRaisesRegex(ValueError,'duplicate event'):conn.associate({})
        e['utc']=w.datetime.now(w.timezone.utc).isoformat()
        row=dict(events=[e],proxy_during=dict(target=dict(address='10.0.0.2')),
                 execution_id=self.fields['execution_id'],context=self.fields,
                 state=dict(StartedAt='2000-01-01T00:00:00Z',FinishedAt='2099-01-01T00:00:00Z'))
        conn.mark('close')
        raw=self.log.read_bytes()
        w.review(raw,[row])
        with self.assertRaisesRegex(ValueError,'journal sequence'):w.review(raw+raw,[row])
        with self.assertRaisesRegex(ValueError,'connection binding'):w.review(raw,[row,row])
        with self.assertRaisesRegex(ValueError,'journal coverage'):w.review(raw,[])
        row['proxy_during']['target']['address']='10.0.0.3'
        with self.assertRaisesRegex(ValueError,'request binding'):w.review(raw,[row])

    def test_worker_change(self):
        class S:
            def process_request_thread(inner,sock,addr):
                inner.finish_request(sock,addr)
            def finish_request(inner,sock,addr):
                w.BOUND.get().associate({})
                self.ctx.write_bytes(w.canonical(dict(self.fields,active=False)))
        server=w.guarded(S,self.ctx,self.log)()
        with self.assertRaisesRegex(ValueError,'active context'):
            server.process_request_thread(None,(None,self.begin()))
        self.assertEqual(json.loads(self.log.read_bytes().splitlines()[-1])['phase'],'invalid')
        with self.assertRaises(LookupError):w.BOUND.get()

    def test_framework_cross_stage(self):
        """No sockets: substitute an in-memory denied request after handler entry."""
        import io,threading,types
        from rehearsal import prepare
        root=Path(self.ctx.parent)
        prepare(root)
        src=root/'candidate-src'
        proxy=src/'stage2_framework/layer_b_proxy.py'
        initial=self.ctx.read_bytes()
        other=w.canonical(dict(self.fields,stage='dependency_acquisition',execution_id='b'*32))
        class Socket:
            def makefile(inner,*args):
                self.ctx.write_bytes(other)
                return io.BytesIO(b'GET /blocked HTTP/1.0\r\n\r\n')
            def sendall(inner,data):pass
        for patched in (False,True):
            self.ctx.write_bytes(initial)
            if patched:w.install(src)
            module=types.ModuleType('stage2_framework.test_connection')
            module.__package__='stage2_framework'
            exec(compile(proxy.read_bytes(),str(proxy),'exec'),module.__dict__)
            dest=root/str(patched)
            handler=module._make_handler(dest,dest/'audit',threading.Lock(),context_file=self.ctx)
            class Server:
                def finish_request(inner,sock,address):
                    handler(sock,address,inner)
                def process_request_thread(inner,sock,address):
                    inner.finish_request(sock,address)
            if not patched:
                Server().finish_request(Socket(),('127.0.0.1',42))
                row=json.loads((dest/'executions'/('b'*32+'.jsonl')).read_bytes())
                self.assertEqual(row['stage'],'dependency_acquisition')
                self.assertEqual(row['action'],'network_denied')
            else:
                s=w.guarded(Server,self.ctx,self.log)()
                with self.assertRaisesRegex(ValueError,'context drift'):
                    s.process_request_thread(Socket(),(('127.0.0.1',42),self.begin()))
                self.assertFalse(list(dest.rglob('*.jsonl')))
                self.assertEqual(json.loads(self.log.read_bytes().splitlines()[-1])['phase'],'invalid')
