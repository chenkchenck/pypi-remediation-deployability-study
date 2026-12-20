"""No upstream or target execution. An in-memory socket drives the trusted proxy."""
from pathlib import Path
from unittest.mock import patch
from urllib.request import Request
import hashlib, io, json, tempfile, threading, types, unittest

import onefile as f
import request_window as win
from rehearsal import prepare


class Bounded(unittest.TestCase):
    def setUp(self):
        d=tempfile.TemporaryDirectory()
        self.addCleanup(d.cleanup)
        self.root=root=Path(d.name)
        self.data=prepare(root).read_bytes()
        self.src=root/'candidate-src'
        self.proxy=self.src/'stage2_framework/layer_b_proxy.py'
        self.ctx=root/'context'
        self.ctx.write_bytes(win.canonical(dict(active=True,stage='dependency_acquisition',
            target_id='synthetic',python_version='3.11',execution_id='e'*32,run_id='1',window_start_utc='now')))
        self.payload=root/'files'/f.PATH.split('/')[-1]
        self.payload.parent.mkdir()
        self.side=self.payload.with_name(self.payload.name+'.sha256')

    def request(self,route,fetch=None):
        class Socket:
            raw=b''
            def makefile(inner,*args):
                return io.BytesIO(('GET '+route+' HTTP/1.0\r\n\r\n').encode())
            def sendall(inner,data):inner.raw+=data
        opener=f.OnlyFile
        sock=Socket()
        module=types.ModuleType('stage2_framework.probe')
        module.__package__='stage2_framework'
        source=f.candidate_overlay(self.proxy.read_text())
        exec(compile(source,'fixed-proxy','exec'),module.__dict__)
        window=win.Window(self.ctx,self.root/'journal','10.0.0.2')
        token=win.BOUND.set(window)
        try:
            with patch.object(f,'fetch',side_effect=fetch or AssertionError('no network')) as upstream, \
                 patch.object(f,'OnlyFile',side_effect=lambda directory,bind:opener(self.root,bind=bind)):
                handler=module._make_handler(self.root,self.root/'audit',threading.Lock(),context_file=self.ctx)
                handler(sock,('10.0.0.2',123),object())
                if fetch is None:
                    upstream.assert_not_called()
                else:
                    upstream.assert_called_once()
                window.mark('close')
        finally:
            win.BOUND.reset(token)
        event=json.loads((self.root/'executions'/('e'*32+'.jsonl')).read_bytes().splitlines()[-1])
        return sock.raw,event

    def test_forged_pair(self):
        self.payload.write_bytes(self.data)
        self.side.write_text(json.dumps(dict(sha256=hashlib.sha256(self.data).hexdigest(),source_urls=[f.URL])))
        raw,e=self.request('/'+f.URL[8:])
        self.assertEqual(e['action'],'cache_integrity_error')
        self.assertIn(b'502',raw.splitlines()[0])
        self.assertNotIn(self.data,raw)

    def test_other_path(self):
        raw,e=self.request('/files.pythonhosted.org/other.whl')
        self.assertEqual(e['action'],'network_denied')
        self.assertIn(b'403',raw.splitlines()[0])

    def test_cold_then_warm(self):
        import public_probe as p
        import base64
        from datetime import datetime,timezone
        pin=hashlib.sha256(self.data).hexdigest()
        route='/'+f.URL[8:]
        def fetch(log,timeout):
            log['content_types']=['binary/octet-stream']
            return self.data
        def stamp():return datetime.now(timezone.utc).isoformat()
        with patch.multiple(f,SIZE=len(self.data),SHA256=pin),patch.multiple(p,SIZE=len(self.data),SHA256=pin):
            start=stamp()
            _,deny=self.request('/synthetic-denied')
            cold,miss=self.request(route,fetch)
            warm,hit=self.request(route)
            for raw in (cold,warm):
                self.assertIn(b'200',raw.splitlines()[0])
                self.assertTrue(raw.endswith(self.data))
            req=json.loads((self.root/'request.json').read_bytes())
            events=[deny,miss,hit]
            row=dict(context=json.loads(self.ctx.read_bytes()),execution_id='e'*32,
                     proxy_during=dict(client=dict(address='10.0.0.2')),
                     state=dict(StartedAt=start,FinishedAt=stamp()),
                     audit={'request_windows.jsonl':base64.b64encode((self.root/'journal').read_bytes()),
                            'request.json':base64.b64encode((self.root/'request.json').read_bytes())})
            p.review_transfers(row,events)
            for k,v in [('execution_id','b'*32),('client','127.0.0.1'),('connection',hit['connection']),
                        ('started_ns',1),('context_sha256','0'*64),('complete',False)]:
                row['audit']['request.json']=base64.b64encode(win.canonical(dict(req,**{k:v})))
                with self.subTest(field=k),self.assertRaises(ValueError):
                    p.review_transfers(row,events)

    def test_upstream_media_singleton(self):
        from email.message import Message
        for values in ([],['binary/octet-stream']*2,['text/html'],['application/octet-stream','binary/octet-stream']):
            headers=Message()
            for v in values:
                headers['Content-Type']=v
            with self.subTest(values=values),self.assertRaisesRegex(ValueError,'unexpected representation'):
                f.check_type(headers,{})
        for value in ('application/octet-stream','binary/octet-stream'):
            h=Message()
            h['Content-Type']=value
            log={}
            f.check_type(h,log)
            self.assertEqual(log,dict(content_types=[value]))
