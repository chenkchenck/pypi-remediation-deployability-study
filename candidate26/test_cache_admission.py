import io,json,os,tempfile,threading,types,unittest
from email.message import Message
from pathlib import Path
from unittest.mock import patch
import cache_admission as guard
import dependency_chain as chain
import request_window as win
from rehearsal import prepare


class Response(io.BytesIO):
    status=200
    def __init__(self,data,url):
        super().__init__(data)
        self.url=url
        self.headers=Message()
        self.headers['Content-Length']=str(len(data))
        self.headers['Content-Type']='application/octet-stream'
    def geturl(self):
        return self.url


class Guard(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root=root=Path(tmp.name)
        self.data=prepare(root).read_bytes()
        self.src=root/'candidate-src'
        self.proxy=self.src/'stage2_framework/layer_b_proxy.py'
        self.old=self.proxy.read_bytes()
        win.install(self.src)
        self.url=chain.BASE+chain.LEAF
        self.pin=guard.install(self.src)[self.url]
        self.path=root/'files'/chain.LEAF
        self.path.parent.mkdir()
        self.side=self.path.with_name(self.path.name+'.sha256')
        self.ctx=root/'context'
        self.ctx.write_bytes(win.canonical(dict(active=True,stage='dependency_resolution',
            target_id='test',python_version='3.11',execution_id='f'*32,run_id='1',window_start_utc='now')))

    def request(self,source,route=None,upstream=None):
        class Socket:
            data=b''
            def makefile(inner,*args):
                name=route or '/files.pythonhosted.org/'+chain.LEAF
                accept='Accept: application/vnd.pypi.simple.v1+json\r\n' if name.startswith('/simple/') else ''
                return io.BytesIO(('GET '+name+' HTTP/1.0\r\n'+accept+'\r\n').encode())
            def sendall(inner,data):inner.data+=data
        s=Socket()
        module=types.ModuleType('stage2_framework.test_proxy')
        module.__package__='stage2_framework'
        exec(compile(source,str(self.proxy),'exec'),module.__dict__)
        token=win.BOUND.set(win.Window(self.ctx,self.root/'log','10.0.0.2'))
        try:
            with patch('urllib.request.OpenerDirector.open',side_effect=upstream or AssertionError('network')):
                handler=module._make_handler(self.root,self.root/'audit',threading.Lock(),context_file=self.ctx)
                handler(s,('10.0.0.2',123),object())
        finally:
            win.BOUND.reset(token)
        log=self.root/'executions'/(json.loads(self.ctx.read_bytes())['execution_id']+'.jsonl')
        return s.data,json.loads(log.read_bytes().splitlines()[-1])

    def test_self_consistent_tamper(self):
        altered=self.data[:-1]+bytes([self.data[-1]^1])
        self.path.write_bytes(altered)
        meta=win.canonical(dict(sha256=chain.sha(altered),source_urls=[self.url]))
        self.side.write_bytes(meta)
        raw,e=self.request(self.old)
        self.assertEqual(e['action'],'cache_hit')
        self.assertTrue(raw.endswith(altered))
        raw,e=self.request(self.proxy.read_bytes())
        self.assertIn(b'502',raw.splitlines()[0])
        self.assertEqual(e['action'],'cache_integrity_error')
        self.assertNotIn(altered,raw)
        self.assertEqual((self.path.read_bytes(),self.side.read_bytes()),(altered,meta))

    def test_roundtrip(self):
        for response,label in [(lambda *a,**k:Response(self.data,self.url),'fresh_verified'),(None,'hit_verified')]:
            raw,e=self.request(self.proxy.read_bytes(),upstream=response)
            self.assertEqual(e['integrity'],label)
            self.assertTrue(raw.endswith(self.data))
        with self.assertRaisesRegex(ValueError,'duplicate publication'):
            guard.publish(self.path,self.url,self.pin,self.data)

    def test_bad_source(self):
        guard.publish(self.path,self.url,self.pin,self.data)
        for sources in ([self.url+'?x'],[self.url,self.url],self.url):
            self.side.write_bytes(win.canonical(dict(sha256=self.pin['sha256'],source_urls=sources)))
            with self.assertRaisesRegex(ValueError,'source mismatch'):
                guard.lookup(self.path,self.url,self.pin)
        self.side.write_bytes(b'{"a":1,"a":1}')
        with self.assertRaisesRegex(ValueError,'duplicate metadata'):
            guard.lookup(self.path,self.url,self.pin)

    def test_orphan(self):
        self.side.write_bytes(b'{}')
        with self.assertRaisesRegex(ValueError,'partial cache'):
            guard.lookup(self.path,self.url,self.pin)
        self.assertFalse(self.path.exists())

    def test_denied(self):
        raw,e=self.request(self.proxy.read_bytes(),route='/files.pythonhosted.org/other.whl')
        self.assertEqual((e['action'],e['reason']),('network_denied','outside_fixture'))
        self.assertIn(b'403',raw.splitlines()[0])

    def test_framing(self):
        for field,value in [('Content-Length',str(len(self.data))),('Content-Encoding','gzip'),
                            ('Location',self.url),('Transfer-Encoding','chunked')]:
            r=Response(self.data,self.url)
            r.headers[field]=value
            with self.assertRaisesRegex(ValueError,'framing'):
                guard.receive(r,self.url,self.pin)
        with self.assertRaisesRegex(ValueError,'identity'):
            guard.receive(Response(self.data,self.url+'?x'),self.url,self.pin)
        with self.assertRaisesRegex(ValueError,'payload'):
            guard.receive(Response(self.data[::-1],self.url),self.url,self.pin)

    def test_links(self):
        self.path.symlink_to(self.ctx)
        with self.assertRaises(OSError):guard.lookup(self.path,self.url,self.pin)
        self.path.unlink()
        os.link(self.ctx,self.path)
        with self.assertRaisesRegex(ValueError,'unsafe cache'):
            guard.lookup(self.path,self.url,self.pin)

    def test_empty_and_partial(self):
        self.assertIsNone(guard.lookup(self.path,self.url,self.pin))
        self.path.write_bytes(self.data)
        with self.assertRaisesRegex(ValueError,'partial cache'):
            guard.lookup(self.path,self.url,self.pin)

    def test_two_stage_host_readback(self):
        import sys
        with patch.object(sys,'path',[str(Path(__file__).resolve().parent/'predelete'),*sys.path]):
            import closed
        bodies={chain.LEAF:self.data,chain.BRIDGE:chain.wheel('bridge')}
        proof=dict(cell='cell',proxy_id='proxy',network_id='network')
        original=json.loads(self.ctx.read_bytes())
        holder=self.root
        self.root=holder/'proxy'
        self.root.mkdir()
        for i,stage in enumerate(closed.ONLINE):
            context=dict(original,stage=stage,execution_id=str(i)*32)
            self.ctx.write_bytes(win.canonical(context))
            row=dict(context,joined_cell='cell',proxy_id='proxy',network_id='network',
                     image='fixture',resource_sha256='fixture',attempt='1',commit='fixture')
            for url,(group,name,pin) in chain.sources().items():
                if group=='simple':
                    project=url.split('/')[-2]
                    wheel=project+'-1-py3-none-any.whl'
                    payload=json.dumps({'meta':{'api-version':'1.0'},'name':project,'files':[{
                        'filename':wheel,'url':chain.BASE+wheel,'hashes':{'sha256':chain.PINS[wheel]}}]},sort_keys=True).encode()
                    route='/simple/'+project+'/'
                else:
                    payload=bodies[name]
                    route='/files.pythonhosted.org/'+name
                self.assertEqual(chain.sha(payload),pin)
                def upstream(*args,**kwargs):
                    res=Response(payload,url)
                    if group=='simple':res.headers.replace_header('Content-Type','application/vnd.pypi.simple.v1+json')
                    return res
                raw,event=self.request(self.proxy.read_bytes(),route,None if i else upstream)
                self.assertIn(b'200',raw.splitlines()[0])
                self.assertEqual(event['integrity'],'hit_verified' if i else 'fresh_verified')
            log=self.root/'executions'/(context['execution_id']+'.jsonl')
            row['events']=chain.events(log.read_bytes(),row)
            closed.bind_cache(proof,row,closed.cache_snapshot(holder,row['events']))
        self.assertEqual(proof['cache_origin']['objects'],proof['cache_reuse']['objects'])
