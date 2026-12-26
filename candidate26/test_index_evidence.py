import unittest,json
from index_evidence import check_response,digest

class Chain(unittest.TestCase):
    def setUp(self):
        self.index='https://pypi.org/simple/my-project/'
        self.prefix='https://files.pythonhosted.org/packages/01/23/'+'a'*60+'/'
        self.file=dict(filename='my_project-1-py3-none-any.whl',hashes=dict(sha256=digest(b'wheel')),size=5)
        self.file['url']=self.prefix+self.file['filename']
        self.file['core-metadata']=dict(sha256=digest(b'meta'))
        self.doc=dict(name='My.Project',files=[self.file],meta={'api-version':'1.4'})

    def run_check(self,metadata=False,action='cache_hit',url=None,payload=None,sha=None,**overrides):
        raw=json.dumps(self.doc).encode()
        suffix='.metadata' if metadata else ''
        target=url or self.file['url']+suffix
        body=b'meta' if metadata else b'wheel'
        event=dict(url=target,action=action,bytes=len(body),sha256=digest(body),filename=self.file['filename']+suffix)
        event.update(overrides)
        return check_response(self.index,raw,sha or digest(raw),target,payload or body,event)

    def test_forms(self):
        for suffix in ('.whl','.tar.gz','.zip'):
            self.file.update(filename='my_project-1'+suffix,url=self.prefix+'my_project-1'+suffix)
            for action in ('cache_hit','fetched_and_cached'):
                self.assertFalse(self.run_check(action=action)['production_eligible'])
        self.setUp()
        for key in ('core-metadata','dist-info-metadata'):
            self.assertEqual(self.run_check(True)['artifact_sha256'],digest(b'wheel'))
            self.file['dist-info-metadata']=self.file.pop(key)

    def test_reject(self):
        for args,reason in [
            (dict(sha='0'*64),'index identity'),(dict(url=self.file['url']+'?q'),'artifact address'),
            (dict(url=self.prefix+'%2e%2e'),'artifact address'),(dict(url='https://other.example/a'),'artifact address'),
            (dict(url=self.prefix+'other.whl'),'absent'),(dict(metadata=True,payload=b'fake'),'payload mismatch'),
            (dict(payload=b'other'),'payload mismatch'),(dict(action='network_denied'),'receipt'),
            (dict(metadata=True,sha256=digest(b'wheel')),'receipt'),(dict(bytes=True),'receipt')]:
            with self.subTest(args=args),self.assertRaisesRegex(ValueError,reason):self.run_check(**args)

    def test_metadata(self):
        self.file['dist-info-metadata']=dict(sha256=digest(b'other'))
        with self.assertRaisesRegex(ValueError,'metadata binding'):self.run_check(True)
        self.file['dist-info-metadata']=self.file['core-metadata']=True
        with self.assertRaisesRegex(ValueError,'metadata binding'):self.run_check(True)
        self.doc['files']*=2
        with self.assertRaisesRegex(ValueError,'ambiguous'):self.run_check()

    def test_bound_window(self):
        from index_evidence import audit_window
        context=dict(execution_id='e',run_id='r',target_id='t',python_version='3.11',stage='dependency_resolution')
        raw=json.dumps(self.doc).encode()
        index=dict(context,event_id='i',action='fetched_and_cached',url=self.index,bytes=len(raw),
                   filename=digest((self.index+'|json').encode())+'.cache',sha256=digest(raw))
        meta=dict(context,event_id='m',action='cache_hit',url=self.file['url']+'.metadata',bytes=4,
                  filename=self.file['filename']+'.metadata',sha256=digest(b'meta'))
        objects=dict(i=raw,m=b'meta')
        def run(events):return audit_window(context,events,objects,dict(i=digest(raw)))
        self.assertEqual(run([index,meta])['receipts'][0]['index_event'],'i')
        for events,reason in [([index,dict(meta,execution_id='x')],'cross execution'),
                              ([meta,index],'index attribution'),([index,index],'event inventory'),
                              ([dict(index,filename='bad'),meta],'index receipt'),
                              ([index],'window inventory')]:
            with self.assertRaisesRegex(ValueError,reason):run(events)

    def test_metadata_to_wheel(self):
        from index_evidence import audit_pair
        first=dict(execution_id='e',run_id='r',target_id='t',python_version='3.11',stage='dependency_resolution')
        second=dict(first,execution_id='f',stage='dependency_acquisition')
        raw=json.dumps(self.doc).encode()
        def event(ctx,eid,url,filename,body):
            return dict(ctx,event_id=eid,action='fetched_and_cached',url=url,filename=filename,
                        bytes=len(body),sha256=digest(body))
        name=self.file['filename']
        url=self.file['url']
        idx=event(first,'i',self.index,digest((self.index+'|json').encode())+'.cache',raw)
        meta=event(first,'m',url+'.metadata',name+'.metadata',b'meta')
        wheel=event(second,'w',url,name,b'wheel')
        hit=dict(meta,**second,event_id='h',action='cache_hit')
        def check(ctx=second,w=wheel,h=hit):
            return audit_pair([first,ctx],[([idx,meta],dict(i=raw,m=b'meta'),dict(i=digest(raw))),
                                           ([w,h],dict(w=b'wheel',h=b'meta'),{})])
        out=check()
        self.assertEqual([r['index_event'] for r in out[1]['receipts']],['i','i'])
        for args,reason in [(dict(ctx=dict(second,run_id='other')),'pair identity'),
                            (dict(w=dict(wheel,action='cache_hit')),'unproven hit'),
                            (dict(h=dict(hit,sha256='0'*64)),'unproven hit'),
                            (dict(h=dict(hit,action='fetched_and_cached')),'cache overwrite'),
                            (dict(h=dict(hit,event_id='i')),'event replay')]:
            with self.assertRaisesRegex(ValueError,reason):check(**args)
