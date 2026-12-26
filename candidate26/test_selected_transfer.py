"""Test the selection boundary with local bytes, never a PyPI install."""
import io
import json
import unittest
import zipfile

from index_evidence import audit_selection, digest


class Selection(unittest.TestCase):
    def run_pair(self, *, omit=False, altered=False, version='1', duplicate=False,
                 cold_only=False, wrong_source=False, bad_hash=False, bad_manifest=False,
                 no_metadata=False, wrong_proxy=False, wrong_cache=False, extra=False, snapshot=None):
        def entry(name,url,data,requested=False):
            return dict(requested=requested,is_direct=requested,metadata=dict(name=name,version='1'),
                        download_info=dict(url=url,archive_info=dict(hashes={'sha256':digest(data)})))
        index='https://pypi.org/simple/my-project/'
        filename='my_project-1-py3-none-any.whl'
        url='https://files.pythonhosted.org/packages/01/23/'+'a'*60+'/'+filename
        proxy='http://172.20.0.2:18080'
        rewritten=proxy+'/'+url.removeprefix('https://')
        buf=io.BytesIO()
        metadata=b'Name: My.Project\nVersion: 1\n\n'
        with zipfile.ZipFile(buf,'w',zipfile.ZIP_DEFLATED) as z:
            z.writestr('my_project-1.dist-info/METADATA',metadata)
            if duplicate:
                z.writestr('another-1.dist-info/METADATA',metadata)
        wheel=buf.getvalue()
        if altered:
            metadata=metadata.replace(b'Version: 1',b'Version: 2')
        file={'filename':filename,'url':url,'size':len(wheel),'hashes':{'sha256':digest(wheel)}}
        if not no_metadata:
            file['core-metadata']={'sha256':digest(metadata)}
        files=[file]
        if extra:
            files.append(dict(filename='discarded-1.tar.gz',url=url.rsplit('/',1)[0]+'/discarded-1.tar.gz',
                              hashes={'sha256':digest(b'backtrack')}))
        raw=json.dumps(dict(meta={'api-version':'1.4'},files=files,name='my-project')).encode()
        cache={filename:digest(wheel)}
        first=dict(stage='dependency_resolution',run_id='1',execution_id='one',target_id='t',python_version='3.11')
        last=dict(first,stage='dependency_acquisition',execution_id='two')
        windows=[([],{},{}),([],{},{})]
        def event(i,key,source,body,hit=False):
            events,objects,proofs=windows[i]
            name=source.rsplit('/',1)[-1]
            if source==index:
                proofs[key]=digest(body)
                name=digest((index+'|json').encode())+'.cache'
            events.append(dict((first,last)[i],event_id=key,url=source,filename=name,
                               sha256=digest(body),bytes=len(body),
                               action='cache_hit' if hit else 'fetched_and_cached'))
            objects[key]=body
        event(0,'i',index,raw)
        if extra:
            event(0,'discard',files[1]['url'],b'backtrack')
            cache[files[1]['filename']]=digest(b'backtrack')
        if not no_metadata:
            event(0,'m',url+'.metadata',metadata)
            event(1,'hit',url+'.metadata',metadata,True)
        if cold_only or no_metadata:
            event(0,'w',url,wheel)
        if not omit and not cold_only:
            event(1,'w2',url,wheel,no_metadata)
        req=entry('target','file:///mnt/cache/target.whl',b'target',True)
        selected=entry('other' if wrong_source else 'My.Project',url if wrong_proxy else rewritten,wheel)
        selected['metadata']['version']=version
        if bad_hash:
            selected['download_info']['archive_info']['hash']='sha256='+digest(b'wrong')
        doc=dict(version='1',pip_version='24',install=[req,selected],
                 environment=dict(python_version='3.11',implementation_name='cpython',
                                  platform_system='Linux',platform_machine='x86_64'))
        target=dict(target_id='t',canonical_name='target',canonical_version='1',
                    artifact_filename='target.whl',artifact_sha256=digest(b'target'))
        deps=[dict(name='My.Project',version=version,url=rewritten,filename=filename,
                   kind='runtime',sha256=digest(wheel))]
        options=dict(report_bytes=json.dumps(doc).encode(),
            proxy_url=proxy,target=target,offline_hashes={} if wrong_cache or omit else cache,
            resolved_dependencies=[] if bad_manifest else deps)

        if snapshot is None:
            return audit_selection([first,last],windows,**options)
        from index_evidence import audit_cached_selection
        from base64 import b64encode
        from copy import deepcopy
        before=dict(metadata={},payloads={})
        for events,objects,_ in windows:
            for e in events:
                key=('simple/' if e['url']==index else 'files/')+e['filename']
                meta=dict(sha256=e['sha256'],source_urls=[e['url']])
                if snapshot=='source' and e['url']==url:
                    meta['source_urls']=[index]
                before['metadata'][key]=b64encode(json.dumps(meta).encode()).decode()
                before['payloads'][key]=b64encode(objects[e['event_id']]).decode()
        if snapshot=='extra':before['payloads']['files/unlogged']='AA=='
        if snapshot=='missing':before['metadata'].pop('files/'+filename)
        if snapshot=='body':before['payloads']['files/'+filename]='AA=='
        after=deepcopy(before)
        if snapshot=='drift':after['payloads'].clear()
        return audit_cached_selection([first,last],windows,before=before,after=after,**options)

    def test_cache_snapshots(self):
        for flags,n in [({},3),({'no_metadata':True},2),({'extra':True},4)]:
            r=self.run_pair(snapshot='good',**flags)
            self.assertEqual(r['verified_cache_entries'],n)
            self.assertFalse(r['production_eligible'])
        for case,reason in [('source','cache provenance mismatch'),('body','cache body mismatch'),
                            ('extra','cache snapshot inventory'),('missing','cache snapshot inventory'),
                            ('drift','offline cache drift')]:
            with self.subTest(case=case),self.assertRaisesRegex(ValueError,reason):
                self.run_pair(snapshot=case)

    def test_controls(self):
        for flags in ({},{'no_metadata':True},{'extra':True}):
            with self.subTest(flags=flags):
                result=self.run_pair(**flags)
                self.assertFalse(result['production_eligible'])
                self.assertEqual([r['name'] for r in result['selected']],['My.Project'])

    def test_refuse(self):
        for key,reason in [('omit','missing selected acquisition'),('cold_only','missing selected acquisition'),
                           ('altered','sidecar differs'),('duplicate','metadata member'),
                           ('version','report metadata'),('bad_hash','report artifact digest'),
                           ('wrong_proxy','report proxy'),('wrong_source','selected project'),
                           ('wrong_cache','offline inventory'),('bad_manifest','resolved manifest')]:
            with self.subTest(key=key),self.assertRaisesRegex(ValueError,reason):
                self.run_pair(**{key:'2' if key=='version' else True})

    def test_wheel_only_identity(self):
        for flags,reason in [({'version':'2'},'report metadata'),
                             ({'duplicate':True},'metadata member')]:
            with self.subTest(flags=flags),self.assertRaisesRegex(ValueError,reason):
                self.run_pair(no_metadata=True,**flags)
