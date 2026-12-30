import base64
import json
import tempfile
import unittest
import zipfile
from pathlib import Path

import dependency_chain as chain
from rehearsal import prepare

class Dependency(unittest.TestCase):
    def setUp(self):
        temp=tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        root=Path(temp.name)
        leaf=prepare(root)
        self.root=root/'cache'
        self.meta={}
        self.rows=[]
        self.logs=[]
        for name in ('simple','files'):(self.root/name).mkdir(parents=True)
        for url,(folder,file,pin) in chain.sources().items():
            if folder=='files':
                data=leaf.read_bytes() if file==chain.LEAF else chain.wheel('bridge')
            else:
                name=url.split('/')[-2]
                filename=name+'-1-py3-none-any.whl'
                data=json.dumps({'meta':{'api-version':'1.0'},'name':name,'files':[dict(filename=filename,
                    url=chain.BASE+filename,hashes={'sha256':chain.PINS[filename]})]},sort_keys=True).encode()
            path=self.root/folder/file
            path.write_bytes(data)
            meta=json.dumps(dict(sha256=pin,source_urls=[url])).encode()
            path.with_name(file+'.sha256').write_bytes(meta)
            self.meta[folder+'/'+file]=base64.b64encode(meta).decode()
        for i,stage in enumerate(['dependency_resolution','dependency_acquisition']):
            row=dict(target_id='T',python_version='3.11',stage=stage,run_id='9',execution_id=str(i))
            self.rows.append(row)
            self.logs.append([dict(row,event_id=f'{i*4+j:032x}',action='cache_hit' if i else 'fetched_and_cached',
                integrity='hit_verified' if i else 'fresh_verified',
                url=url,filename=file,sha256=pin,bytes=(self.root/group/file).stat().st_size)
                for j,(url,(group,file,pin)) in enumerate(chain.sources().items())])

    def test_identity(self):
        self.assertEqual(chain.sha(chain.wheel('consumer')),chain.TARGET)
        self.assertEqual(chain.sha(chain.wheel('bridge')),chain.PINS[chain.BRIDGE])
        for name,dep in [('consumer','bridge'),('bridge','fixture')]:
            with zipfile.ZipFile(chain.io.BytesIO(chain.wheel(name))) as z:
                self.assertIn(('Requires-Dist: '+dep+'==1').encode(),z.read(name+'-1.dist-info/METADATA'))

    def test_events(self):
        def read(log,row):
            return chain.events(b'\n'.join(json.dumps(r).encode() for r in log),row)
        for log,row in zip(self.logs,self.rows):
            self.assertEqual(read(log,row),log)
            for bad_integrity in (None,'hit_verified' if log is self.logs[0] else 'fresh_verified'):
                bad=[dict(item) for item in log]
                if bad_integrity is None:del bad[0]['integrity']
                else:bad[0]['integrity']=bad_integrity
                with self.assertRaisesRegex(ValueError,'pre-serve integrity'):read(bad,row)
            for mutation in [dict(action='denied'),dict(event_id=log[0]['event_id']),dict(execution_id='wrong'),
                             dict(sha256=log[1]['sha256']),dict(filename='other'),dict(bytes=True),
                             dict(url='https://other.invalid/')]:
                with self.subTest(m=mutation),self.assertRaises(ValueError):
                    read(log[:-1]+[dict(log[-1],**mutation)],row)
            for bad in [log[:-1],log+log[:1],log[::-1]]:
                with self.assertRaises(ValueError):read(bad,row)

    def test_cache(self):
        read=lambda:chain.cache(self.root,self.meta,self.logs)
        self.assertEqual(len(read()['payloads']),4)
        self.logs[1][0]['event_id']=self.logs[0][0]['event_id']
        with self.assertRaisesRegex(ValueError,'event coverage'):read()
        self.logs[1][0]['event_id']='a'*32
        self.logs[0][1]['bytes']+=1
        with self.assertRaisesRegex(ValueError,'byte count'):read()
        self.logs[0][1]['bytes']-=1
        key='files/'+chain.BRIDGE
        saved=self.meta[key]
        self.meta[key]=self.meta['files/'+chain.LEAF]
        with self.assertRaisesRegex(ValueError,'cache identity'):read()
        self.meta[key]=saved
        (self.root/key).write_bytes(b'bad')
        with self.assertRaisesRegex(ValueError,'cache identity'):read()
        (self.root/'simple'/'unexpected').touch()
        with self.assertRaisesRegex(ValueError,'cache inventory'):read()

    def graph_fixture(self):
        report={'install':[]}
        deps=[]
        for name,child in chain.GRAPH.items():
            root=name=='consumer'
            entry=dict(requested=root,is_direct=root,is_yanked=False,metadata=dict(name=name,version='1',
                requires_dist=[child+'==1'] if child else []))
            report['install'].append(entry)
            if root:continue
            file=name+'-1-py3-none-any.whl'
            url='http://peer:18080/files.pythonhosted.org/'+file
            entry['download_info']=dict(url=url,archive_info=dict(hashes=dict(sha256=chain.PINS[file])))
            deps.append(dict(filename=file,name=name,version='1',kind='runtime',url=url,sha256=chain.PINS[file]))
        return report,deps

    def test_export_resolution(self):
        from pipeline_export import verify_resolution,sha
        report,deps=self.graph_fixture()
        report.update(version='1',pip_version='24.0',environment=dict(python_version='3.11',
                      implementation_name='cpython',platform_system='Linux',platform_machine='x86_64'))
        filename='consumer-1-py3-none-any.whl'
        consumer=next(item for item in report['install'] if item['requested'])
        consumer['download_info']=dict(url='file:///mnt/cache/'+filename,
                                      archive_info=dict(hashes=dict(sha256=chain.TARGET)))
        target=dict(target_id='case',canonical_name='consumer',canonical_version='1',
                    artifact_filename=filename,artifact_sha256=chain.TARGET)
        row=dict(report_directory=[1,2],stage='dependency_resolution',report=report,result=dict(deps=deps))
        cell=dict(target=target,target_id='case',key=['case','3.11','linux/amd64'],proxy_ip='peer',
                  records=[{}, {}, {}, {}, row, {}, {}, {}, {}])
        def encode():
            raw=json.dumps(report).encode()
            row.update(report_b64=base64.b64encode(raw).decode(),report_sha256=sha(raw))
        encode()
        verify_resolution(cell)
        del row['report_b64']
        with self.assertRaisesRegex(ValueError,'report inventory'):verify_resolution(cell)
        encode()
        consumer['metadata']['requires_dist']=[]
        with self.assertRaisesRegex(ValueError,'parser disagreement'):verify_resolution(cell)
        encode()
        with self.assertRaisesRegex(ValueError,'graph edge'):verify_resolution(cell)

    def test_graph(self):
        report,deps=self.graph_fixture()
        chain.resolution(report,deps,'peer')
        for bad in [deps[:1],deps[:1]*2,[*deps[:1],dict(deps[1],url='other')]]:
            with self.assertRaises(ValueError):chain.resolution(report,bad,'peer')
        report['install'][1]['metadata']['requires_dist']=[]
        with self.assertRaisesRegex(ValueError,'graph edge'):chain.resolution(report,deps,'peer')

    def test_file_capture(self):
        path=self.root/'large'
        body=bytes(range(256))*1025
        path.write_bytes(body)
        def copy(dest,limit=len(body)):
            return chain.stream_cache(path,chain.sha(body),limit,dest)
        with tempfile.TemporaryFile() as dest:
            self.assertEqual(copy(dest),len(body))
            dest.seek(0)
            self.assertEqual(dest.read(),body)
        with self.assertRaisesRegex(ValueError,'cache bound'):copy(chain.io.BytesIO(),len(body)-1)
        class Sink:
            def write(self,b):
                self.count+=1
                if self.count==1:self.action()
                return len(b)
        for action,reason in [(lambda:path.write_bytes(b'x'),'cache truncated'),
                              (lambda:path.replace(path.with_suffix('.old')) or None,'removed')]:
            path.write_bytes(body)
            sink=Sink()
            sink.action=action
            sink.count=0
            with self.assertRaisesRegex(ValueError,reason) if reason!='removed' else self.assertRaises(FileNotFoundError):
                copy(sink)
        path.write_bytes(body[::-1])
        with self.assertRaisesRegex(ValueError,'cache identity'):copy(chain.io.BytesIO())

    def test_archive(self):
        import os,errno
        from unittest.mock import patch
        data=b'0123456789'*40000
        (self.root/'files/large.whl').write_bytes(data)
        entries=[('files','large.whl',chain.sha(data),len(data))]
        def run(name,reserve=1):
            return chain.archive_transfers(self.root,self.root/name,entries,reserve)
        self.assertEqual(run('good')['files/large.whl']['sha256'],chain.sha(data))
        self.assertEqual((self.root/'good/0').read_bytes(),data)
        with self.assertRaisesRegex(ValueError,'archive capacity'):run('low',2**62)
        self.assertFalse(list((self.root/'low').iterdir()))
        with patch('os.fsync',side_effect=OSError(errno.ENOSPC,'synthetic')):
            with self.assertRaises(OSError) as caught:run('partial')
            self.assertEqual(caught.exception.errno,errno.ENOSPC)
        with self.assertRaises(FileExistsError):run('partial')
        self.assertTrue((self.root/'partial/0').exists())
