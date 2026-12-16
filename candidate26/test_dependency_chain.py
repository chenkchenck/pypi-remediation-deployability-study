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

    def test_graph(self):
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
        chain.resolution(report,deps,'peer')
        for bad in [deps[:1],deps[:1]*2,[*deps[:1],dict(deps[1],url='other')]]:
            with self.assertRaises(ValueError):chain.resolution(report,bad,'peer')
        report['install'][1]['metadata']['requires_dist']=[]
        with self.assertRaisesRegex(ValueError,'graph edge'):chain.resolution(report,deps,'peer')
