import sys,unittest,tempfile,subprocess
from pathlib import Path
sys.path.append(str(Path(__file__).resolve().parents[1]))
import closed,offline_plan,diskprobe
from ancestry import expected_cases

class Closed(unittest.TestCase):
    def test_boundary(self):
        facts=dict(net='new',host='original',daemon='new',links=['lo'],routes=[],routes6=[])
        closed.isolated(facts)
        for key,value in dict(net='original',daemon='original',links=['lo','eth0'],routes=[1],routes6=[1]).items():
            with self.subTest(key=key),self.assertRaises(ValueError):closed.isolated(dict(facts,**{key:value}))

    def test_scope(self):
        self.assertEqual(expected_cases('--closed-pair'),closed.ONLINE)
        self.assertNotIn('offline_cache',str(diskprobe.bindings(Path('/scratch'),False,'fixture')))
        with tempfile.TemporaryDirectory() as tmp:
            dest=Path(tmp)/'closed'
            subprocess.run([sys.executable,'-B',str(Path(__file__).with_name('make_closed.py')),str(dest),'3.11'],check=True)
            raw=dest.read_bytes()
            closed.load(raw,offline_plan.IMAGES['3.11'])
            with self.assertRaisesRegex(ValueError,'proxy plan'):closed.load(raw,offline_plan.IMAGES['3.13'])
            with self.assertRaisesRegex(ValueError,'digest'):closed.load(raw+b' ','bad')

    def test_origin_copy(self):
        with tempfile.TemporaryDirectory() as tmp:
            source=Path(tmp)/'private'
            source.write_bytes(b'fixture')
            source.chmod(0o500)
            dest=Path(tmp)/'public'
            closed.public_script(source,dest)
            self.assertEqual(source.stat().st_mode & 0o777,0o500)
            self.assertEqual(dest.stat().st_mode & 0o777,0o444)
            self.assertEqual(dest.read_bytes(),source.read_bytes())
            with self.assertRaises(FileExistsError):closed.public_script(source,dest)

    def test_closed_flow(self):
        from dependency_chain import TARGET,PINS,sha
        from make_plan import build
        import base64,json
        self.assertEqual(expected_cases('--closed-nine'),tuple(offline_plan.STAGES[:4])+closed.ONLINE+tuple(offline_plan.STAGES[4:]))
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp)
            files=json.loads(build(root))['files']
            for d in ('offline_cache','proxy/files','tmp/deps','report'):(root/d).mkdir(parents=True)
            volume=dict(inputs={},downloads={'consumer-1-py3-none-any.whl':TARGET,**PINS},report_sha=sha(b'test'))
            (root/'report/pip_report.json').write_bytes(b'test')
            for name in PINS:
                for d in ('proxy/files','tmp/deps'):(root/d/name).write_bytes(base64.b64decode(files[name]))
            volume.update(proxy_removed=False,bridge=dict(removed=False))
            with self.assertRaisesRegex(ValueError,'unconfirmed shutdown'):closed.promote(root,volume)
            volume.update(proxy_removed=True,bridge=dict(removed=True,removed_at=1))
            with self.assertRaisesRegex(ValueError,'unconfirmed shutdown'):closed.promote(root,volume)
            volume['bridge']['shutdown']=dict(checked=2)
            chosen=next(iter(PINS))
            for d in ('tmp/deps','proxy/files'):
                file=root/d/chosen
                file.write_bytes(b'changed')
                with self.assertRaisesRegex(ValueError,'acquisition mismatch'):closed.promote(root,volume)
                self.assertFalse(any((root/'offline_cache').iterdir()))
                file.write_bytes(base64.b64decode(files[chosen]))
            closed.promote(root,volume)
            self.assertEqual(volume['handoff']['pins'],PINS)
            with self.assertRaisesRegex(ValueError,'stale'):closed.promote(root,volume)

class CacheBinding(unittest.TestCase):
    def test_cache_history(self):
        def record(stage,prefix):
            return dict(stage=stage,execution_id=prefix,events=[dict(event_id=prefix+str(i)) for i in range(4)],
                        run_id='1',attempt='1',commit='commit',target_id='synthetic-id',joined_cell='id',
                        image='image',python_version='3.12',resource_sha256='hash',network_id='net',proxy_id='proxy')
        proof=dict(cell='id',network_id='net',proxy_id='proxy')
        first,second=[record(k,str(i)) for i,k in enumerate(closed.ONLINE)]
        snapshot={'url':{'body':'payload'}}
        closed.bind_cache(proof,first,snapshot)
        for field in ('attempt','proxy_id','network_id','resource_sha256','commit','run_id','joined_cell'):
            with self.subTest(field=field),self.assertRaises(ValueError):
                closed.bind_cache(proof,dict(second,**{field:'other'}),snapshot)
        with self.assertRaisesRegex(ValueError,'cache drift'):closed.bind_cache(proof,second,{})
        closed.bind_cache(proof,second,snapshot)
        with self.assertRaisesRegex(ValueError,'cache sequence'):closed.bind_cache(proof,second,snapshot)
