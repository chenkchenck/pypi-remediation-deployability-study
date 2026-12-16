import unittest,json,tempfile,zipfile
from pathlib import Path
from joined import DEP,DEPSHA,audit_bytes,build,sha
from proxy_contract import network_name


class Joined(unittest.TestCase):
    def setUp(self):
        self.r=dict(stage='dependency_resolution',execution_id='b'*32,target_id='synthetic-'+'a'*32,
                    python_version='3.11',run_id='11')
        self.events=[dict(self.r,url=url,event_id=str(i),action='fetched_and_cached',sha256=DEPSHA)
                     for i,url in enumerate(['https://pypi.org/simple/fixture/','https://files.pythonhosted.org/'+DEP])]

    def test_network(self):
        r=dict(self.r,joined_cell='a'*32,synthetic=True,isolated_tls_fixture=True,admission_probe=True)
        self.assertEqual(network_name(r),'fixture26-'+'a'*32)
        for change in [dict(stage='build_and_installation'),dict(joined_cell='b'*32),dict(synthetic=False),
                       dict(onefile_probe=True),dict(execution_id='a'*32),dict(isolated_tls_fixture=False)]:
            with self.subTest(change=change),self.assertRaises(ValueError):
                network_name(dict(r,**change))

    def test_events(self):
        encode=lambda events:b'\n'.join(json.dumps(e).encode() for e in events)
        self.assertEqual(audit_bytes(encode(self.events),self.r),self.events)
        for change in [dict(action='cache_hit'),dict(target_id='foreign'),dict(sha256='bad'),dict(event_id='0'),
                       dict(stage='dependency_acquisition'),dict(url='other'),dict(run_id='22')]:
            with self.subTest(change=change),self.assertRaises(ValueError):
                audit_bytes(encode([self.events[0],dict(self.events[1],**change)]),self.r)

    def test_wheel(self):
        with tempfile.TemporaryDirectory() as directory:
            a,b=[Path(directory)/x for x in ('a','b')]
            build(a)
            build(b)
            self.assertEqual(sha(a.read_bytes()),sha(b.read_bytes()))
            with zipfile.ZipFile(a) as z:
                self.assertIn(b'Requires-Dist: fixture==1',z.read('consumer-1.dist-info/METADATA'))


class CacheBoundary(unittest.TestCase):
    def test_payload_only(self):
        import base64
        from unittest.mock import patch
        from joined import verified_cache
        raw=b'fixture'
        h=sha(raw)
        def meta(url):
            return base64.b64encode(json.dumps(dict(sha256=h,source_urls=[url])).encode())
        expected=meta('https://files.pythonhosted.org/'+DEP)
        with tempfile.TemporaryDirectory() as folder,patch('joined.DEPSHA',h):
            d=Path(folder)
            (d/DEP).write_bytes(raw)
            (d/(DEP+'.sha256')).write_bytes(b'opaque')
            self.assertEqual(verified_cache(d,expected),{DEP:h})
            with self.assertRaisesRegex(ValueError,'dependency identity'):
                verified_cache(d,meta('foreign'))
            (d/DEP).write_bytes(b'changed')
            with self.assertRaisesRegex(ValueError,'dependency identity'):
                verified_cache(d,expected)
            (d/'extra').touch()
            with self.assertRaisesRegex(ValueError,'cache inventory'):
                verified_cache(d,expected)
