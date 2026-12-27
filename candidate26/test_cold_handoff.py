import json
import tempfile
from pathlib import Path
from unittest import TestCase
import cold_target as target
import report_guard
from cold_runner import verify_handoff


class Handoff(TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root=Path(tmp.name)
        (self.root/'inputs').mkdir()
        target.prepare_input(self.root)

    def test_readonly_control(self):
        folder=target.verify_input(self.root)
        f=folder/target.NAME
        f.chmod(0o644)
        with self.assertRaisesRegex(ValueError,'cold input identity'):
            target.verify_input(self.root)
        f.write_bytes(b'X'+target.build()[1:])
        f.chmod(0o444)
        with self.assertRaisesRegex(ValueError,'cold input identity'):
            target.verify_input(self.root)
        f.unlink()
        f.symlink_to('/dev/null')
        with self.assertRaisesRegex(ValueError,'cold input identity'):
            target.verify_input(self.root)
        (folder/'extra').touch()
        with self.assertRaisesRegex(ValueError,'cold input inventory'):
            target.verify_input(self.root)

    def test_capture_then_replace(self):
        report=self.root/'report'
        report.mkdir()
        rows=[dict(stage=s) for s in ('dependency_resolution','dependency_acquisition')]
        report_guard.before(report,rows[0])
        obj=dict(version='1',pip_version='synthetic',
                 environment=dict(python_version='3.12',implementation_name='cpython',
                                  platform_machine='x86_64',platform_system='Linux'),
                 install=[dict(requested=True,is_direct=True,metadata=dict(name='consumer',version='1'),
                     download_info=dict(url='file:///mnt/cache/'+target.NAME,
                         archive_info=dict(hashes=dict(sha256=target.identity()['artifact_sha256']))))])
        path=report/report_guard.NAME
        path.write_text(json.dumps(obj))
        raw=report_guard.collect(report,rows[0],target.identity(),'3.12')
        verify_handoff(rows,raw,'3.12')
        path.write_text(json.dumps(obj,indent=2))
        with self.assertRaisesRegex(ValueError,'report changed'):
            verify_handoff(rows,path.read_bytes(),'3.12')
        with self.assertRaisesRegex(ValueError,'parser drift'):
            verify_handoff([dict(rows[0],report={}),rows[1]],raw,'3.12')
        with self.assertRaisesRegex(ValueError,'placement'):
            verify_handoff([rows[0],dict(rows[1],report=obj)],raw,'3.12')

    def test_frozen_parser(self):
        from cold_parser import parse
        from onefile import pinned
        url,_,sha=pinned(False)
        ip='10.0.0.3'
        proxy_url='http://'+ip+':18080/'+url[8:]
        requested=dict(download_info=dict(url='file:///mnt/cache/'+target.NAME))
        dependency=dict(metadata=dict(name='packaging',version='24.2'),
            download_info=dict(url=proxy_url,archive_info=dict(hashes=dict(sha256=sha))))
        def report():
            return json.dumps(dict(install=[requested,dependency])).encode()
        self.assertEqual(parse(report(),ip),[dict(name='packaging',version='24.2',
            kind='runtime',filename=url.split('/')[-1],sha256=sha,url=proxy_url)])
        with self.assertRaisesRegex(ValueError,'parser status'):
            parse(b'{',ip)
        with self.assertRaisesRegex(ValueError,'dependency mismatch'):
            parse(report(),'10.0.0.4')
        dependency['download_info']['archive_info']['hashes']['sha256']='0'*64
        with self.assertRaisesRegex(ValueError,'dependency mismatch'):
            parse(report(),ip)
