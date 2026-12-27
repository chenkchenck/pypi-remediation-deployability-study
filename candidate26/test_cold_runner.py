from unittest import TestCase
from unittest.mock import patch
from pathlib import Path
import tempfile
import cold_runner as runner
from cell26 import require_removed


class Lifecycle(TestCase):
    def test_plan(self):
        with patch.dict('os.environ',GITHUB_SHA='a'*40,GITHUB_RUN_ID='123',GITHUB_RUN_ATTEMPT='1'):
            for v in runner.IMAGES:
                cell=runner.plan(v)
                self.assertFalse(cell['complete'] or cell['production_eligible'])
                self.assertEqual(len(cell['cold_manifest']['bindings']),2)
            with patch.dict('os.environ',GITHUB_RUN_ATTEMPT='2'),self.assertRaisesRegex(ValueError,'run identity'):
                runner.plan('3.11')

    def test_teardown(self):
        for error in ('none','logs','rm','residual','capture'):
            with self.subTest(error=error),patch('cold_runner.cmd') as cmd,patch('cold_runner.preserve') as save:
                cell=dict(proxy_id='abc',records=[dict(proxy_id='abc')])
                cmd.side_effect=[OSError() if error=='logs' else 'logs',
                                 OSError() if error=='rm' else 'abc',
                                 'abc' if error=='residual' else '']
                if error=='capture':save.side_effect=OSError()
                if error=='none':runner.teardown(cell,None)
                else:
                    with self.assertRaisesRegex(ValueError,'proxy removal') if error=='residual' else self.assertRaises(OSError):
                        runner.teardown(cell,None)
                self.assertEqual(cmd.call_args_list[1].args,('docker','rm','-f','abc'))
                if error in ('rm','residual'):
                    with self.assertRaisesRegex(RuntimeError,'quarantine'):require_removed(cell)
                    save.assert_not_called()
                else:
                    require_removed(cell)
                    save.assert_called_once()

    def test_capture_escape(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d)
            (root/'audit').mkdir()
            (root/'audit/link').symlink_to('/dev/null')
            with self.assertRaisesRegex(ValueError,'control evidence bounds'):
                runner.preserve(root,{})

    def test_tls_bound_to_transfer(self):
        from cold_review import peer_record
        from hashlib import sha256
        url='https://pypi.org/simple/packaging/'
        row=dict(url=url,tls='TLSv1.3',addresses=['1.1.1.1'],selected='1.1.1.1',
                 cert_sha256=sha256(b'synthetic').hexdigest())
        peer_record(row,url)
        for change,reason in [
            (dict(url=url+'other'),'TLS evidence'),
            (dict(tls='TLSv1.0'),'TLS evidence'),
            (dict(cert_sha256='missing'),'TLS evidence'),
            (dict(selected='1.0.0.1'),'DNS evidence'),
            (dict(addresses=['1.1.1.1']*2),'DNS evidence'),
            (dict(addresses=['1.1.1.1','127.0.0.1']),'private peer')]:
            with self.subTest(change=change),self.assertRaisesRegex(ValueError,reason):
                peer_record(row|change,url)

    def test_preflight_never_pulls(self):
        with patch.object(runner,'cmd') as host,patch.object(runner,'run') as probe:
            runner.main(['--preflight'])
            with self.assertRaisesRegex(ValueError,'explicit engineering mode'):
                runner.main(['--production'])
            with patch.dict('os.environ',clear=True),self.assertRaisesRegex(ValueError,'engineering context'):
                runner.main(['--synthetic-cold'])
            host.assert_not_called()
            probe.assert_not_called()

    def test_parent_counters_required(self):
        clean=dict(oom=0,oom_kill=0,max=0)
        self.assertTrue(runner.quiet_parent(clean))
        self.assertFalse(runner.quiet_parent({}))
        for name in clean:
            for value in (1,False,-1,None):
                self.assertFalse(runner.quiet_parent(clean|{name:value}))
            self.assertFalse(runner.quiet_parent({k:0 for k in clean if k!=name}))

    def test_capture_rejects_run_mix_before_transfer(self):
        with patch.dict('os.environ',GITHUB_SHA='a'*40,GITHUB_RUN_ID='123',GITHUB_RUN_ATTEMPT='1'):
            cell=runner.plan('3.11')
            for key,value in [('run_id','12'),('commit','b'*40),('attempt','2'),
                              ('image',runner.IMAGES['3.12']),('fingerprint','x')]:
                with self.subTest(key=key),self.assertRaisesRegex(ValueError,'capture origin'):
                    runner.review_capture(cell|{key:value})
            cell['records']=[dict(cell['cold_manifest']['bindings'][0],run_id='456')]
            with self.assertRaisesRegex(ValueError,'stage origin'):
                runner.review_capture(cell)
