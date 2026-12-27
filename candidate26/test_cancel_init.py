"""Local initialization failures only. No container, mount or remote access."""
import json,os,signal,sys,tempfile,unittest
from pathlib import Path
from unittest.mock import patch
from contextlib import ExitStack


class Init(unittest.TestCase):
    def setUp(self):
        stack=ExitStack()
        self.addCleanup(stack.close)
        temp=stack.enter_context(tempfile.TemporaryDirectory())
        stack.enter_context(patch.dict(os.environ,RUNNER_TEMP=temp,GITHUB_RUN_ID='71',
            GITHUB_RUN_ATTEMPT='1',GITHUB_JOB='interrupt',GITHUB_SHA='a'*40))
        import cancel_admitted as c
        self.c=c
        self.folder=Path(temp)/'interruption'
        stack.enter_context(patch.object(c,'DEST',self.folder))
        stack.enter_context(patch.object(c,'cmd'))
        self.execute=stack.enter_context(patch.object(c,'execute'))
        stack.enter_context(patch.object(signal,'signal'))
        with patch.object(sys,'argv',['test','prepare']):
            c.main()
        stack.enter_context(patch.object(sys,'argv',['test','execute']))
        self.active=Path(temp)/'stage2-volumes/active.json'

    def test_init_failure_preserved(self):
        with (patch('runtime26.cmd',return_value='systemd 2 6.14'),
              patch('scope26.hierarchy',return_value='1 2 0:24 / /sys/fs/cgroup rw - cgroup2 cgroup rw'),
              patch('cell26.tempfile.mkdtemp',side_effect=OSError(28,'no space'))):
            with self.assertRaisesRegex(OSError,'no space'):
                self.c.main()
        self.execute.assert_not_called()
        after=json.loads((self.folder/'after.json').read_bytes())
        self.assertIn('no space',after['interruption_error'])
        self.assertIsNone(after['volume_absent'])
        self.assertIsNone(after['mount_absent'])
        self.assertIsNone(after['residual_scopes'])
        self.assertFalse(after['accepted'] or after['complete'])
        self.assertEqual(after['volume_guard']['status'],'incomplete')
        self.assertTrue(self.active.exists())

    def test_probes_independent(self):
        rec=dict(parent='synthetic.slice',quarantine=str(self.folder))
        with patch.object(Path,'lstat',side_effect=PermissionError('not readable')):
            self.c.probe_cleanup(rec,self.folder,self.folder)
        self.assertEqual(set(rec['probe_errors']),{'volume_absent','mount_absent','residual_scopes'})
        for field in rec['probe_errors']:
            self.assertIsNone(rec[field])

    def test_scope_states(self):
        (self.folder/'cgroup.controllers').touch()
        rec=dict(parent='synthetic.slice')
        self.c.probe_cleanup(rec,None,self.folder)
        self.assertIs(rec['parent_absent'],True)
        self.assertEqual(rec['residual_scopes'],[])
        rec=dict(parent='synthetic.slice')
        parent=self.folder/rec['parent']
        parent.mkdir()
        (parent/'child.scope').mkdir()
        self.c.probe_cleanup(rec,None,self.folder)
        self.assertNotIn('parent_absent',rec)
        self.assertEqual(rec['residual_scopes'],['child.scope'])

    def test_preexisting_marker(self):
        self.active.parent.mkdir(mode=0o700)
        self.active.write_bytes(b'earlier-incomplete')
        with self.assertRaisesRegex(RuntimeError,'prior volume'):
            self.c.main()
        self.assertEqual(self.active.read_bytes(),b'earlier-incomplete')
        after=json.loads((self.folder/'after.json').read_bytes())
        self.assertIn('prior volume',after['interruption_error'])
        self.assertIsNone(after['volume_absent'])
        self.assertIsNone(after['mount_absent'])
        self.assertIsNone(after['residual_scopes'])
        self.execute.assert_not_called()
