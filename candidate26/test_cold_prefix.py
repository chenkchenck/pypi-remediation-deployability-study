import unittest,tempfile
from pathlib import Path
from unittest.mock import patch
import cold_prefix as prefix
from rehearsal import IMAGES
import cold_target


class ColdPrefix(unittest.TestCase):
    def test_frozen_commands(self):
        for version,image in IMAGES.items():
            commands=prefix.commands(version)
            self.assertEqual(list(commands),prefix.PREFIX)
            for cmd in commands.values():
                self.assertEqual(cmd[:2],[image,'python'])
                self.assertIn(cold_target.NAME,str(cmd))
            self.assertIn(cold_target.identity()['artifact_sha256'],commands[prefix.PREFIX[2]][-1])
            self.assertIn('--dry-run',commands[prefix.PREFIX[3]])
            self.assertIn('--no-deps',commands[prefix.PREFIX[3]])

    def test_abort_keeps_child(self):
        cell=dict(key=['synthetic','3.11','linux/amd64'],loop='7:1',commit='a'*40,
                  run_id='1',attempt='1',image=IMAGES['3.11'],fingerprint='fp',
                  records=[],synthetic=True,production_eligible=False)
        with tempfile.TemporaryDirectory() as d,patch('cell26.execute') as execute:
            root=Path(d)
            (root/'inputs').mkdir()
            (root/'offline').mkdir(mode=0o755)
            (root/'offline').chmod(0o755)
            (root/'offline'/'stale').touch()
            with self.assertRaisesRegex(ValueError,'prefix contamination'):prefix.run(cell,root)
            execute.assert_not_called()
            (root/'offline'/'stale').unlink()
            cold_target.prepare_input(root)
            execute.side_effect=RuntimeError('aborted')
            with self.assertRaisesRegex(RuntimeError,'aborted'):prefix.run(cell,root)
            self.assertEqual(len(cell['records']),1)
            self.assertEqual(execute.call_args.args[3],'none')
            with self.assertRaisesRegex(ValueError,'prefix coverage'):prefix.review(cell)

    def test_zero_exit_monitor_loss_stops_next_stage(self):
        import subprocess
        cell=dict(key=['synthetic','3.11','linux/amd64'],loop='7:1',commit='a'*40,
                  run_id='1',attempt='1',image=IMAGES['3.11'],fingerprint='fp',
                  records=[],synthetic=True,production_eligible=False)
        def lost(root,row,*args,**kwargs):
            row.update(state={'ExitCode':0},monitor_error='lost host')
            return subprocess.CompletedProcess([],0)
        with tempfile.TemporaryDirectory() as d,patch('cell26.execute',side_effect=lost) as execute:
            root=Path(d)
            (root/'inputs').mkdir()
            (root/'offline').mkdir()
            (root/'offline').chmod(0o755)
            cold_target.prepare_input(root)
            with self.assertRaisesRegex(ValueError,'cold host evidence'):
                prefix.run(cell,root)
            self.assertEqual(execute.call_count,1)
            self.assertEqual(cell['records'][0]['monitor_error'],'lost host')
            self.assertNotIn('cleanup',cell)
