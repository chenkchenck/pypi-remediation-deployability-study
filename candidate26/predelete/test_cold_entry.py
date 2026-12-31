"""No external daemon. Exercise host admission, lifecycle and supervisor ordering."""
import signal,sys,unittest
from pathlib import Path
from unittest.mock import Mock,patch
sys.path.append(str(Path(__file__).resolve().parents[1]))
import trial,cold_source,closed
from ancestry import expected_cases
from cold_schedule import ORDER


class Entry(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.blobs=cold_source.build()

    def test_scope(self):
        cmd=Mock()
        cases=trial.cold_inputs('--cold-nine',cmd,self.blobs)
        self.assertEqual(tuple(ORDER),cases)
        self.assertEqual(tuple(k for k in cases if k!='offline_byte_probe'),expected_cases('--closed-nine'))
        self.assertEqual(cases[6],'offline_byte_probe')
        for mode,endpoint,blobs,why in [
            ('--closed-nine',cmd,self.blobs,'unexpected cold inputs'),
            ('--cold-nine',None,self.blobs,'missing isolated upstream'),
            ('--cold-nine',lambda:None,self.blobs,'missing isolated upstream'),
            ('--cold-nine',trial.cmd,self.blobs,'missing isolated upstream'),
            ('--cold-nine',cmd,dict(self.blobs,**{'cold_sidecar.py':b''}),'cold source drift')]:
            with self.subTest(why=why),self.assertRaisesRegex(ValueError,why):
                trial.cold_inputs(mode,endpoint,blobs)
        cmd.assert_not_called()

    def test_supervisor(self):
        cmd=Mock()
        old=signal.getsignal(signal.SIGTERM)
        def check(base,disk,exercise,mode):
            self.assertEqual(mode,'--cold-nine')
            self.assertIs(exercise.func,trial.exercise)
            self.assertIs(exercise.keywords['upstream'],cmd)
            self.assertEqual(exercise.keywords['blobs'],self.blobs)
            signal.getsignal(signal.SIGTERM)(None,None)
        with patch.object(sys,'argv',['trial','image','disk','--cold-nine']), \
             patch.object(trial,'save'),patch.object(trial.sp,'run'), \
             patch.object(trial,'supervise',side_effect=check) as supervisor, \
             patch.object(closed,'boundary',return_value={}) as boundary:
            with self.assertRaisesRegex(TimeoutError,'bounded cold trial'):
                trial.supervise_cold(cmd,self.blobs)
            self.assertIs(signal.getsignal(signal.SIGTERM),old)
            boundary.side_effect=ValueError('namespace')
            with self.assertRaisesRegex(ValueError,'namespace'):
                trial.supervise_cold(cmd,self.blobs)
            self.assertEqual(supervisor.call_count,1)
            self.assertIs(signal.getsignal(signal.SIGTERM),old)
            with self.assertRaisesRegex(ValueError,'missing isolated upstream'):
                trial.exercise([],None,None,None)
        cmd.assert_not_called()

class ObserverPath(unittest.TestCase):
    def test_explicit_cold_stack_and_abort(self):
        import os
        with patch.dict(os.environ,S2_COLD_LATE='1',S2_DELAY_UNMOUNT='',S2_LATE=''),patch.object(sys,'argv',['trial','image','disk','--cold-nine']),patch.object(trial,'save'),patch.object(trial.sp,'run'),patch.object(closed,'boundary',return_value={}):
            blobs=cold_source.build()
            for fail in [False,True]:
                upstream=Mock()
                owners=[]
                def supervisor(base,disk,run,mode):
                    self.assertEqual(mode,'--cold-nine')
                    self.assertIs(run.keywords['upstream'],upstream)
                    self.assertIs(run.keywords['readers'],trial._cold_observers.get())
                    owners.append(run.keywords['readers'])
                    if fail:raise RuntimeError('failed')
                with patch.object(trial,'supervise',side_effect=supervisor),patch.object(trial,'release_layers') as release:
                    if fail:
                        with self.assertRaisesRegex(RuntimeError,'failed'):trial.supervise_cold(upstream,blobs)
                    else:trial.supervise_cold(upstream,blobs)
                    self.assertEqual(release.called,not fail)
                    self.assertEqual(hasattr(owners[0],'cell_released_ns'),not fail)
                    self.assertIsNone(trial._cold_observers.get())
            with patch.dict(os.environ,S2_DELAY_UNMOUNT='55'),self.assertRaisesRegex(ValueError,'mixed fixture'):
                trial.supervise_cold(upstream,blobs)

    def test_reconstruct_schedule(self):
        import os,copy
        from cold_schedule import Schedule,CONFIG,replay_commands
        from test_cold_schedule import setup
        for v in CONFIG:
            with patch.dict(os.environ,FIXTURE_PYTHON=v,GITHUB_RUN_ID='12',GITHUB_SHA='a'*40,GITHUB_RUN_ATTEMPT='1'):
                volume,image=setup(v)
                plan=Schedule(volume,image)
                identity={k:plan.head[k] for k in ('python_version','image','commit','run_id','attempt')}
                volume['records']=[dict(stage=k,execution_id=plan.ids[k]) for k in ORDER]
                self.assertEqual(replay_commands(volume,identity),{k:plan.argv[k][1:] for k in ORDER})
                for k in range(len(ORDER)):
                    bad=copy.deepcopy(volume)
                    bad['records'][k]['execution_id']='0'*32
                    with self.assertRaisesRegex(ValueError,'archived schedule'):replay_commands(bad,identity)
                with self.assertRaisesRegex(ValueError,'archived schedule'):replay_commands(volume,dict(identity,run_id='13'))
                with self.assertRaisesRegex(ValueError,'schedule identity'):replay_commands(volume,dict(identity,attempt='2'))
