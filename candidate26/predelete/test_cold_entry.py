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
