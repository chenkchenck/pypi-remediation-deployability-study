import unittest
from unittest.mock import patch
import os,sys
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent))
import trial

class Scope(unittest.TestCase):
    def test_reader_outlives_teardown(self):
        for fail in [False,True]:
            order=[]
            def fake(*a,readers,**kw):
                readers.callback(order.append,'join')
                try:
                    order.append('observe')
                    if fail:raise RuntimeError('failed stage')
                    return 'done'
                finally:order.extend(['unmount','shutdown'])
            with patch.dict(os.environ,S2_LATE='1'),patch.object(sys,'argv',['a','b','c','--closed-nine']),patch.object(trial,'exercise_scoped',fake):
                if fail:
                    with self.assertRaisesRegex(RuntimeError,'failed stage'):trial.exercise(None,None,None,None)
                else:self.assertEqual(trial.exercise(None,None,None,None),'done')
            self.assertEqual(order,['observe','unmount','shutdown','join'])
    def test_scope(self):
        with patch.dict(os.environ,S2_LATE='1'),patch.object(sys,'argv',['a','b','c','--cold-nine']):
            with self.assertRaisesRegex(ValueError,'late mode'):trial.exercise(None,None,None,None)
    def test_release_requires_clean_shutdown_and_live_observer(self):
        for failure in ('manager','release',None):
            order=[]
            def manager(base,disk,run,mode):
                run.keywords['readers'].callback(order.append,'closed')
                order.append('manager')
                if failure=='manager':raise RuntimeError(failure)
            def release(*args):
                order.append('release')
                if failure=='release':raise RuntimeError(failure)
            with patch.dict(os.environ,S2_LATE='1'),patch.object(sys,'argv',['a','b','c','--closed-nine']),patch.object(trial,'save'),patch.object(trial,'supervise',manager),patch.object(trial,'release_layers',release):
                if failure:
                    with self.assertRaisesRegex(RuntimeError,failure):trial.dispatch(None,'--closed-nine')
                else:trial.dispatch(None,'--closed-nine')
            self.assertEqual(order,['manager']+([] if failure=='manager' else ['release'])+['closed'])
