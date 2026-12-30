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
