import unittest
import test_stage_review
from stage_review import review_stage
from event_bounds import unsigned


class Contract(unittest.TestCase):
    def make(self):
        fixture=test_stage_review.Review()
        fixture.setUp()
        fixture.late()
        return fixture.r

    def reject(self,row,reason):
        check=review_stage(row,True)
        self.assertEqual(check['measurement_validity'],'invalid')
        self.assertIn(reason,check['evidence_error'])

    def test_unsigned(self):
        self.assertEqual(unsigned(str(2**64-1)),2**64-1)
        for raw in ('00','０','+0','-0','0_0','1.0','',str(2**64),False):
            with self.subTest(value=raw),self.assertRaisesRegex(ValueError,'counter encoding'):
                unsigned(raw)

    def test_notification(self):
        for mask in (-33,3,34,True):
            row=self.make()
            row['leaf_watch']['mask']=mask
            self.reject(row,'poll')
        row=self.make()
        row['leaf_watch']['pending']=[dict(at=5.03,pids='０１')]
        self.reject(row,'counter encoding')
        for name in ('initial','empty_before'):
            row=self.make()
            row['leaf_watch'][name]+='\nfrozen 1'
            self.reject(row,'freeze state')

    def test_files(self):
        for event in ('oom 0','oom 0\noom_kill 0\nextra 0'):
            row=self.make()
            row['leaf_watch']['early']['memory.events']=event
            self.reject(row,'inventory drift')
        row=self.make()
        row['leaf_watch']['early']['memory.events']='oom 1\noom_kill 0'
        self.reject(row,'exceeds parent')

    def test_late_rollback(self):
        row=self.make()
        w=row['leaf_watch']
        w.update(drained=5.05,metrics={'memory.events':'oom 0\noom_kill 0','pids.events':'max 0'})
        self.reject(row,'rollback')
        w['metrics']['pids.events']='max 1'
        out=review_stage(row,True)
        self.assertIn('late_observed_max',out['signals'])
        self.assertEqual(out['measurement_validity'],'invalid')

    def test_parent_type(self):
        row=self.make()
        row['parent_delta']['max']=True
        self.reject(row,'counter conflict')
