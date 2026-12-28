from copy import deepcopy
import unittest
from stage_review import review_stage
import test_stage_review


class Second(unittest.TestCase):
    def setUp(self):
        fixture=test_stage_review.Review()
        fixture.setUp()
        self.r=fixture.r
        self.w=self.r['reap_watch']
        ident={key:self.r[key] for key in ('leaf_inode','execution_id','container')}
        self.r['reap_peak']=dict(ident,status='unavailable',errno=19,started=7.6,finished=7.7)
        self.w.update(status='empty_at_reap',woke=6,mask=16,
                      raw=dict(before='populated 0',tasks='0',memory='oom 0\noom_kill 0',
                               pids='max 0',remaining='0',after='populated 0'))

    def test_empty_not_production(self):
        d=review_stage(self.r,True)
        self.assertEqual(d['measurement_validity'],'INCONCLUSIVE')
        self.assertIsNone(d['installation_endpoint'])
        self.assertIsNone(d['import_endpoint'])

    def test_missing(self):
        for key in ('exit_barrier','reap_watch','reap_peak'):
            row=dict(self.r)
            del row[key]
            self.assertIn('evidence_invalid',review_stage(row,True)['signals'])

    def test_conflicts(self):
        for k,v in [('mask',1),('pid',1),('armed',5),('finished',3),('production_eligible',True),
                    ('status','still_accounted'),('inodes',{}),('container','other')]:
            bad=dict(self.r,reap_watch=dict(self.w,**{k:v}))
            self.assertIn('evidence_invalid',review_stage(bad,True)['signals'],k)
        for k,v in [('tasks','1'),('memory','oom 1\noom_kill 1'),('pids','max 1'),
                    ('after','populated 1'),('remaining','00')]:
            bad=deepcopy(self.r)
            bad['reap_watch']['raw'][k]=v
            self.assertIn('evidence_invalid',review_stage(bad,True)['signals'],k)

    def test_second_only_pid(self):
        self.r['parent_delta']['max']=1
        self.r['parent_end']['counters']['pids.events']='max 1'
        self.w['raw']['pids']='max 1'
        d=review_stage(self.r,True)
        self.assertEqual(d['event_floor']['counters']['max']['first_positive'],'reap')
        self.assertEqual(d['measurement_validity'],'invalid')
        self.assertIn('late_observed_max',d['signals'])
        self.assertNotIn('evidence_invalid',d['signals'])

    def test_partial_oom(self):
        del self.r['reap_peak']  # Counter read failed before the peak read was attempted.
        self.r['parent_delta'].update(oom=1,oom_kill=1)
        self.r['parent_end']['counters']['memory.events']='oom 1\noom_kill 1'
        self.w.update(status='unavailable',failed_at=self.w.pop('finished'),errno=19,error='gone',
                      raw=dict(before='populated 0',tasks='0',memory='oom 1\noom_kill 1'))
        d=review_stage(self.r,True)
        self.assertEqual(d['measurement_validity'],'invalid')
        self.assertIn('late_observed_oom_kill',d['signals'])
        self.assertNotIn('evidence_invalid',d['signals'])
        del self.w['raw']['tasks']
        self.assertIn('evidence_invalid',review_stage(self.r,True)['signals'])

    def test_partial_late_rollback(self):
        del self.r['reap_peak']
        self.r['parent_delta']['oom']=1
        self.r['parent_end']['counters']['memory.events']='oom 1\noom_kill 0'
        self.r['samples'][0]['metrics']['memory.events']='oom 1\noom_kill 0'
        self.w.update(status='unavailable',failed_at=self.w.pop('finished'),errno=19,error='gone',
                      raw=dict(before='populated 0',tasks='0',memory='oom 0\noom_kill 0'))
        from exit_evidence import observations
        with self.assertRaisesRegex(ValueError,'reap counter rollback'):
            observations(self.r)
        self.w['woke']=3.95
        self.assertEqual(observations(self.r)['counters']['oom']['observed_minimum'],1)

    def test_post_reap_pid_rollback(self):
        from exit_evidence import compare_reap
        self.r['leaf_watch'].update(woke=7.8,failed_at=8,early={'pids.events':'max 0'})
        second={'pids.events':{'max':1}}
        with self.assertRaisesRegex(ValueError,'reap counter rollback'):
            compare_reap(self.r,second)
        self.r['leaf_watch']['early']['pids.events']='max 1'
        compare_reap(self.r,second)
