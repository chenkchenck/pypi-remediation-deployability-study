import unittest
from pipeline_export import validate_export


class Export(unittest.TestCase):
    def setUp(self):
        self.cells={v:dict(target_id=v,pipeline=dict(image_digest=v)) for v in ('3.11','3.12','3.13')}
        self.rows=[dict(target_id=v,python_version=v,image_digest=v,source_jsonl_sha256='hash',
                        attempt_count='1',platform_profile='linux-x86_64-glibc-container',
                        measurement_tool_error='false',network_denied_count='0',install='success',
                        import_smoke_test='success',end_to_end_verified='success') for v in self.cells]

    def test_control(self):
        validate_export(self.rows,self.cells,'hash')

    def test_rejections(self):
        for field,bad in [('attempt_count','2'),('platform_profile','unknown'),('measurement_tool_error','true'),
                          ('install','failed'),('import_smoke_test','failed'),('network_denied_count','1'),
                          ('target_id','3.12'),('image_digest','3.13'),('source_jsonl_sha256','changed')]:
            with self.subTest(field=field),self.assertRaisesRegex(ValueError,'export'):
                validate_export([dict(self.rows[0],**{field:bad}),*self.rows[1:]],self.cells,'hash')

    def test_coverage(self):
        for rows in (self.rows[:2],[self.rows[0],*self.rows[:2]]):
            with self.assertRaisesRegex(ValueError,'coverage'):
                validate_export(rows,self.cells,'hash')

class HostReviews(unittest.TestCase):
    def test_recompute_before_export(self):
        from unittest.mock import patch
        from pipeline_export import verify_host_reviews
        reviews=[dict(measurement_validity='INCONCLUSIVE',execution_id=str(i)) for i in range(9)]
        cell=dict(records=[dict(r) for r in reviews],reviews=reviews,cleanup=True)
        with patch('stage_review.review_stage',side_effect=lambda r,cleanup:r):
            verify_host_reviews(cell)
            cell['records'][0]['execution_id']='changed'
            with self.assertRaisesRegex(ValueError,'stale host reviews'):verify_host_reviews(cell)
            cell['records'][0]['measurement_validity']='invalid'
            with self.assertRaisesRegex(ValueError,'invalid host evidence'):verify_host_reviews(cell)

class ResultBinding(unittest.TestCase):
    def test_closed_control(self):
        from pipeline_export import verify_stage_result
        log=dict(execution_id='a'*32,exit_code=0)
        row=dict(execution_id=log['execution_id'],state=dict(ExitCode=0),result=dict(log,denied=[]))
        verify_stage_result(row,log)
        for obj,key,value,reason in [
                (row['result'],'execution_id','b'*32,'execution binding'),
                (row['result'],'denied',None,'denial evidence'),
                (row['result'],'exit_code',137,'exit binding'),
                (row['state'],'ExitCode',False,'exit binding'),
                (log,'exit_code',0.0,'exit binding')]:
            original=obj[key]
            obj[key]=value
            with self.assertRaisesRegex(ValueError,reason):verify_stage_result(row,log)
            obj[key]=original
