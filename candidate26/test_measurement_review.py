import unittest
from unittest.mock import patch
from test_outcome_guard import fixture
from measurement_review import combine, STAGES


def case(category=None):
    result = fixture(category)
    common = dict(image='img@b',run_id='r',attempt='1',fingerprint='f',synthetic=True,commit='c')
    ev = result['evidence_manifest']
    ev['measurement_tool_error_reasons'] = ['report missing'] if ev['measurement_tool_error'] else []
    rows=[]
    for name,log in ev['stage_logs'].items():
        status='not_applicable'
        if name==STAGES[4]:
            status='missing' if ev['measurement_tool_error'] else 'ok'
        log.update(stdout='',stderr='',report_parse_status=status,audit_status='not_applicable')
        rows.append(dict(common,stage=name,execution_id=log['execution_id'],target_id='synthetic',
                         python_version='3.11',stdout='',stderr='',
                         state=dict(ExitCode=log['exit_code'],OOMKilled=False)))
    return dict(common,key=['synthetic','3.11','linux/amd64'],cleanup=True,records=rows),result


class JointReview(unittest.TestCase):
    def check(self,c,r,proxy=False):
        def host(row,cleanup):
            bad = row.get('monitor_error')
            return dict(measurement_validity='invalid' if bad else 'INCONCLUSIVE',
                        signals=['monitor_error','ENOSPC'] if bad else ['leaf_terminal_unproven'])
        with patch('measurement_review.review_stage',side_effect=host):
            return combine(c,r,'a'*64,proxy=proxy)

    def test_early_monitor_error_and_late_import(self):
        c,r=case('package_failure')
        self.assertEqual(self.check(c,r)['measurement_validity'],'INCONCLUSIVE')
        c['records'][1]['monitor_error']=True
        d=self.check(c,r)
        self.assertEqual((d['build'],d['install'],d['import_smoke_test']),('success','success','failed'))
        self.assertEqual(d['original_category'],'package_failure')
        self.assertEqual(d['measurement_validity'],'invalid')
        self.assertIn('ENOSPC',d['diagnostic_signals'])
        self.assertIsNone(d['statistical_endpoint'])

    def test_lost_report(self):
        c,r=case('measurement_tool_error')
        self.assertEqual(self.check(c,r)['issues'],['measurement_tool_error','report_integrity'])
        r['evidence_manifest']['measurement_tool_error_reasons']=[]
        with self.assertRaisesRegex(ValueError,'tool reason'):
            self.check(c,r)

    def test_proxy_and_report(self):
        c,r=case()
        self.assertEqual(self.check(c,r,True)['issues'],['audit_integrity'])
        r['evidence_manifest']['stage_logs'][STAGES[4]]['report_parse_status']='missing'
        r['evidence_manifest']['network_denied_events']=[{}]
        self.assertEqual(self.check(c,r)['issues'],['report_integrity','unexpected_proxy_denial'])

    def test_cross_binding(self):
        for k,v in [('attempt','2'),('commit','other'),('run_id','x'),('image','img@c'),
                    ('fingerprint','x'),('execution_id','y'),('stdout','x'),('target_id','x'),
                    ('state',dict(ExitCode=False,OOMKilled=False)),('state',dict(ExitCode=0,OOMKilled=0))]:
            with self.subTest(field=k):
                c,r=case()
                c['records'][0][k]=v
                with self.assertRaisesRegex(ValueError,'host log binding'):
                    self.check(c,r)

    def test_exit_without_oom(self):
        c,r=case('package_failure')
        for code in (137,247):
            c['records'][-1]['state']['ExitCode']=code
            r['evidence_manifest']['stage_logs'][STAGES[7]]['exit_code']=code
            signals=self.check(c,r)['diagnostic_signals']
            self.assertIn('termination_without_oom_proof',signals)
            self.assertNotIn('runtime_confirmed_oom',signals)
        c['records'][-1]['state']['OOMKilled']=True
        self.assertIn('runtime_confirmed_oom',self.check(c,r)['diagnostic_signals'])

    def test_stage_evidence(self):
        c,r=case('package_failure')
        message="Getting requirements to build wheel: finished with status 'done'"
        c['records'][4]['stdout']=r['evidence_manifest']['stage_logs'][STAGES[4]]['stdout']=message
        row=c['records'][7]
        row['stderr']=r['evidence_manifest']['stage_logs'][STAGES[7]]['stderr']='NameResolutionError'
        result=self.check(c,r)
        self.assertEqual(result['stages'][4]['diagnostic']['hook_evidence'],'context_only')
        self.assertEqual(result['stages'][4]['diagnostic']['failure_causes'],[])
        self.assertEqual(result['stages'][7]['execution_id'],row['execution_id'])
        self.assertEqual(result['diagnosis']['failure_causes'],['dns_error_observed'])
        self.assertEqual(result['diagnosis']['rule_version'],'0.2.26-rc6-hook-v2')
        self.assertIsNone(result['statistical_endpoint'])

    def test_earlier_disk_and_later_import(self):
        c,r=case('package_failure')
        c['records'][4]['stderr']=r['evidence_manifest']['stage_logs'][STAGES[4]]['stderr']="ENOSPC: '/tmp/dep'"
        result=self.check(c,r)
        self.assertEqual(result['failure_stage'],STAGES[7])
        self.assertIn('ENOSPC',result['diagnostic_signals'])
        self.assertEqual(result['stages'][4]['diagnostic']['enospc_paths'],['/tmp/dep'])
        self.assertNotIn('ENOSPC',result['diagnosis']['failure_causes'])
        self.assertEqual(result['measurement_validity'],'invalid')
        self.assertIsNone(result['statistical_endpoint'])

    def test_hidden_host_failures(self):
        for category in ('unknown','infrastructure_error','cache_incomplete','resource_limit','measurement_tool_error'):
            c,r=case()
            c['records'][4]['failure_category']=category
            with self.subTest(category=category),self.assertRaisesRegex(ValueError,'host category conflict'):
                self.check(c,r)
        for flag in ('measurement_tool_error','audit_integrity_error'):
            c,r=case()
            c['records'][4][flag]=True
            with self.subTest(flag=flag):
                review=self.check(c,r)
                self.assertEqual(review['measurement_validity'],'invalid')
                self.assertIsNone(review['statistical_endpoint'])
