import csv
from io import StringIO
import unittest
import outcome_guard as g


def fixture(category=None):
    stage={'package_failure':7,'measurement_tool_error':4,'infrastructure_error':5,
           'dependency_resolution_failure':4,None:9}[category]
    tool=category=='measurement_tool_error'
    status={s:'passed' if i<stage or i==8 else 'failed' if i==stage else 'not_applicable'
            for i,s in enumerate(g.STAGES)}
    logs={s:dict(execution_id=str(i),exit_code=int(i==stage and not tool),measurement_tool_error=tool and i==stage)
          for i,s in enumerate(g.STAGES[:stage+1])}
    return dict(os='linux',architecture='amd64',target_id='synthetic',canonical_name='synthetic',canonical_version='1',design_weight=1.0,
                sampling_cell='',size_tier='',python_version='3.11',artifact_filename='f.whl',artifact_sha256='a',
                image_digest='b',sandbox_backend='ephemeral_vm_docker',start_time='t1',end_time='t2',
                dependency_manifest=[],stage_status=status,overall_status='failed' if category else 'installed_verified',
                failure_category=category,failure_stage=g.STAGES[stage] if category else None,
                failure_rationale='failure' if category else None,
                evidence_manifest=dict(stage_logs=logs,measurement_tool_error=tool,network_denied_events=[],
                                       dynamic_build_dependencies_status='not_independently_captured'))


class Guard(unittest.TestCase):
    def setUp(self):
        self.row=fixture()
        self.source=g.encode(self.row)+b'\n'
        self.expected={('synthetic','3.11',g.PLATFORM):self.row}

    def test_raw_platform(self):
        for field,value in [('os','windows'),('architecture','arm64'),
                            ('platform_profile','other'),('sandbox_backend','native'),
                            ('os',None),('architecture',None),('sandbox_backend',None)]:
            r=dict(self.row)
            if value is None:
                del r[field]
            else:
                r[field]=value
            with self.subTest(field=field,value=value):
                with self.assertRaisesRegex(ValueError,'platform binding'):
                    g.preflight(g.encode(r)+b'\n',{next(iter(self.expected)):r})
                with self.assertRaisesRegex(ValueError,'platform binding'):
                    g.projection(r,'digest')

    def test_endpoints(self):
        for category,want in [(None,('success','success','success')),
                              ('package_failure',('success','failed','failed')),
                              ('dependency_resolution_failure',('failed','not_applicable','failed')),
                              ('measurement_tool_error',('not_started','not_applicable','not_started')),
                              ('infrastructure_error',('not_started','not_applicable','not_started'))]:
            p=g.projection(fixture(category),'digest')
            self.assertEqual((p['install'],p['import_smoke_test'],p['end_to_end_verified']),want)

    def test_preflight(self):
        g.preflight(self.source,self.expected)
        for b,reason in [(b'','unterminated'),(self.source+b'{','unterminated'),(self.source*2,'duplicate key'),
                         (self.source+b'\n','blank record'),(b'{"x":1,"x":2}\n','duplicate JSON'),
                         (self.source.replace(b'3.11',b'3.12'),'unexpected key'),
                         (self.source.replace(b'1.0',b'7.0'),'host record mismatch')]:
            with self.subTest(reason=reason),self.assertRaisesRegex(ValueError,reason):
                g.preflight(b,self.expected)

    def test_every_column(self):
        item=g.projection(self.row,g.sha(self.source))
        def check(row):
            stream=StringIO()
            w=csv.DictWriter(stream,fieldnames=list(item))
            w.writeheader()
            w.writerow(row)
            return g.review(self.source,stream.getvalue().encode(),self.expected)
        self.assertFalse(check(item)['production_eligible'])
        for k in item:
            with self.subTest(column=k),self.assertRaisesRegex(ValueError,'CSV keys|CSV mismatch'):
                check(dict(item,**{k:'changed'}))

    def test_tool_hidden(self):
        item=fixture('measurement_tool_error')
        item['failure_category']='dependency_resolution_failure'
        with self.assertRaisesRegex(ValueError,'tool integrity'):g.projection(item,'sha')
