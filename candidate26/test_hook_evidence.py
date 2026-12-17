import unittest
from diagnose import diagnose
from test_diagnose import cell
from review import classify

class HookEvidence(unittest.TestCase):
    def test_progress_is_not_a_failure(self):
        for line in ('Getting requirements to build wheel: started',
                     "Getting requirements to build wheel: finished with status 'done'",
                     'File "backend.py", line 40, in prepare_metadata_for_build_wheel',
                     'easy_install.get_script_args', 'Failed to build wheels for some packages'):
            with self.subTest(line=line):
                d=diagnose(cell(line+'\nResolutionImpossible'))
                self.assertNotIn('build_hook_failure_evidence',d['failure_causes'])
                self.assertEqual(d['measurement_validity'],'review')
    def test_exit_zero(self):
        r=cell('Getting requirements to build wheel: started',category=None,exit_code=0)
        self.assertEqual(diagnose(r)['failure_causes'],[])
    def test_explicit_negative(self):
        for line in ('× Getting requirements to build wheel did not run successfully.',
                     "Getting requirements to build wheel: finished with status 'error'",
                     'error: metadata-generation-failed',
                     'Preparing metadata (pyproject.toml) did not run successfully.',
                     "Failed to build 'x' when getting requirements to build wheel"):
            with self.subTest(line=line):
                r=cell(line+'\nENOSPC',category='timeout')
                r['evidence_manifest']['measurement_tool_error']=True
                d=classify(r,[])
                self.assertTrue({'timeout','ENOSPC','measurement_tool_error','build_hook_failure_evidence'}
                                <=set(d['failure_causes']))
                self.assertEqual(d['original_category'],'timeout')
                self.assertEqual(d['measurement_validity'],'invalid')
    def test_independent_streams(self):
        r=cell('Getting requirements to build wheel')
        r['evidence_manifest']['stage_logs']['dependency_resolution']['stdout']='did not run successfully'
        self.assertNotIn('build_hook_failure_evidence',diagnose(r)['failure_causes'])

    def test_backend_import_and_disk(self):
        msg="pip._vendor.pyproject_hooks._impl.BackendUnavailable: Cannot import 'example'"
        d=classify(cell(msg+'\nENOSPC'),[])
        self.assertEqual(d['failure_causes'],['ENOSPC','build_backend_unavailable'])
        self.assertEqual(d['measurement_validity'],'invalid')
        self.assertEqual(d['original_category'],'unknown')

    def test_non_hook_build_messages(self):
        msg="ERROR: Failed to build 'example' when installing build dependencies"
        r=cell("Getting requirements to build wheel: finished with status 'done'\n"+msg+
               "\n× Failed to build installable wheels for some pyproject.toml based projects")
        self.assertEqual(diagnose(r)['failure_causes'],
                         ['wheel_build_failure_message','build_dependency_failure_message'])
