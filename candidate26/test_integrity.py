import unittest
from review import classify, check_endpoint, bind
from test_diagnose import cell

class Integrity(unittest.TestCase):
    def test_tool_error_dominates(self):
        r=cell(category='package_failure')
        r['evidence_manifest'].update(measurement_tool_error=True,network_denied_events=[])
        self.assertEqual(classify(r,[])['measurement_validity'],'invalid')

    def test_network_loss_and_misbinding(self):
        r=cell()
        r.update(target_id='t',python_version='3.11')
        ev=r['evidence_manifest']
        ev['network_denied_events']=['event_id='+'a'*32]
        ev['stage_logs']['dependency_resolution']['execution_id']='id'
        event=dict(event_id='a'*32,action='network_denied',stage='dependency_resolution',
                   target_id='t',python_version='3.11',execution_id='id')
        bind(r,[event])
        for events in [[],[dict(event,execution_id='other')],[dict(event,target_id='z')]]:
            self.assertIn('audit_integrity_error',classify(r,events)['failure_causes'])

    def test_endpoint(self):
        r=cell(stage='import_smoke_test',category='package_failure')
        r['stage_status']={'build_and_installation':'passed'}
        check_endpoint(r,'success')
        with self.assertRaisesRegex(ValueError,'post-install mapping'):check_endpoint(r,'failed')
