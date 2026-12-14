import unittest
from diagnose import diagnose

def cell(stderr="", category="unknown", stage="dependency_resolution", exit_code=1, denied=False):
    return dict(failure_stage=stage, failure_category=category, evidence_manifest=dict(
        network_denied_events=["observed"] if denied else [],
        stage_logs={stage: dict(stderr=stderr, exit_code=exit_code)}))

class DiagnosticTests(unittest.TestCase):
    def test_hook_is_stage_specific(self):
        s="Failed to build 'example' when getting requirements to build wheel"
        self.assertIn("build_hook_failure_evidence",diagnose(cell(s))["failure_causes"])
        self.assertNotIn("build_hook_failure_evidence",diagnose(cell(s,stage="import_smoke_test"))["failure_causes"])
        self.assertEqual(diagnose(cell("ResolutionImpossible"))["failure_causes"],[])
    def test_compound_space_timeout(self):
        r=diagnose(cell("OSError: [Errno 28] No space left on device: '/tmp/deps/x'",category="timeout"))
        self.assertEqual(r["failure_causes"],["ENOSPC","timeout"])
        self.assertEqual(r["enospc_paths"],["/tmp/deps/x"])
        self.assertEqual(r["measurement_validity"],"review")
    def test_dns_not_proxy_denial(self):
        r=diagnose(cell("NameResolutionError: Failed to resolve",stage="import_smoke_test"))
        self.assertEqual(r["failure_causes"],["dns_error_observed"])
    def test_denial_does_not_establish_breach(self):
        r=diagnose(cell(denied=True))
        self.assertIn("structured_proxy_denial",r["failure_causes"])
        self.assertEqual(r["boundary_breach"],"not_established_by_denial")
    def test_exit_code_not_oom(self):
        for e in (137,247,-9):
            self.assertIn("termination_without_oom_proof",diagnose(cell(exit_code=e))["failure_causes"])
        self.assertIn("runtime_confirmed_oom",diagnose(cell(exit_code=137),oom_killed=True)["failure_causes"])
    def test_unknown_stays_unresolved(self):
        self.assertEqual(diagnose(cell())["measurement_validity"],"review")
        self.assertEqual(diagnose(cell())["original_category"],"unknown")
    def test_package_error_remains_unchanged(self):
        self.assertEqual(diagnose(cell(category="compatibility_failure"))["measurement_validity"],"unchanged")

class ScratchContractTests(unittest.TestCase):
    def test_admission(self):
        from resource_contract import ScratchEvidence,admit
        from dataclasses import replace
        ok=ScratchEvidence(1200,30,1100,25,True,True,True)
        admit(ok,1000,20)
        for change,reason in [
            (dict(free_bytes=1201),"impossible capacity"),
            (dict(quota_bytes=None),"unconfirmed quota"),
            (dict(quota_inodes=None),"unconfirmed quota"),
            (dict(free_inodes=19),"insufficient scratch capacity"),
            (dict(free_bytes=999),"insufficient scratch capacity"),
            (dict(isolated=False),"scratch boundary"),
            (dict(nodev=False),"scratch boundary"),
            (dict(nosuid=False),"scratch boundary")]:
            with self.subTest(change=change),self.assertRaisesRegex(ValueError,reason):
                admit(replace(ok,**change),1000,20)

if __name__=="__main__":
    unittest.main()
