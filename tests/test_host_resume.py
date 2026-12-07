import json, sys, tempfile, unittest
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT/'src'))
sys.path.insert(0, str(ROOT/'scripts'))
from run_stage2_host import _load_completed_cells, _preflight_failure_record
from stage2_framework.sandbox_runner import SandboxConfig
from stage2_framework.pipeline import STAGES

class HostResumeTests(unittest.TestCase):
    def test_truncated_final_jsonl_line_is_removed_and_valid_record_kept(self):
        with tempfile.TemporaryDirectory() as td:
            p=Path(td)/'results.jsonl'
            rec={"target_id":"t1","python_version":"3.12","overall_status":"installed_verified","stage_status":{s:"passed" for s in STAGES}}
            p.write_text(json.dumps(rec)+'\n'+ '{"partial":', encoding='utf-8')
            done=_load_completed_cells(p)
            self.assertEqual(done,{("t1","3.12")})
            self.assertEqual(p.read_text(encoding='utf-8'),json.dumps(rec)+'\n')

    def test_infrastructure_failure_is_not_marked_completed(self):
        with tempfile.TemporaryDirectory() as td:
            p=Path(td)/'results.jsonl'
            rec={"target_id":"t1","python_version":"3.12","overall_status":"failed","failure_category":"infrastructure_error","stage_status":{s:"not_started" for s in STAGES}}
            p.write_text(json.dumps(rec)+'\n',encoding='utf-8')
            self.assertEqual(_load_completed_cells(p),set())

    def test_measurement_tool_error_is_not_marked_completed_and_can_be_retried(self):
        with tempfile.TemporaryDirectory() as td:
            p=Path(td)/'results.jsonl'
            rec={"target_id":"t2","python_version":"3.12","overall_status":"failed","failure_category":"measurement_tool_error","stage_status":{s:"not_started" for s in STAGES}}
            p.write_text(json.dumps(rec)+'\n',encoding='utf-8')
            self.assertEqual(_load_completed_cells(p),set())

    def test_preflight_failure_is_a_complete_cell_record(self):
        cfg=SandboxConfig(backend='mock_sandbox',image_digest='sha256:'+'a'*64,python_version='3.12')
        target={"target_id":"t1","canonical_name":"demo","canonical_version":"1.0","design_weight":"2"}
        rec=_preflight_failure_record(target,'3.12',cfg,'artifact_acquisition','no compatible artifact','artifact_unavailable')
        self.assertEqual(rec['overall_status'],'failed')
        self.assertEqual(rec['stage_status']['artifact_acquisition'],'failed')
        self.assertEqual(rec['stage_status']['evidence_archival'],'passed')
        self.assertEqual(set(rec['stage_status']),set(STAGES))

if __name__=='__main__': unittest.main()
