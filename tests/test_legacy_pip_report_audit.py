import json, subprocess, sys, tempfile, unittest
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
class LegacyPipReportAuditTests(unittest.TestCase):
    def test_recovers_mixed_stdout_report_and_verifies_direct_artifact(self):
        report={"version":"1","install":[
            {"metadata":{"name":"Demo_Pkg","version":"1.0"},"download_info":{"url":"file:///mnt/cache/demo_pkg-1.0.tar.gz"}},
            {"metadata":{"name":"dep","version":"2.0"},"download_info":{"url":"https://files.pythonhosted.org/dep-2.0.whl"}},
        ]}
        rec={"target_id":"t1","canonical_name":"demo-pkg","canonical_version":"1.0","artifact_filename":"demo_pkg-1.0.tar.gz","python_version":"3.12","failure_stage":"dependency_resolution","evidence_manifest":{"stage_logs":{"dependency_resolution":{"exit_code":65,"stdout":"pip progress\n"+json.dumps(report)+"\nWould install demo-pkg-1.0","stderr":"Could not parse pip dependency-resolution report: JSONDecodeError"}}}}
        with tempfile.TemporaryDirectory() as td:
            td=Path(td); src=td/"r.jsonl"; out=td/"audit.csv"; src.write_text(json.dumps(rec)+"\n")
            p=subprocess.run([sys.executable,str(ROOT/"scripts/audit_legacy_pip_reports.py"),"--results-jsonl",str(src),"--output-csv",str(out)],capture_output=True,text=True)
            self.assertEqual(p.returncode,0,p.stderr)
            import csv
            with out.open(encoding="utf-8-sig",newline="") as f: row=next(csv.DictReader(f))
            self.assertEqual(row["report_status"],"recovered_target_identity_verified")
            self.assertEqual(row["resolved_runtime_dependency_count"],"1")
            self.assertEqual(row["pip_process_exit_code_inferred"],"0_by_legacy_runner_control_flow")
if __name__=='__main__': unittest.main()
