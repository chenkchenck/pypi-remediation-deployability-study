import json, subprocess, sys, tempfile, unittest
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
class ExportTests(unittest.TestCase):
 def test_exporter_maps_pipeline_result_and_preserves_failure_stage(self):
  stages={k:"passed" for k in ("metadata_verification","artifact_acquisition","artifact_integrity_verification","compatibility_inspection","dependency_resolution","dependency_acquisition","build_and_installation","import_smoke_test","evidence_archival")}
  rec={"target_id":"t1","canonical_name":"demo","canonical_version":"1.0","design_weight":1,"python_version":"3.12","image_digest":"sha256:"+"a"*64,"sandbox_backend":"mock_sandbox","stage_status":stages,"overall_status":"installed_verified","dependency_manifest":[],"evidence_manifest":{"dynamic_build_dependencies_status":"not_independently_captured"}}
  with tempfile.TemporaryDirectory() as td:
   td=Path(td); src=td/"r.jsonl"; out=td/"r.csv"; src.write_text(json.dumps(rec)+"\n")
   p=subprocess.run([sys.executable,str(ROOT/"scripts/export_stage2_results.py"),"--results-jsonl",str(src),"--output-csv",str(out)],capture_output=True,text=True)
   self.assertEqual(p.returncode,0,p.stderr)
   import csv
   with out.open(encoding="utf-8-sig", newline="") as f:
    row=next(csv.DictReader(f))
   self.assertEqual(row["install"],"success"); self.assertEqual(row["build"],"success")
   self.assertEqual(row["dynamic_build_dependencies_status"],"not_independently_captured")
 def test_exporter_selects_latest_attempt_and_preserves_attempt_count(self):
  stages={k:"passed" for k in ("metadata_verification","artifact_acquisition","artifact_integrity_verification","compatibility_inspection","dependency_resolution","dependency_acquisition","build_and_installation","import_smoke_test","evidence_archival")}
  base={"target_id":"t2","canonical_name":"demo","canonical_version":"1.0","design_weight":1,"python_version":"3.12","image_digest":"sha256:"+"a"*64,"sandbox_backend":"mock_sandbox","stage_status":stages,"dependency_manifest":[],"evidence_manifest":{}}
  failed={**base,"overall_status":"failed","failure_category":"infrastructure_error","failure_stage":"metadata_verification"}
  passed={**base,"overall_status":"installed_verified","failure_category":None,"failure_stage":None}
  with tempfile.TemporaryDirectory() as td:
   td=Path(td); src=td/"r.jsonl"; out=td/"r.csv"; src.write_text(json.dumps(failed)+"\n"+json.dumps(passed)+"\n")
   p=subprocess.run([sys.executable,str(ROOT/"scripts/export_stage2_results.py"),"--results-jsonl",str(src),"--output-csv",str(out)],capture_output=True,text=True)
   self.assertEqual(p.returncode,0,p.stderr)
   import csv
   with out.open(encoding="utf-8-sig",newline="") as f: row=next(csv.DictReader(f))
   self.assertEqual(row["attempt_count"],"2"); self.assertEqual(row["install"],"success")
 def test_exporter_rejects_incomplete_stage_schema(self):
  rec={"target_id":"t1","python_version":"3.12","overall_status":"failed","stage_status":{}}
  with tempfile.TemporaryDirectory() as td:
   td=Path(td); src=td/"r.jsonl"; out=td/"r.csv"; src.write_text(json.dumps(rec)+"\n")
   p=subprocess.run([sys.executable,str(ROOT/"scripts/export_stage2_results.py"),"--results-jsonl",str(src),"--output-csv",str(out)],capture_output=True,text=True)
   self.assertNotEqual(p.returncode,0)
if __name__=="__main__": unittest.main()
