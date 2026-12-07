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
 def test_exporter_maps_early_package_failure_to_install_failed(self):
  keys=("metadata_verification","artifact_acquisition","artifact_integrity_verification","compatibility_inspection","dependency_resolution","dependency_acquisition","build_and_installation","import_smoke_test","evidence_archival")
  stages={k:"not_applicable" for k in keys}; stages["metadata_verification"]="failed"; stages["evidence_archival"]="passed"
  rec={"target_id":"early-fail","canonical_name":"demo","canonical_version":"1.0","design_weight":1,"python_version":"3.12","image_digest":"sha256:"+"a"*64,"sandbox_backend":"docker","stage_status":stages,"overall_status":"failed","failure_category":"package_incompatible","failure_stage":"metadata_verification","failure_rationale":"package metadata incompatible","dependency_manifest":[],"evidence_manifest":{}}
  with tempfile.TemporaryDirectory() as td:
   td=Path(td); src=td/"r.jsonl"; out=td/"r.csv"; src.write_text(json.dumps(rec)+"\n")
   p=subprocess.run([sys.executable,str(ROOT/"scripts/export_stage2_results.py"),"--results-jsonl",str(src),"--output-csv",str(out)],capture_output=True,text=True)
   self.assertEqual(p.returncode,0,p.stderr)
   import csv
   with out.open(encoding="utf-8-sig",newline="") as f: row=next(csv.DictReader(f))
   self.assertEqual(row["install"],"failed")
   v=subprocess.run([sys.executable,str(ROOT/"scripts/validate_stage2_results.py"),"--results",str(out)],capture_output=True,text=True)
   self.assertEqual(v.returncode,0,v.stderr)

 def test_exporter_keeps_install_success_for_post_install_package_failure(self):
  keys=("metadata_verification","artifact_acquisition","artifact_integrity_verification","compatibility_inspection","dependency_resolution","dependency_acquisition","build_and_installation","import_smoke_test","evidence_archival")
  stages={k:"passed" for k in keys}; stages["import_smoke_test"]="failed"
  rec={"target_id":"post-fail","canonical_name":"demo","canonical_version":"1.0","design_weight":1,"python_version":"3.12","image_digest":"sha256:"+"a"*64,"sandbox_backend":"docker","stage_status":stages,"overall_status":"failed","failure_category":"import_failure","failure_stage":"import_smoke_test","failure_rationale":"import smoke failed","dependency_manifest":[],"evidence_manifest":{}}
  with tempfile.TemporaryDirectory() as td:
   td=Path(td); src=td/"r.jsonl"; out=td/"r.csv"; src.write_text(json.dumps(rec)+"\n")
   p=subprocess.run([sys.executable,str(ROOT/"scripts/export_stage2_results.py"),"--results-jsonl",str(src),"--output-csv",str(out)],capture_output=True,text=True)
   self.assertEqual(p.returncode,0,p.stderr)
   import csv
   with out.open(encoding="utf-8-sig",newline="") as f: row=next(csv.DictReader(f))
   self.assertEqual(row["install"],"success")
   v=subprocess.run([sys.executable,str(ROOT/"scripts/validate_stage2_results.py"),"--results",str(out)],capture_output=True,text=True)
   self.assertEqual(v.returncode,0,v.stderr)

 def test_exporter_keeps_infrastructure_install_endpoint_not_started(self):
  keys=("metadata_verification","artifact_acquisition","artifact_integrity_verification","compatibility_inspection","dependency_resolution","dependency_acquisition","build_and_installation","import_smoke_test","evidence_archival")
  stages={k:"not_applicable" for k in keys}; stages["metadata_verification"]="failed"; stages["evidence_archival"]="passed"
  rec={"target_id":"infra-fail","canonical_name":"demo","canonical_version":"1.0","design_weight":1,"python_version":"3.12","image_digest":"sha256:"+"a"*64,"sandbox_backend":"docker","stage_status":stages,"overall_status":"failed","failure_category":"infrastructure_error","failure_stage":"metadata_verification","failure_rationale":"runner unavailable","dependency_manifest":[],"evidence_manifest":{}}
  with tempfile.TemporaryDirectory() as td:
   td=Path(td); src=td/"r.jsonl"; out=td/"r.csv"; src.write_text(json.dumps(rec)+"\n")
   p=subprocess.run([sys.executable,str(ROOT/"scripts/export_stage2_results.py"),"--results-jsonl",str(src),"--output-csv",str(out)],capture_output=True,text=True)
   self.assertEqual(p.returncode,0,p.stderr)
   import csv
   with out.open(encoding="utf-8-sig",newline="") as f: row=next(csv.DictReader(f))
   self.assertEqual(row["install"],"not_started")
   v=subprocess.run([sys.executable,str(ROOT/"scripts/validate_stage2_results.py"),"--results",str(out)],capture_output=True,text=True)
   self.assertEqual(v.returncode,0,v.stderr)


 def test_exporter_keeps_measurement_tool_error_as_unobserved(self):
  keys=("metadata_verification","artifact_acquisition","artifact_integrity_verification","compatibility_inspection","dependency_resolution","dependency_acquisition","build_and_installation","import_smoke_test","evidence_archival")
  stages={k:"not_applicable" for k in keys}; stages["dependency_resolution"]="failed"; stages["evidence_archival"]="passed"
  rec={"target_id":"tool-fail","canonical_name":"demo","canonical_version":"1.0","design_weight":1,"python_version":"3.12","image_digest":"sha256:"+"a"*64,"sandbox_backend":"docker","stage_status":stages,"overall_status":"failed","failure_category":"measurement_tool_error","failure_stage":"dependency_resolution","failure_rationale":"report capture failed","dependency_manifest":[],"evidence_manifest":{}}
  with tempfile.TemporaryDirectory() as td:
   td=Path(td); src=td/"r.jsonl"; out=td/"r.csv"; src.write_text(json.dumps(rec)+"\n")
   p=subprocess.run([sys.executable,str(ROOT/"scripts/export_stage2_results.py"),"--results-jsonl",str(src),"--output-csv",str(out)],capture_output=True,text=True)
   self.assertEqual(p.returncode,0,p.stderr)
   import csv
   with out.open(encoding="utf-8-sig",newline="") as f: row=next(csv.DictReader(f))
   self.assertEqual(row["install"],"not_started")
   self.assertEqual(row["end_to_end_verified"],"not_started")
   v=subprocess.run([sys.executable,str(ROOT/"scripts/validate_stage2_results.py"),"--results",str(out)],capture_output=True,text=True)
   self.assertEqual(v.returncode,0,v.stderr)

if __name__=="__main__": unittest.main()
