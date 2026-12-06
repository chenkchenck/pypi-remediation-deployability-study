import csv
import hashlib
import http.client
import json
import subprocess
import sys
import tempfile
import threading
import unittest
from http.server import HTTPServer
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'src'))


class V027ContractTests(unittest.TestCase):
    def test_post_install_import_failure_exports_and_validates(self):
        stages = {k: 'passed' for k in (
            'metadata_verification', 'artifact_acquisition', 'artifact_integrity_verification',
            'compatibility_inspection', 'dependency_resolution', 'dependency_acquisition',
            'build_and_installation', 'import_smoke_test', 'evidence_archival')}
        stages['import_smoke_test'] = 'failed'
        rec = {
            'target_id': 't1', 'canonical_name': 'demo', 'canonical_version': '1.0',
            'design_weight': 1, 'python_version': '3.12', 'stage_status': stages,
            'overall_status': 'failed', 'failure_category': 'package_failure',
            'failure_stage': 'import_smoke_test', 'failure_rationale': 'ImportError',
            'dependency_manifest': [], 'evidence_manifest': {},
        }
        with tempfile.TemporaryDirectory() as td:
            td = Path(td); src = td/'run.jsonl'; out = td/'results.csv'
            src.write_text(json.dumps(rec) + '\n', encoding='utf-8')
            p = subprocess.run([sys.executable, str(ROOT/'scripts/export_stage2_results.py'), '--results-jsonl', str(src), '--output-csv', str(out)], capture_output=True, text=True)
            self.assertEqual(p.returncode, 0, p.stderr)
            p = subprocess.run([sys.executable, str(ROOT/'scripts/validate_stage2_results.py'), '--results', str(out)], capture_output=True, text=True)
            self.assertEqual(p.returncode, 0, p.stderr)
            with out.open(encoding='utf-8-sig', newline='') as f:
                row = next(csv.DictReader(f))
            self.assertEqual(row['install'], 'success')
            self.assertEqual(row['end_to_end_verified'], 'failed')

    def test_infrastructure_export_keeps_install_and_end_to_end_not_started(self):
        stages={k:'not_started' for k in ('metadata_verification','artifact_acquisition','artifact_integrity_verification','compatibility_inspection','dependency_resolution','dependency_acquisition','build_and_installation','import_smoke_test','evidence_archival')}
        stages['metadata_verification']='failed'; stages['evidence_archival']='passed'
        rec={'target_id':'infra','canonical_name':'demo','canonical_version':'1.0','design_weight':1,'python_version':'3.12','stage_status':stages,'overall_status':'failed','failure_category':'infrastructure_error','failure_stage':'metadata_verification','failure_rationale':'Sandbox runtime error','dependency_manifest':[],'evidence_manifest':{}}
        with tempfile.TemporaryDirectory() as td:
            td=Path(td); src=td/'r.jsonl'; out=td/'r.csv'; src.write_text(json.dumps(rec)+'\n')
            p=subprocess.run([sys.executable,str(ROOT/'scripts/export_stage2_results.py'),'--results-jsonl',str(src),'--output-csv',str(out)],capture_output=True,text=True)
            self.assertEqual(p.returncode,0,p.stderr)
            p=subprocess.run([sys.executable,str(ROOT/'scripts/validate_stage2_results.py'),'--results',str(out)],capture_output=True,text=True)
            self.assertEqual(p.returncode,0,p.stderr)
            with out.open(encoding='utf-8-sig',newline='') as f: row=next(csv.DictReader(f))
            self.assertEqual(row['install'],'not_started')
            self.assertEqual(row['end_to_end_verified'],'not_started')

    def test_infrastructure_exclusion_emits_full_cohort_bounds(self):
        with tempfile.TemporaryDirectory() as td:
            td = Path(td); cohort = td/'cohort.csv'; results = td/'results.csv'; out = td/'analysis.json'
            with cohort.open('w', newline='') as f:
                w = csv.DictWriter(f, fieldnames=['target_id','design_weight','sampling_group','stratum_id','stratum_N_h','stratum_n_h','usability_status'])
                w.writeheader()
                for tid in ('a','b','c'):
                    w.writerow({'target_id':tid,'design_weight':1,'sampling_group':'certainty_census','stratum_id':'','stratum_N_h':1,'stratum_n_h':1,'usability_status':'usable'})
            with results.open('w', newline='') as f:
                w = csv.DictWriter(f, fieldnames=['target_id','python_version','platform_profile','install','failure_class'])
                w.writeheader()
                w.writerow({'target_id':'a','python_version':'3.12','platform_profile':'linux','install':'success','failure_class':''})
                w.writerow({'target_id':'b','python_version':'3.12','platform_profile':'linux','install':'failed','failure_class':'package_failure'})
                w.writerow({'target_id':'c','python_version':'3.12','platform_profile':'linux','install':'not_started','failure_class':'infrastructure_error'})
            p = subprocess.run([sys.executable,str(ROOT/'scripts/analyze_stage2.py'),'--cohort',str(cohort),'--results',str(results),'--output',str(out),'--infra-policy','exclude_with_bounds'],capture_output=True,text=True)
            self.assertEqual(p.returncode,0,p.stderr)
            data=json.loads(out.read_text())
            self.assertIn('infrastructure_sensitivity_bounds',data)
            report=data['environment_estimates']['python_3.12_linux']
            self.assertAlmostEqual(report['end_to_end']['estimate'],0.5)
            bounds=data['infrastructure_sensitivity_bounds']['python_3.12_linux']
            self.assertAlmostEqual(bounds['full_cohort_lower_bound_all_incomplete_fail']['end_to_end']['estimate'],1/3)
            self.assertAlmostEqual(bounds['full_cohort_upper_bound_all_incomplete_success']['end_to_end']['estimate'],2/3)

    def test_paired_bounds_vary_only_the_missing_environment_outcome(self):
        with tempfile.TemporaryDirectory() as td:
            td=Path(td); cohort=td/'cohort.csv'; results=td/'results.csv'; out=td/'analysis.json'
            with cohort.open('w',newline='') as f:
                w=csv.DictWriter(f,fieldnames=['target_id','design_weight','sampling_group','stratum_id','stratum_N_h','stratum_n_h','usability_status']); w.writeheader()
                for tid in ('a','b','c'):
                    w.writerow({'target_id':tid,'design_weight':1,'sampling_group':'certainty_census','stratum_id':'','stratum_N_h':1,'stratum_n_h':1,'usability_status':'usable'})
            with results.open('w',newline='') as f:
                w=csv.DictWriter(f,fieldnames=['target_id','python_version','platform_profile','install','failure_class']); w.writeheader()
                rows=[('a','3.11','success',''),('b','3.11','failed','package_failure'),('c','3.11','not_started','infrastructure_error'),('a','3.12','success',''),('b','3.12','failed','package_failure'),('c','3.12','success','')]
                for tid,py,outcome,fc in rows: w.writerow({'target_id':tid,'python_version':py,'platform_profile':'linux','install':outcome,'failure_class':fc})
            p=subprocess.run([sys.executable,str(ROOT/'scripts/analyze_stage2.py'),'--cohort',str(cohort),'--results',str(results),'--output',str(out),'--infra-policy','exclude_with_bounds'],capture_output=True,text=True)
            self.assertEqual(p.returncode,0,p.stderr)
            data=json.loads(out.read_text())
            pair=data['paired_environment_differences']['python_3.12_minus_3.11_linux']
            low=pair['full_cohort_lower_bound']['end_to_end_paired_diff']['estimate']
            high=pair['full_cohort_upper_bound']['end_to_end_paired_diff']['estimate']
            self.assertAlmostEqual(low,0.0)
            self.assertAlmostEqual(high,1/3)

    def test_matrix_requires_every_target_in_every_python_version(self):
        with tempfile.TemporaryDirectory() as td:
            td=Path(td); a=td/'a.csv'; b=td/'b.csv'; out=td/'merged.csv'
            fields=['target_id','python_version','platform_profile']
            for path, rows in ((a,[('t1','3.11','linux'),('t2','3.11','linux')]),(b,[('t1','3.12','linux')])):
                with path.open('w',newline='') as f:
                    w=csv.writer(f); w.writerow(fields); w.writerows(rows)
            p=subprocess.run([sys.executable,str(ROOT/'scripts/merge_stage2_matrix.py'),'--inputs',str(a),str(b),'--output',str(out),'--expected-python-versions','3.11,3.12'],capture_output=True,text=True)
            self.assertNotEqual(p.returncode,0)
            self.assertIn('target coverage mismatch',p.stderr+p.stdout)

    def test_import_smoke_compiles_nested_namespace_modules_and_maps_extension_modules(self):
        from stage2_framework.host_runner import ContainerSandboxRunner
        from stage2_framework.sandbox_runner import SandboxConfig
        with tempfile.TemporaryDirectory() as td:
            td=Path(td); site=td/'site'; site.mkdir()
            dist=site/'google_cloud_broken-1.0.dist-info'; dist.mkdir()
            (site/'google').mkdir(); (site/'google'/'cloud').mkdir(); (site/'google'/'cloud'/'broken_pkg').mkdir()
            (site/'google'/'cloud'/'broken_pkg'/'__init__.py').write_text('def broken(:\n', encoding='utf-8')
            (dist/'RECORD').write_text('google/cloud/broken_pkg/__init__.py,,\n', encoding='utf-8')
            runner=ContainerSandboxRunner('docker',td,td)
            cfg=SandboxConfig(backend='ephemeral_vm_docker',image_digest='sha256:'+'a'*64,python_version='3.12')
            cmd=runner._build_stage_command('import_smoke_test',{'target_id':'x','canonical_name':'google-cloud-broken','canonical_version':'1.0','_artifact_filename':'demo.whl','_artifact_sha256':'b'*64},cfg,False)
            code=cmd[-1].replace("'/mnt/site'",repr(str(site)))
            proc=subprocess.run([sys.executable,'-c',code],capture_output=True,text=True)
            self.assertNotEqual(proc.returncode,0)
            self.assertIn('SyntaxError',proc.stderr)
            # A top-level ABI-tagged extension must be mapped to its import name,
            # not silently classified as an unavailable mapping.
            import shutil
            shutil.rmtree(site/'google'); shutil.rmtree(dist)
            cdist=site/'cext-pkg-1.0.dist-info'; cdist.mkdir()
            (cdist/'RECORD').write_text('cext_pkg.cpython-312-x86_64-linux-gnu.so,,\n',encoding='utf-8')
            (site/'cext_pkg.cpython-312-x86_64-linux-gnu.so').write_bytes(b'not-a-real-extension')
            cmd=runner._build_stage_command('import_smoke_test',{'target_id':'y','canonical_name':'cext-pkg','canonical_version':'1.0','_artifact_filename':'demo.whl','_artifact_sha256':'b'*64},cfg,False)
            code=cmd[-1].replace("'/mnt/site'",repr(str(site)))
            proc=subprocess.run([sys.executable,'-c',code],capture_output=True,text=True)
            self.assertNotEqual(proc.returncode,0)
            self.assertNotIn('not_applicable_pending_import_mapping',proc.stderr)

    def test_proxy_denial_takes_precedence_over_generic_retry_error(self):
        from stage2_framework.failure_classifier import FailureEvidence, classify_failure
        category, _ = classify_failure(FailureEvidence(stage='build_and_installation', exit_code=1,
            stderr='Max retries exceeded while requesting github.com; blocked by Stage 2 Layer B proxy',
            network_denied_events=('github.com',)))
        self.assertEqual(category, 'external_network_build_dependency')
        category, rationale = classify_failure(FailureEvidence(stage='import_smoke_test', exit_code=1, stderr='not_applicable_pending_import_mapping: target import mapping unavailable'))
        self.assertEqual(category, 'import_mapping_unavailable')
        self.assertIn('not evaluated', rationale)

    def test_proxy_preserves_wheel_filename_for_pip_and_layer_c(self):
        from stage2_framework import layer_b_proxy
        payload=b'wheel-payload'
        class Response:
            status=200
            headers={'Content-Type':'application/octet-stream'}
            def __init__(self, body): self.body=body
            def __enter__(self): return self
            def __exit__(self,*a): pass
            def read(self): return self.body
        class Opener:
            def open(self, req, timeout):
                return Response(payload if '/one/' in req.full_url else b'different-content')
        with tempfile.TemporaryDirectory() as td, patch.object(layer_b_proxy.urllib.request, 'build_opener', return_value=Opener()):
            cache=Path(td); audit=cache/'audit.jsonl'
            server, thread, port=layer_b_proxy.start_layer_b_proxy(cache,audit,host='127.0.0.1',port=0)
            try:
                def fetch(path):
                    conn=http.client.HTTPConnection('127.0.0.1',port,timeout=5)
                    conn.request('GET',path)
                    response=conn.getresponse(); result=(response.status,response.read()); conn.close()
                    return result
                from concurrent.futures import ThreadPoolExecutor
                with ThreadPoolExecutor(max_workers=8) as pool:
                    results=list(pool.map(lambda _: fetch('/files.pythonhosted.org/one/demo-1.0-py3-none-any.whl'), range(8)))
                self.assertTrue(all(status==200 and body==payload for status,body in results))
                artifact=cache/'files'/'demo-1.0-py3-none-any.whl'
                self.assertTrue(artifact.is_file())
                self.assertEqual(hashlib.sha256(artifact.read_bytes()).hexdigest(), hashlib.sha256(payload).hexdigest())
                sidecar=json.loads((cache/'files'/'demo-1.0-py3-none-any.whl.sha256').read_text())
                self.assertEqual(sidecar['sha256'], hashlib.sha256(payload).hexdigest())
                from packaging.utils import parse_wheel_filename
                self.assertEqual(parse_wheel_filename(artifact.name)[0], 'demo')
                # A different URL with the same wheel basename but different bytes
                # must be rejected, not served from or overwrite the first URL's cache.
                status,body=fetch('/files.pythonhosted.org/two/demo-1.0-py3-none-any.whl')
                self.assertEqual(status,409)
                self.assertEqual(hashlib.sha256(artifact.read_bytes()).hexdigest(), hashlib.sha256(payload).hexdigest())
            finally:
                server.shutdown(); server.server_close(); thread.join(timeout=3)


if __name__ == '__main__':
    unittest.main()
