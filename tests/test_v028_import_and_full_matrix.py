import csv
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'src'))


class V028ImportAndMatrixTests(unittest.TestCase):
    def _runner_command(self, site, canonical, target_id='t'):
        from stage2_framework.host_runner import ContainerSandboxRunner
        from stage2_framework.sandbox_runner import SandboxConfig
        runner = ContainerSandboxRunner('docker', site.parent, site.parent)
        cfg = SandboxConfig(backend='ephemeral_vm_docker', image_digest='sha256:' + 'a' * 64, python_version='3.12')
        cmd = runner._build_stage_command('import_smoke_test', {
            'target_id': target_id, 'canonical_name': canonical, 'canonical_version': '1.0',
            '_artifact_filename': 'demo-1.0-py3-none-any.whl', '_artifact_sha256': 'b' * 64,
        }, cfg, False)
        code = cmd[-1].replace("'/mnt/site'", repr(str(site)))
        compile(code, '<generated-import-smoke>', 'exec')
        return code

    def test_generated_import_script_compiles_and_reports_target_syntax_error(self):
        with tempfile.TemporaryDirectory() as td:
            site = Path(td) / 'site'; site.mkdir()
            dist = site / 'google_cloud_broken-1.0.dist-info'; dist.mkdir()
            pkg = site / 'google' / 'cloud' / 'broken_pkg'; pkg.mkdir(parents=True)
            broken = pkg / '__init__.py'; broken.write_text('def broken(:\n', encoding='utf-8')
            (dist / 'RECORD').write_text('google/cloud/broken_pkg/__init__.py,,\n', encoding='utf-8')
            code = self._runner_command(site, 'google-cloud-broken')
            p = subprocess.run([sys.executable, '-c', code], capture_output=True, text=True)
            self.assertNotEqual(p.returncode, 0)
            self.assertIn(str(broken), p.stderr)
            self.assertIn('SyntaxError', p.stderr)

    def test_nested_abi_extension_maps_package_not_private_leaf_module(self):
        with tempfile.TemporaryDirectory() as td:
            site = Path(td) / 'site'; site.mkdir()
            dist = site / 'markupsafe-1.0.dist-info'; dist.mkdir()
            pkg = site / 'markupsafe'; pkg.mkdir()
            (pkg / '__init__.py').write_text('VALUE = 1\n', encoding='utf-8')
            (pkg / '_speedups.cpython-312-x86_64-linux-gnu.so').write_bytes(b'not-loaded-by-top-level-smoke')
            (dist / 'RECORD').write_text(
                'markupsafe/__init__.py,,\nmarkupsafe/_speedups.cpython-312-x86_64-linux-gnu.so,,\n',
                encoding='utf-8',
            )
            code = self._runner_command(site, 'markupsafe')
            p = subprocess.run([sys.executable, '-c', code], capture_output=True, text=True)
            self.assertEqual(p.returncode, 0, p.stderr)
            self.assertIn('IMPORT_SMOKE_MODULES=markupsafe', p.stdout)
            self.assertNotIn('_speedups', p.stdout)

    def test_root_level_abi_extension_is_mapped_not_marked_unavailable(self):
        with tempfile.TemporaryDirectory() as td:
            site = Path(td) / 'site'; site.mkdir()
            dist = site / 'cext_pkg-1.0.dist-info'; dist.mkdir()
            (site / 'cext_pkg.cpython-312-x86_64-linux-gnu.so').write_bytes(b'not-a-real-extension')
            (dist / 'RECORD').write_text('cext_pkg.cpython-312-x86_64-linux-gnu.so,,\n', encoding='utf-8')
            code = self._runner_command(site, 'cext-pkg')
            p = subprocess.run([sys.executable, '-c', code], capture_output=True, text=True)
            self.assertNotEqual(p.returncode, 0)
            self.assertNotIn('not_applicable_pending_import_mapping', p.stderr)
            self.assertTrue('ImportError' in p.stderr or 'ModuleNotFoundError' in p.stderr, p.stderr)

    def test_default_full_matrix_queue_includes_yanked_exact_pin_targets(self):
        with tempfile.TemporaryDirectory() as td:
            td = Path(td); out_without = td / 'plan_without_yanked'
            p = subprocess.run([
                sys.executable, str(ROOT / 'scripts/prepare_stage2.py'),
                '--results', str(ROOT / 'data/p2_target_results.csv'), '--output', str(out_without),
            ], capture_output=True, text=True)
            self.assertEqual(p.returncode, 0, p.stderr)
            with (out_without / 'stage2_environment_plan.csv').open(encoding='utf-8-sig', newline='') as f:
                without_rows = list(csv.DictReader(f))
            self.assertEqual(len({r['target_id'] for r in without_rows}), 383)

            out = td / 'plan'
            p = subprocess.run([
                sys.executable, str(ROOT / 'scripts/prepare_stage2.py'),
                '--results', str(ROOT / 'data/p2_target_results.csv'), '--output', str(out),
                '--include-yanked-exact-pin',
            ], capture_output=True, text=True)
            self.assertEqual(p.returncode, 0, p.stderr)
            plan_path = out / 'stage2_environment_plan.csv'
            with plan_path.open(encoding='utf-8-sig', newline='') as f:
                plan = list(csv.DictReader(f))
            self.assertEqual(len({r['target_id'] for r in plan}), 385)
            self.assertEqual(len(plan), 385 * 3)
            self.assertEqual(sum(r['metadata_status'] == 'yanked_release' for r in plan), 2 * 3)
            self.assertTrue(all(r['execution_regime'] == 'exact_pin_yanked' for r in plan if r['metadata_status'] == 'yanked_release'))

            ids = sorted({r['target_id'] for r in plan})
            inputs = []
            for py in ('3.11', '3.12', '3.13'):
                path = td / f'{py}.csv'; inputs.append(path)
                with path.open('w', encoding='utf-8', newline='') as f:
                    w = csv.DictWriter(f, fieldnames=['target_id', 'python_version', 'platform_profile', 'install', 'failure_class'])
                    w.writeheader()
                    for tid in ids:
                        w.writerow({'target_id': tid, 'python_version': py, 'platform_profile': 'linux-x86_64-glibc-container', 'install': 'success', 'failure_class': ''})
            merged = td / 'merged.csv'
            cmd = [sys.executable, str(ROOT / 'scripts/merge_stage2_matrix.py'), '--inputs', *map(str, inputs),
                   '--output', str(merged), '--expected-python-versions', '3.11,3.12,3.13',
                   '--expected-targets-csv', str(plan_path)]
            p = subprocess.run(cmd, capture_output=True, text=True)
            self.assertEqual(p.returncode, 0, p.stderr)
            self.assertEqual(json.loads(p.stdout)['target_count'], 385)
            analysis = td / 'analysis.json'
            p = subprocess.run([
                sys.executable, str(ROOT / 'scripts/analyze_stage2.py'),
                '--cohort', str(out / 'stage2_cohort.csv'), '--results', str(merged),
                '--output', str(analysis), '--infra-policy', 'fail',
            ], capture_output=True, text=True)
            self.assertEqual(p.returncode, 0, p.stderr)
            self.assertTrue(analysis.is_file())

    def test_prepare_script_yanked_option_is_explicit_and_workflow_wires_same_input(self):
        workflow = (ROOT / '.github/workflows/stage2_run.yml').read_text(encoding='utf-8')
        import yaml
        from unittest.mock import patch
        sys.path.insert(0, str(ROOT / "audit25"))
        import run
        jobs = yaml.safe_load(workflow)["jobs"]
        for job in (*run.versions, "full_analysis"):
            self.assertIn("pilot_gate", jobs[job]["needs"])
            self.assertIn("inputs.task == 'candidate'", jobs[job]["if"])
        # Inspect the actual expanded argument vectors, independent of shell syntax.
        with patch.object(run, "execute", side_effect=StopIteration) as call:
            with self.assertRaises(StopIteration):
                run.plan(ROOT)
            prepare = call.call_args.args
            self.assertEqual(prepare[0], "scripts/prepare_stage2.py")
            with patch.object(run, "plan", return_value=set()), patch.object(run, "pull"):
                with self.assertRaises(StopIteration):
                    run.experiment("3.11")
            host = call.call_args.args
            self.assertEqual(host[0], "scripts/run_stage2_host.py")
            for argv in (prepare, host):
                self.assertEqual(argv.count("--include-yanked-exact-pin"), 1)
        script = (ROOT / 'scripts/prepare_stage2.py').read_text(encoding='utf-8')
        self.assertIn('--include-yanked-exact-pin', script)


if __name__ == '__main__':
    unittest.main()
