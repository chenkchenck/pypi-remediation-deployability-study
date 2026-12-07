import csv
import http.client
import json
import socket
import subprocess
import sys
import tempfile
import unittest
import urllib.error
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from stage2_framework.host_runner import ContainerSandboxRunner
from stage2_framework.layer_a_downloader import select_deterministic_artifact
from stage2_framework.layer_b_proxy import start_layer_b_proxy
from stage2_framework.not_found_auditor import audit_not_found_targets
from stage2_framework.pipeline import run_target_in_environment
from stage2_framework.sandbox_runner import SandboxConfig


class TestGap1HostTooling(unittest.TestCase):
    def test_not_found_auditor_triage_and_dedup(self):
        rows = [
            {"target_id": "1", "canonical_name": "koji", "canonical_version": "1.15.3", "usability_status": "not_found", "stratum_id": "s1", "design_weight": "10", "source_class": "GHSA_only", "advisory_ids": "GHSA-1"},
            {"target_id": "2", "canonical_name": "koji", "canonical_version": "1.17.1", "usability_status": "not_found", "stratum_id": "s1", "design_weight": "10", "source_class": "GHSA_only", "advisory_ids": "GHSA-2"},
            {"target_id": "3", "canonical_name": "ansible", "canonical_version": "2.10.1rc2", "usability_status": "not_found", "stratum_id": "s1", "design_weight": "10", "source_class": "GHSA_only", "advisory_ids": "GHSA-3"},
            {"target_id": "4", "canonical_name": "django", "canonical_version": "2.0.11", "usability_status": "not_found", "stratum_id": "s1", "design_weight": "10", "source_class": "GHSA_only", "advisory_ids": "GHSA-4"},
        ]
        calls = []

        def fake_fetch(url: str, timeout: float):
            calls.append(url)
            if "/koji/" in url:
                return 404, None, "HTTP 404"
            return 200, {"releases": {"2.0.10": [], "2.10.1": []}}, ""

        with tempfile.TemporaryDirectory() as td:
            in_csv = Path(td) / "p2.csv"
            out_csv = Path(td) / "nf.csv"
            with in_csv.open("w", encoding="utf-8-sig", newline="") as f:
                w = csv.DictWriter(f, fieldnames=list(rows[0].keys()))
                w.writeheader()
                w.writerows(rows)

            summary = audit_not_found_targets(in_csv, out_csv, pause_seconds=0.0, fetcher=fake_fetch)
            self.assertEqual(summary["not_found_count"], 4)
            self.assertEqual(summary["unique_projects_queried"], 3)
            self.assertEqual(len(calls), 3)
            self.assertEqual(summary["auto_triage_counts"]["NF_NON_PYPI_OR_MAPPING_ERR"], 2)
            self.assertEqual(summary["auto_triage_counts"]["NF_PRERELEASE_OMITTED"], 1)
            self.assertEqual(summary["auto_triage_counts"]["NF_UNRESOLVED"], 1)

    def test_not_found_auditor_reuses_fresh_project_cache(self):
        row = {"target_id":"t1", "canonical_name":"demo-pkg", "canonical_version":"1.0", "usability_status":"not_found"}
        calls=[]
        def fake_fetch(url, timeout):
            calls.append(url)
            return 200, {"releases":{"1.0":[]}}, ""
        with tempfile.TemporaryDirectory() as td:
            td=Path(td); source=td/"p2.csv"; out1=td/"a.csv"; out2=td/"b.csv"; cache=td/"cache"
            with source.open("w",encoding="utf-8-sig",newline="") as f:
                w=csv.DictWriter(f,fieldnames=list(row)); w.writeheader(); w.writerow(row)
            first=audit_not_found_targets(source,out1,cache_dir=cache,pause_seconds=0,fetcher=fake_fetch)
            second=audit_not_found_targets(source,out2,cache_dir=cache,pause_seconds=0,fetcher=fake_fetch)
            self.assertEqual(len(calls),1)
            self.assertEqual(first["cache_misses"],1)
            self.assertEqual(second["cache_hits"],1)

    def test_layer_b_proxy_blocks_non_pypi_http_and_connect(self):
        with tempfile.TemporaryDirectory() as td:
            cache_dir = Path(td) / "cache"
            log_path = Path(td) / "proxy.jsonl"
            srv, _th, port = start_layer_b_proxy(cache_dir, log_path, host="127.0.0.1", port=0)
            try:
                proxy_handler = urllib.request.ProxyHandler({"http": f"http://127.0.0.1:{port}"})
                opener = urllib.request.build_opener(proxy_handler)
                with self.assertRaises(urllib.error.HTTPError) as ctx:
                    opener.open("http://evil.example.com/secret.whl", timeout=5)
                self.assertEqual(ctx.exception.code, 403)

                with socket.create_connection(("127.0.0.1", port), timeout=5) as s:
                    s.sendall(b"CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n")
                    resp = s.recv(512).decode("latin1", errors="replace")
                self.assertIn("403", resp.splitlines()[0])
            finally:
                srv.shutdown()
                srv.server_close()

            lines = [json.loads(x) for x in log_path.read_text(encoding="utf-8").splitlines() if x.strip()]
            self.assertEqual(len(lines), 2)
            self.assertEqual({e["host"] for e in lines}, {"evil.example.com", "example.com"})
            self.assertTrue(all(e["action"] == "network_denied" for e in lines))

    def test_sandbox_config_requires_internal_network_when_proxy_set(self):
        cfg_bad = SandboxConfig(
            backend="ephemeral_vm_docker",
            image_digest="sha256:" + "11" * 32,
            python_version="3.12",
            proxy_url="http://172.28.0.2:18080/simple/",
            internal_network_name=None,
        )
        with self.assertRaises(ValueError):
            cfg_bad.validate()

    def test_exact_artifact_binding_and_deterministic_selection(self):
        files_json = json.dumps([
            {"filename": "pkg-1.0.0.tar.gz", "packagetype": "sdist", "url": "https://files.pythonhosted.org/pkg-1.0.0.tar.gz", "digests": {"sha256": "a" * 64}, "yanked": False},
            {"filename": "pkg-1.0.0-py3-none-any.whl", "packagetype": "bdist_wheel", "url": "https://files.pythonhosted.org/pkg-1.0.0-py3-none-any.whl", "digests": {"sha256": "b" * 64}, "yanked": False},
        ])
        spec, rule = select_deterministic_artifact(files_json, python_version="3.12")
        self.assertEqual(spec.filename, "pkg-1.0.0-py3-none-any.whl")
        self.assertEqual(spec.expected_sha256, "b" * 64)
        self.assertIn("deterministic_rank_0", rule)

    def test_container_sandbox_runner_exact_binding_and_internal_network(self):
        seen_cmds = []
        art_name = "PyYAML-6.0.1-cp312-cp312-manylinux_2_17_x86_64.whl"
        art_sha = "c" * 64

        def fake_exec(cmd: list[str], timeout: int):
            seen_cmds.append(cmd)
            joined = " ".join(cmd)
            if "--report" in " ".join(cmd):
                report = {
                    "install": [
                        {
                            "metadata": {"name": "PyYAML", "version": "6.0.1"},
                            "download_info": {"url": f"file:///mnt/cache/{art_name}", "archive_info": {"hashes": {"sha256": art_sha}}},
                        },
                        {
                            "metadata": {"name": "dep-a", "version": "1.0"},
                            "download_info": {
                                "url": "https://files.pythonhosted.org/dep_a-1.0-py3-none-any.whl",
                                "archive_info": {"hashes": {"sha256": "d" * 64}},
                            },
                        },
                    ]
                }
                # Simulate ordinary pip progress text plus the dedicated report sentinel.
                for arg in cmd:
                    if arg.startswith("--volume=") and arg.endswith(":/mnt/stage2_report:rw"):
                        host_rdir = Path(arg.split("=", 1)[1].rsplit(":/mnt/stage2_report:rw", 1)[0])
                        (host_rdir / "pip_report.json").write_text(json.dumps(report), encoding="utf-8")
                return subprocess.CompletedProcess(cmd, 0, stdout="Would install PyYAML-6.0.1\n", stderr="")
            if "INSTALLED_ARTIFACT_FILE" in joined:
                return subprocess.CompletedProcess(
                    cmd,
                    0,
                    stdout=f"VERIFIED_ARTIFACT_SHA256={art_sha}\nINSTALLED_ARTIFACT_FILE={art_name}\n",
                    stderr="",
                )
            return subprocess.CompletedProcess(cmd, 0, stdout="ok", stderr="")

        with tempfile.TemporaryDirectory() as td:
            audit_log = Path(td) / "proxy_audit.jsonl"
            audit_log.write_text("", encoding="utf-8")
            runner = ContainerSandboxRunner(
                "docker",
                Path(td) / "a",
                Path(td) / "b",
                site_base_dir=Path(td) / "sites",
                image_ref_map={"3.12": "python:3.12-slim@sha256:" + "22" * 32},
                exec_fn=fake_exec,
                proxy_audit_log=audit_log,
                run_id="run-gap1-test",
            )
            cfg = SandboxConfig(
                backend="ephemeral_vm_docker",
                image_digest="sha256:" + "22" * 32,
                python_version="3.12",
                proxy_url="http://172.28.0.2:18080/simple/",
                internal_network_name="stage2_layerb_internal_test",
            )
            target = {
                "target_id": "t42",
                "canonical_name": "PyYAML",
                "canonical_version": "6.0.1",
                "artifact_group": "wheel_and_sdist",
                "design_weight": 10.0,
            }
            res = run_target_in_environment(
                target=target,
                cfg=cfg,
                runner=runner,
                artifact_filename=art_name,
                artifact_sha256=art_sha,
                offline_cache_files={"dep_a-1.0-py3-none-any.whl": "d" * 64},
                verify_layer_c_replay=True,
            )
            self.assertEqual(res["overall_status"], "installed_verified")
            self.assertTrue(res["evidence_manifest"]["artifact_sha256_verified_before_install"])
            self.assertEqual(res["evidence_manifest"]["installed_artifact_filename"], art_name)
            self.assertEqual(res["evidence_manifest"]["installed_artifact_sha256"], art_sha)
            # Only external dependency dep-a in dependency_manifest, not file:///mnt/cache/
            self.assertEqual(len(res["dependency_manifest"]), 1)
            self.assertEqual(res["dependency_manifest"][0]["name"], "dep-a")

            # Verify Layer B used --network=stage2_layerb_internal_test and --dns=127.0.0.1
            res_cmd = seen_cmds[4]  # dependency_resolution
            self.assertIn("--network=stage2_layerb_internal_test", res_cmd)
            self.assertIn("--dns=127.0.0.1", res_cmd)
            self.assertIn(f"/mnt/cache/{art_name}", " ".join(res_cmd))
            joined_res_cmd = " ".join(res_cmd)
            self.assertIn("--report", joined_res_cmd)
            self.assertIn("/mnt/stage2_report/pip_report.json", joined_res_cmd)
            self.assertNotIn("--report -", joined_res_cmd)
            self.assertNotIn("STAGE2_PIP_REPORT_JSON=", joined_res_cmd)

            # Verify Layer C mounted /mnt/cache:ro and installed exact file path
            inst_cmd = seen_cmds[6]  # build_and_installation
            self.assertIn("--network=none", inst_cmd)
            self.assertIn(f"--volume={Path(td) / 'a'}:/mnt/cache:ro", inst_cmd)
            self.assertIn(f"/mnt/cache/{art_name}", " ".join(inst_cmd))


    def test_dependency_report_capture_error_is_measurement_tool_error(self):
        from stage2_framework.failure_classifier import FailureEvidence, classify_failure
        with tempfile.TemporaryDirectory() as td:
            def fake_exec(cmd, timeout):
                return subprocess.CompletedProcess(cmd, 0, stdout="Would install demo-1.0\n", stderr="")
            runner = ContainerSandboxRunner("docker", Path(td)/"a", Path(td)/"b", exec_fn=fake_exec)
            cfg = SandboxConfig(backend="ephemeral_vm_docker", image_digest="sha256:"+"22"*32, python_version="3.12")
            target = {"target_id":"t1","canonical_name":"demo","canonical_version":"1.0","_artifact_filename":"demo-1.0.tar.gz","_artifact_sha256":"a"*64}
            result = runner.run_stage("dependency_resolution", target, cfg)
            self.assertFalse(result.success)
            self.assertEqual(result.exit_code, 0)
            self.assertTrue(result.measurement_tool_error)
            self.assertEqual(result.report_parse_status, "missing")
            category, _ = classify_failure(FailureEvidence(
                stage="dependency_resolution",
                exit_code=result.exit_code,
                stdout=result.stdout,
                stderr=result.stderr,
                measurement_tool_error=result.measurement_tool_error,
                measurement_tool_error_reason=result.measurement_tool_error_reason,
            ))
            self.assertEqual(category, "measurement_tool_error")

    def test_malformed_host_pip_report_file_fails_closed_and_stdout_sentinel_ignored(self):
        with tempfile.TemporaryDirectory() as td:
            cfg = SandboxConfig(backend="ephemeral_vm_docker", image_digest="sha256:"+"22"*32, python_version="3.12")
            target = {"target_id":"t1","canonical_name":"demo","canonical_version":"1.0","_artifact_filename":"demo-1.0.tar.gz","_artifact_sha256":"a"*64}
            def fake_exec_malformed(cmd, timeout):
                for arg in cmd:
                    if arg.startswith("--volume=") and arg.endswith(":/mnt/stage2_report:rw"):
                        host_rdir = Path(arg.split("=", 1)[1].rsplit(":/mnt/stage2_report:rw", 1)[0])
                        (host_rdir / "pip_report.json").write_text("{not-json", encoding="utf-8")
                return subprocess.CompletedProcess(cmd, 0, stdout="STAGE2_PIP_REPORT_JSON={}\n", stderr="")
            runner = ContainerSandboxRunner("docker", Path(td)/"a", Path(td)/"b", exec_fn=fake_exec_malformed)
            result = runner.run_stage("dependency_resolution", target, cfg)
            self.assertFalse(result.success)
            self.assertTrue(result.measurement_tool_error)
            self.assertEqual(result.report_parse_status, "malformed")

    def test_pip_failure_exit_code_is_not_overwritten_by_report_parser(self):
        with tempfile.TemporaryDirectory() as td:
            def fake_exec(cmd, timeout):
                return subprocess.CompletedProcess(cmd, 137, stdout="Killed\n", stderr="")
            runner = ContainerSandboxRunner("docker", Path(td)/"a", Path(td)/"b", exec_fn=fake_exec)
            cfg = SandboxConfig(backend="ephemeral_vm_docker", image_digest="sha256:"+"22"*32, python_version="3.12")
            target = {"target_id":"t1","canonical_name":"demo","canonical_version":"1.0","_artifact_filename":"demo-1.0.tar.gz","_artifact_sha256":"a"*64}
            result = runner.run_stage("dependency_resolution", target, cfg)
            self.assertEqual(result.exit_code, 137)
            self.assertTrue(result.oom_killed)
            self.assertEqual(result.stdout, "Killed\n")
            self.assertNotIn("REPORT_CAPTURE_ERROR", result.stderr)


if __name__ == "__main__":
    unittest.main()
